//! Sleigh p-code frontend for recomp-forge.
//!
//! Ghidra describes 40+ processors in SLEIGH (`Ghidra/Processors/*/data/languages`, Apache-2.0).
//! This crate compiles those specs at run time with icicle-emu's pure-Rust SLEIGH compiler and
//! runtime (`sleigh-compile`, `sleigh-runtime`, `pcode`; Apache-2.0 OR MIT), decodes guest
//! instructions to icicle's p-code dialect and translates that p-code into recomp-lift IR, so
//! the existing passes, the IR interpreter and the C and Cranelift backends work for those
//! processors. No spec file is vendored: the caller points at a Ghidra install
//! (`GHIDRA_INSTALL_DIR`, or `--ghidra` on the CLI).
//!
//! * [`Spec`] loads one language (MIPS32 BE/LE, PowerPC 32 BE so far; any `.ldefs` id works
//!   through [`Spec::load_id`]).
//! * [`regmap::RegMap`] assigns each 8-byte chunk of a Sleigh register an IR register number
//!   (the per-spec register file; [`regmap::RegMap::c_struct`] prints it as a C struct).
//! * [`lower::Translator`] decodes and translates one instruction or a whole function.
//! * [`pinterp`] is an independent p-code interpreter over the same state layout, used by the
//!   tests to prove the translation preserves semantics.
//!
//! See `docs/research/pcode-frontend.md` for the design and the measured coverage.

pub mod lower;
pub mod pinterp;
pub mod regmap;

pub use pcode;
pub use sleigh_runtime;

use anyhow::{anyhow, bail, Result};
use std::path::{Path, PathBuf};

/// A processor this crate knows how to set up (language id and pinned GPR order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    Mips32Be,
    Mips32Le,
    Ppc32Be,
}

pub const MIPS_GPRS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "s8",
    "ra",
];

impl Arch {
    pub const ALL: [Arch; 3] = [Arch::Mips32Be, Arch::Mips32Le, Arch::Ppc32Be];

    /// `.ldefs` path below `Ghidra/Processors` and the language id.
    pub fn ldef(self) -> (&'static str, &'static str) {
        match self {
            Arch::Mips32Be => ("MIPS/data/languages/mips.ldefs", "MIPS:BE:32:default"),
            Arch::Mips32Le => ("MIPS/data/languages/mips.ldefs", "MIPS:LE:32:default"),
            Arch::Ppc32Be => ("PowerPC/data/languages/ppc.ldefs", "PowerPC:BE:32:default"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::Mips32Be => "mips32be",
            Arch::Mips32Le => "mips32le",
            Arch::Ppc32Be => "ppc32be",
        }
    }

    pub fn parse(s: &str) -> Result<Arch> {
        Arch::ALL
            .into_iter()
            .find(|a| a.name() == s)
            .ok_or_else(|| anyhow!("unknown arch {s} (mips32be, mips32le, ppc32be)"))
    }

    /// Registers pinned to IR registers 0..=31 in this order (the GPRs), so IR register numbers
    /// read naturally and an ABI table can name them.
    pub fn pinned(self) -> Vec<String> {
        match self {
            Arch::Mips32Be | Arch::Mips32Le => MIPS_GPRS.iter().map(|s| s.to_string()).collect(),
            Arch::Ppc32Be => (0..32).map(|i| format!("r{i}")).collect(),
        }
    }
}

/// One compiled Sleigh language.
pub struct Spec {
    pub arch: Option<Arch>,
    pub lang_id: String,
    pub sleigh: sleigh_runtime::SleighData,
    pub initial_ctx: u64,
    pub big_endian: bool,
    pub pinned: Vec<String>,
}

/// The Ghidra install from `GHIDRA_INSTALL_DIR` (or `GHIDRA_SRC`, icicle's name for it).
pub fn ghidra_from_env() -> Option<PathBuf> {
    ["GHIDRA_INSTALL_DIR", "GHIDRA_SRC"]
        .iter()
        .find_map(|k| std::env::var_os(k))
        .map(PathBuf::from)
}

/// `Ghidra/Processors` below an install root (or the path itself if it already is one).
pub fn processors_dir(ghidra: &Path) -> Result<PathBuf> {
    for c in [ghidra.join("Ghidra/Processors"), ghidra.join("Processors"), ghidra.to_path_buf()] {
        if c.join("MIPS").is_dir() || c.join("PowerPC").is_dir() || c.join("x86").is_dir() {
            return Ok(c);
        }
    }
    bail!("no Ghidra/Processors below {}", ghidra.display())
}

impl Spec {
    pub fn load(ghidra: &Path, arch: Arch) -> Result<Spec> {
        let (ldef, id) = arch.ldef();
        let mut s = Self::load_id(ghidra, ldef, id)?;
        s.arch = Some(arch);
        s.pinned = arch.pinned();
        Ok(s)
    }

    /// Any language: `ldef` relative to `Ghidra/Processors`, `id` such as `SuperH4:LE:32:default`.
    pub fn load_id(ghidra: &Path, ldef: &str, id: &str) -> Result<Spec> {
        let path = processors_dir(ghidra)?.join(ldef);
        if !path.is_file() {
            bail!("missing {}", path.display());
        }
        let lang = sleigh_compile::SleighLanguageBuilder::new(&path, id)
            .build()
            .map_err(|e| anyhow!("compiling {id}: {e}"))?;
        let big_endian = lang.sleigh.big_endian;
        Ok(Spec {
            arch: None,
            lang_id: id.to_string(),
            sleigh: lang.sleigh,
            initial_ctx: lang.initial_ctx,
            big_endian,
            pinned: Vec::new(),
        })
    }

    /// First 4 bytes of an instruction as a word in guest byte order (for `Op::Unhandled`).
    pub fn word(&self, bytes: &[u8]) -> u32 {
        let mut b = [0u8; 4];
        let n = bytes.len().min(4);
        b[..n].copy_from_slice(&bytes[..n]);
        if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }
}

/// What to do with Sleigh user-defined ops (CALLOTHER) that have no IR equivalent.
///
/// * `nop`: hints with no architectural effect a host recompilation can observe (cache and
///   prefetch hints, barriers, MIPS `setISAMode` which only tells the disassembler about
///   MIPS16/microMIPS mode while the mode bit itself is a register write in the same p-code).
/// * `zero`: with relaxed FP flags only, PowerPC FPSCR exception-flag predicates
///   (`floatAddOverflow`, `floatMulInexact`, ...) read as 0: sticky FPSCR exception bits are not
///   modelled, as in other static recompilers. Everything else falls back to the helper.
#[derive(Clone, Debug, Default)]
pub struct UserOps {
    pub nop: std::collections::HashSet<u16>,
    pub zero: std::collections::HashSet<u16>,
}

pub const NOP_USEROPS: &[&str] = &[
    // MIPS
    "setISAMode",
    "prefetch",
    "synch",
    "hazzard",
    "cacheOp",
    // PowerPC
    "sync",
    "instructionSynchronize",
    "enforceInOrderExecutionIO",
    "dataCacheBlockTouch",
    "dataCacheBlockTouchForStore",
    "dataCacheBlockFlush",
    "dataCacheBlockStore",
    "dataCacheBlockInvalidate",
    "instructionCacheBlockInvalidate",
    "instructionCacheBlockTouch",
];

/// PowerPC FPSCR exception-flag predicates (`zero` under relaxed FP flags).
pub fn is_fp_flag_userop(name: &str) -> bool {
    let fpish = name.starts_with("float") || name.starts_with("intToFloat");
    let flag = ["Overflow", "Underflow", "Inexact", "RoundedUp", "Infinity"]
        .iter()
        .any(|k| name.contains(k));
    (fpish && flag) || name == "invalidFloatToInt" || name == "sqrtInvalid"
}

impl Spec {
    pub fn userops(&self, relaxed_fp_flags: bool) -> UserOps {
        let mut u = UserOps::default();
        for (id, name) in self.sleigh.get_user_ops().enumerate() {
            if NOP_USEROPS.contains(&name) {
                u.nop.insert(id as u16);
            } else if relaxed_fp_flags && is_fp_flag_userop(name) {
                u.zero.insert(id as u16);
            }
        }
        u
    }
}
