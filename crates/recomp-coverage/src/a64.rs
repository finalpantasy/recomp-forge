//! AArch64 decoding on top of `disarm64` (see the crate README for why).

use crate::Category;
use disarm64::{decoder, Insn, InsnOpcode};
use disarm64::InsnDisplay;

/// One decoded AArch64 instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A64Insn {
    pub addr: u64,
    pub word: u32,
    pub mnemonic: &'static str,
    /// Encoding id finer than the mnemonic: `<mnemonic>:<opcode bits in hex>`, e.g. `add:11000000`.
    pub encoding: String,
    /// Operand text without the mnemonic, e.g. `x0, x1, #1`.
    pub operands: String,
    pub category: Category,
}

/// Decode one 32-bit word. `None` when the word is not a valid AArch64 instruction.
pub fn decode(word: u32, addr: u64) -> Option<A64Insn> {
    let op = decoder::decode(word)?;
    let def = op.definition();
    let text = op.display_at(addr).to_string();
    let operands = match text.split_once(char::is_whitespace) {
        Some((_, rest)) => rest.trim().to_string(),
        None => String::new(),
    };
    Some(A64Insn {
        addr,
        word,
        mnemonic: def.mnemonic,
        encoding: encoding_id(def),
        operands,
        category: category(def),
    })
}

/// Fast path for the scanner: the instruction definition only (no text).
#[inline]
pub fn definition(word: u32) -> Option<&'static Insn> {
    decoder::decode(word).map(|o| o.definition())
}

pub fn encoding_id(def: &Insn) -> String {
    format!("{}:{:08x}", def.mnemonic, def.opcode)
}

const SYSTEM_MNEMONICS: &[&str] = &[
    "nop", "yield", "wfe", "wfi", "sev", "sevl", "hint", "msr", "mrs", "sys", "sysl", "svc", "hvc", "smc", "brk",
    "hlt", "dmb", "dsb", "isb", "clrex", "udf", "dcps1", "dcps2", "dcps3", "eret", "drps", "bti", "csdb", "esb",
    "psb", "tsb", "sb", "ssbb", "pssbb", "dc", "ic", "tlbi", "at", "cfinv", "xaflag", "axflag",
];

/// Category of a decoded definition: system mnemonics first, then the instruction class.
pub fn category(def: &Insn) -> Category {
    if SYSTEM_MNEMONICS.contains(&def.mnemonic) {
        return Category::System;
    }
    let c: &'static str = def.class.into();
    let p = |s: &str| c.starts_with(s);
    if p("SVE") || p("SME") {
        Category::Sve
    } else if p("BRANCH_") || p("COMPBRANCH") || p("CONDBRANCH") || p("TESTBRANCH") {
        Category::Branch
    } else if p("LDST") || p("LOADLIT") || p("LSE") || p("RCPC3") || p("ASISDLS") {
        Category::LoadStore
    } else if p("ASIMD") || p("ASISD") || p("CRYPTO") || p("DOTPRODUCT") || p("BFLOAT16") || p("LUT") {
        Category::Simd
    } else if p("FLOAT") || p("FPRCVT") {
        Category::Fp
    } else if p("EXCEPTION") || p("IC_SYSTEM") || p("AARCH64_MISC") || p("GCS") {
        Category::System
    } else if p("ADDSUB") || p("BITFIELD") || p("COND") || p("CSSC") || p("DP_") || p("EXTRACT") || p("LOG_")
        || p("MOVEWIDE") || p("PCRELADDR")
    {
        Category::IntAlu
    } else {
        Category::Other
    }
}

/// Instruction class name of a definition (for diagnostics).
pub fn class_name(def: &Insn) -> &'static str {
    def.class.into()
}
