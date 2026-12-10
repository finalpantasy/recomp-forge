//! recomp-lift: the static lifter core of recomp-forge.
//!
//! Guest machine code is lifted per function (blocks from a [`recomp_core::Program`]) into an
//! arch-neutral IR ([`ir`]), optimized by separate passes ([`passes`]) and emitted as C
//! ([`c_backend`], primary) or Rust ([`rust_backend`]). [`interp`] runs the IR so tests can
//! check that every pass preserves behavior. The first frontend is AArch64 ([`a64`]).

pub mod a64;
pub mod c_backend;
pub mod fp;
pub mod interp;
pub mod ir;
pub mod passes;
pub mod rust_backend;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fp;

use anyhow::{bail, Result};
use recomp_core::{Arch, Image, Program};

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub functions: usize,
    pub skipped: usize,
    pub insns: usize,
    pub unhandled: usize,
    pub passes: passes::PassStats,
}

impl Stats {
    fn add(&mut self, p: &passes::PassStats) {
        let s = &mut self.passes;
        s.blocks_before += p.blocks_before;
        s.blocks_after += p.blocks_after;
        s.merged += p.merged;
        s.consts_folded += p.consts_folded;
        s.addrs_folded += p.addrs_folded;
        s.flag_reads_forwarded += p.flag_reads_forwarded;
        s.flag_ops_removed += p.flag_ops_removed;
        s.dead_writes_removed += p.dead_writes_removed;
        s.ops_before += p.ops_before;
        s.ops_after += p.ops_after;
    }

    pub fn summary(&self) -> String {
        let p = &self.passes;
        format!(
            "functions {} (skipped {}), instructions {}, unhandled {}\n\
             blocks {} -> {} after merge ({} merged)\n\
             ops {} -> {}; constants folded {}, addresses folded {}\n\
             flag reads forwarded {}, flag ops removed {}, dead writes removed {}",
            self.functions,
            self.skipped,
            self.insns,
            self.unhandled,
            p.blocks_before,
            p.blocks_after,
            p.merged,
            p.ops_before,
            p.ops_after,
            p.consts_folded,
            p.addrs_folded,
            p.flag_reads_forwarded,
            p.flag_ops_removed,
            p.dead_writes_removed
        )
    }
}

/// Lift the selected functions (all when `select` is empty).
pub fn lift_program(
    img: &Image,
    prog: &Program,
    select: &[u64],
    optimize: bool,
    abi: &passes::AbiConfig,
) -> Result<(Vec<ir::Func>, Stats)> {
    if prog.arch != Arch::Aarch64 {
        bail!(
            "only the AArch64 frontend exists so far (program arch {:?})",
            prog.arch
        );
    }
    let mut stats = Stats::default();
    let mut out = Vec::new();
    for f in &prog.functions {
        if !select.is_empty() && !select.contains(&f.entry.0) {
            continue;
        }
        if f.blocks.is_empty() {
            stats.skipped += 1;
            continue;
        }
        let l = a64::lift_function(img, f);
        let mut func = l.func;
        stats.functions += 1;
        stats.insns += l.insns;
        stats.unhandled += l.unhandled;
        if optimize {
            let p = passes::optimize(&mut func, abi);
            stats.add(&p);
        } else {
            let p = passes::PassStats {
                blocks_before: func.blocks.len(),
                blocks_after: func.blocks.len(),
                ops_before: func.op_count(),
                ..Default::default()
            };
            passes::sweep_temps(&mut func);
            stats.add(&passes::PassStats {
                ops_after: func.op_count(),
                ..p
            });
        }
        out.push(func);
    }
    for s in select {
        if !prog.functions.iter().any(|f| f.entry.0 == *s) {
            bail!("function 0x{s:x} is not in the program");
        }
    }
    Ok((out, stats))
}
