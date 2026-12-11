//! Function-boundary discovery and per-function control-flow graphs.
//!
//! Input: a [`recomp_core::Image`] (PE32 x86, PE32+ x86-64, AArch64 ELF) and an optional
//! [`Manifest`] of manual overrides. Output: a [`recomp_core::Program`].
//!
//! * Seeds: entry point, function symbols, x86-64 `.pdata` RUNTIME_FUNCTION ranges (chained
//!   entries fold into their owner), `.eh_frame` FDE ranges, direct call targets (found
//!   recursively), manifest `function` lines, and optionally prologues in code gaps.
//! * Per function: recursive descent; every branch target starts a block.
//! * Jump tables are recovered from the code (bound from the preceding compare). An indirect
//!   jump that is not a provable table is an `IndirectJump`, or a `TailCall` when its target
//!   is loaded from a single pointer slot; it is never a guessed table.
//! * No-return functions are propagated to a fixpoint (seeded by manifest `noreturn`).
//! * Functions are analyzed in parallel (rayon) in rounds until no new entry or no-return
//!   function appears.
//!
//! Two-level (byte index) tables record the pointer table in `JumpTable::table` and list the
//! targets per case index.

mod a64;
mod analyze;
pub mod manifest;
pub mod score;
pub mod seeds;
mod x86;

pub use analyze::{analyze, analyze_full, AddrRefs, Options, Stats};
pub mod elf;
pub mod dispatch;
pub use manifest::Manifest;
