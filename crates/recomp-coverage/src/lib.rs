//! Instruction-coverage scanner for AArch64 and x86 / x86-64 binaries.
//!
//! * [`a64`]: AArch64 decoder wrapper (disarm64) with encoding ids and categories.
//! * [`x86`]: x86 / x86-64 decoder wrapper (iced-x86) with categories.
//! * [`scan`]: parallel whole-binary scan, report types and the gap report.

pub mod a64;
pub mod scan;
pub mod x86;

use serde::Serialize;

/// Coarse instruction category shared by every architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Branch,
    LoadStore,
    IntAlu,
    /// Scalar floating point (AArch64 FP; x86 uses `X87`/`Sse`).
    Fp,
    /// AArch64 Advanced SIMD and crypto; x86 MMX.
    Simd,
    System,
    /// AArch64 SVE / SME.
    Sve,
    X87,
    Sse,
    Avx,
    Avx512,
    Other,
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::Branch => "branch",
            Category::LoadStore => "load_store",
            Category::IntAlu => "int_alu",
            Category::Fp => "fp",
            Category::Simd => "simd",
            Category::System => "system",
            Category::Sve => "sve",
            Category::X87 => "x87",
            Category::Sse => "sse",
            Category::Avx => "avx",
            Category::Avx512 => "avx512",
            Category::Other => "other",
        }
    }
}
