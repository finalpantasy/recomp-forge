//! recomp-db: an indexed cross-reference database for one binary.
//!
//! `build::build(image, program, file_bytes)` returns the `.rdb` bytes; `fmt::Db` maps and queries
//! them. See `fmt.rs` for the file layout.

pub mod build;
pub mod fmt;
pub mod query;
mod scan;

pub use fmt::Db;

use anyhow::Result;
use recomp_core::{Image, Program};

/// Analyze (when no program is given) and build in one call.
pub fn build_from_bytes(bytes: &[u8], program: Option<Program>) -> Result<Vec<u8>> {
    let img = Image::parse(bytes)?;
    let prog = match program {
        Some(p) => p,
        None => recomp_cfg::analyze(&img, &recomp_cfg::Manifest::default(), &recomp_cfg::Options::default()).0,
    };
    build::build(&img, &prog, Some(bytes))
}
