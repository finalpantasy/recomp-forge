//! Bring outside analysis into recomp-forge's Program JSON, compare analyses, and write names back to Ghidra.
//!
//! * [`rea`]: convert REA output (procedure list, per-function basic blocks) into a [`recomp_core::Program`].
//! * [`diff`]: compare two programs (`diff`) or combine them (`merge`).
//! * [`names`]: merge names from sigs, rtti, tables and a match map into one `names.json`.
//! * Two Ghidra Java scripts run inside Ghidra's headless analyzer: [`GHIDRA_SCRIPT`] exports a
//!   program, [`GHIDRA_APPLY_SCRIPT`] applies a `names.json` back to a project.

pub mod diff;
pub mod names;
pub mod rea;

/// Source of `ghidra/ExportRecompForge.java`, embedded so the binary can print or install it.
pub const GHIDRA_SCRIPT: &str = include_str!("../ghidra/ExportRecompForge.java");
/// Source of `ghidra/ApplyRecompForge.java`.
pub const GHIDRA_APPLY_SCRIPT: &str = include_str!("../ghidra/ApplyRecompForge.java");
