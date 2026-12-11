//! recomp-shadow: align the import-call sequence of the original Linux binary (logged by the
//! `audit/` LD_AUDIT library under WSL2) with the one the recompiled loader logs, per thread, and
//! report the first divergences.
pub mod align;
pub mod model;
pub mod parse;
pub mod report;
