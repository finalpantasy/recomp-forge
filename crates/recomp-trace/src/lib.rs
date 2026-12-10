//! recomp-trace: record, import and diff execution traces. See README.md.
pub mod bpcov;
pub mod covdiff;
pub mod diff;
pub mod format;
pub mod gen;
pub mod import;
pub mod recorder;

pub use format::{Event, Header, TraceReader, TraceWriter};
