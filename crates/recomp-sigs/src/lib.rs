//! Function signatures: generate from COFF/ELF objects and archives, match in a game binary.
//!
//! * [`gen`]: read `.obj`/`.o`/`.lib`/`.a`, mask relocation bytes, produce [`Sig`]s.
//! * [`db`]: the [`Db`] container, its compact binary form, JSON export, merge and collisions.
//! * [`matcher`]: find signatures in an [`recomp_core::Image`] and rank them.

pub mod db;
pub mod gen;
pub mod matcher;

pub use db::{Db, RefKind, Sig, SigRef};
pub use gen::{gen_file_bytes, GenOptions, GenStats};
pub use matcher::{apply_to_program, match_image, Match, MatchReport, MatchStats};
pub mod fid;
pub mod fid_hash;
pub mod fidb;
