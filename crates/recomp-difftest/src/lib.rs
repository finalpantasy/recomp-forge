//! recomp-difftest: lifted x86-64 (System V) functions against the original machine code.
//!
//! Pipeline: [`select`] picks leaf and near-leaf functions from a CFG program, [`build`] lifts
//! them and compiles one test DLL, [`harness`] runs random register and memory states through
//! Unicorn (original bytes) and through the DLL (lifted C) and compares the results, [`driver`]
//! runs the harness in supervised worker processes, [`report`] ranks the mismatches.
//!
//! The crate links Unicorn (GPL-2.0): a distributed binary falls under GPL-2.0 (see recomp-oracle NOTICE).

pub mod build;
pub mod driver;
pub mod harness;
pub mod report;
pub mod select;
pub mod types;
