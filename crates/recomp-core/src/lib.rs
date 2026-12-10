//! Shared types for every recomp-forge tool.
//!
//! * [`Addr`]: a guest virtual address, written in JSON as a `"0x..."` string.
//! * [`Image`]: a loaded binary (sections with bytes, symbols, entry point).
//! * [`Program`]: analysis results (functions, basic blocks, edges, jump tables).
//!
//! The JSON form of [`Program`] is the exchange format between tools: the CFG builder
//! writes it, the Ghidra and REA exporters write it, the lifter and coverage scanner read it.
//! Bump [`SCHEMA_VERSION`] on any breaking change.

pub mod addr;
pub mod image;
pub mod program;

pub use addr::Addr;
pub use image::{pe_exports, pe_import_slots, Arch, Image, PeExport, Perms, Section, Symbol, SymbolKind};
pub use program::{Block, Edge, EdgeKind, Function, JumpTable, Program, SCHEMA_VERSION};
