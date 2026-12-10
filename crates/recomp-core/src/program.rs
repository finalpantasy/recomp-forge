//! Analysis results: functions, basic blocks, edges, jump tables.
//! This is the JSON exchange format between recomp-forge tools.

use crate::{Addr, Arch};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Falls into the next block (no branch, or block split at a label).
    Fallthrough,
    /// Unconditional direct jump.
    Jump,
    /// Conditional branch, taken side.
    CondTaken,
    /// Conditional branch, not-taken side.
    CondFallthrough,
    /// Direct call; `target` is the callee. Control returns to the next block (see `Fallthrough`).
    Call,
    /// Indirect call (`target` is None unless resolved).
    IndirectCall,
    /// Return from function.
    Return,
    /// Indirect jump not resolved to a table.
    IndirectJump,
    /// One case of a recovered jump table.
    JumpTable,
    /// Jump to another function's entry (tail call).
    TailCall,
    /// Call to a function that never returns (exit, abort, throw).
    NoReturnCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub kind: EdgeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub start: Addr,
    /// One past the last byte of the last instruction.
    pub end: Addr,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    /// Address of the indirect jump instruction.
    pub jump: Addr,
    /// Address of the table in memory, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<Addr>,
    /// Case targets in table order (duplicates kept).
    pub targets: Vec<Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub entry: Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Blocks sorted by start address; the entry block is the one at `entry`.
    pub blocks: Vec<Block>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_tables: Vec<JumpTable>,
    #[serde(default)]
    pub no_return: bool,
}

impl Function {
    pub fn block_at(&self, a: Addr) -> Option<&Block> {
        self.blocks.iter().find(|b| b.start == a)
    }
    pub fn contains(&self, a: Addr) -> bool {
        self.blocks.iter().any(|b| a >= b.start && a < b.end)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub schema: u32,
    pub arch: Arch,
    pub image_base: Addr,
    /// Tool that produced this file, e.g. "recomp-cfg 0.1.0" or "ghidra-export".
    #[serde(default)]
    pub producer: String,
    pub functions: Vec<Function>,
}

impl Program {
    pub fn new(arch: Arch, image_base: Addr, producer: impl Into<String>) -> Self {
        Program { schema: SCHEMA_VERSION, arch, image_base, producer: producer.into(), functions: Vec::new() }
    }

    pub fn function(&self, entry: Addr) -> Option<&Function> {
        self.functions.iter().find(|f| f.entry == entry)
    }

    pub fn sort(&mut self) {
        self.functions.sort_by_key(|f| f.entry);
        for f in &mut self.functions {
            f.blocks.sort_by_key(|b| b.start);
        }
    }

    pub fn from_json(s: &str) -> Result<Program> {
        let p: Program = serde_json::from_str(s)?;
        if p.schema != SCHEMA_VERSION {
            bail!("program schema {} not supported (expected {})", p.schema, SCHEMA_VERSION);
        }
        Ok(p)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Program> {
        let path = path.as_ref();
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::from_json(&s).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("program serializes")
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        std::fs::write(path.as_ref(), self.to_json()).with_context(|| format!("writing {}", path.as_ref().display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_roundtrip() {
        let mut p = Program::new(Arch::Aarch64, Addr(0x7100000000), "test");
        p.functions.push(Function {
            entry: Addr(0x7100000100),
            name: Some("f".into()),
            blocks: vec![Block {
                start: Addr(0x7100000100),
                end: Addr(0x7100000108),
                edges: vec![Edge { kind: EdgeKind::Return, target: None }],
            }],
            jump_tables: vec![],
            no_return: false,
        });
        let j = p.to_json();
        assert!(j.contains("\"0x7100000100\""));
        assert_eq!(Program::from_json(&j).unwrap(), p);
    }
}
