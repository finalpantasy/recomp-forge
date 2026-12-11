//! Lean reader for the CFG (`program.json`): function bounds, call graph.
use anyhow::{Context, Result};
use recomp_core::{Addr, EdgeKind};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct RawProg {
    #[serde(default)]
    functions: Vec<RawFn>,
}
#[derive(Deserialize)]
struct RawFn {
    entry: Addr,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    blocks: Vec<RawBlock>,
}
#[derive(Deserialize)]
struct RawBlock {
    start: Addr,
    end: Addr,
    #[serde(default)]
    edges: Vec<RawEdge>,
}
#[derive(Deserialize)]
struct RawEdge {
    kind: EdgeKind,
    #[serde(default)]
    target: Option<Addr>,
}

#[derive(Debug, Clone)]
pub struct FnInfo {
    pub entry: u64,
    pub name: Option<String>,
    /// Blocks sorted by start: (start, end).
    pub blocks: Vec<(u64, u64)>,
    /// Direct call and tail-call targets (sorted, unique).
    pub callees: Vec<u64>,
}

impl FnInfo {
    pub fn lo(&self) -> u64 {
        self.blocks.first().map(|b| b.0).unwrap_or(self.entry)
    }
    pub fn hi(&self) -> u64 {
        self.blocks.iter().map(|b| b.1).max().unwrap_or(self.entry)
    }
    pub fn contains(&self, a: u64) -> bool {
        self.blocks.iter().any(|b| a >= b.0 && a < b.1)
    }
    pub fn label(&self) -> String {
        match &self.name {
            Some(n) => format!("{n} (f_{:x})", self.entry),
            None => format!("f_{:x}", self.entry),
        }
    }
}

#[derive(Debug, Default)]
pub struct ProgIndex {
    pub fns: Vec<FnInfo>,
    /// callee entry -> indices of calling functions (sorted, unique)
    pub callers: HashMap<u64, Vec<u32>>,
}

impl ProgIndex {
    pub fn from_json(bytes: &[u8]) -> Result<ProgIndex> {
        let raw: RawProg = serde_json::from_slice(bytes).context("program.json")?;
        let mut fns: Vec<FnInfo> = raw
            .functions
            .into_iter()
            .map(|f| {
                let mut blocks: Vec<(u64, u64)> = f.blocks.iter().map(|b| (b.start.0, b.end.0)).collect();
                blocks.sort();
                let mut callees: Vec<u64> = f
                    .blocks
                    .iter()
                    .flat_map(|b| b.edges.iter())
                    .filter(|e| matches!(e.kind, EdgeKind::Call | EdgeKind::TailCall))
                    .filter_map(|e| e.target.map(|t| t.0))
                    .collect();
                callees.sort_unstable();
                callees.dedup();
                FnInfo { entry: f.entry.0, name: f.name, blocks, callees }
            })
            .collect();
        fns.sort_by_key(|f| f.entry);
        let mut callers: HashMap<u64, Vec<u32>> = HashMap::new();
        for (i, f) in fns.iter().enumerate() {
            for &c in &f.callees {
                callers.entry(c).or_default().push(i as u32);
            }
        }
        Ok(ProgIndex { fns, callers })
    }

    /// Label unnamed functions "name [rule conf]" from a recomp-names file. Returns how many.
    pub fn apply_names(&mut self, n: &recomp_names::NamesFile) -> usize {
        let mut k = 0;
        for nm in &n.names {
            if let Ok(i) = self.fns.binary_search_by_key(&nm.addr.0, |f| f.entry) {
                if self.fns[i].name.is_none() {
                    self.fns[i].name = Some(format!("{} [{} {:.2}]", nm.name, nm.rule, nm.confidence));
                    k += 1;
                }
            }
        }
        k
    }

    pub fn load(path: &std::path::Path) -> Result<ProgIndex> {
        let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
        Self::from_json(&bytes)
    }

    pub fn by_entry(&self, entry: u64) -> Option<&FnInfo> {
        self.fns.binary_search_by_key(&entry, |f| f.entry).ok().map(|i| &self.fns[i])
    }

    pub fn by_name(&self, name: &str) -> Option<&FnInfo> {
        if let Some(g) = crate::map::guest_of(name) {
            return self.by_entry(g);
        }
        let pre = format!("{name} [");
        if let Some(f) = self.fns.iter().find(|f| f.name.as_deref().is_some_and(|n| n.starts_with(&pre))) {
            return Some(f);
        }
        self.fns.iter().find(|f| f.name.as_deref() == Some(name))
    }

    /// Function whose blocks contain `a` (entry address first, then block membership).
    pub fn containing(&self, a: u64) -> Option<&FnInfo> {
        let i = self.fns.partition_point(|f| f.entry <= a);
        self.fns[..i].iter().rev().take(64).find(|f| f.contains(a))
    }

    pub fn callers_of(&self, entry: u64) -> Vec<&FnInfo> {
        self.callers.get(&entry).map(|v| v.iter().map(|&i| &self.fns[i as usize]).collect()).unwrap_or_default()
    }

    pub fn label_of(&self, a: u64) -> String {
        match self.by_entry(a) {
            Some(f) => f.label(),
            None => format!("0x{a:x}"),
        }
    }
}
