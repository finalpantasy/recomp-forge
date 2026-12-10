//! Compare and merge two [`Program`]s.

use recomp_core::{Addr, Block, Edge, EdgeKind, Function, JumpTable, Program};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingCase {
    /// Index of the case in the other side's table.
    pub index: usize,
    pub target: Addr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableDiff {
    pub function: Addr,
    pub jump: Addr,
    /// Cases `b` has and `a` lacks (indices are positions in b's table).
    pub missing_in_a: Vec<MissingCase>,
    /// Cases `a` has and `b` lacks (indices are positions in a's table).
    pub missing_in_b: Vec<MissingCase>,
    /// The jump has a table in only one side: "a" or "b".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_in: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockDiff {
    pub function: Addr,
    pub name: Option<String>,
    /// Blocks (start, end) only in a / only in b.
    pub only_in_a: Vec<(Addr, Addr)>,
    pub only_in_b: Vec<(Addr, Addr)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub functions_a: usize,
    pub functions_b: usize,
    pub common: usize,
    pub only_in_a: usize,
    pub only_in_b: usize,
    pub block_diffs: usize,
    pub table_diffs: usize,
    pub missing_cases: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub only_in_a: Vec<Addr>,
    pub only_in_b: Vec<Addr>,
    pub block_diffs: Vec<BlockDiff>,
    pub table_diffs: Vec<TableDiff>,
    pub summary: Summary,
}

fn block_set(f: &Function) -> BTreeSet<(Addr, Addr)> {
    f.blocks.iter().map(|b| (b.start, b.end)).collect()
}

fn missing(from: &[Addr], other: &[Addr]) -> Vec<MissingCase> {
    let have: BTreeSet<Addr> = other.iter().copied().collect();
    let mut seen = BTreeSet::new();
    from.iter()
        .enumerate()
        .filter(|(_, t)| !have.contains(t) && seen.insert(**t))
        .map(|(index, &target)| MissingCase { index, target })
        .collect()
}

pub fn diff(a: &Program, b: &Program) -> Diff {
    let fa: BTreeMap<Addr, &Function> = a.functions.iter().map(|f| (f.entry, f)).collect();
    let fb: BTreeMap<Addr, &Function> = b.functions.iter().map(|f| (f.entry, f)).collect();
    let only_in_a: Vec<Addr> = fa.keys().filter(|k| !fb.contains_key(k)).copied().collect();
    let only_in_b: Vec<Addr> = fb.keys().filter(|k| !fa.contains_key(k)).copied().collect();
    let mut block_diffs = Vec::new();
    let mut table_diffs = Vec::new();
    let mut common = 0;
    for (entry, f) in &fa {
        let Some(g) = fb.get(entry) else { continue };
        common += 1;
        let (sa, sb) = (block_set(f), block_set(g));
        if sa != sb {
            block_diffs.push(BlockDiff {
                function: *entry,
                name: f.name.clone().or_else(|| g.name.clone()),
                only_in_a: sa.difference(&sb).copied().collect(),
                only_in_b: sb.difference(&sa).copied().collect(),
            });
        }
        let ta: BTreeMap<Addr, &JumpTable> = f.jump_tables.iter().map(|t| (t.jump, t)).collect();
        let tb: BTreeMap<Addr, &JumpTable> = g.jump_tables.iter().map(|t| (t.jump, t)).collect();
        let jumps: BTreeSet<Addr> = ta.keys().chain(tb.keys()).copied().collect();
        for j in jumps {
            match (ta.get(&j), tb.get(&j)) {
                (Some(x), Some(y)) => {
                    let (mb, ma) = (missing(&y.targets, &x.targets), missing(&x.targets, &y.targets));
                    if !mb.is_empty() || !ma.is_empty() {
                        table_diffs.push(TableDiff { function: *entry, jump: j, missing_in_a: mb, missing_in_b: ma, only_in: None });
                    }
                }
                (Some(x), None) => table_diffs.push(TableDiff {
                    function: *entry,
                    jump: j,
                    missing_in_a: vec![],
                    missing_in_b: missing(&x.targets, &[]),
                    only_in: Some("a"),
                }),
                (None, Some(y)) => table_diffs.push(TableDiff {
                    function: *entry,
                    jump: j,
                    missing_in_a: missing(&y.targets, &[]),
                    missing_in_b: vec![],
                    only_in: Some("b"),
                }),
                (None, None) => {}
            }
        }
    }
    let missing_cases = table_diffs.iter().map(|t| t.missing_in_a.len() + t.missing_in_b.len()).sum();
    let summary = Summary {
        functions_a: fa.len(),
        functions_b: fb.len(),
        common,
        only_in_a: only_in_a.len(),
        only_in_b: only_in_b.len(),
        block_diffs: block_diffs.len(),
        table_diffs: table_diffs.len(),
        missing_cases,
    };
    Diff { only_in_a, only_in_b, block_diffs, table_diffs, summary }
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.only_in_a.is_empty() && self.only_in_b.is_empty() && self.block_diffs.is_empty() && self.table_diffs.is_empty()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("diff serializes")
    }

    pub fn human(&self) -> String {
        let mut s = String::new();
        let sm = &self.summary;
        let _ = writeln!(s, "functions: a={} b={} common={}", sm.functions_a, sm.functions_b, sm.common);
        for (label, list) in [("a", &self.only_in_a), ("b", &self.only_in_b)] {
            for e in list.iter() {
                let _ = writeln!(s, "only in {label}: function {e}");
            }
        }
        for d in &self.block_diffs {
            let name = d.name.as_deref().unwrap_or("-");
            let _ = writeln!(s, "blocks differ: function {} ({name}): {} only in a, {} only in b", d.function, d.only_in_a.len(), d.only_in_b.len());
            for (x, y) in &d.only_in_a {
                let _ = writeln!(s, "  a only: {x}..{y}");
            }
            for (x, y) in &d.only_in_b {
                let _ = writeln!(s, "  b only: {x}..{y}");
            }
        }
        for t in &self.table_diffs {
            let _ = writeln!(s, "jump table differs: function {} jump {}{}", t.function, t.jump, t.only_in.map(|o| format!(" (table only in {o})")).unwrap_or_default());
            for m in &t.missing_in_a {
                let _ = writeln!(s, "  MISSING in a: case {} -> {}", m.index, m.target);
            }
            for m in &t.missing_in_b {
                let _ = writeln!(s, "  MISSING in b: case {} -> {}", m.index, m.target);
            }
        }
        let _ = writeln!(
            s,
            "summary: {} only in a, {} only in b, {} functions with block diffs, {} jump tables differ ({} missing cases)",
            sm.only_in_a, sm.only_in_b, sm.block_diffs, sm.table_diffs, sm.missing_cases
        );
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefer {
    A,
    B,
}

/// Union of functions. A function in both sides comes from the preferred side, except that jump
/// table targets are unioned (preferred side's order first, then the other side's extra cases).
/// Extra cases also get a `JumpTable` edge on the block holding the jump. The extra target may
/// not be a block in the preferred side's function: run `recomp-cfg` on the result to grow it.
pub fn merge(a: &Program, b: &Program, prefer: Prefer) -> Program {
    let (pri, sec) = if prefer == Prefer::A { (a, b) } else { (b, a) };
    let mut out = Program::new(pri.arch, pri.image_base, format!("recomp-export merge ({} + {})", a.producer, b.producer));
    let mut map: BTreeMap<Addr, Function> = sec.functions.iter().map(|f| (f.entry, f.clone())).collect();
    for f in &pri.functions {
        let mut f = f.clone();
        if let Some(o) = sec.function(f.entry) {
            for ot in &o.jump_tables {
                match f.jump_tables.iter_mut().find(|t| t.jump == ot.jump) {
                    Some(t) => {
                        let extra: Vec<Addr> = missing(&ot.targets, &t.targets).into_iter().map(|m| m.target).collect();
                        t.targets.extend(extra.iter().copied());
                        add_edges(&mut f.blocks, ot.jump, &extra);
                    }
                    None => {
                        f.jump_tables.push(ot.clone());
                        add_edges(&mut f.blocks, ot.jump, &ot.targets);
                    }
                }
            }
            f.jump_tables.sort_by_key(|t| t.jump);
            if f.name.is_none() {
                f.name = o.name.clone();
            }
        }
        map.insert(f.entry, f);
    }
    out.functions = map.into_values().collect();
    out.sort();
    out
}

fn add_edges(blocks: &mut [Block], jump: Addr, targets: &[Addr]) {
    let Some(b) = blocks.iter_mut().find(|b| jump >= b.start && jump < b.end) else { return };
    for &t in targets {
        let e = Edge { kind: EdgeKind::JumpTable, target: Some(t) };
        if !b.edges.contains(&e) {
            b.edges.push(e);
        }
    }
    b.edges.retain(|e| e.kind != EdgeKind::IndirectJump);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: u64) -> Addr {
        Addr(v)
    }
    fn blk(s: u64, e: u64, edges: Vec<Edge>) -> Block {
        Block { start: a(s), end: a(e), edges }
    }
    fn func(entry: u64, blocks: Vec<Block>, tables: Vec<JumpTable>) -> Function {
        Function { entry: a(entry), name: None, blocks, jump_tables: tables, no_return: false }
    }
    fn prog(fns: Vec<Function>) -> Program {
        let mut p = Program::new(recomp_core::Arch::X86_64, a(0x1000), "test");
        p.functions = fns;
        p
    }
    fn switch_fn(targets: &[u64]) -> Function {
        let edges = targets.iter().map(|t| Edge { kind: EdgeKind::JumpTable, target: Some(a(*t)) }).collect();
        func(
            0x2000,
            vec![blk(0x2000, 0x2010, edges)],
            vec![JumpTable { jump: a(0x200c), table: None, targets: targets.iter().map(|t| a(*t)).collect() }],
        )
    }

    fn sample() -> (Program, Program) {
        let ra = Edge { kind: EdgeKind::Return, target: None };
        let pa = prog(vec![
            func(0x1100, vec![blk(0x1100, 0x1104, vec![ra.clone()])], vec![]),
            func(0x1200, vec![blk(0x1200, 0x1208, vec![]), blk(0x1208, 0x1210, vec![ra.clone()])], vec![]),
            switch_fn(&[0x2100, 0x2110, 0x2120]),
        ]);
        let pb = prog(vec![
            func(0x1200, vec![blk(0x1200, 0x1210, vec![ra.clone()])], vec![]),
            func(0x1300, vec![blk(0x1300, 0x1304, vec![ra])], vec![]),
            switch_fn(&[0x2110, 0x2120]),
        ]);
        (pa, pb)
    }

    #[test]
    fn diff_finds_all_three_kinds() {
        let (pa, pb) = sample();
        let d = diff(&pa, &pb);
        assert_eq!(d.only_in_a, vec![a(0x1100)]);
        assert_eq!(d.only_in_b, vec![a(0x1300)]);
        assert_eq!(d.block_diffs.len(), 1);
        assert_eq!(d.block_diffs[0].function, a(0x1200));
        assert_eq!(d.block_diffs[0].only_in_a.len(), 2);
        assert_eq!(d.block_diffs[0].only_in_b, vec![(a(0x1200), a(0x1210))]);
        assert_eq!(d.table_diffs.len(), 1);
        // a has case 0 -> 0x2100, b lacks it.
        assert_eq!(d.table_diffs[0].missing_in_b, vec![MissingCase { index: 0, target: a(0x2100) }]);
        assert!(d.table_diffs[0].missing_in_a.is_empty());
        assert_eq!(d.summary.missing_cases, 1);
        assert!(d.human().contains("MISSING in b: case 0 -> 0x2100"));
        assert!(d.to_json().contains("\"missing_in_b\""));
        assert!(diff(&pa, &pa).is_empty());
    }

    #[test]
    fn merge_unions_functions_and_cases() {
        let (pa, pb) = sample();
        let m = merge(&pb, &pa, Prefer::A); // prefer b-side data (first arg), table gains case 0x2100
        assert_eq!(m.functions.len(), 4);
        let sw = m.function(a(0x2000)).unwrap();
        assert_eq!(sw.jump_tables[0].targets, vec![a(0x2110), a(0x2120), a(0x2100)]);
        assert!(sw.blocks[0].edges.iter().any(|e| e.target == Some(a(0x2100))));
        // the preferred side wins for the block layout of a common function
        assert_eq!(m.function(a(0x1200)).unwrap().blocks.len(), 1);
        let m2 = merge(&pa, &pb, Prefer::B);
        assert_eq!(m2.function(a(0x1200)).unwrap().blocks.len(), 1);
        assert_eq!(m2.function(a(0x2000)).unwrap().jump_tables[0].targets.len(), 3);
        assert!(diff(&m, &m2).table_diffs.is_empty());
    }
}
