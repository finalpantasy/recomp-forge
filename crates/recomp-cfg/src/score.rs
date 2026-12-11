//! Ground-truth scoring: compare a [`Program`] with the function ranges the binary's own
//! symbol table and DWARF record (`recomp-cfg score`). Analyze with `--no-symbols` first, or
//! the symbols seed the very answer being scored.

use anyhow::Result;
use object::{Object, ObjectSection, ObjectSymbol, SectionKind};
use recomp_core::Program;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

/// One true function: start, end when the binary states it (ELF size or DWARF high_pc), name.
#[derive(Debug, Clone)]
pub struct TruthFn {
    pub start: u64,
    pub end: Option<u64>,
    pub name: String,
}

/// True functions in executable sections: function symbols (COFF or ELF) and DWARF
/// subprograms with low_pc/high_pc. DWARF ranges win over symbol sizes.
pub fn truth(bytes: &[u8]) -> Result<Vec<TruthFn>> {
    let obj = object::File::parse(bytes)?;
    let exec: Vec<(u64, u64)> =
        obj.sections().filter(|s| s.kind() == SectionKind::Text).map(|s| (s.address(), s.address() + s.size())).collect();
    let in_exec = |a: u64| exec.iter().any(|&(s, e)| a >= s && a < e);
    let mut m: BTreeMap<u64, TruthFn> = BTreeMap::new();
    for sym in obj.symbols() {
        if sym.kind() != object::SymbolKind::Text || !in_exec(sym.address()) {
            continue;
        }
        let end = (sym.size() > 0).then(|| sym.address() + sym.size());
        let name = sym.name().unwrap_or("").to_string();
        let e = m.entry(sym.address()).or_insert(TruthFn { start: sym.address(), end, name });
        if e.end.is_none() {
            e.end = end;
        }
    }
    for (lo, hi, name) in dwarf_ranges(&obj).unwrap_or_default() {
        if !in_exec(lo) {
            continue;
        }
        let e = m.entry(lo).or_insert(TruthFn { start: lo, end: None, name: name.clone() });
        e.end = Some(hi);
        if e.name.is_empty() {
            e.name = name;
        }
    }
    Ok(m.into_values().collect())
}

fn dwarf_ranges(obj: &object::File) -> Result<Vec<(u64, u64, String)>> {
    let load = |id: gimli::SectionId| -> Result<Vec<u8>, gimli::Error> {
        Ok(obj
            .section_by_name(id.name())
            .and_then(|s| s.uncompressed_data().ok())
            .map(|d| d.into_owned())
            .unwrap_or_default())
    };
    let secs = gimli::DwarfSections::load(load)?;
    let dwarf = secs.borrow(|s| gimli::EndianSlice::new(s, gimli::LittleEndian));
    let mut out = Vec::new();
    let mut units = dwarf.units();
    while let Some(h) = units.next()? {
        let unit = dwarf.unit(h)?;
        let mut es = unit.entries();
        while let Some(e) = es.next_dfs()? {
            if e.tag() != gimli::DW_TAG_subprogram {
                continue;
            }
            let Some(lo) = e.attr_value(gimli::DW_AT_low_pc) else { continue };
            let Some(lo) = dwarf.attr_address(&unit, lo)? else { continue };
            let hi = match e.attr_value(gimli::DW_AT_high_pc) {
                Some(v) => match v.udata_value() {
                    Some(n) => lo + n,
                    None => match dwarf.attr_address(&unit, v)? {
                        Some(h) => h,
                        None => continue,
                    },
                },
                None => continue,
            };
            let name = match e.attr_value(gimli::DW_AT_name) {
                Some(v) => dwarf.attr_string(&unit, v).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                None => String::new(),
            };
            if hi > lo && lo != 0 {
                out.push((lo, hi, name));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct Score {
    pub truth: usize,
    pub found: usize,
    pub start_hits: usize,
    pub precision: f64,
    pub recall: f64,
    /// True functions with a stated end, and how many of those we match exactly.
    pub ranged: usize,
    pub exact: usize,
    pub blocks_per_fn: f64,
    pub max_blocks: usize,
    pub missed: Vec<(u64, String)>,
    pub extra: Vec<u64>,
    /// (start, true end, our end, name) for ranged functions we found with another extent.
    pub range_diff: Vec<(u64, u64, u64, String)>,
}

/// Extent of a function: lowest block start to highest block end.
pub fn extent(f: &recomp_core::Function) -> (u64, u64) {
    let s = f.blocks.iter().map(|b| b.start.0).min().unwrap_or(f.entry.0);
    let e = f.blocks.iter().map(|b| b.end.0).max().unwrap_or(f.entry.0);
    (s, e)
}

pub fn score(p: &Program, truth: &[TruthFn]) -> Score {
    let starts: HashSet<u64> = truth.iter().map(|t| t.start).collect();
    let ours: HashMap<u64, &recomp_core::Function> = p.functions.iter().map(|f| (f.entry.0, f)).collect();
    let mut s = Score { truth: starts.len(), found: ours.len(), ..Default::default() };
    s.start_hits = ours.keys().filter(|a| starts.contains(a)).count();
    s.precision = if s.found == 0 { 0.0 } else { s.start_hits as f64 / s.found as f64 };
    s.recall = if s.truth == 0 { 0.0 } else { s.start_hits as f64 / s.truth as f64 };
    for t in truth {
        let f = ours.get(&t.start);
        if f.is_none() {
            s.missed.push((t.start, t.name.clone()));
        }
        if let Some(end) = t.end {
            s.ranged += 1;
            if let Some(f) = f {
                let (a, b) = extent(f);
                if a == t.start && b == end {
                    s.exact += 1;
                } else {
                    s.range_diff.push((t.start, end, b, t.name.clone()));
                }
            }
        }
    }
    let mut extra: Vec<u64> = ours.keys().copied().filter(|a| !starts.contains(a)).collect();
    extra.sort_unstable();
    s.extra = extra;
    let nb: Vec<usize> = p.functions.iter().map(|f| f.blocks.len()).collect();
    s.blocks_per_fn = if nb.is_empty() { 0.0 } else { nb.iter().sum::<usize>() as f64 / nb.len() as f64 };
    s.max_blocks = nb.iter().copied().max().unwrap_or(0);
    s
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "true functions       {}", self.truth)?;
        writeln!(f, "found functions      {}", self.found)?;
        writeln!(f, "start precision      {:.4} ({}/{})", self.precision, self.start_hits, self.found)?;
        writeln!(f, "start recall         {:.4} ({}/{})", self.recall, self.start_hits, self.truth)?;
        writeln!(f, "exact ranges         {}/{} (true functions with a stated end)", self.exact, self.ranged)?;
        write!(f, "blocks per function  {:.2} (max {})", self.blocks_per_fn, self.max_blocks)
    }
}

/// Function boundaries against the `.eh_frame` FDE ranges (exact for compiler output).
#[derive(Debug, Default)]
pub struct FdeScore {
    pub fdes: usize,
    pub functions: usize,
    /// Function entries that are an FDE start.
    pub at_start: usize,
    /// Function entries strictly inside an FDE range (split functions or alternate entries).
    pub interior: usize,
    /// Function entries outside every FDE (PLT stubs, startup code without unwind info).
    pub outside: usize,
    /// Tail-call edges whose target lies inside the caller's own FDE range: a local branch
    /// lowered as a call into the middle of the same function.
    pub local_tails: usize,
    pub precision: f64,
    pub recall: f64,
    /// `at_start / (at_start + interior)`: precision over the code FDEs describe.
    pub fde_precision: f64,
    pub interior_list: Vec<u64>,
}

/// Score function starts in `p` against FDE ranges `[start, end)`.
pub fn fde_score(p: &Program, fdes: &[(u64, u64)]) -> FdeScore {
    let mut iv: Vec<(u64, u64)> = fdes.iter().copied().filter(|r| r.1 > r.0).collect();
    iv.sort_unstable();
    iv.dedup();
    let holder = |a: u64| {
        let i = iv.partition_point(|x| x.0 <= a);
        iv[..i].last().copied().filter(|x| a < x.1)
    };
    let mut s = FdeScore { fdes: iv.len(), functions: p.functions.len(), ..Default::default() };
    for f in &p.functions {
        let a = f.entry.0;
        let h = holder(a);
        match h {
            Some(r) if r.0 == a => s.at_start += 1,
            Some(_) => {
                s.interior += 1;
                s.interior_list.push(a);
            }
            None => s.outside += 1,
        }
        if let Some((rs, re)) = h {
            s.local_tails += f
                .blocks
                .iter()
                .flat_map(|b| &b.edges)
                .filter(|e| e.kind == recomp_core::EdgeKind::TailCall)
                .filter_map(|e| e.target)
                .filter(|t| t.0 > rs && t.0 < re)
                .count();
        }
    }
    s.precision = if s.functions == 0 { 0.0 } else { s.at_start as f64 / s.functions as f64 };
    s.recall = if s.fdes == 0 { 0.0 } else { s.at_start as f64 / s.fdes as f64 };
    let inside = s.at_start + s.interior;
    s.fde_precision = if inside == 0 { 0.0 } else { s.at_start as f64 / inside as f64 };
    s
}

impl fmt::Display for FdeScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "FDE ranges           {}", self.fdes)?;
        writeln!(f, "functions            {}", self.functions)?;
        writeln!(f, "  at an FDE start    {}", self.at_start)?;
        writeln!(f, "  inside an FDE      {}", self.interior)?;
        writeln!(f, "  outside all FDEs   {}", self.outside)?;
        writeln!(f, "precision            {:.4} (all starts), {:.4} (starts in FDE code)", self.precision, self.fde_precision)?;
        writeln!(f, "recall               {:.4} ({}/{})", self.recall, self.at_start, self.fdes)?;
        write!(f, "local tail calls     {} (tail-call edges into the caller's own FDE range)", self.local_tails)
    }
}
