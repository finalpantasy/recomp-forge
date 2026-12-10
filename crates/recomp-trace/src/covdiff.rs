//! Coverage diff: which functions and blocks does trace B reach that trace A never did.
//!
//! Works on any trace: `Call(a)` events mark function entries, `Block(a)` events mark blocks. A
//! program (`--program`) or a database (`--db`) groups addresses by function; the database also
//! gives the caller count of each function.

use crate::format::{Event, TraceReader, MARKER_TIME};
use anyhow::Result;
use recomp_core::Program;
use recomp_db::{fmt::t, Db};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Seek};

/// First sighting of an address: microseconds since the start of the recording, and the thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub t_us: u64,
    pub tid: u32,
}

#[derive(Debug, Default)]
pub struct Cov {
    pub calls: BTreeMap<u64, Seen>,
    pub blocks: BTreeMap<u64, Seen>,
    pub image_base: u64,
}

impl Cov {
    pub fn load<R: Read + Seek>(mut r: TraceReader<R>) -> Result<Cov> {
        let mut c = Cov { image_base: r.header.image_base, ..Default::default() };
        let (mut t_us, mut tid) = (0u64, 0u32);
        while let Some(e) = r.next_event()? {
            match e {
                Event::Marker { kind: MARKER_TIME, value } => t_us = value,
                Event::Thread(t) => tid = t,
                Event::Call(a) => {
                    c.calls.entry(a).or_insert(Seen { t_us, tid });
                }
                Event::Block(a) => {
                    c.blocks.entry(a).or_insert(Seen { t_us, tid });
                }
                _ => {}
            }
        }
        Ok(c)
    }
    fn has(&self, a: u64) -> bool {
        self.calls.contains_key(&a) || self.blocks.contains_key(&a)
    }
    fn seen(&self, a: u64) -> Seen {
        self.calls.get(&a).or_else(|| self.blocks.get(&a)).copied().unwrap_or_default()
    }
    fn addrs(&self) -> BTreeSet<u64> {
        self.calls.keys().chain(self.blocks.keys()).copied().collect()
    }
}

/// Maps an address to its function.
pub trait Resolver {
    fn func_of(&self, addr: u64) -> Option<(u64, Option<String>)>;
    fn callers(&self, _entry: u64) -> Option<usize> {
        None
    }
}

pub struct NoResolver;
impl Resolver for NoResolver {
    fn func_of(&self, _: u64) -> Option<(u64, Option<String>)> {
        None
    }
}

pub struct ProgramResolver<'a> {
    prog: &'a Program,
    /// (entry, index) sorted by entry
    sorted: Vec<(u64, usize)>,
}
impl<'a> ProgramResolver<'a> {
    pub fn new(prog: &'a Program) -> Self {
        let mut sorted: Vec<(u64, usize)> = prog.functions.iter().enumerate().map(|(i, f)| (f.entry.0, i)).collect();
        sorted.sort();
        ProgramResolver { prog, sorted }
    }
}
impl Resolver for ProgramResolver<'_> {
    fn func_of(&self, a: u64) -> Option<(u64, Option<String>)> {
        let hi = self.sorted.partition_point(|&(e, _)| e <= a);
        for &(_, i) in self.sorted[hi.saturating_sub(4)..hi].iter().rev() {
            let f = &self.prog.functions[i];
            if f.contains(recomp_core::Addr(a)) {
                return Some((f.entry.0, f.name.clone()));
            }
        }
        None
    }
}

pub struct DbResolver {
    pub db: Db,
}
impl Resolver for DbResolver {
    fn func_of(&self, a: u64) -> Option<(u64, Option<String>)> {
        let row = self.db.func_containing(a)?;
        Some((self.db.tab(t::FUNCS).w(row, 0), self.db.func_name(row)))
    }
    fn callers(&self, entry: u64) -> Option<usize> {
        let v = self.db.callers(entry);
        let set: HashSet<String> = v.iter().filter_map(|r| r["caller"].as_str().map(str::to_string)).collect();
        Some(set.len())
    }
}

#[derive(Debug, Serialize)]
pub struct FnRow {
    pub entry: String,
    pub name: Option<String>,
    /// true: the function has no hit at all in A. false: new blocks inside a function A also ran.
    pub new_function: bool,
    /// distinct calling functions, when a database was given
    pub callers: Option<usize>,
    pub first_us: u64,
    pub first_tid: u32,
    /// addresses (function entry or block starts) seen only in B
    pub addrs: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CovDiff {
    pub a_functions: usize,
    pub b_functions: usize,
    pub a_addrs: usize,
    pub b_addrs: usize,
    pub only_b_addrs: usize,
    pub only_b_functions: usize,
    pub rows: Vec<FnRow>,
    /// B-only addresses no function contains (or no resolver)
    pub ungrouped: Vec<String>,
}

fn hex(a: u64) -> String {
    format!("{a:#x}")
}

pub fn only_b(a: &Cov, b: &Cov, res: &dyn Resolver) -> CovDiff {
    let a_all = a.addrs();
    let b_all = b.addrs();
    let fn_set = |all: &BTreeSet<u64>| -> BTreeSet<u64> { all.iter().filter_map(|&x| res.func_of(x).map(|f| f.0)).collect() };
    let a_fns = fn_set(&a_all);
    let b_fns = fn_set(&b_all);
    let mut groups: BTreeMap<u64, (Option<String>, Vec<u64>)> = BTreeMap::new();
    let mut ungrouped = Vec::new();
    let mut only = 0;
    for &x in b_all.iter().filter(|&&x| !a.has(x)) {
        only += 1;
        match res.func_of(x) {
            Some((e, n)) => groups.entry(e).or_insert((n, Vec::new())).1.push(x),
            None => ungrouped.push(hex(x)),
        }
    }
    let mut rows: Vec<FnRow> = groups
        .into_iter()
        .map(|(e, (name, addrs))| {
            let first = addrs.iter().map(|&x| b.seen(x)).min_by_key(|s| s.t_us).unwrap_or_default();
            FnRow {
                entry: hex(e),
                name,
                new_function: !a_fns.contains(&e),
                callers: res.callers(e),
                first_us: first.t_us,
                first_tid: first.tid,
                addrs: addrs.iter().map(|&x| hex(x)).collect(),
            }
        })
        .collect();
    rows.sort_by_key(|r| (!r.new_function, r.first_us));
    CovDiff {
        a_functions: a_fns.len(),
        b_functions: b_fns.len(),
        a_addrs: a_all.len(),
        b_addrs: b_all.len(),
        only_b_addrs: only,
        only_b_functions: rows.iter().filter(|r| r.new_function).count(),
        rows,
        ungrouped,
    }
}
