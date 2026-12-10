//! Parallel whole-binary scan, report types and the gap report.

use crate::{a64, x86, Category};
use anyhow::{bail, Result};
use disarm64::Insn;
use iced_x86::{Code, Mnemonic};
use rayon::prelude::*;
use recomp_core::{Addr, Arch, Image, Program};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

pub const SAMPLES: usize = 8;
/// Undecodable addresses kept in the report (the count is always exact).
pub const UNDECODABLE_CAP: usize = 10_000;
const CHUNK: usize = 1 << 20;
const PRECISE_CHUNK: usize = 1 << 18;

/// Pointer-identity key for a static disarm64 definition (one per table entry).
#[derive(Clone, Copy)]
struct DefRef(&'static Insn);
impl PartialEq for DefRef {
    fn eq(&self, o: &Self) -> bool {
        std::ptr::eq(self.0, o.0)
    }
}
impl Eq for DefRef {}
impl Hash for DefRef {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (self.0 as *const Insn as usize).hash(h)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    A(DefRef),
    X(Mnemonic, Code),
}

#[derive(Default)]
struct Entry {
    count: u64,
    first: u64,
    samples: Vec<u64>,
    category: Option<Category>,
}

impl Entry {
    fn add(&mut self, addr: u64, cat: Category) {
        if self.count == 0 || addr < self.first {
            self.first = addr;
        }
        self.count += 1;
        self.category = Some(cat);
        if self.samples.len() < SAMPLES {
            self.samples.push(addr);
        }
    }
    fn merge(&mut self, o: Entry) {
        if o.count == 0 {
            return;
        }
        if self.count == 0 || o.first < self.first {
            self.first = o.first;
        }
        self.count += o.count;
        self.category = o.category;
        self.samples.extend(o.samples);
        self.samples.sort_unstable();
        self.samples.dedup();
        self.samples.truncate(SAMPLES);
    }
}

#[derive(Default)]
struct Acc {
    map: HashMap<Key, Entry>,
    undecodable: Vec<u64>,
    undecodable_count: u64,
}

impl Acc {
    fn merge(mut self, o: Acc) -> Acc {
        for (k, e) in o.map {
            self.map.entry(k).or_default().merge(e);
        }
        self.undecodable_count += o.undecodable_count;
        self.undecodable.extend(o.undecodable);
        self.undecodable.sort_unstable();
        self.undecodable.truncate(UNDECODABLE_CAP);
        self
    }
    fn bad(&mut self, addr: u64) {
        self.undecodable_count += 1;
        if self.undecodable.len() < UNDECODABLE_CAP {
            self.undecodable.push(addr);
        }
    }
}

/// A byte range to decode. `bytes` may extend past `limit` so a last x86 instruction can complete.
struct Region<'a> {
    addr: u64,
    bytes: &'a [u8],
    limit: usize,
}

fn scan_region(arch: Arch, r: &Region, acc: &mut Acc) {
    match arch {
        Arch::Aarch64 => {
            let n = r.limit / 4;
            for (k, w) in r.bytes[..n * 4].chunks_exact(4).enumerate() {
                let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                let addr = r.addr + 4 * k as u64;
                match a64::definition(word) {
                    Some(def) => acc.map.entry(Key::A(DefRef(def))).or_default().add(addr, a64::category(def)),
                    None => acc.bad(addr),
                }
            }
        }
        Arch::X86 | Arch::X86_64 => {
            let mut local = Acc::default();
            x86::sweep(r.bytes, r.limit, arch.bitness(), r.addr, |addr, i| match i {
                Some(i) => local.map.entry(Key::X(i.mnemonic(), i.code())).or_default().add(addr, x86::category(i)),
                None => local.bad(addr),
            });
            *acc = std::mem::take(acc).merge(local);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Mnemonic (per-mnemonic table) or encoding id (per-encoding table).
    pub name: String,
    pub mnemonic: String,
    pub category: Category,
    pub count: u64,
    pub first: Addr,
    pub samples: Vec<Addr>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GapReport {
    pub gaps: Vec<Item>,
    /// Instructions whose encoding is not supported, plus undecodable words in precise mode.
    pub unsupported_instructions: u64,
    pub covered_percent_by_count: f64,
    pub covered_percent_by_encodings: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub arch: Arch,
    /// `program` = decoded only inside function blocks; `linear` = every word / linear sweep.
    pub mode: &'static str,
    /// True when the numbers come from a linear sweep (data may be decoded as code).
    pub approximate: bool,
    pub total_instructions: u64,
    pub undecodable_count: u64,
    pub undecodable: Vec<Addr>,
    pub categories: BTreeMap<String, u64>,
    pub mnemonics: Vec<Item>,
    pub encodings: Vec<Item>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<GapReport>,
}

impl Report {
    /// 2 when a gap report exists and lists anything, else 0.
    pub fn exit_code(&self) -> i32 {
        match &self.gap {
            Some(g) if !g.gaps.is_empty() => 2,
            _ => 0,
        }
    }
}

fn resolve(k: Key) -> (String, String) {
    match k {
        Key::A(d) => (d.0.mnemonic.to_string(), a64::encoding_id(d.0)),
        Key::X(m, c) => (x86::mnemonic_name(m), format!("{:?}", c)),
    }
}

/// Scan `image`. With `program`, decode only inside its function blocks.
pub fn scan(image: &Image, program: Option<&Program>) -> Result<Report> {
    let arch = image.arch;
    if let Some(p) = program {
        if p.arch != arch {
            bail!("program arch {:?} does not match image arch {:?}", p.arch, arch);
        }
    }
    let mut regions: Vec<Region> = Vec::new();
    match program {
        Some(p) => {
            let mut blocks: Vec<(u64, u64)> = p
                .functions
                .iter()
                .flat_map(|f| f.blocks.iter().map(|b| (b.start.0, b.end.0)))
                .filter(|(s, e)| e > s)
                .collect();
            blocks.sort_unstable();
            blocks.dedup();
            for (s, e) in blocks {
                let len = (e - s) as usize;
                if let Some(bytes) = image.read(Addr(s), len) {
                    regions.push(Region { addr: s, bytes, limit: len });
                }
            }
        }
        None => {
            for sec in image.exec_sections() {
                let data = &sec.data[..];
                let mut off = 0;
                while off < data.len() {
                    let len = CHUNK.min(data.len() - off);
                    let end = (off + len + 15).min(data.len());
                    regions.push(Region { addr: sec.vaddr.0 + off as u64, bytes: &data[off..end], limit: len });
                    off += len;
                }
            }
        }
    }
    // Group small regions (blocks) into work units so rayon tasks are not tiny.
    let mut units: Vec<std::ops::Range<usize>> = Vec::new();
    let (mut start, mut acc_len) = (0, 0usize);
    for (i, r) in regions.iter().enumerate() {
        acc_len += r.limit;
        if acc_len >= PRECISE_CHUNK {
            units.push(start..i + 1);
            start = i + 1;
            acc_len = 0;
        }
    }
    if start < regions.len() {
        units.push(start..regions.len());
    }
    let total = units
        .par_iter()
        .map(|u| {
            let mut acc = Acc::default();
            for r in &regions[u.clone()] {
                scan_region(arch, r, &mut acc);
            }
            acc
        })
        .reduce(Acc::default, Acc::merge);
    Ok(build_report(arch, program.is_some(), total))
}

fn build_report(arch: Arch, precise: bool, acc: Acc) -> Report {
    let mut enc: BTreeMap<String, Item> = BTreeMap::new();
    let mut mn: BTreeMap<String, Item> = BTreeMap::new();
    let mut cats: BTreeMap<String, u64> = BTreeMap::new();
    let mut total = 0;
    let mk = |name: String, mnemonic: &str, e: &Entry| Item {
        name,
        mnemonic: mnemonic.to_string(),
        category: e.category.unwrap_or(Category::Other),
        count: 0,
        first: Addr(u64::MAX),
        samples: Vec::new(),
    };
    let fold = |it: &mut Item, e: &Entry| {
        it.count += e.count;
        it.first = Addr(it.first.0.min(e.first));
        let mut s: Vec<u64> = it.samples.iter().map(|a| a.0).chain(e.samples.iter().copied()).collect();
        s.sort_unstable();
        s.dedup();
        s.truncate(SAMPLES);
        it.samples = s.into_iter().map(Addr).collect();
    };
    for (k, e) in &acc.map {
        let (m, id) = resolve(*k);
        total += e.count;
        let cat = e.category.unwrap_or(Category::Other);
        *cats.entry(cat.name().to_string()).or_default() += e.count;
        fold(enc.entry(id.clone()).or_insert_with(|| mk(id, &m, e)), e);
        fold(mn.entry(m.clone()).or_insert_with(|| mk(m.clone(), &m, e)), e);
    }
    let sort = |m: BTreeMap<String, Item>| {
        let mut v: Vec<Item> = m.into_values().collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        v
    };
    Report {
        arch,
        mode: if precise { "program" } else { "linear" },
        approximate: !precise,
        total_instructions: total,
        undecodable_count: acc.undecodable_count,
        undecodable: acc.undecodable.into_iter().map(Addr).collect(),
        categories: cats,
        mnemonics: sort(mn),
        encodings: sort(enc),
        gap: None,
    }
}

/// A parsed `--supported` list: encoding ids, mnemonics and `mnemonic:*` wildcards.
#[derive(Debug, Default, Clone)]
pub struct Supported {
    exact: HashSet<String>,
    wild: HashSet<String>,
}

impl Supported {
    pub fn parse(text: &str) -> Supported {
        let mut s = Supported::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
            if line.is_empty() {
                continue;
            }
            match line.strip_suffix(":*") {
                Some(m) => s.wild.insert(m.to_string()),
                None => s.exact.insert(line),
            };
        }
        s
    }
    pub fn covers(&self, mnemonic: &str, encoding: &str) -> bool {
        let m = mnemonic.to_ascii_lowercase();
        self.wild.contains(&m) || self.exact.contains(&m) || self.exact.contains(&encoding.to_ascii_lowercase())
    }
}

impl Report {
    /// Attach the gap report for `supported`. Undecodable words count as gaps only in program mode
    /// (in a linear sweep they are usually data).
    pub fn apply_supported(&mut self, supported: &Supported) {
        let mut gaps: Vec<Item> =
            self.encodings.iter().filter(|e| !supported.covers(&e.mnemonic, &e.name)).cloned().collect();
        let gap_count: u64 = gaps.iter().map(|g| g.count).sum();
        let mut unsupported = gap_count;
        let mut denom = self.total_instructions;
        let mut distinct = self.encodings.len() as u64;
        let mut distinct_gaps = gaps.len() as u64;
        if !self.approximate && self.undecodable_count > 0 {
            let first = self.undecodable.first().copied().unwrap_or(Addr(0));
            gaps.push(Item {
                name: "<undecodable>".into(),
                mnemonic: "<undecodable>".into(),
                category: Category::Other,
                count: self.undecodable_count,
                first,
                samples: self.undecodable.iter().take(SAMPLES).copied().collect(),
            });
            unsupported += self.undecodable_count;
            denom += self.undecodable_count;
            distinct += 1;
            distinct_gaps += 1;
        }
        gaps.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        let pct = |bad: u64, all: u64| if all == 0 { 100.0 } else { 100.0 * (all - bad) as f64 / all as f64 };
        self.gap = Some(GapReport {
            gaps,
            unsupported_instructions: unsupported,
            covered_percent_by_count: pct(unsupported, denom),
            covered_percent_by_encodings: pct(distinct_gaps, distinct),
        });
    }

    /// Human table on a string.
    pub fn table(&self, top: usize) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(
            s,
            "arch {:?}, mode {}{}: {} instructions, {} undecodable",
            self.arch,
            self.mode,
            if self.approximate { " (APPROXIMATE: linear sweep, data may be decoded as code)" } else { "" },
            self.total_instructions,
            self.undecodable_count
        );
        let _ = writeln!(s, "\ncategories");
        for (c, n) in &self.categories {
            let _ = writeln!(s, "  {c:<12}{n:>12}");
        }
        let _ = writeln!(s, "\nmnemonics ({} distinct, top {})", self.mnemonics.len(), top);
        for m in self.mnemonics.iter().take(top) {
            let _ = writeln!(s, "  {:<16}{:>12}  first {:?}  [{}]", m.name, m.count, m.first, m.category.name());
        }
        let _ = writeln!(s, "\nencodings ({} distinct, top {})", self.encodings.len(), top);
        for m in self.encodings.iter().take(top) {
            let _ = writeln!(s, "  {:<32}{:>12}  first {:?}  [{}]", m.name, m.count, m.first, m.category.name());
        }
        if !self.undecodable.is_empty() {
            let shown: Vec<String> = self.undecodable.iter().take(16).map(|a| format!("{a:?}")).collect();
            let _ = writeln!(s, "\nundecodable: {}{}", shown.join(" "), if self.undecodable_count > 16 { " ..." } else { "" });
        }
        if let Some(g) = &self.gap {
            let _ = writeln!(
                s,
                "\nGAPS: {} unsupported entries; covered {:.2}% by count, {:.2}% by distinct encodings",
                g.gaps.len(),
                g.covered_percent_by_count,
                g.covered_percent_by_encodings
            );
            for it in g.gaps.iter().take(top.max(50)) {
                let sm: Vec<String> = it.samples.iter().take(3).map(|a| format!("{a:?}")).collect();
                let _ = writeln!(s, "  {:<32}{:>12}  at {}", it.name, it.count, sm.join(" "));
            }
        }
        s
    }
}
