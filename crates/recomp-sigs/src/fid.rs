//! Function-ID database, builder and matcher (Ghidra FunctionID model).
//!
//! * [`FidDb`]: libraries, function records (hash quad + name) and the two relation tables
//!   (superior = caller, inferior = callee) keyed like Ghidra's `FidDBUtils` smashes.
//! * [`build_from_bytes`]: object or archive bytes -> records.
//! * [`match_image`]: hash every function of an image, look up the full hash, score
//!   (`code units + 0.67 * specific + child units + parent units >= 14.6`), keep the top
//!   score, name ties only from `MULTINAME_SCORE_THRESHOLD` (30) up.

use crate::fid_hash::{hash_code, Quad, FNV_PRIME, MEDIUM_HASH_CODE_UNIT_LENGTH};
use anyhow::{bail, ensure, Context, Result};
use object::read::archive::ArchiveFile;
use object::{Architecture, File, Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionIndex, SectionKind, SymbolKind, SymbolSection};
use recomp_core::{Addr, Arch, Image, Program};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

pub const SCORE_THRESHOLD: f32 = 14.6;
pub const MULTINAME_SCORE_THRESHOLD: f32 = 30.0;
pub const FLAG_AUTO_PASS: u8 = 1;
pub const FLAG_AUTO_FAIL: u8 = 2;
pub const FLAG_FORCE_SPECIFIC: u8 = 4;
pub const FLAG_FORCE_RELATION: u8 = 8;
const MAGIC: &[u8; 4] = b"RFID";
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    pub family: String,
    pub version: String,
    pub variant: String,
}

#[derive(Debug, Clone)]
pub struct FidFunc {
    pub id: u64,
    pub lib: u32,
    pub name: String,
    pub quad: Quad,
    pub flags: u8,
}

#[derive(Debug, Clone)]
pub struct FidDb {
    pub arch: Arch,
    pub libs: Vec<Library>,
    pub funcs: Vec<FidFunc>,
    pub superior: HashSet<u64>,
    pub inferior: HashSet<u64>,
    by_full: HashMap<u64, Vec<u32>>,
}

pub fn superior_key(superior_id: u64, inferior_full: u64) -> u64 {
    superior_id.wrapping_mul(FNV_PRIME) ^ inferior_full
}
pub fn inferior_key(inferior_id: u64, superior_full: u64) -> u64 {
    inferior_id.wrapping_mul(FNV_PRIME) ^ superior_full
}

impl FidDb {
    pub fn new(arch: Arch) -> FidDb {
        FidDb { arch, libs: vec![], funcs: vec![], superior: HashSet::new(), inferior: HashSet::new(), by_full: HashMap::new() }
    }
    pub fn reindex(&mut self) {
        self.by_full.clear();
        for (i, f) in self.funcs.iter().enumerate() {
            self.by_full.entry(f.quad.full).or_default().push(i as u32);
        }
    }
    pub fn find_by_full(&self, full: u64) -> impl Iterator<Item = &FidFunc> {
        self.by_full.get(&full).into_iter().flatten().map(|&i| &self.funcs[i as usize])
    }
    pub fn has_name(&self, name: &str) -> bool {
        self.funcs.iter().any(|f| f.name == name)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend(MAGIC);
        o.extend(VERSION.to_le_bytes());
        o.push(match self.arch {
            Arch::X86 => 0,
            Arch::X86_64 => 1,
            Arch::Aarch64 => 2,
        });
        let s = |o: &mut Vec<u8>, t: &str| {
            o.extend((t.len() as u32).to_le_bytes());
            o.extend(t.as_bytes());
        };
        o.extend((self.libs.len() as u32).to_le_bytes());
        for l in &self.libs {
            s(&mut o, &l.family);
            s(&mut o, &l.version);
            s(&mut o, &l.variant);
        }
        o.extend((self.funcs.len() as u32).to_le_bytes());
        for f in &self.funcs {
            o.extend(f.id.to_le_bytes());
            o.extend(f.lib.to_le_bytes());
            s(&mut o, &f.name);
            o.extend(f.quad.code_units.to_le_bytes());
            o.extend(f.quad.full.to_le_bytes());
            o.push(f.quad.spec_extra);
            o.extend(f.quad.specific.to_le_bytes());
            o.push(f.flags);
        }
        for set in [&self.superior, &self.inferior] {
            let mut v: Vec<u64> = set.iter().copied().collect();
            v.sort_unstable();
            o.extend((v.len() as u64).to_le_bytes());
            for k in v {
                o.extend(k.to_le_bytes());
            }
        }
        o
    }

    pub fn from_bytes(b: &[u8]) -> Result<FidDb> {
        struct R<'a>(&'a [u8], usize);
        impl<'a> R<'a> {
            fn take(&mut self, n: usize) -> Result<&'a [u8]> {
                ensure!(self.1 + n <= self.0.len(), "truncated FID database");
                let s = &self.0[self.1..self.1 + n];
                self.1 += n;
                Ok(s)
            }
            fn u8(&mut self) -> Result<u8> {
                Ok(self.take(1)?[0])
            }
            fn u16(&mut self) -> Result<u16> {
                Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
            }
            fn u32(&mut self) -> Result<u32> {
                Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
            }
            fn u64(&mut self) -> Result<u64> {
                Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
            }
            fn str(&mut self) -> Result<String> {
                let n = self.u32()? as usize;
                Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
            }
        }
        let mut r = R(b, 0);
        ensure!(r.take(4)? == MAGIC, "not a recomp FID database");
        ensure!(r.u32()? == VERSION, "unsupported FID database version");
        let arch = match r.u8()? {
            0 => Arch::X86,
            1 => Arch::X86_64,
            2 => Arch::Aarch64,
            _ => bail!("bad arch"),
        };
        let mut db = FidDb::new(arch);
        for _ in 0..r.u32()? {
            db.libs.push(Library { family: r.str()?, version: r.str()?, variant: r.str()? });
        }
        for _ in 0..r.u32()? {
            let (id, lib, name) = (r.u64()?, r.u32()?, r.str()?);
            let quad = Quad { code_units: r.u16()?, full: r.u64()?, spec_extra: r.u8()?, specific: r.u64()? };
            db.funcs.push(FidFunc { id, lib, name, quad, flags: r.u8()? });
        }
        for set in 0..2 {
            let n = r.u64()?;
            for _ in 0..n {
                let k = r.u64()?;
                if set == 0 { db.superior.insert(k) } else { db.inferior.insert(k) };
            }
        }
        db.reindex();
        Ok(db)
    }
    pub fn save(&self, p: impl AsRef<Path>) -> Result<()> {
        std::fs::write(p, self.to_bytes())?;
        Ok(())
    }
    pub fn load(p: impl AsRef<Path>) -> Result<FidDb> {
        let p = p.as_ref();
        let b = std::fs::read(p).with_context(|| p.display().to_string())?;
        if FidDb::looks_like(&b) {
            FidDb::from_bytes(&b)
        } else {
            crate::fidb::read_fidb(&b, None)?.into_iter().next().context("empty Ghidra database")
        }
    }
    pub fn looks_like(b: &[u8]) -> bool {
        b.starts_with(MAGIC)
    }
}

fn fnv_id(lib: u32, name: &str, quad: &Quad) -> u64 {
    let mut f = crate::fid_hash::Fnv::new();
    f.bytes(&lib.to_le_bytes());
    f.bytes(name.as_bytes());
    f.bytes(&quad.full.to_le_bytes());
    f.value()
}

#[derive(Debug, Default, Clone)]
pub struct BuildStats {
    pub objects: usize,
    pub functions: usize,
    pub hashed: usize,
    pub too_short: usize,
    pub duplicates: usize,
    pub relations: usize,
    pub unparsed: usize,
}

/// Where a call inside a library function goes.
enum Callee {
    Symbol(String),
    Local(usize, u64, u64), // object, section, offset
}

/// Incremental builder: feed objects/archives, then `finish`.
pub struct Builder {
    pub db: FidDb,
    lib: u32,
    seen: HashSet<(String, u64)>,
    by_name: HashMap<String, usize>,
    local: HashMap<(usize, u64, u64), usize>,
    pending: Vec<(usize, Callee)>,
    obj_counter: usize,
    pub stats: BuildStats,
}

impl Builder {
    pub fn new(arch: Arch, lib: Library) -> Builder {
        let mut db = FidDb::new(arch);
        db.libs.push(lib);
        Builder { db, lib: 0, seen: HashSet::new(), by_name: HashMap::new(), local: HashMap::new(), pending: vec![], obj_counter: 0, stats: BuildStats::default() }
    }

    pub fn add_file_bytes(&mut self, data: &[u8]) -> Result<()> {
        if data.starts_with(b"!<arch>\n") {
            let ar = ArchiveFile::parse(data)?;
            for m in ar.members() {
                match m.ok().and_then(|m| m.data(data).ok()) {
                    Some(d) => {
                        if self.add_object(d).is_err() {
                            self.stats.unparsed += 1;
                        }
                    }
                    None => self.stats.unparsed += 1,
                }
            }
            Ok(())
        } else {
            self.add_object(data)
        }
    }

    fn add_object(&mut self, data: &[u8]) -> Result<()> {
        let file = File::parse(data)?;
        let arch = match file.architecture() {
            Architecture::I386 => Arch::X86,
            Architecture::X86_64 => Arch::X86_64,
            a => bail!("unsupported architecture {a:?}"),
        };
        ensure!(arch == self.db.arch, "architecture differs from the database");
        let obj = self.obj_counter;
        self.obj_counter += 1;
        self.stats.objects += 1;
        struct Sym {
            off: u64,
            size: u64,
            name: String,
            func: bool,
        }
        let mut by_sec: HashMap<SectionIndex, Vec<Sym>> = HashMap::new();
        for s in file.symbols() {
            let SymbolSection::Section(si) = s.section() else { continue };
            if matches!(s.kind(), SymbolKind::Section | SymbolKind::File) {
                continue;
            }
            let Ok(name) = s.name() else { continue };
            if name.is_empty() {
                continue;
            }
            let base = file.section_by_index(si).map(|x| x.address()).unwrap_or(0);
            by_sec.entry(si).or_default().push(Sym { off: s.address().wrapping_sub(base), size: s.size(), name: name.to_string(), func: s.kind() == SymbolKind::Text });
        }
        for sec in file.sections() {
            if sec.kind() != SectionKind::Text {
                continue;
            }
            let Some(syms) = by_sec.get(&sec.index()) else { continue };
            let Ok(sdata) = sec.data() else { continue };
            let relocs: Vec<_> = sec.relocations().collect();
            let mut bounds: Vec<u64> = syms.iter().map(|s| s.off).collect();
            bounds.sort_unstable();
            bounds.dedup();
            for sym in syms.iter().filter(|s| s.func) {
                self.stats.functions += 1;
                let start = sym.off as usize;
                if start >= sdata.len() {
                    continue;
                }
                let mut end = if sym.size > 0 {
                    (sym.off + sym.size) as usize
                } else {
                    let i = bounds.partition_point(|&b| b <= sym.off);
                    bounds.get(i).map(|&b| b as usize).unwrap_or(sdata.len())
                };
                end = end.min(sdata.len());
                if end <= start {
                    continue;
                }
                let code = &sdata[start..end];
                let rr: Vec<(usize, usize)> = relocs
                    .iter()
                    .filter(|(o, _)| (*o as usize) >= start && (*o as usize) < end)
                    .map(|(o, r)| ((*o as usize) - start, if r.size() == 0 { arch.pointer_size() } else { (r.size() as usize).div_ceil(8) }))
                    .collect();
                let h = hash_code(arch, code, start as u64, &rr);
                let Some(quad) = h.quad else {
                    self.stats.too_short += 1;
                    continue;
                };
                self.stats.hashed += 1;
                if !self.seen.insert((sym.name.clone(), quad.full)) {
                    self.stats.duplicates += 1;
                    continue;
                }
                let idx = self.db.funcs.len();
                let id = fnv_id(self.lib, &sym.name, &quad);
                self.db.funcs.push(FidFunc { id, lib: self.lib, name: sym.name.clone(), quad, flags: 0 });
                self.by_name.entry(sym.name.clone()).or_insert(idx);
                self.local.insert((obj, sec.index().0 as u64, sym.off), idx);
                for c in &h.calls {
                    let abs = start + c.field_off;
                    let hit = relocs.iter().find(|(o, _)| (*o as usize) >= abs && (*o as usize) < abs + 4);
                    match hit {
                        Some((_, rel)) => {
                            let t = match rel.target() {
                                RelocationTarget::Symbol(i) => file.symbol_by_index(i).ok().and_then(|s| s.name().ok()).map(|s| s.to_string()),
                                _ => None,
                            };
                            if let Some(t) = t {
                                self.pending.push((idx, Callee::Symbol(t)));
                            }
                        }
                        None => self.pending.push((idx, Callee::Local(obj, sec.index().0 as u64, c.target))),
                    }
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> (FidDb, BuildStats) {
        let pending = std::mem::take(&mut self.pending);
        let mut seen = HashSet::new();
        for (caller, callee) in pending {
            let target = match callee {
                Callee::Symbol(n) => self.by_name.get(&n).copied(),
                Callee::Local(o, s, off) => self.local.get(&(o, s, off)).copied(),
            };
            let Some(t) = target else { continue };
            if t == caller || !seen.insert((caller, t)) {
                continue;
            }
            let (cf, tf) = (&self.db.funcs[caller], &self.db.funcs[t]);
            self.db.superior.insert(superior_key(cf.id, tf.quad.full));
            self.db.inferior.insert(inferior_key(tf.id, cf.quad.full));
            self.stats.relations += 1;
        }
        self.db.reindex();
        (self.db, self.stats)
    }
}

// ------------------------------------------------------------------ matching

#[derive(Debug, Clone, Serialize)]
pub struct FidCandidate {
    pub name: String,
    pub library: String,
    pub score: f32,
    pub specific: bool,
    pub child_units: u32,
    pub parent_units: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FidMatch {
    pub addr: Addr,
    pub name: String,
    pub confidence: f32,
    pub score: f32,
    pub alternatives: Vec<FidCandidate>,
    pub evidence: String,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct FidStats {
    pub functions: usize,
    pub hashed: usize,
    pub matched: usize,
    pub ambiguous_unnamed: usize,
    pub millis: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FidReport {
    pub matches: Vec<FidMatch>,
    pub stats: FidStats,
}

pub fn confidence(score: f32, tied: bool) -> f32 {
    if tied {
        return 0.4;
    }
    (0.55 + 0.44 * ((score - SCORE_THRESHOLD) / 60.0).clamp(0.0, 1.0)).min(0.99)
}

/// Match functions of `img`. `starts` are the function entry points (from a program file).
pub fn match_image(dbs: &[FidDb], img: &Image, starts: &[Addr]) -> FidReport {
    let t0 = std::time::Instant::now();
    let mut entries: Vec<u64> = starts.iter().map(|a| a.0).collect();
    entries.sort_unstable();
    entries.dedup();
    let idx_of: HashMap<u64, usize> = entries.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    // Pass 1: hash every function, remember its call targets and thunk target.
    struct Fn1 {
        quad: Option<Quad>,
        calls: Vec<u64>,
        thunk: Option<u64>,
    }
    let mut hs: Vec<Fn1> = Vec::with_capacity(entries.len());
    for (i, &e) in entries.iter().enumerate() {
        let Some(sec) = img.section_at(Addr(e)) else {
            hs.push(Fn1 { quad: None, calls: vec![], thunk: None });
            continue;
        };
        let lim = entries.get(i + 1).copied().unwrap_or(u64::MAX).min(sec.vaddr.0 + sec.data.len() as u64);
        let lo = (e - sec.vaddr.0) as usize;
        let hi = ((lim - sec.vaddr.0) as usize).min(sec.data.len());
        if hi <= lo {
            hs.push(Fn1 { quad: None, calls: vec![], thunk: None });
            continue;
        }
        let h = hash_code(img.arch, &sec.data[lo..hi], e, &[]);
        hs.push(Fn1 { quad: h.quad, calls: h.calls.iter().map(|c| c.target).collect(), thunk: h.thunk_target });
    }
    let resolve = |t: u64| -> Option<usize> {
        let mut i = *idx_of.get(&t)?;
        if let Some(n) = hs[i].thunk {
            if let Some(&j) = idx_of.get(&n) {
                i = j;
            }
        }
        Some(i)
    };
    let mut children: Vec<Vec<usize>> = vec![vec![]; entries.len()];
    let mut parents: Vec<Vec<usize>> = vec![vec![]; entries.len()];
    for (i, h) in hs.iter().enumerate() {
        let mut seen = HashSet::new();
        for &c in &h.calls {
            if let Some(j) = resolve(c) {
                if seen.insert(j) {
                    children[i].push(j);
                    parents[j].push(i);
                }
            }
        }
    }
    let mut report = FidReport { matches: vec![], stats: FidStats { functions: entries.len(), ..Default::default() } };
    for (i, h) in hs.iter().enumerate() {
        let Some(q) = h.quad else { continue };
        report.stats.hashed += 1;
        let mut cands: Vec<(f32, FidCandidate)> = Vec::new();
        for db in dbs {
            for f in db.find_by_full(q.full) {
                if f.flags & FLAG_AUTO_FAIL != 0 {
                    continue;
                }
                let mut units = f.quad.code_units as f32;
                let (mut spec_units, mut specific) = (0.0f32, false);
                if f.quad.specific == q.specific {
                    spec_units = f.quad.spec_extra as f32;
                    specific = true;
                }
                if f.flags & FLAG_FORCE_SPECIFIC != 0 && !specific {
                    continue;
                }
                if f.flags & FLAG_AUTO_PASS != 0 && units < MEDIUM_HASH_CODE_UNIT_LENGTH as f32 {
                    units = MEDIUM_HASH_CODE_UNIT_LENGTH as f32;
                }
                let mut child_units = 0u32;
                for &c in &children[i] {
                    if let Some(cq) = hs[c].quad {
                        if db.superior.contains(&superior_key(f.id, cq.full)) {
                            child_units += cq.code_units as u32;
                        }
                    }
                }
                if f.flags & FLAG_FORCE_RELATION != 0 && child_units == 0 {
                    continue;
                }
                let mut parent_units = 0u32;
                if parents[i].len() < 500 {
                    for &p in &parents[i] {
                        if let Some(pq) = hs[p].quad {
                            if db.inferior.contains(&inferior_key(f.id, pq.full)) {
                                parent_units += pq.code_units as u32;
                            }
                        }
                    }
                }
                let score = units + 0.67 * spec_units + child_units as f32 + parent_units as f32;
                if score < SCORE_THRESHOLD {
                    continue;
                }
                let lib = db.libs.get(f.lib as usize).map(|l| l.family.clone()).unwrap_or_default();
                cands.push((score, FidCandidate { name: f.name.clone(), library: lib, score, specific, child_units, parent_units }));
            }
        }
        if cands.is_empty() {
            continue;
        }
        let best = cands.iter().map(|c| c.0).fold(0.0f32, f32::max);
        let mut top: Vec<FidCandidate> = cands.into_iter().filter(|c| c.0 >= best).map(|c| c.1).collect();
        top.sort_by(|a, b| a.name.cmp(&b.name));
        top.dedup_by(|a, b| a.name == b.name);
        let tied = top.len() > 1;
        if tied && best < MULTINAME_SCORE_THRESHOLD {
            report.stats.ambiguous_unnamed += 1;
            continue;
        }
        // Tie-break among equal names-with-different-spelling: prefer the shortest, then alphabetical.
        top.sort_by(|a, b| a.name.len().cmp(&b.name.len()).then(a.name.cmp(&b.name)));
        let first = top[0].clone();
        report.matches.push(FidMatch {
            addr: Addr(entries[i]),
            name: first.name.clone(),
            confidence: confidence(best, tied),
            score: best,
            evidence: format!(
                "fid score {:.1} ({} specific, {} child units, {} parent units){}",
                best,
                if first.specific { "with" } else { "no" },
                first.child_units,
                first.parent_units,
                if tied { format!(", {} names tie", top.len()) } else { String::new() }
            ),
            alternatives: top.into_iter().skip(1).collect(),
        });
        report.stats.matched += 1;
    }
    report.stats.millis = t0.elapsed().as_secs_f64() * 1000.0;
    report
}

// ------------------------------------------------------------------ names JSON (recomp-names schema)

fn ident(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if s.is_empty() || s.as_bytes()[0].is_ascii_digit() {
        s.insert(0, '_');
    }
    s
}

/// Same JSON shape as `recomp_names::NamesFile` (schema 1), so `recomp-names` tools and
/// `recomp-match` can read it.
pub fn names_json(rep: &FidReport, arch: Arch, prog: Option<&Program>, min_confidence: f32) -> serde_json::Value {
    let mut used: HashSet<String> = HashSet::new();
    let mut names = Vec::new();
    for m in rep.matches.iter().filter(|m| m.confidence >= min_confidence) {
        let mut nm = m.name.clone();
        if !used.insert(nm.clone()) {
            nm = format!("{}_{:x}", m.name, m.addr.0);
            used.insert(nm.clone());
        }
        let alts: Vec<_> = m.alternatives.iter().map(|a| serde_json::json!({"name": a.name, "confidence": m.confidence, "rule": "signature"})).collect();
        let mut o = serde_json::json!({
            "addr": m.addr, "name": nm, "ident": ident(&nm), "confidence": m.confidence, "rule": "signature", "evidence": m.evidence,
        });
        if !alts.is_empty() {
            o["alternatives"] = alts.into();
        }
        names.push(o);
    }
    let unnamed = prog.map(|p| p.functions.iter().filter(|f| f.name.is_none()).count()).unwrap_or(rep.stats.functions);
    let named = names.len();
    serde_json::json!({
        "schema": 1,
        "tool": concat!("recomp-sigs ", env!("CARGO_PKG_VERSION"), " fid"),
        "arch": arch,
        "stats": {
            "functions": prog.map(|p| p.functions.len()).unwrap_or(rep.stats.functions),
            "unnamed_functions": unnamed,
            "named": named,
            "share_of_unnamed": if unnamed > 0 { named as f64 / unnamed as f64 } else { 0.0 },
            "by_rule": { "signature": { "candidates": rep.matches.len(), "named": named } },
            "loggers": [],
            "seconds_scan": 0.0,
            "seconds_rules": rep.stats.millis / 1000.0,
        },
        "names": names,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Score {
    pub truth_functions: usize,
    pub in_db: usize,
    pub emitted: usize,
    pub correct: usize,
    pub correct_with_alternatives: usize,
    pub emitted_confident: usize,
    pub correct_confident: usize,
    pub precision: f64,
    pub precision_confident: f64,
    pub recall_in_db: f64,
}

/// Compare matches with symbol names of the same binary before stripping.
pub fn score_against(rep: &FidReport, truth: &BTreeMap<u64, Vec<String>>, dbs: &[FidDb]) -> Score {
    let in_db = truth.values().filter(|ns| ns.iter().any(|n| dbs.iter().any(|d| d.has_name(n)))).count();
    let (mut emitted, mut correct, mut corr_alt, mut ec, mut cc) = (0, 0, 0, 0, 0);
    for m in &rep.matches {
        let Some(t) = truth.get(&m.addr.0) else { continue };
        emitted += 1;
        let ok = t.contains(&m.name);
        if !ok && std::env::var_os("RECOMP_FID_DEBUG").is_some() {
            eprintln!("WRONG {:#x} got {} (conf {:.2}, tied {}) truth {:?}", m.addr.0, m.name, m.confidence, m.alternatives.len(), t);
        }
        correct += ok as usize;
        corr_alt += (ok || m.alternatives.iter().any(|a| t.contains(&a.name))) as usize;
        if m.confidence >= 0.5 {
            ec += 1;
            cc += ok as usize;
        }
    }
    let r = |a: usize, b: usize| if b == 0 { 0.0 } else { a as f64 / b as f64 };
    Score {
        truth_functions: truth.len(),
        in_db,
        emitted,
        correct,
        correct_with_alternatives: corr_alt,
        emitted_confident: ec,
        correct_confident: cc,
        precision: r(correct, emitted),
        precision_confident: r(cc, ec),
        recall_in_db: r(correct, in_db),
    }
}

/// Function symbols of an unstripped binary: address -> name.
pub fn truth_from_image(img: &Image) -> BTreeMap<u64, Vec<String>> {
    let mut m: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for s in img.symbols.iter().filter(|s| s.kind == recomp_core::SymbolKind::Function && !s.name.is_empty()) {
        m.entry(s.addr.0).or_default().push(s.name.clone());
    }
    m
}
