//! Find signatures in an image and rank the candidates.

use crate::db::{Db, RefKind, Sig};
use recomp_core::{Addr, Arch, Image, Program};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::time::Instant;

#[derive(Default)]
struct Fx(u64);
impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u32(&mut self, x: u32) {
        self.0 = (x as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}
type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

#[derive(Debug, Clone, Serialize)]
pub struct Match {
    pub addr: Addr,
    pub name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub confidence: f32,
    pub length: u32,
    /// Other signatures with equally good evidence at this address (different names).
    #[serde(skip_serializing_if = "is_zero")]
    pub ambiguous: u32,
    /// Direct calls whose target was matched to exactly the name the signature expects.
    pub calls_agree: u32,
    /// Direct calls whose target was matched to a different name.
    pub calls_disagree: u32,
}
fn is_zero(x: &u32) -> bool {
    *x == 0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MatchStats {
    pub signatures: usize,
    pub positions_scanned: u64,
    pub raw_hits: usize,
    pub overlap_rejected: usize,
    pub millis: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchReport {
    pub matches: Vec<Match>,
    pub stats: MatchStats,
}

struct Index<'a> {
    sigs: Vec<&'a Sig>,
    by4: FxMap<u32, Vec<u32>>,
    loose: Vec<u32>,
    bloom: Vec<u64>,
}
const BLOOM_BITS: u32 = 22;

#[inline]
fn bloom_idx(k: u32) -> usize {
    (k.wrapping_mul(0x9E37_79B1) >> (32 - BLOOM_BITS)) as usize
}

impl<'a> Index<'a> {
    fn build(db: &'a Db, arch: Arch) -> Index<'a> {
        let sigs: Vec<&Sig> = db.sigs.iter().filter(|s| s.arch == arch && !s.is_empty()).collect();
        let mut by4: FxMap<u32, Vec<u32>> = FxMap::default();
        let mut loose = Vec::new();
        let mut bloom = vec![0u64; (1usize << BLOOM_BITS) / 64];
        for (i, s) in sigs.iter().enumerate() {
            if s.len() >= 4 && s.lead_fixed() == 4 {
                let k = u32::from_le_bytes(s.bytes[..4].try_into().unwrap());
                by4.entry(k).or_default().push(i as u32);
                let b = bloom_idx(k);
                bloom[b / 64] |= 1 << (b % 64);
            } else {
                loose.push(i as u32);
            }
        }
        Index { sigs, by4, loose, bloom }
    }

    #[inline]
    fn verify(s: &Sig, d: &[u8]) -> bool {
        let n = s.bytes.len();
        if d.len() < n {
            return false;
        }
        let (p, m, d) = (&s.bytes[..], &s.mask[..], &d[..n]);
        let mut i = 0;
        while i + 8 <= n {
            let a = u64::from_le_bytes(p[i..i + 8].try_into().unwrap());
            let b = u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
            let k = u64::from_le_bytes(m[i..i + 8].try_into().unwrap());
            if (a ^ b) & k != 0 {
                return false;
            }
            i += 8;
        }
        while i < n {
            if (p[i] ^ d[i]) & m[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Push every signature index matching at the start of `d`.
    #[inline]
    fn test(&self, d: &[u8], out: &mut Vec<u32>) {
        if d.len() >= 4 {
            let k = u32::from_le_bytes(d[..4].try_into().unwrap());
            let b = bloom_idx(k);
            if self.bloom[b / 64] >> (b % 64) & 1 != 0 {
                if let Some(c) = self.by4.get(&k) {
                    for &i in c {
                        if Self::verify(self.sigs[i as usize], d) {
                            out.push(i);
                        }
                    }
                }
            }
        }
        for &i in &self.loose {
            if Self::verify(self.sigs[i as usize], d) {
                out.push(i);
            }
        }
    }
}

/// Target of a direct call at `addr + r.offset`, read from the image.
fn call_target(img: &Image, arch: Arch, site: Addr) -> Option<Addr> {
    match arch {
        Arch::X86 | Arch::X86_64 => {
            let d = img.read_u32(site)? as i32 as i64;
            Some(site.offset(4 + d))
        }
        Arch::Aarch64 => {
            let w = img.read_u32(site)?;
            let imm = (((w & 0x03FF_FFFF) << 6) as i32 >> 6) as i64;
            Some(site.offset(imm * 4))
        }
    }
}

/// Match `db` against `img`. With `starts`, only those addresses are tested (function entries
/// from a `Program`); otherwise every position of every executable section is.
pub fn match_image(db: &Db, img: &Image, starts: Option<&[Addr]>) -> MatchReport {
    let t0 = Instant::now();
    let idx = Index::build(db, img.arch);
    let mut stats = MatchStats { signatures: idx.sigs.len(), ..Default::default() };
    let mut hits: Vec<(u64, u32)> = Vec::new();
    let mut tmp = Vec::new();
    match starts {
        Some(list) => {
            for &a in list {
                let d = img.bytes_at(a);
                stats.positions_scanned += 1;
                tmp.clear();
                idx.test(d, &mut tmp);
                hits.extend(tmp.iter().map(|&i| (a.0, i)));
            }
        }
        None => {
            for sec in img.exec_sections() {
                let step = if img.arch == Arch::Aarch64 && sec.vaddr.0 % 4 == 0 { 4 } else { 1 };
                let d = &sec.data[..];
                let mut pos = 0usize;
                while pos < d.len() {
                    stats.positions_scanned += 1;
                    tmp.clear();
                    idx.test(&d[pos..], &mut tmp);
                    for &i in &tmp {
                        hits.push((sec.vaddr.0 + pos as u64, i));
                    }
                    pos += step;
                }
            }
        }
    }
    stats.raw_hits = hits.len();
    hits.sort_unstable();

    // Group per address; provisional winner = most fixed bytes, then longest.
    let mut groups: Vec<(u64, Vec<u32>)> = Vec::new();
    for (a, i) in hits {
        match groups.last_mut() {
            Some((ga, v)) if *ga == a => v.push(i),
            _ => groups.push((a, vec![i])),
        }
    }
    let rank0 = |i: u32| {
        let s = idx.sigs[i as usize];
        (s.fixed_bytes(), s.len())
    };
    let provisional: FxMapU64 = groups
        .iter()
        .map(|(a, v)| (*a, *v.iter().max_by_key(|&&i| rank0(i)).unwrap()))
        .collect();

    // Cross-check call targets against provisional names.
    let consistency = |addr: u64, i: u32| -> (u32, u32, u32) {
        let s = idx.sigs[i as usize];
        let (mut agree, mut dis, mut calls) = (0, 0, 0);
        for r in s.refs.iter().filter(|r| r.kind == RefKind::Call) {
            calls += 1;
            let Some(t) = call_target(img, img.arch, Addr(addr + r.offset as u64)) else { continue };
            if let Some(&ti) = provisional.get(&t.0) {
                let ts = idx.sigs[ti as usize];
                if ts.name == r.target || ts.aliases.iter().any(|a| *a == r.target) {
                    agree += 1;
                } else {
                    dis += 1;
                }
            }
        }
        (agree, dis, calls)
    };

    struct Cand {
        addr: u64,
        sig: u32,
        conf: f32,
        ambiguous: u32,
        agree: u32,
        dis: u32,
    }
    let mut cands: Vec<Cand> = Vec::new();
    for (addr, v) in &groups {
        let scored: Vec<(u32, (u32, u32, u32), (usize, i64, usize))> = v
            .iter()
            .map(|&i| {
                let c = consistency(*addr, i);
                let s = idx.sigs[i as usize];
                (i, c, (s.fixed_bytes(), c.0 as i64 - 2 * c.1 as i64, s.len()))
            })
            .collect();
        let best = scored.iter().max_by_key(|x| x.2).unwrap();
        let s = idx.sigs[best.0 as usize];
        let (agree, dis, calls) = best.1;
        let mut conf = 0.5 + 0.3 * (s.fixed_bytes() as f32 / 48.0).min(1.0);
        if calls > 0 {
            conf += 0.2 * agree as f32 / calls as f32 - 0.3 * dis as f32 / calls as f32;
        }
        let ambiguous = scored.iter().filter(|x| x.2 == best.2 && idx.sigs[x.0 as usize].name != s.name).count() as u32;
        if ambiguous > 0 {
            conf *= 0.6;
        }
        if s.is_collision() {
            conf *= 0.7;
        }
        cands.push(Cand { addr: *addr, sig: best.0, conf: conf.clamp(0.0, 1.0), ambiguous, agree, dis });
    }

    // Functions do not overlap: keep the most confident when ranges collide.
    cands.sort_by(|a, b| b.conf.partial_cmp(&a.conf).unwrap().then(a.addr.cmp(&b.addr)));
    let mut taken: BTreeMap<u64, u64> = BTreeMap::new();
    let mut matches = Vec::new();
    for c in cands {
        let s = idx.sigs[c.sig as usize];
        let (lo, hi) = (c.addr, c.addr + s.len() as u64);
        let inside_prev = taken.range(..=lo).next_back().is_some_and(|(_, &e)| e > lo);
        let covers_next = taken.range(lo..hi).next().is_some();
        if inside_prev || covers_next {
            stats.overlap_rejected += 1;
            continue;
        }
        taken.insert(lo, hi);
        matches.push(Match {
            addr: Addr(c.addr),
            name: s.name.clone(),
            aliases: s.aliases.clone(),
            confidence: c.conf,
            length: s.len() as u32,
            ambiguous: c.ambiguous,
            calls_agree: c.agree,
            calls_disagree: c.dis,
        });
    }
    matches.sort_by_key(|m| m.addr);
    stats.millis = t0.elapsed().as_secs_f64() * 1000.0;
    MatchReport { matches, stats }
}

type FxMapU64 = FxMap64;
type FxMap64 = HashMap<u64, u32>;

/// Write matched names into function entries of `p`. Returns how many names were set.
/// Existing names are kept unless `overwrite`.
pub fn apply_to_program(p: &mut Program, r: &MatchReport, min_confidence: f32, overwrite: bool) -> usize {
    let by_addr: HashMap<u64, &Match> = r.matches.iter().map(|m| (m.addr.0, m)).collect();
    let mut n = 0;
    for f in &mut p.functions {
        if let Some(m) = by_addr.get(&f.entry.0) {
            if m.confidence >= min_confidence && (overwrite || f.name.is_none()) {
                f.name = Some(m.name.clone());
                n += 1;
            }
        }
    }
    n
}
