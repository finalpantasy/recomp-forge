//! The matcher: exact anchors, vtable structure, call-graph propagation, behavior.

use crate::side::Side;
use recomp_core::Addr;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

/// Call counters: sim, assign, propagate.
pub static PROF: [std::sync::atomic::AtomicU64; 3] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Same compiler (version N vs N+1): instruction hashes and CFG shape count.
    Same,
    /// Different compilers: only compiler-independent evidence.
    Cross,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub behavior: bool,
    pub behavior_inputs: usize,
    pub seed: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { mode: Mode::Cross, behavior: true, behavior_inputs: 24, seed: 0x5eed }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchRec {
    pub a_addr: Addr,
    pub b_addr: Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub score: f64,
    /// First evidence kind: string, import, constant, float, sig, bytes, shape, vtable,
    /// vtable-ref, callgraph, behavior.
    pub kind: String,
    pub evidence: Vec<String>,
    /// Same-compiler mode: `same` when the normalized instructions are equal, else `changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchMap {
    pub schema: u32,
    pub a: String,
    pub b: String,
    pub mode: Mode,
    pub names_from: String,
    pub a_functions: usize,
    pub b_functions: usize,
    pub matches: Vec<MatchRec>,
    /// Functions found only in A (removed) or only in B (added), by entry.
    pub only_a: Vec<Addr>,
    pub only_b: Vec<Addr>,
    pub timings: BTreeMap<String, f64>,
}

impl MatchMap {
    pub fn by_kind(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for r in &self.matches {
            *m.entry(r.kind.clone()).or_insert(0) += 1;
        }
        m
    }
}

struct Pair {
    score: f64,
    kind: String,
    evidence: Vec<String>,
}

pub struct Matcher<'s> {
    pub a: &'s Side,
    pub b: &'s Side,
    pub cfg: Config,
    a2b: HashMap<usize, usize>,
    b2a: HashMap<usize, usize>,
    pairs: HashMap<usize, Pair>,
    vt_a2b: HashMap<usize, usize>,
    vt_b2a: HashMap<usize, usize>,
    work: Vec<(usize, usize)>,
    /// How many vtables each function sits in (per side).
    vt_count_a: HashMap<usize, usize>,
    vt_count_b: HashMap<usize, usize>,
    /// (matches, paired vtables) when the last full sweep ran; a sweep over unchanged state
    /// cannot find anything new.
    swept: (usize, usize),
    /// Sorted callees and callers of each B function.
    cal_b: Vec<Vec<usize>>,
    clr_b: Vec<Vec<usize>>,
    pub timings: BTreeMap<String, f64>,
}

fn kind_of_token(t: &str) -> &'static str {
    match &t[..2] {
        "s:" => "string",
        "i:" => "import",
        "c:" => "constant",
        "f:" => "float",
        "n:" => "sig",
        "h:" => "bytes",
        "m:" => "shape",
        _ => "token",
    }
}

fn token_score(kinds: &[&str]) -> f64 {
    let best = kinds
        .iter()
        .map(|k| match *k {
            "string" => 0.99,
            "sig" => 0.97,
            "bytes" => 0.97,
            "import" => 0.95,
            "constant" => 0.9,
            "float" => 0.85,
            "shape" => 0.8,
            _ => 0.7,
        })
        .fold(0.0f64, f64::max);
    (best + 0.01 * (kinds.len() as f64 - 1.0)).min(1.0)
}

impl<'s> Matcher<'s> {
    pub fn new(a: &'s Side, b: &'s Side, cfg: Config) -> Self {
        let count = |s: &Side| {
            let mut m = HashMap::new();
            for v in &s.vtables {
                for i in v.slots.iter().flatten() {
                    *m.entry(*i).or_insert(0) += 1;
                }
            }
            m
        };
        Matcher {
            a,
            b,
            cfg,
            a2b: HashMap::new(),
            b2a: HashMap::new(),
            pairs: HashMap::new(),
            vt_a2b: HashMap::new(),
            vt_b2a: HashMap::new(),
            swept: (usize::MAX, 0),
            cal_b: b.funcs.iter().map(|f| { let mut v = f.callees.clone(); v.sort_unstable(); v.dedup(); v }).collect(),
            clr_b: b.funcs.iter().map(|f| { let mut v = f.callers.clone(); v.sort_unstable(); v.dedup(); v }).collect(),
            work: vec![],
            vt_count_a: count(a),
            vt_count_b: count(b),
            timings: BTreeMap::new(),
        }
    }

    fn accept(&mut self, x: usize, y: usize, score: f64, kind: &str, evidence: Vec<String>) -> bool {
        if self.a2b.contains_key(&x) || self.b2a.contains_key(&y) {
            return false;
        }
        self.a2b.insert(x, y);
        self.b2a.insert(y, x);
        self.pairs.insert(x, Pair { score, kind: kind.into(), evidence });
        self.work.push((x, y));
        true
    }

    /// Tokens (strings, imports, constants, floats, sig names, hashes) that occur in exactly one
    /// unmatched function on each side. A function whose unique tokens point at two different
    /// partners is left alone.
    fn unique_tokens(&mut self, extra_a: &HashMap<usize, Vec<String>>, extra_b: &HashMap<usize, Vec<String>>, allow: &[&str]) -> usize {
        let index = |s: &Side, extra: &HashMap<usize, Vec<String>>, matched: &HashMap<usize, usize>| {
            let mut m: HashMap<String, Vec<usize>> = HashMap::new();
            for (i, f) in s.funcs.iter().enumerate() {
                let mut toks: Vec<&String> = f.tokens.iter().collect();
                if let Some(e) = extra.get(&i) {
                    toks.extend(e.iter());
                }
                for t in toks {
                    if allow.contains(&kind_of_token(t)) {
                        m.entry(t.clone()).or_default().push(i);
                    }
                }
            }
            // a token shared with an already matched function is no longer unique evidence
            m.retain(|_, v| {
                v.sort_unstable();
                v.dedup();
                v.len() == 1 && !matched.contains_key(&v[0])
            });
            m
        };
        let ia = index(self.a, extra_a, &self.a2b);
        let ib = index(self.b, extra_b, &self.b2a);
        let mut props: BTreeMap<usize, BTreeMap<usize, Vec<String>>> = BTreeMap::new();
        let mut back: HashMap<usize, HashSet<usize>> = HashMap::new();
        for (t, va) in &ia {
            if let Some(vb) = ib.get(t) {
                props.entry(va[0]).or_default().entry(vb[0]).or_default().push(t.clone());
                back.entry(vb[0]).or_default().insert(va[0]);
            }
        }
        let mut n = 0;
        for (x, m) in props {
            if m.len() != 1 {
                continue;
            }
            let (y, toks) = m.into_iter().next().unwrap();
            if back[&y].len() != 1 {
                continue;
            }
            let kinds: Vec<&str> = toks.iter().map(|t| kind_of_token(t)).collect();
            let mut kind = kinds[0];
            for k in ["string", "sig", "bytes", "import", "constant", "float", "shape"] {
                if kinds.contains(&k) {
                    kind = k;
                    break;
                }
            }
            let score = token_score(&kinds);
            let ev = toks.iter().take(4).map(|t| format!("{}:{}", kind_of_token(t), &t[2..].chars().take(80).collect::<String>())).collect();
            if self.accept(x, y, score, kind, ev) {
                n += 1;
            }
        }
        n
    }

    fn sim(&self, x: usize, y: usize) -> (f64, bool, bool) {
        PROF[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (fx, fy) = (&self.a.funcs[x], &self.b.funcs[y]);
        let same = self.cfg.mode == Mode::Same;
        let cross = self.cfg.mode == Mode::Cross;
        let mut s = 0.0;
        let mut strong = false;
        fn strs(t: &std::collections::BTreeSet<String>) -> Vec<&String> {
            use std::ops::Bound::{Excluded, Included};
            t.range::<str, _>((Included("s:"), Excluded("s;"))).collect()
        }
        let (sx, sy) = (strs(&fx.tokens), strs(&fy.tokens));
        // Different string literals on both sides veto the pair, whatever the code shape says.
        if !sx.is_empty() && !sy.is_empty() && !sx.iter().any(|t| fy.tokens.contains(*t)) {
            return (-10.0, false, false);
        }
        // Cross mode: one side reads two or more strings and the other none.
        if cross {
            let (nx, ny) = (sx.len(), sy.len());
            if (nx >= 2 && ny == 0) || (ny >= 2 && nx == 0) {
                return (-10.0, false, false);
            }
        }
        let inter = fx.tokens.intersection(&fy.tokens).count();
        let token_ev = inter > 0;
        let mut vt_agree = false;
        let mut callee_agree = 0;
        let union = fx.tokens.len() + fy.tokens.len() - inter;
        if union > 0 {
            if inter > 0 {
                s += 3.0 * inter as f64 / union as f64;
                strong = true;
            } else if !fx.tokens.is_empty() && !fy.tokens.is_empty() {
                s -= 2.0;
            } else {
                s -= 0.5;
            }
        }
        let mut agree = 0;
        let (cy, ry) = (&self.cal_b[y], &self.clr_b[y]);
        for c in &fx.callees {
            if let Some(m) = self.a2b.get(c) {
                if cy.binary_search(m).is_ok() {
                    s += 1.0;
                    agree += 1;
                    callee_agree += 1;
                } else {
                    s -= 1.0;
                }
            }
        }
        for c in &fx.callers {
            if let Some(m) = self.a2b.get(c) {
                if ry.binary_search(m).is_ok() {
                    s += 1.0;
                    agree += 1;
                } else {
                    s -= 0.5;
                }
            }
        }
        for v in &fx.vt_refs {
            if let Some(w) = self.vt_a2b.get(v) {
                if fy.vt_refs.contains(w) {
                    s += 2.0;
                    strong = true;
                    vt_agree = true;
                } else {
                    s -= 1.0;
                }
            }
        }
        if agree >= 2 {
            strong = true;
        }
        let r = fx.size.min(fy.size) as f64 / fx.size.max(fy.size).max(1) as f64;
        s += if same { 2.0 * r } else { r };
        if r < 0.25 {
            s -= 1.0;
        }
        let dc = (fx.callees.len() as f64 - fy.callees.len() as f64).abs();
        s -= dc * if same { 0.3 } else { 0.1 };
        if same {
            if fx.mnem_hash == fy.mnem_hash {
                s += 3.0;
                strong = true;
            }
            if (fx.blocks, fx.edges) == (fy.blocks, fy.edges) {
                s += 1.0;
            }
        }
        // Cross mode: a pair with no token or vtable evidence needs two agreeing matched callees
        // and sizes within a factor of two.
        let gate = !cross || token_ev || vt_agree || (callee_agree >= 2 && r >= 0.5);
        (s, strong, gate)
    }

    /// Mutual-best assignment between two candidate lists with a margin; ties rejected.
    fn assign(&mut self, ca: &[usize], cb: &[usize], parent: (usize, usize), rel: &str) -> usize {
        PROF[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ca: Vec<usize> = ca.iter().copied().filter(|x| !self.a2b.contains_key(x)).collect();
        let cb: Vec<usize> = cb.iter().copied().filter(|y| !self.b2a.contains_key(y)).collect();
        if ca.is_empty() || cb.is_empty() || ca.len() * cb.len() > 4096 {
            return 0;
        }
        let single = ca.len() == 1 && cb.len() == 1;
        let mut tab = vec![vec![(0.0f64, false, false); cb.len()]; ca.len()];
        for (i, &x) in ca.iter().enumerate() {
            for (j, &y) in cb.iter().enumerate() {
                let (mut s, st, gate) = self.sim(x, y);
                if rel == "callee" && i == j && ca.len() == cb.len() {
                    s += 0.5;
                }
                tab[i][j] = (s, st, gate);
            }
        }
        let mut out = vec![];
        for i in 0..ca.len() {
            let mut best = (f64::MIN, usize::MAX);
            let mut second = f64::MIN;
            for j in 0..cb.len() {
                let s = tab[i][j].0;
                if s > best.0 {
                    second = best.0;
                    best = (s, j);
                } else if s > second {
                    second = s;
                }
            }
            let j = best.1;
            let (s, strong, gate) = tab[i][j];
            if s < 1.5 || s - second < 0.75 {
                continue;
            }
            // mutual: no other row beats or ties this one in column j
            if (0..ca.len()).any(|k| k != i && tab[k][j].0 > s - 0.75) {
                continue;
            }
            let r = {
                let (fx, fy) = (&self.a.funcs[ca[i]], &self.b.funcs[cb[j]]);
                fx.size.min(fy.size) as f64 / fx.size.max(fy.size).max(1) as f64
            };
            if !(strong || single && r >= 0.3) {
                continue;
            }
            if !gate {
                continue;
            }
            out.push((ca[i], cb[j], s));
        }
        let mut n = 0;
        for (x, y, s) in out {
            let ev = vec![format!(
                "{rel} of {:#x}/{:#x}, score {s:.2}",
                self.a.funcs[parent.0].entry, self.b.funcs[parent.1].entry
            )];
            if self.accept(x, y, (0.5 + 0.04 * s).min(0.9), "callgraph", ev) {
                n += 1;
            }
        }
        n
    }

    fn propagate(&mut self) -> usize {
        PROF[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut n = 0;
        let mut rounds = 0;
        loop {
            let mut work = std::mem::take(&mut self.work);
            if work.is_empty() {
                // re-sweep every matched pair once: later matches can break earlier ties
                if rounds > 0 {
                    break;
                }
                let stamp = (self.a2b.len(), self.vt_a2b.len());
                if stamp == self.swept {
                    break;
                }
                self.swept = stamp;
                work = self.a2b.iter().map(|(x, y)| (*x, *y)).collect();
                work.sort_unstable();
            }
            rounds += 1;
            let before = n;
            for (x, y) in work {
                let (ca, cb) = (self.a.funcs[x].callees.clone(), self.b.funcs[y].callees.clone());
                n += self.assign(&ca, &cb, (x, y), "callee");
                let (ra, rb) = (self.a.funcs[x].callers.clone(), self.b.funcs[y].callers.clone());
                n += self.assign(&ra, &rb, (x, y), "caller");
            }
            if n == before && self.work.is_empty() {
                break;
            }
        }
        n
    }

    /// Pair vtables by slot count and agreeing matched slots, then name every slot.
    fn vtables(&mut self) -> usize {
        let (a, b) = (self.a, self.b);
        let weight = |cnt: &HashMap<usize, usize>, i: usize| 1.0 / *cnt.get(&i).unwrap_or(&1) as f64;
        // Slot alignment between two vtables. Equal lengths: slot k with slot k. Lengths that
        // differ by one (cross mode): the longer table has the Itanium pair of destructor slots
        // (D1, D0) where the shorter one has MSVC's single scalar-deleting destructor, so one
        // slot of the longer table is skipped at position `skip`; the skipped slot is the
        // complete-object destructor, and the surviving one (D0) pairs with the single slot.
        let align = |la: usize, lb: usize, skip: usize| -> Vec<(usize, usize)> {
            if la == lb {
                (0..la).map(|k| (k, k)).collect()
            } else if la > lb {
                (0..la).filter(|&k| k != skip).enumerate().map(|(n, k)| (k, n)).collect()
            } else {
                (0..lb).filter(|&k| k != skip).enumerate().map(|(n, k)| (n, k)).collect()
            }
        };
        let cross = self.cfg.mode == Mode::Cross;
        let mut cand: Vec<(usize, usize, f64, usize)> = vec![];
        // A pair needs one agreeing matched slot, so only vtables sharing a matched function are tried.
        let mut inv_b: HashMap<usize, Vec<usize>> = HashMap::new();
        for (j, v) in b.vtables.iter().enumerate() {
            if !self.vt_b2a.contains_key(&j) {
                for y in v.slots.iter().flatten() {
                    inv_b.entry(*y).or_default().push(j);
                }
            }
        }
        for (i, va) in a.vtables.iter().enumerate() {
            if self.vt_a2b.contains_key(&i) {
                continue;
            }
            let mut near: Vec<usize> = va.slots.iter().flatten().filter_map(|x| self.a2b.get(x)).filter_map(|y| inv_b.get(y)).flatten().copied().collect();
            near.sort_unstable();
            near.dedup();
            let la = va.slots.len();
            let mut lens = vec![la];
            if cross {
                lens.push(la + 1);
                if la > 1 {
                    lens.push(la - 1);
                }
            }
            for lb in lens {
                for &j in near.iter().filter(|&&j| b.vtables[j].slots.len() == lb) {
                    let vb = &b.vtables[j];
                    // the skipped slot is on the longer table; equal lengths skip nothing
                    let eval = |ka: usize, kb: usize| -> Option<f64> {
                        match (&va.slots[ka], &vb.slots[kb]) {
                            (Some(x), Some(y)) => match self.a2b.get(x) {
                                Some(m) if m == y => Some(weight(&self.vt_count_a, *x).min(weight(&self.vt_count_b, *y))),
                                Some(_) => None,
                                None => (!self.b2a.contains_key(y)).then_some(0.0),
                            },
                            (None, None) => Some(0.0),
                            _ => None,
                        }
                    };
                    // (weight, skip position, ambiguous), over every skip position in O(length)
                    let mut best: Option<(f64, usize, bool)> = None;
                    let mut note = |w: f64, skip: usize| match &mut best {
                        Some(bst) if w == bst.0 => {
                            if skip != bst.1 + 1 {
                                bst.2 = true;
                            }
                        }
                        Some(bst) if w < bst.0 => {}
                        _ => best = Some((w, skip, false)),
                    };
                    if la == lb {
                        let mut w = 0.0;
                        let mut ok = true;
                        for k in 0..la {
                            match eval(k, k) {
                                Some(x) => w += x,
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            note(w, 0);
                        }
                    } else {
                        let (ll, ls) = (la.max(lb), la.min(lb));
                        let ev = |long_k: usize, short_k: usize| if la > lb { eval(long_k, short_k) } else { eval(short_k, long_k) };
                        // slots before the skip pair k with k, slots after it pair k with k-1
                        let mut pw = vec![0.0; ll + 1];
                        let mut pb = vec![0u32; ll + 1];
                        for k in 0..ls.min(ll) {
                            let r = ev(k, k);
                            pw[k + 1] = pw[k] + r.unwrap_or(0.0);
                            pb[k + 1] = pb[k] + r.is_none() as u32;
                        }
                        let mut sw = vec![0.0; ll + 2];
                        let mut sb = vec![0u32; ll + 2];
                        for k in (1..ll).rev() {
                            let r = ev(k, k - 1);
                            sw[k] = sw[k + 1] + r.unwrap_or(0.0);
                            sb[k] = sb[k + 1] + r.is_none() as u32;
                        }
                        for s in 0..ll {
                            if pb[s] + sb[s + 1] == 0 {
                                note(pw[s] + sw[s + 1], s);
                            }
                        }
                    }
                    // an ambiguous alignment (two skip positions agree equally) is not used
                    if let Some((w, skip, false)) = best {
                        if w >= 0.99 {
                            cand.push((i, j, w, skip));
                        }
                    }
                }
            }
        }
        let mut best_a: HashMap<usize, (f64, usize, bool)> = HashMap::new();
        let mut best_b: HashMap<usize, (f64, usize, bool)> = HashMap::new();
        let skip_of: HashMap<(usize, usize), usize> = cand.iter().map(|&(i, j, _, s)| ((i, j), s)).collect();
        for &(i, j, w, _) in &cand {
            for (m, k, o) in [(&mut best_a, i, j), (&mut best_b, j, i)] {
                let e = m.entry(k).or_insert((f64::MIN, usize::MAX, false));
                if w > e.0 {
                    *e = (w, o, false);
                } else if w == e.0 {
                    e.2 = true;
                }
            }
        }
        let mut n = 0;
        for (i, (w, j, tie)) in best_a {
            if tie || best_b[&j].1 != i || best_b[&j].2 {
                continue;
            }
            self.vt_a2b.insert(i, j);
            self.vt_b2a.insert(j, i);
            let (va, vb) = (&a.vtables[i], &b.vtables[j]);
            let class = va.class.clone().or_else(|| vb.class.clone());
            let skip = skip_of[&(i, j)];
            for (ka, kb) in align(va.slots.len(), vb.slots.len(), skip) {
                if let (Some(x), Some(y)) = (&va.slots[ka], &vb.slots[kb]) {
                    let ev = vec![format!(
                        "vtable {:#x}/{:#x}{} slot {ka}/{kb}, {w:.1} agreeing slots",
                        va.addr,
                        vb.addr,
                        class.as_deref().map(|c| format!(" ({c})")).unwrap_or_default()
                    )];
                    if self.accept(*x, *y, 0.85, "vtable", ev) {
                        n += 1;
                    }
                }
            }
            // the only function that refers to each vtable: constructor or destructor
            let ra: Vec<usize> = (0..a.funcs.len()).filter(|&f| a.funcs[f].vt_refs.contains(&i)).collect();
            let rb: Vec<usize> = (0..b.funcs.len()).filter(|&f| b.funcs[f].vt_refs.contains(&j)).collect();
            if ra.len() == 1 && rb.len() == 1 {
                let ev = vec![format!("only reference to vtable {:#x}/{:#x}", va.addr, vb.addr)];
                if self.accept(ra[0], rb[0], 0.8, "vtable-ref", ev) {
                    n += 1;
                }
            }
        }
        n
    }

    fn hash_tokens(&self) -> (HashMap<usize, Vec<String>>, HashMap<usize, Vec<String>>) {
        let mk = |s: &Side| {
            s.funcs
                .iter()
                .enumerate()
                .filter(|(_, f)| f.size >= 16)
                .map(|(i, f)| (i, vec![format!("h:{:x}", f.insn_hash), format!("m:{:x}.{}.{}", f.mnem_hash, f.blocks, f.edges)]))
                .collect()
        };
        (mk(self.a), mk(self.b))
    }

    pub fn run(&mut self, sigs: Option<(&HashMap<usize, String>, &HashMap<usize, String>)>) {
        let t = Instant::now();
        let (mut ea, mut eb): (HashMap<usize, Vec<String>>, HashMap<usize, Vec<String>>) = Default::default();
        if let Some((na, nb)) = sigs {
            for (i, n) in na {
                ea.entry(*i).or_default().push(format!("n:{n}"));
            }
            for (i, n) in nb {
                eb.entry(*i).or_default().push(format!("n:{n}"));
            }
        }
        let same = self.cfg.mode == Mode::Same;
        if same {
            let (ha, hb) = self.hash_tokens();
            for (i, v) in ha {
                ea.entry(i).or_default().push(v[0].clone());
            }
            for (i, v) in hb {
                eb.entry(i).or_default().push(v[0].clone());
            }
        }
        let mut allow = vec!["string", "import", "constant", "float", "sig"];
        if same {
            allow.push("bytes");
        }
        self.unique_tokens(&ea, &eb, &allow);
        self.timings.insert("anchors".into(), t.elapsed().as_secs_f64());
        let t = Instant::now();
        loop {
            let t0 = Instant::now();
            let mut n = self.propagate();
            let t1 = Instant::now();
            n += self.vtables();
            let t2 = Instant::now();
            n += self.propagate();
            let t3 = Instant::now();
            for (k, d) in [("loop.propagate", (t1 - t0) + (t3 - t2)), ("loop.vtables", t2 - t1)] {
                *self.timings.entry(k.into()).or_insert(0.0) += d.as_secs_f64();
            }
            // tokens left unique after earlier matches removed their competitors
            n += self.unique_tokens(&ea, &eb, &allow);
            if same {
                let (ha, hb) = self.hash_tokens();
                let ha = ha.into_iter().map(|(i, v)| (i, vec![v[1].clone()])).collect();
                let hb = hb.into_iter().map(|(i, v)| (i, vec![v[1].clone()])).collect();
                n += self.unique_tokens(&ha, &hb, &["shape"]);
            }
            if n == 0 {
                break;
            }
        }
        eprintln!("sim {} assign {} propagate {}", PROF[0].load(std::sync::atomic::Ordering::Relaxed), PROF[1].load(std::sync::atomic::Ordering::Relaxed), PROF[2].load(std::sync::atomic::Ordering::Relaxed));
        self.timings.insert("propagate".into(), t.elapsed().as_secs_f64());
        #[cfg(feature = "behavior")]
        if self.cfg.behavior {
            let t = Instant::now();
            let n = crate::behavior::run(self);
            self.timings.insert("behavior".into(), t.elapsed().as_secs_f64());
            if n > 0 {
                let t = Instant::now();
                loop {
                    let n = self.propagate() + self.vtables() + self.unique_tokens(&ea, &eb, &allow);
                    if n == 0 {
                        break;
                    }
                }
                self.timings.insert("propagate2".into(), t.elapsed().as_secs_f64());
            }
        }
    }

    pub fn unmatched_a(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.a.funcs.len()).filter(|i| !self.a2b.contains_key(i))
    }
    pub fn unmatched_b(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.b.funcs.len()).filter(|i| !self.b2a.contains_key(i))
    }

    /// Accept a behavior match (used by the behavior module).
    pub fn accept_behavior(&mut self, x: usize, y: usize, inputs: usize) -> bool {
        self.accept(x, y, 0.7, "behavior", vec![format!("equal results on {inputs} random inputs")])
    }

    pub fn finish(&self, names_from: &str) -> MatchMap {
        let mut matches: Vec<MatchRec> = self
            .a2b
            .iter()
            .map(|(&x, &y)| {
                let p = &self.pairs[&x];
                let (fx, fy) = (&self.a.funcs[x], &self.b.funcs[y]);
                let name = if names_from == "a" { self.a.name_of(x) } else { self.b.name_of(y) };
                MatchRec {
                    a_addr: Addr(fx.entry),
                    b_addr: Addr(fy.entry),
                    name,
                    score: (p.score * 1000.0).round() / 1000.0,
                    kind: p.kind.clone(),
                    evidence: p.evidence.clone(),
                    status: (self.cfg.mode == Mode::Same)
                        .then(|| if fx.insn_hash == fy.insn_hash { "same" } else { "changed" }.to_string()),
                }
            })
            .collect();
        matches.sort_by_key(|m| m.a_addr.0);
        let mut timings = self.timings.clone();
        for (k, v) in &self.a.timings {
            timings.insert(format!("a.{k}"), *v);
        }
        for (k, v) in &self.b.timings {
            timings.insert(format!("b.{k}"), *v);
        }
        MatchMap {
            schema: 1,
            a: self.a.path.clone(),
            b: self.b.path.clone(),
            mode: self.cfg.mode,
            names_from: names_from.into(),
            a_functions: self.a.funcs.len(),
            b_functions: self.b.funcs.len(),
            matches,
            only_a: self.unmatched_a().map(|i| Addr(self.a.funcs[i].entry)).collect(),
            only_b: self.unmatched_b().map(|i| Addr(self.b.funcs[i].entry)).collect(),
            timings,
        }
    }
}
