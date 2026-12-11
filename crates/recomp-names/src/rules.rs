//! The naming rules and the merge of their candidates.

use crate::scan::{scan_all, FnScan};
use crate::text::{c_ident, extract_name, log_like, pretty_function, read_cstr};
use crate::*;
use recomp_core::{Arch, EdgeKind, Function};
use recomp_rtti::model::Class;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

#[derive(Debug, Clone)]
struct Cand {
    addr: u64,
    name: String,
    conf: f32,
    rule: &'static str,
    rank: u8,
    evidence: String,
    /// Log and assert names carry no class; the vtable class may be prefixed.
    prefixable: bool,
}

fn key(c: &Cand) -> (u8, u32) {
    let q = (c.conf * 1000.0) as u32;
    if c.conf >= 0.55 {
        (c.rank + 1, q)
    } else {
        (0, q)
    }
}

fn trunc(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if s.chars().count() <= n {
        s
    } else {
        format!("{}...", s.chars().take(n).collect::<String>())
    }
}

struct SlotRef {
    ci: usize,
    vi: usize,
    idx: usize,
}

struct Graph {
    callers: HashMap<u64, Vec<u64>>,
    callees: HashMap<u64, Vec<u64>>,
}

fn graph(prog: &Program) -> Graph {
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut callees: HashMap<u64, Vec<u64>> = HashMap::new();
    for f in &prog.functions {
        for b in &f.blocks {
            for e in &b.edges {
                if matches!(e.kind, EdgeKind::Call | EdgeKind::TailCall | EdgeKind::NoReturnCall) {
                    if let Some(t) = e.target {
                        if t != f.entry {
                            callees.entry(f.entry.0).or_default().push(t.0);
                            callers.entry(t.0).or_default().push(f.entry.0);
                        }
                    }
                }
            }
        }
    }
    for v in callers.values_mut().chain(callees.values_mut()) {
        v.sort_unstable();
        v.dedup();
    }
    Graph { callers, callees }
}

fn fn_bytes(f: &Function) -> u64 {
    f.blocks.iter().map(|b| b.end.0 - b.start.0).sum()
}

pub fn run(img: &Image, prog: &Program, rtti: Option<&Rtti>, sigs: &[Db], opts: &Options) -> NamesFile {
    let t0 = Instant::now();
    let classes: &[Class] = rtti.map(|r| r.classes.as_slice()).unwrap_or(&[]);
    let mut vt_at: HashMap<u64, (usize, usize)> = HashMap::new();
    for (ci, c) in classes.iter().enumerate() {
        for (vi, v) in c.vtables.iter().enumerate() {
            vt_at.entry(v.address.0).or_insert((ci, vi));
        }
    }
    let x64 = prog.arch == Arch::X86_64;
    let scans: Vec<FnScan> = if x64 {
        scan_all(img, prog, vt_at.keys().copied().collect())
    } else {
        prog.functions.iter().map(|f| FnScan { entry: f.entry.0, ..Default::default() }).collect()
    };
    let seconds_scan = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();

    let idx: HashMap<u64, usize> = prog.functions.iter().enumerate().map(|(i, f)| (f.entry.0, i)).collect();
    let named = |a: u64| idx.get(&a).is_some_and(|&i| prog.functions[i].name.is_some());
    let g = graph(prog);
    let mut cands: Vec<Cand> = Vec::new();

    // ---- rule 1: vtable slots, constructors, destructors
    let mut slots: HashMap<u64, Vec<SlotRef>> = HashMap::new();
    let ti_idx: HashMap<u64, usize> = classes.iter().enumerate().map(|(i, c)| (c.typeinfo.0, i)).collect();
    for (ci, c) in classes.iter().enumerate() {
        for (vi, v) in c.vtables.iter().enumerate() {
            for (k, s) in v.slots.iter().enumerate() {
                if idx.contains_key(&s.0) && !named(s.0) {
                    slots.entry(s.0).or_default().push(SlotRef { ci, vi, idx: k });
                }
            }
        }
    }
    let mut anc: Vec<Option<HashSet<u64>>> = vec![None; classes.len()];
    fn ancestors(ci: usize, classes: &[Class], ti_idx: &HashMap<u64, usize>, memo: &mut Vec<Option<HashSet<u64>>>, depth: u32) -> HashSet<u64> {
        if let Some(s) = &memo[ci] {
            return s.clone();
        }
        let mut s = HashSet::new();
        if depth < 64 {
            for b in &classes[ci].bases {
                s.insert(b.typeinfo.0);
                if let Some(&bi) = ti_idx.get(&b.typeinfo.0) {
                    s.extend(ancestors(bi, classes, ti_idx, memo, depth + 1));
                }
            }
        }
        memo[ci] = Some(s.clone());
        s
    }
    let mut vfunc_class: HashMap<u64, usize> = HashMap::new();
    let mut fns_sorted: Vec<u64> = slots.keys().copied().collect();
    fns_sorted.sort_unstable();
    for &f in &fns_sorted {
        let refs = &slots[&f];
        let mut cis: Vec<usize> = refs.iter().map(|r| r.ci).collect();
        cis.sort_unstable();
        cis.dedup();
        let mut roots = Vec::new();
        for &ci in &cis {
            let derived = cis.iter().any(|&cj| cj != ci && ancestors(ci, classes, &ti_idx, &mut anc, 0).contains(&classes[cj].typeinfo.0));
            if !derived {
                roots.push(ci);
            }
        }
        if roots.is_empty() {
            roots = cis.clone();
        }
        let root = roots[0];
        let pick = refs
            .iter()
            .filter(|r| r.ci == root)
            .min_by_key(|r| (classes[r.ci].vtables[r.vi].offset_to_top != 0, r.idx))
            .unwrap();
        let vt = &classes[pick.ci].vtables[pick.vi];
        let name = if vt.offset_to_top == 0 {
            format!("{}::vfunc_{}", classes[root].name, pick.idx)
        } else {
            format!("{}::sub{}_vfunc_{}", classes[root].name, -vt.offset_to_top, pick.idx)
        };
        let conf = if roots.len() == 1 { if vt.offset_to_top == 0 { 0.9 } else { 0.7 } } else { 0.45 };
        let others = if roots.len() > 1 { format!("; also in unrelated class {}", classes[roots[1]].name) } else { String::new() };
        cands.push(Cand {
            addr: f,
            name,
            conf,
            rule: R_VFUNC,
            rank: 1,
            evidence: format!("slot {} of the vtable at {:#x} of {} (RTTI), in {} class vtable(s){}", pick.idx, vt.address.0, classes[root].name, cis.len(), others),
            prefixable: false,
        });
        vfunc_class.insert(f, root);
    }
    // constructors and destructors: functions that store a vtable address point
    let mut dtor_of: HashMap<u64, usize> = HashMap::new();
    for s in &scans {
        if s.vt_stores.is_empty() || named(s.entry) {
            continue;
        }
        let prim: Vec<usize> = s.vt_stores.iter().filter_map(|a| vt_at.get(a)).filter(|(ci, vi)| classes[*ci].vtables[*vi].offset_to_top == 0).map(|(ci, _)| *ci).collect();
        if prim.is_empty() {
            continue;
        }
        if let Some(r) = slots.get(&s.entry) {
            let x = prim[0];
            let own = r.iter().any(|r| r.ci == x);
            cands.push(Cand {
                addr: s.entry,
                name: format!("{}::dtor", classes[x].name),
                conf: if own { 0.85 } else { 0.6 },
                rule: R_DTOR,
                rank: 2,
                evidence: format!("stores the vtable of {} and is itself a virtual slot{}", classes[x].name, if own { " of that class" } else { "" }),
                prefixable: false,
            });
            dtor_of.insert(s.entry, x);
        } else {
            let x = *prim.last().unwrap();
            let mut d = prim.clone();
            d.sort_unstable();
            d.dedup();
            cands.push(Cand {
                addr: s.entry,
                name: format!("{}::ctor", classes[x].name),
                conf: if d.len() == 1 { 0.7 } else { 0.6 },
                rule: R_CTOR,
                rank: 2,
                evidence: format!("stores the vtable address point of {} ({} primary vtable store(s)) and is not a virtual slot", classes[x].name, prim.len()),
                prefixable: false,
            });
        }
    }
    // deleting destructors: the next slot after a dtor that calls it
    for (ci, c) in classes.iter().enumerate() {
        for v in c.vtables.iter().filter(|v| v.offset_to_top == 0) {
            for k in 1..v.slots.len() {
                let (prev, f) = (v.slots[k - 1].0, v.slots[k].0);
                if dtor_of.get(&prev) == Some(&ci) && !named(f) && g.callees.get(&f).is_some_and(|c| c.contains(&prev)) {
                    cands.push(Cand {
                        addr: f,
                        name: format!("{}::dtor_deleting", c.name),
                        conf: 0.8,
                        rule: R_DTOR,
                        rank: 2,
                        evidence: format!("slot {} of {} calls the destructor in slot {}", k, c.name, k - 1),
                        prefixable: false,
                    });
                }
            }
        }
    }

    // ---- rule 2: log and assert strings
    let mut loggers: Vec<Logger> = Vec::new();
    let mut logger_arg: HashMap<u64, usize> = HashMap::new();
    if x64 {
        let mut agg: HashMap<u64, [(u32, u32); 6]> = HashMap::new();
        for s in &scans {
            for c in &s.calls {
                let e = agg.entry(c.callee).or_insert([(0, 0); 6]);
                for k in 0..6 {
                    if c.args[k] != 0 {
                        e[k].0 += 1;
                        if read_cstr(img, c.args[k]).is_some_and(log_like) {
                            e[k].1 += 1;
                        }
                    }
                }
            }
        }
        let mut cs: Vec<Logger> = agg
            .iter()
            .filter_map(|(&a, e)| {
                let (k, &(tot, ll)) = e.iter().enumerate().max_by_key(|(_, v)| v.1)?;
                let nm = idx.get(&a).and_then(|&i| prog.functions[i].name.as_deref()).unwrap_or("");
                (ll >= 30 && ll * 2 >= tot && !nm.contains("assert")).then_some(Logger { addr: Addr(a), arg: k, calls: tot as usize, log_like: ll as usize })
            })
            .collect();
        cs.sort_by(|a, b| b.log_like.cmp(&a.log_like).then(a.addr.cmp(&b.addr)));
        cs.truncate(6);
        for l in &cs {
            logger_arg.insert(l.addr.0, l.arg);
        }
        loggers = cs;
    }
    for s in &scans {
        if named(s.entry) || logger_arg.contains_key(&s.entry) {
            continue;
        }
        // name -> (count, best conf, kind, string, logger)
        let mut votes: HashMap<String, (u32, f32, &'static str, String, u64)> = HashMap::new();
        for c in &s.calls {
            let callee_name = idx.get(&c.callee).and_then(|&i| prog.functions[i].name.as_deref()).unwrap_or("");
            if callee_name.starts_with("__assert_fail") || callee_name.starts_with("__assert_perror_fail") || callee_name == "__assert" {
                if let Some(p) = c.args[3].ne(&0).then(|| read_cstr(img, c.args[3])).flatten().and_then(pretty_function) {
                    let file = read_cstr(img, c.args[1]).unwrap_or("");
                    cands.push(Cand {
                        addr: s.entry,
                        name: p,
                        conf: 0.9,
                        rule: R_ASSERT,
                        rank: 4,
                        evidence: format!("__assert_fail function string at {:#x} (file \"{}\")", c.site, trunc(file, 60)),
                        prefixable: false,
                    });
                }
                continue;
            }
            if let Some(&k) = logger_arg.get(&c.callee) {
                if c.args[k] == 0 {
                    continue;
                }
                let Some(txt) = read_cstr(img, c.args[k]) else { continue };
                if let Some(e) = extract_name(txt) {
                    let v = votes.entry(e.name.clone()).or_insert((0, 0.0, e.kind, trunc(txt, 70), c.callee));
                    v.0 += 1;
                    if e.confidence > v.1 {
                        v.1 = e.confidence;
                        v.2 = e.kind;
                        v.3 = trunc(txt, 70);
                    }
                }
            }
        }
        if votes.is_empty() {
            continue;
        }
        let distinct = votes.len();
        let mut vs: Vec<_> = votes.into_iter().collect();
        vs.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(b.1 .1.partial_cmp(&a.1 .1).unwrap()).then(a.0.cmp(&b.0)));
        for (n, (cnt, conf, kind, txt, lg)) in vs.into_iter().take(2) {
            let mut c = (conf + 0.05 * (cnt - 1) as f32).min(0.95);
            if distinct >= 3 {
                c *= 0.7;
            }
            cands.push(Cand {
                addr: s.entry,
                prefixable: !n.contains("::"),
                name: n,
                conf: c,
                rule: R_LOG,
                rank: 3,
                evidence: format!("{} log call(s) carry this name ({} distinct name(s) in the function), logger {:#x}, {} form: \"{}\"", cnt, distinct, lg, kind, txt),
            });
        }
    }

    // ---- rule 3: thin forwarders to an import
    for f in &prog.functions {
        if f.name.is_some() || !f.jump_tables.is_empty() || f.blocks.len() > 3 {
            continue;
        }
        let mut targets: Vec<u64> = Vec::new();
        let mut indirect = false;
        for e in f.blocks.iter().flat_map(|b| &b.edges) {
            match e.kind {
                EdgeKind::Call | EdgeKind::TailCall | EdgeKind::NoReturnCall => targets.extend(e.target.map(|t| t.0)),
                EdgeKind::IndirectCall | EdgeKind::IndirectJump => indirect = true,
                _ => {}
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let ncalls = f.blocks.iter().flat_map(|b| &b.edges).filter(|e| matches!(e.kind, EdgeKind::Call | EdgeKind::TailCall | EdgeKind::NoReturnCall)).count();
        let stores = idx.get(&f.entry.0).map_or(0, |&i| scans[i].stores);
        if indirect || targets.len() != 1 || ncalls != 1 || stores != 0 {
            continue;
        }
        let Some(imp) = idx.get(&targets[0]).and_then(|&i| prog.functions[i].name.as_deref()).filter(|n| n.contains("@plt")) else { continue };
        let imp = imp.split('@').next().unwrap_or(imp);
        let bytes = fn_bytes(f);
        if bytes > 48 {
            continue;
        }
        let tail = f.blocks.iter().flat_map(|b| &b.edges).any(|e| e.kind == EdgeKind::TailCall);
        let conf = if !tail { 0.4 } else if bytes <= 16 { 0.85 } else if bytes <= 32 { 0.7 } else { 0.55 };
        cands.push(Cand {
            addr: f.entry.0,
            name: format!("wrap_{imp}"),
            conf,
            rule: R_WRAP,
            rank: 2,
            evidence: format!("{} bytes, one call target: import {}{}", bytes, imp, if tail { " (tail jump)" } else { "" }),
            prefixable: false,
        });
    }

    // ---- rule 5: library signatures
    if !sigs.is_empty() {
        let starts: Vec<Addr> = prog.functions.iter().filter(|f| f.name.is_none()).map(|f| f.entry).collect();
        for db in sigs {
            for m in recomp_sigs::match_image(db, img, Some(&starts)).matches {
                if m.confidence >= 0.5 && !named(m.addr.0) {
                    cands.push(Cand {
                        addr: m.addr.0,
                        name: m.name.clone(),
                        conf: m.confidence.min(0.99),
                        rule: R_SIG,
                        rank: 4,
                        evidence: format!("signature match, {} bytes, {} call(s) agree, {} disagree, {} ambiguous", m.length, m.calls_agree, m.calls_disagree, m.ambiguous),
                        prefixable: false,
                    });
                }
            }
        }
    }

    // ---- merge
    let mut stats = Stats { functions: prog.functions.len(), loggers, ..Default::default() };
    stats.unnamed_functions = prog.functions.iter().filter(|f| f.name.is_none()).count();
    for c in &cands {
        stats.by_rule.entry(c.rule.to_string()).or_default().candidates += 1;
    }
    let mut by_addr: HashMap<u64, Vec<Cand>> = HashMap::new();
    for c in cands {
        by_addr.entry(c.addr).or_default().push(c);
    }
    let mut win: HashMap<u64, (Cand, Vec<Alt>)> = HashMap::new();
    for (a, mut v) in by_addr {
        v.sort_by(|x, y| key(y).cmp(&key(x)).then(x.name.cmp(&y.name)));
        let mut best = v.remove(0);
        if best.prefixable {
            if let Some(&ci) = vfunc_class.get(&a) {
                best.name = format!("{}::{}", classes[ci].name, best.name);
                best.evidence.push_str(&format!("; class from vtable of {}", classes[ci].name));
                best.conf *= 0.95;
            }
        }
        let alts = v.iter().map(|c| Alt { name: c.name.clone(), confidence: c.conf, rule: c.rule.to_string() }).collect();
        win.insert(a, (best, alts));
    }

    // ---- rule 4: propagation from confident neighbors (one step, never from propagated names)
    let mut sref: HashMap<u64, u32> = HashMap::new();
    for s in &scans {
        for a in &s.strs {
            *sref.entry(*a).or_default() += 1;
        }
    }
    let distinctive = |s: &FnScan| -> Option<String> {
        s.strs.iter().filter(|a| sref.get(a) == Some(&1)).filter_map(|&a| read_cstr(img, a)).find(|t| t.len() >= 12 && t.contains(' ') || t.len() >= 20).map(|t| trunc(t, 60))
    };
    let taken: HashSet<u64> = scans.iter().flat_map(|s| s.taken.iter().copied()).collect();
    let mut prop: Vec<Cand> = Vec::new();
    for s in &scans {
        let a = s.entry;
        if named(a) || win.contains_key(&a) || taken.contains(&a) || slots.contains_key(&a) {
            continue;
        }
        let Some(d) = distinctive(s) else { continue };
        let src = |n: u64| win.get(&n).filter(|(c, _)| c.conf >= 0.75 && c.rule != R_WRAP && c.rule != R_PROP);
        let callers = g.callers.get(&a).map(|v| v.as_slice()).unwrap_or(&[]);
        let callees = g.callees.get(&a).map(|v| v.as_slice()).unwrap_or(&[]);
        if callers.len() == 1 {
            if let Some((n, _)) = src(callers[0]) {
                prop.push(Cand {
                    addr: a,
                    name: format!("{}_helper", n.name),
                    conf: (n.conf * 0.5).min(0.35),
                    rule: R_PROP,
                    rank: 0,
                    evidence: format!("only caller is {} ({:#x}); distinctive string \"{}\"", n.name, callers[0], d),
                    prefixable: false,
                });
                continue;
            }
        }
        if callees.len() == 1 && g.callers.get(&callees[0]).is_some_and(|c| c.len() == 1) {
            if let Some((n, _)) = src(callees[0]) {
                prop.push(Cand {
                    addr: a,
                    name: format!("{}_caller", n.name),
                    conf: (n.conf * 0.4).min(0.3),
                    rule: R_PROP,
                    rank: 0,
                    evidence: format!("only callee is {} ({:#x}), which has no other caller; distinctive string \"{}\"", n.name, callees[0], d),
                    prefixable: false,
                });
            }
        }
    }
    for c in prop {
        stats.by_rule.entry(R_PROP.to_string()).or_default().candidates += 1;
        win.insert(c.addr, (c, Vec::new()));
    }

    // ---- unique names, output
    let mut order: Vec<u64> = win.keys().copied().collect();
    order.sort_unstable();
    let mut seen: HashMap<String, u32> = HashMap::new();
    let mut names = Vec::new();
    for a in order {
        let (c, alts) = win.remove(&a).unwrap();
        let n = seen.entry(c.name.clone()).or_insert(0);
        *n += 1;
        let (name, conf) = if *n == 1 {
            (c.name.clone(), c.conf)
        } else {
            let pen = if matches!(c.rule, R_LOG | R_ASSERT | R_PROP) { 0.7 } else { 1.0 };
            (format!("{}_{}", c.name, n), c.conf * pen)
        };
        if conf < opts.min_confidence {
            continue;
        }
        stats.by_rule.entry(c.rule.to_string()).or_default().named += 1;
        names.push(Name { addr: Addr(a), ident: c_ident(&name), name, confidence: (conf * 100.0).round() / 100.0, rule: c.rule.to_string(), evidence: c.evidence, alternatives: alts });
    }
    // identifiers must be unique too (sanitising can merge names)
    let mut ids: HashMap<String, u32> = HashMap::new();
    for n in &mut names {
        let k = ids.entry(n.ident.clone()).or_insert(0);
        *k += 1;
        if *k > 1 {
            n.ident = format!("{}_{:x}", n.ident, n.addr.0);
        }
    }
    stats.named = names.len();
    stats.share_of_unnamed = if stats.unnamed_functions == 0 { 0.0 } else { names.len() as f64 / stats.unnamed_functions as f64 };
    stats.seconds_scan = seconds_scan;
    stats.seconds_rules = t1.elapsed().as_secs_f64();
    NamesFile { schema: SCHEMA, tool: format!("recomp-names {}", env!("CARGO_PKG_VERSION")), arch: prog.arch, stats, names }
}
