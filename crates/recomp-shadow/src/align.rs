use crate::model::{Call, Log};
use serde::Serialize;
use std::collections::HashSet;

/// Calls that differ run to run (timing, ids): dropped from both sides before alignment.
pub const DEFAULT_NOISE: &[&str] = &[
    "gettimeofday", "clock_gettime", "time", "clock", "times", "nanosleep", "clock_nanosleep", "usleep", "sleep", "sched_yield",
    "getpid", "gettid", "syscall_insn", "pthread_self", "sched_getcpu", "getrusage", "__errno_location", "sched_getaffinity",
];

#[derive(Clone, Debug)]
pub struct Opts {
    pub ignore: HashSet<String>,
    /// Runs of one symbol at least this long collapse to one element (loop tolerance).
    pub loop_min: usize,
    /// Divergences to collect per thread pair.
    pub max_div: usize,
    /// Matching calls shown before a divergence.
    pub context: usize,
    /// `from=to` prefix rewrites applied to string arguments of each side.
    pub map_orig: Vec<(String, String)>,
    pub map_recomp: Vec<(String, String)>,
    /// `a=b`: treat recompiled symbol `a` as original symbol `b`.
    pub alias: Vec<(String, String)>,
    /// Resync search window (calls skipped on either side combined).
    pub window: usize,
    /// Numbers at or below this (or small negatives) are compared; larger ones are treated as addresses.
    pub scalar_max: u64,
    pub anchor_k: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            ignore: DEFAULT_NOISE.iter().map(|s| s.to_string()).collect(),
            loop_min: 16,
            max_div: 3,
            context: 3,
            map_orig: vec![],
            map_recomp: vec![],
            alias: vec![],
            window: 64,
            scalar_max: 0x1_0000,
            anchor_k: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub enum Kind {
    /// Different symbol at the same point.
    Symbol,
    /// The original makes calls the recompiled side skips.
    OrigOnly,
    /// The recompiled side makes calls the original does not.
    RecompOnly,
    /// Same symbol, different string argument.
    Str,
    /// Same symbol, different small return value.
    Ret,
    /// Same symbol, different small integer argument.
    Arg,
    /// The recompiled log ends while the original continues.
    RecompEnded,
    /// The original ends while the recompiled side continues.
    OrigEnded,
    /// No common call within the resync window.
    LostSync,
}

#[derive(Clone, Debug, Serialize)]
pub struct Divergence {
    pub kind: Kind,
    /// Index into the filtered per-side sequence.
    pub orig_pos: usize,
    pub recomp_pos: usize,
    /// Calls on each side at the divergence (at most 4).
    pub orig: Vec<Call>,
    pub recomp: Vec<Call>,
    pub run_orig: Vec<usize>,
    pub run_recomp: Vec<usize>,
    /// Symbols of the matching calls just before.
    pub context: Vec<String>,
    pub note: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ThreadReport {
    pub label: String,
    pub orig_tid: Option<u64>,
    pub recomp_tid: Option<u64>,
    pub orig_calls: usize,
    pub recomp_calls: usize,
    /// Original calls skipped to line up the start (init phase the recompiled log does not have).
    pub anchor_skip: usize,
    pub matched: usize,
    pub loop_run_mismatches: usize,
    pub divergences: Vec<Divergence>,
    pub orig_last: Option<Call>,
    pub recomp_last: Option<Call>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Report {
    pub notes: Vec<String>,
    pub threads: Vec<ThreadReport>,
}

#[derive(Clone, Debug)]
struct Item {
    call: Call,
    run: usize,
}

/// Calls that return a pointer: only NULL versus non-NULL is comparable.
const PTR_RET: &[&str] = &["fopen", "fopen64", "malloc", "calloc", "realloc", "dlopen", "dlsym", "getenv", "secure_getenv", "opendir", "getcwd", "realpath", "setlocale", "pthread_getspecific", "fdopen", "popen", "strstr", "strchr", "strrchr", "memchr"];

fn is_scalar(v: u64, max: u64) -> bool {
    v <= max || v >= u64::MAX - 0x1000
}

fn map_path(s: &str, maps: &[(String, String)]) -> String {
    for (from, to) in maps {
        if let Some(rest) = s.strip_prefix(from.as_str()) {
            return format!("{to}{rest}");
        }
    }
    s.to_string()
}

fn prepare(calls: &[&Call], o: &Opts, maps: &[(String, String)], aliases: &[(String, String)]) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    for c in calls {
        if o.ignore.contains(&c.sym) {
            continue;
        }
        let mut c = (*c).clone();
        for (a, b) in aliases {
            if &c.sym == a {
                c.sym = b.clone();
            }
        }
        for s in c.strs.values_mut() {
            *s = map_path(s, maps);
        }
        out.push(Item { call: c, run: 1 });
    }
    // Collapse long runs of one symbol.
    let mut res: Vec<Item> = Vec::new();
    let mut i = 0;
    while i < out.len() {
        let mut j = i + 1;
        while j < out.len() && out[j].call.sym == out[i].call.sym {
            j += 1;
        }
        if j - i >= o.loop_min {
            let mut it = out[i].clone();
            it.run = j - i;
            res.push(it);
        } else {
            res.extend(out[i..j].iter().cloned());
        }
        i = j;
    }
    res
}

fn detail(o: &Item, r: &Item, opts: &Opts) -> Option<(Kind, String)> {
    for (k, os) in &o.call.strs {
        if let Some(rs) = r.call.strs.get(k) {
            if os != rs {
                return Some((Kind::Str, format!("string arg {k} differs")));
            }
        }
    }
    for i in 0..6 {
        if let (Some(a), Some(b)) = (o.call.args[i], r.call.args[i]) {
            if o.call.strs.contains_key(&(i as u8)) || r.call.strs.contains_key(&(i as u8)) {
                continue;
            }
            if is_scalar(a, opts.scalar_max) && is_scalar(b, opts.scalar_max) && a != b {
                return Some((Kind::Arg, format!("arg {i} differs")));
            }
        }
    }
    if let (Some(a), Some(b)) = (o.call.ret, r.call.ret) {
        if PTR_RET.contains(&o.call.sym.as_str()) && (a == 0) != (b == 0) {
            return Some((Kind::Ret, if a == 0 { "original returns NULL, recompiled does not".into() } else { "recompiled returns NULL, original does not".into() }));
        }
        if is_scalar(a, opts.scalar_max) && is_scalar(b, opts.scalar_max) && a != b {
            return Some((Kind::Ret, "return value differs".into()));
        }
    }
    None
}

fn anchor(o: &[Item], r: &[Item], k: usize) -> Option<usize> {
    if r.is_empty() {
        return Some(0);
    }
    let mut k = k.min(r.len());
    loop {
        for j in 0..o.len().saturating_sub(k - 1) {
            if (0..k).all(|x| o[j + x].call.sym == r[x].call.sym) {
                return Some(j);
            }
        }
        if k <= 2 {
            return None;
        }
        k = (k / 2).max(2);
    }
}

fn syms_match(o: &[Item], r: &[Item], i: usize, j: usize, m: usize) -> bool {
    let (ro, rr) = (o.len() - i, r.len() - j);
    if ro == 0 || rr == 0 {
        return ro == 0 && rr == 0;
    }
    let n = m.min(ro).min(rr);
    // A near-end match with fewer calls than asked for must reach the end on both sides.
    if n < m && (ro != rr) {
        return false;
    }
    (0..n).all(|x| o[i + x].call.sym == r[j + x].call.sym)
}

fn resync(o: &[Item], r: &[Item], i: usize, j: usize, window: usize) -> Option<(usize, usize)> {
    for d in 1..=window {
        let mut cands: Vec<(usize, usize)> = (0..=d).map(|di| (di, d - di)).collect();
        cands.sort_by_key(|(a, b)| a.abs_diff(*b));
        for (di, dj) in cands {
            if i + di > o.len() || j + dj > r.len() {
                continue;
            }
            // Never "resync" by skipping nothing on one side and everything on the other unless the other ended.
            if syms_match(o, r, i + di, j + dj, 3) {
                return Some((di, dj));
            }
        }
    }
    None
}

fn align_pair(label: String, orig_calls: &[&Call], recomp_calls: &[&Call], opts: &Opts) -> ThreadReport {
    let o = prepare(orig_calls, opts, &opts.map_orig, &[]);
    let r = prepare(recomp_calls, opts, &opts.map_recomp, &opts.alias);
    let mut rep = ThreadReport {
        label,
        orig_tid: orig_calls.first().and_then(|c| c.tid),
        recomp_tid: recomp_calls.first().and_then(|c| c.tid),
        orig_calls: o.iter().map(|x| x.run).sum(),
        recomp_calls: r.iter().map(|x| x.run).sum(),
        anchor_skip: 0,
        matched: 0,
        loop_run_mismatches: 0,
        divergences: vec![],
        orig_last: orig_calls.last().map(|c| (*c).clone()),
        recomp_last: recomp_calls.last().map(|c| (*c).clone()),
    };
    let mut i = match anchor(&o, &r, opts.anchor_k) {
        Some(a) => a,
        None => {
            if !r.is_empty() && !o.is_empty() {
                rep.divergences.push(Divergence {
                    kind: Kind::LostSync,
                    orig_pos: 0,
                    recomp_pos: 0,
                    orig: o.iter().take(4).map(|x| x.call.clone()).collect(),
                    recomp: r.iter().take(4).map(|x| x.call.clone()).collect(),
                    run_orig: o.iter().take(4).map(|x| x.run).collect(),
                    run_recomp: r.iter().take(4).map(|x| x.run).collect(),
                    context: vec![],
                    note: "the first calls of the recompiled side do not occur anywhere in the original".into(),
                });
            }
            return rep;
        }
    };
    rep.anchor_skip = o[..i].iter().map(|x| x.run).sum();
    let mut j = 0usize;
    let mut hist: Vec<String> = Vec::new();
    let push_ctx = |h: &Vec<String>| h.iter().rev().take(opts.context).rev().cloned().collect::<Vec<_>>();
    while rep.divergences.len() < opts.max_div {
        if i >= o.len() && j >= r.len() {
            break;
        }
        if j >= r.len() {
            rep.divergences.push(Divergence {
                kind: Kind::RecompEnded,
                orig_pos: i,
                recomp_pos: j,
                orig: o[i..].iter().take(4).map(|x| x.call.clone()).collect(),
                recomp: vec![],
                run_orig: o[i..].iter().take(4).map(|x| x.run).collect(),
                run_recomp: vec![],
                context: push_ctx(&hist),
                note: format!("recompiled log ends after {} aligned calls; the original makes {} more", rep.matched, o.len() - i),
            });
            break;
        }
        if i >= o.len() {
            rep.divergences.push(Divergence {
                kind: Kind::OrigEnded,
                orig_pos: i,
                recomp_pos: j,
                orig: vec![],
                recomp: r[j..].iter().take(4).map(|x| x.call.clone()).collect(),
                run_orig: vec![],
                run_recomp: r[j..].iter().take(4).map(|x| x.run).collect(),
                context: push_ctx(&hist),
                note: format!("original log ends after {} aligned calls; the recompiled side makes {} more", rep.matched, r.len() - j),
            });
            break;
        }
        if o[i].call.sym == r[j].call.sym {
            if o[i].run != r[j].run {
                rep.loop_run_mismatches += 1;
            }
            if let Some((kind, note)) = detail(&o[i], &r[j], opts) {
                rep.divergences.push(Divergence {
                    kind,
                    orig_pos: i,
                    recomp_pos: j,
                    orig: vec![o[i].call.clone()],
                    recomp: vec![r[j].call.clone()],
                    run_orig: vec![o[i].run],
                    run_recomp: vec![r[j].run],
                    context: push_ctx(&hist),
                    note,
                });
            }
            hist.push(o[i].call.sym.clone());
            rep.matched += 1;
            // A loop on either side absorbs the same symbol on the other side whatever its length.
            if o[i].run > 1 || r[j].run > 1 {
                let s = o[i].call.sym.clone();
                i += 1;
                j += 1;
                while i < o.len() && o[i].call.sym == s {
                    i += 1;
                }
                while j < r.len() && r[j].call.sym == s {
                    j += 1;
                }
            } else {
                i += 1;
                j += 1;
            }
            continue;
        }
        match resync(&o, &r, i, j, opts.window) {
            Some((di, dj)) => {
                let kind = match (di, dj) {
                    (_, 0) => Kind::OrigOnly,
                    (0, _) => Kind::RecompOnly,
                    _ => Kind::Symbol,
                };
                rep.divergences.push(Divergence {
                    kind,
                    orig_pos: i,
                    recomp_pos: j,
                    orig: o[i..i + di.max(1).min(o.len() - i)].iter().take(4).map(|x| x.call.clone()).collect(),
                    recomp: r[j..j + dj.max(1).min(r.len() - j)].iter().take(4).map(|x| x.call.clone()).collect(),
                    run_orig: o[i..i + di.max(1).min(o.len() - i)].iter().take(4).map(|x| x.run).collect(),
                    run_recomp: r[j..j + dj.max(1).min(r.len() - j)].iter().take(4).map(|x| x.run).collect(),
                    context: push_ctx(&hist),
                    note: format!("{di} original call(s) vs {dj} recompiled call(s) before they line up again"),
                });
                i += di;
                j += dj;
            }
            None => {
                rep.divergences.push(Divergence {
                    kind: Kind::LostSync,
                    orig_pos: i,
                    recomp_pos: j,
                    orig: o[i..].iter().take(4).map(|x| x.call.clone()).collect(),
                    recomp: r[j..].iter().take(4).map(|x| x.call.clone()).collect(),
                    run_orig: o[i..].iter().take(4).map(|x| x.run).collect(),
                    run_recomp: r[j..].iter().take(4).map(|x| x.run).collect(),
                    context: push_ctx(&hist),
                    note: format!("no common call within {} calls", opts.window),
                });
                break;
            }
        }
    }
    rep
}

fn until_first_create<'a>(v: Vec<&'a Call>) -> Vec<&'a Call> {
    match v.iter().position(|c| c.sym == "pthread_create") {
        Some(p) => v[..=p].to_vec(),
        None => v,
    }
}

/// Align the two logs. Both attributed: thread k of the original (by first appearance) against thread k
/// of the recompiled run. Recompiled side unattributed (the loader's text log): the single-threaded
/// prefix up to the first `pthread_create` is compared main-thread to main-thread, then the whole
/// merged streams (workers interleave differently, so only the prefix is exact).
pub fn diff(orig: &Log, recomp: &Log, opts: &Opts) -> Report {
    let mut rep = Report::default();
    rep.notes.extend(orig.notes.iter().map(|n| format!("original: {n}")));
    rep.notes.extend(recomp.notes.iter().map(|n| format!("recompiled: {n}")));
    if !orig.attributed {
        rep.notes.push("original log has calls without thread ids: using one merged stream".into());
    }
    let ot = orig.threads();
    if recomp.attributed && orig.attributed {
        let rt = recomp.threads();
        for k in 0..ot.len().min(rt.len()) {
            let o = orig.thread_calls(ot[k]);
            let r = recomp.thread_calls(rt[k]);
            let label = if k == 0 { "main".to_string() } else { format!("thread #{k}") };
            rep.threads.push(align_pair(format!("{label} (orig tid {}, recompiled tid {})", ot[k], rt[k]), &o, &r, opts));
        }
        if ot.len() != rt.len() {
            rep.notes.push(format!("thread count differs: original {} vs recompiled {}", ot.len(), rt.len()));
        }
    } else {
        let main = ot.first().copied();
        let o_main: Vec<&Call> = match main {
            Some(t) => orig.thread_calls(t),
            None => orig.calls.iter().collect(),
        };
        let r_all: Vec<&Call> = recomp.calls.iter().collect();
        rep.notes.push("recompiled log carries no thread ids for most calls: prefix pass is exact (single thread), merged pass is approximate".into());
        rep.threads.push(align_pair(
            "main, single-threaded prefix (up to the first pthread_create)".into(),
            &until_first_create(o_main),
            &until_first_create(r_all.clone()),
            opts,
        ));
        let mut o_merged: Vec<&Call> = orig.calls.iter().collect();
        o_merged.sort_by_key(|c| c.seq);
        rep.threads.push(align_pair("all threads merged in call order (approximate)".into(), &o_merged, &r_all, opts));
    }
    rep
}
