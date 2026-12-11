//! Ranked mismatch report.

use crate::types::{FuncResult, Selection, Status};
use std::collections::BTreeMap;
use std::fmt::Write;

fn rank_key(r: &FuncResult) -> (u8, i64, usize, u64) {
    let class = match (r.status, r.tier()) {
        (Status::CandidateCrash | Status::CandidateHang, _) => 0,
        (Status::Mismatch, 1) => 1,
        (Status::Mismatch, _) => 2,
        (Status::Unhandled, _) => 3,
        (Status::Untestable, _) => 4,
        (Status::Clean, _) => 5,
    };
    let frac = if r.runs == 0 { 0 } else { (r.bad_t1.max(r.bad_t2) as i64 * 1000) / r.runs as i64 };
    (class, -frac, r.ninsn, r.entry)
}

/// Sort most severe first: crashes and hangs, tier-1 mismatches (higher failure rate, then
/// smaller function), tier-2 only, unhandled, untestable, clean.
pub fn rank(results: &mut [FuncResult]) {
    results.sort_by_key(rank_key);
}

pub fn render(results: &[FuncResult], sel: &Selection, run_line: &str) -> String {
    let mut rs: Vec<FuncResult> = results.to_vec();
    rank(&mut rs);
    let by = |f: &dyn Fn(&FuncResult) -> bool| rs.iter().filter(|r| f(r)).count();
    let t1 = by(&|r| r.status == Status::Mismatch && r.tier() == 1);
    let t2 = by(&|r| r.status == Status::Mismatch && r.tier() == 2);
    let mut o = String::new();
    let _ = writeln!(o, "# Lifted vs original: differential test\n");
    let _ = writeln!(o, "{run_line}\n");
    let _ = writeln!(o, "## Summary\n");
    let _ = writeln!(o, "| result | functions |\n|---|---|");
    for (name, n) in [
        ("tested", rs.len()),
        ("clean", by(&|r| r.status == Status::Clean)),
        ("tier-1 mismatch (return value, callee-saved, rsp, rip, xmm0-1, memory)", t1),
        ("tier-2 mismatch only (other caller-saved registers)", t2),
        ("lifted code crashed the worker", by(&|r| r.status == Status::CandidateCrash)),
        ("lifted code hung", by(&|r| r.status == Status::CandidateHang)),
        ("reached an unhandled instruction or hook", by(&|r| r.status == Status::Unhandled)),
        ("untestable (no input ran to the end in the original)", by(&|r| r.status == Status::Untestable)),
    ] {
        let _ = writeln!(o, "| {name} | {n} |");
    }
    let runs: u64 = rs.iter().map(|r| r.runs as u64).sum();
    let skipped: u64 = rs.iter().map(|r| (r.skipped_fault + r.skipped_limit) as u64).sum();
    let _ = writeln!(o, "\nInputs compared: {runs}. Inputs skipped because the original faulted or hit the instruction limit: {skipped}.\n");
    let _ = writeln!(o, "Flags are not compared (dead at a return by the System V ABI; the lifter models them lazily). x87 state, FS/GS, cpuid, syscalls, rdtsc and indirect calls are excluded from selection.\n");

    // Suspect mnemonics among tier-1 mismatches.
    let mut sus: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for r in rs.iter().filter(|r| r.status == Status::Mismatch && r.tier() == 1) {
        let k = r.suspect.as_ref().map(|s| s.mnemonic.as_str()).unwrap_or("(not attributed)");
        sus.entry(k).or_default().push(r.entry);
    }
    let mut sv: Vec<_> = sus.iter().collect();
    sv.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    let _ = writeln!(o, "## Suspect mnemonics (tier 1)\n\nThe suspect is the last original instruction that wrote the first differing location, so it marks where the wrong value is produced, not always the lifted op that is wrong.\n");
    let _ = writeln!(o, "| mnemonic | functions | example |\n|---|---|---|");
    for (m, v) in sv.iter().take(40) {
        let _ = writeln!(o, "| {m} | {} | {:#x} |", v.len(), v[0]);
    }

    // Exposure: how often each mnemonic appears in failing vs all tested functions.
    let failing: std::collections::HashSet<u64> =
        rs.iter().filter(|r| r.status == Status::Mismatch && r.tier() == 1).map(|r| r.entry).collect();
    let mut expo: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for t in &sel.tested {
        for m in &t.mnemonics {
            let e = expo.entry(m.as_str()).or_default();
            e.0 += 1;
            if failing.contains(&t.entry) {
                e.1 += 1;
            }
        }
    }
    let mut ev: Vec<_> = expo.iter().filter(|(_, (n, f))| *n >= 3 && *f > 0).collect();
    ev.sort_by(|a, b| {
        let (ra, rb) = (a.1 .1 as f64 / a.1 .0 as f64, b.1 .1 as f64 / b.1 .0 as f64);
        rb.partial_cmp(&ra).unwrap().then(b.1 .0.cmp(&a.1 .0))
    });
    let _ = writeln!(o, "\n## Mnemonic exposure\n\nMnemonics that occur in tier-1 failing functions, by share of the functions that contain them (at least 3 functions). A share near 1.0 on a mnemonic that is in many functions points at that op; a low share means the mnemonic is only along for the ride.\n");
    let _ = writeln!(o, "| mnemonic | functions | failing | share |\n|---|---|---|---|");
    for (m, (n, f)) in ev.iter().take(40) {
        let _ = writeln!(o, "| {m} | {n} | {f} | {:.2} |", *f as f64 / *n as f64);
    }

    let _ = writeln!(o, "\n## Ranked functions (first 150)\n");
    let _ = writeln!(o, "| entry | lvl | insns | bad/runs | status | first difference | suspect | repro (seed, input) |\n|---|---|---|---|---|---|---|---|");
    for r in rs.iter().filter(|r| r.status != Status::Clean).take(150) {
        let d = r.diffs.iter().find(|d| d.tier == r.tier().max(1)).or(r.diffs.first());
        let diff = d.map(|d| format!("{} want {} got {}", d.loc, d.expect, d.got)).unwrap_or_else(|| r.note.clone());
        let sus = r.suspect.as_ref().map(|s| format!("{:#x} `{}` ({})", s.addr, s.text, s.why)).unwrap_or_default();
        let rep = r.repro.map(|(s, k)| format!("{s}, {k}")).unwrap_or_default();
        let _ = writeln!(
            o,
            "| {:#x} | {} | {} | {}/{} | {:?} | {} | {} | {} |",
            r.entry, r.level, r.ninsn, r.bad_t1.max(r.bad_t2), r.runs, r.status, diff.replace('|', "/"), sus.replace('|', "/"), rep
        );
    }
    let _ = writeln!(o, "\n## Left out of selection\n\n| reason | functions in the program |\n|---|---|");
    for (k, n) in &sel.excluded {
        let _ = writeln!(o, "| {k} | {n} |");
    }
    o
}
