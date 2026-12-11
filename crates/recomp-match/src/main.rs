use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use recomp_match::{pair, MatchMap, Mode, PairOptions, Side, SideOptions};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-match", about = "Match functions between two builds and carry names across")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Match build A against build B and write the map.
    Pair {
        a: PathBuf,
        b: PathBuf,
        #[arg(long)]
        a_program: Option<String>,
        #[arg(long)]
        b_program: Option<String>,
        /// Take names from this side (a or b); default: the side with more names.
        #[arg(long)]
        names_from: Option<String>,
        /// same or cross; default: same when both builds use one container format.
        #[arg(long)]
        mode: Option<String>,
        /// Ignore A's (or B's) symbols, as if stripped.
        #[arg(long)]
        strip_a: bool,
        #[arg(long)]
        strip_b: bool,
        /// Skip behavioral matching.
        #[arg(long)]
        no_behavior: bool,
        /// recomp-sigs database for library names.
        #[arg(long)]
        sigs: Option<String>,
        #[arg(short, long)]
        o: PathBuf,
    },
    /// Spot-check random named matches: shared strings and agreeing callees.
    Verify {
        a: PathBuf,
        b: PathBuf,
        #[arg(short, long)]
        map: PathBuf,
        #[arg(long, default_value_t = 10)]
        n: usize,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Time behavior signatures for one build.
    BenchBehavior {
        a: PathBuf,
        #[arg(long, default_value_t = 24)]
        n: usize,
    },
    /// Summarize a map.
    Stats { map: PathBuf },
    /// Show the match record for an address of either side.
    Explain {
        addr: String,
        #[arg(short, long)]
        map: PathBuf,
    },
}

fn load(p: &PathBuf) -> Result<MatchMap> {
    Ok(serde_json::from_slice(&std::fs::read(p)?)?)
}

fn stats(m: &MatchMap) {
    eprintln!("A: {} ({} functions)", m.a, m.a_functions);
    eprintln!("B: {} ({} functions)", m.b, m.b_functions);
    eprintln!("mode {:?}, names from {}", m.mode, m.names_from);
    eprintln!("matched {} (only A {}, only B {})", m.matches.len(), m.only_a.len(), m.only_b.len());
    for (k, n) in m.by_kind() {
        eprintln!("  {k:<11} {n}");
    }
    let named = m.matches.iter().filter(|r| r.name.is_some()).count();
    let class = m.matches.iter().filter(|r| r.name.as_deref().is_some_and(|n| n.contains("::"))).count();
    eprintln!("named {named} (Class::method {class})");
    let changed = m.matches.iter().filter(|r| r.status.as_deref() == Some("changed")).count();
    if m.mode == Mode::Same {
        eprintln!("changed {changed}, same {}", m.matches.len() - changed);
    }
    for (k, v) in &m.timings {
        eprintln!("  time {k:<14} {v:.2} s");
    }
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Pair { a, b, a_program, b_program, names_from, mode, strip_a, strip_b, no_behavior, sigs, o } => {
            let mode = match mode.as_deref() {
                None => None,
                Some("same") => Some(Mode::Same),
                Some("cross") => Some(Mode::Cross),
                Some(x) => bail!("unknown mode {x}"),
            };
            let opts = PairOptions {
                a: SideOptions { strip: strip_a, program: a_program },
                b: SideOptions { strip: strip_b, program: b_program },
                mode,
                names_from,
                no_behavior,
                sigs,
            };
            let t = std::time::Instant::now();
            let mut m = pair(&a, &b, &opts)?;
            m.timings.insert("total".into(), t.elapsed().as_secs_f64());
            std::fs::write(&o, serde_json::to_vec_pretty(&m)?)?;
            stats(&m);
        }
        Cmd::Verify { a, b, map, n, seed } => {
            use rand::{seq::SliceRandom, SeedableRng};
            let m = load(&map)?;
            let (sa, sb) = rayon::join(|| Side::load(&a, &SideOptions::default()), || Side::load(&b, &SideOptions::default()));
            let (sa, sb) = (sa?, sb?);
            let a2b: std::collections::HashMap<u64, u64> = m.matches.iter().map(|r| (r.a_addr.0, r.b_addr.0)).collect();
            let mut named: Vec<_> = m.matches.iter().filter(|r| r.name.is_some()).collect();
            named.shuffle(&mut rand::rngs::StdRng::seed_from_u64(seed));
            let mut tally = [0usize; 3];
            for r in named.into_iter().take(n) {
                let (Some(&i), Some(&j)) = (sa.by_entry.get(&r.a_addr.0), sb.by_entry.get(&r.b_addr.0)) else { continue };
                let (fa, fb) = (&sa.funcs[i], &sb.funcs[j]);
                let strs = |f: &recomp_match::side::Func| f.tokens.iter().filter(|t| t.starts_with("s:")).cloned().collect::<std::collections::BTreeSet<_>>();
                let (ta, tb) = (strs(fa), strs(fb));
                let shared = ta.intersection(&tb).count();
                let cb: std::collections::HashSet<u64> = fb.callees.iter().map(|&c| sb.funcs[c].entry).collect();
                let mapped: Vec<u64> = fa.callees.iter().filter_map(|&c| a2b.get(&sa.funcs[c].entry).copied()).collect();
                let agree = mapped.iter().filter(|x| cb.contains(x)).count();
                // Doubtful: strings on both sides and none shared, strings on one side only (two or
                // more), matched callees and none agreeing, or sizes more than 4x apart.
                // Consistent: a shared string, or two or more agreeing callees covering at least half of
                // the matched ones, with sizes within 2x. Plausible: everything else.
                let ratio = fa.size.min(fb.size) as f64 / fa.size.max(fb.size).max(1) as f64;
                let doubtful = (!ta.is_empty() && !tb.is_empty() && shared == 0)
                    || (ta.len() >= 2 && tb.is_empty())
                    || (tb.len() >= 2 && ta.is_empty())
                    || (!mapped.is_empty() && agree == 0)
                    || ratio < 0.25;
                let consistent = !doubtful && ratio >= 0.5 && (shared > 0 || (agree >= 2 && agree * 2 >= mapped.len()));
                let class = if doubtful { 2 } else if consistent { 0 } else { 1 };
                tally[class] += 1;
                print!("[{}] ", ["consistent", "plausible", "doubtful"][class]);
                println!(
                    "{} kind={} strings a/b/shared {}/{}/{} callees a/b {}/{} mapped {} agree {} sizes {}/{}",
                    r.name.as_deref().unwrap_or(""), r.kind, ta.len(), tb.len(), shared,
                    fa.callees.len(), fb.callees.len(), mapped.len(), agree, fa.size, fb.size
                );
            }
            println!("verify: consistent {} plausible {} doubtful {}", tally[0], tally[1], tally[2]);
        }
        Cmd::BenchBehavior { a, n } => {
            let s = Side::load(&a, &SideOptions::default())?;
            recomp_match::behavior::bench(&s, n, 0x5eed);
        }
        Cmd::Stats { map } => stats(&load(&map)?),
        Cmd::Explain { addr, map } => {
            let m = load(&map)?;
            let a = u64::from_str_radix(addr.trim_start_matches("0x"), 16)?;
            let hits: Vec<_> = m.matches.iter().filter(|r| r.a_addr.0 == a || r.b_addr.0 == a).collect();
            if hits.is_empty() {
                let side = if m.only_a.iter().any(|x| x.0 == a) {
                    "only in A"
                } else if m.only_b.iter().any(|x| x.0 == a) {
                    "only in B"
                } else {
                    "not a function entry of either side"
                };
                println!("{addr}: unmatched ({side})");
            }
            for r in hits {
                println!("{}", serde_json::to_string_pretty(r)?);
            }
        }
    }
    Ok(())
}
