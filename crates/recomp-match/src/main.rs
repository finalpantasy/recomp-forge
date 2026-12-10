use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use recomp_match::{pair, MatchMap, Mode, PairOptions, SideOptions};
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
