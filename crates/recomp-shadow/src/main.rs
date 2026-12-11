use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_shadow::{align, parse, report};
use std::collections::BTreeMap;

#[derive(Parser)]
#[command(name = "recomp-shadow", about = "Shadow oracle: diff the original binary's library calls against the recompiled loader's, per thread")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Align two logs and print the first divergences.
    Diff {
        /// Original run, JSONL from the LD_AUDIT logger.
        orig: String,
        /// Recompiled run: the loader's text log or a JSONL with the same schema.
        recomp: String,
        /// Divergences to show per thread pair.
        #[arg(short = 'n', long, default_value_t = 3)]
        max: usize,
        /// Extra symbols to ignore (comma list), added to the built-in timing/id noise list.
        #[arg(long, value_delimiter = ',')]
        ignore: Vec<String>,
        /// Do not ignore the built-in noise symbols.
        #[arg(long)]
        no_default_noise: bool,
        /// Runs of one symbol at least this long collapse into one loop element.
        #[arg(long, default_value_t = 16)]
        loop_min: usize,
        /// Rewrite a path prefix on the original side, FROM=TO (repeatable).
        #[arg(long)]
        map_orig: Vec<String>,
        /// Rewrite a path prefix on the recompiled side, FROM=TO (repeatable).
        #[arg(long)]
        map_recomp: Vec<String>,
        /// Treat recompiled symbol A as original symbol B, A=B (repeatable).
        #[arg(long)]
        alias: Vec<String>,
        /// Calls of context before each divergence.
        #[arg(long, default_value_t = 3)]
        context: usize,
        /// Write the report as JSON to this file ('-' for stdout).
        #[arg(long)]
        json: Option<String>,
        /// Read at most this many calls from each JSONL log.
        #[arg(long, default_value_t = 3_000_000)]
        limit: usize,
    },
    /// Per-thread call counts, top symbols and the last calls of one log.
    Summary {
        log: String,
        #[arg(long, default_value_t = 3_000_000)]
        limit: usize,
    },
}

fn pairs(v: &[String]) -> Result<Vec<(String, String)>> {
    v.iter()
        .map(|s| s.split_once('=').map(|(a, b)| (a.to_string(), b.to_string())).with_context(|| format!("expected FROM=TO, got {s:?}")))
        .collect()
}

fn load(p: &str, limit: usize) -> Result<recomp_shadow::model::Log> {
    parse::load_path(p, limit)
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Diff { orig, recomp, max, ignore, no_default_noise, loop_min, map_orig, map_recomp, alias, context, json, limit } => {
            let mut o = align::Opts { max_div: max, loop_min, context, ..Default::default() };
            if no_default_noise {
                o.ignore.clear();
            }
            o.ignore.extend(ignore);
            o.map_orig = pairs(&map_orig)?;
            o.map_recomp = pairs(&map_recomp)?;
            o.alias = pairs(&alias)?;
            let (a, b) = (load(&orig, limit)?, load(&recomp, limit)?);
            let rep = align::diff(&a, &b, &o);
            eprint!("{}", report::render(&rep));
            if let Some(j) = json {
                let s = serde_json::to_string_pretty(&rep)?;
                if j == "-" {
                    println!("{s}");
                } else {
                    std::fs::write(&j, s)?;
                }
            }
            Ok(())
        }
        Cmd::Summary { log, limit } => {
            let l = load(&log, limit)?;
            if l.calls.is_empty() {
                bail!("no calls in {log}");
            }
            for n in &l.notes {
                eprintln!("note: {n}");
            }
            let mut per: BTreeMap<Option<u64>, (usize, BTreeMap<&str, usize>)> = BTreeMap::new();
            for c in &l.calls {
                let e = per.entry(c.tid).or_default();
                e.0 += 1;
                *e.1.entry(&c.sym).or_default() += 1;
            }
            for (t, (n, syms)) in per {
                let mut v: Vec<_> = syms.into_iter().collect();
                v.sort_by(|a, b| b.1.cmp(&a.1));
                let top: Vec<String> = v.iter().take(6).map(|(s, c)| format!("{s} x{c}")).collect();
                let last = l.calls.iter().rev().find(|c| c.tid == t).map(|c| c.render()).unwrap_or_default();
                eprintln!("thread {}: {n} calls; top: {}; last: {last}", t.map_or("?".into(), |t| t.to_string()), top.join(", "));
            }
            Ok(())
        }
    }
}
