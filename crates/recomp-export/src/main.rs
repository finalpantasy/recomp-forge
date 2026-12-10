use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use recomp_core::Program;
use recomp_export::{diff, names, rea, GHIDRA_APPLY_SCRIPT, GHIDRA_SCRIPT};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-export", version, about = "Import Ghidra/REA analysis into Program JSON; diff and merge analyses")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Which {
    Export,
    Apply,
}

#[derive(Clone, Copy, ValueEnum)]
enum Side {
    A,
    B,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run REA on a binary and write Program JSON.
    Rea {
        binary: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// REA executable (default: rea.cmd on Windows, rea elsewhere, or $REA_CMD).
        #[arg(long)]
        rea: Option<String>,
        /// Parallel REA function calls.
        #[arg(short, long, default_value_t = 2)]
        jobs: usize,
    },
    /// Compare two Program JSON files.
    Diff {
        a: PathBuf,
        b: PathBuf,
        /// Print the diff as JSON on stdout (summary still goes to stderr).
        #[arg(long)]
        json: bool,
    },
    /// Union two Program JSON files.
    Merge {
        a: PathBuf,
        b: PathBuf,
        #[arg(long, value_enum)]
        prefer: Side,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Merge names from sigs, rtti, tables and a match map into one names.json.
    Names {
        /// recomp-sigs match JSON.
        #[arg(long)]
        sigs: Option<PathBuf>,
        #[arg(long, default_value_t = 0.9)]
        min_confidence: f64,
        /// recomp-rtti scan JSON.
        #[arg(long)]
        rtti: Option<PathBuf>,
        /// recomp-tables JSON.
        #[arg(long)]
        tables: Option<PathBuf>,
        /// A match map: list of {addr, name, score}.
        #[arg(long = "match")]
        match_map: Option<PathBuf>,
        /// Source priority for ties, strongest first.
        #[arg(long, default_value = "sigs,rtti,match,tables")]
        priority: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Print a bundled Ghidra script (export or apply), or write it to a directory.
    GhidraScript {
        /// Which script: export (default) or apply.
        #[arg(value_enum, default_value = "export")]
        which: Which,
        /// Print the Java source to stdout.
        #[arg(long)]
        print: bool,
        /// Write ExportRecompForge.java into this directory and print its path.
        #[arg(long)]
        install: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Rea { binary, output, rea: cmd, jobs } => {
            let cmd = cmd.or_else(|| std::env::var("REA_CMD").ok()).unwrap_or_else(|| if cfg!(windows) { "rea.cmd".into() } else { "rea".into() });
            let p = rea::import(&cmd, &binary, jobs)?;
            p.save(&output)?;
            eprintln!("rea: {} functions, {} blocks -> {}", p.functions.len(), p.functions.iter().map(|f| f.blocks.len()).sum::<usize>(), output.display());
        }
        Cmd::Diff { a, b, json } => {
            let d = diff::diff(&Program::load(a)?, &Program::load(b)?);
            if json {
                println!("{}", d.to_json());
                eprint!("{}", d.human().lines().last().unwrap_or("").to_string() + "\n");
            } else {
                print!("{}", d.human());
            }
        }
        Cmd::Merge { a, b, prefer, output } => {
            let m = diff::merge(&Program::load(a)?, &Program::load(b)?, if matches!(prefer, Side::A) { diff::Prefer::A } else { diff::Prefer::B });
            m.save(&output)?;
            eprintln!("merge: {} functions -> {}", m.functions.len(), output.display());
        }
        Cmd::Names { sigs, min_confidence, rtti, tables, match_map, priority, output } => {
            let read = |p: &PathBuf| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()));
            let mut all = Vec::new();
            if let Some(p) = &sigs {
                all.extend(names::from_sigs(&read(p)?, min_confidence)?);
            }
            if let Some(p) = &rtti {
                all.extend(names::from_rtti(&read(p)?)?);
            }
            if let Some(p) = &tables {
                all.extend(names::from_tables(&read(p)?)?);
            }
            if let Some(p) = &match_map {
                all.extend(names::from_match_map(&read(p)?)?);
            }
            if all.is_empty() {
                bail!("no input given or nothing passed the filters (use --sigs, --rtti, --tables, --match)");
            }
            let n = names::merge(all, &names::parse_priority(&priority)?);
            std::fs::write(&output, n.to_json()).with_context(|| format!("writing {}", output.display()))?;
            eprint!("{}", n.summary());
            eprintln!("wrote {}", output.display());
        }
        Cmd::GhidraScript { which, print, install } => {
            let (file, src) = match which {
                Which::Export => ("ExportRecompForge.java", GHIDRA_SCRIPT),
                Which::Apply => ("ApplyRecompForge.java", GHIDRA_APPLY_SCRIPT),
            };
            if let Some(dir) = install {
                std::fs::create_dir_all(&dir)?;
                let p = dir.join(file);
                std::fs::write(&p, src).with_context(|| format!("writing {}", p.display()))?;
                println!("{}", p.display());
            } else {
                let _ = print;
                print!("{src}");
            }
        }
    }
    Ok(())
}
