use anyhow::Result;
use clap::{Parser, Subcommand};
use recomp_tables::{compare, layout, load, scan, Options};
use std::path::PathBuf;

/// Mine name -> offset -> type registration tables from a binary and print them as struct layouts.
#[derive(Parser)]
#[command(name = "recomp-tables", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Find tables and print a summary (stderr) and, with --json or -o, the full report.
    Scan {
        binary: PathBuf,
        /// Fewest rows (or registration calls) that make a table.
        #[arg(long, default_value_t = 3)]
        min_rows: usize,
        /// Print the full report as JSON on stdout.
        #[arg(long)]
        json: bool,
        /// Write the full report as JSON to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Print every table as a struct: `name @ offset : type-id`, sorted by offset.
    Layout {
        binary: PathBuf,
        #[arg(long, default_value_t = 3)]
        min_rows: usize,
    },
    /// Count how many table names (and name+offset pairs) two builds share.
    Compare {
        a: PathBuf,
        b: PathBuf,
        #[arg(long, default_value_t = 3)]
        min_rows: usize,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Scan { binary, min_rows, json, output } => {
            let img = load(&binary)?;
            let rep = scan(&img, &Options { min_rows });
            eprintln!("{}", rep.summary());
            if json || output.is_some() {
                let text = serde_json::to_string(&rep)?;
                match output {
                    Some(p) => std::fs::write(p, text)?,
                    None => println!("{text}"),
                }
            }
        }
        Cmd::Layout { binary, min_rows } => {
            let img = load(&binary)?;
            let rep = scan(&img, &Options { min_rows });
            print!("{}", layout(&rep));
            eprintln!("{}", rep.summary());
        }
        Cmd::Compare { a, b, min_rows } => {
            let o = Options { min_rows };
            let ra = scan(&load(&a)?, &o);
            let rb = scan(&load(&b)?, &o);
            eprintln!("{}", compare(&ra, &rb));
        }
    }
    Ok(())
}
