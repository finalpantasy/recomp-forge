use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use recomp_forge::{doctor, render, tools, Options};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-forge", about = "Inspect a game binary, get the recomp-forge plan and commands, list the tools", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Identify a binary and print which tools apply and the commands to run (summary on stderr).
    Doctor {
        file: PathBuf,
        /// Also run a quick recomp-cfg pass for a real function count (PE and ELF).
        #[arg(long)]
        deep: bool,
        /// Skip the C++ RTTI scan (faster on very large binaries).
        #[arg(long)]
        no_rtti: bool,
        /// Print the report and plan as JSON on stdout.
        #[arg(long)]
        json: bool,
        /// Write the JSON to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// List every tool: purpose and when to use it (summary on stderr).
    Tools {
        /// Print a Markdown table on stdout instead.
        #[arg(long)]
        markdown: bool,
        /// Print the catalog as JSON on stdout.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Doctor { file, deep, no_rtti, json, output } => {
            let f = std::fs::File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            let map = unsafe { memmap2::Mmap::map(&f) }.with_context(|| format!("mapping {}", file.display()))?;
            let name = file.to_string_lossy().replace('\\', "/");
            let d = doctor(&map, &name, &Options { deep, no_rtti });
            if json || output.is_some() {
                let text = serde_json::to_string_pretty(&d)?;
                match &output {
                    Some(p) => std::fs::write(p, text)?,
                    None => println!("{text}"),
                }
            }
            eprint!("{}", render(&d));
        }
        Cmd::Tools { markdown, json } => {
            if json {
                let v: Vec<_> = tools::TOOLS
                    .iter()
                    .map(|t| serde_json::json!({"name": t.name, "group": t.group, "purpose": t.purpose, "when": t.when}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if markdown {
                print!("{}", tools::markdown());
            } else {
                eprint!("{}", tools::text());
            }
        }
    }
    Ok(())
}
