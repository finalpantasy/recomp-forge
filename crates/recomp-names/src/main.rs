use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use recomp_core::{Image, Program};
use recomp_names::{analyze, Options};
use std::path::PathBuf;

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
    /// CSV `address,name,confidence,rule` for a Ghidra import script
    Ghidra,
    /// `addr name` lines
    Map,
}

#[derive(Parser)]
#[command(name = "recomp-names", version, about = "Name stripped functions from vtables, log and assert strings, import wrappers and signatures")]
struct Cli {
    binary: PathBuf,
    /// recomp-cfg program JSON
    #[arg(long)]
    program: PathBuf,
    #[arg(short, long)]
    output: PathBuf,
    #[arg(long, value_enum, default_value = "json")]
    format: Format,
    /// Drop names below this confidence
    #[arg(long, default_value_t = 0.3)]
    min_confidence: f32,
    /// recomp-sigs databases (rule 5)
    #[arg(long)]
    sigs: Vec<PathBuf>,
    /// Reuse a `recomp-rtti scan -o rtti.json` instead of rescanning the binary
    #[arg(long)]
    rtti: Option<PathBuf>,
    /// Skip the RTTI rules
    #[arg(long)]
    no_rtti: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let bytes = std::fs::read(&cli.binary).with_context(|| format!("reading {}", cli.binary.display()))?;
    let img = Image::parse(&bytes)?;
    let prog = Program::load(&cli.program)?;
    let rtti = match (&cli.rtti, cli.no_rtti) {
        (_, true) => None,
        (Some(p), _) => Some(serde_json::from_str::<recomp_rtti::model::Output>(&std::fs::read_to_string(p).with_context(|| p.display().to_string())?).with_context(|| format!("parsing {}", p.display()))?),
        (None, _) => recomp_rtti::scan(&bytes).ok(),
    };
    let mut dbs = Vec::new();
    for p in &cli.sigs {
        dbs.push(recomp_sigs::Db::load(p)?);
    }
    let out = analyze(&img, &prog, rtti.as_ref(), &dbs, &Options { min_confidence: cli.min_confidence });
    let text = match cli.format {
        Format::Json => out.to_json(),
        Format::Ghidra => out.to_ghidra_csv(),
        Format::Map => out.to_map(),
    };
    std::fs::write(&cli.output, text)?;
    eprint!("{}", out.summary());
    Ok(())
}
