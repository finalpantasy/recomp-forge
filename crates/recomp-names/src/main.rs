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
    let mut fids = Vec::new();
    for p in &cli.sigs {
        let head = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        if head.starts_with(b"RFSG") {
            dbs.push(recomp_sigs::Db::load(p)?);
        } else {
            // FunctionID database: ours (RFID) or a Ghidra .fidb/.fidbf
            fids.push(recomp_sigs::fid::FidDb::load(p)?);
        }
    }
    let mut out = analyze(&img, &prog, rtti.as_ref(), &dbs, &Options { min_confidence: cli.min_confidence });
    if !fids.is_empty() {
        add_fid_names(&mut out, &fids, &img, &prog, cli.min_confidence);
    }
    let text = match cli.format {
        Format::Json => out.to_json(),
        Format::Ghidra => out.to_ghidra_csv(),
        Format::Map => out.to_map(),
    };
    std::fs::write(&cli.output, text)?;
    eprint!("{}", out.summary());
    Ok(())
}

/// Rule 5 for FunctionID databases: name functions that no other rule named.
fn add_fid_names(out: &mut recomp_names::NamesFile, fids: &[recomp_sigs::fid::FidDb], img: &Image, prog: &Program, min_conf: f32) {
    use std::collections::HashSet;
    let taken: HashSet<u64> = out.names.iter().map(|n| n.addr.0).chain(prog.functions.iter().filter(|f| f.name.is_some()).map(|f| f.entry.0)).collect();
    let mut used: HashSet<String> = out.names.iter().map(|n| n.name.clone()).collect();
    let starts: Vec<_> = prog.functions.iter().map(|f| f.entry).collect();
    let rep = recomp_sigs::fid::match_image(fids, img, &starts);
    let mut added = 0;
    for m in rep.matches.iter().filter(|m| m.confidence >= min_conf.max(0.5) && !taken.contains(&m.addr.0)) {
        let mut name = m.name.clone();
        if !used.insert(name.clone()) {
            name = format!("{}_{:x}", m.name, m.addr.0);
            used.insert(name.clone());
        }
        let ident: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
        out.names.push(recomp_names::Name { addr: m.addr, name, ident, confidence: m.confidence, rule: recomp_names::R_SIG.to_string(), evidence: m.evidence.clone(), alternatives: vec![] });
        added += 1;
    }
    out.names.sort_by_key(|n| n.addr.0);
    out.stats.named += added;
    let e = out.stats.by_rule.entry(recomp_names::R_SIG.to_string()).or_default();
    e.candidates += rep.matches.len();
    e.named += added;
    if out.stats.unnamed_functions > 0 {
        out.stats.share_of_unnamed = out.stats.named as f64 / out.stats.unnamed_functions as f64;
    }
}
