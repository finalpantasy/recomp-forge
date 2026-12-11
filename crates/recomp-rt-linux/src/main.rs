use clap::Parser;
use recomp_rt_linux::{resolve, Kind};

/// Classify the imports of an ELF (recomp-hle `imports.json`) as forwarded, stubbed or missing.
#[derive(Parser)]
struct Args {
    /// imports.json written by `recomp-hle elf`
    imports: std::path::PathBuf,
    /// Print the names that are neither forwarded nor stubbed.
    #[arg(long)]
    list_missing: bool,
}

fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&a.imports)?)?;
    let names: Vec<&str> = v["imports"]
        .as_array()
        .map(|x| x.iter().filter_map(|i| i["name"].as_str()).collect())
        .unwrap_or_default();
    let (mut f, mut s, mut m) = (0, 0, Vec::new());
    for n in &names {
        match resolve(n).0 {
            Kind::Forwarded => f += 1,
            Kind::Stubbed => s += 1,
            Kind::Missing => m.push(*n),
        }
    }
    eprintln!("imports {}: forwarded {f}, stubbed {s}, missing {}", names.len(), m.len());
    if a.list_missing {
        for n in &m {
            println!("{n}");
        }
    }
    Ok(())
}
