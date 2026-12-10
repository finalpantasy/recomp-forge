use anyhow::{bail, Context, Result};
use clap::Parser;
use recomp_core::{Addr, Image, Program};
use recomp_lift::{c_backend, lift_program, passes::AbiConfig, rust_backend};
use std::path::PathBuf;

/// Lift guest functions to C (default) or Rust source.
#[derive(Parser)]
#[command(name = "recomp-lift", version)]
struct Args {
    /// The guest binary (ELF or PE).
    binary: PathBuf,
    /// Program JSON (functions, blocks, jump tables) from recomp-cfg or an exporter.
    #[arg(long)]
    program: PathBuf,
    /// Output language: c or rust.
    #[arg(long, default_value = "c")]
    lang: String,
    /// Only these function entries (hex or decimal); repeatable.
    #[arg(long = "func")]
    func: Vec<String>,
    /// Output directory.
    #[arg(short = 'o', long = "out")]
    out: PathBuf,
    /// Skip the optimization passes.
    #[arg(long)]
    no_opt: bool,
    /// Treat every register as live at calls and returns (unknown calling convention).
    #[arg(long)]
    conservative_abi: bool,
}

fn main() -> Result<()> {
    let a = Args::parse();
    let img = Image::load(&a.binary)?;
    let prog = Program::load(&a.program)?;
    let select: Vec<u64> = a
        .func
        .iter()
        .map(|s| s.parse::<Addr>().map(|x| x.0).map_err(anyhow::Error::from))
        .collect::<Result<_>>()?;
    let abi = if a.conservative_abi {
        AbiConfig::conservative()
    } else {
        AbiConfig::default()
    };
    let (funcs, stats) = lift_program(&img, &prog, &select, !a.no_opt, &abi)?;
    std::fs::create_dir_all(&a.out).with_context(|| format!("creating {}", a.out.display()))?;
    match a.lang.as_str() {
        "c" => {
            std::fs::write(a.out.join("recomp_rt.h"), c_backend::RUNTIME_HEADER)?;
            std::fs::write(a.out.join("lifted.c"), c_backend::emit_unit(&funcs))?;
        }
        "rust" | "rs" => std::fs::write(a.out.join("lifted.rs"), rust_backend::emit_unit(&funcs))?,
        l => bail!("unknown --lang {l} (c or rust)"),
    }
    eprintln!("{}", stats.summary());
    Ok(())
}
