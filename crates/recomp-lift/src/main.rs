use anyhow::{bail, Context, Result};
use clap::Parser;
use recomp_core::{Addr, Arch, Image, Program};
use recomp_lift::{c_backend, lift_program, passes::AbiConfig, rust_backend, x64};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

/// Lift guest functions to C (default) or Rust source.
#[derive(Parser)]
#[command(name = "recomp-lift", version)]
struct Args {
    /// The guest binary (ELF or PE).
    binary: PathBuf,
    /// Program JSON (functions, blocks, jump tables) from recomp-cfg or an exporter.
    #[arg(long)]
    program: PathBuf,
    /// Output language: c or rust (rust: AArch64 only).
    #[arg(long, default_value = "c")]
    lang: String,
    /// Only these function entries (hex or decimal); repeatable.
    #[arg(long = "func")]
    func: Vec<String>,
    /// Output directory (not needed with --stats-only).
    #[arg(short = 'o', long = "out")]
    out: Option<PathBuf>,
    /// Skip the optimization passes.
    #[arg(long)]
    no_opt: bool,
    /// Treat every register as live at calls and returns (unknown calling convention).
    #[arg(long)]
    conservative_abi: bool,
    /// x86-64 C: write protos.h and about N unit_NNNN.c files of similar size instead of lifted.c.
    #[arg(long, default_value_t = 0)]
    shards: usize,
    /// Lift and print statistics only; write no source.
    #[arg(long)]
    stats_only: bool,
    /// Print the N most frequent unhandled mnemonics (x86-64).
    #[arg(long, default_value_t = 0)]
    top_unhandled: usize,
}

fn main() -> Result<()> {
    let a = Args::parse();
    let t0 = Instant::now();
    let img = Image::load(&a.binary)?;
    let prog = Program::load(&a.program)?;
    let select: Vec<u64> = a
        .func
        .iter()
        .map(|s| s.parse::<Addr>().map(|x| x.0).map_err(anyhow::Error::from))
        .collect::<Result<_>>()?;
    let is_x64 = prog.arch == Arch::X86_64;
    let abi = if a.conservative_abi {
        AbiConfig::conservative()
    } else if is_x64 {
        x64::win64_abi(false)
    } else {
        AbiConfig::default()
    };
    let t1 = Instant::now();
    let (funcs, stats) = lift_program(&img, &prog, &select, !a.no_opt, &abi)?;
    let lift_s = t1.elapsed().as_secs_f64();
    if !a.stats_only {
        let Some(out) = &a.out else {
            bail!("-o <dir> is required unless --stats-only")
        };
        std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
        match (a.lang.as_str(), is_x64) {
            ("c", false) => {
                std::fs::write(out.join("recomp_rt.h"), c_backend::RUNTIME_HEADER)?;
                std::fs::write(out.join("lifted.c"), c_backend::emit_unit(&funcs))?;
            }
            ("c", true) if a.shards > 0 => {
                std::fs::write(out.join("recomp_rt.h"), c_backend::runtime_header_x64())?;
                let (p, units) = c_backend::emit_sharded_x64(&funcs, a.shards);
                std::fs::write(out.join("protos.h"), p)?;
                for (i, u) in units.iter().enumerate() {
                    std::fs::write(out.join(format!("unit_{i:04}.c")), u)?;
                }
            }
            ("c", true) => {
                std::fs::write(out.join("recomp_rt.h"), c_backend::runtime_header_x64())?;
                std::fs::write(out.join("lifted.c"), c_backend::emit_unit_x64(&funcs))?;
            }
            ("rust" | "rs", false) => {
                std::fs::write(out.join("lifted.rs"), rust_backend::emit_unit(&funcs))?
            }
            (l, _) => bail!("unknown or unsupported --lang {l} for this arch"),
        }
    }
    eprintln!("{}", stats.summary());
    if a.top_unhandled > 0 && is_x64 {
        let mut count: HashMap<String, usize> = HashMap::new();
        for &at in &stats.unhandled_at {
            let m = match x64::decode_at(&img, at) {
                Some(i) => format!("{:?}", i.mnemonic()).to_lowercase(),
                None => "(invalid)".into(),
            };
            *count.entry(m).or_default() += 1;
        }
        let mut v: Vec<_> = count.into_iter().collect();
        v.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        eprintln!("top unhandled mnemonics:");
        for (m, c) in v.iter().take(a.top_unhandled) {
            eprintln!("  {m:<16} {c}");
        }
    }
    eprintln!(
        "time: lift+passes {:.2} s, total {:.2} s",
        lift_s,
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}
