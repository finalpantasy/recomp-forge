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
    /// ELF (System V) inputs: apply the textbook caller-saved clobber set at calls (default: only the flags, safe under GCC -fipa-ra).
    #[arg(long)]
    sysv_strict: bool,
    /// x86-64 C: write protos.h, dispatch.c and N unit_NNNN.c files balanced by compile cost (plus one unit per big function) instead of lifted.c.
    #[arg(long, default_value_t = 0)]
    shards: usize,
    /// With --shards: a function of at least N emitted lines gets a unit of its own (0: off).
    #[arg(long, default_value_t = 5000)]
    big_fn_lines: usize,
    /// With --shards: compile big functions with `optnone, noinline`.
    #[arg(long)]
    big_fn_optnone: bool,
    /// With --shards: fast-build layout: per-unit declarations (protos.h stays tiny) and units chosen by a hash of the function address, so one changed function dirties one unit.
    #[arg(long)]
    stable_units: bool,
    /// With --shards: export these guest entries (comma list, hex or decimal) by name; repeatable.
    /// Every other function is hidden; the dispatch table is always exported.
    #[arg(long, value_delimiter = ',')]
    export: Vec<String>,
    /// With --shards: also export the program entry.
    #[arg(long)]
    export_entry: bool,
    /// With --shards: export every function (the pre-0.2 behavior; breaks the PE 65,535 name cap).
    #[arg(long)]
    export_all: bool,
    /// With --shards: also write a build file (`ninja`: build.ninja with a precompiled protos.h).
    #[arg(long)]
    emit_build: Option<String>,
    /// With --emit-build: the C compiler command.
    #[arg(long, default_value = "x86_64-w64-mingw32-clang")]
    build_cc: String,
    /// With --emit-build: compile flags.
    #[arg(long, default_value = "-O1 -w")]
    build_cflags: String,
    /// Lift and print statistics only; write no source.
    #[arg(long)]
    stats_only: bool,
    /// Print the N most frequent unhandled mnemonics (x86-64).
    #[arg(long, default_value_t = 0)]
    top_unhandled: usize,
}

/// True when the file starts with the ELF magic.
fn is_elf_file(p: &std::path::Path) -> bool {
    use std::io::Read;
    let mut h = [0u8; 4];
    std::fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut h))
        .map(|()| x64::is_elf(&h))
        .unwrap_or(false)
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
    } else if is_x64 && is_elf_file(&a.binary) {
        x64::sysv_abi(false, a.sysv_strict)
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
                let exports = if a.export_all {
                    c_backend::Exports::All
                } else {
                    let mut set: std::collections::BTreeSet<u64> =
                        std::collections::BTreeSet::new();
                    for s in &a.export {
                        set.insert(s.parse::<Addr>().map_err(anyhow::Error::from)?.0);
                    }
                    if a.export_entry {
                        set.insert(img.entry.0);
                    }
                    c_backend::Exports::Only(set)
                };
                let opts = c_backend::ShardOpts {
                    shards: a.shards,
                    big_fn_lines: a.big_fn_lines,
                    big_fn_optnone: a.big_fn_optnone,
                    exports,
                };
                let sh = if a.stable_units {
                    c_backend::emit_sharded_x64_stable(&funcs, &opts)
                } else {
                    c_backend::emit_sharded_x64_opts(&funcs, &opts)
                };
                std::fs::write(out.join("protos.h"), &sh.protos)?;
                std::fs::write(out.join("dispatch.c"), &sh.dispatch)?;
                for (i, u) in sh.units.iter().enumerate() {
                    std::fs::write(out.join(format!("unit_{i:04}.c")), u)?;
                }
                let big = sh.info.iter().filter(|u| u.big).count();
                let max = sh.info.iter().map(|u| u.cost).fold(0.0, f64::max);
                let mean =
                    sh.info.iter().map(|u| u.cost).sum::<f64>() / sh.info.len().max(1) as f64;
                eprintln!(
                    "units: {} ({} big-function), max cost {:.0}, mean {:.0}",
                    sh.info.len(),
                    big,
                    max,
                    mean
                );
                match a.emit_build.as_deref() {
                    None => {}
                    Some("ninja") => std::fs::write(
                        out.join("build.ninja"),
                        c_backend::ninja_build(
                            sh.units.len(),
                            &a.build_cc,
                            &a.build_cflags,
                            "lifted.dll",
                        ),
                    )?,
                    Some(o) => bail!("unknown --emit-build {o} (only: ninja)"),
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
        if std::env::var_os("LIFT_LIST_UNHANDLED").is_some() {
            for &at in &stats.unhandled_at {
                if let Some(i) = x64::decode_at(&img, at) {
                    eprintln!("  unhandled {at:#x}: {i}");
                }
            }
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
