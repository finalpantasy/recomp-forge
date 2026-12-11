//! recomp-pcode: decode a raw guest code blob with a Ghidra Sleigh spec and translate it to
//! recomp-lift IR. `scan` sweeps every aligned address (coverage and throughput), `func`
//! translates one function and prints IR stats, optionally C.

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use recomp_pcode::{lower::Translator, Arch, Spec};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Scan,
    Func,
}

#[derive(Parser)]
#[command(about = "Sleigh p-code frontend: raw guest code to recomp-lift IR")]
struct Cli {
    /// Raw code bytes (a flat binary, or a section dumped from an ELF/DOL).
    file: PathBuf,
    /// mips32be, mips32le or ppc32be.
    #[arg(long)]
    arch: String,
    /// Ghidra install root (default: GHIDRA_INSTALL_DIR).
    #[arg(long)]
    ghidra: Option<PathBuf>,
    /// Load address of the first byte (hex).
    #[arg(long, default_value = "0", value_parser = parse_hex)]
    base: u64,
    /// Function entry for `func` (hex, default: base).
    #[arg(long, value_parser = parse_hex)]
    entry: Option<u64>,
    #[arg(long, value_enum, default_value = "scan")]
    mode: Mode,
    /// Run recomp-lift's passes (conservative ABI) in `func` mode.
    #[arg(long)]
    optimize: bool,
    /// Write C for the function (func mode) to this file.
    #[arg(long)]
    c: Option<PathBuf>,
    /// Machine-readable summary on stdout.
    #[arg(long)]
    json: bool,
}

fn parse_hex(s: &str) -> Result<u64, String> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let ghidra = cli
        .ghidra
        .clone()
        .or_else(recomp_pcode::ghidra_from_env)
        .context("pass --ghidra or set GHIDRA_INSTALL_DIR")?;
    let arch = Arch::parse(&cli.arch)?;
    let t0 = Instant::now();
    let spec = Spec::load(&ghidra, arch)?;
    let compile_s = t0.elapsed().as_secs_f64();
    let code = std::fs::read(&cli.file).with_context(|| format!("reading {}", cli.file.display()))?;
    let mut tr = Translator::new(&spec);
    match cli.mode {
        Mode::Scan => {
            let align = spec.sleigh.alignment.max(1) as usize;
            let t1 = Instant::now();
            let mut temps = 0u32;
            let mut off = 0usize;
            while off + align <= code.len() {
                let a = cli.base + off as u64;
                if let Some(d) = tr.decode(a, &code[off..code.len().min(off + 32)]) {
                    let _ = tr.lower(&d, &mut temps);
                } else {
                    tr.stats.undecodable += 1;
                }
                off += align;
            }
            let secs = t1.elapsed().as_secs_f64();
            let s = &tr.stats;
            let pct = 100.0 * s.translated as f64 / s.insns.max(1) as f64;
            eprintln!(
                "{}: spec compiled in {compile_s:.2}s; {} addresses, {} decoded, {} translated ({pct:.2}%), {} fallback, {:.0} insn/s",
                arch.name(),
                s.insns + s.undecodable,
                s.insns,
                s.translated,
                s.fallback,
                s.insns as f64 / secs
            );
            let mut reasons: Vec<_> = s.reasons.iter().collect();
            reasons.sort_by(|a, b| b.1.cmp(a.1));
            for (r, n) in reasons.iter().take(10) {
                eprintln!("  {n:>8}  {r}");
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "arch": arch.name(), "decoded": s.insns, "undecodable": s.undecodable,
                        "translated": s.translated, "fallback": s.fallback,
                        "insn_per_s": s.insns as f64 / secs, "reasons": s.reasons,
                        "opcodes_seen": s.opcodes_seen,
                    })
                );
            }
        }
        Mode::Func => {
            let entry = cli.entry.unwrap_or(cli.base);
            let mut out = tr.translate_func(&code, cli.base, entry, &format!("f_{entry:x}"));
            let before = out.func.op_count();
            if cli.optimize {
                recomp_lift::passes::optimize(&mut out.func, &recomp_lift::passes::AbiConfig::conservative());
            } else {
                recomp_lift::passes::sweep_temps(&mut out.func);
            }
            eprintln!(
                "{}: {} insns, {} blocks, {} ops ({} before passes), {} fallbacks, {} IR registers used",
                out.func.name,
                out.insns.len(),
                out.func.blocks.len(),
                out.func.op_count(),
                before,
                out.fallbacks.len(),
                tr.regs.used()
            );
            for (a, r) in out.fallbacks.iter().take(10) {
                eprintln!("  fallback {a:#x}: {r}");
            }
            if let Some(p) = &cli.c {
                let mut s = tr.regs.c_struct("GuestRegs");
                recomp_lift::c_backend::emit_function(&out.func, &Default::default(), &mut s);
                std::fs::write(p, s)?;
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "name": out.func.name, "insns": out.insns.len(), "blocks": out.func.blocks.len(),
                        "ops": out.func.op_count(), "fallbacks": out.fallbacks.len(),
                    })
                );
            }
        }
    }
    Ok(())
}
