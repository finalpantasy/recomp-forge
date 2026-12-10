use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_nx::elf::{section_infos, to_elf, ElfOptions, DEFAULT_BASE};
use recomp_nx::module::{LoadOpts, Module};
use recomp_nx::{containers, nca};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-nx", about = "Nintendo Switch NSO/NRO/PFS0/HFS0/NCA tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(&h.replace('_', ""), 16),
        None => t.parse(),
    }
    .map_err(|e| e.to_string())
}

#[derive(Subcommand)]
enum Cmd {
    /// Summarize an NSO/NRO/PFS0/HFS0 file (human text on stderr; JSON with --json or -o).
    Info {
        file: PathBuf,
        #[arg(long, value_parser = parse_u64, default_value_t = DEFAULT_BASE)]
        base: u64,
        #[arg(long)]
        json: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Do not fail on a bad segment hash.
        #[arg(long)]
        no_verify: bool,
    },
    /// Convert an NSO/NRO to an AArch64 ELF.
    ToElf {
        file: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long, value_parser = parse_u64, default_value_t = DEFAULT_BASE)]
        base: u64,
        /// Apply RELATIVE/GLOB_DAT/JUMP_SLOT/ABS64 relocations at the base.
        #[arg(long)]
        apply_relocs: bool,
        #[arg(long)]
        no_verify: bool,
    },
    /// Build an NSO from an AArch64 ELF (zero-based, e.g. linked with -shared).
    FromElf {
        file: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// LZ4-compress the segments.
        #[arg(long)]
        compress: bool,
    },
    /// Export sections and symbols as JSON.
    Export {
        file: PathBuf,
        #[arg(long, value_parser = parse_u64, default_value_t = DEFAULT_BASE)]
        base: u64,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        no_verify: bool,
    },
    /// List entries of a PFS0/HFS0 container.
    Ls {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Extract entries of a PFS0/HFS0 container.
    Extract {
        file: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// Only these entry names.
        names: Vec<String>,
    },
    /// Decrypt and list an NCA header with a keys file you supply (needs `header_key`).
    NcaInfo {
        file: PathBuf,
        #[arg(long)]
        keys: PathBuf,
    },
}

#[derive(Serialize)]
struct SymOut {
    name: String,
    addr: String,
    size: u64,
    imported: bool,
    exported: bool,
    kind: &'static str,
}

#[derive(Serialize)]
struct Report {
    format: recomp_nx::module::Kind,
    base: String,
    entry: String,
    build_id: String,
    bss_size: u32,
    sections: Vec<recomp_nx::elf::SectionInfo>,
    symbols: Vec<SymOut>,
    relocation_count: usize,
    assets: Vec<(String, u64, u64)>,
    warnings: Vec<String>,
}

fn load(p: &PathBuf, no_verify: bool) -> Result<Module> {
    let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    Module::from_bytes(&b, LoadOpts { verify: !no_verify })
}

fn report(m: &Module, base: u64) -> Report {
    let symbols = m
        .symbols()
        .into_iter()
        .map(|s| SymOut {
            name: s.name,
            addr: format!("{:#x}", if s.imported { 0 } else { base + s.value }),
            size: s.size,
            imported: s.imported,
            exported: s.exported,
            kind: match s.sym_type {
                2 => "function",
                1 => "data",
                _ => "unknown",
            },
        })
        .collect();
    Report {
        format: m.kind,
        base: format!("{base:#x}"),
        entry: format!("{:#x}", base + m.segments[0].mem_off as u64),
        build_id: recomp_nx::hex(&m.build_id),
        bss_size: m.bss_size,
        sections: section_infos(m, base),
        symbols,
        relocation_count: m.relocs().len(),
        assets: m.assets.clone(),
        warnings: m.warnings.clone(),
    }
}

fn emit(json: &impl Serialize, out: &Option<PathBuf>) -> Result<()> {
    let s = serde_json::to_string_pretty(json)?;
    match out {
        Some(p) => std::fs::write(p, s)?,
        None => println!("{s}"),
    }
    Ok(())
}

fn summary(r: &Report) {
    eprintln!("{:?} base {} entry {} build id {}", r.format, r.base, r.entry, r.build_id);
    for s in &r.sections {
        eprintln!("  {:<14} {:>12} {:>#8x} {}", s.name, s.vaddr, s.size, s.perms);
    }
    let imp = r.symbols.iter().filter(|s| s.imported).count();
    let exp = r.symbols.iter().filter(|s| s.exported).count();
    eprintln!("  {} dynamic symbols ({imp} imported, {exp} exported), {} relocations", r.symbols.len(), r.relocation_count);
    for w in &r.warnings {
        eprintln!("  warning: {w}");
    }
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Info { file, base, json, out, no_verify } => {
            let b = std::fs::read(&file)?;
            if let Some(k) = containers::detect(&b) {
                let c = containers::parse(&b)?;
                eprintln!("{k:?}: {} entries", c.entries.len());
                for e in &c.entries {
                    eprintln!("  {:<40} {:>12} bytes at {:#x}", e.name, e.size, e.offset);
                }
                if json || out.is_some() {
                    emit(&c, &out)?;
                }
                return Ok(());
            }
            let m = Module::from_bytes(&b, LoadOpts { verify: !no_verify })?;
            let r = report(&m, base);
            summary(&r);
            if json || out.is_some() {
                emit(&r, &out)?;
            }
        }
        Cmd::ToElf { file, out, base, apply_relocs, no_verify } => {
            let m = load(&file, no_verify)?;
            let r = to_elf(&m, &ElfOptions { base, apply_relocs })?;
            std::fs::write(&out, &r.bytes)?;
            eprintln!(
                "wrote {} ({} bytes, {} sections, {} relocations applied, {} skipped)",
                out.display(),
                r.bytes.len(),
                r.sections.len(),
                r.relocs_applied,
                r.relocs_skipped
            );
        }
        Cmd::FromElf { file, out, compress } => {
            let b = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let nso = recomp_nx::fromelf::build_nso(&b, &recomp_nx::fromelf::FromElfOpts { compress })?;
            std::fs::write(&out, &nso)?;
            eprintln!("wrote {} ({} bytes)", out.display(), nso.len());
        }
        Cmd::Export { file, base, out, no_verify } => {
            let m = load(&file, no_verify)?;
            let r = report(&m, base);
            summary(&r);
            emit(&r, &out)?;
        }
        Cmd::Ls { file, json } => {
            let b = std::fs::read(&file)?;
            let c = containers::parse(&b)?;
            if json {
                emit(&c, &None)?;
            } else {
                for e in &c.entries {
                    println!("{}\t{}\t{:#x}", e.name, e.size, e.offset);
                }
            }
        }
        Cmd::Extract { file, out, names } => {
            let b = std::fs::read(&file)?;
            let v = containers::extract(&b, &out, &names)?;
            eprintln!("extracted {} entries to {}", v.len(), out.display());
        }
        Cmd::NcaInfo { file, keys } => {
            let k = nca::parse_keys(&std::fs::read_to_string(&keys)?);
            let key = nca::header_key_from(&k)?;
            let b = std::fs::read(&file)?;
            if b.len() < 0xC00 {
                bail!("file too short for an NCA");
            }
            let info = nca::parse_header(&b, key)?;
            emit(&info, &None)?;
        }
    }
    Ok(())
}
