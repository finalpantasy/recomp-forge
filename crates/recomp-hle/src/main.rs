use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_hle::{codegen, imports, ipc, load_sigs};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-hle", about = "Generate HLE stub skeletons with logging")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// PE32 / PE32+ imports
    Pe(Common),
    /// AArch64 ELF (converted NSO) undefined symbols
    Nx(Common),
    /// x86-64 Linux ELF undefined dynamic symbols (System V ABI)
    Elf(Common),
    /// Switch IPC service catalog
    Ipc {
        catalog: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Print the parsed catalog as JSON and exit
        #[arg(long)]
        list: bool,
    },
}

#[derive(clap::Args)]
struct Common {
    input: PathBuf,
    /// User signature file (merged over the built-in starter)
    #[arg(long)]
    sigs: Option<PathBuf>,
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Print imports as JSON and exit
    #[arg(long)]
    list: bool,
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Pe(c) => run_imports(c, 0),
        Cmd::Nx(c) => run_imports(c, 1),
        Cmd::Elf(c) => run_imports(c, 2),
        Cmd::Ipc { catalog, out, list } => {
            let cat = ipc::Catalog::parse(&std::fs::read_to_string(&catalog)?)?;
            if list {
                println!("{}", serde_json::to_string_pretty(&cat)?);
                return Ok(());
            }
            let dir = out.context("-o <dir> is required")?;
            let o = codegen::gen_ipc(&cat);
            let fmt = codegen::write_output(&dir, &o)?;
            eprintln!("wrote {} files to {} (rustfmt: {fmt})", o.files.len(), dir.display());
            Ok(())
        }
    }
}

fn run_imports(c: Common, kind: u8) -> Result<()> {
    let data = std::fs::read(&c.input).with_context(|| c.input.display().to_string())?;
    let set = match kind { 1 => imports::parse_nx(&data)?, 2 => imports::parse_elf64(&data)?, _ => imports::parse_pe(&data)? };
    if c.list {
        println!("{}", serde_json::to_string_pretty(&set)?);
        return Ok(());
    }
    let Some(dir) = c.out else { bail!("-o <dir> is required") };
    let sigs = load_sigs(c.sigs.as_deref())?;
    let o = codegen::gen_stubs(&set, &sigs);
    let fmt = codegen::write_output(&dir, &o)?;
    eprintln!("{} imports, {} files in {} (rustfmt: {fmt})", set.imports.len(), o.files.len(), dir.display());
    Ok(())
}
