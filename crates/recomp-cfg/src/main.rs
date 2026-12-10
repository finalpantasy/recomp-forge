use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_cfg::{analyze, manifest::parse_addr, score, Manifest, Options};
use recomp_core::{Addr, Arch, Image, Program};
use std::path::PathBuf;

/// Function discovery and control-flow graphs (x86, x86-64, AArch64), written as Program JSON.
#[derive(Parser)]
#[command(name = "recomp-cfg", version, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// PE or ELF file (or a raw code blob with --raw).
    binary: Option<PathBuf>,
    /// Manual overrides: function, jumptable, tailcall, noreturn, data lines.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Write the Program JSON here (default: stdout).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Print counts and timing on stderr.
    #[arg(long)]
    stats: bool,
    /// Also seed functions from prologues found in code no function covers.
    #[arg(long)]
    scan_gaps: bool,
    /// Ignore the symbol table (use before `score`).
    #[arg(long)]
    no_symbols: bool,
    /// Do not seed functions from code pointers in instructions or data.
    #[arg(long)]
    no_pointer_seeds: bool,
    /// Treat the input as raw code of this architecture: x86, x86_64, aarch64.
    #[arg(long)]
    raw: Option<String>,
    /// Load address for --raw (hex or decimal).
    #[arg(long, default_value = "0")]
    base: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// Score a Program against the function ranges in a binary's symbols and DWARF.
    Score {
        program: PathBuf,
        /// The binary with symbols (the same build the program was made from).
        #[arg(long)]
        truth: PathBuf,
        /// List missed and extra function starts.
        #[arg(long)]
        list: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(Cmd::Score { program, truth, list }) = &cli.cmd {
        let p = Program::load(program)?;
        let bytes = std::fs::read(truth).with_context(|| format!("reading {}", truth.display()))?;
        let t = score::truth(&bytes)?;
        let s = score::score(&p, &t);
        println!("{s}");
        if *list {
            for (a, n) in &s.missed {
                println!("missed {a:#x} {n}");
            }
            for a in &s.extra {
                println!("extra  {a:#x}");
            }
            for (a, te, oe, n) in &s.range_diff {
                println!("range  {a:#x} true end {te:#x} ours {oe:#x} {n}");
            }
        }
        return Ok(());
    }
    let Some(binary) = &cli.binary else { bail!("give a binary to analyze, or `score`") };
    let img = match &cli.raw {
        Some(a) => {
            let arch = match a.as_str() {
                "x86" => Arch::X86,
                "x86_64" | "x64" => Arch::X86_64,
                "aarch64" | "arm64" => Arch::Aarch64,
                o => bail!("unknown --raw architecture `{o}` (x86, x86_64, aarch64)"),
            };
            let code = std::fs::read(binary).with_context(|| format!("reading {}", binary.display()))?;
            Image::from_raw(arch, Addr(parse_addr(&cli.base)?), code)
        }
        None => Image::load(binary)?,
    };
    let man = match &cli.manifest {
        Some(p) => Manifest::load(p)?,
        None => Manifest::default(),
    };
    let opts = Options { scan_gaps: cli.scan_gaps, ignore_symbols: cli.no_symbols, no_pointer_seeds: cli.no_pointer_seeds };
    let (prog, st) = analyze(&img, &man, &opts);
    match &cli.output {
        Some(p) => prog.save(p)?,
        None => println!("{}", prog.to_json()),
    }
    eprintln!(
        "recomp-cfg: {} functions, {} blocks, {} jump tables, {} unresolved indirect jumps, {:.3} s",
        st.functions,
        st.blocks,
        st.jump_tables,
        st.unresolved_indirect,
        st.elapsed.as_secs_f64()
    );
    if cli.stats {
        eprintln!("{st}");
    }
    Ok(())
}
