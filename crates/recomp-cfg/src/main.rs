use anyhow::{bail, Context, Result};
use clap::Parser;
use recomp_cfg::{analyze, manifest::parse_addr, Manifest, Options};
use recomp_core::{Addr, Arch, Image};
use std::path::PathBuf;

/// Function discovery and control-flow graphs (x86, x86-64, AArch64), written as Program JSON.
#[derive(Parser)]
#[command(name = "recomp-cfg", version)]
struct Cli {
    /// PE or ELF file (or a raw code blob with --raw).
    binary: PathBuf,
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
    /// Treat the input as raw code of this architecture: x86, x86_64, aarch64.
    #[arg(long)]
    raw: Option<String>,
    /// Load address for --raw (hex or decimal).
    #[arg(long, default_value = "0")]
    base: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let img = match &cli.raw {
        Some(a) => {
            let arch = match a.as_str() {
                "x86" => Arch::X86,
                "x86_64" | "x64" => Arch::X86_64,
                "aarch64" | "arm64" => Arch::Aarch64,
                o => bail!("unknown --raw architecture `{o}` (x86, x86_64, aarch64)"),
            };
            let code = std::fs::read(&cli.binary).with_context(|| format!("reading {}", cli.binary.display()))?;
            Image::from_raw(arch, Addr(parse_addr(&cli.base)?), code)
        }
        None => Image::load(&cli.binary)?,
    };
    let man = match &cli.manifest {
        Some(p) => Manifest::load(p)?,
        None => Manifest::default(),
    };
    let (prog, st) = analyze(&img, &man, &Options { scan_gaps: cli.scan_gaps });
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
