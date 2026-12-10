use anyhow::{bail, Context, Result};
use clap::Parser;
use recomp_core::{Addr, Arch, Image, Program};
use recomp_coverage::scan::{scan, Supported};
use std::path::PathBuf;
use std::process::ExitCode;

/// Whole-binary instruction coverage scanner (AArch64, x86, x86-64).
#[derive(Parser)]
#[command(version)]
struct Args {
    /// PE / ELF image (or a raw code blob with --raw).
    image: PathBuf,
    /// Program JSON: decode only inside function blocks (accurate). Without it the scan is approximate.
    #[arg(long)]
    program: Option<PathBuf>,
    /// Treat the input as a raw executable blob of this architecture: aarch64, x86 or x86_64.
    #[arg(long)]
    raw: Option<String>,
    /// Base address for --raw (hex or decimal).
    #[arg(long, default_value = "0x1000")]
    base: String,
    /// Supported list: one mnemonic or encoding id per line, `#` comments, `mnemonic:*` wildcards.
    #[arg(long)]
    supported: Option<PathBuf>,
    /// Print the JSON report on stdout.
    #[arg(long)]
    json: bool,
    /// Write the JSON report to a file.
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
    /// Rows per table in the human summary.
    #[arg(long, default_value_t = 30)]
    top: usize,
}

fn run() -> Result<i32> {
    let a = Args::parse();
    let image = match &a.raw {
        Some(arch) => {
            let arch = match arch.to_ascii_lowercase().as_str() {
                "aarch64" | "arm64" => Arch::Aarch64,
                "x86" => Arch::X86,
                "x86_64" | "x86-64" | "x64" => Arch::X86_64,
                other => bail!("unknown --raw arch {other}"),
            };
            let base: Addr = a.base.parse().map_err(|e| anyhow::anyhow!("bad --base: {e}"))?;
            Image::from_raw(arch, base, std::fs::read(&a.image).with_context(|| a.image.display().to_string())?)
        }
        None => Image::load(&a.image)?,
    };
    let program = a.program.as_ref().map(Program::load).transpose()?;
    let mut report = scan(&image, program.as_ref())?;
    if let Some(p) = &a.supported {
        let text = std::fs::read_to_string(p).with_context(|| p.display().to_string())?;
        report.apply_supported(&Supported::parse(&text));
    }
    eprint!("{}", report.table(a.top));
    if a.json || a.output.is_some() {
        let j = serde_json::to_string_pretty(&report)?;
        if let Some(o) = &a.output {
            std::fs::write(o, &j)?;
        }
        if a.json {
            println!("{j}");
        }
    }
    Ok(report.exit_code())
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => ExitCode::from(c as u8),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
