use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use recomp_core::{Addr, Program};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "recomp-rtti",
    about = "Recover C++ classes, bases and vtables from MSVC / Itanium RTTI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Common {
    /// PE, ELF or Mach-O binary
    binary: PathBuf,
    /// recomp-cfg Program JSON: name slot targets and flag slots that are not function entries
    #[arg(long)]
    program: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan and write JSON (-o) and/or TSV (--tsv)
    Scan {
        #[command(flatten)]
        c: Common,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        tsv: Option<PathBuf>,
    },
    /// Print the vtable slots of a class (demangled or mangled name)
    Slots {
        #[command(flatten)]
        c: Common,
        class: String,
    },
    /// Which class owns a vtable address, or which vtable slots hold a function address
    ClassOf {
        #[command(flatten)]
        c: Common,
        addr: Addr,
    },
}

fn run(c: &Common) -> Result<recomp_rtti::model::Output> {
    let t = Instant::now();
    let bytes =
        std::fs::read(&c.binary).with_context(|| format!("reading {}", c.binary.display()))?;
    let mut out = recomp_rtti::scan(&bytes)?;
    if let Some(p) = &c.program {
        recomp_rtti::annotate(&mut out, &Program::load(p)?);
    }
    let (cl, v, s) = out.totals();
    eprintln!(
        "{}: {} classes, {} vtables, {} slots in {:.2?}",
        out.abi,
        cl,
        v,
        s,
        t.elapsed()
    );
    Ok(out)
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Scan { c, output, tsv } => {
            let out = run(&c)?;
            if let Some(t) = tsv {
                std::fs::write(t, out.tsv())?;
            }
            let json = serde_json::to_string(&out)?;
            match output {
                Some(p) => std::fs::write(p, json)?,
                None => println!("{json}"),
            }
        }
        Cmd::Slots { c, class } => {
            let out = run(&c)?;
            for cl in out.find_classes(&class) {
                for v in &cl.vtables {
                    println!(
                        "{} vtable {} offset_to_top {}",
                        cl.name, v.address, v.offset_to_top
                    );
                    for (i, s) in v.slots.iter().enumerate() {
                        let info = v.slot_info.as_ref().map(|x| &x[i]);
                        let tag = match info {
                            Some(x) if x.is_function => {
                                x.name.clone().unwrap_or_else(|| "function".into())
                            }
                            Some(_) => "NOT-A-FUNCTION-ENTRY".into(),
                            None => String::new(),
                        };
                        println!("  [{i}] {s} {tag}");
                    }
                }
            }
        }
        Cmd::ClassOf { c, addr } => {
            let out = run(&c)?;
            for (n, v, slot) in out.class_of(addr) {
                match slot {
                    None => println!("{n} vtable {v}"),
                    Some(i) => println!("{n} vtable {v} slot {i}"),
                }
            }
        }
    }
    Ok(())
}
