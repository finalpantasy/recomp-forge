use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use recomp_triage::{crash, hang, logp, whereis, Ctx, Paths};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-triage", about = "Boot log to guest function and instruction")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Inputs {
    /// Work dir holding build/lifted.map, program.json and build/c (fills the paths left out)
    #[arg(long)]
    work: Option<PathBuf>,
    /// lld link map of lifted.dll
    #[arg(long)]
    map: Option<PathBuf>,
    /// CFG from recomp-cfg
    #[arg(long)]
    program: Option<PathBuf>,
    /// Guest ELF
    #[arg(long)]
    elf: Option<PathBuf>,
    /// Directory of lifted C (unit_NNNN.c)
    #[arg(long)]
    c_dir: Option<PathBuf>,
    /// The game's own log (default: <boot log dir>/home/.local/share/American Truck Simulator/game.log.txt)
    #[arg(long)]
    game_log: Option<PathBuf>,
    /// Skip RTTI scan of the ELF
    #[arg(long)]
    no_rtti: bool,
    /// names.json from recomp-names; prints name, rule and confidence next to guest functions
    #[arg(long)]
    names: Option<PathBuf>,
    /// Machine-readable output on stdout
    #[arg(long)]
    json: bool,
}

impl Inputs {
    fn paths(&self) -> Paths {
        Paths { work: self.work.clone(), map: self.map.clone(), program: self.program.clone(), elf: self.elf.clone(), c_dir: self.c_dir.clone(), game_log: self.game_log.clone(), no_rtti: self.no_rtti, names: self.names.clone() }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Host crash -> lifted function -> guest function and instruction
    Crash {
        log: PathBuf,
        #[command(flatten)]
        i: Inputs,
        /// Instructions shown on each side of the fault
        #[arg(long, default_value_t = 5)]
        context: usize,
    },
    /// Time-limit or loop stop -> the import that repeats and its guest callers
    Hang {
        log: PathBuf,
        #[command(flatten)]
        i: Inputs,
    },
    /// Name a guest function: bounds, callers, callees, strings
    Where {
        /// 0x1dafe60, 1dafe60, f_1dafe60 or a symbol name
        target: String,
        #[command(flatten)]
        i: Inputs,
        /// Print the first N instructions
        #[arg(long, default_value_t = 0)]
        disasm: usize,
    },
}

fn read_log(p: &PathBuf) -> Result<logp::ParsedLog> {
    let b = std::fs::read(p).with_context(|| p.display().to_string())?;
    Ok(logp::parse(&String::from_utf8_lossy(&b)))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Crash { log, i, context } => {
            let parsed = read_log(&log)?;
            let ctx = Ctx::load(&i.paths(), Some(&log), true, true)?;
            let r = crash::analyze(&ctx, &parsed, context);
            if i.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", crash::render(&r));
            }
        }
        Cmd::Hang { log, i } => {
            let parsed = read_log(&log)?;
            let ctx = Ctx::load(&i.paths(), Some(&log), true, false)?;
            let r = hang::analyze(&ctx, &parsed);
            if i.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", hang::render(&r));
            }
        }
        Cmd::Where { target, i, disasm } => {
            let ctx = Ctx::load(&i.paths(), None, true, true)?;
            let r = whereis::analyze(&ctx, &target, disasm);
            if i.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", whereis::render(&r));
            }
        }
    }
    Ok(())
}
