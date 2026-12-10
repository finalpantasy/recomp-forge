use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use recomp_db::Db;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-db", about = "Cross-reference database: build once, query in milliseconds")]
struct Cli {
    /// The .rdb file (queries)
    #[arg(short, long, global = true)]
    db: Option<PathBuf>,
    /// Print JSON instead of text
    #[arg(long, global = true)]
    json: bool,
    /// Most rows printed (the total is reported on stderr)
    #[arg(long, global = true, default_value_t = 200)]
    limit: usize,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Index a binary
    Build {
        binary: PathBuf,
        /// Program JSON from recomp-cfg (analyzed in-process when omitted)
        #[arg(long)]
        program: Option<PathBuf>,
        #[arg(short, long)]
        out: PathBuf,
    },
    Callers { target: String },
    Callees { target: String },
    XrefsTo { target: String },
    XrefsFrom { target: String },
    Strings {
        #[arg(long)]
        grep: Option<String>,
        #[arg(long)]
        with_xrefs: bool,
    },
    Const { value: String },
    Field {
        disp: String,
        #[arg(long)]
        size: Option<u64>,
        /// Include stack-based accesses (rsp/rbp, sp/x29)
        #[arg(long)]
        stack: bool,
    },
    Vtables {
        #[arg(long, default_value_t = 2)]
        min: u64,
    },
    Imports {
        #[arg(long)]
        grep: Option<String>,
    },
    Path { from: String, to: String },
    Stats,
}

fn show(rows: Vec<Value>, total: usize, cli: &Cli) {
    let shown: Vec<&Value> = rows.iter().take(cli.limit).collect();
    if cli.json {
        println!("{}", serde_json::to_string(&shown).unwrap());
    } else {
        for r in &shown {
            let line: Vec<String> = r
                .as_object()
                .map(|o| o.iter().map(|(k, v)| format!("{k}={}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))).collect())
                .unwrap_or_default();
            println!("{}", line.join(" "));
        }
    }
    if total > shown.len() {
        eprintln!("{} of {total} rows shown (--limit)", shown.len());
    } else {
        eprintln!("{total} rows");
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Build { binary, program, out } = &cli.cmd {
        let t0 = std::time::Instant::now();
        let bytes = std::fs::read(binary)?;
        let prog = program.as_ref().map(recomp_core::Program::load).transpose()?;
        let data = recomp_db::build_from_bytes(&bytes, prog)?;
        std::fs::write(out, &data)?;
        let db = Db::open(out)?;
        eprintln!("built {} ({} bytes) in {:.2}s", out.display(), data.len(), t0.elapsed().as_secs_f64());
        println!("{}", serde_json::to_string(&db.stats())?);
        return Ok(());
    }
    let Some(path) = &cli.db else { bail!("--db <file.rdb> is required") };
    let db = Db::open(path)?;
    let rows: Vec<Value> = match &cli.cmd {
        Cmd::Callers { target } => db.callers(db.resolve(target)?),
        Cmd::Callees { target } => db.callees(db.resolve(target)?),
        Cmd::XrefsTo { target } => db.xrefs_to(db.resolve(target)?),
        Cmd::XrefsFrom { target } => db.xrefs_from(db.resolve(target)?),
        Cmd::Strings { grep, with_xrefs } => {
            let (total, rows) = db.strings(grep.as_deref(), *with_xrefs, cli.limit)?;
            show(rows, total, &cli);
            return Ok(());
        }
        Cmd::Const { value } => db.consts(Db::parse_num(value).ok_or_else(|| anyhow::anyhow!("bad value {value}"))?),
        Cmd::Field { disp, size, stack } => {
            let d = if let Some(n) = disp.strip_prefix('-') { -(Db::parse_num(n).unwrap_or(0) as i64) } else { Db::parse_num(disp).ok_or_else(|| anyhow::anyhow!("bad displacement {disp}"))? as i64 };
            db.fields(d, *size, *stack)
        }
        Cmd::Vtables { min } => {
            let (total, rows) = db.vtables(*min, cli.limit);
            show(rows, total, &cli);
            return Ok(());
        }
        Cmd::Imports { grep } => db.imports(grep.as_deref())?,
        Cmd::Path { from, to } => match db.path(db.resolve(from)?, db.resolve(to)?) {
            Some(p) => p.iter().map(|&a| serde_json::json!({"fn": format!("{a:#x}"), "name": db.describe(a)})).collect(),
            None => bail!("no call path"),
        },
        Cmd::Stats => {
            println!("{}", serde_json::to_string_pretty(&db.stats())?);
            return Ok(());
        }
        Cmd::Build { .. } => unreachable!(),
    };
    let n = rows.len();
    show(rows, n, &cli);
    Ok(())
}
