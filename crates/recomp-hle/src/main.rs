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
    /// Typed signature database (Box64-derived): build, query, coverage
    Sigdb {
        #[command(subcommand)]
        cmd: SigdbCmd,
    },
    /// Lint hand-written Linux import implementations against the signature DB
    Lint(LintArgs),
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

#[derive(Subcommand)]
enum SigdbCmd {
    /// Build the DB from a Box64 checkout
    Build {
        #[arg(long)]
        box64: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// Header stems (wrapped<stem>_private.h); default is the built-in list
        #[arg(long, value_delimiter = ',')]
        libs: Vec<String>,
    },
    /// Print the signature of each symbol
    Query {
        #[arg(long)]
        db: PathBuf,
        names: Vec<String>,
    },
    /// Coverage of an imports.json by the DB
    Coverage {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        imports: PathBuf,
        #[arg(long)]
        log: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct LintArgs {
    #[arg(long)]
    db: PathBuf,
    /// Source directories to scan (e.g. crates/recomp-rt-linux/src)
    #[arg(long, required = true, num_args = 1..)]
    src: Vec<PathBuf>,
    /// imports.json of the game (coverage and ranking)
    #[arg(long)]
    imports: Option<PathBuf>,
    /// Boot log with a "most called imports:" section
    #[arg(long)]
    log: Option<PathBuf>,
    /// Findings to print
    #[arg(long, default_value_t = 30)]
    top: usize,
    /// Write the full report as JSON
    #[arg(long)]
    json: Option<PathBuf>,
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
        Cmd::Sigdb { cmd } => sigdb_cmd(cmd),
        Cmd::Lint(a) => lint_cmd(a),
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

fn import_names(p: &std::path::Path) -> Result<Vec<String>> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).with_context(|| p.display().to_string())?)?;
    let arr = v.get("imports").unwrap_or(&v).as_array().context("imports array")?;
    Ok(arr.iter().filter_map(|e| e.get("name").and_then(|n| n.as_str()).or_else(|| e.as_str())).map(String::from).collect())
}

fn sigdb_cmd(cmd: SigdbCmd) -> Result<()> {
    use recomp_hle::sigdb;
    match cmd {
        SigdbCmd::Build { box64, out, libs } => {
            let libs: Vec<String> = if libs.is_empty() { sigdb::DEFAULT_LIBS.iter().map(|s| s.to_string()).collect() } else { libs };
            let db = sigdb::build(&box64, &libs)?;
            std::fs::write(&out, serde_json::to_string_pretty(&db)?)?;
            eprintln!("sigdb: {} symbols -> {}", db.symbols.len(), out.display());
            for (l, n) in db.libs() {
                eprintln!("  {l}: {n}");
            }
        }
        SigdbCmd::Query { db, names } => {
            let db = sigdb::Db::load(&db)?;
            for n in names {
                match db.symbols.get(&n) {
                    Some(v) => v.iter().for_each(|s| println!("{}", sigdb::render(&n, s))),
                    None => println!("{n}: not in db"),
                }
            }
        }
        SigdbCmd::Coverage { db, imports, log } => {
            let db = sigdb::Db::load(&db)?;
            let names = import_names(&imports)?;
            let calls = log.map(|l| std::fs::read_to_string(l).map(|t| recomp_hle::lint::parse_calls(&t))).transpose()?.unwrap_or_default();
            let hit = names.iter().filter(|n| db.get(n).is_some()).count();
            eprintln!("coverage: {hit}/{} ({:.1}%)", names.len(), 100.0 * hit as f64 / names.len().max(1) as f64);
            let mut miss: Vec<&String> = names.iter().filter(|n| db.get(n).is_none()).collect();
            miss.sort_by_key(|n| std::cmp::Reverse(calls.get(*n).copied().unwrap_or(0)));
            for n in miss {
                println!("{n}");
            }
        }
    }
    Ok(())
}

fn lint_cmd(a: LintArgs) -> Result<()> {
    use recomp_hle::{lint, sigdb};
    let db = sigdb::Db::load(&a.db)?;
    let srcs = lint::load_sources(&a.src)?;
    let imports = match &a.imports {
        Some(p) => import_names(p)?,
        None => vec![],
    };
    let calls = match &a.log {
        Some(p) => lint::parse_calls(&std::fs::read_to_string(p)?),
        None => Default::default(),
    };
    let rep = lint::run(&db, &srcs, &imports, &calls);
    if let Some(j) = &a.json {
        std::fs::write(j, serde_json::to_string_pretty(&rep)?)?;
    }
    eprintln!(
        "imports {}: in DB {} ({:.1}%), with an implementation found {}, linted {}; findings {}",
        rep.imports_total, rep.imports_in_db, rep.coverage_pct, rep.imports_with_impl, rep.imports_linted, rep.findings.len()
    );
    for f in rep.findings.iter().take(a.top) {
        println!("{:>10}  {:<6} {:<20} {}:{}  {}  | {}", f.calls, f.severity, f.rule, f.file, f.line, f.symbol, f.detail);
    }
    Ok(())
}
