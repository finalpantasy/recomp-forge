use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use recomp_trace::diff::{diff, DiffOptions, DiffReport};
use recomp_trace::format::*;
use recomp_trace::gen::Gen;
use recomp_trace::import::*;
use recomp_trace::recorder::{Recorder, RecorderConfig};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "recomp-trace", version, about = "Record, import, dump and diff execution traces")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Convert a text log (hex addresses, CSV, JSON lines, or a custom regex) to a .rft trace
    Import(ImportArgs),
    /// Find where two traces first diverge
    Diverge(DiffArgs),
    /// Record which functions or blocks of a running Windows process execute (one-shot breakpoints)
    Cov(CovArgs),
    /// Functions and blocks that run in trace B but not in trace A
    Diff(CovDiffArgs),
    /// Event counts and hottest blocks
    Stats(StatsArgs),
    /// Print events
    Dump(DumpArgs),
    /// Generate a random-walk trace over a fake CFG (tests and benchmarks)
    Gen(GenArgs),
    /// Measure recorder write throughput
    BenchWrite(BenchArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum PresetArg {
    Hex,
    Csv,
    Jsonl,
}

#[derive(Args)]
struct ImportArgs {
    log: PathBuf,
    #[arg(long, value_enum)]
    preset: Option<PresetArg>,
    /// Regex with named groups addr, event, value, size, kind
    #[arg(long)]
    pattern: Option<String>,
    /// Event kind for pattern matches without an `event` group
    #[arg(long, default_value = "block")]
    default_event: String,
    #[arg(long, default_value = "x86_64")]
    arch: String,
    #[arg(long, default_value = "0")]
    base: String,
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Args)]
struct DiffArgs {
    a: PathBuf,
    b: PathBuf,
    /// Ignore events at addresses lo-hi (hex, e.g. 0x401000-0x402000); repeatable
    #[arg(long = "ignore-range")]
    ignore_range: Vec<String>,
    /// Ignore event kinds: block,call,ret,write,regs,marker,thread
    #[arg(long = "ignore-kinds")]
    ignore_kinds: Option<String>,
    #[arg(long)]
    blocks_only: bool,
    /// B's addresses = A's + this (hex or decimal, may be negative)
    #[arg(long, default_value = "0")]
    offset_b: String,
    #[arg(long)]
    resync: bool,
    #[arg(long, default_value_t = 1024)]
    window: usize,
    #[arg(long, default_value_t = 8)]
    run: usize,
    #[arg(long, default_value_t = 100)]
    max_divergences: usize,
    /// Print the report as JSON on stdout
    #[arg(long)]
    json: bool,
    /// Exit with status 1 when the traces diverge
    #[arg(long)]
    fail_on_diverge: bool,
}

#[derive(Args)]
struct StatsArgs {
    trace: PathBuf,
    #[arg(long, default_value_t = 10)]
    top: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Fmt {
    Text,
    Csv,
    Jsonl,
}

#[derive(Args)]
struct DumpArgs {
    trace: PathBuf,
    #[arg(long, default_value_t = 0)]
    from: u64,
    #[arg(long, default_value_t = 100)]
    count: u64,
    /// Start at this frame marker instead of --from
    #[arg(long)]
    frame: Option<u64>,
    #[arg(long, value_enum, default_value = "text")]
    format: Fmt,
}

#[derive(Args)]
struct GenArgs {
    #[arg(long, default_value_t = 1_000_000)]
    events: u64,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value_t = 5000)]
    nodes: usize,
    /// Change the first block at or after this event index
    #[arg(long)]
    diverge_at: Option<u64>,
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Args)]
struct BenchArgs {
    #[arg(long, default_value_t = 100_000_000)]
    events: u64,
    #[arg(long, default_value_t = 1)]
    threads: u32,
    #[arg(short, long)]
    output: PathBuf,
}

fn parse_u(s: &str) -> Result<u64> {
    parse_num(s, false)
}
fn parse_i(s: &str) -> Result<i64> {
    let s = s.trim();
    match s.strip_prefix('-') {
        Some(r) => Ok(-(parse_u(r)? as i64)),
        None => Ok(parse_u(s)? as i64),
    }
}
fn parse_range(s: &str) -> Result<(u64, u64)> {
    let (lo, hi) = s.split_once('-').context("range must be lo-hi")?;
    Ok((parse_num(lo, true)?, parse_num(hi, true)?))
}
fn parse_kinds(s: &str) -> Result<u32> {
    let mut m = 0u32;
    for n in s.split(',').filter(|x| !x.is_empty()) {
        let k = match n.trim() {
            "block" => kind::BLOCK,
            "call" => kind::CALL,
            "ret" => kind::RET,
            "write" => kind::WRITE,
            "regs" => kind::REGS,
            "marker" => kind::MARKER,
            "thread" => kind::THREAD,
            o => bail!("unknown kind {o}"),
        };
        m |= 1 << k;
    }
    Ok(m)
}
fn parse_arch(s: &str) -> Result<u8> {
    Ok(match s {
        "x86" => ARCH_X86,
        "x86_64" | "x64" => ARCH_X86_64,
        "aarch64" | "arm64" => ARCH_AARCH64,
        o => bail!("unknown arch {o}"),
    })
}
fn open(p: &PathBuf) -> Result<TraceReader<File>> {
    TraceReader::open(File::open(p).with_context(|| format!("open {}", p.display()))?)
        .with_context(|| format!("read {}", p.display()))
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Import(a) => {
            let imp = match (&a.pattern, a.preset) {
                (Some(p), _) => Importer::from_pattern(p, Some(&a.default_event))?,
                (None, Some(PresetArg::Hex)) => Importer::from_preset(Preset::Hex),
                (None, Some(PresetArg::Csv)) => Importer::from_preset(Preset::Csv),
                (None, Some(PresetArg::Jsonl)) => Importer::from_preset(Preset::Jsonl),
                (None, None) => bail!("give --preset hex|csv|jsonl or --pattern <regex>"),
            };
            let input = BufReader::with_capacity(1 << 20, File::open(&a.log)?);
            let out = BufWriter::new(File::create(&a.output)?);
            let mut w = TraceWriter::new(out, Header::new(parse_arch(&a.arch)?, parse_u(&a.base)?, "recomp-trace import"), false)?;
            let st = imp.import(input, &mut w)?;
            w.finish()?;
            eprintln!("imported {} of {} lines ({} skipped)", st.imported, st.lines, st.skipped);
            if let Some(e) = st.first_error {
                eprintln!("first error: {e}");
            }
        }
        Cmd::Cov(a) => cov(&a)?,
        Cmd::Diff(a) => cov_diff(&a)?,
        Cmd::Diverge(a) => {
            let mut o = DiffOptions {
                blocks_only: a.blocks_only,
                offset_b: parse_i(&a.offset_b)?,
                resync: a.resync,
                resync_window: a.window,
                resync_run: a.run,
                max_divergences: a.max_divergences,
                ..Default::default()
            };
            for r in &a.ignore_range {
                o.ignore_ranges.push(parse_range(r)?);
            }
            if let Some(k) = &a.ignore_kinds {
                o.ignore_kinds = parse_kinds(k)?;
            }
            let (ra, rb) = (open(&a.a)?, open(&a.b)?);
            let t = Instant::now();
            let rep = diff(ra, rb, &o)?;
            let secs = t.elapsed().as_secs_f64();
            if a.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
            print_report(&rep, secs);
            if a.fail_on_diverge && !rep.divergences.is_empty() {
                std::process::exit(1);
            }
        }
        Cmd::Stats(a) => stats(&a)?,
        Cmd::Dump(a) => {
            let mut r = open(&a.trace)?;
            match a.frame {
                Some(f) => {
                    if !r.seek_frame(f)? {
                        bail!("no frame marker >= {f}");
                    }
                }
                None => r.seek_event(a.from)?,
            }
            let out = std::io::stdout();
            let mut out = BufWriter::new(out.lock());
            for _ in 0..a.count {
                let i = r.position();
                let Some(e) = r.next_event()? else { break };
                match a.format {
                    Fmt::Text => writeln!(out, "{}", format_text(i, &e))?,
                    Fmt::Csv => {
                        if let Some(l) = format_csv(&e) {
                            writeln!(out, "{l}")?
                        }
                    }
                    Fmt::Jsonl => writeln!(out, "{}", format_jsonl(&e))?,
                }
            }
        }
        Cmd::Gen(a) => {
            let mut w = TraceWriter::new(BufWriter::new(File::create(&a.output)?), Header::new(ARCH_X86_64, 0x40_0000, "recomp-trace gen"), false)?;
            let t = Instant::now();
            let mut hit = a.diverge_at.is_none();
            for (i, e) in Gen::new(a.seed, a.nodes).take(a.events as usize).enumerate() {
                let e = match e {
                    Event::Block(x) if !hit && i as u64 >= a.diverge_at.unwrap() => {
                        hit = true;
                        eprintln!("diverged at event {i}");
                        Event::Block(x + 4)
                    }
                    e => e,
                };
                w.write_event(&e)?;
            }
            w.finish()?;
            eprintln!("wrote {} events in {:.2}s", a.events, t.elapsed().as_secs_f64());
        }
        Cmd::BenchWrite(a) => {
            let addrs: Vec<u64> = Gen::new(7, 5000)
                .filter_map(|e| if let Event::Block(x) = e { Some(x) } else { None })
                .take(1 << 20)
                .collect();
            let rec = Recorder::start(&a.output, RecorderConfig::default())?;
            let locals: Vec<_> = (0..a.threads).map(|_| rec.local()).collect();
            let per = a.events / a.threads as u64;
            let t = Instant::now();
            let hs: Vec<_> = locals
                .into_iter()
                .map(|mut l| {
                    let addrs = addrs.clone();
                    std::thread::spawn(move || {
                        for i in 0..per {
                            l.block(addrs[(i as usize) & (addrs.len() - 1)]);
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            let n = rec.finish()?;
            let s = t.elapsed().as_secs_f64();
            let sz = std::fs::metadata(&a.output)?.len();
            eprintln!("{n} events in {s:.2}s = {:.1} M events/s, {:.2} bytes/event", n as f64 / s / 1e6, sz as f64 / n as f64);
        }
    }
    Ok(())
}

fn stats(a: &StatsArgs) -> Result<()> {
    let mut r = open(&a.trace)?;
    let mut counts = [0u64; 7];
    let mut blocks: HashMap<u64, u64> = HashMap::new();
    let (mut frames, mut last_frame, mut threads) = (0u64, 0u64, 0u64);
    while let Some(e) = r.next_event()? {
        counts[e.kind() as usize] += 1;
        match e {
            Event::Block(x) => *blocks.entry(x).or_default() += 1,
            Event::Marker { kind: MARKER_FRAME, value } => {
                frames += 1;
                last_frame = value;
            }
            Event::Thread(_) => threads += 1,
            _ => {}
        }
    }
    let mut hot: Vec<_> = blocks.iter().collect();
    hot.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
    hot.truncate(a.top);
    let names = ["block", "call", "ret", "write", "regs", "marker", "thread"];
    if a.json {
        let c: serde_json::Map<String, serde_json::Value> = names.iter().zip(counts).map(|(n, c)| (n.to_string(), c.into())).collect();
        let h: Vec<_> = hot.iter().map(|(a, n)| serde_json::json!({"addr": a, "count": n})).collect();
        println!("{}", serde_json::json!({"header": r.header, "counts": c, "frames": frames, "last_frame": last_frame, "thread_switches": threads, "unique_blocks": blocks.len(), "hottest": h}));
    }
    eprintln!("arch {} base {:#x} producer {:?}", r.header.arch, r.header.image_base, r.header.producer);
    for (n, c) in names.iter().zip(counts) {
        eprintln!("{n:>8} {c}");
    }
    eprintln!("frames {frames} (last {last_frame}), thread switches {threads}, unique blocks {}", blocks.len());
    for (a, n) in hot {
        eprintln!("  {a:#x}  {n}");
    }
    Ok(())
}

fn print_report(rep: &DiffReport, secs: f64) {
    let total = rep.events_read_a + rep.events_read_b;
    if rep.divergences.is_empty() {
        eprintln!("traces match: {} events compared", rep.compared);
    }
    for (n, d) in rep.divergences.iter().enumerate() {
        eprintln!("divergence {} at A#{} B#{} (after {} matching events, frame {})", n + 1, d.index_a, d.index_b, d.compared, d.frame);
        eprintln!("  call stack ({} deep, outermost first):", d.call_stack.len());
        for f in d.call_stack.iter().rev().take(16).rev() {
            eprintln!("    {:#x} -> {:#x}", f.call_site, f.target);
        }
        eprintln!("  last {} common events:", d.common.len());
        for e in &d.common {
            eprintln!("    {}", format_text(0, e).get(10..).unwrap_or("").trim_start());
        }
        eprintln!("  A next:");
        for e in &d.next_a {
            eprintln!("    {}", format_text(0, e).get(10..).unwrap_or("").trim_start());
        }
        eprintln!("  B next:");
        for e in &d.next_b {
            eprintln!("    {}", format_text(0, e).get(10..).unwrap_or("").trim_start());
        }
        if let Some((a, b)) = d.resync_skip {
            eprintln!("  resynced after skipping {a} (A) / {b} (B) events");
        }
    }
    if rep.unresolved {
        eprintln!("no resync point found; stopped");
    }
    eprintln!("{total} events read in {secs:.2}s = {:.1} M events/s", total as f64 / secs / 1e6);
}

#[allow(dead_code)]
fn _unused(_: &dyn BufRead) {}

#[derive(Args)]
struct CovArgs {
    /// Launch this executable (everything after --launch is its command line)
    #[arg(long, num_args = 1.., allow_hyphen_values = true, conflicts_with = "pid")]
    launch: Vec<String>,
    /// Attach to a running process
    #[arg(long)]
    pid: Option<u32>,
    /// Program (recomp-cfg analyze output) of the module to instrument
    #[arg(long)]
    program: PathBuf,
    #[arg(long, value_enum, default_value = "fn")]
    level: LevelArg,
    /// Detach after this many seconds (default: until the process exits)
    #[arg(long)]
    seconds: Option<f64>,
    /// Instrument this DLL (file name) instead of the main executable
    #[arg(long)]
    module: Option<String>,
    /// After detaching a launched process, wait this long for it to exit
    #[arg(long, default_value_t = 60.0)]
    wait_secs: f64,
    /// Print the summary as JSON on stdout
    #[arg(long)]
    json: bool,
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum LevelArg {
    Fn,
    Block,
}

fn cov(a: &CovArgs) -> Result<()> {
    use recomp_trace::bpcov::*;
    let prog = recomp_core::Program::load(&a.program)?;
    let target = match (a.launch.is_empty(), a.pid) {
        (false, None) => Target::Launch(a.launch.clone()),
        (true, Some(p)) => Target::Pid(p),
        _ => bail!("give exactly one of --launch <exe> [args] or --pid <pid>"),
    };
    let level = match a.level {
        LevelArg::Fn => Level::Fn,
        LevelArg::Block => Level::Block,
    };
    let cfg = Config { target, level, seconds: a.seconds, module: a.module.clone(), wait_secs: a.wait_secs };
    let (rep, hits) = run(&prog, &cfg)?;
    let out = BufWriter::new(File::create(&a.output)?);
    write_trace(out, &prog, level, &hits)?.flush()?;
    eprintln!(
        "cov: {} points planted ({} skipped) in {:.0} ms; {} hit, {} thread(s), {:.1} s; detached={} restored={} left_behind={:?} exit={:?}",
        rep.planted, rep.skipped, rep.setup_ms, rep.hits, rep.threads, rep.elapsed_s, rep.detached, rep.restored, rep.left_behind, rep.exit_code
    );
    if a.json {
        println!(
            "{}",
            serde_json::json!({"planted": rep.planted, "skipped": rep.skipped, "setup_ms": rep.setup_ms, "hits": rep.hits, "threads": rep.threads,
                "elapsed_s": rep.elapsed_s, "detached": rep.detached, "restored": rep.restored, "left_behind": rep.left_behind, "exit_code": rep.exit_code})
        );
    }
    Ok(())
}

#[derive(Args)]
struct CovDiffArgs {
    a: PathBuf,
    b: PathBuf,
    /// Database (recomp-db) for function grouping and caller counts
    #[arg(long)]
    db: Option<PathBuf>,
    /// Program for function grouping when no database is given
    #[arg(long)]
    program: Option<PathBuf>,
    /// Print the report as JSON on stdout
    #[arg(long)]
    json: bool,
}

fn cov_diff(a: &CovDiffArgs) -> Result<()> {
    use recomp_trace::covdiff::*;
    let (ca, cb) = (Cov::load(open(&a.a)?)?, Cov::load(open(&a.b)?)?);
    let prog;
    let rep = if let Some(p) = &a.db {
        only_b(&ca, &cb, &DbResolver { db: recomp_db::Db::open(p)? })
    } else if let Some(p) = &a.program {
        prog = recomp_core::Program::load(p)?;
        only_b(&ca, &cb, &ProgramResolver::new(&prog))
    } else {
        only_b(&ca, &cb, &NoResolver)
    };
    eprintln!(
        "A: {} functions, {} addresses; B: {} functions, {} addresses; only in B: {} functions ({} new addresses)",
        rep.a_functions, rep.a_addrs, rep.b_functions, rep.b_addrs, rep.only_b_functions, rep.only_b_addrs
    );
    if a.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(());
    }
    for r in &rep.rows {
        let callers = r.callers.map(|c| format!(" callers={c}")).unwrap_or_default();
        println!(
            "{} {} {}{} t={:.3}s tid={} addrs={}",
            if r.new_function { "NEW" } else { "ADD" },
            r.entry,
            r.name.as_deref().unwrap_or("-"),
            callers,
            r.first_us as f64 / 1e6,
            r.first_tid,
            r.addrs.len()
        );
    }
    for u in &rep.ungrouped {
        println!("UNGROUPED {u}");
    }
    Ok(())
}
