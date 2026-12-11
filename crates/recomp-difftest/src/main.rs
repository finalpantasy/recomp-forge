use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_core::{Image, Program};
use recomp_difftest::driver::{run_all, worker_main, RunOpts};
use recomp_difftest::harness::TestOpts;
use recomp_difftest::select::{select, subprogram, SelectOpts};
use recomp_difftest::types::{FuncResult, Selection, Status};
use recomp_difftest::{build, report};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

/// Differential tester: lifted x86-64 functions against the original code in Unicorn.
#[derive(Parser)]
#[command(name = "recomp-difftest", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Select, lift, compile, test, report.
    Run {
        /// The guest binary (ELF).
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        /// Output directory (selection.json, build/, results.jsonl, report.md).
        #[arg(short, long)]
        out: PathBuf,
        /// Most functions to test.
        #[arg(long, default_value_t = 3000)]
        max: usize,
        #[arg(long, default_value_t = 400)]
        max_insns: usize,
        /// Deepest call level: 0 = leaves only, 2 = callers of callers of leaves.
        #[arg(long, default_value_t = 2)]
        max_level: u8,
        #[arg(long, default_value_t = 8)]
        min_per_mnemonic: usize,
        /// Inputs per function that must run in the original.
        #[arg(long, default_value_t = 24)]
        inputs: u32,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Parallel compile jobs and worker processes.
        #[arg(long, default_value_t = 6)]
        jobs: usize,
        #[arg(long, default_value_t = 24)]
        shards: usize,
        /// Seconds one function may take in the lifted code.
        #[arg(long, default_value_t = 30)]
        fn_timeout: u64,
        /// mingw clang (default: RECOMP_CLANG_DIR, PATH, the machine toolchain).
        #[arg(long)]
        cc: Option<PathBuf>,
        /// Reuse selection.json and the DLL already in --out.
        #[arg(long)]
        skip_build: bool,
        /// Code generator under test: c (recomp-lift C + clang -O1) or clift (recomp-clift objects).
        #[arg(long, default_value = "c")]
        backend: String,
    },
    /// Rebuild report.md from results.jsonl.
    Report {
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Test one function in this process (debugging; RF_TRACE=1 prints each input).
    One {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        dll: PathBuf,
        #[arg(long)]
        selection: PathBuf,
        #[arg(long, value_parser = clap_num_hex)]
        entry: u64,
        #[arg(long, default_value_t = 24)]
        inputs: u32,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    #[command(hide = true)]
    Worker {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        dll: PathBuf,
        #[arg(long)]
        selection: PathBuf,
        #[arg(long)]
        stride: usize,
        #[arg(long)]
        offset: usize,
        #[arg(long)]
        start: usize,
        #[arg(long)]
        inputs: u32,
        #[arg(long)]
        seed: u64,
        #[arg(long)]
        limit: usize,
    },
}

fn write_report(out: &PathBuf, line: &str) -> Result<()> {
    let sel: Selection = serde_json::from_slice(&std::fs::read(out.join("selection.json"))?)?;
    let text = std::fs::read_to_string(out.join("results.jsonl"))?;
    let mut rs: Vec<FuncResult> = text.lines().filter(|l| !l.is_empty()).map(serde_json::from_str).collect::<Result<_, _>>()?;
    report::rank(&mut rs);
    std::fs::write(out.join("report.md"), report::render(&rs, &sel, line))?;
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&rs)?)?;
    let c = |s: Status| rs.iter().filter(|r| r.status == s).count();
    eprintln!(
        "tested {}: clean {}, mismatch {} (tier 1: {}), crash {}, hang {}, unhandled {}, untestable {}\nreport: {}",
        rs.len(),
        c(Status::Clean),
        c(Status::Mismatch),
        rs.iter().filter(|r| r.status == Status::Mismatch && r.tier() == 1).count(),
        c(Status::CandidateCrash),
        c(Status::CandidateHang),
        c(Status::Unhandled),
        c(Status::Untestable),
        out.join("report.md").display()
    );
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::One { binary, dll, selection, entry, inputs, seed } => {
            let sel: Selection = serde_json::from_slice(&std::fs::read(&selection)?)?;
            let s = sel.tested.iter().find(|t| t.entry == entry).context("entry not in the selection")?;
            let img = Image::load(&binary)?;
            let mut rig = recomp_difftest::harness::Rig::new(&img, &dll)?;
            let r = rig.test(s, &TestOpts { inputs, seed, limit: 200_000 })?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Cmd::Report { out } => write_report(&out, "Report rebuilt from results.jsonl."),
        Cmd::Worker { binary, dll, selection, stride, offset, start, inputs, seed, limit } => {
            let o = RunOpts {
                binary,
                dll,
                selection,
                log_dir: PathBuf::new(),
                test: TestOpts { inputs, seed, limit },
                jobs: 1,
                fn_timeout: 0,
            };
            worker_main(&o, stride, offset, start)
        }
        Cmd::Run { binary, program, out, max, max_insns, max_level, min_per_mnemonic, inputs, seed, jobs, shards, fn_timeout, cc, skip_build, backend } => {
            let t0 = Instant::now();
            std::fs::create_dir_all(&out)?;
            let bdir = out.join("build");
            let selp = out.join("selection.json");
            let dll = bdir.join("difftest.dll");
            let img = Image::load(&binary).with_context(|| format!("loading {}", binary.display()))?;
            if !skip_build {
                let prog = Program::load(&program)?;
                eprintln!("difftest: program loaded, {} functions ({:.0} s)", prog.functions.len(), t0.elapsed().as_secs_f64());
                let sel = select(&prog, &img, &SelectOpts { max, max_insns, min_per_mnemonic, seed, max_level })?;
                eprintln!("difftest: selected {} functions (+{} callees only lifted)", sel.tested.len(), sel.lift_only.len());
                if sel.tested.is_empty() {
                    bail!("nothing selected");
                }
                std::fs::write(&selp, serde_json::to_vec(&sel)?)?;
                let sub = subprogram(&prog, &sel);
                drop(prog);
                let cc = cc.or_else(build::find_cc).context("no mingw clang found (use --cc)")?;
                let _ = std::fs::remove_dir_all(&bdir);
                let stats = match backend.as_str() {
                    "c" => build::lift_to_dir(&img, &sub, &bdir, shards)?.1,
                    "clift" => build::clift_to_dir(&img, &sub, &bdir, shards * 4, jobs)?,
                    b => bail!("unknown --backend {b} (c, clift)"),
                };
                eprintln!("difftest: lifted: {stats} ({:.0} s)", t0.elapsed().as_secs_f64());
                build::compile_dir(&bdir, &cc, jobs)?;
                eprintln!("difftest: DLL built ({:.0} s)", t0.elapsed().as_secs_f64());
            }
            let sel: Selection = serde_json::from_slice(&std::fs::read(&selp)?)?;
            let o = RunOpts {
                binary: binary.clone(),
                dll: dll.clone(),
                selection: selp.clone(),
                log_dir: out.clone(),
                test: TestOpts { inputs, seed, limit: 200_000 },
                jobs,
                fn_timeout,
            };
            let exe = std::env::current_exe()?;
            let mut f = std::fs::File::create(out.join("results.jsonl"))?;
            let t1 = Instant::now();
            run_all(&exe, &o, &sel, |r| {
                let _ = writeln!(f, "{}", serde_json::to_string(&r).unwrap());
            })?;
            f.flush()?;
            let line = format!(
                "Binary `{}`, backend {backend}, {} functions, {} inputs each, seed {seed}, {} workers; test phase {:.0} s, total {:.0} s.",
                binary.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                sel.tested.len(),
                inputs,
                jobs,
                t1.elapsed().as_secs_f64(),
                t0.elapsed().as_secs_f64()
            );
            write_report(&out, &line)
        }
    }
}

fn clap_num_hex(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x");
    u64::from_str_radix(t, 16).map_err(|e| e.to_string())
}
