use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use recomp_oracle::case::Case;
use recomp_oracle::dll::DllCandidate;
use recomp_oracle::emu::Candidate;
use recomp_oracle::{fixtures, run_diff, Oracle, Report};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-oracle", about = "Differential oracle: Unicorn vs a recompiled function")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a case against a candidate in a native library.
    Run {
        case: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        symbol: String,
        #[arg(long, default_value_t = 10000)]
        iters: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Reference: `unicorn` (emulator) or `native` (original code on the host CPU; Windows x86-64 only).
        #[arg(long = "ref", value_enum, default_value_t = RefKind::Unicorn)]
        reference: RefKind,
        /// Write the report as JSON to this file.
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Print the report as JSON on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Diff the native reference against Unicorn on the same case and inputs (Windows x86-64).
    CompareRefs {
        case: PathBuf,
        #[arg(long, default_value_t = 2000)]
        iters: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Sweep every instruction form of a program against the host CPU through the interpreter, C and Cranelift (Windows x86-64).
    #[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
    Forms {
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        /// Testable forms taken by site count.
        #[arg(long, default_value_t = 300)]
        top: usize,
        /// Also every form with fewer sites than this.
        #[arg(long, default_value_t = 10)]
        rare: u64,
        #[arg(long, default_value_t = 500)]
        cases: usize,
        #[arg(long, default_value_t = 6)]
        variants: usize,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Only forms whose text contains this.
        #[arg(long)]
        filter: Option<String>,
        /// Markdown report path.
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Scratch directory for the generated C and DLLs.
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    /// Run built-in fixtures (correct candidates must pass, wrong ones must be caught).
    SelfTest {
        #[arg(long, default_value_t = 2000)]
        iters: u64,
    },
}

#[derive(Clone, Copy, clap::ValueEnum, PartialEq, Eq)]
enum RefKind {
    Unicorn,
    Native,
}

fn native_reference(case: &Case) -> Result<Box<dyn recomp_oracle::Reference>> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        Ok(Box::new(recomp_oracle::NativeRef::new(case).map_err(anyhow::Error::msg)?))
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = case;
        bail!("the native reference needs a Windows x86-64 host")
    }
}

/// A reference used as the candidate (reference-vs-reference diff). A fault poisons rax and rdx.
struct RefAsCandidate(Box<dyn recomp_oracle::Reference>);
impl Candidate for RefAsCandidate {
    fn run(&mut self, regs: &mut recomp_oracle::GuestRegs, mem: &mut recomp_oracle::GuestMem) {
        if let Err(e) = self.0.run(regs, mem) {
            eprintln!("second reference failed: {e}");
            if let recomp_oracle::GuestRegs::X64(r) = regs {
                r.rax = 0xFA17_FA17_FA17_FA17;
                r.rdx = 0xFA17_FA17_FA17_FA17;
            }
        }
    }
}

fn reference<'a>(case: &'a Case) -> Result<Box<dyn recomp_oracle::Reference + 'a>> {
    #[cfg(feature = "unicorn")]
    {
        let u = recomp_oracle::emu::UnicornRef::new(case).map_err(anyhow::Error::msg)?;
        Ok(Box::new(u))
    }
    #[cfg(not(feature = "unicorn"))]
    {
        let _ = case;
        bail!("built without the `unicorn` feature: no emulator backend")
    }
}

fn print_report(r: &Report) {
    eprintln!("{} inputs run, {} skipped (reference error), seed {}", r.iterations, r.skipped, r.seed);
    match (&r.first_failure, &r.minimal) {
        (Some(f), Some(m)) => {
            eprintln!("MISMATCH on input: {}\n{}", f.input, f.mismatch);
            eprintln!("shrunk to: {}\n{}", m.input, m.mismatch);
            if let Some(t) = &r.minimal_case_toml {
                eprintln!("minimal case (re-run with this file):\n{t}");
            }
        }
        _ => eprintln!("all inputs matched"),
    }
}

fn self_test(iters: u64) -> Result<()> {
    use fixtures::*;
    let regs_data = "\"data\"";
    let cases: Vec<(&str, String, Box<dyn Candidate>, Box<dyn Candidate>)> = vec![
        ("aarch64 add", case_toml("aarch64", "aapcs64", A64_ADD, ARGS_TWO, regs_data), Box::new(add_candidate(None)), Box::new(add_candidate(Some(100)))),
        ("aarch64 max", case_toml("aarch64", "aapcs64", A64_MAX, ARGS_TWO, regs_data), Box::new(max_candidate(None)), Box::new(max_candidate(Some(100)))),
        ("aarch64 sum", case_toml("aarch64", "aapcs64", A64_SUM, ARGS_BUF, regs_data), Box::new(sum_candidate(None)), Box::new(sum_candidate(Some(10)))),
        ("x86_64 add", case_toml("x86_64", "sysv64", X64_ADD, ARGS_TWO, regs_data), Box::new(add_candidate(None)), Box::new(add_candidate(Some(100)))),
        ("x86_64 max", case_toml("x86_64", "sysv64", X64_MAX, ARGS_TWO, regs_data), Box::new(max_candidate(None)), Box::new(max_candidate(Some(100)))),
        ("x86_64 sum", case_toml("x86_64", "sysv64", X64_SUM, ARGS_BUF, regs_data), Box::new(sum_candidate(None)), Box::new(sum_candidate(Some(10)))),
    ];
    let mut bad = 0;
    for (name, toml, mut good, mut wrong) in cases {
        let case = Case::from_toml(&toml, std::path::Path::new("."))?;
        let mut o = Oracle::new(&case, reference(&case)?);
        let g = run_diff(&mut o, good.as_mut(), iters, 7);
        let w = run_diff(&mut o, wrong.as_mut(), iters, 7);
        let ok = g.first_failure.is_none() && w.minimal.is_some();
        eprintln!(
            "{:<12} correct: {} ({} inputs)  wrong: {} -> {}",
            name,
            if g.first_failure.is_none() { "pass" } else { "FAIL" },
            g.iterations,
            if w.minimal.is_some() { "caught" } else { "MISSED" },
            w.minimal.as_ref().map(|m| m.input.clone()).unwrap_or_default()
        );
        if !ok {
            bad += 1;
        }
    }
    if bad > 0 {
        bail!("{bad} self-test case(s) failed");
    }
    eprintln!("self-test ok");
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        #[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
        Cmd::Forms { binary, program, top, rare, cases, variants, seed, filter, out, work_dir } => run_forms(binary, program, top, rare, cases, variants, seed, filter, out, work_dir),
        Cmd::SelfTest { iters } => self_test(iters),
        Cmd::CompareRefs { case, iters, seed } => {
            let case = Case::from_path(&case)?;
            let mut cand = RefAsCandidate(native_reference(&case)?);
            let mut o = Oracle::new(&case, reference(&case)?);
            let r = run_diff(&mut o, &mut cand, iters, seed);
            print_report(&r);
            if r.first_failure.is_some() {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Run { case, candidate, symbol, iters, seed, reference: kind, out, json } => {
            let case = Case::from_path(&case)?;
            let mut cand = DllCandidate::load(&candidate, &symbol)?;
            let rf = if kind == RefKind::Native { native_reference(&case)? } else { reference(&case)? };
            let mut o = Oracle::new(&case, rf);
            let r = run_diff(&mut o, &mut cand, iters, seed);
            print_report(&r);
            let js = serde_json::to_string_pretty(&r)?;
            if let Some(p) = out {
                std::fs::write(&p, &js).with_context(|| format!("writing {}", p.display()))?;
            }
            if json {
                println!("{js}");
            }
            if r.first_failure.is_some() {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
#[derive(serde::Deserialize)]
struct MiniBlock {
    start: recomp_core::Addr,
    end: recomp_core::Addr,
}
#[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
#[derive(serde::Deserialize)]
struct MiniFn {
    #[serde(default)]
    blocks: Vec<MiniBlock>,
}
#[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
#[derive(serde::Deserialize)]
struct MiniProgram {
    functions: Vec<MiniFn>,
}

#[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
#[allow(clippy::too_many_arguments)]
fn run_forms(
    binary: PathBuf,
    program: PathBuf,
    top: usize,
    rare: u64,
    cases: usize,
    variants: usize,
    seed: u64,
    filter: Option<String>,
    out: Option<PathBuf>,
    work_dir: Option<PathBuf>,
) -> Result<()> {
    use recomp_oracle::forms;
    let img = recomp_core::Image::load(&binary)?;
    let f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&program).with_context(|| format!("opening {}", program.display()))?);
    let p: MiniProgram = serde_json::from_reader(f).context("parsing the program (only function blocks are read)")?;
    let mut blocks: Vec<(u64, u64)> = p.functions.iter().flat_map(|f| f.blocks.iter().map(|b| (b.start.0, b.end.0))).filter(|(s, e)| e > s).collect();
    blocks.sort_unstable();
    blocks.dedup();
    drop(p);
    let all = forms::enumerate(&img, &blocks);
    eprintln!("{} distinct forms over {} blocks", all.len(), blocks.len());
    let mut cfg = forms::Config { top, rare, cases, variants, seed, filter, ..Default::default() };
    if let Some(w) = work_dir {
        cfg.work_dir = w;
    }
    let sel = forms::select(&all, &cfg);
    eprintln!("{} forms selected", sel.len());
    let sw = forms::sweep(&sel, &cfg)?;
    let md = forms::render_md(&all, &sel, &sw, &cfg);
    let tested = sw.forms.iter().filter(|f| f.cases > 0).count();
    let bad = sw.forms.iter().filter(|f| f.failing_cases > 0).count();
    eprintln!("forms tested {tested}, forms with mismatches {bad}, cause groups {}", sw.groups.len());
    match out {
        Some(p) => {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(&p, md).with_context(|| format!("writing {}", p.display()))?;
        }
        None => println!("{md}"),
    }
    Ok(())
}
