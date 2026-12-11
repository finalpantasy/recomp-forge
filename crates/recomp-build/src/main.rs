//! `recomp-build <out-dir> --cc <clang>`: content-hashed parallel build of lifted C units.
use anyhow::Result;
use clap::Parser;
use recomp_build::{run, Opts};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Content-hashed parallel C build driver for recomp-lift output")]
struct Cli {
    /// Directory with dispatch.c, unit_*.c and the headers.
    out_dir: PathBuf,
    /// C compiler (a clang driver).
    #[arg(long)]
    cc: PathBuf,
    /// Parallel compile jobs (default: logical CPUs).
    #[arg(long)]
    jobs: Option<usize>,
    /// Optimization level passed as -<opt> (O0, O1, Og, ...).
    #[arg(long, default_value = "O1")]
    opt: String,
    /// Link a shared library to this path (omit to compile only).
    #[arg(long)]
    link: Option<PathBuf>,
    /// Extra C flag (repeatable), e.g. --cflag=-fno-stack-protector.
    #[arg(long = "cflag", allow_hyphen_values = true)]
    cflags: Vec<String>,
    /// Extra link flag (repeatable). Default: -shared -Wl,--exclude-all-symbols.
    #[arg(long = "ldflag", allow_hyphen_values = true)]
    ldflags: Vec<String>,
    /// Link with lld (-fuse-ld=lld).
    #[arg(long)]
    lld: bool,
    /// Extra source file outside out-dir (repeatable), e.g. hooks.c.
    #[arg(long = "extra-src")]
    extra_src: Vec<PathBuf>,
    /// Extra include directory (repeatable).
    #[arg(short = 'I', long = "include")]
    includes: Vec<PathBuf>,
    /// Object cache directory (default: <out-dir>/.rbcache).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Write timings JSON here.
    #[arg(long)]
    timings: Option<PathBuf>,
    /// Compile units of at least --big-bytes with this level (e.g. O0) instead of --opt.
    #[arg(long)]
    big_opt: Option<String>,
    /// Size threshold for --big-opt, in bytes of C source.
    #[arg(long, default_value_t = 4_000_000)]
    big_bytes: u64,
    /// Run the lifter into a temp dir and copy only changed files into out-dir first.
    #[arg(long)]
    relift: bool,
    /// With --relift: the lifter command; `{out}` is replaced by the temp dir.
    #[arg(long)]
    lift_cmd: Option<String>,
}

fn main() -> Result<()> {
    let c = Cli::parse();
    let opts = Opts {
        out_dir: c.out_dir,
        cc: c.cc,
        jobs: c.jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get())),
        opt: c.opt,
        link: c.link,
        cflags: c.cflags,
        ldflags: c.ldflags,
        lld: c.lld,
        extra_src: c.extra_src,
        includes: c.includes,
        cache_dir: c.cache_dir,
        big_opt: c.big_opt,
        big_bytes: c.big_bytes,
        relift_cmd: if c.relift { Some(c.lift_cmd.ok_or_else(|| anyhow::anyhow!("--relift needs --lift-cmd"))?) } else { None },
    };
    let t = run(&opts)?;
    if let Some(p) = &c.timings {
        std::fs::write(p, serde_json::to_string_pretty(&t)?)?;
    }
    eprintln!(
        "units {} (hit {}, built {}, failed {}) wall {:.1}s compile-cpu {:.1}s link {:.1}s relift {:.1}s",
        t.units.len(), t.hits, t.built, t.failed, t.wall_ms as f64 / 1e3, t.cpu_ms as f64 / 1e3,
        t.link_ms as f64 / 1e3, t.relift_ms as f64 / 1e3
    );
    if t.failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}
