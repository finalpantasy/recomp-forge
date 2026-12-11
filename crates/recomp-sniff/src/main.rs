use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use recomp_sniff::{dir, magic::SigTable, sniff, Options};
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "recomp-sniff",
    about = "Format sniffer for unknown game data files"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyze one file.
    File {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        /// Byte range a..b (decimal or 0x hex).
        #[arg(long)]
        region: Option<String>,
        /// Record stride in bytes (skips inference).
        #[arg(long)]
        stride: Option<usize>,
        #[arg(long, default_value_t = 4096)]
        window: usize,
        #[arg(long, default_value_t = 6)]
        min_string: usize,
        #[arg(long, default_value_t = 500)]
        max_strings: usize,
        /// Extra signatures (TOML with [[sig]] tables).
        #[arg(long)]
        sigs: Option<PathBuf>,
    },
    /// Group the files under a directory by magic and header similarity.
    Dir {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        sigs: Option<PathBuf>,
    },
    /// Write a synthetic test file (random, zeros, text, records, zlib-like) for timing.
    GenTest {
        path: PathBuf,
        #[arg(long, default_value_t = 1024)]
        mib: usize,
    },
}

fn num(s: &str) -> Result<u64> {
    let s = s.trim();
    Ok(match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16)?,
        None => s.parse()?,
    })
}

fn sigs(p: &Option<PathBuf>) -> Result<SigTable> {
    let t = SigTable::builtin();
    match p {
        Some(p) => t.with_toml(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        ),
        None => Ok(t),
    }
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::File {
            path,
            json,
            region,
            stride,
            window,
            min_string,
            max_strings,
            sigs: sp,
        } => {
            let table = sigs(&sp)?;
            let region = match region {
                Some(r) => {
                    let (a, b) = r
                        .split_once("..")
                        .ok_or_else(|| anyhow!("region must be a..b"))?;
                    Some((num(a)?, num(b)?))
                }
                None => None,
            };
            let f = std::fs::File::open(&path)
                .with_context(|| format!("opening {}", path.display()))?;
            let len = f.metadata()?.len();
            let o = Options {
                window,
                min_string,
                max_strings,
                region,
                stride,
                ..Options::default()
            };
            let rep = if len == 0 {
                sniff(&[], &path.to_string_lossy(), &o, &table)
            } else {
                // Safety: read-only map; the file is not expected to change while we run.
                let m = unsafe { memmap2::Mmap::map(&f)? };
                sniff(&m, &path.to_string_lossy(), &o, &table)
            };
            // Text goes to stdout; with --json it moves to stderr so stdout stays valid JSON.
            let mut w = text_out(json);
            write!(w, "{}", rep.summary())?;
            if let Some(st) = &rep.structure {
                writeln!(w, "{}", st.rust)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Cmd::Dir {
            path,
            json,
            sigs: sp,
        } => {
            let rep = dir::scan(&path, &sigs(&sp)?)?;
            let mut w = text_out(json);
            writeln!(
                w,
                "{}: {} files, {} bytes, {:.2}s, {:.0} MB/s",
                rep.root, rep.files, rep.bytes, rep.seconds, rep.mb_per_s
            )?;
            writeln!(w, "entropy buckets (bytes): {:?}", rep.entropy_buckets)?;
            for (e, s) in &rep.by_extension {
                writeln!(
                    w,
                    "  ext .{:<10} {:>7} files {:>14} bytes",
                    e, s.files, s.bytes
                )?;
            }
            for g in &rep.groups {
                writeln!(
                    w,
                    "  {:<24} {:>6} files {:>14} bytes ext {:?}",
                    g.key, g.count, g.total_bytes, g.extensions
                )?;
            }
            writeln!(w, "unrecognized, ranked by bytes:")?;
            for g in &rep.unrecognized {
                writeln!(
                    w,
                    "  {:<14} {:>6} files {:>14} bytes e.g. {}",
                    g.key,
                    g.count,
                    g.total_bytes,
                    g.examples.first().map(String::as_str).unwrap_or("")
                )?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        Cmd::GenTest { path, mib } => {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&path)?);
            let mut x: u64 = 0x9E3779B97F4A7C15;
            let mut buf = vec![0u8; 1 << 20];
            for i in 0..mib {
                match i % 8 {
                    0 | 1 | 2 | 3 => buf.iter_mut().for_each(|b| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        *b = x as u8;
                    }),
                    4 => buf.fill(0),
                    5 => {
                        for (j, c) in buf.chunks_mut(64).enumerate() {
                            c.fill(0);
                            c[..4].copy_from_slice(&((i * 16384 + j) as u32).to_le_bytes());
                            c[8..12].copy_from_slice(&(1.5f32 + (j % 16) as f32).to_le_bytes());
                        }
                    }
                    6 => {
                        for (j, c) in buf.chunks_mut(8).enumerate() {
                            c.copy_from_slice(&(b"abcdefg\0"[..]));
                            c[0] = b'a' + (j % 26) as u8;
                        }
                    }
                    _ => {
                        for (j, c) in buf.chunks_mut(4).enumerate() {
                            c.copy_from_slice(&((j as u32) * 12).to_le_bytes());
                        }
                    }
                }
                f.write_all(&buf)?;
            }
            f.flush()?;
            eprintln!("wrote {} MiB to {}", mib, path.display());
        }
    }
    Ok(())
}

/// Where the human-readable report goes: stdout, or stderr when stdout carries JSON.
fn text_out(json: bool) -> Box<dyn Write> {
    if json {
        Box::new(std::io::stderr())
    } else {
        Box::new(std::io::stdout())
    }
}
