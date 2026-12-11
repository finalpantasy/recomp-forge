//! Supervised worker processes: a crash or hang of the lifted code costs one function, not the run.
//!
//! Protocol on a worker's stdout, one line each: `B <index>` before a function, `R <json>` with
//! its result, `D` when the worker is done.

use crate::build::low_priority;
use crate::harness::{Rig, TestOpts};
use crate::types::{FuncResult, Sel, Selection, Status};
use anyhow::{bail, Context, Result};
use recomp_core::Image;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct RunOpts {
    pub binary: PathBuf,
    pub dll: PathBuf,
    pub selection: PathBuf,
    pub log_dir: PathBuf,
    pub test: TestOpts,
    pub jobs: usize,
    /// Seconds one function may take before the worker is killed.
    pub fn_timeout: u64,
}

pub fn worker_main(o: &RunOpts, stride: usize, offset: usize, start: usize) -> Result<()> {
    let sel: Selection = serde_json::from_slice(&std::fs::read(&o.selection)?)?;
    let img = Image::load(&o.binary)?;
    let mut rig = Rig::new(&img, &o.dll)?;
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut i = start + (offset + stride - start % stride) % stride;
    while i < sel.tested.len() {
        writeln!(out, "B {i}")?;
        out.flush()?;
        let r = match rig.test(&sel.tested[i], &o.test) {
            Ok(r) => r,
            Err(e) => {
                let mut r = FuncResult::new(&sel.tested[i]);
                r.status = Status::Untestable;
                r.note = format!("harness error: {e:#}");
                r
            }
        };
        writeln!(out, "R {}", serde_json::to_string(&r)?)?;
        out.flush()?;
        if r.status == Status::Unhandled {
            // The lifted code ran on past an instruction it does not model; start the next function
            // from a fresh emulator and window rather than trust what that run left behind.
            rig = Rig::new(&img, &o.dll)?;
        }
        i += stride;
    }
    writeln!(out, "D")?;
    Ok(())
}

fn bad(s: &Sel, status: Status, note: String) -> FuncResult {
    let mut r = FuncResult::new(s);
    r.status = status;
    r.note = note;
    r
}

/// Run every selected function; each finished result goes through `on_result`.
pub fn run_all(exe: &Path, o: &RunOpts, sel: &Selection, mut on_result: impl FnMut(FuncResult)) -> Result<()> {
    let (tx, rx) = mpsc::channel::<Result<FuncResult>>();
    let jobs = o.jobs.max(1);
    std::thread::scope(|sc| {
        for w in 0..jobs {
            let tx = tx.clone();
            sc.spawn(move || {
                if let Err(e) = supervise(exe, o, sel, jobs, w, &tx) {
                    let _ = tx.send(Err(e));
                }
            });
        }
        drop(tx);
        let mut first_err = None;
        let (mut n, total) = (0usize, sel.tested.len());
        for m in rx {
            match m {
                Ok(r) => {
                    n += 1;
                    on_result(r);
                    if n % 250 == 0 {
                        eprintln!("difftest: {n}/{total} functions");
                    }
                }
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}

fn supervise(exe: &Path, o: &RunOpts, sel: &Selection, stride: usize, offset: usize, tx: &mpsc::Sender<Result<FuncResult>>) -> Result<()> {
    let mut start = 0usize;
    let mut restarts_without_progress = 0;
    loop {
        let mut c = Command::new(exe);
        c.arg("worker")
            .arg("--binary").arg(&o.binary)
            .arg("--dll").arg(&o.dll)
            .arg("--selection").arg(&o.selection)
            .args(["--stride", &stride.to_string(), "--offset", &offset.to_string(), "--start", &start.to_string()])
            .args(["--inputs", &o.test.inputs.to_string(), "--seed", &o.test.seed.to_string(), "--limit", &o.test.limit.to_string()])
            .stdout(Stdio::piped())
            .stdin(Stdio::null());
        let log = std::fs::File::create(o.log_dir.join(format!("worker-{offset}.log")))?;
        c.stderr(Stdio::from(log));
        low_priority(&mut c);
        let mut child = c.spawn().context("spawning worker")?;
        let stdout = child.stdout.take().unwrap();
        let (ltx, lrx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines().map_while(|l| l.ok()) {
                if ltx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut cur: Option<usize> = None;
        let mut done = false;
        let mut hung = false;
        let mut progressed = false;
        loop {
            match lrx.recv_timeout(Duration::from_secs(o.fn_timeout)) {
                Ok(l) => {
                    if let Some(i) = l.strip_prefix("B ") {
                        cur = i.parse().ok();
                    } else if let Some(j) = l.strip_prefix("R ") {
                        let r: FuncResult = serde_json::from_str(j)?;
                        progressed = true;
                        cur = None;
                        let _ = tx.send(Ok(r));
                    } else if l == "D" {
                        done = true;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    hung = true;
                    let _ = child.kill();
                    break;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let status = child.wait()?;
        if done {
            return Ok(());
        }
        let Some(i) = cur else {
            restarts_without_progress += 1;
            if restarts_without_progress > 2 {
                bail!("worker {offset} keeps dying before a function ({status}); see worker-{offset}.log");
            }
            continue;
        };
        if progressed {
            restarts_without_progress = 0;
        }
        let s = &sel.tested[i];
        let r = if hung {
            bad(s, Status::CandidateHang, format!("no result in {} s", o.fn_timeout))
        } else {
            bad(s, Status::CandidateCrash, format!("worker exited with {status}"))
        };
        let _ = tx.send(Ok(r));
        start = i + 1;
    }
}
