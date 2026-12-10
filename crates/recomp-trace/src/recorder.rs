//! Low-overhead recorder: one buffer per thread, a background thread encodes and writes chunks.
//! Rust API (`Recorder`, `LocalRecorder`) plus a process-global C ABI (`rf_trace_*`).
use crate::format::*;
use std::cell::RefCell;
use std::ffi::{c_char, CStr};
use std::fs::File;
use std::io::{self, BufWriter};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;

#[derive(Clone, Debug)]
pub struct RecorderConfig {
    pub arch: u8,
    pub image_base: u64,
    pub producer: String,
    /// Bit mask of event kinds to keep (bit = `kind::*`).
    pub kinds: u32,
    /// Keep Block/Call/Write events only when their address is in one of these [lo, hi) ranges
    /// (empty = keep all).
    pub ranges: Vec<(u64, u64)>,
    /// Keep events only in every Nth frame (frame markers, kind 0, always recorded). 0 or 1 = all.
    pub sample_every: u64,
    /// Events buffered per thread before a hand-off to the writer thread.
    pub buf_events: usize,
    pub compress: bool,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        RecorderConfig {
            arch: ARCH_X86_64,
            image_base: 0,
            producer: "recomp-trace".into(),
            kinds: kind::ALL,
            ranges: Vec::new(),
            sample_every: 1,
            buf_events: 16384,
            compress: false,
        }
    }
}

#[derive(Clone, Copy)]
struct Raw {
    a: u64,
    b: u64,
    kind: u8,
    size: u8,
}

enum Msg {
    Buf(u32, Vec<Raw>),
    Finish,
}

struct Shared {
    kinds: u32,
    ranges: Vec<(u64, u64)>,
    sample_every: u64,
    buf_events: usize,
    active: AtomicBool,
    next_tid: AtomicU32,
}

pub struct Recorder {
    sh: Arc<Shared>,
    tx: mpsc::Sender<Msg>,
    join: Option<JoinHandle<io::Result<u64>>>,
}

fn to_event(r: Raw) -> Event {
    match r.kind {
        kind::BLOCK => Event::Block(r.a),
        kind::CALL => Event::Call(r.a),
        kind::RET => Event::Ret,
        kind::WRITE => Event::Write { addr: r.a, size: r.size, value: r.b },
        _ => Event::Marker { kind: r.a as u32, value: r.b },
    }
}

impl Recorder {
    pub fn start(path: &Path, cfg: RecorderConfig) -> io::Result<Recorder> {
        let f = BufWriter::with_capacity(1 << 20, File::create(path)?);
        let mut w = TraceWriter::new(f, Header::new(cfg.arch, cfg.image_base, &cfg.producer), cfg.compress)?;
        let (tx, rx) = mpsc::channel::<Msg>();
        let join = std::thread::spawn(move || -> io::Result<u64> {
            // Events before the first ThreadSwitch belong to thread 0.
            let mut last_tid = 0u32;
            while let Ok(m) = rx.recv() {
                match m {
                    Msg::Finish => break,
                    Msg::Buf(tid, v) => {
                        if tid != last_tid {
                            w.write_event(&Event::Thread(tid))?;
                            last_tid = tid;
                        }
                        for r in v {
                            w.write_event(&to_event(r))?;
                        }
                    }
                }
            }
            let (_f, total) = w.finish()?;
            Ok(total)
        });
        let sh = Arc::new(Shared {
            kinds: cfg.kinds,
            ranges: cfg.ranges,
            sample_every: cfg.sample_every,
            buf_events: cfg.buf_events.max(1),
            active: AtomicBool::new(true),
            next_tid: AtomicU32::new(0),
        });
        Ok(Recorder { sh, tx, join: Some(join) })
    }

    /// A per-thread handle. Create one per recording thread (ids 0, 1, 2 in creation order).
    pub fn local(&self) -> LocalRecorder {
        LocalRecorder {
            sh: self.sh.clone(),
            tx: self.tx.clone(),
            tid: self.sh.next_tid.fetch_add(1, Relaxed),
            buf: Vec::with_capacity(self.sh.buf_events),
        }
    }

    /// Stop the writer after all `LocalRecorder`s have been dropped or flushed. Returns the event count.
    pub fn finish(mut self) -> io::Result<u64> {
        let _ = self.tx.send(Msg::Finish);
        match self.join.take().unwrap().join() {
            Ok(r) => r,
            Err(_) => Err(io::Error::other("trace writer thread panicked")),
        }
    }
}

pub struct LocalRecorder {
    sh: Arc<Shared>,
    tx: mpsc::Sender<Msg>,
    tid: u32,
    buf: Vec<Raw>,
}

impl LocalRecorder {
    pub fn tid(&self) -> u32 {
        self.tid
    }
    #[inline]
    fn push(&mut self, k: u8, a: u64, b: u64, size: u8) {
        let sh = &*self.sh;
        if sh.kinds & (1u32 << k) == 0 {
            return;
        }
        if k == kind::MARKER {
            if a == MARKER_FRAME as u64 && sh.sample_every > 1 {
                sh.active.store(b % sh.sample_every == 0, Relaxed);
            }
        } else {
            if !sh.active.load(Relaxed) {
                return;
            }
            if !sh.ranges.is_empty() && (k == kind::BLOCK || k == kind::CALL || k == kind::WRITE) {
                if !sh.ranges.iter().any(|&(lo, hi)| a >= lo && a < hi) {
                    return;
                }
            }
        }
        self.buf.push(Raw { a, b, kind: k, size });
        if self.buf.len() >= sh.buf_events {
            self.flush();
        }
    }
    #[inline]
    pub fn block(&mut self, addr: u64) {
        self.push(kind::BLOCK, addr, 0, 0)
    }
    #[inline]
    pub fn call(&mut self, target: u64) {
        self.push(kind::CALL, target, 0, 0)
    }
    #[inline]
    pub fn ret(&mut self) {
        self.push(kind::RET, 0, 0, 0)
    }
    #[inline]
    pub fn write(&mut self, addr: u64, size: u8, value: u64) {
        self.push(kind::WRITE, addr, value, size)
    }
    #[inline]
    pub fn marker(&mut self, k: u32, value: u64) {
        self.push(kind::MARKER, k as u64, value, 0)
    }
    /// Hand the buffered events to the writer thread.
    pub fn flush(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let full = std::mem::replace(&mut self.buf, Vec::with_capacity(self.sh.buf_events));
        let _ = self.tx.send(Msg::Buf(self.tid, full));
    }
}

impl Drop for LocalRecorder {
    fn drop(&mut self) {
        self.flush();
    }
}

// ---------------------------------------------------------------- C ABI (one session per process)

static REC: Mutex<Option<Recorder>> = Mutex::new(None);
static PENDING: Mutex<Option<RecorderConfig>> = Mutex::new(None);
static READY: AtomicBool = AtomicBool::new(false);

thread_local! {
    static LOCAL: RefCell<Option<LocalRecorder>> = const { RefCell::new(None) };
}

fn pending(f: impl FnOnce(&mut RecorderConfig)) {
    let mut g = PENDING.lock().unwrap();
    f(g.get_or_insert_with(RecorderConfig::default));
}

#[inline]
fn with_local(f: impl FnOnce(&mut LocalRecorder)) {
    if !READY.load(Relaxed) {
        return;
    }
    let _ = LOCAL.try_with(|c| {
        let mut b = c.borrow_mut();
        if b.is_none() {
            if let Some(r) = REC.lock().unwrap().as_ref() {
                *b = Some(r.local());
            }
        }
        if let Some(l) = b.as_mut() {
            f(l);
        }
    });
}

/// Add a keep-range [lo, hi) for block/call/write addresses. Call before `rf_trace_init`.
#[no_mangle]
pub extern "C" fn rf_trace_add_range(lo: u64, hi: u64) {
    pending(|c| c.ranges.push((lo, hi)));
}
/// Bit mask of kinds to record (bit 0 block, 1 call, 2 ret, 3 write, 5 marker). Before init.
#[no_mangle]
pub extern "C" fn rf_trace_set_kinds(mask: u32) {
    pending(|c| c.kinds = mask);
}
/// Record only every Nth frame (needs frame markers, kind 0). Before init.
#[no_mangle]
pub extern "C" fn rf_trace_set_sampling(every_n_frames: u64) {
    pending(|c| c.sample_every = every_n_frames);
}
/// Start recording to `path`. arch: 0 x86, 1 x86-64, 2 aarch64. Returns 0 on success.
///
/// # Safety
/// `path` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn rf_trace_init(path: *const c_char, arch: u8, image_base: u64) -> i32 {
    if path.is_null() || READY.load(Relaxed) {
        return -1;
    }
    let Ok(p) = CStr::from_ptr(path).to_str() else { return -1 };
    let mut cfg = PENDING.lock().unwrap().take().unwrap_or_default();
    cfg.arch = arch;
    cfg.image_base = image_base;
    match Recorder::start(Path::new(p), cfg) {
        Ok(r) => {
            *REC.lock().unwrap() = Some(r);
            READY.store(true, Relaxed);
            0
        }
        Err(_) => -2,
    }
}
#[no_mangle]
pub extern "C" fn rf_trace_block(addr: u64) {
    with_local(|l| l.block(addr));
}
#[no_mangle]
pub extern "C" fn rf_trace_call(target: u64) {
    with_local(|l| l.call(target));
}
#[no_mangle]
pub extern "C" fn rf_trace_ret() {
    with_local(|l| l.ret());
}
#[no_mangle]
pub extern "C" fn rf_trace_write(addr: u64, size: u8, value: u64) {
    with_local(|l| l.write(addr, size, value));
}
#[no_mangle]
pub extern "C" fn rf_trace_marker(kind: u32, value: u64) {
    with_local(|l| l.marker(kind, value));
}
/// Flush the calling thread's buffer (call before a thread exits if it does not end normally).
#[no_mangle]
pub extern "C" fn rf_trace_flush() {
    let _ = LOCAL.try_with(|c| {
        if let Some(l) = c.borrow_mut().as_mut() {
            l.flush();
        }
    });
}
/// Flush this thread, stop the writer, finalize the file. Other threads must have flushed or
/// exited first. Returns the number of events written, or -1.
#[no_mangle]
pub extern "C" fn rf_trace_finish() -> i64 {
    READY.store(false, Relaxed);
    let _ = LOCAL.try_with(|c| c.borrow_mut().take());
    let r = REC.lock().unwrap().take();
    match r.map(|r| r.finish()) {
        Some(Ok(n)) => n as i64,
        _ => -1,
    }
}
