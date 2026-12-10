//! bpcov: one-shot breakpoint coverage for a running Windows process.
//!
//! Every function (or block) start of a `Program` gets a 0xCC byte. The first time a thread hits
//! one, the recorder restores the original byte, rewinds the instruction pointer and notes the
//! address, thread and time; that address never traps again, so a hot function costs one
//! exception in total. Prior art for the technique: gamozolabs/mesos (nothing is copied).
//!
//! The portable part (point selection, trace writing) builds everywhere; the debugger is
//! `cfg(windows)` and x86-64 only.

use crate::format::*;
use anyhow::Result;
use recomp_core::{Arch, Program};
use std::collections::BTreeMap;
use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Fn,
    Block,
}

/// Addresses to instrument (program space) -> is a function entry.
pub fn points(prog: &Program, level: Level) -> BTreeMap<u64, bool> {
    let mut m = BTreeMap::new();
    for f in &prog.functions {
        m.insert(f.entry.0, true);
        if level == Level::Block {
            for b in &f.blocks {
                m.entry(b.start.0).or_insert(false);
            }
        }
    }
    m
}

/// One first hit, in program space.
#[derive(Clone, Copy, Debug)]
pub struct Hit {
    pub t_us: u64,
    pub tid: u32,
    pub addr: u64,
    pub is_fn: bool,
}

#[derive(Debug, Default, Clone)]
pub struct CovReport {
    pub planted: usize,
    /// points not instrumented (unreadable, not in the module, or already 0xCC)
    pub skipped: usize,
    pub setup_ms: f64,
    pub hits: usize,
    pub threads: usize,
    pub elapsed_s: f64,
    pub detached: bool,
    /// unhit breakpoints put back at detach
    pub restored: usize,
    /// breakpoint bytes still in the target after detach (None: could not check)
    pub left_behind: Option<usize>,
    pub exit_code: Option<u32>,
}

pub fn write_trace<W: Write>(w: W, prog: &Program, level: Level, hits: &[Hit]) -> Result<W> {
    let arch = match prog.arch {
        Arch::X86 => ARCH_X86,
        Arch::X86_64 => ARCH_X86_64,
        Arch::Aarch64 => ARCH_AARCH64,
    };
    let mut tw = TraceWriter::new(w, Header::new(arch, prog.image_base.0, "recomp-trace cov"), false)?;
    let mut tid = u32::MAX;
    for h in hits {
        if h.tid != tid {
            tid = h.tid;
            tw.write_event(&Event::Thread(tid))?;
        }
        tw.write_event(&Event::Marker { kind: MARKER_TIME, value: h.t_us })?;
        if h.is_fn {
            tw.write_event(&Event::Call(h.addr))?;
        }
        if level == Level::Block || !h.is_fn {
            tw.write_event(&Event::Block(h.addr))?;
        }
    }
    Ok(tw.finish()?.0)
}

#[derive(Clone, Debug)]
pub enum Target {
    Launch(Vec<String>),
    Pid(u32),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub target: Target,
    pub level: Level,
    /// stop and detach after this long; None: until the process exits
    pub seconds: Option<f64>,
    /// instrument this DLL (file name) instead of the main executable
    pub module: Option<String>,
    /// after detaching a launched process, wait this long for it to exit
    pub wait_secs: f64,
}

#[cfg(windows)]
pub use win::run;

#[cfg(not(windows))]
pub fn run(_prog: &Program, _cfg: &Config) -> Result<(CovReport, Vec<Hit>)> {
    anyhow::bail!("bpcov needs Windows")
}

#[cfg(windows)]
mod win {
    use super::*;
    use anyhow::bail;
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    use windows_sys::Win32::System::Diagnostics::Debug::*;
    use windows_sys::Win32::System::Threading::*;

    const EXC_BREAKPOINT: i32 = 0x8000_0003u32 as i32;

    struct Planted {
        orig: u8,
        hit: bool,
        is_fn: bool,
    }

    struct Rec<'a> {
        prog: &'a Program,
        pts: BTreeMap<u64, bool>,
        proc: HANDLE,
        delta: u64,
        planted: HashMap<u64, Planted>,
        rep: CovReport,
        hits: Vec<Hit>,
        threads: HashSet<u32>,
        start: Instant,
        done_plant: bool,
    }

    fn write_byte(p: HANDLE, addr: u64, b: u8) -> bool {
        let mut n = 0usize;
        unsafe { WriteProcessMemory(p, addr as *const c_void, &b as *const u8 as *const c_void, 1, &mut n) != 0 && n == 1 }
    }

    impl Rec<'_> {
        fn plant(&mut self, base: u64) {
            if self.done_plant {
                return;
            }
            self.done_plant = true;
            let t0 = Instant::now();
            self.delta = base.wrapping_sub(self.prog.image_base.0);
            let mut pages: HashMap<u64, Option<Vec<u8>>> = HashMap::new();
            let pts: Vec<(u64, bool)> = self.pts.iter().map(|(a, f)| (*a, *f)).collect();
            for (a, is_fn) in pts {
                let rt = a.wrapping_add(self.delta);
                let page = rt & !0xfff;
                let buf = pages.entry(page).or_insert_with(|| {
                    let mut v = vec![0u8; 4096];
                    let mut n = 0usize;
                    let ok = unsafe { ReadProcessMemory(self.proc, page as *const c_void, v.as_mut_ptr() as *mut c_void, 4096, &mut n) != 0 };
                    (ok && n == 4096).then_some(v)
                });
                let Some(buf) = buf else {
                    self.rep.skipped += 1;
                    continue;
                };
                let orig = buf[(rt & 0xfff) as usize];
                if orig == 0xCC || !write_byte(self.proc, rt, 0xCC) {
                    self.rep.skipped += 1;
                    continue;
                }
                self.planted.insert(rt, Planted { orig, hit: false, is_fn });
            }
            unsafe { FlushInstructionCache(self.proc, std::ptr::null(), 0) };
            self.rep.planted = self.planted.len();
            self.rep.setup_ms = t0.elapsed().as_secs_f64() * 1000.0;
        }

        fn restore_all(&mut self) {
            for (&rt, p) in self.planted.iter_mut() {
                if !p.hit && write_byte(self.proc, rt, p.orig) {
                    p.hit = true;
                    self.rep.restored += 1;
                }
            }
            unsafe { FlushInstructionCache(self.proc, std::ptr::null(), 0) };
        }

        /// Handle a breakpoint exception at `addr`. Returns true when it was ours.
        fn on_breakpoint(&mut self, addr: u64, tid: u32) -> bool {
            let Some(p) = self.planted.get_mut(&addr) else { return false };
            if !p.hit {
                p.hit = true;
                write_byte(self.proc, addr, p.orig);
                unsafe { FlushInstructionCache(self.proc, addr as *const c_void, 1) };
                let (is_fn, orig_addr) = (p.is_fn, addr.wrapping_sub(self.delta));
                self.hits.push(Hit { t_us: self.start.elapsed().as_micros() as u64, tid, addr: orig_addr, is_fn });
            }
            // rewind (also for a second thread whose trap was queued before the byte came back)
            unsafe {
                let h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
                if !h.is_null() {
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = CONTEXT_CONTROL_AMD64;
                    if GetThreadContext(h, &mut ctx) != 0 && ctx.Rip == addr + 1 {
                        ctx.Rip = addr;
                        SetThreadContext(h, &ctx);
                    }
                    CloseHandle(h);
                }
            }
            true
        }
    }

    fn file_name_of(h: HANDLE) -> Option<String> {
        let mut buf = [0u16; 1024];
        let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]).rsplit('\\').next().unwrap_or("").to_string())
    }

    fn quote(a: &str) -> String {
        if a.is_empty() || a.contains([' ', '\t', '"']) {
            format!("\"{}\"", a.replace('"', "\\\""))
        } else {
            a.to_string()
        }
    }

    pub fn run(prog: &Program, cfg: &Config) -> Result<(CovReport, Vec<Hit>)> {
        if prog.arch != Arch::X86_64 {
            bail!("bpcov supports x86-64 targets only");
        }
        let mut rec = Rec {
            prog,
            pts: points(prog, cfg.level),
            proc: std::ptr::null_mut(),
            delta: 0,
            planted: HashMap::new(),
            rep: CovReport::default(),
            hits: Vec::new(),
            threads: HashSet::new(),
            start: Instant::now(),
            done_plant: false,
        };
        let mut child: Option<(HANDLE, u32)> = None;
        let pid = match &cfg.target {
            Target::Launch(args) => {
                let Some(exe) = args.first() else { bail!("--launch needs an executable") };
                let mut cmd: Vec<u16> = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ").encode_utf16().chain([0]).collect();
                let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
                si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
                let ok = unsafe {
                    CreateProcessW(std::ptr::null(), cmd.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, DEBUG_ONLY_THIS_PROCESS, std::ptr::null(), std::ptr::null(), &si, &mut pi)
                };
                if ok == 0 {
                    bail!("CreateProcess {exe}: error {}", std::io::Error::last_os_error());
                }
                unsafe { CloseHandle(pi.hThread) };
                child = Some((pi.hProcess, pi.dwProcessId));
                pi.dwProcessId
            }
            Target::Pid(p) => {
                if unsafe { DebugActiveProcess(*p) } == 0 {
                    bail!("DebugActiveProcess {p}: {}", std::io::Error::last_os_error());
                }
                *p
            }
        };
        // never take the target down with us
        unsafe { DebugSetProcessKillOnExit(0) };
        rec.start = Instant::now();
        let deadline = cfg.seconds.map(|s| rec.start + Duration::from_secs_f64(s));
        let want_module = cfg.module.as_ref().map(|m| m.to_ascii_lowercase());
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        let mut initial_bp = false;
        let mut detaching = false;
        let mut drain_until = rec.start;
        let mut exited = false;
        loop {
            if !detaching && deadline.is_some_and(|d| Instant::now() >= d) {
                detaching = true;
                rec.restore_all();
                drain_until = Instant::now() + Duration::from_millis(300);
            }
            if detaching && Instant::now() >= drain_until {
                break;
            }
            if unsafe { WaitForDebugEvent(&mut ev, 20) } == 0 {
                continue;
            }
            if detaching {
                // events still arrive for traps queued before the bytes came back
                drain_until = (Instant::now() + Duration::from_millis(300)).min(rec.start + Duration::from_secs_f64(cfg.seconds.unwrap_or(0.0) + 3.0));
            }
            rec.threads.insert(ev.dwThreadId);
            let mut status = DBG_CONTINUE;
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let ci = unsafe { ev.u.CreateProcessInfo };
                    rec.proc = ci.hProcess;
                    if !ci.hFile.is_null() {
                        unsafe { CloseHandle(ci.hFile) };
                    }
                    if want_module.is_none() && !detaching {
                        rec.plant(ci.lpBaseOfImage as u64);
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let li = unsafe { ev.u.LoadDll };
                    if let (Some(w), false) = (&want_module, detaching) {
                        if file_name_of(li.hFile).is_some_and(|n| n.to_ascii_lowercase() == *w) {
                            rec.plant(li.lpBaseOfDll as u64);
                        }
                    }
                    if !li.hFile.is_null() {
                        unsafe { CloseHandle(li.hFile) };
                    }
                }
                EXCEPTION_DEBUG_EVENT => {
                    let ex = unsafe { ev.u.Exception };
                    if ex.ExceptionRecord.ExceptionCode == EXC_BREAKPOINT {
                        let addr = ex.ExceptionRecord.ExceptionAddress as u64;
                        if !rec.on_breakpoint(addr, ev.dwThreadId) {
                            if !initial_bp {
                                initial_bp = true; // loader or attach breakpoint
                            } else {
                                status = DBG_EXCEPTION_NOT_HANDLED;
                            }
                        }
                    } else {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    rec.rep.exit_code = Some(unsafe { ev.u.ExitProcess.dwExitCode });
                    exited = true;
                }
                _ => {}
            }
            unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status) };
            if exited {
                break;
            }
        }
        rec.rep.elapsed_s = rec.start.elapsed().as_secs_f64();
        if !exited {
            if unsafe { DebugActiveProcessStop(pid) } == 0 {
                bail!("DebugActiveProcessStop: {}", std::io::Error::last_os_error());
            }
            rec.rep.detached = true;
            // check that no trap byte is left in the running target
            unsafe {
                let h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !h.is_null() {
                    let mut bad = 0usize;
                    let mut readable = true;
                    for (&rt, p) in &rec.planted {
                        let mut b = 0u8;
                        let mut n = 0usize;
                        if ReadProcessMemory(h, rt as *const c_void, &mut b as *mut u8 as *mut c_void, 1, &mut n) == 0 {
                            readable = false;
                            break;
                        }
                        if b != p.orig {
                            bad += 1;
                        }
                    }
                    rec.rep.left_behind = readable.then_some(bad);
                    CloseHandle(h);
                }
            }
            if let Some((h, _)) = child {
                let ms = (cfg.wait_secs * 1000.0) as u32;
                if unsafe { WaitForSingleObject(h, ms) } == WAIT_OBJECT_0 {
                    let mut code = 0u32;
                    if unsafe { GetExitCodeProcess(h, &mut code) } != 0 {
                        rec.rep.exit_code = Some(code);
                    }
                }
            }
        }
        if let Some((h, _)) = child {
            unsafe { CloseHandle(h) };
        }
        rec.rep.hits = rec.hits.len();
        rec.rep.threads = rec.threads.len();
        let _ = rec.prog;
        Ok((rec.rep, rec.hits))
    }
}
