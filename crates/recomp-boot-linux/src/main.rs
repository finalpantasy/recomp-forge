//! recomp-boot-linux: run a whole-program recompiled Linux x86-64 ELF as a native process.
//!
//! The lifted C is built into a DLL (with `c/hooks.c`); this binary maps the ELF image into
//! `recomp-rt-linux` guest memory, applies the dynamic relocations (imports become host stubs,
//! imported data objects get zeroed blocks), builds the System V process stack, and runs the
//! guest entry. `__libc_start_main` is provided here: it runs the init arrays, calls `main`, and
//! leaves through `exit`.
use anyhow::{bail, Context, Result};
use clap::Parser;
use object::{Object, ObjectSection, ObjectSymbol, RelocationFlags, RelocationTarget, SymbolKind};
use recomp_rt_linux::elf::ElfImage;
use recomp_rt_linux::regs::*;
use recomp_rt_linux::runtime::{Config, Import, Kind, PathMap, STUB_BASE, STUB_SIZE};
use recomp_rt_linux::syscall::syscall_insn;
use recomp_rt_linux::{Dispatch, Runtime};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::c_void;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Parser)]
struct Args {
    /// The ELF that was lifted
    elf: PathBuf,
    /// The DLL built from the lifted C plus c/hooks.c
    #[arg(long)]
    lib: PathBuf,
    /// Host directory the guest sees as /game (read only by convention)
    #[arg(long)]
    game_dir: PathBuf,
    /// Host directory the guest sees as /home/ats
    #[arg(long)]
    home_dir: PathBuf,
    /// Log file (runtime log, import trace, stop reason)
    #[arg(long)]
    log: PathBuf,
    /// Forward FMOD and Steam imports to the Windows DLLs in this directory
    #[arg(long)]
    bridge_dir: Option<PathBuf>,
    /// Debug: set the Steam env but do not register the bridge
    #[arg(long)]
    bridge_env_only: bool,
    /// Map X11/GLX/GL imports to Win32/WGL (recomp-rt-linux-gfx)
    #[arg(long)]
    gfx: bool,
    /// Stop after this many seconds
    #[arg(long, default_value_t = 540)]
    seconds: u64,
    /// Guest argv after argv[0]
    #[arg(last = true)]
    guest_args: Vec<String>,
}

// ---- C side ------------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone)]
struct CRegs {
    gpr: [u64; 16],
    rip: u64,
    rflags: u64,
    xmm: [[u64; 2]; 16],
    mxcsr: u64,
    x87: [u64; 8],
    x87_top: u64,
    x87_sw: u64,
    ymmh: [[u64; 2]; 16],
}

#[repr(C)]
struct CMem {
    base: *mut u8,
    guest_base: u64,
    size: u64,
}

type DispFn = extern "C" fn(*mut CRegs, *mut CMem, u64, u64, *const u64);
type ResumeFn = extern "C" fn(*const u64) -> !;
type UnhFn = extern "C" fn(*mut CRegs, u64, u32, u64);
type SysFn = extern "C" fn(*mut CRegs, u64);
type CallFn = extern "C" fn(*mut CRegs, *mut CMem, u64, u64) -> i32;
type SetHooks = extern "C" fn(DispFn, UnhFn, SysFn);

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(first: u32, h: extern "system" fn(*mut [usize; 2]) -> i32) -> *mut c_void;
    fn LoadLibraryA(p: *const u8) -> *mut c_void;
    fn GetProcAddress(h: *mut c_void, n: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

struct Globals {
    rt: Arc<Runtime>,
    call: CallFn,
    resume: ResumeFn,
    jmps: Mutex<std::collections::HashMap<u64, [u64; 30]>>,
    mem: *mut CMem,
    log: Mutex<std::fs::File>,
    trace: Mutex<VecDeque<String>>,
    counts: Mutex<BTreeMap<String, u64>>,
    calls: AtomicU64,
    init: InitInfo,
}
unsafe impl Send for Globals {}
unsafe impl Sync for Globals {}
static G: OnceLock<Globals> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);
static MAIN_START: AtomicU64 = AtomicU64::new(0);
/// Guest executable segment [start, end), for the stack scan at STOP.
static TEXT: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

fn g() -> &'static Globals {
    G.get().expect("globals")
}

fn to_regs(c: &CRegs, fs: u64) -> Regs {
    Regs { gpr: c.gpr, rip: c.rip, rflags: c.rflags, xmm: c.xmm, fs_base: fs }
}
fn from_regs(c: &mut CRegs, r: &Regs) {
    c.gpr = r.gpr;
    c.rip = r.rip;
    c.rflags = r.rflags;
    c.xmm = r.xmm;
}
fn new_cregs(r: &Regs) -> CRegs {
    CRegs {
        gpr: r.gpr,
        rip: r.rip,
        rflags: r.rflags,
        xmm: r.xmm,
        mxcsr: 0x1f80,
        x87: [0; 8],
        x87_top: 0,
        x87_sw: 0,
        ymmh: [[0; 2]; 16],
    }
}

fn say(s: &str) {
    if let Some(g) = G.get() {
        let _ = writeln!(g.log.lock().unwrap(), "{s}");
    }
    eprintln!("{s}");
}

/// Print the runtime log tail, the last import calls and the per-import counts, then exit.
fn stop(why: &str, code: i32) -> ! {
    if STOPPING.swap(true, Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(code);
    }
    let g = g();
    drain_log();
    say(&format!("STOP: {why}"));
    triage_lines();
    say(&format!("import calls so far: {}", g.calls.load(Ordering::Relaxed)));
    say("last import calls (oldest first):");
    for l in g.trace.lock().unwrap().iter() {
        say(&format!("  {l}"));
    }
    let mut counts: Vec<_> = g.counts.lock().unwrap().iter().map(|(k, v)| (*v, k.clone())).collect();
    counts.sort_by(|a, b| b.cmp(a));
    say("most called imports:");
    for (n, k) in counts.iter().take(25) {
        say(&format!("  {n:>10} {k}"));
    }
    let _ = g.log.lock().unwrap().flush();
    std::process::exit(code)
}

fn drain_log() {
    let g = g();
    let lines: Vec<String> = std::mem::take(&mut *g.rt.log.lock().unwrap());
    let mut f = g.log.lock().unwrap();
    let mut i = 0;
    while i < lines.len() {
        let mut j = i + 1;
        while j < lines.len() && lines[j] == lines[i] {
            j += 1;
        }
        if j - i > 1 {
            let _ = writeln!(f, "rt: {} (x{})", lines[i], j - i);
        } else {
            let _ = writeln!(f, "rt: {}", lines[i]);
        }
        i = j;
    }
    let _ = f.flush();
}

extern "C" fn hook_unhandled(r: *mut CRegs, addr: u64, word: u32, fs: u64) {
    let g = g();
    let c = unsafe { &mut *r };
    snap(c);
    TFS.with(|t| t.set(fs));
    if is_div(g, addr) {
        // a lifted div/idiv whose divisor was 0 (or quotient overflowed): #DE, SIGFPE/FPE_INTDIV on Linux
        let names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        let regs: Vec<String> = names.iter().zip(&c.gpr).map(|(n, v)| format!("{n}={v:#x}")).collect();
        note(&format!("SIGFPE (integer divide fault) at {addr:#x}; regs at the fault: {}", regs.join(" ")));
        deliver(c, fs, 8, 1, addr, addr, 0);
        stop(&format!("SIGFPE: integer divide fault at {addr:#x} (word {word:#010x}), no guest handler"), 136);
    }
    // #UD: SIGILL / ILL_ILLOPN
    deliver(c, fs, 4, 2, addr, addr, 6);
    let rsp = c.gpr[RSP];
    stop(&format!("unhandled instruction at {addr:#x} (word {word:#010x}), rsp {rsp:#x}, no SIGILL handler"), 98);
}

thread_local! {
    static IN_SIGNAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Guest fs base of this host thread at its last import or trap.
    static TFS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Deliver synchronous signal `sig` to the guest handler, Linux style: siginfo and ucontext on the
/// guest stack, handler(sig, info, uc). A handler that longjmps (the game's CPU probes) never comes
/// back here. Returns only when there is no handler; a handler that returns or exits ends the run
/// (resuming mid-function at a new rip is not supported).
fn deliver(c: &mut CRegs, fs: u64, sig: i32, code: i32, fault_addr: u64, rip: u64, trapno: u64) {
    let g = g();
    let handler = g.rt.sig_handler(sig);
    if handler <= 1 {
        return;
    }
    if IN_SIGNAL.with(|s| s.replace(true)) {
        stop(&format!("signal {sig} at {rip:#x} while running a guest signal handler"), 128 + sig);
    }
    let Some(f) = recomp_rt_linux::sigframe::write_frame(&g.rt.mem, &c.gpr, rip, c.rflags, c.mxcsr as u32, &c.xmm, sig, code, fault_addr, trapno) else {
        stop(&format!("signal {sig} at {rip:#x}: no room for a signal frame below rsp {:#x}", c.gpr[RSP]), 128 + sig);
    };
    note(&format!("signal {sig} (code {code}) at {rip:#x} addr {fault_addr:#x} -> handler {handler:#x} info {:#x} uc {:#x}", f.info, f.uc));
    let mut regs = to_regs(c, fs);
    regs.gpr[RSP] = f.sp;
    regs.gpr[RDI] = sig as u64;
    regs.gpr[RSI] = f.info;
    regs.gpr[RDX] = f.uc;
    regs.gpr[RAX] = 0;
    g.rt.call(&mut regs, handler);
    IN_SIGNAL.with(|s| s.set(false));
    if let Some(code) = g.rt.exited() {
        stop(&format!("guest exit from signal {sig} handler {handler:#x}, code {code}"), code as i32);
    }
    let (_, nrip, _) = recomp_rt_linux::sigframe::read_frame(&g.rt.mem, f.uc);
    stop(&format!("signal {sig} handler {handler:#x} returned for {rip:#x} (resume rip {nrip:#x}); resuming is not supported"), 128 + sig);
}

extern "C" fn hook_syscall(r: *mut CRegs, fs: u64) {
    let g = g();
    let c = unsafe { &mut *r };
    let mut regs = to_regs(c, fs);
    let nr = regs.gpr[RAX];
    note(&format!("syscall {nr}"));
    syscall_insn(&g.rt, &mut regs);
    from_regs(c, &regs);
    if let Some(code) = g.rt.exited() {
        stop(&format!("guest exit via syscall, code {code}"), code as i32);
    }
}

static LIB_BASE: AtomicU64 = AtomicU64::new(0);
static LIB_SIZE: AtomicU64 = AtomicU64::new(0);

extern "system" fn veh(p: *mut [usize; 2]) -> i32 {
    unsafe {
        let rec = (*p)[0] as *const u8;
        let ctx = (*p)[1] as *const u8;
        let code = *(rec as *const u32);
        if code != 0xC000_0005 && code != 0xC000_001D && code != 0xC000_0096 && code != 0xC000_0094 {
            return 0;
        }
        let addr = *(rec.add(16) as *const u64);
        let info0 = *(rec.add(32) as *const u64);
        let info1 = *(rec.add(40) as *const u64);
        let rip = *(ctx.add(0xF8) as *const u64);
        let rsp = *(ctx.add(0x98) as *const u64);
        if code == 0xC000_0005 {
            if let Some(g) = G.get() {
                if g.rt.mem.commit_fault(info1) {
                    return -1; // EXCEPTION_CONTINUE_EXECUTION: a lazily reserved guest page was touched
                }
            }
        }
        let base = LIB_BASE.load(Ordering::Relaxed);
        // a fault in lifted code is the guest's own SIGSEGV / SIGFPE: let its handler see it (registers are
        // this thread's as of its last import; the exact guest rip of the fault is not tracked)
        let snapd = TSNAP.with(|t| t.get());
        if let (Some(s), Some(g)) = (snapd, G.get()) {
            if rip >= base && rip - base < LIB_SIZE.load(Ordering::Relaxed) {
                let (sig, scode, trap) = if code == 0xC000_0094 { (8, 1, 0) } else if code == 0xC000_0005 { (11, 1, 14) } else { (4, 2, 6) };
                let hb = g.rt.mem.ptr(g.rt.mem.guest_base, 1).map_or(0, |p| p as u64);
                let gaddr = if info1 >= hb && info1 - hb < g.rt.mem.size { info1 - hb + g.rt.mem.guest_base } else { info1 };
                let mut c = std::mem::zeroed::<CRegs>();
                c.gpr.copy_from_slice(&s[..16]);
                c.rflags = 0x202;
                c.mxcsr = 0x1f80;
                let fs = TFS.with(|t| t.get());
                note(&format!("host exception {code:#x} at lifted.dll rva {:#x}, guest address {gaddr:#x}", rip.wrapping_sub(base)));
                deliver(&mut c, fs, sig, scode, if sig == 11 { gaddr } else { 0 }, 0, trap);
            }
        }
        let base = LIB_BASE.load(Ordering::Relaxed);
        stop(&format!("host exception {code:#x} at rip {rip:#x} (lifted.dll rva {:#x}), access {info0} address {info1:#x}, rsp {rsp:#x}, pc-ish {addr:#x}", rip.wrapping_sub(base)), 139);
    }
}

fn note(name: &str) {
    let g = g();
    let s = MAIN_START.load(Ordering::Relaxed);
    let c = g.calls.load(Ordering::Relaxed);
    if s != 0 && c < s + 1500 {
        let _ = writeln!(g.log.lock().unwrap(), "call: {name}");
    }
    g.calls.fetch_add(1, Ordering::Relaxed);
    *g.counts.lock().unwrap().entry(name.to_string()).or_default() += 1;
    let mut t = g.trace.lock().unwrap();
    if t.len() >= 60 {
        t.pop_front();
    }
    t.push_back(name.to_string());
    drop(t);
    trace_thread(name);
}

/// Imports named in env RECOMP_ARGLOG (comma list) log their first four args and the return value.
/// A name ending in `!` logs only calls whose first or second argument is a small non-null value (a
/// pointer missing its base).
fn arglog_at(name: &str, a0: u64, a1: u64) -> bool {
    static L: OnceLock<Vec<String>> = OnceLock::new();
    L.get_or_init(|| std::env::var("RECOMP_ARGLOG").map(|v| v.split(',').map(|s| s.trim().to_string()).collect()).unwrap_or_default())
        .iter()
        .any(|n| n == name || (n.strip_suffix('!') == Some(name) && ((1..0x10_0000).contains(&a0) || (1..0x10_0000).contains(&a1))))
}

/// True when the trapping instruction is an integer div/idiv (#DE on hardware, SIGFPE on Linux).
fn is_div(g: &Globals, addr: u64) -> bool {
    let Some(b) = g.rt.mem.read_vec(addr, 15) else { return false };
    let mut i = 0;
    while i < b.len() && (matches!(b[i], 0x66 | 0x67 | 0xf2 | 0xf3 | 0x2e | 0x3e | 0x26 | 0x36 | 0x64 | 0x65) || (0x40..=0x4f).contains(&b[i])) {
        i += 1;
    }
    i + 1 < b.len() && matches!(b[i], 0xf6 | 0xf7) && matches!((b[i + 1] >> 3) & 7, 6 | 7)
}

extern "C" fn hook_dispatch(r: *mut CRegs, m: *mut CMem, target: u64, fs: u64, ctx: *const u64) {
    let g = g();
    let name = g.rt.imports.read().unwrap().at(target).map(|i| i.name.clone());
    match name {
        None => {
            if (g.call)(r, m, target, fs) != 0 {
                let rsp = unsafe { (*r).gpr[RSP] };
                let ret = g.rt.mem.read_u64(rsp);
                stop(
                    &format!("unresolved indirect target {target:#x} (return address {ret:#x}, rsp {rsp:#x})"),
                    99,
                );
            }
        }
        Some(name) => {
            note(&name);
            snap(unsafe { &*r });
            TFS.with(|t| t.set(fs));
            let c = unsafe { &mut *r };
            let mut regs = to_regs(c, fs);
            let env = regs.arg(0);
            if matches!(name.as_str(), "getenv" | "secure_getenv" | "fopen" | "fopen64" | "access" | "stat" | "stat64" | "__xstat" | "lstat" | "realpath" | "readlink" | "getcwd" | "getpwuid" | "getpwuid_r" | "mkdir" | "chdir" | "opendir" | "dlopen" | "open" | "open64") {
                let a = if name.starts_with("__x") { regs.arg(1) } else { regs.arg(0) };
                let s = g.rt.mem.cstr(a).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                let _ = writeln!(g.log.lock().unwrap(), "arg: {name}({s:?}) fs={fs:#x}");
            }
            let a4 = [regs.arg(0), regs.arg(1), regs.arg(2), regs.arg(3)];
            if matches!(name.as_str(), "strtold" | "strtold_l" | "__strtold_l" | "__strtold_internal") {
                // long double comes back in st(0): parse as strtod does, then push it on the lifted x87
                // stack (x87[0] = st(0), values kept as f64 bits like the lifter's x87 model)
                (recomp_rt_linux::resolve("strtod").1)(&g.rt, &mut regs);
                let v = regs.xmm[0][0];
                from_regs(c, &regs);
                c.x87.copy_within(0..7, 1);
                c.x87[0] = v;
                c.gpr[RSP] += 8;
                return;
            }
            let stk = |m: &recomp_rt_linux::mem::GuestMem, s: u64| (0..6).map(|i| format!("{:#x}", m.read_u64(s + 8 * i))).collect::<Vec<_>>().join(",");
            let before = if arglog_at(&name, a4[0], a4[1]) { stk(&g.rt.mem, c.gpr[RSP]) } else { String::new() };
            g.rt.invoke(&mut regs, target);
            if arglog_at(&name, a4[0], a4[1]) {
                let ret = g.rt.mem.read_u64(c.gpr[RSP]);
                let _ = writeln!(g.log.lock().unwrap(), "argl: {name}({:#x}, {:#x}, {:#x}, {:#x}) -> {:#x} ret@{ret:#x} {:?} stack before [{before}] after [{}]", a4[0], a4[1], a4[2], a4[3], regs.gpr[RAX], std::thread::current().id(), stk(&g.rt.mem, c.gpr[RSP]));
            }
            if matches!(name.as_str(), "pthread_self" | "gettid" | "pthread_equal" | "sched_getcpu" | "syscall" | "pthread_getspecific" | "pthread_setspecific" | "pthread_key_create" | "pthread_create") {
                let _ = writeln!(g.log.lock().unwrap(), "tid: {name} a0={:#x} a1={:#x} ret={:#x} fs={:#x} host={:?}", env, regs.arg(1), regs.gpr[RAX], fs, std::thread::current().id());
            }
            from_regs(c, &regs);
            if matches!(name.as_str(), "_setjmp" | "setjmp" | "__sigsetjmp" | "sigsetjmp" | "__setjmp") {
                let mut b = [0u64; 30];
                for i in 0..8 {
                    b[i] = unsafe { *ctx.add(i) };
                }
                b[8] = ctx as u64 + 64;
                b[9] = unsafe { *ctx.add(8) };
                for i in 0..20 {
                    b[10 + i] = unsafe { *ctx.sub(21).add(i) }; // xmm6..15 saved below the register block
                }
                g.jmps.lock().unwrap().insert(env, b);
            }
            if let Some(to) = recomp_rt_linux::boot::take_longjmp() {
                let blk = g.jmps.lock().unwrap().get(&env).copied();
                match blk {
                    Some(b) => {
                        note(&format!("longjmp -> {to:#x}"));
                        IN_SIGNAL.with(|s| s.set(false)); // siglongjmp out of a signal handler
                        (g.resume)(b.as_ptr())
                    }
                    None => stop(&format!("longjmp to {to:#x} via {name}: no saved context for env {env:#x}"), 96),
                }
            }
            c.gpr[RSP] += 8; // the import returns: pop the return address the call pushed
            if let Some(code) = g.rt.exited() {
                stop(&format!("guest exit via {name}, code {code}"), code as i32);
            }
        }
    }
}

struct Disp;
impl Dispatch for Disp {
    fn call(&self, _rt: &Arc<Runtime>, regs: &mut Regs, target: u64) {
        let g = g();
        let mut c = new_cregs(regs);
        if (g.call)(&mut c, g.mem, target, regs.fs_base) != 0 {
            stop(&format!("host call to unresolved guest address {target:#x}"), 99);
        }
        regs.gpr = c.gpr;
        regs.rip = c.rip;
        regs.rflags = c.rflags;
        regs.xmm = c.xmm;
    }
}

// ---- process setup -------------------------------------------------------------------------

#[derive(Default)]
struct InitInfo {
    preinit: Vec<u64>,
    init: Option<u64>,
    init_array: Vec<u64>,
}

fn add_import(rt: &Runtime, name: &str, f: recomp_rt_linux::HostFn) -> u64 {
    let mut t = rt.imports.write().unwrap();
    t.imports.push(Import { name: name.to_string(), kind: Kind::Forwarded, f });
    STUB_BASE + (t.imports.len() as u64 - 1) * STUB_SIZE
}

fn libc_start_main(rt: &Arc<Runtime>, r: &mut Regs) {
    let (main, argc, argv, init) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let envp = argv + (argc + 1) * 8;
    let info = &g().init;
    rt.log(format!("__libc_start_main: main {main:#x} argc {argc} init {init:#x}"));
    let mut run = |r: &mut Regs, f: u64, what: &str| {
        rt.log(format!("init: {what} {f:#x}"));
        r.gpr[RDI] = argc;
        r.gpr[RSI] = argv;
        r.gpr[RDX] = envp;
        rt.call(r, f);
    };
    for &f in &info.preinit {
        run(r, f, "preinit");
    }
    if init != 0 {
        run(r, init, "init (from libc_start_main)");
    } else {
        if let Some(f) = info.init {
            run(r, f, ".init");
        }
        for &f in &info.init_array {
            run(r, f, "init_array");
        }
    }
    drain_log();
    say("init done, calling main");
    MAIN_START.store(g().calls.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    r.gpr[RDI] = argc;
    r.gpr[RSI] = argv;
    r.gpr[RDX] = envp;
    rt.call(r, main);
    let code = r.gpr[RAX] as i32;
    if rt.exited().is_none() {
        let base = r.clone();
        recomp_rt_linux::boot::run_exit(rt, &base, code);
    }
}

fn std_index(n: &str) -> Option<usize> {
    ["stdin", "stdout", "stderr"].iter().position(|s| *s == n)
}

struct Reloc {
    kind: &'static str,
    n: u64,
}

fn load_image(rt: &Arc<Runtime>, file: &[u8], over: &BTreeMap<String, u64>) -> Result<(InitInfo, Vec<Reloc>, Vec<String>)> {
    let obj = object::File::parse(file).context("parse ELF")?;
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut notes = vec![];
    let mut objs: BTreeMap<String, u64> = BTreeMap::new();
    let dsyms: std::collections::HashMap<_, _> = obj.dynamic_symbols().map(|s| (s.index(), s)).collect();
    if let Some(rels) = obj.dynamic_relocations() {
        for (off, rel) in rels {
            let RelocationFlags::Elf { r_type } = rel.flags() else { continue };
            let sym = match rel.target() {
                RelocationTarget::Symbol(i) => dsyms.get(&i),
                _ => None,
            };
            let name = sym.as_ref().and_then(|s| s.name().ok()).unwrap_or("").to_string();
            let defined = sym.as_ref().map_or(false, |s| !s.is_undefined());
            let is_data = sym.as_ref().map_or(false, |s| s.kind() == SymbolKind::Data);
            let bump = |c: &mut BTreeMap<&'static str, u64>, k: &'static str| *c.entry(k).or_default() += 1;
            match r_type {
                8 => {
                    rt.mem.write_u64(off, rel.addend() as u64);
                    bump(&mut counts, "RELATIVE");
                }
                6 | 7 | 1 => {
                    let v = if defined {
                        sym.as_ref().unwrap().address().wrapping_add(if r_type == 1 { rel.addend() as u64 } else { 0 })
                    } else if is_data {
                        let a = *objs.entry(name.clone()).or_insert_with(|| {
                            let a = rt.mem.arena_alloc(4096, 64).unwrap_or(0);
                            if let Some(i) = std_index(&name) {
                                rt.mem.write_u64(a, recomp_rt_linux::stdio::std_stream(rt, i));
                            }
                            a
                        });
                        a.wrapping_add(if r_type == 1 { rel.addend() as u64 } else { 0 })
                    } else if name.is_empty() {
                        0
                    } else if let Some(&o) = over.get(&name) {
                        o
                    } else {
                        rt.import_addr(&name)
                    };
                    rt.mem.write_u64(off, v);
                    bump(&mut counts, if r_type == 7 { "JUMP_SLOT" } else if r_type == 6 { "GLOB_DAT" } else { "64" });
                }
                5 => {
                    // COPY: the symbol's initial value comes from the shared object; leave zeros
                    // but give pointer-valued FILE* globals a nonzero block.
                    if let Some(i) = std_index(&name) {
                        rt.mem.write_u64(off, recomp_rt_linux::stdio::std_stream(rt, i));
                    }
                    notes.push(format!("COPY reloc {name} at {off:#x}"));
                    bump(&mut counts, "COPY");
                }
                37 => {
                    notes.push(format!("IRELATIVE at {off:#x} not applied"));
                    bump(&mut counts, "IRELATIVE");
                }
                t => {
                    notes.push(format!("reloc type {t} ({name}) at {off:#x} not applied"));
                    bump(&mut counts, "other");
                }
            }
        }
    }
    let arr = |name: &str| -> Vec<u64> {
        let Some(s) = obj.section_by_name(name) else { return vec![] };
        (0..s.size() / 8).map(|i| rt.mem.read_u64(s.address() + i * 8)).filter(|&a| a != 0 && a != u64::MAX).collect()
    };
    let info = InitInfo {
        preinit: arr(".preinit_array"),
        init: obj.section_by_name(".init").map(|s| s.address()),
        init_array: arr(".init_array"),
    };
    Ok((info, counts.into_iter().map(|(kind, n)| Reloc { kind, n }).collect(), notes))
}

fn main() -> Result<()> {
    let a = Args::parse();
    let file = std::fs::read(&a.elf).context("read ELF")?;
    let img = ElfImage::parse(&file)?;
    if let Some(s) = img.segments.iter().find(|s| s.flags & 1 != 0) {
        TEXT.0.store(s.vaddr, Ordering::Relaxed);
        TEXT.1.store(s.vaddr + s.memsz, Ordering::Relaxed);
    }
    let mut path_map = PathMap::default();
    path_map.rules.push(("/game".into(), a.game_dir.clone()));
    path_map.rules.push(("/home/ats".into(), a.home_dir.clone()));
    path_map.readonly.push("/game".into());
    let cfg = Config { arena_len: 48 << 30, path_map, ..Default::default() };
    let rt = Runtime::new(&img, &file, cfg)?;
    let mut over = BTreeMap::new();
    over.insert("__libc_start_main".to_string(), add_import(&rt, "__libc_start_main", libc_start_main));
    *rt.x.cwd.lock().unwrap() = "/home/ats".into();
    if a.gfx {
        rt.set_resolver(Arc::new(|n| recomp_rt_linux_gfx::lookup_kind(n)));
    }
    let (init, relocs, notes) = load_image(&rt, &file, &over)?;

    if let Some(d) = &a.bridge_dir {
        // a build not started by Steam is identified by environment (as a dev build would be)
        std::env::set_var("SteamAppId", "270880");
        std::env::set_var("SteamGameId", "270880");
        if a.bridge_env_only {
            eprintln!("bridge: env only");
        } else {
            let rep = recomp_rt_linux_bridge::register(&rt, d);
        eprintln!("bridge: fmod mapped {} stubbed {}, steam mapped {} stubbed {}, dlls {:?}", rep.fmod.mapped, rep.fmod.stubbed.len(), rep.steam.mapped, rep.steam.stubbed.len(), rep.dlls);
        }
    }
    let lib = unsafe { LoadLibraryA(format!("{}\0", a.lib.display()).as_ptr()) };
    if lib.is_null() {
        bail!("LoadLibrary {} failed: error {}", a.lib.display(), unsafe { GetLastError() });
    }
    LIB_BASE.store(lib as u64, Ordering::Relaxed);
    {
        let mut info = [0u64; 3];
        unsafe { K32GetModuleInformation(GetCurrentProcess(), lib as isize, &mut info, 24) };
        LIB_SIZE.store(info[1] & 0xffff_ffff, Ordering::Relaxed);
    }
    unsafe { AddVectoredExceptionHandler(1, veh) };
    let sym = |n: &str| -> Result<*mut c_void> {
        let p = unsafe { GetProcAddress(lib, format!("{n}\0").as_ptr()) };
        if p.is_null() {
            bail!("missing export {n}");
        }
        Ok(p)
    };
    let call: CallFn = unsafe { std::mem::transmute(sym("rfb_call")?) };
    let resume: ResumeFn = unsafe { std::mem::transmute(sym("rfb_resume")?) };
    let set_hooks: SetHooks = unsafe { std::mem::transmute(sym("rfb_set_hooks")?) };
    let base = rt.mem.ptr(rt.mem.guest_base, 1).context("guest base pointer")?;
    let cmem = Box::into_raw(Box::new(CMem { base, guest_base: rt.mem.guest_base, size: rt.mem.size }));
    if let Some(d) = a.log.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::create_dir_all(&a.home_dir)?;
    let log = std::fs::File::create(&a.log)?;
    let ok = G
        .set(Globals {
            rt: rt.clone(),
            call,
            resume,
            jmps: Mutex::new(Default::default()),
            mem: cmem,
            log: Mutex::new(log),
            trace: Mutex::new(VecDeque::new()),
            counts: Mutex::new(BTreeMap::new()),
            calls: AtomicU64::new(0),
            init,
        })
        .is_ok();
    assert!(ok);
    set_hooks(hook_dispatch, hook_unhandled, hook_syscall);
    rt.set_dispatch(Arc::new(Disp));

    say(&format!(
        "image {:#x}..{:#x}, entry {:#x}, relocs: {}",
        img.span().0,
        img.span().1,
        img.entry,
        relocs.iter().map(|r| format!("{} {}", r.kind, r.n)).collect::<Vec<_>>().join(", ")
    ));
    for n in notes.iter().take(40) {
        say(&format!("note: {n}"));
    }
    let imports = rt.imports.read().unwrap().imports.len();
    let missing: Vec<String> = rt
        .imports
        .read()
        .unwrap()
        .imports
        .iter()
        .filter(|i| i.kind == Kind::Missing)
        .map(|i| i.name.clone())
        .collect();
    say(&format!("imports bound {imports}, missing {}", missing.len()));
    for m in &missing {
        say(&format!("missing import: {m}"));
    }

    // Process stack: strings, AT_RANDOM bytes, then argc/argv/envp/auxv.
    let mut regs = rt.new_main_regs().context("main stack")?;
    let mut sp = regs.gpr[RSP];
    let mut push_str = |s: &str, sp: &mut u64| -> u64 {
        *sp -= s.len() as u64 + 1;
        rt.mem.write(*sp, s.as_bytes());
        rt.mem.write(*sp + s.len() as u64, &[0]);
        *sp
    };
    let argv0 = "/game/bin/linux_x64/amtrucks";
    let mut argv = vec![push_str(argv0, &mut sp)];
    for s in &a.guest_args {
        argv.push(push_str(s, &mut sp));
    }
    let env = ["HOME=/home/ats", "USER=ats", "PWD=/game", "LANG=en_US.UTF-8", "PATH=/usr/bin:/bin", "SHELL=/bin/sh", "DISPLAY=:0", "SteamAppId=270880", "SteamGameId=270880"];
    let envp: Vec<u64> = env.iter().map(|s| push_str(s, &mut sp)).collect();
    for (s, p) in env.iter().zip(&envp) {
        if let Some((k, v)) = s.split_once('=') {
            rt.x.env.lock().unwrap().insert(k.to_string(), p + k.len() as u64 + 1);
            let _ = v;
        }
    }
    sp -= 16;
    sp &= !0xf;
    rt.mem.write(sp, &[0x5a; 16]);
    let random = sp;
    let phdr = img.segments.first().map_or(0, |s| s.vaddr) + 64;
    let auxv: [(u64, u64); 9] =
        [(33, 0), (6, 4096), (3, phdr), (4, 56), (5, 0), (9, img.entry), (23, 0), (25, random), (0, 0)];
    let mut items: Vec<u64> = vec![argv.len() as u64];
    items.extend(&argv);
    items.push(0);
    items.extend(&envp);
    items.push(0);
    for (k, v) in auxv {
        items.push(k);
        items.push(v);
    }
    sp = (sp - items.len() as u64 * 8) & !0xf;
    for (i, v) in items.iter().enumerate() {
        rt.mem.write_u64(sp + i as u64 * 8, *v);
    }
    regs.gpr[RSP] = sp;
    regs.gpr[RDX] = 0;
    regs.rip = img.entry;
    say(&format!("guest stack at {sp:#x}, argc {}, starting at entry {:#x}", argv.len(), img.entry));

    // Watchdog and log drainer.
    let secs = a.seconds;
    std::thread::spawn(move || {
        let t = std::time::Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(250));
            drain_log();
            if t.elapsed().as_secs() >= secs {
                stop(&format!("time limit {secs} s"), 124);
            }
        }
    });
    let rt2 = rt.clone();
    let cmem_addr = cmem as usize;
    let h = std::thread::Builder::new().stack_size(1 << 30).spawn(move || {
        let regs = regs;
        let mut c = new_cregs(&regs);
        let rc = (call)(&mut c, cmem_addr as *mut CMem, rt2.entry, regs.fs_base);
        if rc != 0 {
            stop(&format!("entry {:#x} has no lifted function", rt2.entry), 99);
        }
        stop("entry returned", 0);
    })?;
    let _ = h.join();
    stop("loader thread ended", 1);
}

// ---- crash triage lines (parsed by recomp-triage) ------------------------------------------

static SNAP: [AtomicU64; 17] = [const { AtomicU64::new(0) }; 17];
thread_local! {
    /// Guest registers at this host thread's last import call (the VEH runs on the faulting thread).
    static TSNAP: std::cell::Cell<Option<[u64; 17]>> = const { std::cell::Cell::new(None) };
    /// This host thread's last import calls.
    static TTRACE: std::cell::RefCell<VecDeque<String>> = const { std::cell::RefCell::new(VecDeque::new()) };
}

fn snap(c: &CRegs) {
    let mut s = [0u64; 17];
    for i in 0..16 {
        SNAP[i].store(c.gpr[i], Ordering::Relaxed);
        s[i] = c.gpr[i];
    }
    SNAP[16].store(c.rip, Ordering::Relaxed);
    s[16] = c.rip;
    TSNAP.with(|t| t.set(Some(s)));
}

fn trace_thread(name: &str) {
    TTRACE.with(|t| {
        let mut t = t.borrow_mut();
        if t.len() >= 40 {
            t.pop_front();
        }
        t.push_back(name.to_string());
    });
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn K32EnumProcessModules(p: isize, m: *mut isize, cb: u32, need: *mut u32) -> i32;
    fn K32GetModuleBaseNameA(p: isize, m: isize, name: *mut u8, n: u32) -> u32;
    fn K32GetModuleInformation(p: isize, m: isize, info: *mut [u64; 3], cb: u32) -> i32;
}

fn triage_lines() {
    let g = g();
    let mine = TSNAP.with(|t| t.get());
    let gp: Vec<u64> = match mine {
        Some(s) => s[..16].to_vec(),
        None => (0..16).map(|i| SNAP[i].load(Ordering::Relaxed)).collect(),
    };
    let ok = |a: u64| a >= 0x1000 && g.rt.mem.contains(a, 8);
    let rd = |a: u64| if ok(a) { g.rt.mem.read_u64(a) } else { 0 };
    let (rsp, rbp, rdi) = (gp[4], gp[5], gp[7]);
    if mine.is_some() {
        say(&format!("guest state is as of this host thread's ({:?}) last import call", std::thread::current().id()));
        TTRACE.with(|t| say(&format!("this thread's last imports: {}", t.borrow().iter().cloned().collect::<Vec<_>>().join(" "))));
    } else {
        say("guest state is as of the last import call on any thread (this thread made none)");
    }
    say(&format!("guest rip: {:#x}", rd(rsp)));
    let names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let regs: Vec<String> = names.iter().zip(&gp).map(|(n, v)| format!("{n}={v:#x}")).collect();
    say(&format!("guest regs: {}", regs.join(" ")));
    let mut chain = vec![rd(rsp)];
    let mut f = rbp;
    for _ in 0..12 {
        let ret = rd(f.wrapping_add(8));
        if ret == 0 {
            break;
        }
        chain.push(ret);
        let nf = rd(f);
        if nf <= f {
            break;
        }
        f = nf;
    }
    say(&format!("guest chain: {}", chain.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(" ")));
    say(&format!("guest this: ptr={rdi:#x} vtable={:#x}", rd(rdi)));
    // frame pointers are often omitted: list every stack slot that holds a code address
    let (tlo, thi) = (TEXT.0.load(Ordering::Relaxed), TEXT.1.load(Ordering::Relaxed));
    let mut scan = vec![];
    for i in 0..256u64 {
        let v = rd(rsp + 8 * i);
        if v >= tlo && v < thi {
            scan.push(format!("+{:#x}:{v:#x}", 8 * i));
        }
    }
    say(&format!("guest stack code addrs: {}", scan.join(" ")));
    unsafe {
        let p = GetCurrentProcess();
        let mut mods = [0isize; 512];
        let mut need = 0u32;
        if K32EnumProcessModules(p, mods.as_mut_ptr(), std::mem::size_of_val(&mods) as u32, &mut need) != 0 {
            for &m in mods.iter().take(need as usize / 8) {
                let mut nm = [0u8; 260];
                let n = K32GetModuleBaseNameA(p, m, nm.as_mut_ptr(), 260) as usize;
                let mut info = [0u64; 3];
                K32GetModuleInformation(p, m, &mut info, 24);
                say(&format!("module: name={} base={:#x} size={:#x}", String::from_utf8_lossy(&nm[..n]), info[0], info[1]));
            }
        }
    }
}
