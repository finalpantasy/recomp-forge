//! recomp-boot-pe: run a whole-program recompiled Windows x64 PE as a native process.
//!
//! The lifted code (`recomp-clift build ... --hooks crates/recomp-boot-pe/c/hooks.c`) is a DLL.
//! This binary maps the PE at its preferred base with guest address == host address, binds the
//! import table to the host's own DLLs (the guest already speaks the Win64 ABI), and patches every
//! lifted function's entry in the mapped image with a jump to a thunk that enters the lifted code,
//! so any guest code pointer handed to host code (window procedures, qsort comparators, thread
//! start routines, atexit and `_initterm` tables, timer and enum callbacks) is callable natively.
//! A few imports are overridden because the guest must see itself as the process: command line and
//! argv, module handle and file name, GetProcAddress, VirtualProtect on code, and exits (logged).
//!
//! Also: static TLS and TLS callbacks (a slot above the host's own, per thread, `thread_enter`), and exceptions
//! (`eh.rs`): the OS unwinder walks the guest's real stack with its `.pdata`, so C++ throw/catch (guest or host
//! libunwind), `__try/__except/__finally` and setjmp/longjmp work; `recomp-boot-pe pads` prints the cfg manifest
//! lines the lifter needs for the code those mechanisms jump into.
mod eh;
mod pe;
mod rt;
mod shot;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use rt::{CMem, CRegs, RAX, RSP};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Run a recompiled Windows x64 PE (lifted.dll) on Windows")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Map the PE, bind its imports and run the lifted entry point.
    Run {
        /// The PE that was lifted
        exe: PathBuf,
        /// lifted.dll built with crates/recomp-boot-pe/c/hooks.c
        #[arg(long)]
        lib: PathBuf,
        /// Log file (import trace, stop reason); default: <lib dir>/boot.log
        #[arg(long)]
        log: Option<PathBuf>,
        /// Stop after this many seconds
        #[arg(long, default_value_t = 540)]
        seconds: u64,
        /// Capture the guest's main window to this PNG
        #[arg(long)]
        shot: Option<PathBuf>,
        /// Seconds to wait before the capture
        #[arg(long, default_value_t = 3.0)]
        shot_after: f64,
        /// Exit after the capture
        #[arg(long)]
        exit_after_shot: bool,
        /// Guest arguments after argv[0]
        #[arg(last = true)]
        guest_args: Vec<String>,
    },
    /// Print cfg manifest lines for the code the exception tables enter in the middle of functions
    /// (landing pads, setjmp return points, filter and termination funclets).
    Pads {
        exe: PathBuf,
        /// A Program JSON from recomp-cfg run on the same exe: also print the return address of every call to a
        /// no-return function (code that is only reached when an exception is caught there must be a function entry)
        #[arg(long)]
        program: Option<PathBuf>,
    },
    /// Run an exe natively and capture its main window (the comparison picture).
    ShotNative {
        exe: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 3.0)]
        after: f64,
        #[arg(last = true)]
        args: Vec<String>,
    },
}

// ---- Win32 -------------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(first: u32, h: extern "system" fn(*mut [usize; 2]) -> i32) -> *mut c_void;
    fn LoadLibraryA(p: *const u8) -> usize;
    fn LoadLibraryW(p: *const u16) -> usize;
    fn GetProcAddress(h: usize, n: *const u8) -> usize;
    fn GetModuleHandleA(n: *const u8) -> usize;
    fn GetModuleHandleW(n: *const u16) -> usize;
    fn GetModuleFileNameA(h: usize, b: *mut u8, n: u32) -> u32;
    fn GetModuleFileNameW(h: usize, b: *mut u16, n: u32) -> u32;
    fn GetLastError() -> u32;
    fn SetDllDirectoryW(p: *const u16) -> i32;
    fn VirtualAlloc(a: *mut c_void, size: usize, ty: u32, prot: u32) -> *mut c_void;
    fn VirtualProtect(a: *mut c_void, size: usize, prot: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(p: isize, a: *const c_void, n: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn SetUnhandledExceptionFilter(f: usize) -> usize;
    fn GetCurrentProcess() -> isize;
    fn GetCurrentProcessId() -> u32;
    fn ReadProcessMemory(p: isize, a: *const c_void, b: *mut c_void, n: usize, got: *mut usize) -> i32;
    fn K32EnumProcessModules(p: isize, m: *mut isize, cb: u32, need: *mut u32) -> i32;
    fn K32GetModuleBaseNameA(p: isize, m: isize, name: *mut u8, n: u32) -> u32;
    fn K32GetModuleInformation(p: isize, m: isize, info: *mut [u64; 3], cb: u32) -> i32;
}

extern "C" {
    fn exit(code: i32) -> !;
    fn _exit(code: i32) -> !;
}

type CallFn = extern "C" fn(*mut CRegs, *mut CMem, u64) -> i32;
type DispFn = extern "C" fn(*mut CRegs, *mut CMem, u64);
type UnhFn = extern "C" fn(*mut CRegs, u64, u32);
type SetHooks = extern "C" fn(DispFn, UnhFn);

/// Imports nothing could resolve point here (unmapped); calling one stops with its name.
const MISSING_BASE: u64 = 0x7ead_0000_0000;

// ---- globals -----------------------------------------------------------------------------

struct Globals {
    call: CallFn,
    mem: *mut CMem,
    log: Mutex<std::fs::File>,
    trace: Mutex<(VecDeque<String>, BTreeMap<String, u64>)>,
    names: Mutex<HashMap<u64, String>>,
    missing: Vec<String>,
    calls: AtomicU64,
    guest: (u64, u64),
    exec: Vec<(u64, u64)>,
    lib: (u64, u64),
    exe: (u64, u64),
    int3: HashSet<u64>,
    exports: HashMap<String, u64>,
    path_a: Vec<u8>,
    path_w: Vec<u16>,
}
unsafe impl Send for Globals {}
unsafe impl Sync for Globals {}
static G: OnceLock<Globals> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);
/// RECOMP_PE_STOP_ALL=1: stop on the first access violation anywhere, even one host code would handle.
static STOP_ALL: AtomicBool = AtomicBool::new(false);
/// RECOMP_PE_TRACE_ARGS=1: log every host call with its first four arguments and result.
static TRACE_ARGS: AtomicBool = AtomicBool::new(false);
/// RECOMP_PE_LOG_EXC=1: log every exception the process raises (first chance)
static LOG_EXC: AtomicBool = AtomicBool::new(false);

fn g() -> &'static Globals {
    G.get().expect("globals")
}

fn say(s: &str) {
    if let Some(g) = G.get() {
        let _ = writeln!(g.log.lock().unwrap(), "{s}");
    }
    eprintln!("{s}");
}

/// Print the triage block (same lines as recomp-boot-linux, parsed by recomp-triage) and exit.
pub fn stop(why: &str, code: i32) -> ! {
    if STOPPING.swap(true, Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(5));
        unsafe { ExitProcess(code as u32) }
    }
    say(&format!("STOP: {why}"));
    if let Some(g) = G.get() {
        triage_lines();
        say(&format!("import calls so far: {}", g.calls.load(Ordering::Relaxed)));
        say("last import calls (oldest first):");
        let (ring, counts) = &*g.trace.lock().unwrap();
        for l in ring.iter() {
            say(&format!("  {l}"));
        }
        let mut c: Vec<_> = counts.iter().map(|(k, v)| (*v, k.clone())).collect();
        c.sort_by(|a, b| b.cmp(a));
        say("most called imports:");
        for (n, k) in c.iter().take(25) {
            say(&format!("  {n:>10} {k}"));
        }
        let _ = g.log.lock().unwrap().flush();
    }
    unsafe { ExitProcess(code as u32) }
}

fn note(name: &str, ret: u64) {
    let g = g();
    let n = g.calls.fetch_add(1, Ordering::Relaxed);
    if n < 2000 {
        let _ = writeln!(g.log.lock().unwrap(), "call: {name} from {ret:#x}");
    }
    let mut t = g.trace.lock().unwrap();
    if t.0.len() >= 60 {
        t.0.pop_front();
    }
    t.0.push_back(format!("{name} from {ret:#x}"));
    *t.1.entry(name.to_string()).or_default() += 1;
}

// ---- hooks from the lifted code ----------------------------------------------------------

/// Run the lifted function `target` on register file `r` (on the lift stack).
pub fn run_guest(r: *mut CRegs, target: u64, why: &str) {
    let g = g();
    if (g.call)(r, g.mem, target) != 0 {
        stop(&format!("{why} to guest address {target:#x} that was not lifted"), 99);
    }
}

extern "C" fn hook_dispatch(r: *mut CRegs, m: *mut CMem, target: u64) {
    let g = g();
    if (g.call)(r, m, target) == 0 {
        return;
    }
    let c = unsafe { &mut *r };
    let ret = read_u64(c.gpr[RSP]).unwrap_or(0);
    if target >= g.guest.0 && target < g.guest.1 {
        stop(&format!("unresolved indirect target {target:#x} (return address {ret:#x}, rsp {:#x})", c.gpr[RSP]), 99);
    }
    if (MISSING_BASE..MISSING_BASE + 16 * g.missing.len() as u64).contains(&target) {
        let i = ((target - MISSING_BASE) / 16) as usize;
        stop(&format!("missing import called: {} (return address {ret:#x})", g.missing[i]), 95);
    }
    if target < 0x10000 {
        stop(&format!("call to null or tiny address {target:#x} (return address {ret:#x})"), 99);
    }
    let name = g.names.lock().unwrap().get(&target).cloned().unwrap_or_else(|| format!("host {target:#x}"));
    note(&name, ret);
    snap(c);
    SNAP[16].store(ret, Ordering::Relaxed);
    match name.rsplit('!').next().unwrap_or("") {
        "setjmp" | "_setjmp" | "_setjmpex" | "__intrinsic_setjmp" | "__intrinsic_setjmpex" => {
            jmp_save(c);
            return;
        }
        "longjmp" | "_longjmp" | "longjmpex" => jmp_restore(r),
        _ => {}
    }
    let trace = TRACE_ARGS.load(Ordering::Relaxed);
    let args = (c.gpr[1], c.gpr[2], c.gpr[8], c.gpr[9]);
    unsafe { rt::rfp_host_call(r, target, rt::rfp_th()) };
    if trace {
        let _ = writeln!(g.log.lock().unwrap(), "args: {name}({:#x}, {:#x}, {:#x}, {:#x}) = {:#x} rsp {:#x} rsi {:#x} rbx {:#x} from {ret:#x}", args.0, args.1, args.2, args.3, c.gpr[RAX], c.gpr[RSP], c.gpr[6], c.gpr[3]);
    }
    c.gpr[RSP] += 8; // the host function returned: pop the return address the guest call pushed
}

extern "C" fn hook_unhandled(r: *mut CRegs, addr: u64, word: u32) {
    let c = unsafe { &mut *r };
    let rsp = c.gpr[RSP];
    stop(&format!("unhandled instruction at {addr:#x} (word {word:#010x}), rsp {rsp:#x}"), 98);
}

extern "system" fn veh(p: *mut [usize; 2]) -> i32 {
    unsafe {
        let rec = (*p)[0] as *const u8;
        let ctx = (*p)[1] as *mut u8;
        let code = *(rec as *const u32);
        let addr = *(rec.add(16) as *const u64);
        let Some(g) = G.get() else { return 0 };
        if LOG_EXC.load(Ordering::Relaxed) {
            let _ = writeln!(g.log.lock().unwrap(), "exception {code:#x} at {addr:#x} ({}) rsp {:#x}", module_of(addr), *(ctx.add(0x98) as *const u64));
            if code == 0x2047_4343 {
                let c = (*(ctx as *const eh::Context)).clone();
                let _ = writeln!(g.log.lock().unwrap(), "chain:{}", eh::debug_chain(&c));
            }
        }
        if code == 0x8000_0003 {
            if let Some(e) = eh::state() {
                if e.pads.contains(&addr) {
                    let c = &mut *(ctx as *mut eh::Context);
                    c.set_rip(addr);
                    match eh::land(c, addr, None) {
                        Ok(out) => {
                            *c = out;
                            return -1;
                        }
                        Err(why) => stop(&format!("exception landing at {addr:#x}: {why}"), 97),
                    }
                }
            }
        }
        if code == 0x8000_0003 && g.int3.contains(&addr) {
            // a short guest function's entry (int3): enter it like a patched one
            *(ctx.add(0xD0) as *mut u64) = addr;
            *(ctx.add(0xF8) as *mut u64) = rt::rfp_cb_entry as *const () as u64;
            return -1;
        }
        let rip = *(ctx.add(0xF8) as *const u64);
        let ours = |a: u64| (a >= g.lib.0 && a < g.lib.1) || (a >= g.exe.0 && a < g.exe.1);
        let all = STOP_ALL.load(Ordering::Relaxed) && code == 0xC000_0005;
        if code & 0xC000_0000 != 0xC000_0000 || !(ours(rip) || all) {
            return 0; // host code's own exceptions go to its own handlers
        }
        let info0 = *(rec.add(32) as *const u64);
        let info1 = *(rec.add(40) as *const u64);
        let rsp = *(ctx.add(0x98) as *const u64);
        let (what, base) = if rip >= g.lib.0 && rip < g.lib.1 { ("lifted.dll".to_string(), g.lib.0) } else { (module_of(rip), rip) };
        let ret = read_u64(rsp).unwrap_or(0);
        stop(&format!("host exception {code:#x} at rip {rip:#x} ({what} rva {:#x}), [rsp] {ret:#x} in {}, access {info0} address {info1:#x}, rsp {rsp:#x}", rip - base, module_of(ret)), 139);
    }
}

// ---- crash triage lines ------------------------------------------------------------------

static SNAP: [AtomicU64; 17] = [const { AtomicU64::new(0) }; 17];

fn snap(c: &CRegs) {
    for i in 0..16 {
        SNAP[i].store(c.gpr[i], Ordering::Relaxed);
    }
    SNAP[16].store(c.rip, Ordering::Relaxed);
}

fn read_u64(a: u64) -> Option<u64> {
    let mut v = 0u64;
    let mut got = 0usize;
    let ok = unsafe { ReadProcessMemory(GetCurrentProcess(), a as *const c_void, &mut v as *mut u64 as *mut c_void, 8, &mut got) };
    (ok != 0 && got == 8).then_some(v)
}

fn triage_lines() {
    let gp: Vec<u64> = (0..16).map(|i| SNAP[i].load(Ordering::Relaxed)).collect();
    let rd = |a: u64| read_u64(a).unwrap_or(0);
    let (rbp, rcx) = (gp[5], gp[1]);
    say("guest state is as of the last import call (the host crash point is not tracked)");
    say(&format!("guest rip: {:#x}", SNAP[16].load(Ordering::Relaxed)));
    let names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let regs: Vec<String> = names.iter().zip(&gp).map(|(n, v)| format!("{n}={v:#x}")).collect();
    say(&format!("guest regs: {}", regs.join(" ")));
    let mut chain = vec![SNAP[16].load(Ordering::Relaxed)];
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
    say(&format!("guest this: ptr={rcx:#x} vtable={:#x}", rd(rcx)));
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
    if let Some(g) = G.get() {
        say(&format!("module: name=guest-image base={:#x} size={:#x}", g.guest.0, g.guest.1 - g.guest.0));
    }
}

// ---- overrides ---------------------------------------------------------------------------

struct Cmdline {
    a: Vec<u8>,
    w: Vec<u16>,
    argv_a: Vec<*mut u8>,
    argv_w: Vec<*mut u16>,
}
static CMD: OnceLock<Cmdline> = OnceLock::new();
static mut ARGC: i32 = 0;
static mut ARGV_A: *mut *mut u8 = std::ptr::null_mut();
static mut ARGV_W: *mut *mut u16 = std::ptr::null_mut();
static mut ACMDLN: *const u8 = std::ptr::null();
static mut WCMDLN: *const u16 = std::ptr::null();
unsafe impl Send for Cmdline {}
unsafe impl Sync for Cmdline {}

fn set_cmdline(args: &[String]) {
    let quote = |s: &str| if s.is_empty() || s.contains([' ', '\t', '"']) { format!("\"{}\"", s.replace('"', "\\\"")) } else { s.to_string() };
    let line = args.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ");
    let mut a = line.clone().into_bytes();
    a.push(0);
    let w: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let mut argv_a: Vec<*mut u8> = args.iter().map(|s| std::ffi::CString::new(s.as_str()).unwrap().into_raw() as *mut u8).collect();
    argv_a.push(std::ptr::null_mut());
    let mut argv_w: Vec<*mut u16> = args.iter().map(|s| Box::leak(s.encode_utf16().chain([0]).collect::<Vec<u16>>().into_boxed_slice()).as_mut_ptr()).collect();
    argv_w.push(std::ptr::null_mut());
    let c = CMD.get_or_init(|| Cmdline { a, w, argv_a, argv_w });
    unsafe {
        ARGC = args.len() as i32;
        ARGV_A = c.argv_a.as_ptr() as *mut *mut u8;
        ARGV_W = c.argv_w.as_ptr() as *mut *mut u16;
        ACMDLN = c.a.as_ptr();
        WCMDLN = c.w.as_ptr();
    }
}

extern "system" fn o_get_command_line_a() -> *const u8 {
    unsafe { ACMDLN }
}
extern "system" fn o_get_command_line_w() -> *const u16 {
    unsafe { WCMDLN }
}
extern "system" fn o_p_acmdln() -> *mut *const u8 {
    std::ptr::addr_of_mut!(ACMDLN)
}
extern "system" fn o_p_wcmdln() -> *mut *const u16 {
    std::ptr::addr_of_mut!(WCMDLN)
}
extern "system" fn o_p_argc() -> *mut i32 {
    std::ptr::addr_of_mut!(ARGC)
}
extern "system" fn o_p_argv() -> *mut *mut *mut u8 {
    std::ptr::addr_of_mut!(ARGV_A)
}
extern "system" fn o_p_wargv() -> *mut *mut *mut u16 {
    std::ptr::addr_of_mut!(ARGV_W)
}
extern "system" fn o_configure_argv(_mode: i32) -> i32 {
    0
}
/// msvcrt `__getmainargs(int *argc, char ***argv, char ***env, int wild, void *si)`.
extern "system" fn o_getmainargs(argc: *mut i32, argv: *mut *mut *mut u8, env: *mut usize, wild: i32, si: usize) -> i32 {
    type F = extern "system" fn(*mut i32, *mut *mut *mut u8, *mut usize, i32, usize) -> i32;
    let real = unsafe { GetProcAddress(LoadLibraryA(b"msvcrt.dll\0".as_ptr()), b"__getmainargs\0".as_ptr()) };
    let r = if real != 0 { unsafe { std::mem::transmute::<usize, F>(real)(argc, argv, env, wild, si) } } else { 0 };
    unsafe {
        *argc = ARGC;
        *argv = ARGV_A;
    }
    r
}
extern "system" fn o_wgetmainargs(argc: *mut i32, argv: *mut *mut *mut u16, env: *mut usize, wild: i32, si: usize) -> i32 {
    type F = extern "system" fn(*mut i32, *mut *mut *mut u16, *mut usize, i32, usize) -> i32;
    let real = unsafe { GetProcAddress(LoadLibraryA(b"msvcrt.dll\0".as_ptr()), b"__wgetmainargs\0".as_ptr()) };
    let r = if real != 0 { unsafe { std::mem::transmute::<usize, F>(real)(argc, argv, env, wild, si) } } else { 0 };
    unsafe {
        *argc = ARGC;
        *argv = ARGV_W;
    }
    r
}
extern "system" fn o_get_module_handle_a(n: *const u8) -> usize {
    if n.is_null() {
        g().guest.0 as usize
    } else {
        unsafe { GetModuleHandleA(n) }
    }
}
extern "system" fn o_get_module_handle_w(n: *const u16) -> usize {
    if n.is_null() {
        g().guest.0 as usize
    } else {
        unsafe { GetModuleHandleW(n) }
    }
}
fn copy_name<T: Copy + Default>(src: &[T], b: *mut T, n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    let k = src.len().min(n as usize - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), b, k);
        *b.add(k) = T::default();
    }
    k as u32
}
extern "system" fn o_get_module_file_name_a(h: usize, b: *mut u8, n: u32) -> u32 {
    if h == 0 || h as u64 == g().guest.0 {
        copy_name(&g().path_a, b, n)
    } else {
        unsafe { GetModuleFileNameA(h, b, n) }
    }
}
extern "system" fn o_get_module_file_name_w(h: usize, b: *mut u16, n: u32) -> u32 {
    if h == 0 || h as u64 == g().guest.0 {
        copy_name(&g().path_w, b, n)
    } else {
        unsafe { GetModuleFileNameW(h, b, n) }
    }
}
extern "system" fn o_get_proc_address(h: usize, n: *const u8) -> usize {
    let g = g();
    if n as usize > 0xffff {
        let name = unsafe { std::ffi::CStr::from_ptr(n as *const std::ffi::c_char) }.to_string_lossy().into_owned();
        if h as u64 == g.guest.0 {
            return g.exports.get(&name).copied().unwrap_or(0) as usize;
        }
        if let Some(o) = override_for(&name) {
            return o;
        }
        let a = unsafe { GetProcAddress(h, n) };
        if a != 0 {
            g.names.lock().unwrap().entry(a as u64).or_insert_with(|| format!("{name} (GetProcAddress)"));
        }
        return a;
    }
    unsafe { GetProcAddress(h, n) }
}
/// Guest code is never executed from its bytes, but its patched entry points are: keep them executable.
extern "system" fn o_virtual_protect(a: *mut c_void, size: usize, prot: u32, old: *mut u32) -> i32 {
    let (lo, hi) = (a as u64, a as u64 + size as u64);
    let mut p = prot;
    if g().exec.iter().any(|&(s, e)| lo < e && hi > s) {
        p = match prot {
            0x02 => 0x20,
            0x04 | 0x08 => 0x40,
            0x01 => 0x20,
            x => x,
        };
    }
    unsafe { VirtualProtect(a, size, p, old) }
}
fn flush_log() {
    if let Some(g) = G.get() {
        let _ = g.log.lock().unwrap().flush();
    }
}
extern "system" fn o_exit_process(code: u32) -> ! {
    say(&format!("guest exit via ExitProcess, code {code}"));
    flush_log();
    unsafe { ExitProcess(code) }
}
extern "system" fn o_exit(code: i32) -> ! {
    say(&format!("guest exit via exit, code {code}"));
    flush_log();
    unsafe { exit(code) }
}
#[allow(non_snake_case)]
extern "system" fn o__exit(code: i32) -> ! {
    say(&format!("guest exit via _exit, code {code}"));
    flush_log();
    unsafe { _exit(code) }
}

/// Imports that must not go straight to the host DLL.
fn override_for(name: &str) -> Option<usize> {
    Some(match name {
        "GetCommandLineA" => o_get_command_line_a as *const () as usize,
        "GetCommandLineW" => o_get_command_line_w as *const () as usize,
        "__p__acmdln" => o_p_acmdln as *const () as usize,
        "__p__wcmdln" => o_p_wcmdln as *const () as usize,
        "__p___argc" => o_p_argc as *const () as usize,
        "__p___argv" => o_p_argv as *const () as usize,
        "__p___wargv" => o_p_wargv as *const () as usize,
        "_configure_narrow_argv" | "_configure_wide_argv" => o_configure_argv as *const () as usize,
        "__getmainargs" => o_getmainargs as *const () as usize,
        "__wgetmainargs" => o_wgetmainargs as *const () as usize,
        "GetModuleHandleA" => o_get_module_handle_a as *const () as usize,
        "GetModuleHandleW" => o_get_module_handle_w as *const () as usize,
        "GetModuleFileNameA" => o_get_module_file_name_a as *const () as usize,
        "GetModuleFileNameW" => o_get_module_file_name_w as *const () as usize,
        "GetProcAddress" => o_get_proc_address as *const () as usize,
        "VirtualProtect" => o_virtual_protect as *const () as usize,
        "SetUnhandledExceptionFilter" => o_set_unhandled_exception_filter as *const () as usize,
        "ExitProcess" => o_exit_process as *const () as usize,
        "exit" => o_exit as *const () as usize,
        "_exit" | "_Exit" => o__exit as *const () as usize,
        _ => return None,
    })
}

// ---- loading -----------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn module_range(h: usize) -> (u64, u64) {
    let mut info = [0u64; 3];
    unsafe { K32GetModuleInformation(GetCurrentProcess(), h as isize, &mut info, 24) };
    (info[0], info[0] + (info[1] & 0xffff_ffff))
}

struct Loaded {
    entry: u64,
    stack_reserve: u64,
    overridden: Vec<String>,
    imports: usize,
    patched: usize,
    short: usize,
}

fn run(exe: &Path, lib: &Path, log: &Path, seconds: u64, shot: Option<(PathBuf, f64, bool)>, guest_args: &[String]) -> Result<()> {
    let exe = std::fs::canonicalize(exe).with_context(|| format!("{}", exe.display()))?;
    let exe_str = exe.display().to_string();
    let exe_str = exe_str.strip_prefix(r"\\?\").unwrap_or(&exe_str).to_string();
    let file = std::fs::read(&exe)?;
    let pe = pe::Pe::parse(&file)?;
    if let Some(d) = log.parent() {
        std::fs::create_dir_all(d)?;
    }
    let logf = std::fs::File::create(log)?;

    // 1. map the image at its preferred base, guest address == host address
    let base = pe.image_base;
    let size = pe.size_of_image as usize;
    let p = unsafe { VirtualAlloc(base as *mut c_void, size, 0x3000, 4) } as u64;
    if p != base {
        bail!("cannot map the image at its preferred base {base:#x} (error {}); lifted code has absolute addresses, so it cannot be rebased", unsafe { GetLastError() });
    }
    let mem = |rva: u32| (base + rva as u64) as *mut u8;
    unsafe {
        std::ptr::copy_nonoverlapping(file.as_ptr(), mem(0), (pe.size_of_headers as usize).min(file.len()));
        for s in &pe.sections {
            let n = s.raw_size.min(s.vsize.max(s.raw_size)) as usize;
            let n = n.min(file.len().saturating_sub(s.raw_off as usize));
            std::ptr::copy_nonoverlapping(file.as_ptr().add(s.raw_off as usize), mem(s.rva), n);
        }
    }
    let exec: Vec<(u64, u64)> = pe.sections.iter().filter(|s| s.exec()).map(|s| (base + s.rva as u64, base + s.rva as u64 + s.vsize.max(s.raw_size) as u64)).collect();
    let mut notes = Vec::new();
    notes.extend(tls_init(&pe, base)?);

    // 2. the lifted DLL and its hooks
    let lib_w = wide(&lib.display().to_string());
    let lh = unsafe { LoadLibraryW(lib_w.as_ptr()) };
    if lh == 0 {
        bail!("LoadLibrary {} failed: error {}", lib.display(), unsafe { GetLastError() });
    }
    let sym = |n: &str| -> Result<usize> {
        let a = unsafe { GetProcAddress(lh, format!("{n}\0").as_ptr()) };
        if a == 0 {
            bail!("{} has no export {n} (was it linked with recomp-boot-pe/c/hooks.c?)", lib.display());
        }
        Ok(a)
    };
    let call: CallFn = unsafe { std::mem::transmute(sym("rfb_call")?) };
    let set_hooks: SetHooks = unsafe { std::mem::transmute(sym("rfb_set_hooks")?) };
    let table = sym("rf_dispatch_table")? as *const [u64; 2];
    let count = unsafe { *(sym("rf_dispatch_count")? as *const u64) } as usize;
    let funcs: Vec<u64> = (0..count).map(|i| unsafe { (*table.add(i))[0] }).collect();
    let cfns: Vec<(u64, u64)> = (0..count).map(|i| unsafe { ((*table.add(i))[1], (*table.add(i))[0]) }).collect();
    let pads = pe.pads()?;

    // 3. bind the import table
    if let Some(d) = exe.parent() {
        let w = wide(&d.display().to_string());
        unsafe { SetDllDirectoryW(w.as_ptr()) };
    }
    let mut names = HashMap::new();
    let mut missing = Vec::new();
    let mut overridden = Vec::new();
    let mut dlls: HashMap<String, usize> = HashMap::new();
    let imports = pe.imports()?;
    for imp in &imports {
        let h = *dlls.entry(imp.dll.to_ascii_lowercase()).or_insert_with(|| unsafe { LoadLibraryA(format!("{}\0", imp.dll).as_ptr()) });
        let label = imp.label();
        let addr = match &imp.what {
            pe::ImportRef::Name(n) => match override_for(n) {
                Some(o) => {
                    overridden.push(label.clone());
                    o
                }
                None if h != 0 => unsafe { GetProcAddress(h, format!("{n}\0").as_ptr()) },
                None => 0,
            },
            pe::ImportRef::Ordinal(o) if h != 0 => unsafe { GetProcAddress(h, *o as usize as *const u8) },
            _ => 0,
        } as u64;
        let addr = if addr == 0 {
            missing.push(label.clone());
            MISSING_BASE + 16 * (missing.len() as u64 - 1)
        } else {
            names.insert(addr, label.clone());
            addr
        };
        unsafe { *(mem(imp.slot) as *mut u64) = addr };
    }

    // 4. make every lifted entry point callable from host code
    let mut thunks = std::ptr::null_mut::<u8>();
    let span = (count * 32 + 0xffff) & !0xffff;
    let mut at = (base + size as u64 + 0xffff) & !0xffff;
    for _ in 0..4096 {
        let p = unsafe { VirtualAlloc(at as *mut c_void, span.max(0x10000), 0x3000, 0x40) } as *mut u8;
        if !p.is_null() {
            thunks = p;
            break;
        }
        at += 0x10000;
    }
    if thunks.is_null() {
        bail!("no room for entry thunks within 2 GB of the image");
    }
    let mut int3 = HashSet::new();
    let mut patched = 0;
    let pad_set: HashSet<u64> = pads.landing.keys().copied().collect();
    let mut landing_pads = HashSet::new();
    for &a in &pad_set {
        if exec.iter().any(|&(s, e)| a >= s && a < e) {
            unsafe { *(a as *mut u8) = 0xCC };
            landing_pads.insert(a);
            if !funcs.contains(&a) {
                notes.push(format!("landing pad {a:#x} is not a lifted function (add `function {a:#x}` to the cfg manifest: recomp-boot-pe pads prints them)"));
            }
        }
    }
    for (i, &f) in funcs.iter().enumerate() {
        if landing_pads.contains(&f) {
            continue;
        }
        let Some(&(_, sec_end)) = exec.iter().find(|&&(s, e)| f >= s && f < e) else { continue };
        let next = funcs.get(i + 1).copied().unwrap_or(u64::MAX).min(sec_end);
        let t = unsafe { thunks.add(i * 32) };
        let mut code = vec![0x49, 0xBB];
        code.extend_from_slice(&f.to_le_bytes());
        code.extend_from_slice(&[0xFF, 0x25, 0, 0, 0, 0]);
        code.extend_from_slice(&(rt::rfp_cb_entry as *const () as u64).to_le_bytes());
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), t, code.len()) };
        let rel = t as i64 - (f as i64 + 5);
        if next - f >= 5 && rel == rel as i32 as i64 {
            let mut j = vec![0xE9];
            j.extend_from_slice(&(rel as i32).to_le_bytes());
            unsafe { std::ptr::copy_nonoverlapping(j.as_ptr(), f as *mut u8, 5) };
            patched += 1;
        } else {
            unsafe { *(f as *mut u8) = 0xCC };
            int3.insert(f);
        }
    }
    for &(s, e) in &exec {
        let mut old = 0;
        unsafe {
            VirtualProtect(s as *mut c_void, (e - s) as usize, 0x40, &mut old);
            FlushInstructionCache(GetCurrentProcess(), s as *const c_void, (e - s) as usize);
        }
    }

    let mut exports = HashMap::new();
    for (n, rva) in pe.exports()? {
        exports.insert(n, base + rva as u64);
    }
    let mut args = vec![exe_str.clone()];
    args.extend(guest_args.iter().cloned());
    set_cmdline(&args);
    let cmem = Box::into_raw(Box::new(CMem { base: 0x1000 as *mut u8, guest_base: 0x1000, size: 1 << 47 }));
    let short = int3.len();
    let ok = G
        .set(Globals {
            call,
            mem: cmem,
            log: Mutex::new(logf),
            trace: Mutex::new((VecDeque::new(), BTreeMap::new())),
            names: Mutex::new(names),
            missing,
            calls: AtomicU64::new(0),
            guest: (base, base + size as u64),
            exec,
            lib: module_range(lh),
            exe: module_range(unsafe { GetModuleHandleW(std::ptr::null()) }),
            int3,
            exports,
            path_a: exe_str.clone().into_bytes(),
            path_w: exe_str.encode_utf16().collect(),
        })
        .is_ok();
    assert!(ok);
    unsafe { eh::register_tables((pe.dirs[3].0 != 0).then(|| (base + pe.dirs[3].0 as u64, pe.dirs[3].1 / 12)), base) };
    eh::init(g().exec.clone(), landing_pads, cfns);
    set_hooks(hook_dispatch, hook_unhandled);
    TRACE_ARGS.store(std::env::var_os("RECOMP_PE_TRACE_ARGS").is_some(), Ordering::Relaxed);
    LOG_EXC.store(std::env::var_os("RECOMP_PE_LOG_EXC").is_some(), Ordering::Relaxed);
    STOP_ALL.store(std::env::var_os("RECOMP_PE_STOP_ALL").is_some(), Ordering::Relaxed);
    unsafe { SetUnhandledExceptionFilter(top_filter as *const () as usize) };
    unsafe { AddVectoredExceptionHandler(1, veh) };
    std::panic::set_hook(Box::new(|i| stop(&format!("loader panic: {i}"), 101)));

    let l = Loaded { entry: base + pe.entry_rva as u64, stack_reserve: pe.stack_reserve, overridden, imports: imports.len(), patched, short };
    say(&format!("image {:#x}..{:#x}, entry {:#x}, subsystem {}, {} lifted functions ({} entries patched with jmp, {} with int3)", base, base + size as u64, l.entry, pe.subsystem, count, l.patched, l.short));
    say(&format!("imports: {} bound, {} overridden, {} missing", l.imports, l.overridden.len(), g().missing.len()));
    for o in &l.overridden {
        say(&format!("override: {o}"));
    }
    for m in &g().missing {
        say(&format!("missing: {m}"));
    }
    for n in &notes {
        say(&format!("note: {n}"));
    }

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        stop(&format!("time limit {seconds} s"), 124);
    });
    if let Some((png, after, exit_after)) = shot {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs_f64(after));
            let pid = unsafe { GetCurrentProcessId() };
            match shot::main_window(pid) {
                None => say("screenshot: no visible window"),
                Some(h) => match shot::capture(h, &png) {
                    Ok((w, ht, colors)) => say(&format!("screenshot: {} {w}x{ht}, {colors} colors, title {:?}", png.display(), shot::window_title(h))),
                    Err(e) => say(&format!("screenshot failed: {e}")),
                },
            }
            if exit_after {
                stop("screenshot taken", 0);
            }
        });
    }
    let entry = l.entry;
    let stack = (l.stack_reserve as usize).max(16 << 20);
    let h = std::thread::Builder::new().name("guest-main".into()).stack_size(stack).spawn(move || guest_main(entry))?;
    let _ = h.join();
    stop("guest main thread ended", 1);
}

struct Job {
    r: *mut CRegs,
    target: u64,
}

extern "C" fn run_job(p: *mut c_void) {
    let j = unsafe { &mut *(p as *mut Job) };
    run_guest(j.r, j.target, "entry point");
}

/// The guest's main thread: the guest stack starts a little below this frame on the real stack.
fn guest_main(entry: u64) {
    let marker = 0u64;
    let top = (std::ptr::addr_of!(marker) as u64 - 0x4000) & !0xf;
    // touch the pages down to the guest stack top in order so the guard page moves with them
    let mut a = std::ptr::addr_of!(marker) as u64 & !0xfff;
    while a > top - 0x10000 {
        unsafe { std::ptr::read_volatile(a as *const u8) };
        a -= 0x1000;
    }
    let rsp = top - 8;
    unsafe { *(rsp as *mut u64) = 0 }; // the entry point's return address
    let mut c = CRegs::zeroed();
    c.gpr[RSP] = rsp;
    c.rip = entry;
    let peb: u64;
    unsafe { std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb) };
    c.gpr[1] = peb;
    let th = rt::rfp_th();
    thread_enter(rsp, 1);
    let mut job = Job { r: &mut c, target: entry };
    unsafe { rt::rfp_call_on((*th).lift_sp, run_job, &mut job as *mut Job as *mut c_void) };
    let code = c.gpr[RAX] as u32;
    say(&format!("guest exit via entry return, code {code}"));
    flush_log();
    unsafe { ExitProcess(code) }
}

fn shot_native(exe: &Path, out: &Path, after: f64, args: &[String]) -> Result<()> {
    let exe = std::fs::canonicalize(exe)?;
    let dir = exe.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let mut child = std::process::Command::new(&exe).args(args).current_dir(dir).spawn()?;
    std::thread::sleep(Duration::from_secs_f64(after));
    let r = match shot::main_window(child.id()) {
        None => Err(anyhow::anyhow!("no visible window for pid {}", child.id())),
        Some(h) => shot::capture(h, out).map(|(w, ht, c)| eprintln!("screenshot: {} {w}x{ht}, {c} colors, title {:?}", out.display(), shot::window_title(h))),
    };
    let _ = child.kill();
    let _ = child.wait();
    r
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Run { exe, lib, log, seconds, shot, shot_after, exit_after_shot, guest_args } => {
            let log = log.unwrap_or_else(|| lib.parent().unwrap_or(Path::new(".")).join("boot.log"));
            run(&exe, &lib, &log, seconds, shot.map(|p| (p, shot_after, exit_after_shot)), &guest_args)
        }
        Cmd::Pads { exe, program } => {
            let file = std::fs::read(&exe)?;
            let pe = pe::Pe::parse(&file)?;
            let p = pe.pads()?;
            for a in p.landing.keys() {
                println!("function {a:#x} pad_{a:x}");
            }
            for a in &p.funclets {
                println!("function {a:#x} funclet_{a:x}");
            }
            if let Some(pj) = program {
                let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&pj)?)?;
                let mut seen = std::collections::BTreeSet::new();
                for f in v["functions"].as_array().into_iter().flatten() {
                    for b in f["blocks"].as_array().into_iter().flatten() {
                        for e in b["edges"].as_array().into_iter().flatten() {
                            if e["kind"] == "no_return_call" {
                                if let Some(a) = b["end"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()) {
                                    if !p.landing.contains_key(&a) && seen.insert(a) {
                                        println!("function {a:#x} after_noreturn_{a:x}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        Cmd::ShotNative { exe, out, after, args } => shot_native(&exe, &out, after, &args),
    }
}

/// Last-chance report for exceptions nothing handled (host code included).
extern "system" fn top_filter(p: *mut [usize; 2]) -> i32 {
    unsafe {
        let rec = (*p)[0] as *const u8;
        let ctx = (*p)[1] as *const u8;
        let code = *(rec as *const u32);
        let info1 = *(rec.add(40) as *const u64);
        let rip = *(ctx.add(0xF8) as *const u64);
        let rsp = *(ctx.add(0x98) as *const u64);
        let guest = GUEST_FILTER.load(Ordering::Relaxed);
        stop(&format!("host exception {code:#x} at rip {rip:#x} (unhandled; in {}), address {info1:#x}, rsp {rsp:#x}; guest filter {guest:#x} not run", module_of(rip)), 139);
    }
}

static GUEST_FILTER: AtomicU64 = AtomicU64::new(0);

/// The guest's top-level filter is recorded, not installed: the loader's filter reports the crash.
extern "system" fn o_set_unhandled_exception_filter(f: u64) -> u64 {
    GUEST_FILTER.swap(f, Ordering::Relaxed)
}

fn module_of(a: u64) -> String {
    unsafe {
        let p = GetCurrentProcess();
        let mut mods = [0isize; 512];
        let mut need = 0u32;
        if K32EnumProcessModules(p, mods.as_mut_ptr(), std::mem::size_of_val(&mods) as u32, &mut need) != 0 {
            for &m in mods.iter().take(need as usize / 8) {
                let mut info = [0u64; 3];
                K32GetModuleInformation(p, m, &mut info, 24);
                if a >= info[0] && a < info[0] + info[1] {
                    let mut nm = [0u8; 260];
                    let n = K32GetModuleBaseNameA(p, m, nm.as_mut_ptr(), 260) as usize;
                    return format!("{}+{:#x}", String::from_utf8_lossy(&nm[..n]), a - info[0]);
                }
            }
        }
    }
    "unknown module".into()
}

// ---- setjmp / longjmp --------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn RtlCaptureContext(c: *mut eh::Context);
    fn GetProcessHeap() -> isize;
    fn HeapAlloc(h: isize, flags: u32, n: usize) -> *mut c_void;
}

/// jmp_buf: [0] frame, [1] rbx, [2] rbp, [3] rdi, [4] rsi, [5..9) r12-r15, [9] rsp after the call returns,
/// [10] return address, [11] mxcsr, then xmm6-15 at byte offset 96. 256 bytes in all.
fn jmp_save(c: &mut CRegs) {
    let buf = c.gpr[1] as *mut u64;
    let rsp = c.gpr[RSP];
    unsafe {
        let ret = *(rsp as *const u64);
        let v = [c.gpr[2], c.gpr[3], c.gpr[5], c.gpr[7], c.gpr[6], c.gpr[12], c.gpr[13], c.gpr[14], c.gpr[15], rsp + 8, ret, c.mxcsr];
        for (i, x) in v.iter().enumerate() {
            *buf.add(i) = *x;
        }
        std::ptr::copy_nonoverlapping(c.xmm[6].as_ptr() as *const u8, (buf as *mut u8).add(96), 160);
    }
    c.gpr[RAX] = 0;
    c.gpr[RSP] += 8;
}

/// longjmp: continue in the lifted function that starts at the setjmp's return address (see `pe::Pads`), in place of
/// the guest function that called setjmp. Handlers of the frames in between do not run.
fn jmp_restore(r: *mut CRegs) -> ! {
    let c = unsafe { &mut *r };
    unsafe {
        let buf = c.gpr[1] as *const u64;
        let mut val = c.gpr[2] as u32;
        if val == 0 {
            val = 1;
        }
        let mut ctx = eh::Context::zeroed();
        let map = [(3usize, 1usize), (5, 2), (7, 3), (6, 4), (12, 5), (13, 6), (14, 7), (15, 8)];
        for (gi, bi) in map {
            ctx.set_gpr(gi, *buf.add(bi));
        }
        ctx.set_gpr(RAX, val as u64);
        ctx.set(0x98, *buf.add(9));
        let pad = *buf.add(10);
        ctx.set_rip(pad);
        for i in 6..16 {
            let mut x = [0u8; 16];
            std::ptr::copy_nonoverlapping((buf as *const u8).add(96 + 16 * (i - 6)), x.as_mut_ptr(), 16);
            ctx.set_xmm(i, x);
        }
        let mut cur = eh::Context::zeroed();
        RtlCaptureContext(&mut cur);
        match eh::land(&ctx, pad, Some((cur, r as u64))) {
            Ok(out) => eh::restore(&out),
            Err(why) => stop(&format!("longjmp to {pad:#x}: {why}"), 96),
        }
    }
}

// ---- static TLS and TLS callbacks --------------------------------------------------------

struct Tls {
    start: u64,
    end: u64,
    zero: u64,
    callbacks: u64,
    idx: u64,
    base: u64,
}
static TLS: OnceLock<Tls> = OnceLock::new();
const TLS_SLOT: u64 = 40;
const TLS_COPY: usize = 32;

/// Read the TLS directory and give the image a slot index above every slot the host already uses.
fn tls_init(pe: &pe::Pe, base: u64) -> Result<Option<String>> {
    if pe.dirs[9].0 == 0 {
        return Ok(None);
    }
    let o = pe.off(pe.dirs[9].0).context("TLS directory")?;
    let q = |i: usize| u64::from_le_bytes(pe.data[o + 8 * i..o + 8 * i + 8].try_into().unwrap());
    let (start, end, index_addr, callbacks) = (q(0), q(1), q(2), q(3));
    let zero = u32::from_le_bytes(pe.data[o + 32..o + 36].try_into()?) as u64;
    // the host's own slots are the first few entries of the thread's ThreadLocalStoragePointer array; the image
    // gets a slot well above them (the array is replaced by a larger copy in each thread)
    let idx = TLS_SLOT;
    if index_addr != 0 {
        unsafe { *(index_addr as *mut u32) = idx as u32 };
    }
    let _ = TLS.set(Tls { start, end, zero, callbacks, idx, base });
    let cbs = if callbacks != 0 { (0..64).take_while(|i| read_u64(callbacks + 8 * i).unwrap_or(0) != 0).count() } else { 0 };
    Ok(Some(format!("TLS directory: {} bytes of template + {} zero fill, slot {idx}, {cbs} callbacks", end - start, zero)))
}

/// The first time a thread runs guest code: give it its static TLS block and run the TLS callbacks
/// (`reason` 1 for the main thread at process start, 2 for every other thread). `rsp` is a guest stack
/// pointer with free stack below it.
/// While a non-main thread runs guest code its TEB points at a larger array that includes the image's slot;
/// `thread_leave` puts the loader's own array back when the outermost guest call returns, so the loader
/// frees what it allocated at thread exit.
pub fn thread_enter(rsp: u64, reason: u64) {
    let Some(t) = TLS.get() else { return };
    let th = unsafe { &mut *rt::rfp_th() };
    th.depth += 1;
    if th.tls_done != 0 {
        if th.depth == 1 {
            unsafe { std::arch::asm!("mov gs:[0x58], {}", in(reg) th.tls_new) };
        }
        return;
    }
    th.tls_done = 1;
    unsafe {
        let heap = GetProcessHeap();
        let size = (t.end - t.start + t.zero) as usize;
        let raw = HeapAlloc(heap, 8, size + 64) as u64;
        let blk = (raw + 63) & !63;
        std::ptr::copy_nonoverlapping(t.start as *const u8, blk as *mut u8, (t.end - t.start) as usize);
        let old: u64;
        std::arch::asm!("mov {}, gs:[0x58]", out(reg) old);
        let new = HeapAlloc(heap, 8, (t.idx as usize + 1) * 8) as *mut u64;
        if old != 0 {
            std::ptr::copy_nonoverlapping(old as *const u64, new, TLS_COPY);
        }
        *new.add(t.idx as usize) = blk;
        th.tls_old = old;
        th.tls_new = new as u64;
        std::arch::asm!("mov gs:[0x58], {}", in(reg) new as u64);
    }
    if t.callbacks != 0 {
        let mut i = 0;
        while let Some(cb) = read_u64(t.callbacks + 8 * i).filter(|&x| x != 0) {
            let mut r = CRegs::zeroed();
            let sp = ((rsp.saturating_sub(0x400)) & !0xf) - 8;
            unsafe { *(sp as *mut u64) = 0 };
            r.gpr[RSP] = sp;
            r.gpr[1] = t.base;
            r.gpr[2] = reason;
            run_guest(&mut r, cb, "TLS callback");
            i += 1;
        }
    }
}

pub fn thread_leave(main: bool) {
    if TLS.get().is_none() {
        return;
    }
    let th = unsafe { &mut *rt::rfp_th() };
    th.depth = th.depth.saturating_sub(1);
    if th.depth == 0 && th.tls_done != 0 && !main {
        unsafe { std::arch::asm!("mov gs:[0x58], {}", in(reg) th.tls_old) };
    }
}
