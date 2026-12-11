//! LD_AUDIT logger. Usage: `SHADOW_LOG=out.jsonl LD_AUDIT=./libshadow_audit.so ./game`.
//! One JSON object per PLT call made by the main executable:
//! `{"n":global_seq,"t":tid,"i":per_thread_index,"s":"symbol","a":["0x..",x6],"r":"0x..","str":{"0":"..."},"rs":"..."}`
//! No allocation, no TLS: each line is formatted on the stack and written with one write(2).
#![allow(non_camel_case_types, clippy::missing_safety_doc)]
use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering::Relaxed};

extern "C" {
    fn syscall(n: c_long, ...) -> c_long;
    fn getenv(n: *const c_char) -> *const c_char;
    fn open(p: *const c_char, f: c_int, ...) -> c_int;
}

#[repr(C)]
pub struct Regs {
    rdx: u64, r8: u64, r9: u64, rcx: u64, rsi: u64, rdi: u64, rbp: u64, rsp: u64,
    xmm: [[u8; 16]; 8], vec: [[u8; 32]; 8],
}
#[repr(C)]
pub struct Retval { rax: u64, rdx: u64, xmm0: [u8; 16], xmm1: [u8; 16], st0: u128, st1: u128 }

static FD: AtomicI32 = AtomicI32::new(-1);
static SEQ: AtomicU64 = AtomicU64::new(0);
static MAXN: AtomicU64 = AtomicU64::new(20_000_000);
const SLOTS: usize = 4096;
static TIDS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static CNT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

struct Buf { b: [u8; 2048], n: usize }
impl Buf {
    fn s(&mut self, s: &[u8]) { for &c in s { if self.n < self.b.len() - 8 { self.b[self.n] = c; self.n += 1; } } }
    fn dec(&mut self, mut v: u64) {
        let mut t = [0u8; 20]; let mut i = 20;
        loop { i -= 1; t[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
        self.s(&t[i..]);
    }
    fn hex(&mut self, mut v: u64) {
        self.s(b"\"0x"); let mut t = [0u8; 16]; let mut i = 16;
        loop { i -= 1; t[i] = b"0123456789abcdef"[(v & 15) as usize]; v >>= 4; if v == 0 { break; } }
        self.s(&t[i..]); self.s(b"\"");
    }
    fn json_str(&mut self, s: &[u8]) {
        self.s(b"\"");
        for &c in s {
            match c {
                b'"' => self.s(b"\\\""), b'\\' => self.s(b"\\\\"), b'\n' => self.s(b"\\n"),
                0x20..=0x7e => self.s(&[c]),
                _ => { self.s(b"\\u00"); self.s(&[b"0123456789abcdef"[(c >> 4) as usize], b"0123456789abcdef"[(c & 15) as usize]]); }
            }
        }
        self.s(b"\"");
    }
}

/// Copy a NUL-terminated string from `p` without risking a fault (process_vm_readv on ourselves).
unsafe fn cstr(p: u64, out: &mut [u8; 192]) -> usize {
    if p < 0x1000 { return 0; }
    let local = [out.as_mut_ptr() as *mut c_void, 192usize as *mut c_void];
    let remote = [p as *mut c_void, 192usize as *mut c_void];
    // Read to the end of the page at most, so a string near an unmapped page still works.
    let room = (0x1000 - (p & 0xfff)) as usize;
    let len = room.min(192);
    let l = [local[0], len as *mut c_void]; let r = [remote[0], len as *mut c_void];
    let got = syscall(310, syscall(39), l.as_ptr(), 1usize, r.as_ptr(), 1usize, 0usize);
    if got <= 0 { return 0; }
    let got = got as usize;
    out[..got].iter().position(|&c| c == 0).unwrap_or(got)
}

/// Which argument (0-based) holds a string, per function. Returns up to two indexes.
fn str_args(name: &[u8]) -> [i8; 2] {
    match name {
        b"open" | b"open64" | b"fopen" | b"fopen64" | b"access" | b"stat" | b"stat64" | b"lstat" | b"lstat64" | b"realpath"
        | b"readlink" | b"mkdir" | b"chdir" | b"opendir" | b"dlopen" | b"getenv" | b"secure_getenv" | b"unsetenv" | b"putenv"
        | b"unlink" | b"rmdir" | b"remove" | b"puts" | b"fputs" | b"printf" | b"strcmp" | b"strncmp" | b"strcasecmp" | b"setlocale_"
        | b"execv" | b"statx_" | b"openat_" | b"syslog_" | b"perror" | b"inet_addr" | b"gethostbyname" | b"getpwnam" | b"setlocale_x" => [0, -1],
        b"setenv" | b"rename" | b"symlink" | b"link" | b"fopen_" | b"fnmatch_" => [0, 1],
        b"__xstat" | b"__xstat64" | b"__lxstat" | b"__lxstat64" | b"dlsym" | b"fprintf" | b"sprintf" | b"openat" | b"openat64"
        | b"__sprintf_chk_" | b"vfprintf_" | b"sscanf_" | b"dprintf" | b"setlocale" | b"statx" | b"fstatat" | b"newlocale" => [1, -1],
        b"snprintf" | b"__snprintf_chk_" | b"__fprintf_chk" | b"__sprintf_chk" => [2, -1],
        b"__snprintf_chk" => [4, -1],
        _ => [-1, -1],
    }
}
fn arg_of(r: &Regs, i: i8) -> u64 { [r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9][i as usize] }

fn slot(tid: u64) -> usize {
    let mut i = (tid.wrapping_mul(0x9E3779B97F4A7C15) >> 52) as usize % SLOTS;
    loop {
        let t = TIDS[i].load(Relaxed);
        if t == tid { return i; }
        if t == 0 && TIDS[i].compare_exchange(0, tid, Relaxed, Relaxed).is_ok() { return i; }
        if TIDS[i].load(Relaxed) == tid { return i; }
        i = (i + 1) % SLOTS;
    }
}

#[no_mangle] pub extern "C" fn la_version(v: c_uint) -> c_uint {
    unsafe {
        let p = getenv(c"SHADOW_LOG".as_ptr());
        if !p.is_null() { FD.store(open(p, 0o1 | 0o100 | 0o1000 | 0o2000000, 0o644), Relaxed); }
        let m = getenv(c"SHADOW_MAX".as_ptr());
        if !m.is_null() { let mut v = 0u64; let mut q = m; while *q >= b'0' as c_char && *q <= b'9' as c_char { v = v * 10 + (*q as u8 - b'0') as u64; q = q.add(1); } if v > 0 { MAXN.store(v, Relaxed); } }
    }
    v
}
static MAIN_COOKIE: AtomicU64 = AtomicU64::new(0);
#[no_mangle] pub unsafe extern "C" fn la_objopen(map: *const c_void, _lmid: c_long, cookie: *mut usize) -> c_uint {
    // struct link_map { l_addr, l_name, ... }: the first object opened is the main program (empty name).
    let name = *((map as *const usize).add(1)) as *const u8;
    if MAIN_COOKIE.load(Relaxed) == 0 && (name.is_null() || *name == 0) {
        MAIN_COOKIE.store(cookie as u64 | 1, Relaxed);
        return 3;
    }
    3 // BINDTO (callee side) is needed on libc and friends, or glibc skips the PLT hooks
}
const DEPTH: usize = 32;
static STACK: [AtomicU64; SLOTS * DEPTH] = [const { AtomicU64::new(0) }; SLOTS * DEPTH];
static DEP: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

fn noreturn(name: &[u8]) -> bool {
    matches!(name, b"exit" | b"_exit" | b"abort" | b"longjmp" | b"_longjmp" | b"siglongjmp" | b"__longjmp_chk" | b"pthread_exit" | b"execv" | b"execve" | b"execl" | b"execvp" | b"quick_exit")
}
fn put(b: &Buf) { let fd = FD.load(Relaxed); if fd >= 0 { unsafe { syscall(1, fd as c_long, b.b.as_ptr(), b.n); } } }

#[no_mangle] pub unsafe extern "C" fn la_x86_64_gnu_pltenter(
    sym: *const u8, _ndx: c_uint, refcook: *mut usize, _defcook: *mut usize, regs: *mut Regs,
    _flags: *mut c_uint, name: *const c_char, framesize: *mut c_long,
) -> usize {
    let main = MAIN_COOKIE.load(Relaxed) & !1;
    if !getenv(c"SHADOW_DEBUG".as_ptr()).is_null() { let mut b = Buf { b: [0; 2048], n: 0 }; b.s(b"enter "); b.s(core::ffi::CStr::from_ptr(name).to_bytes()); b.s(b" ref="); b.hex(refcook as u64); b.s(b" main="); b.hex(main); b.s(b"\n"); syscall(1, 2, b.b.as_ptr(), b.n); }
    if main != refcook as u64 || FD.load(Relaxed) < 0 { *framesize = -1; return *(sym.add(8) as *const usize); }
    let r = &*regs;
    // The caller must sit inside the main program's code: libc-internal calls through libc's own PLT are not the game's.
    let ra = *(r.rsp as *const u64);
    if !in_main(ra) { *framesize = -1; return *(sym.add(8) as *const usize); }
    let n = SEQ.fetch_add(1, Relaxed);
    if n >= MAXN.load(Relaxed) { *framesize = -1; return *(sym.add(8) as *const usize); }
    *framesize = 0;
    let nm = core::ffi::CStr::from_ptr(name).to_bytes();
    let tid = syscall(186) as u64;
    let sl = slot(tid);
    let i = CNT[sl].fetch_add(1, Relaxed);
    let d = DEP[sl].fetch_add(1, Relaxed) as usize;
    if d < DEPTH { STACK[sl * DEPTH + d].store(i, Relaxed); }
    let mut b = Buf { b: [0; 2048], n: 0 };
    b.s(b"{\"n\":"); b.dec(n); b.s(b",\"t\":"); b.dec(tid); b.s(b",\"i\":"); b.dec(i);
    b.s(b",\"s\":"); b.json_str(nm);
    b.s(b",\"a\":[");
    for (k, v) in [r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9].into_iter().enumerate() { if k > 0 { b.s(b","); } b.hex(v); }
    b.s(b"]");
    let sa = str_args(nm);
    let mut first = true;
    for &ix in sa.iter().filter(|&&x| x >= 0) {
        let mut tmp = [0u8; 192];
        let len = cstr(arg_of(r, ix), &mut tmp);
        if len == 0 && arg_of(r, ix) < 0x1000 { continue; }
        b.s(if first { b",\"str\":{" } else { b"," }); first = false;
        b.s(b"\""); b.dec(ix as u64); b.s(b"\":"); b.json_str(&tmp[..len]);
    }
    if !first { b.s(b"}"); }
    if noreturn(nm) { b.s(b",\"r\":null"); }
    b.s(b"}\n");
    put(&b);
    if noreturn(nm) { *framesize = -1; DEP[sl].fetch_sub(1, Relaxed); }
    *(sym.add(8) as *const usize)
}

#[no_mangle] pub unsafe extern "C" fn la_x86_64_gnu_pltexit(
    _sym: *const c_void, _ndx: c_uint, refcook: *mut usize, _defcook: *mut usize, _inregs: *const Regs,
    out: *const Retval, name: *const c_char,
) -> c_uint {
    let _ = refcook;
    let tid = syscall(186) as u64;
    let sl = slot(tid);
    let d = DEP[sl].fetch_sub(1, Relaxed);
    if d == 0 { DEP[sl].store(0, Relaxed); return 0; }
    let d = (d - 1) as usize;
    let i = if d < DEPTH { STACK[sl * DEPTH + d].load(Relaxed) } else { u64::MAX };
    let nm = core::ffi::CStr::from_ptr(name).to_bytes();
    let rax = (*out).rax;
    let mut b = Buf { b: [0; 2048], n: 0 };
    b.s(b"{\"t\":"); b.dec(tid); b.s(b",\"x\":"); b.dec(i); b.s(b",\"r\":"); b.hex(rax);
    if matches!(nm, b"getenv" | b"secure_getenv" | b"getcwd" | b"dlerror" | b"setlocale" | b"strerror") {
        let mut tmp = [0u8; 192];
        let len = cstr(rax, &mut tmp);
        if len > 0 { b.s(b",\"rs\":"); b.json_str(&tmp[..len]); }
    }
    b.s(b"}\n");
    put(&b);
    0
}

/// glibc only enables PLT auditing for a module that also defines la_symbind64. Keep the bound address
/// (the Sym copy glibc passes already holds the resolved absolute address in st_value).
#[no_mangle] pub unsafe extern "C" fn la_symbind64(sym: *const u8, _ndx: c_uint, _r: *mut usize, _d: *mut usize, _f: *mut c_uint, _n: *const c_char) -> usize {
    *(sym.add(8) as *const usize)
}

static LO: AtomicU64 = AtomicU64::new(0);
static HI: AtomicU64 = AtomicU64::new(0);
extern "C" { fn getauxval(t: u64) -> u64; }

/// True when `a` lies in a PT_LOAD segment of the main program (from the auxv program headers).
fn in_main(a: u64) -> bool {
    if HI.load(Relaxed) == 0 {
        unsafe {
            let ph = getauxval(3) as *const u8; // AT_PHDR
            let n = getauxval(5) as usize; // AT_PHNUM
            let (mut lo, mut hi) = (u64::MAX, 0u64);
            // Bias: AT_PHDR is where the program headers live; PT_PHDR's p_vaddr gives the link-time address.
            let mut bias = 0u64;
            for k in 0..n {
                let p = ph.add(k * 56);
                if *(p as *const u32) == 6 { bias = (ph as u64).wrapping_sub(*(p.add(16) as *const u64)); }
            }
            for k in 0..n {
                let p = ph.add(k * 56);
                if *(p as *const u32) == 1 {
                    let va = *(p.add(16) as *const u64);
                    let ms = *(p.add(40) as *const u64);
                    lo = lo.min(va.wrapping_add(bias));
                    hi = hi.max(va.wrapping_add(bias).wrapping_add(ms));
                }
            }
            LO.store(lo, Relaxed);
            HI.store(hi, Relaxed);
        }
    }
    a >= LO.load(Relaxed) && a < HI.load(Relaxed)
}
