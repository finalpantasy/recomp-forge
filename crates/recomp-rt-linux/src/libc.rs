//! Host forwards of libc and libm functions (System V x86-64 argument registers, results in
//! rax or xmm0). Semantics follow the man pages (section 3).

use crate::regs::*;
use crate::runtime::{HostFn, Runtime};
use crate::syscall as sc;
use std::sync::Arc;

pub const ERRNO_OFF: u64 = 0x30;

pub fn set_errno(rt: &Runtime, r: &Regs, e: i64) {
    rt.mem.write_u32(r.fs_base + ERRNO_OFF, e as u32);
}
/// Libc convention: negative result -> errno = -v, return -1.
pub fn ret_sys(rt: &Runtime, r: &mut Regs, v: i64) {
    if v < 0 {
        set_errno(rt, r, -v);
        r.set_ret(u64::MAX);
    } else {
        r.set_ret(v as u64);
    }
}

fn copy(rt: &Runtime, dst: u64, src: u64, n: u64) -> bool {
    if n == 0 {
        return true;
    }
    match (rt.mem.ptr(dst, n), rt.mem.ptr(src, n)) {
        (Some(d), Some(s)) => {
            unsafe { std::ptr::copy(s, d, n as usize) };
            true
        }
        _ => {
            rt.log(format!("mem copy fault dst {dst:#x} src {src:#x} n {n:#x}"));
            false
        }
    }
}

fn bytes<'a>(rt: &'a Runtime, a: u64, n: u64) -> &'a [u8] {
    match rt.mem.ptr(a, n) {
        Some(p) => unsafe { std::slice::from_raw_parts(p, n as usize) },
        None => &[],
    }
}

fn cstr(rt: &Runtime, a: u64) -> Vec<u8> {
    rt.mem.cstr(a).unwrap_or_default()
}

fn cmp_ord(a: &[u8], b: &[u8]) -> u64 {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return (*x as i32 - *y as i32) as i64 as u64;
        }
    }
    0
}

fn strcmp_n(rt: &Runtime, a: u64, b: u64, n: u64) -> u64 {
    let (x, y) = (cstr(rt, a), cstr(rt, b));
    let (x, y) = (&x[..x.len().min(n as usize)], &y[..y.len().min(n as usize)]);
    for i in 0..x.len().max(y.len()).min(n as usize) {
        let (p, q) = (x.get(i).copied().unwrap_or(0), y.get(i).copied().unwrap_or(0));
        if p != q {
            return (p as i32 - q as i32) as i64 as u64;
        }
    }
    0
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() {
        return Some(0);
    }
    h.windows(n.len()).position(|w| w == n)
}

macro_rules! m1 {
    ($f:expr) => {{
        let f: HostFn = |_, r| {
            let v = r.xmm_f64(0);
            let g: fn(f64) -> f64 = $f;
            r.set_xmm_f64(0, g(v));
        };
        f
    }};
}
macro_rules! m1f {
    ($f:expr) => {{
        let f: HostFn = |_, r| {
            let v = r.xmm_f32(0);
            let g: fn(f32) -> f32 = $f;
            r.set_xmm_f32(0, g(v));
        };
        f
    }};
}
macro_rules! m2 {
    ($f:expr) => {{
        let f: HostFn = |_, r| {
            let (a, b) = (r.xmm_f64(0), r.xmm_f64(1));
            let g: fn(f64, f64) -> f64 = $f;
            r.set_xmm_f64(0, g(a, b));
        };
        f
    }};
}
macro_rules! m2f {
    ($f:expr) => {{
        let f: HostFn = |_, r| {
            let (a, b) = (r.xmm_f32(0), r.xmm_f32(1));
            let g: fn(f32, f32) -> f32 = $f;
            r.set_xmm_f32(0, g(a, b));
        };
        f
    }};
}

fn math(name: &str) -> Option<HostFn> {
    Some(match name {
        "sin" => m1!(f64::sin),
        "cos" => m1!(f64::cos),
        "tan" => m1!(f64::tan),
        "asin" => m1!(f64::asin),
        "acos" => m1!(f64::acos),
        "atan" => m1!(f64::atan),
        "sinh" => m1!(f64::sinh),
        "cosh" => m1!(f64::cosh),
        "tanh" => m1!(f64::tanh),
        "exp" => m1!(f64::exp),
        "exp2" => m1!(f64::exp2),
        "expm1" => m1!(f64::exp_m1),
        "log" => m1!(f64::ln),
        "log2" => m1!(f64::log2),
        "log10" => m1!(f64::log10),
        "log1p" => m1!(f64::ln_1p),
        "sqrt" => m1!(f64::sqrt),
        "cbrt" => m1!(f64::cbrt),
        "floor" => m1!(f64::floor),
        "ceil" => m1!(f64::ceil),
        "round" => m1!(f64::round),
        "trunc" => m1!(f64::trunc),
        "fabs" => m1!(f64::abs),
        "rint" | "nearbyint" => m1!(f64::round_ties_even),
        "pow" => m2!(f64::powf),
        "atan2" => m2!(f64::atan2),
        "fmod" => m2!(|a, b| a % b),
        "hypot" => m2!(f64::hypot),
        "fmin" => m2!(f64::min),
        "fmax" => m2!(f64::max),
        "copysign" => m2!(f64::copysign),
        "sinf" => m1f!(f32::sin),
        "cosf" => m1f!(f32::cos),
        "tanf" => m1f!(f32::tan),
        "asinf" => m1f!(f32::asin),
        "acosf" => m1f!(f32::acos),
        "atanf" => m1f!(f32::atan),
        "expf" => m1f!(f32::exp),
        "exp2f" => m1f!(f32::exp2),
        "logf" => m1f!(f32::ln),
        "log2f" => m1f!(f32::log2),
        "log10f" => m1f!(f32::log10),
        "sqrtf" => m1f!(f32::sqrt),
        "floorf" => m1f!(f32::floor),
        "ceilf" => m1f!(f32::ceil),
        "roundf" => m1f!(f32::round),
        "truncf" => m1f!(f32::trunc),
        "fabsf" => m1f!(f32::abs),
        "powf" => m2f!(f32::powf),
        "atan2f" => m2f!(f32::atan2),
        "fmodf" => m2f!(|a, b| a % b),
        "fminf" => m2f!(f32::min),
        "fmaxf" => m2f!(f32::max),
        "ldexp" => |_, r| {
            let v = r.xmm_f64(0) * 2f64.powi(r.arg(0) as i32);
            r.set_xmm_f64(0, v)
        },
        "sincos" => |rt, r| {
            let x = r.xmm_f64(0);
            rt.mem.write(r.arg(0), &x.sin().to_bits().to_le_bytes());
            rt.mem.write(r.arg(1), &x.cos().to_bits().to_le_bytes());
        },
        "sincosf" => |rt, r| {
            let x = r.xmm_f32(0);
            rt.mem.write_u32(r.arg(0), x.sin().to_bits());
            rt.mem.write_u32(r.arg(1), x.cos().to_bits());
        },
        _ => return None,
    })
}

pub fn lookup(name: &str) -> Option<HostFn> {
    if let Some(f) = math(name) {
        return Some(f);
    }
    if let Some(b) = name.strip_prefix("__").and_then(|n| n.strip_suffix("_finite")) {
        return math(b);
    }
    // glibc exports many of these under internal aliases
    let name = match name {
        "mmap64" => "mmap",
        "__pthread_key_create" => "pthread_key_create",
        "__nanosleep" => "nanosleep",
        "open64" => "open",
        "lseek64" => "lseek",
        "fstat64" => "fstat",
        "__memcpy_chk" => "memcpy",
        "__strcpy_chk" => "strcpy",
        "__memset_chk" => "memset",
        "__memmove_chk" => "memmove",
        n => n,
    };
    let f: HostFn = match name {
        "malloc" => |rt, r| {
            let p = rt.heap_alloc(r.arg(0), 16);
            r.set_ret(p)
        },
        "free" => |rt, r| rt.heap_free(r.arg(0)),
        "calloc" => |rt, r| {
            let n = r.arg(0).checked_mul(r.arg(1)).unwrap_or(u64::MAX);
            let p = rt.heap_alloc(n, 16);
            if p != 0 {
                if let Some(d) = rt.mem.ptr(p, n) {
                    unsafe { std::ptr::write_bytes(d, 0, n as usize) };
                }
            }
            r.set_ret(p)
        },
        "realloc" => |rt, r| {
            let (p, n) = (r.arg(0), r.arg(1));
            if p == 0 {
                let q = rt.heap_alloc(n, 16);
                return r.set_ret(q);
            }
            if n == 0 {
                rt.heap_free(p);
                return r.set_ret(0);
            }
            let old = rt.heap_size(p).unwrap_or(0);
            if old >= n {
                return r.set_ret(p);
            }
            let q = rt.heap_alloc(n, 16);
            if q != 0 {
                copy(rt, q, p, old.min(n));
                rt.heap_free(p);
            }
            r.set_ret(q)
        },
        "memalign" | "aligned_alloc" => |rt, r| {
            let p = rt.heap_alloc(r.arg(1), r.arg(0).max(16).next_power_of_two());
            r.set_ret(p)
        },
        "posix_memalign" => |rt, r| {
            let p = rt.heap_alloc(r.arg(2), r.arg(1).max(16).next_power_of_two());
            if p == 0 {
                return r.set_ret(12);
            }
            rt.mem.write_u64(r.arg(0), p);
            r.set_ret(0)
        },
        "malloc_usable_size" => |rt, r| r.set_ret(rt.heap_size(r.arg(0)).unwrap_or(0)),
        "memcpy" | "memmove" | "mempcpy" => |rt, r| {
            let d = r.arg(0);
            copy(rt, d, r.arg(1), r.arg(2));
            r.set_ret(d)
        },
        "memset" => |rt, r| {
            let (d, n) = (r.arg(0), r.arg(2));
            if let Some(p) = rt.mem.ptr(d, n) {
                unsafe { std::ptr::write_bytes(p, r.arg(1) as u8, n as usize) };
            }
            r.set_ret(d)
        },
        "memcmp" | "bcmp" => |rt, r| {
            let n = r.arg(2);
            let v = cmp_ord(bytes(rt, r.arg(0), n), bytes(rt, r.arg(1), n));
            r.set_ret(v)
        },
        "memchr" => |rt, r| {
            let (p, n) = (r.arg(0), r.arg(2));
            let v = bytes(rt, p, n).iter().position(|&b| b == r.arg(1) as u8);
            r.set_ret(v.map_or(0, |i| p + i as u64))
        },
        "strlen" => |rt, r| r.set_ret(rt.mem.strlen(r.arg(0)).unwrap_or(0)),
        "strnlen" => |rt, r| {
            let l = rt.mem.strlen(r.arg(0)).unwrap_or(0);
            r.set_ret(l.min(r.arg(1)))
        },
        "strcmp" => |rt, r| r.set_ret(strcmp_n(rt, r.arg(0), r.arg(1), u64::MAX)),
        "strncmp" => |rt, r| r.set_ret(strcmp_n(rt, r.arg(0), r.arg(1), r.arg(2))),
        "strcasecmp" => |rt, r| {
            let a = cstr(rt, r.arg(0)).to_ascii_lowercase();
            let b = cstr(rt, r.arg(1)).to_ascii_lowercase();
            let mut a = a;
            let mut b = b;
            let n = a.len().max(b.len()) + 1;
            a.resize(n, 0);
            b.resize(n, 0);
            r.set_ret(cmp_ord(&a, &b))
        },
        "strcpy" | "stpcpy" => |rt, r| {
            let s = cstr(rt, r.arg(1));
            let mut v = s.clone();
            v.push(0);
            rt.mem.write(r.arg(0), &v);
            r.set_ret(r.arg(0))
        },
        "strncpy" => |rt, r| {
            let n = r.arg(2) as usize;
            let mut v = cstr(rt, r.arg(1));
            v.truncate(n);
            v.resize(n, 0);
            rt.mem.write(r.arg(0), &v);
            r.set_ret(r.arg(0))
        },
        "strcat" => |rt, r| {
            let end = r.arg(0) + rt.mem.strlen(r.arg(0)).unwrap_or(0);
            let mut v = cstr(rt, r.arg(1));
            v.push(0);
            rt.mem.write(end, &v);
            r.set_ret(r.arg(0))
        },
        "strncat" => |rt, r| {
            let end = r.arg(0) + rt.mem.strlen(r.arg(0)).unwrap_or(0);
            let mut v = cstr(rt, r.arg(1));
            v.truncate(r.arg(2) as usize);
            v.push(0);
            rt.mem.write(end, &v);
            r.set_ret(r.arg(0))
        },
        "strchr" => |rt, r| {
            let s = cstr(rt, r.arg(0));
            let c = r.arg(1) as u8;
            let v = if c == 0 { Some(s.len()) } else { s.iter().position(|&b| b == c) };
            r.set_ret(v.map_or(0, |i| r.arg(0) + i as u64))
        },
        "strrchr" => |rt, r| {
            let s = cstr(rt, r.arg(0));
            let c = r.arg(1) as u8;
            let v = if c == 0 { Some(s.len()) } else { s.iter().rposition(|&b| b == c) };
            r.set_ret(v.map_or(0, |i| r.arg(0) + i as u64))
        },
        "strstr" => |rt, r| {
            let v = find(&cstr(rt, r.arg(0)), &cstr(rt, r.arg(1)));
            r.set_ret(v.map_or(0, |i| r.arg(0) + i as u64))
        },
        "strdup" => |rt, r| {
            let mut v = cstr(rt, r.arg(0));
            v.push(0);
            let p = rt.heap_alloc(v.len() as u64, 16);
            if p != 0 {
                rt.mem.write(p, &v);
            }
            r.set_ret(p)
        },
        "abs" => |_, r| r.set_ret((r.arg(0) as i32).unsigned_abs() as u64),
        "labs" | "llabs" => |_, r| r.set_ret((r.arg(0) as i64).unsigned_abs()),
        "atoi" => |rt, r| {
            let s = String::from_utf8_lossy(&cstr(rt, r.arg(0))).trim().to_string();
            let t: String = s.chars().enumerate().take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && (*c == '-' || *c == '+'))).map(|(_, c)| c).collect();
            r.set_ret(t.parse::<i32>().unwrap_or(0) as i64 as u64)
        },
        "getpid" => |_, r| r.set_ret(std::process::id() as u64),
        "getuid" | "getgid" => |_, r| r.set_ret(1000),
        "getpagesize" => |_, r| r.set_ret(4096),
        "bzero" => |rt, r| {
            if let Some(p) = rt.mem.ptr(r.arg(0), r.arg(1)) {
                unsafe { std::ptr::write_bytes(p, 0, r.arg(1) as usize) };
            }
        },
        "nanosleep" => |rt, r| {
            let v = sc::sys(rt, r, 35, [r.arg(0), 0, 0, 0, 0, 0]);
            ret_sys(rt, r, v)
        },
        "getenv" => |_, r| r.set_ret(0),
        "abort" => |rt, r| {
            rt.exit_code.store(134, std::sync::atomic::Ordering::SeqCst);
            rt.log("abort() called");
            r.set_ret(0)
        },
        "exit" | "_exit" | "_Exit" => |rt, r| {
            rt.exit_code.store(r.arg(0) as i32 as i64, std::sync::atomic::Ordering::SeqCst);
        },
        "__cxa_atexit" => |rt, r| {
            rt.atexit.lock().unwrap().push((r.arg(0), r.arg(1)));
            r.set_ret(0)
        },
        "atexit" => |rt, r| {
            rt.atexit.lock().unwrap().push((r.arg(0), 0));
            r.set_ret(0)
        },
        "__stack_chk_fail" => |rt, r| {
            rt.exit_code.store(134, std::sync::atomic::Ordering::SeqCst);
            rt.log("__stack_chk_fail");
            r.set_ret(0)
        },
        "__errno_location" => |_, r| r.set_ret(r.fs_base + ERRNO_OFF),
        "__tls_get_addr" => |rt, r| {
            // arg: pointer to { module, offset }
            let off = rt.mem.read_u64(r.arg(0) + 8);
            r.set_ret(rt.tls_get_addr(r, off))
        },
        "sysconf" => |_, r| {
            r.set_ret(match r.arg(0) {
                30 => 4096,   // _SC_PAGESIZE
                84 | 83 => crate::stubs::process_affinity().count_ones() as u64, // _SC_NPROCESSORS_*
                2 => 100,     // _SC_CLK_TCK
                _ => u64::MAX,
            })
        },
        "clock_gettime" => |rt, r| {
            let v = sc::sys_clock_gettime(rt, r.arg(0), r.arg(1));
            ret_sys(rt, r, v)
        },
        "gettimeofday" => |rt, r| {
            let ns = sc::now_ns(rt, 0);
            rt.mem.write_u64(r.arg(0), (ns / 1_000_000_000) as u64);
            rt.mem.write_u64(r.arg(0) + 8, (ns % 1_000_000_000 / 1000) as u64);
            r.set_ret(0)
        },
        "usleep" => |_, r| {
            std::thread::sleep(std::time::Duration::from_micros(r.arg(0)));
            r.set_ret(0)
        },
        "sched_yield" => |_, r| {
            std::thread::yield_now();
            r.set_ret(0)
        },
        "open" | "open64" => |rt, r| {
            let v = sc::sys_open(rt, r.arg(0), r.arg(1), r.arg(2));
            ret_sys(rt, r, v)
        },
        "close" => |rt, r| {
            let v = sc::sys_close(rt, r.arg(0) as i32);
            ret_sys(rt, r, v)
        },
        "read" => |rt, r| {
            let v = sc::sys_read(rt, r.arg(0) as i32, r.arg(1), r.arg(2));
            ret_sys(rt, r, v)
        },
        "write" => |rt, r| {
            let v = sc::sys_write(rt, r.arg(0) as i32, r.arg(1), r.arg(2));
            ret_sys(rt, r, v)
        },
        "lseek" => |rt, r| {
            let v = sc::sys_lseek(rt, r.arg(0) as i32, r.arg(1) as i64, r.arg(2));
            ret_sys(rt, r, v)
        },
        "__fxstat" | "__fxstat64" => |rt, r| {
            let v = sc::sys_fstat(rt, r.arg(1) as i32, r.arg(2));
            ret_sys(rt, r, v)
        },
        "fstat" => |rt, r| {
            let v = sc::sys_fstat(rt, r.arg(0) as i32, r.arg(1));
            ret_sys(rt, r, v)
        },
        "mmap" => |rt, r| {
            // mmap(addr, len, prot, flags, fd, off): r8 = fd, r9 = off
            let v = sc::sys_mmap(rt, r.arg(1), r.arg(3), r.arg(4) as i32, r.arg(5));
            if v < 0 {
                ret_sys(rt, r, v)
            } else {
                r.set_ret(v as u64)
            }
        },
        "munmap" | "mprotect" | "madvise" => |_, r| r.set_ret(0),
        "syscall" => |rt, r| {
            // syscall(number, a1..a5): number in rdi, the rest shifted down
            let nr = r.arg(0);
            let a = [r.arg(1), r.arg(2), r.arg(3), r.arg(4), r.arg(5), 0];
            let v = sc::sys(rt, r, nr, a);
            ret_sys(rt, r, v)
        },
        "dlopen" => |rt, r| crate::stubs::dlopen(rt, r),
        "dlsym" => |rt, r| crate::stubs::dlsym(rt, r),
        "dlclose" => |_, r| r.set_ret(0),
        "dlerror" => |_, r| r.set_ret(0),
        _ => return None,
    };
    Some(f)
}

/// Used by tests and callers that run a host function by name.
pub fn call_by_name(rt: &Arc<Runtime>, name: &str, r: &mut Regs) -> bool {
    match lookup(name) {
        Some(f) => {
            f(rt, r);
            true
        }
        None => false,
    }
}
