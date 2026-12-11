//! Boot path (`__libc_start_main` to `main` and back out through exit), assertion and abort,
//! setjmp/longjmp, signal bookkeeping (handlers are recorded, never delivered).

use crate::libc::set_errno;
use crate::regs::*;
use crate::runtime::{HostFn, Runtime};
use crate::syscall as sc;
use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Run the registered exit handlers (last registered first), then record the exit code.
pub fn run_exit(rt: &Arc<Runtime>, base: &Regs, code: i32) {
    loop {
        let h = rt.atexit.lock().unwrap().pop();
        let Some((f, arg)) = h else { break };
        let mut c = base.clone();
        c.gpr[RDI] = arg;
        rt.call(&mut c, f);
    }
    rt.exit_code.store(code as i64, Ordering::SeqCst);
}

/// Lay out `argv` (and an empty `envp`) in guest memory. Returns (argc, argv).
pub fn build_argv(rt: &Runtime, args: &[&str]) -> (u64, u64) {
    let v = rt.heap_alloc(8 * (args.len() as u64 + 2), 16);
    for (i, a) in args.iter().enumerate() {
        let s = rt.guest_str(a);
        rt.mem.write_u64(v + 8 * i as u64, s);
    }
    rt.mem.write_u64(v + 8 * args.len() as u64, 0);
    rt.mem.write_u64(v + 8 * (args.len() as u64 + 1), 0);
    (args.len() as u64, v)
}

/// `__libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end)`: run `init` if given,
/// call `main(argc, argv, envp)`, then `exit(result)`.
fn libc_start_main(rt: &Arc<Runtime>, r: &mut Regs) {
    let (main, argc, argv, init, fini) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3), r.arg(4));
    let envp = argv + (argc + 1) * 8;
    let mut c = r.clone();
    if fini != 0 {
        rt.atexit.lock().unwrap().insert(0, (fini, 0));
    }
    if init != 0 {
        c.gpr[RDI] = argc;
        c.gpr[RSI] = argv;
        c.gpr[RDX] = envp;
        rt.call(&mut c, init);
    }
    c.gpr[RDI] = argc;
    c.gpr[RSI] = argv;
    c.gpr[RDX] = envp;
    let rc = rt.call(&mut c, main) as i32;
    if rt.exited().is_none() {
        run_exit(rt, r, rc);
    }
    r.set_ret(rc as u64)
}

fn assert_fail(rt: &Arc<Runtime>, r: &mut Regs) {
    let s = |a: u64| String::from_utf8_lossy(&rt.mem.cstr(a).unwrap_or_default()).into_owned();
    let msg = format!("{}:{}: {}: Assertion `{}' failed.", s(r.arg(1)), r.arg(2) as u32, s(r.arg(3)), s(r.arg(0)));
    eprintln!("{msg}");
    rt.log(msg);
    rt.exit_code.store(134, Ordering::SeqCst);
}

thread_local! {
    static LONGJMP: Cell<Option<u64>> = const { Cell::new(None) };
}

/// After a `longjmp` host function ran: the guest address execution must resume at (the return
/// address saved by `setjmp`; registers are already restored). The dispatcher unwinds its own
/// frames to the one that called `setjmp` and continues there.
pub fn take_longjmp() -> Option<u64> {
    LONGJMP.with(|c| c.take())
}

// jmp_buf layout (ours): rbx rbp r12 r13 r14 r15 rsp_after_return return_address
const JB: [usize; 6] = [RBX, RBP, 12, 13, 14, 15];

fn setjmp(rt: &Arc<Runtime>, r: &mut Regs) {
    let env = r.arg(0);
    for (i, &g) in JB.iter().enumerate() {
        rt.mem.write_u64(env + 8 * i as u64, r.gpr[g]);
    }
    rt.mem.write_u64(env + 48, r.rsp() + 8);
    rt.mem.write_u64(env + 56, rt.mem.read_u64(r.rsp()));
    r.set_ret(0)
}

fn longjmp(rt: &Arc<Runtime>, r: &mut Regs) {
    let (env, val) = (r.arg(0), r.arg(1) as u32);
    for (i, &g) in JB.iter().enumerate() {
        r.gpr[g] = rt.mem.read_u64(env + 8 * i as u64);
    }
    r.gpr[RSP] = rt.mem.read_u64(env + 48);
    let ret = rt.mem.read_u64(env + 56);
    r.rip = ret;
    r.set_ret(if val == 0 { 1 } else { val } as u64);
    LONGJMP.with(|c| c.set(Some(ret)));
}

fn sig_ok(sig: i64) -> bool {
    (1..=64).contains(&sig) && sig != 9 && sig != 19
}

fn sigaction(rt: &Arc<Runtime>, r: &mut Regs) {
    let (sig, act, old) = (r.arg(0) as i32 as i64, r.arg(1), r.arg(2));
    if !sig_ok(sig) {
        set_errno(rt, r, sc::EINVAL);
        return r.set_ret(u64::MAX);
    }
    let sig = sig as i32;
    if old != 0 {
        let cur = rt.x.sigs.lock().unwrap().get(&sig).cloned().unwrap_or_else(|| vec![0; 152]);
        rt.mem.write(old, &cur);
    }
    if act != 0 {
        if let Some(b) = rt.mem.read_vec(act, 152) {
            rt.log(format!("sigaction({sig}): handler {:#x} recorded, not delivered", u64::from_le_bytes(b[..8].try_into().unwrap())));
            rt.x.sigs.lock().unwrap().insert(sig, b);
        }
    }
    r.set_ret(0)
}

fn signal(rt: &Arc<Runtime>, r: &mut Regs) {
    let (sig, h) = (r.arg(0) as i32 as i64, r.arg(1));
    if !sig_ok(sig) {
        set_errno(rt, r, sc::EINVAL);
        return r.set_ret(u64::MAX);
    }
    let old = rt.sig_handler(sig as i32);
    let mut b = vec![0u8; 152];
    b[..8].copy_from_slice(&h.to_le_bytes());
    rt.log(format!("signal({sig}): handler {h:#x} recorded, not delivered"));
    rt.x.sigs.lock().unwrap().insert(sig as i32, b);
    r.set_ret(old)
}

pub fn lookup(name: &str) -> Option<HostFn> {
    if let Some(f) = lookup_sigset(name) {
        return Some(f);
    }
    let f: HostFn = match name {
        "__libc_start_main" => libc_start_main,
        "__assert_fail" => assert_fail,
        "abort" => |rt, r| {
            rt.log("abort() called");
            rt.exit_code.store(134, Ordering::SeqCst);
            r.set_ret(0)
        },
        "exit" => |rt, r| {
            let c = r.clone();
            run_exit(rt, &c, r.arg(0) as i32)
        },
        "_exit" | "_Exit" => |rt, r| rt.exit_code.store(r.arg(0) as i32 as i64, Ordering::SeqCst),
        "__cxa_thread_atexit_impl" => |rt, r| {
            rt.x.thread_dtors.lock().unwrap().push((r.arg(0), r.arg(1)));
            r.set_ret(0)
        },
        "_setjmp" | "setjmp" | "__sigsetjmp" | "sigsetjmp" | "__setjmp" => setjmp,
        "longjmp" | "_longjmp" | "siglongjmp" | "__longjmp_chk" => longjmp,
        "getcontext" => |rt, r| {
            // ucontext_t: uc_mcontext.gregs at +40; REG_R12..R15 at 4..7, RBP 10, RBX 11, RSP 15, RIP 16
            let u = r.arg(0) + 40;
            let put = |i: u64, v: u64| rt.mem.write_u64(u + 8 * i, v);
            put(4, r.gpr[12]);
            put(5, r.gpr[13]);
            put(6, r.gpr[14]);
            put(7, r.gpr[15]);
            put(10, r.gpr[RBP]);
            put(11, r.gpr[RBX]);
            put(15, r.rsp() + 8);
            put(16, rt.mem.read_u64(r.rsp()));
            r.set_ret(0)
        },
        "sigaction" | "__sigaction" => sigaction,
        "signal" | "__sysv_signal" | "bsd_signal" => signal,
        "raise" => |rt, r| {
            let sig = r.arg(0) as i32;
            rt.log(format!("raise({sig}): handler {:#x}, not delivered", rt.sig_handler(sig)));
            r.set_ret(0)
        },
        "sigemptyset" => |rt, r| {
            rt.mem.write(r.arg(0), &[0u8; 128]);
            r.set_ret(0)
        },
        "sigfillset" => |rt, r| {
            rt.mem.write(r.arg(0), &[0xffu8; 128]);
            r.set_ret(0)
        },
        "sigismember" => |rt, r| {
            let sig = r.arg(1) as i64;
            if !(1..=64).contains(&sig) {
                set_errno(rt, r, sc::EINVAL);
                return r.set_ret(u64::MAX);
            }
            let w = rt.mem.read_u64(r.arg(0));
            r.set_ret((w >> (sig - 1)) & 1)
        },
        "sigprocmask" | "pthread_sigmask" => |rt, r| {
            let (how, set, old) = (r.arg(0), r.arg(1), r.arg(2));
            let mut m = rt.x.sigmask.lock().unwrap();
            if old != 0 {
                rt.mem.write(old, &[0u8; 128]);
                rt.mem.write_u64(old, *m);
            }
            if set != 0 {
                let s = rt.mem.read_u64(set);
                match how {
                    0 => *m |= s,
                    1 => *m &= !s,
                    _ => *m = s,
                }
            }
            r.set_ret(0)
        },
        _ => return None,
    };
    Some(f)
}

/// sigaddset and sigdelset by name (they need different bit operations).
pub fn lookup_sigset(name: &str) -> Option<HostFn> {
    match name {
        "sigaddset" => Some(|rt, r| {
            let sig = r.arg(1) as i64;
            if !(1..=64).contains(&sig) {
                set_errno(rt, r, sc::EINVAL);
                return r.set_ret(u64::MAX);
            }
            let w = rt.mem.read_u64(r.arg(0)) | 1 << (sig - 1);
            rt.mem.write_u64(r.arg(0), w);
            r.set_ret(0)
        }),
        "sigdelset" => Some(|rt, r| {
            let sig = r.arg(1) as i64;
            if !(1..=64).contains(&sig) {
                set_errno(rt, r, sc::EINVAL);
                return r.set_ret(u64::MAX);
            }
            let w = rt.mem.read_u64(r.arg(0)) & !(1 << (sig - 1));
            rt.mem.write_u64(r.arg(0), w);
            r.set_ret(0)
        }),
        _ => None,
    }
}
