//! pthread and semaphore forwards on host primitives, keyed by the guest object's address.
//! glibc layout facts used: `pthread_mutex_t.__kind` at offset 16 (0 normal, 1 recursive,
//! 2 error-checking); the attribute object stores the kind at offset 0 in our runtime.

use crate::regs::*;
use crate::runtime::{CondVar, HostFn, Lock, Runtime};
use crate::syscall::{ETIMEDOUT, EPERM};
use std::sync::Arc;
use std::time::Duration;

const EBUSY: u64 = 16;
const EDEADLK: u64 = 35;

fn lock_of(rt: &Runtime, addr: u64) -> Arc<Lock> {
    let mut m = rt.locks.lock().unwrap();
    m.entry(addr)
        .or_insert_with(|| {
            Arc::new(Lock {
                state: std::sync::Mutex::new((0, 0)),
                cv: std::sync::Condvar::new(),
                kind: rt.mem.read_u32(addr + 16) & 3,
            })
        })
        .clone()
}

fn mutex_lock(rt: &Runtime, addr: u64, me: u64, block: bool) -> u64 {
    let l = lock_of(rt, addr);
    let mut st = l.state.lock().unwrap();
    loop {
        if st.1 == 0 {
            *st = (me, 1);
            return 0;
        }
        if st.0 == me {
            match l.kind {
                1 => {
                    st.1 += 1;
                    return 0;
                }
                2 => return EDEADLK,
                _ => {}
            }
        }
        if !block {
            return EBUSY;
        }
        st = l.cv.wait(st).unwrap();
    }
}

fn mutex_unlock(rt: &Runtime, addr: u64, me: u64) -> u64 {
    let l = lock_of(rt, addr);
    let mut st = l.state.lock().unwrap();
    if st.1 == 0 || (l.kind == 2 && st.0 != me) {
        return if l.kind == 2 { EPERM as u64 } else { 0 };
    }
    st.1 -= 1;
    if st.1 == 0 {
        st.0 = 0;
        l.cv.notify_one();
    }
    0
}

fn cond_of(rt: &Runtime, addr: u64) -> Arc<CondVar> {
    rt.conds
        .lock()
        .unwrap()
        .entry(addr)
        .or_insert_with(|| Arc::new(CondVar { seq: std::sync::Mutex::new(0), cv: std::sync::Condvar::new() }))
        .clone()
}

/// Wait on `cond` releasing `mutex`; `abs` is a guest timespec pointer (CLOCK_REALTIME) or 0.
fn cond_wait(rt: &Runtime, cond: u64, mutex: u64, abs: u64, me: u64) -> u64 {
    let c = cond_of(rt, cond);
    let l = lock_of(rt, mutex);
    let mut seq = c.seq.lock().unwrap();
    let s0 = *seq;
    let depth = {
        let mut st = l.state.lock().unwrap();
        let d = st.1;
        st.0 = 0;
        st.1 = 0;
        l.cv.notify_one();
        d
    };
    let deadline = (abs != 0).then(|| {
        let ns = rt.mem.read_u64(abs) as u128 * 1_000_000_000 + rt.mem.read_u64(abs + 8) as u128;
        let now = crate::syscall::now_ns(rt, 0);
        Duration::from_nanos(ns.saturating_sub(now) as u64)
    });
    let t0 = std::time::Instant::now();
    let mut timed_out = false;
    while *seq == s0 {
        match deadline {
            Some(d) => {
                let left = d.saturating_sub(t0.elapsed());
                if left.is_zero() {
                    timed_out = true;
                    break;
                }
                seq = c.cv.wait_timeout(seq, left).unwrap().0;
            }
            None => seq = c.cv.wait(seq).unwrap(),
        }
    }
    drop(seq);
    mutex_lock(rt, mutex, me, true);
    lock_of(rt, mutex).state.lock().unwrap().1 = depth.max(1);
    if timed_out { ETIMEDOUT as u64 } else { 0 }
}

fn sem_wait(rt: &Runtime, sem: u64, block: bool) -> u64 {
    let mut g = rt.futex.0.lock().unwrap();
    loop {
        let v = rt.mem.read_u32(sem);
        if v > 0 {
            rt.mem.write_u32(sem, v - 1);
            return 0;
        }
        if !block {
            return u64::MAX;
        }
        g = rt.futex.1.wait_timeout(g, Duration::from_millis(20)).unwrap().0;
    }
}

/// Payload of the unwind that `pthread_exit` starts; the thread entry catches it.
pub struct ThreadExit(pub u64);

pub fn lookup(name: &str) -> Option<HostFn> {
    let f: HostFn = match name {
        "pthread_mutex_init" => |rt, r| {
            let kind = if r.arg(1) != 0 { rt.mem.read_u32(r.arg(1)) } else { 0 };
            rt.locks.lock().unwrap().remove(&r.arg(0));
            rt.mem.write(r.arg(0), &[0u8; 40]);
            rt.mem.write_u32(r.arg(0) + 16, kind);
            r.set_ret(0)
        },
        "pthread_mutex_destroy" => |rt, r| {
            rt.locks.lock().unwrap().remove(&r.arg(0));
            r.set_ret(0)
        },
        "pthread_mutex_lock" => |rt, r| {
            let v = mutex_lock(rt, r.arg(0), r.fs_base, true);
            r.set_ret(v)
        },
        "pthread_mutex_trylock" => |rt, r| {
            let v = mutex_lock(rt, r.arg(0), r.fs_base, false);
            r.set_ret(v)
        },
        "pthread_mutex_unlock" => |rt, r| {
            let v = mutex_unlock(rt, r.arg(0), r.fs_base);
            r.set_ret(v)
        },
        "pthread_mutexattr_init" | "pthread_mutexattr_destroy" => |rt, r| {
            rt.mem.write_u32(r.arg(0), 0);
            r.set_ret(0)
        },
        "pthread_mutexattr_settype" => |rt, r| {
            rt.mem.write_u32(r.arg(0), r.arg(1) as u32);
            r.set_ret(0)
        },
        "pthread_cond_init" => |rt, r| {
            rt.conds.lock().unwrap().remove(&r.arg(0));
            r.set_ret(0)
        },
        "pthread_cond_destroy" => |rt, r| {
            rt.conds.lock().unwrap().remove(&r.arg(0));
            r.set_ret(0)
        },
        "pthread_cond_wait" => |rt, r| {
            let v = cond_wait(rt, r.arg(0), r.arg(1), 0, r.fs_base);
            r.set_ret(v)
        },
        "pthread_cond_timedwait" => |rt, r| {
            let v = cond_wait(rt, r.arg(0), r.arg(1), r.arg(2), r.fs_base);
            r.set_ret(v)
        },
        "pthread_cond_signal" | "pthread_cond_broadcast" => |rt, r| {
            let c = cond_of(rt, r.arg(0));
            *c.seq.lock().unwrap() += 1;
            c.cv.notify_all();
            r.set_ret(0)
        },
        "pthread_condattr_init" | "pthread_condattr_destroy" | "pthread_condattr_setclock"
        | "pthread_attr_init" | "pthread_attr_destroy" | "pthread_attr_setstacksize"
        | "pthread_attr_setdetachstate" | "pthread_setname_np" | "pthread_detach"
        | "pthread_setcancelstate" | "pthread_attr_setschedpolicy" | "pthread_setschedparam" => {
            |_, r| r.set_ret(0)
        }
        "pthread_self" => |_, r| r.set_ret(r.fs_base),
        "pthread_equal" => |_, r| r.set_ret((r.arg(0) == r.arg(1)) as u64),
        "pthread_once" => |rt, r| {
            if rt.mem.read_u32(r.arg(0)) == 0 {
                rt.mem.write_u32(r.arg(0), 1);
                let f = r.arg(1);
                let mut c = r.clone();
                rt.call(&mut c, f);
            }
            r.set_ret(0)
        },
        "pthread_create" => |rt, r| {
            let (out, start, arg) = (r.arg(0), r.arg(2), r.arg(3));
            let Some(mut t) = rt.new_thread_regs(rt.thread_stack) else { return r.set_ret(11) };
            let tp = t.fs_base;
            t.gpr[RDI] = arg;
            let rt2 = rt.clone();
            let h = std::thread::spawn(move || {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rt2.call(&mut t, start))) {
                    Ok(v) => v,
                    Err(p) => match p.downcast::<ThreadExit>() {
                        Ok(e) => e.0,
                        Err(p) => std::panic::resume_unwind(p),
                    },
                }
            });
            rt.threads.lock().unwrap().insert(tp, h);
            rt.mem.write_u64(out, tp);
            r.set_ret(0)
        },
        "pthread_join" => |rt, r| {
            let h = rt.threads.lock().unwrap().remove(&r.arg(0));
            match h {
                Some(h) => {
                    let v = h.join().unwrap_or(0);
                    if r.arg(1) != 0 {
                        rt.mem.write_u64(r.arg(1), v);
                    }
                    r.set_ret(0)
                }
                None => r.set_ret(3), // ESRCH
            }
        },
        "pthread_key_create" => |rt, r| {
            let mut k = rt.keys.lock().unwrap();
            let id = k.0;
            k.0 += 1;
            rt.mem.write_u32(r.arg(0), id);
            r.set_ret(0)
        },
        "pthread_key_delete" => |_, r| r.set_ret(0),
        "pthread_getspecific" => |rt, r| {
            let v = rt.keys.lock().unwrap().1.get(&(r.fs_base, r.arg(0) as u32)).copied().unwrap_or(0);
            r.set_ret(v)
        },
        "pthread_setspecific" => |rt, r| {
            rt.keys.lock().unwrap().1.insert((r.fs_base, r.arg(0) as u32), r.arg(1));
            r.set_ret(0)
        },
        "sem_init" => |rt, r| {
            rt.mem.write_u32(r.arg(0), r.arg(2) as u32);
            r.set_ret(0)
        },
        "sem_destroy" => |_, r| r.set_ret(0),
        "sem_wait" => |rt, r| {
            let v = sem_wait(rt, r.arg(0), true);
            r.set_ret(v)
        },
        "sem_trywait" => |rt, r| {
            let v = sem_wait(rt, r.arg(0), false);
            r.set_ret(v)
        },
        "sem_post" => |rt, r| {
            let g = rt.futex.0.lock().unwrap();
            rt.mem.write_u32(r.arg(0), rt.mem.read_u32(r.arg(0)) + 1);
            drop(g);
            rt.futex.1.notify_all();
            r.set_ret(0)
        },
        _ => return None,
    };
    Some(f)
}
