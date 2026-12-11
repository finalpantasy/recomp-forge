//! Files and processes through the PathMap (fcntl, directories, stat, rename...), rwlocks,
//! scheduler and resource-limit queries, munmap/brk, and the error stubs (sockets, fork...).

use crate::libc::{ret_sys, set_errno};
use crate::mem::{align_up, PAGE};
use crate::regs::*;
use crate::runtime::{HostFn, Runtime};
use crate::state::{Dir, RwState};
use crate::syscall as sc;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const EBUSY: i64 = 16;
pub const ENOTDIR: i64 = 20;
pub const ERANGE: i64 = 34;
pub const ESPIPE: i64 = 29;
pub const EAFNOSUPPORT: i64 = 97;

fn io_errno(e: &std::io::Error) -> i64 {
    match e.raw_os_error() {
        Some(3) | Some(2) => sc::ENOENT,
        Some(5) => sc::EACCES,
        Some(80) | Some(183) => sc::EEXIST,
        Some(145) => 39, // ENOTEMPTY
        _ => match e.kind() {
            std::io::ErrorKind::NotFound => sc::ENOENT,
            std::io::ErrorKind::PermissionDenied => sc::EACCES,
            std::io::ErrorKind::AlreadyExists => sc::EEXIST,
            _ => 5,
        },
    }
}

/// Guest path string at `addr` mapped to a host path, or an errno.
pub fn host_path(rt: &Runtime, addr: u64) -> Result<PathBuf, i64> {
    let b = rt.mem.cstr(addr).ok_or(sc::EFAULT)?;
    let g = String::from_utf8_lossy(&b).into_owned();
    match rt.path_map.map(&g) {
        Some(p) => Ok(p),
        None => {
            rt.log(format!("path {g:?}: no path mapping"));
            Err(sc::ENOENT)
        }
    }
}

// ---- stat ----------------------------------------------------------------------------------

fn put_time(rt: &Runtime, at: u64, t: Option<SystemTime>) {
    let d = t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).unwrap_or_default();
    rt.mem.write_u64(at, d.as_secs());
    rt.mem.write_u64(at + 8, d.subsec_nanos() as u64);
}

/// struct stat (x86-64, 144 bytes): st_dev 0, st_ino 8, st_nlink 16, st_mode 24, st_uid 28,
/// st_gid 32, st_rdev 40, st_size 48, st_blksize 56, st_blocks 64, atim 72, mtim 88, ctim 104.
pub fn fill_stat(rt: &Runtime, out: u64, m: &std::fs::Metadata) -> i64 {
    if !rt.mem.write(out, &[0u8; 144]) {
        return -sc::EFAULT;
    }
    let mode: u32 = if m.is_dir() {
        0o040755
    } else if m.permissions().readonly() {
        0o100444
    } else {
        0o100644
    };
    rt.mem.write_u64(out, 1);
    rt.mem.write_u64(out + 8, m.len() ^ 0x9e37_79b9);
    rt.mem.write_u64(out + 16, 1);
    rt.mem.write_u32(out + 24, mode);
    rt.mem.write_u32(out + 28, 1000);
    rt.mem.write_u32(out + 32, 1000);
    rt.mem.write_u64(out + 48, if m.is_dir() { 4096 } else { m.len() });
    rt.mem.write_u64(out + 56, 4096);
    rt.mem.write_u64(out + 64, (m.len() + 511) / 512);
    put_time(rt, out + 72, m.accessed().ok());
    put_time(rt, out + 88, m.modified().ok());
    put_time(rt, out + 104, m.modified().ok());
    0
}

pub fn sys_stat(rt: &Runtime, path: u64, out: u64) -> i64 {
    let p = match host_path(rt, path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    match std::fs::metadata(&p) {
        Ok(m) => fill_stat(rt, out, &m),
        Err(e) => -io_errno(&e),
    }
}

// ---- directories ---------------------------------------------------------------------------

fn opendir(rt: &Arc<Runtime>, r: &mut Regs) {
    let p = match host_path(rt, r.arg(0)) {
        Ok(p) => p,
        Err(e) => {
            set_errno(rt, r, e);
            return r.set_ret(0);
        }
    };
    let rd = match std::fs::read_dir(&p) {
        Ok(rd) => rd,
        Err(e) => {
            let n = if p.is_file() { ENOTDIR } else { io_errno(&e) };
            set_errno(rt, r, n);
            return r.set_ret(0);
        }
    };
    let mut entries = vec![(".".to_string(), true), ("..".to_string(), true)];
    let mut rest: Vec<(String, bool)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.file_type().map_or(false, |t| t.is_dir())))
        .collect();
    rest.sort();
    entries.extend(rest);
    let h = rt.heap_alloc(16, 16);
    let de = rt.heap_alloc(280, 16);
    if h == 0 || de == 0 {
        set_errno(rt, r, sc::ENOMEM);
        return r.set_ret(0);
    }
    rt.x.dirs.lock().unwrap().insert(h, Dir { entries, pos: 0, dirent: de });
    r.set_ret(h)
}

/// struct dirent (x86-64): d_ino 0, d_off 8, d_reclen 16 (u16), d_type 18, d_name 19.
fn readdir(rt: &Arc<Runtime>, r: &mut Regs) {
    let mut d = rt.x.dirs.lock().unwrap();
    let Some(dir) = d.get_mut(&r.arg(0)) else {
        drop(d);
        set_errno(rt, r, sc::EBADF);
        return r.set_ret(0);
    };
    let Some((name, is_dir)) = dir.entries.get(dir.pos).cloned() else { return r.set_ret(0) };
    dir.pos += 1;
    let (de, pos) = (dir.dirent, dir.pos as u64);
    let nb = name.as_bytes();
    let nb = &nb[..nb.len().min(255)];
    let mut buf = vec![0u8; 280];
    buf[..8].copy_from_slice(&pos.to_le_bytes());
    buf[8..16].copy_from_slice(&pos.to_le_bytes());
    buf[16..18].copy_from_slice(&280u16.to_le_bytes());
    buf[18] = if is_dir { 4 } else { 8 };
    buf[19..19 + nb.len()].copy_from_slice(nb);
    rt.mem.write(de, &buf);
    r.set_ret(de)
}

fn closedir(rt: &Arc<Runtime>, r: &mut Regs) {
    match rt.x.dirs.lock().unwrap().remove(&r.arg(0)) {
        Some(d) => {
            rt.heap_free(d.dirent);
            rt.heap_free(r.arg(0));
            r.set_ret(0)
        }
        None => {
            set_errno(rt, r, sc::EBADF);
            r.set_ret(u64::MAX)
        }
    }
}

// ---- fcntl, ioctl, dup ---------------------------------------------------------------------

fn fcntl(rt: &Arc<Runtime>, r: &mut Regs) {
    let (fd, cmd, arg) = (r.arg(0) as i32, r.arg(1) as i32, r.arg(2));
    let known = (0..3).contains(&fd) || rt.files.lock().unwrap().open.contains_key(&fd);
    if !known {
        set_errno(rt, r, sc::EBADF);
        return r.set_ret(u64::MAX);
    }
    match cmd {
        0 | 1030 => {
            // F_DUPFD, F_DUPFD_CLOEXEC
            let mut t = rt.files.lock().unwrap();
            let Some(f) = t.open.get(&fd).and_then(|f| f.try_clone().ok()) else {
                drop(t);
                set_errno(rt, r, sc::EBADF);
                return r.set_ret(u64::MAX);
            };
            let n = t.next_fd.max(arg as i32);
            t.next_fd = n + 1;
            t.open.insert(n, f);
            r.set_ret(n as u64)
        }
        1 | 2 | 4 | 8 | 9 | 13 | 14 | 1024..=1029 => r.set_ret(0), // FD flags, O_NONBLOCK etc. recorded nowhere
        3 => r.set_ret(2),                                          // F_GETFL: O_RDWR
        5 | 6 | 7 => r.set_ret(0),                                  // locks: always granted
        _ => {
            set_errno(rt, r, sc::EINVAL);
            r.set_ret(u64::MAX)
        }
    }
}

fn dup2(rt: &Arc<Runtime>, r: &mut Regs) {
    let (old, new) = (r.arg(0) as i32, r.arg(1) as i32);
    if old == new {
        return r.set_ret(new as u64);
    }
    let mut t = rt.files.lock().unwrap();
    let Some(f) = t.open.get(&old).and_then(|f| f.try_clone().ok()) else {
        drop(t);
        set_errno(rt, r, sc::EBADF);
        return r.set_ret(u64::MAX);
    };
    t.open.insert(new, f);
    t.next_fd = t.next_fd.max(new + 1);
    r.set_ret(new as u64)
}

fn pread(rt: &Arc<Runtime>, r: &mut Regs, write: bool) {
    use std::io::{Read, Seek, SeekFrom, Write};
    let (fd, buf, n, off) = (r.arg(0) as i32, r.arg(1), r.arg(2), r.arg(3));
    let Some(p) = rt.mem.ptr(buf, n) else { return ret_sys(rt, r, -sc::EFAULT) };
    let v = {
        let mut t = rt.files.lock().unwrap();
        match t.open.get_mut(&fd) {
            None => -sc::EBADF,
            Some(f) => {
                let s = unsafe { std::slice::from_raw_parts_mut(p, n as usize) };
                let keep = f.stream_position().unwrap_or(0);
                let res = f.seek(SeekFrom::Start(off)).and_then(|_| if write { f.write(s) } else { f.read(s) });
                let _ = f.seek(SeekFrom::Start(keep));
                match res {
                    Ok(k) => k as i64,
                    Err(_) => -5,
                }
            }
        }
    };
    ret_sys(rt, r, v)
}

fn sem_timedwait(rt: &Arc<Runtime>, r: &mut Regs) {
    let (sem, ts) = (r.arg(0), r.arg(1));
    let deadline = rt.mem.read_u64(ts) as u128 * 1_000_000_000 + rt.mem.read_u64(ts + 8) as u128;
    let mut g = rt.futex.0.lock().unwrap();
    loop {
        let v = rt.mem.read_u32(sem);
        if v > 0 {
            rt.mem.write_u32(sem, v - 1);
            return r.set_ret(0);
        }
        if sc::now_ns(rt, 0) >= deadline {
            drop(g);
            set_errno(rt, r, sc::ETIMEDOUT);
            return r.set_ret(u64::MAX);
        }
        g = rt.futex.1.wait_timeout(g, Duration::from_millis(5)).unwrap().0;
    }
}

// ---- rwlock --------------------------------------------------------------------------------

fn rw_of(rt: &Runtime, a: u64) -> Arc<RwState> {
    rt.x.rwlocks
        .lock()
        .unwrap()
        .entry(a)
        .or_insert_with(|| Arc::new(RwState { st: Mutex::new((0, false)), cv: Condvar::new() }))
        .clone()
}

fn rw_acquire(rt: &Runtime, a: u64, write: bool, block: bool) -> u64 {
    let rw = rw_of(rt, a);
    let mut g = rw.st.lock().unwrap();
    loop {
        let free = if write { g.0 == 0 && !g.1 } else { !g.1 };
        if free {
            if write {
                g.1 = true;
            } else {
                g.0 += 1;
            }
            return 0;
        }
        if !block {
            return EBUSY as u64;
        }
        g = rw.cv.wait_timeout(g, Duration::from_millis(20)).unwrap().0;
    }
}

fn rw_unlock(rt: &Runtime, a: u64) -> u64 {
    let rw = rw_of(rt, a);
    let mut g = rw.st.lock().unwrap();
    if g.1 {
        g.1 = false;
    } else if g.0 > 0 {
        g.0 -= 1;
    } else {
        return sc::EPERM as u64;
    }
    rw.cv.notify_all();
    0
}

// ---- munmap, brk ---------------------------------------------------------------------------

/// Take `len` page-aligned bytes for an mmap: first fit from the free list, else the arena.
pub fn map_alloc(rt: &Runtime, len: u64) -> Option<u64> {
    {
        let mut f = rt.x.mmap_free.lock().unwrap();
        let hit = f.iter().find(|(_, &l)| l >= len).map(|(&s, &l)| (s, l));
        if let Some((s, l)) = hit {
            f.remove(&s);
            if l > len {
                f.insert(s + len, l - len);
            }
            return Some(s);
        }
    }
    if len >= crate::mem::GuestMem::LAZY_MIN {
        rt.mem.arena_reserve(len, 1 << 16)
    } else {
        rt.mem.arena_alloc(len, PAGE)
    }
}

/// munmap(2): the range is zeroed and goes back to the mmap free list (coalesced).
pub fn sys_munmap(rt: &Runtime, addr: u64, len: u64) -> i64 {
    if addr % PAGE != 0 || len == 0 {
        return -sc::EINVAL;
    }
    let len = align_up(len, PAGE);
    if addr < rt.mem.arena_start || !rt.mem.contains(addr, len) {
        return -sc::EINVAL;
    }
    // big ranges are decommitted (zero on next touch, no commit charge); small ones zeroed in place
    if !(len >= crate::mem::GuestMem::LAZY_MIN && rt.mem.decommit(addr, len)) {
        if let Some(p) = rt.mem.ptr(addr, len) {
            unsafe { std::ptr::write_bytes(p, 0, len as usize) };
        }
    }
    let (mut s, mut e) = (addr, addr + len);
    let mut f = rt.x.mmap_free.lock().unwrap();
    let overl: Vec<(u64, u64)> = f.iter().filter(|(&a, &l)| a <= e && a + l >= s).map(|(&a, &l)| (a, l)).collect();
    for (a, l) in overl {
        f.remove(&a);
        s = s.min(a);
        e = e.max(a + l);
    }
    f.insert(s, e - s);
    0
}

const BRK_CAP: u64 = 64 << 20;

/// brk(2) as the raw syscall: returns the (new) program break; on failure the old one.
pub fn sys_brk(rt: &Runtime, addr: u64) -> i64 {
    let mut b = rt.x.brk.lock().unwrap();
    if b.0 == 0 {
        let Some(s) = rt.mem.arena_alloc(BRK_CAP, PAGE) else { return 0 };
        *b = (s, BRK_CAP, s);
    }
    let (start, cap, cur) = *b;
    if addr == 0 || addr < start || addr > start + cap {
        return cur as i64;
    }
    if addr < cur {
        if let Some(p) = rt.mem.ptr(addr, cur - addr) {
            unsafe { std::ptr::write_bytes(p, 0, (cur - addr) as usize) };
        }
    }
    b.2 = addr;
    addr as i64
}

// ---- error stubs ---------------------------------------------------------------------------

fn fail_afnosupport(rt: &Arc<Runtime>, r: &mut Regs) {
    set_errno(rt, r, EAFNOSUPPORT);
    r.set_ret(u64::MAX)
}
fn fail_nosys(rt: &Arc<Runtime>, r: &mut Regs) {
    set_errno(rt, r, sc::ENOSYS);
    r.set_ret(u64::MAX)
}
fn fail_echild(rt: &Arc<Runtime>, r: &mut Regs) {
    set_errno(rt, r, sc::ECHILD);
    r.set_ret(u64::MAX)
}
fn gai_fail(_rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(-4i64 as u64) // EAI_FAIL
}
fn aio_error(_rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(sc::ENOSYS as u64)
}

/// Imports that log and return an error: sockets, name lookup, fork/exec, pipes, aio, iconv.
pub fn error_stub(name: &str) -> Option<HostFn> {
    Some(match name {
        "socket" | "accept" | "bind" | "connect" | "listen" | "getsockname" | "getsockopt" | "setsockopt"
        | "recv" | "send" | "shutdown" | "recvfrom" | "sendto" | "recvmsg" | "sendmsg" | "getpeername"
        | "socketpair" => fail_afnosupport,
        "getaddrinfo" => gai_fail,
        "freeaddrinfo" => |_, r| r.set_ret(0),
        "fork" | "vfork" | "execvp" | "execv" | "execve" | "system" | "pipe" | "pipe2" | "sendfile"
        | "aio_read" | "aio_write" | "aio_suspend" | "aio_return" | "aio_cancel" | "iconv_open" | "iconv" => {
            fail_nosys
        }
        "waitpid" | "wait" | "wait4" => fail_echild,
        "aio_error" => aio_error,
        "iconv_close" => |_, r| r.set_ret(0),
        _ => return None,
    })
}

// ---- lookup --------------------------------------------------------------------------------

pub fn lookup(name: &str) -> Option<HostFn> {
    let f: HostFn = match name {
        "munmap" => |rt, r| {
            let v = sys_munmap(rt, r.arg(0), r.arg(1));
            ret_sys(rt, r, v)
        },
        "brk" => |rt, r| {
            let want = r.arg(0);
            let got = sys_brk(rt, want);
            if got as u64 == want { r.set_ret(0) } else { ret_sys(rt, r, -sc::ENOMEM) }
        },
        "sbrk" => |rt, r| {
            let old = sys_brk(rt, 0);
            if old == 0 {
                return ret_sys(rt, r, -sc::ENOMEM);
            }
            let inc = r.arg(0) as i64;
            if inc == 0 {
                return r.set_ret(old as u64);
            }
            let want = (old as i64 + inc) as u64;
            if sys_brk(rt, want) as u64 == want { r.set_ret(old as u64) } else { ret_sys(rt, r, -sc::ENOMEM) }
        },
        "fcntl" | "fcntl64" => fcntl,
        "ioctl" => |rt, r| ret_sys(rt, r, -sc::ENOTTY),
        "dup2" | "dup3" => dup2,
        "dup" => |rt, r| {
            let mut c = r.clone();
            c.gpr[RSI] = rt.files.lock().unwrap().next_fd as u64;
            c.gpr[RDI] = r.arg(0);
            dup2(rt, &mut c);
            r.set_ret(c.gpr[RAX])
        },
        "opendir" => opendir,
        "readdir" | "readdir64" => readdir,
        "closedir" => closedir,
        "stat" | "lstat" | "stat64" | "lstat64" => |rt, r| {
            let v = sys_stat(rt, r.arg(0), r.arg(1));
            ret_sys(rt, r, v)
        },
        "__xstat" | "__lxstat" | "__xstat64" | "__lxstat64" => |rt, r| {
            let v = sys_stat(rt, r.arg(1), r.arg(2));
            ret_sys(rt, r, v)
        },
        "access" | "faccessat" => |rt, r| {
            let v = match host_path(rt, r.arg(0)) {
                Ok(p) if p.exists() => 0,
                Ok(_) => -sc::ENOENT,
                Err(e) => -e,
            };
            ret_sys(rt, r, v)
        },
        "mkdir" => |rt, r| {
            if let Some(b) = rt.mem.cstr(r.arg(0)) {
                if rt.path_map.is_virtual_dir(&String::from_utf8_lossy(&b)) {
                    return ret_sys(rt, r, -17);
                }
            }
            let v = match host_path(rt, r.arg(0)) {
                Ok(p) => std::fs::create_dir(p).map_or_else(|e| -io_errno(&e), |_| 0),
                Err(e) => -e,
            };
            ret_sys(rt, r, v)
        },
        "rmdir" => |rt, r| {
            let v = match host_path(rt, r.arg(0)) {
                Ok(p) => std::fs::remove_dir(p).map_or_else(|e| -io_errno(&e), |_| 0),
                Err(e) => -e,
            };
            ret_sys(rt, r, v)
        },
        "remove" | "unlink" => |rt, r| {
            let v = match host_path(rt, r.arg(0)) {
                Ok(p) => {
                    let res = if p.is_dir() { std::fs::remove_dir(&p) } else { std::fs::remove_file(&p) };
                    res.map_or_else(|e| -io_errno(&e), |_| 0)
                }
                Err(e) => -e,
            };
            ret_sys(rt, r, v)
        },
        "rename" => |rt, r| {
            let v = match (host_path(rt, r.arg(0)), host_path(rt, r.arg(1))) {
                (Ok(a), Ok(b)) => std::fs::rename(a, b).map_or_else(|e| -io_errno(&e), |_| 0),
                (Err(e), _) | (_, Err(e)) => -e,
            };
            ret_sys(rt, r, v)
        },
        "readlink" => |rt, r| {
            let v = sc::readlink_impl(rt, r.arg(0), r.arg(1), r.arg(2));
            ret_sys(rt, r, v)
        },
        "chdir" => |rt, r| {
            let v = match host_path(rt, r.arg(0)) {
                Ok(p) if p.is_dir() => {
                    let g = String::from_utf8_lossy(&rt.mem.cstr(r.arg(0)).unwrap_or_default()).into_owned();
                    *rt.x.cwd.lock().unwrap() = g;
                    0
                }
                Ok(_) => -ENOTDIR,
                Err(e) => -e,
            };
            ret_sys(rt, r, v)
        },
        "getcwd" => |rt, r| {
            let mut c = rt.x.cwd.lock().unwrap().clone();
            if c.is_empty() {
                c = "/".into();
            }
            let (buf, n) = (r.arg(0), r.arg(1));
            if buf == 0 {
                return r.set_ret(rt.guest_str(&c));
            }
            if n < c.len() as u64 + 1 {
                set_errno(rt, r, ERANGE);
                return r.set_ret(0);
            }
            let mut b = c.into_bytes();
            b.push(0);
            rt.mem.write(buf, &b);
            r.set_ret(buf)
        },
        "ftruncate" | "ftruncate64" => |rt, r| {
            let v = {
                let t = rt.files.lock().unwrap();
                match t.open.get(&(r.arg(0) as i32)) {
                    Some(f) => f.set_len(r.arg(1)).map_or(-5, |_| 0),
                    None => -sc::EBADF,
                }
            };
            ret_sys(rt, r, v)
        },
        "pread" | "pread64" => |rt, r| pread(rt, r, false),
        "pwrite" | "pwrite64" => |rt, r| pread(rt, r, true),
        "writev" => |rt, r| {
            let mut regs = r.clone();
            let v = sc::sys(rt, &mut regs, 20, [r.arg(0), r.arg(1), r.arg(2), 0, 0, 0]);
            ret_sys(rt, r, v)
        },
        // nothing is ever ready: each sleeps for its timeout (capped at 50 ms) and reports 0 ready
        "poll" => |_, r| idle_wait(r, r.arg(2) as i32 as i64),
        // ppoll(fds, n, const struct timespec *tmo, sigmask): null waits forever
        "ppoll" => |rt, r| {
            let t = r.arg(2);
            let ms = if t == 0 { -1 } else { (rt.mem.read_u64(t) as i64) * 1000 + (rt.mem.read_u64(t + 8) as i64) / 1_000_000 };
            idle_wait(r, ms)
        },
        // select(n, readfds, writefds, exceptfds, struct timeval *tmo): the timeout is arg 4
        "select" => |rt, r| {
            let t = r.arg(4);
            let ms = if t == 0 { -1 } else { (rt.mem.read_u64(t) as i64) * 1000 + (rt.mem.read_u64(t + 8) as i64) / 1000 };
            idle_wait(r, ms)
        },
        "uname" => |rt, r| {
            let mut regs = r.clone();
            let v = sc::sys(rt, &mut regs, 63, [r.arg(0), 0, 0, 0, 0, 0]);
            ret_sys(rt, r, v)
        },
        "gethostname" => |rt, r| {
            let n = r.arg(1);
            if n < 4 {
                set_errno(rt, r, ERANGE);
                return r.set_ret(u64::MAX);
            }
            rt.mem.write(r.arg(0), b"ots\0");
            r.set_ret(0)
        },
        "getdomainname" => |rt, r| {
            if r.arg(1) < 7 {
                set_errno(rt, r, ERANGE);
                return r.set_ret(u64::MAX);
            }
            rt.mem.write(r.arg(0), b"(none)\0");
            r.set_ret(0)
        },
        "getrlimit" | "getrlimit64" => |rt, r| {
            // RLIMIT_STACK 3, RLIMIT_NOFILE 7; everything else unlimited
            let (cur, max) = match r.arg(0) {
                3 => (rt.main_stack, u64::MAX),
                7 => (1024, 4096),
                _ => (u64::MAX, u64::MAX),
            };
            rt.mem.write_u64(r.arg(1), cur);
            rt.mem.write_u64(r.arg(1) + 8, max);
            r.set_ret(0)
        },
        "setrlimit" | "setrlimit64" | "setpriority" => |_, r| r.set_ret(0),
        "sched_setaffinity" | "pthread_setaffinity_np" => |rt, r| {
            // pthread_setaffinity_np(thread, size, mask) / sched_setaffinity(pid, size, mask): pin the calling
            // host thread so CPUID (and the OS scheduler) see the chosen logical CPU, as on Linux.
            let self_call = r.arg(0) == r.fs_base || r.arg(0) == 0;
            if self_call {
                let m = rt.mem.read_u64(r.arg(2));
                if m != 0 {
                    crate::stubs::pin_current_thread(m);
                }
            }
            r.set_ret(0)
        },
        "getpriority" => |_, r| r.set_ret(0),
        "sched_getaffinity" => |rt, r| {
            let n = r.arg(1).min(128);
            let aff = crate::stubs::process_affinity();
            let mut m = vec![0u8; n as usize];
            for c in 0..64u64.min(n * 8) {
                if aff >> c & 1 == 1 {
                    m[(c / 8) as usize] |= 1 << (c % 8);
                }
            }
            rt.mem.write(r.arg(2), &m);
            r.set_ret(0)
        },
        "__sched_cpucount" => |rt, r| {
            let b = rt.mem.read_vec(r.arg(1), r.arg(0) as usize).unwrap_or_default();
            r.set_ret(b.iter().map(|x| x.count_ones() as u64).sum())
        },
        "sched_get_priority_max" => |_, r| r.set_ret(if matches!(r.arg(0), 1 | 2) { 99 } else { 0 }),
        "sched_get_priority_min" => |_, r| r.set_ret(if matches!(r.arg(0), 1 | 2) { 1 } else { 0 }),
        "pthread_getschedparam" => |rt, r| {
            rt.mem.write_u32(r.arg(1), 0);
            rt.mem.write_u32(r.arg(2), 0);
            r.set_ret(0)
        },
        "pthread_mutexattr_setprotocol" | "pthread_rwlockattr_init" | "pthread_rwlockattr_destroy"
        | "pthread_rwlockattr_setkind_np" => |_, r| r.set_ret(0),
        "pthread_cancel" => |rt, r| {
            rt.log("pthread_cancel: not delivered");
            r.set_ret(0)
        },
        "pthread_exit" => |_, r| {
            // unwinds the host stack up to the thread start, which catches it
            std::panic::resume_unwind(Box::new(crate::pthread::ThreadExit(r.arg(0))))
        },
        "sem_timedwait" => sem_timedwait,
        "pthread_rwlock_init" => |rt, r| {
            let rw = rw_of(rt, r.arg(0));
            *rw.st.lock().unwrap() = (0, false);
            r.set_ret(0)
        },
        "pthread_rwlock_destroy" => |rt, r| {
            rt.x.rwlocks.lock().unwrap().remove(&r.arg(0));
            r.set_ret(0)
        },
        "pthread_rwlock_rdlock" => |rt, r| r.set_ret(rw_acquire(rt, r.arg(0), false, true)),
        "pthread_rwlock_wrlock" => |rt, r| r.set_ret(rw_acquire(rt, r.arg(0), true, true)),
        "pthread_rwlock_tryrdlock" => |rt, r| r.set_ret(rw_acquire(rt, r.arg(0), false, false)),
        "pthread_rwlock_trywrlock" => |rt, r| r.set_ret(rw_acquire(rt, r.arg(0), true, false)),
        "pthread_rwlock_unlock" => |rt, r| r.set_ret(rw_unlock(rt, r.arg(0))),
        "clock_getres" => |rt, r| {
            if r.arg(1) != 0 {
                rt.mem.write_u64(r.arg(1), 0);
                rt.mem.write_u64(r.arg(1) + 8, 1);
            }
            r.set_ret(0)
        },
        "dl_iterate_phdr" => |_, r| r.set_ret(0),
        _ => return None,
    };
    Some(f)
}

/// poll/ppoll/select with nothing ever ready: sleep for the timeout (negative = forever), capped at
/// 50 ms so callers that loop keep running, then report 0 ready descriptors.
fn idle_wait(r: &mut Regs, ms: i64) {
    let ms = if ms < 0 { 50 } else { ms.min(50) };
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms as u64));
    }
    r.set_ret(0)
}
