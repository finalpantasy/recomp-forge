//! Raw Linux x86-64 `syscall` handler and the host-file layer under open/read/write.
//!
//! Numbers come from the Linux x86-64 syscall table (man 2 syscalls). The ATS binary's 179 sites
//! use 0 read, 1 write, 2 open, 3 close, 5 fstat, 8 lseek, 9 mmap, 11 munmap, 22 pipe, 39 getpid,
//! 61 wait4, 78 getdents, 89 readlink, 186 gettid, 234 tgkill (immediate `mov eax, n` before
//! the instruction); about 100 more sites load the number at run time (the libc `syscall()`
//! wrapper), so the handler also covers futex, clock_gettime, exit_group and the usual startup set.

use crate::mem::{align_up, PAGE};
use crate::regs::*;
use crate::runtime::Runtime;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EACCES: i64 = 13;
pub const EFAULT: i64 = 14;
pub const EEXIST: i64 = 17;
pub const EINVAL: i64 = 22;
pub const ENOTTY: i64 = 25;
pub const ENOSYS: i64 = 38;
pub const ETIMEDOUT: i64 = 110;

fn io_err(e: &std::io::Error) -> i64 {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound => ENOENT,
        PermissionDenied => EACCES,
        AlreadyExists => EEXIST,
        InvalidInput => EINVAL,
        _ => 5, // EIO
    }
}

pub fn sys_open(rt: &Runtime, path_addr: u64, flags: u64, _mode: u64) -> i64 {
    let Some(p) = rt.mem.cstr(path_addr) else { return -EFAULT };
    let guest = String::from_utf8_lossy(&p).into_owned();
    let Some(host) = rt.path_map.map(&guest) else {
        rt.log(format!("open({guest:?}): no path mapping"));
        return -ENOENT;
    };
    if (flags & 3 != 0 || flags & 0o1100 != 0) && rt.path_map.is_readonly(&guest) {
        return -13;
    }
    let acc = flags & 3;
    let mut o = std::fs::OpenOptions::new();
    o.read(acc == 0 || acc == 2);
    if flags & 0o2000 != 0 {
        o.append(true);
    } else {
        o.write(acc == 1 || acc == 2);
    }
    if flags & 0o100 != 0 {
        if flags & 0o200 != 0 {
            o.create_new(true);
        } else {
            o.create(true);
        }
    }
    if flags & 0o1000 != 0 {
        o.truncate(true);
    }
    match o.open(&host) {
        Ok(f) => {
            let mut t = rt.files.lock().unwrap();
            let fd = t.next_fd;
            t.next_fd += 1;
            t.open.insert(fd, f);
            fd as i64
        }
        Err(e) => -io_err(&e),
    }
}

pub fn sys_close(rt: &Runtime, fd: i32) -> i64 {
    if (0..3).contains(&fd) {
        return 0;
    }
    if rt.files.lock().unwrap().open.remove(&fd).is_some() { 0 } else { -EBADF }
}

pub fn sys_read(rt: &Runtime, fd: i32, buf: u64, n: u64) -> i64 {
    let Some(p) = rt.mem.ptr(buf, n) else { return -EFAULT };
    if fd == 0 {
        return 0;
    }
    let mut t = rt.files.lock().unwrap();
    let Some(f) = t.open.get_mut(&fd) else { return -EBADF };
    let s = unsafe { std::slice::from_raw_parts_mut(p, n as usize) };
    match f.read(s) {
        Ok(k) => k as i64,
        Err(e) => -io_err(&e),
    }
}

pub fn sys_write(rt: &Runtime, fd: i32, buf: u64, n: u64) -> i64 {
    let Some(p) = rt.mem.ptr(buf, n) else { return -EFAULT };
    let s = unsafe { std::slice::from_raw_parts(p, n as usize) };
    match fd {
        1 => {
            let _ = std::io::stdout().write_all(s);
            n as i64
        }
        2 => {
            let _ = std::io::stderr().write_all(s);
            n as i64
        }
        _ => {
            let mut t = rt.files.lock().unwrap();
            let Some(f) = t.open.get_mut(&fd) else { return -EBADF };
            match f.write(s) {
                Ok(k) => k as i64,
                Err(e) => -io_err(&e),
            }
        }
    }
}

pub fn sys_lseek(rt: &Runtime, fd: i32, off: i64, whence: u64) -> i64 {
    let mut t = rt.files.lock().unwrap();
    let Some(f) = t.open.get_mut(&fd) else { return -EBADF };
    let pos = match whence {
        0 => SeekFrom::Start(off as u64),
        1 => SeekFrom::Current(off),
        2 => SeekFrom::End(off),
        _ => return -EINVAL,
    };
    match f.seek(pos) {
        Ok(p) => p as i64,
        Err(e) => -io_err(&e),
    }
}

/// struct stat (x86-64): st_nlink @16, st_mode @24, st_size @48, st_blksize @56.
pub fn sys_fstat(rt: &Runtime, fd: i32, out: u64) -> i64 {
    if (0..3).contains(&fd) {
        if !rt.mem.write(out, &[0u8; 144]) {
            return -EFAULT;
        }
        rt.mem.write_u64(out + 16, 1);
        rt.mem.write_u32(out + 24, 0o020620);
        rt.mem.write_u64(out + 56, 4096);
        return 0;
    }
    let t = rt.files.lock().unwrap();
    let Some(f) = t.open.get(&fd) else { return -EBADF };
    match f.metadata() {
        Ok(m) => crate::sysx::fill_stat(rt, out, &m),
        Err(e) => -io_err(&e),
    }
}

pub fn sys_mmap(rt: &Runtime, len: u64, flags: u64, fd: i32, off: u64) -> i64 {
    if len == 0 {
        return -EINVAL;
    }
    let len = align_up(len, PAGE);
    let Some(a) = crate::sysx::map_alloc(rt, len) else { return -ENOMEM };
    if flags & 0x20 == 0 {
        // file-backed: copy the bytes in (private mapping semantics)
        let mut t = rt.files.lock().unwrap();
        let Some(f) = t.open.get_mut(&fd) else { return -EBADF };
        let Some(p) = rt.mem.ptr(a, len) else { return -EFAULT };
        let s = unsafe { std::slice::from_raw_parts_mut(p, len as usize) };
        if f.seek(SeekFrom::Start(off)).is_err() {
            return -EINVAL;
        }
        let mut got = 0;
        while got < s.len() {
            match f.read(&mut s[got..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => got += k,
            }
        }
    }
    a as i64
}

pub fn now_ns(rt: &Runtime, clock: u64) -> u128 {
    match clock {
        0 | 5 | 8 => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        _ => 1_000_000_000 + rt.start.elapsed().as_nanos(),
    }
}

pub fn sys_clock_gettime(rt: &Runtime, clock: u64, ts: u64) -> i64 {
    if clock > 11 {
        return -EINVAL;
    }
    let ns = now_ns(rt, clock);
    if rt.mem.write_u64(ts, (ns / 1_000_000_000) as u64) && rt.mem.write_u64(ts + 8, (ns % 1_000_000_000) as u64) {
        0
    } else {
        -EFAULT
    }
}

fn sleep_ts(rt: &Runtime, ts: u64) -> i64 {
    let s = rt.mem.read_u64(ts);
    let n = rt.mem.read_u64(ts + 8);
    std::thread::sleep(std::time::Duration::new(s, n.min(999_999_999) as u32));
    0
}

pub fn futex(rt: &Runtime, uaddr: u64, op: u64, val: u64, timeout: u64) -> i64 {
    match op & 0x7f {
        0 | 9 => {
            let mut g = rt.futex.0.lock().unwrap();
            if rt.mem.read_u32(uaddr) != val as u32 {
                return -EAGAIN;
            }
            let gen0 = *g.get(&uaddr).unwrap_or(&0);
            let limit = if timeout != 0 {
                Some(std::time::Duration::new(rt.mem.read_u64(timeout), rt.mem.read_u64(timeout + 8) as u32))
            } else {
                None
            };
            let t0 = std::time::Instant::now();
            loop {
                if *g.get(&uaddr).unwrap_or(&0) != gen0 {
                    return 0;
                }
                let step = std::time::Duration::from_millis(20);
                if let Some(l) = limit {
                    if t0.elapsed() >= l {
                        return -ETIMEDOUT;
                    }
                }
                g = rt.futex.1.wait_timeout(g, step).unwrap().0;
            }
        }
        1 | 10 => {
            *rt.futex.0.lock().unwrap().entry(uaddr).or_insert(0) += 1;
            rt.futex.1.notify_all();
            1
        }
        _ => -ENOSYS,
    }
}

/// Handle one Linux syscall. Returns the value the instruction leaves in rax (-errno on error).
pub fn sys(rt: &Arc<Runtime>, regs: &mut Regs, nr: u64, a: [u64; 6]) -> i64 {
    match nr {
        0 => sys_read(rt, a[0] as i32, a[1], a[2]),
        1 => sys_write(rt, a[0] as i32, a[1], a[2]),
        2 => sys_open(rt, a[0], a[1], a[2]),
        257 => sys_open(rt, a[1], a[2], a[3]), // openat (dirfd ignored)
        3 => sys_close(rt, a[0] as i32),
        4 | 6 => crate::sysx::sys_stat(rt, a[0], a[1]),
        262 => crate::sysx::sys_stat(rt, a[1], a[2]), // newfstatat (dirfd ignored)
        5 => sys_fstat(rt, a[0] as i32, a[1]),
        8 => sys_lseek(rt, a[0] as i32, a[1] as i64, a[2]),
        9 => sys_mmap(rt, a[1], a[3], a[4] as i32, a[5]),
        10 | 28 => 0, // mprotect, madvise
        11 => crate::sysx::sys_munmap(rt, a[0], a[1]),
        12 => crate::sysx::sys_brk(rt, a[0]),
        13 | 14 | 131 => 0, // rt_sigaction, rt_sigprocmask, sigaltstack
        16 => -ENOTTY,
        20 => {
            // writev
            let mut total = 0;
            for i in 0..a[2] {
                let base = rt.mem.read_u64(a[1] + i * 16);
                let len = rt.mem.read_u64(a[1] + i * 16 + 8);
                let r = sys_write(rt, a[0] as i32, base, len);
                if r < 0 {
                    return r;
                }
                total += r;
            }
            total
        }
        22 | 293 => -ENOSYS, // pipe, pipe2
        24 => {
            std::thread::yield_now();
            0
        }
        35 => sleep_ts(rt, a[0]),
        230 => sleep_ts(rt, a[2]),
        39 => std::process::id() as i64,
        186 => regs.fs_base as i64, // gettid: the thread block address is unique per thread
        218 => regs.fs_base as i64, // set_tid_address
        56 | 435 => -ENOSYS, // clone: threads go through pthread_create
        61 => -ECHILD,
        62 | 200 | 234 => 0, // kill, tkill, tgkill
        63 => {
            // uname: five 65-byte fields
            let mut b = vec![0u8; 390];
            for (i, s) in ["Linux", "ots", "5.15.0", "#1", "x86_64"].iter().enumerate() {
                b[i * 65..i * 65 + s.len()].copy_from_slice(s.as_bytes());
            }
            if rt.mem.write(a[0], &b) { 0 } else { -EFAULT }
        }
        78 | 217 => 0, // getdents: empty directory
        79 => {
            if rt.mem.write(a[0], b"/\0") { a[0] as i64 } else { -EFAULT }
        }
        89 => readlink_impl(rt, a[0], a[1], a[2]),
        102 | 104 | 107 | 108 => 1000, // getuid, getgid, geteuid, getegid
        158 => {
            // arch_prctl: ARCH_SET_FS 0x1002, ARCH_GET_FS 0x1003
            match a[0] {
                0x1002 => {
                    regs.fs_base = a[1];
                    0
                }
                0x1003 => {
                    if rt.mem.write_u64(a[1], regs.fs_base) { 0 } else { -EFAULT }
                }
                _ => -EINVAL,
            }
        }
        202 => futex(rt, a[0], a[1], a[2], a[3]),
        228 => sys_clock_gettime(rt, a[0], a[1]),
        229 => {
            if rt.mem.write_u64(a[1], 0) && rt.mem.write_u64(a[1] + 8, 1) { 0 } else { -EFAULT }
        }
        60 | 231 => {
            rt.exit_code.store(a[0] as i32 as i64, Ordering::SeqCst);
            0
        }
        318 => {
            // getrandom: xorshift seeded by the clock (not for cryptography)
            let mut s = now_ns(rt, 1) as u64 | 1;
            let Some(p) = rt.mem.ptr(a[0], a[1]) else { return -EFAULT };
            for i in 0..a[1] as usize {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                unsafe { *p.add(i) = s as u8 };
            }
            a[1] as i64
        }
        _ => {
            rt.log(format!("syscall {nr}: not implemented"));
            -ENOSYS
        }
    }
}

/// The `syscall` instruction: rax = number, args in rdi rsi rdx r10 r8 r9; rcx and r11 are
/// clobbered, the result is in rax.
pub fn syscall_insn(rt: &Arc<Runtime>, regs: &mut Regs) {
    let a = [regs.gpr[RDI], regs.gpr[RSI], regs.gpr[RDX], regs.gpr[R10], regs.gpr[R8], regs.gpr[R9]];
    let nr = regs.gpr[RAX];
    let r = sys(rt, regs, nr, a);
    regs.gpr[RAX] = r as u64;
    regs.gpr[RCX] = regs.rip;
    regs.gpr[R11] = regs.rflags;
}

/// `readlink(path, buf, size)`: only `/proc/self/exe` is a link.
pub fn readlink_impl(rt: &Runtime, path: u64, buf: u64, size: u64) -> i64 {
    let Some(p) = rt.mem.cstr(path) else { return -EFAULT };
    let g = String::from_utf8_lossy(&p).into_owned();
    match crate::synth::readlink(&g) {
        Some(t) => {
            let n = (t.len() as u64).min(size) as usize;
            if rt.mem.write(buf, &t.as_bytes()[..n]) { n as i64 } else { -EFAULT }
        }
        None => -EINVAL,
    }
}
