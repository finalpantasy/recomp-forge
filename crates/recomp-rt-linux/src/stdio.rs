//! stdio (man 3 fopen, fread, printf, scanf ...). A guest `FILE *` is a 256-byte block in guest
//! memory (magic at +0, the fd at +0x70 where glibc keeps `_fileno`); the stream state lives in
//! `Runtime::x.streams`. Writes go straight to the fd; reads are buffered 4 KiB.

use crate::fmt::{self, Args, BytesSrc, RegArgs, Src, VaList};
use crate::libc::{ret_sys, set_errno};
use crate::regs::*;
use crate::runtime::{HostFn, Runtime};
use crate::state::Stream;
use crate::syscall as sc;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

const FILE_MAGIC: u64 = 0xF11E_0000_5712_EA33;
const EOF: i64 = -1;

pub fn fd_write(rt: &Runtime, fd: i32, s: &[u8]) -> i64 {
    match fd {
        1 => {
            let _ = std::io::stdout().write_all(s);
            s.len() as i64
        }
        2 => {
            let _ = std::io::stderr().write_all(s);
            s.len() as i64
        }
        _ => {
            let mut t = rt.files.lock().unwrap();
            let Some(f) = t.open.get_mut(&fd) else { return -sc::EBADF };
            match f.write_all(s) {
                Ok(()) => s.len() as i64,
                Err(_) => -5,
            }
        }
    }
}

pub fn fd_read(rt: &Runtime, fd: i32, buf: &mut [u8]) -> i64 {
    if (0..3).contains(&fd) {
        return 0;
    }
    let mut t = rt.files.lock().unwrap();
    let Some(f) = t.open.get_mut(&fd) else { return -sc::EBADF };
    match f.read(buf) {
        Ok(k) => k as i64,
        Err(_) => -5,
    }
}

pub fn fd_seek(rt: &Runtime, fd: i32, pos: SeekFrom) -> i64 {
    if (0..3).contains(&fd) {
        return -29; // ESPIPE
    }
    let mut t = rt.files.lock().unwrap();
    let Some(f) = t.open.get_mut(&fd) else { return -sc::EBADF };
    match f.seek(pos) {
        Ok(p) => p as i64,
        Err(_) => -sc::EINVAL,
    }
}

fn new_stream(rt: &Runtime, fd: i32) -> u64 {
    let p = rt.heap_alloc(256, 16);
    if p == 0 {
        return 0;
    }
    rt.mem.write(p, &[0u8; 256]);
    rt.mem.write_u64(p, FILE_MAGIC);
    rt.mem.write_u32(p + 0x70, fd as u32);
    rt.x.streams.lock().unwrap().insert(p, Stream { fd, eof: false, err: false, rbuf: Vec::new(), rpos: 0 });
    p
}

/// `FILE *` for fd 0, 1 or 2 (the loader writes these into the guest's stdin/stdout/stderr data).
pub fn std_stream(rt: &Runtime, n: usize) -> u64 {
    let mut s = rt.x.std.lock().unwrap();
    if s[n] == 0 {
        s[n] = new_stream(rt, n as i32);
    }
    s[n]
}

fn with<T>(rt: &Runtime, p: u64, f: impl FnOnce(&mut Stream) -> T) -> Option<T> {
    rt.x.streams.lock().unwrap().get_mut(&p).map(f)
}

/// Give the OS file position back to the stream position before a write or seek.
fn drop_readahead(rt: &Runtime, st: &mut Stream) {
    let rem = st.rbuf.len() - st.rpos;
    if rem > 0 {
        fd_seek(rt, st.fd, SeekFrom::Current(-(rem as i64)));
    }
    st.rbuf.clear();
    st.rpos = 0;
}

pub fn getc(rt: &Runtime, p: u64) -> i64 {
    with(rt, p, |st| {
        if st.rpos >= st.rbuf.len() {
            let mut b = vec![0u8; 4096];
            let n = fd_read(rt, st.fd, &mut b);
            if n < 0 {
                st.err = true;
                return EOF;
            }
            if n == 0 {
                st.eof = true;
                return EOF;
            }
            b.truncate(n as usize);
            st.rbuf = b;
            st.rpos = 0;
        }
        let c = st.rbuf[st.rpos];
        st.rpos += 1;
        c as i64
    })
    .unwrap_or(EOF)
}

pub fn ungetc(rt: &Runtime, p: u64, c: u8) -> bool {
    with(rt, p, |st| {
        st.eof = false;
        if st.rpos > 0 {
            st.rpos -= 1;
            st.rbuf[st.rpos] = c;
        } else {
            st.rbuf.insert(0, c);
        }
    })
    .is_some()
}

pub fn put(rt: &Runtime, p: u64, data: &[u8]) -> bool {
    with(rt, p, |st| {
        drop_readahead(rt, st);
        let r = fd_write(rt, st.fd, data);
        if r < 0 {
            st.err = true;
        }
        r >= 0
    })
    .unwrap_or(false)
}

struct StreamSrc<'a> {
    rt: &'a Runtime,
    p: u64,
}
impl Src for StreamSrc<'_> {
    fn get(&mut self) -> Option<u8> {
        let c = getc(self.rt, self.p);
        (c >= 0).then_some(c as u8)
    }
    fn unget(&mut self, c: u8) {
        ungetc(self.rt, self.p, c);
    }
}

fn mode_flags(m: &[u8]) -> Option<u64> {
    let plus = m.contains(&b'+');
    let x = m.contains(&b'x');
    let base = match m.first()? {
        b'r' => if plus { 2 } else { 0 },
        b'w' => (if plus { 2 } else { 1 }) | 0o100 | 0o1000,
        b'a' => (if plus { 2 } else { 1 }) | 0o100 | 0o2000,
        _ => return None,
    };
    Some(base | if x { 0o200 } else { 0 })
}

fn fopen(rt: &Arc<Runtime>, r: &mut Regs) {
    let mode = rt.mem.cstr(r.arg(1)).unwrap_or_default();
    let Some(fl) = mode_flags(&mode) else {
        set_errno(rt, r, sc::EINVAL);
        return r.set_ret(0);
    };
    let fd = sc::sys_open(rt, r.arg(0), fl, 0o666);
    if fd < 0 {
        set_errno(rt, r, -fd);
        return r.set_ret(0);
    }
    r.set_ret(new_stream(rt, fd as i32))
}

fn fdopen(rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(new_stream(rt, r.arg(0) as i32))
}

fn fclose(rt: &Arc<Runtime>, r: &mut Regs) {
    let p = r.arg(0);
    let st = rt.x.streams.lock().unwrap().remove(&p);
    match st {
        Some(mut st) => {
            drop_readahead(rt, &mut st);
            if st.fd >= 3 {
                sc::sys_close(rt, st.fd);
            }
            let std = rt.x.std.lock().unwrap().contains(&p);
            if !std {
                rt.heap_free(p);
            }
            r.set_ret(0)
        }
        None => {
            set_errno(rt, r, sc::EBADF);
            r.set_ret(EOF as u64)
        }
    }
}

fn fread(rt: &Arc<Runtime>, r: &mut Regs) {
    let (dst, size, n, p) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let total = size.saturating_mul(n);
    if total == 0 {
        return r.set_ret(0);
    }
    let Some(out) = rt.mem.ptr(dst, total) else { return r.set_ret(0) };
    let out = unsafe { std::slice::from_raw_parts_mut(out, total as usize) };
    let mut got = 0usize;
    while got < out.len() {
        let via_buf = with(rt, p, |st| {
            if st.rpos < st.rbuf.len() {
                let k = (st.rbuf.len() - st.rpos).min(out.len() - got);
                out[got..got + k].copy_from_slice(&st.rbuf[st.rpos..st.rpos + k]);
                st.rpos += k;
                return Some(k);
            }
            if out.len() - got >= 4096 {
                let k = fd_read(rt, st.fd, &mut out[got..]);
                if k <= 0 {
                    if k == 0 { st.eof = true } else { st.err = true }
                    return Some(0);
                }
                return Some(k as usize);
            }
            None
        });
        match via_buf {
            None => break,
            Some(Some(0)) => break,
            Some(Some(k)) => got += k,
            Some(None) => {
                let c = getc(rt, p);
                if c < 0 {
                    break;
                }
                out[got] = c as u8;
                got += 1;
            }
        }
    }
    r.set_ret(got as u64 / size)
}

fn fwrite(rt: &Arc<Runtime>, r: &mut Regs) {
    let (src, size, n, p) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let total = size.saturating_mul(n);
    if total == 0 {
        return r.set_ret(0);
    }
    let Some(b) = rt.mem.read_vec(src, total as usize) else { return r.set_ret(0) };
    r.set_ret(if put(rt, p, &b) { n } else { 0 })
}

fn fseek_impl(rt: &Runtime, p: u64, off: i64, whence: u64) -> i64 {
    with(rt, p, |st| {
        let mut off = off;
        if whence == 1 {
            off -= (st.rbuf.len() - st.rpos) as i64;
        }
        st.rbuf.clear();
        st.rpos = 0;
        st.eof = false;
        let pos = match whence {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            2 => SeekFrom::End(off),
            _ => return -sc::EINVAL,
        };
        let r = fd_seek(rt, st.fd, pos);
        if r < 0 { r } else { 0 }
    })
    .unwrap_or(-sc::EBADF)
}

fn ftell_impl(rt: &Runtime, p: u64) -> i64 {
    with(rt, p, |st| {
        let cur = fd_seek(rt, st.fd, SeekFrom::Current(0));
        if cur < 0 { cur } else { cur - (st.rbuf.len() - st.rpos) as i64 }
    })
    .unwrap_or(-sc::EBADF)
}

/// Write formatted bytes to a C buffer: at most `cap` bytes including the NUL (cap 0 = no write).
fn put_buf(rt: &Runtime, dst: u64, cap: u64, b: &[u8]) {
    if cap == 0 {
        return;
    }
    let n = (b.len() as u64).min(cap - 1) as usize;
    let mut v = b[..n].to_vec();
    v.push(0);
    rt.mem.write(dst, &v);
}

fn fmt_str(rt: &Runtime, p: u64) -> Vec<u8> {
    rt.mem.cstr(p).unwrap_or_default()
}

/// printf-family dispatch. `kind`: how to find the format and where output goes.
macro_rules! pf {
    // fixed gp args, format arg index, output action
    ($fixed:expr, $fi:expr, |$rt:ident, $r:ident, $s:ident| $act:expr) => {
        |$rt, $r| {
            let f = fmt_str($rt, $r.arg($fi));
            let $s = {
                let mut a = RegArgs::new($rt, $r, $fixed);
                fmt::format($rt, &f, &mut a)
            };
            $act
        }
    };
}
macro_rules! vpf {
    ($fi:expr, $vi:expr, |$rt:ident, $r:ident, $s:ident| $act:expr) => {
        |$rt, $r| {
            let f = fmt_str($rt, $r.arg($fi));
            let $s = {
                let mut a = VaList { rt: $rt, ptr: $r.arg($vi) };
                fmt::format($rt, &f, &mut a)
            };
            $act
        }
    };
}

fn out_to_stream(rt: &Runtime, r: &mut Regs, p: u64, s: &[u8]) {
    if put(rt, p, s) { r.set_ret(s.len() as u64) } else { r.set_ret(u64::MAX) }
}

fn scan_str(rt: &Runtime, r: &mut Regs, sp: u64, fi: usize, args: &mut dyn Args) {
    let s = fmt_str(rt, sp);
    let f = fmt_str(rt, r.arg(fi));
    let mut src = BytesSrc { b: &s, pos: 0 };
    let n = fmt::scan(rt, &mut src, &f, args);
    r.set_ret(n as u64)
}

fn scan_stream(rt: &Runtime, r: &mut Regs, p: u64, fi: usize, args: &mut dyn Args) {
    let f = fmt_str(rt, r.arg(fi));
    let mut src = StreamSrc { rt, p };
    let n = fmt::scan(rt, &mut src, &f, args);
    r.set_ret(n as u64)
}

pub fn lookup(name: &str) -> Option<HostFn> {
    let f: HostFn = match name {
        "fopen" | "fopen64" => fopen,
        "fdopen" => fdopen,
        "fclose" => fclose,
        "fread" => fread,
        "fwrite" => fwrite,
        "fflush" => |rt, r| {
            if r.arg(0) != 0 {
                with(rt, r.arg(0), |st| drop_readahead(rt, st));
            }
            r.set_ret(0)
        },
        "fseek" | "fseeko" | "fseeko64" => |rt, r| {
            let v = fseek_impl(rt, r.arg(0), r.arg(1) as i64, r.arg(2));
            ret_sys(rt, r, v)
        },
        "ftell" | "ftello" | "ftello64" => |rt, r| {
            let v = ftell_impl(rt, r.arg(0));
            ret_sys(rt, r, v)
        },
        "rewind" => |rt, r| {
            fseek_impl(rt, r.arg(0), 0, 0);
            with(rt, r.arg(0), |st| st.err = false);
        },
        "feof" => |rt, r| r.set_ret(with(rt, r.arg(0), |s| s.eof).unwrap_or(false) as u64),
        "ferror" => |rt, r| r.set_ret(with(rt, r.arg(0), |s| s.err).unwrap_or(false) as u64),
        "clearerr" => |rt, r| {
            with(rt, r.arg(0), |s| {
                s.eof = false;
                s.err = false;
            });
        },
        "fileno" => |rt, r| match with(rt, r.arg(0), |s| s.fd) {
            Some(fd) => r.set_ret(fd as u64),
            None => {
                set_errno(rt, r, sc::EBADF);
                r.set_ret(u64::MAX)
            }
        },
        "fgetc" | "getc" | "_IO_getc" | "getc_unlocked" | "fgetc_unlocked" => {
            |rt, r| r.set_ret(getc(rt, r.arg(0)) as u64)
        }
        "getwc" | "fgetwc" => |rt, r| {
            // one UTF-8 sequence
            let p = r.arg(0);
            let c = getc(rt, p);
            if c < 0 {
                return r.set_ret(0xffff_ffff);
            }
            let n = match c as u8 {
                0..=0x7f => 0,
                0xc0..=0xdf => 1,
                0xe0..=0xef => 2,
                _ => 3,
            };
            let mut b = vec![c as u8];
            for _ in 0..n {
                let d = getc(rt, p);
                if d < 0 {
                    break;
                }
                b.push(d as u8);
            }
            let ch = std::str::from_utf8(&b).ok().and_then(|s| s.chars().next()).map_or(0xffff_ffff, |c| c as u32);
            r.set_ret(ch as u64)
        },
        "ungetwc" => |rt, r| {
            let c = r.arg(0) as u32;
            if c == 0xffff_ffff {
                return r.set_ret(c as u64);
            }
            let mut b = Vec::new();
            let ch = char::from_u32(c).unwrap_or('?');
            let mut t = [0u8; 4];
            b.extend_from_slice(ch.encode_utf8(&mut t).as_bytes());
            for &x in b.iter().rev() {
                ungetc(rt, r.arg(1), x);
            }
            r.set_ret(c as u64)
        },
        "putwc" | "fputwc" => |rt, r| {
            let mut b = Vec::new();
            let ch = char::from_u32(r.arg(0) as u32).unwrap_or('?');
            let mut t = [0u8; 4];
            b.extend_from_slice(ch.encode_utf8(&mut t).as_bytes());
            let ok = put(rt, r.arg(1), &b);
            r.set_ret(if ok { r.arg(0) as u32 as u64 } else { 0xffff_ffff })
        },
        "ungetc" => |rt, r| {
            let c = r.arg(0) as i32;
            if c == -1 || !ungetc(rt, r.arg(1), c as u8) {
                return r.set_ret(EOF as u64);
            }
            r.set_ret(c as u8 as u64)
        },
        "fgets" => |rt, r| {
            let (buf, n, p) = (r.arg(0), r.arg(1) as i64, r.arg(2));
            if n <= 0 {
                return r.set_ret(0);
            }
            let mut v = Vec::new();
            while (v.len() as i64) < n - 1 {
                let c = getc(rt, p);
                if c < 0 {
                    break;
                }
                v.push(c as u8);
                if c == b'\n' as i64 {
                    break;
                }
            }
            if v.is_empty() {
                return r.set_ret(0);
            }
            v.push(0);
            rt.mem.write(buf, &v);
            r.set_ret(buf)
        },
        "fputc" | "putc" | "putc_unlocked" | "fputc_unlocked" => |rt, r| {
            let c = r.arg(0) as u8;
            r.set_ret(if put(rt, r.arg(1), &[c]) { c as u64 } else { EOF as u64 })
        },
        "putchar" => |rt, r| {
            let c = r.arg(0) as u8;
            let p = std_stream(rt, 1);
            r.set_ret(if put(rt, p, &[c]) { c as u64 } else { EOF as u64 })
        },
        "fputs" => |rt, r| {
            let s = rt.mem.cstr(r.arg(0)).unwrap_or_default();
            r.set_ret(if put(rt, r.arg(1), &s) { 1 } else { EOF as u64 })
        },
        "puts" => |rt, r| {
            let mut s = rt.mem.cstr(r.arg(0)).unwrap_or_default();
            s.push(b'\n');
            let p = std_stream(rt, 1);
            r.set_ret(if put(rt, p, &s) { 1 } else { EOF as u64 })
        },
        "setvbuf" | "setbuf" | "setlinebuf" => |_, r| r.set_ret(0),
        "printf" => pf!(1, 0, |rt, r, s| {
            let p = std_stream(rt, 1);
            out_to_stream(rt, r, p, &s)
        }),
        "__printf_chk" => pf!(2, 1, |rt, r, s| {
            let p = std_stream(rt, 1);
            out_to_stream(rt, r, p, &s)
        }),
        "fprintf" => pf!(2, 1, |rt, r, s| {
            let p = r.arg(0);
            out_to_stream(rt, r, p, &s)
        }),
        "__fprintf_chk" => pf!(3, 2, |rt, r, s| {
            let p = r.arg(0);
            out_to_stream(rt, r, p, &s)
        }),
        "dprintf" => pf!(2, 1, |rt, r, s| {
            let v = fd_write(rt, r.arg(0) as i32, &s);
            ret_sys(rt, r, v)
        }),
        "sprintf" => pf!(2, 1, |rt, r, s| {
            put_buf(rt, r.arg(0), u64::MAX, &s);
            r.set_ret(s.len() as u64)
        }),
        "__sprintf_chk" => pf!(4, 3, |rt, r, s| {
            put_buf(rt, r.arg(0), u64::MAX, &s);
            r.set_ret(s.len() as u64)
        }),
        "snprintf" => pf!(3, 2, |rt, r, s| {
            put_buf(rt, r.arg(0), r.arg(1), &s);
            r.set_ret(s.len() as u64)
        }),
        "__snprintf_chk" => pf!(5, 4, |rt, r, s| {
            put_buf(rt, r.arg(0), r.arg(1), &s);
            r.set_ret(s.len() as u64)
        }),
        "vprintf" => vpf!(0, 1, |rt, r, s| {
            let p = std_stream(rt, 1);
            out_to_stream(rt, r, p, &s)
        }),
        "vfprintf" => vpf!(1, 2, |rt, r, s| {
            let p = r.arg(0);
            out_to_stream(rt, r, p, &s)
        }),
        "__vfprintf_chk" => vpf!(2, 3, |rt, r, s| {
            let p = r.arg(0);
            out_to_stream(rt, r, p, &s)
        }),
        "vsprintf" => vpf!(1, 2, |rt, r, s| {
            put_buf(rt, r.arg(0), u64::MAX, &s);
            r.set_ret(s.len() as u64)
        }),
        "vsnprintf" => vpf!(2, 3, |rt, r, s| {
            put_buf(rt, r.arg(0), r.arg(1), &s);
            r.set_ret(s.len() as u64)
        }),
        "__vsnprintf_chk" => vpf!(4, 5, |rt, r, s| {
            put_buf(rt, r.arg(0), r.arg(1), &s);
            r.set_ret(s.len() as u64)
        }),
        "vasprintf" => vpf!(1, 2, |rt, r, s| {
            let p = rt.heap_alloc(s.len() as u64 + 1, 16);
            let mut b = s.clone();
            b.push(0);
            rt.mem.write(p, &b);
            rt.mem.write_u64(r.arg(0), p);
            r.set_ret(s.len() as u64)
        }),
        "sscanf" | "__isoc99_sscanf" => |rt, r| {
            let r2 = r.clone();
            let mut a = RegArgs::new(rt, &r2, 2);
            scan_str(rt, r, r2.arg(0), 1, &mut a)
        },
        "vsscanf" | "__isoc99_vsscanf" => |rt, r| {
            let mut a = VaList { rt, ptr: r.arg(2) };
            let sp = r.arg(0);
            scan_str(rt, r, sp, 1, &mut a)
        },
        "fscanf" | "__isoc99_fscanf" => |rt, r| {
            let r2 = r.clone();
            let mut a = RegArgs::new(rt, &r2, 2);
            scan_stream(rt, r, r2.arg(0), 1, &mut a)
        },
        "vfscanf" => |rt, r| {
            let mut a = VaList { rt, ptr: r.arg(2) };
            let p = r.arg(0);
            scan_stream(rt, r, p, 1, &mut a)
        },
        _ => return None,
    };
    Some(f)
}
