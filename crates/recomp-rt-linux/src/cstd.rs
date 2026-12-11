//! Plain C library: number parsing, strings, ctype, time, environment, rand, qsort/bsearch,
//! locale and wide-character basics (UTF-8 multibyte), 16-byte atomics and the `_ITM_*`/`_ZGT*`
//! transactional-memory entry points. From the man pages (section 3) and the SysV ABI.

use crate::fmt;
use crate::libc::set_errno;
use crate::regs::*;
use crate::runtime::{HostFn, Runtime};
use crate::syscall as sc;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const ERANGE: i64 = 34;
const EILSEQ: i64 = 84;
static ATOMIC16: Mutex<()> = Mutex::new(());

fn cs(rt: &Runtime, a: u64) -> Vec<u8> {
    rt.mem.cstr(a).unwrap_or_default()
}

// ---- strtol family -------------------------------------------------------------------------

fn strtox(rt: &Arc<Runtime>, r: &mut Regs, signed: bool) {
    let (p, end, base) = (r.arg(0), r.arg(1), r.arg(2) as u32);
    let s = cs(rt, p);
    let (neg, mag, used, ovf) = if base == 1 || base > 36 {
        set_errno(rt, r, sc::EINVAL);
        (false, 0, 0, false)
    } else {
        fmt::parse_int(&s, base)
    };
    if end != 0 {
        rt.mem.write_u64(end, p + used as u64);
    }
    let v = if signed {
        if ovf || (!neg && mag > i64::MAX as u64) || (neg && mag > 1 << 63) {
            set_errno(rt, r, ERANGE);
            if neg { i64::MIN as u64 } else { i64::MAX as u64 }
        } else if neg {
            (mag as i64).wrapping_neg() as u64
        } else {
            mag
        }
    } else if ovf {
        set_errno(rt, r, ERANGE);
        u64::MAX
    } else if neg {
        mag.wrapping_neg()
    } else {
        mag
    };
    r.set_ret(v)
}

fn strtod_at(rt: &Arc<Runtime>, r: &mut Regs, p: u64, end: u64, single: bool) {
    let s = cs(rt, p);
    let n = fmt::float_prefix(&s);
    if end != 0 {
        rt.mem.write_u64(end, p + n as u64);
    }
    if n == 0 {
        return if single { r.set_xmm_f32(0, 0.0) } else { r.set_xmm_f64(0, 0.0) };
    }
    let t = std::str::from_utf8(&s[..n]).unwrap_or("0").trim_start();
    let t = t.strip_prefix('+').unwrap_or(t);
    if single {
        let v = t.parse::<f32>().unwrap_or(0.0);
        if v.is_infinite() && !t.to_ascii_lowercase().contains("inf") {
            set_errno(rt, r, ERANGE);
        }
        r.set_xmm_f32(0, v)
    } else {
        let v = t.parse::<f64>().unwrap_or(0.0);
        if v.is_infinite() && !t.to_ascii_lowercase().contains("inf") {
            set_errno(rt, r, ERANGE);
        }
        r.set_xmm_f64(0, v)
    }
}

// ---- qsort ---------------------------------------------------------------------------------

fn msort(idx: &mut Vec<usize>, cmp: &mut dyn FnMut(usize, usize) -> i32) {
    if idx.len() < 2 {
        return;
    }
    let mut right = idx.split_off(idx.len() / 2);
    msort(idx, cmp);
    msort(&mut right, cmp);
    let left = std::mem::take(idx);
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if cmp(left[i], right[j]) <= 0 {
            idx.push(left[i]);
            i += 1;
        } else {
            idx.push(right[j]);
            j += 1;
        }
    }
    idx.extend_from_slice(&left[i..]);
    idx.extend_from_slice(&right[j..]);
}

fn qsort(rt: &Arc<Runtime>, r: &mut Regs) {
    let (base, n, size, f) = (r.arg(0), r.arg(1) as usize, r.arg(2) as usize, r.arg(3));
    if n < 2 || size == 0 {
        return;
    }
    let Some(orig) = rt.mem.read_vec(base, n * size) else { return };
    let mut idx: Vec<usize> = (0..n).collect();
    let mut c = r.clone();
    // the guest array is left untouched while sorting; comparisons see the original positions
    msort(&mut idx, &mut |a, b| {
        c.gpr[RDI] = base + (a * size) as u64;
        c.gpr[RSI] = base + (b * size) as u64;
        rt.call(&mut c, f) as i32
    });
    let mut out = Vec::with_capacity(orig.len());
    for i in idx {
        out.extend_from_slice(&orig[i * size..(i + 1) * size]);
    }
    rt.mem.write(base, &out);
}

fn bsearch(rt: &Arc<Runtime>, r: &mut Regs) {
    let (key, base, n, size, f) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3), r.arg(4));
    let (mut lo, mut hi) = (0u64, n);
    let mut c = r.clone();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let el = base + mid * size;
        c.gpr[RDI] = key;
        c.gpr[RSI] = el;
        let v = rt.call(&mut c, f) as i32;
        if v == 0 {
            return r.set_ret(el);
        } else if v < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    r.set_ret(0)
}

// ---- time ----------------------------------------------------------------------------------

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// struct tm: sec 0, min 4, hour 8, mday 12, mon 16, year 20, wday 24, yday 28, isdst 32,
/// gmtoff 40, zone 48.
fn write_tm(rt: &Runtime, out: u64, t: i64) {
    let days = t.div_euclid(86400);
    let sod = t.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let f = [
        (sod % 60) as u32,
        (sod / 60 % 60) as u32,
        (sod / 3600) as u32,
        d as u32,
        (m - 1) as u32,
        (y - 1900) as u32,
        (days + 4).rem_euclid(7) as u32,
        (days - days_from_civil(y, 1, 1)) as u32,
        0,
    ];
    for (i, v) in f.iter().enumerate() {
        rt.mem.write_u32(out + 4 * i as u64, *v);
    }
    rt.mem.write_u64(out + 40, 0);
    rt.mem.write_u64(out + 48, rt.guest_str("UTC"));
}

fn read_tm(rt: &Runtime, p: u64) -> [i64; 9] {
    let mut f = [0i64; 9];
    for (i, v) in f.iter_mut().enumerate() {
        *v = rt.mem.read_u32(p + 4 * i as u64) as i32 as i64;
    }
    f
}

fn tm_to_time(f: &[i64; 9]) -> i64 {
    let mon = f[4];
    let y = 1900 + f[5] + mon.div_euclid(12);
    let m = mon.rem_euclid(12) + 1;
    days_from_civil(y, m, 1) * 86400 + (f[3] - 1) * 86400 + f[2] * 3600 + f[1] * 60 + f[0]
}

const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

fn strftime_bytes(f: &[u8], tm: &[i64; 9]) -> Vec<u8> {
    let mut o = String::new();
    let (wd, mo) = ((tm[6].rem_euclid(7)) as usize, (tm[4].rem_euclid(12)) as usize);
    let year = tm[5] + 1900;
    let h12 = if tm[2] % 12 == 0 { 12 } else { tm[2] % 12 };
    let mut i = 0;
    while i < f.len() {
        if f[i] != b'%' || i + 1 >= f.len() {
            o.push(f[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        while i < f.len() && matches!(f[i], b'-' | b'_' | b'0' | b'^' | b'#' | b'E' | b'O') {
            i += 1;
        }
        let Some(&c) = f.get(i) else { break };
        i += 1;
        match c {
            b'Y' => o += &year.to_string(),
            b'C' => o += &format!("{:02}", year / 100),
            b'y' => o += &format!("{:02}", year % 100),
            b'm' => o += &format!("{:02}", tm[4] + 1),
            b'd' => o += &format!("{:02}", tm[3]),
            b'e' => o += &format!("{:2}", tm[3]),
            b'H' => o += &format!("{:02}", tm[2]),
            b'I' => o += &format!("{:02}", h12),
            b'M' => o += &format!("{:02}", tm[1]),
            b'S' => o += &format!("{:02}", tm[0]),
            b'j' => o += &format!("{:03}", tm[7] + 1),
            b'a' => o += &DAYS[wd][..3],
            b'A' => o += DAYS[wd],
            b'b' | b'h' => o += &MONTHS[mo][..3],
            b'B' => o += MONTHS[mo],
            b'p' => o += if tm[2] >= 12 { "PM" } else { "AM" },
            b'P' => o += if tm[2] >= 12 { "pm" } else { "am" },
            b'u' => o += &(if wd == 0 { 7 } else { wd }).to_string(),
            b'w' => o += &wd.to_string(),
            b'Z' => o += "UTC",
            b'z' => o += "+0000",
            b's' => o += &tm_to_time(tm).to_string(),
            b'n' => o.push('\n'),
            b't' => o.push('\t'),
            b'%' => o.push('%'),
            b'F' => o += &format!("{}-{:02}-{:02}", year, tm[4] + 1, tm[3]),
            b'T' | b'X' => o += &format!("{:02}:{:02}:{:02}", tm[2], tm[1], tm[0]),
            b'R' => o += &format!("{:02}:{:02}", tm[2], tm[1]),
            b'D' | b'x' => o += &format!("{:02}/{:02}/{:02}", tm[4] + 1, tm[3], year % 100),
            b'r' => o += &format!("{:02}:{:02}:{:02} {}", h12, tm[1], tm[0], if tm[2] >= 12 { "PM" } else { "AM" }),
            b'c' => o += &format!("{} {} {:2} {:02}:{:02}:{:02} {}", &DAYS[wd][..3], &MONTHS[mo][..3], tm[3], tm[2], tm[1], tm[0], year),
            other => {
                o.push('%');
                o.push(other as char);
            }
        }
    }
    o.into_bytes()
}

fn strftime(rt: &Arc<Runtime>, r: &mut Regs) {
    let (s, max, f, tm) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let out = strftime_bytes(&cs(rt, f), &read_tm(rt, tm));
    if max == 0 || out.len() as u64 + 1 > max {
        return r.set_ret(0);
    }
    let mut b = out.clone();
    b.push(0);
    rt.mem.write(s, &b);
    r.set_ret(out.len() as u64)
}

fn wcsftime(rt: &Arc<Runtime>, r: &mut Regs) {
    let (s, max, f, tm) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let mut fb = Vec::new();
    let mut q = f;
    loop {
        let w = rt.mem.read_u32(q);
        if w == 0 {
            break;
        }
        fb.push(char::from_u32(w).unwrap_or('?'));
        q += 4;
    }
    let out = strftime_bytes(fb.iter().collect::<String>().as_bytes(), &read_tm(rt, tm));
    let w: Vec<char> = String::from_utf8_lossy(&out).chars().collect();
    if max == 0 || w.len() as u64 + 1 > max {
        return r.set_ret(0);
    }
    for (i, c) in w.iter().enumerate() {
        rt.mem.write_u32(s + 4 * i as u64, *c as u32);
    }
    rt.mem.write_u32(s + 4 * w.len() as u64, 0);
    r.set_ret(w.len() as u64)
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

// ---- multibyte (UTF-8) ---------------------------------------------------------------------

enum Dec {
    Ok(u32, usize),
    Incomplete,
    Invalid,
}

fn decode(b: &[u8]) -> Dec {
    let Some(&c) = b.first() else { return Dec::Incomplete };
    let n = match c {
        0..=0x7f => return Dec::Ok(c as u32, 1),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Dec::Invalid,
    };
    let have = b.len().min(n);
    if b[1..have].iter().any(|x| x & 0xc0 != 0x80) {
        return Dec::Invalid;
    }
    if b.len() < n {
        return Dec::Incomplete;
    }
    match std::str::from_utf8(&b[..n]) {
        Ok(s) => Dec::Ok(s.chars().next().unwrap() as u32, n),
        Err(_) => Dec::Invalid,
    }
}

fn encode(wc: u32) -> Option<Vec<u8>> {
    let c = char::from_u32(wc)?;
    let mut b = [0u8; 4];
    Some(c.encode_utf8(&mut b).as_bytes().to_vec())
}

/// Convert the C string at `src` (at most `nms` bytes) to wide chars, writing at most `len`
/// (when `dst != 0`). Returns (count, bytes consumed, hit NUL, error).
fn to_wide(rt: &Runtime, dst: u64, src: u64, nms: u64, len: u64) -> (u64, u64, bool, bool) {
    let (mut n, mut used) = (0u64, 0u64);
    loop {
        if dst != 0 && n >= len {
            return (n, used, false, false);
        }
        if used >= nms {
            return (n, used, false, false);
        }
        let avail = (nms - used).min(4) as usize;
        let b = rt.mem.read_vec(src + used, avail).unwrap_or_default();
        match decode(&b) {
            Dec::Ok(c, k) => {
                if dst != 0 {
                    rt.mem.write_u32(dst + 4 * n, c);
                }
                if c == 0 {
                    return (n, used, true, false);
                }
                n += 1;
                used += k as u64;
            }
            Dec::Incomplete => return (n, used, false, false),
            Dec::Invalid => return (n, used, false, true),
        }
    }
}

fn from_wide(rt: &Runtime, dst: u64, src: u64, nwc: u64, len: u64) -> (u64, u64, bool, bool) {
    let (mut n, mut used) = (0u64, 0u64);
    loop {
        if used >= nwc {
            return (n, used, false, false);
        }
        let w = rt.mem.read_u32(src + 4 * used);
        if w == 0 {
            if dst != 0 && n < len {
                rt.mem.write(dst + n, &[0]);
            }
            return (n, used, true, false);
        }
        let Some(b) = encode(w) else { return (n, used, false, true) };
        if dst != 0 {
            if n + b.len() as u64 > len {
                return (n, used, false, false);
            }
            rt.mem.write(dst + n, &b);
        }
        n += b.len() as u64;
        used += 1;
    }
}

fn wc_class(name: &str) -> u64 {
    ["alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"]
        .iter()
        .position(|n| *n == name)
        .map_or(0, |i| i as u64 + 1)
}

fn wc_is(class: u64, c: char) -> bool {
    match class {
        1 => c.is_alphanumeric(),
        2 => c.is_alphabetic(),
        3 => c == ' ' || c == '\t',
        4 => c.is_control(),
        5 => c.is_ascii_digit(),
        6 => !c.is_control() && !c.is_whitespace(),
        7 => c.is_lowercase(),
        8 => !c.is_control(),
        9 => c.is_ascii_punctuation(),
        10 => c.is_whitespace(),
        11 => c.is_uppercase(),
        12 => c.is_ascii_hexdigit(),
        _ => false,
    }
}

fn wcslen_at(rt: &Runtime, p: u64) -> u64 {
    let mut n = 0;
    while rt.mem.read_u32(p + 4 * n) != 0 {
        n += 1;
    }
    n
}

fn errno_text(e: i64) -> String {
    match e {
        0 => "Success".into(),
        1 => "Operation not permitted".into(),
        2 => "No such file or directory".into(),
        4 => "Interrupted system call".into(),
        5 => "Input/output error".into(),
        9 => "Bad file descriptor".into(),
        11 => "Resource temporarily unavailable".into(),
        12 => "Cannot allocate memory".into(),
        13 => "Permission denied".into(),
        17 => "File exists".into(),
        20 => "Not a directory".into(),
        21 => "Is a directory".into(),
        22 => "Invalid argument".into(),
        24 => "Too many open files".into(),
        28 => "No space left on device".into(),
        32 => "Broken pipe".into(),
        33 => "Numerical argument out of domain".into(),
        34 => "Numerical result out of range".into(),
        38 => "Function not implemented".into(),
        84 => "Invalid or incomplete multibyte or wide character".into(),
        97 => "Address family not supported by protocol".into(),
        110 => "Connection timed out".into(),
        n => format!("Unknown error {n}"),
    }
}

fn frexp64(x: f64) -> (f64, i32) {
    if x == 0.0 || !x.is_finite() {
        return (x, 0);
    }
    let (y, adj) = if x.abs() < f64::MIN_POSITIVE { (x * 2f64.powi(54), -54) } else { (x, 0) };
    let e = ((y.to_bits() >> 52) & 0x7ff) as i32 - 1022;
    let m = f64::from_bits((y.to_bits() & !(0x7ffu64 << 52)) | (1022u64 << 52));
    (m, e + adj)
}

fn tok(rt: &Runtime, r: &mut Regs) {
    let mut s = r.arg(0);
    let delim = cs(rt, r.arg(1));
    let mut save = rt.x.strtok.lock().unwrap();
    if s == 0 {
        s = *save;
    }
    if s == 0 {
        return r.set_ret(0);
    }
    let mut p = s;
    while let Some(c) = rt.mem.cstr(p).and_then(|v| v.first().copied()) {
        if delim.contains(&c) { p += 1 } else { break }
    }
    let b = rt.mem.read_vec(p, 1).unwrap_or(vec![0]);
    if b[0] == 0 {
        *save = 0;
        return r.set_ret(0);
    }
    let start = p;
    loop {
        let c = rt.mem.read_vec(p, 1).unwrap_or(vec![0])[0];
        if c == 0 {
            *save = 0;
            break;
        }
        if delim.contains(&c) {
            rt.mem.write(p, &[0]);
            *save = p + 1;
            break;
        }
        p += 1;
    }
    r.set_ret(start)
}

pub fn lookup(name: &str) -> Option<HostFn> {
    let name = match name {
        "strtoll" | "strtoimax" | "__isoc23_strtol" | "__isoc23_strtoll" => "strtol",
        "strtoull" | "strtoumax" | "__isoc23_strtoul" | "__isoc23_strtoull" => "strtoul",
        "strftime_l" | "__strftime_l" => "strftime",
        "__wcsftime_l" => "wcsftime",
        "__strcoll_l" | "strcoll" => "strcmp",
        "__wcscoll_l" | "wcscoll" => "wcscmp",
        "__strtod_l" => "strtod",
        "__strtof_l" => "strtof",
        "secure_getenv" => "getenv",
        "__towlower_l" | "towlower" => "towlower_l",
        "__towupper_l" | "towupper" => "towupper_l",
        "__iswctype_l" | "iswctype" => "iswctype_l",
        "__wctype_l" | "wctype" => "wctype_l",
        n => n,
    };
    let f: HostFn = match name {
        "strtol" => |rt, r| strtox(rt, r, true),
        "strtoul" => |rt, r| strtox(rt, r, false),
        "strtod" => |rt, r| {
            let (p, e) = (r.arg(0), r.arg(1));
            strtod_at(rt, r, p, e, false)
        },
        "strtof" => |rt, r| {
            let (p, e) = (r.arg(0), r.arg(1));
            strtod_at(rt, r, p, e, true)
        },
        "atof" => |rt, r| {
            let p = r.arg(0);
            strtod_at(rt, r, p, 0, false)
        },
        "strcmp" => return crate::libc::lookup("strcmp"),
        "strxfrm" | "__strxfrm_l" => |rt, r| {
            let s = cs(rt, r.arg(1));
            let n = r.arg(2);
            if n > 0 {
                let k = (s.len() as u64).min(n - 1) as usize;
                let mut b = s[..k].to_vec();
                b.push(0);
                rt.mem.write(r.arg(0), &b);
            }
            r.set_ret(s.len() as u64)
        },
        "__wcsxfrm_l" | "wcsxfrm" => |rt, r| {
            let (d, s, n) = (r.arg(0), r.arg(1), r.arg(2));
            let l = wcslen_at(rt, s);
            if n > 0 {
                let k = l.min(n - 1);
                if let Some(b) = rt.mem.read_vec(s, 4 * k as usize) {
                    rt.mem.write(d, &b);
                    rt.mem.write_u32(d + 4 * k, 0);
                }
            }
            r.set_ret(l)
        },
        "strspn" => |rt, r| {
            let (s, a) = (cs(rt, r.arg(0)), cs(rt, r.arg(1)));
            r.set_ret(s.iter().take_while(|c| a.contains(c)).count() as u64)
        },
        "strcspn" => |rt, r| {
            let (s, a) = (cs(rt, r.arg(0)), cs(rt, r.arg(1)));
            r.set_ret(s.iter().take_while(|c| !a.contains(c)).count() as u64)
        },
        "strtok" => |rt, r| tok(rt, r),
        "stpncpy" => |rt, r| {
            let (d, s, n) = (r.arg(0), cs(rt, r.arg(1)), r.arg(2) as usize);
            let k = s.len().min(n);
            let mut b = s[..k].to_vec();
            b.resize(n, 0);
            rt.mem.write(d, &b);
            r.set_ret(d + k as u64)
        },
        "strncasecmp" => |rt, r| {
            let n = r.arg(2) as usize;
            let a: Vec<u8> = cs(rt, r.arg(0)).iter().take(n).map(|c| c.to_ascii_lowercase()).collect();
            let b: Vec<u8> = cs(rt, r.arg(1)).iter().take(n).map(|c| c.to_ascii_lowercase()).collect();
            let mut v = 0i64;
            for i in 0..a.len().max(b.len()).min(n) {
                let (p, q) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
                if p != q {
                    v = p as i64 - q as i64;
                    break;
                }
            }
            r.set_ret(v as u64)
        },
        "strerror" => |rt, r| r.set_ret(rt.guest_str(&errno_text(r.arg(0) as i32 as i64))),
        "tolower" => |_, r| {
            let c = r.arg(0) as i32;
            r.set_ret(if (b'A' as i32..=b'Z' as i32).contains(&c) { c + 32 } else { c } as u32 as u64)
        },
        "toupper" => |_, r| {
            let c = r.arg(0) as i32;
            r.set_ret(if (b'a' as i32..=b'z' as i32).contains(&c) { c - 32 } else { c } as u32 as u64)
        },
        "isalpha" => |_, r| r.set_ret(((r.arg(0) as u32 as u8).is_ascii_alphabetic() && r.arg(0) < 256) as u64 * 1024),
        "isspace" => |_, r| {
            let c = r.arg(0) as u32;
            r.set_ret((c == 32 || (9..=13).contains(&c)) as u64 * 8192)
        },
        "rand" | "random" => |rt, r| r.set_ret(rt.x.rand.lock().unwrap().next() as u64),
        "srand" | "srandom" => |rt, r| rt.x.rand.lock().unwrap().seed(r.arg(0) as u32),
        "time" => |rt, r| {
            let t = unix_now();
            if r.arg(0) != 0 {
                rt.mem.write_u64(r.arg(0), t as u64);
            }
            r.set_ret(t as u64)
        },
        "clock" => |rt, r| r.set_ret(rt.start.elapsed().as_micros() as u64),
        "times" => |rt, r| {
            let ticks = rt.start.elapsed().as_millis() as u64 / 10;
            if r.arg(0) != 0 {
                rt.mem.write(r.arg(0), &[0u8; 32]);
                rt.mem.write_u64(r.arg(0), ticks);
            }
            r.set_ret(ticks)
        },
        "sleep" => |_, r| {
            std::thread::sleep(std::time::Duration::from_secs(r.arg(0) as u32 as u64));
            r.set_ret(0)
        },
        "gmtime_r" | "localtime_r" => |rt, r| {
            let t = rt.mem.read_u64(r.arg(0)) as i64;
            write_tm(rt, r.arg(1), t);
            r.set_ret(r.arg(1))
        },
        "gmtime" | "localtime" => |rt, r| {
            let t = rt.mem.read_u64(r.arg(0)) as i64;
            let buf = rt.guest_str(&"\0".repeat(64));
            write_tm(rt, buf, t);
            r.set_ret(buf)
        },
        "mktime" | "timegm" => |rt, r| {
            let f = read_tm(rt, r.arg(0));
            let t = tm_to_time(&f);
            write_tm(rt, r.arg(0), t);
            r.set_ret(t as u64)
        },
        "strftime" => strftime,
        "wcsftime" => wcsftime,
        "getenv" => |rt, r| {
            let n = String::from_utf8_lossy(&cs(rt, r.arg(0))).into_owned();
            r.set_ret(rt.x.env.lock().unwrap().get(&n).copied().unwrap_or(0))
        },
        "setenv" => |rt, r| {
            let n = String::from_utf8_lossy(&cs(rt, r.arg(0))).into_owned();
            if n.is_empty() || n.contains('=') {
                set_errno(rt, r, sc::EINVAL);
                return r.set_ret(u64::MAX);
            }
            let v = String::from_utf8_lossy(&cs(rt, r.arg(1))).into_owned();
            let mut e = rt.x.env.lock().unwrap();
            if r.arg(2) as u32 != 0 || !e.contains_key(&n) {
                let p = rt.guest_str(&v);
                e.insert(n, p);
            }
            r.set_ret(0)
        },
        "unsetenv" => |rt, r| {
            let n = String::from_utf8_lossy(&cs(rt, r.arg(0))).into_owned();
            rt.x.env.lock().unwrap().remove(&n);
            r.set_ret(0)
        },
        "qsort" => qsort,
        "bsearch" => bsearch,
        // math with pointer or int arguments
        "frexp" => |rt, r| {
            let (m, e) = frexp64(r.xmm_f64(0));
            rt.mem.write_u32(r.arg(0), e as u32);
            r.set_xmm_f64(0, m)
        },
        "frexpf" => |rt, r| {
            let (m, e) = frexp64(r.xmm_f32(0) as f64);
            rt.mem.write_u32(r.arg(0), e as u32);
            r.set_xmm_f32(0, m as f32)
        },
        "modf" => |rt, r| {
            let x = r.xmm_f64(0);
            let ip = x.trunc();
            let fr = if x.is_infinite() { 0f64.copysign(x) } else { x - ip };
            rt.mem.write_u64(r.arg(0), ip.to_bits());
            r.set_xmm_f64(0, fr)
        },
        "modff" => |rt, r| {
            let x = r.xmm_f32(0);
            let ip = x.trunc();
            let fr = if x.is_infinite() { 0f32.copysign(x) } else { x - ip };
            rt.mem.write_u32(r.arg(0), ip.to_bits());
            r.set_xmm_f32(0, fr)
        },
        "scalbnf" | "ldexpf" => |_, r| {
            let v = r.xmm_f32(0) as f64 * 2f64.powi((r.arg(0) as i32).clamp(-2000, 2000));
            r.set_xmm_f32(0, v as f32)
        },
        "cbrtf" => |_, r| {
            let v = r.xmm_f32(0).cbrt();
            r.set_xmm_f32(0, v)
        },
        "feclearexcept" | "fedisableexcept" | "feenableexcept" | "fegetenv" | "fesetenv" | "feraiseexcept"
        | "fesetround" => |_, r| r.set_ret(0),
        // locale
        "setlocale" => |rt, r| {
            if r.arg(1) == 0 {
                return r.set_ret(rt.guest_str("C"));
            }
            let l = String::from_utf8_lossy(&cs(rt, r.arg(1))).into_owned();
            let low = l.to_ascii_lowercase();
            if l.is_empty() || l == "C" || l == "POSIX" {
                r.set_ret(rt.guest_str("C"))
            } else if low.contains("utf-8") || low.contains("utf8") {
                r.set_ret(rt.guest_str(&l))
            } else {
                r.set_ret(0)
            }
        },
        "newlocale" | "__newlocale" => |rt, r| {
            if r.arg(2) != 0 {
                return r.set_ret(r.arg(2));
            }
            r.set_ret(rt.heap_alloc(16, 16))
        },
        "duplocale" | "__duplocale" => |_, r| r.set_ret(r.arg(0)),
        "freelocale" | "__freelocale" => |_, r| r.set_ret(0),
        "uselocale" | "__uselocale" => |rt, r| {
            let mut cur = rt.x.locale.lock().unwrap();
            let old = if *cur == 0 { u64::MAX } else { *cur };
            if r.arg(0) != 0 {
                *cur = r.arg(0);
            }
            r.set_ret(old)
        },
        "nl_langinfo_l" | "__nl_langinfo_l" | "nl_langinfo" => |rt, r| {
            let s = match r.arg(0) {
                14 => "UTF-8",
                0x10000 => ".",
                _ => "",
            };
            r.set_ret(rt.guest_str(s))
        },
        "__ctype_get_mb_cur_max" => |_, r| r.set_ret(6),
        "bindtextdomain" => |_, r| r.set_ret(r.arg(1)),
        "dgettext" => |_, r| r.set_ret(r.arg(1)),
        "gettext" => |_, r| r.set_ret(r.arg(0)),
        "bind_textdomain_codeset" | "textdomain" => |_, r| r.set_ret(0),
        // wide characters
        "wcslen" => |rt, r| r.set_ret(wcslen_at(rt, r.arg(0))),
        "wcscmp" => |rt, r| {
            let (mut a, mut b) = (r.arg(0), r.arg(1));
            loop {
                let (x, y) = (rt.mem.read_u32(a) as i32, rt.mem.read_u32(b) as i32);
                if x != y || x == 0 {
                    return r.set_ret((x.cmp(&y) as i32) as i64 as u64);
                }
                a += 4;
                b += 4;
            }
        },
        "wmemchr" => |rt, r| {
            let (s, c, n) = (r.arg(0), r.arg(1) as u32, r.arg(2));
            for i in 0..n {
                if rt.mem.read_u32(s + 4 * i) == c {
                    return r.set_ret(s + 4 * i);
                }
            }
            r.set_ret(0)
        },
        "wmemcmp" => |rt, r| {
            for i in 0..r.arg(2) {
                let (x, y) = (rt.mem.read_u32(r.arg(0) + 4 * i) as i32, rt.mem.read_u32(r.arg(1) + 4 * i) as i32);
                if x != y {
                    return r.set_ret((x.cmp(&y) as i32) as i64 as u64);
                }
            }
            r.set_ret(0)
        },
        "wmemcpy" | "wmemmove" => |rt, r| {
            if let Some(b) = rt.mem.read_vec(r.arg(1), 4 * r.arg(2) as usize) {
                rt.mem.write(r.arg(0), &b);
            }
            r.set_ret(r.arg(0))
        },
        "wmemset" => |rt, r| {
            for i in 0..r.arg(2) {
                rt.mem.write_u32(r.arg(0) + 4 * i, r.arg(1) as u32);
            }
            r.set_ret(r.arg(0))
        },
        "btowc" => |_, r| {
            let c = r.arg(0) as i32;
            r.set_ret(if (0..0x80).contains(&c) { c as u64 } else { 0xffff_ffff })
        },
        "wctob" => |_, r| {
            let c = r.arg(0) as u32;
            r.set_ret(if c < 0x80 { c as u64 } else { u32::MAX as u64 })
        },
        "mbrtowc" => |rt, r| {
            let (pwc, s, n) = (r.arg(0), r.arg(1), r.arg(2));
            if s == 0 {
                return r.set_ret(0);
            }
            if n == 0 {
                return r.set_ret(-2i64 as u64);
            }
            let b = rt.mem.read_vec(s, n.min(4) as usize).unwrap_or_default();
            match decode(&b) {
                Dec::Ok(c, k) => {
                    if pwc != 0 {
                        rt.mem.write_u32(pwc, c);
                    }
                    r.set_ret(if c == 0 { 0 } else { k as u64 })
                }
                Dec::Incomplete => r.set_ret(-2i64 as u64),
                Dec::Invalid => {
                    set_errno(rt, r, EILSEQ);
                    r.set_ret(-1i64 as u64)
                }
            }
        },
        "wcrtomb" => |rt, r| {
            if r.arg(0) == 0 {
                return r.set_ret(1);
            }
            match encode(r.arg(1) as u32) {
                Some(b) => {
                    rt.mem.write(r.arg(0), &b);
                    r.set_ret(b.len() as u64)
                }
                None => {
                    set_errno(rt, r, EILSEQ);
                    r.set_ret(-1i64 as u64)
                }
            }
        },
        "mbstowcs" => |rt, r| {
            let (n, _, _, err) = to_wide(rt, r.arg(0), r.arg(1), u64::MAX, r.arg(2));
            if err {
                set_errno(rt, r, EILSEQ);
                return r.set_ret(-1i64 as u64);
            }
            if r.arg(0) != 0 && n < r.arg(2) {
                rt.mem.write_u32(r.arg(0) + 4 * n, 0);
            }
            r.set_ret(n)
        },
        "mbsrtowcs" => |rt, r| {
            let (dst, sp, nms, len) = (r.arg(0), r.arg(1), u64::MAX, r.arg(2));
            mbsn(rt, r, dst, sp, nms, len)
        },
        "mbsnrtowcs" => |rt, r| {
            let (dst, sp, nms, len) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
            mbsn(rt, r, dst, sp, nms, len)
        },
        "__unused_mbs" => |rt, r| {
            let (dst, sp, nms, len) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
            let src = rt.mem.read_u64(sp);
            let (n, used, nul, err) = to_wide(rt, dst, src, nms, len);
            if err {
                set_errno(rt, r, EILSEQ);
                return r.set_ret(-1i64 as u64);
            }
            if dst != 0 {
                rt.mem.write_u64(sp, if nul { 0 } else { src + used });
            }
            r.set_ret(n)
        },
        "wcstombs" => |rt, r| {
            let (n, _, _, err) = from_wide(rt, r.arg(0), r.arg(1), u64::MAX, r.arg(2));
            if err {
                set_errno(rt, r, EILSEQ);
                return r.set_ret(-1i64 as u64);
            }
            r.set_ret(n)
        },
        "wcsnrtombs" => |rt, r| {
            // (dst, &src, nwc, len, ps)
            let (dst, sp, nwc, len) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
            let src = rt.mem.read_u64(sp);
            let (n, used, nul, err) = from_wide(rt, dst, src, nwc, len);
            if err {
                set_errno(rt, r, EILSEQ);
                return r.set_ret(-1i64 as u64);
            }
            if dst != 0 {
                rt.mem.write_u64(sp, if nul { 0 } else { src + 4 * used });
            }
            r.set_ret(n)
        },
        "towlower_l" => |_, r| {
            let c = char::from_u32(r.arg(0) as u32).map_or(r.arg(0) as u32, |c| c.to_lowercase().next().unwrap_or(c) as u32);
            r.set_ret(c as u64)
        },
        "towupper_l" => |_, r| {
            let c = char::from_u32(r.arg(0) as u32).map_or(r.arg(0) as u32, |c| c.to_uppercase().next().unwrap_or(c) as u32);
            r.set_ret(c as u64)
        },
        "wctype_l" => |rt, r| {
            let n = String::from_utf8_lossy(&cs(rt, r.arg(0))).into_owned();
            r.set_ret(wc_class(&n))
        },
        "iswctype_l" => |_, r| {
            let ok = char::from_u32(r.arg(0) as u32).map_or(false, |c| wc_is(r.arg(1), c));
            r.set_ret(ok as u64)
        },
        // 16-byte atomics (one global lock; guest memory is plain host memory)
        "__atomic_load_16" => |rt, r| {
            let _g = ATOMIC16.lock().unwrap();
            let (lo, hi) = (rt.mem.read_u64(r.arg(0)), rt.mem.read_u64(r.arg(0) + 8));
            r.gpr[RAX] = lo;
            r.gpr[RDX] = hi;
        },
        "__atomic_store_16" => |rt, r| {
            let _g = ATOMIC16.lock().unwrap();
            rt.mem.write_u64(r.arg(0), r.arg(1));
            rt.mem.write_u64(r.arg(0) + 8, r.arg(2));
        },
        "__atomic_exchange_16" => |rt, r| {
            let _g = ATOMIC16.lock().unwrap();
            let (lo, hi) = (rt.mem.read_u64(r.arg(0)), rt.mem.read_u64(r.arg(0) + 8));
            rt.mem.write_u64(r.arg(0), r.arg(1));
            rt.mem.write_u64(r.arg(0) + 8, r.arg(2));
            r.gpr[RAX] = lo;
            r.gpr[RDX] = hi;
        },
        "__atomic_compare_exchange_16" => |rt, r| {
            // (ptr, expected*, desired_lo, desired_hi, weak, success_order)
            let _g = ATOMIC16.lock().unwrap();
            let (p, e) = (r.arg(0), r.arg(1));
            let cur = (rt.mem.read_u64(p), rt.mem.read_u64(p + 8));
            let exp = (rt.mem.read_u64(e), rt.mem.read_u64(e + 8));
            if cur == exp {
                rt.mem.write_u64(p, r.arg(2));
                rt.mem.write_u64(p + 8, r.arg(3));
                r.set_ret(1)
            } else {
                rt.mem.write_u64(e, cur.0);
                rt.mem.write_u64(e + 8, cur.1);
                r.set_ret(0)
            }
        },
        // transactional-memory entry points: plain loads and copies (no transactions)
        "_ITM_RU1" => |rt, r| r.set_ret(rt.mem.read_vec(r.arg(0), 1).map_or(0, |b| b[0] as u64)),
        "_ITM_RU8" => |rt, r| r.set_ret(rt.mem.read_u64(r.arg(0))),
        "_ITM_memcpyRnWt" | "_ITM_memcpyRtWn" => |rt, r| {
            if let Some(b) = rt.mem.read_vec(r.arg(1), r.arg(2) as usize) {
                rt.mem.write(r.arg(0), &b);
            }
        },
        "_ZGTtnam" | "_ZGTtnwm" => |rt, r| {
            let p = rt.heap_alloc(r.arg(0), 16);
            r.set_ret(p)
        },
        "_ZGTtdlPv" | "_ZGTtdaPv" => |rt, r| rt.heap_free(r.arg(0)),
        _ => return None,
    };
    Some(f)
}

fn mbsn(rt: &Arc<Runtime>, r: &mut Regs, dst: u64, sp: u64, nms: u64, len: u64) {
    let src = rt.mem.read_u64(sp);
    let (n, used, nul, err) = to_wide(rt, dst, src, nms, len);
    if err {
        set_errno(rt, r, EILSEQ);
        return r.set_ret(-1i64 as u64);
    }
    if dst != 0 {
        rt.mem.write_u64(sp, if nul { 0 } else { src + used });
    }
    r.set_ret(n)
}
