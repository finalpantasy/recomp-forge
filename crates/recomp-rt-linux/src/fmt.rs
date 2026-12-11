//! printf and scanf engines (man 3 printf, man 3 scanf) over System V x86-64 variadic arguments.
//! Arguments come from registers and the stack ([`RegArgs`]) or from a `va_list` in guest memory
//! ([`VaList`]); the register save area layout is in the SysV ABI, section 3.5.7.

use crate::regs::*;
use crate::runtime::Runtime;

pub trait Args {
    fn gp(&mut self) -> u64;
    fn fp(&mut self) -> f64;
    /// `long double` (x87 80-bit, memory class), converted to f64.
    fn ld(&mut self) -> f64;
}

pub fn x87_to_f64(lo: u64, se: u16) -> f64 {
    let neg = se & 0x8000 != 0;
    let e = (se & 0x7fff) as i32;
    let v = if e == 0 && lo == 0 {
        0.0
    } else if e == 0x7fff {
        if lo << 1 == 0 { f64::INFINITY } else { f64::NAN }
    } else {
        let k = e - 16383 - 63;
        (lo as f64) * 2f64.powi(k.clamp(-1000, 1000) / 2) * 2f64.powi(k.clamp(-1000, 1000) - k.clamp(-1000, 1000) / 2)
    };
    if neg { -v } else { v }
}

pub fn f64_to_x87(v: f64) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = v.to_bits();
    let sign = (b >> 63) as u16;
    let e = ((b >> 52) & 0x7ff) as i32;
    let m = b & ((1u64 << 52) - 1);
    let (se, mant) = if e == 0 && m == 0 {
        (0u16, 0u64)
    } else if e == 0x7ff {
        (0x7fff, (1u64 << 63) | (m << 11))
    } else if e == 0 {
        // subnormal: value = m * 2^-1074; normalize so bit 63 is set
        let lz = m.leading_zeros() as i32;
        ((-1074 + (63 - lz) + 16383) as u16, m << lz)
    } else {
        ((e - 1023 + 16383) as u16, (1u64 << 63) | (m << 11))
    };
    out[..8].copy_from_slice(&mant.to_le_bytes());
    out[8..10].copy_from_slice(&(se | (sign << 15)).to_le_bytes());
    out
}

pub struct RegArgs<'a> {
    rt: &'a Runtime,
    r: &'a Regs,
    gp: usize,
    fp: usize,
    stack: u64,
}
impl<'a> RegArgs<'a> {
    /// `fixed` = number of named integer-class parameters before the `...`.
    pub fn new(rt: &'a Runtime, r: &'a Regs, fixed: usize) -> Self {
        RegArgs { rt, r, gp: fixed, fp: 0, stack: r.rsp() + 8 }
    }
}
impl Args for RegArgs<'_> {
    fn gp(&mut self) -> u64 {
        if self.gp < 6 {
            self.gp += 1;
            self.r.gpr[ARG_REGS[self.gp - 1]]
        } else {
            let v = self.rt.mem.read_u64(self.stack);
            self.stack += 8;
            v
        }
    }
    fn fp(&mut self) -> f64 {
        if self.fp < 8 {
            self.fp += 1;
            f64::from_bits(self.r.xmm[self.fp - 1][0])
        } else {
            let v = self.rt.mem.read_u64(self.stack);
            self.stack += 8;
            f64::from_bits(v)
        }
    }
    fn ld(&mut self) -> f64 {
        self.stack = (self.stack + 15) & !15;
        let lo = self.rt.mem.read_u64(self.stack);
        let se = self.rt.mem.read_u64(self.stack + 8) as u16;
        self.stack += 16;
        x87_to_f64(lo, se)
    }
}

/// `va_list`: { u32 gp_offset; u32 fp_offset; void *overflow_arg_area; void *reg_save_area }.
pub struct VaList<'a> {
    pub rt: &'a Runtime,
    pub ptr: u64,
}
impl VaList<'_> {
    fn overflow(&mut self, align: u64, size: u64) -> u64 {
        let mut ov = self.rt.mem.read_u64(self.ptr + 8);
        ov = (ov + align - 1) & !(align - 1);
        self.rt.mem.write_u64(self.ptr + 8, ov + size);
        ov
    }
}
impl Args for VaList<'_> {
    fn gp(&mut self) -> u64 {
        let off = self.rt.mem.read_u32(self.ptr);
        if off < 48 {
            let save = self.rt.mem.read_u64(self.ptr + 16);
            self.rt.mem.write_u32(self.ptr, off + 8);
            self.rt.mem.read_u64(save + off as u64)
        } else {
            let a = self.overflow(8, 8);
            self.rt.mem.read_u64(a)
        }
    }
    fn fp(&mut self) -> f64 {
        let off = self.rt.mem.read_u32(self.ptr + 4);
        if off < 176 {
            let save = self.rt.mem.read_u64(self.ptr + 16);
            self.rt.mem.write_u32(self.ptr + 4, off + 16);
            f64::from_bits(self.rt.mem.read_u64(save + off as u64))
        } else {
            let a = self.overflow(8, 8);
            f64::from_bits(self.rt.mem.read_u64(a))
        }
    }
    fn ld(&mut self) -> f64 {
        let a = self.overflow(16, 16);
        x87_to_f64(self.rt.mem.read_u64(a), self.rt.mem.read_u64(a + 8) as u16)
    }
}

// ---- printf --------------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct Spec {
    minus: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: usize,
    prec: Option<usize>,
}

fn pad(out: &mut Vec<u8>, s: &Spec, prefix: &[u8], body: &[u8], zero_ok: bool) {
    let len = prefix.len() + body.len();
    let fill = s.width.saturating_sub(len);
    if s.minus {
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
        out.extend(std::iter::repeat(b' ').take(fill));
    } else if s.zero && zero_ok {
        out.extend_from_slice(prefix);
        out.extend(std::iter::repeat(b'0').take(fill));
        out.extend_from_slice(body);
    } else {
        out.extend(std::iter::repeat(b' ').take(fill));
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
    }
}

fn fmt_e(v: f64, prec: usize, upper: bool, alt: bool) -> String {
    let s = format!("{:.*e}", prec, v);
    let (m, e) = s.split_once('e').unwrap();
    let e: i32 = e.parse().unwrap();
    let mut m = m.to_string();
    if alt && prec == 0 {
        m.push('.');
    }
    format!("{}{}{}{:02}", m, if upper { 'E' } else { 'e' }, if e < 0 { '-' } else { '+' }, e.abs())
}

fn fmt_f(v: f64, prec: usize, alt: bool) -> String {
    let mut s = format!("{:.*}", prec, v);
    if alt && prec == 0 {
        s.push('.');
    }
    s
}

fn fmt_g(v: f64, prec: Option<usize>, upper: bool, alt: bool) -> String {
    let p = match prec {
        None => 6,
        Some(0) => 1,
        Some(p) => p,
    };
    let x: i32 = if v == 0.0 {
        0
    } else {
        let s = format!("{:.*e}", p - 1, v);
        s.split_once('e').unwrap().1.parse().unwrap()
    };
    let mut s = if (p as i32) > x && x >= -4 {
        fmt_f(v, (p as i32 - 1 - x) as usize, alt)
    } else {
        fmt_e(v, p - 1, upper, alt)
    };
    if !alt {
        let (mant, exp) = match s.find(|c| c == 'e' || c == 'E') {
            Some(i) => (s[..i].to_string(), s[i..].to_string()),
            None => (s.clone(), String::new()),
        };
        let mut mant = mant;
        if mant.contains('.') {
            while mant.ends_with('0') {
                mant.pop();
            }
            if mant.ends_with('.') {
                mant.pop();
            }
        }
        s = mant + &exp;
    }
    s
}

fn push_utf8(out: &mut Vec<u8>, c: u32) {
    match char::from_u32(c) {
        Some(ch) => {
            let mut b = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
        }
        None => out.push(b'?'),
    }
}

/// Format `fmt` with `a` as the printf family does; returns the bytes (no NUL).
pub fn format(rt: &Runtime, fmt: &[u8], a: &mut dyn Args) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < fmt.len() {
        let c = fmt[i];
        i += 1;
        if c != b'%' {
            out.push(c);
            continue;
        }
        let mut sp = Spec::default();
        while i < fmt.len() {
            match fmt[i] {
                b'-' => sp.minus = true,
                b'+' => sp.plus = true,
                b' ' => sp.space = true,
                b'#' => sp.alt = true,
                b'0' => sp.zero = true,
                _ => break,
            }
            i += 1;
        }
        if i < fmt.len() && fmt[i] == b'*' {
            let w = a.gp() as i32;
            if w < 0 {
                sp.minus = true;
            }
            sp.width = w.unsigned_abs() as usize;
            i += 1;
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                sp.width = sp.width * 10 + (fmt[i] - b'0') as usize;
                i += 1;
            }
        }
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let p = a.gp() as i32;
                sp.prec = if p < 0 { None } else { Some(p as usize) };
                i += 1;
            } else {
                let mut p = 0;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p * 10 + (fmt[i] - b'0') as usize;
                    i += 1;
                }
                sp.prec = Some(p);
            }
        }
        // length modifier: 0 none, 1 hh, 2 h, 3 l, 4 ll/j/z/t/q, 5 L
        let mut len = 0;
        while i < fmt.len() {
            match fmt[i] {
                b'h' => len = if len == 2 { 1 } else { 2 },
                b'l' => len = if len == 3 { 4 } else { 3 },
                b'q' | b'j' | b'z' | b't' => len = 4,
                b'L' => len = 5,
                _ => break,
            }
            i += 1;
        }
        let Some(&conv) = fmt.get(i) else { break };
        i += 1;
        match conv {
            b'%' => out.push(b'%'),
            b'd' | b'i' => {
                let raw = a.gp();
                let v: i64 = match len {
                    1 => raw as i8 as i64,
                    2 => raw as i16 as i64,
                    0 => raw as i32 as i64,
                    _ => raw as i64,
                };
                let mut digits = if v == 0 && sp.prec == Some(0) { String::new() } else { v.unsigned_abs().to_string() };
                if let Some(p) = sp.prec {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                let sign: &[u8] = if v < 0 { b"-" } else if sp.plus { b"+" } else if sp.space { b" " } else { b"" };
                pad(&mut out, &sp, sign, digits.as_bytes(), sp.prec.is_none());
            }
            b'u' | b'o' | b'x' | b'X' => {
                let raw = a.gp();
                let v: u64 = match len {
                    1 => raw as u8 as u64,
                    2 => raw as u16 as u64,
                    0 => raw as u32 as u64,
                    _ => raw,
                };
                let mut digits = if v == 0 && sp.prec == Some(0) {
                    String::new()
                } else {
                    match conv {
                        b'u' => v.to_string(),
                        b'o' => format!("{v:o}"),
                        b'x' => format!("{v:x}"),
                        _ => format!("{v:X}"),
                    }
                };
                if let Some(p) = sp.prec {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                let mut prefix: &[u8] = b"";
                if sp.alt {
                    if conv == b'o' && !digits.starts_with('0') {
                        digits.insert(0, '0');
                    } else if conv == b'x' && v != 0 {
                        prefix = b"0x";
                    } else if conv == b'X' && v != 0 {
                        prefix = b"0X";
                    }
                }
                pad(&mut out, &sp, prefix, digits.as_bytes(), sp.prec.is_none());
            }
            b'c' => {
                let v = a.gp();
                let mut b = Vec::new();
                if len == 3 {
                    push_utf8(&mut b, v as u32);
                } else {
                    b.push(v as u8);
                }
                pad(&mut out, &sp, b"", &b, false);
            }
            b's' => {
                let p = a.gp();
                let mut b: Vec<u8> = if p == 0 {
                    b"(null)".to_vec()
                } else if len == 3 {
                    let mut v = Vec::new();
                    let mut q = p;
                    loop {
                        let w = rt.mem.read_u32(q);
                        if w == 0 {
                            break;
                        }
                        push_utf8(&mut v, w);
                        q += 4;
                    }
                    v
                } else {
                    rt.mem.cstr(p).unwrap_or_default()
                };
                if let Some(pr) = sp.prec {
                    b.truncate(pr);
                }
                pad(&mut out, &sp, b"", &b, false);
            }
            b'p' => {
                let v = a.gp();
                if v == 0 {
                    pad(&mut out, &sp, b"", b"(nil)", false);
                } else {
                    pad(&mut out, &sp, b"0x", format!("{v:x}").as_bytes(), true);
                }
            }
            b'n' => {
                let p = a.gp();
                match len {
                    1 => rt.mem.write(p, &[out.len() as u8]),
                    2 => rt.mem.write(p, &(out.len() as u16).to_le_bytes()),
                    0 => rt.mem.write_u32(p, out.len() as u32),
                    _ => rt.mem.write_u64(p, out.len() as u64),
                };
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let v = if len == 5 { a.ld() } else { a.fp() };
                let upper = conv.is_ascii_uppercase();
                let neg = v.is_sign_negative() && !v.is_nan();
                let sign: &[u8] = if neg { b"-" } else if sp.plus { b"+" } else if sp.space { b" " } else { b"" };
                let av = v.abs();
                if !av.is_finite() {
                    let s = if av.is_nan() { "nan" } else { "inf" };
                    let s = if upper { s.to_uppercase() } else { s.to_string() };
                    pad(&mut out, &sp, sign, s.as_bytes(), false);
                } else {
                    let body = match conv.to_ascii_lowercase() {
                        b'f' => fmt_f(av, sp.prec.unwrap_or(6), sp.alt),
                        b'e' | b'a' => fmt_e(av, sp.prec.unwrap_or(6), upper, sp.alt),
                        _ => fmt_g(av, sp.prec, upper, sp.alt),
                    };
                    pad(&mut out, &sp, sign, body.as_bytes(), true);
                }
            }
            other => {
                out.push(b'%');
                out.push(other);
            }
        }
    }
    out
}

// ---- number parsing (strtol family and scanf) ---------------------------------------------

/// Parse an integer prefix as strtol does. Returns (negative, magnitude, bytes used, overflowed).
/// `used == 0` means no conversion.
pub fn parse_int(s: &[u8], mut base: u32) -> (bool, u64, usize, bool) {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || (9..=13).contains(&s[i])) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let has_hex = i + 2 < s.len() + 0 && s[i] == b'0' && (s[i + 1] | 0x20) == b'x' && s[i + 2].is_ascii_hexdigit();
    if (base == 0 || base == 16) && has_hex {
        i += 2;
        base = 16;
    } else if base == 0 {
        base = if i < s.len() && s[i] == b'0' { 8 } else { 10 };
    }
    let start = i;
    let mut v: u64 = 0;
    let mut ovf = false;
    while i < s.len() {
        let d = match s[i] {
            c @ b'0'..=b'9' => (c - b'0') as u32,
            c @ b'a'..=b'z' => (c - b'a') as u32 + 10,
            c @ b'A'..=b'Z' => (c - b'A') as u32 + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        match v.checked_mul(base as u64).and_then(|x| x.checked_add(d as u64)) {
            Some(x) => v = x,
            None => ovf = true,
        }
        i += 1;
    }
    if i == start {
        return (false, 0, 0, false);
    }
    (neg, v, i, ovf)
}

/// Length of the longest prefix of `s` (after leading blanks, which count) that is a decimal
/// floating-point number, inf or nan; 0 if none.
pub fn float_prefix(s: &[u8]) -> usize {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || (9..=13).contains(&s[i])) {
        i += 1;
    }
    let st = i;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        i += 1;
    }
    let low: Vec<u8> = s[i..].iter().take(8).map(|c| c.to_ascii_lowercase()).collect();
    if low.starts_with(b"infinity") {
        return i + 8;
    }
    if low.starts_with(b"inf") || low.starts_with(b"nan") {
        return i + 3;
    }
    let ds = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    let mut nd = i - ds;
    if i < s.len() && s[i] == b'.' {
        i += 1;
        let fs = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        nd += i - fs;
    }
    if nd == 0 {
        return 0;
    }
    if i < s.len() && (s[i] | 0x20) == b'e' {
        let mut j = i + 1;
        if j < s.len() && (s[j] == b'+' || s[j] == b'-') {
            j += 1;
        }
        let es = j;
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        if j > es {
            i = j;
        }
    }
    let _ = st;
    i
}

pub fn parse_float(s: &[u8]) -> Option<(f64, usize)> {
    let n = float_prefix(s);
    if n == 0 {
        return None;
    }
    let t = std::str::from_utf8(&s[..n]).ok()?.trim_start();
    let t = t.strip_prefix('+').unwrap_or(t);
    t.parse::<f64>().ok().map(|v| (v, n))
}

// ---- scanf ---------------------------------------------------------------------------------

pub trait Src {
    fn get(&mut self) -> Option<u8>;
    fn unget(&mut self, c: u8);
}

pub struct BytesSrc<'a> {
    pub b: &'a [u8],
    pub pos: usize,
}
impl Src for BytesSrc<'_> {
    fn get(&mut self) -> Option<u8> {
        let c = self.b.get(self.pos).copied();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn unget(&mut self, _c: u8) {
        self.pos -= 1;
    }
}

struct Counting<'a> {
    s: &'a mut dyn Src,
    n: usize,
}
impl Counting<'_> {
    fn get(&mut self) -> Option<u8> {
        let c = self.s.get();
        if c.is_some() {
            self.n += 1;
        }
        c
    }
    fn unget(&mut self, c: u8) {
        self.s.unget(c);
        self.n -= 1;
    }
    fn peek(&mut self) -> Option<u8> {
        let c = self.get()?;
        self.unget(c);
        Some(c)
    }
    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || (9..=13).contains(&c) {
                self.get();
            } else {
                break;
            }
        }
    }
}

/// vfscanf core. Returns the number of assigned items, or -1 when input ends (or fails) before
/// the first conversion with nothing assigned.
pub fn scan(rt: &Runtime, src: &mut dyn Src, fmt: &[u8], a: &mut dyn Args) -> i64 {
    let mut s = Counting { s: src, n: 0 };
    let mut assigned = 0i64;
    let mut i = 0;
    let mut input_failure = false;
    while i < fmt.len() {
        let c = fmt[i];
        i += 1;
        if c == b' ' || (9..=13).contains(&c) {
            s.skip_ws();
            continue;
        }
        if c != b'%' {
            match s.get() {
                Some(x) if x == c => continue,
                Some(x) => {
                    s.unget(x);
                    break;
                }
                None => {
                    input_failure = true;
                    break;
                }
            }
        }
        if fmt.get(i) == Some(&b'%') {
            i += 1;
            s.skip_ws();
            match s.get() {
                Some(b'%') => continue,
                Some(x) => {
                    s.unget(x);
                    break;
                }
                None => {
                    input_failure = true;
                    break;
                }
            }
        }
        let mut suppress = false;
        if fmt.get(i) == Some(&b'*') {
            suppress = true;
            i += 1;
        }
        let mut width = 0usize;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            width = width * 10 + (fmt[i] - b'0') as usize;
            i += 1;
        }
        let maxw = if width == 0 { usize::MAX } else { width };
        let mut len = 0; // 1 hh, 2 h, 3 l, 4 ll, 5 L
        while i < fmt.len() {
            match fmt[i] {
                b'h' => len = if len == 2 { 1 } else { 2 },
                b'l' => len = if len == 3 { 4 } else { 3 },
                b'q' | b'j' | b'z' | b't' => len = 4,
                b'L' => len = 5,
                _ => break,
            }
            i += 1;
        }
        let Some(&conv) = fmt.get(i) else { break };
        i += 1;
        match conv {
            b'n' => {
                if !suppress {
                    let p = a.gp();
                    store_int(rt, p, len, s.n as u64);
                }
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                s.skip_ws();
                let mut buf = Vec::new();
                while buf.len() < maxw {
                    match s.get() {
                        Some(x) if x.is_ascii_alphanumeric() || x == b'+' || x == b'-' => buf.push(x),
                        Some(x) => {
                            s.unget(x);
                            break;
                        }
                        None => break,
                    }
                }
                if buf.is_empty() {
                    input_failure = s.peek().is_none();
                    break;
                }
                let base = match conv {
                    b'd' | b'u' => 10,
                    b'o' => 8,
                    b'x' | b'X' | b'p' => 16,
                    _ => 0,
                };
                let (neg, mag, used, _) = parse_int(&buf, base);
                // give back what the number did not consume
                for &x in buf[used..].iter().rev() {
                    s.unget(x);
                }
                if used == 0 {
                    break;
                }
                if !suppress {
                    let p = a.gp();
                    let v = if neg { mag.wrapping_neg() } else { mag };
                    store_int(rt, p, if conv == b'p' { 4 } else { len }, v);
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                s.skip_ws();
                let mut buf = Vec::new();
                while buf.len() < maxw {
                    match s.get() {
                        Some(x) if x.is_ascii_alphanumeric() || matches!(x, b'+' | b'-' | b'.') => buf.push(x),
                        Some(x) => {
                            s.unget(x);
                            break;
                        }
                        None => break,
                    }
                }
                let n = float_prefix(&buf);
                for &x in buf[n..].iter().rev() {
                    s.unget(x);
                }
                if n == 0 {
                    input_failure = buf.is_empty() && s.peek().is_none();
                    break;
                }
                let v = parse_float(&buf[..n]).map_or(0.0, |x| x.0);
                if !suppress {
                    let p = a.gp();
                    match len {
                        3 => {
                            rt.mem.write_u64(p, v.to_bits());
                        }
                        5 => {
                            rt.mem.write(p, &f64_to_x87(v));
                        }
                        _ => {
                            rt.mem.write_u32(p, (v as f32).to_bits());
                        }
                    }
                    assigned += 1;
                }
            }
            b's' => {
                s.skip_ws();
                let mut buf = Vec::new();
                while buf.len() < maxw {
                    match s.get() {
                        Some(x) if !(x == b' ' || (9..=13).contains(&x)) => buf.push(x),
                        Some(x) => {
                            s.unget(x);
                            break;
                        }
                        None => break,
                    }
                }
                if buf.is_empty() {
                    input_failure = true;
                    break;
                }
                if !suppress {
                    let p = a.gp();
                    buf.push(0);
                    rt.mem.write(p, &buf);
                    assigned += 1;
                }
            }
            b'c' => {
                let n = if width == 0 { 1 } else { width };
                let mut buf = Vec::new();
                for _ in 0..n {
                    match s.get() {
                        Some(x) => buf.push(x),
                        None => break,
                    }
                }
                if buf.len() < n {
                    input_failure = buf.is_empty();
                    break;
                }
                if !suppress {
                    let p = a.gp();
                    rt.mem.write(p, &buf);
                    assigned += 1;
                }
            }
            b'[' => {
                let mut neg = false;
                if fmt.get(i) == Some(&b'^') {
                    neg = true;
                    i += 1;
                }
                let mut set = [false; 256];
                let mut first = true;
                while i < fmt.len() && (fmt[i] != b']' || first) {
                    first = false;
                    if i + 2 < fmt.len() && fmt[i + 1] == b'-' && fmt[i + 2] != b']' {
                        for c in fmt[i]..=fmt[i + 2] {
                            set[c as usize] = true;
                        }
                        i += 3;
                    } else {
                        set[fmt[i] as usize] = true;
                        i += 1;
                    }
                }
                i += 1; // the ]
                let mut buf = Vec::new();
                while buf.len() < maxw {
                    match s.get() {
                        Some(x) if set[x as usize] != neg => buf.push(x),
                        Some(x) => {
                            s.unget(x);
                            break;
                        }
                        None => break,
                    }
                }
                if buf.is_empty() {
                    input_failure = s.peek().is_none();
                    break;
                }
                if !suppress {
                    let p = a.gp();
                    buf.push(0);
                    rt.mem.write(p, &buf);
                    assigned += 1;
                }
            }
            _ => break,
        }
    }
    if assigned == 0 && input_failure { -1 } else { assigned }
}

fn store_int(rt: &Runtime, p: u64, len: i32, v: u64) {
    match len {
        1 => {
            rt.mem.write(p, &[v as u8]);
        }
        2 => {
            rt.mem.write(p, &(v as u16).to_le_bytes());
        }
        3 | 4 | 5 => {
            rt.mem.write_u64(p, v);
        }
        _ => {
            rt.mem.write_u32(p, v as u32);
        }
    }
}
