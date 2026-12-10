//! Function seeds: entry point, symbols, PE x64 `.pdata`, `.eh_frame` FDEs, manifest.

use crate::manifest::Manifest;
use recomp_core::{Addr, Arch, Image, SymbolKind};
use std::collections::HashMap;

pub struct Seeds {
    pub entries: Vec<u64>,
    /// Known code ranges per function entry (from `.pdata` or `.eh_frame`).
    pub ranges: HashMap<u64, Vec<(u64, u64)>>,
    pub names: HashMap<u64, String>,
}

pub fn collect(img: &Image, man: &Manifest) -> Seeds {
    let mut entries = vec![img.entry.0];
    let mut ranges: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    let mut names = HashMap::new();
    for s in &img.symbols {
        if s.kind == SymbolKind::Function && s.addr.0 != 0 {
            entries.push(s.addr.0);
            names.entry(s.addr.0).or_insert_with(|| s.name.clone());
        }
    }
    for (s, e, owner) in pdata(img) {
        ranges.entry(owner).or_default().push((s, e));
        entries.push(owner);
    }
    for (s, e) in eh_frame(img) {
        ranges.entry(s).or_default().push((s, e));
        entries.push(s);
    }
    for (a, n) in &man.functions {
        entries.push(*a);
        if let Some(n) = n {
            names.insert(*a, n.clone());
        }
    }
    entries.sort_unstable();
    entries.dedup();
    Seeds { entries, ranges, names }
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

/// x86-64 RUNTIME_FUNCTION entries as `(start, end, owner)` virtual addresses. A chained
/// entry (UNW_FLAG_CHAININFO) is a fragment of the function its chain ends at (`owner`).
pub fn pdata(img: &Image) -> Vec<(u64, u64, u64)> {
    if img.arch != Arch::X86_64 {
        return Vec::new();
    }
    let Some(sec) = img.sections.iter().find(|s| s.name == ".pdata") else { return Vec::new() };
    let base = img.base.0;
    let mut out = Vec::new();
    for c in sec.data.chunks_exact(12) {
        let (b, e, u) = (u32le(&c[0..4]), u32le(&c[4..8]), u32le(&c[8..12]));
        if e <= b {
            continue;
        }
        let owner = chain_owner(img, b, u);
        out.push((base + b as u64, base + e as u64, base + owner as u64));
    }
    out
}

fn chain_owner(img: &Image, mut begin: u32, mut unwind: u32) -> u32 {
    for _ in 0..16 {
        let Some(h) = img.read(Addr(img.base.0 + unwind as u64), 4) else { return begin };
        let (flags, count) = (h[0] >> 3, h[2] as u64);
        if flags & 4 == 0 {
            return begin;
        }
        let rf = img.base.0 + unwind as u64 + 4 + 2 * ((count + 1) & !1);
        let Some(r) = img.read(Addr(rf), 12) else { return begin };
        begin = u32le(&r[0..4]);
        unwind = u32le(&r[8..12]);
    }
    begin
}

struct Rd<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.d.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn uleb(&mut self) -> Option<u64> {
        let (mut v, mut s) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if s < 64 {
                v |= ((b & 0x7f) as u64) << s;
            }
            s += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut s) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if s < 64 {
                v |= ((b & 0x7f) as i64) << s;
            }
            s += 7;
            if b & 0x80 == 0 {
                if s < 64 && b & 0x40 != 0 {
                    v |= -1i64 << s;
                }
                return Some(v);
            }
        }
    }
    fn cstr(&mut self) -> Option<&'a [u8]> {
        let n = self.d.get(self.p..)?.iter().position(|&b| b == 0)?;
        let s = self.take(n)?;
        self.p += 1;
        Some(s)
    }
}

/// Read a DW_EH_PE-encoded value. `va` is the section's address (for pc-relative values).
fn read_enc(r: &mut Rd, enc: u8, va: u64, ps: usize) -> Option<u64> {
    let field = va + r.p as u64;
    let v = match enc & 0x0f {
        0 => {
            if ps == 8 {
                r.u64()?
            } else {
                r.u32()? as u64
            }
        }
        1 => r.uleb()?,
        2 => r.u16()? as u64,
        3 => r.u32()? as u64,
        4 => r.u64()?,
        9 => r.sleb()? as u64,
        0xa => r.u16()? as i16 as i64 as u64,
        0xb => r.u32()? as i32 as i64 as u64,
        0xc => r.u64()?,
        _ => return None,
    };
    match enc & 0x70 {
        0 => Some(v),
        0x10 => Some(field.wrapping_add(v)),
        _ => None,
    }
}

/// Parse a CIE at `off`; returns the FDE pointer encoding.
fn parse_cie(d: &[u8], off: usize, va: u64, ps: usize) -> Option<u8> {
    let mut r = Rd { d, p: off };
    let len = r.u32()?;
    let idw = if len == 0xffff_ffff {
        r.u64()?;
        8
    } else {
        4
    };
    r.p += idw;
    let ver = r.u8()?;
    let aug = r.cstr()?;
    if aug.windows(2).any(|w| w == b"eh") {
        r.p += ps;
    }
    r.uleb()?;
    r.sleb()?;
    if ver == 1 {
        r.u8()?;
    } else {
        r.uleb()?;
    }
    let mut enc = 0u8;
    if aug.first() == Some(&b'z') {
        r.uleb()?;
        for &c in &aug[1..] {
            match c {
                b'R' => enc = r.u8()?,
                b'L' => {
                    r.u8()?;
                }
                b'P' => {
                    let pe = r.u8()?;
                    read_enc(&mut r, pe & 0x7f, va, ps)?;
                }
                b'S' | b'B' => {}
                _ => return None,
            }
        }
    }
    Some(enc)
}

/// `[start, end)` of every FDE in `.eh_frame`.
pub fn eh_frame(img: &Image) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if let Some(sec) = img.sections.iter().find(|s| s.name == ".eh_frame") {
        walk_eh(&sec.data, sec.vaddr.0, img.arch.pointer_size(), &mut out);
    }
    out
}

fn walk_eh(d: &[u8], va: u64, ps: usize, out: &mut Vec<(u64, u64)>) -> Option<()> {
    let mut cies: HashMap<usize, Option<u8>> = HashMap::new();
    let mut pos = 0usize;
    while pos + 4 <= d.len() {
        let mut r = Rd { d, p: pos };
        let len32 = r.u32()?;
        if len32 == 0 {
            break;
        }
        let (len, idw) = if len32 == 0xffff_ffff { (r.u64()?, 8) } else { (len32 as u64, 4) };
        let body = r.p;
        let end = body.checked_add(usize::try_from(len).ok()?)?;
        let id = if idw == 8 { r.u64()? } else { r.u32()? as u64 };
        if id != 0 {
            if let Some(cie) = body.checked_sub(id as usize) {
                let enc = *cies.entry(cie).or_insert_with(|| parse_cie(d, cie, va, ps));
                if let Some(enc) = enc {
                    if let (Some(s), Some(n)) = (read_enc(&mut r, enc, va, ps), read_enc(&mut r, enc & 0x0f, va, ps)) {
                        if n > 0 {
                            out.push((s, s.wrapping_add(n)));
                        }
                    }
                }
            }
        }
        pos = end;
    }
    Some(())
}
