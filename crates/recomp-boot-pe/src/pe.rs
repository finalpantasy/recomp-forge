//! Minimal PE32+ reader: headers, sections, imports, exports, TLS directory (PE/COFF spec).
use anyhow::{bail, Context, Result};

#[derive(Clone, Debug)]
pub struct Section {
    #[allow(dead_code)]
    pub name: String,
    pub rva: u32,
    pub vsize: u32,
    pub raw_off: u32,
    pub raw_size: u32,
    pub chars: u32,
}

impl Section {
    pub fn exec(&self) -> bool {
        self.chars & 0x2000_0000 != 0
    }
}

#[derive(Clone, Debug)]
pub enum ImportRef {
    Name(String),
    Ordinal(u16),
}

#[derive(Clone, Debug)]
pub struct Import {
    pub dll: String,
    pub what: ImportRef,
    /// RVA of the IAT slot to fill
    pub slot: u32,
}

impl Import {
    pub fn label(&self) -> String {
        match &self.what {
            ImportRef::Name(n) => format!("{}!{n}", self.dll),
            ImportRef::Ordinal(o) => format!("{}!#{o}", self.dll),
        }
    }
}

pub struct Pe<'a> {
    pub data: &'a [u8],
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_rva: u32,
    pub stack_reserve: u64,
    pub subsystem: u16,
    pub dirs: Vec<(u32, u32)>,
    pub sections: Vec<Section>,
}

fn u16_at(d: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(d.get(o..o + 2).context("truncated PE")?.try_into()?))
}
fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(d.get(o..o + 4).context("truncated PE")?.try_into()?))
}
fn u64_at(d: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(d.get(o..o + 8).context("truncated PE")?.try_into()?))
}

impl<'a> Pe<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Pe<'a>> {
        if data.get(0..2) != Some(b"MZ") {
            bail!("not a PE (no MZ)");
        }
        let nt = u32_at(data, 0x3c)? as usize;
        if data.get(nt..nt + 4) != Some(b"PE\0\0") {
            bail!("not a PE (no PE signature)");
        }
        let fh = nt + 4;
        let machine = u16_at(data, fh)?;
        if machine != 0x8664 {
            bail!("machine {machine:#x} is not x86-64");
        }
        let nsec = u16_at(data, fh + 2)? as usize;
        let opt_size = u16_at(data, fh + 16)? as usize;
        let oh = fh + 20;
        if u16_at(data, oh)? != 0x20b {
            bail!("not PE32+");
        }
        let ndirs = u32_at(data, oh + 108)?.min(16) as usize;
        let mut dirs = Vec::new();
        for i in 0..ndirs {
            dirs.push((u32_at(data, oh + 112 + i * 8)?, u32_at(data, oh + 116 + i * 8)?));
        }
        dirs.resize(16, (0, 0));
        let mut sections = Vec::new();
        let sh = oh + opt_size;
        for i in 0..nsec {
            let s = sh + i * 40;
            let raw = data.get(s..s + 8).context("truncated section table")?;
            let name = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
            sections.push(Section {
                name,
                vsize: u32_at(data, s + 8)?,
                rva: u32_at(data, s + 12)?,
                raw_size: u32_at(data, s + 16)?,
                raw_off: u32_at(data, s + 20)?,
                chars: u32_at(data, s + 36)?,
            });
        }
        Ok(Pe {
            data,
            entry_rva: u32_at(data, oh + 16)?,
            image_base: u64_at(data, oh + 24)?,
            size_of_image: u32_at(data, oh + 56)?,
            size_of_headers: u32_at(data, oh + 60)?,
            subsystem: u16_at(data, oh + 68)?,
            stack_reserve: u64_at(data, oh + 72)?,
            dirs,
            sections,
        })
    }

    /// File offset of an RVA.
    pub fn off(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        self.sections.iter().find_map(|s| {
            let span = s.vsize.max(s.raw_size);
            (rva >= s.rva && rva < s.rva + span && rva - s.rva < s.raw_size).then(|| (s.raw_off + rva - s.rva) as usize)
        })
    }

    fn cstr(&self, rva: u32) -> Result<String> {
        let o = self.off(rva).context("string RVA outside the file")?;
        let end = self.data[o..].iter().position(|&b| b == 0).context("unterminated string")?;
        Ok(String::from_utf8_lossy(&self.data[o..o + end]).into_owned())
    }

    pub fn imports(&self) -> Result<Vec<Import>> {
        let (rva, size) = self.dirs[1];
        let mut out = Vec::new();
        if rva == 0 || size == 0 {
            return Ok(out);
        }
        let mut d = rva;
        loop {
            let o = self.off(d).context("import descriptor outside the file")?;
            let oft = u32_at(self.data, o)?;
            let name = u32_at(self.data, o + 12)?;
            let ft = u32_at(self.data, o + 16)?;
            if oft == 0 && name == 0 && ft == 0 {
                break;
            }
            let dll = self.cstr(name)?;
            let lookup = if oft != 0 { oft } else { ft };
            let mut i = 0u32;
            loop {
                let to = self.off(lookup + i * 8).context("import thunk outside the file")?;
                let t = u64_at(self.data, to)?;
                if t == 0 {
                    break;
                }
                let what = if t & (1 << 63) != 0 {
                    ImportRef::Ordinal(t as u16)
                } else {
                    ImportRef::Name(self.cstr(t as u32 + 2)?)
                };
                out.push(Import { dll: dll.clone(), what, slot: ft + i * 8 });
                i += 1;
            }
            d += 20;
        }
        Ok(out)
    }

    /// (name, rva) of every named export that is not a forwarder.
    pub fn exports(&self) -> Result<Vec<(String, u32)>> {
        let (rva, size) = self.dirs[0];
        let mut out = Vec::new();
        if rva == 0 {
            return Ok(out);
        }
        let o = self.off(rva).context("export directory outside the file")?;
        let nfun = u32_at(self.data, o + 20)?;
        let nnames = u32_at(self.data, o + 24)?;
        let funs = u32_at(self.data, o + 28)?;
        let names = u32_at(self.data, o + 32)?;
        let ords = u32_at(self.data, o + 36)?;
        for i in 0..nnames {
            let nrva = u32_at(self.data, self.off(names + i * 4).context("export names")?)?;
            let ord = u16_at(self.data, self.off(ords + i * 2).context("export ordinals")?)? as u32;
            if ord >= nfun {
                continue;
            }
            let f = u32_at(self.data, self.off(funs + ord * 4).context("export functions")?)?;
            if f >= rva && f < rva + size {
                continue; // forwarder
            }
            out.push((self.cstr(nrva)?, f));
        }
        Ok(out)
    }
}

// ---- exception tables (x64 unwind data, C scope tables, GCC LSDAs) ----------------------------

use std::collections::{BTreeMap, BTreeSet};

/// Where guest code can be entered in the middle of a function, found from the PE's own exception
/// tables: landing pads of C++ and `__try/__except` (what the unwinder jumps to), the funclets the
/// handlers call (filters, `__finally` blocks), and the instruction after each call to `setjmp`.
#[derive(Default, Debug)]
pub struct Pads {
    /// landing pad (or setjmp return) address -> entry address of the function that contains it
    pub landing: BTreeMap<u64, u64>,
    /// addresses handlers call as functions (filter expressions, termination handlers)
    pub funclets: BTreeSet<u64>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Personality {
    CScope,
    Gcc,
}

fn uleb(d: &[u8], p: &mut usize) -> Option<u64> {
    let (mut v, mut s) = (0u64, 0);
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as u64) << s;
        s += 7;
        if b & 0x80 == 0 {
            return Some(v);
        }
        if s > 63 {
            return None;
        }
    }
}

fn sleb(d: &[u8], p: &mut usize) -> Option<i64> {
    let (mut v, mut s) = (0i64, 0);
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as i64) << s;
        s += 7;
        if b & 0x80 == 0 {
            if s < 64 && b & 0x40 != 0 {
                v |= -1i64 << s;
            }
            return Some(v);
        }
        if s > 63 {
            return None;
        }
    }
}

/// A DWARF EH pointer-encoded value (absolute formats only; that is all call-site tables use).
fn enc_val(d: &[u8], p: &mut usize, enc: u8) -> Option<u64> {
    let take = |p: &mut usize, n: usize| -> Option<u64> {
        let b = d.get(*p..*p + n)?;
        *p += n;
        let mut a = [0u8; 8];
        a[..n].copy_from_slice(b);
        Some(u64::from_le_bytes(a))
    };
    Some(match enc & 0x0f {
        0x00 | 0x04 => take(p, 8)?,
        0x01 => uleb(d, p)?,
        0x02 => take(p, 2)?,
        0x03 => take(p, 4)?,
        0x09 => sleb(d, p)? as u64,
        0x0a => take(p, 2)? as u16 as i16 as i64 as u64,
        0x0b => take(p, 4)? as u32 as i32 as i64 as u64,
        0x0c => take(p, 8)?,
        _ => return None,
    })
}

impl<'a> Pe<'a> {
    /// (begin, end, unwind info) RVAs from the exception directory.
    pub fn runtime_functions(&self) -> Vec<(u32, u32, u32)> {
        let (rva, size) = self.dirs[3];
        let mut out = Vec::new();
        let Some(o) = self.off(rva) else { return out };
        for i in 0..(size / 12) as usize {
            let (Ok(b), Ok(e), Ok(u)) = (u32_at(self.data, o + i * 12), u32_at(self.data, o + i * 12 + 4), u32_at(self.data, o + i * 12 + 8)) else { break };
            out.push((b, e, u));
        }
        out
    }

    /// RVAs of well-known handler functions, from the COFF symbol table when it is present.
    fn handler_symbols(&self) -> BTreeMap<u32, Personality> {
        let mut out = BTreeMap::new();
        let nt = u32_at(self.data, 0x3c).unwrap_or(0) as usize;
        let (Ok(ptr), Ok(n)) = (u32_at(self.data, nt + 4 + 8), u32_at(self.data, nt + 4 + 12)) else { return out };
        let (ptr, n) = (ptr as usize, n as usize);
        if ptr == 0 || n == 0 {
            return out;
        }
        let strs = ptr + n * 18;
        let mut i = 0;
        while i < n {
            let o = ptr + i * 18;
            let Some(e) = self.data.get(o..o + 18) else { break };
            let name = if e[..4] == [0, 0, 0, 0] {
                let off = u32::from_le_bytes(e[4..8].try_into().unwrap()) as usize;
                self.data.get(strs + off..).map(|s| s.iter().take_while(|&&b| b != 0).cloned().collect::<Vec<_>>()).unwrap_or_default()
            } else {
                e[..8].iter().take_while(|&&b| b != 0).cloned().collect()
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let value = u32::from_le_bytes(e[8..12].try_into().unwrap());
            let sec = i16::from_le_bytes(e[12..14].try_into().unwrap());
            let kind = match name.as_str() {
                "__C_specific_handler" => Some(Personality::CScope),
                "__gxx_personality_seh0" | "__gcc_personality_seh0" | "_GCC_specific_handler" => Some(Personality::Gcc),
                _ => None,
            };
            if let (Some(k), true) = (kind, sec > 0) {
                if let Some(s) = self.sections.get(sec as usize - 1) {
                    out.insert(s.rva + value, k);
                }
            }
            i += 1 + e[17] as usize;
        }
        out
    }

    /// The import a handler thunk (`jmp [rip+disp]`) forwards to.
    fn thunk_import(&self, rva: u32, imports: &[Import]) -> Option<String> {
        let o = self.off(rva)?;
        let b = self.data.get(o..o + 6)?;
        if b[0] != 0xff || b[1] != 0x25 {
            return None;
        }
        let slot = (rva as i64 + 6 + i32::from_le_bytes(b[2..6].try_into().ok()?) as i64) as u32;
        imports.iter().find(|i| i.slot == slot).and_then(|i| if let ImportRef::Name(n) = &i.what { Some(n.clone()) } else { None })
    }

    pub fn pads(&self) -> Result<Pads> {
        let mut out = Pads::default();
        let imports = self.imports().unwrap_or_default();
        let syms = self.handler_symbols();
        let base = self.image_base;
        for (begin, end, uinfo) in self.runtime_functions() {
            let Some(mut o) = self.off(uinfo) else { continue };
            let Some(&head) = self.data.get(o) else { continue };
            let flags = head >> 3;
            if flags & 4 != 0 || flags & 3 == 0 {
                continue; // chained, or no handler
            }
            let ncodes = *self.data.get(o + 2).unwrap_or(&0) as usize;
            o += 4 + ((ncodes + 1) & !1) * 2;
            let Ok(handler) = u32_at(self.data, o) else { continue };
            let data_rva = uinfo + (o as u32 - self.off(uinfo).unwrap() as u32) + 4;
            let kind = syms.get(&handler).copied().or_else(|| match self.thunk_import(handler, &imports).as_deref() {
                Some("__C_specific_handler") => Some(Personality::CScope),
                Some("__gxx_personality_seh0") | Some("__gcc_personality_seh0") | Some("_GCC_specific_handler") => Some(Personality::Gcc),
                _ => None,
            });
            if std::env::var_os("PE_DEBUG").is_some() {
                eprintln!("fn {begin:#x} handler {handler:#x} kind {kind:?} data {data_rva:#x}");
            }
            let Some(kind) = kind else { continue };
            let Some(d) = self.off(data_rva) else { continue };
            let fnva = base + begin as u64;
            match kind {
                Personality::CScope => {
                    let n = u32_at(self.data, d)? as usize;
                    for i in 0..n.min(4096) {
                        let (Ok(b), Ok(e), Ok(h), Ok(j)) = (u32_at(self.data, d + 4 + i * 16), u32_at(self.data, d + 8 + i * 16), u32_at(self.data, d + 12 + i * 16), u32_at(self.data, d + 16 + i * 16)) else { break };
                        if b >= e || b < begin.saturating_sub(0x10000) || e > end.saturating_add(0x100000) {
                            break; // not a scope table
                        }
                        if j != 0 {
                            out.landing.insert(base + j as u64, fnva);
                        }
                        if h > 1 && self.off(h).is_some() {
                            out.funclets.insert(base + h as u64);
                        }
                    }
                }
                Personality::Gcc => {
                    // clang emits the LSDA inline in the handler data (it starts with the 0xff "no LPStart" byte);
                    // gcc emits a 4-byte image-relative pointer to it
                    let lo = if self.data.get(d) == Some(&0xff) { d } else {
                        let lsda = u32_at(self.data, d)?;
                        let Some(lo) = self.off(lsda) else { continue };
                        lo
                    };
                    let l = &self.data[lo..(lo + 0x10000).min(self.data.len())];
                    let mut p = 0;
                    let lpe = l.get(p).copied().unwrap_or(0xff);
                    p += 1;
                    let lpstart = if lpe != 0xff { enc_val(l, &mut p, lpe).unwrap_or(0) } else { 0 };
                    let _ = lpstart; // landing pads are relative to the function start
                    let tte = l.get(p).copied().unwrap_or(0xff);
                    p += 1;
                    if tte != 0xff {
                        let _ = uleb(l, &mut p);
                    }
                    let cse = l.get(p).copied().unwrap_or(0xff);
                    p += 1;
                    let Some(cslen) = uleb(l, &mut p) else { continue };
                    let stop = p + cslen as usize;
                    while p < stop {
                        let (Some(_start), Some(_len), Some(lp), Some(_act)) = (enc_val(l, &mut p, cse), enc_val(l, &mut p, cse), enc_val(l, &mut p, cse), uleb(l, &mut p)) else { break };
                        if lp != 0 {
                            out.landing.insert(fnva + lp, fnva);
                        }
                    }
                }
            }
        }
        // the instruction after every `call [__imp_setjmp]` is where longjmp lands
        let setjmps: BTreeSet<u32> = imports
            .iter()
            .filter(|i| matches!(&i.what, ImportRef::Name(n) if matches!(n.as_str(), "setjmp" | "_setjmp" | "_setjmpex" | "__intrinsic_setjmp" | "__intrinsic_setjmpex")))
            .map(|i| i.slot)
            .collect();
        if !setjmps.is_empty() {
            let funcs = self.runtime_functions();
            let mut thunks = BTreeSet::new();
            for s in self.sections.iter().filter(|s| s.exec()) {
                let o = s.raw_off as usize;
                let Some(code) = self.data.get(o..o + s.raw_size.min(s.vsize) as usize) else { continue };
                for i in 0..code.len().saturating_sub(6) {
                    if code[i] == 0xff && code[i + 1] == 0x25 {
                        let rva = s.rva + i as u32 + 6;
                        let slot = (rva as i64 + i32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap()) as i64) as u32;
                        if setjmps.contains(&slot) {
                            thunks.insert(s.rva + i as u32);
                        }
                    }
                }
            }
            for s in self.sections.iter().filter(|s| s.exec()) {
                let o = s.raw_off as usize;
                let Some(code) = self.data.get(o..o + s.raw_size.min(s.vsize) as usize) else { continue };
                for i in 0..code.len().saturating_sub(6) {
                    let rva = s.rva + i as u32 + if code[i] == 0xe8 { 5 } else { 6 };
                    let hit = if code[i] == 0xff && code[i + 1] == 0x15 {
                        let slot = (rva as i64 + i32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap()) as i64) as u32;
                        setjmps.contains(&slot)
                    } else if code[i] == 0xe8 {
                        let t = (rva as i64 + i32::from_le_bytes(code[i + 1..i + 5].try_into().unwrap()) as i64) as u32;
                        thunks.contains(&t)
                    } else {
                        false
                    };
                    {
                        if hit {
                            let f = funcs.iter().find(|f| rva >= f.0 && rva < f.1).map(|f| base + f.0 as u64).unwrap_or(0);
                            out.landing.insert(base + rva as u64, f);
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}
