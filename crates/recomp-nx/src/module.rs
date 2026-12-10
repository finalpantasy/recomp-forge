//! NSO and NRO parsing into a common [`Module`].

use crate::{rd_u32, rd_u64, sha256};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Nso,
    Nro,
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub name: &'static str,
    pub mem_off: u32,
    pub data: Vec<u8>,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct DynInfo {
    pub strtab: Option<u64>,
    pub symtab: Option<u64>,
    pub strsz: u64,
    pub hash: Option<u64>,
    pub gnu_hash: Option<u64>,
    pub rela: Option<(u64, u64)>,
    pub jmprel: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DynSymbol {
    pub name: String,
    /// Offset from the module base (0 for imports).
    pub value: u64,
    pub size: u64,
    pub imported: bool,
    pub exported: bool,
    /// ELF symbol type (2 = function, 1 = object).
    pub sym_type: u8,
    pub bind: u8,
    pub shndx: u16,
}

#[derive(Debug, Clone)]
pub struct Module {
    pub kind: Kind,
    pub segments: Vec<Segment>,
    pub bss_off: u32,
    pub bss_size: u32,
    pub build_id: [u8; 32],
    pub name: Option<String>,
    pub flags: u32,
    pub mod0_off: Option<u32>,
    /// (offset, size) from the module base.
    pub dynamic: Option<(u32, u32)>,
    pub eh_frame_hdr: Option<(u32, u32)>,
    pub dynstr: Option<(u32, u32)>,
    pub dynsym: Option<(u32, u32)>,
    pub dyn_info: DynInfo,
    pub warnings: Vec<String>,
    /// NRO asset section entries: (name, offset in file, size).
    pub assets: Vec<(String, u64, u64)>,
}

#[derive(Debug, Clone, Copy)]
pub struct LoadOpts {
    /// Fail when a segment flagged for hash checking does not match.
    pub verify: bool,
}
impl Default for LoadOpts {
    fn default() -> Self {
        LoadOpts { verify: true }
    }
}

const MAX_IMAGE: u64 = 1 << 28;

pub fn is_nso(b: &[u8]) -> bool {
    b.get(0..4) == Some(b"NSO0")
}
pub fn is_nro(b: &[u8]) -> bool {
    b.get(0x10..0x14) == Some(b"NRO0")
}

impl Module {
    pub fn from_bytes(b: &[u8], opts: LoadOpts) -> Result<Module> {
        if is_nso(b) {
            Self::parse_nso(b, opts)
        } else if is_nro(b) {
            Self::parse_nro(b)
        } else {
            bail!("not an NSO0 or NRO0 file")
        }
    }

    fn parse_nso(b: &[u8], opts: LoadOpts) -> Result<Module> {
        ensure!(b.len() >= 0x100, "NSO header truncated");
        let flags = rd_u32(b, 0xC).unwrap();
        let mut warnings = Vec::new();
        if flags & !0x3f != 0 {
            warnings.push(format!("unknown NSO flag bits {:#x} ignored", flags & !0x3f));
        }
        let names = ["text", "rodata", "data"].map(|n| match n {
            "text" => ".text",
            "rodata" => ".rodata",
            _ => ".data",
        });
        let mut segments = Vec::new();
        for i in 0..3 {
            let h = 0x10 + 0x10 * i;
            let file_off = rd_u32(b, h).unwrap() as usize;
            let mem_off = rd_u32(b, h + 4).unwrap();
            let size = rd_u32(b, h + 8).unwrap() as usize;
            let csize = rd_u32(b, 0x60 + 4 * i).unwrap() as usize;
            let compressed = flags & (1 << i) != 0;
            let check = flags & (1 << (3 + i)) != 0;
            ensure!(size as u64 <= MAX_IMAGE, "segment {i} too large");
            // LZ4 cannot expand more than about 255:1; refuse absurd claims before allocating.
            ensure!(!compressed || size <= csize.saturating_mul(255).saturating_add(64), "segment {i} size is implausible for its compressed size");
            let data = if compressed {
                let raw = b
                    .get(file_off..file_off.saturating_add(csize))
                    .with_context(|| format!("segment {i} compressed data out of range"))?;
                lz4_flex::block::decompress(raw, size)
                    .map_err(|e| anyhow::anyhow!("segment {i} LZ4 failure: {e}"))?
            } else {
                b.get(file_off..file_off.saturating_add(size))
                    .with_context(|| format!("segment {i} data out of range"))?
                    .to_vec()
            };
            ensure!(data.len() == size, "segment {i} decompressed to {} bytes, header says {size}", data.len());
            let digest = sha256(&data);
            let want = &b[0xA0 + 0x20 * i..0xC0 + 0x20 * i];
            if digest != want {
                let msg = format!("segment {i} ({}) SHA-256 does not match header", names[i]);
                if check && opts.verify {
                    bail!(msg);
                }
                warnings.push(if check { msg } else { format!("{msg} (hash check flag not set)") });
            }
            segments.push(Segment { name: names[i], mem_off, data, sha256: digest });
        }
        let bss_size = rd_u32(b, 0x3C).unwrap();
        let mut build_id = [0u8; 32];
        build_id.copy_from_slice(&b[0x40..0x60]);
        let ro_off = segments[1].mem_off;
        let rel = |o: usize| -> Option<(u32, u32)> {
            let (off, sz) = (rd_u32(b, o)?, rd_u32(b, o + 4)?);
            if sz == 0 { None } else { Some((ro_off.checked_add(off)?, sz)) }
        };
        let mut m = Module {
            kind: Kind::Nso,
            segments,
            bss_off: 0,
            bss_size,
            build_id,
            name: None,
            flags,
            mod0_off: None,
            dynamic: None,
            eh_frame_hdr: None,
            dynstr: rel(0x90),
            dynsym: rel(0x98),
            dyn_info: DynInfo::default(),
            warnings,
            assets: Vec::new(),
        };
        m.finish()?;
        Ok(m)
    }

    fn parse_nro(b: &[u8]) -> Result<Module> {
        ensure!(b.len() >= 0x80, "NRO header truncated");
        let flags = rd_u32(b, 0x1C).unwrap();
        let size = rd_u32(b, 0x18).unwrap() as usize;
        let mut warnings = Vec::new();
        let mut segments = Vec::new();
        for (i, n) in [".text", ".rodata", ".data"].into_iter().enumerate() {
            let off = rd_u32(b, 0x20 + 8 * i).unwrap();
            let sz = rd_u32(b, 0x24 + 8 * i).unwrap();
            ensure!(sz as u64 <= MAX_IMAGE, "segment {i} too large");
            let data = b
                .get(off as usize..(off as usize).saturating_add(sz as usize))
                .with_context(|| format!("NRO segment {i} out of range"))?
                .to_vec();
            segments.push(Segment { name: n, mem_off: off, sha256: sha256(&data), data });
        }
        let mut build_id = [0u8; 32];
        build_id.copy_from_slice(&b[0x40..0x60]);
        let mut assets = Vec::new();
        if size > 0 && b.len() >= size + 0x38 && &b[size..size + 4] == b"ASET" {
            let a = size;
            for (i, n) in ["icon", "nacp", "romfs"].into_iter().enumerate() {
                let off = rd_u64(b, a + 8 + 16 * i).unwrap();
                let sz = rd_u64(b, a + 16 + 16 * i).unwrap();
                if sz != 0 {
                    assets.push((n.to_string(), a as u64 + off, sz));
                }
            }
        } else if size > 0 && b.len() > size {
            warnings.push("trailing data after NRO without ASET header".into());
        }
        let mut m = Module {
            kind: Kind::Nro,
            segments,
            bss_off: 0,
            bss_size: rd_u32(b, 0x38).unwrap(),
            build_id,
            name: None,
            flags,
            mod0_off: None,
            dynamic: None,
            eh_frame_hdr: None,
            dynstr: None,
            dynsym: None,
            dyn_info: DynInfo::default(),
            warnings,
            assets,
        };
        m.finish()?;
        Ok(m)
    }

    /// End of the initialized image (start of .bss).
    pub fn data_end(&self) -> u32 {
        self.segments.last().map(|s| s.mem_off + s.data.len() as u32).unwrap_or(0)
    }

    /// Flat memory image from module offset 0 up to the end of .data.
    pub fn mem(&self) -> Vec<u8> {
        let mut v = vec![0u8; self.data_end() as usize];
        for s in &self.segments {
            v[s.mem_off as usize..s.mem_off as usize + s.data.len()].copy_from_slice(&s.data);
        }
        v
    }

    fn finish(&mut self) -> Result<()> {
        let mut end = 0u64;
        for s in &self.segments {
            ensure!(s.mem_off as u64 >= end, "segments overlap or are out of order");
            end = s.mem_off as u64 + s.data.len() as u64;
        }
        ensure!(end + self.bss_size as u64 <= MAX_IMAGE, "image too large");
        self.bss_off = end as u32;
        let mem = self.mem();
        // MOD0: the text segment word at +4 is the offset of the MOD0 header.
        if let Some(mo) = rd_u32(&mem, 4).map(|v| v as usize) {
            if mem.get(mo..mo + 4) == Some(b"MOD0") {
                self.mod0_off = Some(mo as u32);
                let f = |i: usize| rd_u32(&mem, mo + 4 + 4 * i).map(|v| v as i32 as i64);
                let at = |rel: i64| (mo as i64 + rel).try_into().ok().filter(|&x: &u64| x <= mem.len() as u64);
                if let (Some(d), Some(bs), Some(be), Some(es), Some(ee)) = (f(0), f(1), f(2), f(3), f(4)) {
                    if let Some(da) = at(d) {
                        self.dynamic = Some((da as u32, 0));
                    }
                    if let (Some(a), Some(z)) = (at(bs), at(be)) {
                        if z >= a && a as u32 != self.bss_off {
                            self.warnings.push(format!("MOD0 .bss start {a:#x} differs from end of .data {:#x}", self.bss_off));
                        }
                    }
                    if let (Some(a), Some(z)) = (at(es), at(ee)) {
                        if z > a {
                            self.eh_frame_hdr = Some((a as u32, (z - a) as u32));
                        }
                    }
                }
            } else {
                self.warnings.push("no MOD0 header found".into());
            }
        }
        if let Some((off, _)) = self.dynamic {
            let mut p = off as usize;
            let mut di = DynInfo::default();
            let (mut relasz, mut pltsz) = (0, 0);
            let mut n = 0;
            while let (Some(tag), Some(val)) = (rd_u64(&mem, p), rd_u64(&mem, p + 8)) {
                n += 1;
                match tag {
                    0 => break,
                    2 => pltsz = val,
                    4 => di.hash = Some(val),
                    5 => di.strtab = Some(val),
                    6 => di.symtab = Some(val),
                    7 => di.rela = Some((val, 0)),
                    8 => relasz = val,
                    10 => di.strsz = val,
                    0x6fff_fef5 => di.gnu_hash = Some(val),
                    23 => di.jmprel = Some((val, 0)),
                    _ => {}
                }
                p += 16;
            }
            self.dynamic = Some((off, n * 16));
            di.rela = di.rela.map(|(a, _)| (a, relasz));
            di.jmprel = di.jmprel.map(|(a, _)| (a, pltsz));
            self.dyn_info = di;
            self.resolve_dynsym(&mem);
        }
        Ok(())
    }

    fn resolve_dynsym(&mut self, mem: &[u8]) {
        let di = self.dyn_info.clone();
        if self.dynstr.is_none() {
            if let Some(s) = di.strtab {
                let sz = if di.strsz > 0 { di.strsz } else { 0 };
                self.dynstr = Some((s as u32, sz as u32));
            }
        }
        if let Some(sym) = di.symtab {
            let header_sz = self.dynsym.map(|d| d.1).unwrap_or(0);
            let sz = if header_sz > 0 {
                header_sz as u64
            } else if let Some(h) = di.hash {
                rd_u32(mem, h as usize + 4).map(|n| n as u64 * 24).unwrap_or(0)
            } else if let Some(n) = di.gnu_hash.and_then(|g| gnu_hash_symbol_count(mem, g as usize)) {
                n * 24
            } else {
                0
            };
            let sz = if sz == 0 {
                match di.strtab {
                    Some(st) if st > sym => (st - sym) / 24 * 24,
                    _ => 0,
                }
            } else {
                sz
            };
            self.dynsym = Some((sym as u32, sz as u32));
        }
    }

    /// Dynamic symbols (skipping the null entry).
    pub fn symbols(&self) -> Vec<DynSymbol> {
        let mem = self.mem();
        let (Some((so, ss)), Some((to, ts))) = (self.dynsym, self.dynstr) else { return Vec::new() };
        let strs = mem.get(to as usize..(to as usize).saturating_add(ts as usize).min(mem.len())).unwrap_or(&[]);
        let mut out = Vec::new();
        for i in 1..(ss as usize / 24).min(1 << 20) {
            let p = so as usize + i * 24;
            let (Some(name), Some(&info), Some(shndx), Some(value), Some(size)) =
                (rd_u32(&mem, p), mem.get(p + 4), crate::rd_u16(&mem, p + 6), rd_u64(&mem, p + 8), rd_u64(&mem, p + 16))
            else {
                break;
            };
            let name = strs
                .get(name as usize..)
                .map(|s| String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]).into_owned())
                .unwrap_or_default();
            let imported = shndx == 0;
            out.push(DynSymbol {
                exported: !imported && info >> 4 != 0 && !name.is_empty(),
                name,
                value,
                size,
                imported,
                sym_type: info & 0xf,
                bind: info >> 4,
                shndx,
            });
        }
        out
    }

    /// All RELA entries (.rela.dyn then .rela.plt): (offset, type, symbol index, addend).
    pub fn relocs(&self) -> Vec<(u64, u32, u32, i64)> {
        let mem = self.mem();
        let mut v = Vec::new();
        for (a, sz) in [self.dyn_info.rela, self.dyn_info.jmprel].into_iter().flatten() {
            for i in 0..(sz / 24).min(1 << 22) {
                let Some(p) = i.checked_mul(24).and_then(|d| a.checked_add(d)).and_then(|p| usize::try_from(p).ok()).filter(|&p| p < mem.len()) else { break };
                let (Some(o), Some(info), Some(add)) = (rd_u64(&mem, p), rd_u64(&mem, p + 8), rd_u64(&mem, p + 16)) else { break };
                v.push((o, info as u32, (info >> 32) as u32, add as i64));
            }
        }
        v
    }
}

/// Number of dynamic symbols (including the null entry) implied by a GNU hash table at `g`:
/// the end of the hash chain that starts at the highest bucket.
fn gnu_hash_symbol_count(mem: &[u8], g: usize) -> Option<u64> {
    let nbuckets = rd_u32(mem, g)? as usize;
    let symoffset = rd_u32(mem, g.checked_add(4)?)? as usize;
    let bloom = rd_u32(mem, g.checked_add(8)?)? as usize;
    let buckets = g.checked_add(16)?.checked_add(bloom.checked_mul(8)?)?;
    let chains = buckets.checked_add(nbuckets.checked_mul(4)?)?;
    let mut last = 0usize;
    for i in 0..nbuckets.min(1 << 22) {
        last = last.max(rd_u32(mem, buckets + 4 * i)? as usize);
    }
    if last < symoffset {
        return Some(symoffset as u64);
    }
    let mut idx = last;
    for _ in 0..(1 << 22) {
        let h = rd_u32(mem, chains.checked_add(idx.checked_sub(symoffset)?.checked_mul(4)?)?)?;
        idx += 1;
        if h & 1 != 0 {
            return Some(idx as u64);
        }
    }
    None
}
