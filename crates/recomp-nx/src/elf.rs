//! AArch64 ELF64 writer for a loaded [`Module`].

use crate::module::Module;
use crate::{rd_u32, rd_u64, sha256};
use anyhow::{ensure, Result};
use recomp_core::Perms;
use serde::Serialize;

pub const DEFAULT_BASE: u64 = 0x71_0000_0000;
/// Value written for unresolved GLOB_DAT/JUMP_SLOT slots: this OR the symbol index.
pub const IMPORT_MARKER: u64 = 0xFFFF_0000_0000_0000;

const R_ABS64: u32 = 257;
const R_GLOB_DAT: u32 = 1025;
const R_JUMP_SLOT: u32 = 1026;
const R_RELATIVE: u32 = 1027;

#[derive(Debug, Clone, Copy)]
pub struct ElfOptions {
    pub base: u64,
    pub apply_relocs: bool,
}
impl Default for ElfOptions {
    fn default() -> Self {
        ElfOptions { base: DEFAULT_BASE, apply_relocs: false }
    }
}

/// One planned ELF section.
#[derive(Debug, Clone)]
pub struct Sec {
    pub name: String,
    /// Offset from the module base.
    pub off: u32,
    pub size: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub link: Option<&'static str>,
    pub info: u32,
    pub entsize: u64,
    pub seg: Option<usize>,
}

impl Sec {
    pub fn perms(&self) -> Perms {
        Perms { r: true, w: self.flags & 1 != 0, x: self.flags & 4 != 0 }
    }
}

const SEG_FLAGS: [u64; 3] = [2 | 4, 2, 2 | 1];

/// Read one DW_EH_PE value at `*p` (advancing it); `field_off` is the module offset of the field
/// for pc-relative encodings.
fn dw_value(mem: &[u8], p: &mut usize, enc: u8, field_off: u64) -> Option<u64> {
    let (v, n) = match enc & 0x0f {
        0 | 4 | 0xc => (rd_u64(mem, *p)?, 8),
        2 => (u16::from_le_bytes(mem.get(*p..*p + 2)?.try_into().ok()?) as u64, 2),
        0xa => (u16::from_le_bytes(mem.get(*p..*p + 2)?.try_into().ok()?) as i16 as i64 as u64, 2),
        3 => (rd_u32(mem, *p)? as u64, 4),
        0xb => (rd_u32(mem, *p)? as i32 as i64 as u64, 4),
        _ => return None,
    };
    *p += n;
    match enc & 0x70 {
        0 => Some(v),
        0x10 => Some(field_off.wrapping_add(v)),
        _ => None,
    }
}

/// Locate `.eh_frame` from the `.eh_frame_hdr` pointer: (offset, size) from the module base.
/// The size comes from walking the CIE/FDE records to the zero terminator (included) or the
/// end of the segment. Offsets are module-relative, so an absolute pointer is read as base 0.
pub fn eh_frame_range(m: &Module, mem: &[u8]) -> Option<(u32, u32)> {
    let (hoff, hsz) = m.eh_frame_hdr?;
    let hdr = mem.get(hoff as usize..(hoff as usize).checked_add(hsz as usize)?)?;
    if hdr.len() < 4 || hdr[0] != 1 || hdr[1] == 0xff {
        return None;
    }
    let mut p = 4usize;
    let start = u32::try_from(dw_value(hdr, &mut p, hdr[1], hoff as u64 + 4)?).ok()?;
    let seg = m.segments.iter().find(|s| start >= s.mem_off && (start as u64) < s.mem_off as u64 + s.data.len() as u64)?;
    let end = seg.mem_off as usize + seg.data.len();
    let mut q = start as usize;
    while q + 4 <= end {
        let len = rd_u32(mem, q)? as usize;
        if len == 0 {
            q += 4;
            break;
        }
        q = if len == 0xffff_ffff { q.checked_add(12)?.checked_add(rd_u64(mem, q + 4)? as usize)? } else { q.checked_add(4)?.checked_add(len)? };
        if q > end {
            q = end;
            break;
        }
    }
    (q > start as usize).then(|| (start, (q - start as usize) as u32))
}

/// Split each segment into non-overlapping named sections.
pub fn plan_sections(m: &Module) -> Vec<Sec> {
    let mut specials: Vec<Sec> = Vec::new();
    let mut add = |name: &str, r: Option<(u32, u32)>, t: u32, link: Option<&'static str>, info: u32, es: u64| {
        if let Some((off, size)) = r.filter(|r| r.1 > 0) {
            specials.push(Sec { name: name.into(), off, size, sh_type: t, flags: 2, link, info, entsize: es, seg: None });
        }
    };
    add(".dynamic", m.dynamic, 6, Some(".dynstr"), 0, 16);
    add(".dynsym", m.dynsym, 11, Some(".dynstr"), 1, 24);
    add(".dynstr", m.dynstr, 3, None, 0, 0);
    add(".rela.dyn", m.dyn_info.rela.map(|(a, s)| (a as u32, s as u32)), 4, Some(".dynsym"), 0, 24);
    add(".rela.plt", m.dyn_info.jmprel.map(|(a, s)| (a as u32, s as u32)), 4, Some(".dynsym"), 0, 24);
    add(".eh_frame_hdr", m.eh_frame_hdr, 1, None, 0, 0);
    let eh_range = eh_frame_range(m, &m.mem());
    add(".eh_frame", eh_range, 1, None, 0, 0);
    let mut out = Vec::new();
    for (i, seg) in m.segments.iter().enumerate() {
        let (s, e) = (seg.mem_off, seg.mem_off + seg.data.len() as u32);
        let mut inside: Vec<&Sec> = specials.iter().filter(|x| x.off >= s && x.off.saturating_add(x.size) <= e).collect();
        inside.sort_by_key(|x| x.off);
        let mut cur = s;
        let mut push = |name: &str, off: u32, size: u32, template: Option<&Sec>| {
            if size == 0 {
                return;
            }
            let mut sec = template.cloned().unwrap_or(Sec {
                name: name.into(),
                off,
                size,
                sh_type: 1,
                flags: SEG_FLAGS[i],
                link: None,
                info: 0,
                entsize: 0,
                seg: None,
            });
            if template.is_some() {
                // keep write permission for sections inside .data
                sec.flags |= SEG_FLAGS[i] & 1;
            }
            sec.seg = Some(i);
            out.push(sec);
        };
        for sp in inside {
            if sp.off < cur {
                continue; // overlaps an earlier special section
            }
            push(seg.name, cur, sp.off - cur, None);
            push(&sp.name, sp.off, sp.size, Some(sp));
            cur = sp.off + sp.size;
        }
        push(seg.name, cur, e - cur, None);
    }
    out
}

pub struct ElfResult {
    pub bytes: Vec<u8>,
    pub sections: Vec<Sec>,
    pub relocs_applied: usize,
    pub relocs_skipped: usize,
}

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) / a * a
}
fn w16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes())
}
fn w32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes())
}
fn w64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes())
}

pub fn to_elf(m: &Module, o: &ElfOptions) -> Result<ElfResult> {
    ensure!(o.base % 0x1000 == 0 && o.base < (1 << 48), "base must be page aligned and below 2^48");
    let secs = plan_sections(m);
    // Section header indices: 0 null, then secs, then .bss, then .shstrtab.
    let has_bss = m.bss_size > 0;
    let sec_index = |name: &str| secs.iter().position(|s| s.name == name).map(|i| i + 1);
    let mut mem = m.mem();

    // Patch dynsym in place: absolute values and real section indices.
    if let Some((so, ss)) = m.dynsym {
        let bss_idx = secs.len() + 1;
        for i in 1..(ss as usize / 24).min(1 << 20) {
            let p = so as usize + i * 24;
            let (Some(shndx), Some(val)) = (crate::rd_u16(&mem, p + 6), rd_u64(&mem, p + 8)) else { break };
            if shndx == 0 {
                continue;
            }
            let idx = secs
                .iter()
                .position(|s| val >= s.off as u64 && val < (s.off + s.size) as u64)
                .map(|k| k + 1)
                .or_else(|| (has_bss && val >= m.bss_off as u64 && val < (m.bss_off + m.bss_size) as u64).then_some(bss_idx))
                .map(|k| k as u16)
                .unwrap_or(0xfff1);
            mem[p + 6..p + 8].copy_from_slice(&idx.to_le_bytes());
            mem[p + 8..p + 16].copy_from_slice(&(o.base + val).to_le_bytes());
        }
    }

    // .dynamic: d_ptr values become absolute addresses so readers (llvm-readelf) can map them.
    if let Some((d, sz)) = m.dynamic {
        const PTR_TAGS: [u64; 16] = [3, 4, 5, 6, 7, 12, 13, 17, 23, 25, 26, 32, 0x6fff_fef5, 0x6fff_fff0, 0x6fff_fffc, 0x6fff_fffe];
        for i in 0..(sz as usize / 16) {
            let p = d as usize + i * 16;
            let (Some(tag), Some(val)) = (rd_u64(&mem, p), rd_u64(&mem, p + 8)) else { break };
            if tag == 0 {
                break;
            }
            if PTR_TAGS.contains(&tag) && val != 0 {
                mem[p + 8..p + 16].copy_from_slice(&o.base.wrapping_add(val).to_le_bytes());
            }
        }
    }

    // Relocations (read from the original, write into the patched copy).
    let (mut applied, mut skipped) = (0, 0);
    if o.apply_relocs {
        let syms = m.symbols();
        for (off, ty, si, add) in m.relocs() {
            let slot = off as usize;
            let val = match ty {
                R_RELATIVE => Some(o.base.wrapping_add(add as u64)),
                R_GLOB_DAT | R_JUMP_SLOT | R_ABS64 => match si.checked_sub(1).and_then(|k| syms.get(k as usize)) {
                    Some(s) if !s.imported => Some(o.base.wrapping_add(s.value).wrapping_add(add as u64)),
                    Some(_) => Some(IMPORT_MARKER | si as u64),
                    None if si == 0 && ty == R_ABS64 => Some(o.base.wrapping_add(add as u64)),
                    None => None,
                },
                _ => None,
            };
            match val {
                Some(v) if slot + 8 <= mem.len() => {
                    mem[slot..slot + 8].copy_from_slice(&v.to_le_bytes());
                    applied += 1;
                }
                _ => skipped += 1,
            }
        }
    }

    // Layout.
    let has_dyn = secs.iter().any(|s| s.name == ".dynamic");
    let nph = m.segments.iter().filter(|s| !s.data.is_empty()).count() + usize::from(has_dyn);
    let mut cursor = align_up(64 + 56 * nph as u64, 0x1000);
    let mut seg_file = Vec::new();
    for s in &m.segments {
        let off = align_up(cursor, 0x1000) + ((o.base + s.mem_off as u64) & 0xfff);
        seg_file.push(off);
        cursor = off + s.data.len() as u64;
    }
    let mut file = vec![0u8; cursor as usize];
    for (s, &off) in m.segments.iter().zip(&seg_file) {
        file[off as usize..off as usize + s.data.len()]
            .copy_from_slice(&mem[s.mem_off as usize..s.mem_off as usize + s.data.len()]);
    }

    // Section name table.
    let mut shstr = vec![0u8];
    let mut name_off = |n: &str| {
        let o = shstr.len() as u32;
        shstr.extend_from_slice(n.as_bytes());
        shstr.push(0);
        o
    };
    struct Sh {
        name: u32,
        ty: u32,
        flags: u64,
        addr: u64,
        off: u64,
        size: u64,
        link: u32,
        info: u32,
        align: u64,
        entsize: u64,
    }
    let mut shs = vec![Sh { name: 0, ty: 0, flags: 0, addr: 0, off: 0, size: 0, link: 0, info: 0, align: 0, entsize: 0 }];
    for s in &secs {
        let seg = s.seg.unwrap();
        let fo = seg_file[seg] + (s.off - m.segments[seg].mem_off) as u64;
        shs.push(Sh {
            name: name_off(&s.name),
            ty: s.sh_type,
            flags: s.flags,
            addr: o.base + s.off as u64,
            off: fo,
            size: s.size as u64,
            link: s.link.and_then(sec_index).unwrap_or(0) as u32,
            info: s.info,
            align: if s.entsize > 0 { 8 } else { 1 },
            entsize: s.entsize,
        });
    }
    if has_bss {
        shs.push(Sh {
            name: name_off(".bss"),
            ty: 8,
            flags: 3,
            addr: o.base + m.bss_off as u64,
            off: cursor,
            size: m.bss_size as u64,
            link: 0,
            info: 0,
            align: 16,
            entsize: 0,
        });
    }
    let shstr_name = name_off(".shstrtab");
    let shstr_off = file.len() as u64;
    shs.push(Sh { name: shstr_name, ty: 3, flags: 0, addr: 0, off: shstr_off, size: shstr.len() as u64, link: 0, info: 0, align: 1, entsize: 0 });
    file.extend_from_slice(&shstr);
    while file.len() % 8 != 0 {
        file.push(0);
    }
    let shoff = file.len() as u64;
    for s in &shs {
        w32(&mut file, s.name);
        w32(&mut file, s.ty);
        w64(&mut file, s.flags);
        w64(&mut file, s.addr);
        w64(&mut file, s.off);
        w64(&mut file, s.size);
        w32(&mut file, s.link);
        w32(&mut file, s.info);
        w64(&mut file, s.align);
        w64(&mut file, s.entsize);
    }

    // ELF header and program headers.
    let mut h = Vec::new();
    h.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    h.extend_from_slice(&[0; 8]);
    w16(&mut h, 2); // ET_EXEC
    w16(&mut h, 183); // EM_AARCH64
    w32(&mut h, 1);
    w64(&mut h, o.base + m.segments[0].mem_off as u64); // entry: start of .text
    w64(&mut h, 64);
    w64(&mut h, shoff);
    w32(&mut h, 0);
    w16(&mut h, 64);
    w16(&mut h, 56);
    w16(&mut h, nph as u16);
    w16(&mut h, 64);
    w16(&mut h, shs.len() as u16);
    w16(&mut h, (shs.len() - 1) as u16);
    let ph = |h: &mut Vec<u8>, ty: u32, fl: u32, off: u64, va: u64, fsz: u64, msz: u64, al: u64| {
        w32(h, ty);
        w32(h, fl);
        w64(h, off);
        w64(h, va);
        w64(h, va);
        w64(h, fsz);
        w64(h, msz);
        w64(h, al);
    };
    let last = m.segments.len() - 1;
    for (i, s) in m.segments.iter().enumerate() {
        if s.data.is_empty() {
            continue;
        }
        let bss = if i == last { m.bss_size as u64 } else { 0 };
        let fl = [5, 4, 6][i];
        ph(&mut h, 1, fl, seg_file[i], o.base + s.mem_off as u64, s.data.len() as u64, s.data.len() as u64 + bss, 0x1000);
    }
    if let Some(d) = secs.iter().find(|s| s.name == ".dynamic") {
        let seg = d.seg.unwrap();
        let fo = seg_file[seg] + (d.off - m.segments[seg].mem_off) as u64;
        ph(&mut h, 2, 6, fo, o.base + d.off as u64, d.size as u64, d.size as u64, 8);
    }
    file[..h.len()].copy_from_slice(&h);
    Ok(ElfResult { bytes: file, sections: secs, relocs_applied: applied, relocs_skipped: skipped })
}

#[derive(Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub vaddr: String,
    pub size: u64,
    pub perms: String,
    pub sha256: Option<String>,
}

/// Section listing for `info`/`export`, at `base`.
pub fn section_infos(m: &Module, base: u64) -> Vec<SectionInfo> {
    let mem = m.mem();
    let p = |x: Perms| format!("{}{}{}", if x.r { 'r' } else { '-' }, if x.w { 'w' } else { '-' }, if x.x { 'x' } else { '-' });
    let mut v: Vec<SectionInfo> = plan_sections(m)
        .iter()
        .map(|s| SectionInfo {
            name: s.name.clone(),
            vaddr: format!("{:#x}", base + s.off as u64),
            size: s.size as u64,
            perms: p(s.perms()),
            sha256: Some(crate::hex(&sha256(&mem[s.off as usize..(s.off + s.size) as usize]))),
        })
        .collect();
    if m.bss_size > 0 {
        v.push(SectionInfo {
            name: ".bss".into(),
            vaddr: format!("{:#x}", base + m.bss_off as u64),
            size: m.bss_size as u64,
            perms: "rw-".into(),
            sha256: None,
        });
    }
    let _ = rd_u32;
    v
}
