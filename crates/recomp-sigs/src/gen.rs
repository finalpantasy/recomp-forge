//! Signature generation from COFF and ELF objects and `ar` archives.

use crate::db::{Db, RefKind, Sig, SigRef};
use anyhow::{bail, Result};
use object::read::archive::ArchiveFile;
use object::{
    Architecture, File, Object, ObjectSection, ObjectSymbol, RelocationFlags, RelocationKind,
    RelocationTarget, SectionIndex, SectionKind, SymbolKind, SymbolSection,
};
use recomp_core::Arch;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct GenOptions {
    /// Patterns with fewer fixed bytes (fixed bits / 8) than this are skipped.
    pub min_fixed: usize,
    /// Patterns whose fixed bytes hold fewer than this many distinct values are skipped.
    pub min_distinct: usize,
}
impl Default for GenOptions {
    fn default() -> Self {
        GenOptions { min_fixed: 16, min_distinct: 4 }
    }
}

#[derive(Debug, Default, Clone)]
pub struct GenStats {
    pub objects: usize,
    pub functions: usize,
    pub kept: usize,
    pub skipped_short: usize,
    pub skipped_low_entropy: usize,
    /// Archive members or files that are not parseable objects (import stubs, other arch).
    pub unparsed: usize,
}

struct SymInfo {
    off: u64,
    size: u64,
    name: String,
    func: bool,
}

/// Parse one file (object or archive) and add its function signatures to `db`.
pub fn gen_file_bytes(data: &[u8], opts: &GenOptions, db: &mut Db, st: &mut GenStats) -> Result<()> {
    if data.starts_with(b"!<arch>\n") {
        let ar = ArchiveFile::parse(data)?;
        for m in ar.members() {
            let Ok(m) = m else {
                st.unparsed += 1;
                continue;
            };
            let Ok(d) = m.data(data) else {
                st.unparsed += 1;
                continue;
            };
            if gen_object(d, opts, db, st).is_err() {
                st.unparsed += 1;
            }
        }
        Ok(())
    } else if data.starts_with(b"!<thin>") {
        bail!("thin archives are not supported")
    } else {
        gen_object(data, opts, db, st)
    }
}

/// What a relocation wildcards: (start offset in the section, mask bytes to AND in).
fn reloc_mask(arch: Arch, off: u64, size_bits: u8, flags: RelocationFlags) -> (u64, Vec<u8>) {
    if arch != Arch::Aarch64 {
        let n = if size_bits == 0 { arch.pointer_size() } else { (size_bits as usize).div_ceil(8) };
        return (off, vec![0; n]);
    }
    // Field bits to wildcard inside a 32-bit instruction; None = data of `n` bytes.
    const B26: u32 = 0x03FF_FFFF;
    const ADR: u32 = 0x60FF_FFE0;
    const IMM12: u32 = 0x003F_FC00;
    const IMM19: u32 = 0x00FF_FFE0;
    const IMM14: u32 = 0x0007_FFE0;
    const IMM16: u32 = 0x001F_FFE0;
    let (field, data): (u32, usize) = match flags {
        RelocationFlags::Elf { r_type } => match r_type {
            257 | 260 => (0, 8),
            258 | 261 => (0, 4),
            259 | 262 => (0, 2),
            263..=269 => (IMM16, 0),
            270..=272 => (IMM16 | 0x6000_0000, 0),
            273 | 280 => (IMM19, 0),
            274 | 275 | 276 | 311 => (ADR, 0),
            277 | 278 | 284 | 285 | 286 | 299 | 312 => (IMM12, 0),
            279 => (IMM14, 0),
            282 | 283 => (B26, 0),
            _ => (u32::MAX, 0),
        },
        RelocationFlags::Coff { typ } => match typ {
            1 | 2 | 8 | 0x11 => (0, 4),
            0xE => (0, 8),
            3 => (B26, 0),
            4 | 5 => (ADR, 0),
            6 | 7 | 9 | 10 | 11 => (IMM12, 0),
            0xF => (IMM19, 0),
            0x10 => (IMM14, 0),
            _ => (u32::MAX, 0),
        },
        _ => (u32::MAX, 0),
    };
    if data > 0 {
        return (off, vec![0; data]);
    }
    let start = off & !3;
    (start, (!field).to_le_bytes().to_vec())
}

fn ref_kind(arch: Arch, flags: RelocationFlags, kind: RelocationKind, size: u8, addend_ok: bool) -> RefKind {
    match (arch, flags) {
        (Arch::Aarch64, RelocationFlags::Elf { r_type }) if r_type == 282 || r_type == 283 => RefKind::Call,
        (Arch::Aarch64, RelocationFlags::Coff { typ }) if typ == 3 => RefKind::Call,
        (Arch::X86_64, RelocationFlags::Coff { typ }) if typ == 4 => RefKind::Call,
        (Arch::X86, RelocationFlags::Coff { typ }) if typ == 0x14 => RefKind::Call,
        (Arch::X86 | Arch::X86_64, RelocationFlags::Elf { .. })
            if kind == RelocationKind::Relative && size == 32 && addend_ok =>
        {
            RefKind::Call
        }
        _ => RefKind::Other,
    }
}

fn gen_object(data: &[u8], opts: &GenOptions, db: &mut Db, st: &mut GenStats) -> Result<()> {
    let file = File::parse(data)?;
    let arch = match file.architecture() {
        Architecture::I386 => Arch::X86,
        Architecture::X86_64 => Arch::X86_64,
        Architecture::Aarch64 => Arch::Aarch64,
        a => bail!("unsupported architecture {a:?}"),
    };
    st.objects += 1;
    let mut by_sec: HashMap<SectionIndex, Vec<SymInfo>> = HashMap::new();
    for s in file.symbols() {
        let SymbolSection::Section(si) = s.section() else { continue };
        if matches!(s.kind(), SymbolKind::Section | SymbolKind::File) {
            continue;
        }
        let Ok(name) = s.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let base = file.section_by_index(si).map(|x| x.address()).unwrap_or(0);
        by_sec.entry(si).or_default().push(SymInfo {
            off: s.address().wrapping_sub(base),
            size: s.size(),
            name: name.to_string(),
            func: s.kind() == SymbolKind::Text,
        });
    }
    for sec in file.sections() {
        if sec.kind() != SectionKind::Text {
            continue;
        }
        let Some(syms) = by_sec.get(&sec.index()) else { continue };
        let Ok(sdata) = sec.data() else { continue };
        let relocs: Vec<_> = sec.relocations().collect();
        let mut bounds: Vec<u64> = syms.iter().map(|s| s.off).collect();
        bounds.sort_unstable();
        bounds.dedup();
        for sym in syms.iter().filter(|s| s.func) {
            st.functions += 1;
            let start = sym.off as usize;
            if start >= sdata.len() {
                continue;
            }
            let mut end = if sym.size > 0 {
                (sym.off + sym.size) as usize
            } else {
                let i = bounds.partition_point(|&b| b <= sym.off);
                bounds.get(i).map(|&b| b as usize).unwrap_or(sdata.len())
            };
            end = end.min(sdata.len());
            if end <= start {
                continue;
            }
            let mut bytes = sdata[start..end].to_vec();
            let mut mask = vec![0xFFu8; bytes.len()];
            let mut refs = Vec::new();
            for (roff, rel) in &relocs {
                let (mstart, masks) = reloc_mask(arch, *roff, rel.size(), rel.flags());
                if mstart >= end as u64 || mstart + masks.len() as u64 <= start as u64 {
                    continue;
                }
                for (k, m) in masks.iter().enumerate() {
                    let p = mstart as i64 + k as i64 - start as i64;
                    if p >= 0 && (p as usize) < mask.len() {
                        mask[p as usize] &= m;
                    }
                }
                if *roff < start as u64 || *roff >= end as u64 {
                    continue;
                }
                let tname = match rel.target() {
                    RelocationTarget::Symbol(i) => {
                        file.symbol_by_index(i).ok().and_then(|s| s.name().ok()).unwrap_or("").to_string()
                    }
                    RelocationTarget::Section(i) => {
                        file.section_by_index(i).ok().and_then(|s| s.name().ok()).unwrap_or("").to_string()
                    }
                    _ => String::new(),
                };
                // x86 ELF: the displacement must be "-4" (call/jmp/rip-relative to the symbol start).
                let addend = if rel.has_implicit_addend() {
                    sdata
                        .get(*roff as usize..*roff as usize + 4)
                        .map(|b| i32::from_le_bytes(b.try_into().unwrap()) as i64)
                        .unwrap_or(0)
                } else {
                    rel.addend()
                };
                let kind = ref_kind(arch, rel.flags(), rel.kind(), rel.size(), addend == -4);
                let off = if arch == Arch::Aarch64 { *roff & !3 } else { *roff };
                refs.push(SigRef { offset: (off - start as u64) as u32, kind, target: tname });
            }
            // Zero the wildcarded bits so equal patterns compare equal.
            for (b, m) in bytes.iter_mut().zip(&mask) {
                *b &= m;
            }
            // Trailing alignment padding is not part of the function.
            if arch != Arch::Aarch64 {
                while bytes.len() > 1 && mask[bytes.len() - 1] == 0xFF && matches!(bytes[bytes.len() - 1], 0x00 | 0xCC) {
                    bytes.pop();
                    mask.pop();
                }
            }
            refs.retain(|r| (r.offset as usize) < bytes.len());
            let mut sig = Sig { arch, name: sym.name.clone(), aliases: Vec::new(), bytes, mask, refs };
            if sig.fixed_bytes() < opts.min_fixed {
                st.skipped_short += 1;
                continue;
            }
            let mut seen = [false; 256];
            let mut distinct = 0;
            for (b, m) in sig.bytes.iter().zip(&sig.mask) {
                if *m == 0xFF && !seen[*b as usize] {
                    seen[*b as usize] = true;
                    distinct += 1;
                }
            }
            if distinct < opts.min_distinct {
                st.skipped_low_entropy += 1;
                continue;
            }
            sig.refs.sort_by_key(|r| r.offset);
            st.kept += 1;
            db.sigs.push(sig);
        }
    }
    Ok(())
}
