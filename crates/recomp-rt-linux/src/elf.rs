//! Minimal ELF64 little-endian program-header reader (written from the ELF gABI and the x86-64
//! psABI): PT_LOAD segments, PT_TLS template, entry point.

use anyhow::{bail, Result};

pub const PT_LOAD: u32 = 1;
pub const PT_TLS: u32 = 7;

#[derive(Clone, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub file_off: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Tls {
    pub file_off: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Clone, Debug)]
pub struct ElfImage {
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub tls: Option<Tls>,
}

fn u16_at(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or_else(|| anyhow::anyhow!("short ELF"))?.try_into()?))
}
fn u32_at(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or_else(|| anyhow::anyhow!("short ELF"))?.try_into()?))
}
fn u64_at(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(o..o + 8).ok_or_else(|| anyhow::anyhow!("short ELF"))?.try_into()?))
}

impl ElfImage {
    pub fn parse(b: &[u8]) -> Result<ElfImage> {
        if b.get(0..4) != Some(b"\x7fELF") || b.get(4) != Some(&2) || b.get(5) != Some(&1) {
            bail!("not a little-endian ELF64");
        }
        if u16_at(b, 18)? != 62 {
            bail!("not x86-64 (e_machine != 62)");
        }
        let entry = u64_at(b, 24)?;
        let phoff = u64_at(b, 32)? as usize;
        let phentsize = u16_at(b, 54)? as usize;
        let phnum = u16_at(b, 56)? as usize;
        let mut segments = Vec::new();
        let mut tls = None;
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let ty = u32_at(b, o)?;
            let flags = u32_at(b, o + 4)?;
            let off = u64_at(b, o + 8)?;
            let vaddr = u64_at(b, o + 16)?;
            let filesz = u64_at(b, o + 32)?;
            let memsz = u64_at(b, o + 40)?;
            let align = u64_at(b, o + 48)?;
            if ty == PT_LOAD {
                if off.checked_add(filesz).map_or(true, |e| e > b.len() as u64) || filesz > memsz {
                    bail!("PT_LOAD {i} outside the file");
                }
                segments.push(Segment { vaddr, file_off: off, filesz, memsz, flags });
            } else if ty == PT_TLS {
                tls = Some(Tls { file_off: off, filesz, memsz, align: align.max(1) });
            }
        }
        if segments.is_empty() {
            bail!("no PT_LOAD segment");
        }
        Ok(ElfImage { entry, segments, tls })
    }

    /// (lowest page-aligned vaddr, end of the highest segment)
    pub fn span(&self) -> (u64, u64) {
        let lo = self.segments.iter().map(|s| s.vaddr).min().unwrap() & !0xfff;
        let hi = self.segments.iter().map(|s| s.vaddr + s.memsz).max().unwrap();
        (lo, hi)
    }
}
