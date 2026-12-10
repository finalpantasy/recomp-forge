//! PFS0 (NSP) and HFS0 (XCI partition) listing and extraction.

use crate::{rd_u32, rd_u64};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerKind {
    Pfs0,
    Hfs0,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub name: String,
    /// Absolute offset in the container file.
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Container {
    pub kind: ContainerKind,
    pub entries: Vec<Entry>,
}

pub fn detect(b: &[u8]) -> Option<ContainerKind> {
    match b.get(0..4)? {
        b"PFS0" => Some(ContainerKind::Pfs0),
        b"HFS0" => Some(ContainerKind::Hfs0),
        _ => None,
    }
}

pub fn parse(b: &[u8]) -> Result<Container> {
    let kind = detect(b).context("not a PFS0 or HFS0 container")?;
    let count = rd_u32(b, 4).context("truncated")? as usize;
    let strsz = rd_u32(b, 8).context("truncated")? as usize;
    let esz = if kind == ContainerKind::Pfs0 { 0x18 } else { 0x40 };
    ensure!(count <= 1 << 20, "implausible entry count {count}");
    let table = 0x10usize;
    let strtab = table + count * esz;
    let data = strtab.checked_add(strsz).context("overflow")?;
    ensure!(b.len() >= data, "container header truncated");
    let strs = &b[strtab..data];
    let mut entries = Vec::new();
    for i in 0..count {
        let p = table + i * esz;
        let off = rd_u64(b, p).unwrap();
        let size = rd_u64(b, p + 8).unwrap();
        let no = rd_u32(b, p + 16).unwrap() as usize;
        ensure!(no <= strs.len(), "entry {i} name offset out of range");
        let s = &strs[no..];
        let name = String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]).into_owned();
        let abs = (data as u64).checked_add(off).context("overflow")?;
        ensure!(abs.checked_add(size).is_some_and(|e| e <= b.len() as u64), "entry {name} runs past end of file");
        entries.push(Entry { name, offset: abs, size });
    }
    Ok(Container { kind, entries })
}

impl Container {
    pub fn data<'a>(&self, b: &'a [u8], e: &Entry) -> &'a [u8] {
        &b[e.offset as usize..(e.offset + e.size) as usize]
    }
}

/// Extract every entry (or those named in `only`) into `dir`. Entry names are reduced to a
/// plain file name; names with path separators or `..` are refused.
pub fn extract(b: &[u8], dir: &Path, only: &[String]) -> Result<Vec<PathBuf>> {
    let c = parse(b)?;
    std::fs::create_dir_all(dir)?;
    let mut out = Vec::new();
    for e in &c.entries {
        if !only.is_empty() && !only.contains(&e.name) {
            continue;
        }
        if e.name.is_empty() || e.name.contains(['/', '\\', ':']) || e.name == ".." || e.name == "." {
            bail!("refusing unsafe entry name {:?}", e.name);
        }
        let p = dir.join(&e.name);
        std::fs::write(&p, c.data(b, e))?;
        out.push(p);
    }
    Ok(out)
}
