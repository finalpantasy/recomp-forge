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
