//! A loaded binary image: what every analysis tool works on.

use crate::Addr;
use anyhow::{bail, Context, Result};
use object::{Object, ObjectSection, ObjectSymbol, SectionKind};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    /// 32-bit x86 (PE32).
    X86,
    /// x86-64 (PE32+).
    X86_64,
    /// AArch64 (Switch NSO/NRO converted to ELF, or any AArch64 ELF).
    Aarch64,
}

impl Arch {
    pub fn pointer_size(self) -> usize {
        match self {
            Arch::X86 => 4,
            Arch::X86_64 | Arch::Aarch64 => 8,
        }
    }
    pub fn bitness(self) -> u32 {
        (self.pointer_size() * 8) as u32
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Perms {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

impl Perms {
    pub const RX: Perms = Perms { r: true, w: false, x: true };
    pub const R: Perms = Perms { r: true, w: false, x: false };
    pub const RW: Perms = Perms { r: true, w: true, x: false };
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub vaddr: Addr,
    /// Size in memory. May be larger than `data` (zero-filled tail, e.g. .bss).
    pub size: u64,
    pub perms: Perms,
    #[serde(skip)]
    pub data: Vec<u8>,
}

impl Section {
    pub fn contains(&self, a: Addr) -> bool {
        a.0 >= self.vaddr.0 && a.0 < self.vaddr.0 + self.size
    }
    pub fn end(&self) -> Addr {
        Addr(self.vaddr.0 + self.size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SymbolKind {
    Function,
    Data,
    Import,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub addr: Addr,
    #[serde(default)]
    pub size: u64,
    pub kind: SymbolKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Image {
    pub arch: Arch,
    pub base: Addr,
    pub entry: Addr,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
}

impl Image {
    /// Load a PE (32 or 64-bit) or ELF (x86, x86-64, AArch64) file.
    /// Switch NSO/NRO files are converted to ELF by `recomp-nx` first.
    pub fn load(path: impl AsRef<Path>) -> Result<Image> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&bytes).with_context(|| format!("parsing {}", path.display()))
    }

    /// Parse PE or ELF bytes.
    pub fn parse(bytes: &[u8]) -> Result<Image> {
        let obj = object::File::parse(bytes)?;
        let arch = match obj.architecture() {
            object::Architecture::I386 => Arch::X86,
            object::Architecture::X86_64 => Arch::X86_64,
            object::Architecture::Aarch64 => Arch::Aarch64,
            other => bail!("unsupported architecture {other:?}"),
        };
        let mut sections = Vec::new();
        for s in obj.sections() {
            if s.address() == 0 && s.size() == 0 {
                continue;
            }
            let kind = s.kind();
            if matches!(kind, SectionKind::Metadata | SectionKind::Debug | SectionKind::Linker | SectionKind::Other | SectionKind::Note)
                && s.address() == 0
            {
                continue;
            }
            let x = matches!(kind, SectionKind::Text);
            let w = matches!(kind, SectionKind::Data | SectionKind::UninitializedData | SectionKind::Tls | SectionKind::UninitializedTls);
            let data = s.uncompressed_data().map(|c| c.into_owned()).unwrap_or_default();
            sections.push(Section {
                name: s.name().unwrap_or("").to_string(),
                vaddr: Addr(s.address()),
                size: s.size().max(data.len() as u64),
                perms: Perms { r: true, w, x },
                data,
            });
        }
        sections.sort_by_key(|s| s.vaddr);
        let mut symbols = Vec::new();
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            let Ok(name) = sym.name() else { continue };
            if name.is_empty() || sym.address() == 0 {
                continue;
            }
            let kind = match sym.kind() {
                object::SymbolKind::Text => SymbolKind::Function,
                object::SymbolKind::Data => SymbolKind::Data,
                _ => SymbolKind::Unknown,
            };
            symbols.push(Symbol { name: name.to_string(), addr: Addr(sym.address()), size: sym.size(), kind });
        }
        for imp in obj.imports().unwrap_or_default() {
            let lib = String::from_utf8_lossy(imp.library()).into_owned();
            let name = String::from_utf8_lossy(imp.name()).into_owned();
            symbols.push(Symbol { name: format!("{lib}!{name}"), addr: Addr(0), size: 0, kind: SymbolKind::Import });
        }
        Ok(Image {
            arch,
            base: Addr(obj.relative_address_base()),
            entry: Addr(obj.entry()),
            sections,
            symbols,
        })
    }

    pub fn section_at(&self, a: Addr) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains(a))
    }

    pub fn is_exec(&self, a: Addr) -> bool {
        self.section_at(a).is_some_and(|s| s.perms.x)
    }

    /// Bytes from `a` to the end of its section's file data (empty if unmapped or in .bss).
    pub fn bytes_at(&self, a: Addr) -> &[u8] {
        match self.section_at(a) {
            Some(s) => {
                let off = (a.0 - s.vaddr.0) as usize;
                s.data.get(off..).unwrap_or(&[])
            }
            None => &[],
        }
    }

    pub fn read(&self, a: Addr, len: usize) -> Option<&[u8]> {
        let b = self.bytes_at(a);
        (b.len() >= len).then(|| &b[..len])
    }

    pub fn read_u32(&self, a: Addr) -> Option<u32> {
        self.read(a, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn read_u64(&self, a: Addr) -> Option<u64> {
        self.read(a, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    /// Read a pointer of the image's native width.
    pub fn read_ptr(&self, a: Addr) -> Option<Addr> {
        match self.arch.pointer_size() {
            4 => self.read_u32(a).map(|v| Addr(v as u64)),
            _ => self.read_u64(a).map(Addr),
        }
    }

    pub fn exec_sections(&self) -> impl Iterator<Item = &Section> {
        self.sections.iter().filter(|s| s.perms.x)
    }

    pub fn symbol_at(&self, a: Addr) -> Option<&Symbol> {
        self.symbols.iter().find(|s| s.addr == a && s.kind != SymbolKind::Import)
    }

    /// Build an image by hand (tests, raw blobs, converted containers).
    pub fn from_raw(arch: Arch, base: Addr, code: Vec<u8>) -> Image {
        let size = code.len() as u64;
        Image {
            arch,
            base,
            entry: base,
            sections: vec![Section { name: ".text".into(), vaddr: base, size, perms: Perms::RX, data: code }],
            symbols: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_image_reads() {
        let img = Image::from_raw(Arch::X86_64, Addr(0x1000), vec![1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(img.read_u32(Addr(0x1004)), Some(2));
        assert_eq!(img.read_ptr(Addr(0x1000)), Some(Addr(0x2_0000_0001)));
        assert!(img.is_exec(Addr(0x1007)));
        assert!(!img.is_exec(Addr(0x1008)));
    }
}
