//! A loaded binary image: what every analysis tool works on.

use crate::Addr;
use anyhow::{bail, Context, Result};
use object::read::pe::{ImageNtHeaders, ImageThunkData as _, PeFile};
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
        let mut have_slots = false;
        match &obj {
            object::File::Pe64(f) => pe_symbols::<object::pe::ImageNtHeaders64>(f, &mut symbols, &mut have_slots),
            object::File::Pe32(f) => pe_symbols::<object::pe::ImageNtHeaders32>(f, &mut symbols, &mut have_slots),
            _ => {}
        }
        if !have_slots {
            for imp in obj.imports().unwrap_or_default() {
                let lib = String::from_utf8_lossy(imp.library()).into_owned();
                let name = String::from_utf8_lossy(imp.name()).into_owned();
                symbols.push(Symbol { name: format!("{lib}!{name}"), addr: Addr(0), size: 0, kind: SymbolKind::Import });
            }
        }
        elf_import_slots(&obj, &mut symbols);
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



/// One PE export. `forwarder` is set (as "DLL.Name" or "DLL.#ordinal") when the export forwards to
/// another DLL; such an export has no code address of its own (`addr` is 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeExport {
    pub name: Option<String>,
    pub ordinal: u32,
    pub addr: Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

/// PE export directory (PE specification, ".edata"), forwarders included. Empty for non-PE input.
pub fn pe_exports(bytes: &[u8]) -> Vec<PeExport> {
    match object::File::parse(bytes) {
        Ok(object::File::Pe64(f)) => pe_exports_of::<object::pe::ImageNtHeaders64>(&f),
        Ok(object::File::Pe32(f)) => pe_exports_of::<object::pe::ImageNtHeaders32>(&f),
        _ => Vec::new(),
    }
}

fn pe_exports_of<'a, Pe: ImageNtHeaders>(f: &PeFile<'a, Pe, &'a [u8]>) -> Vec<PeExport> {
    use object::read::pe::ExportTarget;
    let mut out = Vec::new();
    let base = f.relative_address_base();
    let Ok(Some(table)) = f.data_directories().export_table(f.data(), &f.section_table()) else { return out };
    let Ok(list) = table.exports() else { return out };
    for e in list {
        let name = e.name.map(|n| String::from_utf8_lossy(n).into_owned());
        let (addr, forwarder) = match e.target {
            ExportTarget::Address(rva) => (base + rva as u64, None),
            ExportTarget::ForwardByName(dll, n) => {
                (0, Some(format!("{}.{}", String::from_utf8_lossy(dll), String::from_utf8_lossy(n))))
            }
            ExportTarget::ForwardByOrdinal(dll, o) => (0, Some(format!("{}.#{o}", String::from_utf8_lossy(dll)))),
        };
        out.push(PeExport { name, ordinal: e.ordinal, addr: Addr(addr), forwarder });
    }
    out
}

/// PE import address table entries as (slot address, "dll!name" or "dll!#ordinal"), the DLL name
/// lowercased. The slot is where the loader writes the resolved pointer; code calls through it.
pub fn pe_import_slots(bytes: &[u8]) -> Vec<(Addr, String)> {
    match object::File::parse(bytes) {
        Ok(object::File::Pe64(f)) => pe_slots_of::<object::pe::ImageNtHeaders64>(&f),
        Ok(object::File::Pe32(f)) => pe_slots_of::<object::pe::ImageNtHeaders32>(&f),
        _ => Vec::new(),
    }
}

fn pe_slots_of<'a, Pe: ImageNtHeaders>(f: &PeFile<'a, Pe, &'a [u8]>) -> Vec<(Addr, String)> {
    use object::LittleEndian as LE;
    let mut out = Vec::new();
    let base = f.relative_address_base();
    let psz = std::mem::size_of::<Pe::ImageThunkData>() as u64;
    let Ok(Some(table)) = f.data_directories().import_table(f.data(), &f.section_table()) else { return out };
    let Ok(mut descs) = table.descriptors() else { return out };
    while let Ok(Some(d)) = descs.next() {
        let lib = table.name(d.name.get(LE)).map(|n| String::from_utf8_lossy(n).to_lowercase()).unwrap_or_default();
        let first = d.first_thunk.get(LE);
        let orig = match d.original_first_thunk.get(LE) {
            0 => first,
            o => o,
        };
        let Ok(mut thunks) = table.thunks(orig) else { continue };
        let mut i = 0u64;
        while let Ok(Some(th)) = thunks.next::<Pe>() {
            let name = if th.is_ordinal() {
                format!("{lib}!#{}", th.ordinal())
            } else {
                match table.hint_name(th.address()) {
                    Ok((_, n)) => format!("{lib}!{}", String::from_utf8_lossy(n)),
                    Err(_) => format!("{lib}!?"),
                }
            };
            out.push((Addr(base + first as u64 + i * psz), name));
            i += 1;
        }
    }
    out
}

fn pe_symbols<'a, Pe: ImageNtHeaders>(f: &PeFile<'a, Pe, &'a [u8]>, symbols: &mut Vec<Symbol>, have_slots: &mut bool) {
    for (addr, name) in pe_slots_of::<Pe>(f) {
        *have_slots = true;
        symbols.push(Symbol { name, addr, size: 0, kind: SymbolKind::Import });
    }
    for e in pe_exports_of::<Pe>(f) {
        if e.forwarder.is_some() || e.addr.0 == 0 {
            continue;
        }
        let name = e.name.unwrap_or_else(|| format!("ordinal_{}", e.ordinal));
        if !symbols.iter().any(|s| s.addr == e.addr && s.name == name) {
            symbols.push(Symbol { name, addr: e.addr, size: 0, kind: SymbolKind::Function });
        }
    }
}

/// ELF dynamic imports: the GOT slot (JUMP_SLOT / GLOB_DAT / ABS relocation target) of each
/// undefined dynamic symbol. Fills the address of the "!name" import already listed, else adds one.
fn elf_import_slots(obj: &object::File, symbols: &mut Vec<Symbol>) {
    use object::read::RelocationTarget;
    if !matches!(obj, object::File::Elf32(_) | object::File::Elf64(_)) {
        return;
    }
    let Some(relocs) = obj.dynamic_relocations() else { return };
    for (off, r) in relocs {
        let RelocationTarget::Symbol(idx) = r.target() else { continue };
        let Some(sym) = obj.dynamic_symbols().find(|s| s.index() == idx) else { continue };
        if !sym.is_undefined() {
            continue;
        }
        let Ok(n) = sym.name() else { continue };
        if n.is_empty() || off == 0 {
            continue;
        }
        let name = format!("!{n}");
        match symbols.iter_mut().find(|s| s.kind == SymbolKind::Import && s.addr.0 == 0 && s.name == name) {
            Some(s) => s.addr = Addr(off),
            None => symbols.push(Symbol { name, addr: Addr(off), size: 0, kind: SymbolKind::Import }),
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
