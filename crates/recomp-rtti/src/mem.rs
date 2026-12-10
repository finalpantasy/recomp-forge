//! A loaded image with dynamic relocations applied (ELF), plus pointer helpers.

use anyhow::{bail, Result};
use object::{Object, ObjectSymbol, RelocationFlags, RelocationTarget};
use recomp_core::{Addr, Arch, Image};
use std::collections::HashMap;

const FAKE_BASE: u64 = 0xFFFF_0000_0000_0000;
const FAKE_STRIDE: u64 = 0x1000;

pub struct Mem {
    pub img: Image,
    pub format: String,
    pub ptr: usize,
    /// Synthetic addresses for undefined dynamic symbols referenced by relocations.
    pub fake_names: HashMap<u64, String>,
    /// Defined symbols (name, addr, size) of the image, for role lookups.
    pub syms: Vec<(String, u64, u64)>,
}

impl Mem {
    pub fn parse(bytes: &[u8]) -> Result<Mem> {
        let mut img = Image::parse(bytes)?;
        let obj = object::File::parse(bytes)?;
        let format = format!("{:?}", obj.format()).to_lowercase();
        let ptr = img.arch.pointer_size();
        let mut fake_names = HashMap::new();
        if obj.format() == object::BinaryFormat::Elf && ptr == 8 {
            apply_elf_relocs(&obj, &mut img, &mut fake_names);
        }
        let mut syms = Vec::new();
        for s in obj.symbols().chain(obj.dynamic_symbols()) {
            if let Ok(n) = s.name() {
                if !n.is_empty() && s.address() != 0 && !s.is_undefined() {
                    syms.push((n.to_string(), s.address(), s.size()));
                }
            }
        }
        if img.arch == Arch::X86 && obj.format() == object::BinaryFormat::Elf {
            bail!("32-bit ELF is not supported");
        }
        Ok(Mem {
            img,
            format,
            ptr,
            fake_names,
            syms,
        })
    }

    pub fn is_fake(a: u64) -> bool {
        (FAKE_BASE..FAKE_BASE + 0x1000_0000).contains(&a)
    }

    /// Name of the fake/defined symbol that covers `a` (within 0x80 bytes of its start).
    pub fn symbol_covering(&self, a: u64) -> Option<&str> {
        if Self::is_fake(a) {
            let base = a & !(FAKE_STRIDE - 1);
            return self.fake_names.get(&base).map(|s| s.as_str());
        }
        self.syms
            .iter()
            .find(|(_, s, sz)| a >= *s && a < *s + (*sz).max(0x80))
            .map(|(n, _, _)| n.as_str())
    }

    pub fn is_code(&self, a: u64) -> bool {
        if Self::is_fake(a) {
            let name = self.symbol_covering(a).unwrap_or("");
            return !(name.starts_with("_ZTV")
                || name.starts_with("_ZTI")
                || name.starts_with("_ZTS")
                || name.starts_with("_ZTT"));
        }
        self.img.is_exec(Addr(a))
    }

    pub fn word(&self, a: u64) -> Option<u64> {
        self.img.read_ptr(Addr(a)).map(|x| x.0)
    }

    /// NUL-terminated printable ASCII string at `a`, at most `max` bytes.
    pub fn cstr(&self, a: u64, max: usize) -> Option<&str> {
        let b = self.img.bytes_at(Addr(a));
        let n = b.iter().take(max).position(|&c| c == 0)?;
        let s = &b[..n];
        if s.iter().all(|&c| (0x20..0x7f).contains(&c)) {
            std::str::from_utf8(s).ok()
        } else {
            None
        }
    }

    /// Non-executable sections with file data: where RTTI structures live.
    pub fn data_sections(&self) -> impl Iterator<Item = &recomp_core::Section> {
        self.img
            .sections
            .iter()
            .filter(|s| !s.perms.x && !s.data.is_empty())
    }
}

fn apply_elf_relocs(obj: &object::File, img: &mut Image, fake_names: &mut HashMap<u64, String>) {
    let Some(rels) = obj.dynamic_relocations() else {
        return;
    };
    let mut syms: HashMap<object::SymbolIndex, (String, u64, bool)> = HashMap::new();
    for s in obj.dynamic_symbols() {
        syms.insert(
            s.index(),
            (
                s.name().unwrap_or("").to_string(),
                s.address(),
                s.is_undefined(),
            ),
        );
    }
    let aarch64 = img.arch == Arch::Aarch64;
    let mut fake_of: HashMap<String, u64> = HashMap::new();
    let mut writes: Vec<(u64, u64)> = Vec::new();
    for (off, r) in rels {
        let RelocationFlags::Elf { r_type } = r.flags() else {
            continue;
        };
        // (relative, absolute-symbol 64, glob-dat) per architecture
        let (rel, abs, glob) = if aarch64 {
            (1027, 257, 1025)
        } else {
            (8, 1, 6)
        };
        let val = if r_type == rel {
            r.addend() as u64
        } else if r_type == abs || r_type == glob {
            let RelocationTarget::Symbol(i) = r.target() else {
                continue;
            };
            let Some((name, addr, undef)) = syms.get(&i) else {
                continue;
            };
            let base = if *undef || *addr == 0 {
                if name.is_empty() {
                    continue;
                }
                let n = fake_of.len() as u64;
                let f = *fake_of
                    .entry(name.clone())
                    .or_insert(FAKE_BASE + (n + 1) * FAKE_STRIDE);
                fake_names.insert(f, name.clone());
                f
            } else {
                *addr
            };
            base.wrapping_add(if r_type == abs { r.addend() as u64 } else { 0 })
        } else {
            continue;
        };
        writes.push((off, val));
    }
    for (off, val) in writes {
        if let Some(s) = img
            .sections
            .iter_mut()
            .find(|s| off >= s.vaddr.0 && off + 8 <= s.vaddr.0 + s.data.len() as u64)
        {
            let o = (off - s.vaddr.0) as usize;
            s.data[o..o + 8].copy_from_slice(&val.to_le_bytes());
        }
    }
}
