//! lld link map (`lifted.map`) reader: host RVA -> symbol, unit object, section extent.
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Sym {
    pub rva: u64,
    pub name: String,
    pub unit: u32,
}

#[derive(Debug, Clone)]
pub struct Unit {
    pub rva: u64,
    pub size: u64,
    pub path: String,
}

#[derive(Debug, Default)]
pub struct MapIndex {
    pub syms: Vec<Sym>,
    pub units: Vec<Unit>,
    pub text_start: u64,
    pub text_end: u64,
    pub image_end: u64,
}

pub fn guest_of(name: &str) -> Option<u64> {
    let h = name.strip_prefix("f_")?;
    u64::from_str_radix(h, 16).ok()
}

impl MapIndex {
    pub fn parse(text: &str) -> MapIndex {
        let mut m = MapIndex::default();
        let mut cur_unit = u32::MAX;
        let mut all: Vec<Sym> = Vec::new();
        for line in text.lines() {
            let b = line.as_bytes();
            if b.len() < 20 || !b[0].is_ascii_hexdigit() {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(a), Some(sz), Some(al)) = (it.next(), it.next(), it.next()) else { continue };
            let (Ok(addr), Ok(size)) = (u64::from_str_radix(a, 16), u64::from_str_radix(sz, 16)) else { continue };
            let align: u64 = al.parse().unwrap_or(0);
            let rest: Vec<&str> = it.collect();
            let Some(last) = rest.last().copied() else { continue };
            if last.contains(":(") {
                cur_unit = m.units.len() as u32;
                m.units.push(Unit { rva: addr, size, path: last.to_string() });
            } else if last.starts_with('.') && align > 0 {
                if !last.starts_with(".debug") && size > 0 {
                    m.image_end = m.image_end.max(addr + size);
                }
                if last == ".text" && m.text_end == 0 {
                    m.text_start = addr;
                    m.text_end = addr + size;
                }
            } else {
                all.push(Sym { rva: addr, name: last.to_string(), unit: cur_unit });
            }
        }
        all.sort_by(|a, b| a.rva.cmp(&b.rva).then_with(|| {
            // prefer guest functions, then anything else, at the same address
            let pa = a.name.starts_with("f_");
            let pb = b.name.starts_with("f_");
            pb.cmp(&pa)
        }));
        all.dedup_by(|b, a| a.rva == b.rva);
        m.syms = all;
        m
    }

    pub fn load(path: &std::path::Path) -> anyhow::Result<MapIndex> {
        let bytes = std::fs::read(path)?;
        Ok(MapIndex::parse(&String::from_utf8_lossy(&bytes)))
    }

    pub fn in_text(&self, rva: u64) -> bool {
        rva >= self.text_start && rva < self.text_end
    }

    pub fn in_image(&self, rva: u64) -> bool {
        rva < self.image_end
    }

    /// Symbol at or before `rva`, with its extent (up to the next symbol or the unit end).
    pub fn find(&self, rva: u64) -> Option<(&Sym, u64)> {
        let i = self.syms.partition_point(|s| s.rva <= rva);
        let s = self.syms.get(i.checked_sub(1)?)?;
        let mut end = self.syms.get(i).map(|n| n.rva).unwrap_or(self.text_end);
        if let Some(u) = self.unit_of(s.rva) {
            end = end.min(u.rva + u.size).max(s.rva);
        }
        Some((s, end - s.rva))
    }

    pub fn unit_of(&self, rva: u64) -> Option<&Unit> {
        let mut best: Option<&Unit> = None;
        let i = self.units.partition_point(|u| u.rva <= rva);
        // units are in link order, so addresses are non-decreasing; scan back over empty ones
        for u in self.units[..i].iter().rev().take(8) {
            if rva < u.rva + u.size {
                best = Some(u);
                break;
            }
        }
        best
    }

    /// Guest function address -> host rva.
    pub fn guest_index(&self) -> HashMap<u64, u64> {
        self.syms.iter().filter_map(|s| guest_of(&s.name).map(|g| (g, s.rva))).collect()
    }
}

/// `A:/x/o/unit_0946.o:(.text)` -> `unit_0946`
pub fn unit_stem(path: &str) -> Option<String> {
    let p = path.split(":(").next()?;
    let file = p.rsplit(['/', '\\']).next()?;
    Some(file.strip_suffix(".o").unwrap_or(file).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE: &str = "Address  Size     Align Out     In      Symbol\n\
00001000 00100000  4096 .text\n\
00001000 00000100    16         o/dispatch.o:(.text)\n\
00001000 00000000     0                 rf_dispatch\n\
00001100 00000400    16         o/unit_0001.o:(.text)\n\
00001100 00000000     0                 f_401000\n\
00001100 00000000     0                 f_401000\n\
00001200 00000000     0                 f_401100\n\
00001500 00000200    16         o/unit_0002.o:(.text)\n\
00001500 00000000     0                 f_402000\n\
00101000 00000100  4096 .rdata\n\
00101000 00000000     0                 .refptr.foo\n";

    #[test]
    fn rva_lookup() {
        let m = MapIndex::parse(SAMPLE);
        assert_eq!((m.text_start, m.text_end), (0x1000, 0x101000));
        assert_eq!(m.image_end, 0x101100);
        let (s, size) = m.find(0x1180).unwrap();
        assert_eq!((s.name.as_str(), size), ("f_401000", 0x100));
        let (s, size) = m.find(0x1250).unwrap();
        assert_eq!(s.name, "f_401100");
        assert_eq!(size, 0x300);
        assert_eq!(unit_stem(&m.unit_of(0x1250).unwrap().path).unwrap(), "unit_0001");
        assert_eq!(guest_of("f_402000"), Some(0x402000));
    }
}
