//! Sidecar files for runtime dispatch of indirect calls: a binary address table (entry address to
//! function id), the address-taken function list, PLT stubs with import sites, and the indirect
//! jumps still open. Function ids are the position in entry-address order in the Program.

use crate::elf::{ImportSite, PltStub, Unresolved};
use anyhow::{bail, Context, Result};
use recomp_core::Program;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::Path;

pub const SRC_CODE: u32 = 1;
pub const SRC_DATA: u32 = 2;
pub const SRC_RELOC: u32 = 4;
/// Entry is a PLT stub.
pub const FLAG_IMPORT_STUB: u32 = 8;
pub const FLAG_NORETURN: u32 = 16;
pub const ADDR_TAKEN_MASK: u32 = SRC_CODE | SRC_DATA | SRC_RELOC;

const MAGIC: &[u8; 4] = b"RCAT";
const VERSION: u32 = 1;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Imports {
    pub stubs: Vec<PltStub>,
    pub sites: Vec<ImportSite>,
}

pub struct Extras<'a> {
    pub stubs: &'a [PltStub],
    pub sites: &'a [ImportSite],
    pub unresolved: &'a [Unresolved],
    /// Function entry to `SRC_*` bits.
    pub taken: &'a HashMap<u64, u32>,
}

fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<u64> {
    let f = std::fs::File::create(p).with_context(|| format!("creating {}", p.display()))?;
    let mut w = BufWriter::new(f);
    serde_json::to_writer(&mut w, v)?;
    w.flush()?;
    Ok(std::fs::metadata(p)?.len())
}

/// Write `addrtable.bin`, `address_taken.json` (`[id, entry, source bits]`), `imports.json` and
/// `unresolved.json` into `dir`. Returns the number of address-taken functions.
pub fn write(prog: &Program, dir: &Path, ex: &Extras) -> Result<usize> {
    std::fs::create_dir_all(dir)?;
    let stub_addrs: HashSet<u64> = ex.stubs.iter().map(|s| s.addr).collect();
    let mut tb = Vec::with_capacity(16 + prog.functions.len() * 16);
    tb.extend(MAGIC);
    tb.extend(VERSION.to_le_bytes());
    tb.extend((prog.functions.len() as u32).to_le_bytes());
    tb.extend(0u32.to_le_bytes());
    let mut taken: Vec<(u32, u64, u32)> = Vec::new();
    for (id, f) in prog.functions.iter().enumerate() {
        let src = ex.taken.get(&f.entry.0).copied().unwrap_or(0);
        let mut flags = src;
        if stub_addrs.contains(&f.entry.0) {
            flags |= FLAG_IMPORT_STUB;
        }
        if f.no_return {
            flags |= FLAG_NORETURN;
        }
        tb.extend(f.entry.0.to_le_bytes());
        tb.extend((id as u32).to_le_bytes());
        tb.extend(flags.to_le_bytes());
        if src != 0 {
            taken.push((id as u32, f.entry.0, src));
        }
    }
    std::fs::write(dir.join("addrtable.bin"), tb)?;
    write_json(&dir.join("address_taken.json"), &taken)?;
    write_json(&dir.join("imports.json"), &Imports { stubs: ex.stubs.to_vec(), sites: ex.sites.to_vec() })?;
    write_json(&dir.join("unresolved.json"), &ex.unresolved)?;
    Ok(taken.len())
}

/// Guest address to function id, sorted by address.
pub struct AddrTable {
    /// `(entry, id, flags)`.
    pub recs: Vec<(u64, u32, u32)>,
}

impl AddrTable {
    pub fn load(p: impl AsRef<Path>) -> Result<AddrTable> {
        Self::parse(&std::fs::read(p.as_ref())?)
    }
    pub fn parse(b: &[u8]) -> Result<AddrTable> {
        if b.len() < 16 || &b[..4] != MAGIC {
            bail!("not an address table");
        }
        let u32at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        if u32at(4) != VERSION {
            bail!("unsupported address table version {}", u32at(4));
        }
        let n = u32at(8) as usize;
        if b.len() != 16 + n * 16 {
            bail!("address table length does not match its count");
        }
        let recs = (0..n)
            .map(|i| {
                let o = 16 + i * 16;
                (u64::from_le_bytes(b[o..o + 8].try_into().unwrap()), u32at(o + 8), u32at(o + 12))
            })
            .collect();
        Ok(AddrTable { recs })
    }
    /// `(id, flags)` of the function that starts at `addr`.
    pub fn lookup(&self, addr: u64) -> Option<(u32, u32)> {
        self.recs.binary_search_by_key(&addr, |r| r.0).ok().map(|i| (self.recs[i].1, self.recs[i].2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function};

    fn func(entry: u64) -> Function {
        Function {
            entry: Addr(entry),
            name: None,
            blocks: vec![Block { start: Addr(entry), end: Addr(entry + 4), edges: vec![Edge { kind: EdgeKind::Return, target: None }] }],
            jump_tables: vec![],
            no_return: entry == 0x2000,
        }
    }

    #[test]
    fn address_table_round_trips() {
        let mut p = Program::new(Arch::X86_64, Addr(0x400000), "t");
        p.functions = [0x1000, 0x2000, 0x3000, 0x4000].into_iter().map(func).collect();
        let dir = std::env::temp_dir().join(format!("rcfg-disp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let taken: HashMap<u64, u32> = [(0x3000, SRC_DATA | SRC_CODE), (0x3004, SRC_DATA)].into();
        let stubs = [PltStub { addr: 0x4000, slot: 0x9000, name: "puts".into() }];
        let n = write(&p, &dir, &Extras { stubs: &stubs, sites: &[], unresolved: &[], taken: &taken }).unwrap();
        assert_eq!(n, 1);
        let t = AddrTable::load(dir.join("addrtable.bin")).unwrap();
        assert_eq!(t.lookup(0x3000), Some((2, SRC_DATA | SRC_CODE)));
        assert_eq!(t.lookup(0x2000), Some((1, FLAG_NORETURN)));
        assert_eq!(t.lookup(0x4000), Some((3, FLAG_IMPORT_STUB)));
        assert_eq!(t.lookup(0x3004), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
