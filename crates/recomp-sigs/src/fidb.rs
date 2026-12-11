//! Reader for Ghidra FunctionID databases (`.fidb` / packed `.fidbf`).
//!
//! Layers, from the outside in (all read from Ghidra's public source, Apache-2.0):
//!
//! 1. `ItemSerializer`: a Java object-stream header, then one deflated zip entry holding the
//!    database file.
//! 2. `LocalBufferFile`: block 0 is a header (block size at byte 20), every later block is
//!    `flag(1) id(4) data`; buffer *n* lives in block *n + 1*.
//! 3. `DBHandle`: buffer 0 holds integer parameters (param 0 = master table root); the master
//!    table lists every table with its root buffer and index column (-1 = primary).
//! 4. B-trees of long-keyed records. Leaves are chained; interior nodes are walked leftmost.
//!
//! Only reading is implemented. Index tables are ignored (lookups are rebuilt in memory).

use crate::fid::{FidDb, FidFunc, Library};
use crate::fid_hash::Quad;
use anyhow::{bail, ensure, Context, Result};
use recomp_core::Arch;
use std::collections::HashMap;
use std::io::Read;

const OBJ_MAGIC: u64 = 0x2e30_2126_34e9_2c20;
const BUF_MAGIC: u64 = 0x2f30_312c_3429_2c2a;

fn be32(b: &[u8], o: usize) -> i32 {
    i32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn be64(b: &[u8], o: usize) -> i64 {
    i64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

/// Unwrap the packed container and return the buffer file bytes.
pub fn unpack(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > 8 + 6 && u64::from_be_bytes(data[6..14].try_into().unwrap()) == OBJ_MAGIC {
        let zip = data.windows(4).position(|w| w == b"PK\x03\x04").context("no zip entry after the item header")?;
        let h = &data[zip..];
        ensure!(h.len() > 30, "truncated zip header");
        ensure!(u16::from_le_bytes([h[8], h[9]]) == 8, "zip entry is not deflated");
        let skip = 30 + u16::from_le_bytes([h[26], h[27]]) as usize + u16::from_le_bytes([h[28], h[29]]) as usize;
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(&h[skip..]).read_to_end(&mut out).context("inflate")?;
        Ok(out)
    } else {
        Ok(data.to_vec())
    }
}

struct Buffers<'a> {
    d: &'a [u8],
    block: usize,
}
impl<'a> Buffers<'a> {
    fn new(d: &'a [u8]) -> Result<Self> {
        ensure!(d.len() > 32 && u64::from_be_bytes(d[0..8].try_into().unwrap()) == BUF_MAGIC, "not a Ghidra buffer file");
        let block = be32(d, 20) as usize;
        ensure!(block > 32 && d.len() % block == 0, "bad block size {block}");
        Ok(Buffers { d, block })
    }
    fn buf(&self, id: i32) -> Result<&'a [u8]> {
        ensure!(id >= 0, "negative buffer id");
        let s = (id as usize + 1) * self.block;
        ensure!(s + self.block <= self.d.len(), "buffer {id} out of range");
        ensure!(self.d[s] & 1 == 0, "buffer {id} is empty");
        Ok(&self.d[s + 5..s + self.block])
    }
}

#[derive(Clone, Copy)]
enum Ft {
    I8,
    I16,
    I32,
    I64,
    Str,
    Bin,
}
#[derive(Debug, Clone)]
#[allow(dead_code)]
enum Val {
    N(i64),
    S(String),
    B(Vec<u8>),
}
impl Val {
    fn n(&self) -> i64 {
        if let Val::N(n) = self { *n } else { 0 }
    }
    fn s(&self) -> &str {
        if let Val::S(s) = self { s } else { "" }
    }
}

fn read_fields(b: &[u8], mut o: usize, schema: &[Ft]) -> Result<Vec<Val>> {
    let mut v = Vec::new();
    for f in schema {
        let need = match f {
            Ft::I8 => 1,
            Ft::I16 => 2,
            Ft::I32 => 4,
            Ft::I64 => 8,
            _ => 4,
        };
        ensure!(o + need <= b.len(), "record runs past its buffer");
        match f {
            Ft::I8 => {
                v.push(Val::N(b[o] as i8 as i64));
                o += 1;
            }
            Ft::I16 => {
                v.push(Val::N(i16::from_be_bytes([b[o], b[o + 1]]) as i64));
                o += 2;
            }
            Ft::I32 => {
                v.push(Val::N(be32(b, o) as i64));
                o += 4;
            }
            Ft::I64 => {
                v.push(Val::N(be64(b, o)));
                o += 8;
            }
            Ft::Str | Ft::Bin => {
                let n = be32(b, o);
                o += 4;
                let n = n.max(0) as usize;
                ensure!(o + n <= b.len(), "field runs past its buffer");
                let raw = b[o..o + n].to_vec();
                o += n;
                v.push(if matches!(f, Ft::Str) { Val::S(String::from_utf8_lossy(&raw).into_owned()) } else { Val::B(raw) });
            }
        }
    }
    Ok(v)
}

fn fixed_len(schema: &[Ft]) -> Option<usize> {
    schema.iter().try_fold(0, |a, f| match f {
        Ft::I8 => Some(a + 1),
        Ft::I16 => Some(a + 2),
        Ft::I32 => Some(a + 4),
        Ft::I64 => Some(a + 8),
        _ => None,
    })
}

/// All `(key, fields)` of one long-keyed table, in key order.
fn scan(bf: &Buffers, root: i32, schema: &[Ft]) -> Result<Vec<(i64, Vec<Val>)>> {
    let mut id = root;
    // descend leftmost
    for _ in 0..64 {
        let b = bf.buf(id)?;
        if b[0] == 0 {
            ensure!(be32(b, 1) > 0, "empty interior node");
            id = be32(b, 5 + 8);
        } else {
            break;
        }
    }
    let mut out = Vec::new();
    let mut guard = 0;
    while id >= 0 {
        guard += 1;
        ensure!(guard < 10_000_000, "leaf chain loop");
        let b = bf.buf(id)?;
        let n = be32(b, 1) as usize;
        let next = be32(b, 9);
        match b[0] {
            2 => {
                let len = fixed_len(schema).context("fixed record node for a variable schema")?;
                for i in 0..n {
                    let o = 13 + i * (8 + len);
                    out.push((be64(b, o), read_fields(b, o + 8, schema)?));
                }
            }
            1 => {
                for i in 0..n {
                    let e = 13 + i * 13;
                    if b[e + 12] != 0 {
                        continue; // chained-buffer record: not used by the tables we read
                    }
                    out.push((be64(b, e), read_fields(b, be32(b, e + 8) as usize, schema)?));
                }
            }
            t => bail!("unexpected leaf node type {t}"),
        }
        id = next;
    }
    Ok(out)
}

/// Parse a Ghidra FID database. Functions of one processor are kept: `want` picks it, else the
/// architecture with the most libraries.
pub fn read_fidb(data: &[u8], want: Option<Arch>) -> Result<Vec<FidDb>> {
    let raw = unpack(data)?;
    let bf = Buffers::new(&raw)?;
    let p0 = bf.buf(0)?;
    ensure!(p0[0] == 9, "buffer 0 is not the parameter block");
    let master_root = be32(p0, 6);
    use Ft::*;
    let master = scan(&bf, master_root, &[Str, I32, I32, I8, Bin, Str, I32, I64, I32]).context("master table")?;
    let mut roots: HashMap<String, i32> = HashMap::new();
    for (_, r) in &master {
        if r[6].n() == -1 {
            roots.insert(r[0].s().to_string(), r[2].n() as i32);
        }
    }
    let root = |n: &str| roots.get(n).copied().with_context(|| format!("table `{n}` missing"));
    let strings: HashMap<i64, String> = scan(&bf, root("Strings Table")?, &[Str])?.into_iter().map(|(k, f)| (k, f[0].s().to_string())).collect();
    let libs = scan(&bf, root("Libraries Table")?, &[Str, Str, Str, Str, Str, I32, I32, Str])?;
    let funcs = scan(&bf, root("Functions Table")?, &[I16, I64, I8, I64, I64, I64, I64, I64, I8])?;
    let sup: Vec<u64> = scan(&bf, root("Superior Table")?, &[])?.into_iter().map(|(k, _)| k as u64).collect();
    let inf: Vec<u64> = scan(&bf, root("Inferior Table")?, &[])?.into_iter().map(|(k, _)| k as u64).collect();
    let arch_of = |lang: &str| -> Option<Arch> {
        let mut p = lang.split(':');
        let (proc_, _end, size) = (p.next()?, p.next()?, p.next()?);
        match (proc_, size) {
            ("x86", "32") => Some(Arch::X86),
            ("x86", "64") => Some(Arch::X86_64),
            ("AARCH64", "64") => Some(Arch::Aarch64),
            _ => None,
        }
    };
    let mut lib_arch: HashMap<i64, Arch> = HashMap::new();
    let mut count: HashMap<Arch, usize> = HashMap::new();
    for (k, l) in &libs {
        if let Some(a) = arch_of(l[4].s()) {
            lib_arch.insert(*k, a);
            *count.entry(a).or_default() += 1;
        }
    }
    let arch = match want {
        Some(a) => a,
        None => *count.iter().max_by_key(|(_, c)| **c).map(|(a, _)| a).context("no x86/AArch64 libraries in the database")?,
    };
    let mut db = FidDb::new(arch);
    let mut lib_idx: HashMap<i64, u32> = HashMap::new();
    for (k, l) in &libs {
        if lib_arch.get(k) == Some(&arch) {
            lib_idx.insert(*k, db.libs.len() as u32);
            db.libs.push(Library { family: l[0].s().to_string(), version: l[1].s().to_string(), variant: l[2].s().to_string() });
        }
    }
    for (k, f) in &funcs {
        let Some(&lib) = lib_idx.get(&f[4].n()) else { continue };
        let name = strings.get(&f[5].n()).cloned().unwrap_or_default();
        db.funcs.push(FidFunc {
            id: *k as u64,
            lib,
            name,
            quad: Quad { code_units: f[0].n() as u16, full: f[1].n() as u64, spec_extra: f[2].n() as u8, specific: f[3].n() as u64 },
            flags: f[8].n() as u8,
        });
    }
    db.superior = sup.into_iter().collect();
    db.inferior = inf.into_iter().collect();
    db.reindex();
    Ok(vec![db])
}
