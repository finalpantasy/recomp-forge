//! Signature database: in-memory form, compact binary file, JSON export, merge.

use anyhow::{bail, ensure, Result};
use recomp_core::Arch;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"RFSG";
pub const VERSION: u32 = 1;

/// What a relocation site inside a signature refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RefKind {
    /// Any other relocation (data address, section offset, ...).
    Other = 0,
    /// A direct call/branch whose target is a function: x86 rel32 (site + 4 + disp) or
    /// AArch64 BL/B imm26. Used for the cross-check between matched functions.
    Call = 1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigRef {
    /// Byte offset of the relocation site from the function start.
    pub offset: u32,
    pub kind: RefKind,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    pub arch: Arch,
    pub name: String,
    /// Other names with the identical pattern (a collision), sorted. Empty when unique.
    pub aliases: Vec<String>,
    /// Pattern bytes; bits outside `mask` are zero.
    pub bytes: Vec<u8>,
    /// Per byte: bits that must match (0xFF fixed, 0x00 wildcard, partial for AArch64 fields).
    pub mask: Vec<u8>,
    pub refs: Vec<SigRef>,
}

impl Sig {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Fixed bits divided by 8: how many bytes' worth of information the pattern pins down.
    pub fn fixed_bytes(&self) -> usize {
        self.mask.iter().map(|m| m.count_ones() as usize).sum::<usize>() / 8
    }
    pub fn is_collision(&self) -> bool {
        !self.aliases.is_empty()
    }
    /// Leading run of fully fixed bytes (capped at 4): the index key length.
    pub fn lead_fixed(&self) -> usize {
        self.mask.iter().take(4).take_while(|&&m| m == 0xFF).count()
    }
}

#[derive(Debug, Default, Clone)]
pub struct Db {
    pub sigs: Vec<Sig>,
}

#[derive(Serialize)]
struct JsonSig<'a> {
    name: &'a str,
    aliases: &'a [String],
    arch: Arch,
    length: usize,
    fixed_bytes: usize,
    pattern: String,
    mask: String,
    refs: &'a [SigRef],
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arch_id(a: Arch) -> u8 {
    match a {
        Arch::X86 => 0,
        Arch::X86_64 => 1,
        Arch::Aarch64 => 2,
    }
}
fn arch_from(b: u8) -> Result<Arch> {
    Ok(match b {
        0 => Arch::X86,
        1 => Arch::X86_64,
        2 => Arch::Aarch64,
        _ => bail!("bad arch id {b}"),
    })
}

fn put_var(v: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        v.push((x as u8) | 0x80);
        x >>= 7;
    }
    v.push(x as u8);
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.p + n <= self.b.len(), "truncated signature file");
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn var(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut sh = 0;
        loop {
            let b = self.u8()?;
            ensure!(sh < 64, "bad varint");
            x |= ((b & 0x7F) as u64) << sh;
            if b & 0x80 == 0 {
                return Ok(x);
            }
            sh += 7;
        }
    }
}

impl Db {
    pub fn new() -> Db {
        Db::default()
    }

    /// Merge identical patterns: same name collapses, different names become aliases of the
    /// smallest name. Returns the number of collision groups. Output is sorted for stability.
    pub fn dedupe(&mut self) -> usize {
        let old = std::mem::take(&mut self.sigs);
        let mut idx: HashMap<(u8, Vec<u8>, Vec<u8>), usize> = HashMap::new();
        let mut out: Vec<Sig> = Vec::with_capacity(old.len());
        for s in old {
            let key = (arch_id(s.arch), s.bytes.clone(), s.mask.clone());
            match idx.get(&key) {
                None => {
                    idx.insert(key, out.len());
                    out.push(s);
                }
                Some(&i) => {
                    let t = &mut out[i];
                    let mut names: Vec<String> = std::iter::once(t.name.clone())
                        .chain(t.aliases.iter().cloned())
                        .chain(std::iter::once(s.name.clone()))
                        .chain(s.aliases.iter().cloned())
                        .collect();
                    names.sort();
                    names.dedup();
                    t.name = names.remove(0);
                    t.aliases = names;
                }
            }
        }
        let groups = out.iter().filter(|s| s.is_collision()).count();
        out.sort_by(|a, b| (arch_id(a.arch), &a.name).cmp(&(arch_id(b.arch), &b.name)));
        self.sigs = out;
        groups
    }

    pub fn drop_collisions(&mut self) -> usize {
        let n = self.sigs.len();
        self.sigs.retain(|s| !s.is_collision());
        n - self.sigs.len()
    }

    pub fn merge(dbs: impl IntoIterator<Item = Db>) -> Db {
        let mut m = Db::new();
        for d in dbs {
            m.sigs.extend(d.sigs);
        }
        m.dedupe();
        m
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut strings: Vec<&str> = Vec::new();
        let mut sidx: HashMap<&str, u32> = HashMap::new();
        fn id<'a>(s: &'a str, strings: &mut Vec<&'a str>, sidx: &mut HashMap<&'a str, u32>) -> u32 {
            if let Some(&i) = sidx.get(s) {
                return i;
            }
            let i = strings.len() as u32;
            strings.push(s);
            sidx.insert(s, i);
            i
        }
        let mut body = Vec::new();
        for s in &self.sigs {
            body.push(arch_id(s.arch));
            put_var(&mut body, id(&s.name, &mut strings, &mut sidx) as u64);
            put_var(&mut body, s.aliases.len() as u64);
            for a in &s.aliases {
                put_var(&mut body, id(a, &mut strings, &mut sidx) as u64);
            }
            put_var(&mut body, s.bytes.len() as u64);
            body.extend_from_slice(&s.bytes);
            // mask as runs of (value, count)
            let mut runs: Vec<(u8, u64)> = Vec::new();
            for &m in &s.mask {
                match runs.last_mut() {
                    Some((v, c)) if *v == m => *c += 1,
                    _ => runs.push((m, 1)),
                }
            }
            put_var(&mut body, runs.len() as u64);
            for (v, c) in runs {
                body.push(v);
                put_var(&mut body, c);
            }
            put_var(&mut body, s.refs.len() as u64);
            for r in &s.refs {
                put_var(&mut body, r.offset as u64);
                body.push(r.kind as u8);
                put_var(&mut body, id(&r.target, &mut strings, &mut sidx) as u64);
            }
        }
        let mut out = Vec::with_capacity(body.len() + 64);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.sigs.len() as u32).to_le_bytes());
        for s in &strings {
            put_var(&mut out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        out.extend_from_slice(&body);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Db> {
        let mut r = Rd { b, p: 0 };
        ensure!(r.take(4)? == MAGIC, "not a recomp-sigs database (bad magic)");
        let v = r.u32()?;
        ensure!(v == VERSION, "unsupported database version {v} (this build reads {VERSION})");
        let ns = r.u32()? as usize;
        let nsig = r.u32()? as usize;
        let mut strings = Vec::with_capacity(ns.min(1 << 20));
        for _ in 0..ns {
            let n = r.var()? as usize;
            strings.push(String::from_utf8_lossy(r.take(n)?).into_owned());
        }
        let get = |i: u64| -> Result<String> {
            strings.get(i as usize).cloned().ok_or_else(|| anyhow::anyhow!("bad string index {i}"))
        };
        let mut sigs = Vec::with_capacity(nsig.min(1 << 20));
        for _ in 0..nsig {
            let arch = arch_from(r.u8()?)?;
            let name = get(r.var()?)?;
            let na = r.var()? as usize;
            let mut aliases = Vec::new();
            for _ in 0..na {
                aliases.push(get(r.var()?)?);
            }
            let len = r.var()? as usize;
            let bytes = r.take(len)?.to_vec();
            let nr = r.var()? as usize;
            let mut mask = Vec::with_capacity(len);
            for _ in 0..nr {
                let v = r.u8()?;
                let c = r.var()? as usize;
                ensure!(mask.len() + c <= len, "mask longer than pattern");
                mask.resize(mask.len() + c, v);
            }
            ensure!(mask.len() == len, "mask shorter than pattern");
            let nrefs = r.var()? as usize;
            let mut refs = Vec::new();
            for _ in 0..nrefs {
                let offset = r.var()? as u32;
                let kind = if r.u8()? == 1 { RefKind::Call } else { RefKind::Other };
                refs.push(SigRef { offset, kind, target: get(r.var()?)? });
            }
            sigs.push(Sig { arch, name, aliases, bytes, mask, refs });
        }
        Ok(Db { sigs })
    }

    pub fn save(&self, p: impl AsRef<Path>) -> Result<()> {
        std::fs::write(p, self.to_bytes())?;
        Ok(())
    }
    pub fn load(p: impl AsRef<Path>) -> Result<Db> {
        Db::from_bytes(&std::fs::read(p)?)
    }

    pub fn to_json(&self) -> String {
        let v: Vec<JsonSig> = self
            .sigs
            .iter()
            .map(|s| JsonSig {
                name: &s.name,
                aliases: &s.aliases,
                arch: s.arch,
                length: s.len(),
                fixed_bytes: s.fixed_bytes(),
                pattern: hex(&s.bytes),
                mask: hex(&s.mask),
                refs: &s.refs,
            })
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({ "version": VERSION, "signatures": v })).unwrap()
    }
}
