//! Generated fixtures for tests (no real game data): NSO, NRO, PFS0, HFS0 and NCA headers.
//!
//! Memory layout of the generated module: .text 0..0x1000 (random bytes), .rodata
//! 0x1000..0x2000 (.dynstr at 0x1100, .dynsym at 0x1200 with two imports and one export,
//! .rela.dyn at 0x1400, .eh_frame_hdr at 0x1600), .data 0x2000..0x3000 (.dynamic at 0x2000,
//! relocation slots at 0x2400), then 0x2000 bytes of .bss.

use crate::nca::xts;
use crate::sha256;
use rand::{RngCore, SeedableRng};

pub const TEXT: u32 = 0;
pub const RO: u32 = 0x1000;
pub const DATA: u32 = 0x2000;
pub const BSS: u32 = 0x3000;
pub const BSS_SIZE: u32 = 0x2000;
pub const EXPORT_NAME: &str = "exported_fn";
pub const EXPORT_VALUE: u64 = 0x40;
pub const SLOT_REL1: usize = 0x2400;
pub const SLOT_REL2: usize = 0x2408;
pub const SLOT_GLOB: usize = 0x2410;

fn put32(m: &mut [u8], o: usize, v: u32) {
    m[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(m: &mut [u8], o: usize, v: u64) {
    m[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Flat 0x3000-byte memory image with MOD0 at `mod_off`.
pub fn build_mem(seed: u64, mod_off: usize) -> Vec<u8> {
    let mut m = vec![0u8; 0x3000];
    rand::rngs::StdRng::seed_from_u64(seed).fill_bytes(&mut m[..0x1000]);
    put32(&mut m, 4, mod_off as u32);
    m[mod_off..mod_off + 4].copy_from_slice(b"MOD0");
    put32(&mut m, mod_off + 4, (DATA as usize - mod_off) as u32);
    put32(&mut m, mod_off + 8, (BSS as usize - mod_off) as u32);
    put32(&mut m, mod_off + 12, ((BSS + BSS_SIZE) as usize - mod_off) as u32);
    put32(&mut m, mod_off + 16, (0x1600 - mod_off) as u32);
    put32(&mut m, mod_off + 20, (0x1620 - mod_off) as u32);
    put32(&mut m, mod_off + 24, 0);
    // .dynstr
    let strs = b"\0imp_a\0imp_b\0exported_fn\0";
    m[0x1100..0x1100 + strs.len()].copy_from_slice(strs);
    // .dynsym: null, imp_a, imp_b, exported_fn
    let sym = |m: &mut Vec<u8>, i: usize, name: u32, shndx: u16, val: u64, size: u64| {
        let p = 0x1200 + 24 * i;
        put32(m, p, name);
        m[p + 4] = 0x12;
        m[p + 6..p + 8].copy_from_slice(&shndx.to_le_bytes());
        put64(m, p + 8, val);
        put64(m, p + 16, size);
    };
    sym(&mut m, 1, 1, 0, 0, 0);
    sym(&mut m, 2, 7, 0, 0, 0);
    sym(&mut m, 3, 13, 1, EXPORT_VALUE, 8);
    // .rela.dyn: two RELATIVE, one GLOB_DAT against imp_a (symbol 1)
    let rela = |m: &mut Vec<u8>, i: usize, off: u64, ty: u64, sym: u64, add: u64| {
        let p = 0x1400 + 24 * i;
        put64(m, p, off);
        put64(m, p + 8, (sym << 32) | ty);
        put64(m, p + 16, add);
    };
    rela(&mut m, 0, SLOT_REL1 as u64, 1027, 0, 0x40);
    rela(&mut m, 1, SLOT_REL2 as u64, 1027, 0, 0x1000);
    rela(&mut m, 2, SLOT_GLOB as u64, 1025, 1, 0);
    m[0x1600..0x1620].copy_from_slice(&[0x01, 0x1b, 0x03, 0x3b, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    // SysV hash: one bucket, four chain entries (null + three symbols)
    put32(&mut m, 0x1700, 1);
    put32(&mut m, 0x1704, 4);
    // .dynamic
    let dynv: [(u64, u64); 8] = [(5, 0x1100), (6, 0x1200), (10, 0x40), (11, 24), (7, 0x1400), (8, 72), (4, 0x1700), (0, 0)];
    for (i, (t, v)) in dynv.iter().enumerate() {
        put64(&mut m, DATA as usize + 16 * i, *t);
        put64(&mut m, DATA as usize + 16 * i + 8, *v);
    }
    m
}

/// NSO file. `compress` is a 3-bit mask of segments to LZ4-compress; `hash_check` sets the
/// three check-hash flags; `extra_flags` ORs additional (possibly unknown) flag bits.
pub fn build_nso(seed: u64, compress: u32, hash_check: bool, extra_flags: u32) -> Vec<u8> {
    build_nso_from_mem(&build_mem(seed, 0x100), compress, hash_check, extra_flags)
}

/// Like [`build_nso`] for a caller-made 0x3000-byte memory image (see [`build_mem`]).
pub fn build_nso_from_mem(mem: &[u8], compress: u32, hash_check: bool, extra_flags: u32) -> Vec<u8> {
    let segs = [(TEXT, 0x1000usize), (RO, 0x1000), (DATA, 0x1000)];
    let mut h = vec![0u8; 0x100];
    h[0..4].copy_from_slice(b"NSO0");
    let flags = compress | if hash_check { 0x38 } else { 0 } | extra_flags;
    put32(&mut h, 0xC, flags);
    let mut body = Vec::new();
    for (i, &(mo, sz)) in segs.iter().enumerate() {
        let raw = &mem[mo as usize..mo as usize + sz];
        let stored = if compress & (1 << i) != 0 { lz4_flex::block::compress(raw) } else { raw.to_vec() };
        put32(&mut h, 0x10 + 0x10 * i, (0x100 + body.len()) as u32);
        put32(&mut h, 0x14 + 0x10 * i, mo);
        put32(&mut h, 0x18 + 0x10 * i, sz as u32);
        put32(&mut h, 0x60 + 4 * i, stored.len() as u32);
        h[0xA0 + 0x20 * i..0xC0 + 0x20 * i].copy_from_slice(&sha256(raw));
        body.extend_from_slice(&stored);
    }
    put32(&mut h, 0x3C, BSS_SIZE);
    for (i, b) in h[0x40..0x60].iter_mut().enumerate() {
        *b = 0xB0 + i as u8;
    }
    put32(&mut h, 0x90, 0x100); // dynstr offset (relative to .rodata)
    put32(&mut h, 0x94, 0x40);
    put32(&mut h, 0x98, 0x200); // dynsym
    put32(&mut h, 0x9C, 96);
    h.extend_from_slice(&body);
    h
}

/// NRO file (header inside .text). With `assets`, an ASET block follows.
pub fn build_nro(seed: u64, assets: bool) -> Vec<u8> {
    let mut m = build_mem(seed, 0x80);
    m[0x10..0x14].copy_from_slice(b"NRO0");
    put32(&mut m, 0x14, 0);
    put32(&mut m, 0x18, 0x3000);
    put32(&mut m, 0x1C, 0);
    for (i, &mo) in [TEXT, RO, DATA].iter().enumerate() {
        put32(&mut m, 0x20 + 8 * i, mo);
        put32(&mut m, 0x24 + 8 * i, 0x1000);
    }
    put32(&mut m, 0x38, BSS_SIZE);
    for b in m[0x40..0x60].iter_mut() {
        *b = 0x5A;
    }
    if assets {
        let mut a = vec![0u8; 0x38 + 16];
        a[0..4].copy_from_slice(b"ASET");
        put64(&mut a, 8, 0x38);
        put64(&mut a, 16, 8);
        put64(&mut a, 24, 0x40);
        put64(&mut a, 32, 8);
        a[0x38..0x40].copy_from_slice(b"ICON0000");
        a[0x40..0x48].copy_from_slice(b"NACP0000");
        m.extend_from_slice(&a);
    }
    m
}

pub fn build_pfs0(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut strs = Vec::new();
    let mut offs = Vec::new();
    for (n, _) in entries {
        offs.push(strs.len() as u32);
        strs.extend_from_slice(n.as_bytes());
        strs.push(0);
    }
    let mut v = Vec::new();
    v.extend_from_slice(b"PFS0");
    v.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    v.extend_from_slice(&(strs.len() as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    let mut off = 0u64;
    for (i, (_, d)) in entries.iter().enumerate() {
        v.extend_from_slice(&off.to_le_bytes());
        v.extend_from_slice(&(d.len() as u64).to_le_bytes());
        v.extend_from_slice(&offs[i].to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        off += d.len() as u64;
    }
    v.extend_from_slice(&strs);
    for (_, d) in entries {
        v.extend_from_slice(d);
    }
    v
}

pub fn build_hfs0(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut strs = Vec::new();
    let mut offs = Vec::new();
    for (n, _) in entries {
        offs.push(strs.len() as u32);
        strs.extend_from_slice(n.as_bytes());
        strs.push(0);
    }
    let mut v = Vec::new();
    v.extend_from_slice(b"HFS0");
    v.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    v.extend_from_slice(&(strs.len() as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    let mut off = 0u64;
    for (i, (_, d)) in entries.iter().enumerate() {
        v.extend_from_slice(&off.to_le_bytes());
        v.extend_from_slice(&(d.len() as u64).to_le_bytes());
        v.extend_from_slice(&offs[i].to_le_bytes());
        v.extend_from_slice(&(d.len().min(0x200) as u32).to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&sha256(&d[..d.len().min(0x200)]));
        off += d.len() as u64;
    }
    v.extend_from_slice(&strs);
    for (_, d) in entries {
        v.extend_from_slice(d);
    }
    v
}

/// An NCA3 header (0xC00 bytes) encrypted with `header_key`, one section (media units 6..0x26, CTR).
pub fn build_nca_header(header_key: &[u8]) -> Vec<u8> {
    let mut h = vec![0u8; 0xC00];
    h[0x200..0x204].copy_from_slice(b"NCA3");
    h[0x205] = 0; // program
    put64(&mut h, 0x208, 0x40_0000);
    put64(&mut h, 0x210, 0x0100_0000_0000_1234);
    h[0x220] = 7;
    put32(&mut h, 0x240, 6);
    put32(&mut h, 0x244, 0x26);
    h[0x400 + 2] = 0; // RomFS
    h[0x400 + 3] = 3;
    h[0x400 + 4] = 3; // CTR
    xts(header_key, &mut h[..0x400], 0, true).unwrap();
    xts(header_key, &mut h[0x400..], 2, true).unwrap();
    h
}
