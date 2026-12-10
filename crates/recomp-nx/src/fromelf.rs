//! Build an NSO from an AArch64 ELF (the reverse of `to-elf`).
//!
//! The ELF must be zero-based (`ET_DYN` linked with `-shared`, or any image whose lowest
//! PT_LOAD is at address 0). Layout rules:
//! - text   = everything from address 0 to the end of the last executable PT_LOAD (so an
//!   R-only header load below the code is folded in), rounded up to a page;
//! - rodata = read-only loads between text and the first writable load;
//! - data   = the writable load(s) up to the end of their file bytes, rounded up to a page;
//! - bss    = the rest of the writable load's memory size.
//!
//! An NSO needs a MOD0 header and a branch word pair at the start of text. The first 8 bytes
//! of the image are overwritten (they are the ELF header for a typical shared object, and the
//! tool refuses when they hold anything else); MOD0 goes into zero padding at the end of text,
//! rodata or data.

use crate::{rd_u16, rd_u32, rd_u64, sha256};
use anyhow::{bail, ensure, Context, Result};

const PAGE: u64 = 0x1000;
const MAX_IMAGE: u64 = 1 << 28;
const MOD0_LEN: usize = 28;

#[derive(Debug, Clone, Copy, Default)]
pub struct FromElfOpts {
    /// LZ4-compress all three segments.
    pub compress: bool,
}

#[derive(Debug, Clone, Copy)]
struct Load {
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
}

fn up(v: u64) -> u64 {
    v.div_ceil(PAGE) * PAGE
}

fn put32(m: &mut [u8], o: usize, v: u32) {
    m[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn build_nso(elf: &[u8], o: &FromElfOpts) -> Result<Vec<u8>> {
    ensure!(elf.get(0..4) == Some(b"\x7fELF"), "not an ELF file");
    ensure!(elf.get(4) == Some(&2) && elf.get(5) == Some(&1), "need ELF64 little-endian");
    ensure!(rd_u16(elf, 0x12) == Some(183), "need an AArch64 ELF (e_machine 183)");
    let phoff = rd_u64(elf, 0x20).context("truncated ELF header")? as usize;
    let phentsize = rd_u16(elf, 0x36).context("truncated")? as usize;
    let phnum = rd_u16(elf, 0x38).context("truncated")? as usize;
    ensure!(phentsize >= 56, "bad program header size");
    let mut loads = Vec::new();
    let (mut dynamic, mut eh) = (None, None);
    for i in 0..phnum {
        let p = phoff.checked_add(i * phentsize).context("overflow")?;
        let (Some(ty), Some(fl), Some(off), Some(va), Some(fsz), Some(msz)) =
            (rd_u32(elf, p), rd_u32(elf, p + 4), rd_u64(elf, p + 8), rd_u64(elf, p + 16), rd_u64(elf, p + 32), rd_u64(elf, p + 40))
        else {
            bail!("program header {i} out of range")
        };
        match ty {
            1 => {
                ensure!(fsz <= msz, "PT_LOAD {i}: file size above memory size");
                ensure!(off.checked_add(fsz).is_some_and(|e| e <= elf.len() as u64), "PT_LOAD {i} runs past end of file");
                ensure!(va.checked_add(msz).is_some_and(|e| e <= MAX_IMAGE), "PT_LOAD {i} is outside the 256 MiB image limit");
                loads.push(Load { off, vaddr: va, filesz: fsz, memsz: msz, flags: fl });
            }
            2 => dynamic = Some((va, msz)),
            0x6474_e550 => eh = Some((va, msz)),
            _ => {}
        }
    }
    ensure!(!loads.is_empty(), "no PT_LOAD segments");
    loads.sort_by_key(|l| l.vaddr);
    ensure!(loads[0].vaddr == 0, "lowest PT_LOAD must be at address 0 (link with -shared)");
    ensure!(loads.windows(2).all(|w| w[0].vaddr + w[0].memsz <= w[1].vaddr), "PT_LOAD segments overlap");
    let first_w = loads.iter().position(|l| l.flags & 2 != 0).context("no writable PT_LOAD for .data")?;
    ensure!(loads[first_w + 1..].iter().all(|l| l.flags & 2 != 0), "read-only PT_LOAD after the writable one is not supported");
    let last_x = loads[..first_w].iter().rposition(|l| l.flags & 1 != 0).context("no executable PT_LOAD before the writable one")?;
    ensure!(loads[last_x + 1..first_w].iter().all(|l| l.flags & 1 == 0), "unexpected executable load");
    ensure!(loads[..first_w].iter().filter(|l| l.flags & 1 != 0).count() >= 1 && loads[first_w].flags & 1 == 0, "writable load is executable");

    let text_content = loads[last_x].vaddr + loads[last_x].filesz;
    let text_end = up(loads[last_x].vaddr + loads[last_x].memsz.max(1));
    let ro_content = loads[last_x + 1..first_w].iter().map(|l| l.vaddr + l.filesz).max();
    let data_start = loads[first_w].vaddr / PAGE * PAGE;
    ensure!(data_start >= text_end, "text and data share a page; link with -z max-page-size=4096 or larger");
    let ro_end = data_start;
    ensure!(ro_end >= text_end, "rodata overlaps text");
    let data_content = loads[first_w..].iter().map(|l| l.vaddr + l.filesz).max().unwrap();
    let data_end = up(data_content.max(data_start + 1));
    let mem_end = loads.iter().map(|l| l.vaddr + l.memsz).max().unwrap();
    ensure!(mem_end >= data_end || data_end - mem_end < PAGE, "writable load too small");
    let bss_size = mem_end.saturating_sub(data_end);

    let mut mem = vec![0u8; data_end as usize];
    for l in &loads {
        let src = &elf[l.off as usize..(l.off + l.filesz) as usize];
        let end = ((l.vaddr + l.filesz) as usize).min(mem.len());
        let n = end.saturating_sub(l.vaddr as usize);
        mem[l.vaddr as usize..l.vaddr as usize + n].copy_from_slice(&src[..n]);
    }

    // The first 8 bytes become `b +8` and the MOD0 offset: only the ELF header may be there.
    let in_header = loads[0].off == 0 && loads[0].filesz >= 64;
    ensure!(in_header || mem[..8].iter().all(|&b| b == 0), "first 8 bytes of the image hold code; leave room at address 0");

    // MOD0 goes into trailing zero padding: text first, then rodata, then data.
    let pads = [
        (text_content, text_end),
        (ro_content.unwrap_or(text_end), ro_end),
        (data_content, data_end),
    ];
    let mod0 = pads
        .iter()
        .map(|&(s, _)| (s + 3) & !3)
        .zip(pads.iter().map(|p| p.1))
        .find(|&(s, e)| s + MOD0_LEN as u64 <= e && mem[s as usize..s as usize + MOD0_LEN].iter().all(|&b| b == 0))
        .map(|(s, _)| s as usize)
        .context("no 28 bytes of zero padding for a MOD0 header; add padding after .text")?;
    let rel = |target: u64| -> u32 { (target as i64 - mod0 as i64) as i32 as u32 };
    mem[0..4].copy_from_slice(&0x1400_0002u32.to_le_bytes()); // b +8
    put32(&mut mem, 4, mod0 as u32);
    mem[mod0..mod0 + 4].copy_from_slice(b"MOD0");
    let dyn_va = dynamic.map(|d| d.0).unwrap_or(mod0 as u64);
    put32(&mut mem, mod0 + 4, rel(dyn_va));
    put32(&mut mem, mod0 + 8, rel(data_end));
    put32(&mut mem, mod0 + 12, rel(data_end + bss_size));
    let (es, ee) = eh.map(|(a, s)| (a, a + s)).unwrap_or((mod0 as u64, mod0 as u64));
    put32(&mut mem, mod0 + 16, rel(es));
    put32(&mut mem, mod0 + 20, rel(ee));
    put32(&mut mem, mod0 + 24, 0);

    // NSO container.
    let segs = [(0u64, text_end), (text_end, ro_end), (data_start, data_end)];
    let flags: u32 = 0x38 | if o.compress { 7 } else { 0 };
    let mut h = vec![0u8; 0x100];
    h[0..4].copy_from_slice(b"NSO0");
    put32(&mut h, 0xC, flags);
    let mut body = Vec::new();
    for (i, &(s, e)) in segs.iter().enumerate() {
        let raw = &mem[s as usize..e as usize];
        let stored = if o.compress { lz4_flex::block::compress(raw) } else { raw.to_vec() };
        put32(&mut h, 0x10 + 0x10 * i, (0x100 + body.len()) as u32);
        put32(&mut h, 0x14 + 0x10 * i, s as u32);
        put32(&mut h, 0x18 + 0x10 * i, raw.len() as u32);
        put32(&mut h, 0x60 + 4 * i, stored.len() as u32);
        h[0xA0 + 0x20 * i..0xC0 + 0x20 * i].copy_from_slice(&sha256(raw));
        body.extend_from_slice(&stored);
    }
    put32(&mut h, 0x3C, bss_size as u32);
    let id = sha256(&mem);
    h[0x40..0x60].copy_from_slice(&id);
    h.extend_from_slice(&body);
    Ok(h)
}
