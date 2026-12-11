//! Guest (x86-64) disassembly helpers over a loaded ELF image.
use crate::prog::FnInfo;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};
use recomp_core::{Addr, Image};
use std::collections::HashSet;

pub fn decode_range(img: &Image, start: u64, end: u64) -> Vec<Instruction> {
    let bytes = img.bytes_at(Addr(start));
    let len = (end.saturating_sub(start) as usize).min(bytes.len());
    let mut d = Decoder::with_ip(64, &bytes[..len], start, DecoderOptions::NONE);
    let mut v = Vec::new();
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        v.push(i);
    }
    v
}

/// All instructions of a function, block by block in address order.
pub fn decode_fn(img: &Image, f: &FnInfo) -> Vec<Instruction> {
    let mut v = Vec::new();
    for &(s, e) in &f.blocks {
        v.extend(decode_range(img, s, e));
    }
    v
}

pub fn fmt(i: &Instruction) -> String {
    let mut f = IntelFormatter::new();
    f.options_mut().set_space_after_operand_separator(true);
    f.options_mut().set_hex_prefix("0x");
    f.options_mut().set_hex_suffix("");
    f.options_mut().set_uppercase_hex(false);
    f.options_mut().set_branch_leading_zeros(false);
    f.options_mut().set_small_hex_numbers_in_decimal(false);
    let mut s = String::new();
    f.format(i, &mut s);
    s
}

pub fn has_mem(i: &Instruction) -> bool {
    (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory) && i.mnemonic() != Mnemonic::Lea
}

/// Addresses an instruction refers to directly (rip-relative memory, absolute memory, immediates).
pub fn refs(i: &Instruction) -> Vec<u64> {
    let mut v = Vec::new();
    for n in 0..i.op_count() {
        match i.op_kind(n) {
            OpKind::Memory => {
                if i.memory_base() == Register::RIP {
                    v.push(i.ip_rel_memory_address());
                } else if i.memory_base() == Register::None && i.memory_index() == Register::None {
                    v.push(i.memory_displacement64());
                }
            }
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => v.push(i.immediate(n)),
            _ => {}
        }
    }
    v
}

/// NUL-terminated printable text at `a` in a non-executable section, 4..=160 bytes.
pub fn c_string(img: &Image, a: u64) -> Option<String> {
    if a < 0x1000 {
        return None;
    }
    let s = img.section_at(Addr(a))?;
    if s.perms.x || s.data.is_empty() {
        return None;
    }
    let b = img.bytes_at(Addr(a));
    let end = b.iter().take(161).position(|&c| c == 0)?;
    if end < 4 {
        return None;
    }
    let t = &b[..end];
    if !t.iter().all(|&c| (0x20..0x7f).contains(&c) || c == b'\n' || c == b'\t') {
        return None;
    }
    Some(String::from_utf8_lossy(t).replace('\n', "\\n").replace('\t', "\\t"))
}

/// Distinct strings a function refers to, in order of first use.
pub fn fn_strings(img: &Image, f: &FnInfo, max: usize) -> Vec<(u64, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for i in decode_fn(img, f) {
        for a in refs(&i) {
            if seen.insert(a) {
                if let Some(s) = c_string(img, a) {
                    out.push((a, s));
                    if out.len() >= max {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// `n` instructions around `at`, with the index of `at` inside the returned slice.
pub fn window(insns: &[Instruction], at: u64, n: usize) -> Option<(Vec<&Instruction>, usize)> {
    let idx = insns.iter().position(|i| i.ip() == at).or_else(|| insns.iter().rposition(|i| i.ip() <= at))?;
    let lo = idx.saturating_sub(n);
    let hi = (idx + n + 1).min(insns.len());
    Some((insns[lo..hi].iter().collect(), idx - lo))
}

/// Every occurrence (up to 64) of `needle` in non-executable sections; guest addresses.
pub fn find_bytes(img: &Image, needle: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    for s in img.sections.iter().filter(|s| !s.perms.x && !s.data.is_empty()) {
        let d = &s.data;
        let mut i = 0;
        while i + needle.len() <= d.len() {
            let Some(p) = d[i..].windows(needle.len()).position(|w| w == needle) else { break };
            out.push(s.vaddr.0 + (i + p) as u64);
            i += p + 1;
            if out.len() > 64 {
                return out;
            }
        }
    }
    out
}
