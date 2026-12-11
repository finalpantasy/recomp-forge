//! Function-ID hashing, after Ghidra's `MessageDigestFidHasher` (Apache-2.0).
//!
//! A function is a list of code units (instructions). Two FNV-1a 64-bit digests run over it:
//!
//! * the **full hash** sees, per instruction, one mixed `int` per operand (registers contribute
//!   their id, scalars and addresses only a "present" marker) followed by the instruction bytes
//!   with every operand field masked out;
//! * the **specific hash** is the same, but small scalars (|v| < 256, or a whole immediate that
//!   is not an address) contribute their value, so it tells apart functions that differ only in
//!   constants.
//!
//! Ghidra masks with the Sleigh instruction mask. This crate has no Sleigh, so the mask comes
//! from the x86 encoding (ModRM, SIB, displacement, immediate, `+r` register bits, REX R/X/B).
//! The model and the thresholds are Ghidra's; databases built here are self-consistent but their
//! hashes are not bit-compatible with `.fidb` files produced by Ghidra itself.

use iced_x86::{Code, ConstantOffsets, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use recomp_core::Arch;

pub const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
/// Functions with fewer code units than this get no hash (Ghidra `SHORT_HASH_CODE_UNIT_LENGTH`).
pub const SHORT_HASH_CODE_UNIT_LENGTH: usize = 4;
/// Ghidra `MEDIUM_HASH_CODE_UNIT_LENGTH`: floor for auto-pass records.
pub const MEDIUM_HASH_CODE_UNIT_LENGTH: u16 = 24;
const PLACEHOLDER: u32 = 0xfeed_dead;

pub struct Fnv(u64);
impl Fnv {
    pub fn new() -> Fnv {
        Fnv(FNV_OFFSET)
    }
    pub fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 ^= x as u64;
            self.0 = self.0.wrapping_mul(FNV_PRIME);
        }
    }
    /// `MessageDigest.update(int)`: four bytes, big endian.
    pub fn int(&mut self, v: i32) {
        self.bytes(&v.to_be_bytes());
    }
    pub fn value(&self) -> u64 {
        self.0
    }
}
impl Default for Fnv {
    fn default() -> Self {
        Fnv::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Quad {
    /// Code units that are not calls (Ghidra `codeUnitSize`).
    pub code_units: u16,
    pub full: u64,
    /// Number of scalars whose value entered the specific hash (capped at 127).
    pub spec_extra: u8,
    pub specific: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CallSite {
    /// Offset of the rel32/rel8 field inside the function bytes (the immediate of the call).
    pub field_off: usize,
    /// Branch target as decoded (absolute address, valid when the field is not relocated).
    pub target: u64,
}

#[derive(Debug, Clone)]
pub struct Hashed {
    pub quad: Option<Quad>,
    pub calls: Vec<CallSite>,
    /// Code units counted (after skipping nops), before removing calls.
    pub units: usize,
    /// Bytes covered by the units kept (trailing padding removed).
    pub len: usize,
    /// When the body is one jump: its direct target (a thunk).
    pub thunk_target: Option<u64>,
}

fn reloc_hit(relocs: &[(usize, usize)], off: usize, size: usize) -> bool {
    size > 0 && relocs.iter().any(|&(s, l)| s < off + size && off < s + l)
}

fn is_prefix(b: u8, bits: u32) -> bool {
    matches!(b, 0x66 | 0x67 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0xF0) || (bits == 64 && (0x40..=0x4F).contains(&b))
}

fn kind_has_modrm(k: &str) -> bool {
    (k.contains("mem") && k != "mem_offs") || k.contains("_reg") || k.contains("_rm") || k == "sibmem"
}

/// Zero every operand field of the encoded instruction.
fn mask_instruction(bytes: &mut [u8], ins: &Instruction, co: &ConstantOffsets, bits: u32) {
    let n = bytes.len();
    let mut zero = |off: usize, size: usize| {
        for b in bytes.iter_mut().skip(off).take(size) {
            *b = 0;
        }
    };
    if co.has_displacement() {
        zero(co.displacement_offset(), co.displacement_size());
    }
    if co.has_immediate() {
        zero(co.immediate_offset(), co.immediate_size());
    }
    if co.has_immediate2() {
        zero(co.immediate_offset2(), co.immediate_size2());
    }
    // Prefixes, then the opcode map escape.
    let mut p = 0usize;
    while p < n && is_prefix(bytes[p], bits) {
        p += 1;
    }
    let rex_at = if bits == 64 && p > 0 && (0x40..=0x4F).contains(&bytes[p - 1]) { Some(p - 1) } else { None };
    let oplen = match bytes.get(p) {
        Some(0xC5) if bits == 64 || bytes.get(p + 1).is_some_and(|b| b & 0xC0 == 0xC0) => 3,
        Some(0xC4) if bits == 64 || bytes.get(p + 1).is_some_and(|b| b & 0xC0 == 0xC0) => 4,
        Some(0x62) if bits == 64 => 5,
        Some(0x0F) => match bytes.get(p + 1) {
            Some(0x38) | Some(0x3A) => 4,
            _ => 2,
        },
        _ => 1,
    };
    let info = ins.code().op_code();
    let (mut has_modrm, mut plus_r) = (false, false);
    for i in 0..info.op_count() {
        let k = format!("{:?}", info.op_kind(i));
        has_modrm |= kind_has_modrm(&k);
        plus_r |= k.ends_with("_opcode");
    }
    if ins.code() == Code::INVALID {
        return;
    }
    if plus_r && p + oplen <= n {
        bytes[p + oplen - 1] &= 0xF8;
    }
    if let Some(r) = rex_at {
        bytes[r] &= 0xF8;
    }
    if has_modrm && p + oplen < n {
        let m = p + oplen;
        let mb = bytes[m];
        let group = info.group_index();
        bytes[m] = if group >= 0 { mb & 0b0011_1000 } else { 0 };
        let addr16 = bits == 16 || (bits == 32 && bytes[..p].contains(&0x67));
        if !addr16 && (mb >> 6) != 3 && (mb & 7) == 4 && m + 1 < n {
            bytes[m + 1] = 0;
        }
    }
}

fn is_nop_like(ins: &Instruction) -> bool {
    match ins.mnemonic() {
        Mnemonic::Nop | Mnemonic::Fnop => true,
        Mnemonic::Mov => ins.op_count() == 2 && ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Register && ins.op0_register() == ins.op1_register() && matches!(ins.op0_register(), Register::EDI | Register::ESI | Register::EAX | Register::ECX | Register::EDX | Register::EBX),
        _ => false,
    }
}

fn is_padding(ins: &Instruction, raw: &[u8]) -> bool {
    ins.mnemonic() == Mnemonic::Int3 || is_nop_like(ins) || raw.iter().all(|&b| b == 0)
}

/// Hash `code` as one function placed at `ip`. `relocs` are byte ranges (offset, length) inside
/// `code` that a linker will patch (object files); pass `&[]` for a linked image.
pub fn hash_code(arch: Arch, code: &[u8], ip: u64, relocs: &[(usize, usize)]) -> Hashed {
    let bits = match arch {
        Arch::X86 => 32,
        Arch::X86_64 => 64,
        Arch::Aarch64 => return Hashed { quad: None, calls: vec![], units: 0, len: 0, thunk_target: None },
    };
    let mut dec = Decoder::with_ip(bits, code, ip, DecoderOptions::NONE);
    let mut items: Vec<(Instruction, ConstantOffsets, usize)> = Vec::new();
    let mut ins = Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            break;
        }
        let off = (ins.ip() - ip) as usize;
        let co = dec.get_constant_offsets(&ins);
        items.push((ins, co, off));
    }
    // Drop trailing padding (int3, nops, zero fill).
    while let Some((i, _, off)) = items.last() {
        if is_padding(i, &code[*off..*off + i.len()]) {
            items.pop();
        } else {
            break;
        }
    }
    let len = items.last().map(|(i, _, o)| o + i.len()).unwrap_or(0);
    let mut full = Fnv::new();
    let mut spec = Fnv::new();
    let (mut units, mut call_count, mut spec_count) = (0usize, 0usize, 0usize);
    let mut calls = Vec::new();
    for (ins, co, off) in &items {
        if is_nop_like(ins) {
            continue;
        }
        units += 1;
        let fc = ins.flow_control();
        if matches!(fc, FlowControl::Call | FlowControl::IndirectCall) {
            call_count += 1;
            if ins.op0_kind() == OpKind::NearBranch32 || ins.op0_kind() == OpKind::NearBranch64 || ins.op0_kind() == OpKind::NearBranch16 {
                calls.push(CallSite { field_off: off + co.immediate_offset(), target: ins.near_branch_target() });
            }
        }
        for oi in 0..ins.op_count() {
            let mut su: i32 = ((oi + 1) as i32).wrapping_mul(7777);
            let mut fu: i32 = su;
            let add_reg = |r: Register, su: &mut i32, fu: &mut i32| {
                if r == Register::None {
                    return;
                }
                let v = ((r as i32).wrapping_add(7_654_321)).wrapping_mul(98777);
                *fu = fu.wrapping_add(v);
                *su = su.wrapping_add(v);
            };
            let scalar_in_spec = |su: &mut i32, fu: &mut i32, val: i64, used: bool, count: &mut usize| {
                let v: i32 = if used { *count += 1; val as i32 } else { PLACEHOLDER as i32 };
                *su = su.wrapping_add(v.wrapping_add(1_234_567).wrapping_mul(67999));
                *fu = fu.wrapping_add(PLACEHOLDER as i32);
            };
            match ins.op_kind(oi) {
                OpKind::Register => add_reg(ins.op_register(oi), &mut su, &mut fu),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 | OpKind::FarBranch16 | OpKind::FarBranch32 => {
                    su = su.wrapping_add((PLACEHOLDER as i32).wrapping_add(1_234_567).wrapping_mul(67999));
                    fu = fu.wrapping_add(PLACEHOLDER as i32);
                }
                OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
                    let reloc = co.has_immediate() && reloc_hit(relocs, co.immediate_offset() + off, co.immediate_size());
                    let val = ins.immediate(oi) as i64;
                    scalar_in_spec(&mut su, &mut fu, val, !reloc, &mut spec_count);
                }
                OpKind::Memory => {
                    add_reg(ins.memory_base(), &mut su, &mut fu);
                    add_reg(ins.memory_index(), &mut su, &mut fu);
                    if ins.memory_index() != Register::None && ins.memory_index_scale() > 1 {
                        scalar_in_spec(&mut su, &mut fu, ins.memory_index_scale() as i64, true, &mut spec_count);
                    }
                    let absolute = ins.memory_base() == Register::None && ins.memory_index() == Register::None || ins.is_ip_rel_memory_operand();
                    if absolute {
                        su = su.wrapping_add((PLACEHOLDER as i32).wrapping_add(1_234_567).wrapping_mul(67999));
                        fu = fu.wrapping_add(PLACEHOLDER as i32);
                    } else if ins.memory_displ_size() > 0 {
                        let reloc = co.has_displacement() && reloc_hit(relocs, co.displacement_offset() + off, co.displacement_size());
                        let d = ins.memory_displacement64() as i64;
                        let d = if ins.memory_displ_size() == 4 && (d as u64) >> 32 == 0 { d as i32 as i64 } else { d };
                        let small = d > -256 && d < 256;
                        scalar_in_spec(&mut su, &mut fu, d, !reloc && small, &mut spec_count);
                    }
                }
                _ => {}
            }
            full.int(fu);
            spec.int(su);
        }
        let mut raw = code[*off..*off + ins.len()].to_vec();
        mask_instruction(&mut raw, ins, co, bits);
        full.bytes(&raw);
        spec.bytes(&raw);
    }
    let thunk_target = if items.len() == 1 && items[0].0.flow_control() == FlowControl::UnconditionalBranch && items[0].0.op0_kind() != OpKind::Memory {
        Some(items[0].0.near_branch_target())
    } else {
        None
    };
    let quad = if units < SHORT_HASH_CODE_UNIT_LENGTH {
        None
    } else {
        Some(Quad {
            code_units: units.saturating_sub(call_count).min(i16::MAX as usize) as u16,
            full: full.value(),
            spec_extra: spec_count.min(127) as u8,
            specific: spec.value(),
        })
    };
    Hashed { quad, calls, units, len, thunk_target }
}

#[cfg(test)]
mod tests {
    use super::*;

    // push rbp; mov rbp,rsp; mov eax,[rdi+8]; add eax,5; call +0; pop rbp; ret
    const A: &[u8] = &[0x55, 0x48, 0x89, 0xE5, 0x8B, 0x47, 0x08, 0x83, 0xC0, 0x05, 0xE8, 0x10, 0, 0, 0, 0x5D, 0xC3];

    #[test]
    fn fnv_known_vector() {
        let mut f = Fnv::new();
        f.bytes(b"a");
        assert_eq!(f.value(), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn full_hash_ignores_call_target_and_address() {
        let mut b = A.to_vec();
        b[11] = 0x77;
        let h1 = hash_code(Arch::X86_64, A, 0x1000, &[]);
        let h2 = hash_code(Arch::X86_64, &b, 0x9000, &[]);
        let (q1, q2) = (h1.quad.unwrap(), h2.quad.unwrap());
        assert_eq!(q1.full, q2.full);
        assert_eq!(q1.code_units, 6); // 7 units minus the call
        assert_eq!(h1.calls.len(), 1);
    }

    #[test]
    fn specific_hash_sees_small_constants() {
        let mut b = A.to_vec();
        b[9] = 0x06;
        let q1 = hash_code(Arch::X86_64, A, 0, &[]).quad.unwrap();
        let q2 = hash_code(Arch::X86_64, &b, 0, &[]).quad.unwrap();
        assert_eq!(q1.full, q2.full);
        assert_ne!(q1.specific, q2.specific);
        assert!(q1.spec_extra >= 2);
    }

    #[test]
    fn different_registers_change_full_hash() {
        let mut b = A.to_vec();
        b[4] = 0x8B;
        b[5] = 0x46; // mov eax,[rsi+8]
        let q1 = hash_code(Arch::X86_64, A, 0, &[]).quad.unwrap();
        let q2 = hash_code(Arch::X86_64, &b, 0, &[]).quad.unwrap();
        assert_ne!(q1.full, q2.full);
    }

    #[test]
    fn short_functions_and_padding() {
        let h = hash_code(Arch::X86_64, &[0x55, 0xC3, 0xCC, 0xCC], 0, &[]);
        assert!(h.quad.is_none());
        assert_eq!(h.len, 2);
        let mut padded = A.to_vec();
        padded.extend([0xCC, 0xCC, 0x90]);
        assert_eq!(hash_code(Arch::X86_64, &padded, 0, &[]).quad, hash_code(Arch::X86_64, A, 0, &[]).quad);
    }

    #[test]
    fn thunk_target_found() {
        let h = hash_code(Arch::X86_64, &[0xE9, 0x10, 0, 0, 0], 0x100, &[]);
        assert_eq!(h.thunk_target, Some(0x115));
    }
}
