//! x86 / x86-64: decoding (iced-x86) and jump-table recovery.
//!
//! Recognized tables (bound from `cmp idx, N` followed by `ja`/`jae` to the default):
//! * x86-64 relative: `lea base,[rip+X]; mov/movsxd r,[base+idx*4+disp]; add r,base; jmp r`
//!   (MSVC uses `base = __ImageBase` and `disp` = table RVA; clang uses `disp = 0`).
//! * absolute: `jmp [idx*ptr+table]` or `mov r,[idx*ptr+table]; jmp r`.
//! * two-level: `movzx idx, byte [bytetab+j]` before either form.
//!
//! `jmp [single slot]` and `mov r,[reg+disp]; jmp r` are tail calls through a pointer.

use crate::analyze::{table_targets, Bound, Flow, Hist, Ind, Node, Raw, MAX_CASES};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, MemorySize, Mnemonic, OpAccess, OpKind,
    Register,
};
use recomp_core::{Addr, Image};

fn mask(v: u64, bits: u32) -> u64 {
    if bits == 32 {
        v & 0xffff_ffff
    } else {
        v
    }
}

fn near(k: OpKind) -> bool {
    matches!(k, OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64)
}

fn slot(i: &Instruction, bits: u32) -> Option<u64> {
    if i.op0_kind() != OpKind::Memory || i.memory_index() != Register::None {
        return None;
    }
    if i.is_ip_rel_memory_operand() {
        Some(i.ip_rel_memory_address())
    } else if i.memory_base() == Register::None {
        Some(mask(i.memory_displacement64(), bits))
    } else {
        None
    }
}

pub(crate) fn decode(img: &Image, pc: u64) -> Option<Node> {
    let bytes = img.bytes_at(Addr(pc));
    if bytes.is_empty() {
        return None;
    }
    let bits = img.arch.bitness();
    let mut d = Decoder::with_ip(bits, &bytes[..bytes.len().min(15)], pc, DecoderOptions::NONE);
    let i = d.decode();
    if i.is_invalid() {
        return None;
    }
    #[allow(unreachable_patterns)]
    let flow = match i.flow_control() {
        FlowControl::UnconditionalBranch if near(i.op0_kind()) => Flow::Jump(i.near_branch_target()),
        FlowControl::UnconditionalBranch => Flow::Stop,
        FlowControl::ConditionalBranch => Flow::Cond(i.near_branch_target()),
        FlowControl::Call if near(i.op0_kind()) => Flow::Call(i.near_branch_target()),
        FlowControl::Call => Flow::IndCall(None),
        FlowControl::IndirectCall => Flow::IndCall(slot(&i, bits)),
        FlowControl::IndirectBranch => Flow::IndJump,
        FlowControl::Return => Flow::Ret,
        FlowControl::Interrupt => match i.mnemonic() {
            Mnemonic::Int3 => Flow::Stop,
            Mnemonic::Int if i.immediate8() == 0x29 => Flow::Stop, // __fastfail
            _ => Flow::Next,
        },
        FlowControl::Exception => Flow::Stop,
        _ if i.mnemonic() == Mnemonic::Hlt => Flow::Stop,
        _ => Flow::Next,
    };
    Some(Node { len: i.len() as u32, flow, raw: Raw::X86(i) })
}

fn writes(f: &mut InstructionInfoFactory, i: &Instruction, reg: Register) -> bool {
    f.info(i).used_registers().iter().any(|u| {
        u.register().full_register() == reg
            && matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
    })
}

fn find_writer(f: &mut InstructionInfoFactory, h: Hist, from: u64, reg: Register) -> Option<(u64, Instruction)> {
    for (pos, n) in h.back(from) {
        if let Raw::X86(i) = n.raw {
            if writes(f, &i, reg) {
                return Some((pos, i));
            }
        }
    }
    None
}

/// Constant value of `reg` just before `from` (from `lea reg,[rip+X]`, `lea reg,[abs]`, `mov reg, imm`).
fn reg_value(f: &mut InstructionInfoFactory, h: Hist, from: u64, reg: Register, bits: u32) -> Option<u64> {
    let (_, i) = find_writer(f, h, from, reg)?;
    match i.mnemonic() {
        Mnemonic::Lea if i.op1_kind() == OpKind::Memory => {
            if i.is_ip_rel_memory_operand() {
                Some(i.ip_rel_memory_address())
            } else if i.memory_base() == Register::None && i.memory_index() == Register::None {
                Some(mask(i.memory_displacement64(), bits))
            } else {
                None
            }
        }
        Mnemonic::Mov if matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64) => {
            Some(mask(i.immediate(1), bits))
        }
        _ => None,
    }
}

fn is_imm(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

/// Case count of the index register `idx` used at `from`, from `cmp idx,N` + `ja`/`jae`.
fn bound(f: &mut InstructionInfoFactory, h: Hist, from: u64, idx: Register, bits: u32) -> Option<Bound> {
    // `jcc`: the first conditional branch above the use, and whether this path is its taken side.
    let (mut cur, mut jcc, mut byte_tab, mut came) = (idx, None, None, from);
    let mut pending: Option<(Register, u64)> = None;
    let mut mem_src: Option<(Register, Register, u32, u64, MemorySize)> = None;
    for (pos, n) in h.back(from) {
        let c = std::mem::replace(&mut came, pos);
        let Raw::X86(i) = n.raw else { return None };
        if let Some(m) = mem_src {
            // The index was loaded from memory: the very next compare must test that same operand.
            if i.flow_control() == FlowControl::ConditionalBranch {
                if jcc.is_none() {
                    let taken = i.near_branch_target() == c && pos + i.len() as u64 != c;
                    jcc = Some((i.mnemonic(), taken));
                }
                continue;
            }
            let same = i.mnemonic() == Mnemonic::Cmp
                && i.op0_kind() == OpKind::Memory
                && is_imm(i.op1_kind())
                && (i.memory_base(), i.memory_index(), i.memory_index_scale(), i.memory_displacement64(), i.memory_size())
                    == m;
            if !same {
                return None;
            }
            let n = i.immediate(1);
            let count = match jcc? {
                (Mnemonic::Ja, false) | (Mnemonic::Jbe, true) => n.checked_add(1)?,
                (Mnemonic::Jae, false) | (Mnemonic::Jb, true) => n,
                _ => return None,
            };
            return (count > 0 && count <= MAX_CASES).then_some(Bound { count, byte_tab });
        }
        if i.flow_control() == FlowControl::ConditionalBranch {
            if jcc.is_none() {
                let taken = i.near_branch_target() == c && pos + i.len() as u64 != c;
                jcc = Some((i.mnemonic(), taken));
            }
            continue;
        }
        // The compare that sets the flags of `jcc` may test a register copied into the index
        // further up (`cmp ecx,N; jbe L; ... L: mov eax,ecx`): keep it until the copy shows up.
        let flag_cmp = i.mnemonic() == Mnemonic::Cmp && i.op0_kind() == OpKind::Register && is_imm(i.op1_kind());
        if flag_cmp && jcc.is_some() && pending.is_none() && i.op0_register().full_register() != cur {
            pending = Some((i.op0_register().full_register(), i.immediate(1)));
            continue;
        }
        if flag_cmp && i.op0_register().full_register() == cur {
            let n = pending.map_or(i.immediate(1), |p| p.1);
            let count = match jcc? {
                (Mnemonic::Ja, false) | (Mnemonic::Jbe, true) => n.checked_add(1)?,
                (Mnemonic::Jae, false) | (Mnemonic::Jb, true) => n,
                _ => return None,
            };
            return (count > 0 && count <= MAX_CASES).then_some(Bound { count, byte_tab });
        }
        if writes(f, &i, cur) {
            let op1_reg = i.op_count() >= 2 && i.op1_kind() == OpKind::Register;
            match i.mnemonic() {
                Mnemonic::Movzx
                    if byte_tab.is_none() && i.op1_kind() == OpKind::Memory && i.memory_size() == MemorySize::UInt8 =>
                {
                    let (base, index) = (i.memory_base(), i.memory_index());
                    let disp = mask(i.memory_displacement64(), bits);
                    if index != Register::None && i.memory_index_scale() == 1 {
                        // [const + idx]: with scale 1 either register may hold the constant.
                        let (b, x) = (base.full_register(), index.full_register());
                        if base == Register::None {
                            byte_tab = Some(disp);
                            cur = x;
                        } else if let Some(bv) = reg_value(f, h, pos, b, bits) {
                            byte_tab = Some(mask(bv.wrapping_add(disp), bits));
                            cur = x;
                        } else {
                            let xv = reg_value(f, h, pos, x, bits)?;
                            byte_tab = Some(mask(xv.wrapping_add(disp), bits));
                            cur = b;
                        }
                    } else if index == Register::None && base != Register::None && !i.is_ip_rel_memory_operand() {
                        byte_tab = Some(disp);
                        cur = base.full_register();
                    } else {
                        return None;
                    }
                }
                Mnemonic::Mov | Mnemonic::Movsxd | Mnemonic::Movzx if op1_reg => {
                    cur = i.op1_register().full_register();
                    if let Some((r, n)) = pending.filter(|p| p.0 == cur) {
                        let count = match jcc? {
                            (Mnemonic::Ja, false) | (Mnemonic::Jbe, true) => n.checked_add(1)?,
                            (Mnemonic::Jae, false) | (Mnemonic::Jb, true) => n,
                            _ => return None,
                        };
                        let _ = r;
                        return (count > 0 && count <= MAX_CASES).then_some(Bound { count, byte_tab });
                    }
                }
                Mnemonic::Mov if byte_tab.is_none() && pending.is_none() && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Memory => {
                    mem_src = Some((i.memory_base(), i.memory_index(), i.memory_index_scale(), i.memory_displacement64(), i.memory_size()));
                }
                // Sign-extends eax into rax: the same register.
                Mnemonic::Cdqe => {}
                // `and idx, 2^k-1` bounds the index without a compare.
                Mnemonic::And if i.op0_kind() == OpKind::Register && is_imm(i.op1_kind()) => {
                    let m = mask(i.immediate(1), 32);
                    let count = m.checked_add(1)?;
                    return (count.is_power_of_two() && count <= MAX_CASES).then_some(Bound { count, byte_tab });
                }
                _ => return None,
            }
        }
    }
    None
}

fn abs_table(img: &Image, f: &mut InstructionInfoFactory, h: Hist, from: u64, idx: Register, table: u64) -> Ind {
    let bits = img.arch.bitness();
    let ps = img.arch.pointer_size() as u64;
    let Some(b) = bound(f, h, from, idx, bits).or_else(|| bound(f, h.alt(), from, idx, bits)) else { return Ind::Unknown };
    match table_targets(img, &b, |k| img.read_ptr(Addr(table.wrapping_add(k * ps))).map(|a| a.0)) {
        Some(targets) => Ind::Table { table: Some(table), targets },
        None => Ind::Unknown,
    }
}

/// `mov/movsxd r,[b+idx*4+disp]; add r,b` with `b` a known constant.
fn rel_table(img: &Image, f: &mut InstructionInfoFactory, h: Hist, add_pos: u64, r: Register, b: Register) -> Option<Ind> {
    let bits = img.arch.bitness();
    let (lpos, l) = find_writer(f, h, add_pos, r)?;
    if !matches!(l.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd) || l.op1_kind() != OpKind::Memory {
        return None;
    }
    if l.memory_base().full_register() != b || l.memory_index() == Register::None || l.memory_index_scale() != 4 {
        return None;
    }
    let signed = l.mnemonic() == Mnemonic::Movsxd;
    // MSVC x64 loads __ImageBase into the base register once, often far above the switch:
    // `[base+idx*4+rva]; add r, base` only makes sense with base = image base.
    let bv = match reg_value(f, h, lpos, b, bits) {
        Some(v) => v,
        None if img.arch == recomp_core::Arch::X86_64 && l.memory_displacement64() != 0 => img.base.0,
        None => match far_value(f, h, lpos, b, bits).or_else(|| far_value(f, h.alt(), lpos, b, bits)) {
            Some(v) => v,
            None => return None,
        },
    };
    let table = mask(bv.wrapping_add(l.memory_displacement64()), bits);
    let ix = l.memory_index().full_register();
    let bd = bound(f, h, lpos, ix, bits).or_else(|| bound(f, h.alt(), lpos, ix, bits))?;
    let targets = table_targets(img, &bd, |k| {
        let e = img.read_u32(Addr(table.wrapping_add(4 * k)))?;
        let off = if signed { e as i32 as i64 as u64 } else { e as u64 };
        Some(mask(bv.wrapping_add(off), bits))
    })?;
    Some(Ind::Table { table: Some(table), targets })
}

pub(crate) fn resolve(img: &Image, h: Hist, jmp: &Instruction) -> Ind {
    let ps = img.arch.pointer_size() as u64;
    let bits = img.arch.bitness();
    let mut f = InstructionInfoFactory::new();
    match jmp.op0_kind() {
        OpKind::Memory => {
            if jmp.memory_index() == Register::None {
                return Ind::Tail;
            }
            if jmp.memory_base() == Register::None && jmp.memory_index_scale() as u64 == ps {
                let table = mask(jmp.memory_displacement64(), bits);
                return abs_table(img, &mut f, h, jmp.ip(), jmp.memory_index().full_register(), table);
            }
            Ind::Unknown
        }
        OpKind::Register => {
            let r = jmp.op0_register().full_register();
            let Some((wpos, w)) = find_writer(&mut f, h, jmp.ip(), r) else { return Ind::Unknown };
            match w.mnemonic() {
                Mnemonic::Add if w.op0_kind() == OpKind::Register && w.op1_kind() == OpKind::Register => {
                    let b = w.op1_register().full_register();
                    rel_table(img, &mut f, h, wpos, r, b).unwrap_or(Ind::Unknown)
                }
                Mnemonic::Mov if w.op1_kind() == OpKind::Memory => {
                    if w.memory_index() == Register::None {
                        Ind::Tail
                    } else if w.memory_base() == Register::None && w.memory_index_scale() as u64 == ps {
                        let table = mask(w.memory_displacement64(), bits);
                        abs_table(img, &mut f, h, wpos, w.memory_index().full_register(), table)
                    } else {
                        Ind::Unknown
                    }
                }
                _ => Ind::Unknown,
            }
        }
        _ => Ind::Unknown,
    }
}

/// Address an instruction forms with `lea r,[rip+X]` / `lea r,[abs]` / `mov r,imm` / `push imm`
/// (a reference that may point at code).
pub(crate) fn code_ref(i: &Instruction, bits: u32) -> Option<u64> {
    match i.mnemonic() {
        Mnemonic::Lea if i.op1_kind() == OpKind::Memory => {
            if i.is_ip_rel_memory_operand() {
                Some(i.ip_rel_memory_address())
            } else if i.memory_base() == Register::None && i.memory_index() == Register::None {
                Some(mask(i.memory_displacement64(), bits))
            } else {
                None
            }
        }
        Mnemonic::Mov if i.op0_kind() == OpKind::Register && matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate64) => {
            Some(mask(i.immediate(1), bits))
        }
        Mnemonic::Push if bits == 32 && i.op0_kind() == OpKind::Immediate32 => Some(i.immediate(0)),
        _ => None,
    }
}

/// Table address of an absolute pointer-table jump (`jmp [T+idx*ps]`, or `mov r,[T+idx*ps]`
/// then `jmp r`) whose case count could not be bounded from the code.
pub(crate) fn table_base(img: &Image, h: Hist, jmp: &Instruction) -> Option<u64> {
    let ps = img.arch.pointer_size() as u64;
    let bits = img.arch.bitness();
    let abs = |i: &Instruction| {
        (i.memory_base() == Register::None && i.memory_index() != Register::None && i.memory_index_scale() as u64 == ps)
            .then(|| mask(i.memory_displacement64(), bits))
    };
    match jmp.op0_kind() {
        OpKind::Memory => abs(jmp),
        OpKind::Register => {
            let mut f = InstructionInfoFactory::new();
            let (_, w) = find_writer(&mut f, h, jmp.ip(), jmp.op0_register().full_register())?;
            (w.mnemonic() == Mnemonic::Mov && w.op1_kind() == OpKind::Memory).then(|| abs(&w)).flatten()
        }
        _ => None,
    }
}

/// Callee-saved under the Win64 or SysV x86-64 conventions (rsi/rdi only under Win64; a wrong
/// guess still has to pass table validation: every target decodable and inside the function).
fn callee_saved(r: Register) -> bool {
    matches!(
        r,
        Register::RBX | Register::RBP | Register::RSI | Register::RDI | Register::R12 | Register::R13 | Register::R14 | Register::R15
    )
}

/// Constant in a callee-saved table base register set in an earlier block, often above calls
/// (`lea r13,[rip+T]` once, then `movsxd rax,[r13+rax*4]; add rax,r13; jmp rax` in a loop).
fn far_value(f: &mut InstructionInfoFactory, h: Hist, from: u64, reg: Register, _bits: u32) -> Option<u64> {
    if !callee_saved(reg) {
        return None;
    }
    for (_, n) in h.back_far(from, 2048) {
        let Raw::X86(i) = n.raw else { return None };
        if !writes(f, &i, reg) {
            continue;
        }
        return (i.mnemonic() == Mnemonic::Lea && i.op1_kind() == OpKind::Memory && i.is_ip_rel_memory_operand())
            .then(|| i.ip_rel_memory_address());
    }
    None
}
