//! Per-function instruction scans: call sites, code-to-data references, constants, field offsets.

use crate::fmt::bias;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use recomp_core::{Arch, Edge, EdgeKind, Function, Image};

pub const K_CALL: u64 = 0;
pub const K_TAIL: u64 = 1;
pub const K_NORET: u64 = 2;
pub const K_INDIRECT: u64 = 3;
pub const X_READ: u64 = 0;
pub const X_LEA: u64 = 1;
pub const X_FLOW: u64 = 2;
pub const X_IMM: u64 = 3;
pub const X_WRITE: u64 = 4;
/// Register codes for aarch64 bases are `A64_REG + n`.
pub const A64_REG: u32 = 0x1000;

#[derive(Default)]
pub struct Acc {
    pub calls: Vec<[u64; 4]>,
    pub xrefs: Vec<[u64; 4]>,
    pub consts: Vec<[u64; 3]>,
    pub fields: Vec<[u64; 4]>,
    pub thunks: Vec<[u64; 2]>,
}

impl Acc {
    pub fn merge(mut self, mut o: Acc) -> Acc {
        if o.calls.len() > self.calls.len() {
            std::mem::swap(&mut self, &mut o);
        }
        self.calls.append(&mut o.calls);
        self.xrefs.append(&mut o.xrefs);
        self.consts.append(&mut o.consts);
        self.fields.append(&mut o.fields);
        self.thunks.append(&mut o.thunks);
        self
    }
}

pub struct Ctx<'a> {
    pub img: &'a Image,
    /// (start, end) of every section
    pub ranges: Vec<(u64, u64)>,
}

impl Ctx<'_> {
    pub fn mapped(&self, a: u64) -> bool {
        self.ranges.iter().any(|&(s, e)| a >= s && a < e)
    }
}

fn call_edges(f: &Function, edges: &[Edge], site: u64, acc: &mut Acc) {
    for e in edges {
        let k = match e.kind {
            EdgeKind::Call => K_CALL,
            EdgeKind::TailCall => K_TAIL,
            EdgeKind::NoReturnCall => K_NORET,
            EdgeKind::IndirectCall => K_INDIRECT,
            _ => continue,
        };
        if let Some(t) = e.target {
            acc.calls.push([f.entry.0, site, t.0, k]);
        }
    }
}

pub fn scan_function(cx: &Ctx, f: &Function, acc: &mut Acc) {
    for b in &f.blocks {
        let len = (b.end.0 - b.start.0) as usize;
        let Some(bytes) = cx.img.read(b.start, len) else { continue };
        let last = match cx.img.arch {
            Arch::Aarch64 => scan_a64(cx, f, b.start.0, bytes, acc),
            Arch::X86 => scan_x86(cx, f, 32, b.start.0, bytes, acc),
            Arch::X86_64 => scan_x86(cx, f, 64, b.start.0, bytes, acc),
        };
        call_edges(f, &b.edges, last, acc);
    }
}

fn scan_x86(cx: &Ctx, f: &Function, bits: u32, start: u64, bytes: &[u8], acc: &mut Acc) -> u64 {
    let mut dec = Decoder::with_ip(bits, bytes, start, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let mut last = start;
    let (fe, ptr_mask) = (f.entry.0, if bits == 32 { 0xFFFF_FFFF } else { u64::MAX });
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            break;
        }
        let ip = ins.ip();
        last = ip;
        let flow = matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall | FlowControl::IndirectBranch | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch);
        for i in 0..ins.op_count() {
            match ins.op_kind(i) {
                OpKind::Memory => {
                    let base = ins.memory_base();
                    let size = ins.memory_size().size() as u64;
                    let write = i == 0
                        && !matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Bt | Mnemonic::Lea);
                    let kind = if ins.mnemonic() == Mnemonic::Lea {
                        X_LEA
                    } else if flow {
                        X_FLOW
                    } else if write {
                        X_WRITE
                    } else {
                        X_READ
                    };
                    if ins.is_ip_rel_memory_operand() {
                        let t = ins.ip_rel_memory_address() & ptr_mask;
                        acc.xrefs.push([t, ip, fe, kind | size << 8]);
                        if ins.mnemonic() == Mnemonic::Jmp && ip == fe {
                            acc.thunks.push([fe, t]);
                        }
                    } else if base == Register::None {
                        let t = ins.memory_displacement64() & ptr_mask;
                        if cx.mapped(t) {
                            acc.xrefs.push([t, ip, fe, kind | size << 8]);
                        }
                    } else if ins.memory_displ_size() != 0 {
                        let disp = if bits == 32 { ins.memory_displacement32() as i32 as i64 } else { ins.memory_displacement64() as i64 };
                        if disp != 0 {
                            let b = if bits == 32 { base.full_register32() } else { base.full_register() };
                            acc.fields.push([bias(disp), ip, fe, b as u64 | size << 16 | (write as u64) << 24]);
                        }
                    }
                }
                OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
                    let v = ins.immediate(i);
                    if v != 0 {
                        acc.consts.push([v, ip, fe]);
                    }
                    if v > 0xFFFF && cx.mapped(v) {
                        acc.xrefs.push([v, ip, fe, X_IMM]);
                    }
                }
                _ => {}
            }
        }
    }
    last
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// Linear AArch64 scan of one block: ADRP/ADR with ADD or LDR/STR pairs, literal loads,
/// MOVZ/CMP constants, and base+offset loads and stores.
fn scan_a64(cx: &Ctx, f: &Function, start: u64, bytes: &[u8], acc: &mut Acc) -> u64 {
    let fe = f.entry.0;
    let mut regs: [Option<(u64, u32)>; 32] = [None; 32]; // (value, age in instructions)
    let mut mov: [Option<u64>; 32] = [None; 32];
    let mut last = start;
    for (n, c) in bytes.chunks_exact(4).enumerate() {
        let w = u32::from_le_bytes(c.try_into().unwrap());
        let pc = start + n as u64 * 4;
        last = pc;
        for r in regs.iter_mut() {
            if let Some((_, age)) = r {
                *age += 1;
                if *age > 12 {
                    *r = None;
                }
            }
        }
        let rd = (w & 31) as usize;
        let rn = ((w >> 5) & 31) as usize;
        if w & 0x1F00_0000 == 0x1000_0000 {
            // ADR / ADRP
            let imm = sext((((w >> 5) & 0x7FFFF) as u64) << 2 | ((w >> 29) & 3) as u64, 21);
            let t = if w >> 31 == 1 { ((pc & !0xFFF) as i64 + (imm << 12)) as u64 } else { (pc as i64 + imm) as u64 };
            if w >> 31 == 0 {
                if cx.mapped(t) {
                    acc.xrefs.push([t, pc, fe, X_LEA]);
                }
            } else if rd < 31 {
                regs[rd] = Some((t, 0));
            }
        } else if (w >> 23) & 0x3F == 0b100010 {
            // ADD/SUB immediate
            let sub = (w >> 30) & 1 == 1;
            let s = (w >> 29) & 1 == 1;
            let imm = (((w >> 10) & 0xFFF) as u64) << (if (w >> 22) & 1 == 1 { 12 } else { 0 });
            if s && rd == 31 && sub {
                if imm != 0 {
                    acc.consts.push([imm, pc, fe]);
                }
            } else if let Some((v, _)) = regs.get(rn).copied().flatten().filter(|_| rn < 31 && !sub) {
                let t = v.wrapping_add(imm);
                if cx.mapped(t) {
                    acc.xrefs.push([t, pc, fe, X_LEA]);
                }
                if rd < 31 {
                    regs[rd] = Some((t, 0));
                }
            } else if rd < 31 {
                regs[rd] = None;
            }
        } else if (w >> 23) & 0x3F == 0b100101 {
            // MOVN/MOVZ/MOVK share this class: opc = bits 30:29, 10 = MOVZ
            let (opc, sh) = ((w >> 29) & 3, ((w >> 21) & 3) * 16);
            let imm = (((w >> 5) & 0xFFFF) as u64) << sh;
            if opc == 2 || (opc == 3 && mov[rd].is_some()) {
                let v = if opc == 2 { imm } else { (mov[rd].unwrap() & !(0xFFFFu64 << sh)) | imm };
                mov[rd.min(31)] = Some(v);
                if v != 0 {
                    acc.consts.push([v, pc, fe]);
                }
            }
            if rd < 31 {
                regs[rd] = None;
            }
        } else if (w >> 24) & 0x3F == 0b011000 && (w >> 27) & 7 == 0b011 {
            // LDR (literal)
            let t = (pc as i64 + (sext(((w >> 5) & 0x7FFFF) as u64, 19) << 2)) as u64;
            if cx.mapped(t) {
                acc.xrefs.push([t, pc, fe, X_READ | 8 << 8]);
            }
            if (w >> 26) & 1 == 0 && rd < 31 {
                regs[rd] = None;
            }
        } else {
            // loads and stores with a base register: unsigned offset, unscaled, pair
            let v = (w >> 26) & 1;
            let (disp, size, load) = if (w >> 24) & 0x3F == 0b111001 || (w >> 24) & 0x3F == 0b111101 {
                let sz = (w >> 30) & 3;
                let bytes = if v == 1 && sz == 0 && (w >> 23) & 1 == 1 { 16 } else { 1u64 << sz };
                ((((w >> 10) & 0xFFF) as u64 * bytes) as i64, bytes, (w >> 22) & 1 == 1)
            } else if ((w >> 24) & 0x3F == 0b111000 || (w >> 24) & 0x3F == 0b111100) && (w >> 21) & 1 == 0 && (w >> 10) & 3 == 0 {
                let sz = (w >> 30) & 3;
                (sext(((w >> 12) & 0x1FF) as u64, 9), 1u64 << sz, (w >> 22) & 1 == 1)
            } else if (w >> 27) & 7 == 0b101 && (w >> 23) & 7 == 0b010 {
                let opc = (w >> 30) & 3;
                let bytes: u64 = if v == 1 { 4 << opc } else if opc == 2 { 8 } else { 4 };
                (sext(((w >> 15) & 0x7F) as u64, 7) * bytes as i64, bytes, (w >> 22) & 1 == 1)
            } else {
                continue;
            };
            let pair = (w >> 27) & 7 == 0b101;
            if let Some((b, _)) = regs.get(rn).copied().flatten().filter(|_| rn < 31) {
                let t = (b as i64 + disp) as u64;
                if cx.mapped(t) {
                    acc.xrefs.push([t, pc, fe, (if load { X_READ } else { X_WRITE }) | size << 8]);
                }
            } else if disp != 0 {
                acc.fields.push([bias(disp), pc, fe, (A64_REG + rn as u32) as u64 | size << 16 | ((!load) as u64) << 24]);
            }
            if load && v == 0 {
                if rd < 31 {
                    regs[rd] = None;
                }
                if pair {
                    let rt2 = ((w >> 10) & 31) as usize;
                    if rt2 < 31 {
                        regs[rt2] = None;
                    }
                }
            }
        }
    }
    last
}
