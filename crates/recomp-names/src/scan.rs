//! One pass over every function: strings, calls with string arguments, vtable references and
//! stores, address-taken functions, instruction count. x86-64 only.

use crate::text::read_cstr;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use rayon::prelude::*;
use recomp_core::{Addr, EdgeKind, Function, Image, Program};
use std::collections::{HashMap, HashSet};

/// A direct call or tail jump that passes at least one string constant in an argument register.
#[derive(Debug, Clone)]
pub struct StrCall {
    pub callee: u64,
    pub site: u64,
    /// SysV integer argument registers rdi, rsi, rdx, rcx, r8, r9: string address or 0.
    pub args: [u64; 6],
}

#[derive(Debug, Clone, Default)]
pub struct FnScan {
    pub entry: u64,
    pub insns: u32,
    /// Memory writes through a pointer other than rsp or rbp.
    pub stores: u32,
    pub calls: Vec<StrCall>,
    /// Distinct string addresses this function loads into registers.
    pub strs: Vec<u64>,
    /// Vtable address points stored to memory, in instruction order.
    pub vt_stores: Vec<u64>,
    /// Function entries whose address is taken (lea or mov immediate).
    pub taken: Vec<u64>,
}

const ARGS: [Register; 6] = [Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9];
const CLOBBER: [Register; 9] = [Register::RAX, Register::RCX, Register::RDX, Register::RSI, Register::RDI, Register::R8, Register::R9, Register::R10, Register::R11];

type Regs = HashMap<Register, u64>;

pub struct Env<'a> {
    pub img: &'a Image,
    pub entries: HashSet<u64>,
    pub vtables: HashSet<u64>,
}

fn pred_counts(f: &Function) -> HashMap<u64, (u32, u64)> {
    let mut m: HashMap<u64, (u32, u64)> = HashMap::new();
    for b in &f.blocks {
        for e in &b.edges {
            let t = match (e.kind, e.target) {
                (EdgeKind::Fallthrough | EdgeKind::CondFallthrough, None) => Some(b.end.0),
                (EdgeKind::Fallthrough | EdgeKind::CondFallthrough | EdgeKind::Jump | EdgeKind::CondTaken | EdgeKind::JumpTable, Some(t)) => Some(t.0),
                _ => None,
            };
            if let Some(t) = t {
                let ent = m.entry(t).or_insert((0, 0));
                ent.0 += 1;
                ent.1 = b.start.0;
            }
        }
    }
    for jt in &f.jump_tables {
        for t in &jt.targets {
            m.entry(t.0).or_insert((0, 0)).0 += 2;
        }
    }
    m
}

pub fn scan_function(env: &Env, f: &Function, fx: &mut InstructionInfoFactory) -> FnScan {
    let mut out = FnScan { entry: f.entry.0, ..Default::default() };
    let preds = pred_counts(f);
    let mut end_state: HashMap<u64, Regs> = HashMap::new();
    let mut seen_str: HashSet<u64> = HashSet::new();
    for b in &f.blocks {
        let mut regs: Regs = match preds.get(&b.start.0) {
            Some(&(1, p)) if p < b.start.0 => end_state.get(&p).cloned().unwrap_or_default(),
            _ => Regs::new(),
        };
        let Some(bytes) = env.img.read(b.start, (b.end.0 - b.start.0) as usize) else { continue };
        let mut dec = Decoder::with_ip(64, bytes, b.start.0, DecoderOptions::NONE);
        while dec.can_decode() {
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            out.insns += 1;
            // Calls and tail jumps: snapshot the argument registers first.
            let target = match ins.flow_control() {
                FlowControl::Call | FlowControl::UnconditionalBranch if ins.op0_kind() == OpKind::NearBranch64 => Some(ins.near_branch_target()),
                _ => None,
            };
            if let Some(t) = target {
                let is_call = ins.flow_control() == FlowControl::Call;
                if is_call || (t != f.entry.0 && env.entries.contains(&t)) {
                    let mut args = [0u64; 6];
                    let mut any = false;
                    for (k, r) in ARGS.iter().enumerate() {
                        if let Some(&v) = regs.get(r) {
                            if read_cstr(env.img, v).is_some() {
                                args[k] = v;
                                any = true;
                            }
                        }
                    }
                    if any {
                        out.calls.push(StrCall { callee: t, site: ins.ip(), args });
                    }
                }
                if is_call {
                    for r in CLOBBER {
                        regs.remove(&r);
                    }
                }
                continue;
            }
            // Vtable stores: mov [mem], reg-with-vtable or mov [mem], imm
            if ins.mnemonic() == Mnemonic::Mov && ins.op0_kind() == OpKind::Memory {
                let v = match ins.op1_kind() {
                    OpKind::Register => regs.get(&ins.op1_register().full_register()).copied(),
                    OpKind::Immediate32to64 | OpKind::Immediate64 | OpKind::Immediate32 => Some(ins.immediate(1)),
                    _ => None,
                };
                if let Some(v) = v {
                    if env.vtables.contains(&v) {
                        out.vt_stores.push(v);
                    }
                }
            }
            // Constants: lea r, [rip+x] / lea r, [abs]; mov r, imm; mov r, r2
            let mut set: Option<(Register, u64)> = None;
            match ins.mnemonic() {
                Mnemonic::Lea if ins.op0_kind() == OpKind::Register => {
                    let base = ins.memory_base();
                    if (base == Register::RIP || base == Register::None) && ins.memory_index() == Register::None {
                        set = Some((ins.op0_register().full_register(), ins.memory_displacement64()));
                    }
                }
                Mnemonic::Mov if ins.op0_kind() == OpKind::Register => match ins.op1_kind() {
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                        let mut v = ins.immediate(1);
                        if ins.code() == Code::Mov_r32_imm32 {
                            v &= 0xffff_ffff;
                        }
                        set = Some((ins.op0_register().full_register(), v));
                    }
                    OpKind::Register if ins.op0_register().is_gpr64() && ins.op1_register().is_gpr64() => {
                        if let Some(&v) = regs.get(&ins.op1_register()) {
                            set = Some((ins.op0_register(), v));
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            // Invalidate everything this instruction writes; count stores through non-stack pointers.
            let info = fx.info(&ins);
            for m in info.used_memory() {
                if matches!(m.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) && !matches!(m.base(), Register::RSP | Register::RBP) {
                    out.stores += 1;
                }
            }
            for u in info.used_registers() {
                if matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite) {
                    regs.remove(&u.register().full_register());
                }
            }
            if let Some((r, v)) = set {
                if v > 0xfff {
                    regs.insert(r, v);
                    if env.entries.contains(&v) {
                        out.taken.push(v);
                    } else if read_cstr(env.img, v).is_some() && seen_str.insert(v) {
                        out.strs.push(v);
                    }
                    if env.vtables.contains(&v) && ins.mnemonic() == Mnemonic::Lea {
                        // a lea of a vtable is only a candidate; the store decides
                    }
                }
            }
        }
        end_state.insert(b.start.0, regs);
    }
    out
}

pub fn scan_all(img: &Image, prog: &Program, vtables: HashSet<u64>) -> Vec<FnScan> {
    let env = Env { img, entries: prog.functions.iter().map(|f| f.entry.0).collect(), vtables };
    prog.functions
        .par_iter()
        .map_init(InstructionInfoFactory::new, |fx, f| {
            if f.name.is_some() {
                return FnScan { entry: f.entry.0, ..Default::default() };
            }
            scan_function(&env, f, fx)
        })
        .collect()
}

#[allow(dead_code)]
fn _unused(_: Addr) {}
