//! Instruction-form sweep: every distinct x86-64 instruction form a program uses is run on edge-biased
//! inputs on the host CPU (ground truth) and through the lifter's four consumers: the IR interpreter
//! (raw and after the optimizer), the C backend (clang) and the Cranelift backend. Windows x86-64 only.
//!
//! A *form* is mnemonic + prefixes + operand kinds and widths (`add r32, imm8`, `shld r64, r64, cl`).
//! Each form is turned into a few snippet *variants* (addressing modes, immediate edges, aliased
//! registers) built by re-encoding a real instance with iced-x86; the host runs `snippet; jmp sentinel`.
//! Only flags the SDM defines are compared (iced's `rflags_undefined`, tightened per shift count).
#![cfg(all(windows, target_arch = "x86_64"))]

use crate::abi::{GuestMem, GuestRegs, GuestRegsX64};
use crate::case::{Case, SENTINEL};
use crate::emu::Reference;
use crate::native::NativeRef;
use anyhow::{bail, Context, Result};
use iced_x86::{
    CpuidFeature, Decoder, DecoderOptions, Encoder, EncodingKind, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpKind, Register, RflagsBits,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use recomp_lift::interp::{self, Mem, State};
use recomp_lift::ir::{Block, Func, Op, Term, NUM_REGS};
use recomp_lift::passes;
use recomp_lift::x64::{self as xr, Xb};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------- layout

const S: u64 = 0x23_0000; // guest scratch region
const SZ: usize = 0x2000;
const DB: u64 = S + 0x800; // data window centre
const SP: u64 = S + 0x1400; // stack window centre
const DW: u64 = 0x100; // data window half size
const SW: u64 = 0x80; // stack window half size
const CODE: u64 = 0x30_0000;
const FLAGS_ALL: u64 = 0xCD5;
const FLAG_BITS: [(&str, u64, u32); 7] = [
    ("CF", 1, RflagsBits::CF),
    ("PF", 1 << 2, RflagsBits::PF),
    ("AF", 1 << 4, RflagsBits::AF),
    ("ZF", 1 << 6, RflagsBits::ZF),
    ("SF", 1 << 7, RflagsBits::SF),
    ("DF", 1 << 10, RflagsBits::DF),
    ("OF", 1 << 11, RflagsBits::OF),
];
const GPR_NAMES: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const PATHS: [&str; 4] = ["interp", "interp-opt", "c", "cranelift"];

// ---------------------------------------------------------------- form enumeration

#[derive(Clone, Debug)]
pub struct FormStat {
    pub key: String,
    pub count: u64,
    pub example: Vec<u8>,
    pub ip: u64,
    pub skip: Option<String>,
}

fn reg_class(r: Register) -> String {
    if r == Register::CL {
        return "cl".into();
    }
    if r.is_gpr8() {
        return if matches!(r, Register::AH | Register::CH | Register::DH | Register::BH) { "r8h" } else { "r8" }.into();
    }
    if r.is_gpr16() {
        return "r16".into();
    }
    if r.is_gpr32() {
        return "r32".into();
    }
    if r.is_gpr64() {
        return "r64".into();
    }
    if r.is_xmm() {
        return "xmm".into();
    }
    if r.is_ymm() {
        return "ymm".into();
    }
    if r.is_zmm() {
        return "zmm".into();
    }
    if r.is_segment_register() {
        return "sreg".into();
    }
    let n = format!("{r:?}").to_lowercase();
    if n.starts_with("st") {
        "st".into()
    } else if n.starts_with("mm") {
        "mm".into()
    } else {
        n
    }
}

pub fn form_key(ins: &Instruction) -> String {
    let mut s = String::new();
    if ins.has_lock_prefix() {
        s += "lock ";
    }
    if ins.has_repe_prefix() {
        s += "rep ";
    }
    if ins.has_repne_prefix() {
        s += "repne ";
    }
    s += &format!("{:?}", ins.mnemonic()).to_lowercase();
    let seg = matches!(ins.segment_prefix(), Register::FS | Register::GS);
    for i in 0..ins.op_count() {
        s += if i == 0 { " " } else { ", " };
        let k = ins.op_kind(i);
        match k {
            OpKind::Register => s += &reg_class(ins.op_register(i)),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 | OpKind::FarBranch16 | OpKind::FarBranch32 => s += "rel",
            OpKind::Immediate8 => s += "imm8",
            OpKind::Immediate8_2nd => s += "imm8b",
            OpKind::Immediate16 => s += "imm16",
            OpKind::Immediate32 => s += "imm32",
            OpKind::Immediate64 => s += "imm64",
            OpKind::Immediate8to16 => s += "imm8>16",
            OpKind::Immediate8to32 => s += "imm8>32",
            OpKind::Immediate8to64 => s += "imm8>64",
            OpKind::Immediate32to64 => s += "imm32>64",
            _ => {
                if seg {
                    s += "fs:";
                }
                let b = ins.memory_size().size() * 8;
                if b == 0 {
                    s += "m";
                } else {
                    let _ = write!(s, "m{b}");
                }
            }
        }
    }
    s
}

const SKIP_MN: &[Mnemonic] = &[
    Mnemonic::Syscall, Mnemonic::Sysenter, Mnemonic::Sysexit, Mnemonic::Sysret, Mnemonic::Cpuid, Mnemonic::Rdtsc, Mnemonic::Rdtscp,
    Mnemonic::Xgetbv, Mnemonic::Xsetbv, Mnemonic::Rdrand, Mnemonic::Rdseed, Mnemonic::Hlt, Mnemonic::Ud0, Mnemonic::Ud1,
    Mnemonic::Ud2, Mnemonic::In, Mnemonic::Out, Mnemonic::Insb, Mnemonic::Insw, Mnemonic::Insd, Mnemonic::Outsb, Mnemonic::Outsw,
    Mnemonic::Outsd, Mnemonic::Pushf, Mnemonic::Pushfq, Mnemonic::Pushfd, Mnemonic::Popf, Mnemonic::Popfq, Mnemonic::Popfd,
    Mnemonic::Cli, Mnemonic::Sti, Mnemonic::Enter, Mnemonic::Ldmxcsr, Mnemonic::Stmxcsr, Mnemonic::Fxsave, Mnemonic::Fxrstor,
    Mnemonic::Fxsave64, Mnemonic::Fxrstor64, Mnemonic::Xsave, Mnemonic::Xrstor, Mnemonic::Xsave64, Mnemonic::Xrstor64,
    Mnemonic::Xsavec, Mnemonic::Xsaveopt, Mnemonic::Maskmovdqu, Mnemonic::Maskmovq, Mnemonic::Wait, Mnemonic::Emms, Mnemonic::Femms,
    Mnemonic::Lgdt, Mnemonic::Lidt, Mnemonic::Sgdt, Mnemonic::Sidt, Mnemonic::Invlpg, Mnemonic::Wrmsr, Mnemonic::Rdmsr, Mnemonic::Rdpmc,
    Mnemonic::Pause, Mnemonic::Clflush, Mnemonic::Clflushopt, Mnemonic::Xend, Mnemonic::Xbegin, Mnemonic::Xabort, Mnemonic::Xtest,
    Mnemonic::Wbinvd, Mnemonic::Invd, Mnemonic::Lfs, Mnemonic::Lgs, Mnemonic::Lss, Mnemonic::Rdfsbase, Mnemonic::Rdgsbase,
    Mnemonic::Wrfsbase, Mnemonic::Wrgsbase, Mnemonic::Swapgs, Mnemonic::Monitor, Mnemonic::Mwait, Mnemonic::Ud2,
];

/// Why a form cannot be run as a one-instruction snippet (None: testable).
pub fn skip_reason(ins: &Instruction) -> Option<&'static str> {
    if ins.is_invalid() {
        return Some("invalid");
    }
    if ins.encoding() != EncodingKind::Legacy {
        return Some("vex/evex (no ymm state in the native reference)");
    }
    if ins.flow_control() != FlowControl::Next {
        return Some("control flow");
    }
    let m = ins.mnemonic();
    if SKIP_MN.contains(&m) {
        return Some("system / state instruction");
    }
    let f = ins.cpuid_features();
    if f.contains(&CpuidFeature::FPU) || f.contains(&CpuidFeature::MMX) {
        return Some("x87 / mmx (not modelled at extended precision)");
    }
    if matches!(ins.segment_prefix(), Register::FS | Register::GS) {
        return Some("fs/gs-relative memory");
    }
    if matches!(m, Mnemonic::Rcpps | Mnemonic::Rcpss | Mnemonic::Rsqrtps | Mnemonic::Rsqrtss) {
        return Some("reciprocal approximation (SDM: implementation-specific bits)");
    }
    if matches!(m, Mnemonic::Prefetchnta | Mnemonic::Prefetcht0 | Mnemonic::Prefetcht1 | Mnemonic::Prefetcht2 | Mnemonic::Prefetchw | Mnemonic::Prefetch) {
        return Some("prefetch hint");
    }
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Register {
            let r = ins.op_register(i);
            if r.is_segment_register() || r.is_cr() || r.is_dr() {
                return Some("segment/control register");
            }
            if r == Register::RSP && !matches!(m, Mnemonic::Push | Mnemonic::Pop) && false {
                return Some("rsp operand");
            }
        }
    }
    if ins.op_kinds_has_memory() && ins.memory_size().size() > 16 {
        return Some("memory operand over 16 bytes");
    }
    None
}

trait InsExt {
    fn op_kinds_has_memory(&self) -> bool;
}
impl InsExt for Instruction {
    fn op_kinds_has_memory(&self) -> bool {
        (0..self.op_count()).any(|i| self.op_kind(i) == OpKind::Memory)
    }
}

/// Count forms over (start, end) code blocks.
pub fn enumerate(img: &recomp_core::Image, blocks: &[(u64, u64)]) -> BTreeMap<String, FormStat> {
    let mut map: HashMap<String, FormStat> = HashMap::new();
    let mut ins = Instruction::default();
    for &(s, e) in blocks {
        let Some(bytes) = img.read(recomp_core::Addr(s), (e - s) as usize) else { continue };
        let mut dec = Decoder::with_ip(64, bytes, s, DecoderOptions::NONE);
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            let key = if ins.is_invalid() { "(invalid)".to_string() } else { form_key(&ins) };
            if let Some(st) = map.get_mut(&key) {
                st.count += 1;
                continue;
            }
            let off = (ins.ip() - s) as usize;
            let skip = skip_reason(&ins).map(|x| x.to_string());
            map.insert(key.clone(), FormStat { key, count: 1, example: bytes[off..off + ins.len()].to_vec(), ip: ins.ip(), skip });
        }
    }
    map.into_iter().collect()
}

// ---------------------------------------------------------------- snippets

#[derive(Clone, Debug)]
struct MemSpec {
    base: Register,
    index: Option<(Register, u64)>,
    disp: i64,
    size: usize,
    lea: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Special {
    None,
    Str,
    Xlat,
    Leave,
    Div(u32),
    BtMem(usize),
}

#[derive(Clone, Debug)]
struct Shift {
    mn: Mnemonic,
    bits: u32,
    imm: Option<u32>,
}

#[derive(Clone)]
struct Snippet {
    form: String,
    text: String,
    bytes: Vec<u8>,
    ins: Instruction,
    mem: Option<MemSpec>,
    special: Special,
    shift: Option<Shift>,
    has_cl: bool,
    used_gpr: Vec<usize>,
    used_xmm: Vec<usize>,
    flag_mask: u64,
    addr: u64,
}

fn gpr_idx(r: Register) -> Option<usize> {
    if r.is_gpr() {
        Some(r.full_register().number())
    } else {
        None
    }
}

fn set_imm(ins: &mut Instruction, i: u32, v: u64) {
    match ins.op_kind(i) {
        OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => ins.set_immediate8(v as u8),
        OpKind::Immediate16 => ins.set_immediate16(v as u16),
        OpKind::Immediate32 | OpKind::Immediate32to64 => ins.set_immediate32(v as u32),
        OpKind::Immediate64 => ins.set_immediate64(v),
        _ => {}
    }
}

fn op_bits(ins: &Instruction) -> u32 {
    if ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register {
        return ins.op_register(0).size() as u32 * 8;
    }
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Memory {
            return ins.memory_size().size() as u32 * 8;
        }
    }
    64
}

const SHIFTS: &[Mnemonic] = &[
    Mnemonic::Shl, Mnemonic::Shr, Mnemonic::Sar, Mnemonic::Sal, Mnemonic::Rol, Mnemonic::Ror, Mnemonic::Rcl, Mnemonic::Rcr,
    Mnemonic::Shld, Mnemonic::Shrd,
];

fn make_variant(form: &str, ex: &Instruction, v: usize, rng: &mut StdRng) -> Option<Snippet> {
    let mut ins = *ex;
    let m = ins.mnemonic();
    let mut used: BTreeSet<usize> = BTreeSet::new();
    let mut has_cl = false;
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Register {
            if ins.op_register(i) == Register::CL {
                has_cl = true;
            }
            if let Some(g) = gpr_idx(ins.op_register(i)) {
                used.insert(g);
            }
        }
    }
    let mut special = Special::None;
    let strop = (0..ins.op_count()).any(|i| {
        matches!(
            ins.op_kind(i),
            OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI | OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI
        )
    });
    let xlat = false;
    if strop {
        special = Special::Str;
    } else if xlat || m == Mnemonic::Xlatb {
        special = Special::Xlat;
    } else if m == Mnemonic::Leave {
        special = Special::Leave;
    } else if matches!(m, Mnemonic::Div | Mnemonic::Idiv) {
        special = Special::Div(op_bits(&ins));
    }
    // memory operand rewrite
    let mut mem = None;
    if let Some(mi) = (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory).filter(|_| m != Mnemonic::Xlatb) {
        let has_h = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && matches!(ins.op_register(i), Register::AH | Register::CH | Register::DH | Register::BH));
        let pool: Vec<Register> = [Register::RBX, Register::RBP, Register::R8, Register::R9, Register::R10, Register::R11, Register::R12, Register::R14, Register::R15, Register::R13]
            .into_iter()
            .filter(|r| !used.contains(&r.number()) && (!has_h || matches!(r, Register::RBX | Register::RBP)))
            .collect();
        if pool.len() < 2 {
            return None;
        }
        let _ = mi;
        let (base, idx) = (pool[0], pool[1]);
        let lea = m == Mnemonic::Lea || ins.memory_size().size() == 0;
        let size = ins.memory_size().size();
        let (index, disp, dsz) = match v % 3 {
            0 => (None, 0i64, if matches!(base, Register::RBP | Register::R13) { 1 } else { 0 }),
            1 => (None, rng.gen_range(-128i64..128), 1),
            _ => (Some((idx, [1u64, 2, 4, 8][rng.gen_range(0..4)])), rng.gen_range(-0x2000i64..0x2000), 8),
        };
        ins.set_memory_base(base);
        match index {
            Some((r, sc)) => {
                ins.set_memory_index(r);
                ins.set_memory_index_scale(sc as u32);
            }
            None => {
                ins.set_memory_index(Register::None);
                ins.set_memory_index_scale(1);
            }
        }
        ins.set_memory_displ_size(dsz);
        ins.set_memory_displacement64(disp as u64);
        ins.set_segment_prefix(Register::None);
        mem = Some(MemSpec { base, index, disp, size, lea });
        if let Some(r) = index {
            used.insert(r.0.number());
        }
        used.insert(base.number());
        if matches!(m, Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc) && ins.op_count() == 2 && ins.op_kind(1) == OpKind::Register {
            if let Some(g) = gpr_idx(ins.op_register(1)) {
                special = Special::BtMem(g);
            }
        }
    }
    // immediate variants
    let mut shift = None;
    let imm_i = (0..ins.op_count()).find(|&i| matches!(ins.op_kind(i), OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64));
    let bits = op_bits(&ins);
    if let Some(i) = imm_i {
        if matches!(m, Mnemonic::Cmpps | Mnemonic::Cmppd | Mnemonic::Cmpss | Mnemonic::Cmpsd) {
            set_imm(&mut ins, i, [ex.immediate(i) & 7, 0, 3, 4, 7, 5][v % 6]);
        } else if SHIFTS.contains(&m) {
            let w = if bits == 64 { 64 } else { 32 };
            let c = [ex.immediate(i) & 0xff, 0, 1, w - 1, w, w + 1][v % 6];
            set_imm(&mut ins, i, c);
        } else if v > 0 {
            let wbits = match ins.op_kind(i) {
                OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => 8,
                OpKind::Immediate16 => 16,
                OpKind::Immediate32 | OpKind::Immediate32to64 => 32,
                _ => 64,
            };
            let max = if wbits == 64 { u64::MAX } else { (1u64 << wbits) - 1 };
            let c = [0, 0, 1, max, 1u64 << (wbits - 1), max >> 1][v % 6];
            set_imm(&mut ins, i, c);
        }
    }
    // alias operand 1 with operand 0
    if (v == 3 || v == 5) && ins.op_count() >= 2 && ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register {
        let (a, b) = (ins.op_register(0), ins.op_register(1));
        if a != b && reg_class(a) == reg_class(b) && a != Register::CL {
            ins.set_op1_register(a);
        }
    }
    let mut bytes = Vec::new();
    let mut enc = Encoder::new(64);
    if let Err(e) = enc.encode(&ins, CODE) {
        if std::env::var_os("RECOMP_FORMS_DEBUG").is_some() {
            eprintln!("encode failed for {form} v{v}: {e}");
        }
        return None;
    }
    bytes.extend(enc.take_buffer());
    // decode back: this is what both the host and the lifter see
    let mut dec = Decoder::with_ip(64, &bytes, CODE, DecoderOptions::NONE);
    let mut ins2 = Instruction::default();
    dec.decode_out(&mut ins2);
    if ins2.is_invalid() || ins2.len() != bytes.len() || ins2.mnemonic() != m {
        if std::env::var_os("RECOMP_FORMS_DEBUG").is_some() {
            eprintln!("decode-back mismatch for {form} v{v}: {bytes:02x?}");
        }
        return None;
    }
    if SHIFTS.contains(&m) {
        let last = ins2.op_count() - 1;
        let imm = match ins2.op_kind(last) {
            OpKind::Immediate8 => Some(ins2.immediate8() as u32),
            _ => None,
        };
        shift = Some(Shift { mn: m, bits: op_bits(&ins2), imm });
    }
    let mut fac = InstructionInfoFactory::new();
    let info = fac.info(&ins2);
    let undef = ins2.rflags_undefined();
    let mut mask = 0;
    for (_, hb, ib) in FLAG_BITS {
        if undef & ib == 0 {
            mask |= hb;
        }
    }
    let mut used_gpr = BTreeSet::new();
    let mut used_xmm = BTreeSet::new();
    for ur in info.used_registers() {
        let r = ur.register();
        if let Some(g) = gpr_idx(r) {
            used_gpr.insert(g);
        } else if r.is_xmm() {
            used_xmm.insert(r.number());
        }
    }
    let mut text = String::new();
    let mut f = iced_x86::IntelFormatter::new();
    iced_x86::Formatter::format(&mut f, &ins2, &mut text);
    Some(Snippet {
        form: form.to_string(),
        text,
        bytes,
        ins: ins2,
        mem,
        special,
        shift,
        has_cl,
        used_gpr: used_gpr.into_iter().collect(),
        used_xmm: used_xmm.into_iter().collect(),
        flag_mask: mask,
        addr: 0,
    })
}

// ---------------------------------------------------------------- inputs

const EDGE64: &[u64] = &[
    0, 1, 2, 3, 7, 8, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x1_0000, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000,
    0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, u64::MAX, u64::MAX - 1, 0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa,
    0x0f0f_0f0f_0f0f_0f0f, 31, 32, 63, 64, 65, 0xffff_fffe, 0x8000_0000_0000_0001, 0xffff_ffff_8000_0000, 0x0000_0000_ffff_ff80,
];
const F32E: &[u32] = &[
    0, 0x8000_0000, 0x3f80_0000, 0xbf80_0000, 0x7f80_0000, 0xff80_0000, 0x7fc0_0000, 0xffc0_0000, 0x7fa0_0000, 0xffa0_0000, 1, 0x007f_ffff,
    0x0080_0000, 0x7f7f_ffff, 0xff7f_ffff, 0x4f00_0000, 0xcf00_0000, 0x5f00_0000, 0xdf00_0000, 0x3f00_0000, 0x3fc0_0000, 0x4020_0000,
    0xbfc0_0000, 0x4b00_0000, 0x4b80_0001, 0xbf00_0000, 0xc020_0000, 0x7fc0_0001,
];
const F64E: &[u64] = &[
    0, 1 << 63, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x7ff0_0000_0000_0000, 0xfff0_0000_0000_0000, 0x7ff8_0000_0000_0000,
    0xfff8_0000_0000_0000, 0x7ff4_0000_0000_0000, 1, 0x000f_ffff_ffff_ffff, 0x0010_0000_0000_0000, 0x7fef_ffff_ffff_ffff,
    0xffef_ffff_ffff_ffff, 0x41e0_0000_0000_0000, 0xc1e0_0000_0000_0000, 0x43e0_0000_0000_0000, 0xc3e0_0000_0000_0000,
    0x3fe0_0000_0000_0000, 0x3ff8_0000_0000_0000, 0x4004_0000_0000_0000, 0x4330_0000_0000_0000, 0xbfe0_0000_0000_0000, 0x7ff8_0000_0000_0001,
];

fn edge64(rng: &mut StdRng) -> u64 {
    match rng.gen_range(0..10) {
        0..=4 => EDGE64[rng.gen_range(0..EDGE64.len())],
        5 => EDGE64[rng.gen_range(0..EDGE64.len())] ^ (1u64 << rng.gen_range(0..64)),
        6 => rng.gen::<u64>() >> rng.gen_range(0..64),
        7 => rng.gen::<u64>(),
        8 => rng.gen_range(-9i64..9) as u64,
        _ => EDGE64[rng.gen_range(0..EDGE64.len())].wrapping_add(rng.gen_range(0..3)).wrapping_sub(1),
    }
}

fn gen_xmm(rng: &mut StdRng) -> [u64; 2] {
    match rng.gen_range(0..5) {
        0 => {
            let l = |r: &mut StdRng| F32E[r.gen_range(0..F32E.len())] as u64;
            [l(rng) | l(rng) << 32, l(rng) | l(rng) << 32]
        }
        1 | 2 => [F64E[rng.gen_range(0..F64E.len())], F64E[rng.gen_range(0..F64E.len())]],
        3 => [edge64(rng), edge64(rng)],
        _ => [rng.gen(), rng.gen()],
    }
}

#[derive(Clone)]
struct Input {
    gpr: [u64; 16],
    flags: u64,
    xmm: [[u64; 2]; 16],
    seed: u64,
    writes: Vec<(u64, Vec<u8>)>,
    ea: u64,
}

fn gen_input(sn: &Snippet, rng: &mut StdRng) -> Input {
    let mut gpr = [0u64; 16];
    for g in gpr.iter_mut() {
        *g = edge64(rng);
    }
    let mut flags = 0;
    let fm = rng.gen_range(0..10);
    for (_, hb, _) in FLAG_BITS {
        if (fm == 0) || (fm == 1) || (fm > 1 && rng.gen::<bool>()) {
            flags |= if fm == 0 { 0 } else { hb };
        }
    }
    let mut xmm = [[0u64; 2]; 16];
    for x in xmm.iter_mut() {
        *x = gen_xmm(rng);
    }
    // ties between operand registers (equality edges)
    if sn.used_gpr.len() >= 2 && rng.gen_range(0..6) == 0 {
        let (a, b) = (sn.used_gpr[0], sn.used_gpr[rng.gen_range(1..sn.used_gpr.len())]);
        gpr[b] = gpr[a].wrapping_add(rng.gen_range(0..3)).wrapping_sub(1);
    }
    if sn.used_xmm.len() >= 2 && rng.gen_range(0..6) == 0 {
        let (a, b) = (sn.used_xmm[0], sn.used_xmm[1]);
        xmm[b] = xmm[a];
        if rng.gen::<bool>() {
            xmm[b][0] ^= 1;
        }
    }
    gpr[4] = SP + [0u64, 0, 8, 16, 0xfffffffffffffff8, 0xfffffffffffffff0][rng.gen_range(0..6)];
    if sn.has_cl {
        gpr[1] = (gpr[1] & !0xff) | [0u64, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255][rng.gen_range(0..18)];
    }
    let mut writes: Vec<(u64, Vec<u8>)> = vec![];
    let dat = |rng: &mut StdRng, n: usize| -> Vec<u8> {
        let x = gen_xmm(rng);
        let mut b = Vec::new();
        b.extend(x[0].to_le_bytes());
        b.extend(x[1].to_le_bytes());
        b.truncate(n.max(1).min(16));
        b
    };
    let mut ea = 0;
    match sn.special {
        Special::Str => {
            let df = flags & (1 << 10) != 0;
            let (rs, rd) = if df { (DB + 0x20, DB + 0x80) } else { (DB - 0x40, DB + 0x40) };
            gpr[6] = rs + rng.gen_range(0..4);
            gpr[7] = rd + rng.gen_range(0..4);
            gpr[1] = rng.gen_range(0..7);
            let mut a = Vec::new();
            for _ in 0..8 {
                a.extend(edge64(rng).to_le_bytes());
            }
            let b = if rng.gen::<bool>() { a.clone() } else { (0..64).map(|_| rng.gen::<u8>()).collect() };
            let (lo_s, lo_d) = (if df { gpr[6] - 56 } else { gpr[6] }, if df { gpr[7] - 56 } else { gpr[7] });
            writes.push((lo_s, a));
            writes.push((lo_d, b));
        }
        Special::Xlat => {
            gpr[3] = DB;
            gpr[0] = (gpr[0] & !0xff) | rng.gen_range(0..0x80);
        }
        Special::Leave => {
            gpr[5] = SP + 0x20;
            writes.push((SP + 0x20, edge64(rng).to_le_bytes().to_vec()));
        }
        Special::Div(bits) => {
            if rng.gen_range(0..10) < 7 {
                match bits {
                    8 => {
                        let signed = sn.ins.mnemonic() == Mnemonic::Idiv;
                        let lo = gpr[0] & 0xff;
                        let hi = if signed && lo & 0x80 != 0 { 0xff } else { 0 };
                        gpr[0] = (gpr[0] & !0xffff) | hi << 8 | lo;
                    }
                    _ => {
                        let signed = sn.ins.mnemonic() == Mnemonic::Idiv;
                        let sign = if bits == 16 { gpr[0] & 0x8000 != 0 } else if bits == 32 { gpr[0] & 0x8000_0000 != 0 } else { gpr[0] >> 63 != 0 };
                        gpr[2] = if signed && sign { u64::MAX } else { 0 };
                    }
                }
            }
        }
        _ => {}
    }
    if let Some(ms) = &sn.mem {
        let size = ms.size.max(1);
        ea = if ms.lea {
            edge64(rng)
        } else {
            let al = size.min(16).next_power_of_two() as i64;
            let mut off = rng.gen_range(-0x40i64..0x40);
            if rng.gen_range(0..4) != 0 {
                off &= !(al - 1);
            }
            DB.wrapping_add(off as u64)
        };
        let iv = match ms.index {
            Some(_) => [0u64, 1, 2, 3, u64::MAX][rng.gen_range(0..5)],
            None => 0,
        };
        if let Some((ir, sc)) = ms.index {
            gpr[ir.number()] = iv;
            gpr[ms.base.number()] = ea.wrapping_sub(iv.wrapping_mul(sc)).wrapping_sub(ms.disp as u64);
        } else {
            gpr[ms.base.number()] = ea.wrapping_sub(ms.disp as u64);
        }
        if !ms.lea {
            let mut d = dat(rng, size);
            if rng.gen_range(0..4) == 0 {
                let v = gpr[sn.used_gpr.first().copied().unwrap_or(0)];
                let vb = v.to_le_bytes();
                for (i, x) in d.iter_mut().enumerate() {
                    *x = vb[i % 8];
                }
            }
            writes.push((ea, d));
        }
    }
    if let Special::BtMem(g) = sn.special {
        gpr[g] = rng.gen_range(-256i64..256) as u64;
    }
    writes.push((gpr[4], dat(rng, 16)));
    writes.push((gpr[4].wrapping_sub(8), dat(rng, 8)));
    Input { gpr, flags, xmm, seed: rng.gen(), writes, ea }
}

// ---------------------------------------------------------------- observations

#[derive(Clone, PartialEq)]
struct Obs {
    gpr: [u64; 16],
    flags: u64,
    xmm: [[u64; 2]; 16],
    win: Vec<u8>,
}

fn windows() -> [(u64, u64); 2] {
    [(DB - DW, DB + DW), (SP - SW, SP + SW)]
}

fn init_window(mem0: &Mem) -> Vec<u8> {
    let mut v = Vec::new();
    for (a, b) in windows() {
        for x in a..b {
            v.push(mem0.byte(x));
        }
    }
    v
}

fn mem0(inp: &Input) -> Mem {
    let mut m = Mem::new(inp.seed);
    for (a, d) in &inp.writes {
        for (i, b) in d.iter().enumerate() {
            m.written.insert(a.wrapping_add(i as u64), *b);
        }
    }
    m
}

fn buf_from(init: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; SZ];
    let mut p = 0;
    for (a, e) in windows() {
        let n = (e - a) as usize;
        let o = (a - S) as usize;
        b[o..o + n].copy_from_slice(&init[p..p + n]);
        p += n;
    }
    b
}

fn win_from_buf(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for (a, e) in windows() {
        v.extend_from_slice(&b[(a - S) as usize..(e - S) as usize]);
    }
    v
}

fn interp_state(inp: &Input) -> State {
    let mut st = State { r: [0; NUM_REGS] };
    st.r[..16].copy_from_slice(&inp.gpr);
    for (reg, bit) in xr::FLAG_REGS {
        st.r[reg as usize] = inp.flags >> bit & 1;
    }
    for n in 0..16u32 {
        st.r[xr::xreg(n, false) as usize] = inp.xmm[n as usize][0];
        st.r[xr::xreg(n, true) as usize] = inp.xmm[n as usize][1];
    }
    st.r[xr::MXCSR as usize] = 0x1F80;
    st
}

fn obs_interp(st: &State, written: &BTreeMap<u64, u8>, init: &[u8]) -> (Obs, bool) {
    let mut gpr = [0u64; 16];
    gpr.copy_from_slice(&st.r[..16]);
    let mut flags = 0;
    for (reg, bit) in xr::FLAG_REGS {
        flags |= (st.r[reg as usize] & 1) << bit;
    }
    let mut xmm = [[0u64; 2]; 16];
    for n in 0..16u32 {
        xmm[n as usize] = [st.r[xr::xreg(n, false) as usize], st.r[xr::xreg(n, true) as usize]];
    }
    let mut win = init.to_vec();
    let mut oob = false;
    for (a, v) in written {
        let mut p = 0usize;
        let mut hit = false;
        for (lo, hi) in windows() {
            if *a >= lo && *a < hi {
                win[p + (*a - lo) as usize] = *v;
                hit = true;
            }
            p += (hi - lo) as usize;
        }
        oob |= !hit;
    }
    (Obs { gpr, flags, xmm, win }, oob)
}

fn obs_regs_words(w: &[u64], buf: &[u8]) -> Obs {
    let mut gpr = [0u64; 16];
    gpr.copy_from_slice(&w[..16]);
    let mut xmm = [[0u64; 2]; 16];
    for n in 0..16 {
        xmm[n] = [w[18 + 2 * n], w[19 + 2 * n]];
    }
    Obs { gpr, flags: w[17] & FLAGS_ALL, xmm, win: win_from_buf(buf) }
}

fn compare(exp: &Obs, got: &Obs, mask: u64) -> Vec<(String, String, String)> {
    let mut d = vec![];
    for i in 0..16 {
        if exp.gpr[i] != got.gpr[i] {
            d.push((GPR_NAMES[i].to_string(), format!("{:#x}", exp.gpr[i]), format!("{:#x}", got.gpr[i])));
        }
    }
    for (n, hb, _) in FLAG_BITS {
        if mask & hb != 0 && (exp.flags ^ got.flags) & hb != 0 {
            d.push((format!("flag:{n}"), ((exp.flags & hb != 0) as u8).to_string(), ((got.flags & hb != 0) as u8).to_string()));
        }
    }
    for i in 0..16 {
        if exp.xmm[i] != got.xmm[i] {
            d.push((format!("xmm{i}"), format!("{:016x}:{:016x}", exp.xmm[i][1], exp.xmm[i][0]), format!("{:016x}:{:016x}", got.xmm[i][1], got.xmm[i][0])));
        }
    }
    if exp.win != got.win {
        let i = exp.win.iter().zip(&got.win).position(|(a, b)| a != b).unwrap();
        let (mut p, mut name) = (0usize, String::new());
        for (k, (lo, hi)) in windows().into_iter().enumerate() {
            let n = (hi - lo) as usize;
            if i < p + n {
                name = format!("mem:{}{:+#x}", if k == 0 { "data" } else { "stack" }, (lo + (i - p) as u64) as i64 - if k == 0 { DB as i64 } else { SP as i64 });
                break;
            }
            p += n;
        }
        d.push((name, format!("{:02x}", exp.win[i]), format!("{:02x}", got.win[i])));
    }
    d
}

// ---------------------------------------------------------------- lifting

fn lift_snippet(sn: &Snippet) -> Option<Func> {
    let mut xb = Xb::new(BTreeMap::from([(sn.addr, 0)]));
    xb.open(0, sn.addr, false);
    let mut dec = Decoder::with_ip(64, &sn.bytes, sn.addr, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        xb.lift(&ins, 0)?;
    }
    xb.close(Term::Return, sn.addr);
    let f = Func { entry_addr: sn.addr, name: format!("s{:x}", sn.addr), entry: 0, blocks: std::mem::take(&mut xb.done), next_temp: xb.next_temp, asm: BTreeMap::new() };
    let _: Option<&Block> = f.blocks.get(&0);
    Some(f)
}

fn all_live_abi() -> passes::AbiConfig {
    let mut a = xr::sysv_abi(true, false);
    a.ret_uses = !0u128;
    a
}

// ---------------------------------------------------------------- C backend

fn clang_path() -> PathBuf {
    std::env::var_os("RECOMP_CLANG").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("A:/dev/toolchains/llvm-mingw/bin/clang.exe"))
}

const STUBS: &str = r#"#include "recomp_rt.h"
RF_EXPORT uint64_t rf_seg_base(GuestRegsX64 *r, int seg) { (void)r; (void)seg; return 0; }
RF_EXPORT void rf_cpuid(GuestRegsX64 *r) { (void)r; }
RF_EXPORT void rf_syscall(GuestRegsX64 *r) { (void)r; }
RF_EXPORT void rf_rdtsc(GuestRegsX64 *r) { (void)r; }
RF_EXPORT void rf_xgetbv(GuestRegsX64 *r) { (void)r; }
RF_EXPORT RfFn rf_lookup(uint64_t a) { (void)a; return 0; }
RF_EXPORT void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t t) { (void)r; (void)m; (void)t; }
RF_EXPORT void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t a, uint32_t w) { (void)r; (void)m; (void)a; (void)w; }
RF_EXPORT uint64_t rfc_fpop_s(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_s(op, a, b, c); }
RF_EXPORT uint64_t rfc_fpop_d(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_d(op, a, b, c); }
RF_EXPORT uint64_t rfc_fpop_s2(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_s2(op, a, b, c); }
RF_EXPORT void rfc_rdrand(GuestRegsX64 *r, int reg, int bits, int seed) { rf_rdrand(r, reg, bits, seed); }
"#;

type CFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut GuestMem);

type CranFn = unsafe extern "C" fn(*mut u8, *mut u8);

/// Cranelift JIT in the runtime layout (`Mode::Native`) with the real C fp helpers bound to `rfc_fpop_*`.
struct CJit {
    module: cranelift_jit::JITModule,
    tr: recomp_clift::Translator,
    ctx: cranelift_codegen::Context,
    n: usize,
}

impl CJit {
    fn new(syms: &[(String, usize)]) -> Self {
        use cranelift_module::Module;
        let mut jb = cranelift_jit::JITBuilder::with_isa(recomp_clift::host_isa("speed", false), cranelift_module::default_libcall_names());
        for (n, p) in syms {
            jb.symbol(n.as_str(), *p as *const u8);
        }
        let module = cranelift_jit::JITModule::new(jb);
        let cc = module.target_config().default_call_conv;
        let opts = recomp_clift::Options { mode: recomp_clift::Mode::Native, promote: false, native_fp: true, checked_mem: false, oracle_nan: false };
        CJit { tr: recomp_clift::Translator::new(opts, cc), ctx: module.make_context(), module, n: 0 }
    }

    fn compile(&mut self, f: &Func) -> Option<CranFn> {
        use cranelift_module::{Linkage, Module};
        self.tr.build(&mut self.module, f, &mut self.ctx).ok()?;
        self.n += 1;
        let sig = self.tr.fn_sig();
        let id = self.module.declare_function(&format!("n{}", self.n), Linkage::Export, &sig).ok()?;
        self.module.define_function(id, &mut self.ctx).ok()?;
        self.module.clear_context(&mut self.ctx);
        self.module.finalize_definitions().ok()?;
        let p = self.module.get_finalized_function(id);
        Some(unsafe { std::mem::transmute::<*const u8, CranFn>(p) })
    }
}

// ---------------------------------------------------------------- the sweep

#[derive(Clone, Debug)]
pub struct Config {
    pub top: usize,
    pub rare: u64,
    pub cases: usize,
    pub variants: usize,
    pub seed: u64,
    pub filter: Option<String>,
    pub work_dir: PathBuf,
    /// Self-test of the harness: 1 flips rax in the C path, 2 flips ZF in Cranelift, 3 flips xmm0 in interp-opt, 4 flips a memory byte in interp.
    pub inject: u8,
}

impl Default for Config {
    fn default() -> Self {
        Config { top: 300, rare: 10, cases: 500, variants: 6, seed: 1, filter: None, work_dir: std::env::temp_dir().join("recomp-forms"), inject: 0 }
    }
}

#[derive(Clone, Debug)]
pub struct Mismatch {
    pub form: String,
    pub asm: String,
    pub path: &'static str,
    pub cause: &'static str,
    pub diff: String,
    pub input: String,
    pub expected: String,
    pub got: String,
}

#[derive(Clone, Debug, Default)]
pub struct FormResult {
    pub key: String,
    pub count: u64,
    pub variants: usize,
    pub cases: usize,
    pub native_faults: usize,
    pub skipped_undefined: usize,
    pub failing_cases: usize,
    pub note: String,
}

#[derive(Default)]
pub struct Sweep {
    /// Cases that reached each path: interp, interp-opt, c, cranelift.
    pub ran: [usize; 4],
    pub forms: Vec<FormResult>,
    pub examples: Vec<Mismatch>,
    /// (cause, mnemonic, diff kind) -> (failing cases, forms)
    pub groups: BTreeMap<(String, String, String), (usize, BTreeSet<String>)>,
    pub untestable: BTreeMap<String, Vec<String>>,
}

fn fmt_input(sn: &Snippet, inp: &Input) -> String {
    let mut s = String::new();
    for &g in &sn.used_gpr {
        let _ = write!(s, "{}={:#x} ", GPR_NAMES[g], inp.gpr[g]);
    }
    for &x in &sn.used_xmm {
        let _ = write!(s, "xmm{x}={:016x}:{:016x} ", inp.xmm[x][1], inp.xmm[x][0]);
    }
    if sn.mem.is_some() {
        let _ = write!(s, "ea={:#x} ", inp.ea);
        if let Some((_, d)) = inp.writes.iter().find(|(a, _)| *a == inp.ea) {
            let _ = write!(s, "[ea]=");
            for b in d.iter().rev() {
                let _ = write!(s, "{b:02x}");
            }
            s += " ";
        }
    }
    let _ = write!(s, "flags={}", FLAG_BITS.iter().filter(|(_, hb, _)| inp.flags & hb != 0).map(|(n, _, _)| *n).collect::<Vec<_>>().join("|"));
    s
}

fn effective_mask(sn: &Snippet, inp: &Input) -> Option<u64> {
    let mut mask = sn.flag_mask | (1 << 10);
    if let Some(sh) = &sn.shift {
        let count = sh.imm.unwrap_or((inp.gpr[1] & 0xff) as u32) as u64;
        let mc = count & if sh.bits == 64 { 63 } else { 31 };
        if mc == 0 {
            mask = FLAGS_ALL;
        } else if mc == 1 {
            mask |= 1 << 11;
        }
        if matches!(sh.mn, Mnemonic::Shld | Mnemonic::Shrd) && sh.bits == 16 && mc > 16 {
            return None; // result undefined by the SDM
        }
    }
    Some(mask)
}

/// Run the sweep over the selected forms. `forms` must carry an example instruction each.
pub fn sweep(forms: &[FormStat], cfg: &Config) -> Result<Sweep> {
    let mut rng = StdRng::seed_from_u64(cfg.seed);
    let mut out = Sweep::default();
    let mut snips: Vec<Snippet> = vec![];
    let mut res: Vec<FormResult> = vec![];
    for f in forms {
        let mut r = FormResult { key: f.key.clone(), count: f.count, ..Default::default() };
        if let Some(why) = &f.skip {
            out.untestable.entry(why.clone()).or_default().push(f.key.clone());
            continue;
        }
        let mut dec = Decoder::with_ip(64, &f.example, f.ip, DecoderOptions::NONE);
        let mut ex = Instruction::default();
        dec.decode_out(&mut ex);
        let before = snips.len();
        for v in 0..cfg.variants {
            if let Some(s) = make_variant(&f.key, &ex, v, &mut rng) {
                snips.push(s);
            }
        }
        r.variants = snips.len() - before;
        if r.variants == 0 {
            r.note = "no variant could be encoded".into();
        }
        res.push(r);
    }
    // native code blob
    let mut code = Vec::new();
    for s in snips.iter_mut() {
        s.addr = CODE + code.len() as u64;
        code.extend(&s.bytes);
        code.extend([0xFF, 0x25, 0, 0, 0, 0]);
        code.extend(SENTINEL.to_le_bytes());
        while code.len() % 16 != 0 {
            code.push(0xCC);
        }
    }
    // lift
    let abi = all_live_abi();
    let mut raw: Vec<Option<Func>> = vec![];
    let mut opt: Vec<Option<Func>> = vec![];
    for s in &snips {
        let r = lift_snippet(s);
        let o = r.as_ref().map(|f| {
            let mut g = f.clone();
            passes::optimize(&mut g, &abi);
            g
        });
        raw.push(r);
        opt.push(o);
    }
    let by_key: HashMap<String, usize> = res.iter().enumerate().map(|(i, r)| (r.key.clone(), i)).collect();
    for (i, s) in snips.iter().enumerate() {
        if raw[i].is_none() {
            let r = &mut res[by_key[&s.form]];
            if !r.note.contains("lifter unhandled") {
                r.note += &format!("lifter unhandled ({}); ", s.text);
            }
        }
    }
    // C backend
    let live: Vec<usize> = (0..snips.len()).filter(|&i| opt[i].is_some()).collect();
    let cfuncs: Vec<Func> = live.iter().map(|&i| opt[i].clone().unwrap()).collect();
    let _ = std::fs::remove_dir_all(&cfg.work_dir);
    let mut cfn: HashMap<usize, CFn> = HashMap::new();
    let libs: Vec<libloading::Library> = if cfuncs.is_empty() {
        vec![]
    } else {
        // every chunk needs its own copy of the stubs for the PE link
        compile_c_all(&cfuncs, &cfg.work_dir)?
    };
    for (k, &i) in live.iter().enumerate() {
        let lib = &libs[k / 600];
        if let Ok(sym) = unsafe { lib.get::<CFn>(cfuncs[k].name.as_bytes()) } {
            cfn.insert(i, *sym);
        }
    }
    // Cranelift (runtime layout)
    let mut syms: Vec<(String, usize)> = vec![];
    if let Some(l0) = libs.first() {
        for n in ["rf_dispatch", "rf_lookup", "rf_unhandled", "rf_seg_base", "rf_cpuid", "rf_rdtsc", "rf_xgetbv", "rf_syscall", "rfc_rdrand", "rfc_fpop_s", "rfc_fpop_d", "rfc_fpop_s2"] {
            if let Ok(s) = unsafe { l0.get::<unsafe extern "C" fn()>(n.as_bytes()) } {
                syms.push((n.to_string(), *s as usize));
            }
        }
    }
    let mut jit = CJit::new(&syms);
    let mut cl: HashMap<usize, CranFn> = HashMap::new();
    for &i in &live {
        if let Some(f) = jit.compile(opt[i].as_ref().unwrap()) {
            cl.insert(i, f);
        } else {
            let r = &mut res[by_key[&snips[i].form]];
            if !r.note.contains("cranelift unsupported") {
                r.note += &format!("cranelift unsupported ({}); ", snips[i].text);
            }
        }
    }
    // native
    let case_toml = format!(
        "arch = \"x86_64\"\nabi = \"sysv64\"\n[code]\nbytes = \"{}\"\nbase = {}\n[[region]]\nname = \"data\"\naddr = {}\nsize = {}\n",
        crate::case::hex_encode(&code),
        CODE,
        S,
        SZ
    );
    let case = Case::from_toml(&case_toml, Path::new(".")).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut native = NativeRef::new(&case).map_err(anyhow::Error::msg)?;

    let per = cfg.cases.div_ceil(cfg.variants.max(1));
    let mut seen_ex: HashMap<(String, &'static str, String), usize> = HashMap::new();
    let mut clreg = recomp_clift::oracle::GuestRegsX64::new();
    let mut big = vec![0u8; case.span_size as usize];
    for (i, sn) in snips.iter().enumerate() {
        let ri = by_key[&sn.form];
        let (Some(rf), Some(of)) = (&raw[i], &opt[i]) else { continue };
        let mut nrng = StdRng::seed_from_u64(cfg.seed ^ (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for _ in 0..per {
            let Some(mask) = ({
                let inp = gen_input(sn, &mut nrng);
                Some((inp.clone(), effective_mask(sn, &inp)))
            })
            .map(|(inp, m)| m.map(|m| (inp, m)))
            .flatten() else {
                res[ri].skipped_undefined += 1;
                continue;
            };
            let (inp, mask) = mask;
            let m0 = mem0(&inp);
            let init = init_window(&m0);
            // native
            let mut nbuf = buf_from(&init);
            let mut regs = GuestRegsX64::default();
            let a = &inp.gpr;
            regs.rax = a[0]; regs.rcx = a[1]; regs.rdx = a[2]; regs.rbx = a[3]; regs.rsp = a[4]; regs.rbp = a[5]; regs.rsi = a[6]; regs.rdi = a[7];
            regs.r8 = a[8]; regs.r9 = a[9]; regs.r10 = a[10]; regs.r11 = a[11]; regs.r12 = a[12]; regs.r13 = a[13]; regs.r14 = a[14]; regs.r15 = a[15];
            regs.rip = sn.addr;
            regs.rflags = inp.flags | 2;
            for n in 0..16 {
                regs.xmm[n][..8].copy_from_slice(&inp.xmm[n][0].to_le_bytes());
                regs.xmm[n][8..].copy_from_slice(&inp.xmm[n][1].to_le_bytes());
            }
            let mut gr = GuestRegs::X64(regs);
            let soff = (S - case.span_base) as usize;
            big[soff..soff + SZ].copy_from_slice(&nbuf);
            let mut gm = GuestMem { base: big.as_mut_ptr(), guest_base: case.span_base, size: case.span_size };
            if native.run(&mut gr, &mut gm).is_err() {
                res[ri].native_faults += 1;
                continue;
            }
            nbuf.copy_from_slice(&big[soff..soff + SZ]);
            let GuestRegs::X64(r) = gr else { unreachable!() };
            let mut nx = [[0u64; 2]; 16];
            for n in 0..16 {
                nx[n] = [u64::from_le_bytes(r.xmm[n][..8].try_into().unwrap()), u64::from_le_bytes(r.xmm[n][8..].try_into().unwrap())];
            }
            let expect = Obs {
                gpr: [r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15],
                flags: r.rflags & FLAGS_ALL,
                xmm: nx,
                win: win_from_buf(&nbuf),
            };
            if matches!(sn.ins.mnemonic(), Mnemonic::Bsf | Mnemonic::Bsr) && expect.flags & (1 << 6) != 0 {
                res[ri].skipped_undefined += 1; // source 0: destination undefined by the SDM
                continue;
            }
            res[ri].cases += 1;
            // interp raw / opt
            let st = interp_state(&inp);
            let mut got: Vec<(usize, Option<Obs>)> = vec![];
            let mut oob_any = false;
            for (pi, f) in [(0usize, rf), (1, of)] {
                match interp::run(f, st.clone(), m0.clone(), 100_000) {
                    Ok(o) => {
                        let (ob, oob) = obs_interp(&o.state, &o.mem.written, &init);
                        oob_any |= oob;
                        got.push((pi, Some(ob)));
                    }
                    Err(_) => got.push((pi, None)),
                }
            }
            // C and Cranelift share the runtime layout; skip them when the interpreter stored outside the windows
            let mut words = vec![0u64; recomp_clift::X64_REGS_SIZE / 8 + 8];
            let setw = |w: &mut Vec<u64>| {
                w[..16].copy_from_slice(&inp.gpr);
                w[17] = inp.flags | 2;
                for n in 0..16 {
                    w[18 + 2 * n] = inp.xmm[n][0];
                    w[19 + 2 * n] = inp.xmm[n][1];
                }
                w[50] = 0x1F80;
            };
            if !oob_any {
                if let Some(f) = cfn.get(&i) {
                    let mut buf = buf_from(&init);
                    setw(&mut words);
                    let mut gm = GuestMem { base: buf.as_mut_ptr(), guest_base: S, size: SZ as u64 };
                    unsafe { f(words.as_mut_ptr() as *mut _, &mut gm) };
                    got.push((2, Some(obs_regs_words(&words, &buf))));
                }
                if let Some(f) = cl.get(&i) {
                    let mut buf = buf_from(&init);
                    for w in clreg.0.iter_mut() {
                        *w = 0;
                    }
                    let mut w2 = vec![0u64; clreg.0.len()];
                    setw(&mut w2);
                    clreg.0.copy_from_slice(&w2);
                    let mut gm = GuestMem { base: buf.as_mut_ptr(), guest_base: S, size: SZ as u64 };
                    unsafe { f(clreg.0.as_mut_ptr() as *mut u8, &mut gm as *mut GuestMem as *mut u8) };
                    got.push((3, Some(obs_regs_words(&clreg.0, &buf))));
                }
            }
            if cfg.inject != 0 {
                for (pi, ob) in got.iter_mut() {
                    if let Some(o) = ob {
                        match (cfg.inject, *pi) {
                            (1, 2) => o.gpr[0] ^= 1,
                            (2, 3) => o.flags ^= 1 << 6,
                            (3, 1) => o.xmm[0][0] ^= 1,
                            (4, 0) => o.win[0] ^= 1,
                            _ => {}
                        }
                    }
                }
            }
            for (pi, _) in &got {
                out.ran[*pi] += 1;
            }
            // compare
            let mut fails: Vec<(usize, Vec<(String, String, String)>)> = vec![];
            for (pi, ob) in &got {
                match ob {
                    Some(ob) => {
                        let d = compare(&expect, ob, mask);
                        if !d.is_empty() {
                            fails.push((*pi, d));
                        }
                    }
                    None => fails.push((*pi, vec![("interp-error".into(), String::new(), "step limit".into())])),
                }
            }
            if oob_any && !fails.iter().any(|f| f.0 <= 1) {
                fails.push((0, vec![("mem:out-of-window-store".into(), "none".into(), "store outside the windows".into())]));
            }
            if fails.is_empty() {
                continue;
            }
            res[ri].failing_cases += 1;
            let has = |p: usize| fails.iter().any(|f| f.0 == p);
            for (pi, d) in &fails {
                let cause = match pi {
                    0 => "lifter semantics",
                    1 if !has(0) => "optimizer pass",
                    1 => continue,
                    _ if has(0) || has(1) => continue, // inherited from the IR
                    2 => "C backend",
                    _ => "Cranelift backend",
                };
                let mn = sn.form.split(' ').find(|w| !matches!(*w, "lock" | "rep" | "repne")).unwrap_or("?").to_string();
                let kind = d[0].0.split(|c| c == '+' || c == '-').next().unwrap_or("").to_string();
                let g = out.groups.entry((cause.to_string(), mn, kind)).or_default();
                g.0 += 1;
                g.1.insert(sn.form.clone());
                let k = (sn.form.clone(), PATHS[*pi], d[0].0.clone());
                let n = seen_ex.entry(k).or_default();
                *n += 1;
                if *n <= 2 {
                    out.examples.push(Mismatch {
                        form: sn.form.clone(),
                        asm: sn.text.clone(),
                        path: PATHS[*pi],
                        cause,
                        diff: d.iter().map(|x| x.0.clone()).collect::<Vec<_>>().join(","),
                        input: fmt_input(sn, &inp),
                        expected: format!("{}={}", d[0].0, d[0].1),
                        got: format!("{}={}", d[0].0, d[0].2),
                    });
                }
            }
        }
    }
    drop(native);
    out.forms = res;
    Ok(out)
}

fn compile_c_all(funcs: &[Func], dir: &Path) -> Result<Vec<libloading::Library>> {
    // PE links need the hook symbols in every DLL, so each chunk gets its own stubs object
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("recomp_rt.h"), recomp_lift::c_backend::runtime_header_x64())?;
    std::fs::write(dir.join("stubs.c"), STUBS)?;
    let mut kids = vec![];
    for (i, ch) in funcs.chunks(600).enumerate() {
        let src = dir.join(format!("u{i}.c"));
        std::fs::write(&src, recomp_lift::c_backend::emit_unit_x64(ch))?;
        let mut cmd = std::process::Command::new(clang_path());
        cmd.args(["-O1", "-shared", "-w", "-fno-strict-aliasing", "-Wl,--export-all-symbols"]).arg("-I").arg(dir).arg("-o").arg(dir.join(format!("u{i}.dll"))).arg(&src).arg(dir.join("stubs.c"));
        kids.push(cmd.stderr(std::process::Stdio::piped()).spawn().context("spawning clang")?);
    }
    let mut libs = vec![];
    for (i, k) in kids.into_iter().enumerate() {
        let out = k.wait_with_output()?;
        if !out.status.success() {
            bail!("clang failed on chunk {i}:\n{}", String::from_utf8_lossy(&out.stderr).chars().take(3000).collect::<String>());
        }
        libs.push(unsafe { libloading::Library::new(dir.join(format!("u{i}.dll")))? });
    }
    Ok(libs)
}

// ---------------------------------------------------------------- selection and report

pub fn select(all: &BTreeMap<String, FormStat>, cfg: &Config) -> Vec<FormStat> {
    let mut v: Vec<&FormStat> = all.values().filter(|f| f.key != "(invalid)").collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
    let mut sel: Vec<FormStat> = vec![];
    let mut taken = 0;
    for f in &v {
        let top = f.skip.is_none() && taken < cfg.top;
        if top {
            taken += 1;
        }
        if top || f.count < cfg.rare {
            if cfg.filter.as_ref().map_or(true, |p| f.key.contains(p.as_str())) {
                sel.push((*f).clone());
            }
        }
    }
    sel
}

pub fn render_md(all: &BTreeMap<String, FormStat>, sel: &[FormStat], sw: &Sweep, cfg: &Config) -> String {
    let mut s = String::new();
    let total: u64 = all.values().map(|f| f.count).sum();
    let tested = sw.forms.iter().filter(|f| f.cases > 0).count();
    let _ = writeln!(s, "# Instruction-form sweep\n");
    let _ = writeln!(s, "- distinct forms in the program: {} ({} instructions)", all.len(), total);
    let _ = writeln!(s, "- selected: top {} testable by count plus every form under {} sites: {} forms ({} untestable)", cfg.top, cfg.rare, sel.len(), sel.iter().filter(|f| f.skip.is_some()).count());
    let _ = writeln!(s, "- forms run with at least one native-valid case: {tested}; cases per form target {}, {} variants each", cfg.cases, cfg.variants);
    let _ = writeln!(s, "- forms with a mismatch: {}; failing cases: {}", sw.forms.iter().filter(|f| f.failing_cases > 0).count(), sw.forms.iter().map(|f| f.failing_cases).sum::<usize>());
    let _ = writeln!(s, "- cases that reached each path (interp, interp-opt, C, Cranelift): {:?}", sw.ran);
    let _ = writeln!(s, "- reference: host CPU, flags compared only where the SDM defines them (iced rflags_undefined, tightened per shift count)\n");
    let _ = writeln!(s, "## Mismatches grouped by root cause\n\n| cause | mnemonic | first diff | failing cases | forms |\n|---|---|---|---|---|");
    let mut g: Vec<_> = sw.groups.iter().collect();
    g.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    for ((c, m, k), (n, forms)) in g {
        let fl: Vec<&str> = forms.iter().map(|x| x.as_str()).take(4).collect();
        let _ = writeln!(s, "| {c} | {m} | {k} | {n} | {}{} |", fl.join("; "), if forms.len() > 4 { "; ..." } else { "" });
    }
    let _ = writeln!(s, "\n## Mismatch table (up to 2 examples per form, path, first diff)\n\n| form | asm | path | cause | input | expected | got |\n|---|---|---|---|---|---|---|");
    for m in &sw.examples {
        let _ = writeln!(s, "| {} | {} | {} | {} | {} | {} | {} |", m.form, m.asm, m.path, m.cause, m.input, m.expected, m.got);
    }
    let _ = writeln!(s, "\n## Per-form results\n\n| form | sites | variants | cases | native faults (skipped) | undefined (skipped) | failing | note |\n|---|---|---|---|---|---|---|---|");
    for r in &sw.forms {
        let _ = writeln!(s, "| {} | {} | {} | {} | {} | {} | {} | {} |", r.key, r.count, r.variants, r.cases, r.native_faults, r.skipped_undefined, r.failing_cases, r.note);
    }
    let _ = writeln!(s, "\n## Selected but untestable\n");
    for (why, v) in &sw.untestable {
        let _ = writeln!(s, "- {why} ({}): {}", v.len(), v.iter().take(40).cloned().collect::<Vec<_>>().join("; "));
    }
    let _ = writeln!(s, "\n## Form histogram (top 100 of {})\n\n| sites | form |\n|---|---|", all.len());
    let mut h: Vec<&FormStat> = all.values().collect();
    h.sort_by(|a, b| b.count.cmp(&a.count));
    for f in h.iter().take(100) {
        let _ = writeln!(s, "| {} | {} |", f.count, f.key);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat(bytes: &[u8]) -> FormStat {
        let mut dec = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        dec.decode_out(&mut ins);
        assert!(!ins.is_invalid(), "{bytes:02x?}");
        FormStat { key: form_key(&ins), count: 5, example: bytes.to_vec(), ip: 0x1000, skip: skip_reason(&ins).map(|s| s.to_string()) }
    }

    #[test]
    fn form_keys_name_operand_kinds_and_widths() {
        assert_eq!(stat(&[0x83, 0xc0, 0x05]).key, "add r32, imm8>32");
        assert_eq!(stat(&[0x48, 0x0f, 0xa5, 0xc3]).key, "shld r64, r64, cl");
        assert_eq!(stat(&[0xf2, 0x0f, 0x2c, 0xc1]).key, "cvttsd2si r32, xmm");
        assert_eq!(stat(&[0xf3, 0x48, 0xab]).key, "rep stosq m64, r64");
        assert_eq!(stat(&[0xc3]).skip.as_deref(), Some("control flow"));
    }

    // One test: the native reference maps fixed guest addresses, so only one sweep may run per process.
    #[test]
    fn sweep_is_clean_and_the_harness_detects_injected_bugs() {
        let forms: Vec<FormStat> = [
            &[0x48u8, 0x01, 0xd8][..],                   // add rax, rbx
            &[0x01, 0x03],                               // add [rbx], eax
            &[0x6b, 0xc3, 0x07],                         // imul eax, ebx, 7
            &[0x0f, 0xa5, 0xc3],                         // shld ebx, eax, cl
            &[0xd3, 0xe0],                               // shl eax, cl
            &[0xf2, 0x0f, 0x2c, 0xc1],                   // cvttsd2si eax, xmm1
            &[0xf7, 0xf1],                               // div ecx
            &[0x0f, 0x28, 0xca],                         // movaps xmm1, xmm2
            &[0xf3, 0x0f, 0x59, 0xc1],                   // mulss xmm0, xmm1
            &[0x0f, 0x44, 0xc3],                         // cmovz eax, ebx
            &[0x0f, 0xbc, 0xc3],                         // bsf eax, ebx
            &[0xf3, 0xaa],                               // rep stosb
            &[0x50],                                     // push rax
            &[0x48, 0x8d, 0x04, 0x8b],                   // lea rax, [rbx+rcx*4]
            &[0x66, 0x0f, 0x2f, 0xc1],                   // comisd xmm0, xmm1
        ]
        .iter()
        .map(|b| stat(b))
        .collect();
        let mut cfg = Config { cases: 60, variants: 6, work_dir: std::env::temp_dir().join("recomp-forms-test"), ..Default::default() };
        let clean = sweep(&forms, &cfg).expect("sweep");
        assert!(clean.ran.iter().all(|&n| n > 0), "every path must run: {:?}", clean.ran);
        assert!(clean.groups.is_empty(), "unexpected mismatches: {:?}", clean.examples.first());
        assert!(clean.forms.iter().all(|f| f.cases > 0), "{:?}", clean.forms.iter().filter(|f| f.cases == 0).collect::<Vec<_>>());
        for (mode, cause) in [(1u8, "C backend"), (2, "Cranelift backend"), (3, "optimizer pass"), (4, "lifter semantics")] {
            cfg.inject = mode;
            let s = sweep(&forms, &cfg).expect("sweep");
            assert!(s.groups.keys().any(|k| k.0 == cause), "inject {mode}: no `{cause}` group in {:?}", s.groups.keys().collect::<Vec<_>>());
        }
    }
}
