//! x86 / x86-64 decoding on top of `iced-x86`.

use crate::Category;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

/// One decoded x86 instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86Insn {
    pub addr: u64,
    pub len: usize,
    /// Lower-case mnemonic, e.g. `add`.
    pub mnemonic: String,
    /// iced `Code` name (encoding id), e.g. `Add_rm64_imm8`.
    pub encoding: String,
    pub category: Category,
}

/// Decode one instruction at the start of `bytes`. `None` when invalid or truncated.
pub fn decode(bytes: &[u8], bitness: u32, addr: u64) -> Option<X86Insn> {
    let mut d = Decoder::with_ip(bitness, bytes, addr, DecoderOptions::NONE);
    let i = d.decode();
    if i.is_invalid() {
        return None;
    }
    Some(X86Insn {
        addr,
        len: i.len(),
        mnemonic: mnemonic_name(i.mnemonic()),
        encoding: format!("{:?}", i.code()),
        category: category(&i),
    })
}

pub fn mnemonic_name(m: Mnemonic) -> String {
    format!("{:?}", m).to_ascii_lowercase()
}

const UNSET: u8 = 255;

fn base_cache() -> &'static Vec<AtomicU8> {
    static C: OnceLock<Vec<AtomicU8>> = OnceLock::new();
    C.get_or_init(|| (0..Code::values().count()).map(|_| AtomicU8::new(UNSET)).collect())
}

const ALL: [Category; 12] = [
    Category::Branch,
    Category::LoadStore,
    Category::IntAlu,
    Category::Fp,
    Category::Simd,
    Category::System,
    Category::Sve,
    Category::X87,
    Category::Sse,
    Category::Avx,
    Category::Avx512,
    Category::Other,
];

fn compute_base(i: &Instruction) -> Category {
    let m = i.mnemonic();
    if i.flow_control() != FlowControl::Next {
        return match i.flow_control() {
            FlowControl::Interrupt | FlowControl::Exception => Category::System,
            _ => Category::Branch,
        };
    }
    let feat = i.cpuid_features().first().map(|f| format!("{:?}", f)).unwrap_or_default();
    let f = feat.as_str();
    if f.starts_with("AVX512") {
        Category::Avx512
    } else if f.starts_with("AVX") || f.starts_with("FMA") || f.starts_with("F16C") || f.starts_with("VAES")
        || f.starts_with("VPCLMULQDQ")
    {
        Category::Avx
    } else if f.starts_with("SSE") || f.starts_with("SSSE") || f.starts_with("AES") || f.starts_with("PCLMUL")
        || f.starts_with("SHA")
    {
        Category::Sse
    } else if f.starts_with("MMX") || f.starts_with("3DNOW") {
        Category::Simd
    } else if f.starts_with("FPU") {
        Category::X87
    } else if matches!(
        m,
        Mnemonic::Cpuid | Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Rdmsr | Mnemonic::Wrmsr | Mnemonic::Hlt
            | Mnemonic::Cli | Mnemonic::Sti | Mnemonic::In | Mnemonic::Out | Mnemonic::Lgdt | Mnemonic::Lidt
            | Mnemonic::Invlpg | Mnemonic::Wbinvd | Mnemonic::Xgetbv | Mnemonic::Xsetbv | Mnemonic::Pause
            | Mnemonic::Mfence | Mnemonic::Lfence | Mnemonic::Sfence | Mnemonic::Ud2 | Mnemonic::Ud0
            | Mnemonic::Ud1
    ) || f.starts_with("VMX") || f.starts_with("SMX")
    {
        Category::System
    } else {
        Category::IntAlu
    }
}

/// Category of a decoded instruction (cached per `Code`; memory operands refine mov/push/pop/lea).
pub fn category(i: &Instruction) -> Category {
    let idx = i.code() as usize;
    let cache = base_cache();
    let mut v = cache[idx].load(Ordering::Relaxed);
    if v == UNSET {
        v = ALL.iter().position(|c| *c == compute_base(i)).unwrap() as u8;
        cache[idx].store(v, Ordering::Relaxed);
    }
    let base = ALL[v as usize];
    if base == Category::IntAlu {
        use Mnemonic::*;
        let mem = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        match i.mnemonic() {
            Push | Pop => return Category::LoadStore,
            Mov | Movzx | Movsx | Movsxd | Xchg | Movbe | Lea if mem && i.mnemonic() != Lea => return Category::LoadStore,
            _ => {}
        }
    }
    base
}

/// Decode `bytes` (logical length `limit`, further bytes only complete the last instruction)
/// calling `f(addr, Some(instr))` or `f(addr, None)` for each undecodable byte.
pub fn sweep(bytes: &[u8], limit: usize, bitness: u32, addr: u64, mut f: impl FnMut(u64, Option<&Instruction>)) {
    let mut d = Decoder::with_ip(bitness, bytes, addr, DecoderOptions::NONE);
    let mut i = Instruction::default();
    while d.can_decode() && d.position() < limit {
        let pos = d.position();
        d.decode_out(&mut i);
        if i.is_invalid() {
            f(addr + pos as u64, None);
            let _ = d.set_position(pos + 1);
            d.set_ip(addr + pos as u64 + 1);
        } else {
            f(addr + pos as u64, Some(&i));
        }
    }
}
