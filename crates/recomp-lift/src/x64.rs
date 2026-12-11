//! x86-64 frontend (integer subset), decoded with iced-x86.
//!
//! Register file (IR register numbers): `0..=15` are rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
//! r8..r15 (the encoding order, which is also the field order of `GuestRegsX64`), [`RIP`] and
//! the six status flags [`CF`], [`PF`], [`AF`], [`ZF`], [`SF`], [`OF`] as separate 0/1
//! registers (the C backend packs them into `rflags` bits 0, 2, 4, 6, 7, 11).
//!
//! Sub-registers follow the architecture: 32-bit writes zero bits 63..32, 8- and 16-bit writes
//! merge, AH/CH/DH/BH address bits 15..8.
//!
//! Flags are lazy in two ways. Every flag-producing instruction writes only plain register
//! values, so the ordinary dead-write pass ([`crate::passes`]) deletes every flag that no
//! later jcc/setcc/cmovcc/adc/sbb reads (flags are not live at calls or returns under
//! [`win64_abi`]). And a condition read in the same block as a `cmp`/`sub`/`test`/logic op is
//! taken straight from that op's operands (`cmp a,b; jl` becomes `a < b` signed), so the flag
//! registers feeding it are dead too. Undefined flags follow QEMU/Unicorn (AF = 0 after
//! logic ops and shifts, ZF/SF/PF from the low half after multiplies, div leaves flags alone).
//!
//! Division raises #DE (divisor 0 or quotient overflow) through a branch to a block that calls
//! `rf_unhandled` and returns. A 64-bit `div`/`idiv` divides the full 128-bit rdx:rax. String moves/stores (`[rep] movs/stos` b/w/d/q) are loops;
//! the direction flag [`DF`] is modelled (`std`, `cld`; string ops step up or down by it).
//!
//! SSE/SSE2 (module `sse`): xmm registers as two 64-bit halves, floating point through
//! [`FpOp`]`::X*` (x86 NaN and conversion rules, MXCSR = 0x1F80). Atomics (`lock` prefix,
//! `xadd`, `cmpxchg`, `xchg` with memory) have single-thread semantics: the lifted code is
//! correct for one thread and is not atomic across host threads. `int3` ends its block as a
//! trap (`rf_unhandled` at its address, then return) and is counted in `LiftOut::traps`, not as
//! unhandled: MSVC pads with it after calls that do not return.

use crate::a64::LiftOut;
use crate::ir::*;
use crate::passes::{regs, AbiConfig};
use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter,
    MemorySizeOptions, Mnemonic, OpKind, Register,
};
use recomp_core::{Addr, Function, Image};
use std::collections::{BTreeMap, BTreeSet};

#[path = "x64_sse.rs"]
mod sse;
#[path = "x64_ext.rs"]
mod ext;
#[path = "x64_x87.rs"]
mod x87;
#[path = "x64_avx.rs"]
mod avx;

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RSP: u8 = 4;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const RIP: u8 = 16;
pub const CF: u8 = 17;
pub const PF: u8 = 18;
pub const AF: u8 = 19;
pub const ZF: u8 = 20;
pub const SF: u8 = 21;
pub const OF: u8 = 22;
/// (IR register, rflags bit) of every modelled flag.
pub const FLAG_REGS: [(u8, u32); 7] = [(CF, 0), (PF, 2), (AF, 4), (ZF, 6), (SF, 7), (OF, 11), (DF, 10)];
/// Upper 128 bits of ymm<n>: bits 191..128 in `YMMH0 + 2n`, bits 255..192 in `YMMH0 + 2n + 1` (`GuestRegsX64.ymmh[n]`).
pub const YMMH0: u8 = 68;
/// Direction flag (rflags bit 10, also in [`FLAG_REGS`]): string ops step down while it is set. Outside the `CF..=OF` run.
pub const DF: u8 = 100;
/// xmm<n> is two IR registers: bits 63..0 in `XMM0 + 2n`, bits 127..64 in `XMM0 + 2n + 1`
/// (mapped to `GuestRegsX64.xmm[n]`).
pub const XMM0: u8 = 23;
/// MXCSR (`GuestRegsX64.mxcsr`). Read and written only by LDMXCSR/STMXCSR: every SSE op is
/// lifted for the reset value 0x1F80 (round to nearest even, exceptions masked, no FTZ/DAZ).
pub const MXCSR: u8 = 55;
/// Pseudo-registers for the FS and GS segment bases: read-only, never written by lifted code. The C backend
/// emits a read as `rf_seg_base(r, 0)` (FS) or `rf_seg_base(r, 1)` (GS); the runtime (the HLE layer) owns the value.
pub const FS_BASE: u8 = 56;
pub const GS_BASE: u8 = 57;
/// x87 register stack, logical order: `X87_ST0 + i` is ST(i), each an f64 bit pattern (a push or pop moves all eight, so
/// the stack needs no TOP-relative indexing). Extended precision is not modelled: values keep 53 mantissa bits.
pub const X87_ST0: u8 = 58;
/// x87 TOP-of-stack field (0..7), kept only so FNSTSW can report it; it moves with every push and pop.
pub const X87_TOP: u8 = 66;
/// x87 status word without TOP: condition codes C0 (bit 8), C1 (9), C2 (10) and C3 (14).
pub const X87_SW: u8 = 67;
/// `Op::Unhandled` word that marks a lifted `cpuid`: the C backend emits `rf_cpuid(r)` for it. (The bytes `0F A2 0F A2`
/// are two cpuids, so no instruction that is still unhandled can carry this word.)
pub const CPUID_WORD: u32 = 0xA20F_A20F;
/// `Op::Unhandled` word that marks a lifted `syscall`: the C backend emits `rf_syscall(r)` (bytes `0F 05 0F 05`).
pub const SYSCALL_WORD: u32 = 0x050F_050F;
/// `Op::Unhandled` words for `rdtsc` (C: `rf_rdtsc(r)`) and `xgetbv` (`rf_xgetbv(r)`).
pub const RDTSC_WORD: u32 = 0x310F_310F;
pub const XGETBV_WORD: u32 = 0xD00F_D00F;
/// Low 16 bits of the `Op::Unhandled` word of a lifted `rdrand`/`rdseed` (`D7 D7` is two xlatb, never unhandled). Bits 16..17: operand
/// size (0: 16, 1: 32, 2: 64 bits), bit 18: seed, bits 24..27: destination GPR. C: `rf_rdrand(r, reg, bits, seed)`.
pub const RAND_WORD: u32 = 0xD7D7;

/// Upper ymm halves of ymm<lo..=hi> as a register set.
fn ymmh_regs(r: std::ops::RangeInclusive<u32>) -> crate::passes::RegSet {
    regs(r.flat_map(|n| [yhreg(n, false), yhreg(n, true)]))
}

/// IR register of the low or high 64 bits of the upper half of ymm<n> (`hi`: bits 255..192).
pub fn yhreg(n: u32, hi: bool) -> u8 {
    YMMH0 + 2 * n as u8 + hi as u8
}

/// IR register of the low (`hi == false`) or high half of xmm<n>.
pub fn xreg(n: u32, hi: bool) -> u8 {
    XMM0 + 2 * n as u8 + hi as u8
}

/// The rflags bit of a flag register.
pub fn flag_bit(reg: u8) -> Option<u32> {
    FLAG_REGS.iter().find(|f| f.0 == reg).map(|f| f.1)
}

/// Win64 liveness model. Calls and returns read every general register (MSVC may use custom
/// conventions for internal functions, so only the flags are treated as clobbered by a call);
/// flags are dead at calls and returns unless `flags_live_out` (used by tests that compare
/// rflags).
pub fn win64_abi(flags_live_out: bool) -> AbiConfig {
    let gprs = regs(0..=RIP);
    let flags = regs(CF..=OF);
    let xmm =
        |r: std::ops::RangeInclusive<u32>| regs(r.flat_map(|n| [xreg(n, false), xreg(n, true)]));
    let ymmh = ymmh_regs;
    // Calls may read any xmm (custom conventions) and clobber the volatile xmm0-5. At a return
    // only xmm0 (the result) and the callee-saved xmm6-15 are live.
    AbiConfig {
        call_uses: gprs | xmm(0..=15) | ymmh(0..=15) | regs([MXCSR, DF]),
        call_defs: flags | xmm(0..=5),
        ret_uses: gprs
            | xmm(0..=0)
            | xmm(6..=15)
            | ymmh(0..=0)
            | regs([MXCSR, DF])
            | if flags_live_out { flags } else { 0 },
        red_zone: 0,
    }
}

/// System V AMD64 liveness model (ELF inputs).
///
/// A call reads the argument registers rdi, rsi, rdx, rcx, r8, r9 and xmm0-7, rax (al is the
/// number of vector registers a variadic callee may read), r10 (static chain), rsp, mxcsr and
/// the x87 stack. A return reads rax:rdx and xmm0:xmm1 (results), ST0 (long double) and the
/// callee-saved rbx, rbp, r12-r15, plus rsp and rip. Callee-saved registers are never
/// clobbered by a call. The 128-byte red zone below rsp is recorded in `red_zone`.
///
/// `strict_clobbers == false` (the CLI default for ELF) clobbers only the flags at a call:
/// GCC's `-fipa-ra` keeps values in caller-saved registers across calls to functions whose real
/// clobber set is smaller, so dropping a write to rcx or xmm3 before a call could be wrong.
/// `true` applies the textbook rule (rax, rcx, rdx, rsi, rdi, r8-r11, xmm0-15 and the x87
/// stack clobbered) and removes more dead writes.
pub fn sysv_abi(flags_live_out: bool, strict_clobbers: bool) -> AbiConfig {
    let g = |l: &[u8]| regs(l.iter().copied());
    let flags = regs(CF..=OF);
    let xmm =
        |r: std::ops::RangeInclusive<u32>| regs(r.flat_map(|n| [xreg(n, false), xreg(n, true)]));
    let ymmh = ymmh_regs;
    let st = regs(X87_ST0..X87_ST0 + 8);
    // rdi=7 rsi=6 rdx=2 rcx=1 r8 r9 rax=0 (al) r10 rsp=4
    let args = g(&[7, 6, 2, 1, 8, 9, 0, 10, 4]);
    // rbx=3 rbp=5 r12..r15 rsp=4 rip
    let saved = g(&[3, 5, 12, 13, 14, 15, 4, RIP]);
    let clobbered = if strict_clobbers {
        g(&[0, 1, 2, 6, 7, 8, 9, 10, 11]) | xmm(0..=15) | ymmh(0..=15) | st
    } else {
        0
    };
    AbiConfig {
        call_uses: args | xmm(0..=7) | ymmh(0..=7) | regs([MXCSR, DF]) | st | saved,
        call_defs: flags | clobbered,
        ret_uses: g(&[0, 2])
            | saved
            | xmm(0..=1)
            | ymmh(0..=1)
            | regs([X87_ST0, MXCSR, DF])
            | if flags_live_out { flags } else { 0 },
        red_zone: 128,
    }
}

/// True when `bytes` start with the ELF magic: the CLI picks [`sysv_abi`] for these and
/// [`win64_abi`] otherwise (the crate sees only x86-64 ELF and PE images).
pub fn is_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Next,
    Jump(u64),
    CondBr(Val, u64, u64),
    IndirectJump(Val),
    Return,
}

/// An operand: register (index, bits, high byte), memory (address, bits) or immediate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum O {
    R(u8, u32, bool),
    M(Val, u32),
    I(u64),
}

/// Register operand: (index 0..15, width in bits, is AH/CH/DH/BH).
pub fn gpr(r: Register) -> Option<(u8, u32, bool)> {
    if !r.is_gpr() {
        return None;
    }
    let full = r.full_register();
    let idx = (full as usize).checked_sub(Register::RAX as usize)?;
    if idx > 15 {
        return None;
    }
    let high = matches!(r, Register::AH | Register::CH | Register::DH | Register::BH);
    Some((idx as u8, r.size() as u32 * 8, high))
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

const W64: W = W::W64;

/// IR builder for one function. Instructions that need control flow of their own (division
/// faults, string loops) split the current block; split blocks are synthetic with an address
/// tag in bits 63..60 so their labels never collide.
pub struct Xb {
    pub insts: Vec<Inst>,
    pub next_temp: Temp,
    pub addr: u64,
    /// The flags as `cmp a, b` (a, b, result, bits) when the last flag writer in this block
    /// was sub-like (cmp/sub) or logic (as `cmp res, 0`).
    last: Option<(Val, Val, Val, u32)>,
    cur: (BlockId, u64, bool),
    pub done: BTreeMap<BlockId, Block>,
    next_id: BlockId,
    ids: BTreeMap<u64, BlockId>,
    pub synth: BTreeMap<u64, BlockId>,
}

impl Xb {
    pub fn new(ids: BTreeMap<u64, BlockId>) -> Self {
        let next_id = ids.len() as BlockId;
        Xb {
            insts: vec![],
            next_temp: 0,
            addr: 0,
            last: None,
            cur: (0, 0, false),
            done: BTreeMap::new(),
            next_id,
            ids,
            synth: BTreeMap::new(),
        }
    }
    fn new_id(&mut self) -> BlockId {
        self.next_id += 1;
        self.next_id - 1
    }
    /// Block id of a branch target; addresses outside the function get a tail-call block.
    pub fn target(&mut self, a: u64) -> BlockId {
        if let Some(&id) = self.ids.get(&a) {
            return id;
        }
        if let Some(&id) = self.synth.get(&a) {
            return id;
        }
        let id = self.new_id();
        self.synth.insert(a, id);
        id
    }
    pub fn open(&mut self, id: BlockId, addr: u64, synthetic: bool) {
        self.cur = (id, addr, synthetic);
        self.insts.clear();
        self.last = None;
    }
    pub fn close(&mut self, term: Term, term_addr: u64) {
        let (id, addr, synthetic) = self.cur;
        let insts = std::mem::take(&mut self.insts);
        self.done.insert(
            id,
            Block {
                addr,
                synthetic,
                insts,
                term,
                term_addr,
            },
        );
        self.last = None;
    }
    fn tag(&self, k: u64) -> u64 {
        self.addr | (k << 60)
    }
    pub(crate) fn push(&mut self, op: Op) {
        self.insts.push(Inst {
            addr: self.addr,
            op,
        });
    }
    fn t(&mut self) -> Temp {
        self.next_temp += 1;
        self.next_temp - 1
    }
    fn rd(&mut self, reg: u8) -> Val {
        let dst = self.t();
        self.push(Op::ReadReg { dst, reg });
        Val::T(dst)
    }
    fn wr(&mut self, reg: u8, v: Val) {
        self.push(Op::WriteReg { reg, v });
    }
    fn binw(&mut self, op: BinOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Bin { dst, op, w, a, b });
        Val::T(dst)
    }
    fn bin(&mut self, op: BinOp, a: Val, b: Val) -> Val {
        self.binw(op, W64, a, b)
    }
    fn add(&mut self, a: Val, b: Val) -> Val {
        self.bin(BinOp::Add, a, b)
    }
    fn sub(&mut self, a: Val, b: Val) -> Val {
        self.bin(BinOp::Sub, a, b)
    }
    fn xor(&mut self, a: Val, b: Val) -> Val {
        self.bin(BinOp::Xor, a, b)
    }
    fn or(&mut self, a: Val, b: Val) -> Val {
        self.bin(BinOp::Or, a, b)
    }
    fn and(&mut self, a: Val, m: u64) -> Val {
        if m == u64::MAX {
            a
        } else {
            self.bin(BinOp::And, a, Val::C(m))
        }
    }
    fn shr(&mut self, a: Val, s: u32) -> Val {
        if s == 0 {
            a
        } else {
            self.bin(BinOp::Lshr, a, Val::C(s as u64))
        }
    }
    fn shl(&mut self, a: Val, s: u32) -> Val {
        if s == 0 {
            a
        } else {
            self.bin(BinOp::Shl, a, Val::C(s as u64))
        }
    }
    /// Bit `n` of `a` as 0/1.
    fn bit(&mut self, a: Val, n: u32) -> Val {
        let s = self.shr(a, n);
        self.and(s, 1)
    }
    fn not1(&mut self, a: Val) -> Val {
        self.xor(a, Val::C(1))
    }
    fn un(&mut self, op: UnOp, w: W, a: Val) -> Val {
        let dst = self.t();
        self.push(Op::Un { dst, op, w, a });
        Val::T(dst)
    }
    fn sext(&mut self, a: Val, bits: u32) -> Val {
        if bits >= 64 {
            return a;
        }
        let dst = self.t();
        self.push(Op::Ext {
            dst,
            a,
            bits: bits as u8,
            signed: true,
        });
        Val::T(dst)
    }
    fn cmp(&mut self, op: CmpOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Cmp { dst, op, w, a, b });
        Val::T(dst)
    }
    /// Pointer step of a string op of `sz` bytes: +sz, or -sz while the direction flag is set.
    fn str_step(&mut self, sz: u8) -> Val {
        let df = self.rd(DF);
        self.sel(df, Val::C((sz as u64).wrapping_neg()), Val::C(sz as u64))
    }
    fn sel(&mut self, c: Val, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Select { dst, c, a, b });
        Val::T(dst)
    }
    fn load(&mut self, addr: Val, size: u8) -> Val {
        let dst = self.t();
        self.push(Op::Load {
            dst,
            addr,
            size,
            signed: false,
        });
        Val::T(dst)
    }
    fn store(&mut self, addr: Val, v: Val, size: u8) {
        self.push(Op::Store { addr, v, size });
    }

    // ------------------------------------------------------------ operands

    /// Effective address of the memory operand (64-bit addressing; FS/GS add the runtime segment base).
    fn ea(&mut self, ins: &Instruction) -> Option<Val> {
        let a = self.ea_noseg(ins)?;
        Some(match ins.segment_prefix() {
            Register::FS => {
                let b = self.rd(FS_BASE);
                self.add(b, a)
            }
            Register::GS => {
                let b = self.rd(GS_BASE);
                self.add(b, a)
            }
            _ => a,
        })
    }

    /// The offset part of the memory operand, segment ignored (LEA, and ES/CS/SS/DS in 64-bit mode).
    fn ea_noseg(&mut self, ins: &Instruction) -> Option<Val> {
        if ins.is_ip_rel_memory_operand() {
            return Some(Val::C(ins.ip_rel_memory_address()));
        }
        let (base, index) = (ins.memory_base(), ins.memory_index());
        let mut v: Option<Val> = None;
        if base != Register::None {
            let (i, b, _) = gpr(base)?;
            if b != 64 {
                return None;
            }
            v = Some(self.rd(i));
        }
        if index != Register::None {
            let (i, b, _) = gpr(index)?;
            if b != 64 {
                return None;
            }
            let x = self.rd(i);
            let x = self.shl(x, ins.memory_index_scale().trailing_zeros());
            v = Some(match v {
                Some(b) => self.add(b, x),
                None => x,
            });
        }
        let d = ins.memory_displacement64();
        Some(match v {
            None => Val::C(d),
            Some(b) if d == 0 => b,
            Some(b) => self.add(b, Val::C(d)),
        })
    }

    fn opnd(&mut self, ins: &Instruction, i: u32) -> Option<O> {
        Some(match ins.op_kind(i) {
            OpKind::Register => {
                let (r, b, h) = gpr(ins.op_register(i))?;
                O::R(r, b, h)
            }
            OpKind::Memory => {
                let sz = ins.memory_size().size();
                if !matches!(sz, 1 | 2 | 4 | 8) {
                    return None;
                }
                O::M(self.ea(ins)?, sz as u32 * 8)
            }
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => O::I(ins.immediate(i)),
            _ => return None,
        })
    }

    /// Value of an operand, zero-extended; immediates are truncated to `bits`.
    fn read(&mut self, o: O, bits: u32) -> Val {
        match o {
            O::R(r, b, high) => {
                let t = self.rd(r);
                if high {
                    let s = self.shr(t, 8);
                    self.and(s, 0xff)
                } else {
                    self.and(t, mask(b))
                }
            }
            O::M(a, b) => self.load(a, (b / 8) as u8),
            O::I(v) => Val::C(v & mask(bits)),
        }
    }

    fn write(&mut self, o: O, v: Val) {
        match o {
            O::R(r, 64, _) => self.wr(r, v),
            O::R(r, 32, _) => {
                let v = self.and(v, 0xffff_ffff);
                self.wr(r, v)
            }
            O::R(r, b, high) => {
                let old = self.rd(r);
                let (m, sh) = if high { (0xff00, 8) } else { (mask(b), 0) };
                let keep = self.and(old, !m);
                let lo = self.and(v, mask(b));
                let lo = self.shl(lo, sh);
                let n = self.or(keep, lo);
                self.wr(r, n)
            }
            O::M(a, b) => self.store(a, v, (b / 8) as u8),
            O::I(_) => {}
        }
    }

    fn write_sub(&mut self, reg: u8, bits: u32, v: Val) {
        self.write(O::R(reg, bits, false), v)
    }

    // ------------------------------------------------------------ flags

    fn szp(&mut self, res: Val, bits: u32) {
        let z = self.cmp(CmpOp::Eq, W64, res, Val::C(0));
        self.wr(ZF, z);
        let s = self.bit(res, bits - 1);
        self.wr(SF, s);
        let b = self.and(res, 0xff);
        let x = self.shr(b, 4);
        let p = self.xor(b, x);
        let x = self.shr(p, 2);
        let p = self.xor(p, x);
        let x = self.shr(p, 1);
        let p = self.xor(p, x);
        let p = self.and(p, 1);
        let p = self.not1(p);
        self.wr(PF, p);
    }

    fn logic_flags(&mut self, res: Val, bits: u32) {
        self.wr(CF, Val::C(0));
        self.wr(OF, Val::C(0));
        self.wr(AF, Val::C(0));
        self.szp(res, bits);
        self.last = Some((res, Val::C(0), res, bits));
    }

    /// add/sub family flags. `cin` is the carry-in for adc/sbb (None for add/sub);
    /// `keep_cf` for inc/dec.
    fn arith_flags(
        &mut self,
        sub: bool,
        a: Val,
        b: Val,
        res: Val,
        cin: Option<Val>,
        bits: u32,
        keep_cf: bool,
    ) {
        if !keep_cf {
            let c = match (sub, cin) {
                (false, None) => self.cmp(CmpOp::Ult, W64, res, a),
                (true, None) => self.cmp(CmpOp::Ult, W64, a, b),
                (false, Some(ci)) if bits < 64 => {
                    let s = self.add(a, b);
                    let s = self.add(s, ci);
                    self.bit(s, bits)
                }
                (true, Some(ci)) if bits < 64 => {
                    let s = self.sub(a, b);
                    let s = self.sub(s, ci);
                    self.bit(s, 63)
                }
                (false, Some(ci)) => {
                    let le = self.cmp(CmpOp::Ule, W64, res, a);
                    let lt = self.cmp(CmpOp::Ult, W64, res, a);
                    self.sel(ci, le, lt)
                }
                (true, Some(ci)) => {
                    let le = self.cmp(CmpOp::Ule, W64, a, b);
                    let lt = self.cmp(CmpOp::Ult, W64, a, b);
                    self.sel(ci, le, lt)
                }
            };
            self.wr(CF, c);
        }
        let o = if sub {
            let x = self.xor(a, b);
            let y = self.xor(a, res);
            self.bin(BinOp::And, x, y)
        } else {
            let x = self.xor(a, res);
            let y = self.xor(b, res);
            self.bin(BinOp::And, x, y)
        };
        let o = self.bit(o, bits - 1);
        self.wr(OF, o);
        let x = self.xor(a, b);
        let x = self.xor(x, res);
        let af = self.bit(x, 4);
        self.wr(AF, af);
        self.szp(res, bits);
    }

    /// The truth of condition `cc`, from the last cmp-like op of this block when there is one,
    /// else from the flag registers.
    fn cond(&mut self, cc: ConditionCode) -> Val {
        use ConditionCode as C;
        if let Some((a, b, res, bits)) = self.last {
            let w = if bits == 32 { W::W32 } else { W64 };
            let signed = |s: &mut Self, op: CmpOp| {
                if bits >= 32 {
                    s.cmp(op, w, a, b)
                } else {
                    let sa = s.sext(a, bits);
                    let sb = s.sext(b, bits);
                    s.cmp(op, W64, sa, sb)
                }
            };
            let r = match cc {
                C::e => Some(self.cmp(CmpOp::Eq, W64, a, b)),
                C::ne => Some(self.cmp(CmpOp::Ne, W64, a, b)),
                C::b => Some(self.cmp(CmpOp::Ult, W64, a, b)),
                C::ae => Some(self.cmp(CmpOp::Uge, W64, a, b)),
                C::be => Some(self.cmp(CmpOp::Ule, W64, a, b)),
                C::a => Some(self.cmp(CmpOp::Ugt, W64, a, b)),
                C::l => Some(signed(self, CmpOp::Slt)),
                C::ge => Some(signed(self, CmpOp::Sge)),
                C::le => Some(signed(self, CmpOp::Sle)),
                C::g => Some(signed(self, CmpOp::Sgt)),
                C::s => Some(self.bit(res, bits - 1)),
                C::ns => {
                    let s = self.bit(res, bits - 1);
                    Some(self.not1(s))
                }
                _ => None,
            };
            if let Some(r) = r {
                return r;
            }
        }
        let f = |s: &mut Self, r: u8| s.rd(r);
        let (v, neg) = match cc {
            C::o | C::no => (f(self, OF), cc == C::no),
            C::b | C::ae => (f(self, CF), cc == C::ae),
            C::e | C::ne => (f(self, ZF), cc == C::ne),
            C::be | C::a => {
                let c = f(self, CF);
                let z = f(self, ZF);
                (self.or(c, z), cc == C::a)
            }
            C::s | C::ns => (f(self, SF), cc == C::ns),
            C::p | C::np => (f(self, PF), cc == C::np),
            C::l | C::ge => {
                let s = f(self, SF);
                let o = f(self, OF);
                (self.xor(s, o), cc == C::ge)
            }
            _ => {
                let s = f(self, SF);
                let o = f(self, OF);
                let x = self.xor(s, o);
                let z = f(self, ZF);
                (self.or(x, z), cc == C::g)
            }
        };
        if neg {
            self.not1(v)
        } else {
            v
        }
    }

    // ------------------------------------------------------------ control flow inside an instruction

    /// End the current block with `term` and continue in a new synthetic block tagged `k`.
    fn split_to(&mut self, term: Term, k: u64, id: BlockId) {
        let a = self.addr;
        self.close(term, a);
        let addr = self.tag(k);
        self.open(id, addr, true);
    }

    /// Branch to a #DE block (rf_unhandled, then return) when `fault`.
    fn fault_if(&mut self, fault: Val, word: u32) {
        let (fid, cid) = (self.new_id(), self.new_id());
        let a = self.addr;
        self.split_to(
            Term::Br {
                c: fault,
                t: fid,
                f: cid,
            },
            2,
            cid,
        );
        self.done.insert(
            fid,
            Block {
                addr: self.tag(1),
                synthetic: true,
                insts: vec![Inst {
                    addr: a,
                    op: Op::Unhandled { addr: a, word },
                }],
                term: Term::Return,
                term_addr: a,
            },
        );
    }

    fn push64(&mut self, v: Val) {
        let sp = self.rd(RSP);
        let sp = self.sub(sp, Val::C(8));
        self.store(sp, v, 8);
        self.wr(RSP, sp);
    }

    fn pop64(&mut self) -> Val {
        let sp = self.rd(RSP);
        let v = self.load(sp, 8);
        let sp2 = self.add(sp, Val::C(8));
        self.wr(RSP, sp2);
        v
    }

    // ------------------------------------------------------------ instructions

    /// Lift one instruction. `None`: not handled (nothing may have been split yet).
    pub fn lift(&mut self, ins: &Instruction, word: u32) -> Option<Flow> {
        use Mnemonic as M;
        self.addr = ins.ip();
        if ins.rflags_modified() != 0 {
            self.last = None;
        }
        let n = ins.op_count();
        let next = ins.next_ip();
        let mn = ins.mnemonic();
        if let Some(r) = self.lift_avx(ins) {
            return r.map(|()| Flow::Next);
        }
        if let Some(r) = self.lift_sse(ins) {
            return r.map(|()| Flow::Next);
        }
        match mn {
            M::Nop
            | M::Endbr64
            | M::Pause
            | M::Prefetchnta
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2
            | M::Prefetchw
            | M::Lfence
            | M::Mfence
            | M::Sfence => {}
            M::Shlx | M::Shrx => {
                // BMI2 (Intel SDM vol. 2): dest = src << (count mod width) or src >> (count mod width);
                // the count register is operand 2 and no flag changes.
                if n != 3 {
                    return None;
                }
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let c = self.opnd(ins, 2)?;
                let v = self.read(s, bits);
                let c = self.read(c, bits);
                let c = self.and(c, (bits - 1) as u64);
                let op = if mn == M::Shlx { BinOp::Shl } else { BinOp::Lshr };
                let r = self.bin(op, v, c);
                let r = self.and(r, mask(bits));
                self.write(d, r);
            }
            M::Fninit | M::Finit | M::Fnclex | M::Fclex | M::Fld | M::Fld1 | M::Fldz | M::Fst | M::Fstp | M::Fxch | M::Fnstsw | M::Fstsw
            | M::Fprem | M::Fucomip | M::Fcomip | M::Fucomi | M::Fcomi | M::Fistp | M::Fisttp
            | M::Fadd | M::Faddp | M::Fmul | M::Fmulp | M::Fsub | M::Fsubp | M::Fsubr | M::Fsubrp
            | M::Fdiv | M::Fdivp | M::Fdivr | M::Fdivrp | M::Fiadd | M::Fimul | M::Fisub | M::Fisubr
            | M::Fidiv | M::Fidivr | M::Fild | M::Fcom | M::Fcomp | M::Fcompp | M::Ficom | M::Ficomp => {
                self.x87(ins)?;
            }
            M::Syscall => {
                self.push(Op::Unhandled {
                    addr: ins.ip(),
                    word: SYSCALL_WORD,
                });
            }
            M::Rdrand | M::Rdseed => {
                let (g, bits, high) = gpr(ins.op0_register())?;
                if high {
                    return None;
                }
                let size = match bits {
                    16 => 0u32,
                    32 => 1,
                    64 => 2,
                    _ => return None,
                };
                self.push(Op::Unhandled {
                    addr: ins.ip(),
                    word: RAND_WORD | (size | ((mn == M::Rdseed) as u32) << 2) << 16 | (g as u32) << 24,
                });
            }
            M::Rdtsc | M::Xgetbv => {
                self.push(Op::Unhandled {
                    addr: ins.ip(),
                    word: if mn == M::Rdtsc { RDTSC_WORD } else { XGETBV_WORD },
                });
            }
            M::Clc => self.wr(CF, Val::C(0)),
            M::Wait | M::Rdsspq | M::Rdsspd | M::Incsspq | M::Incsspd => {}
            M::Andn => {
                // BMI1: dest = ~src1 & src2 (flags: SF, ZF from the result, CF = OF = 0).
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s1 = self.opnd(ins, 1)?;
                let s2 = self.opnd(ins, 2)?;
                let a = self.read(s1, bits);
                let b = self.read(s2, bits);
                let na = self.xor(a, Val::C(mask(bits)));
                let r = self.bin(BinOp::And, na, b);
                self.write(d, r);
                self.szp(r, bits);
                self.wr(CF, Val::C(0));
                self.wr(OF, Val::C(0));
            }
            M::Rorx => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let v = self.read(s, bits);
                let k = (ins.immediate(2) as u32) & (bits - 1);
                let lo = self.shr(v, k);
                let hi = if k == 0 { Val::C(0) } else { self.shl(v, bits - k) };
                let r = self.or(lo, hi);
                let r = self.and(r, mask(bits));
                self.write(d, r);
            }
            M::Cld => self.wr(DF, Val::C(0)),
            M::Std => self.wr(DF, Val::C(1)),
            M::Sahf => {
                let a = self.rd(RAX);
                let ah = self.shr(a, 8);
                for (flag, bit) in [(CF, 0), (PF, 2), (AF, 4), (ZF, 6), (SF, 7)] {
                    let b = self.bit(ah, bit);
                    self.wr(flag, b);
                }
            }
            M::Lahf => {
                let mut acc = Val::C(2);
                for (flag, bit) in [(CF, 0), (PF, 2), (AF, 4), (ZF, 6), (SF, 7)] {
                    let f = self.rd(flag);
                    let f = self.shl(f, bit);
                    acc = self.or(acc, f);
                }
                self.write(O::R(0, 8, true), acc);
            }
            M::Cpuid => {
                self.push(Op::Unhandled {
                    addr: ins.ip(),
                    word: CPUID_WORD,
                });
            }
            M::Mov | M::Movnti => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let v = self.read(s, bits);
                self.write(d, v);
            }
            M::Movzx | M::Movsx | M::Movsxd => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let sb = osize(s, ins)?;
                let v = self.read(s, sb);
                let v = if mn == M::Movzx { v } else { self.sext(v, sb) };
                let v = self.and(v, mask(bits));
                self.write(d, v);
            }
            M::Lea => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                if ins.op_kind(1) != OpKind::Memory {
                    return None;
                }
                let a = self.ea_noseg(ins)?;
                let a = self.and(a, mask(bits));
                self.write(d, a);
            }
            M::Add | M::Sub | M::Cmp | M::Adc | M::Sbb => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let a = self.read(d, bits);
                let b = self.read(s, bits);
                let sub = matches!(mn, M::Sub | M::Cmp | M::Sbb);
                let cin = if matches!(mn, M::Adc | M::Sbb) {
                    Some(self.rd(CF))
                } else {
                    None
                };
                let mut r = if sub { self.sub(a, b) } else { self.add(a, b) };
                if let Some(c) = cin {
                    r = if sub { self.sub(r, c) } else { self.add(r, c) };
                }
                let r = self.and(r, mask(bits));
                if mn != M::Cmp {
                    self.write(d, r);
                }
                self.arith_flags(sub, a, b, r, cin, bits, false);
                if matches!(mn, M::Sub | M::Cmp) {
                    self.last = Some((a, b, r, bits));
                }
            }
            M::And | M::Or | M::Xor | M::Test => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let a = self.read(d, bits);
                let b = if s == d { a } else { self.read(s, bits) };
                let op = match mn {
                    M::Or => BinOp::Or,
                    M::Xor => BinOp::Xor,
                    _ => BinOp::And,
                };
                let r = self.bin(op, a, b);
                if mn != M::Test {
                    self.write(d, r);
                }
                self.logic_flags(r, bits);
            }
            M::Not => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let a = self.read(d, bits);
                let r = self.xor(a, Val::C(mask(bits)));
                self.write(d, r);
            }
            M::Neg | M::Inc | M::Dec => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let x = self.read(d, bits);
                let (sub, a, b) = match mn {
                    M::Neg => (true, Val::C(0), x),
                    M::Inc => (false, x, Val::C(1)),
                    _ => (true, x, Val::C(1)),
                };
                let r = if sub { self.sub(a, b) } else { self.add(a, b) };
                let r = self.and(r, mask(bits));
                self.write(d, r);
                self.arith_flags(sub, a, b, r, None, bits, mn != M::Neg);
                if mn == M::Neg {
                    self.last = Some((a, b, r, bits));
                }
            }
            M::Imul if n >= 2 => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let (sa, sb) = if n == 2 {
                    (d, self.opnd(ins, 1)?)
                } else {
                    (self.opnd(ins, 1)?, self.opnd(ins, 2)?)
                };
                let a = self.read(sa, bits);
                let b = self.read(sb, bits);
                let (lo, cf) = self.smul(a, b, bits);
                self.write(d, lo);
                self.mul_flags(lo, cf, bits);
            }
            M::Mul | M::Imul => {
                let s = self.opnd(ins, 0)?;
                let bits = osize(s, ins)?;
                let b = self.read(s, bits);
                let a = self.rd(RAX);
                let a = self.and(a, mask(bits));
                let signed = mn == M::Imul;
                let (lo, hi, cf) = if bits == 64 {
                    let lo = self.bin(BinOp::Mul, a, b);
                    let hi = self.bin(if signed { BinOp::SMulH } else { BinOp::UMulH }, a, b);
                    let cf = if signed {
                        let sx = self.bin(BinOp::Ashr, lo, Val::C(63));
                        self.cmp(CmpOp::Ne, W64, hi, sx)
                    } else {
                        self.cmp(CmpOp::Ne, W64, hi, Val::C(0))
                    };
                    (lo, hi, cf)
                } else {
                    let (p, cf) = if signed {
                        let (_, cf) = self.smul(a, b, bits);
                        let sa = self.sext(a, bits);
                        let sb = self.sext(b, bits);
                        (self.bin(BinOp::Mul, sa, sb), cf)
                    } else {
                        let p = self.bin(BinOp::Mul, a, b);
                        let h = self.shr(p, bits);
                        (p, self.cmp(CmpOp::Ne, W64, h, Val::C(0)))
                    };
                    let lo = self.and(p, mask(bits));
                    let h = self.shr(p, bits);
                    let hi = self.and(h, mask(bits));
                    (lo, hi, cf)
                };
                if bits == 8 {
                    let h = self.shl(hi, 8);
                    let ax = self.or(lo, h);
                    self.write_sub(RAX, 16, ax);
                } else {
                    self.write_sub(RAX, bits, lo);
                    self.write_sub(RDX, bits, hi);
                }
                self.mul_flags(lo, cf, bits);
            }
            M::Div | M::Idiv => {
                let s = self.opnd(ins, 0)?;
                let bits = osize(s, ins)?;
                let signed = mn == M::Idiv;
                let (fault, _, _) = self.div_parts(ins, bits, signed)?;
                self.fault_if(fault, word);
                let (_, q, r) = self.div_parts(ins, bits, signed)?;
                if bits == 8 {
                    let h = self.shl(r, 8);
                    let ax = self.or(q, h);
                    self.write_sub(RAX, 16, ax);
                } else {
                    self.write_sub(RAX, bits, q);
                    self.write_sub(RDX, bits, r);
                }
            }
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => {
                if n != 2 {
                    return None;
                }
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let cm = if bits == 64 { 63 } else { 31 };
                let c = match self.opnd(ins, 1)? {
                    O::I(v) => Val::C(v & cm),
                    O::R(RCX, 8, false) => {
                        let c = self.rd(RCX);
                        self.and(c, cm)
                    }
                    _ => return None,
                };
                let a = self.read(d, bits);
                let m = mask(bits);
                let mut fl: Vec<(u8, Val)> = vec![];
                if matches!(mn, M::Rol | M::Ror) {
                    let r = if bits < 32 {
                        self.and(c, bits as u64 - 1)
                    } else {
                        c
                    };
                    let rol = mn == M::Rol;
                    let res = if bits >= 32 {
                        let w = if bits == 64 { W64 } else { W::W32 };
                        let amt = if rol {
                            self.sub(Val::C(bits as u64), r)
                        } else {
                            r
                        };
                        self.binw(BinOp::Ror, w, a, amt)
                    } else {
                        let inv = self.sub(Val::C(bits as u64), r);
                        let (x, y) = if rol {
                            (self.bin(BinOp::Shl, a, r), self.bin(BinOp::Lshr, a, inv))
                        } else {
                            (self.bin(BinOp::Lshr, a, r), self.bin(BinOp::Shl, a, inv))
                        };
                        let o = self.or(x, y);
                        self.and(o, m)
                    };
                    self.write(d, res);
                    let msb = self.bit(res, bits - 1);
                    let (cf, other) = if rol {
                        (self.and(res, 1), msb)
                    } else {
                        (msb, self.bit(res, bits - 2))
                    };
                    let of = self.xor(cf, other);
                    fl.push((CF, cf));
                    fl.push((OF, of));
                } else {
                    let c1 = self.sub(c, Val::C(1));
                    let (res, tmp) = match mn {
                        M::Shr => (self.bin(BinOp::Lshr, a, c), self.bin(BinOp::Lshr, a, c1)),
                        M::Sar => {
                            let sa = self.sext(a, bits);
                            let r = self.bin(BinOp::Ashr, sa, c);
                            (self.and(r, m), self.bin(BinOp::Ashr, sa, c1))
                        }
                        _ => {
                            let r = self.bin(BinOp::Shl, a, c);
                            (self.and(r, m), self.bin(BinOp::Shl, a, c1))
                        }
                    };
                    self.write(d, res);
                    let cf = if matches!(mn, M::Shl | M::Sal) {
                        self.bit(tmp, bits - 1)
                    } else {
                        self.and(tmp, 1)
                    };
                    let x = self.xor(tmp, res);
                    let of = self.bit(x, bits - 1);
                    fl.push((CF, cf));
                    fl.push((OF, of));
                    fl.push((AF, Val::C(0)));
                    let z = self.cmp(CmpOp::Eq, W64, res, Val::C(0));
                    let s = self.bit(res, bits - 1);
                    fl.push((ZF, z));
                    fl.push((SF, s));
                    // PF via szp's sequence on a scratch: compute then capture.
                    let b = self.and(res, 0xff);
                    let x = self.shr(b, 4);
                    let p = self.xor(b, x);
                    let x = self.shr(p, 2);
                    let p = self.xor(p, x);
                    let x = self.shr(p, 1);
                    let p = self.xor(p, x);
                    let p = self.and(p, 1);
                    let p = self.not1(p);
                    fl.push((PF, p));
                }
                match c {
                    Val::C(0) => {}
                    Val::C(_) => {
                        for (f, v) in fl {
                            self.wr(f, v)
                        }
                    }
                    Val::T(_) => {
                        let nz = self.cmp(CmpOp::Ne, W64, c, Val::C(0));
                        for (f, v) in fl {
                            let old = self.rd(f);
                            let s = self.sel(nz, v, old);
                            self.wr(f, s);
                        }
                    }
                }
            }
            M::Bt | M::Bts | M::Btr | M::Btc => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let off = match self.opnd(ins, 1)? {
                    O::I(v) => Val::C(v & (bits as u64 - 1)),
                    o @ O::R(..) if matches!(d, O::R(..)) => {
                        let v = self.read(o, bits);
                        self.and(v, bits as u64 - 1)
                    }
                    _ => return None,
                };
                let a = self.read(d, bits);
                let s = self.bin(BinOp::Lshr, a, off);
                let cf = self.and(s, 1);
                let one = self.bin(BinOp::Shl, Val::C(1), off);
                let r = match mn {
                    M::Bts => Some(self.or(a, one)),
                    M::Btr => {
                        let inv = self.xor(one, Val::C(u64::MAX));
                        Some(self.bin(BinOp::And, a, inv))
                    }
                    M::Btc => Some(self.xor(a, one)),
                    _ => None,
                };
                if let Some(r) = r {
                    self.write(d, r);
                }
                self.wr(CF, cf);
            }
            M::Bsf | M::Bsr | M::Tzcnt | M::Lzcnt | M::Popcnt => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let x = self.read(s, bits);
                let z = self.cmp(CmpOp::Eq, W64, x, Val::C(0));
                let w = if bits == 64 { W64 } else { W::W32 };
                let lz = |b: &mut Self| {
                    let c = b.un(UnOp::Clz, w, x);
                    if bits == 16 {
                        b.sub(c, Val::C(16))
                    } else {
                        c
                    }
                };
                let tz = |b: &mut Self| {
                    let r = b.un(UnOp::Rbit, w, x);
                    b.un(UnOp::Clz, w, r)
                };
                match mn {
                    M::Popcnt => {
                        let r = self.popcount(x);
                        self.write(d, r);
                        for f in [CF, OF, SF, AF, PF] {
                            self.wr(f, Val::C(0));
                        }
                        self.wr(ZF, z);
                    }
                    M::Lzcnt | M::Tzcnt => {
                        let c = if mn == M::Lzcnt { lz(self) } else { tz(self) };
                        let r = self.sel(z, Val::C(bits as u64), c);
                        self.write(d, r);
                        self.wr(CF, z);
                        let rz = self.cmp(CmpOp::Eq, W64, r, Val::C(0));
                        self.wr(ZF, rz);
                    }
                    _ => {
                        let c = if mn == M::Bsf {
                            tz(self)
                        } else {
                            let l = lz(self);
                            self.sub(Val::C(bits as u64 - 1), l)
                        };
                        let old = self.read(d, bits);
                        let r = self.sel(z, old, c);
                        self.write(d, r);
                        self.wr(ZF, z);
                    }
                }
            }
            M::Bswap => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let w = match bits {
                    64 => W64,
                    32 => W::W32,
                    _ => return None,
                };
                let a = self.read(d, bits);
                let r = self.un(UnOp::Rev, w, a);
                self.write(d, r);
            }
            M::Cmove
            | M::Cmovne
            | M::Cmovb
            | M::Cmovae
            | M::Cmovbe
            | M::Cmova
            | M::Cmovl
            | M::Cmovge
            | M::Cmovle
            | M::Cmovg
            | M::Cmovs
            | M::Cmovns
            | M::Cmovo
            | M::Cmovno
            | M::Cmovp
            | M::Cmovnp => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let v = self.read(s, bits);
                let old = self.read(d, bits);
                let c = self.cond(ins.condition_code());
                let r = self.sel(c, v, old);
                self.write(d, r);
            }
            M::Sete
            | M::Setne
            | M::Setb
            | M::Setae
            | M::Setbe
            | M::Seta
            | M::Setl
            | M::Setge
            | M::Setle
            | M::Setg
            | M::Sets
            | M::Setns
            | M::Seto
            | M::Setno
            | M::Setp
            | M::Setnp => {
                let d = self.opnd(ins, 0)?;
                let c = self.cond(ins.condition_code());
                self.write(d, c);
            }
            M::Jo
            | M::Jno
            | M::Jb
            | M::Jae
            | M::Je
            | M::Jne
            | M::Jbe
            | M::Ja
            | M::Js
            | M::Jns
            | M::Jp
            | M::Jnp
            | M::Jl
            | M::Jge
            | M::Jle
            | M::Jg => {
                if ins.op_kind(0) != OpKind::NearBranch64 {
                    return None;
                }
                let c = self.cond(ins.condition_code());
                return Some(Flow::CondBr(c, ins.near_branch_target(), next));
            }
            M::Jrcxz | M::Jecxz | M::Loop | M::Loope | M::Loopne => {
                if ins.op_kind(0) != OpKind::NearBranch64 {
                    return None;
                }
                let wide = mn != M::Jecxz;
                let mut cx = self.rd(RCX);
                if !wide {
                    cx = self.and(cx, 0xffff_ffff);
                }
                let c = if matches!(mn, M::Jrcxz | M::Jecxz) {
                    self.cmp(CmpOp::Eq, W64, cx, Val::C(0))
                } else {
                    let n = self.sub(cx, Val::C(1));
                    self.wr(RCX, n);
                    let mut c = self.cmp(CmpOp::Ne, W64, n, Val::C(0));
                    if mn != M::Loop {
                        let z = self.rd(ZF);
                        let z = if mn == M::Loope { z } else { self.not1(z) };
                        c = self.bin(BinOp::And, c, z);
                    }
                    c
                };
                return Some(Flow::CondBr(c, ins.near_branch_target(), next));
            }
            M::Jmp => {
                if ins.op_kind(0) == OpKind::NearBranch64 {
                    return Some(Flow::Jump(ins.near_branch_target()));
                }
                let o = self.opnd(ins, 0)?;
                if osize(o, ins)? != 64 {
                    return None;
                }
                let v = self.read(o, 64);
                return Some(Flow::IndirectJump(v));
            }
            M::Call => {
                let target = if ins.op_kind(0) == OpKind::NearBranch64 {
                    CallTarget::Direct(ins.near_branch_target())
                } else {
                    let o = self.opnd(ins, 0)?;
                    if osize(o, ins)? != 64 {
                        return None;
                    }
                    CallTarget::Indirect(self.read(o, 64))
                };
                self.push64(Val::C(next));
                self.push(Op::Call { target });
            }
            M::Ret => {
                let extra = if n == 1 { ins.immediate(0) & 0xffff } else { 0 };
                let sp = self.rd(RSP);
                let ra = self.load(sp, 8);
                let sp2 = self.add(sp, Val::C(8 + extra));
                self.wr(RSP, sp2);
                self.wr(RIP, ra);
                return Some(Flow::Return);
            }
            M::Push => {
                let o = self.opnd(ins, 0)?;
                if let O::R(_, b, _) | O::M(_, b) = o {
                    if b != 64 {
                        return None;
                    }
                }
                let v = self.read(o, 64);
                self.push64(v);
            }
            M::Pop => {
                let o = self.opnd(ins, 0)?;
                match o {
                    O::R(r, 64, _) => {
                        let v = self.pop64();
                        self.wr(r, v);
                    }
                    O::M(_, 64) => {
                        // The address uses rsp after the pop: recompute it.
                        let v = self.pop64();
                        let a = self.ea(ins)?;
                        self.store(a, v, 8);
                    }
                    _ => return None,
                }
            }
            M::Leave => {
                let bp = self.rd(5);
                self.wr(RSP, bp);
                let v = self.pop64();
                self.wr(5, v);
            }
            M::Cbw | M::Cwde | M::Cdqe => {
                let bits = match mn {
                    M::Cbw => 8,
                    M::Cwde => 16,
                    _ => 32,
                };
                let a = self.rd(RAX);
                let a = self.and(a, mask(bits));
                let v = self.sext(a, bits);
                let v = self.and(v, mask(bits * 2));
                self.write_sub(RAX, bits * 2, v);
            }
            M::Cwd | M::Cdq | M::Cqo => {
                let bits = match mn {
                    M::Cwd => 16,
                    M::Cdq => 32,
                    _ => 64,
                };
                let a = self.rd(RAX);
                let a = self.and(a, mask(bits));
                let sa = self.sext(a, bits);
                let v = self.bin(BinOp::Ashr, sa, Val::C(63));
                let v = self.and(v, mask(bits));
                self.write_sub(RDX, bits, v);
            }
            M::Xchg => {
                let a = self.opnd(ins, 0)?;
                let b = self.opnd(ins, 1)?;
                let bits = osize(a, ins)?;
                let va = self.read(a, bits);
                let vb = self.read(b, bits);
                self.write(a, vb);
                self.write(b, va);
            }
            M::Xadd => {
                // Single-threaded semantics: the lock prefix adds nothing to a lone thread.
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let a = self.read(d, bits);
                let b = self.read(s, bits);
                let r = self.add(a, b);
                let r = self.and(r, mask(bits));
                self.write(s, a);
                self.write(d, r);
                self.arith_flags(false, a, b, r, None, bits, false);
            }
            M::Cmpxchg => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let acc = self.read(O::R(RAX, bits, false), bits);
                let old = self.read(d, bits);
                let src = self.read(s, bits);
                let eq = self.cmp(CmpOp::Eq, W64, acc, old);
                let nd = self.sel(eq, src, old);
                self.write(d, nd);
                // The accumulator is written only when the compare fails (a 32-bit write then
                // zero-extends rax).
                if bits == 32 {
                    let full = self.rd(RAX);
                    let v = self.sel(eq, full, old);
                    self.wr(RAX, v);
                } else {
                    let v = self.sel(eq, acc, old);
                    self.write_sub(RAX, bits, v);
                }
                let r = self.sub(acc, old);
                let r = self.and(r, mask(bits));
                self.arith_flags(true, acc, old, r, None, bits, false);
                self.last = Some((acc, old, r, bits));
            }
            M::Shld | M::Shrd => {
                if n != 3 {
                    return None;
                }
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                if bits == 16 {
                    return None;
                }
                let s = self.opnd(ins, 1)?;
                let cm = if bits == 64 { 63 } else { 31 };
                let c = match self.opnd(ins, 2)? {
                    O::I(v) => Val::C(v & cm),
                    O::R(RCX, 8, false) => {
                        let c = self.rd(RCX);
                        self.and(c, cm)
                    }
                    _ => return None,
                };
                let a = self.read(d, bits);
                let b = self.read(s, bits);
                let left = mn == M::Shld;
                let m = mask(bits);
                // Double shift by `k` (1..bits-1, or 0 = unchanged) over the pair a:b.
                let dsh = |x: &mut Self, k: Val| -> Val {
                    let inv = x.sub(Val::C(bits as u64), k);
                    let r = if bits == 64 {
                        let (p, q) = if left {
                            (x.bin(BinOp::Shl, a, k), x.bin(BinOp::Lshr, b, inv))
                        } else {
                            (x.bin(BinOp::Lshr, a, k), x.bin(BinOp::Shl, b, inv))
                        };
                        x.or(p, q)
                    } else if left {
                        let hi = x.shl(a, 32);
                        let comb = x.or(hi, b);
                        let sh = x.bin(BinOp::Shl, comb, k);
                        x.shr(sh, 32)
                    } else {
                        let hi = x.shl(b, 32);
                        let comb = x.or(hi, a);
                        let sh = x.bin(BinOp::Lshr, comb, k);
                        x.and(sh, m)
                    };
                    let z = x.cmp(CmpOp::Eq, W64, k, Val::C(0));
                    x.sel(z, a, r)
                };
                let res = dsh(self, c);
                let res = self.and(res, m);
                self.write(d, res);
                if c != Val::C(0) {
                    // Flags as QEMU computes them: CF is the last bit shifted out (from the
                    // shift by count - 1), OF = sign(res ^ that value), AF = 0.
                    let c1 = self.sub(c, Val::C(1));
                    let c1 = self.and(c1, cm);
                    let tmp = dsh(self, c1);
                    let tmp = self.and(tmp, m);
                    let cf = if left {
                        self.bit(tmp, bits - 1)
                    } else {
                        self.and(tmp, 1)
                    };
                    let x = self.xor(tmp, res);
                    let of = self.bit(x, bits - 1);
                    let mut fl = vec![(CF, cf), (OF, of), (AF, Val::C(0))];
                    let z = self.cmp(CmpOp::Eq, W64, res, Val::C(0));
                    let sgn = self.bit(res, bits - 1);
                    fl.push((ZF, z));
                    fl.push((SF, sgn));
                    let p = self.parity(res);
                    fl.push((PF, p));
                    let nz = self.cmp(CmpOp::Ne, W64, c, Val::C(0));
                    for (f, v) in fl {
                        let old = self.rd(f);
                        let s = self.sel(nz, v, old);
                        self.wr(f, s);
                    }
                }
            }
            M::Movsb
            | M::Movsw
            | M::Movsd
            | M::Movsq
            | M::Stosb
            | M::Stosw
            | M::Stosd
            | M::Stosq => {
                let (sz, mov) = match ins.code() {
                    Code::Movsb_m8_m8 => (1, true),
                    Code::Movsw_m16_m16 => (2, true),
                    Code::Movsd_m32_m32 => (4, true),
                    Code::Movsq_m64_m64 => (8, true),
                    Code::Stosb_m8_AL => (1, false),
                    Code::Stosw_m16_AX => (2, false),
                    Code::Stosd_m32_EAX => (4, false),
                    Code::Stosq_m64_RAX => (8, false),
                    _ => return None,
                };
                if ins.segment_prefix() != Register::None || ins.has_repne_prefix() {
                    return None;
                }
                let rep = ins.has_rep_prefix();
                let (head, body, exit) = (self.new_id(), self.new_id(), self.new_id());
                if rep {
                    self.split_to(Term::Jump(head), 3, head);
                    let c = self.rd(RCX);
                    let z = self.cmp(CmpOp::Eq, W64, c, Val::C(0));
                    self.split_to(
                        Term::Br {
                            c: z,
                            t: exit,
                            f: body,
                        },
                        4,
                        body,
                    );
                }
                let di = self.rd(RDI);
                let v = if mov {
                    let si = self.rd(RSI);
                    let v = self.load(si, sz);
                    let step = self.str_step(sz);
                    let si2 = self.add(si, step);
                    self.wr(RSI, si2);
                    v
                } else {
                    let a = self.rd(RAX);
                    self.and(a, mask(sz as u32 * 8))
                };
                self.store(di, v, sz);
                let step = self.str_step(sz);
                let di2 = self.add(di, step);
                self.wr(RDI, di2);
                if rep {
                    let c = self.rd(RCX);
                    let c2 = self.sub(c, Val::C(1));
                    self.wr(RCX, c2);
                    self.split_to(Term::Jump(head), 5, exit);
                }
            }
            _ => return self.ext_gpr(ins),
        }
        Some(Flow::Next)
    }

    /// Signed product truncated to `bits` and the CF/OF overflow bit.
    fn smul(&mut self, a: Val, b: Val, bits: u32) -> (Val, Val) {
        if bits == 64 {
            let lo = self.bin(BinOp::Mul, a, b);
            let hi = self.bin(BinOp::SMulH, a, b);
            let sx = self.bin(BinOp::Ashr, lo, Val::C(63));
            let cf = self.cmp(CmpOp::Ne, W64, hi, sx);
            (lo, cf)
        } else {
            let sa = self.sext(a, bits);
            let sb = self.sext(b, bits);
            let p = self.bin(BinOp::Mul, sa, sb);
            let lo = self.and(p, mask(bits));
            let back = self.sext(lo, bits);
            let cf = self.cmp(CmpOp::Ne, W64, back, p);
            (lo, cf)
        }
    }

    fn mul_flags(&mut self, lo: Val, cf: Val, bits: u32) {
        self.wr(CF, cf);
        self.wr(OF, cf);
        self.wr(AF, Val::C(0));
        self.szp(lo, bits);
    }

    fn popcount(&mut self, x: Val) -> Val {
        let s = self.shr(x, 1);
        let s = self.and(s, 0x5555_5555_5555_5555);
        let x = self.sub(x, s);
        let a = self.and(x, 0x3333_3333_3333_3333);
        let b = self.shr(x, 2);
        let b = self.and(b, 0x3333_3333_3333_3333);
        let x = self.add(a, b);
        let s = self.shr(x, 4);
        let x = self.add(x, s);
        let x = self.and(x, 0x0f0f_0f0f_0f0f_0f0f);
        let x = self.bin(BinOp::Mul, x, Val::C(0x0101_0101_0101_0101));
        self.shr(x, 56)
    }

    /// (fault, quotient, remainder) of div/idiv with a `bits`-wide source.
    fn div_parts(&mut self, ins: &Instruction, bits: u32, signed: bool) -> Option<(Val, Val, Val)> {
        let s = self.opnd(ins, 0)?;
        let d = self.read(s, bits);
        let rax = self.rd(RAX);
        let rdx = self.rd(RDX);
        let m = mask(bits);
        let dz = self.cmp(CmpOp::Eq, W64, d, Val::C(0));
        if bits == 64 {
            // The full 128-bit dividend rdx:rax (__int128 in the C runtime).
            let mut part = |p: u8| self.fpop(FpOp::Div128 { signed, part: p }, FTy::D, rdx, rax, d);
            let (f, q, r) = (part(2), part(0), part(1));
            let _ = (dz, m);
            return Some((f, q, r));
        }
        // dividend: ax (8), dx:ax (16), edx:eax (32) as one 64-bit value
        let dividend = if bits == 8 {
            self.and(rax, 0xffff)
        } else {
            let lo = self.and(rax, m);
            let hi = self.and(rdx, m);
            let hi = self.shl(hi, bits);
            self.or(hi, lo)
        };
        let (q, ovf) = if signed {
            let nb = if bits == 8 { 16 } else { bits * 2 };
            let sd = self.sext(dividend, nb);
            let sv = self.sext(d, bits);
            let q = self.bin(BinOp::SDiv, sd, sv);
            let qt = self.and(q, m);
            let back = self.sext(qt, bits);
            (q, self.cmp(CmpOp::Ne, W64, back, q))
        } else {
            let q = self.bin(BinOp::UDiv, dividend, d);
            (q, self.cmp(CmpOp::Ugt, W64, q, Val::C(m)))
        };
        let dv = if signed { self.sext(d, bits) } else { d };
        let sd = if signed {
            let nb = if bits == 8 { 16 } else { bits * 2 };
            self.sext(dividend, nb)
        } else {
            dividend
        };
        let p = self.bin(BinOp::Mul, q, dv);
        let r = self.sub(sd, p);
        let r = self.and(r, m);
        let q = self.and(q, m);
        let f = self.or(dz, ovf);
        Some((f, q, r))
    }
}

/// Operand width in bits.
fn osize(o: O, _ins: &Instruction) -> Option<u32> {
    match o {
        O::R(_, b, _) | O::M(_, b) => Some(b),
        O::I(_) => None,
    }
}

/// Decode the instruction at `addr`, if the image has bytes there.
pub fn decode_at(img: &Image, addr: u64) -> Option<Instruction> {
    let bytes = img.bytes_at(Addr(addr));
    if bytes.is_empty() {
        return None;
    }
    let n = bytes.len().min(15);
    let mut d = Decoder::with_ip(64, &bytes[..n], addr, DecoderOptions::NONE);
    let i = d.decode();
    (!i.is_invalid()).then_some(i)
}

pub fn formatter() -> IntelFormatter {
    let mut f = IntelFormatter::new();
    let o = f.options_mut();
    o.set_hex_prefix("0x");
    o.set_hex_suffix("");
    o.set_uppercase_hex(false);
    o.set_small_hex_numbers_in_decimal(false);
    o.set_add_leading_zero_to_hex_numbers(false);
    o.set_branch_leading_zeros(false);
    o.set_show_branch_size(false);
    o.set_memory_size_options(MemorySizeOptions::Always);
    o.set_space_after_operand_separator(true);
    o.set_signed_immediate_operands(false);
    o.set_rip_relative_addresses(false);
    f
}

fn word_at(img: &Image, a: u64) -> u32 {
    let b = img.bytes_at(Addr(a));
    let mut w = [0u8; 4];
    let n = b.len().min(4);
    w[..n].copy_from_slice(&b[..n]);
    u32::from_le_bytes(w)
}

/// Whether the lifter handles this instruction (lifts it without an `Unhandled` op).
pub fn handles(ins: &Instruction) -> bool {
    let mut xb = Xb::new(BTreeMap::new());
    xb.open(0, ins.ip(), false);
    !ins.is_invalid() && xb.lift(ins, 0).is_some()
}

/// Lift one function from its Program blocks (as `a64::lift_function` does for AArch64).
pub fn lift_function(img: &Image, f: &Function) -> LiftOut {
    let mut src: Vec<&recomp_core::Block> = f.blocks.iter().collect();
    src.sort_by_key(|b| b.start);
    let ids: BTreeMap<u64, BlockId> = src
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start.0, i as BlockId))
        .collect();
    let mut xb = Xb::new(ids.clone());
    let mut fmt = formatter();
    let mut asm = BTreeMap::new();
    let (mut unhandled, mut insns, mut traps) = (0, 0, 0);
    let mut unhandled_words = vec![];
    for cb in &src {
        xb.open(ids[&cb.start.0], cb.start.0, false);
        let len = cb.end.0.saturating_sub(cb.start.0) as usize;
        let bytes = img.read(cb.start, len).unwrap_or(&[]);
        let mut dec = Decoder::with_ip(64, bytes, cb.start.0, DecoderOptions::NONE);
        let mut flow = Flow::Next;
        let mut last = cb.start.0;
        let mut ins = Instruction::default();
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            last = ins.ip();
            insns += 1;
            let word = word_at(img, last);
            let before = xb.insts.len();
            if matches!(ins.mnemonic(), Mnemonic::Int3 | Mnemonic::Ud2) {
                let mut text = String::new();
                fmt.format(&ins, &mut text);
                asm.insert(last, text);
                xb.addr = last;
                xb.push(Op::Unhandled { addr: last, word });
                traps += 1;
                flow = Flow::Return;
                break;
            }
            let fl = if ins.is_invalid() {
                None
            } else {
                xb.lift(&ins, word)
            };
            let mut text = String::new();
            fmt.format(&ins, &mut text);
            asm.insert(last, text);
            let fl = match fl {
                Some(fl) => fl,
                None => {
                    xb.insts.truncate(before);
                    xb.addr = last;
                    xb.push(Op::Unhandled { addr: last, word });
                    unhandled += 1;
                    unhandled_words.push((last, word));
                    Flow::Next
                }
            };
            if fl != Flow::Next {
                flow = fl;
                break;
            }
        }
        let term = match flow {
            Flow::Next => Term::Jump(xb.target(cb.end.0)),
            Flow::Jump(t) => Term::Jump(xb.target(t)),
            Flow::CondBr(c, t, fl) => Term::Br {
                c,
                t: xb.target(t),
                f: xb.target(fl),
            },
            Flow::Return => Term::Return,
            Flow::IndirectJump(v) => match f.jump_tables.iter().find(|j| j.jump.0 == last) {
                Some(jt) => {
                    let mut seen = BTreeSet::new();
                    let targets: Vec<u64> = jt
                        .targets
                        .iter()
                        .map(|t| t.0)
                        .filter(|t| seen.insert(*t))
                        .collect();
                    let cases = targets.into_iter().map(|t| (t, xb.target(t))).collect();
                    Term::Switch { v, cases }
                }
                None => Term::Dispatch(v),
            },
        };
        xb.close(term, last);
    }
    let mut blocks = std::mem::take(&mut xb.done);
    for (a, id) in std::mem::take(&mut xb.synth) {
        blocks.insert(
            id,
            Block {
                addr: a,
                synthetic: true,
                insts: vec![],
                term: Term::TailCall(a),
                term_addr: a,
            },
        );
    }
    LiftOut {
        func: Func {
            entry_addr: f.entry.0,
            name: format!("f_{:x}", f.entry.0),
            entry: *ids.get(&f.entry.0).unwrap_or(&0),
            blocks,
            next_temp: xb.next_temp,
            asm,
        },
        unhandled,
        unhandled_words,
        insns,
        traps,
    }
}

/// Our own reading of an instruction's explicit operands, printed in the style of
/// [`formatter`]: registers by name, memory as `size ptr [base+index*scale+disp]` (absolute
/// for rip-relative), immediates by their encoded width, branch targets as addresses. The
/// decoder cross-check compares this with iced-x86's formatter.
pub fn render_operands(ins: &Instruction) -> Option<String> {
    // x87 memory forms print an implicit `st` operand that iced keeps out of op_count.
    if matches!(
        ins.mnemonic(),
        Mnemonic::Xlatb | Mnemonic::Fld | Mnemonic::Fst | Mnemonic::Fstp | Mnemonic::Fistp | Mnemonic::Fisttp
    ) {
        return None;
    }
    if ins.op_count() > 0
        && ins.op_kind(ins.op_count() - 1) == OpKind::Memory
        && matches!(
            ins.mnemonic(),
            Mnemonic::Fadd | Mnemonic::Fmul | Mnemonic::Fsub | Mnemonic::Fsubr | Mnemonic::Fdiv | Mnemonic::Fdivr
                | Mnemonic::Fiadd | Mnemonic::Fimul | Mnemonic::Fisub | Mnemonic::Fisubr | Mnemonic::Fidiv | Mnemonic::Fidivr
                | Mnemonic::Fild | Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Ficom | Mnemonic::Ficomp
        )
    {
        return None;
    }
    if matches!(ins.code(), Code::Nopw | Code::Nopd | Code::Nopq) {
        return None; // printed as `xchg ax, ax` style aliases: no operands of ours
    }
    let mut parts = vec![];
    // `imul r, r, imm` with both registers equal prints in the two-operand form.
    let skip1 = ins.mnemonic() == Mnemonic::Imul
        && ins.op_count() == 3
        && ins.op_kind(1) == OpKind::Register
        && ins.op_register(0) == ins.op_register(1);
    // SSE compares with a predicate below 8 print as pseudo-ops (`cmpltps`): no immediate.
    let skip_imm = matches!(
        ins.mnemonic(),
        Mnemonic::Cmpps | Mnemonic::Cmpss | Mnemonic::Cmppd | Mnemonic::Cmpsd
    ) && ins.op_count() == 3
        && ins.immediate(2) < 8;
    for i in 0..ins.op_count() {
        if skip1 && i == 1 {
            continue;
        }
        if skip_imm && i == 2 {
            continue;
        }
        let s = match ins.op_kind(i) {
            OpKind::Register => reg_name(ins.op_register(i))?.to_string(),
            OpKind::NearBranch64 => format!("0x{:x}", ins.near_branch_target()),
            OpKind::Immediate8 | OpKind::Immediate8_2nd => {
                format!("0x{:x}", ins.immediate(i) as u8)
            }
            OpKind::Immediate16 | OpKind::Immediate8to16 => {
                format!("0x{:x}", ins.immediate(i) as u16)
            }
            OpKind::Immediate32 | OpKind::Immediate8to32 => {
                format!("0x{:x}", ins.immediate(i) as u32)
            }
            OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
                format!("0x{:x}", ins.immediate(i))
            }
            OpKind::Memory => {
                let kw = match ins.memory_size().size() {
                    0 => "",
                    1 => "byte ptr ",
                    2 => "word ptr ",
                    4 => "dword ptr ",
                    8 => "qword ptr ",
                    16 => "xmmword ptr ",
                    _ => return None,
                };
                let mut m = String::new();
                if ins.is_ip_rel_memory_operand() {
                    m = format!("0x{:x}", ins.ip_rel_memory_address());
                } else {
                    let (b, x) = (ins.memory_base(), ins.memory_index());
                    if b != Register::None {
                        m += reg_name(b)?;
                    }
                    if x != Register::None {
                        if !m.is_empty() {
                            m.push('+');
                        }
                        m += reg_name(x)?;
                        if ins.memory_index_scale() > 1 || b == Register::None {
                            m += &format!("*{}", ins.memory_index_scale());
                        }
                    }
                    let d = ins.memory_displacement64();
                    if m.is_empty() {
                        m = format!("0x{d:x}");
                    } else if (d as i64) < 0 {
                        m += &format!("-0x{:x}", (d as i64).unsigned_abs());
                    } else if d != 0 {
                        m += &format!("+0x{d:x}");
                    }
                }
                let seg = match ins.segment_prefix() {
                    s @ (Register::FS | Register::GS) if ins.mnemonic() != Mnemonic::Lea => {
                        format!("{}:", format!("{s:?}").to_lowercase())
                    }
                    _ => String::new(),
                };
                format!("{kw}{seg}[{m}]")
            }
            _ => return None,
        };
        parts.push(s);
    }
    Some(parts.join(", "))
}

fn reg_name(r: Register) -> Option<&'static str> {
    const X: [&str; 16] = [
        "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
        "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
    ];
    if r.is_xmm() {
        return X.get(r.number()).copied();
    }
    const N64: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    const N32: [&str; 16] = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d",
        "r12d", "r13d", "r14d", "r15d",
    ];
    const N16: [&str; 16] = [
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w",
        "r13w", "r14w", "r15w",
    ];
    const N8: [&str; 16] = [
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
        "r13b", "r14b", "r15b",
    ];
    const H8: [&str; 4] = ["ah", "ch", "dh", "bh"];
    let (i, b, h) = gpr(r)?;
    Some(match (b, h) {
        (8, true) => H8[i as usize],
        (8, false) => N8[i as usize],
        (16, _) => N16[i as usize],
        (32, _) => N32[i as usize],
        _ => N64[i as usize],
    })
}
