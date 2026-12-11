//! Arch-neutral IR.
//!
//! A function is a map of blocks; a block is a list of instructions over guest registers and
//! block-local SSA temporaries, ended by one terminator. Guest registers are numbered
//! `0..=30` (general purpose), [`REG_SP`] and [`REG_NZCV`] (the packed condition flags,
//! bits 31..28 as in AArch64 PSTATE). Flags are explicit values: [`Op::SetFlags`] only records
//! the operands of the flag-producing operation and [`Op::ReadFlag`] reads them back, so a pass
//! can decide where (and whether) the flags are ever materialized. An x86-64 frontend maps its
//! own flag-producing instructions onto the same pair (adding kinds as needed).

pub use crate::fp::{eval_fp, FTy, FpOp};
use std::collections::BTreeMap;

pub type Temp = u32;
pub type BlockId = u32;

pub const REG_SP: u8 = 31;
pub const REG_NZCV: u8 = 32;
/// SIMD&FP register `v<n>` is two 64-bit IR registers: low half `REG_V0 + 2n`, high half
/// `REG_V0 + 2n + 1` (see [`vreg`]).
pub const REG_V0: u8 = 33;
pub const REG_FPCR: u8 = 97;
pub const REG_FPSR: u8 = 98;
/// 99 for AArch64; x86-64 also uses 68..=100 (upper ymm halves and the direction flag).
pub const NUM_REGS: usize = 101;

/// IR register of the low (`hi == false`) or high half of `v<n>`.
pub fn vreg(n: u32, hi: bool) -> u8 {
    REG_V0 + 2 * n as u8 + hi as u8
}

/// An operand: a temporary or a 64-bit constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Val {
    T(Temp),
    C(u64),
}

impl Val {
    pub fn konst(self) -> Option<u64> {
        match self {
            Val::C(c) => Some(c),
            Val::T(_) => None,
        }
    }
}

/// Operation width. 32-bit operations read the low 32 bits of their inputs and zero-extend
/// their result to 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum W {
    W32,
    W64,
}

impl W {
    pub fn bits(self) -> u32 {
        match self {
            W::W32 => 32,
            W::W64 => 64,
        }
    }
    pub fn mask(self) -> u64 {
        match self {
            W::W32 => 0xffff_ffff,
            W::W64 => u64::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    /// Shift amounts are taken modulo the width.
    Shl,
    Lshr,
    Ashr,
    Ror,
    Mul,
    UMulH,
    SMulH,
    /// Division by zero gives 0; signed MIN / -1 gives MIN.
    UDiv,
    SDiv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnOp {
    Not,
    Neg,
    /// Count leading zeros within the width (width when zero).
    Clz,
    /// Count leading sign bits (bits after the top bit equal to it).
    Cls,
    /// Reverse the bit order within the width.
    Rbit,
    /// Reverse the byte order within the width.
    Rev,
    /// Reverse the bytes within each 16-bit halfword.
    Rev16,
    /// Reverse the bytes within each 32-bit word.
    Rev32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagKind {
    /// Flags of `a + b`.
    Add,
    /// Flags of `a - b` (carry = no borrow, as on Arm).
    Sub,
    /// N and Z of `res`, C = V = 0.
    Logic,
    /// `a` already holds packed NZCV in bits 31..28.
    Raw,
    /// Flags of `a + b + carry` where the carry-in (0 or 1) is the `res` operand (ADCS; SBCS
    /// passes `!b`).
    Adc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagSel {
    N,
    Z,
    C,
    V,
    /// Packed NZCV (bits 31..28).
    Nzcv,
    /// An AArch64 condition code 0..=15, as 0 or 1.
    Cond(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallTarget {
    Direct(u64),
    Indirect(Val),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    ReadReg {
        dst: Temp,
        reg: u8,
    },
    WriteReg {
        reg: u8,
        v: Val,
    },
    Bin {
        dst: Temp,
        op: BinOp,
        w: W,
        a: Val,
        b: Val,
    },
    Un {
        dst: Temp,
        op: UnOp,
        w: W,
        a: Val,
    },
    /// Take the low `bits` of `a` and zero- or sign-extend to 64 bits.
    Ext {
        dst: Temp,
        a: Val,
        bits: u8,
        signed: bool,
    },
    Cmp {
        dst: Temp,
        op: CmpOp,
        w: W,
        a: Val,
        b: Val,
    },
    /// `c != 0 ? a : b`
    Select {
        dst: Temp,
        c: Val,
        a: Val,
        b: Val,
    },
    /// Little-endian load of `size` bytes, extended to 64 bits.
    Load {
        dst: Temp,
        addr: Val,
        size: u8,
        signed: bool,
    },
    Store {
        addr: Val,
        v: Val,
        size: u8,
    },
    /// Lazy flag definition: records the operands; writes REG_NZCV.
    SetFlags {
        kind: FlagKind,
        w: W,
        a: Val,
        b: Val,
        res: Val,
    },
    /// Reads REG_NZCV.
    ReadFlag {
        dst: Temp,
        f: FlagSel,
    },
    /// A flag computed straight from the operands of a known SetFlags (no register read).
    FlagOf {
        dst: Temp,
        f: FlagSel,
        kind: FlagKind,
        w: W,
        a: Val,
        b: Val,
        res: Val,
    },
    /// Call that returns here. The ABI decides which registers it reads and clobbers.
    Call {
        target: CallTarget,
    },
    /// Unknown instruction: runtime trap that may read and write any state.
    Unhandled {
        addr: u64,
        word: u32,
    },
    /// Floating-point operation on bit patterns (see [`FpOp`], [`FTy`] and [`eval_fp`]).
    Fp {
        dst: Temp,
        op: FpOp,
        ty: FTy,
        a: Val,
        b: Val,
        c: Val,
    },
}

impl Op {
    pub fn dst(&self) -> Option<Temp> {
        match *self {
            Op::ReadReg { dst, .. }
            | Op::Bin { dst, .. }
            | Op::Un { dst, .. }
            | Op::Ext { dst, .. }
            | Op::Cmp { dst, .. }
            | Op::Select { dst, .. }
            | Op::Load { dst, .. }
            | Op::ReadFlag { dst, .. }
            | Op::FlagOf { dst, .. }
            | Op::Fp { dst, .. } => Some(dst),
            _ => None,
        }
    }

    /// True for ops whose only effect is defining `dst` (removable when `dst` is unused).
    pub fn is_pure(&self) -> bool {
        self.dst().is_some()
    }

    pub fn vals_mut(&mut self) -> Vec<&mut Val> {
        match self {
            Op::ReadReg { .. } | Op::ReadFlag { .. } | Op::Unhandled { .. } => vec![],
            Op::WriteReg { v, .. } => vec![v],
            Op::Bin { a, b, .. } | Op::Cmp { a, b, .. } => vec![a, b],
            Op::Un { a, .. } | Op::Ext { a, .. } => vec![a],
            Op::Select { c, a, b, .. } => vec![c, a, b],
            Op::Fp { a, b, c, .. } => vec![a, b, c],
            Op::Load { addr, .. } => vec![addr],
            Op::Store { addr, v, .. } => vec![addr, v],
            Op::SetFlags { a, b, res, .. } | Op::FlagOf { a, b, res, .. } => vec![a, b, res],
            Op::Call { target } => match target {
                CallTarget::Indirect(v) => vec![v],
                CallTarget::Direct(_) => vec![],
            },
        }
    }

    pub fn vals(&self) -> Vec<Val> {
        let mut c = self.clone();
        let r: Vec<Val> = c.vals_mut().into_iter().map(|v| *v).collect();
        r
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inst {
    /// Guest address of the instruction this op came from.
    pub addr: u64,
    pub op: Op,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    Jump(BlockId),
    Br {
        c: Val,
        t: BlockId,
        f: BlockId,
    },
    /// Recovered jump table: compare the target address against each case; anything else
    /// goes to the runtime dispatcher and the function returns.
    Switch {
        v: Val,
        cases: Vec<(u64, BlockId)>,
    },
    Return,
    /// Unresolved indirect jump: runtime dispatch, then return.
    Dispatch(Val),
    /// Jump to another function: call it, then return.
    TailCall(u64),
}

impl Term {
    pub fn succs(&self) -> Vec<BlockId> {
        match self {
            Term::Jump(b) => vec![*b],
            Term::Br { t, f, .. } => vec![*t, *f],
            Term::Switch { cases, .. } => cases.iter().map(|c| c.1).collect(),
            _ => vec![],
        }
    }
    pub fn vals_mut(&mut self) -> Vec<&mut Val> {
        match self {
            Term::Br { c, .. } => vec![c],
            Term::Switch { v, .. } | Term::Dispatch(v) => vec![v],
            _ => vec![],
        }
    }
    pub fn vals(&self) -> Vec<Val> {
        let mut c = self.clone();
        let r: Vec<Val> = c.vals_mut().into_iter().map(|v| *v).collect();
        r
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Guest address of the block (for synthetic blocks, the external target).
    pub addr: u64,
    /// A stub made by the lifter for a branch that leaves the function.
    pub synthetic: bool,
    pub insts: Vec<Inst>,
    pub term: Term,
    /// Guest address of the instruction that produced the terminator.
    pub term_addr: u64,
}

impl Block {
    pub fn label(&self) -> String {
        if self.synthetic {
            format!("X_{:x}", self.addr)
        } else {
            format!("L_{:x}", self.addr)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Func {
    pub entry_addr: u64,
    pub name: String,
    pub entry: BlockId,
    pub blocks: BTreeMap<BlockId, Block>,
    pub next_temp: Temp,
    /// Guest address -> instruction text, for comments.
    pub asm: BTreeMap<u64, String>,
}

impl Func {
    pub fn op_count(&self) -> usize {
        self.blocks.values().map(|b| b.insts.len()).sum()
    }
    pub fn count_ops(&self, pred: impl Fn(&Op) -> bool) -> usize {
        self.blocks
            .values()
            .flat_map(|b| b.insts.iter())
            .filter(|i| pred(&i.op))
            .count()
    }
}

// ---------------------------------------------------------------- shared semantics
// The interpreter and the constant folder both use these, so folding is exact by construction.

pub fn sext(v: u64, bits: u32) -> u64 {
    if bits >= 64 {
        v
    } else {
        let s = 64 - bits;
        (((v << s) as i64) >> s) as u64
    }
}

pub fn zext(v: u64, bits: u32) -> u64 {
    if bits >= 64 {
        v
    } else {
        v & ((1u64 << bits) - 1)
    }
}

pub fn eval_bin(op: BinOp, w: W, a: u64, b: u64) -> u64 {
    let m = w.mask();
    let bits = w.bits() as u64;
    let (a, b) = (a & m, b & m);
    let r = match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::And => a & b,
        BinOp::Or => a | b,
        BinOp::Xor => a ^ b,
        BinOp::Shl => a << (b & (bits - 1)),
        BinOp::Lshr => a >> (b & (bits - 1)),
        BinOp::Ashr => (sext(a, bits as u32) as i64 >> (b & (bits - 1))) as u64,
        BinOp::Ror => {
            let s = b & (bits - 1);
            if s == 0 {
                a
            } else {
                (a >> s) | (a << (bits - s))
            }
        }
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::UMulH => match w {
            W::W64 => ((a as u128 * b as u128) >> 64) as u64,
            W::W32 => (a * b) >> 32,
        },
        BinOp::SMulH => match w {
            W::W64 => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64,
            W::W32 => ((a as u32 as i32 as i64 * b as u32 as i32 as i64) >> 32) as u64,
        },
        BinOp::UDiv => {
            if b == 0 {
                0
            } else {
                a / b
            }
        }
        BinOp::SDiv => {
            if b == 0 {
                0
            } else {
                match w {
                    W::W64 => (a as i64).wrapping_div(b as i64) as u64,
                    W::W32 => (a as u32 as i32).wrapping_div(b as u32 as i32) as u32 as u64,
                }
            }
        }
    };
    r & m
}

pub fn eval_un(op: UnOp, w: W, a: u64) -> u64 {
    match op {
        UnOp::Not => !a & w.mask(),
        UnOp::Neg => a.wrapping_neg() & w.mask(),
        UnOp::Clz => ((a & w.mask()).leading_zeros() - (64 - w.bits())) as u64,
        UnOp::Cls => {
            let y = ((a ^ (a << 1)) & w.mask()) | 1;
            (y.leading_zeros() - (64 - w.bits())) as u64
        }
        UnOp::Rbit => match w {
            W::W64 => a.reverse_bits(),
            W::W32 => (a as u32).reverse_bits() as u64,
        },
        UnOp::Rev => match w {
            W::W64 => a.swap_bytes(),
            W::W32 => (a as u32).swap_bytes() as u64,
        },
        UnOp::Rev16 => {
            (((a >> 8) & 0x00ff_00ff_00ff_00ff) | ((a & 0x00ff_00ff_00ff_00ff) << 8)) & w.mask()
        }
        UnOp::Rev32 => {
            let lo = (a as u32).swap_bytes() as u64;
            match w {
                W::W64 => lo | ((((a >> 32) as u32).swap_bytes() as u64) << 32),
                W::W32 => lo,
            }
        }
    }
}

pub fn eval_ext(a: u64, bits: u8, signed: bool) -> u64 {
    if signed {
        sext(a, bits as u32)
    } else {
        zext(a, bits as u32)
    }
}

pub fn eval_cmp(op: CmpOp, w: W, a: u64, b: u64) -> u64 {
    let (a, b) = (a & w.mask(), b & w.mask());
    let (sa, sb) = (sext(a, w.bits()) as i64, sext(b, w.bits()) as i64);
    (match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Ult => a < b,
        CmpOp::Ule => a <= b,
        CmpOp::Ugt => a > b,
        CmpOp::Uge => a >= b,
        CmpOp::Slt => sa < sb,
        CmpOp::Sle => sa <= sb,
        CmpOp::Sgt => sa > sb,
        CmpOp::Sge => sa >= sb,
    }) as u64
}

/// Packed NZCV (bits 31..28) of a recorded flag operation.
pub fn nzcv_of(kind: FlagKind, w: W, a: u64, b: u64, res: u64) -> u64 {
    let m = w.mask();
    let sign = 1u64 << (w.bits() - 1);
    let (a, b) = (a & m, b & m);
    let (r, c, v) = match kind {
        FlagKind::Raw => return a & 0xf000_0000,
        FlagKind::Add => {
            let r = a.wrapping_add(b) & m;
            (
                r,
                (a as u128 + b as u128) > m as u128,
                (a ^ r) & (b ^ r) & sign != 0,
            )
        }
        FlagKind::Sub => {
            let r = a.wrapping_sub(b) & m;
            (r, a >= b, (a ^ b) & (a ^ r) & sign != 0)
        }
        FlagKind::Logic => (res & m, false, false),
        FlagKind::Adc => {
            let cin = res & 1;
            let r = a.wrapping_add(b).wrapping_add(cin) & m;
            (
                r,
                (a as u128 + b as u128 + cin as u128) > m as u128,
                (a ^ r) & (b ^ r) & sign != 0,
            )
        }
    };
    ((r & sign != 0) as u64) << 31 | ((r == 0) as u64) << 30 | (c as u64) << 29 | (v as u64) << 28
}

/// AArch64 ConditionHolds().
pub fn cond_holds(nzcv: u64, cond: u8) -> bool {
    let n = nzcv >> 31 & 1 == 1;
    let z = nzcv >> 30 & 1 == 1;
    let c = nzcv >> 29 & 1 == 1;
    let v = nzcv >> 28 & 1 == 1;
    let r = match cond >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => !z && n == v,
        _ => true,
    };
    if cond & 1 == 1 && cond != 15 {
        !r
    } else {
        r
    }
}

pub fn flag_sel(nzcv: u64, f: FlagSel) -> u64 {
    match f {
        FlagSel::N => nzcv >> 31 & 1,
        FlagSel::Z => nzcv >> 30 & 1,
        FlagSel::C => nzcv >> 29 & 1,
        FlagSel::V => nzcv >> 28 & 1,
        FlagSel::Nzcv => nzcv & 0xf000_0000,
        FlagSel::Cond(c) => cond_holds(nzcv, c) as u64,
    }
}

pub const COND_NAMES: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
