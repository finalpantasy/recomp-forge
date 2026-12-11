//! p-code to recomp-lift IR.
//!
//! Value invariant: an IR value standing for a p-code value of `n <= 8` bytes is zero-extended
//! to 64 bits. Operations on 4- and 8-byte values map one-to-one onto `W32`/`W64` IR ops;
//! other sizes run at `W64` (sign-extending first where signedness matters) and mask after.
//!
//! Storage: registers live in IR registers (see [`crate::regmap`]); p-code temporaries are
//! SSA IR temporaries inside one straight-line segment, and go through a scratch IR register
//! only when an internal p-code branch makes them live across IR blocks.
//!
//! Control: `Branch(Jump)` to a constant becomes an IR jump (or a tail call when the target is
//! outside the function region), `Branch(Call)` an `Op::Call` followed by a jump to the next
//! instruction, `Branch(Return)` `Term::Return`, indirect jumps `Term::Dispatch`, internal
//! `PcodeBranch`/`PcodeLabel` become IR blocks. Delay slots arrive already inlined by the
//! Sleigh runtime (its `inst_next` is past the slot).
//!
//! Anything the IR cannot express (user-defined p-code ops, register-space pointers, values
//! wider than 8 bytes, float rounding ops, ...) makes the whole instruction fall back to
//! `Op::Unhandled { addr, word }`: the runtime's p-code interpreter helper executes that one
//! instruction (see the design note).

use crate::regmap::RegMap;
use crate::{Spec, UserOps};
use pcode::{BranchHint, Op as P, Value, VarNode};
use recomp_lift::ir::*;
use sleigh_runtime::Runtime;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

/// IR registers reserved at the top of the register file for p-code temporaries.
pub const SCRATCH: usize = 8;
pub const FIRST_SCRATCH: u8 = (NUM_REGS - SCRATCH) as u8;
/// Scratch register carrying an indirect target into the taken block of a conditional branch.
pub const TARGET_SCRATCH: u8 = (NUM_REGS - 1) as u8;

type R<T> = Result<T, String>;

pub fn mask(bytes: u8) -> u64 {
    if bytes >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * bytes as u32)) - 1
    }
}

// ------------------------------------------------------------------ opcode table

/// Every icicle p-code opcode: name, whether it is in scope (real instruction semantics rather
/// than an emulator-internal hook) and whether the translation handles it.
pub fn op_name(op: &P) -> &'static str {
    match op {
        P::Copy => "Copy",
        P::Select(_) => "Select",
        P::Subpiece(_) => "Subpiece",
        P::ZeroExtend => "ZeroExtend",
        P::SignExtend => "SignExtend",
        P::IntToFloat => "IntToFloat",
        P::UintToFloat => "UintToFloat",
        P::FloatToFloat => "FloatToFloat",
        P::FloatToInt => "FloatToInt",
        P::IntAdd => "IntAdd",
        P::IntSub => "IntSub",
        P::IntXor => "IntXor",
        P::IntOr => "IntOr",
        P::IntAnd => "IntAnd",
        P::IntMul => "IntMul",
        P::IntDiv => "IntDiv",
        P::IntSignedDiv => "IntSignedDiv",
        P::IntRem => "IntRem",
        P::IntSignedRem => "IntSignedRem",
        P::IntLeft => "IntLeft",
        P::IntRotateLeft => "IntRotateLeft",
        P::IntRight => "IntRight",
        P::IntSignedRight => "IntSignedRight",
        P::IntRotateRight => "IntRotateRight",
        P::IntEqual => "IntEqual",
        P::IntNotEqual => "IntNotEqual",
        P::IntLess => "IntLess",
        P::IntSignedLess => "IntSignedLess",
        P::IntLessEqual => "IntLessEqual",
        P::IntSignedLessEqual => "IntSignedLessEqual",
        P::IntCarry => "IntCarry",
        P::IntSignedCarry => "IntSignedCarry",
        P::IntSignedBorrow => "IntSignedBorrow",
        P::IntNot => "IntNot",
        P::IntNegate => "IntNegate",
        P::IntCountOnes => "IntCountOnes",
        P::IntCountLeadingZeroes => "IntCountLeadingZeroes",
        P::BoolAnd => "BoolAnd",
        P::BoolOr => "BoolOr",
        P::BoolXor => "BoolXor",
        P::BoolNot => "BoolNot",
        P::FloatAdd => "FloatAdd",
        P::FloatSub => "FloatSub",
        P::FloatMul => "FloatMul",
        P::FloatDiv => "FloatDiv",
        P::FloatNegate => "FloatNegate",
        P::FloatAbs => "FloatAbs",
        P::FloatSqrt => "FloatSqrt",
        P::FloatCeil => "FloatCeil",
        P::FloatFloor => "FloatFloor",
        P::FloatRound => "FloatRound",
        P::FloatIsNan => "FloatIsNan",
        P::FloatEqual => "FloatEqual",
        P::FloatNotEqual => "FloatNotEqual",
        P::FloatLess => "FloatLess",
        P::FloatLessEqual => "FloatLessEqual",
        P::Load(_) => "Load",
        P::Store(_) => "Store",
        P::Branch(BranchHint::Jump) => "Branch",
        P::Branch(BranchHint::Call) => "Call",
        P::Branch(BranchHint::Return) => "Return",
        P::PcodeBranch(_) => "PcodeBranch",
        P::PcodeLabel(_) => "PcodeLabel",
        P::MultiEqual => "MultiEqual",
        P::Indirect => "Indirect",
        P::Arg(_) => "Arg",
        P::PcodeOp(_) => "PcodeOp",
        P::Hook(_) => "Hook",
        P::HookIf(_) => "HookIf",
        P::TracerLoad(_) => "TracerLoad",
        P::TracerStore(_) => "TracerStore",
        P::UncheckedTracerLoad(..) => "UncheckedTracerLoad",
        P::UncheckedTracerStore(..) => "UncheckedTracerStore",
        P::Exception => "Exception",
        P::InstructionMarker => "InstructionMarker",
        P::Invalid => "Invalid",
    }
}

/// (opcode, handled, why not). Emulator-internal opcodes (hooks, tracers, SSA-only forms) are
/// listed with "out of scope": the Sleigh runtime never emits them for instruction semantics.
pub const OPCODES: &[(&str, bool, &str)] = &[
    ("Copy", true, ""),
    ("Select", true, ""),
    ("Subpiece", true, ""),
    ("ZeroExtend", true, ""),
    ("SignExtend", true, ""),
    ("IntToFloat", true, "4/8-byte floats"),
    ("UintToFloat", true, "4/8-byte floats"),
    ("FloatToFloat", true, "4<->8 bytes"),
    ("FloatToInt", true, "4/8-byte results"),
    ("IntAdd", true, ""),
    ("IntSub", true, ""),
    ("IntXor", true, ""),
    ("IntOr", true, ""),
    ("IntAnd", true, ""),
    ("IntMul", true, ""),
    ("IntDiv", true, ""),
    ("IntSignedDiv", true, ""),
    ("IntRem", true, ""),
    ("IntSignedRem", true, ""),
    ("IntLeft", true, ""),
    ("IntRotateLeft", true, ""),
    ("IntRight", true, ""),
    ("IntSignedRight", true, ""),
    ("IntRotateRight", true, ""),
    ("IntEqual", true, ""),
    ("IntNotEqual", true, ""),
    ("IntLess", true, ""),
    ("IntSignedLess", true, ""),
    ("IntLessEqual", true, ""),
    ("IntSignedLessEqual", true, ""),
    ("IntCarry", true, ""),
    ("IntSignedCarry", true, ""),
    ("IntSignedBorrow", true, ""),
    ("IntNot", true, ""),
    ("IntNegate", true, ""),
    ("IntCountOnes", true, "SWAR expansion"),
    ("IntCountLeadingZeroes", true, ""),
    ("BoolAnd", true, ""),
    ("BoolOr", true, ""),
    ("BoolXor", true, ""),
    ("BoolNot", true, ""),
    ("FloatAdd", true, ""),
    ("FloatSub", true, ""),
    ("FloatMul", true, ""),
    ("FloatDiv", true, ""),
    ("FloatNegate", true, "sign-bit xor"),
    ("FloatAbs", true, "sign-bit clear"),
    ("FloatSqrt", true, ""),
    ("FloatCeil", false, "no IR round-to-integral op"),
    ("FloatFloor", false, "no IR round-to-integral op"),
    ("FloatRound", false, "no IR round-to-integral op"),
    ("FloatIsNan", true, "FCMP unordered"),
    ("FloatEqual", true, "FCMP"),
    ("FloatNotEqual", true, "FCMP"),
    ("FloatLess", true, "FCMP"),
    ("FloatLessEqual", true, "FCMP"),
    ("Load", true, "RAM space; register-space pointers fall back"),
    ("Store", true, "RAM space; register-space pointers fall back"),
    ("Branch", true, ""),
    ("Call", true, ""),
    ("Return", true, ""),
    ("PcodeBranch", true, ""),
    ("PcodeLabel", true, ""),
    ("Arg", false, "user-op argument: no IR helper-call op"),
    ("PcodeOp", false, "user-defined op (CALLOTHER): no IR helper-call op"),
    ("Exception", false, "no IR trap-with-code op"),
    ("InstructionMarker", true, "ignored"),
    ("Invalid", false, "undecodable"),
    ("MultiEqual", false, "out of scope (SSA only)"),
    ("Indirect", false, "out of scope (SSA only)"),
    ("Hook", false, "out of scope (emulator hook)"),
    ("HookIf", false, "out of scope (emulator hook)"),
    ("TracerLoad", false, "out of scope (emulator tracer)"),
    ("TracerStore", false, "out of scope (emulator tracer)"),
    ("UncheckedTracerLoad", false, "out of scope (emulator tracer)"),
    ("UncheckedTracerStore", false, "out of scope (emulator tracer)"),
];

// ------------------------------------------------------------------ one instruction

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LTarget {
    Local(usize),
    Addr(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LTerm {
    Jump(LTarget),
    Br(Val, LTarget, LTarget),
    Return,
    Dispatch(Val),
}

#[derive(Clone, Debug, Default)]
pub struct LBlock {
    pub ops: Vec<Op>,
    pub term: Option<LTerm>,
}

/// IR for one guest instruction: block 0 is its entry.
#[derive(Clone, Debug, Default)]
pub struct Lowered {
    pub blocks: Vec<LBlock>,
}

#[derive(Clone, Copy)]
enum Cell {
    Reg(u8, u8),
    Local((i16, u8)),
    Global(u8),
}

enum Cond {
    Always,
    Never,
    If(Val),
}

struct Lower<'a> {
    spec: &'a Spec,
    userops: &'a UserOps,
    regs: &'a mut RegMap,
    next_temp: &'a mut Temp,
    blocks: Vec<LBlock>,
    cur: usize,
    labels: HashMap<u16, usize>,
    local: HashMap<(i16, u8), Val>,
    global: HashMap<(i16, u8), u8>,
    next: u64,
}

pub fn userop_name(spec: &Spec, id: u16) -> String {
    spec.sleigh.get_user_ops().nth(id as usize).unwrap_or("?").to_string()
}

fn key(v: VarNode) -> (i16, u8) {
    (v.id, v.offset / 8)
}

/// p-code temporaries with bytes read in a straight-line segment (after the first) before that
/// segment wrote them: those must survive an IR block boundary.
fn global_temps(insts: &[pcode::Instruction]) -> Vec<(i16, u8)> {
    let mut written: HashMap<(i16, u8), u8> = HashMap::new();
    let mut globals: Vec<(i16, u8)> = Vec::new();
    let mut seg = 0;
    let bytes = |v: VarNode| -> u8 {
        let lo = v.offset % 8;
        let n = v.size.min(8 - lo);
        (((1u16 << n) - 1) << lo) as u8
    };
    let mut note = |v: VarNode, written: &HashMap<(i16, u8), u8>, seg: usize| {
        let k = key(v);
        let have = written.get(&k).copied().unwrap_or(0);
        if seg > 0 && bytes(v) & !have != 0 && !globals.contains(&k) {
            globals.push(k);
        }
    };
    for ins in insts {
        if let P::PcodeLabel(_) = ins.op {
            written.clear();
            seg += 1;
            continue;
        }
        for v in ins.inputs.get() {
            if let Value::Var(v) = v {
                if v.is_temp() {
                    note(v, &written, seg);
                }
            }
        }
        if let P::Select(id) = ins.op {
            if id < 0 {
                note(VarNode::new(id, 1), &written, seg);
            }
        }
        let o = ins.output;
        if o.is_temp() {
            *written.entry(key(o)).or_default() |= bytes(o);
        }
        if matches!(ins.op, P::Branch(_) | P::PcodeBranch(_)) {
            written.clear();
            seg += 1;
        }
    }
    globals
}

impl<'a> Lower<'a> {
    fn tmp(&mut self) -> Temp {
        let t = *self.next_temp;
        *self.next_temp += 1;
        t
    }
    fn push(&mut self, op: Op) {
        self.blocks[self.cur].ops.push(op);
    }
    fn bin(&mut self, op: BinOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.tmp();
        self.push(Op::Bin { dst, op, w, a, b });
        Val::T(dst)
    }
    fn un(&mut self, op: UnOp, w: W, a: Val) -> Val {
        let dst = self.tmp();
        self.push(Op::Un { dst, op, w, a });
        Val::T(dst)
    }
    fn ext(&mut self, a: Val, bytes: u8, signed: bool) -> Val {
        if bytes >= 8 {
            return a;
        }
        let dst = self.tmp();
        self.push(Op::Ext {
            dst,
            a,
            bits: 8 * bytes,
            signed,
        });
        Val::T(dst)
    }
    fn cmp(&mut self, op: CmpOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.tmp();
        self.push(Op::Cmp { dst, op, w, a, b });
        Val::T(dst)
    }
    fn select(&mut self, c: Val, a: Val, b: Val) -> Val {
        let dst = self.tmp();
        self.push(Op::Select { dst, c, a, b });
        Val::T(dst)
    }
    fn fp(&mut self, op: FpOp, ty: FTy, a: Val, b: Val) -> Val {
        let dst = self.tmp();
        self.push(Op::Fp {
            dst,
            op,
            ty,
            a,
            b,
            c: Val::C(0),
        });
        Val::T(dst)
    }
    /// Re-establish the zero-extension invariant after a `w`-wide op on an `n`-byte value.
    fn fix(&mut self, v: Val, n: u8) -> Val {
        if n == 4 || n >= 8 {
            v
        } else {
            self.ext(v, n, false)
        }
    }
    fn new_block(&mut self) -> usize {
        self.blocks.push(LBlock::default());
        self.blocks.len() - 1
    }
    fn switch_to(&mut self, b: usize) {
        self.cur = b;
        self.local.clear();
    }
    fn set_term(&mut self, t: LTerm) {
        if self.blocks[self.cur].term.is_none() {
            self.blocks[self.cur].term = Some(t);
        }
    }
    fn label(&mut self, l: u16) -> usize {
        if let Some(&b) = self.labels.get(&l) {
            return b;
        }
        let b = self.new_block();
        self.labels.insert(l, b);
        b
    }

    fn cell(&mut self, v: VarNode) -> R<(Cell, u8)> {
        let k = key(v);
        if v.is_temp() {
            let inoff = Self::check(v)?;
            return Ok((
                match self.global.get(&k) {
                    Some(&r) => Cell::Global(r),
                    None => Cell::Local(k),
                },
                inoff,
            ));
        }
        if v.is_invalid() {
            return Err("invalid varnode".into());
        }
        let l = self.regs.locate(self.spec, v)?;
        Ok((Cell::Reg(l.ir, l.width), l.inoff))
    }

    fn check(v: VarNode) -> R<u8> {
        if v.size == 0 || v.size > 8 || v.offset % 8 + v.size > 8 {
            return Err(format!("varnode wider than 8 bytes or straddling a chunk ({} bytes)", v.size));
        }
        Ok(v.offset % 8)
    }

    fn raw(&mut self, c: Cell) -> Val {
        match c {
            Cell::Reg(r, _) | Cell::Global(r) => {
                let dst = self.tmp();
                self.push(Op::ReadReg { dst, reg: r });
                Val::T(dst)
            }
            Cell::Local(k) => self.local.get(&k).copied().unwrap_or(Val::C(0)),
        }
    }

    fn read_var(&mut self, v: VarNode) -> R<Val> {
        let (c, inoff) = self.cell(v)?;
        let mut x = self.raw(c);
        if inoff > 0 {
            x = self.bin(BinOp::Lshr, W::W64, x, Val::C(8 * inoff as u64));
        }
        let full_width = match c {
            Cell::Reg(_, w) => inoff == 0 && v.size >= w && w == 8,
            _ => false,
        };
        if v.size < 8 && !full_width {
            x = self.ext(x, v.size, false);
        }
        Ok(x)
    }

    fn read(&mut self, v: Value) -> R<Val> {
        match v {
            Value::Const(c, n) => {
                if n > 8 {
                    return Err("constant wider than 8 bytes".into());
                }
                Ok(Val::C(c & mask(n)))
            }
            Value::Var(v) => self.read_var(v),
        }
    }

    fn write_var(&mut self, v: VarNode, x: Val) -> R<()> {
        let (c, inoff) = self.cell(v)?;
        let width = match c {
            Cell::Reg(_, w) => w,
            _ => 8,
        };
        let nv = if inoff == 0 && v.size >= width {
            x
        } else {
            let old = self.raw(c);
            let m = !(mask(v.size) << (8 * inoff as u32));
            let kept = self.bin(BinOp::And, W::W64, old, Val::C(m));
            let sh = if inoff > 0 {
                self.bin(BinOp::Shl, W::W64, x, Val::C(8 * inoff as u64))
            } else {
                x
            };
            self.bin(BinOp::Or, W::W64, kept, sh)
        };
        match c {
            Cell::Reg(r, _) | Cell::Global(r) => self.push(Op::WriteReg { reg: r, v: nv }),
            Cell::Local(k) => {
                self.local.insert(k, nv);
            }
        }
        Ok(())
    }

    fn cond(&mut self, v: Value) -> R<Cond> {
        Ok(match v {
            Value::Const(c, n) if c & mask(n) != 0 => Cond::Always,
            Value::Const(..) => Cond::Never,
            Value::Var(_) => Cond::If(self.read(v)?),
        })
    }

    fn w(n: u8) -> W {
        if n <= 4 {
            W::W32
        } else {
            W::W64
        }
    }

    fn sx(&mut self, a: Val, n: u8) -> Val {
        if n >= 8 {
            a
        } else {
            self.ext(a, n, true)
        }
    }

    fn fty(n: u8) -> R<FTy> {
        match n {
            4 => Ok(FTy::S),
            8 => Ok(FTy::D),
            _ => Err(format!("{n}-byte float")),
        }
    }

    /// Value of one flag bit of an FCMP result (bit 31 N, 30 Z, 29 C, 28 V).
    fn fcmp_bit(&mut self, a: Val, b: Val, ty: FTy, bit: u64) -> Val {
        let f = self.fp(FpOp::Cmp, ty, a, b);
        let s = self.bin(BinOp::Lshr, W::W64, f, Val::C(bit));
        self.bin(BinOp::And, W::W64, s, Val::C(1))
    }

    fn popcount(&mut self, x: Val) -> Val {
        let w = W::W64;
        let t1 = self.bin(BinOp::Lshr, w, x, Val::C(1));
        let t1 = self.bin(BinOp::And, w, t1, Val::C(0x5555_5555_5555_5555));
        let x = self.bin(BinOp::Sub, w, x, t1);
        let a = self.bin(BinOp::And, w, x, Val::C(0x3333_3333_3333_3333));
        let b = self.bin(BinOp::Lshr, w, x, Val::C(2));
        let b = self.bin(BinOp::And, w, b, Val::C(0x3333_3333_3333_3333));
        let x = self.bin(BinOp::Add, w, a, b);
        let c = self.bin(BinOp::Lshr, w, x, Val::C(4));
        let x = self.bin(BinOp::Add, w, x, c);
        let x = self.bin(BinOp::And, w, x, Val::C(0x0f0f_0f0f_0f0f_0f0f));
        let x = self.bin(BinOp::Mul, w, x, Val::C(0x0101_0101_0101_0101));
        self.bin(BinOp::Lshr, w, x, Val::C(56))
    }

    fn shift(&mut self, op: &P, a: Val, b: Val, n: u8) -> Val {
        let bits = 8 * n as u64;
        if let P::IntRotateLeft | P::IntRotateRight = op {
            let left = matches!(op, P::IntRotateLeft);
            if n == 4 || n == 8 {
                let w = Self::w(n);
                let amt = if left { self.un(UnOp::Neg, W::W64, b) } else { b };
                return self.bin(BinOp::Ror, w, a, amt);
            }
            let k = self.bin(BinOp::And, W::W64, b, Val::C(bits - 1));
            let kc = self.bin(BinOp::Sub, W::W64, Val::C(bits), k);
            let (l, r) = if left { (k, kc) } else { (kc, k) };
            let x = self.bin(BinOp::Shl, W::W64, a, l);
            let y = self.bin(BinOp::Lshr, W::W64, a, r);
            let z = self.bin(BinOp::Or, W::W64, x, y);
            return self.fix_any(z, n);
        }
        let in_range = match b {
            Val::C(c) => Some(c < bits),
            _ => None,
        };
        match op {
            P::IntSignedRight => {
                let sa = self.sx(a, n);
                let amt = match in_range {
                    Some(true) => b,
                    Some(false) => Val::C(63),
                    None => {
                        let c = self.cmp(CmpOp::Ult, W::W64, b, Val::C(bits));
                        self.select(c, b, Val::C(63))
                    }
                };
                let r = self.bin(BinOp::Ashr, W::W64, sa, amt);
                self.fix_any(r, n)
            }
            _ => {
                let bop = if matches!(op, P::IntLeft) {
                    BinOp::Shl
                } else {
                    BinOp::Lshr
                };
                match in_range {
                    Some(false) => Val::C(0),
                    Some(true) => {
                        let r = self.bin(bop, W::W64, a, b);
                        self.fix_any(r, n)
                    }
                    None => {
                        let r = self.bin(bop, W::W64, a, b);
                        let r = self.fix_any(r, n);
                        let c = self.cmp(CmpOp::Ult, W::W64, b, Val::C(bits));
                        self.select(c, r, Val::C(0))
                    }
                }
            }
        }
    }

    fn load(&mut self, addr: Val, n: u8) -> R<Val> {
        if !matches!(n, 1 | 2 | 4 | 8) {
            return Err(format!("{n}-byte load"));
        }
        let dst = self.tmp();
        self.push(Op::Load {
            dst,
            addr,
            size: n,
            signed: false,
        });
        Ok(if self.spec.big_endian {
            self.swap(Val::T(dst), n)
        } else {
            Val::T(dst)
        })
    }

    fn swap(&mut self, v: Val, n: u8) -> Val {
        match n {
            2 => self.un(UnOp::Rev16, W::W32, v),
            4 => self.un(UnOp::Rev, W::W32, v),
            8 => self.un(UnOp::Rev, W::W64, v),
            _ => v,
        }
    }

    fn op(&mut self, ins: &pcode::Instruction) -> R<()> {
        let [a, b] = ins.inputs.get();
        let out = ins.output;
        let so = out.size;
        let sa = a.size();
        let op = ins.op;
        let result: Val = match op {
            P::InstructionMarker => return Ok(()),
            P::PcodeLabel(l) => {
                let lb = self.label(l);
                self.set_term(LTerm::Jump(LTarget::Local(lb)));
                self.switch_to(lb);
                return Ok(());
            }
            P::PcodeBranch(l) => {
                let lb = self.label(l);
                match self.cond(a)? {
                    Cond::Never => {}
                    Cond::Always => {
                        self.set_term(LTerm::Jump(LTarget::Local(lb)));
                        let d = self.new_block();
                        self.switch_to(d);
                    }
                    Cond::If(c) => {
                        let f = self.new_block();
                        self.set_term(LTerm::Br(c, LTarget::Local(lb), LTarget::Local(f)));
                        self.switch_to(f);
                    }
                }
                return Ok(());
            }
            P::Branch(hint) => {
                let c = self.cond(a)?;
                if let Cond::Never = c {
                    return Ok(());
                }
                // Target value first, in the current block.
                let tgt: Result<u64, Val> = match b {
                    Value::Const(t, _) => Ok(t),
                    Value::Var(_) => Err(self.read(b)?),
                };
                let fall = if let Cond::If(cv) = c {
                    let tgt_local = match (hint, tgt) {
                        (BranchHint::Jump, Ok(t)) => Some(LTarget::Addr(t)),
                        _ => None,
                    };
                    let f = self.new_block();
                    if let Some(t) = tgt_local {
                        self.set_term(LTerm::Br(cv, t, LTarget::Local(f)));
                        self.switch_to(f);
                        return Ok(());
                    }
                    if let Err(v) = tgt {
                        self.push(Op::WriteReg {
                            reg: TARGET_SCRATCH,
                            v,
                        });
                    }
                    let tb = self.new_block();
                    self.set_term(LTerm::Br(cv, LTarget::Local(tb), LTarget::Local(f)));
                    self.switch_to(tb);
                    Some(f)
                } else {
                    None
                };
                let tgt = match tgt {
                    Ok(t) => Ok(t),
                    Err(v) if fall.is_some() => {
                        let _ = v;
                        let dst = self.tmp();
                        self.push(Op::ReadReg {
                            dst,
                            reg: TARGET_SCRATCH,
                        });
                        Err(Val::T(dst))
                    }
                    Err(v) => Err(v),
                };
                match hint {
                    BranchHint::Call => {
                        let target = match tgt {
                            Ok(t) => CallTarget::Direct(t),
                            Err(v) => CallTarget::Indirect(v),
                        };
                        self.push(Op::Call { target });
                        self.set_term(LTerm::Jump(LTarget::Addr(self.next)));
                    }
                    BranchHint::Return => self.set_term(LTerm::Return),
                    BranchHint::Jump => match tgt {
                        Ok(t) => self.set_term(LTerm::Jump(LTarget::Addr(t))),
                        Err(v) => self.set_term(LTerm::Dispatch(v)),
                    },
                }
                let nb = match fall {
                    Some(f) => f,
                    None => self.new_block(),
                };
                self.switch_to(nb);
                return Ok(());
            }
            P::Store(space) => {
                if space != pcode::RAM_SPACE {
                    return Err("store to a non-RAM space".into());
                }
                let n = b.size();
                if !matches!(n, 1 | 2 | 4 | 8) {
                    return Err(format!("{n}-byte store"));
                }
                let addr = self.read(a)?;
                let mut v = self.read(b)?;
                if self.spec.big_endian {
                    v = self.swap(v, n);
                }
                self.push(Op::Store { addr, v, size: n });
                return Ok(());
            }
            P::Load(space) => {
                if space != pcode::RAM_SPACE {
                    return Err("load from a non-RAM space".into());
                }
                let addr = self.read(a)?;
                self.load(addr, so)?
            }
            P::Copy | P::ZeroExtend => {
                let x = self.read(a)?;
                if so < sa {
                    self.ext(x, so, false)
                } else {
                    x
                }
            }
            P::SignExtend => {
                let x = self.read(a)?;
                let s = self.sx(x, sa);
                self.fix_any(s, so)
            }
            P::Subpiece(off) => {
                let x = self.read(a)?;
                let s = if off > 0 {
                    self.bin(BinOp::Lshr, W::W64, x, Val::C(8 * off as u64))
                } else {
                    x
                };
                self.fix_any(s, so)
            }
            P::Select(id) => {
                let c = self.read_var(VarNode::new(id, 1))?;
                let x = self.read(a)?;
                let y = self.read(b)?;
                self.select(c, x, y)
            }
            P::IntAdd | P::IntSub | P::IntMul | P::IntAnd | P::IntOr | P::IntXor => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let bop = match op {
                    P::IntAdd => BinOp::Add,
                    P::IntSub => BinOp::Sub,
                    P::IntMul => BinOp::Mul,
                    P::IntAnd => BinOp::And,
                    P::IntOr => BinOp::Or,
                    _ => BinOp::Xor,
                };
                let r = self.bin(bop, Self::w(so), x, y);
                self.fix(r, so)
            }
            P::BoolAnd | P::BoolOr | P::BoolXor => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let bop = match op {
                    P::BoolAnd => BinOp::And,
                    P::BoolOr => BinOp::Or,
                    _ => BinOp::Xor,
                };
                let r = self.bin(bop, W::W64, x, y);
                self.cmp(CmpOp::Ne, W::W64, r, Val::C(0))
            }
            P::BoolNot => {
                let x = self.read(a)?;
                self.cmp(CmpOp::Eq, W::W64, x, Val::C(0))
            }
            P::Arg(_) => return Ok(()),
            P::PcodeOp(id) => {
                if self.userops.zero.contains(&id) && !out.is_invalid() {
                    Val::C(0)
                } else if self.userops.nop.contains(&id) && out.is_invalid() {
                    return Ok(());
                } else {
                    return Err(format!("user op {}", userop_name(self.spec, id)));
                }
            }
            P::IntNot | P::IntNegate => {
                let x = self.read(a)?;
                let u = if matches!(op, P::IntNot) { UnOp::Not } else { UnOp::Neg };
                let r = self.un(u, Self::w(so), x);
                self.fix(r, so)
            }
            P::IntDiv | P::IntRem => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let w = Self::w(sa);
                let q = self.bin(BinOp::UDiv, w, x, y);
                if matches!(op, P::IntDiv) {
                    q
                } else {
                    let m = self.bin(BinOp::Mul, w, q, y);
                    let r = self.bin(BinOp::Sub, w, x, m);
                    self.fix(r, sa)
                }
            }
            P::IntSignedDiv | P::IntSignedRem => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let (w, x, y) = if sa == 4 || sa == 8 {
                    (Self::w(sa), x, y)
                } else {
                    let x = self.sx(x, sa);
                    let y = self.sx(y, sa);
                    (W::W64, x, y)
                };
                let q = self.bin(BinOp::SDiv, w, x, y);
                let r = if matches!(op, P::IntSignedDiv) {
                    q
                } else {
                    let m = self.bin(BinOp::Mul, w, q, y);
                    self.bin(BinOp::Sub, w, x, m)
                };
                self.fix_any(r, sa)
            }
            P::IntLeft | P::IntRight | P::IntSignedRight | P::IntRotateLeft | P::IntRotateRight => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                self.shift(&op, x, y, so)
            }
            P::IntEqual | P::IntNotEqual | P::IntLess | P::IntLessEqual => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let c = match op {
                    P::IntEqual => CmpOp::Eq,
                    P::IntNotEqual => CmpOp::Ne,
                    P::IntLess => CmpOp::Ult,
                    _ => CmpOp::Ule,
                };
                self.cmp(c, W::W64, x, y)
            }
            P::IntSignedLess | P::IntSignedLessEqual => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let (w, x, y) = if sa == 4 || sa == 8 {
                    (Self::w(sa), x, y)
                } else {
                    let x = self.sx(x, sa);
                    let y = self.sx(y, sa);
                    (W::W64, x, y)
                };
                let c = if matches!(op, P::IntSignedLess) {
                    CmpOp::Slt
                } else {
                    CmpOp::Sle
                };
                self.cmp(c, w, x, y)
            }
            P::IntCarry => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                if sa >= 8 {
                    let s = self.bin(BinOp::Add, W::W64, x, y);
                    self.cmp(CmpOp::Ult, W::W64, s, x)
                } else {
                    let s = self.bin(BinOp::Add, W::W64, x, y);
                    let s = self.bin(BinOp::Lshr, W::W64, s, Val::C(8 * sa as u64));
                    self.bin(BinOp::And, W::W64, s, Val::C(1))
                }
            }
            P::IntSignedCarry | P::IntSignedBorrow => {
                let x = self.read(a)?;
                let y = self.read(b)?;
                let add = matches!(op, P::IntSignedCarry);
                let r = self.bin(
                    if add { BinOp::Add } else { BinOp::Sub },
                    W::W64,
                    x,
                    y,
                );
                let xr = self.bin(BinOp::Xor, W::W64, x, r);
                let other = if add {
                    self.bin(BinOp::Xor, W::W64, y, r)
                } else {
                    self.bin(BinOp::Xor, W::W64, x, y)
                };
                let both = self.bin(BinOp::And, W::W64, xr, other);
                let s = self.bin(BinOp::Lshr, W::W64, both, Val::C(8 * sa as u64 - 1));
                self.bin(BinOp::And, W::W64, s, Val::C(1))
            }
            P::IntCountOnes => {
                let x = self.read(a)?;
                let r = self.popcount(x);
                self.fix_any(r, so)
            }
            P::IntCountLeadingZeroes => {
                let x = self.read(a)?;
                let r = match sa {
                    4 => self.un(UnOp::Clz, W::W32, x),
                    8 => self.un(UnOp::Clz, W::W64, x),
                    n => {
                        let c = self.un(UnOp::Clz, W::W64, x);
                        self.bin(BinOp::Sub, W::W64, c, Val::C(64 - 8 * n as u64))
                    }
                };
                self.fix_any(r, so)
            }
            P::FloatAdd | P::FloatSub | P::FloatMul | P::FloatDiv => {
                let ty = Self::fty(so)?;
                let x = self.read(a)?;
                let y = self.read(b)?;
                let f = match op {
                    P::FloatAdd => FpOp::Add,
                    P::FloatSub => FpOp::Sub,
                    P::FloatMul => FpOp::Mul,
                    _ => FpOp::Div,
                };
                self.fp(f, ty, x, y)
            }
            P::FloatSqrt => {
                let ty = Self::fty(so)?;
                let x = self.read(a)?;
                self.fp(FpOp::Sqrt, ty, x, Val::C(0))
            }
            P::FloatNegate | P::FloatAbs => {
                Self::fty(so)?;
                let x = self.read(a)?;
                let sign = 1u64 << (8 * so as u32 - 1);
                if matches!(op, P::FloatNegate) {
                    self.bin(BinOp::Xor, W::W64, x, Val::C(sign))
                } else {
                    self.bin(BinOp::And, W::W64, x, Val::C(!sign))
                }
            }
            P::FloatEqual | P::FloatNotEqual | P::FloatLess | P::FloatLessEqual | P::FloatIsNan => {
                let ty = Self::fty(sa)?;
                let x = self.read(a)?;
                let y = if matches!(op, P::FloatIsNan) {
                    x
                } else {
                    self.read(b)?
                };
                match op {
                    P::FloatEqual => self.fcmp_bit(x, y, ty, 30),
                    P::FloatNotEqual => {
                        let z = self.fcmp_bit(x, y, ty, 30);
                        self.bin(BinOp::Xor, W::W64, z, Val::C(1))
                    }
                    P::FloatLess => self.fcmp_bit(x, y, ty, 31),
                    P::FloatIsNan => self.fcmp_bit(x, y, ty, 28),
                    _ => {
                        let n = self.fcmp_bit(x, y, ty, 31);
                        let z = self.fcmp_bit(x, y, ty, 30);
                        self.bin(BinOp::Or, W::W64, n, z)
                    }
                }
            }
            P::IntToFloat | P::UintToFloat => {
                let ty = Self::fty(so)?;
                let signed = matches!(op, P::IntToFloat);
                let x = self.read(a)?;
                let (x, bits) = match sa {
                    4 => (x, 32),
                    8 => (x, 64),
                    n if n < 8 => (if signed { self.sx(x, n) } else { x }, 64),
                    n => return Err(format!("{n}-byte int to float")),
                };
                self.fp(FpOp::FromInt { bits, signed }, ty, x, Val::C(0))
            }
            P::FloatToInt => {
                let ty = Self::fty(sa)?;
                if so != 4 && so != 8 {
                    return Err(format!("float to {so}-byte int"));
                }
                let x = self.read(a)?;
                self.fp(
                    FpOp::ToInt {
                        bits: 8 * so,
                        signed: true,
                    },
                    ty,
                    x,
                    Val::C(0),
                )
            }
            P::FloatToFloat => {
                let ty = Self::fty(so)?;
                Self::fty(sa)?;
                let x = self.read(a)?;
                if sa == so {
                    x
                } else {
                    self.fp(FpOp::Cvt, ty, x, Val::C(0))
                }
            }
            other => return Err(format!("unsupported p-code op {}", op_name(&other))),
        };
        self.write_var(out, result)
    }

    /// Mask a W64 result to `n` bytes (any n).
    fn fix_any(&mut self, v: Val, n: u8) -> Val {
        if n >= 8 {
            v
        } else {
            self.ext(v, n, false)
        }
    }
}

/// Translate one instruction's p-code. `next` is the address after the instruction (and its
/// delay slot).
pub fn lower_insn(
    spec: &Spec,
    userops: &UserOps,
    regs: &mut RegMap,
    next_temp: &mut Temp,
    insts: &[pcode::Instruction],
    next: u64,
) -> R<Lowered> {
    // Cheap reject first: opcodes that never translate.
    for ins in insts {
        if let P::PcodeOp(id) = ins.op {
            if !userops.nop.contains(&id) && !userops.zero.contains(&id) {
                return Err(format!("user op {}", userop_name(spec, id)));
            }
        }
        if matches!(
            ins.op,
            P::Exception
                | P::Invalid
                | P::FloatCeil
                | P::FloatFloor
                | P::FloatRound
                | P::MultiEqual
                | P::Indirect
                | P::Hook(_)
                | P::HookIf(_)
                | P::TracerLoad(_)
                | P::TracerStore(_)
                | P::UncheckedTracerLoad(..)
                | P::UncheckedTracerStore(..)
        ) {
            return Err(format!("unsupported p-code op {}", op_name(&ins.op)));
        }
    }
    let globals = global_temps(insts);
    if globals.len() > SCRATCH - 1 {
        return Err("too many temporaries live across internal branches".into());
    }
    let mut l = Lower {
        spec,
        userops,
        regs,
        next_temp,
        blocks: vec![LBlock::default()],
        cur: 0,
        labels: HashMap::new(),
        local: HashMap::new(),
        global: HashMap::new(),
        next,
    };
    for (i, k) in globals.iter().enumerate() {
        let r = FIRST_SCRATCH + i as u8;
        l.global.insert(*k, r);
        l.push(Op::WriteReg {
            reg: r,
            v: Val::C(0),
        });
    }
    for ins in insts {
        l.op(ins)?;
    }
    l.set_term(LTerm::Jump(LTarget::Addr(next)));
    if l.blocks.iter().any(|b| b.term.is_none()) {
        return Err("p-code label never placed".into());
    }
    Ok(Lowered { blocks: l.blocks })
}

// ------------------------------------------------------------------ decoding and functions

/// One decoded guest instruction and its p-code.
#[derive(Clone, Debug)]
pub struct Decoded {
    pub addr: u64,
    /// Bytes including a delay slot.
    pub len: u64,
    pub next: u64,
    pub word: u32,
    pub pcode: Vec<pcode::Instruction>,
    pub disasm: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub insns: u64,
    pub translated: u64,
    pub fallback: u64,
    pub undecodable: u64,
    pub ir_ops: u64,
    pub pcode_ops: u64,
    /// p-code opcode name -> times seen.
    pub opcodes_seen: BTreeMap<&'static str, u64>,
    /// Fallback reason -> count.
    pub reasons: BTreeMap<String, u64>,
    pub decode_secs: f64,
    pub lower_secs: f64,
}

/// A translated function plus the decoded instructions it covers (for the reference
/// interpreter and for listings).
pub struct FuncOut {
    pub func: Func,
    pub insns: BTreeMap<u64, Decoded>,
    pub fallbacks: Vec<(u64, String)>,
    pub base: u64,
    pub end: u64,
}

pub struct Translator<'s> {
    pub spec: &'s Spec,
    pub userops: UserOps,
    rt: Runtime,
    pub regs: RegMap,
    pub stats: Stats,
    pub want_disasm: bool,
}

impl<'s> Translator<'s> {
    pub fn new(spec: &'s Spec) -> Self {
        Self::with_options(spec, false)
    }

    /// `relaxed_fp_flags`: PowerPC FPSCR exception-flag user ops read as 0 (see [`UserOps`]).
    pub fn with_options(spec: &'s Spec, relaxed_fp_flags: bool) -> Self {
        Translator {
            spec,
            userops: spec.userops(relaxed_fp_flags),
            rt: Runtime::new(spec.initial_ctx),
            regs: RegMap::new(spec),
            stats: Stats::default(),
            want_disasm: false,
        }
    }

    pub fn decode(&mut self, addr: u64, bytes: &[u8]) -> Option<Decoded> {
        let t0 = Instant::now();
        self.rt.context = self.spec.initial_ctx;
        let r = (|| {
            let inst = self.rt.decode(&self.spec.sleigh, addr, bytes)?;
            let (len, next) = (inst.num_bytes(), inst.inst_next);
            let disasm = if self.want_disasm {
                self.rt.disasm(&self.spec.sleigh).map(|s| s.to_string())
            } else {
                None
            };
            let block = self.rt.lift(&self.spec.sleigh).ok()?;
            Some(Decoded {
                addr,
                len,
                next,
                word: self.spec.word(bytes),
                pcode: block.instructions.clone(),
                disasm,
            })
        })();
        self.stats.decode_secs += t0.elapsed().as_secs_f64();
        r
    }

    /// Translate one decoded instruction (counts stats).
    pub fn lower(&mut self, d: &Decoded, next_temp: &mut Temp) -> Result<Lowered, String> {
        let t0 = Instant::now();
        self.stats.insns += 1;
        self.stats.pcode_ops += d.pcode.len() as u64;
        for i in &d.pcode {
            *self.stats.opcodes_seen.entry(op_name(&i.op)).or_default() += 1;
        }
        let r = lower_insn(self.spec, &self.userops, &mut self.regs, next_temp, &d.pcode, d.next);
        match &r {
            Ok(l) => {
                self.stats.translated += 1;
                self.stats.ir_ops += l.blocks.iter().map(|b| b.ops.len() as u64).sum::<u64>();
            }
            Err(e) => {
                self.stats.fallback += 1;
                *self.stats.reasons.entry(e.clone()).or_default() += 1;
            }
        }
        self.stats.lower_secs += t0.elapsed().as_secs_f64();
        r
    }

    /// Translate the function at `entry` found in `code` (loaded at `base`). Control flow is
    /// followed through direct branches inside `[base, base + code.len())`; anything else is a
    /// tail call, a call or a dispatch.
    pub fn translate_func(&mut self, code: &[u8], base: u64, entry: u64, name: &str) -> FuncOut {
        let end = base + code.len() as u64;
        let in_region = |a: u64| a >= base && a < end;
        let mut f = Func {
            entry_addr: entry,
            name: name.to_string(),
            entry: 0,
            blocks: BTreeMap::new(),
            next_temp: 0,
            asm: BTreeMap::new(),
        };
        let mut next_id: BlockId = 0;
        let mut at: BTreeMap<u64, BlockId> = BTreeMap::new();
        let mut synth: BTreeMap<u64, BlockId> = BTreeMap::new();
        let mut queue: Vec<u64> = Vec::new();
        let mut insns = BTreeMap::new();
        let mut fallbacks = Vec::new();
        let block_for = |a: u64, at: &mut BTreeMap<u64, BlockId>, queue: &mut Vec<u64>, next_id: &mut BlockId| {
            *at.entry(a).or_insert_with(|| {
                queue.push(a);
                *next_id += 1;
                *next_id - 1
            })
        };
        f.entry = block_for(entry, &mut at, &mut queue, &mut next_id);
        while let Some(a) = queue.pop() {
            let id0 = at[&a];
            let off = (a - base) as usize;
            let d = if in_region(a) {
                self.decode(a, &code[off..code.len().min(off + 32)])
            } else {
                None
            };
            let (lowered, next) = match &d {
                None => {
                    self.stats.undecodable += 1;
                    fallbacks.push((a, "undecodable".to_string()));
                    let word = if in_region(a) { self.spec.word(&code[off..]) } else { 0 };
                    (
                        Lowered {
                            blocks: vec![LBlock {
                                ops: vec![Op::Unhandled { addr: a, word }],
                                term: Some(LTerm::Return),
                            }],
                        },
                        a,
                    )
                }
                Some(d) => match self.lower(d, &mut f.next_temp) {
                    Ok(l) => (l, d.next),
                    Err(e) => {
                        fallbacks.push((a, e));
                        (
                            Lowered {
                                blocks: vec![LBlock {
                                    ops: vec![Op::Unhandled { addr: a, word: d.word }],
                                    term: Some(LTerm::Jump(LTarget::Addr(d.next))),
                                }],
                            },
                            d.next,
                        )
                    }
                },
            };
            let _ = next;
            if let Some(d) = d {
                if let Some(s) = &d.disasm {
                    f.asm.insert(a, s.clone());
                }
                insns.insert(a, d);
            }
            let ids: Vec<BlockId> = (0..lowered.blocks.len())
                .map(|i| {
                    if i == 0 {
                        id0
                    } else {
                        next_id += 1;
                        next_id - 1
                    }
                })
                .collect();
            for (i, lb) in lowered.blocks.into_iter().enumerate() {
                let mut tid = |t: LTarget, f: &mut Func, at: &mut BTreeMap<u64, BlockId>, queue: &mut Vec<u64>, next_id: &mut BlockId| -> BlockId {
                    match t {
                        LTarget::Local(j) => ids[j],
                        LTarget::Addr(x) if in_region(x) => block_for(x, at, queue, next_id),
                        LTarget::Addr(x) => *synth.entry(x).or_insert_with(|| {
                            let id = *next_id;
                            *next_id += 1;
                            f.blocks.insert(
                                id,
                                Block {
                                    addr: x,
                                    synthetic: true,
                                    insts: vec![],
                                    term: Term::TailCall(x),
                                    term_addr: a,
                                },
                            );
                            id
                        }),
                    }
                };
                let term = match lb.term.expect("terminated") {
                    LTerm::Jump(LTarget::Addr(x)) if !in_region(x) => Term::TailCall(x),
                    LTerm::Jump(t) => Term::Jump(tid(t, &mut f, &mut at, &mut queue, &mut next_id)),
                    LTerm::Br(c, t, e) => {
                        let t = tid(t, &mut f, &mut at, &mut queue, &mut next_id);
                        let e = tid(e, &mut f, &mut at, &mut queue, &mut next_id);
                        Term::Br { c, t, f: e }
                    }
                    LTerm::Return => Term::Return,
                    LTerm::Dispatch(v) => Term::Dispatch(v),
                };
                f.blocks.insert(
                    ids[i],
                    Block {
                        addr: a,
                        synthetic: false,
                        insts: lb.ops.into_iter().map(|op| Inst { addr: a, op }).collect(),
                        term,
                        term_addr: a,
                    },
                );
            }
        }
        FuncOut {
            func: f,
            insns,
            fallbacks,
            base,
            end,
        }
    }
}
