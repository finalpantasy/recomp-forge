//! Reference p-code interpreter.
//!
//! Executes icicle p-code directly (arbitrary-size integer semantics on `u64`/`u128`, host
//! floats with the Arm NaN rules recomp-lift's `eval_fp` uses) over the same state layout as
//! the IR interpreter: registers live in `[u64; NUM_REGS]` at the slots [`RegMap`] assigned,
//! memory is `recomp_lift::interp::Mem` read byte by byte in guest byte order. Calls, tail
//! calls and dispatches produce the same `Event`s and clobbers as `recomp_lift::interp`, so an
//! outcome can be compared field by field. It shares no lowering code with [`crate::lower`].
//!
//! Division by zero (undefined in p-code) is defined here as quotient 0 and remainder = the
//! dividend, which is what the IR lowering gives.

use crate::lower::{mask, FuncOut};
use crate::regmap::RegMap;
use crate::Spec;
use pcode::{BranchHint, Op as P, Value, VarNode};
use recomp_lift::interp::{Event, Mem};
use recomp_lift::ir::NUM_REGS;
use std::collections::HashMap;

pub struct RefOutcome {
    pub regs: [u64; NUM_REGS],
    pub mem: Mem,
    pub trace: Vec<Event>,
    pub insns: u64,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

fn args(r: &[u64; NUM_REGS]) -> [u64; 9] {
    let mut a = [0; 9];
    a.copy_from_slice(&r[0..9]);
    a
}

/// Same clobber as `recomp_lift::interp` applies after a call or dispatch.
fn clobber(r: &mut [u64; NUM_REGS], target: u64) {
    let h = args(r).iter().fold(mix(target), |h, &x| mix(h ^ x));
    r[0] = h;
    for (i, x) in r.iter_mut().enumerate().take(18).skip(1) {
        *x = mix(target.wrapping_add(i as u64));
    }
    r[recomp_lift::ir::REG_NZCV as usize] = mix(target) & 0xf000_0000;
    let defs = recomp_lift::passes::AbiConfig::default().call_defs;
    for (i, x) in r
        .iter_mut()
        .enumerate()
        .skip(recomp_lift::ir::REG_V0 as usize)
    {
        if defs >> i & 1 == 1 {
            *x = mix(target ^ (i as u64) << 40);
        }
    }
}

fn sx(v: u64, n: u8) -> i64 {
    let s = 64 - 8 * n.min(8) as u32;
    ((v << s) as i64) >> s
}

// ---- floats (Arm FPProcessNaNs, default NaN for invalid operations)

fn f_isnan(v: u64, n: u8) -> bool {
    if n == 4 {
        f32::from_bits(v as u32).is_nan()
    } else {
        f64::from_bits(v).is_nan()
    }
}
fn f_quiet_bit(n: u8) -> u64 {
    if n == 4 {
        1 << 22
    } else {
        1 << 51
    }
}
fn f_default_nan(n: u8) -> u64 {
    if n == 4 {
        0x7fc0_0000
    } else {
        0x7ff8_0000_0000_0000
    }
}
fn f_pick_nan(ops: &[u64], n: u8) -> Option<u64> {
    let q = f_quiet_bit(n);
    for &x in ops {
        if f_isnan(x, n) && x & q == 0 {
            return Some(x | q);
        }
    }
    ops.iter().find(|&&x| f_isnan(x, n)).copied()
}
fn f_arith(op: P, a: u64, b: u64, n: u8) -> u64 {
    let ops: &[u64] = if matches!(op, P::FloatSqrt) { &[a] } else { &[a, b] };
    if let Some(x) = f_pick_nan(ops, n) {
        return x;
    }
    let r = if n == 4 {
        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        let r = match op {
            P::FloatAdd => x + y,
            P::FloatSub => x - y,
            P::FloatMul => x * y,
            P::FloatDiv => x / y,
            _ => x.sqrt(),
        };
        r.to_bits() as u64
    } else {
        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
        let r = match op {
            P::FloatAdd => x + y,
            P::FloatSub => x - y,
            P::FloatMul => x * y,
            P::FloatDiv => x / y,
            _ => x.sqrt(),
        };
        r.to_bits()
    };
    if f_isnan(r, n) {
        f_default_nan(n)
    } else {
        r
    }
}
fn f_val(v: u64, n: u8) -> f64 {
    if n == 4 {
        f32::from_bits(v as u32) as f64
    } else {
        f64::from_bits(v)
    }
}

/// Executes p-code for the instructions `prog` decoded.
pub struct RefInterp<'a> {
    pub spec: &'a Spec,
    pub userops: &'a crate::UserOps,
    pub regs: &'a RegMap,
    pub prog: &'a FuncOut,
    pub r: [u64; NUM_REGS],
    pub mem: Mem,
    temps: HashMap<(i16, u8), u64>,
    pub trace: Vec<Event>,
}

enum Flow {
    Goto(u64),
    Stop,
}

impl<'a> RefInterp<'a> {
    pub fn new(
        spec: &'a Spec,
        userops: &'a crate::UserOps,
        regs: &'a RegMap,
        prog: &'a FuncOut,
        r: [u64; NUM_REGS],
        mem: Mem,
    ) -> Self {
        RefInterp {
            spec,
            userops,
            regs,
            prog,
            r,
            mem,
            temps: HashMap::new(),
            trace: Vec::new(),
        }
    }

    fn slot(&self, v: VarNode) -> Result<(usize, u8, u8), String> {
        let l = self.regs.lookup(self.spec, v)?;
        Ok((l.ir as usize, l.inoff, l.width))
    }

    fn get(&self, v: VarNode) -> Result<u64, String> {
        let (cell, inoff) = if v.is_temp() {
            (self.temps.get(&(v.id, v.offset / 8)).copied().unwrap_or(0), v.offset % 8)
        } else {
            let (i, o, _) = self.slot(v)?;
            (self.r[i], o)
        };
        Ok((cell >> (8 * inoff as u32)) & mask(v.size))
    }

    fn val(&self, v: Value) -> Result<u64, String> {
        match v {
            Value::Const(c, n) => Ok(c & mask(n)),
            Value::Var(v) => self.get(v),
        }
    }

    fn set(&mut self, v: VarNode, x: u64) -> Result<(), String> {
        let x = x & mask(v.size);
        let (old, width, inoff) = if v.is_temp() {
            (self.temps.get(&(v.id, v.offset / 8)).copied().unwrap_or(0), 8, v.offset % 8)
        } else {
            let (i, o, w) = self.slot(v)?;
            (self.r[i], w, o)
        };
        let nv = if inoff == 0 && v.size >= width {
            x
        } else {
            let m = mask(v.size) << (8 * inoff as u32);
            (old & !m) | (x << (8 * inoff as u32))
        };
        if v.is_temp() {
            self.temps.insert((v.id, v.offset / 8), nv);
        } else {
            let (i, _, _) = self.slot(v)?;
            self.r[i] = nv;
        }
        Ok(())
    }

    fn load(&self, addr: u64, n: u8) -> u64 {
        let mut v = 0u64;
        for i in 0..n as u64 {
            let b = self.mem.byte(addr.wrapping_add(i)) as u64;
            if self.spec.big_endian {
                v = v << 8 | b;
            } else {
                v |= b << (8 * i);
            }
        }
        v
    }

    fn store(&mut self, addr: u64, v: u64, n: u8) {
        for i in 0..n as u64 {
            let b = if self.spec.big_endian {
                v >> (8 * (n as u64 - 1 - i))
            } else {
                v >> (8 * i)
            };
            self.mem.write(addr.wrapping_add(i), b & 0xff, 1);
        }
    }

    fn in_region(&self, a: u64) -> bool {
        a >= self.prog.base && a < self.prog.end
    }

    fn dispatch(&mut self, t: u64) {
        self.trace.push(Event::Dispatch {
            target: t,
            args: args(&self.r),
            sp: self.r[recomp_lift::ir::REG_SP as usize],
        });
        clobber(&mut self.r, t);
    }

    fn exec_insn(&mut self, addr: u64) -> Result<Flow, String> {
        let d = self
            .prog
            .insns
            .get(&addr)
            .ok_or_else(|| format!("no decoded instruction at {addr:#x}"))?;
        let code = &d.pcode;
        let next = d.next;
        self.temps.clear();
        let mut labels = HashMap::new();
        for (i, ins) in code.iter().enumerate() {
            if let P::PcodeLabel(l) = ins.op {
                labels.insert(l, i);
            }
        }
        let mut ip = 0;
        while ip < code.len() {
            let ins = code[ip];
            ip += 1;
            let [a, b] = ins.inputs.get();
            let out = ins.output;
            let (so, sa) = (out.size, a.size());
            let res: u64 = match ins.op {
                P::InstructionMarker | P::PcodeLabel(_) | P::Arg(_) => continue,
                P::PcodeOp(id) => {
                    if self.userops.nop.contains(&id) {
                        continue;
                    }
                    if !self.userops.zero.contains(&id) {
                        return Err(format!("user op {id} has no reference semantics"));
                    }
                    0
                }
                P::PcodeBranch(l) => {
                    if self.val(a)? != 0 {
                        ip = *labels.get(&l).ok_or("missing label")?;
                    }
                    continue;
                }
                P::Branch(hint) => {
                    if self.val(a)? == 0 {
                        continue;
                    }
                    let t = self.val(b)?;
                    match hint {
                        BranchHint::Call => {
                            self.trace.push(Event::Call {
                                target: t,
                                args: args(&self.r),
                                sp: self.r[recomp_lift::ir::REG_SP as usize],
                                lr: self.r[30],
                            });
                            clobber(&mut self.r, t);
                            return Ok(Flow::Goto(next));
                        }
                        BranchHint::Return => return Ok(Flow::Stop),
                        BranchHint::Jump => {
                            if matches!(b, Value::Const(..)) && self.in_region(t) {
                                return Ok(Flow::Goto(t));
                            }
                            self.dispatch(t);
                            return Ok(Flow::Stop);
                        }
                    }
                }
                P::Store(_) => {
                    let addr = self.val(a)?;
                    let v = self.val(b)?;
                    self.store(addr, v, b.size());
                    continue;
                }
                P::Load(_) => {
                    let addr = self.val(a)?;
                    self.load(addr, so)
                }
                P::Copy | P::ZeroExtend => self.val(a)?,
                P::SignExtend => sx(self.val(a)?, sa) as u64,
                P::Subpiece(off) => self.val(a)? >> (8 * off as u32).min(63) >> ((8 * off as u32) >= 64) as u32,
                P::Select(id) => {
                    let c = self.get(VarNode::new(id, 1))?;
                    if c != 0 {
                        self.val(a)?
                    } else {
                        self.val(b)?
                    }
                }
                op => {
                    let x = self.val(a)?;
                    let y = if b.is_invalid() { 0 } else { self.val(b)? };
                    let bits = 8 * sa as u32;
                    match op {
                        P::IntAdd => x.wrapping_add(y),
                        P::IntSub => x.wrapping_sub(y),
                        P::IntMul => x.wrapping_mul(y),
                        P::IntAnd => x & y,
                        P::IntOr => x | y,
                        P::IntXor => x ^ y,
                        P::BoolAnd => (x & y != 0) as u64,
                        P::BoolOr => (x | y != 0) as u64,
                        P::BoolXor => (x ^ y != 0) as u64,
                        P::BoolNot => (x == 0) as u64,
                        P::IntNot => !x,
                        P::IntNegate => x.wrapping_neg(),
                        P::IntDiv => x.checked_div(y).unwrap_or(0),
                        P::IntRem => x.checked_rem(y).unwrap_or(x),
                        P::IntSignedDiv => {
                            if y == 0 {
                                0
                            } else {
                                sx(x, sa).wrapping_div(sx(y, sa)) as u64
                            }
                        }
                        P::IntSignedRem => {
                            if y == 0 {
                                x
                            } else {
                                sx(x, sa).wrapping_rem(sx(y, sa)) as u64
                            }
                        }
                        P::IntLeft => {
                            if y >= bits as u64 {
                                0
                            } else {
                                x << y
                            }
                        }
                        P::IntRight => {
                            if y >= bits as u64 {
                                0
                            } else {
                                x >> y
                            }
                        }
                        P::IntSignedRight => {
                            let s = sx(x, sa);
                            (if y >= bits as u64 { s >> 63 } else { s >> y }) as u64
                        }
                        P::IntRotateLeft | P::IntRotateRight => {
                            let k = (y % bits as u64) as u32;
                            let k = if matches!(op, P::IntRotateLeft) { k } else { (bits - k) % bits };
                            if k == 0 {
                                x
                            } else {
                                (x << k) | (x >> (bits - k))
                            }
                        }
                        P::IntEqual => (x == y) as u64,
                        P::IntNotEqual => (x != y) as u64,
                        P::IntLess => (x < y) as u64,
                        P::IntLessEqual => (x <= y) as u64,
                        P::IntSignedLess => (sx(x, sa) < sx(y, sa)) as u64,
                        P::IntSignedLessEqual => (sx(x, sa) <= sx(y, sa)) as u64,
                        P::IntCarry => ((x as u128 + y as u128) > mask(sa) as u128) as u64,
                        P::IntSignedCarry | P::IntSignedBorrow => {
                            let (p, q) = (sx(x, sa) as i128, sx(y, sa) as i128);
                            let r = if matches!(op, P::IntSignedCarry) { p + q } else { p - q };
                            let lim = 1i128 << (bits - 1);
                            (r < -lim || r >= lim) as u64
                        }
                        P::IntCountOnes => x.count_ones() as u64,
                        P::IntCountLeadingZeroes => (x.leading_zeros() - (64 - bits)) as u64,
                        P::FloatAdd | P::FloatSub | P::FloatMul | P::FloatDiv | P::FloatSqrt => {
                            f_arith(op, x, y, so)
                        }
                        P::FloatNegate => x ^ (1u64 << (8 * so as u32 - 1)),
                        P::FloatAbs => x & !(1u64 << (8 * so as u32 - 1)),
                        P::FloatIsNan => f_isnan(x, sa) as u64,
                        P::FloatEqual => (f_val(x, sa) == f_val(y, sa)) as u64,
                        P::FloatNotEqual => (f_val(x, sa) != f_val(y, sa)) as u64,
                        P::FloatLess => (f_val(x, sa) < f_val(y, sa)) as u64,
                        P::FloatLessEqual => (f_val(x, sa) <= f_val(y, sa)) as u64,
                        P::IntToFloat | P::UintToFloat => {
                            let s = matches!(op, P::IntToFloat);
                            if so == 4 {
                                (if s { sx(x, sa) as f32 } else { x as f32 }).to_bits() as u64
                            } else if s {
                                (sx(x, sa) as f64).to_bits()
                            } else {
                                (x as f64).to_bits()
                            }
                        }
                        P::FloatToInt => {
                            let f = f_val(x, sa);
                            if so == 4 {
                                f as i32 as u32 as u64
                            } else {
                                f as i64 as u64
                            }
                        }
                        P::FloatToFloat => {
                            if sa == so {
                                x
                            } else if f_isnan(x, sa) {
                                // FPConvertNaN: quiet, keep the sign and the top fraction bits.
                                if so == 8 {
                                    let s = (x >> 31 & 1) << 63;
                                    s | 0x7ff8_0000_0000_0000 | ((x & 0x3f_ffff) << 29)
                                } else {
                                    let s = (x >> 63 & 1) << 31;
                                    s | 0x7fc0_0000 | ((x >> 29) & 0x3f_ffff)
                                }
                            } else if so == 8 {
                                (f32::from_bits(x as u32) as f64).to_bits()
                            } else {
                                (f64::from_bits(x) as f32).to_bits() as u64
                            }
                        }
                        other => {
                            return Err(format!(
                                "reference interpreter: no semantics for {}",
                                crate::lower::op_name(&other)
                            ))
                        }
                    }
                }
            };
            self.set(out, res & mask(so))?;
        }
        Ok(Flow::Goto(next))
    }

    /// Run from `entry` until a return, a dispatch or `max_insns` instructions.
    pub fn run(mut self, entry: u64, max_insns: u64) -> Result<RefOutcome, String> {
        let mut pc = entry;
        let mut n = 0;
        loop {
            n += 1;
            if n > max_insns {
                return Err("instruction limit".into());
            }
            match self.exec_insn(pc)? {
                Flow::Stop => break,
                Flow::Goto(t) => {
                    if self.in_region(t) {
                        pc = t;
                    } else {
                        self.dispatch(t);
                        break;
                    }
                }
            }
        }
        Ok(RefOutcome {
            regs: self.r,
            mem: self.mem,
            trace: self.trace,
            insns: n,
        })
    }
}
