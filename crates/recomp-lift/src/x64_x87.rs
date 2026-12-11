//! x87 subset for the x86-64 frontend: FLD (m32, m64, ST(i)), FLD1, FLDZ, FST/FSTP (m32, m64,
//! ST(i)), FXCH, FNSTSW (ax, m16), FPREM, FUCOMI/FUCOMIP/FCOMI/FCOMIP, FISTP and FISTTP
//! (m16, m32, m64), FNINIT and FNCLEX. Semantics from the Intel SDM vol. 1 ch. 8 and vol. 2.
//!
//! Model: the register stack is eight IR registers in logical order ([`X87_ST0`] + i is ST(i)),
//! so a push or pop moves all eight and no TOP-relative indexing is needed; TOP itself is kept
//! in [`X87_TOP`] for FNSTSW. Values are f64 bit patterns: the 64-bit extended mantissa is not
//! modelled, and the 80-bit memory forms convert to and from f64 (mantissa truncated, extended-only values flushed). The control
//! word is assumed to be the reset value 0x037F (round to nearest even, exceptions masked); stack
//! faults, tag words and exception flags are not modelled. FUCOMI and FCOMI share one lifting
//! (they differ only in the QNaN exception).
use super::*;

impl Xb {
    fn st(&mut self, i: u8) -> Val {
        self.rd(X87_ST0 + i)
    }

    fn x87_push(&mut self, v: Val) {
        for k in (1..8u8).rev() {
            let p = self.rd(X87_ST0 + k - 1);
            self.wr(X87_ST0 + k, p);
        }
        self.wr(X87_ST0, v);
        let t = self.rd(X87_TOP);
        let t = self.sub(t, Val::C(1));
        let t = self.and(t, 7);
        self.wr(X87_TOP, t);
    }

    fn x87_pop(&mut self) {
        for k in 0..7u8 {
            let n = self.rd(X87_ST0 + k + 1);
            self.wr(X87_ST0 + k, n);
        }
        let t = self.rd(X87_TOP);
        let t = self.add(t, Val::C(1));
        let t = self.and(t, 7);
        self.wr(X87_TOP, t);
    }

    /// Set the condition codes C0..C3 (each a 0/1 value) in the status word.
    fn x87_cc(&mut self, c0: Val, c1: Val, c2: Val, c3: Val) {
        let sw = self.rd(X87_SW);
        let mut sw = self.and(sw, !(0x4700u64));
        for (c, n) in [(c0, 8), (c1, 9), (c2, 10), (c3, 14)] {
            let b = self.shl(c, n);
            sw = self.or(sw, b);
        }
        self.wr(X87_SW, sw);
    }

    /// FLD m80: 80-bit extended to the f64 stack format (truncating the mantissa, flushing
    /// extended values below the f64 normal range to a signed zero).
    fn ext80_to_f64(&mut self, a: Val) -> Val {
        let mant = self.load(a, 8);
        let a2 = self.add(a, Val::C(8));
        let se = self.load(a2, 2);
        let sign = self.bit(se, 15);
        let sign = self.shl(sign, 63);
        let e = self.and(se, 0x7fff);
        let frac = self.and(mant, 0x7fff_ffff_ffff_ffff);
        let frac = self.shr(frac, 11);
        // rebias: e - 16383 + 1023 = e - 15360
        let e64 = self.sub(e, Val::C(15360));
        let eshift = self.shl(e64, 52);
        let normal = self.or(eshift, frac);
        // e64 is a wrapped negative when e < 15360 (underflow) and >= 0x7ff on overflow.
        let under = self.cmp(CmpOp::Ult, W64, e, Val::C(15361));
        let over = self.cmp(CmpOp::Ugt, W64, e64, Val::C(0x7fe));
        let special = self.cmp(CmpOp::Eq, W64, e, Val::C(0x7fff));
        let inf = self.or(Val::C(0x7ff0_0000_0000_0000), frac);
        let inf = self.sel(special, inf, Val::C(0x7ff0_0000_0000_0000));
        let v = self.sel(over, inf, normal);
        let v = self.sel(under, Val::C(0), v);
        // e == 0x7fff keeps its payload even though e64 is out of range
        let v = self.sel(special, inf, v);
        self.or(v, sign)
    }

    /// FSTP m80: f64 bit pattern to 80-bit extended, stored at `a`.
    fn f64_to_ext80(&mut self, a: Val, v: Val) {
        let sign = self.shr(v, 63);
        let e = self.shr(v, 52);
        let e = self.and(e, 0x7ff);
        let frac = self.and(v, 0x000f_ffff_ffff_ffff);
        let m = self.shl(frac, 11);
        let m = self.or(m, Val::C(1 << 63));
        let e80 = self.add(e, Val::C(15360));
        let is0 = self.cmp(CmpOp::Eq, W64, e, Val::C(0));
        let isx = self.cmp(CmpOp::Eq, W64, e, Val::C(0x7ff));
        let e80 = self.sel(isx, Val::C(0x7fff), e80);
        let e80 = self.sel(is0, Val::C(0), e80);
        let m = self.sel(is0, Val::C(0), m);
        let s = self.shl(sign, 15);
        let se = self.or(s, e80);
        self.store(a, m, 8);
        let a2 = self.add(a, Val::C(8));
        self.store(a2, se, 2);
    }

    fn st_index(ins: &Instruction, i: u32) -> Option<u8> {
        if ins.op_kind(i) != OpKind::Register {
            return None;
        }
        let r = ins.op_register(i);
        (Register::ST0 as u32..=Register::ST7 as u32)
            .contains(&(r as u32))
            .then(|| (r as u32 - Register::ST0 as u32) as u8)
    }

    /// Source operand `i` of an x87 arithmetic or compare instruction as an f64 bit pattern:
    /// ST(i), a float in memory (m32 or m64) or a signed integer in memory (m16, m32, m64; the
    /// `FI*` forms and FILD, told apart by the mnemonic).
    fn x87_src(&mut self, ins: &Instruction, i: u32) -> Option<Val> {
        use Mnemonic as M;
        if ins.op_kind(i) != OpKind::Memory {
            let k = Self::st_index(ins, i)?;
            return Some(self.st(k));
        }
        let a = self.ea(ins)?;
        let size = ins.memory_size().size();
        let int = matches!(
            ins.mnemonic(),
            M::Fild | M::Fiadd | M::Fimul | M::Fisub | M::Fisubr | M::Fidiv | M::Fidivr | M::Ficom | M::Ficomp
        );
        let z = Val::C(0);
        if int {
            let bits = match size {
                2 | 4 | 8 => size as u32 * 8,
                _ => return None,
            };
            let v = self.load(a, size as u8);
            let v = self.sext(v, bits);
            return Some(self.fpop(FpOp::FromInt { bits: 64, signed: true }, FTy::D, v, z, z));
        }
        match size {
            4 => {
                let x = self.load(a, 4);
                Some(self.fpop(FpOp::Cvt, FTy::D, x, z, z))
            }
            8 => Some(self.load(a, 8)),
            _ => None,
        }
    }

    /// Lift one x87 instruction; `None` when the form is not supported.
    pub(super) fn x87(&mut self, ins: &Instruction) -> Option<()> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let z = Val::C(0);
        let mem = |i: u32| ins.op_count() > i && ins.op_kind(i) == OpKind::Memory;
        match mn {
            // FNINIT: empty stack, TOP 0, status word 0 (the control word is assumed constant)
            M::Fninit | M::Finit => {
                for i in 0..8u8 {
                    self.wr(X87_ST0 + i, z);
                }
                self.wr(X87_TOP, z);
                self.wr(X87_SW, z);
            }
            // FNCLEX: clear exception flags, stack fault, error summary and busy (bits 0-7, 15);
            // only C0-C3 are modelled, so those bits are already clear
            M::Fnclex | M::Fclex => {
                let sw = self.rd(X87_SW);
                let sw = self.and(sw, !0x80ffu64);
                self.wr(X87_SW, sw);
            }
            M::Fld => {
                let v = if mem(0) {
                    let a = self.ea(ins)?;
                    match ins.memory_size().size() {
                        4 => {
                            let x = self.load(a, 4);
                            self.fpop(FpOp::Cvt, FTy::D, x, z, z)
                        }
                        8 => self.load(a, 8),
                        10 => self.ext80_to_f64(a),
                        _ => return None,
                    }
                } else {
                    let i = Self::st_index(ins, 0)?;
                    self.st(i)
                };
                self.x87_push(v);
            }
            M::Fld1 => self.x87_push(Val::C(0x3ff0_0000_0000_0000)),
            M::Fldz => self.x87_push(z),
            M::Fst | M::Fstp => {
                let v = self.st(0);
                if mem(0) {
                    let a = self.ea(ins)?;
                    match ins.memory_size().size() {
                        4 => {
                            let x = self.fpop(FpOp::Cvt, FTy::S, v, z, z);
                            self.store(a, x, 4);
                        }
                        8 => self.store(a, v, 8),
                        10 => self.f64_to_ext80(a, v),
                        _ => return None,
                    }
                } else {
                    let i = Self::st_index(ins, 0)?;
                    self.wr(X87_ST0 + i, v);
                }
                if mn == M::Fstp {
                    self.x87_pop();
                }
            }
            M::Fxch => {
                let i = match ins.op_count() {
                    0 => 1,
                    n => Self::st_index(ins, n - 1)?,
                };
                let (a, b) = (self.st(0), self.st(i));
                self.wr(X87_ST0, b);
                self.wr(X87_ST0 + i, a);
            }
            M::Fnstsw | M::Fstsw => {
                let sw = self.rd(X87_SW);
                let top = self.rd(X87_TOP);
                let top = self.shl(top, 11);
                let w = self.or(sw, top);
                if mem(0) {
                    let a = self.ea(ins)?;
                    self.store(a, w, 2);
                } else if ins.op_register(0) == Register::AX {
                    self.write_sub(RAX, 16, w);
                } else {
                    return None;
                }
            }
            M::Fprem => {
                let (a, b) = (self.st(0), self.st(1));
                let r = self.fpop(FpOp::Fprem { part: 0 }, FTy::D, a, b, z);
                let q = self.fpop(FpOp::Fprem { part: 1 }, FTy::D, a, b, z);
                self.wr(X87_ST0, r);
                let (q0, q1, q2) = (self.bit(q, 0), self.bit(q, 1), self.bit(q, 2));
                self.x87_cc(q2, q0, z, q1);
            }
            M::Fucomi | M::Fucomip | M::Fcomi | M::Fcomip => {
                let i = Self::st_index(ins, 1)?;
                let (a, b) = (self.st(0), self.st(i));
                let f = self.fpop(FpOp::XComi, FTy::D, a, b, z);
                let cf = self.and(f, 1);
                let pf = self.bit(f, 1);
                let zf = self.bit(f, 2);
                self.wr(CF, cf);
                self.wr(PF, pf);
                self.wr(ZF, zf);
                for r in [OF, SF, AF] {
                    self.wr(r, z);
                }
                if matches!(mn, M::Fucomip | M::Fcomip) {
                    self.x87_pop();
                }
            }
            M::Fadd | M::Faddp | M::Fmul | M::Fmulp | M::Fsub | M::Fsubp | M::Fsubr | M::Fsubrp
            | M::Fdiv | M::Fdivp | M::Fdivr | M::Fdivrp | M::Fiadd | M::Fimul | M::Fisub
            | M::Fisubr | M::Fidiv | M::Fidivr => {
                // dst = op(dst, src); the memory forms and the integer forms have ST0 as dst.
                let n = ins.op_count();
                let src = self.x87_src(ins, n.checked_sub(1)?)?;
                let d = if n == 2 && !mem(1) { Self::st_index(ins, 0)? } else { 0 };
                let dv = self.st(d);
                let (op, rev) = match mn {
                    M::Fadd | M::Faddp | M::Fiadd => (FpOp::XAdd, false),
                    M::Fmul | M::Fmulp | M::Fimul => (FpOp::XMul, false),
                    M::Fsub | M::Fsubp | M::Fisub => (FpOp::XSub, false),
                    M::Fsubr | M::Fsubrp | M::Fisubr => (FpOp::XSub, true),
                    M::Fdiv | M::Fdivp | M::Fidiv => (FpOp::XDiv, false),
                    _ => (FpOp::XDiv, true),
                };
                let (a, b) = if rev { (src, dv) } else { (dv, src) };
                let r = self.fpop(op, FTy::D, a, b, z);
                self.wr(X87_ST0 + d, r);
                if matches!(mn, M::Faddp | M::Fmulp | M::Fsubp | M::Fsubrp | M::Fdivp | M::Fdivrp) {
                    self.x87_pop();
                }
            }
            M::Fild => {
                if !mem(0) {
                    return None;
                }
                let v = self.x87_src(ins, 0)?;
                self.x87_push(v);
            }
            M::Fcom | M::Fcomp | M::Fcompp | M::Ficom | M::Ficomp => {
                let n = ins.op_count();
                let src = if mn == M::Fcompp || n == 0 {
                    self.st(1)
                } else {
                    self.x87_src(ins, n - 1)?
                };
                let a = self.st(0);
                // FCOM sets C3, C2, C0 from the compare (unordered 111, less 001, equal 100) and clears C1.
                let f = self.fpop(FpOp::XComi, FTy::D, a, src, z);
                let c0 = self.and(f, 1);
                let c2 = self.bit(f, 1);
                let c3 = self.bit(f, 2);
                self.x87_cc(c0, z, c2, c3);
                if matches!(mn, M::Fcomp | M::Ficomp | M::Fcompp) {
                    self.x87_pop();
                }
                if mn == M::Fcompp {
                    self.x87_pop();
                }
            }
            M::Fistp | M::Fisttp => {
                if !mem(0) {
                    return None;
                }
                let a = self.ea(ins)?;
                let size = ins.memory_size().size();
                let v = self.st(0);
                let trunc = mn == M::Fisttp;
                match size {
                    2 | 4 => {
                        let r = self.fpop(FpOp::XToInt { bits: 32, trunc }, FTy::D, v, z, z);
                        let r = if size == 4 {
                            r
                        } else {
                            // Out of int16 range gives the integer indefinite 0x8000.
                            let s16 = self.sext(r, 16);
                            let s32 = self.sext(r, 32);
                            let fits = self.cmp(CmpOp::Eq, W64, s16, s32);
                            self.sel(fits, r, Val::C(0x8000))
                        };
                        self.store(a, r, size as u8);
                    }
                    8 => {
                        let r = self.fpop(FpOp::XToInt { bits: 64, trunc }, FTy::D, v, z, z);
                        self.store(a, r, 8);
                    }
                    _ => return None,
                }
                self.x87_pop();
            }
            _ => return None,
        }
        Some(())
    }
}
