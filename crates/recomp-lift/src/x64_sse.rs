//! SSE/SSE2 for the x86-64 frontend (legacy encodings only; VEX/EVEX and MMX stay unhandled).
//!
//! Each xmm register is two 64-bit IR registers ([`super::xreg`]); a 128-bit value is a pair
//! (low, high). Floating point goes through [`FpOp`] with the x86 ops (`XAdd`..`XToInt`):
//! scalar `ss`/`sd` forms work on the low lane and keep the rest of the destination, packed
//! `ps` forms are two `S2` ops, `pd` forms two `D` ops. Every op assumes MXCSR = 0x1F80
//! (LDMXCSR/STMXCSR move the register but rounding-mode changes are not modelled).
//! RCPSS/RCPPS and RSQRTSS/RSQRTPS lift to [`FpOp::XRcp`]/[`FpOp::XRsqrt`]: the C runtime on
//! an x86 host runs the host's own instruction (the 12-bit estimate differs between Intel and
//! AMD, so the recomp matches the CPU it runs on); the interpreter, other hosts and the
//! Unicorn oracle builds give QEMU's exactly rounded `1 / x` and `1 / sqrt(x)`. Alignment faults of
//! MOVAPS-style accesses are not modelled.
use super::*;
use iced_x86::EncodingKind;

type V2 = (Val, Val);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sh {
    Ss,
    Sd,
    Ps,
    Pd,
}

pub(super) fn xd(ins: &Instruction, i: u32) -> Option<u32> {
    if ins.op_kind(i) != OpKind::Register || !ins.op_register(i).is_xmm() {
        return None;
    }
    let n = ins.op_register(i).number() as u32;
    (n < 16).then_some(n)
}

/// (op, shape) of the two-operand SSE float arithmetic instructions.
fn arith(mn: Mnemonic) -> Option<(FpOp, Sh)> {
    use FpOp as F;
    use Mnemonic as M;
    use Sh::*;
    Some(match mn {
        M::Addss => (F::XAdd, Ss),
        M::Addsd => (F::XAdd, Sd),
        M::Addps => (F::XAdd, Ps),
        M::Addpd => (F::XAdd, Pd),
        M::Subss => (F::XSub, Ss),
        M::Subsd => (F::XSub, Sd),
        M::Subps => (F::XSub, Ps),
        M::Subpd => (F::XSub, Pd),
        M::Mulss => (F::XMul, Ss),
        M::Mulsd => (F::XMul, Sd),
        M::Mulps => (F::XMul, Ps),
        M::Mulpd => (F::XMul, Pd),
        M::Divss => (F::XDiv, Ss),
        M::Divsd => (F::XDiv, Sd),
        M::Divps => (F::XDiv, Ps),
        M::Divpd => (F::XDiv, Pd),
        M::Minss => (F::XMin, Ss),
        M::Minsd => (F::XMin, Sd),
        M::Minps => (F::XMin, Ps),
        M::Minpd => (F::XMin, Pd),
        M::Maxss => (F::XMax, Ss),
        M::Maxsd => (F::XMax, Sd),
        M::Maxps => (F::XMax, Ps),
        M::Maxpd => (F::XMax, Pd),
        _ => return None,
    })
}

impl Xb {
    /// Even parity of the low byte of `res` as 0/1 (PF).
    pub(super) fn parity(&mut self, res: Val) -> Val {
        let b = self.and(res, 0xff);
        let x = self.shr(b, 4);
        let p = self.xor(b, x);
        let x = self.shr(p, 2);
        let p = self.xor(p, x);
        let x = self.shr(p, 1);
        let p = self.xor(p, x);
        let p = self.and(p, 1);
        self.not1(p)
    }

    pub(super) fn fpop(&mut self, op: FpOp, ty: FTy, a: Val, b: Val, c: Val) -> Val {
        let dst = self.t();
        self.push(Op::Fp {
            dst,
            op,
            ty,
            a,
            b,
            c,
        });
        Val::T(dst)
    }

    pub(super) fn xget(&mut self, n: u32) -> V2 {
        (self.rd(xreg(n, false)), self.rd(xreg(n, true)))
    }

    pub(super) fn xset(&mut self, n: u32, v: V2) {
        self.wr(xreg(n, false), v.0);
        self.wr(xreg(n, true), v.1);
    }

    /// Operand `i` as 128 bits: an xmm register, a general register or a memory operand
    /// (1..8 bytes zero-extended, or 16 bytes).
    pub(super) fn xsrc(&mut self, ins: &Instruction, i: u32) -> Option<V2> {
        match ins.op_kind(i) {
            OpKind::Register => {
                if let Some(n) = xd(ins, i) {
                    return Some(self.xget(n));
                }
                let (g, b, h) = gpr(ins.op_register(i))?;
                if h {
                    return None;
                }
                let v = self.read(O::R(g, b, false), b);
                Some((v, Val::C(0)))
            }
            OpKind::Memory => {
                let a = self.ea(ins)?;
                match ins.memory_size().size() {
                    s @ (1 | 2 | 4 | 8) => Some((self.load(a, s as u8), Val::C(0))),
                    16 => {
                        let lo = self.load(a, 8);
                        let a2 = self.add(a, Val::C(8));
                        Some((lo, self.load(a2, 8)))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Store to the memory operand (its size: 4, 8 or 16 bytes).
    pub(super) fn xstore(&mut self, ins: &Instruction, v: V2) -> Option<()> {
        let a = self.ea(ins)?;
        match ins.memory_size().size() {
            s @ (1 | 2 | 4 | 8) => self.store(a, v.0, s as u8),
            16 => {
                self.store(a, v.0, 8);
                let a2 = self.add(a, Val::C(8));
                self.store(a2, v.1, 8);
            }
            _ => return None,
        }
        Some(())
    }

    /// Lane `i` (of width `bits`) of a 128-bit value, zero-extended.
    pub(super) fn lane(&mut self, v: V2, i: u32, bits: u32) -> Val {
        let per = 64 / bits;
        let half = if i / per == 0 { v.0 } else { v.1 };
        let x = self.shr(half, (i % per) * bits);
        self.and(x, mask(bits))
    }

    /// 128-bit value from lanes of width `bits` (each already within `bits`).
    pub(super) fn pack(&mut self, l: &[Val], bits: u32) -> V2 {
        let per = (64 / bits) as usize;
        let half = |s: &mut Self, part: &[Val]| {
            let mut acc = part[0];
            for (j, &x) in part.iter().enumerate().skip(1) {
                let y = s.shl(x, j as u32 * bits);
                acc = s.or(acc, y);
            }
            acc
        };
        let lo = half(self, &l[..per]);
        let hi = half(self, &l[per..2 * per]);
        (lo, hi)
    }

    pub(super) fn lanes2(&mut self, a: V2, b: V2, bits: u32, f: impl Fn(&mut Self, Val, Val) -> Val) -> V2 {
        let mut out = vec![];
        for i in 0..128 / bits {
            let x = self.lane(a, i, bits);
            let y = self.lane(b, i, bits);
            let r = f(self, x, y);
            out.push(self.and(r, mask(bits)));
        }
        self.pack(&out, bits)
    }

    /// Low 32 bits of `new` into `old` (scalar single results).
    fn merge32(&mut self, old: Val, new: Val) -> Val {
        let k = self.and(old, 0xffff_ffff_0000_0000);
        let n = self.and(new, 0xffff_ffff);
        self.or(k, n)
    }

    /// Write a scalar result into the low lane of xmm<d>.
    fn set_scalar(&mut self, d: u32, single: bool, r: Val) {
        let v = if single {
            let old = self.rd(xreg(d, false));
            self.merge32(old, r)
        } else {
            r
        };
        self.wr(xreg(d, false), v);
    }

    pub(super) fn write_gpr(&mut self, ins: &Instruction, i: u32, v: Val) -> Option<()> {
        let (g, b, h) = gpr(ins.op_register(i))?;
        if h || b < 32 {
            return None;
        }
        let v = self.and(v, mask(b));
        self.write(O::R(g, b, false), v);
        Some(())
    }

    /// 128-bit shift by a constant number of bits (`left` or right, logical).
    fn shift128(&mut self, v: V2, s: u32, left: bool) -> V2 {
        let z = Val::C(0);
        match s {
            0 => v,
            1..=63 if left => {
                let hi = self.shl(v.1, s);
                let c = self.shr(v.0, 64 - s);
                (self.shl(v.0, s), self.or(hi, c))
            }
            1..=63 => {
                let lo = self.shr(v.0, s);
                let c = self.shl(v.1, 64 - s);
                (self.or(lo, c), self.shr(v.1, s))
            }
            64..=127 if left => (z, self.shl(v.0, s - 64)),
            64..=127 => (self.shr(v.1, s - 64), z),
            _ => (z, z),
        }
    }

    /// Signed saturation of a `bits`-wide lane to `out` bits (`unsigned_out`: to 0..2^out-1).
    fn sat(&mut self, x: Val, bits: u32, out: u32, unsigned_out: bool) -> Val {
        let sx = self.sext(x, bits);
        let (lo, hi) = if unsigned_out {
            (0i64, (1i64 << out) - 1)
        } else {
            (-(1i64 << (out - 1)), (1i64 << (out - 1)) - 1)
        };
        let below = self.cmp(CmpOp::Slt, W64, sx, Val::C(lo as u64));
        let above = self.cmp(CmpOp::Sgt, W64, sx, Val::C(hi as u64));
        let v = self.sel(below, Val::C(lo as u64), sx);
        let v = self.sel(above, Val::C(hi as u64), v);
        self.and(v, mask(out))
    }

    /// `Some(r)`: an SSE instruction (claimed), `r` is `None` when it is not supported.
    /// `None`: not an SSE instruction.
    pub(super) fn lift_sse(&mut self, ins: &Instruction) -> Option<Option<()>> {
        let n = ins.op_count();
        let regs: Vec<Register> = (0..n)
            .filter(|&i| ins.op_kind(i) == OpKind::Register)
            .map(|i| ins.op_register(i))
            .collect();
        let mn = ins.mnemonic();
        let has_xmm = regs.iter().any(|r| r.is_xmm());
        let no_xmm_ok = matches!(
            mn,
            Mnemonic::Ldmxcsr
                | Mnemonic::Stmxcsr
                | Mnemonic::Cvttss2si
                | Mnemonic::Cvtss2si
                | Mnemonic::Cvttsd2si
                | Mnemonic::Cvtsd2si
        );
        if !has_xmm && !no_xmm_ok {
            return None;
        }
        if regs.iter().any(|r| r.is_mm() || r.is_ymm() || r.is_zmm())
            || ins.encoding() != EncodingKind::Legacy
        {
            return Some(None);
        }
        Some(self.sse(ins))
    }

    fn sse(&mut self, ins: &Instruction) -> Option<()> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let n = ins.op_count();
        let z = Val::C(0);
        let mem0 = ins.op_kind(0) == OpKind::Memory;
        let imm = |k: u32| ins.immediate(k) as u32;
        if let Some((op, sh)) = arith(mn) {
            let d = xd(ins, 0)?;
            let b = self.xsrc(ins, 1)?;
            match sh {
                Sh::Ss | Sh::Sd => {
                    let a = self.rd(xreg(d, false));
                    let ty = if sh == Sh::Ss { FTy::S } else { FTy::D };
                    let r = self.fpop(op, ty, a, b.0, z);
                    self.set_scalar(d, sh == Sh::Ss, r);
                }
                _ => {
                    let a = self.xget(d);
                    let ty = if sh == Sh::Ps { FTy::S2 } else { FTy::D };
                    let lo = self.fpop(op, ty, a.0, b.0, z);
                    let hi = self.fpop(op, ty, a.1, b.1, z);
                    self.xset(d, (lo, hi));
                }
            }
            return Some(());
        }
        match mn {
            M::Movaps
            | M::Movups
            | M::Movapd
            | M::Movupd
            | M::Movdqa
            | M::Movdqu
            | M::Lddqu
            | M::Movntps
            | M::Movntpd
            | M::Movntdq
            | M::Movntdqa => {
                let v = self.xsrc(ins, 1)?;
                if mem0 {
                    self.xstore(ins, v)?;
                } else {
                    let d = xd(ins, 0)?;
                    self.xset(d, v);
                }
            }
            M::Movss | M::Movsd => {
                let single = mn == M::Movss;
                if mem0 {
                    let v = self.xsrc(ins, 1)?;
                    self.xstore(ins, v)?;
                } else {
                    let d = xd(ins, 0)?;
                    if ins.op_kind(1) == OpKind::Memory {
                        let v = self.xsrc(ins, 1)?;
                        self.xset(d, (v.0, z));
                    } else {
                        let s = xd(ins, 1)?;
                        let v = self.rd(xreg(s, false));
                        self.set_scalar(d, single, v);
                    }
                }
            }
            M::Movd | M::Movq => {
                let bits = if mn == M::Movd { 32 } else { 64 };
                if let Some(d) = xd(ins, 0) {
                    let v = self.xsrc(ins, 1)?;
                    let lo = self.and(v.0, mask(bits));
                    self.xset(d, (lo, z));
                } else {
                    let s = xd(ins, 1)?;
                    let lo = self.rd(xreg(s, false));
                    if mem0 {
                        let a = self.ea(ins)?;
                        self.store(a, lo, (bits / 8) as u8);
                    } else {
                        self.write_gpr(ins, 0, lo)?;
                    }
                }
            }
            M::Movhps | M::Movhpd | M::Movlps | M::Movlpd => {
                let hi = matches!(mn, M::Movhps | M::Movhpd);
                if mem0 {
                    let s = xd(ins, 1)?;
                    let v = self.rd(xreg(s, hi));
                    let a = self.ea(ins)?;
                    self.store(a, v, 8);
                } else {
                    let d = xd(ins, 0)?;
                    if ins.op_kind(1) != OpKind::Memory {
                        return None;
                    }
                    let v = self.xsrc(ins, 1)?;
                    self.wr(xreg(d, hi), v.0);
                }
            }
            M::Movhlps | M::Movlhps => {
                let (d, s) = (xd(ins, 0)?, xd(ins, 1)?);
                let hl = mn == M::Movhlps;
                let v = self.rd(xreg(s, hl));
                self.wr(xreg(d, !hl), v);
            }
            M::Movmskps | M::Movmskpd | M::Pmovmskb => {
                let v = self.xsrc(ins, 1)?;
                let bits = match mn {
                    M::Movmskps => 32,
                    M::Movmskpd => 64,
                    _ => 8,
                };
                let mut acc = z;
                for i in 0..128 / bits {
                    let l = self.lane(v, i, bits);
                    let b = self.bit(l, bits - 1);
                    let b = self.shl(b, i);
                    acc = self.or(acc, b);
                }
                self.write_gpr(ins, 0, acc)?;
            }
            M::Sqrtss
            | M::Sqrtsd
            | M::Sqrtps
            | M::Sqrtpd
            | M::Rcpss
            | M::Rcpps
            | M::Rsqrtss
            | M::Rsqrtps => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let scalar = matches!(mn, M::Sqrtss | M::Sqrtsd | M::Rcpss | M::Rsqrtss);
                let ty = match mn {
                    M::Sqrtsd | M::Sqrtpd => FTy::D,
                    M::Sqrtps | M::Rcpps | M::Rsqrtps => FTy::S2,
                    _ => FTy::S,
                };
                let op = match mn {
                    M::Rcpss | M::Rcpps => FpOp::XRcp,
                    M::Rsqrtss | M::Rsqrtps => FpOp::XRsqrt,
                    _ => FpOp::XSqrt,
                };
                let f = |s: &mut Self, x: Val| s.fpop(op, ty, x, z, z);
                if scalar {
                    let r = f(self, b.0);
                    self.set_scalar(d, ty == FTy::S, r);
                } else {
                    let lo = f(self, b.0);
                    let hi = f(self, b.1);
                    self.xset(d, (lo, hi));
                }
            }
            M::Andps
            | M::Andpd
            | M::Pand
            | M::Orps
            | M::Orpd
            | M::Por
            | M::Xorps
            | M::Xorpd
            | M::Pxor
            | M::Andnps
            | M::Andnpd
            | M::Pandn => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                if matches!(mn, M::Xorps | M::Xorpd | M::Pxor) && xd(ins, 1) == Some(d) {
                    self.xset(d, (z, z));
                    return Some(());
                }
                let a = self.xget(d);
                let f = |s: &mut Self, x: Val, y: Val| match mn {
                    M::Andps | M::Andpd | M::Pand => s.bin(BinOp::And, x, y),
                    M::Orps | M::Orpd | M::Por => s.or(x, y),
                    M::Xorps | M::Xorpd | M::Pxor => s.xor(x, y),
                    _ => {
                        let nx = s.xor(x, Val::C(u64::MAX));
                        s.bin(BinOp::And, nx, y)
                    }
                };
                let lo = f(self, a.0, b.0);
                let hi = f(self, a.1, b.1);
                self.xset(d, (lo, hi));
            }
            M::Comiss | M::Ucomiss | M::Comisd | M::Ucomisd => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.rd(xreg(d, false));
                let ty = if matches!(mn, M::Comiss | M::Ucomiss) {
                    FTy::S
                } else {
                    FTy::D
                };
                let f = self.fpop(FpOp::XComi, ty, a, b.0, z);
                let cf = self.and(f, 1);
                let pf = self.bit(f, 1);
                let zf = self.bit(f, 2);
                self.wr(CF, cf);
                self.wr(PF, pf);
                self.wr(ZF, zf);
                for r in [OF, SF, AF] {
                    self.wr(r, z);
                }
            }
            M::Cmpss | M::Cmpsd | M::Cmpps | M::Cmppd => {
                if n != 3 || ins.immediate(2) > 7 {
                    return None;
                }
                let p = imm(2) as u8;
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let op = FpOp::XCmp(p);
                match mn {
                    M::Cmpss | M::Cmpsd => {
                        let a = self.rd(xreg(d, false));
                        let ty = if mn == M::Cmpss { FTy::S } else { FTy::D };
                        let r = self.fpop(op, ty, a, b.0, z);
                        self.set_scalar(d, mn == M::Cmpss, r);
                    }
                    _ => {
                        let a = self.xget(d);
                        let ty = if mn == M::Cmpps { FTy::S2 } else { FTy::D };
                        let lo = self.fpop(op, ty, a.0, b.0, z);
                        let hi = self.fpop(op, ty, a.1, b.1, z);
                        self.xset(d, (lo, hi));
                    }
                }
            }
            M::Shufps | M::Pshufd | M::Pshuflw | M::Pshufhw | M::Shufpd => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let k = imm(2);
                let r = match mn {
                    M::Shufps => {
                        let a = self.xget(d);
                        let l = [
                            self.lane(a, k & 3, 32),
                            self.lane(a, k >> 2 & 3, 32),
                            self.lane(b, k >> 4 & 3, 32),
                            self.lane(b, k >> 6 & 3, 32),
                        ];
                        self.pack(&l, 32)
                    }
                    M::Shufpd => {
                        let a = self.xget(d);
                        (
                            if k & 1 != 0 { a.1 } else { a.0 },
                            if k & 2 != 0 { b.1 } else { b.0 },
                        )
                    }
                    M::Pshufd => {
                        let l: Vec<Val> =
                            (0..4).map(|i| self.lane(b, k >> (2 * i) & 3, 32)).collect();
                        self.pack(&l, 32)
                    }
                    _ => {
                        let base = if mn == M::Pshuflw { 0 } else { 4 };
                        let mut l: Vec<Val> = (0..8).map(|i| self.lane(b, i, 16)).collect();
                        for i in 0..4 {
                            l[base as usize + i as usize] =
                                self.lane(b, base + (k >> (2 * i) & 3), 16);
                        }
                        self.pack(&l, 16)
                    }
                };
                self.xset(d, r);
            }
            M::Unpcklps
            | M::Unpckhps
            | M::Unpcklpd
            | M::Unpckhpd
            | M::Punpcklbw
            | M::Punpcklwd
            | M::Punpckldq
            | M::Punpcklqdq
            | M::Punpckhbw
            | M::Punpckhwd
            | M::Punpckhdq
            | M::Punpckhqdq => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let bits = match mn {
                    M::Punpcklbw | M::Punpckhbw => 8,
                    M::Punpcklwd | M::Punpckhwd => 16,
                    M::Unpcklps | M::Unpckhps | M::Punpckldq | M::Punpckhdq => 32,
                    _ => 64,
                };
                let high = matches!(
                    mn,
                    M::Unpckhps
                        | M::Unpckhpd
                        | M::Punpckhbw
                        | M::Punpckhwd
                        | M::Punpckhdq
                        | M::Punpckhqdq
                );
                let cnt = 128 / bits;
                let start = if high { cnt / 2 } else { 0 };
                let mut l = vec![];
                for i in start..start + cnt / 2 {
                    l.push(self.lane(a, i, bits));
                    l.push(self.lane(b, i, bits));
                }
                let r = self.pack(&l, bits);
                self.xset(d, r);
            }
            M::Packsswb | M::Packssdw | M::Packuswb => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let (bits, out, uns) = match mn {
                    M::Packsswb => (16, 8, false),
                    M::Packuswb => (16, 8, true),
                    _ => (32, 16, false),
                };
                let mut l = vec![];
                for v in [a, b] {
                    for i in 0..128 / bits {
                        let x = self.lane(v, i, bits);
                        l.push(self.sat(x, bits, out, uns));
                    }
                }
                let r = self.pack(&l, out);
                self.xset(d, r);
            }
            M::Paddb
            | M::Paddw
            | M::Paddd
            | M::Paddq
            | M::Psubb
            | M::Psubw
            | M::Psubd
            | M::Psubq
            | M::Pcmpeqb
            | M::Pcmpeqw
            | M::Pcmpeqd
            | M::Pcmpgtb
            | M::Pcmpgtw
            | M::Pcmpgtd
            | M::Pmullw
            | M::Pmulhw
            | M::Pmulhuw
            | M::Pminub
            | M::Pmaxub
            | M::Pminsw
            | M::Pmaxsw
            | M::Pavgb
            | M::Pavgw => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let bits = match mn {
                    M::Paddb
                    | M::Psubb
                    | M::Pcmpeqb
                    | M::Pcmpgtb
                    | M::Pminub
                    | M::Pmaxub
                    | M::Pavgb => 8,
                    M::Paddd | M::Psubd | M::Pcmpeqd | M::Pcmpgtd => 32,
                    M::Paddq | M::Psubq => 64,
                    _ => 16,
                };
                let m = mask(bits);
                let r = self.lanes2(a, b, bits, |s, x, y| match mn {
                    M::Paddb | M::Paddw | M::Paddd | M::Paddq => s.add(x, y),
                    M::Psubb | M::Psubw | M::Psubd | M::Psubq => s.sub(x, y),
                    M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd => {
                        let c = s.cmp(CmpOp::Eq, W64, x, y);
                        s.sel(c, Val::C(m), Val::C(0))
                    }
                    M::Pcmpgtb | M::Pcmpgtw | M::Pcmpgtd => {
                        let (sx, sy) = (s.sext(x, bits), s.sext(y, bits));
                        let c = s.cmp(CmpOp::Sgt, W64, sx, sy);
                        s.sel(c, Val::C(m), Val::C(0))
                    }
                    M::Pmullw => s.bin(BinOp::Mul, x, y),
                    M::Pmulhw => {
                        let (sx, sy) = (s.sext(x, 16), s.sext(y, 16));
                        let p = s.bin(BinOp::Mul, sx, sy);
                        s.shr(p, 16)
                    }
                    M::Pmulhuw => {
                        let p = s.bin(BinOp::Mul, x, y);
                        s.shr(p, 16)
                    }
                    M::Pminub | M::Pmaxub => {
                        let c = s.cmp(CmpOp::Ult, W64, x, y);
                        if mn == M::Pminub {
                            s.sel(c, x, y)
                        } else {
                            s.sel(c, y, x)
                        }
                    }
                    M::Pminsw | M::Pmaxsw => {
                        let (sx, sy) = (s.sext(x, 16), s.sext(y, 16));
                        let c = s.cmp(CmpOp::Slt, W64, sx, sy);
                        if mn == M::Pminsw {
                            s.sel(c, x, y)
                        } else {
                            s.sel(c, y, x)
                        }
                    }
                    _ => {
                        let t = s.add(x, y);
                        let t = s.add(t, Val::C(1));
                        s.shr(t, 1)
                    }
                });
                self.xset(d, r);
            }
            M::Pmuludq => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let h = |s: &mut Self, x: Val, y: Val| {
                    let x = s.and(x, 0xffff_ffff);
                    let y = s.and(y, 0xffff_ffff);
                    s.bin(BinOp::Mul, x, y)
                };
                let lo = h(self, a.0, b.0);
                let hi = h(self, a.1, b.1);
                self.xset(d, (lo, hi));
            }
            M::Psrlw
            | M::Psrld
            | M::Psrlq
            | M::Psllw
            | M::Pslld
            | M::Psllq
            | M::Psraw
            | M::Psrad => {
                let d = xd(ins, 0)?;
                let a = self.xget(d);
                let bits = match mn {
                    M::Psrlw | M::Psllw | M::Psraw => 16,
                    M::Psrld | M::Pslld | M::Psrad => 32,
                    _ => 64,
                };
                let arith = matches!(mn, M::Psraw | M::Psrad);
                let left = matches!(mn, M::Psllw | M::Pslld | M::Psllq);
                let cnt = if ins.op_kind(1) == OpKind::Immediate8 {
                    Val::C(ins.immediate(1) & 0xff)
                } else {
                    self.xsrc(ins, 1)?.0
                };
                let over = self.cmp(CmpOp::Ugt, W64, cnt, Val::C(bits as u64 - 1));
                let c = if arith {
                    self.sel(over, Val::C(bits as u64 - 1), cnt)
                } else {
                    cnt
                };
                let mut l = vec![];
                for i in 0..128 / bits {
                    let x = self.lane(a, i, bits);
                    let r = if arith {
                        let sx = self.sext(x, bits);
                        self.bin(BinOp::Ashr, sx, c)
                    } else {
                        let r = self.bin(if left { BinOp::Shl } else { BinOp::Lshr }, x, c);
                        self.sel(over, Val::C(0), r)
                    };
                    l.push(self.and(r, mask(bits)));
                }
                let r = self.pack(&l, bits);
                self.xset(d, r);
            }
            M::Psrldq | M::Pslldq => {
                let d = xd(ins, 0)?;
                let a = self.xget(d);
                let k = (ins.immediate(1) & 0xff) as u32;
                let s = if k > 15 { 128 } else { k * 8 };
                let r = self.shift128(a, s, mn == M::Pslldq);
                self.xset(d, r);
            }
            M::Pextrw => {
                let b = self.xsrc(ins, 1)?;
                let v = self.lane(b, imm(2) & 7, 16);
                self.write_gpr(ins, 0, v)?;
            }
            M::Pinsrw => {
                let d = xd(ins, 0)?;
                let a = self.xget(d);
                let v = self.xsrc(ins, 1)?.0;
                let v = self.and(v, 0xffff);
                let k = imm(2) & 7;
                let mut l: Vec<Val> = (0..8).map(|i| self.lane(a, i, 16)).collect();
                l[k as usize] = v;
                let r = self.pack(&l, 16);
                self.xset(d, r);
            }
            M::Cvtsi2ss | M::Cvtsi2sd => {
                let d = xd(ins, 0)?;
                let bits = match ins.op_kind(1) {
                    OpKind::Register => gpr(ins.op_register(1))?.1,
                    _ => ins.memory_size().size() as u32 * 8,
                };
                if bits != 32 && bits != 64 {
                    return None;
                }
                let v = self.xsrc(ins, 1)?.0;
                let ty = if mn == M::Cvtsi2ss { FTy::S } else { FTy::D };
                let r = self.fpop(
                    FpOp::FromInt {
                        bits: bits as u8,
                        signed: true,
                    },
                    ty,
                    v,
                    z,
                    z,
                );
                self.set_scalar(d, mn == M::Cvtsi2ss, r);
            }
            M::Cvttss2si | M::Cvtss2si | M::Cvttsd2si | M::Cvtsd2si => {
                let (_, bits, _) = gpr(ins.op_register(0))?;
                let s = self.xsrc(ins, 1)?.0;
                let ty = if matches!(mn, M::Cvttss2si | M::Cvtss2si) {
                    FTy::S
                } else {
                    FTy::D
                };
                let trunc = matches!(mn, M::Cvttss2si | M::Cvttsd2si);
                let r = self.fpop(
                    FpOp::XToInt {
                        bits: bits as u8,
                        trunc,
                    },
                    ty,
                    s,
                    z,
                    z,
                );
                self.write_gpr(ins, 0, r)?;
            }
            M::Cvtss2sd | M::Cvtsd2ss => {
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?.0;
                let to_s = mn == M::Cvtsd2ss;
                let r = self.fpop(FpOp::Cvt, if to_s { FTy::S } else { FTy::D }, s, z, z);
                self.set_scalar(d, to_s, r);
            }
            M::Cvtdq2ps | M::Cvttps2dq | M::Cvtps2dq => {
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?;
                let op = match mn {
                    M::Cvtdq2ps => FpOp::FromInt {
                        bits: 32,
                        signed: true,
                    },
                    _ => FpOp::XToInt {
                        bits: 32,
                        trunc: mn == M::Cvttps2dq,
                    },
                };
                let lo = self.fpop(op, FTy::S2, s.0, z, z);
                let hi = self.fpop(op, FTy::S2, s.1, z, z);
                self.xset(d, (lo, hi));
            }
            M::Cvtps2pd | M::Cvtdq2pd => {
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?.0;
                let op = if mn == M::Cvtps2pd {
                    FpOp::Cvt
                } else {
                    FpOp::FromInt {
                        bits: 32,
                        signed: true,
                    }
                };
                let l0 = self.and(s, 0xffff_ffff);
                let l1 = self.shr(s, 32);
                let lo = self.fpop(op, FTy::D, l0, z, z);
                let hi = self.fpop(op, FTy::D, l1, z, z);
                self.xset(d, (lo, hi));
            }
            M::Cvtpd2ps | M::Cvttpd2dq | M::Cvtpd2dq => {
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?;
                let (op, ty) = match mn {
                    M::Cvtpd2ps => (FpOp::Cvt, FTy::S),
                    _ => (
                        FpOp::XToInt {
                            bits: 32,
                            trunc: mn == M::Cvttpd2dq,
                        },
                        FTy::D,
                    ),
                };
                let x = self.fpop(op, ty, s.0, z, z);
                let y = self.fpop(op, ty, s.1, z, z);
                let x = self.and(x, 0xffff_ffff);
                let y = self.shl(y, 32);
                let lo = self.or(x, y);
                self.xset(d, (lo, z));
            }
            M::Movddup | M::Movshdup | M::Movsldup => {
                // SSE3 (Intel SDM vol. 2). MOVDDUP: dest = (src.q0, src.q0), source m64 or xmm.
                // MOVSHDUP: dest dwords = (s1, s1, s3, s3). MOVSLDUP: (s0, s0, s2, s2).
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?;
                let r = if mn == M::Movddup {
                    (s.0, s.0)
                } else {
                    let base = (mn == M::Movshdup) as u32;
                    let l: Vec<Val> = [0, 0, 2, 2]
                        .iter()
                        .map(|k| self.lane(s, k + base, 32))
                        .collect();
                    self.pack(&l, 32)
                };
                self.xset(d, r);
            }
            M::Psubusb | M::Psubusw | M::Paddusb | M::Paddusw => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let bits = if matches!(mn, M::Psubusb | M::Paddusb) { 8 } else { 16 };
                let sub = matches!(mn, M::Psubusb | M::Psubusw);
                let mx = mask(bits);
                let mut l = vec![];
                for i in 0..128 / bits {
                    let x = self.lane(a, i, bits);
                    let y = self.lane(b, i, bits);
                    if sub {
                        let lt = self.cmp(CmpOp::Ult, W64, x, y);
                        let df = self.sub(x, y);
                        let df = self.and(df, mx);
                        l.push(self.sel(lt, z, df));
                    } else {
                        let s = self.add(x, y);
                        let ov = self.cmp(CmpOp::Ugt, W64, s, Val::C(mx));
                        l.push(self.sel(ov, Val::C(mx), s));
                    }
                }
                let r = self.pack(&l, bits);
                self.xset(d, r);
            }
            M::Palignr => {
                // SSSE3: (dst:src) >> (imm * 8) bits, low 128 bits; a count above 31 gives 0.
                let d = xd(ins, 0)?;
                let s = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let k = imm(2) & 0xff;
                let w = [s.0, s.1, a.0, a.1];
                let (q, r) = ((k / 8) as usize, (k % 8) * 8);
                let mut out = [z; 2];
                for (j, o) in out.iter_mut().enumerate() {
                    let lo = w.get(j + q).copied();
                    let hi = w.get(j + q + 1).copied();
                    let mut acc = lo.unwrap_or(z);
                    if r != 0 {
                        acc = self.shr(acc, r);
                        if let Some(h) = hi {
                            let h = self.shl(h, 64 - r);
                            acc = self.or(acc, h);
                        }
                    }
                    *o = acc;
                }
                self.xset(d, (out[0], out[1]));
            }
            M::Pmaddwd => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let mut l = vec![];
                for i in 0..4 {
                    let mut acc = z;
                    for h in 0..2 {
                        let x = self.lane(a, i * 2 + h, 16);
                        let x = self.sext(x, 16);
                        let y = self.lane(b, i * 2 + h, 16);
                        let y = self.sext(y, 16);
                        let p = self.bin(BinOp::Mul, x, y);
                        acc = self.add(acc, p);
                    }
                    l.push(self.and(acc, 0xffff_ffff));
                }
                let r = self.pack(&l, 32);
                self.xset(d, r);
            }
            M::Pabsb | M::Pabsw | M::Pabsd => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let bits = match mn {
                    M::Pabsb => 8,
                    M::Pabsw => 16,
                    _ => 32,
                };
                let mut l = vec![];
                for i in 0..128 / bits {
                    let x = self.lane(b, i, bits);
                    let neg = self.sub(z, x);
                    let neg = self.and(neg, mask(bits));
                    let sgn = self.bit(x, bits - 1);
                    l.push(self.sel(sgn, neg, x));
                }
                let r = self.pack(&l, bits);
                self.xset(d, r);
            }
            M::Addsubps | M::Addsubpd => {
                // SSE3: even lanes subtract, odd lanes add.
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                if mn == M::Addsubpd {
                    let lo = self.fpop(FpOp::XSub, FTy::D, a.0, b.0, z);
                    let hi = self.fpop(FpOp::XAdd, FTy::D, a.1, b.1, z);
                    self.xset(d, (lo, hi));
                } else {
                    let mut l = vec![];
                    for i in 0..4 {
                        let x = self.lane(a, i, 32);
                        let y = self.lane(b, i, 32);
                        let op = if i % 2 == 0 { FpOp::XSub } else { FpOp::XAdd };
                        let r = self.fpop(op, FTy::S, x, y, z);
                        l.push(self.and(r, 0xffff_ffff));
                    }
                    let r = self.pack(&l, 32);
                    self.xset(d, r);
                }
            }
            M::Pshufb => {
                // SSSE3: for each byte i of the control (operand 1), bit 7 set gives 0, else the
                // destination byte selected by its low four bits.
                let d = xd(ins, 0)?;
                let m = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let mut l = vec![];
                for i in 0..16 {
                    let c = self.lane(m, i, 8);
                    let idx = self.and(c, 15);
                    let sel_hi = self.bit(idx, 3);
                    let half = self.sel(sel_hi, a.1, a.0);
                    let sh = self.and(idx, 7);
                    let sh = self.shl(sh, 3);
                    let b = self.bin(BinOp::Lshr, half, sh);
                    let b = self.and(b, 0xff);
                    let zero = self.bit(c, 7);
                    l.push(self.sel(zero, z, b));
                }
                let r = self.pack(&l, 8);
                self.xset(d, r);
            }
            M::Ldmxcsr => {
                let a = self.ea(ins)?;
                let v = self.load(a, 4);
                self.wr(MXCSR, v);
            }
            M::Stmxcsr => {
                let a = self.ea(ins)?;
                let v = self.rd(MXCSR);
                self.store(a, v, 4);
            }
            _ => return self.ext_sse(ins),
        }
        Some(())
    }
}
