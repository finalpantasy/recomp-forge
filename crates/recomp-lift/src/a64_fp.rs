//! AArch64 FP/SIMD frontend (scalar FP, the AdvSIMD forms compilers emit for float math,
//! SIMD&FP loads/stores) and exclusive/acquire-release accesses. Written from the Arm ARM
//! A64 encoding index and pseudocode. A 128-bit `v<n>` is two 64-bit IR registers
//! ([`vreg`]); vector ops run per 64-bit half (see `FTy::S2`).

use super::{bits, sx, Flow, Lb};
use crate::ir::*;

impl Lb {
    fn vget(&mut self, n: u32, hi: bool) -> Val {
        let dst = self.t();
        self.push(Op::ReadReg {
            dst,
            reg: vreg(n, hi),
        });
        Val::T(dst)
    }
    fn vset(&mut self, n: u32, hi: bool, v: Val) {
        self.push(Op::WriteReg {
            reg: vreg(n, hi),
            v,
        });
    }
    /// Scalar write: the low half gets `lo`, the high half is zeroed.
    fn vset_s(&mut self, n: u32, lo: Val) {
        self.vset(n, false, lo);
        self.vset(n, true, Val::C(0));
    }
    fn fop(&mut self, op: FpOp, ty: FTy, a: Val, b: Val, c: Val) -> Val {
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
    fn b64(&mut self, op: BinOp, a: Val, b: Val) -> Val {
        self.bin(op, W::W64, a, b)
    }
    /// Lane `idx` of `esize` bits from `v<n>`, zero-extended.
    fn lane(&mut self, n: u32, esize: u32, idx: u32) -> Val {
        let bit = esize * idx;
        let h = self.vget(n, bit >= 64);
        let s = self.b64(BinOp::Lshr, h, Val::C((bit % 64) as u64));
        if esize == 64 {
            s
        } else {
            self.ext(s, esize as u8, false)
        }
    }
    /// Insert the low `esize` bits of `x` into lane `idx` of `v<n>` (other lanes kept).
    fn set_lane(&mut self, n: u32, esize: u32, idx: u32, x: Val) {
        let bit = esize * idx;
        let hi = bit >= 64;
        let sh = (bit % 64) as u64;
        let m = if esize == 64 {
            u64::MAX
        } else {
            ((1u64 << esize) - 1) << sh
        };
        let old = self.vget(n, hi);
        let kept = self.b64(BinOp::And, old, Val::C(!m));
        let x = if esize == 64 {
            x
        } else {
            self.ext(x, esize as u8, false)
        };
        let x = self.b64(BinOp::Shl, x, Val::C(sh));
        let r = self.b64(BinOp::Or, kept, x);
        self.vset(n, hi, r);
    }
    /// Replicate the low `esize` bits of `x` (already zero-extended) over 64 bits.
    fn replicate(&mut self, x: Val, esize: u32) -> Val {
        if esize == 64 {
            return x;
        }
        let mut k = 0u64;
        let mut i = 0;
        while i < 64 {
            k |= 1 << i;
            i += esize;
        }
        self.b64(BinOp::Mul, x, Val::C(k))
    }
}

fn halves(q: bool) -> &'static [bool] {
    if q {
        &[false, true]
    } else {
        &[false]
    }
}

fn sreg(n: u32, d: bool) -> String {
    format!("{}{n}", if d { 'd' } else { 's' })
}

fn arr(n: u32, q: bool, esize: u32) -> String {
    let lanes = if q { 128 } else { 64 } / esize;
    let t = match esize {
        8 => 'b',
        16 => 'h',
        32 => 's',
        _ => 'd',
    };
    format!("v{n}.{lanes}{t}")
}

const SIGN32X2: u64 = 0x8000_0000_8000_0000;
const SIGN64: u64 = 1 << 63;

/// VFPExpandImm for an 8-bit FMOV immediate.
fn vfp_expand(imm8: u32, d: bool) -> u64 {
    let s = (imm8 >> 7) as u64;
    let b6 = (imm8 >> 6 & 1) as u64;
    let lo = (imm8 & 0x3f) as u64;
    if d {
        let exp = ((b6 ^ 1) << 10) | (if b6 == 1 { 0xff } else { 0 } << 2) | (lo >> 4);
        s << 63 | exp << 52 | (lo & 0xf) << 48
    } else {
        let exp = ((b6 ^ 1) << 7) | (if b6 == 1 { 0x1f } else { 0 } << 2) | (lo >> 4);
        s << 31 | exp << 23 | (lo & 0xf) << 19
    }
}

fn rep(v: u64, esize: u32) -> u64 {
    let mut r = 0;
    let mut i = 0;
    while i < 64 {
        r |= v << i;
        i += esize;
    }
    r
}

/// AdvSIMDExpandImm.
fn simd_expand(op: u32, cmode: u32, imm8: u64) -> u64 {
    match cmode >> 1 {
        0 => rep(imm8, 32),
        1 => rep(imm8 << 8, 32),
        2 => rep(imm8 << 16, 32),
        3 => rep(imm8 << 24, 32),
        4 => rep(imm8, 16),
        5 => rep(imm8 << 8, 16),
        6 if cmode & 1 == 0 => rep(imm8 << 8 | 0xff, 32),
        6 => rep(imm8 << 16 | 0xffff, 32),
        _ => match (cmode & 1, op) {
            (0, 0) => rep(imm8, 8),
            (0, _) => (0..8).fold(0, |r, i| {
                r | if imm8 >> i & 1 == 1 {
                    0xffu64 << (8 * i)
                } else {
                    0
                }
            }),
            (_, 0) => rep(vfp_expand(imm8 as u32, false), 32),
            _ => vfp_expand(imm8 as u32, true),
        },
    }
}

/// FP/SIMD data processing and SIMD&FP loads/stores (bits 27..26 = 11).
pub(super) fn lift_fp(b: &mut Lb, w: u32, pc: u64) -> Option<(String, Flow)> {
    let n = Flow::Next;
    let rd = bits(w, 0, 5);
    let rn = bits(w, 5, 5);
    let rm = bits(w, 16, 5);
    let q = bits(w, 30, 1) == 1;
    let u = bits(w, 29, 1);

    // ---------------------------------------------------------------- loads and stores
    if bits(w, 25, 1) == 0 {
        return lift_ldst(b, w, pc);
    }

    // ---------------------------------------------------------------- scalar FP <-> integer
    if w & 0x7f20_fc00 == 0x1e20_0000 {
        let sf = w >> 31 == 1;
        let ft = bits(w, 22, 2);
        let rmode = bits(w, 19, 2);
        let opc = bits(w, 16, 3);
        let gr = |x: u32, s: bool| super::rn(x, s, false);
        let bitsw = if sf { 64 } else { 32 };
        return match (rmode, opc) {
            (0, 2 | 3) if ft < 2 => {
                let x = b.rd(rn, false);
                let r = b.fop(
                    FpOp::FromInt {
                        bits: bitsw,
                        signed: opc == 2,
                    },
                    if ft == 1 { FTy::D } else { FTy::S },
                    x,
                    Val::C(0),
                    Val::C(0),
                );
                b.vset_s(rd, r);
                Some((
                    format!(
                        "{} {}, {}",
                        if opc == 2 { "scvtf" } else { "ucvtf" },
                        sreg(rd, ft == 1),
                        gr(rn, sf)
                    ),
                    n,
                ))
            }
            (3, 0 | 1) if ft < 2 => {
                let x = b.vget(rn, false);
                let r = b.fop(
                    FpOp::ToInt {
                        bits: bitsw,
                        signed: opc == 0,
                    },
                    if ft == 1 { FTy::D } else { FTy::S },
                    x,
                    Val::C(0),
                    Val::C(0),
                );
                b.wr(rd, false, r);
                Some((
                    format!(
                        "{} {}, {}",
                        if opc == 0 { "fcvtzs" } else { "fcvtzu" },
                        gr(rd, sf),
                        sreg(rn, ft == 1)
                    ),
                    n,
                ))
            }
            (0, 6) if (sf, ft) == (false, 0) || (sf, ft) == (true, 1) => {
                let x = b.vget(rn, false);
                let x = if sf { x } else { b.ext(x, 32, false) };
                b.wr(rd, false, x);
                Some((format!("fmov {}, {}", gr(rd, sf), sreg(rn, sf)), n))
            }
            (0, 7) if (sf, ft) == (false, 0) || (sf, ft) == (true, 1) => {
                let x = b.rd(rn, false);
                let x = if sf { x } else { b.ext(x, 32, false) };
                b.vset_s(rd, x);
                Some((format!("fmov {}, {}", sreg(rd, sf), gr(rn, sf)), n))
            }
            (1, 6) if sf && ft == 2 => {
                let x = b.vget(rn, true);
                b.wr(rd, false, x);
                Some((format!("fmov x{rd}, v{rn}.d[1]"), n))
            }
            (1, 7) if sf && ft == 2 => {
                let x = b.rd(rn, false);
                b.vset(rd, true, x);
                Some((format!("fmov v{rd}.d[1], x{rn}"), n))
            }
            _ => None,
        };
    }

    // ---------------------------------------------------------------- scalar FP 3-source
    if w & 0xff00_0000 == 0x1f00_0000 {
        let ft = bits(w, 22, 2);
        if ft > 1 {
            return None;
        }
        let d = ft == 1;
        let ty = if d { FTy::D } else { FTy::S };
        let sign = if d { SIGN64 } else { 0x8000_0000 };
        let (o1, o0) = (bits(w, 21, 1), bits(w, 15, 1));
        let ra = bits(w, 10, 5);
        let mut a = b.vget(ra, false);
        let mut x = b.vget(rn, false);
        let y = b.vget(rm, false);
        if o1 == 1 {
            a = b.b64(BinOp::Xor, a, Val::C(sign));
        }
        if o0 != o1 {
            x = b.b64(BinOp::Xor, x, Val::C(sign));
        }
        let r = b.fop(FpOp::MulAdd, ty, a, x, y);
        b.vset_s(rd, r);
        let m = ["fmadd", "fmsub", "fnmadd", "fnmsub"][(o1 * 2 + o0) as usize];
        return Some((
            format!(
                "{m} {}, {}, {}, {}",
                sreg(rd, d),
                sreg(rn, d),
                sreg(rm, d),
                sreg(ra, d)
            ),
            n,
        ));
    }

    // ---------------------------------------------------------------- scalar FP data processing
    if w & 0xff20_0000 == 0x1e20_0000 {
        let ft = bits(w, 22, 2);
        if ft > 1 {
            return None;
        }
        let d = ft == 1;
        let ty = if d { FTy::D } else { FTy::S };
        let sign = if d { SIGN64 } else { 0x8000_0000 };
        let wd = if d { W::W64 } else { W::W32 };
        match bits(w, 10, 2) {
            2 => {
                let opc = bits(w, 12, 4);
                let (op, m) = match opc {
                    0 => (FpOp::Mul, "fmul"),
                    1 => (FpOp::Div, "fdiv"),
                    2 => (FpOp::Add, "fadd"),
                    3 => (FpOp::Sub, "fsub"),
                    4 => (FpOp::Max, "fmax"),
                    5 => (FpOp::Min, "fmin"),
                    6 => (FpOp::MaxNm, "fmaxnm"),
                    7 => (FpOp::MinNm, "fminnm"),
                    8 => (FpOp::Mul, "fnmul"),
                    _ => return None,
                };
                let x = b.vget(rn, false);
                let y = b.vget(rm, false);
                let mut r = b.fop(op, ty, x, y, Val::C(0));
                if opc == 8 {
                    r = b.bin(BinOp::Xor, wd, r, Val::C(sign));
                }
                b.vset_s(rd, r);
                return Some((
                    format!("{m} {}, {}, {}", sreg(rd, d), sreg(rn, d), sreg(rm, d)),
                    n,
                ));
            }
            3 => {
                let cond = bits(w, 12, 4);
                let c = b.flag(FlagSel::Cond(cond as u8));
                let x = b.vget(rn, false);
                let y = b.vget(rm, false);
                let r = b.select(c, x, y);
                let r = if d { r } else { b.ext(r, 32, false) };
                b.vset_s(rd, r);
                return Some((
                    format!(
                        "fcsel {}, {}, {}, {}",
                        sreg(rd, d),
                        sreg(rn, d),
                        sreg(rm, d),
                        COND_NAMES[cond as usize]
                    ),
                    n,
                ));
            }
            1 => {
                let cond = bits(w, 12, 4);
                let c = b.flag(FlagSel::Cond(cond as u8));
                let x = b.vget(rn, false);
                let y = b.vget(rm, false);
                let f = b.fop(FpOp::Cmp, ty, x, y, Val::C(0));
                let imm = (bits(w, 0, 4) as u64) << 28;
                let r = b.select(c, f, Val::C(imm));
                b.setflags(FlagKind::Raw, W::W64, r, Val::C(0), Val::C(0));
                let m = if bits(w, 4, 1) == 1 {
                    "fccmpe"
                } else {
                    "fccmp"
                };
                return Some((
                    format!(
                        "{m} {}, {}, #{}, {}",
                        sreg(rn, d),
                        sreg(rm, d),
                        bits(w, 0, 4),
                        COND_NAMES[cond as usize]
                    ),
                    n,
                ));
            }
            _ => {}
        }
        if bits(w, 10, 5) == 0x10 {
            let opc = bits(w, 15, 6);
            let x = b.vget(rn, false);
            let (r, m, dd) = match opc {
                0 => (if d { x } else { b.ext(x, 32, false) }, "fmov", d),
                1 => (b.bin(BinOp::And, wd, x, Val::C(!sign)), "fabs", d),
                2 => (b.bin(BinOp::Xor, wd, x, Val::C(sign)), "fneg", d),
                3 => (b.fop(FpOp::Sqrt, ty, x, Val::C(0), Val::C(0)), "fsqrt", d),
                4 if d => (
                    b.fop(FpOp::Cvt, FTy::S, x, Val::C(0), Val::C(0)),
                    "fcvt",
                    false,
                ),
                5 if !d => (
                    b.fop(FpOp::Cvt, FTy::D, x, Val::C(0), Val::C(0)),
                    "fcvt",
                    true,
                ),
                _ => return None,
            };
            b.vset_s(rd, r);
            return Some((format!("{m} {}, {}", sreg(rd, dd), sreg(rn, d)), n));
        }
        if bits(w, 10, 4) == 8
            && bits(w, 14, 2) == 0
            && bits(w, 0, 3) == 0
            && (bits(w, 3, 1) == 0 || rm == 0)
        {
            let x = b.vget(rn, false);
            let zero = bits(w, 3, 1) == 1;
            let y = if zero { Val::C(0) } else { b.vget(rm, false) };
            let f = b.fop(FpOp::Cmp, ty, x, y, Val::C(0));
            b.setflags(FlagKind::Raw, W::W64, f, Val::C(0), Val::C(0));
            let m = if bits(w, 4, 1) == 1 { "fcmpe" } else { "fcmp" };
            let rhs = if zero {
                "#0.0".to_string()
            } else {
                sreg(rm, d)
            };
            return Some((format!("{m} {}, {rhs}", sreg(rn, d)), n));
        }
        if bits(w, 10, 3) == 4 && bits(w, 5, 5) == 0 {
            let v = vfp_expand(bits(w, 13, 8), d);
            b.vset_s(rd, Val::C(v));
            return Some((format!("fmov {}, #0x{v:x}", sreg(rd, d)), n));
        }
        return None;
    }

    // ---------------------------------------------------------------- AdvSIMD
    // modified immediate (MOVI/MVNI/ORR/BIC/FMOV vector)
    if w & 0x9ff8_0400 == 0x0f00_0400 {
        if bits(w, 11, 1) == 1 {
            return None;
        }
        let op = u;
        let cmode = bits(w, 12, 4);
        let imm8 = ((bits(w, 16, 3) << 5) | bits(w, 5, 5)) as u64;
        if op == 1 && cmode == 15 && !q {
            return None;
        }
        let imm = simd_expand(op, cmode, imm8);
        let is_orr_bic = cmode < 12 && cmode & 1 == 1 && (cmode < 8 || cmode < 12);
        let (m, val_of): (&str, u8) = if is_orr_bic {
            (if op == 0 { "orr" } else { "bic" }, 1)
        } else if cmode == 15 {
            ("fmov", 0)
        } else if op == 1 && cmode != 14 {
            ("mvni", 2)
        } else {
            ("movi", 0)
        };
        for &h in halves(q) {
            let r = match val_of {
                0 => Val::C(imm),
                2 => Val::C(!imm),
                _ => {
                    let old = b.vget(rd, h);
                    if op == 0 {
                        b.b64(BinOp::Or, old, Val::C(imm))
                    } else {
                        b.b64(BinOp::And, old, Val::C(!imm))
                    }
                }
            };
            b.vset(rd, h, r);
        }
        if !q {
            b.vset(rd, true, Val::C(0));
        }
        return Some((format!("{m} v{rd}, #0x{imm:x}"), n));
    }

    // copy: DUP / INS / UMOV / SMOV
    if w & 0x9fe0_8400 == 0x0e00_0400 {
        let imm5 = bits(w, 16, 5);
        let imm4 = bits(w, 11, 4);
        if imm5 & 0xf == 0 {
            return None;
        }
        let size = imm5.trailing_zeros();
        let esize = 8u32 << size;
        let idx = imm5 >> (size + 1);
        match (u, imm4) {
            (0, 0) | (0, 1) => {
                if size == 3 && !q {
                    return None;
                }
                let x = if imm4 == 0 {
                    b.lane(rn, esize, idx)
                } else {
                    let g = b.rd(rn, false);
                    if esize == 64 {
                        g
                    } else {
                        b.ext(g, esize as u8, false)
                    }
                };
                let r = b.replicate(x, esize);
                b.vset(rd, false, r);
                b.vset(rd, true, if q { r } else { Val::C(0) });
                let src = if imm4 == 0 {
                    format!("v{rn}[{idx}]")
                } else {
                    super::rn(rn, size == 3, false)
                };
                return Some((format!("dup {}, {src}", arr(rd, q, esize)), n));
            }
            (0, 5) | (0, 7) => {
                let signed = imm4 == 5;
                let ok = match (signed, q) {
                    (true, false) => size < 2,
                    (true, true) => size < 3,
                    (false, false) => size < 3,
                    (false, true) => size == 3,
                };
                if !ok {
                    return None;
                }
                let x = b.lane(rn, esize, idx);
                let x = if signed {
                    b.ext(x, esize as u8, true)
                } else {
                    x
                };
                let x = if signed && !q { b.ext(x, 32, false) } else { x };
                b.wr(rd, false, x);
                let m = if signed { "smov" } else { "umov" };
                return Some((format!("{m} {}, v{rn}[{idx}]", super::rn(rd, q, false)), n));
            }
            (0, 3) if q => {
                let g = b.rd(rn, false);
                b.set_lane(rd, esize, idx, g);
                return Some((
                    format!("ins v{rd}[{idx}], {}", super::rn(rn, size == 3, false)),
                    n,
                ));
            }
            (1, _) if q => {
                let idx2 = imm4 >> size;
                let x = b.lane(rn, esize, idx2);
                b.set_lane(rd, esize, idx, x);
                return Some((format!("ins v{rd}[{idx}], v{rn}[{idx2}]"), n));
            }
            _ => return None,
        }
    }
    // scalar DUP (element)
    if w & 0xffe0_fc00 == 0x5e00_0400 {
        let imm5 = bits(w, 16, 5);
        if imm5 & 0xf == 0 {
            return None;
        }
        let size = imm5.trailing_zeros();
        let idx = imm5 >> (size + 1);
        let x = b.lane(rn, 8 << size, idx);
        b.vset_s(rd, x);
        return Some((
            format!(
                "dup {}{rd}, v{rn}[{idx}]",
                ['b', 'h', 's', 'd'][size as usize]
            ),
            n,
        ));
    }

    // EXT
    if w & 0xbfe0_8400 == 0x2e00_0000 {
        let imm4 = bits(w, 11, 4);
        if !q && imm4 >= 8 {
            return None;
        }
        let words: Vec<Val> = if q {
            let a = b.vget(rn, false);
            let c = b.vget(rn, true);
            let e = b.vget(rm, false);
            let f = b.vget(rm, true);
            vec![a, c, e, f]
        } else {
            let a = b.vget(rn, false);
            let e = b.vget(rm, false);
            vec![a, e]
        };
        let mut out = vec![];
        for k in 0..halves(q).len() {
            let o = imm4 as usize * 8 + 64 * k;
            let (i, sh) = (o / 64, (o % 64) as u64);
            let lo = b.b64(BinOp::Lshr, words[i], Val::C(sh));
            let r = if sh == 0 {
                lo
            } else {
                let hi = b.b64(BinOp::Shl, words[i + 1], Val::C(64 - sh));
                b.b64(BinOp::Or, lo, hi)
            };
            out.push(r);
        }
        b.vset(rd, false, out[0]);
        b.vset(rd, true, if q { out[1] } else { Val::C(0) });
        return Some((
            format!(
                "ext {}, {}, {}, #{imm4}",
                arr(rd, q, 8),
                arr(rn, q, 8),
                arr(rm, q, 8)
            ),
            n,
        ));
    }

    // three-same (vector)
    if w & 0x9f20_0400 == 0x0e20_0400 {
        let opc = bits(w, 11, 5);
        let size = bits(w, 22, 2);
        if opc == 3 {
            let m = [["and", "bic", "orr", "orn"], ["eor", "bsl", "bit", "bif"]][u as usize]
                [size as usize];
            for &h in halves(q) {
                let x = b.vget(rn, h);
                let y = b.vget(rm, h);
                let r = match (u, size) {
                    (0, 0) => b.b64(BinOp::And, x, y),
                    (0, 1) => {
                        let ny = b.un(UnOp::Not, W::W64, y);
                        b.b64(BinOp::And, x, ny)
                    }
                    (0, 2) => b.b64(BinOp::Or, x, y),
                    (0, 3) => {
                        let ny = b.un(UnOp::Not, W::W64, y);
                        b.b64(BinOp::Or, x, ny)
                    }
                    (1, 0) => b.b64(BinOp::Xor, x, y),
                    _ => {
                        // BSL: d = (d & n) | (~d & m); BIT: d = (n & m) | (d & ~m); BIF: (n & ~m) | (d & m)
                        let dv = b.vget(rd, h);
                        let (sel, t, f) = match size {
                            1 => (dv, x, y),
                            2 => (y, x, dv),
                            _ => (y, dv, x),
                        };
                        let a1 = b.b64(BinOp::And, sel, t);
                        let ns = b.un(UnOp::Not, W::W64, sel);
                        let a2 = b.b64(BinOp::And, ns, f);
                        b.b64(BinOp::Or, a1, a2)
                    }
                };
                b.vset(rd, h, r);
            }
            if !q {
                b.vset(rd, true, Val::C(0));
            }
            return Some((
                format!(
                    "{m} {}, {}, {}",
                    arr(rd, q, 8),
                    arr(rn, q, 8),
                    arr(rm, q, 8)
                ),
                n,
            ));
        }
        if opc == 0x10 {
            if size == 3 && !q {
                return None;
            }
            let esize = 8u32 << size;
            let hm = if esize == 64 {
                SIGN64
            } else {
                rep(1u64 << (esize - 1), esize)
            };
            for &h in halves(q) {
                let x = b.vget(rn, h);
                let y = b.vget(rm, h);
                let r = if esize == 64 {
                    b.b64(if u == 0 { BinOp::Add } else { BinOp::Sub }, x, y)
                } else if u == 0 {
                    let xl = b.b64(BinOp::And, x, Val::C(!hm));
                    let yl = b.b64(BinOp::And, y, Val::C(!hm));
                    let s = b.b64(BinOp::Add, xl, yl);
                    let xy = b.b64(BinOp::Xor, x, y);
                    let t = b.b64(BinOp::And, xy, Val::C(hm));
                    b.b64(BinOp::Xor, s, t)
                } else {
                    let xh = b.b64(BinOp::Or, x, Val::C(hm));
                    let yl = b.b64(BinOp::And, y, Val::C(!hm));
                    let s = b.b64(BinOp::Sub, xh, yl);
                    let ny = b.un(UnOp::Not, W::W64, y);
                    let xy = b.b64(BinOp::Xor, x, ny);
                    let t = b.b64(BinOp::And, xy, Val::C(hm));
                    b.b64(BinOp::Xor, s, t)
                };
                b.vset(rd, h, r);
            }
            if !q {
                b.vset(rd, true, Val::C(0));
            }
            let m = if u == 0 { "add" } else { "sub" };
            return Some((
                format!(
                    "{m} {}, {}, {}",
                    arr(rd, q, esize),
                    arr(rn, q, esize),
                    arr(rm, q, esize)
                ),
                n,
            ));
        }
        if opc < 0x18 {
            return None;
        }
        let sz = size & 1 == 1;
        let a = size >> 1;
        if sz && !q {
            return None;
        }
        let (op, m) = match (u, a, opc) {
            (0, 0, 0x1a) => (FpOp::Add, "fadd"),
            (0, 1, 0x1a) => (FpOp::Sub, "fsub"),
            (1, 0, 0x1a) => (FpOp::AddPair, "faddp"),
            (1, 0, 0x1b) => (FpOp::Mul, "fmul"),
            (1, 0, 0x1f) => (FpOp::Div, "fdiv"),
            (0, 0, 0x1f) => (FpOp::RecipStep, "frecps"),
            (0, 1, 0x1f) => (FpOp::RSqrtStep, "frsqrts"),
            (0, 0, 0x1e) => (FpOp::Max, "fmax"),
            (0, 1, 0x1e) => (FpOp::Min, "fmin"),
            (0, 0, 0x18) => (FpOp::MaxNm, "fmaxnm"),
            (0, 1, 0x18) => (FpOp::MinNm, "fminnm"),
            (0, 0, 0x19) => (FpOp::MulAdd, "fmla"),
            (0, 1, 0x19) => (FpOp::MulAdd, "fmls"),
            _ => return None,
        };
        let esize = if sz { 64 } else { 32 };
        let ty = if sz { FTy::D } else { FTy::S2 };
        let neg = if sz { SIGN64 } else { SIGN32X2 };
        if op == FpOp::AddPair {
            let r = vec_pairwise(b, rn, rm, q, sz);
            b.vset(rd, false, r[0]);
            b.vset(rd, true, if q { r[1] } else { Val::C(0) });
        } else {
            let mut res = vec![];
            for &h in halves(q) {
                let x = b.vget(rn, h);
                let y = b.vget(rm, h);
                let r = if op == FpOp::MulAdd {
                    let acc = b.vget(rd, h);
                    let x = if m == "fmls" {
                        b.b64(BinOp::Xor, x, Val::C(neg))
                    } else {
                        x
                    };
                    b.fop(op, ty, acc, x, y)
                } else {
                    b.fop(op, ty, x, y, Val::C(0))
                };
                res.push(r);
            }
            b.vset(rd, false, res[0]);
            b.vset(rd, true, if q { res[1] } else { Val::C(0) });
        }
        return Some((
            format!(
                "{m} {}, {}, {}",
                arr(rd, q, esize),
                arr(rn, q, esize),
                arr(rm, q, esize)
            ),
            n,
        ));
    }
    // three-same (scalar): FRECPS / FRSQRTS
    if w & 0xdf20_0400 == 0x5e20_0400 {
        let opc = bits(w, 11, 5);
        let size = bits(w, 22, 2);
        let (sz, a) = (size & 1 == 1, size >> 1);
        let (op, m) = match (u, a, opc) {
            (0, 0, 0x1f) => (FpOp::RecipStep, "frecps"),
            (0, 1, 0x1f) => (FpOp::RSqrtStep, "frsqrts"),
            _ => return None,
        };
        let x = b.vget(rn, false);
        let y = b.vget(rm, false);
        let r = b.fop(op, if sz { FTy::D } else { FTy::S }, x, y, Val::C(0));
        b.vset_s(rd, r);
        return Some((
            format!("{m} {}, {}, {}", sreg(rd, sz), sreg(rn, sz), sreg(rm, sz)),
            n,
        ));
    }
    // two-register misc (vector and scalar)
    let vec2 = w & 0x9f3e_0c00 == 0x0e20_0800;
    let sca2 = w & 0xdf3e_0c00 == 0x5e20_0800;
    if vec2 || sca2 {
        let opc = bits(w, 12, 5);
        let size = bits(w, 22, 2);
        let (sz, a) = (size & 1 == 1, size >> 1);
        if vec2 && sz && !q {
            return None;
        }
        let bitsz = if sz { 64 } else { 32 };
        let (op, m): (Option<FpOp>, &str) = match (u, a, opc) {
            (0, 1, 0x1d) => (Some(FpOp::RecipEst), "frecpe"),
            (1, 1, 0x1d) => (Some(FpOp::RSqrtEst), "frsqrte"),
            (0, 1, 0x1b) => (
                Some(FpOp::ToInt {
                    bits: bitsz,
                    signed: true,
                }),
                "fcvtzs",
            ),
            (1, 1, 0x1b) => (
                Some(FpOp::ToInt {
                    bits: bitsz,
                    signed: false,
                }),
                "fcvtzu",
            ),
            (0, 0, 0x1d) => (
                Some(FpOp::FromInt {
                    bits: bitsz,
                    signed: true,
                }),
                "scvtf",
            ),
            (1, 0, 0x1d) => (
                Some(FpOp::FromInt {
                    bits: bitsz,
                    signed: false,
                }),
                "ucvtf",
            ),
            (0, 1, 0x0f) if vec2 => (None, "fabs"),
            (1, 1, 0x0f) if vec2 => (None, "fneg"),
            (1, 1, 0x1f) if vec2 => (Some(FpOp::Sqrt), "fsqrt"),
            _ => return None,
        };
        if sca2 {
            let x = b.vget(rn, false);
            let r = b.fop(
                op?,
                if sz { FTy::D } else { FTy::S },
                x,
                Val::C(0),
                Val::C(0),
            );
            b.vset_s(rd, r);
            return Some((format!("{m} {}, {}", sreg(rd, sz), sreg(rn, sz)), n));
        }
        let sign = if sz { SIGN64 } else { SIGN32X2 };
        let mut res = vec![];
        for &h in halves(q) {
            let x = b.vget(rn, h);
            let r = match (op, m) {
                (Some(op), _) => b.fop(
                    op,
                    if sz { FTy::D } else { FTy::S2 },
                    x,
                    Val::C(0),
                    Val::C(0),
                ),
                (None, "fabs") => b.b64(BinOp::And, x, Val::C(!sign)),
                _ => b.b64(BinOp::Xor, x, Val::C(sign)),
            };
            res.push(r);
        }
        b.vset(rd, false, res[0]);
        b.vset(rd, true, if q { res[1] } else { Val::C(0) });
        let e = if sz { 64 } else { 32 };
        return Some((format!("{m} {}, {}", arr(rd, q, e), arr(rn, q, e)), n));
    }
    // scalar pairwise FADDP
    if w & 0xdf3e_0c00 == 0x5e30_0800 {
        let size = bits(w, 22, 2);
        if u != 1 || bits(w, 12, 5) != 0x0d || size >> 1 != 0 {
            return None;
        }
        let sz = size == 1;
        let r = if sz {
            let x = b.vget(rn, false);
            let y = b.vget(rn, true);
            b.fop(FpOp::Add, FTy::D, x, y, Val::C(0))
        } else {
            let x = b.vget(rn, false);
            b.fop(FpOp::AddPair, FTy::S2, x, Val::C(0), Val::C(0))
        };
        b.vset_s(rd, r);
        return Some((format!("faddp {}, v{rn}", sreg(rd, sz)), n));
    }
    // by element (vector and scalar): FMLA / FMLS / FMUL
    let vel = w & 0x9f00_0400 == 0x0f00_0000;
    let sel = w & 0xdf00_0400 == 0x5f00_0000;
    if vel || sel {
        let size = bits(w, 22, 2);
        let opc = bits(w, 12, 4);
        let (h_, l_, m_) = (bits(w, 11, 1), bits(w, 21, 1), bits(w, 20, 1));
        let (mname, op) = match (u, opc) {
            (0, 1) => ("fmla", FpOp::MulAdd),
            (0, 5) => ("fmls", FpOp::MulAdd),
            (0, 9) => ("fmul", FpOp::Mul),
            _ => return None,
        };
        let (sz, idx) = match size {
            2 => (false, h_ << 1 | l_),
            3 if l_ == 0 && (sel || q) => (true, h_),
            _ => return None,
        };
        let rmv = m_ << 4 | bits(w, 16, 4);
        let esize = if sz { 64 } else { 32 };
        let e = b.lane(rmv, esize, idx);
        let e = b.replicate(e, esize);
        let neg = if sz { SIGN64 } else { SIGN32X2 };
        let hs: &[bool] = if sel { &[false] } else { halves(q) };
        let ty = match (sz, sel) {
            (true, _) => FTy::D,
            (false, true) => FTy::S,
            (false, false) => FTy::S2,
        };
        let mut res = vec![];
        for &h in hs {
            let x = b.vget(rn, h);
            let r = if op == FpOp::MulAdd {
                let acc = b.vget(rd, h);
                let x = if mname == "fmls" {
                    b.b64(BinOp::Xor, x, Val::C(neg))
                } else {
                    x
                };
                b.fop(op, ty, acc, x, e)
            } else {
                b.fop(op, ty, x, e, Val::C(0))
            };
            res.push(r);
        }
        b.vset(rd, false, res[0]);
        b.vset(rd, true, if hs.len() == 2 { res[1] } else { Val::C(0) });
        let txt = if sel {
            format!("{mname} {}, {}, v{rmv}[{idx}]", sreg(rd, sz), sreg(rn, sz))
        } else {
            format!(
                "{mname} {}, {}, v{rmv}[{idx}]",
                arr(rd, q, esize),
                arr(rn, q, esize)
            )
        };
        return Some((txt, n));
    }
    None
}

/// Pairwise add of the lanes of `n:m` (FADDP vector).
fn vec_pairwise(b: &mut Lb, rn: u32, rm: u32, q: bool, sz: bool) -> Vec<Val> {
    let mut srcs = vec![];
    for r in [rn, rm] {
        for &h in halves(q) {
            srcs.push(b.vget(r, h));
        }
    }
    // pair sums in lane order: n's lanes then m's lanes
    let sums: Vec<Val> = if sz {
        vec![
            b.fop(FpOp::Add, FTy::D, srcs[0], srcs[1], Val::C(0)),
            b.fop(FpOp::Add, FTy::D, srcs[2], srcs[3], Val::C(0)),
        ]
    } else {
        srcs.iter()
            .map(|&s| b.fop(FpOp::AddPair, FTy::S2, s, Val::C(0), Val::C(0)))
            .collect::<Vec<_>>()
    };
    if sz {
        return sums;
    }
    let mut out = vec![];
    for k in 0..sums.len() / 2 {
        let hi = b.b64(BinOp::Shl, sums[2 * k + 1], Val::C(32));
        out.push(b.b64(BinOp::Or, sums[2 * k], hi));
    }
    out
}

fn load_v(b: &mut Lb, rt: u32, addr: Val, bytes: u32) {
    if bytes == 16 {
        let lo = b.load(addr, 8, false);
        let a2 = b.b64(BinOp::Add, addr, Val::C(8));
        let hi = b.load(a2, 8, false);
        b.vset(rt, false, lo);
        b.vset(rt, true, hi);
    } else {
        let v = b.load(addr, bytes as u8, false);
        b.vset_s(rt, v);
    }
}

fn store_v(b: &mut Lb, rt: u32, addr: Val, bytes: u32) {
    let lo = b.vget(rt, false);
    if bytes == 16 {
        b.store(addr, lo, 8);
        let a2 = b.b64(BinOp::Add, addr, Val::C(8));
        let hi = b.vget(rt, true);
        b.store(a2, hi, 8);
    } else {
        b.store(addr, lo, bytes as u8);
    }
}

fn vname(bytes: u32, n: u32) -> String {
    let c = match bytes {
        1 => 'b',
        2 => 'h',
        4 => 's',
        8 => 'd',
        _ => 'q',
    };
    format!("{c}{n}")
}

/// SIMD&FP loads and stores (bit 26 = 1, bit 25 = 0).
fn lift_ldst(b: &mut Lb, w: u32, pc: u64) -> Option<(String, Flow)> {
    let n = Flow::Next;
    let rt = bits(w, 0, 5);
    let rn = bits(w, 5, 5);
    let q = bits(w, 30, 1) == 1;
    // LDR (literal)
    if w & 0x3f00_0000 == 0x1c00_0000 {
        let bytes = match bits(w, 30, 2) {
            0 => 4,
            1 => 8,
            2 => 16,
            _ => return None,
        };
        let a = pc.wrapping_add(sx((bits(w, 5, 19) as u64) << 2, 21) as u64);
        load_v(b, rt, Val::C(a), bytes);
        return Some((format!("ldr {}, 0x{a:x}", vname(bytes, rt)), n));
    }
    // LDP/STP/LDNP/STNP
    if w & 0x3e00_0000 == 0x2c00_0000 {
        let bytes = match bits(w, 30, 2) {
            0 => 4u32,
            1 => 8,
            2 => 16,
            _ => return None,
        };
        let mode = bits(w, 23, 2);
        let l = bits(w, 22, 1) == 1;
        let rt2 = bits(w, 10, 5);
        let imm = (sx(bits(w, 15, 7) as u64, 7) * bytes as i64) as u64;
        let base = b.rd(rn, true);
        let addr = if mode == 1 {
            base
        } else {
            b.b64(BinOp::Add, base, Val::C(imm))
        };
        let addr2 = b.b64(BinOp::Add, addr, Val::C(bytes as u64));
        if l {
            // read both before writing (rt == rt2 is CONSTRAINED UNPREDICTABLE; last wins)
            load_v(b, rt, addr, bytes);
            load_v(b, rt2, addr2, bytes);
        } else {
            store_v(b, rt, addr, bytes);
            store_v(b, rt2, addr2, bytes);
        }
        if mode == 1 || mode == 3 {
            let nb = if mode == 1 {
                b.b64(BinOp::Add, base, Val::C(imm))
            } else {
                addr
            };
            b.wr(rn, true, nb);
        }
        let m = match (l, mode == 0) {
            (true, false) => "ldp",
            (true, true) => "ldnp",
            (false, false) => "stp",
            (false, true) => "stnp",
        };
        return Some((
            format!(
                "{m} {}, {}, [x{rn}], #{}",
                vname(bytes, rt),
                vname(bytes, rt2),
                imm as i64
            ),
            n,
        ));
    }
    // LDR/STR (immediate, unscaled, register)
    if w & 0x3e00_0000 == 0x3c00_0000 {
        let size = bits(w, 30, 2);
        let opc = bits(w, 22, 2);
        let (bytes, load) = match (size, opc) {
            (0, 2) => (16u32, false),
            (0, 3) => (16, true),
            (s, 0) => (1 << s, false),
            (s, 1) => (1 << s, true),
            _ => return None,
        };
        let scale = bytes.trailing_zeros();
        let mut wb = None;
        let mut m = if load { "ldr" } else { "str" };
        let addr = if bits(w, 24, 1) == 1 {
            let base = b.rd(rn, true);
            b.b64(BinOp::Add, base, Val::C((bits(w, 10, 12) as u64) << scale))
        } else if bits(w, 21, 1) == 0 {
            let imm = sx(bits(w, 12, 9) as u64, 9) as u64;
            let base = b.rd(rn, true);
            match bits(w, 10, 2) {
                0 => {
                    m = if load { "ldur" } else { "stur" };
                    b.b64(BinOp::Add, base, Val::C(imm))
                }
                1 => {
                    wb = Some(b.b64(BinOp::Add, base, Val::C(imm)));
                    base
                }
                3 => {
                    let a = b.b64(BinOp::Add, base, Val::C(imm));
                    wb = Some(a);
                    a
                }
                _ => return None,
            }
        } else if bits(w, 10, 2) == 2 {
            let option = bits(w, 13, 3);
            if option & 2 == 0 {
                return None;
            }
            let base = b.rd(rn, true);
            let off = b.rd(bits(w, 16, 5), false);
            let off = match option {
                2 => b.ext(off, 32, false),
                6 => b.ext(off, 32, true),
                _ => off,
            };
            let s = bits(w, 12, 1) * scale;
            let off = if s > 0 {
                b.b64(BinOp::Shl, off, Val::C(s as u64))
            } else {
                off
            };
            b.b64(BinOp::Add, base, off)
        } else {
            return None;
        };
        if load {
            load_v(b, rt, addr, bytes);
        } else {
            store_v(b, rt, addr, bytes);
        }
        if let Some(nb) = wb {
            b.wr(rn, true, nb);
        }
        return Some((format!("{m} {}, [x{rn}]", vname(bytes, rt)), n));
    }
    // LD1/ST1 (multiple structures), no offset or post-index
    // Arm ARM (DDI 0487) C4.1.69 "Advanced SIMD load/store multiple structures" (and the
    // post-indexed table): opcode bits 15:12 select 0111 LD1/ST1 x1, 1010 x2, 0110 x3, 0010 x4;
    // 0000 (LD4/ST4), 0100 (LD3/ST3) and 1000 (LD2/ST2) interleave and are left out.
    // All element sizes move the same bytes for LD1/ST1, so size is not needed.
    let multi = w & 0xbfbf_0000 == 0x0c00_0000 || w & 0xbfa0_0000 == 0x0c80_0000;
    if multi {
        let l = bits(w, 22, 1) == 1;
        let nregs = match bits(w, 12, 4) {
            7 => 1,
            10 => 2,
            6 => 3,
            2 => 4,
            _ => return None,
        };
        let bytes = if q { 16 } else { 8 };
        let base = b.rd(rn, true);
        for i in 0..nregs {
            let r = (rt + i) % 32;
            let a = b.b64(BinOp::Add, base, Val::C((i * bytes) as u64));
            if l {
                load_v(b, r, a, bytes);
            } else {
                store_v(b, r, a, bytes);
            }
        }
        post_index(b, w, base, rn, (nregs * bytes) as u64);
        let m = if l { "ld1" } else { "st1" };
        return Some((format!("{m} {{v{rt}..+{nregs}}}, [x{rn}]"), n));
    }
    // LD1/ST1 (single structure) and LD1R
    let single = w & 0xbf9f_0000 == 0x0d00_0000 || w & 0xbf80_0000 == 0x0d80_0000;
    if single && bits(w, 21, 1) == 0 {
        let l = bits(w, 22, 1) == 1;
        let opc = bits(w, 13, 3);
        let s = bits(w, 12, 1);
        let size = bits(w, 10, 2);
        let qb = q as u32;
        if opc == 6 {
            if !l || s == 1 {
                return None;
            }
            let esize = 8u32 << size;
            let base = b.rd(rn, true);
            let x = b.load(base, (esize / 8) as u8, false);
            let r = b.replicate(x, esize);
            b.vset(rt, false, r);
            b.vset(rt, true, if q { r } else { Val::C(0) });
            post_index(b, w, base, rn, (esize / 8) as u64);
            return Some((format!("ld1r {{{}}}, [x{rn}]", arr(rt, q, esize)), n));
        }
        let (esize, idx) = match (opc, size) {
            (0, _) => (8u32, qb << 3 | s << 2 | size),
            (2, 0 | 2) => (16, qb << 2 | s << 1 | size >> 1),
            (4, 0) => (32, qb << 1 | s),
            (4, 1) if s == 0 => (64, qb),
            _ => return None,
        };
        let base = b.rd(rn, true);
        if l {
            let x = b.load(base, (esize / 8) as u8, false);
            b.set_lane(rt, esize, idx, x);
        } else {
            let x = b.lane(rt, esize, idx);
            b.store(base, x, (esize / 8) as u8);
        }
        post_index(b, w, base, rn, (esize / 8) as u64);
        let m = if l { "ld1" } else { "st1" };
        return Some((format!("{m} {{v{rt}}}[{idx}], [x{rn}]"), n));
    }
    None
}

/// Post-index writeback for LD1/ST1 (bit 23): Rm = 31 adds the transfer size, else Xm.
fn post_index(b: &mut Lb, w: u32, base: Val, rn: u32, size: u64) {
    if bits(w, 23, 1) == 0 {
        return;
    }
    let rm = bits(w, 16, 5);
    let off = if rm == 31 {
        Val::C(size)
    } else {
        b.rd(rm, false)
    };
    let nb = b.b64(BinOp::Add, base, off);
    b.wr(rn, true, nb);
}

/// Exclusives and acquire/release (bits 29..24 = 001000), single-thread model: a store
/// exclusive always succeeds (status 0); ordering has no effect in a single thread.
pub(super) fn lift_excl(b: &mut Lb, w: u32) -> Option<(String, Flow)> {
    let size = bits(w, 30, 2);
    let (o2, l, o1, o0) = (
        bits(w, 23, 1),
        bits(w, 22, 1) == 1,
        bits(w, 21, 1),
        bits(w, 15, 1),
    );
    let rs = bits(w, 16, 5);
    let rt2 = bits(w, 10, 5);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    if o1 != 0 || rt2 != 31 {
        return None;
    }
    let bytes = 1u8 << size;
    let x = size == 3;
    let sfx = ["b", "h", "", ""][size as usize];
    let m = match (o2, l, o0) {
        (0, true, 0) if rs == 31 => "ldxr",
        (0, true, 1) if rs == 31 => "ldaxr",
        (0, false, 0) => "stxr",
        (0, false, 1) => "stlxr",
        (1, true, 1) if rs == 31 => "ldar",
        (1, false, 1) if rs == 31 => "stlr",
        _ => return None,
    };
    let addr = b.rd(rn, true);
    if l {
        let v = b.load(addr, bytes, false);
        b.wr(rt, false, v);
    } else {
        let v = b.rd(rt, false);
        b.store(addr, v, bytes);
        if o2 == 0 {
            b.wr(rs, false, Val::C(0));
        }
    }
    let txt = if !l && o2 == 0 {
        format!("{m}{sfx} w{rs}, {}, [x{rn}]", super::rn(rt, x, false))
    } else {
        format!("{m}{sfx} {}, [x{rn}]", super::rn(rt, x, false))
    };
    Some((txt, Flow::Next))
}
