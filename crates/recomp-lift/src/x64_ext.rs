//! Later x86-64 additions (Intel SDM vol. 2 semantics): SHA-1/SHA-256 instructions, AES-NI,
//! PCLMULQDQ, SSE4 inserts/extracts/blends, saturating byte/word subtracts, horizontal float
//! adds, BMI (BZHI, RORX, ANDN), ENTER, JRCXZ/LOOP, STC, PUSHFQ/POPFQ and the byte string
//! instructions LODSB, SCASB, CMPSB and XLATB (direction flag assumed clear, as everywhere else).
//!
//! AES SubBytes is computed without a table: eight bytes at a time in a 64-bit word, the GF(2^8)
//! inverse as x^254 with a shift-and-xor multiplier, then the affine step. VEX/ymm forms stay
//! unhandled.
use super::sse::xd;
use super::*;

type V2 = (Val, Val);

const B1: u64 = 0x0101_0101_0101_0101;

impl Xb {
    fn band(&mut self, a: Val, b: Val) -> Val {
        self.bin(BinOp::And, a, b)
    }
    fn add32(&mut self, a: Val, b: Val) -> Val {
        self.binw(BinOp::Add, W::W32, a, b)
    }
    fn ror32(&mut self, x: Val, k: u32) -> Val {
        self.binw(BinOp::Ror, W::W32, x, Val::C(k as u64))
    }
    fn xor3(&mut self, a: Val, b: Val, c: Val) -> Val {
        let t = self.xor(a, b);
        self.xor(t, c)
    }

    // ------------------------------------------------------------------ SHA

    fn sha(&mut self, ins: &Instruction) -> Option<()> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let d = xd(ins, 0)?;
        let s = self.xsrc(ins, 1)?;
        let a = self.xget(d);
        let l = |x: &mut Self, v: V2, i: u32| x.lane(v, i, 32);
        let out: V2 = match mn {
            M::Sha256rnds2 => {
                let wk = self.xget(0);
                let (mut va, mut vb, mut vc, mut vd) = (l(self, s, 3), l(self, s, 2), l(self, a, 3), l(self, a, 2));
                let (mut ve, mut vf, mut vg, mut vh) = (l(self, s, 1), l(self, s, 0), l(self, a, 1), l(self, a, 0));
                for i in 0..2 {
                    let w = l(self, wk, i);
                    let fg = self.xor(vf, vg);
                    let t = self.band(ve, fg);
                    let ch = self.xor(vg, t);
                    let (r6, r11, r25) = (self.ror32(ve, 6), self.ror32(ve, 11), self.ror32(ve, 25));
                    let s1 = self.xor3(r6, r11, r25);
                    let ab = self.band(va, vb);
                    let axb = self.xor(va, vb);
                    let t = self.band(vc, axb);
                    let maj = self.xor(ab, t);
                    let (r2, r13, r22) = (self.ror32(va, 2), self.ror32(va, 13), self.ror32(va, 22));
                    let s0 = self.xor3(r2, r13, r22);
                    let t1 = self.add32(vh, s1);
                    let t1 = self.add32(t1, ch);
                    let t1 = self.add32(t1, w);
                    let na = self.add32(t1, maj);
                    let na = self.add32(na, s0);
                    let ne = self.add32(t1, vd);
                    (vh, vg, vf, ve, vd, vc, vb, va) = (vg, vf, ve, ne, vc, vb, va, na);
                }
                self.pack(&[vf, ve, vb, va], 32)
            }
            M::Sha256msg1 => {
                let w4 = l(self, s, 0);
                let ws = [l(self, a, 0), l(self, a, 1), l(self, a, 2), l(self, a, 3), w4];
                let mut o = vec![];
                for i in 0..4 {
                    let x = ws[i + 1];
                    let (r7, r18, sh) = (self.ror32(x, 7), self.ror32(x, 18), self.shr(x, 3));
                    let s0 = self.xor3(r7, r18, sh);
                    o.push(self.add32(ws[i], s0));
                }
                self.pack(&o, 32)
            }
            M::Sha256msg2 => {
                let (w14, w15) = (l(self, s, 2), l(self, s, 3));
                let sig1 = |x: &mut Self, v: Val| {
                    let (r17, r19, sh) = (x.ror32(v, 17), x.ror32(v, 19), x.shr(v, 10));
                    x.xor3(r17, r19, sh)
                };
                let mut w = [l(self, a, 0), l(self, a, 1), l(self, a, 2), l(self, a, 3)];
                let sg = sig1(self, w14);
                w[0] = self.add32(w[0], sg);
                let sg = sig1(self, w15);
                w[1] = self.add32(w[1], sg);
                let sg = sig1(self, w[0]);
                w[2] = self.add32(w[2], sg);
                let sg = sig1(self, w[1]);
                w[3] = self.add32(w[3], sg);
                self.pack(&w, 32)
            }
            M::Sha1nexte => {
                let e = l(self, a, 3);
                let e = self.ror32(e, 2);
                let top = l(self, s, 3);
                let top = self.add32(top, e);
                let o = [l(self, s, 0), l(self, s, 1), l(self, s, 2), top];
                self.pack(&o, 32)
            }
            M::Sha1msg1 => {
                let o = [
                    {
                        let (x, y) = (l(self, s, 2), l(self, a, 0));
                        self.xor(x, y)
                    },
                    {
                        let (x, y) = (l(self, s, 3), l(self, a, 1));
                        self.xor(x, y)
                    },
                    {
                        let (x, y) = (l(self, a, 0), l(self, a, 2));
                        self.xor(x, y)
                    },
                    {
                        let (x, y) = (l(self, a, 1), l(self, a, 3));
                        self.xor(x, y)
                    },
                ];
                self.pack(&o, 32)
            }
            M::Sha1msg2 => {
                let (w13, w14, w15) = (l(self, s, 2), l(self, s, 1), l(self, s, 0));
                let mut w = [Val::C(0); 4];
                let t = l(self, a, 3);
                let t = self.xor(t, w13);
                w[0] = self.ror32(t, 31);
                let t = l(self, a, 2);
                let t = self.xor(t, w14);
                w[1] = self.ror32(t, 31);
                let t = l(self, a, 1);
                let t = self.xor(t, w15);
                w[2] = self.ror32(t, 31);
                let t = l(self, a, 0);
                let t = self.xor(t, w[0]);
                w[3] = self.ror32(t, 31);
                // DEST = W16 (high lane) .. W19 (low lane)
                self.pack(&[w[3], w[2], w[1], w[0]], 32)
            }
            M::Sha1rnds4 => {
                let fsel = (ins.immediate(2) & 3) as u32;
                let k = [0x5a82_7999u64, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6][fsel as usize];
                let (mut va, mut vb, mut vc, mut vd) = (l(self, a, 3), l(self, a, 2), l(self, a, 1), l(self, a, 0));
                let mut ve = Val::C(0);
                for i in 0..4 {
                    let w = l(self, s, 3 - i);
                    let f = match fsel {
                        0 => {
                            let cd = self.xor(vc, vd);
                            let t = self.band(vb, cd);
                            self.xor(vd, t)
                        }
                        2 => {
                            let bc = self.band(vb, vc);
                            let bxc = self.xor(vb, vc);
                            let t = self.band(vd, bxc);
                            self.xor(bc, t)
                        }
                        _ => self.xor3(vb, vc, vd),
                    };
                    let r5 = self.ror32(va, 27);
                    let t = self.add32(r5, f);
                    let t = self.add32(t, ve);
                    let t = self.add32(t, w);
                    let na = self.add32(t, Val::C(k));
                    let nc = self.ror32(vb, 2);
                    (ve, vd, vc, vb, va) = (vd, vc, nc, va, na);
                }
                self.pack(&[vd, vc, vb, va], 32)
            }
            _ => return None,
        };
        self.xset(d, out);
        Some(())
    }

    // ------------------------------------------------------------------ AES

    fn xtime8(&mut self, x: Val) -> Val {
        let lo = self.and(x, 0x7f7f_7f7f_7f7f_7f7f);
        let sh = self.shl(lo, 1);
        let hi = self.shr(x, 7);
        let hi = self.and(hi, B1);
        let red = self.bin(BinOp::Mul, hi, Val::C(0x1b));
        self.xor(sh, red)
    }

    /// GF(2^8) product of the eight packed bytes of `a` and `b`.
    fn gfmul8(&mut self, a: Val, b: Val) -> Val {
        let mut acc = Val::C(0);
        let mut a = a;
        for i in 0..8 {
            let bi = self.shr(b, i);
            let bi = self.and(bi, B1);
            let m = self.bin(BinOp::Mul, bi, Val::C(0xff));
            let t = self.band(a, m);
            acc = self.xor(acc, t);
            if i < 7 {
                a = self.xtime8(a);
            }
        }
        acc
    }

    /// x^254 per byte (the inverse; zero stays zero).
    fn gfinv8(&mut self, x: Val) -> Val {
        let a2 = self.gfmul8(x, x);
        let a3 = self.gfmul8(a2, x);
        let a6 = self.gfmul8(a3, a3);
        let a12 = self.gfmul8(a6, a6);
        let a15 = self.gfmul8(a12, a3);
        let mut t = a15;
        for _ in 0..4 {
            t = self.gfmul8(t, t);
        }
        let a252 = self.gfmul8(t, a12);
        self.gfmul8(a252, a2)
    }

    /// Rotate every byte left by `k` (1..7).
    fn rolb(&mut self, x: Val, k: u32) -> Val {
        let hi_m = ((0xffu64 << k) & 0xff) * B1;
        let lo_m = ((1u64 << k) - 1) * B1;
        let a = self.shl(x, k);
        let a = self.and(a, hi_m);
        let b = self.shr(x, 8 - k);
        let b = self.and(b, lo_m);
        self.or(a, b)
    }

    fn sbox8(&mut self, x: Val) -> Val {
        let i = self.gfinv8(x);
        let mut acc = self.xor(i, Val::C(0x63 * B1));
        for k in 1..=4 {
            let r = self.rolb(i, k);
            acc = self.xor(acc, r);
        }
        acc
    }

    fn isbox8(&mut self, x: Val) -> Val {
        let (a, b, c) = (self.rolb(x, 1), self.rolb(x, 3), self.rolb(x, 6));
        let y = self.xor3(a, b, c);
        let y = self.xor(y, Val::C(0x05 * B1));
        self.gfinv8(y)
    }

    /// Byte `j` of every 32-bit lane takes byte `j + n` (n = 1..3, wrapping within the lane).
    fn rotcol(&mut self, x: Val, n: u32) -> Val {
        let keep = (0xffff_ffffu64 >> (8 * n)) * 0x0000_0001_0000_0001;
        let a = self.shr(x, 8 * n);
        let a = self.and(a, keep);
        let b = self.shl(x, 32 - 8 * n);
        let b = self.and(b, !keep);
        self.or(a, b)
    }

    fn mixcol(&mut self, x: Val) -> Val {
        let (r1, r2, r3) = (self.rotcol(x, 1), self.rotcol(x, 2), self.rotcol(x, 3));
        let t = self.xor(x, r1);
        let t = self.xtime8(t);
        let u = self.xor3(r1, r2, r3);
        self.xor(t, u)
    }

    fn invmixcol(&mut self, x: Val) -> Val {
        let r2 = self.rotcol(x, 2);
        let t = self.xor(x, r2);
        let t = self.xtime8(t);
        let t = self.xtime8(t);
        let y = self.xor(x, t);
        self.mixcol(y)
    }

    fn byte_perm(&mut self, v: V2, perm: [u32; 16]) -> V2 {
        let l: Vec<Val> = perm.iter().map(|&p| self.lane(v, p, 8)).collect();
        self.pack(&l, 8)
    }

    fn aes(&mut self, ins: &Instruction) -> Option<()> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let d = xd(ins, 0)?;
        let s = self.xsrc(ins, 1)?;
        let out: V2 = match mn {
            M::Aesenc | M::Aesenclast | M::Aesdec | M::Aesdeclast => {
                let st = self.xget(d);
                let dec = matches!(mn, M::Aesdec | M::Aesdeclast);
                let last = matches!(mn, M::Aesenclast | M::Aesdeclast);
                let perm = if dec {
                    [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
                } else {
                    [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
                };
                let st = self.byte_perm(st, perm);
                let mut h = [st.0, st.1];
                for x in h.iter_mut() {
                    *x = if dec { self.isbox8(*x) } else { self.sbox8(*x) };
                    if !last {
                        *x = if dec { self.invmixcol(*x) } else { self.mixcol(*x) };
                    }
                }
                (self.xor(h[0], s.0), self.xor(h[1], s.1))
            }
            M::Aesimc => (self.invmixcol(s.0), self.invmixcol(s.1)),
            M::Aeskeygenassist => {
                let rcon = ins.immediate(2) & 0xff;
                let x1 = self.lane(s, 1, 32);
                let x3 = self.lane(s, 3, 32);
                let hi = self.shl(x3, 32);
                let v = self.or(x1, hi);
                let sb = self.sbox8(v);
                let w0 = self.and(sb, 0xffff_ffff);
                let w1 = self.shr(sb, 32);
                let r0 = self.ror32(w0, 8);
                let r0 = self.xor(r0, Val::C(rcon));
                let r1 = self.ror32(w1, 8);
                let r1 = self.xor(r1, Val::C(rcon));
                self.pack(&[w0, r0, w1, r1], 32)
            }
            _ => return None,
        };
        self.xset(d, out);
        Some(())
    }

    fn pclmul(&mut self, ins: &Instruction) -> Option<()> {
        let d = xd(ins, 0)?;
        let s = self.xsrc(ins, 1)?;
        let a = self.xget(d);
        let k = ins.immediate(2) as u32;
        let x = if k & 1 == 0 { a.0 } else { a.1 };
        let y = if k & 0x10 == 0 { s.0 } else { s.1 };
        let (mut lo, mut hi) = (Val::C(0), Val::C(0));
        for i in 0..64u32 {
            let b = self.bit(y, i);
            let m = self.sub(Val::C(0), b);
            let t = self.shl(x, i);
            let t = self.band(t, m);
            lo = self.xor(lo, t);
            if i > 0 {
                let t = self.shr(x, 64 - i);
                let t = self.band(t, m);
                hi = self.xor(hi, t);
            }
        }
        self.xset(d, (lo, hi));
        Some(())
    }

    // ------------------------------------------------------------------ SSE misc

    pub(super) fn ext_sse(&mut self, ins: &Instruction) -> Option<()> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let z = Val::C(0);
        match mn {
            M::Sha256rnds2 | M::Sha256msg1 | M::Sha256msg2 | M::Sha1nexte | M::Sha1msg1
            | M::Sha1msg2 | M::Sha1rnds4 => return self.sha(ins),
            M::Aesenc | M::Aesenclast | M::Aesdec | M::Aesdeclast | M::Aesimc
            | M::Aeskeygenassist => return self.aes(ins),
            M::Pclmulqdq => return self.pclmul(ins),
            M::Psubusb | M::Psubusw => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let bits = if mn == M::Psubusb { 8 } else { 16 };
                let r = self.lanes2(a, b, bits, |x, p, q| {
                    let df = x.sub(p, q);
                    let lt = x.cmp(CmpOp::Ult, W64, p, q);
                    x.sel(lt, Val::C(0), df)
                });
                self.xset(d, r);
            }
            M::Pinsrd | M::Pinsrq => {
                let d = xd(ins, 0)?;
                let a = self.xget(d);
                let bits = if mn == M::Pinsrd { 32 } else { 64 };
                let v = self.xsrc(ins, 1)?.0;
                let v = self.and(v, mask(bits));
                let k = (ins.immediate(2) as u32) & (128 / bits - 1);
                let mut l: Vec<Val> = (0..128 / bits).map(|i| self.lane(a, i, bits)).collect();
                l[k as usize] = v;
                let r = self.pack(&l, bits);
                self.xset(d, r);
            }
            M::Pextrd | M::Pextrq => {
                let bits = if mn == M::Pextrd { 32 } else { 64 };
                let b = self.xsrc(ins, 0 + 1)?;
                let v = self.lane(b, (ins.immediate(2) as u32) & (128 / bits - 1), bits);
                if ins.op_kind(0) == OpKind::Memory {
                    let a = self.ea(ins)?;
                    self.store(a, v, (bits / 8) as u8);
                } else {
                    self.write_gpr(ins, 0, v)?;
                }
            }
            M::Pblendw => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let k = ins.immediate(2) as u32;
                let l: Vec<Val> = (0..8)
                    .map(|i| self.lane(if k >> i & 1 == 1 { b } else { a }, i, 16))
                    .collect();
                let r = self.pack(&l, 16);
                self.xset(d, r);
            }
            M::Haddps | M::Hsubps => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let op = if mn == M::Haddps { FpOp::XAdd } else { FpOp::XSub };
                let mut l = vec![];
                for v in [a, b] {
                    for j in 0..2 {
                        let (x, y) = (self.lane(v, 2 * j, 32), self.lane(v, 2 * j + 1, 32));
                        let r = self.fpop(op, FTy::S, x, y, z);
                        l.push(self.and(r, 0xffff_ffff));
                    }
                }
                let r = self.pack(&l, 32);
                self.xset(d, r);
            }
            M::Haddpd | M::Hsubpd => {
                let d = xd(ins, 0)?;
                let b = self.xsrc(ins, 1)?;
                let a = self.xget(d);
                let op = if mn == M::Haddpd { FpOp::XAdd } else { FpOp::XSub };
                let lo = self.fpop(op, FTy::D, a.0, a.1, z);
                let hi = self.fpop(op, FTy::D, b.0, b.1, z);
                self.xset(d, (lo, hi));
            }
            _ => return None,
        }
        Some(())
    }

    // ------------------------------------------------------------------ general purpose

    pub(super) fn ext_gpr(&mut self, ins: &Instruction) -> Option<Flow> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        let next = ins.next_ip();
        match mn {
            M::Stc => self.wr(CF, Val::C(1)),
            M::Bzhi => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let ix = self.opnd(ins, 2)?;
                let v = self.read(s, bits);
                let i = self.read(ix, bits);
                let n = self.and(i, 0xff);
                let ge = self.cmp(CmpOp::Uge, W64, n, Val::C(bits as u64));
                let one = self.bin(BinOp::Shl, Val::C(1), n);
                let m = self.sub(one, Val::C(1));
                let t = self.band(v, m);
                let res = self.sel(ge, v, t);
                let res = self.and(res, mask(bits));
                self.write(d, res);
                self.wr(CF, ge);
                self.wr(OF, Val::C(0));
                self.wr(AF, Val::C(0));
                self.szp(res, bits);
            }
            M::Rorx => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let s = self.opnd(ins, 1)?;
                let v = self.read(s, bits);
                let k = (ins.immediate(2) as u64) & (bits as u64 - 1);
                let w = if bits == 64 { W64 } else { W::W32 };
                let r = self.binw(BinOp::Ror, w, v, Val::C(k));
                self.write(d, r);
            }
            M::Andn => {
                let d = self.opnd(ins, 0)?;
                let bits = osize(d, ins)?;
                let (s1, s2) = (self.opnd(ins, 1)?, self.opnd(ins, 2)?);
                let a = self.read(s1, bits);
                let b = self.read(s2, bits);
                let na = self.xor(a, Val::C(mask(bits)));
                let r = self.band(na, b);
                self.write(d, r);
                self.logic_flags(r, bits);
            }
            M::Enter => {
                let size = (ins.immediate(0) as u64) & 0xffff;
                let level = (ins.immediate(1) as u32) & 31;
                let bp = self.rd(5);
                self.push64(bp);
                let frame = self.rd(RSP);
                if level > 0 {
                    for _ in 1..level {
                        let b = self.rd(5);
                        let b = self.sub(b, Val::C(8));
                        self.wr(5, b);
                        let v = self.load(b, 8);
                        self.push64(v);
                    }
                    self.push64(frame);
                }
                self.wr(5, frame);
                let sp = self.rd(RSP);
                let sp = self.sub(sp, Val::C(size));
                self.wr(RSP, sp);
            }
            M::Jrcxz | M::Jecxz | M::Loop | M::Loope | M::Loopne => {
                if ins.op_kind(0) != OpKind::NearBranch64 {
                    return None;
                }
                let narrow = mn == M::Jecxz || format!("{:?}", ins.code()).ends_with("ECX");
                let bits = if narrow { 32 } else { 64 };
                let c = self.rd(RCX);
                let c = self.and(c, mask(bits));
                let cond = if matches!(mn, M::Jrcxz | M::Jecxz) {
                    self.cmp(CmpOp::Eq, W64, c, Val::C(0))
                } else {
                    let c1 = self.sub(c, Val::C(1));
                    let c1 = self.and(c1, mask(bits));
                    self.write(O::R(RCX, bits, false), c1);
                    let nz = self.cmp(CmpOp::Ne, W64, c1, Val::C(0));
                    match mn {
                        M::Loope => {
                            let zf = self.rd(ZF);
                            self.band(nz, zf)
                        }
                        M::Loopne => {
                            let zf = self.rd(ZF);
                            let nzf = self.not1(zf);
                            self.band(nz, nzf)
                        }
                        _ => nz,
                    }
                };
                return Some(Flow::CondBr(cond, ins.near_branch_target(), next));
            }
            M::Pushfq => {
                let mut acc = Val::C(0x202);
                for (f, b) in FLAG_REGS {
                    let v = self.rd(f);
                    let v = self.shl(v, b);
                    acc = self.or(acc, v);
                }
                self.push64(acc);
            }
            M::Popfq => {
                let v = self.pop64();
                for (f, b) in FLAG_REGS {
                    let bt = self.bit(v, b);
                    self.wr(f, bt);
                }
            }
            M::Lodsb => {
                if ins.has_rep_prefix() || ins.has_repne_prefix() || ins.segment_prefix() != Register::None {
                    return None;
                }
                let si = self.rd(RSI);
                let v = self.load(si, 1);
                self.write(O::R(RAX, 8, false), v);
                let si = self.add(si, Val::C(1));
                self.wr(RSI, si);
            }
            M::Xlatb => {
                if ins.segment_prefix() != Register::None {
                    return None;
                }
                let bx = self.rd(3);
                let al = self.rd(RAX);
                let al = self.and(al, 0xff);
                let a = self.add(bx, al);
                let v = self.load(a, 1);
                self.write(O::R(RAX, 8, false), v);
            }
            M::Scasb | M::Cmpsb => {
                if ins.segment_prefix() != Register::None {
                    return None;
                }
                let scas = mn == M::Scasb;
                let rep = ins.has_rep_prefix() || ins.has_repne_prefix();
                let (head, body, exit) = (self.new_id(), self.new_id(), self.new_id());
                if rep {
                    self.split_to(Term::Jump(head), 3, head);
                    let c = self.rd(RCX);
                    let z = self.cmp(CmpOp::Eq, W64, c, Val::C(0));
                    self.split_to(Term::Br { c: z, t: exit, f: body }, 4, body);
                }
                let di = self.rd(RDI);
                let b = self.load(di, 1);
                let a = if scas {
                    let r = self.rd(RAX);
                    self.and(r, 0xff)
                } else {
                    let si = self.rd(RSI);
                    let v = self.load(si, 1);
                    let si2 = self.add(si, Val::C(1));
                    self.wr(RSI, si2);
                    v
                };
                let r = self.sub(a, b);
                let r = self.and(r, 0xff);
                self.arith_flags(true, a, b, r, None, 8, false);
                let di2 = self.add(di, Val::C(1));
                self.wr(RDI, di2);
                if rep {
                    let c = self.rd(RCX);
                    let c2 = self.sub(c, Val::C(1));
                    self.wr(RCX, c2);
                    let zf = self.rd(ZF);
                    let stop = if ins.has_repne_prefix() { zf } else { self.not1(zf) };
                    self.split_to(Term::Br { c: stop, t: exit, f: head }, 5, exit);
                } else {
                    self.last = Some((a, b, r, 8));
                }
            }
            _ => return None,
        }
        Some(Flow::Next)
    }
}
