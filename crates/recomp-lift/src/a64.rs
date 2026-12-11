//! AArch64 frontend: decoder and lifter for the integer subset, written from the
//! Arm Architecture Reference Manual (A64 encoding index and instruction pseudocode).

use crate::ir::*;
use recomp_core::{Addr, Block as CBlock, Function, Image};
use std::collections::{BTreeMap, BTreeSet};

#[path = "a64_fp.rs"]
mod fp;

/// How an instruction leaves the block, if it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flow {
    Next,
    Jump(u64),
    CondBr(Val, u64, u64),
    IndirectJump(Val),
    Return,
}

/// Emits IR ops for one function; temps are numbered per function.
pub struct Lb {
    pub insts: Vec<Inst>,
    pub next_temp: Temp,
    pub addr: u64,
}

fn bits(w: u32, lo: u32, len: u32) -> u32 {
    (w >> lo) & ((1u32 << len) - 1)
}
fn sx(v: u64, len: u32) -> i64 {
    sext(v, len) as i64
}
fn ones(n: u32) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

impl Lb {
    pub fn new(next_temp: Temp) -> Self {
        Lb {
            insts: Vec::new(),
            next_temp,
            addr: 0,
        }
    }
    fn push(&mut self, op: Op) {
        self.insts.push(Inst {
            addr: self.addr,
            op,
        });
    }
    fn t(&mut self) -> Temp {
        let t = self.next_temp;
        self.next_temp += 1;
        t
    }
    /// Read register `n` as 64 bits; 31 is SP when `sp`, else the zero register.
    fn rd(&mut self, n: u32, sp: bool) -> Val {
        if n == 31 && !sp {
            return Val::C(0);
        }
        let dst = self.t();
        self.push(Op::ReadReg { dst, reg: n as u8 });
        Val::T(dst)
    }
    fn wr(&mut self, n: u32, sp: bool, v: Val) {
        if n == 31 && !sp {
            return;
        }
        self.push(Op::WriteReg { reg: n as u8, v });
    }
    fn bin(&mut self, op: BinOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Bin { dst, op, w, a, b });
        Val::T(dst)
    }
    fn un(&mut self, op: UnOp, w: W, a: Val) -> Val {
        let dst = self.t();
        self.push(Op::Un { dst, op, w, a });
        Val::T(dst)
    }
    fn ext(&mut self, a: Val, bits: u8, signed: bool) -> Val {
        let dst = self.t();
        self.push(Op::Ext {
            dst,
            a,
            bits,
            signed,
        });
        Val::T(dst)
    }
    fn cmp(&mut self, op: CmpOp, w: W, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Cmp { dst, op, w, a, b });
        Val::T(dst)
    }
    fn select(&mut self, c: Val, a: Val, b: Val) -> Val {
        let dst = self.t();
        self.push(Op::Select { dst, c, a, b });
        Val::T(dst)
    }
    fn load(&mut self, addr: Val, size: u8, signed: bool) -> Val {
        let dst = self.t();
        self.push(Op::Load {
            dst,
            addr,
            size,
            signed,
        });
        Val::T(dst)
    }
    fn store(&mut self, addr: Val, v: Val, size: u8) {
        self.push(Op::Store { addr, v, size });
    }
    fn flag(&mut self, f: FlagSel) -> Val {
        let dst = self.t();
        self.push(Op::ReadFlag { dst, f });
        Val::T(dst)
    }
    fn setflags(&mut self, kind: FlagKind, w: W, a: Val, b: Val, res: Val) {
        self.push(Op::SetFlags { kind, w, a, b, res });
    }
    fn fix(&mut self, w: W, v: Val) -> Val {
        if w == W::W32 {
            self.ext(v, 32, false)
        } else {
            v
        }
    }
}

fn rn(n: u32, sf: bool, sp: bool) -> String {
    match (n, sf, sp) {
        (31, true, true) => "sp".into(),
        (31, false, true) => "wsp".into(),
        (31, true, false) => "xzr".into(),
        (31, false, false) => "wzr".into(),
        (n, true, _) => format!("x{n}"),
        (n, false, _) => format!("w{n}"),
    }
}

const SHIFT: [&str; 4] = ["lsl", "lsr", "asr", "ror"];
const EXTEND: [&str; 8] = [
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
];

/// DecodeBitMasks() for logical immediates (wmask only).
pub fn decode_bit_masks(n: u32, imms: u32, immr: u32, w64: bool) -> Option<u64> {
    let x = (n << 6) | (!imms & 0x3f);
    if x == 0 {
        return None;
    }
    let len = 31 - x.leading_zeros();
    if len < 1 || (!w64 && n == 1) {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let welem = ones(s + 1);
    let elem = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & ones(esize)
    };
    let mut v = 0u64;
    let mut i = 0;
    while i < 64 {
        v |= elem << i;
        i += esize;
    }
    Some(if w64 { v } else { v & 0xffff_ffff })
}

fn shift_op(t: u32) -> BinOp {
    [BinOp::Shl, BinOp::Lshr, BinOp::Ashr, BinOp::Ror][t as usize]
}

/// Lift one instruction. Returns its text and how control leaves it.
pub fn lift_insn(b: &mut Lb, word: u32, pc: u64) -> (String, Flow) {
    b.addr = pc;
    let mark = b.insts.len();
    let t0 = b.next_temp;
    match lift_inner(b, word, pc) {
        Some(r) => r,
        None => {
            b.insts.truncate(mark);
            b.next_temp = t0;
            b.push(Op::Unhandled { addr: pc, word });
            (format!(".word 0x{word:08x}"), Flow::Next)
        }
    }
}

fn lift_inner(b: &mut Lb, w: u32, pc: u64) -> Option<(String, Flow)> {
    let sf = w >> 31 == 1;
    let wd = if sf { W::W64 } else { W::W32 };
    let ds = wd.bits();
    let rd_ = bits(w, 0, 5);
    let rn_ = bits(w, 5, 5);
    let rm_ = bits(w, 16, 5);
    let n = Flow::Next;

    // ---- hints (NOP, PAC hints, YIELD...) and barriers: no integer-state effect here
    // PAC hints (PACIASP/AUTIASP...) are treated as no-ops: a signed LR is authenticated by
    // the matching hint before use, so dropping both keeps the integer state the same.
    if w & 0xffff_f01f == 0xd503_201f {
        return Some((
            if w == 0xd503_201f {
                "nop".into()
            } else {
                format!("hint #{}", bits(w, 5, 7))
            },
            n,
        ));
    }
    if w & 0xffff_f01f == 0xd503_301f {
        let name = match bits(w, 5, 3) {
            2 => "clrex",
            4 => "dsb",
            5 => "dmb",
            6 => "isb",
            7 => "sb",
            _ => return None,
        };
        return Some((format!("{name} #{}", bits(w, 8, 4)), n));
    }
    // ---- FP/SIMD data processing and SIMD&FP loads/stores (op0 bits 27..26 = 11), exclusives
    if bits(w, 26, 2) == 3 {
        return fp::lift_fp(b, w, pc);
    }
    if bits(w, 24, 6) == 0x08 {
        return fp::lift_excl(b, w);
    }
    // ---- PC-relative: ADR / ADRP
    if bits(w, 24, 5) == 0x10 {
        let imm = sx(((bits(w, 5, 19) << 2) | bits(w, 29, 2)) as u64, 21);
        let (v, m) = if sf {
            ((pc & !0xfff).wrapping_add((imm << 12) as u64), "adrp")
        } else {
            (pc.wrapping_add(imm as u64), "adr")
        };
        b.wr(rd_, false, Val::C(v));
        return Some((format!("{m} {}, 0x{v:x}", rn(rd_, true, false)), n));
    }
    // ---- data processing, immediate
    match bits(w, 23, 6) {
        0x22 => {
            let op_sub = bits(w, 30, 1) == 1;
            let s = bits(w, 29, 1) == 1;
            let imm = (bits(w, 10, 12) as u64) << (12 * bits(w, 22, 1));
            let a = b.rd(rn_, true);
            let res = b.bin(
                if op_sub { BinOp::Sub } else { BinOp::Add },
                wd,
                a,
                Val::C(imm),
            );
            if s {
                b.setflags(
                    if op_sub { FlagKind::Sub } else { FlagKind::Add },
                    wd,
                    a,
                    Val::C(imm),
                    res,
                );
            }
            b.wr(rd_, !s, res);
            let m = match (op_sub, s, rd_ == 31) {
                (true, true, true) => {
                    return Some((format!("cmp {}, #0x{imm:x}", rn(rn_, sf, true)), n))
                }
                (false, true, true) => {
                    return Some((format!("cmn {}, #0x{imm:x}", rn(rn_, sf, true)), n))
                }
                (false, false, _) if imm == 0 && (rd_ == 31 || rn_ == 31) => {
                    return Some((
                        format!("mov {}, {}", rn(rd_, sf, true), rn(rn_, sf, true)),
                        n,
                    ))
                }
                (false, false, _) => "add",
                (false, true, _) => "adds",
                (true, false, _) => "sub",
                (true, true, _) => "subs",
            };
            return Some((
                format!("{m} {}, {}, #0x{imm:x}", rn(rd_, sf, !s), rn(rn_, sf, true)),
                n,
            ));
        }
        0x24 => {
            let opc = bits(w, 29, 2);
            let imm = decode_bit_masks(bits(w, 22, 1), bits(w, 10, 6), bits(w, 16, 6), sf)?;
            let a = b.rd(rn_, false);
            let op = [BinOp::And, BinOp::Or, BinOp::Xor, BinOp::And][opc as usize];
            let res = b.bin(op, wd, a, Val::C(imm));
            if opc == 3 {
                b.setflags(FlagKind::Logic, wd, a, Val::C(imm), res);
            }
            b.wr(rd_, opc != 3, res);
            let txt = match (opc, rd_, rn_) {
                (3, 31, _) => format!("tst {}, #0x{imm:x}", rn(rn_, sf, false)),
                (1, _, 31) => format!("mov {}, #0x{imm:x}", rn(rd_, sf, true)),
                _ => format!(
                    "{} {}, {}, #0x{imm:x}",
                    ["and", "orr", "eor", "ands"][opc as usize],
                    rn(rd_, sf, opc != 3),
                    rn(rn_, sf, false)
                ),
            };
            return Some((txt, n));
        }
        0x25 => {
            let opc = bits(w, 29, 2);
            let hw = bits(w, 21, 2);
            if opc == 1 || (!sf && hw >= 2) {
                return None;
            }
            let sh = hw * 16;
            let imm = (bits(w, 5, 16) as u64) << sh;
            let txt;
            match opc {
                0 => {
                    let v = !imm & wd.mask();
                    b.wr(rd_, false, Val::C(v));
                    txt = format!("movn {}, #0x{:x}, lsl #{sh}", rn(rd_, sf, false), imm >> sh);
                }
                2 => {
                    b.wr(rd_, false, Val::C(imm));
                    txt = format!("movz {}, #0x{:x}, lsl #{sh}", rn(rd_, sf, false), imm >> sh);
                }
                _ => {
                    let old = b.rd(rd_, false);
                    let k = b.bin(BinOp::And, wd, old, Val::C(!(0xffffu64 << sh)));
                    let v = b.bin(BinOp::Or, wd, k, Val::C(imm));
                    b.wr(rd_, false, v);
                    txt = format!("movk {}, #0x{:x}, lsl #{sh}", rn(rd_, sf, false), imm >> sh);
                }
            }
            return Some((txt, n));
        }
        0x26 => {
            // bitfield: SBFM / BFM / UBFM
            let opc = bits(w, 29, 2);
            let nbit = bits(w, 22, 1);
            let immr = bits(w, 16, 6);
            let imms = bits(w, 10, 6);
            if opc == 3 || nbit != sf as u32 || (!sf && (immr > 31 || imms > 31)) {
                return None;
            }
            let src = b.rd(rn_, false);
            let res = match opc {
                2 => {
                    if imms >= immr {
                        let len = imms - immr + 1;
                        let v = b.bin(BinOp::Lshr, wd, src, Val::C(immr as u64));
                        if len < ds {
                            b.bin(BinOp::And, wd, v, Val::C(ones(len)))
                        } else {
                            v
                        }
                    } else {
                        let v = b.bin(BinOp::And, wd, src, Val::C(ones(imms + 1)));
                        b.bin(BinOp::Shl, wd, v, Val::C((ds - immr) as u64))
                    }
                }
                0 => {
                    let v = b.bin(BinOp::Shl, wd, src, Val::C((ds - 1 - imms) as u64));
                    if imms >= immr {
                        b.bin(BinOp::Ashr, wd, v, Val::C((ds - 1 - imms + immr) as u64))
                    } else {
                        let v = b.bin(BinOp::Ashr, wd, v, Val::C((ds - 1 - imms) as u64));
                        b.bin(BinOp::Shl, wd, v, Val::C((ds - immr) as u64))
                    }
                }
                _ => {
                    let dst = b.rd(rd_, false);
                    let (field, fmask) = if imms >= immr {
                        let len = imms - immr + 1;
                        let v = b.bin(BinOp::Lshr, wd, src, Val::C(immr as u64));
                        (b.bin(BinOp::And, wd, v, Val::C(ones(len))), ones(len))
                    } else {
                        let sh = ds - immr;
                        let v = b.bin(BinOp::And, wd, src, Val::C(ones(imms + 1)));
                        (
                            b.bin(BinOp::Shl, wd, v, Val::C(sh as u64)),
                            ones(imms + 1) << sh,
                        )
                    };
                    let keep = b.bin(BinOp::And, wd, dst, Val::C(!fmask));
                    b.bin(BinOp::Or, wd, keep, field)
                }
            };
            b.wr(rd_, false, res);
            let (d, s) = (rn(rd_, sf, false), rn(rn_, sf, false));
            let txt = match opc {
                2 if imms == ds - 1 => format!("lsr {d}, {s}, #{immr}"),
                2 if imms + 1 == immr => format!("lsl {d}, {s}, #{}", ds - immr),
                2 if immr == 0 && imms == 7 => format!("uxtb {d}, {}", rn(rn_, false, false)),
                2 if immr == 0 && imms == 15 => format!("uxth {d}, {}", rn(rn_, false, false)),
                2 if imms >= immr => format!("ubfx {d}, {s}, #{immr}, #{}", imms - immr + 1),
                2 => format!("ubfiz {d}, {s}, #{}, #{}", ds - immr, imms + 1),
                0 if imms == ds - 1 => format!("asr {d}, {s}, #{immr}"),
                0 if immr == 0 && imms == 7 => format!("sxtb {d}, {}", rn(rn_, false, false)),
                0 if immr == 0 && imms == 15 => format!("sxth {d}, {}", rn(rn_, false, false)),
                0 if immr == 0 && imms == 31 => format!("sxtw {d}, {}", rn(rn_, false, false)),
                0 if imms >= immr => format!("sbfx {d}, {s}, #{immr}, #{}", imms - immr + 1),
                0 => format!("sbfiz {d}, {s}, #{}, #{}", ds - immr, imms + 1),
                _ => format!("bfm {d}, {s}, #{immr}, #{imms}"),
            };
            return Some((txt, n));
        }
        0x27 => {
            if bits(w, 29, 2) != 0 || bits(w, 22, 1) != sf as u32 || bits(w, 21, 1) != 0 {
                return None;
            }
            let lsb = bits(w, 10, 6);
            if lsb >= ds {
                return None;
            }
            let hi = b.rd(rn_, false);
            let lo = b.rd(rm_, false);
            let res = if lsb == 0 {
                b.fix(wd, lo)
            } else {
                let l = b.bin(BinOp::Lshr, wd, lo, Val::C(lsb as u64));
                let h = b.bin(BinOp::Shl, wd, hi, Val::C((ds - lsb) as u64));
                b.bin(BinOp::Or, wd, l, h)
            };
            b.wr(rd_, false, res);
            let txt = if rn_ == rm_ {
                format!("ror {}, {}, #{lsb}", rn(rd_, sf, false), rn(rn_, sf, false))
            } else {
                format!(
                    "extr {}, {}, {}, #{lsb}",
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false)
                )
            };
            return Some((txt, n));
        }
        _ => {}
    }
    // ---- branches
    if bits(w, 26, 5) == 0x05 {
        let off = sx((bits(w, 0, 26) as u64) << 2, 28);
        let t = pc.wrapping_add(off as u64);
        if sf {
            b.wr(30, false, Val::C(pc + 4));
            b.push(Op::Call {
                target: CallTarget::Direct(t),
            });
            return Some((format!("bl 0x{t:x}"), n));
        }
        return Some((format!("b 0x{t:x}"), Flow::Jump(t)));
    }
    if w >> 24 == 0x54 && bits(w, 4, 1) == 0 {
        let t = pc.wrapping_add(sx((bits(w, 5, 19) as u64) << 2, 21) as u64);
        let cond = bits(w, 0, 4) as u8;
        let txt = format!("b.{} 0x{t:x}", COND_NAMES[cond as usize]);
        if cond >= 14 {
            return Some((txt, Flow::Jump(t)));
        }
        let c = b.flag(FlagSel::Cond(cond));
        return Some((txt, Flow::CondBr(c, t, pc + 4)));
    }
    if bits(w, 25, 6) == 0x1a {
        let nz = bits(w, 24, 1) == 1;
        let t = pc.wrapping_add(sx((bits(w, 5, 19) as u64) << 2, 21) as u64);
        let v = b.rd(rd_, false);
        let c = b.cmp(if nz { CmpOp::Ne } else { CmpOp::Eq }, wd, v, Val::C(0));
        let txt = format!(
            "{} {}, 0x{t:x}",
            if nz { "cbnz" } else { "cbz" },
            rn(rd_, sf, false)
        );
        return Some((txt, Flow::CondBr(c, t, pc + 4)));
    }
    if bits(w, 25, 6) == 0x1b {
        let nz = bits(w, 24, 1) == 1;
        let bit = (bits(w, 31, 1) << 5) | bits(w, 19, 5);
        let t = pc.wrapping_add(sx((bits(w, 5, 14) as u64) << 2, 16) as u64);
        let v = b.rd(rd_, false);
        let a = b.bin(BinOp::And, W::W64, v, Val::C(1u64 << bit));
        let c = b.cmp(if nz { CmpOp::Ne } else { CmpOp::Eq }, W::W64, a, Val::C(0));
        let txt = format!(
            "{} {}, #{bit}, 0x{t:x}",
            if nz { "tbnz" } else { "tbz" },
            rn(rd_, bit >= 32, false)
        );
        return Some((txt, Flow::CondBr(c, t, pc + 4)));
    }
    if w >> 25 == 0x6b {
        if bits(w, 16, 5) != 31 || bits(w, 10, 6) != 0 || rd_ != 0 {
            return None;
        }
        return match bits(w, 21, 4) {
            0 => {
                let v = b.rd(rn_, false);
                Some((format!("br x{rn_}"), Flow::IndirectJump(v)))
            }
            1 => {
                let v = b.rd(rn_, false);
                b.wr(30, false, Val::C(pc + 4));
                b.push(Op::Call {
                    target: CallTarget::Indirect(v),
                });
                Some((format!("blr x{rn_}"), n))
            }
            2 => Some((
                if rn_ == 30 {
                    "ret".into()
                } else {
                    format!("ret x{rn_}")
                },
                Flow::Return,
            )),
            _ => None,
        };
    }
    // ---- loads and stores
    if bits(w, 24, 6) == 0x18 {
        let opc = bits(w, 30, 2);
        let a = pc.wrapping_add(sx((bits(w, 5, 19) as u64) << 2, 21) as u64);
        let (size, signed, m) = match opc {
            0 => (4, false, "ldr w"),
            1 => (8, false, "ldr x"),
            2 => (4, true, "ldrsw x"),
            _ => return Some((format!("prfm 0x{a:x}"), n)),
        };
        let v = b.load(Val::C(a), size, signed);
        b.wr(rd_, false, v);
        return Some((format!("{m}{rd_}, 0x{a:x}"), n));
    }
    if bits(w, 26, 4) == 0xa && bits(w, 25, 1) == 0 {
        let opc = bits(w, 30, 2);
        let mode = bits(w, 23, 2);
        let l = bits(w, 22, 1) == 1;
        let rt2 = bits(w, 10, 5);
        let (size, signed, x) = match (opc, l) {
            (0, _) => (4u8, false, false),
            (1, true) => (4, true, true),
            (2, _) => (8, false, true),
            _ => return None,
        };
        let imm = (sx(bits(w, 15, 7) as u64, 7) * size as i64) as u64;
        let base = b.rd(rn_, true);
        let addr = if mode == 1 {
            base
        } else {
            b.bin(BinOp::Add, W::W64, base, Val::C(imm))
        };
        let addr2 = b.bin(BinOp::Add, W::W64, addr, Val::C(size as u64));
        if l {
            let v1 = b.load(addr, size, signed);
            let v2 = b.load(addr2, size, signed);
            b.wr(rd_, false, v1);
            b.wr(rt2, false, v2);
        } else {
            let v1 = b.rd(rd_, false);
            let v2 = b.rd(rt2, false);
            b.store(addr, v1, size);
            b.store(addr2, v2, size);
        }
        if mode == 1 || mode == 3 {
            let nb = if mode == 1 {
                b.bin(BinOp::Add, W::W64, base, Val::C(imm))
            } else {
                addr
            };
            b.wr(rn_, true, nb);
        }
        if mode == 0 && signed {
            return None;
        }
        let m = match (l, signed, mode == 0) {
            (true, true, _) => "ldpsw",
            (true, false, false) => "ldp",
            (true, false, true) => "ldnp",
            (false, _, false) => "stp",
            (false, _, true) => "stnp",
        };
        let ops = format!("{}, {}", rn(rd_, x, false), rn(rt2, x, false));
        let ibase = rn(rn_, true, true);
        let si = imm as i64;
        let txt = match mode {
            1 => format!("{m} {ops}, [{ibase}], #{si}"),
            3 => format!("{m} {ops}, [{ibase}, #{si}]!"),
            _ => format!("{m} {ops}, [{ibase}, #{si}]"),
        };
        return Some((txt, n));
    }
    let ls = bits(w, 24, 6);
    if ls == 0x39 || ls == 0x38 {
        let size = bits(w, 30, 2);
        let opc = bits(w, 22, 2);
        let bytes = 1u8 << size;
        if size >= 2 && opc == 3 {
            return None;
        }
        let mut wb: Option<Val> = None;
        let mut form = "";
        let addr_txt;
        let addr = if ls == 0x39 {
            let base = b.rd(rn_, true);
            let imm = (bits(w, 10, 12) as u64) << size;
            addr_txt = format!("[{}, #0x{imm:x}]", rn(rn_, true, true));
            b.bin(BinOp::Add, W::W64, base, Val::C(imm))
        } else if bits(w, 21, 1) == 0 {
            let base = b.rd(rn_, true);
            let imm = sx(bits(w, 12, 9) as u64, 9);
            let bn = rn(rn_, true, true);
            match bits(w, 10, 2) {
                k @ (0 | 2) => {
                    if k == 2 && size == 3 && opc == 2 {
                        return None;
                    }
                    form = if k == 0 { "u" } else { "t" };
                    addr_txt = format!("[{bn}, #{imm}]");
                    b.bin(BinOp::Add, W::W64, base, Val::C(imm as u64))
                }
                _ if size == 3 && opc == 2 => return None,
                1 => {
                    addr_txt = format!("[{bn}], #{imm}");
                    wb = Some(b.bin(BinOp::Add, W::W64, base, Val::C(imm as u64)));
                    base
                }
                _ => {
                    addr_txt = format!("[{bn}, #{imm}]!");
                    let a = b.bin(BinOp::Add, W::W64, base, Val::C(imm as u64));
                    wb = Some(a);
                    a
                }
            }
        } else if bits(w, 10, 2) == 2 {
            let option = bits(w, 13, 3);
            if option & 2 == 0 {
                return None;
            }
            let base = b.rd(rn_, true);
            let s = bits(w, 12, 1) * size;
            let off = b.rd(rm_, false);
            let off = match option {
                2 => b.ext(off, 32, false),
                6 => b.ext(off, 32, true),
                _ => off,
            };
            let off = if s > 0 {
                b.bin(BinOp::Shl, W::W64, off, Val::C(s as u64))
            } else {
                off
            };
            addr_txt = format!(
                "[{}, {}, {} #{s}]",
                rn(rn_, true, true),
                rn(rm_, option & 1 == 1, false),
                EXTEND[option as usize]
            );
            b.bin(BinOp::Add, W::W64, base, off)
        } else {
            return None;
        };
        let sfx = ["b", "h", "", ""][size as usize];
        let m;
        match opc {
            0 => {
                let v = b.rd(rd_, false);
                b.store(addr, v, bytes);
                m = format!("st{form}r{sfx} {}", rn(rd_, size == 3, false));
            }
            1 => {
                let v = b.load(addr, bytes, false);
                b.wr(rd_, false, v);
                m = format!("ld{form}r{sfx} {}", rn(rd_, size == 3, false));
            }
            2 if size == 3 => {
                m = if form == "u" {
                    "prfum".into()
                } else {
                    "prfm".into()
                };
            }
            2 => {
                let v = b.load(addr, bytes, true);
                b.wr(rd_, false, v);
                m = format!(
                    "ld{form}rs{} {}",
                    ["b", "h", "w", ""][size as usize],
                    rn(rd_, true, false)
                );
            }
            _ => {
                let v = b.load(addr, bytes, true);
                let v = b.ext(v, 32, false);
                b.wr(rd_, false, v);
                m = format!("ld{form}rs{sfx} {}", rn(rd_, false, false));
            }
        }
        if let Some(nb) = wb {
            b.wr(rn_, true, nb);
        }
        if m.starts_with("prf") {
            return Some((format!("{m} #{rd_}, {addr_txt}"), n));
        }
        return Some((format!("{m}, {addr_txt}"), n));
    }
    // ---- data processing, register
    match bits(w, 24, 5) {
        0x0a => {
            let opc = bits(w, 29, 2);
            let shift = bits(w, 22, 2);
            let inv = bits(w, 21, 1) == 1;
            let amt = bits(w, 10, 6);
            if !sf && amt > 31 {
                return None;
            }
            let a = b.rd(rn_, false);
            let mut v = b.rd(rm_, false);
            if amt > 0 {
                v = b.bin(shift_op(shift), wd, v, Val::C(amt as u64));
            }
            if inv {
                v = b.un(UnOp::Not, wd, v);
            }
            let op = [BinOp::And, BinOp::Or, BinOp::Xor, BinOp::And][opc as usize];
            let res = b.bin(op, wd, a, v);
            if opc == 3 {
                b.setflags(FlagKind::Logic, wd, a, v, res);
            }
            b.wr(rd_, false, res);
            let names = [
                ["and", "bic"],
                ["orr", "orn"],
                ["eor", "eon"],
                ["ands", "bics"],
            ];
            let sh = if amt > 0 {
                format!(", {} #{amt}", SHIFT[shift as usize])
            } else {
                String::new()
            };
            let txt = if opc == 1 && !inv && rn_ == 31 && amt == 0 {
                format!("mov {}, {}", rn(rd_, sf, false), rn(rm_, sf, false))
            } else if opc == 1 && inv && rn_ == 31 {
                format!("mvn {}, {}{sh}", rn(rd_, sf, false), rn(rm_, sf, false))
            } else if opc == 3 && !inv && rd_ == 31 {
                format!("tst {}, {}{sh}", rn(rn_, sf, false), rn(rm_, sf, false))
            } else {
                format!(
                    "{} {}, {}, {}{sh}",
                    names[opc as usize][inv as usize],
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false)
                )
            };
            return Some((txt, n));
        }
        0x0b => {
            let op_sub = bits(w, 30, 1) == 1;
            let s = bits(w, 29, 1) == 1;
            let extended = bits(w, 21, 1) == 1;
            let (a, v, rd_sp, txt_ops) = if !extended {
                let shift = bits(w, 22, 2);
                let amt = bits(w, 10, 6);
                if shift == 3 || (!sf && amt > 31) {
                    return None;
                }
                let a = b.rd(rn_, false);
                let mut v = b.rd(rm_, false);
                if amt > 0 {
                    v = b.bin(shift_op(shift), wd, v, Val::C(amt as u64));
                }
                let sh = if amt > 0 {
                    format!(", {} #{amt}", SHIFT[shift as usize])
                } else {
                    String::new()
                };
                (
                    a,
                    v,
                    false,
                    format!("{}, {}{sh}", rn(rn_, sf, false), rn(rm_, sf, false)),
                )
            } else {
                let option = bits(w, 13, 3);
                let imm3 = bits(w, 10, 3);
                if bits(w, 22, 2) != 0 || imm3 > 4 {
                    return None;
                }
                let a = b.rd(rn_, true);
                let r = b.rd(rm_, false);
                let mut v = match option {
                    0 => b.ext(r, 8, false),
                    1 => b.ext(r, 16, false),
                    2 => b.ext(r, 32, false),
                    4 => b.ext(r, 8, true),
                    5 => b.ext(r, 16, true),
                    6 => b.ext(r, 32, true),
                    _ => r,
                };
                if imm3 > 0 {
                    v = b.bin(BinOp::Shl, W::W64, v, Val::C(imm3 as u64));
                }
                let txt = format!(
                    "{}, {}, {} #{imm3}",
                    rn(rn_, sf, true),
                    rn(rm_, sf && option & 3 == 3, false),
                    EXTEND[option as usize]
                );
                (a, v, !s, txt)
            };
            let res = b.bin(if op_sub { BinOp::Sub } else { BinOp::Add }, wd, a, v);
            if s {
                b.setflags(
                    if op_sub { FlagKind::Sub } else { FlagKind::Add },
                    wd,
                    a,
                    v,
                    res,
                );
            }
            b.wr(rd_, rd_sp, res);
            let txt = if s && rd_ == 31 {
                format!("{} {txt_ops}", if op_sub { "cmp" } else { "cmn" })
            } else {
                let m = ["add", "adds", "sub", "subs"][(op_sub as usize) * 2 + s as usize];
                format!("{m} {}, {txt_ops}", rn(rd_, sf, rd_sp))
            };
            return Some((txt, n));
        }
        0x1b => {
            let op31 = bits(w, 21, 3);
            let o0 = bits(w, 15, 1) == 1;
            let ra_ = bits(w, 10, 5);
            if bits(w, 29, 2) != 0 {
                return None;
            }
            let (res, name) = match (op31, sf) {
                (0, _) => {
                    let a = b.rd(rn_, false);
                    let m = b.rd(rm_, false);
                    let p = b.bin(BinOp::Mul, wd, a, m);
                    let acc = b.rd(ra_, false);
                    (
                        b.bin(if o0 { BinOp::Sub } else { BinOp::Add }, wd, acc, p),
                        if o0 { "msub" } else { "madd" },
                    )
                }
                (1, true) | (5, true) => {
                    let signed = op31 == 1;
                    let a = b.rd(rn_, false);
                    let m = b.rd(rm_, false);
                    let ea = b.ext(a, 32, signed);
                    let em = b.ext(m, 32, signed);
                    let p = b.bin(BinOp::Mul, W::W64, ea, em);
                    let acc = b.rd(ra_, false);
                    let name = match (signed, o0) {
                        (true, false) => "smaddl",
                        (true, true) => "smsubl",
                        (false, false) => "umaddl",
                        (false, true) => "umsubl",
                    };
                    (
                        b.bin(if o0 { BinOp::Sub } else { BinOp::Add }, W::W64, acc, p),
                        name,
                    )
                }
                (2, true) | (6, true) if !o0 && ra_ == 31 => {
                    let a = b.rd(rn_, false);
                    let m = b.rd(rm_, false);
                    if op31 == 2 {
                        (b.bin(BinOp::SMulH, W::W64, a, m), "smulh")
                    } else {
                        (b.bin(BinOp::UMulH, W::W64, a, m), "umulh")
                    }
                }
                _ => return None,
            };
            b.wr(rd_, false, res);
            let wide = op31 == 1 || op31 == 5;
            let src_sf = sf && !wide;
            let txt = if op31 == 2 || op31 == 6 {
                format!(
                    "{name} {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false)
                )
            } else if ra_ == 31 {
                let alias = match name {
                    "madd" => "mul",
                    "msub" => "mneg",
                    "smaddl" => "smull",
                    "umaddl" => "umull",
                    "smsubl" => "smnegl",
                    _ => "umnegl",
                };
                format!(
                    "{alias} {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, src_sf, false),
                    rn(rm_, src_sf, false)
                )
            } else {
                format!(
                    "{name} {}, {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, src_sf, false),
                    rn(rm_, src_sf, false),
                    rn(ra_, sf, false)
                )
            };
            return Some((txt, n));
        }
        _ => {}
    }
    match bits(w, 21, 8) {
        0xd2 => {
            // conditional compare (register or immediate)
            if bits(w, 29, 1) != 1 || bits(w, 10, 1) != 0 || bits(w, 4, 1) != 0 {
                return None;
            }
            let is_cmp = bits(w, 30, 1) == 1;
            let cond = bits(w, 12, 4) as u8;
            let nzcv = bits(w, 0, 4) as u64;
            let c = b.flag(FlagSel::Cond(cond));
            let a = b.rd(rn_, false);
            let (v, vt) = if bits(w, 11, 1) == 1 {
                (Val::C(rm_ as u64), format!("#{rm_}"))
            } else {
                (b.rd(rm_, false), rn(rm_, sf, false))
            };
            let kind = if is_cmp { FlagKind::Sub } else { FlagKind::Add };
            let res = b.bin(if is_cmp { BinOp::Sub } else { BinOp::Add }, wd, a, v);
            b.setflags(kind, wd, a, v, res);
            let p = b.flag(FlagSel::Nzcv);
            let sel = b.select(c, p, Val::C(nzcv << 28));
            b.setflags(FlagKind::Raw, wd, sel, Val::C(0), sel);
            let txt = format!(
                "{} {}, {vt}, #{nzcv}, {}",
                if is_cmp { "ccmp" } else { "ccmn" },
                rn(rn_, sf, false),
                COND_NAMES[cond as usize]
            );
            return Some((txt, n));
        }
        0xd4 => {
            if bits(w, 29, 1) != 0 || bits(w, 11, 1) != 0 {
                return None;
            }
            let op = bits(w, 30, 1);
            let op2 = bits(w, 10, 1);
            let cond = bits(w, 12, 4) as u8;
            let c = b.flag(FlagSel::Cond(cond));
            let a = b.rd(rn_, false);
            let r = b.rd(rm_, false);
            let alt = match (op, op2) {
                (0, 0) => r,
                (0, _) => b.bin(BinOp::Add, wd, r, Val::C(1)),
                (_, 0) => b.un(UnOp::Not, wd, r),
                _ => b.un(UnOp::Neg, wd, r),
            };
            let s = b.select(c, a, alt);
            let res = b.fix(wd, s);
            b.wr(rd_, false, res);
            let name = ["csel", "csinc", "csinv", "csneg"][(op * 2 + op2) as usize];
            let inv = COND_NAMES[(cond ^ 1) as usize];
            let txt = match (name, rn_ == rm_, rn_ == 31) {
                ("csinc", true, true) => format!("cset {}, {inv}", rn(rd_, sf, false)),
                ("csinv", true, true) => format!("csetm {}, {inv}", rn(rd_, sf, false)),
                ("csinc", true, false) => {
                    format!("cinc {}, {}, {inv}", rn(rd_, sf, false), rn(rn_, sf, false))
                }
                _ => format!(
                    "{name} {}, {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false),
                    COND_NAMES[cond as usize]
                ),
            };
            return Some((txt, n));
        }
        0xd0 => {
            // ADC / ADCS / SBC / SBCS: Rd = Rn + (op ? NOT(Rm) : Rm) + C
            if bits(w, 10, 6) != 0 {
                return None;
            }
            let sbc = bits(w, 30, 1) == 1;
            let s = bits(w, 29, 1) == 1;
            let a = b.rd(rn_, false);
            let m = b.rd(rm_, false);
            let bv = if sbc { b.un(UnOp::Not, wd, m) } else { m };
            let c = b.flag(FlagSel::C);
            let s1 = b.bin(BinOp::Add, wd, a, bv);
            let res = b.bin(BinOp::Add, wd, s1, c);
            if s {
                b.setflags(FlagKind::Adc, wd, a, bv, c);
            }
            b.wr(rd_, false, res);
            let name = ["adc", "adcs", "sbc", "sbcs"][(sbc as usize) * 2 + s as usize];
            let txt = if sbc && rn_ == 31 {
                format!(
                    "{} {}, {}",
                    if s { "ngcs" } else { "ngc" },
                    rn(rd_, sf, false),
                    rn(rm_, sf, false)
                )
            } else {
                format!(
                    "{name} {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false)
                )
            };
            return Some((txt, n));
        }
        0xd6 if bits(w, 29, 2) == 2 => {
            // data processing, 1 source
            if bits(w, 16, 5) != 0 {
                return None;
            }
            let (op, name) = match (bits(w, 10, 6), sf) {
                (0, _) => (UnOp::Rbit, "rbit"),
                (1, _) => (UnOp::Rev16, "rev16"),
                (2, false) => (UnOp::Rev, "rev"),
                (2, true) => (UnOp::Rev32, "rev32"),
                (3, true) => (UnOp::Rev, "rev"),
                (4, _) => (UnOp::Clz, "clz"),
                (5, _) => (UnOp::Cls, "cls"),
                _ => return None,
            };
            let a = b.rd(rn_, false);
            let res = b.un(op, wd, a);
            b.wr(rd_, false, res);
            return Some((
                format!("{name} {}, {}", rn(rd_, sf, false), rn(rn_, sf, false)),
                n,
            ));
        }
        0xd6 if bits(w, 29, 2) == 0 => {
            let (op, name) = match bits(w, 10, 6) {
                2 => (BinOp::UDiv, "udiv"),
                3 => (BinOp::SDiv, "sdiv"),
                8 => (BinOp::Shl, "lsl"),
                9 => (BinOp::Lshr, "lsr"),
                10 => (BinOp::Ashr, "asr"),
                11 => (BinOp::Ror, "ror"),
                _ => return None,
            };
            let a = b.rd(rn_, false);
            let m = b.rd(rm_, false);
            let res = b.bin(op, wd, a, m);
            b.wr(rd_, false, res);
            return Some((
                format!(
                    "{name} {}, {}, {}",
                    rn(rd_, sf, false),
                    rn(rn_, sf, false),
                    rn(rm_, sf, false)
                ),
                n,
            ));
        }
        _ => {}
    }
    None
}

// ---------------------------------------------------------------- function lifting

pub struct LiftOut {
    pub func: Func,
    pub unhandled: usize,
    /// (address, word) of every unhandled instruction.
    pub unhandled_words: Vec<(u64, u32)>,
    pub insns: usize,
    /// Trap instructions (x86-64 `int3`) lifted as a terminating `Unhandled`; not in `unhandled`.
    pub traps: usize,
}

/// Lift one function from its Program blocks. Block boundaries come from the Program;
/// terminators come from decoding the last instruction of each block, jump tables from the
/// Program. Branches that leave the function get a synthetic tail-call block.
pub fn lift_function(img: &Image, f: &Function) -> LiftOut {
    let mut blocks_src: Vec<&CBlock> = f.blocks.iter().collect();
    blocks_src.sort_by_key(|b| b.start);
    let mut ids: BTreeMap<u64, BlockId> = BTreeMap::new();
    for (i, b) in blocks_src.iter().enumerate() {
        ids.insert(b.start.0, i as BlockId);
    }
    let mut synth: BTreeMap<u64, BlockId> = BTreeMap::new();
    let mut next_id = blocks_src.len() as BlockId;
    let mut target = |a: u64, synth: &mut BTreeMap<u64, BlockId>| -> BlockId {
        if let Some(&id) = ids.get(&a) {
            return id;
        }
        *synth.entry(a).or_insert_with(|| {
            next_id += 1;
            next_id - 1
        })
    };
    let mut lb = Lb::new(0);
    let mut out = BTreeMap::new();
    let mut asm = BTreeMap::new();
    let (mut unhandled, mut insns) = (0, 0);
    let mut unhandled_words = Vec::new();
    for cb in &blocks_src {
        lb.insts.clear();
        let mut pc = cb.start.0;
        let mut flow = Flow::Next;
        let mut last = pc;
        while pc < cb.end.0 {
            last = pc;
            let word = img.read_u32(Addr(pc)).unwrap_or(0);
            let before = lb.insts.len();
            let (txt, fl) = lift_insn(&mut lb, word, pc);
            if lb.insts[before..]
                .iter()
                .any(|i| matches!(i.op, Op::Unhandled { .. }))
            {
                unhandled += 1;
                unhandled_words.push((pc, word));
            }
            insns += 1;
            asm.insert(pc, txt);
            pc += 4;
            if fl != Flow::Next {
                flow = fl;
                break;
            }
        }
        let term = match flow {
            Flow::Next => Term::Jump(target(cb.end.0, &mut synth)),
            Flow::Jump(t) => Term::Jump(target(t, &mut synth)),
            Flow::CondBr(c, t, fl) => Term::Br {
                c,
                t: target(t, &mut synth),
                f: target(fl, &mut synth),
            },
            Flow::Return => Term::Return,
            Flow::IndirectJump(v) => match f.jump_tables.iter().find(|j| j.jump.0 == last) {
                Some(jt) => {
                    let mut seen = BTreeSet::new();
                    let cases = jt
                        .targets
                        .iter()
                        .filter(|t| seen.insert(t.0))
                        .map(|t| (t.0, target(t.0, &mut synth)))
                        .collect();
                    Term::Switch { v, cases }
                }
                None => Term::Dispatch(v),
            },
        };
        let id = ids[&cb.start.0];
        out.insert(
            id,
            Block {
                addr: cb.start.0,
                synthetic: false,
                insts: std::mem::take(&mut lb.insts),
                term,
                term_addr: last,
            },
        );
    }
    for (a, id) in synth {
        out.insert(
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
    let entry = *ids.get(&f.entry.0).unwrap_or(&0);
    LiftOut {
        func: Func {
            entry_addr: f.entry.0,
            name: format!("f_{:x}", f.entry.0),
            entry,
            blocks: out,
            next_temp: lb.next_temp,
            asm,
        },
        unhandled,
        unhandled_words,
        insns,
        traps: 0,
    }
}

/// A small linear-sweep CFG builder for `[entry, end)`, for tests and for programs that list
/// a function without blocks. Leaders: the entry, in-range branch targets, jump-table targets
/// and the instruction after every block-ending branch.
pub fn simple_function(
    img: &Image,
    entry: u64,
    end: u64,
    jump_tables: Vec<recomp_core::JumpTable>,
) -> Function {
    let mut leaders = BTreeSet::from([entry]);
    let mut pc = entry;
    while pc < end {
        let word = img.read_u32(Addr(pc)).unwrap_or(0);
        let mut lb = Lb::new(0);
        let (_, fl) = lift_insn(&mut lb, word, pc);
        let ts: Vec<u64> = match fl {
            Flow::Next => vec![],
            Flow::Jump(t) => vec![t, pc + 4],
            Flow::CondBr(_, t, f) => vec![t, f],
            Flow::IndirectJump(_) | Flow::Return => vec![pc + 4],
        };
        for t in ts {
            if t >= entry && t < end {
                leaders.insert(t);
            }
        }
        pc += 4;
    }
    for jt in &jump_tables {
        leaders.extend(jt.targets.iter().map(|t| t.0));
    }
    let l: Vec<u64> = leaders.into_iter().collect();
    let blocks = l
        .iter()
        .enumerate()
        .map(|(i, &s)| CBlock {
            start: Addr(s),
            end: Addr(*l.get(i + 1).unwrap_or(&end)),
            edges: vec![],
        })
        .collect();
    Function {
        entry: Addr(entry),
        name: None,
        blocks,
        jump_tables,
        no_return: false,
    }
}
