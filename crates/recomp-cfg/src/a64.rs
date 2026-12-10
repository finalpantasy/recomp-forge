//! AArch64: a small classifier for what the CFG needs, written from the Arm ARM (A64 base
//! instruction encodings), and jump-table recovery.
//!
//! Recognized tables (bound from `cmp wI,#N` followed by `b.hi`/`b.hs` to the default):
//! * `adrp+add T; ldrb/ldrh/ldrsw/ldr wE,[T,wI,uxtw #s]; adr B; add xR,B,wE,sxtb/sxth/sxtw #k; br xR`
//!   (also the shifted-register `add xR,B,xE,lsl #k`).
//! * `adrp+add T; ldr xR,[T,xI,lsl #3]; br xR` (absolute pointer table).
//!
//! `ldr xR,[xN,#imm]; br xR` is a tail call through a pointer.

use crate::analyze::{table_targets, Bound, Flow, Hist, Ind, Node, Raw, MAX_CASES};
use recomp_core::{Addr, Image};

fn bits(w: u32, lo: u32, n: u32) -> u32 {
    (w >> lo) & ((1u32 << n) - 1)
}

fn sext(v: u64, n: u32) -> i64 {
    ((v << (64 - n)) as i64) >> (64 - n)
}

fn rel(pc: u64, imm: u32, n: u32) -> u64 {
    pc.wrapping_add((sext(imm as u64, n) << 2) as u64)
}

/// Control-flow class of one instruction word at `pc`.
pub(crate) fn flow(w: u32, pc: u64) -> Flow {
    // B / BL imm26
    if w & 0xfc00_0000 == 0x1400_0000 {
        return Flow::Jump(rel(pc, bits(w, 0, 26), 26));
    }
    if w & 0xfc00_0000 == 0x9400_0000 {
        return Flow::Call(rel(pc, bits(w, 0, 26), 26));
    }
    // B.cond imm19 (AL/NV are unconditional)
    if w & 0xff00_0010 == 0x5400_0000 {
        let t = rel(pc, bits(w, 5, 19), 19);
        return if bits(w, 0, 4) >= 0xe { Flow::Jump(t) } else { Flow::Cond(t) };
    }
    // CBZ/CBNZ imm19, TBZ/TBNZ imm14
    if w & 0x7e00_0000 == 0x3400_0000 {
        return Flow::Cond(rel(pc, bits(w, 5, 19), 19));
    }
    if w & 0x7e00_0000 == 0x3600_0000 {
        return Flow::Cond(rel(pc, bits(w, 5, 14), 14));
    }
    // BR / BLR / RET (and the pointer-authenticated forms BRAA(Z)/BRAB(Z), BLRAA(Z)/BLRAB(Z),
    // RETAA/RETAB, ERET/ERETAA/ERETAB, DRPS)
    if w & 0xffff_fc1f == 0xd61f_0000 || w & 0xffff_f81f == 0xd61f_081f || w & 0xffff_f800 == 0xd71f_0800 {
        return Flow::IndJump;
    }
    if w & 0xffff_fc1f == 0xd63f_0000 || w & 0xffff_f81f == 0xd63f_081f || w & 0xffff_f800 == 0xd73f_0800 {
        return Flow::IndCall(None);
    }
    if w & 0xffff_fc1f == 0xd65f_0000
        || w == 0xd65f_0bff
        || w == 0xd65f_0fff
        || w == 0xd69f_03e0
        || w == 0xd69f_0bff
        || w == 0xd69f_0fff
        || w == 0xd6bf_03e0
    {
        return Flow::Ret;
    }
    // BRK, HLT, UDF
    if w & 0xffe0_001f == 0xd420_0000 || w & 0xffe0_001f == 0xd440_0000 || w & 0xffff_0000 == 0 {
        return Flow::Stop;
    }
    Flow::Next
}

pub(crate) fn decode(img: &Image, pc: u64) -> Option<Node> {
    if pc & 3 != 0 {
        return None;
    }
    let w = img.read_u32(Addr(pc))?;
    Some(Node { len: 4, flow: flow(w, pc), raw: Raw::A64(w) })
}

/// ADR / ADRP: (Rd, value).
fn adr(w: u32, pc: u64) -> Option<(u32, u64)> {
    let imm = ((bits(w, 5, 19) as u64) << 2) | bits(w, 29, 2) as u64;
    match w & 0x9f00_0000 {
        0x1000_0000 => Some((w & 31, pc.wrapping_add(sext(imm, 21) as u64))),
        0x9000_0000 => Some((w & 31, (pc & !0xfff).wrapping_add((sext(imm, 21) << 12) as u64))),
        _ => None,
    }
}

/// ADD (immediate): (Rd, Rn, imm).
fn add_imm(w: u32) -> Option<(u32, u32, u64)> {
    (w & 0x7f80_0000 == 0x1100_0000).then(|| (w & 31, bits(w, 5, 5), (bits(w, 10, 12) as u64) << (12 * bits(w, 22, 1))))
}

/// CMP (immediate) = SUBS Rd=ZR: (Rn, imm).
fn cmp_imm(w: u32) -> Option<(u32, u64)> {
    (w & 0x7f80_0000 == 0x7100_0000 && w & 31 == 31)
        .then(|| (bits(w, 5, 5), (bits(w, 10, 12) as u64) << (12 * bits(w, 22, 1))))
}

/// MOV (register) = ORR Rd, ZR, Rm: (Rd, Rm).
fn mov_reg(w: u32) -> Option<(u32, u32)> {
    (w & 0x7fe0_ffe0 == 0x2a00_03e0).then(|| (w & 31, bits(w, 16, 5)))
}

/// LDR Xt, [Xn, #uimm]: (Rt, Rn).
fn ldr_uimm64(w: u32) -> Option<(u32, u32)> {
    (w & 0xffc0_0000 == 0xf940_0000).then(|| (w & 31, bits(w, 5, 5)))
}

struct AddReg {
    rd: u32,
    rn: u32,
    rm: u32,
    /// Extend option (UXTB..SXTX) for the extended-register form; None for shifted-register.
    ext: Option<u32>,
    shift: u32,
}

/// ADD (extended register) or ADD (shifted register, LSL).
fn add_reg(w: u32) -> Option<AddReg> {
    let (rd, rn, rm) = (w & 31, bits(w, 5, 5), bits(w, 16, 5));
    if w & 0x7fe0_0000 == 0x0b20_0000 {
        return Some(AddReg { rd, rn, rm, ext: Some(bits(w, 13, 3)), shift: bits(w, 10, 3) });
    }
    if w & 0x7f20_0000 == 0x0b00_0000 && bits(w, 22, 2) == 0 {
        return Some(AddReg { rd, rn, rm, ext: None, shift: bits(w, 10, 6) });
    }
    None
}

struct LdrReg {
    rt: u32,
    rn: u32,
    rm: u32,
    size_log2: u32,
    signed: bool,
    scaled: bool,
}

/// LDR{B,H,SB,SH,SW} / LDR W/X (register offset).
fn ldr_reg(w: u32) -> Option<LdrReg> {
    if w & 0x3f20_0c00 != 0x3820_0800 {
        return None;
    }
    let (size, opc) = (bits(w, 30, 2), bits(w, 22, 2));
    let signed = match (size, opc) {
        (_, 1) => false,
        (2, 2) | (0, 2) | (0, 3) | (1, 2) | (1, 3) => true,
        _ => return None,
    };
    Some(LdrReg { rt: w & 31, rn: bits(w, 5, 5), rm: bits(w, 16, 5), size_log2: size, signed, scaled: bits(w, 12, 1) == 1 })
}

/// Does `w` (possibly) write general register `r`? Conservative: unknown data-processing
/// instructions with Rd == r count as writes.
fn writes(w: u32, r: u32) -> bool {
    if r == 31 {
        return false;
    }
    match flow(w, 0) {
        Flow::Next => {}
        Flow::Call(_) | Flow::IndCall(_) => return r == 30,
        _ => return false,
    }
    if (w >> 25) & 0b101 == 0b100 {
        // loads and stores
        let rn = bits(w, 5, 5);
        if bits(w, 27, 3) == 0b011 && bits(w, 24, 1) == 0 {
            // load literal: opc is bits 31:30; V=1 loads a SIMD register
            return bits(w, 26, 1) == 0 && w & 31 == r;
        }
        if bits(w, 27, 3) == 0b101 {
            // pair: bit 23 set = pre/post-index (base register written back)
            return (bits(w, 23, 1) == 1 && rn == r) || (bits(w, 22, 1) == 1 && (w & 31 == r || bits(w, 10, 5) == r));
        }
        if bits(w, 27, 3) == 0b111 && bits(w, 24, 1) == 0 && bits(w, 21, 1) == 0 && bits(w, 10, 1) == 1 && rn == r {
            // single register, pre/post-index: base register written back
            return true;
        }
        return bits(w, 22, 2) != 0 && w & 31 == r;
    }
    w & 31 == r
}

fn find_writer(h: Hist, from: u64, reg: u32) -> Option<(u64, u32)> {
    h.back(from).find_map(|(pos, n)| match n.raw {
        Raw::A64(w) if writes(w, reg) => Some((pos, w)),
        _ => None,
    })
}

fn value(h: Hist, from: u64, reg: u32, depth: u32) -> Option<u64> {
    if depth > 4 {
        return None;
    }
    let (pos, w) = find_writer(h, from, reg)?;
    if let Some((rd, v)) = adr(w, pos) {
        return (rd == reg).then_some(v);
    }
    if let Some((rd, rn, imm)) = add_imm(w) {
        if rd == reg && rn != 31 {
            return Some(value(h, pos, rn, depth + 1)?.wrapping_add(imm));
        }
    }
    if let Some((rd, rm)) = mov_reg(w) {
        if rd == reg {
            return value(h, pos, rm, depth + 1);
        }
    }
    None
}

fn bound(h: Hist, from: u64, idx: u32) -> Option<Bound> {
    // `cond`: the first conditional branch above the load, and whether this path is its taken side.
    let (mut cur, mut cond, mut came) = (idx, None, from);
    for (pos, n) in h.back(from) {
        let c = std::mem::replace(&mut came, pos);
        let Raw::A64(w) = n.raw else { return None };
        if w & 0xff00_0010 == 0x5400_0000 {
            if cond.is_none() {
                let taken = rel(pos, bits(w, 5, 19), 19) == c && pos + 4 != c;
                cond = Some((w & 0xf, taken));
            }
            continue;
        }
        if let Some((rn, imm)) = cmp_imm(w) {
            if rn == cur {
                let count = match cond? {
                    (8, false) | (9, true) => imm.checked_add(1)?, // b.hi default / b.ls to the table
                    (2, false) | (3, true) => imm,                 // b.hs default / b.lo to the table
                    _ => return None,
                };
                return (count > 0 && count <= MAX_CASES).then_some(Bound { count, byte_tab: None });
            }
            continue;
        }
        if writes(w, cur) {
            // AND (immediate) with a low mask of k ones (immr = 0): bounds the index to 2^k.
            if w & 0x7f80_0000 == 0x1200_0000 && w & 31 == cur && bits(w, 16, 6) == 0 {
                let (sf, n, imms) = (bits(w, 31, 1), bits(w, 22, 1), bits(w, 10, 6));
                if (sf == 1 && n == 1 && imms < 63) || (sf == 0 && n == 0 && imms < 31) {
                    let count = 1u64 << (imms + 1);
                    return (count <= MAX_CASES).then_some(Bound { count, byte_tab: None });
                }
                return None;
            }
            match mov_reg(w) {
                Some((rd, rm)) if rd == cur => cur = rm,
                _ => return None,
            }
        }
    }
    None
}

/// Address formed by `adr` or `adrp` + `add` at `pc` (a reference that may point at code).
pub(crate) fn code_ref(h: Hist, pc: u64, w: u32) -> Option<u64> {
    if let Some((_, v)) = adr(w, pc) {
        return (w & 0x9f00_0000 == 0x1000_0000).then_some(v);
    }
    let (_, rn, imm) = add_imm(w)?;
    if rn == 31 || w & 0x8000_0000 == 0 {
        return None;
    }
    let (pos, pw) = find_writer(h, pc, rn)?;
    let (rd, v) = adr(pw, pos)?;
    (rd == rn && pw & 0x9f00_0000 == 0x9000_0000).then_some(v.wrapping_add(imm))
}

fn extend(v: u64, opt: Option<u32>) -> u64 {
    match opt {
        Some(0) => v & 0xff,
        Some(1) => v & 0xffff,
        Some(2) => v & 0xffff_ffff,
        Some(4) => sext(v & 0xff, 8) as u64,
        Some(5) => sext(v & 0xffff, 16) as u64,
        Some(6) => sext(v & 0xffff_ffff, 32) as u64,
        _ => v,
    }
}

fn read_sized(img: &Image, a: u64, size_log2: u32, signed: bool) -> Option<u64> {
    let n = 1usize << size_log2;
    let b = img.read(Addr(a), n)?;
    let mut v = 0u64;
    for (i, &x) in b.iter().enumerate() {
        v |= (x as u64) << (8 * i);
    }
    Some(if signed && n < 8 { sext(v, 8 * n as u32) as u64 } else { v })
}

pub(crate) fn resolve(img: &Image, h: Hist, pc: u64, w: u32) -> Ind {
    resolve_inner(img, h, pc, w).unwrap_or(Ind::Unknown)
}

fn resolve_inner(img: &Image, h: Hist, pc: u64, w: u32) -> Option<Ind> {
    let r = bits(w, 5, 5);
    let (wpos, ww) = find_writer(h, pc, r)?;
    if let Some((rt, _)) = ldr_uimm64(ww) {
        return (rt == r).then_some(Ind::Tail);
    }
    if let Some(l) = ldr_reg(ww) {
        if l.rt != r || l.size_log2 != 3 {
            return None;
        }
        let tv = value(h, wpos, l.rn, 0)?;
        let b = bound(h, wpos, l.rm).or_else(|| bound(h.alt(), wpos, l.rm))?;
        let step = if l.scaled { 8 } else { 1 };
        let targets = table_targets(img, &b, |i| img.read_u64(Addr(tv.wrapping_add(i * step))))?;
        return Some(Ind::Table { table: Some(tv), targets });
    }
    let a = add_reg(ww)?;
    if a.rd != r {
        return None;
    }
    let (lpos, lw) = find_writer(h, wpos, a.rm)?;
    let l = ldr_reg(lw)?;
    if l.rt != a.rm {
        return None;
    }
    let bv = value(h, wpos, a.rn, 0)?;
    let tv = value(h, lpos, l.rn, 0)?;
    let b = bound(h, lpos, l.rm).or_else(|| bound(h.alt(), lpos, l.rm))?;
    let step_shift = if l.scaled { l.size_log2 } else { 0 };
    let targets = table_targets(img, &b, |i| {
        let e = read_sized(img, tv.wrapping_add(i << step_shift), l.size_log2, l.signed)?;
        Some(bv.wrapping_add(extend(e, a.ext) << a.shift))
    })?;
    Some(Ind::Table { table: Some(tv), targets })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies_branches() {
        assert_eq!(flow(0x1400_0002, 0x100), Flow::Jump(0x108));
        assert_eq!(flow(0x17ff_ffff, 0x100), Flow::Jump(0xfc));
        assert_eq!(flow(0x9400_0006, 0x8), Flow::Call(0x20));
        assert_eq!(flow(0x54ff_ffc1, 0x2c), Flow::Cond(0x24));
        assert_eq!(flow(0x3400_0060, 0x4), Flow::Cond(0x10));
        assert_eq!(flow(0x3600_0040, 0x0), Flow::Cond(0x8)); // tbz w0,#0,+8
        assert_eq!(flow(0xd61f_0140, 0), Flow::IndJump);
        assert_eq!(flow(0xd63f_0100, 0), Flow::IndCall(None));
        assert_eq!(flow(0xd65f_03c0, 0), Flow::Ret);
        assert_eq!(flow(0xd420_0000, 0), Flow::Stop);
        assert_eq!(flow(0xd503_201f, 0), Flow::Next);
        assert_eq!(adr(0xb000_0008, 0x10_0048), Some((8, 0x10_1000)));
        assert_eq!(adr(0x1000_006a, 0x10_0054), Some((10, 0x10_0060)));
    }
}

/// Cross-check of [`flow`] against the independent `disarm64` decoder (dev-dependency).
#[cfg(test)]
mod xcheck {
    use super::*;
    use disarm64::decoder::{decode, InsnId};
    use disarm64::{InsnDisplay, InsnOpcode};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    /// What disarm64 says the word is, in our classes; None when it is not a branch class we
    /// model. `t` is the target disarm64 prints for direct branches.
    fn theirs(w: u32, pc: u64) -> (Option<Flow>, bool) {
        let Some(op) = decode(w) else { return (Some(Flow::Next), false) };
        let target = || {
            let text = op.display_at(pc).to_string();
            let tok = text.rsplit(|c: char| c.is_whitespace() || c == ',').map(|t| t.trim_start_matches('#')).find(|t| t.starts_with("0x")).unwrap_or_else(|| panic!("no target in {text:?}"));
            u64::from_str_radix(&tok[2..], 16).expect("hex target")
        };
        use InsnId::*;
        let f = match op.id() {
            B_ADDR_PCREL26 => Flow::Jump(target()),
            BL_ADDR_PCREL26 => Flow::Call(target()),
            B_C_ADDR_PCREL19 => {
                if w & 0xe == 0xe {
                    Flow::Jump(target())
                } else {
                    Flow::Cond(target())
                }
            }
            CBZ_Rt_ADDR_PCREL19 | CBNZ_Rt_ADDR_PCREL19 | TBZ_Rt_BIT_NUM_ADDR_PCREL14 | TBNZ_Rt_BIT_NUM_ADDR_PCREL14 => {
                Flow::Cond(target())
            }
            BR_Rn | BRAA_Rn_Rd_SP | BRAAZ_Rn | BRAB_Rn_Rd_SP | BRABZ_Rn => Flow::IndJump,
            BLR_Rn | BLRAA_Rn_Rd_SP | BLRAAZ_Rn | BLRAB_Rn_Rd_SP | BLRABZ_Rn => Flow::IndCall(None),
            RET_Rn | RETAA | RETAB | ERET | ERETAA | ERETAB | DRPS => Flow::Ret,
            BRK_EXCEPTION | HLT_EXCEPTION | UDF_UNDEFINED => Flow::Stop,
            _ => {
                // A branch class we do not model (BC.cond, CB<cc>, ...): reported, not compared.
                let class = format!("{:?}", op.definition().class);
                if class.contains("BRANCH") {
                    return (None, true);
                }
                Flow::Next
            }
        };
        (Some(f), false)
    }

    fn check(w: u32, pc: u64, unmodeled: &mut std::collections::BTreeMap<String, u64>) -> Option<String> {
        let ours = flow(w, pc);
        match theirs(w, pc) {
            (Some(t), _) if t == ours => None,
            (Some(t), _) => Some(format!("{w:#010x} at {pc:#x}: ours {ours:?}, disarm64 {t:?} ({})", decode(w).map(|o| o.definition().mnemonic).unwrap_or_default())),
            (None, _) => {
                *unmodeled.entry(decode(w).map(|o| o.definition().mnemonic.to_string()).unwrap_or_default()).or_default() += 1;
                None
            }
        }
    }

    #[test]
    fn branch_classifier_agrees_with_disarm64() {
        let mut unmodeled = std::collections::BTreeMap::new();
        let mut bad = Vec::new();
        // Edge cases: every branch class at its extreme offsets and register fields.
        let mut edge = vec![0u32, 0xffff_ffff, 0xd503_201f, 0xd65f_03c0, 0xd65f_0bff, 0xd65f_0fff, 0xd69f_03e0, 0xd6bf_03e0];
        for base in [0x1400_0000u32, 0x9400_0000] {
            edge.extend([base, base | 1, base | 0x01ff_ffff, base | 0x0200_0000, base | 0x03ff_ffff]);
        }
        for c in 0..16u32 {
            edge.extend([0x5400_0000 | c, 0x5400_0000 | c | 0x00ff_ffe0, 0x5480_0000 | c, 0x5400_0010 | c]);
        }
        for base in [0x3400_0000u32, 0x3500_0000, 0xb400_0000, 0xb500_0000, 0x3600_0000, 0x3700_0000, 0xb600_0000, 0xb700_0000] {
            edge.extend([base, base | 0x1f, base | 0x00ff_ffe0, base | 0x0080_0000 | 0x1f]);
        }
        for r in 0..32u32 {
            for base in [0xd61f_0000u32, 0xd63f_0000, 0xd65f_0000, 0xd61f_081f, 0xd61f_0c1f, 0xd63f_081f, 0xd63f_0c1f] {
                edge.push(base | (r << 5));
            }
            for base in [0xd71f_0800u32, 0xd71f_0c00, 0xd73f_0800, 0xd73f_0c00] {
                edge.push(base | (r << 5) | (31 - r));
            }
        }
        for base in [0xd420_0000u32, 0xd440_0000] {
            edge.extend([base, base | 0x001f_ffe0]);
        }
        let mut n = 0u64;
        for &w in &edge {
            for pc in [0u64, 0x7100_0000_0000, 0xffff_ffff_ffff_fffc] {
                n += 1;
                bad.extend(check(w, pc, &mut unmodeled));
            }
        }
        let mut rng = StdRng::seed_from_u64(0x5eed_a64);
        const N: u64 = 5_000_000;
        for i in 0..N {
            let mut w: u32 = rng.gen();
            // Half the words are forced into the branch/exception/system space (op0 = x101).
            if i % 2 == 0 {
                w = (w & !0x1c00_0000) | 0x1400_0000;
            }
            let pc = (rng.gen::<u64>() & 0x0000_ffff_ffff_fffc) | 0x1000;
            n += 1;
            if let Some(m) = check(w, pc, &mut unmodeled) {
                if bad.len() < 20 {
                    bad.push(m);
                }
            }
        }
        eprintln!("a64 cross-check: {n} words, {} disagreements; unmodeled branch classes: {unmodeled:?}", bad.len());
        assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
    }
}
