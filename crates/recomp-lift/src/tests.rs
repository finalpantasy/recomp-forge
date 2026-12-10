//! Tests: an encoder for hand-assembled fixtures, per-group decoder checks against values
//! worked out by hand from the Arm ARM pseudocode, pass equivalence on random states, and
//! backend checks (clang compiles the C, syn parses the Rust).

use crate::a64::{decode_bit_masks, lift_function, simple_function};
use crate::interp::{run, Event, Mem, Outcome, State};
use crate::ir::*;
use crate::passes::*;
use crate::{c_backend, rust_backend};
use rand::{rngs::StdRng, Rng, SeedableRng};
use recomp_core::{Addr, Arch, Image, JumpTable};

const BASE: u64 = 0x71_0000_0000;

/// A64 encoder, field layouts from the Arm ARM encoding index.
mod enc {
    pub fn add_imm(sf: u32, op: u32, s: u32, rd: u32, rn: u32, imm12: u32, sh: u32) -> u32 {
        sf << 31 | op << 30 | s << 29 | 0x1100_0000 | sh << 22 | imm12 << 10 | rn << 5 | rd
    }
    #[allow(clippy::too_many_arguments)]
    pub fn addsub_sh(
        sf: u32,
        op: u32,
        s: u32,
        shift: u32,
        rm: u32,
        imm6: u32,
        rn: u32,
        rd: u32,
    ) -> u32 {
        sf << 31
            | op << 30
            | s << 29
            | 0x0b00_0000
            | shift << 22
            | rm << 16
            | imm6 << 10
            | rn << 5
            | rd
    }
    #[allow(clippy::too_many_arguments)]
    pub fn addsub_ext(
        sf: u32,
        op: u32,
        s: u32,
        rm: u32,
        option: u32,
        imm3: u32,
        rn: u32,
        rd: u32,
    ) -> u32 {
        sf << 31
            | op << 30
            | s << 29
            | 0x0b20_0000
            | rm << 16
            | option << 13
            | imm3 << 10
            | rn << 5
            | rd
    }
    #[allow(clippy::too_many_arguments)]
    pub fn logic_sh(
        sf: u32,
        opc: u32,
        shift: u32,
        n: u32,
        rm: u32,
        imm6: u32,
        rn: u32,
        rd: u32,
    ) -> u32 {
        sf << 31
            | opc << 29
            | 0x0a00_0000
            | shift << 22
            | n << 21
            | rm << 16
            | imm6 << 10
            | rn << 5
            | rd
    }
    pub fn logic_imm(sf: u32, opc: u32, n: u32, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | opc << 29 | 0x1200_0000 | n << 22 | immr << 16 | imms << 10 | rn << 5 | rd
    }
    pub fn movw(sf: u32, opc: u32, hw: u32, imm16: u32, rd: u32) -> u32 {
        sf << 31 | opc << 29 | 0x1280_0000 | hw << 21 | imm16 << 5 | rd
    }
    pub fn bitfield(sf: u32, opc: u32, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | opc << 29 | 0x1300_0000 | sf << 22 | immr << 16 | imms << 10 | rn << 5 | rd
    }
    pub fn extr(sf: u32, rm: u32, lsb: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | 0x1380_0000 | sf << 22 | rm << 16 | lsb << 10 | rn << 5 | rd
    }
    #[allow(clippy::too_many_arguments)]
    pub fn dp3(sf: u32, op31: u32, o0: u32, rm: u32, ra: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | 0x1b00_0000 | op31 << 21 | rm << 16 | o0 << 15 | ra << 10 | rn << 5 | rd
    }
    pub fn dp2(sf: u32, opcode: u32, rm: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | 0x1ac0_0000 | rm << 16 | opcode << 10 | rn << 5 | rd
    }
    #[allow(clippy::too_many_arguments)]
    pub fn csel(sf: u32, op: u32, op2: u32, rm: u32, cond: u32, rn: u32, rd: u32) -> u32 {
        sf << 31 | op << 30 | 0x1a80_0000 | rm << 16 | cond << 12 | op2 << 10 | rn << 5 | rd
    }
    pub fn ccmp(sf: u32, op: u32, imm: bool, rm: u32, cond: u32, rn: u32, nzcv: u32) -> u32 {
        sf << 31
            | op << 30
            | 1 << 29
            | 0x1a40_0000
            | rm << 16
            | cond << 12
            | (imm as u32) << 11
            | rn << 5
            | nzcv
    }
    pub fn b(off: i64) -> u32 {
        0x1400_0000 | ((off >> 2) as u32 & 0x3ff_ffff)
    }
    pub fn bl(off: i64) -> u32 {
        0x9400_0000 | ((off >> 2) as u32 & 0x3ff_ffff)
    }
    pub fn bcond(off: i64, cond: u32) -> u32 {
        0x5400_0000 | ((off >> 2) as u32 & 0x7_ffff) << 5 | cond
    }
    pub fn cbz(sf: u32, nz: u32, rt: u32, off: i64) -> u32 {
        sf << 31 | 0x3400_0000 | nz << 24 | ((off >> 2) as u32 & 0x7_ffff) << 5 | rt
    }
    pub fn tbz(nz: u32, bit: u32, rt: u32, off: i64) -> u32 {
        (bit >> 5) << 31
            | 0x3600_0000
            | nz << 24
            | (bit & 31) << 19
            | ((off >> 2) as u32 & 0x3fff) << 5
            | rt
    }
    pub fn br(rn: u32) -> u32 {
        0xd61f_0000 | rn << 5
    }
    pub fn blr(rn: u32) -> u32 {
        0xd63f_0000 | rn << 5
    }
    pub const RET: u32 = 0xd65f_03c0;
    pub const NOP: u32 = 0xd503_201f;
    pub fn ldst_uimm(size: u32, opc: u32, imm12: u32, rn: u32, rt: u32) -> u32 {
        size << 30 | 0x3900_0000 | opc << 22 | imm12 << 10 | rn << 5 | rt
    }
    /// kind: 0 unscaled, 1 post-index, 3 pre-index
    pub fn ldst_imm9(size: u32, opc: u32, imm9: i32, kind: u32, rn: u32, rt: u32) -> u32 {
        size << 30
            | 0x3800_0000
            | opc << 22
            | (imm9 as u32 & 0x1ff) << 12
            | kind << 10
            | rn << 5
            | rt
    }
    #[allow(clippy::too_many_arguments)]
    pub fn ldst_reg(size: u32, opc: u32, rm: u32, option: u32, s: u32, rn: u32, rt: u32) -> u32 {
        size << 30 | 0x3820_0800 | opc << 22 | rm << 16 | option << 13 | s << 12 | rn << 5 | rt
    }
    pub fn ldr_lit(opc: u32, off: i64, rt: u32) -> u32 {
        opc << 30 | 0x1800_0000 | ((off >> 2) as u32 & 0x7_ffff) << 5 | rt
    }
    /// mode: 1 post-index, 2 signed offset, 3 pre-index; imm7 in units of the access size
    #[allow(clippy::too_many_arguments)]
    pub fn ldstp(opc: u32, mode: u32, l: u32, imm7: i32, rt2: u32, rn: u32, rt: u32) -> u32 {
        opc << 30
            | 0x2800_0000
            | mode << 23
            | l << 22
            | (imm7 as u32 & 0x7f) << 15
            | rt2 << 10
            | rn << 5
            | rt
    }
    pub fn adr(op: u32, rd: u32, imm: i64) -> u32 {
        op << 31 | (imm as u32 & 3) << 29 | 0x1000_0000 | ((imm >> 2) as u32 & 0x7_ffff) << 5 | rd
    }
}
use enc::*;

fn image(words: &[u32], data: &[u8]) -> Image {
    let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    bytes.extend_from_slice(data);
    Image::from_raw(Arch::Aarch64, Addr(BASE), bytes)
}

fn mem_with(img: &Image, seed: u64) -> Mem {
    let mut m = Mem::new(seed);
    for s in &img.sections {
        for (i, b) in s.data.iter().enumerate() {
            m.written.insert(s.vaddr.0 + i as u64, *b);
        }
    }
    m
}

/// Lift `words` + RET as one function and run it from a zeroed state with `set` applied.
fn run1(words: &[u32], set: &[(u8, u64)]) -> Outcome {
    let mut w = words.to_vec();
    w.push(RET);
    let img = image(&w, &[]);
    let f = simple_function(&img, BASE, BASE + 4 * w.len() as u64, vec![]);
    let l = lift_function(&img, &f);
    let mut st = State { r: [0; NUM_REGS] };
    st.r[REG_SP as usize] = 0x8000_0000;
    for &(r, v) in set {
        st.r[r as usize] = v;
    }
    run(&l.func, st, mem_with(&img, 7), 100_000).unwrap()
}
fn x(words: &[u32], set: &[(u8, u64)], reg: u8) -> u64 {
    run1(words, set).state.r[reg as usize]
}
const NZ: u8 = REG_NZCV;

// ------------------------------------------------------------------ encoder sanity

#[test]
fn encoder_matches_known_words() {
    assert_eq!(addsub_sh(1, 0, 0, 0, 2, 0, 1, 0), 0x8b02_0020); // add x0, x1, x2
    assert_eq!(add_imm(1, 0, 0, 0, 0, 1, 0), 0x9100_0400); // add x0, x0, #1
    assert_eq!(add_imm(1, 1, 1, 31, 0, 5, 0), 0xf100_141f); // cmp x0, #5
    assert_eq!(logic_sh(1, 1, 0, 0, 1, 0, 31, 0), 0xaa01_03e0); // mov x0, x1
    assert_eq!(logic_imm(0, 3, 0, 0, 0, 0, 31), 0x7200_001f); // tst w0, #1
    assert_eq!(movw(1, 2, 0, 1, 0), 0xd280_0020); // mov x0, #1
    assert_eq!(bitfield(1, 2, 60, 59, 1, 0), 0xd37c_ec20); // lsl x0, x1, #4
    assert_eq!(extr(1, 1, 8, 1, 0), 0x93c1_2020); // ror x0, x1, #8
    assert_eq!(dp3(1, 0, 0, 2, 31, 1, 0), 0x9b02_7c20); // mul x0, x1, x2
    assert_eq!(dp3(1, 6, 0, 2, 31, 1, 0), 0x9bc2_7c20); // umulh x0, x1, x2
    assert_eq!(dp2(1, 2, 2, 1, 0), 0x9ac2_0820); // udiv x0, x1, x2
    assert_eq!(csel(0, 0, 1, 31, 1, 31, 0), 0x1a9f_17e0); // cset w0, eq
    assert_eq!(ccmp(1, 1, false, 1, 1, 0, 0), 0xfa41_1000); // ccmp x0, x1, #0, ne
    assert_eq!(ldst_uimm(3, 1, 0, 1, 0), 0xf940_0020); // ldr x0, [x1]
    assert_eq!(ldst_reg(0, 1, 2, 3, 0, 1, 0), 0x3862_6820); // ldrb w0, [x1, x2]
    assert_eq!(ldstp(2, 3, 0, -2, 30, 31, 29), 0xa9bf_7bfd); // stp x29, x30, [sp, #-16]!
    assert_eq!(ldstp(2, 1, 1, 2, 30, 31, 29), 0xa8c1_7bfd); // ldp x29, x30, [sp], #16
    assert_eq!(cbz(1, 0, 0, 0), 0xb400_0000);
    assert_eq!(br(16), 0xd61f_0200);
    assert_eq!(blr(8), 0xd63f_0100);
}

// ------------------------------------------------------------------ decoder groups

#[test]
fn bit_masks() {
    assert_eq!(decode_bit_masks(1, 7, 0, true), Some(0xff));
    assert_eq!(decode_bit_masks(0, 0, 0, false), Some(1));
    assert_eq!(decode_bit_masks(1, 0, 1, true), Some(0x8000_0000_0000_0000));
    assert_eq!(decode_bit_masks(0, 0b111100, 0, false), Some(0x5555_5555));
    assert_eq!(
        decode_bit_masks(0, 0b111100, 0, true),
        Some(0x5555_5555_5555_5555)
    );
    assert_eq!(decode_bit_masks(1, 63, 0, true), None); // all ones is reserved
}

#[test]
fn add_sub() {
    assert_eq!(x(&[add_imm(1, 0, 0, 0, 1, 0x10, 0)], &[(1, 5)], 0), 0x15);
    assert_eq!(
        x(&[add_imm(1, 1, 0, 0, 1, 1, 1)], &[(1, 0x2000)], 0),
        0x1000
    ); // sub x0, x1, #1, lsl 12
    assert_eq!(
        x(&[add_imm(0, 0, 0, 0, 1, 1, 0)], &[(1, 0xffff_ffff)], 0),
        0
    ); // add w0 wraps, zero-extends
    assert_eq!(
        x(&[add_imm(1, 0, 0, 31, 31, 16, 0)], &[], REG_SP),
        0x8000_0010
    ); // add sp, sp, #16
    assert_eq!(
        x(&[add_imm(1, 1, 1, 31, 1, 5, 0)], &[(1, 5)], NZ),
        0x6000_0000
    ); // cmp x1,#5: Z C
    assert_eq!(
        x(&[add_imm(0, 1, 1, 0, 1, 1, 0)], &[(1, 0)], 0),
        0xffff_ffff
    ); // subs w0, w1, #1
    assert_eq!(
        x(&[add_imm(0, 1, 1, 0, 1, 1, 0)], &[(1, 0)], NZ),
        0x8000_0000
    ); // N, borrow
    let adds = addsub_sh(1, 0, 1, 0, 2, 0, 1, 0);
    assert_eq!(x(&[adds], &[(1, u64::MAX), (2, 1)], NZ), 0x6000_0000);
    assert_eq!(x(&[adds], &[(1, i64::MAX as u64), (2, 1)], NZ), 0x9000_0000);
    // sub x0, x1, x2, asr #4
    assert_eq!(
        x(
            &[addsub_sh(1, 1, 0, 2, 2, 4, 1, 0)],
            &[(1, 0), (2, 0xffff_ffff_ffff_ff00)],
            0
        ),
        0x10
    );
    // add x0, sp, w1, sxtw #3
    assert_eq!(
        x(
            &[addsub_ext(1, 0, 0, 1, 6, 3, 31, 0)],
            &[(1, 0xffff_ffff)],
            0
        ),
        0x8000_0000 - 8
    );
    // cmn w1, w2 (adds wzr): 0x8000_0000 + 0x8000_0000 = 0 with C and V
    assert_eq!(
        x(
            &[addsub_sh(0, 0, 1, 0, 2, 0, 1, 31)],
            &[(1, 0x8000_0000), (2, 0x8000_0000)],
            NZ
        ),
        0x7000_0000
    );
}

#[test]
fn logical() {
    assert_eq!(
        x(&[logic_imm(1, 0, 1, 0, 7, 1, 0)], &[(1, 0x1234)], 0),
        0x34
    );
    assert_eq!(
        x(&[logic_imm(0, 1, 0, 0, 0b111100, 31, 0)], &[], 0),
        0x5555_5555
    );
    assert_eq!(
        x(
            &[logic_sh(1, 2, 0, 0, 2, 4, 1, 0)],
            &[(1, 0xff), (2, 0xf)],
            0
        ),
        0xff ^ 0xf0
    );
    assert_eq!(
        x(
            &[logic_sh(1, 0, 0, 1, 2, 0, 1, 0)],
            &[(1, 0xff), (2, 0xf)],
            0
        ),
        0xf0
    ); // bic
    assert_eq!(
        x(&[logic_sh(0, 1, 0, 1, 2, 0, 31, 0)], &[(2, 0)], 0),
        0xffff_ffff
    ); // mvn w0, w2
    assert_eq!(
        x(
            &[logic_sh(1, 3, 0, 0, 2, 0, 1, 31)],
            &[(1, 1 << 63), (2, u64::MAX)],
            NZ
        ),
        0x8000_0000
    ); // tst
    assert_eq!(
        x(&[logic_imm(0, 3, 0, 0, 0, 1, 31)], &[(1, 2)], NZ),
        0x4000_0000
    ); // tst w1, #1
}

#[test]
fn move_wide() {
    assert_eq!(x(&[movw(1, 2, 1, 0x1234, 0)], &[], 0), 0x1234_0000);
    assert_eq!(x(&[movw(1, 0, 0, 0, 0)], &[], 0), u64::MAX);
    assert_eq!(x(&[movw(0, 0, 0, 0, 0)], &[], 0), 0xffff_ffff);
    assert_eq!(
        x(
            &[movw(1, 3, 2, 0xbeef, 0)],
            &[(0, 0x1111_2222_3333_4444)],
            0
        ),
        0x1111_beef_3333_4444
    );
}

#[test]
fn bitfield_and_extract() {
    let v = 0x0123_4567_89ab_cdefu64;
    assert_eq!(x(&[bitfield(1, 2, 60, 59, 1, 0)], &[(1, v)], 0), v << 4); // lsl
    assert_eq!(x(&[bitfield(1, 2, 60, 63, 1, 0)], &[(1, v)], 0), 0); // lsr #60
    assert_eq!(
        x(&[bitfield(1, 0, 63, 63, 1, 0)], &[(1, 1 << 63)], 0),
        u64::MAX
    ); // asr #63
    assert_eq!(
        x(&[bitfield(1, 2, 8, 15, 1, 0)], &[(1, 0x1234_5678)], 0),
        0x56
    ); // ubfx #8,#8
    assert_eq!(x(&[bitfield(1, 0, 4, 7, 1, 0)], &[(1, 0xf0)], 0), u64::MAX); // sbfx #4,#4
    assert_eq!(
        x(&[bitfield(1, 0, 0, 31, 1, 0)], &[(1, 0x8000_0000)], 0),
        0xffff_ffff_8000_0000
    ); // sxtw
    assert_eq!(x(&[bitfield(0, 2, 0, 7, 1, 0)], &[(1, 0x1ff)], 0), 0xff); // uxtb
    assert_eq!(x(&[bitfield(0, 2, 1, 0, 1, 0)], &[(1, 3)], 0), 0x8000_0000); // lsl w0, w1, #31
    assert_eq!(
        x(&[bitfield(0, 0, 3, 31, 1, 0)], &[(1, 0x8000_0000)], 0),
        0xf000_0000
    ); // asr w0, w1, #3
    assert_eq!(
        x(&[bitfield(1, 1, 56, 3, 1, 0)], &[(0, 0xffff), (1, 5)], 0),
        0xf5ff
    ); // bfi #8,#4
    assert_eq!(
        x(&[bitfield(1, 1, 4, 7, 1, 0)], &[(0, 0xff00), (1, 0xab)], 0),
        0xff0a
    ); // bfxil #4,#4
    assert_eq!(
        x(&[bitfield(1, 0, 60, 3, 1, 0)], &[(1, 0xf)], 0),
        0xffff_ffff_ffff_fff0
    ); // sbfiz #4,#4
    assert_eq!(
        x(&[extr(1, 1, 8, 1, 0)], &[(1, v)], 0),
        0xef01_2345_6789_abcd
    ); // ror #8
    assert_eq!(
        x(&[extr(0, 2, 4, 1, 0)], &[(1, 1), (2, 0x20)], 0),
        0x1000_0002
    );
}

#[test]
fn multiply_divide() {
    assert_eq!(
        x(&[dp3(1, 0, 0, 2, 3, 1, 0)], &[(1, 3), (2, 4), (3, 5)], 0),
        17
    ); // madd
    assert_eq!(
        x(&[dp3(1, 0, 1, 2, 3, 1, 0)], &[(1, 3), (2, 4), (3, 5)], 0),
        (-7i64) as u64
    ); // msub
    assert_eq!(
        x(
            &[dp3(0, 0, 0, 2, 31, 1, 0)],
            &[(1, 0x10000), (2, 0x10000)],
            0
        ),
        0
    ); // mul w
    assert_eq!(
        x(&[dp3(1, 1, 0, 2, 31, 1, 0)], &[(1, 0xffff_fffe), (2, 3)], 0),
        (-6i64) as u64
    ); // smull
    assert_eq!(
        x(&[dp3(1, 5, 0, 2, 31, 1, 0)], &[(1, 0xffff_fffe), (2, 3)], 0),
        0x2_ffff_fffa
    ); // umull
    assert_eq!(
        x(
            &[dp3(1, 6, 0, 2, 31, 1, 0)],
            &[(1, u64::MAX), (2, u64::MAX)],
            0
        ),
        u64::MAX - 1
    ); // umulh
    assert_eq!(
        x(
            &[dp3(1, 2, 0, 2, 31, 1, 0)],
            &[(1, u64::MAX), (2, u64::MAX)],
            0
        ),
        0
    ); // smulh -1*-1
    assert_eq!(
        x(&[dp3(1, 2, 0, 2, 31, 1, 0)], &[(1, 1 << 63), (2, 2)], 0),
        u64::MAX
    ); // smulh MIN*2
    assert_eq!(x(&[dp2(1, 2, 2, 1, 0)], &[(1, 7), (2, 2)], 0), 3);
    assert_eq!(x(&[dp2(1, 2, 2, 1, 0)], &[(1, 7), (2, 0)], 0), 0);
    assert_eq!(
        x(&[dp2(1, 3, 2, 1, 0)], &[(1, (-7i64) as u64), (2, 2)], 0),
        (-3i64) as u64
    );
    assert_eq!(
        x(&[dp2(1, 3, 2, 1, 0)], &[(1, 1 << 63), (2, u64::MAX)], 0),
        1 << 63
    );
    assert_eq!(
        x(&[dp2(0, 3, 2, 1, 0)], &[(1, 0xffff_fff9), (2, 2)], 0),
        0xffff_fffd
    );
    assert_eq!(x(&[dp2(1, 8, 2, 1, 0)], &[(1, 1), (2, 65)], 0), 2); // lslv uses shift mod 64
    assert_eq!(
        x(&[dp2(0, 10, 2, 1, 0)], &[(1, 0x8000_0000), (2, 33)], 0),
        0xc000_0000
    ); // asrv w
}

#[test]
fn conditional_select_and_compare() {
    let cmp12 = addsub_sh(1, 1, 1, 0, 2, 0, 1, 31); // cmp x1, x2
    let s = &[(1, 5), (2, 3), (3, 100), (4, 200)];
    assert_eq!(x(&[cmp12, csel(1, 0, 0, 4, 12, 3, 0)], s, 0), 100); // csel gt (5>3)
    assert_eq!(x(&[cmp12, csel(1, 0, 1, 4, 11, 3, 0)], s, 0), 201); // csinc lt false
    assert_eq!(x(&[cmp12, csel(1, 1, 0, 4, 0, 3, 0)], s, 0), !200u64); // csinv eq false
    assert_eq!(
        x(&[cmp12, csel(1, 1, 1, 4, 3, 3, 0)], s, 0),
        (-200i64) as u64
    ); // csneg lo false
    assert_eq!(x(&[cmp12, csel(0, 0, 1, 31, 9, 31, 0)], s, 0), 1); // cset w0, hi
    assert_eq!(x(&[cmp12, csel(0, 1, 0, 31, 8, 31, 0)], s, 0), 0); // csetm w0, ls: hi holds, so 0
                                                                   // ccmp x3, x4, #2, eq: x1 != x2 so flags = #2 (C) << 28
    assert_eq!(
        x(&[cmp12, ccmp(1, 1, false, 4, 0, 3, 2)], s, NZ),
        0x2000_0000
    );
    // ccmp taken: x1 == x2, compare x3 - x4 (100 - 200: N, borrow)
    assert_eq!(
        x(
            &[cmp12, ccmp(1, 1, false, 4, 0, 3, 2)],
            &[(1, 3), (2, 3), (3, 100), (4, 200)],
            NZ
        ),
        0x8000_0000
    );
    // ccmn x3, #4, #0, ne with x3 = -4: taken, -4 + 4 = 0 sets Z and C
    assert_eq!(
        x(
            &[cmp12, ccmp(1, 0, true, 4, 1, 3, 0)],
            &[(1, 1), (2, 2), (3, (-4i64) as u64)],
            NZ
        ),
        0x6000_0000
    );
}

#[test]
fn loads_and_stores() {
    let sp = 0x8000_0000u64;
    // str x1, [x2, #8]; ldr x0, [x2, #8]
    let o = run1(
        &[ldst_uimm(3, 0, 1, 2, 1), ldst_uimm(3, 1, 1, 2, 0)],
        &[(1, 0xdead_beef_1234), (2, 0x1000)],
    );
    assert_eq!(o.state.r[0], 0xdead_beef_1234);
    assert_eq!(o.mem.read(0x1008, 8), 0xdead_beef_1234);
    // str x1, [x2, #-16]!  then x2 = 0x0ff0
    let o = run1(&[ldst_imm9(3, 0, -16, 3, 2, 1)], &[(1, 9), (2, 0x1000)]);
    assert_eq!((o.state.r[2], o.mem.read(0xff0, 8)), (0xff0, 9));
    // strb w1, [x2]; ldrsb x0, [x2], #1; ldrsb w3, [x2, #-1]
    let w = [
        ldst_uimm(0, 0, 0, 2, 1),
        ldst_imm9(0, 2, 1, 1, 2, 0),
        ldst_imm9(0, 3, -1, 0, 2, 3),
    ];
    let o = run1(&w, &[(1, 0x180), (2, 0x2000)]);
    assert_eq!(
        (o.state.r[0], o.state.r[2], o.state.r[3]),
        (0xffff_ffff_ffff_ff80, 0x2001, 0xffff_ff80)
    );
    // strh w1, [x2]; ldrh w0, [x2]; ldrsw x3 after str w1
    let w = [
        ldst_uimm(1, 0, 0, 2, 1),
        ldst_uimm(1, 1, 0, 2, 0),
        ldst_uimm(2, 0, 1, 2, 1),
        ldst_uimm(2, 2, 1, 2, 3),
    ];
    let o = run1(&w, &[(1, 0x8765_4321_8001), (2, 0x3000)]);
    assert_eq!((o.state.r[0], o.state.r[3]), (0x8001, 0x4321_8001));
    // str x1, [x2, x3, lsl #3] with x3 = -1; ldr w0, [x2, w4, sxtw #2] with w4 = -2 reads it back
    let w = [ldst_reg(3, 0, 3, 3, 1, 2, 1), ldst_reg(2, 1, 4, 6, 1, 2, 0)];
    let o = run1(
        &w,
        &[
            (1, 0xaabb_ccdd),
            (2, 0x4008),
            (3, u64::MAX),
            (4, 0xffff_fffe),
        ],
    );
    assert_eq!(
        (o.mem.read(0x4000, 8), o.state.r[0]),
        (0xaabb_ccdd, 0xaabb_ccdd)
    );
    // stp x1, x2, [sp, #-16]!; ldp x3, x4, [sp], #16; ldpsw x5, x6, [sp, #-16]
    let w = [
        ldstp(2, 3, 0, -2, 2, 31, 1),
        ldstp(2, 1, 1, 2, 4, 31, 3),
        ldstp(1, 2, 1, -4, 6, 31, 5),
    ];
    let o = run1(&w, &[(1, 0xffff_ffff_8000_0000), (2, 22)]);
    assert_eq!(
        &o.state.r[3..7],
        &[
            0xffff_ffff_8000_0000,
            22,
            0xffff_ffff_8000_0000,
            0xffff_ffff_ffff_ffff
        ]
    );
    assert_eq!(o.state.r[REG_SP as usize], sp);
    // ldr w0 / ldrsw x0 from a literal (+8): the appended RET word
    let o = run1(&[ldr_lit(0, 8, 0), NOP], &[]);
    assert_eq!(o.state.r[0], RET as u64);
    let o = run1(&[ldr_lit(2, 8, 0), NOP], &[]);
    assert_eq!(o.state.r[0], sext(RET as u64, 32));
}

#[test]
fn pc_relative() {
    assert_eq!(x(&[adr(0, 0, 8)], &[], 0), BASE + 8);
    assert_eq!(x(&[NOP, adr(0, 0, -4)], &[], 0), BASE);
    assert_eq!(x(&[adr(1, 0, 1)], &[], 0), BASE + 0x1000);
    assert_eq!(x(&[NOP, adr(1, 0, -1)], &[], 0), BASE - 0x1000);
}

#[test]
fn branches() {
    // tbnz x1, #63, +12; movz x0, #1; ret; movz x0, #2  (then RET appended)
    let w = [
        tbz(1, 63, 1, 12),
        movw(1, 2, 0, 1, 0),
        RET,
        movw(1, 2, 0, 2, 0),
    ];
    assert_eq!(x(&w, &[(1, 1 << 63)], 0), 2);
    assert_eq!(x(&w, &[(1, 1 << 62)], 0), 1);
    // cbnz w1 ignores the upper half
    let w = [
        cbz(0, 1, 1, 12),
        movw(1, 2, 0, 1, 0),
        RET,
        movw(1, 2, 0, 2, 0),
    ];
    assert_eq!(x(&w, &[(1, 1 << 32)], 0), 1);
    // b.lt after cmp
    let w = [
        addsub_sh(1, 1, 1, 0, 2, 0, 1, 31),
        bcond(12, 11),
        movw(1, 2, 0, 1, 0),
        RET,
        movw(1, 2, 0, 2, 0),
    ];
    assert_eq!(x(&w, &[(1, (-1i64) as u64), (2, 1)], 0), 2);
    assert_eq!(x(&w, &[(1, 1), (2, (-1i64) as u64)], 0), 1);
    // b skips an instruction
    assert_eq!(
        x(&[b(8), movw(1, 2, 0, 1, 0), movw(1, 2, 0, 2, 1)], &[], 0),
        0
    );
    // bl sets lr and calls; blr calls through a register
    let o = run1(&[bl(0x100), blr(19)], &[(19, 0x5000)]);
    match (&o.trace[0], &o.trace[1]) {
        (
            Event::Call {
                target: t1, lr: l1, ..
            },
            Event::Call {
                target: t2, lr: l2, ..
            },
        ) => {
            assert_eq!(
                (*t1, *l1, *t2, *l2),
                (BASE + 0x100, BASE + 4, 0x5000, BASE + 8)
            );
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn unhandled_is_trapped_and_counted() {
    let w = [0x4e28_4820u32, RET]; // aese v0.16b, v1.16b: crypto is not lifted
    let img = image(&w, &[]);
    let f = simple_function(&img, BASE, BASE + 8, vec![]);
    let l = lift_function(&img, &f);
    assert_eq!(l.unhandled, 1);
    let o = run(&l.func, State { r: [0; NUM_REGS] }, Mem::new(0), 100).unwrap();
    assert!(matches!(o.trace[0], Event::Unhandled { addr, word: 0x4e28_4820, .. } if addr == BASE));
    let c = c_backend::emit_unit(&[l.func]);
    assert!(
        c.contains("rf_unhandled(r, m, 0x7100000000ull, 0x4e284820u)"),
        "{c}"
    );
}

// ------------------------------------------------------------------ fixtures

struct Fixture {
    name: &'static str,
    img: Image,
    func: recomp_core::Function,
    constrain: fn(&mut State, &mut StdRng),
}

fn fixture(
    name: &'static str,
    words: &[u32],
    data: &[u8],
    jts: Vec<JumpTable>,
    c: fn(&mut State, &mut StdRng),
) -> Fixture {
    let img = image(words, data);
    let mut func = simple_function(&img, BASE, BASE + 4 * words.len() as u64, jts);
    // split after every BL the way a CFG builder does (Call + Fallthrough edges)
    for (i, w) in words.iter().enumerate() {
        if w >> 26 == 0x25 {
            split_at(&mut func, BASE + 4 * i as u64 + 4);
        }
    }
    Fixture {
        name,
        img,
        func,
        constrain: c,
    }
}

fn split_at(f: &mut recomp_core::Function, a: u64) {
    let Some(i) = f.blocks.iter().position(|b| b.start.0 < a && a < b.end.0) else {
        return;
    };
    let end = f.blocks[i].end;
    f.blocks[i].end = Addr(a);
    f.blocks.insert(
        i + 1,
        recomp_core::Block {
            start: Addr(a),
            end,
            edges: vec![],
        },
    );
}

fn fixtures() -> Vec<Fixture> {
    let mut v = Vec::new();
    // 1. sum of `x1` u32 values at x0
    v.push(fixture(
        "sum_loop",
        &[
            movw(1, 2, 0, 0, 2),               // mov x2, #0
            cbz(1, 0, 1, 0x14),                // cbz x1, end
            ldst_imm9(2, 1, 4, 1, 0, 3),       // ldr w3, [x0], #4
            addsub_sh(1, 0, 0, 0, 3, 0, 2, 2), // add x2, x2, x3
            add_imm(1, 1, 1, 1, 1, 1, 0),      // subs x1, x1, #1
            bcond(-12, 1),                     // b.ne loop
            logic_sh(1, 1, 0, 0, 2, 0, 31, 0), // mov x0, x2
            RET,
        ],
        &[],
        vec![],
        |s, r| s.r[1] = r.gen_range(0..40),
    ));
    // 2. max via CSEL plus 32-bit compares
    v.push(fixture(
        "max_csel",
        &[
            addsub_sh(1, 1, 1, 0, 1, 0, 0, 31), // cmp x0, x1
            csel(1, 0, 0, 1, 12, 0, 0),         // csel x0, x0, x1, gt
            addsub_sh(0, 1, 1, 0, 3, 0, 2, 31), // cmp w2, w3
            csel(0, 0, 0, 3, 3, 2, 2),          // csel w2, w2, w3, lo
            csel(0, 0, 1, 31, 9, 31, 4),        // cset w4, hi
            csel(1, 1, 0, 3, 10, 2, 5),         // csinv x5, x2, x3, ge
            csel(1, 1, 1, 1, 4, 0, 6),          // csneg x6, x0, x1, mi
            csel(1, 0, 1, 7, 1, 7, 7),          // cinc x7, x7, eq
            RET,
        ],
        &[],
        vec![],
        |s, r| {
            if r.gen_bool(0.25) {
                s.r[1] = s.r[0];
            }
            if r.gen_bool(0.25) {
                s.r[3] = s.r[2] ^ (r.gen::<u64>() << 32);
            }
        },
    ));
    // 3. 64-bit multiply-high and friends
    v.push(fixture(
        "mulhigh",
        &[
            dp3(1, 6, 0, 1, 31, 0, 2),          // umulh x2, x0, x1
            dp3(1, 2, 0, 1, 31, 0, 3),          // smulh x3, x0, x1
            dp3(1, 0, 0, 1, 31, 0, 4),          // mul x4, x0, x1
            dp3(1, 0, 0, 3, 4, 2, 5),           // madd x5, x2, x3, x4
            dp3(1, 0, 1, 1, 5, 0, 6),           // msub x6, x0, x1, x5
            dp3(1, 1, 0, 1, 31, 0, 7),          // smull x7, w0, w1
            dp3(1, 5, 0, 3, 7, 2, 1),           // umaddl x1, w2, w3, x7
            dp2(1, 2, 6, 2, 9),                 // udiv x9, x2, x6
            dp2(1, 3, 5, 3, 10),                // sdiv x10, x3, x5
            dp2(0, 3, 5, 3, 11),                // sdiv w11, w3, w5
            logic_sh(1, 2, 0, 0, 9, 0, 2, 0),   // eor x0, x2, x9
            addsub_sh(1, 0, 0, 0, 10, 0, 0, 0), // add x0, x0, x10
            addsub_sh(1, 0, 0, 0, 11, 0, 0, 0), // add x0, x0, x11
            RET,
        ],
        &[],
        vec![],
        |s, r| {
            if r.gen_bool(0.1) {
                s.r[0] = 1 << 63;
            }
            if r.gen_bool(0.1) {
                s.r[1] = 0;
            }
        },
    ));
    // 4. switch through a byte jump table
    v.push(fixture(
        "switch",
        &[
            add_imm(0, 1, 1, 31, 0, 3, 0),      // 00 cmp w0, #3
            bcond(0x38, 8),                     // 04 b.hi default
            adr(0, 1, 0x3c),                    // 08 adr x1, table
            ldst_reg(0, 1, 0, 2, 0, 1, 2),      // 0c ldrb w2, [x1, w0, uxtw]
            adr(0, 3, 0x0c),                    // 10 adr x3, case0
            addsub_ext(1, 0, 0, 2, 0, 2, 3, 3), // 14 add x3, x3, w2, uxtb #2
            br(3),                              // 18 br x3
            movw(1, 2, 0, 10, 0),               // 1c
            RET,
            movw(1, 2, 0, 20, 0), // 24
            RET,
            movw(1, 2, 0, 30, 0), // 2c
            RET,
            movw(1, 2, 0, 40, 0), // 34
            RET,
            movw(1, 0, 0, 0, 0), // 3c default: mov x0, #-1
            RET,
        ],
        &[0, 2, 4, 6],
        vec![JumpTable {
            jump: Addr(BASE + 0x18),
            table: Some(Addr(BASE + 0x44)),
            targets: [0x1c, 0x24, 0x2c, 0x34]
                .iter()
                .map(|o| Addr(BASE + o))
                .collect(),
        }],
        |s, r| s.r[0] = (r.gen::<u64>() & !0xffff_ffff) | r.gen_range(0..6),
    ));
    // 5. ADDS carries, flags read across blocks, CCMP, TST, CMN
    v.push(fixture(
        "carry_flags",
        &[
            addsub_sh(1, 0, 1, 0, 1, 0, 0, 4),  // 00 adds x4, x0, x1
            bcond(0x0c, 2),                     // 04 b.cs 10
            movw(1, 2, 0, 0, 5),                // 08 mov x5, #0
            b(8),                               // 0c b 14
            movw(1, 2, 0, 1, 5),                // 10 mov x5, #1
            csel(1, 0, 1, 31, 3, 31, 6),        // 14 cset x6, hs (flags from 00)
            addsub_sh(0, 0, 1, 0, 3, 0, 2, 7),  // 18 adds w7, w2, w3
            csel(1, 0, 1, 31, 7, 31, 1),        // 1c cset x1, vs
            addsub_sh(1, 1, 1, 0, 3, 0, 2, 31), // 20 cmp x2, x3
            ccmp(1, 1, false, 4, 1, 0, 4),      // 24 ccmp x0, x4, #4, ne
            csel(1, 0, 1, 31, 1, 31, 2),        // 28 cset x2, eq
            logic_imm(0, 3, 0, 0, 0, 0, 31),    // 2c tst w0, #1
            bcond(0x0c, 0),                     // 30 b.eq 3c
            add_imm(1, 0, 1, 31, 0, 1, 0),      // 34 cmn x0, #1
            bcond(0x08, 4),                     // 38 b.mi 40
            addsub_sh(1, 0, 0, 0, 5, 0, 4, 0),  // 3c add x0, x4, x5
            csel(1, 1, 1, 7, 12, 6, 3),         // 40 csneg x3, x6, x7, gt
            RET,
        ],
        &[],
        vec![],
        |s, r| {
            if r.gen_bool(0.3) {
                s.r[3] = s.r[2];
            }
            if r.gen_bool(0.2) {
                s.r[0] = u64::MAX;
            }
        },
    ));
    // 6. stack frame with LDP/STP, ADRP+ADD+LDR, direct and indirect calls
    v.push(fixture(
        "frame_calls",
        &[
            ldstp(2, 3, 0, -4, 30, 31, 29),     // 00 stp x29, x30, [sp, #-32]!
            add_imm(1, 0, 0, 29, 31, 0, 0),     // 04 mov x29, sp
            ldstp(2, 2, 0, 2, 20, 31, 19),      // 08 stp x19, x20, [sp, #16]
            logic_sh(1, 1, 0, 0, 0, 0, 31, 19), // 0c mov x19, x0
            adr(1, 8, 1),                       // 10 adrp x8, +1 page
            add_imm(1, 0, 0, 8, 8, 0x10, 0),    // 14 add x8, x8, #0x10
            ldst_uimm(3, 1, 0, 8, 9),           // 18 ldr x9, [x8]
            ldst_uimm(3, 1, 1, 8, 10),          // 1c ldr x10, [x8, #8]
            addsub_sh(1, 0, 0, 0, 9, 0, 0, 0),  // 20 add x0, x0, x9
            ldst_uimm(3, 0, 3, 29, 10),         // 24 str x10, [x29, #24]
            bl(0x800),                          // 28 bl external
            addsub_sh(1, 0, 0, 0, 19, 0, 0, 0), // 2c add x0, x0, x19
            ldst_uimm(3, 1, 3, 31, 1),          // 30 ldr x1, [sp, #24]
            movw(1, 2, 0, 7, 9),                // 34 mov x9, #7 (dead)
            ldstp(2, 2, 1, 2, 20, 31, 19),      // 38 ldp x19, x20, [sp, #16]
            ldstp(2, 1, 1, 4, 30, 31, 29),      // 3c ldp x29, x30, [sp], #32
            addsub_sh(1, 0, 0, 0, 1, 0, 0, 0),  // 40 add x0, x0, x1
            ldst_imm9(2, 2, -4, 0, 31, 3),      // 44 ldursw x3, [sp, #-4]
            ldst_uimm(0, 3, 0, 19, 4),          // 48 ldrsb w4, [x19]
            ldst_imm9(1, 0, -2, 0, 31, 4),      // 4c sturh w4, [sp, #-2]
            ldr_lit(1, 0x10, 5),                // 50 ldr x5, =[0x60]
            blr(5),                             // 54 blr x5
            RET,                                // 58
        ],
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        ],
        vec![],
        |_, _| {},
    ));
    // 7. bitfield, extract, shifts and logical-with-shift mix
    v.push(fixture(
        "bitops",
        &[
            bitfield(1, 2, 60, 59, 0, 2),     // lsl x2, x0, #4
            bitfield(1, 2, 60, 63, 1, 3),     // lsr x3, x1, #60
            bitfield(0, 0, 3, 31, 0, 4),      // asr w4, w0, #3
            bitfield(1, 2, 8, 15, 1, 5),      // ubfx x5, x1, #8, #8
            bitfield(1, 0, 4, 15, 0, 6),      // sbfx x6, x0, #4, #12
            bitfield(1, 1, 56, 3, 1, 2),      // bfi x2, x1, #8, #4
            bitfield(1, 1, 4, 7, 0, 3),       // bfxil x3, x0, #4, #4
            extr(1, 0, 8, 0, 7),              // ror x7, x0, #8
            extr(0, 1, 5, 0, 1),              // extr w1, w0, w1, #5
            movw(1, 3, 2, 0xbeef, 0),         // movk x0, #0xbeef, lsl #32
            logic_sh(1, 2, 3, 0, 2, 7, 0, 0), // eor x0, x0, x2, ror #7
            logic_sh(0, 0, 1, 1, 6, 3, 5, 5), // bic w5, w5, w6, lsr #3
            logic_sh(1, 1, 2, 1, 7, 9, 6, 6), // orn x6, x6, x7, asr #9
            dp2(1, 8, 3, 2, 2),               // lslv x2, x2, x3
            dp2(0, 10, 4, 3, 3),              // asrv w3, w3, w4
            dp2(1, 11, 0, 4, 4),              // rorv x4, x4, x0
            bitfield(1, 0, 0, 7, 5, 5),       // sxtb x5, w5
            bitfield(0, 2, 0, 15, 6, 6),      // uxth w6, w6
            RET,
        ],
        &[],
        vec![],
        |_, _| {},
    ));
    v
}

fn random_state(r: &mut StdRng) -> State {
    let mut s = State { r: [0; NUM_REGS] };
    for i in 0..31 {
        s.r[i] = r.gen();
    }
    s.r[REG_SP as usize] = 0x7fff_0000 + (r.gen::<u64>() & 0xfff0);
    s.r[REG_NZCV as usize] = r.gen::<u64>() & 0xf000_0000;
    s
}

fn same_observable(a: &Outcome, b: &Outcome, abi: &AbiConfig) -> Result<(), String> {
    for reg in 0..NUM_REGS {
        if abi.ret_uses & (1 << reg) != 0 && a.state.r[reg] != b.state.r[reg] {
            return Err(format!(
                "reg {reg}: {:#x} vs {:#x}",
                a.state.r[reg], b.state.r[reg]
            ));
        }
    }
    if a.mem.written != b.mem.written {
        return Err("memory differs".into());
    }
    if a.trace != b.trace {
        return Err(format!("trace differs: {:?} vs {:?}", a.trace, b.trace));
    }
    Ok(())
}

type PassFn = fn(&mut Func, &AbiConfig);

fn p_merge(f: &mut Func, _: &AbiConfig) {
    merge_blocks(f);
}
fn p_fold(f: &mut Func, a: &AbiConfig) {
    fold_constants(f, a);
}
fn p_flags(f: &mut Func, a: &AbiConfig) {
    lazy_flags(f, a);
}
fn p_dead(f: &mut Func, a: &AbiConfig) {
    dead_writes(f, a, true);
}
fn p_sweep(f: &mut Func, _: &AbiConfig) {
    sweep_temps(f);
}
fn p_all(f: &mut Func, a: &AbiConfig) {
    optimize(f, a);
}

fn passes() -> Vec<(&'static str, PassFn)> {
    vec![
        ("merge_blocks", p_merge as PassFn),
        ("fold_constants", p_fold as PassFn),
        ("lazy_flags", p_flags as PassFn),
        ("dead_writes", p_dead as PassFn),
        ("sweep_temps", p_sweep as PassFn),
        ("optimize", p_all as PassFn),
    ]
}

#[test]
fn passes_preserve_semantics_on_all_fixtures() {
    let abi = AbiConfig::default();
    for fx in fixtures() {
        let base = lift_function(&fx.img, &fx.func);
        assert_eq!(
            base.unhandled, 0,
            "{}: unhandled instruction in fixture",
            fx.name
        );
        let variants: Vec<(&str, Func)> = passes()
            .iter()
            .map(|(n, p)| {
                let mut f = base.func.clone();
                p(&mut f, &abi);
                (*n, f)
            })
            .collect();
        let mut rng = StdRng::seed_from_u64(0x5eed ^ fx.name.len() as u64);
        for seed in 0..1000u64 {
            let mut st = random_state(&mut rng);
            (fx.constrain)(&mut st, &mut rng);
            let want = run(&base.func, st.clone(), mem_with(&fx.img, seed), 1_000_000)
                .unwrap_or_else(|e| panic!("{}: {e}", fx.name));
            for (n, f) in &variants {
                let got = run(f, st.clone(), mem_with(&fx.img, seed), 1_000_000).unwrap();
                if let Err(e) = same_observable(&want, &got, &abi) {
                    panic!("{} after {n}, seed {seed}: {e}", fx.name);
                }
            }
        }
    }
}

#[test]
fn passes_do_real_work() {
    let abi = AbiConfig::default();
    let fx = fixtures();
    let stats = |name: &str| {
        let f = fx.iter().find(|f| f.name == name).unwrap();
        let mut func = lift_function(&f.img, &f.func).func;
        optimize(&mut func, &abi)
    };
    let s = stats("carry_flags");
    assert!(
        s.flag_reads_forwarded >= 5 && s.flag_ops_removed >= 3,
        "{s:?}"
    );
    let s = stats("frame_calls");
    assert!(s.merged >= 1, "{s:?}");
    assert!(s.addrs_folded >= 2 && s.dead_writes_removed >= 2, "{s:?}");
    let s = stats("switch");
    assert!(s.ops_after < s.ops_before, "{s:?}");
    // the ADRP+ADD+LDR pair turns into a load from an absolute address
    let f = fx.iter().find(|f| f.name == "frame_calls").unwrap();
    let mut func = lift_function(&f.img, &f.func).func;
    optimize(&mut func, &abi);
    let abs = BASE + 0x1010;
    assert!(func.count_ops(|o| matches!(o, Op::Load { addr: Val::C(a), .. } if *a == abs)) == 1);
}

// ------------------------------------------------------------------ backends

fn all_funcs(opt: bool) -> Vec<Func> {
    fixtures()
        .iter()
        .map(|fx| {
            let mut f = lift_function(&fx.img, &fx.func).func;
            if opt {
                optimize(&mut f, &AbiConfig::default());
            } else {
                sweep_temps(&mut f);
            }
            f.name = format!("f_{}_{}", fx.name, if opt { "opt" } else { "raw" });
            f
        })
        .collect()
}

fn find_clang() -> Option<std::path::PathBuf> {
    let dirs = std::env::var_os("RECOMP_CLANG_DIR")
        .into_iter()
        .chain(std::env::var_os("PATH"));
    for d in dirs.flat_map(|v| std::env::split_paths(&v).collect::<Vec<_>>()) {
        for n in ["clang.exe", "clang"] {
            if d.join(n).is_file() {
                return Some(d.join(n));
            }
        }
    }
    None
}

#[test]
fn emitted_c_compiles_with_clang() {
    let Some(clang) = find_clang() else {
        eprintln!("NOTE: clang not found; skipping the C compile check");
        return;
    };
    let dir = std::env::temp_dir().join(format!("recomp-lift-c-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("recomp_rt.h"), c_backend::RUNTIME_HEADER).unwrap();
    let mut funcs = all_funcs(true);
    funcs.extend(all_funcs(false));
    let src = c_backend::emit_unit(&funcs);
    assert!(src.contains("switch (") && src.contains("case 0x710000001cull: goto L_710000001c;"));
    assert!(src.contains("/* 7100000028: bl 0x7100000828 */"));
    std::fs::write(dir.join("lifted.c"), &src).unwrap();
    let out = std::process::Command::new(&clang)
        .args([
            "-c", "-O2", "-Wall", "-Werror", "lifted.c", "-o", "lifted.o",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "clang failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn emitted_rust_parses() {
    let mut funcs = all_funcs(true);
    funcs.extend(all_funcs(false));
    let src = rust_backend::emit_unit(&funcs);
    syn::parse_file(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
}

#[test]
fn output_is_deterministic() {
    let a = c_backend::emit_unit(&all_funcs(true));
    let b = c_backend::emit_unit(&all_funcs(true));
    assert_eq!(a, b);
}

// Values worked from the Arm ARM pseudocode for CLZ, CLS, RBIT, REV*, ADC/SBC.
#[test]
fn one_source_bit_ops() {
    assert_eq!(x(&[0xdac0_1020], &[(1, 1)], 0), 63); // clz x0, x1
    assert_eq!(x(&[0xdac0_1020], &[(1, 0)], 0), 64);
    assert_eq!(x(&[0x5ac0_1020], &[(1, 1 << 40)], 0), 32); // clz w0, w1 ignores the top half
    assert_eq!(x(&[0xdac0_1420], &[(1, u64::MAX)], 0), 63); // cls x0, x1
    assert_eq!(x(&[0xdac0_1420], &[(1, 0)], 0), 63);
    assert_eq!(x(&[0xdac0_1420], &[(1, 1)], 0), 62);
    assert_eq!(x(&[0x5ac0_1420], &[(1, 0xffff_ffff_c000_0000)], 0), 1); // cls w0, w1
    assert_eq!(x(&[0xdac0_0020], &[(1, 1)], 0), 1 << 63); // rbit x0, x1
    assert_eq!(x(&[0x5ac0_0020], &[(1, 1)], 0), 1 << 31); // rbit w0, w1
    let v = 0x0102_0304_0506_0708u64;
    assert_eq!(x(&[0xdac0_0c20], &[(1, v)], 0), 0x0807_0605_0403_0201); // rev x0, x1
    assert_eq!(x(&[0x5ac0_0820], &[(1, v)], 0), 0x0807_0605); // rev w0, w1
    assert_eq!(x(&[0xdac0_0420], &[(1, v)], 0), 0x0201_0403_0605_0807); // rev16 x0, x1
    assert_eq!(x(&[0x5ac0_0420], &[(1, v)], 0), 0x0605_0807); // rev16 w0, w1
    assert_eq!(x(&[0xdac0_0820], &[(1, v)], 0), 0x0403_0201_0807_0605); // rev32 x0, x1
}

#[test]
fn add_sub_with_carry() {
    // adds x0, x1, x2 (carry out) ; adc x3, x4, x5
    let w = [addsub_sh(1, 0, 1, 0, 2, 0, 1, 0), 0x9a05_0083];
    let o = run1(&w, &[(1, u64::MAX), (2, 1), (4, 5), (5, 6)]);
    assert_eq!((o.state.r[0], o.state.r[3]), (0, 12));
    // 128-bit compare: cmp x0, x2 ; sbcs xzr, x1, x3 -> (1:0) < (1:1): N set, C clear
    let w = [addsub_sh(1, 1, 1, 0, 2, 0, 0, 31), 0xfa03_003f];
    assert_eq!(x(&w, &[(0, 0), (1, 1), (2, 1), (3, 1)], NZ), 0x8000_0000);
    // adcs w0, w1, w2 with C=1: 0xffffffff + 0 + 1 = 0, Z and C set
    let o = run1(
        &[0x3a02_0020],
        &[(1, 0xffff_ffff), (2, 0), (NZ, 0x2000_0000)],
    );
    assert_eq!((o.state.r[0], o.state.r[NZ as usize]), (0, 0x6000_0000));
    // sbc x0, x1, x2 with C=0: 10 - 3 - 1 = 6; ngc x0, x2 with C=1: -3
    assert_eq!(x(&[0xda02_0020], &[(1, 10), (2, 3)], 0), 6);
    assert_eq!(
        x(&[0xda02_03e0], &[(2, 3), (NZ, 0x2000_0000)], 0),
        (-3i64) as u64
    );
}
