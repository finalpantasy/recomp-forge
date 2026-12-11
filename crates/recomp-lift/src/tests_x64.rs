//! x86-64 unit tests for the System V model and the SSE3/SSSE3, BMI2, ud2 and x87 additions:
//! hand-assembled bytes (worked from the Intel SDM opcode maps), lifted, run in the IR
//! interpreter before and after the optimizer. Every observable register of the chosen ABI
//! must agree between the two runs.
use crate::interp::{run, Mem, State};
use crate::ir::*;
use crate::passes::{optimize, AbiConfig};
use crate::x64::*;
use iced_x86::{Decoder, DecoderOptions};
use recomp_core::{Addr, Arch, Block as CBlock, Function, Image, Perms, Section};
use std::collections::BTreeMap;

const IP: u64 = 0x1000;

fn lift_bytes(code: &[u8]) -> Func {
    let mut xb = Xb::new(BTreeMap::from([(IP, 0)])); // entry is block 0, so new ids start at 1
    xb.open(0, IP, false);
    let mut dec = Decoder::with_ip(64, code, IP, DecoderOptions::NONE);
    let mut ins = iced_x86::Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut ins);
        assert!(!ins.is_invalid(), "invalid bytes {code:02x?}");
        xb.lift(&ins, 0)
            .unwrap_or_else(|| panic!("unhandled {:?}", ins.mnemonic()));
    }
    xb.close(Term::Return, IP);
    Func {
        entry_addr: IP,
        name: "t".into(),
        entry: 0,
        blocks: std::mem::take(&mut xb.done),
        next_temp: xb.next_temp,
        asm: BTreeMap::new(),
    }
}

/// Run `code` with initial register values and return the final registers.
fn exec_abi(code: &[u8], init: &[(u8, u64)], abi: &AbiConfig) -> (State, Mem) {
    let f = lift_bytes(code);
    let mut st = State { r: [0; NUM_REGS] };
    for &(r, v) in init {
        st.r[r as usize] = v;
    }
    let a = run(&f, st.clone(), Mem::new(7), 10_000).unwrap();
    let mut g = f.clone();
    optimize(&mut g, abi);
    let o = run(&g, st, Mem::new(7), 10_000).unwrap();
    for r in 0..NUM_REGS {
        if abi.ret_uses >> r & 1 == 1 {
            assert_eq!(a.state.r[r], o.state.r[r], "optimizer changed reg {r}");
        }
    }
    (a.state, a.mem)
}

fn exec(code: &[u8], init: &[(u8, u64)]) -> (State, Mem) {
    exec_abi(code, init, &sysv_abi(false, false))
}

fn xmm(n: u32, lo: u64, hi: u64) -> [(u8, u64); 2] {
    [(xreg(n, false), lo), (xreg(n, true), hi)]
}

fn x(s: &State, n: u32) -> (u64, u64) {
    (s.r[xreg(n, false) as usize], s.r[xreg(n, true) as usize])
}

#[test]
fn sysv_abi_register_sets() {
    let a = sysv_abi(false, false);
    let bit = |s: u128, r: u8| s >> r & 1 == 1;
    for r in [7u8, 6, 2, 1, 8, 9, 0, 4] {
        assert!(bit(a.call_uses, r), "arg reg {r} read by a call");
    }
    for n in 0..8 {
        assert!(bit(a.call_uses, xreg(n, false)) && bit(a.call_uses, xreg(n, true)));
    }
    for r in [3u8, 5, 12, 13, 14, 15] {
        assert!(bit(a.ret_uses, r), "callee-saved {r} live at return");
    }
    assert!(bit(a.ret_uses, 0) && bit(a.ret_uses, 2) && bit(a.ret_uses, xreg(0, false)));
    assert!(!bit(a.ret_uses, 7) && !bit(a.ret_uses, 8), "rdi, r8 are not results");
    assert_eq!(a.red_zone, 128);
    // The strict model clobbers the caller-saved set at calls, the default does not.
    let s = sysv_abi(false, true);
    for r in [0u8, 1, 2, 6, 7, 8, 9, 10, 11] {
        assert!(bit(s.call_defs, r) && !bit(a.call_defs, r));
    }
    for r in [3u8, 5, 12, 13, 14, 15] {
        assert!(!bit(s.call_defs, r), "callee-saved {r} survives a call");
    }
    assert!(bit(s.call_defs, xreg(15, true)));
    // Win64 stays as it was: no red zone, xmm6 callee-saved.
    let w = win64_abi(false);
    assert_eq!(w.red_zone, 0);
    assert!(bit(w.ret_uses, xreg(6, false)) && !bit(w.call_defs, xreg(6, false)));
}

#[test]
fn sysv_dead_write_rules() {
    // mov edi, 5 ; mov ebx, 6 ; ret: rbx is callee-saved so its write stays, rdi (an argument
    // register) is dead at a return. Under Win64 every GPR is live at a return.
    let code = [0xbf, 5, 0, 0, 0, 0xbb, 6, 0, 0, 0];
    let mut f = lift_bytes(&code);
    optimize(&mut f, &sysv_abi(false, false));
    let writes: Vec<u8> = f.blocks[&0]
        .insts
        .iter()
        .filter_map(|i| match i.op {
            Op::WriteReg { reg, .. } => Some(reg),
            _ => None,
        })
        .collect();
    assert!(writes.contains(&3) && !writes.contains(&7), "{writes:?}");
    let mut g = lift_bytes(&code);
    optimize(&mut g, &win64_abi(false));
    assert!(g.blocks[&0].insts.iter().any(|i| matches!(i.op, Op::WriteReg { reg: 7, .. })));
}

#[test]
fn elf_magic_picks_the_abi() {
    assert!(is_elf(b"\x7fELF\x02\x01"));
    assert!(!is_elf(b"MZ\x90\x00"));
}

#[test]
fn movddup_duplicates_the_low_quad() {
    // movddup xmm1, xmm2
    let mut i = Vec::new();
    i.extend(xmm(2, 0x1111_2222_3333_4444, 0x5555_6666_7777_8888));
    let (s, _) = exec(&[0xf2, 0x0f, 0x12, 0xca], &i);
    assert_eq!(x(&s, 1), (0x1111_2222_3333_4444, 0x1111_2222_3333_4444));
    // movddup xmm1, qword ptr [rsi]: reads only 8 bytes
    let (s, m) = {
        let f = lift_bytes(&[0xf2, 0x0f, 0x12, 0x0e]);
        let mut st = State { r: [0; NUM_REGS] };
        st.r[6] = 0x9000;
        let mut mem = Mem::new(1);
        mem.write(0x9000, 0xdead_beef_cafe_f00d, 8);
        let o = run(&f, st, mem, 1000).unwrap();
        (o.state, o.mem)
    };
        assert_eq!(x(&s, 1), (0xdead_beef_cafe_f00d, 0xdead_beef_cafe_f00d));
}

#[test]
fn movshdup_and_movsldup_duplicate_dwords() {
    // dwords of xmm2 = [a, b, c, d]
    let i = xmm(2, 0x2222_2222_1111_1111, 0x4444_4444_3333_3333);
    let (s, _) = exec(&[0xf3, 0x0f, 0x16, 0xca], &i); // movshdup xmm1, xmm2
    assert_eq!(x(&s, 1), (0x2222_2222_2222_2222, 0x4444_4444_4444_4444));
    let (s, _) = exec(&[0xf3, 0x0f, 0x12, 0xca], &i); // movsldup xmm1, xmm2
    assert_eq!(x(&s, 1), (0x1111_1111_1111_1111, 0x3333_3333_3333_3333));
}

#[test]
fn pshufb_selects_bytes_and_zeroes_on_bit7() {
    // pshufb xmm1, xmm2; xmm1 bytes 0..15 = 0x10..0x1f
    let mut i = xmm(1, 0x1716_1514_1312_1110, 0x1f1e_1d1c_1b1a_1918).to_vec();
    // control: reverse bytes (15,14,...,0) in the first half, 0x80 | n, then in-range with high bits ignored
    i.extend(xmm(2, 0x08090a0b0c0d0e0f, 0x8081_82f0_1f00_0301));
    let (s, _) = exec(&[0x66, 0x0f, 0x38, 0x00, 0xca], &i);
    // low qword: bytes (little endian) 0f,0e,0d,0c,0b,0a,09,08 -> dest bytes 0x1f,0x1e,...,0x18
    assert_eq!(x(&s, 1).0, 0x1819_1a1b_1c1d_1e1f);
    // high qword control bytes 01,03,00,1f,f0,82,81,80: 0x11, 0x13, 0x10, [1f&15=15]0x1f, 0, 0, 0, 0
    assert_eq!(x(&s, 1).1, 0x0000_0000_1f10_1311);
}

#[test]
fn shlx_shrx_mask_the_count_and_keep_flags() {
    let init = [(3u8, 0x0123_4567_89ab_cdefu64), (1, 0x24), (17, 1)];
    // shlx eax, ebx, ecx: count 0x24 & 31 = 4
    let (s, _) = exec(&[0xc4, 0xe2, 0x71, 0xf7, 0xc3], &init);
    assert_eq!(s.r[0], 0x89ab_cdef_u64 << 4 & 0xffff_ffff);
    assert_eq!(s.r[17], 1, "CF untouched");
    // shrx eax, ebx, ecx
    let (s, _) = exec(&[0xc4, 0xe2, 0x73, 0xf7, 0xc3], &init);
    assert_eq!(s.r[0], 0x89ab_cdef >> 4);
    // shlx rax, rbx, rcx (VEX.W1): count 0x24 & 63 = 36
    let (s, _) = exec(&[0xc4, 0xe2, 0xf1, 0xf7, 0xc3], &init);
    assert_eq!(s.r[0], 0x0123_4567_89ab_cdefu64 << 36);
    // shrx rax, rbx, rcx (VEX.W1)
    let (s, _) = exec(&[0xc4, 0xe2, 0xf3, 0xf7, 0xc3], &init);
    assert_eq!(s.r[0], 0x0123_4567_89ab_cdefu64 >> 36);
}

#[test]
fn ud2_is_a_trap_not_unhandled() {
    let code = [0x31u8, 0xc0, 0x0f, 0x0b]; // xor eax, eax ; ud2
    let img = Image {
        arch: Arch::X86_64,
        base: Addr(IP),
        entry: Addr(IP),
        sections: vec![Section {
            name: ".text".into(),
            vaddr: Addr(IP),
            size: code.len() as u64,
            perms: Perms::RX,
            data: code.to_vec(),
        }],
        symbols: vec![],
    };
    let f = Function {
        entry: Addr(IP),
        name: None,
        blocks: vec![CBlock {
            start: Addr(IP),
            end: Addr(IP + 4),
            edges: vec![],
        }],
        jump_tables: vec![],
        no_return: false,
    };
    let l = lift_function(&img, &f);
    assert_eq!((l.unhandled, l.traps), (0, 1));
    assert!(matches!(l.func.blocks[&0].term, Term::Return));
    assert!(l.func.blocks[&0]
        .insts
        .iter()
        .any(|i| matches!(i.op, Op::Unhandled { addr, .. } if addr == IP + 2)));
}

fn f64b(v: f64) -> u64 {
    v.to_bits()
}

/// Initial x87 stack, ST0 first.
fn stack(v: &[f64]) -> Vec<(u8, u64)> {
    v.iter()
        .enumerate()
        .map(|(i, &x)| (X87_ST0 + i as u8, f64b(x)))
        .collect()
}

#[test]
fn x87_load_store_stack() {
    // fld1 ; fldz ; fxch st(1) ; fstp qword ptr [rdi] ; fstp dword ptr [rdi+8]
    let code = [
        0xd9, 0xe8, 0xd9, 0xee, 0xd9, 0xc9, 0xdd, 0x1f, 0xd9, 0x5f, 0x08,
    ];
    let (s, m) = exec(&code, &[(7, 0x8000)]);
    // after fld1, fldz: ST0 = 0, ST1 = 1; fxch: ST0 = 1, ST1 = 0; fstp m64 stores 1.0, then 0.0 as f32
    assert_eq!(m.read(0x8000, 8), f64b(1.0));
    assert_eq!(m.read(0x8008, 4), 0);
    assert_eq!(s.r[X87_TOP as usize], 0, "two pushes and two pops");
}

#[test]
fn x87_fld_m32_m64_and_sti() {
    // fld dword ptr [rsi] ; fld qword ptr [rsi+8] ; fld st(1) ; fstp st(2)
    let code = [0xd9, 0x06, 0xdd, 0x46, 0x08, 0xd9, 0xc1, 0xdd, 0xda];
    let f = lift_bytes(&code);
    let mut st = State { r: [0; NUM_REGS] };
    st.r[6] = 0x4000;
    let mut mem = Mem::new(3);
    mem.write(0x4000, 1.5f32.to_bits() as u64, 4);
    mem.write(0x4008, f64b(-2.25), 8);
    let o = run(&f, st, mem, 1000).unwrap().state;
    // push 1.5, push -2.25, push st(1)=1.5 -> [1.5, -2.25, 1.5]; fstp st(2): ST2 = 1.5, pop -> [-2.25, 1.5]
    assert_eq!(f64::from_bits(o.r[X87_ST0 as usize]), -2.25);
    assert_eq!(f64::from_bits(o.r[X87_ST0 as usize + 1]), 1.5);
    assert_eq!(o.r[X87_TOP as usize], 6);
}

#[test]
fn x87_fucomip_sets_eflags_and_pops() {
    // fucomip st, st(1)
    let code = [0xdf, 0xe9];
    for (a, b, cf, pf, zf) in [
        (1.0, 2.0, 1, 0, 0),
        (2.0, 2.0, 0, 0, 1),
        (3.0, 2.0, 0, 0, 0),
        (f64::NAN, 2.0, 1, 1, 1),
    ] {
        let (s, _) = exec(&code, &stack(&[a, b, 9.0]));
        assert_eq!((s.r[17], s.r[18], s.r[20]), (cf, pf, zf), "{a} vs {b}");
        assert_eq!(f64::from_bits(s.r[X87_ST0 as usize]), b, "popped");
        assert_eq!(f64::from_bits(s.r[X87_ST0 as usize + 1]), 9.0);
    }
}

#[test]
fn x87_fprem_fnstsw() {
    // fprem ; fnstsw ax
    let code = [0xd9, 0xf8, 0xdf, 0xe0];
    // 17 mod 5 = 2, quotient 3 = 0b011: C0 = Q2 = 0, C3 = Q1 = 1, C1 = Q0 = 1, C2 = 0
    let (s, _) = exec(&code, &stack(&[17.0, 5.0]));
    assert_eq!(f64::from_bits(s.r[X87_ST0 as usize]), 2.0);
    let ax = s.r[0] & 0xffff;
    assert_eq!(ax & 0x4700, 0x4000 | 0x0200, "C3 and C1: {ax:#x}");
    // 23 mod 4 = 3, quotient 5 = 0b101: C0 = 1, C3 = 0, C1 = 1
    let (s, _) = exec(&code, &stack(&[23.0, 4.0]));
    assert_eq!(f64::from_bits(s.r[X87_ST0 as usize]), 3.0);
    assert_eq!(s.r[0] & 0x4700, 0x0100 | 0x0200);
    // TOP shows in bits 13..11
    let (s, _) = exec(&code, &[(X87_ST0, f64b(9.0)), (X87_ST0 + 1, f64b(4.0)), (X87_TOP, 5)]);
    assert_eq!(s.r[0] >> 11 & 7, 5);
}

#[test]
fn x87_fninit_resets_stack_top_and_status() {
    // fninit ; fnstsw ax
    let code = [0xdb, 0xe3, 0xdf, 0xe0];
    let (s, _) = exec(&code, &[(X87_ST0, f64b(3.0)), (X87_ST0 + 3, f64b(4.0)), (X87_TOP, 5), (X87_SW, 0x4500)]);
    assert_eq!(s.r[X87_TOP as usize], 0);
    assert_eq!(s.r[X87_SW as usize], 0);
    assert_eq!(s.r[X87_ST0 as usize], 0);
    assert_eq!(s.r[X87_ST0 as usize + 3], 0);
    assert_eq!(s.r[0] & 0xffff, 0, "fnstsw ax reads TOP 0 and no condition codes");
}

#[test]
fn x87_fnclex_keeps_top_and_clears_status_bits() {
    // fnclex ; fnstsw ax
    let code = [0xdb, 0xe2, 0xdf, 0xe0];
    let (s, _) = exec(&code, &[(X87_TOP, 5), (X87_SW, 0x80ff | 0x4100)]);
    assert_eq!(s.r[X87_SW as usize], 0x4100);
    assert_eq!(s.r[0] >> 11 & 7, 5);
}

#[test]
fn x87_fnstsw_memory_form() {
    // fnstsw word ptr [rdi]
    let (_, m) = exec(&[0xdd, 0x3f], &[(7, 0x6000), (X87_TOP, 3), (X87_SW, 0x4100)]);
    assert_eq!(m.read(0x6000, 2), 0x4100 | 3 << 11);
}

#[test]
fn x87_fistp_fisttp_widths_and_indefinite() {
    // fistp dword ptr [rdi]: 2.5 rounds to even (2); fisttp truncates 2.9 to 2; fistp qword;
    // fistp word out of range gives 0x8000
    let (_, m) = exec(&[0xdb, 0x1f], &[(7, 0x7000), (X87_ST0, f64b(2.5))]);
    assert_eq!(m.read(0x7000, 4), 2);
    let (_, m) = exec(&[0xdb, 0x0f], &[(7, 0x7000), (X87_ST0, f64b(-2.9))]);
    assert_eq!(m.read(0x7000, 4), (-2i32) as u32 as u64);
    let (_, m) = exec(&[0xdf, 0x3f], &[(7, 0x7000), (X87_ST0, f64b(-7.5e12))]);
    assert_eq!(m.read(0x7000, 8), (-7_500_000_000_000i64) as u64);
    let (_, m) = exec(&[0xdf, 0x1f], &[(7, 0x7000), (X87_ST0, f64b(40000.0))]);
    assert_eq!(m.read(0x7000, 2), 0x8000);
    let (_, m) = exec(&[0xdf, 0x1f], &[(7, 0x7000), (X87_ST0, f64b(-300.0))]);
    assert_eq!(m.read(0x7000, 2), (-300i16) as u16 as u64);
}

// ---- Linux boot additions: syscall, sahf/lahf/cld, palignr, pmaddwd, pabs*, addsubps, x87 m80.
// The SSE ones are checked against the host CPU's own instruction (core::arch) on x86-64 hosts.

fn h(lo: u64, hi: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&lo.to_le_bytes());
    b[8..].copy_from_slice(&hi.to_le_bytes());
    b
}

fn q(b: [u8; 16]) -> (u64, u64) {
    (
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..].try_into().unwrap()),
    )
}

const A: (u64, u64) = (0x8000_7fff_ffff_0001, 0xfedc_ba98_7654_3210);
const B: (u64, u64) = (0x8000_8000_0003_fffd, 0x0123_4567_89ab_cdef);

#[cfg(target_arch = "x86_64")]
mod host {
    use std::arch::x86_64::*;
    #[target_feature(enable = "ssse3,sse3")]
    pub unsafe fn run(op: &str, a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        let (x, y): (__m128i, __m128i) = (std::mem::transmute(a), std::mem::transmute(b));
        let r: __m128i = match op {
            "palignr3" => _mm_alignr_epi8::<3>(x, y),
            "palignr8" => _mm_alignr_epi8::<8>(x, y),
            "palignr13" => _mm_alignr_epi8::<13>(x, y),
            "palignr16" => _mm_alignr_epi8::<16>(x, y),
            "palignr20" => _mm_alignr_epi8::<20>(x, y),
            "palignr40" => _mm_alignr_epi8::<40>(x, y),
            "pmaddwd" => _mm_madd_epi16(x, y),
            "pabsb" => _mm_abs_epi8(y),
            "pabsw" => _mm_abs_epi16(y),
            "pabsd" => _mm_abs_epi32(y),
            "addsubps" => std::mem::transmute(_mm_addsub_ps(std::mem::transmute(x), std::mem::transmute(y))),
            "addsubpd" => std::mem::transmute(_mm_addsub_pd(std::mem::transmute(x), std::mem::transmute(y))),
            _ => unreachable!(),
        };
        std::mem::transmute(r)
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn ssse3_sse3_additions_match_the_host_cpu() {
    // dst = xmm1 (A), src = xmm2 (B); palignr xmm1, xmm2, imm
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("palignr3", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 3]),
        ("palignr8", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 8]),
        ("palignr13", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 13]),
        ("palignr16", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 16]),
        ("palignr20", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 20]),
        ("palignr40", vec![0x66, 0x0f, 0x3a, 0x0f, 0xca, 40]),
        ("pmaddwd", vec![0x66, 0x0f, 0xf5, 0xca]),
        ("pabsb", vec![0x66, 0x0f, 0x38, 0x1c, 0xca]),
        ("pabsw", vec![0x66, 0x0f, 0x38, 0x1d, 0xca]),
        ("pabsd", vec![0x66, 0x0f, 0x38, 0x1e, 0xca]),
        ("addsubps", vec![0xf2, 0x0f, 0xd0, 0xca]),
        ("addsubpd", vec![0x66, 0x0f, 0xd0, 0xca]),
    ];
    let fa = (
        (1.5f32.to_bits() as u64) | (2.25f32.to_bits() as u64) << 32,
        ((-8.0f32).to_bits() as u64) | (0.125f32.to_bits() as u64) << 32,
    );
    let fb = (
        (0.5f32.to_bits() as u64) | (4.0f32.to_bits() as u64) << 32,
        (3.0f32.to_bits() as u64) | ((-0.375f32).to_bits() as u64) << 32,
    );
    let da = (1.25f64.to_bits(), (-7.5f64).to_bits());
    let db = (0.75f64.to_bits(), 2.5f64.to_bits());
    for (name, code) in cases {
        let (a, b) = match name {
            "addsubps" => (fa, fb),
            "addsubpd" => (da, db),
            _ => (A, B),
        };
        let mut i = xmm(1, a.0, a.1).to_vec();
        i.extend(xmm(2, b.0, b.1));
        let (s, _) = exec(&code, &i);
        let want = q(unsafe { host::run(name, h(a.0, a.1), h(b.0, b.1)) });
        assert_eq!(x(&s, 1), want, "{name}");
    }
}

#[test]
fn sahf_lahf_cld_and_syscall() {
    // sahf with AH = 0b1101_0101: SF=1 ZF=1 AF=1 PF=1 CF=1
    let (s, _) = exec(&[0x9e], &[(0, 0xd5 << 8)]);
    assert_eq!([s.r[CF as usize], s.r[PF as usize], s.r[AF as usize], s.r[ZF as usize], s.r[SF as usize]], [1; 5]);
    let (s, _) = exec(&[0x9e], &[(0, 0x01 << 8), (ZF, 1), (SF, 1)]);
    assert_eq!([s.r[CF as usize], s.r[PF as usize], s.r[ZF as usize], s.r[SF as usize]], [1, 0, 0, 0]);
    // lahf: AH = SF ZF 0 AF 0 PF 1 CF, bits 7 6 5 4 3 2 1 0 = 1 0 0 1 0 1 1 1
    let (s, _) = exec(&[0x9f], &[(SF, 1), (AF, 1), (PF, 1), (CF, 1), (0, 0x1234_5678)]);
    assert_eq!(s.r[0], 0x1234_9778, "{:x}", s.r[0]);
    let (_, _) = exec(&[0xfc], &[]); // cld lifts
    let f = lift_bytes(&[0x0f, 0x05]);
    assert!(f.blocks[&0]
        .insts
        .iter()
        .any(|i| matches!(i.op, Op::Unhandled { word: SYSCALL_WORD, .. })));
}

#[test]
fn x87_m80_round_trips_and_has_the_extended_layout() {
    // fld qword [rsi] ; fstp tbyte [rdi]
    let f = lift_bytes(&[0xdd, 0x06, 0xdb, 0x3f]);
    for (v, mant, se) in [
        (1.0f64, 0x8000_0000_0000_0000u64, 0x3fffu64),
        (-2.5, 0xa000_0000_0000_0000, 0xc000),
        (0.0, 0, 0),
        (f64::INFINITY, 0x8000_0000_0000_0000, 0x7fff),
        (1.0e300, 0, 0), // mantissa checked by the round trip below
    ] {
        let mut st = State { r: [0; NUM_REGS] };
        st.r[6] = 0x9000;
        st.r[7] = 0xa000;
        let mut mem = Mem::new(3);
        mem.write(0x9000, v.to_bits(), 8);
        let o = run(&f, st, mem, 1000).unwrap();
        if v != 1.0e300 {
            assert_eq!(o.mem.read(0xa000, 8), mant, "{v}");
            assert_eq!(o.mem.read(0xa008, 2), se, "{v}");
        }
        // fld tbyte [rdi] ; fstp qword [rdx]: back to the same bits
        let g = lift_bytes(&[0xdb, 0x2f, 0xdd, 0x1a]);
        let mut st = State { r: [0; NUM_REGS] };
        st.r[7] = 0xa000;
        st.r[2] = 0xb000;
        let o2 = run(&g, st, o.mem.clone(), 1000).unwrap();
        assert_eq!(o2.mem.read(0xb000, 8), v.to_bits(), "round trip {v}");
    }
}

// ---- Later additions (x64_ext.rs): SHA, AES-NI, PCLMULQDQ, SSE4 and BMI ops, string ops, ENTER, LOOP.
// SSE-class ops are compared with the host CPU's instruction when it has the feature.

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn vecs(n: usize) -> Vec<((u64, u64), (u64, u64), (u64, u64))> {
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    (0..n)
        .map(|_| {
            let mut r = || (rng(&mut s), rng(&mut s));
            (r(), r(), r())
        })
        .collect()
}

#[cfg(target_arch = "x86_64")]
mod host2 {
    use std::arch::x86_64::*;
    type B = [u8; 16];
    unsafe fn t(b: B) -> __m128i {
        std::mem::transmute(b)
    }
    unsafe fn u(r: __m128i) -> B {
        std::mem::transmute(r)
    }
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub unsafe fn sha(op: &str, a: B, b: B, k: B) -> B {
        let (x, y, kk) = (t(a), t(b), t(k));
        u(match op {
            "sha256rnds2" => _mm_sha256rnds2_epu32(x, y, kk),
            "sha256msg1" => _mm_sha256msg1_epu32(x, y),
            "sha256msg2" => _mm_sha256msg2_epu32(x, y),
            "sha1nexte" => _mm_sha1nexte_epu32(x, y),
            "sha1msg1" => _mm_sha1msg1_epu32(x, y),
            "sha1msg2" => _mm_sha1msg2_epu32(x, y),
            "sha1rnds4_0" => _mm_sha1rnds4_epu32::<0>(x, y),
            "sha1rnds4_1" => _mm_sha1rnds4_epu32::<1>(x, y),
            "sha1rnds4_2" => _mm_sha1rnds4_epu32::<2>(x, y),
            "sha1rnds4_3" => _mm_sha1rnds4_epu32::<3>(x, y),
            _ => unreachable!(),
        })
    }
    #[target_feature(enable = "aes,sse2")]
    pub unsafe fn aes(op: &str, a: B, b: B) -> B {
        let (x, y) = (t(a), t(b));
        u(match op {
            "aesenc" => _mm_aesenc_si128(x, y),
            "aesenclast" => _mm_aesenclast_si128(x, y),
            "aesdec" => _mm_aesdec_si128(x, y),
            "aesdeclast" => _mm_aesdeclast_si128(x, y),
            "aesimc" => _mm_aesimc_si128(y),
            "aeskeygenassist1" => _mm_aeskeygenassist_si128::<0x01>(y),
            "aeskeygenassist36" => _mm_aeskeygenassist_si128::<0x36>(y),
            "pclmul00" => _mm_clmulepi64_si128::<0x00>(x, y),
            "pclmul01" => _mm_clmulepi64_si128::<0x01>(x, y),
            "pclmul10" => _mm_clmulepi64_si128::<0x10>(x, y),
            "pclmul11" => _mm_clmulepi64_si128::<0x11>(x, y),
            _ => unreachable!(),
        })
    }
    #[target_feature(enable = "sse2,sse3,sse4.1")]
    pub unsafe fn sse4(op: &str, a: B, b: B) -> B {
        let (x, y) = (t(a), t(b));
        u(match op {
            "psubusb" => _mm_subs_epu8(x, y),
            "psubusw" => _mm_subs_epu16(x, y),
            "pblendw" => _mm_blend_epi16::<0xa6>(x, y),
            "pinsrd" => _mm_insert_epi32::<2>(x, 0x1357_9bdfu32 as i32),
            "pinsrq" => _mm_insert_epi64::<1>(x, 0x1357_9bdf_0246_8aceu64 as i64),
            "haddps" => std::mem::transmute(_mm_hadd_ps(std::mem::transmute(x), std::mem::transmute(y))),
            "hsubps" => std::mem::transmute(_mm_hsub_ps(std::mem::transmute(x), std::mem::transmute(y))),
            "haddpd" => std::mem::transmute(_mm_hadd_pd(std::mem::transmute(x), std::mem::transmute(y))),
            "hsubpd" => std::mem::transmute(_mm_hsub_pd(std::mem::transmute(x), std::mem::transmute(y))),
            _ => unreachable!(),
        })
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sha_instructions_match_the_host_cpu() {
    if !std::arch::is_x86_feature_detected!("sha") {
        eprintln!("host has no SHA extensions: skipped");
        return;
    }
    // dst = xmm1, src = xmm2, implicit xmm0 (sha256rnds2)
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("sha256rnds2", vec![0x0f, 0x38, 0xcb, 0xca]),
        ("sha256msg1", vec![0x0f, 0x38, 0xcc, 0xca]),
        ("sha256msg2", vec![0x0f, 0x38, 0xcd, 0xca]),
        ("sha1nexte", vec![0x0f, 0x38, 0xc8, 0xca]),
        ("sha1msg1", vec![0x0f, 0x38, 0xc9, 0xca]),
        ("sha1msg2", vec![0x0f, 0x38, 0xca, 0xca]),
        ("sha1rnds4_0", vec![0x0f, 0x3a, 0xcc, 0xca, 0]),
        ("sha1rnds4_1", vec![0x0f, 0x3a, 0xcc, 0xca, 1]),
        ("sha1rnds4_2", vec![0x0f, 0x3a, 0xcc, 0xca, 2]),
        ("sha1rnds4_3", vec![0x0f, 0x3a, 0xcc, 0xca, 3]),
    ];
    for (name, code) in cases {
        for (a, b, k) in vecs(6) {
            let mut i = xmm(1, a.0, a.1).to_vec();
            i.extend(xmm(2, b.0, b.1));
            i.extend(xmm(0, k.0, k.1));
            let (s, _) = exec(&code, &i);
            let want = q(unsafe { host2::sha(name, h(a.0, a.1), h(b.0, b.1), h(k.0, k.1)) });
            assert_eq!(x(&s, 1), want, "{name}");
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn aes_and_pclmul_match_the_host_cpu() {
    if !std::arch::is_x86_feature_detected!("aes") || !std::arch::is_x86_feature_detected!("pclmulqdq") {
        eprintln!("host has no AES/PCLMULQDQ: skipped");
        return;
    }
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("aesenc", vec![0x66, 0x0f, 0x38, 0xdc, 0xca]),
        ("aesenclast", vec![0x66, 0x0f, 0x38, 0xdd, 0xca]),
        ("aesdec", vec![0x66, 0x0f, 0x38, 0xde, 0xca]),
        ("aesdeclast", vec![0x66, 0x0f, 0x38, 0xdf, 0xca]),
        ("aesimc", vec![0x66, 0x0f, 0x38, 0xdb, 0xca]),
        ("aeskeygenassist1", vec![0x66, 0x0f, 0x3a, 0xdf, 0xca, 0x01]),
        ("aeskeygenassist36", vec![0x66, 0x0f, 0x3a, 0xdf, 0xca, 0x36]),
        ("pclmul00", vec![0x66, 0x0f, 0x3a, 0x44, 0xca, 0x00]),
        ("pclmul01", vec![0x66, 0x0f, 0x3a, 0x44, 0xca, 0x01]),
        ("pclmul10", vec![0x66, 0x0f, 0x3a, 0x44, 0xca, 0x10]),
        ("pclmul11", vec![0x66, 0x0f, 0x3a, 0x44, 0xca, 0x11]),
    ];
    let mut vs = vecs(4);
    vs.push(((0, 0), (0, 0), (0, 0)));
    vs.push(((!0, !0), (!0, !0), (0, 0)));
    for (name, code) in cases {
        for &(a, b, _) in &vs {
            let mut i = xmm(1, a.0, a.1).to_vec();
            i.extend(xmm(2, b.0, b.1));
            let (s, _) = exec(&code, &i);
            let want = q(unsafe { host2::aes(name, h(a.0, a.1), h(b.0, b.1)) });
            assert_eq!(x(&s, 1), want, "{name} {a:x?} {b:x?}");
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sse4_additions_match_the_host_cpu() {
    if !std::arch::is_x86_feature_detected!("sse4.1") {
        return;
    }
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("psubusb", vec![0x66, 0x0f, 0xd8, 0xca]),
        ("psubusw", vec![0x66, 0x0f, 0xd9, 0xca]),
        ("pblendw", vec![0x66, 0x0f, 0x3a, 0x0e, 0xca, 0xa6]),
        ("pinsrd", vec![0x66, 0x0f, 0x3a, 0x22, 0xca, 2]), // edx
        ("pinsrq", vec![0x66, 0x48, 0x0f, 0x3a, 0x22, 0xca, 1]), // rdx
        ("haddps", vec![0xf2, 0x0f, 0x7c, 0xca]),
        ("hsubps", vec![0xf2, 0x0f, 0x7d, 0xca]),
        ("haddpd", vec![0x66, 0x0f, 0x7c, 0xca]),
        ("hsubpd", vec![0x66, 0x0f, 0x7d, 0xca]),
    ];
    let mut vs: Vec<_> = vecs(5).into_iter().map(|(a, b, _)| (a, b)).collect();
    vs.push(((0x00ff_8001_7fff_0000, 0x1020_3040_5060_7080), (0x0100_ff00_8000_00ff, 0x2010_4030_6050_8070)));
    let fa = ((1.5f32.to_bits() as u64) | (2.25f32.to_bits() as u64) << 32, ((-8.0f32).to_bits() as u64) | (0.125f32.to_bits() as u64) << 32);
    let fb = ((0.5f32.to_bits() as u64) | (4.0f32.to_bits() as u64) << 32, (3.0f32.to_bits() as u64) | ((-0.375f32).to_bits() as u64) << 32);
    vs.push((fa, fb));
    vs.push(((1.25f64.to_bits(), (-7.5f64).to_bits()), (0.75f64.to_bits(), 2.5f64.to_bits())));
    for (name, code) in cases {
        for &(a, b) in &vs {
            let mut i = xmm(1, a.0, a.1).to_vec();
            i.extend(xmm(2, b.0, b.1));
            i.push((2, if name == "pinsrd" { 0xffff_ffff_1357_9bdf } else { 0x1357_9bdf_0246_8ace }));
            let (s, _) = exec(&code, &i);
            let want = q(unsafe { host2::sse4(name, h(a.0, a.1), h(b.0, b.1)) });
            assert_eq!(x(&s, 1), want, "{name} {a:x?} {b:x?}");
        }
    }
    // pextrd / pextrq to a register
    let (a, _, _) = vecs(1)[0];
    let (s, _) = exec(&[0x66, 0x0f, 0x3a, 0x16, 0xca, 3], &[xmm(1, a.0, a.1)[0], xmm(1, a.0, a.1)[1], (2, !0)]);
    assert_eq!(s.r[2], a.1 >> 32, "pextrd");
    let (s, _) = exec(&[0x66, 0x48, 0x0f, 0x3a, 0x16, 0xca, 1], &[xmm(1, a.0, a.1)[0], xmm(1, a.0, a.1)[1]]);
    assert_eq!(s.r[2], a.1, "pextrq");
    // pextrd to memory
    let (_, m) = exec(&[0x66, 0x0f, 0x3a, 0x16, 0x0f, 1], &[xmm(1, a.0, a.1)[0], xmm(1, a.0, a.1)[1], (7, 0x7000)]);
    assert_eq!(m.read(0x7000, 4), a.0 >> 32, "pextrd mem");
}

#[test]
fn movntdqa_loads_sixteen_bytes() {
    // movntdqa xmm1, [rax]
    let (s, m) = exec(&[0x66, 0x0f, 0x38, 0x2a, 0x08], &[(0, 0x7000)]);
    assert_eq!(x(&s, 1), (m.read(0x7000, 8), m.read(0x7008, 8)));
}

#[test]
fn bmi_bzhi_rorx_andn() {
    let v = 0xf0f0_1234_89ab_cdefu64;
    for n in [0u64, 1, 8, 31, 32, 63, 64, 200] {
        // bzhi rax, rbx, rcx (64) and eax, ebx, ecx (32)
        let (s, _) = exec(&[0xc4, 0xe2, 0xf0, 0xf5, 0xc3], &[(3, v), (1, n)]);
        let want = if n >= 64 { v } else { v & ((1u64 << n) - 1) };
        assert_eq!(s.r[0], want, "bzhi64 n={n}");
        assert_eq!(s.r[CF as usize], (n >= 64) as u64, "bzhi64 cf n={n}");
        assert_eq!(s.r[ZF as usize], (want == 0) as u64, "bzhi64 zf n={n}");
        let (s, _) = exec(&[0xc4, 0xe2, 0x70, 0xf5, 0xc3], &[(3, v), (1, n)]);
        let v32 = v as u32;
        let want = if n >= 32 { v32 } else { v32 & ((1u32 << n) - 1) };
        assert_eq!(s.r[0], want as u64, "bzhi32 n={n}");
        assert_eq!(s.r[CF as usize], (n >= 32) as u64, "bzhi32 cf n={n}");
    }
    // rorx rax, rbx, 13 / eax, ebx, 5
    let (s, _) = exec(&[0xc4, 0xe3, 0xfb, 0xf0, 0xc3, 13], &[(3, v)]);
    assert_eq!(s.r[0], v.rotate_right(13));
    let (s, _) = exec(&[0xc4, 0xe3, 0x7b, 0xf0, 0xc3, 5], &[(3, v)]);
    assert_eq!(s.r[0], (v as u32).rotate_right(5) as u64);
    // andn rax, rcx, rbx = !rcx & rbx
    let (s, _) = exec(&[0xc4, 0xe2, 0xf0, 0xf2, 0xc3], &[(3, v), (1, 0x00ff_00ff_00ff_00ff)]);
    assert_eq!(s.r[0], !0x00ff_00ff_00ff_00ffu64 & v);
    assert_eq!([s.r[CF as usize], s.r[OF as usize], s.r[ZF as usize]], [0, 0, 0]);
    let (s, _) = exec(&[0xc4, 0xe2, 0xf0, 0xf2, 0xc3], &[(3, 0xff), (1, 0xff)]);
    assert_eq!((s.r[0], s.r[ZF as usize]), (0, 1));
}

#[test]
fn enter_stc_pushfq_and_loop() {
    // enter 0x20, 0: push rbp; rbp = rsp; rsp -= 0x20
    let (s, m) = exec(&[0xc8, 0x20, 0x00, 0x00], &[(RSP, 0x8000), (5, 0x9999)]);
    assert_eq!((s.r[RSP as usize], s.r[5]), (0x8000 - 8 - 0x20, 0x8000 - 8));
    assert_eq!(m.read(0x8000 - 8, 8), 0x9999);
    // enter 0x10, 2: push rbp; frame = rsp; rbp -= 8 and push [rbp]; push frame
    let (s, m) = exec(&[0xc8, 0x10, 0x00, 0x02], &[(RSP, 0x8000), (5, 0x9000)]);
    let inner = m.read(0x9000 - 8, 8);
    assert_eq!(m.read(0x8000 - 8, 8), 0x9000);
    assert_eq!(m.read(0x8000 - 16, 8), inner);
    assert_eq!(m.read(0x8000 - 24, 8), 0x8000 - 8);
    assert_eq!((s.r[5], s.r[RSP as usize]), (0x8000 - 8, 0x8000 - 24 - 0x10));
    // stc; pushfq with ZF and SF set: image 0x202 | CF | ZF | SF
    let (s, m) = exec(&[0xf9, 0x9c], &[(RSP, 0x8000), (ZF, 1), (SF, 1)]);
    assert_eq!(s.r[CF as usize], 1);
    assert_eq!(m.read(0x8000 - 8, 8), 0x202 | 1 | 1 << 6 | 1 << 7);
    // loop / jrcxz: rcx is decremented by loop, the branch is a CondBr
    for (code, mn_loop) in [(&[0xe2u8, 0x00][..], true), (&[0xe3, 0x00][..], false)] {
        let mut xb = Xb::new(BTreeMap::new());
        xb.open(0, IP, false);
        let mut dec = Decoder::with_ip(64, code, IP, DecoderOptions::NONE);
        let mut ins = iced_x86::Instruction::default();
        dec.decode_out(&mut ins);
        let f = xb.lift(&ins, 0).expect("lifted");
        assert!(matches!(f, Flow::CondBr(..)), "loop/jrcxz is a conditional branch");
        let _ = mn_loop;
    }
    let (s, _) = exec(&[0xe2, 0x00], &[(RCX, 5)]);
    assert_eq!(s.r[RCX as usize], 4);
}

#[test]
fn byte_string_ops_scasb_cmpsb_lodsb_xlatb() {
    // mov dword [rdi], 0x00636261; xor eax,eax; mov rcx,-1; repne scasb  (strlen("abc"))
    let code = [
        0xc7, 0x07, 0x61, 0x62, 0x63, 0x00, 0x31, 0xc0, 0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xf2, 0xae,
    ];
    let (s, _) = exec(&code, &[(7, 0x7000)]);
    assert_eq!(s.r[7], 0x7004);
    assert_eq!(s.r[RCX as usize], (-1i64 - 4) as u64);
    assert_eq!(s.r[ZF as usize], 1);
    // repe cmpsb of two equal 3-byte strings then a mismatch: [rsi]="abcd" [rdi]="abce"
    let code = [
        0xc7, 0x06, 0x61, 0x62, 0x63, 0x64, // mov dword [rsi], "abcd"
        0xc7, 0x07, 0x61, 0x62, 0x63, 0x65, // mov dword [rdi], "abce"
        0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
        0xf3, 0xa6, // repe cmpsb
    ];
    let (s, _) = exec(&code, &[(6, 0x7000), (7, 0x7100)]);
    assert_eq!((s.r[6], s.r[7], s.r[RCX as usize]), (0x7004, 0x7104, 4));
    assert_eq!((s.r[ZF as usize], s.r[CF as usize]), (0, 1)); // 'd' < 'e'
    // lodsb; xlatb
    let code = [
        0xc7, 0x06, 0x03, 0x00, 0x00, 0x00, // mov dword [rsi], 3
        0xc7, 0x43, 0x03, 0x2a, 0x00, 0x00, 0x00, // mov dword [rbx+3], 0x2a
        0xac, // lodsb
        0xd7, // xlatb
    ];
    let (s, _) = exec(&code, &[(6, 0x7000), (3, 0x7200)]);
    assert_eq!((s.r[0] & 0xff, s.r[6]), (0x2a, 0x7001));
}

#[test]
fn jrcxz_and_loop_branch_on_rcx() {
    // jrcxz +0 at the end: both edges go to the next instruction; check the condition value via a Br.
    for (code, rcx, zf, taken) in [
        (vec![0xe3u8, 0x00], 0u64, 0u64, true),
        (vec![0xe3, 0x00], 5, 0, false),
        (vec![0xe2, 0x00], 1, 0, false),
        (vec![0xe2, 0x00], 3, 0, true),
        (vec![0xe0, 0x00], 3, 1, false),
        (vec![0xe0, 0x00], 3, 0, true),
        (vec![0xe1, 0x00], 3, 1, true),
    ] {
        let mut xb = Xb::new(BTreeMap::new());
        xb.open(0, IP, false);
        let mut dec = Decoder::with_ip(64, &code, IP, DecoderOptions::NONE);
        let ins = dec.decode();
        let fl = xb.lift(&ins, 0).expect("lifts");
        let Flow::CondBr(c, _, _) = fl else { panic!("not a conditional branch") };
        xb.push(Op::WriteReg { reg: 0, v: c });
        xb.close(Term::Return, IP);
        let f = Func { entry_addr: IP, name: "t".into(), entry: 0, blocks: std::mem::take(&mut xb.done), next_temp: xb.next_temp, asm: BTreeMap::new() };
        let mut st = State { r: [0; NUM_REGS] };
        st.r[1] = rcx;
        st.r[ZF as usize] = zf;
        let o = run(&f, st, Mem::new(1), 100).unwrap();
        assert_eq!(o.state.r[0] & 1 == 1, taken, "{code:02x?} rcx {rcx} zf {zf}");
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn psubus_andn_rorx_match_expected() {
    use std::arch::x86_64::*;
    let a = A;
    let b = B;
    let mut i = xmm(1, a.0, a.1).to_vec();
    i.extend(xmm(2, b.0, b.1));
    let (s, _) = exec(&[0x66, 0x0f, 0xd8, 0xca], &i); // psubusb xmm1, xmm2
    let w = unsafe {
        let r = _mm_subs_epu8(std::mem::transmute(h(a.0, a.1)), std::mem::transmute(h(b.0, b.1)));
        q(std::mem::transmute(r))
    };
    assert_eq!(x(&s, 1), w);
    let (s, _) = exec(&[0x66, 0x0f, 0xd9, 0xca], &i); // psubusw
    let w = unsafe {
        q(std::mem::transmute(_mm_subs_epu16(std::mem::transmute(h(a.0, a.1)), std::mem::transmute(h(b.0, b.1)))))
    };
    assert_eq!(x(&s, 1), w);
    let (s, _) = exec(&[0x66, 0x0f, 0xdc, 0xca], &i); // paddusb
    let w = unsafe {
        q(std::mem::transmute(_mm_adds_epu8(std::mem::transmute(h(a.0, a.1)), std::mem::transmute(h(b.0, b.1)))))
    };
    assert_eq!(x(&s, 1), w);
    // andn rax, rbx, rcx (VEX.NDS.LZ.0F38.W1 F2 /r): rax = ~rbx & rcx
    let (s, _) = exec(&[0xc4, 0xe2, 0xe0, 0xf2, 0xc1], &[(3, 0xff00), (1, 0x1234_5678)]);
    assert_eq!(s.r[0], 0x1234_5678 & !0xff00);
    // rorx rax, rbx, 8 (VEX.LZ.F2.0F3A.W1 F0 /r ib)
    let (s, _) = exec(&[0xc4, 0xe3, 0xfb, 0xf0, 0xc3, 8], &[(3, 0x1122_3344_5566_7788)]);
    assert_eq!(s.r[0], 0x8811_2233_4455_6677);
}

// ---- AVX moves, x87 arithmetic, the direction flag and rdrand (x64_avx.rs, x64_x87.rs, x64.rs).
// The host-checked cases run the same machine-code bytes on the CPU through `.byte` and compare.

const SRC: u64 = 0x6000;
const DST: u64 = 0x7000;

fn pat(seed: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, c) in b.iter_mut().enumerate() {
        *c = (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32) >> 3) as u8 ^ (i as u8 * 37);
    }
    b
}

fn qw(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap())
}

/// ymm<n> of a lifted state as 32 bytes.
fn ymm_bytes(s: &State, n: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (k, r) in [xreg(n, false), xreg(n, true), yhreg(n, false), yhreg(n, true)].into_iter().enumerate() {
        b[8 * k..8 * k + 8].copy_from_slice(&s.r[r as usize].to_le_bytes());
    }
    b
}

fn ymm_init(n: u32, b: &[u8; 32]) -> Vec<(u8, u64)> {
    [xreg(n, false), xreg(n, true), yhreg(n, false), yhreg(n, true)]
        .into_iter()
        .enumerate()
        .map(|(k, r)| (r, qw(b, k)))
        .collect()
}

#[cfg(target_arch = "x86_64")]
#[repr(align(32))]
struct A32([u8; 64]);

/// Lift `code` and compare ymm1, ymm2 and the 32 bytes at DST with the host running the same
/// bytes. `host` runs the instruction (rsi = source buffer, rdi = destination buffer, ymm1 and
/// ymm2 preloaded) and stores ymm1 and ymm2 to the output buffer.
#[cfg(target_arch = "x86_64")]
fn avx_check(code: &[u8], host: impl Fn(*const u8, *mut u8, *const u8, *mut u8)) {
    if !std::is_x86_feature_detected!("avx") {
        eprintln!("host has no AVX: skipped");
        return;
    }
    let (y1, y2) = (pat(1), pat(2));
    let mem0 = Mem::new(7);
    let mut src = A32([0; 64]);
    let mut dst = A32([0; 64]);
    for i in 0..32 {
        src.0[i] = mem0.byte(SRC + i as u64);
        dst.0[i] = mem0.byte(DST + i as u64);
    }
    let mut init = A32([0; 64]);
    init.0[..32].copy_from_slice(&y1);
    init.0[32..].copy_from_slice(&y2);
    let mut out = A32([0; 64]);
    host(src.0.as_ptr(), dst.0.as_mut_ptr(), init.0.as_ptr(), out.0.as_mut_ptr());

    let mut regs = vec![(6u8, SRC), (7, DST)];
    regs.extend(ymm_init(1, &y1));
    regs.extend(ymm_init(2, &y2));
    let (s, m) = exec(code, &regs);
    assert_eq!(ymm_bytes(&s, 1), out.0[..32], "ymm1 after {code:02x?}");
    assert_eq!(ymm_bytes(&s, 2), out.0[32..], "ymm2 after {code:02x?}");
    for i in 0..32 {
        assert_eq!(m.byte(DST + i), dst.0[i as usize], "dst byte {i} after {code:02x?}");
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! avx_case {
    ($($b:literal),+) => {{
        let code = [$($b as u8),+];
        avx_check(&code, |src, dst, init, out| unsafe {
            std::arch::asm!(
                "vmovdqu ymm1, [{init}]",
                "vmovdqu ymm2, [{init} + 32]",
                $(concat!(".byte ", stringify!($b)),)+
                "vmovdqu [{out}], ymm1",
                "vmovdqu [{out} + 32], ymm2",
                init = in(reg) init,
                out = in(reg) out,
                in("rsi") src,
                in("rdi") dst,
                out("xmm1") _,
                out("xmm2") _,
            );
        });
    }};
}

#[cfg(target_arch = "x86_64")]
#[test]
fn avx_moves_match_the_host_cpu() {
    avx_case!(0xc5, 0xfd, 0x6f, 0x0e); // vmovdqa ymm1, [rsi]
    avx_case!(0xc5, 0xfe, 0x6f, 0x0e); // vmovdqu ymm1, [rsi]
    avx_case!(0xc4, 0xe2, 0x7d, 0x2a, 0x0e); // vmovntdqa ymm1, [rsi]
    avx_case!(0xc5, 0xf9, 0x6f, 0x0e); // vmovdqa xmm1, [rsi]: zeroes ymm1 bits 255..128
    avx_case!(0xc5, 0xfa, 0x6f, 0x0e); // vmovdqu xmm1, [rsi]
    avx_case!(0xc4, 0xe2, 0x79, 0x2a, 0x0e); // vmovntdqa xmm1, [rsi]
    avx_case!(0xc5, 0xfd, 0xe7, 0x0f); // vmovntdq [rdi], ymm1
    avx_case!(0xc5, 0xf9, 0xe7, 0x0f); // vmovntdq [rdi], xmm1
    avx_case!(0xc5, 0xfd, 0x7f, 0x0f); // vmovdqa [rdi], ymm1
    avx_case!(0xc5, 0xfe, 0x7f, 0x0f); // vmovdqu [rdi], ymm1
    avx_case!(0xc5, 0xfa, 0x7f, 0x0f); // vmovdqu [rdi], xmm1
    avx_case!(0xc5, 0xfd, 0x6f, 0xd1); // vmovdqa ymm2, ymm1
    avx_case!(0xc5, 0xf9, 0x6f, 0xd1); // vmovdqa xmm2, xmm1: zeroes ymm2 bits 255..128
    avx_case!(0xc5, 0xfc, 0x28, 0x0e); // vmovaps ymm1, [rsi]
    avx_case!(0xc5, 0xfd, 0x11, 0x0f); // vmovupd [rdi], ymm1
    avx_case!(0xc5, 0xff, 0xf0, 0x0e); // vlddqu ymm1, [rsi]
    avx_case!(0xc5, 0xf8, 0x77); // vzeroupper
    avx_case!(0xc5, 0xfc, 0x77); // vzeroall
}

#[test]
fn avx_upper_halves_are_not_touched_by_sse_and_zeroed_by_vzeroupper() {
    let y1 = pat(5);
    // movdqa xmm1, xmm2: the legacy SSE write keeps ymm1 bits 255..128
    let mut regs = ymm_init(1, &y1);
    regs.extend(xmm(2, 0x1111, 0x2222));
    let (s, _) = exec(&[0x66, 0x0f, 0x6f, 0xca], &regs);
    assert_eq!(x(&s, 1), (0x1111, 0x2222));
    assert_eq!((s.r[yhreg(1, false) as usize], s.r[yhreg(1, true) as usize]), (qw(&y1, 2), qw(&y1, 3)));
    // vzeroupper: every upper half is zero, the low halves stay
    let mut regs = ymm_init(1, &y1);
    regs.extend(ymm_init(15, &pat(9)));
    let (s, _) = exec(&[0xc5, 0xf8, 0x77], &regs);
    for n in 0..16 {
        assert_eq!((s.r[yhreg(n, false) as usize], s.r[yhreg(n, true) as usize]), (0, 0), "ymm{n}");
    }
    assert_eq!(x(&s, 1), (qw(&y1, 0), qw(&y1, 1)));
    // The optimizer must keep the upper halves of ymm0 and ymm1 live at a return (sysv result registers)
    // and may drop ymm5's.
    let a = sysv_abi(false, false);
    let bit = |r: u8| a.ret_uses >> r & 1 == 1;
    assert!(bit(yhreg(0, false)) && bit(yhreg(1, true)) && !bit(yhreg(5, false)));
    assert!(a.call_uses >> yhreg(7, true) & 1 == 1);
}

// ---- x87 arithmetic

/// Run `code` on the host's x87 stack (4 values loaded so ST0 = v[0]) and on the lifted stack; compare
/// ST0..ST2 (and the C0/C2/C3 codes when `cc`). `[rsi]` holds `mem`.
#[cfg(target_arch = "x86_64")]
fn x87_check(code: &[u8], v: [f64; 4], mem: u64, cc: bool, host: impl Fn(*const f64, *const u64, *mut f64, *mut u16)) {
    let mut out = [0f64; 3];
    let mut sw = 0u16;
    host(v.as_ptr(), &mem, out.as_mut_ptr(), &mut sw);
    let mut m = Mem::new(3);
    m.write(0x4000, mem, 8);
    let mut init = stack(&v);
    init.push((6, 0x4000));
    let f = lift_bytes(code);
    let mut st = State { r: [0; NUM_REGS] };
    for &(r, x) in &init {
        st.r[r as usize] = x;
    }
    let s = run(&f, st, m, 1000).unwrap().state;
    // fcompp leaves two entries: the host's third pop would underflow
    let valid = if code == [0xde, 0xd9] { 2 } else { 3 };
    for i in 0..valid {
        let got = f64::from_bits(s.r[X87_ST0 as usize + i]);
        assert!(
            got.to_bits() == out[i].to_bits() || (got.is_nan() && out[i].is_nan()),
            "ST{i}: lifted {got} host {} for {code:02x?} on {v:?} mem {mem:#x}",
            out[i]
        );
    }
    if cc {
        assert_eq!(s.r[X87_SW as usize] & 0x4500, sw as u64 & 0x4500, "status word for {code:02x?} on {v:?}");
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! x87_case {
    ($vals:expr, $mem:expr, $cc:expr; $($b:literal),+) => {{
        let code = [$($b as u8),+];
        x87_check(&code, $vals, $mem, $cc, |v, m, out, sw| unsafe {
            let mut cw = 0u16;
            let mine = 0x027fu16;
            std::arch::asm!(
                "fnstcw word ptr [{cw}]",
                "fninit",
                "fldcw word ptr [{mine}]",
                "fld qword ptr [{v} + 24]",
                "fld qword ptr [{v} + 16]",
                "fld qword ptr [{v} + 8]",
                "fld qword ptr [{v}]",
                $(concat!(".byte ", stringify!($b)),)+
                "fnstsw word ptr [{sw}]",
                "fstp qword ptr [{out}]",
                "fstp qword ptr [{out} + 8]",
                "fstp qword ptr [{out} + 16]",
                "fninit",
                "fldcw word ptr [{cw}]",
                cw = in(reg) &mut cw,
                mine = in(reg) &mine,
                v = in(reg) v,
                out = in(reg) out,
                sw = in(reg) sw,
                in("rsi") m,
                out("st(0)") _, out("st(1)") _, out("st(2)") _, out("st(3)") _,
                out("st(4)") _, out("st(5)") _, out("st(6)") _, out("st(7)") _,
            );
        });
    }};
}

#[cfg(target_arch = "x86_64")]
/// One x87 case per second byte: `x87_each!(vals, mem, cc; first byte; second bytes...)`.
#[cfg(target_arch = "x86_64")]
macro_rules! x87_each {
    ($v:expr, $m:expr, $cc:expr; $hi:literal; $($lo:literal),+) => {
        $( x87_case!($v, $m, $cc; $hi, $lo); )+
    };
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x87_arithmetic_matches_the_host_cpu() {
    let f32m = |x: f32| x.to_bits() as u64;
    let f64m = |x: f64| x.to_bits();
    for (a, b) in [(7.5, -2.25), (1.0, 3.0), (-0.0, 0.0), (1e300, 1e300)] {
        let v = [a, b, 100.0, 0.125];
        // m32 / m64 forms: fadd fmul fsub fsubr fdiv fdivr
        x87_each!(v, f32m(-1.375), false; 0xd8; 0x06, 0x0e, 0x26, 0x2e, 0x36, 0x3e);
        x87_each!(v, f64m(3.25e-3), false; 0xdc; 0x06, 0x0e, 0x26, 0x2e, 0x36, 0x3e);
        x87_case!(v, f32m(b as f32), true; 0xd8, 0x16); // fcom dword [rsi]
        x87_case!(v, f32m(a as f32), true; 0xd8, 0x1e); // fcomp dword [rsi]
        x87_case!(v, f64m(b), true; 0xdc, 0x16); // fcom qword [rsi]
        x87_case!(v, f64m(a), true; 0xdc, 0x1e); // fcomp qword [rsi]
        x87_case!(v, f64m(f64::NAN), true; 0xdc, 0x1e);
        x87_case!(v, 0, true; 0xd8, 0xd1); // fcom st(1)
        x87_case!(v, 0, true; 0xd8, 0xd9); // fcomp st(1)
        x87_case!(v, 0, true; 0xde, 0xd9); // fcompp
        x87_case!(v, 0, true; 0xd8, 0xd2); // fcom st(2)
        // register forms in both directions, with and without a pop
        x87_each!(v, 0, false; 0xd8; 0xc1, 0xc9, 0xe1, 0xe9, 0xf1, 0xf9, 0xc2, 0xf2, 0xe0);
        x87_each!(v, 0, false; 0xdc; 0xc1, 0xc9, 0xe1, 0xe9, 0xf1, 0xf9, 0xc2, 0xf2, 0xe0);
        x87_each!(v, 0, false; 0xde; 0xc1, 0xc9, 0xe1, 0xe9, 0xf1, 0xf9, 0xc2, 0xf2, 0xe0);
    }
    // integer memory forms: fiadd fimul fisub fisubr fidiv fidivr with m16 (de) and m32 (da), fild, ficom(p)
    let v = [7.5, -2.25, 100.0, 0.125];
    for m in [5u64, 0xfff9, 0xffff_fff9, 0x1_0000_0003] {
        x87_each!(v, m, false; 0xde; 0x06, 0x0e, 0x26, 0x2e, 0x36, 0x3e);
        x87_each!(v, m, false; 0xda; 0x06, 0x0e, 0x26, 0x2e, 0x36, 0x3e);
        x87_case!(v, m, false; 0xdf, 0x06); // fild word [rsi]
        x87_case!(v, m, false; 0xdb, 0x06); // fild dword [rsi]
        x87_case!(v, m | (1 << 63), false; 0xdf, 0x2e); // fild qword [rsi]
        x87_case!(v, m, false; 0xdf, 0x2e);
        x87_case!(v, m, true; 0xde, 0x16); // ficom word [rsi]
        x87_case!(v, m, true; 0xda, 0x1e); // ficomp dword [rsi]
    }
}

// ---- direction flag

/// Run `code` (std ; <string op> ; cld) on the host and lifted with the same memory contents and
/// compare rsi, rdi, rcx, rax, the 32 bytes around the destination and, when `flags`, the status flags.
#[cfg(target_arch = "x86_64")]
fn df_check(name: &str, code: &[u8], rcx: u64, rax: u64, flags: bool, host: impl Fn(&mut [u64; 4]) -> u64, bufs: &mut ([u8; 32], [u8; 32])) {
    let mem0 = Mem::new(7);
    for i in 0..32 {
        bufs.0[i] = mem0.byte(SRC + i as u64);
        bufs.1[i] = mem0.byte(DST + i as u64);
    }
    let (sb, db) = (bufs.0.as_ptr() as u64, bufs.1.as_ptr() as u64);
    let mut r = [sb + 20, db + 20, rcx, rax];
    let hf = host(&mut r);
    let (s, m) = exec(code, &[(6, SRC + 20), (7, DST + 20), (1, rcx), (0, rax)]);
    assert_eq!(s.r[6] - SRC, r[0] - sb, "{name}: rsi");
    assert_eq!(s.r[7] - DST, r[1] - db, "{name}: rdi");
    assert_eq!(s.r[1], r[2], "{name}: rcx");
    assert_eq!(s.r[0], r[3], "{name}: rax");
    for i in 0..32 {
        assert_eq!(m.byte(DST + i), bufs.1[i as usize], "{name}: dst byte {i} (rcx {rcx})");
    }
    assert_eq!(s.r[DF as usize], 0, "{name}: cld at the end");
    if flags && rcx != 0 {
        for (reg, bit) in FLAG_REGS {
            if reg != DF {
                assert_eq!(s.r[reg as usize], hf >> bit & 1, "{name}: flag bit {bit}");
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! df_case {
    ($name:expr, $flags:expr; $($b:literal),+) => {{
        let code = [$($b as u8),+];
        for (rcx, rax) in [(5u64, 0x1122_3344_5566_7788u64), (1, 0x41), (0, 7), (20, 0)] {
            let mut bufs = ([0u8; 32], [0u8; 32]);
            let rax = if $name.contains("scas") { 0x1100 | Mem::new(7).byte(DST + 10) as u64 } else { rax };
            df_check($name, &code, rcx, rax, $flags, |r| unsafe {
                let f: u64;
                let (mut s, mut d, mut c, mut a) = (r[0], r[1], r[2], r[3]);
                std::arch::asm!(
                    $(concat!(".byte ", stringify!($b)),)+
                    "pushfq",
                    "pop {f}",
                    f = out(reg) f,
                    inout("rsi") s,
                    inout("rdi") d,
                    inout("rcx") c,
                    inout("rax") a,
                );
                *r = [s, d, c, a];
                f
            }, &mut bufs);
        }
    }};
}

#[cfg(target_arch = "x86_64")]
#[test]
fn string_ops_with_the_direction_flag_set_match_the_host_cpu() {
    df_case!("rep movsb", false; 0xfd, 0xf3, 0xa4, 0xfc);
    df_case!("rep movsq", false; 0xfd, 0xf3, 0x48, 0xa5, 0xfc);
    df_case!("rep movsw", false; 0xfd, 0xf3, 0x66, 0xa5, 0xfc);
    df_case!("movsd", false; 0xfd, 0xa5, 0xfc);
    df_case!("rep stosd", false; 0xfd, 0xf3, 0xab, 0xfc);
    df_case!("rep stosb", false; 0xfd, 0xf3, 0xaa, 0xfc);
    df_case!("lodsb", false; 0xfd, 0xac, 0xfc);
    df_case!("repne scasb", true; 0xfd, 0xf2, 0xae, 0xfc);
    df_case!("repe cmpsb", true; 0xfd, 0xf3, 0xa6, 0xfc);
    // without std the same ops still go up (cld first)
    df_case!("rep movsb up", false; 0xfc, 0xf3, 0xa4, 0xfc);
}

#[test]
fn std_and_cld_set_and_clear_df_and_pushfq_reports_it() {
    let (s, _) = exec(&[0xfd], &[]);
    assert_eq!(s.r[DF as usize], 1);
    let (s, _) = exec(&[0xfd, 0xfc], &[]);
    assert_eq!(s.r[DF as usize], 0);
    // std ; pushfq ; pop rax: rflags bit 10
    let (s, _) = exec(&[0xfd, 0x9c, 0x58, 0xfc], &[(RSP, 0x9000)]);
    assert_eq!(s.r[0] >> 10 & 1, 1);
    // popfq with bit 10 set sets DF (push imm32 0x402 ; popfq)
    let (s, _) = exec(&[0x68, 0x02, 0x04, 0x00, 0x00, 0x9d], &[(RSP, 0x9000)]);
    assert_eq!(s.r[DF as usize], 1);
}

// ---- rdrand / rdseed

#[test]
fn rdrand_and_rdseed_lift_to_a_runtime_helper_call() {
    for (code, reg, bits, seed) in [
        (&[0x0f, 0xc7, 0xf0][..], 0u32, 32u32, 0u32), // rdrand eax
        (&[0x49, 0x0f, 0xc7, 0xf3][..], 11, 64, 0), // rdrand r11
        (&[0x66, 0x0f, 0xc7, 0xf2][..], 2, 16, 0), // rdrand dx
        (&[0x48, 0x0f, 0xc7, 0xf9][..], 1, 64, 1), // rdseed rcx
        (&[0x0f, 0xc7, 0xff][..], 7, 32, 1), // rdseed edi
    ] {
        let f = lift_bytes(code);
        let marked = f.blocks.values().flat_map(|b| b.insts.iter()).any(|i| {
            matches!(i.op, Op::Unhandled { word, .. } if word & 0xffff == RAND_WORD
                && 16u32 << (word >> 16 & 3) == bits && word >> 18 & 1 == seed && word >> 24 == reg)
        });
        assert!(marked, "{code:02x?}");
        let c = crate::c_backend::emit_unit_x64(&[f]);
        assert!(c.contains(&format!("rf_rdrand(r, {reg}, {bits}, {seed});")), "{code:02x?}\n{c}");
    }
    let h = crate::c_backend::runtime_header_x64();
    assert!(h.contains("uint8_t ymmh[16][16]; } GuestRegsX64;") && h.contains("static inline void rf_rdrand("));
}
