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
    let mut xb = Xb::new(BTreeMap::new());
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
