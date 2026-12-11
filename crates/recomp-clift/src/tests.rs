use crate::hot;
use crate::oracle::{compare, GuestMem, GuestRegsX64, NativeJit, OracleJit};
use rand::{Rng, SeedableRng};
use recomp_lift::interp::State;
use recomp_lift::ir::*;
use recomp_lift::x64 as xr;
use std::collections::BTreeMap;

const BINOPS: [BinOp; 14] = [
    BinOp::Add,
    BinOp::Sub,
    BinOp::And,
    BinOp::Or,
    BinOp::Xor,
    BinOp::Shl,
    BinOp::Lshr,
    BinOp::Ashr,
    BinOp::Ror,
    BinOp::Mul,
    BinOp::UMulH,
    BinOp::SMulH,
    BinOp::UDiv,
    BinOp::SDiv,
];
const UNOPS: [UnOp; 8] = [
    UnOp::Not,
    UnOp::Neg,
    UnOp::Clz,
    UnOp::Cls,
    UnOp::Rbit,
    UnOp::Rev,
    UnOp::Rev16,
    UnOp::Rev32,
];
const CMPS: [CmpOp; 10] = [
    CmpOp::Eq,
    CmpOp::Ne,
    CmpOp::Ult,
    CmpOp::Ule,
    CmpOp::Ugt,
    CmpOp::Uge,
    CmpOp::Slt,
    CmpOp::Sle,
    CmpOp::Sgt,
    CmpOp::Sge,
];
const CONSTS: [u64; 10] = [
    0,
    1,
    2,
    31,
    32,
    63,
    0xffff_ffff,
    0x8000_0000,
    0x8000_0000_0000_0000,
    u64::MAX,
];

/// A random acyclic IR function over every op the backend lowers.
fn gen_func(rng: &mut impl Rng) -> Func {
    let nb = rng.gen_range(1..6u32);
    let mut blocks = BTreeMap::new();
    let mut next_temp = 0u32;
    for bi in 0..nb {
        let mut temps: Vec<Temp> = vec![];
        let mut insts = vec![];
        let val = |rng: &mut dyn rand::RngCore, temps: &Vec<Temp>| -> Val {
            if !temps.is_empty() && rng.gen_bool(0.75) {
                Val::T(temps[rng.gen_range(0..temps.len())])
            } else if rng.gen_bool(0.5) {
                Val::C(CONSTS[rng.gen_range(0..CONSTS.len())])
            } else {
                Val::C(rng.gen())
            }
        };
        for _ in 0..rng.gen_range(0..30) {
            let dst = next_temp;
            let w = if rng.gen_bool(0.5) { W::W32 } else { W::W64 };
            let op = match rng.gen_range(0..14) {
                0 | 1 => Op::ReadReg {
                    dst,
                    reg: rng.gen_range(0..NUM_REGS as u8),
                },
                2 => Op::WriteReg {
                    reg: rng.gen_range(0..NUM_REGS as u8),
                    v: val(rng, &temps),
                },
                3 | 4 => Op::Bin {
                    dst,
                    op: BINOPS[rng.gen_range(0..BINOPS.len())],
                    w,
                    a: val(rng, &temps),
                    b: val(rng, &temps),
                },
                5 => Op::Un {
                    dst,
                    op: UNOPS[rng.gen_range(0..UNOPS.len())],
                    w,
                    a: val(rng, &temps),
                },
                6 => Op::Ext {
                    dst,
                    a: val(rng, &temps),
                    bits: [1u8, 7, 8, 16, 31, 32, 63, 64][rng.gen_range(0..8)],
                    signed: rng.gen(),
                },
                7 => Op::Cmp {
                    dst,
                    op: CMPS[rng.gen_range(0..CMPS.len())],
                    w,
                    a: val(rng, &temps),
                    b: val(rng, &temps),
                },
                8 => Op::Select {
                    dst,
                    c: val(rng, &temps),
                    a: val(rng, &temps),
                    b: val(rng, &temps),
                },
                9 => Op::Load {
                    dst,
                    addr: val(rng, &temps),
                    size: [1u8, 2, 4, 8][rng.gen_range(0..4)],
                    signed: rng.gen(),
                },
                10 => Op::Store {
                    addr: val(rng, &temps),
                    v: val(rng, &temps),
                    size: [1u8, 2, 4, 8][rng.gen_range(0..4)],
                },
                11 => Op::Call {
                    target: if rng.gen_bool(0.5) {
                        CallTarget::Direct(rng.gen_range(0x1000..0x9000))
                    } else {
                        CallTarget::Indirect(val(rng, &temps))
                    },
                },
                12 => Op::Unhandled {
                    addr: 0x4000 + bi as u64,
                    word: rng.gen(),
                },
                _ => Op::Fp {
                    dst,
                    op: [FpOp::XAdd, FpOp::XSub, FpOp::XMul, FpOp::XDiv, FpOp::XSqrt, FpOp::XMin][rng.gen_range(0..6)],
                    ty: if rng.gen_bool(0.5) { FTy::S } else { FTy::D },
                    a: val(rng, &temps),
                    b: val(rng, &temps),
                    c: val(rng, &temps),
                },
            };
            if op.dst().is_some() {
                temps.push(dst);
                next_temp += 1;
            }
            insts.push(Inst { addr: 0x4000, op });
        }
        let later = |rng: &mut dyn rand::RngCore| rng.gen_range(bi + 1..nb);
        let term = if bi + 1 == nb {
            match rng.gen_range(0..3) {
                0 => Term::Return,
                1 => Term::Dispatch(val(rng, &temps)),
                _ => Term::TailCall(0x7777),
            }
        } else {
            match rng.gen_range(0..4) {
                0 => Term::Jump(later(rng)),
                1 => {
                    // Cases include the value's likely constants so some are hit.
                    let v = Val::C([0x10u64, 0x20, 0x30][rng.gen_range(0..3)]);
                    let v = if rng.gen_bool(0.3) { val(rng, &temps) } else { v };
                    Term::Switch {
                        v,
                        cases: vec![(0x10, later(rng)), (0x20, later(rng)), (0x20, later(rng))],
                    }
                }
                _ => Term::Br {
                    c: val(rng, &temps),
                    t: later(rng),
                    f: later(rng),
                },
            }
        };
        blocks.insert(
            bi,
            Block {
                addr: 0x4000 + bi as u64 * 0x10,
                synthetic: false,
                insts,
                term,
                term_addr: 0x4000,
            },
        );
    }
    Func {
        entry_addr: 0x4000,
        name: "gen".into(),
        entry: 0,
        blocks,
        next_temp,
        asm: BTreeMap::new(),
    }
}

fn random_state(rng: &mut impl Rng) -> State {
    let mut st = State { r: [0; NUM_REGS] };
    for r in st.r.iter_mut() {
        *r = if rng.gen_bool(0.3) {
            CONSTS[rng.gen_range(0..CONSTS.len())]
        } else {
            rng.gen()
        };
    }
    st
}

#[test]
fn random_ir_functions_match_the_interpreter() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let mut jits = [
        OracleJit::new("none", false),
        OracleJit::new("none", true),
        OracleJit::new("speed", false),
        OracleJit::new("speed", true),
    ];
    let mut runs = 0;
    for n in 0..1500 {
        let f = gen_func(&mut rng);
        for jit in jits.iter_mut() {
            let c = jit.compile(&f).expect("supported");
            for k in 0..3 {
                let st = random_state(&mut rng);
                match compare(jit, &c, &f, &st, n * 10 + k, 100_000) {
                    Some(Ok(())) => runs += 1,
                    Some(Err(e)) => panic!("function {n}: {e}\n{f:#?}"),
                    None => {}
                }
            }
        }
    }
    assert!(runs > 15_000, "{runs}");
}

#[test]
fn hot_loops_match_the_interpreter() {
    let mut jits = [OracleJit::new("none", false), OracleJit::new("speed", true)];
    for h in &hot::HOTS {
        let f = hot::lift(h);
        for jit in jits.iter_mut() {
            let c = jit.compile(&f).expect("supported");
            for n in [0u64, 1, 7, 64] {
                let mut st = State { r: [0; NUM_REGS] };
                st.r[7] = 0x10_0000;
                st.r[6] = if h.name == "hot_fnv1a" { n } else { 0x20_0000 };
                st.r[2] = n;
                st.r[4] = 0x30_0000;
                match compare(jit, &c, &f, &st, 99, 1_000_000) {
                    Some(Ok(())) => {}
                    other => panic!("{} n={n}: {other:?}", h.name),
                }
            }
        }
    }
}

#[test]
fn native_layout_matches_recomp_rt_h() {
    // rflags bits, x87_top / x87_sw / mxcsr write masks, xmm and ymmh slots, fs base hook,
    // guest memory through GuestMem.
    let t = |i| Val::T(i);
    let insts = vec![
        Op::WriteReg { reg: xr::CF, v: Val::C(3) },
        Op::WriteReg { reg: xr::OF, v: Val::C(1) },
        Op::ReadReg { dst: 0, reg: xr::ZF },
        Op::WriteReg { reg: xr::RAX, v: t(0) },
        Op::WriteReg { reg: xr::X87_TOP, v: Val::C(9) },
        Op::WriteReg { reg: xr::X87_SW, v: Val::C(u64::MAX) },
        Op::WriteReg { reg: xr::MXCSR, v: Val::C(u64::MAX) },
        Op::WriteReg { reg: xr::xreg(3, true), v: Val::C(0x33) },
        Op::WriteReg { reg: xr::yhreg(15, true), v: Val::C(0x55) },
        Op::ReadReg { dst: 1, reg: xr::FS_BASE },
        Op::WriteReg { reg: xr::RCX, v: t(1) },
        Op::ReadReg { dst: 2, reg: xr::RDI },
        Op::Load { dst: 3, addr: t(2), size: 2, signed: true },
        Op::WriteReg { reg: xr::RDX, v: t(3) },
        Op::Store { addr: t(2), v: Val::C(0x1122_3344_5566_7788), size: 4 },
        Op::WriteReg { reg: xr::RIP, v: Val::C(0xabc) },
    ];
    let f = Func {
        entry_addr: 0x5000,
        name: "layout".into(),
        entry: 0,
        blocks: BTreeMap::from([(
            0,
            Block {
                addr: 0x5000,
                synthetic: false,
                insts: insts.into_iter().map(|op| Inst { addr: 0x5000, op }).collect(),
                term: Term::Return,
                term_addr: 0x5000,
            },
        )]),
        next_temp: 4,
        asm: BTreeMap::new(),
    };
    for promote in [false, true] {
        let mut jit = NativeJit::new("speed", promote);
        let nf = jit.compile(&f).unwrap();
        let mut buf = vec![0u8; 64];
        buf[8] = 0xfe;
        buf[9] = 0xff;
        let mut m = GuestMem {
            base: buf.as_mut_ptr(),
            guest_base: 0x9000,
            size: 64,
        };
        let mut r = GuestRegsX64::new();
        r.0[7] = 0x9008;
        r.0[17] = 1 << 6; // ZF
        jit.call(&nf, &mut r, &mut m);
        assert_eq!(r.rflags(), 1 | 1 << 6 | 1 << 11, "promote={promote}");
        assert_eq!(r.0[0], 1);
        assert_eq!(r.0[472 / 8], 1);
        assert_eq!(r.0[480 / 8], 0x4700);
        assert_eq!(r.0[400 / 8], 0xffff_ffff);
        assert_eq!(r.0[(144 + 7 * 8) / 8], 0x33);
        assert_eq!(r.0[(488 + 31 * 8) / 8], 0x55);
        assert_eq!(r.0[1], 0x7000_0000);
        assert_eq!(r.0[2], (-2i64) as u64);
        assert_eq!(r.0[16], 0xabc);
        assert_eq!(&buf[8..13], &[0x88, 0x77, 0x66, 0x55, 0]);
    }
}

#[test]
fn hot_loops_run_natively() {
    let mut jit = NativeJit::new("speed", true);
    let mut buf = vec![0u8; hot::BUF];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let mut m = GuestMem {
        base: buf.as_mut_ptr(),
        guest_base: hot::GUEST_BASE,
        size: hot::BUF as u64,
    };
    for (k, h) in hot::HOTS.iter().enumerate() {
        let f = hot::lift(h);
        let nf = jit.compile(&f).unwrap();
        let (a, b, c) = hot::args(k);
        let mut r = GuestRegsX64::new();
        r.0[7] = a;
        r.0[6] = b;
        r.0[2] = c;
        r.0[4] = hot::STACK;
        jit.call(&nf, &mut r, &mut m);
        if k == 2 {
            let s = (hot::SRC - hot::GUEST_BASE) as usize;
            let want = buf[s..s + hot::N_BYTES as usize]
                .iter()
                .fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100_0000_01b3));
            assert_eq!(r.0[0], want);
        }
    }
    let (s, d) = ((hot::SRC - hot::GUEST_BASE) as usize, (hot::DST - hot::GUEST_BASE) as usize);
    assert_eq!(buf[s..s + hot::N_BYTES as usize], buf[d..d + hot::N_BYTES as usize]);
}

#[test]
fn cpu_levels_build_an_isa() {
    use crate::{isa_for, Cpu};
    for cpu in [Cpu::Native, Cpu::V2, Cpu::V3] {
        let isa = isa_for(cpu, "speed");
        assert_eq!(isa.triple().architecture, cranelift_codegen::isa::lookup_by_name("x86_64").unwrap().triple().architecture);
    }
    let v2 = isa_for(Cpu::V2, "speed");
    let flags = v2.isa_flags();
    let on = |n: &str| flags.iter().any(|f| f.name == n && f.as_bool() == Some(true));
    assert!(on("has_sse42") && on("has_popcnt") && !on("has_avx"));
    let v3 = isa_for(Cpu::V3, "speed");
    assert!(v3.isa_flags().iter().any(|f| f.name == "has_avx2" && f.as_bool() == Some(true)));
}

#[test]
fn promotion_plan_skips_clean_and_dead_registers() {
    // r1 = 5; call; r2 = r1; return: r1 is flushed before the call (dirty) and reloaded after
    // it (read); r2 is written after the call, so only r2 is flushed at return.
    let ops = vec![
        Op::WriteReg { reg: 1, v: Val::C(5) },
        Op::Call { target: CallTarget::Direct(0x10) },
        Op::ReadReg { dst: 0, reg: 1 },
        Op::WriteReg { reg: 2, v: Val::T(0) },
    ];
    let f = Func {
        entry_addr: 0,
        name: "p".into(),
        entry: 0,
        blocks: BTreeMap::from([(0, Block { addr: 0, synthetic: false, insts: ops.into_iter().map(|op| Inst { addr: 0, op }).collect(), term: Term::Return, term_addr: 0 })]),
        next_temp: 1,
        asm: BTreeMap::new(),
    };
    let p = crate::promo_plan(&f, 0b110);
    assert_eq!(p.entry, 0);
    assert_eq!(p.flush[&(0, 1)], 0b010);
    assert_eq!(p.reload[&(0, 1)], 0b010);
    assert_eq!(p.term_flush[&0], 0b100);
}

#[test]
fn native_sse_scalar_ops_match_eval_fp_on_nans() {
    let vals_s: [u64; 8] = [0xffff_ffff, 0xffff_f8ff, 0x7f80_0001, 0xffc0_0000, 0x7fc1_2345, 0x3f80_0000, 0xff80_0000, 0x7f80_0000];
    let vals_d: [u64; 6] = [u64::MAX, 0xfff8_0000_0000_00ff, 0x7ff0_0000_0000_0001, 0x7ff8_1234_0000_0000, 0x3ff0_0000_0000_0000, 0xfff0_0000_0000_0000];
    let mut bad = vec![];
    for (ty, vals) in [(FTy::S, &vals_s[..]), (FTy::D, &vals_d[..])] {
        for op in [FpOp::XAdd, FpOp::XSub, FpOp::XMul, FpOp::XDiv] {
            let f = Func {
                entry_addr: 0,
                name: "fp".into(),
                entry: 0,
                blocks: BTreeMap::from([(0, Block {
                    addr: 0,
                    synthetic: false,
                    insts: vec![
                        Inst { addr: 0, op: Op::ReadReg { dst: 0, reg: 1 } },
                        Inst { addr: 0, op: Op::ReadReg { dst: 1, reg: 2 } },
                        Inst { addr: 0, op: Op::Fp { dst: 2, op, ty, a: Val::T(0), b: Val::T(1), c: Val::C(0) } },
                        Inst { addr: 0, op: Op::WriteReg { reg: 0, v: Val::T(2) } },
                    ],
                    term: Term::Return,
                    term_addr: 0,
                })]),
                next_temp: 3,
                asm: BTreeMap::new(),
            };
            for opt in ["none", "speed"] {
                let mut jit = OracleJit::new(opt, true);
                let c = jit.compile(&f).unwrap();
                for &a in vals {
                    for &b in vals {
                        let mut st = State { r: [0; NUM_REGS] };
                        st.r[1] = a;
                        st.r[2] = b;
                        let (got, _, _) = jit.run(&c, &st, recomp_lift::interp::Mem::new(1));
                        let want = eval_fp(op, ty, a, b, 0);
                        if got.r[0] != want {
                            bad.push(format!("{opt} {op:?} {ty:?} {a:#x} {b:#x}: jit {:#x} want {want:#x}", got.r[0]));
                        }
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{} mismatches, first: {:?}", bad.len(), &bad[..bad.len().min(6)]);
}
