//! FP/SIMD frontend unit tests: hand-assembled words (encodings worked from the Arm ARM),
//! lifted, optimized and interpreted. Semantics are proven against Unicorn in tests/fp_oracle.rs.

use crate::a64::{lift_insn, Lb};
use crate::interp::{run, Mem, State};
use crate::ir::*;
use crate::passes::{optimize, AbiConfig};
use std::collections::BTreeMap;

/// Lift `words` as one block ending in `ret`, run before and after optimization.
fn exec(words: &[u32], init: &[(u8, u64)]) -> State {
    let mut b = Lb::new(0);
    let mut asm = BTreeMap::new();
    for (i, w) in words.iter().enumerate() {
        let (txt, _) = lift_insn(&mut b, *w, 0x1000 + 4 * i as u64);
        asm.insert(0x1000 + 4 * i as u64, txt);
        assert!(
            !b.insts.iter().any(|x| matches!(x.op, Op::Unhandled { .. })),
            "unhandled {w:08x}"
        );
    }
    let block = Block {
        addr: 0x1000,
        synthetic: false,
        insts: b.insts,
        term: Term::Return,
        term_addr: 0x1000,
    };
    let f = Func {
        entry_addr: 0x1000,
        name: "t".into(),
        entry: 0,
        blocks: [(0, block)].into(),
        next_temp: b.next_temp,
        asm,
    };
    let mut st = State { r: [0; NUM_REGS] };
    for &(r, v) in init {
        st.r[r as usize] = v;
    }
    let a = run(&f, st.clone(), Mem::new(1), 10_000).unwrap();
    let mut g = f.clone();
    optimize(&mut g, &AbiConfig::default());
    let o = run(&g, st, Mem::new(1), 10_000).unwrap();
    for n in 0..8 {
        for h in [false, true] {
            assert_eq!(
                a.state.get(vreg(n, h)),
                o.state.get(vreg(n, h)),
                "pass changed v{n}"
            );
        }
    }
    a.state
}

fn f32b(x: f32) -> u64 {
    x.to_bits() as u64
}

#[test]
fn scalar_arith_cmp_convert() {
    // fadd s0, s1, s2 ; fmadd d3, d1, d2, d3 ; fcmp s0, s1 ; fcvtzs w0, s0
    let v1 = vreg(1, false);
    let v2 = vreg(2, false);
    let s = exec(
        &[0x1e22_2820],
        &[(v1, f32b(1.5)), (v2, f32b(2.25)), (vreg(0, true), 7)],
    );
    assert_eq!(s.get(vreg(0, false)), f32b(3.75));
    assert_eq!(s.get(vreg(0, true)), 0, "scalar write zeroes the high half");
    let s = exec(
        &[0x1f42_0c23],
        &[
            (v1, 2.0f64.to_bits()),
            (v2, 3.0f64.to_bits()),
            (vreg(3, false), 0.5f64.to_bits()),
        ],
    );
    assert_eq!(s.get(vreg(3, false)), 6.5f64.to_bits());
    let s = exec(
        &[0x1e21_2000],
        &[(vreg(0, false), f32b(1.0)), (v1, f32b(2.0))],
    );
    assert_eq!(s.get(REG_NZCV), 0x8000_0000);
    let s = exec(
        &[0x1e21_2000],
        &[(vreg(0, false), 0x7fc0_0000), (v1, f32b(2.0))],
    );
    assert_eq!(s.get(REG_NZCV), 0x3000_0000);
    let s = exec(&[0x1e38_0000], &[(vreg(0, false), f32b(-3e10))]);
    assert_eq!(s.get(0), 0x8000_0000, "fcvtzs saturates");
}

#[test]
fn vector_and_loads() {
    // fadd v0.4s, v1.4s, v2.4s
    let lanes = |a: f32, b: f32| f32b(a) | f32b(b) << 32;
    let s = exec(
        &[0x4e22_d420],
        &[
            (vreg(1, false), lanes(1.0, 2.0)),
            (vreg(1, true), lanes(3.0, 4.0)),
            (vreg(2, false), lanes(0.5, 0.5)),
            (vreg(2, true), lanes(-3.0, 1.0)),
        ],
    );
    assert_eq!(s.get(vreg(0, false)), lanes(1.5, 2.5));
    assert_eq!(s.get(vreg(0, true)), lanes(0.0, 5.0));
    // stlxr w1, x2, [x3]: single-thread store exclusive always succeeds
    let s = exec(&[0xc801_fc62], &[(1, 99), (3, 0x8000)]);
    assert_eq!(s.get(1), 0);
}

#[test]
fn nan_and_estimates() {
    // signaling NaN operand is quieted and wins over a quiet NaN in the first slot
    assert_eq!(
        eval_fp(FpOp::Add, FTy::S, 0x7fc0_0001, 0x7f80_0002, 0),
        0x7fc0_0002
    );
    // invalid operation gives the Arm default NaN (positive)
    assert_eq!(
        eval_fp(FpOp::Sub, FTy::S, 0x7f80_0000, 0x7f80_0000, 0),
        0x7fc0_0000
    );
    // fmin of +0 and -0 is -0; fmax is +0
    assert_eq!(eval_fp(FpOp::Min, FTy::S, 0, 0x8000_0000, 0), 0x8000_0000);
    assert_eq!(eval_fp(FpOp::Max, FTy::S, 0x8000_0000, 0, 0), 0);
    // estimates: 1/1.0 and 1/sqrt(1.0) are 0.998046875 (8-bit tables)
    assert_eq!(
        eval_fp(FpOp::RecipEst, FTy::S, f32b(1.0), 0, 0),
        0x3f7f_8000
    );
    assert_eq!(
        eval_fp(FpOp::RSqrtEst, FTy::S, f32b(1.0), 0, 0),
        0x3f7f_8000
    );
    assert_eq!(
        eval_fp(FpOp::RSqrtEst, FTy::S, f32b(-1.0), 0, 0),
        0x7fc0_0000
    );
    assert_eq!(
        eval_fp(FpOp::RecipStep, FTy::S, 0x7f80_0000, 0, 0),
        f32b(2.0)
    );
}
