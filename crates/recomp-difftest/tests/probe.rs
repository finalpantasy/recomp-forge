//! One-function probes for suspected lifter differences (hand-assembled bytes).
//! Run with `-- --ignored --nocapture`; each prints the harness result.

use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function, Image, Program};
use recomp_difftest::build::{compile_dir, find_cc, lift_to_dir};
use recomp_difftest::harness::{Rig, TestOpts};
use recomp_difftest::types::Sel;
use std::path::PathBuf;

const BASE: u64 = 0x401000;
type Blk<'a> = (usize, usize, &'a [(EdgeKind, Option<usize>)]);

fn probe(name: &str, code: &[u8], blocks: &[Blk]) -> Option<recomp_difftest::types::FuncResult> {
    let cc = find_cc()?;
    let mut prog = Program::new(Arch::X86_64, Addr(0), "probe");
    let bl = blocks
        .iter()
        .map(|(s, e, ed)| Block {
            start: Addr(BASE + *s as u64),
            end: Addr(BASE + *e as u64),
            edges: ed.iter().map(|(k, t)| Edge { kind: *k, target: t.map(|t| Addr(BASE + t as u64)) }).collect(),
        })
        .collect();
    prog.functions.push(Function { entry: Addr(BASE), name: None, blocks: bl, jump_tables: vec![], no_return: false });
    let img = Image::from_raw(Arch::X86_64, Addr(BASE), code.to_vec());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("recomp-difftest").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    lift_to_dir(&img, &prog, &dir, 1).unwrap();
    let dll = compile_dir(&dir, &cc, 2).unwrap();
    let mut rig = Rig::new(&img, &dll).unwrap();
    let sel = Sel { entry: BASE, blocks: vec![(BASE, BASE + code.len() as u64)], level: 0, ninsn: 1, mnemonics: vec![] };
    Some(rig.test(&sel, &TestOpts { inputs: 400, seed: 3, limit: 1000 }).unwrap())
}

use EdgeKind::*;

#[test]
#[ignore]
fn comiss_jae() {
    // comiss xmm0,xmm1; jae +3; xor eax,eax; ret; mov eax,1; ret
    let code = [0x0f, 0x2f, 0xc1, 0x73, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3];
    let r = probe("comiss_jae", &code, &[
        (0, 5, &[(CondTaken, Some(8)), (CondFallthrough, Some(5))]),
        (5, 8, &[(Return, None)]),
        (8, 14, &[(Return, None)]),
    ]);
    println!("{:#?}", r);
}

/// jrcxz: rcx == 0 leaves rax unchanged, otherwise rax = 1. Was a lifter gap (rf_unhandled);
/// the lifter models jrcxz/jecxz/loop/loope/loopne now, so both probes must be clean.
#[test]
#[ignore]
fn jrcxz_insn() {
    // jrcxz +5; mov eax,1; ret
    let code = [0xe3, 0x05, 0xb8, 1, 0, 0, 0, 0xc3];
    let r = probe("jrcxz", &code, &[
        (0, 2, &[(CondTaken, Some(7)), (CondFallthrough, Some(2))]),
        (2, 7, &[(Fallthrough, Some(7))]),
        (7, 8, &[(Return, None)]),
    ]);
    let r = r.map(|r| (r.status, r.note));
    println!("{:?}", r);
    if let Some((st, note)) = r {
        assert_eq!(st, recomp_difftest::types::Status::Clean, "{note}");
    }
}

/// loop rel8 (decrement rcx, branch if nonzero).
#[test]
#[ignore]
fn loop_insn() {
    // xor eax,eax; L: inc eax; loop L; ret
    let code = [0x31, 0xc0, 0xff, 0xc0, 0xe2, 0xfc, 0xc3];
    let r = probe("loop", &code, &[
        (0, 2, &[(Fallthrough, Some(2))]),
        (2, 6, &[(CondTaken, Some(2)), (CondFallthrough, Some(6))]),
        (6, 7, &[(Return, None)]),
    ]);
    let r = r.map(|r| (r.status, r.note));
    println!("{:?}", r);
    if let Some((st, note)) = r {
        assert_eq!(st, recomp_difftest::types::Status::Clean, "{note}");
    }
}
