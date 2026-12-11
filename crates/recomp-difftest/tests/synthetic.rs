//! Synthetic functions (hand-assembled bytes, no game data): a correct lift comes out clean and a
//! deliberately broken lift is reported with an attributed instruction.

use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function, Image, Program};
use recomp_difftest::build::{clift_to_dir, compile_dir, find_cc, lift_to_dir};
use recomp_difftest::harness::{Rig, TestOpts};
use recomp_difftest::types::{Sel, Status};
use std::path::PathBuf;

const BASE: u64 = 0x401000;

/// (name, bytes) laid out back to back, each starting on a 16-byte boundary.
fn funcs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        // lea eax,[rdi+rsi]; ret
        ("lea_add", vec![0x8d, 0x04, 0x37, 0xc3]),
        // mov eax,edi; imul eax,esi; add eax,5; ret
        ("mul_add5", vec![0x89, 0xf8, 0x0f, 0xaf, 0xc6, 0x83, 0xc0, 0x05, 0xc3]),
        // mov eax,[rdi]; add eax,esi; mov [rdi+4],eax; ret
        ("mem_rw", vec![0x8b, 0x07, 0x01, 0xf0, 0x89, 0x47, 0x04, 0xc3]),
        // mov eax,edi; cmp eax,esi; jge +2; mov eax,esi; ret   (signed max)
        ("smax", vec![0x89, 0xf8, 0x39, 0xf0, 0x7d, 0x02, 0x89, 0xf0, 0xc3]),
        // popcnt rax,rdi; ret
        ("popcnt", vec![0xf3, 0x48, 0x0f, 0xb8, 0xc7, 0xc3]),
        // addsd xmm0,xmm1; ret
        ("addsd", vec![0xf2, 0x0f, 0x58, 0xc1, 0xc3]),
    ]
}

/// Image, program (one block per straight-line run, hand-built) and selection entries.
fn world() -> (Image, Program, Vec<Sel>) {
    let mut code = vec![];
    let mut prog = Program::new(Arch::X86_64, Addr(0), "synthetic");
    let mut sels = vec![];
    for (_, b) in funcs() {
        while code.len() % 16 != 0 {
            code.push(0xcc);
        }
        let start = BASE + code.len() as u64;
        let end = start + b.len() as u64;
        code.extend_from_slice(&b);
        // Split blocks at the branch of `smax` so the CFG matches the code.
        let mut blocks = vec![];
        if b == funcs()[3].1 {
            let (a, c, d) = (start, start + 6, start + 8);
            blocks.push(Block { start: Addr(a), end: Addr(c), edges: vec![Edge { kind: EdgeKind::CondTaken, target: Some(Addr(d)) }, Edge { kind: EdgeKind::CondFallthrough, target: Some(Addr(c)) }] });
            blocks.push(Block { start: Addr(c), end: Addr(d), edges: vec![Edge { kind: EdgeKind::Fallthrough, target: Some(Addr(d)) }] });
            blocks.push(Block { start: Addr(d), end: Addr(end), edges: vec![Edge { kind: EdgeKind::Return, target: None }] });
        } else {
            blocks.push(Block { start: Addr(start), end: Addr(end), edges: vec![Edge { kind: EdgeKind::Return, target: None }] });
        }
        prog.functions.push(Function { entry: Addr(start), name: None, blocks, jump_tables: vec![], no_return: false });
        sels.push(Sel { entry: start, blocks: vec![(start, end)], level: 0, ninsn: 4, mnemonics: vec![] });
    }
    (Image::from_raw(Arch::X86_64, Addr(BASE), code), prog, sels)
}

fn work_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("recomp-difftest").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn correct_lift_is_clean_and_broken_lift_is_caught() {
    let Some(cc) = find_cc() else {
        eprintln!("NOTE: no mingw clang (set RECOMP_CLANG_DIR); skipping");
        return;
    };
    let (img, prog, sels) = world();
    let opts = TestOpts { inputs: 40, seed: 7, limit: 10_000 };

    // Good lift.
    let good = work_dir("good");
    lift_to_dir(&img, &prog, &good, 2).unwrap();
    let dll = compile_dir(&good, &cc, 2).unwrap();
    let mut rig = Rig::new(&img, &dll).unwrap();
    for (s, (name, _)) in sels.iter().zip(funcs()) {
        let r = rig.test(s, &opts).unwrap();
        assert_eq!(r.status, Status::Clean, "{name}: {:?}", r);
        assert!(r.runs >= 30, "{name}: only {} runs", r.runs);
    }
    drop(rig);

    // Broken lift: the +5 of `mul_add5` becomes +6 in the emitted C.
    let bad = work_dir("bad");
    lift_to_dir(&img, &prog, &bad, 1).unwrap();
    let mut patched = 0;
    for e in std::fs::read_dir(&bad).unwrap() {
        let p = e.unwrap().path();
        if p.file_name().unwrap().to_string_lossy().starts_with("unit_") {
            let t = std::fs::read_to_string(&p).unwrap();
            if t.contains("+ 5ull") {
                std::fs::write(&p, t.replacen("+ 5ull", "+ 6ull", 1)).unwrap();
                patched += 1;
            }
        }
    }
    assert_eq!(patched, 1, "expected to patch exactly one unit");
    let dll = compile_dir(&bad, &cc, 2).unwrap();
    let mut rig = Rig::new(&img, &dll).unwrap();
    let r = rig.test(&sels[1], &opts).unwrap();
    assert_eq!(r.status, Status::Mismatch, "{r:?}");
    assert_eq!(r.tier(), 1);
    assert!(r.diffs.iter().any(|d| d.loc == "rax"), "{:?}", r.diffs);
    let s = r.suspect.as_ref().unwrap_or_else(|| panic!("not attributed: {r:?}"));
    assert_eq!(s.mnemonic, "add", "{s:?}");
    assert_eq!(s.addr, sels[1].entry + 5);
    // The untouched functions in the same DLL stay clean.
    for i in [0usize, 2, 3, 4, 5] {
        assert_eq!(rig.test(&sels[i], &opts).unwrap().status, Status::Clean, "function {i}");
    }
}

#[test]
fn clift_backend_is_clean_on_the_same_functions() {
    let Some(cc) = find_cc() else {
        eprintln!("NOTE: no mingw clang (set RECOMP_CLANG_DIR); skipping");
        return;
    };
    let (img, prog, sels) = world();
    let opts = TestOpts { inputs: 40, seed: 7, limit: 10_000 };
    let dir = work_dir("clift");
    clift_to_dir(&img, &prog, &dir, 2, 2).unwrap();
    let dll = compile_dir(&dir, &cc, 2).unwrap();
    let mut rig = Rig::new(&img, &dll).unwrap();
    for (s, (name, _)) in sels.iter().zip(funcs()) {
        let r = rig.test(s, &opts).unwrap();
        assert_eq!(r.status, Status::Clean, "{name}: {:?}", r);
        assert!(r.runs >= 30, "{name}: only {} runs", r.runs);
    }
}
