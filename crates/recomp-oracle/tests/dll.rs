//! DLL adapter end to end: hand-written C (the lifter's C ABI) against Unicorn running
//! hand-assembled AArch64 code.
#![cfg(feature = "unicorn")]

use recomp_oracle::case::Case;
use recomp_oracle::dll::DllCandidate;
use recomp_oracle::emu::UnicornRef;
use recomp_oracle::fixtures::*;
use recomp_oracle::{run_diff, Oracle};
use std::path::{Path, PathBuf};
use std::process::Command;

/// `RECOMP_CLANG_DIR` first, then PATH; None when `name` is not installed.
fn find_tool(name: &str) -> Option<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("RECOMP_CLANG_DIR").map(std::path::PathBuf::from).into_iter().collect();
    if let Some(p) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&p));
    }
    dirs.iter().flat_map(|d| [d.join(format!("{name}.exe")), d.join(name)]).find(|p| p.is_file())
}

const C_SRC: &str = r#"
#include <stdint.h>
typedef struct { uint64_t x[31]; uint64_t sp; uint64_t pc; uint64_t nzcv; } GuestRegsA64;
typedef struct { uint8_t *base; uint64_t guest_base; uint64_t size; } GuestMem;
#define HOST(m, g) ((m)->base + ((g) - (m)->guest_base))
#ifndef LIMIT
#define LIMIT 0xffffffffu
#endif
/* sum of an n-byte buffer; x0 = pointer, x1 = n */
void sum_buf(void *regs, GuestMem *m) {
    GuestRegsA64 *r = regs;
    const uint8_t *p = HOST(m, r->x[0]);
    uint64_t n = r->x[1], s = 0;
#ifdef BUG
    if (n >= LIMIT && n > 0) n--; /* off by one at the buffer end */
#endif
    for (uint64_t i = 0; i < n; i++) s += p[i];
    r->x[0] = s;
    r->pc = r->x[30];
}
/* signed max via CSEL */
void max2(void *regs, GuestMem *m) {
    GuestRegsA64 *r = regs;
    (void)m;
    int64_t a = (int64_t)r->x[0], b = (int64_t)r->x[1];
    r->x[0] = (uint64_t)(a > b ? a : b);
    r->pc = r->x[30];
}
"#;

fn out_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.parent().unwrap().to_path_buf()
}

fn build(name: &str, defs: &[&str]) -> Option<PathBuf> {
    let Some(clang) = find_tool("x86_64-w64-mingw32-clang") else {
        eprintln!("NOTE: x86_64-w64-mingw32-clang not found (set RECOMP_CLANG_DIR or put it on PATH); DLL test skipped");
        return None;
    };
    let dir = out_dir();
    let src = dir.join("cand_src.c");
    std::fs::write(&src, C_SRC).unwrap();
    let dll = dir.join(name);
    let mut cmd = Command::new(&clang);
    cmd.args(["-O2", "-shared", "-o"]).arg(&dll).arg(&src);
    for d in defs {
        cmd.arg(d);
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "clang failed: {}", String::from_utf8_lossy(&out.stderr));
    Some(dll)
}

fn a64_case(code: &str, args: &str) -> Case {
    Case::from_toml(&case_toml("aarch64", "aapcs64", code, args, "\"data\""), Path::new(".")).unwrap()
}

#[test]
fn dll_correct_passes_and_off_by_one_is_caught() {
    let Some(good) = build("cand.dll", &[]) else { return };
    let bad = build("cand_bug.dll", &["-DBUG", "-DLIMIT=10"]).unwrap();

    // sum
    let c = a64_case(A64_SUM, ARGS_BUF);
    let mut o = Oracle::new(&c, Box::new(UnicornRef::new(&c).unwrap()));
    let mut g = DllCandidate::load(&good, "sum_buf").unwrap();
    let r = run_diff(&mut o, &mut g, 5000, 1);
    assert!(r.first_failure.is_none(), "correct DLL failed: {:?}", r.first_failure);
    assert_eq!(r.iterations, 5000);
    let mut b = DllCandidate::load(&bad, "sum_buf").unwrap();
    let r = run_diff(&mut o, &mut b, 5000, 1);
    let small = r.minimal.expect("off-by-one DLL was not caught");
    assert!(small.input.starts_with("buf[64]=0000000000"), "buffer not shrunk: {}", small.input);
    assert!(small.input.ends_with("10 (0xa)"), "{}", small.input);
    let toml = r.minimal_case_toml.unwrap();
    assert!(Case::from_toml(&toml, Path::new(".")).is_ok());
    eprintln!("minimal case:\n{toml}");

    // max via CSEL
    let c = a64_case(A64_MAX, ARGS_TWO);
    let mut o = Oracle::new(&c, Box::new(UnicornRef::new(&c).unwrap()));
    let mut g = DllCandidate::load(&good, "max2").unwrap();
    let r = run_diff(&mut o, &mut g, 5000, 2);
    assert!(r.first_failure.is_none(), "correct max2 failed: {:?}", r.first_failure);
}
