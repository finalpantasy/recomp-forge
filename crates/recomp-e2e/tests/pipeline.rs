//! Whole Switch pipeline on code we compile ourselves:
//! clang AArch64 `.so` -> NSO (recomp-nx from-elf) -> ELF (to-elf, relocs applied) ->
//! `recomp_core::Image` -> recomp-cfg -> Program JSON -> recomp-lift C -> host DLL ->
//! recomp-oracle (Unicorn runs the original AArch64 code, the DLL is the candidate).
//! Skips with a printed note when the clang toolchain is missing.

use recomp_cfg::{analyze, Manifest, Options};
use recomp_core::{Image, Program};
use recomp_lift::{c_backend, lift_program, passes::AbiConfig};
use recomp_nx::elf::{to_elf, ElfOptions};
use recomp_nx::fromelf::{build_nso, FromElfOpts};
use recomp_nx::module::{LoadOpts, Module};
use recomp_oracle::case::{
    hex_encode, Abi, Arch, ArgSpecRaw, Case, CaseFile, CodeSpec, CompareSpec,
};
use recomp_oracle::dll::DllCandidate;
use recomp_oracle::emu::UnicornRef;
use recomp_oracle::{run_diff, Oracle};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Load address of the converted ELF. Low enough that code, the oracle's data/stack regions
/// (0x200000..) and the sentinel fit in one shared memory window.
const BASE: u64 = 0x10000;
const INPUTS: u64 = 2000;

fn int(min: i64, max: i64) -> ArgSpecRaw {
    ArgSpecRaw::Int {
        min: Some(min),
        max: Some(max),
        value: None,
    }
}
fn any() -> ArgSpecRaw {
    ArgSpecRaw::Int {
        min: None,
        max: None,
        value: None,
    }
}
fn buf(size: u64) -> ArgSpecRaw {
    ArgSpecRaw::Buf {
        size,
        region: None,
        addr: None,
        data: None,
        floats: None,
    }
}

/// (symbol, args, number of return registers compared, compare the data region)
fn corpus() -> Vec<(&'static str, Vec<ArgSpecRaw>, usize, bool)> {
    vec![
        ("sum_bytes", vec![buf(64), int(0, 64)], 1, true),
        ("collatz_steps", vec![int(0, 1_000_000_000)], 1, false),
        ("classify", vec![int(-3, 15), any()], 1, false),
        ("mulhi_u", vec![any(), any()], 1, false),
        ("mulhi_s", vec![any(), any()], 1, false),
        ("popcount_swar", vec![any()], 1, false),
        ("mix64", vec![any()], 1, false),
        (
            "clamp",
            vec![any(), int(-1000, 1000), int(-1000, 1000)],
            1,
            false,
        ),
        ("absdiff_max", vec![any(), any(), any()], 1, false),
        ("reverse_buf", vec![buf(64), int(0, 64)], 0, true),
        ("xor_stream", vec![buf(64), int(0, 64), any()], 1, true),
        ("checksum_words", vec![buf(64), int(0, 16)], 1, true),
        ("div_mod", vec![any(), int(0, 1000)], 1, false),
        ("clz_or", vec![any()], 1, false),
        ("find_byte", vec![buf(64), int(0, 64), int(0, 255)], 1, true),
    ]
}

fn clang_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from) {
        return d.join("clang.exe").exists().then_some(d);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .find(|d| d.join("clang.exe").exists() && d.join("x86_64-w64-mingw32-clang.exe").exists())
}

fn run(cmd: &mut Command, what: &str) {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("{what}: cannot start: {e}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Flat bytes of every section with file data, from `BASE` to the image end.
fn flat_image(img: &Image) -> Vec<u8> {
    let end = img
        .sections
        .iter()
        .map(|s| s.vaddr.0 + s.size)
        .max()
        .unwrap();
    let mut v = vec![0u8; (end - BASE) as usize];
    for s in &img.sections {
        if s.vaddr.0 < BASE || s.data.is_empty() {
            continue;
        }
        let o = (s.vaddr.0 - BASE) as usize;
        v[o..o + s.data.len()].copy_from_slice(&s.data);
    }
    v
}

/// The oracle case for one function plus the copy Unicorn runs. The whole image is the
/// case's code (mapped at `BASE`, so ADRP pages and jump tables resolve), and the oracle
/// starts Unicorn at `case.entry()` = the code base. The Unicorn copy therefore sets
/// `code_base` to the function and marks the code region as data, which makes
/// `UnicornRef` reload it from the shared window on every run.
fn cases(
    flat: &[u8],
    entry: u64,
    name: &str,
    args: &[ArgSpecRaw],
    compare: CompareSpec,
) -> (Case, Case) {
    let file = CaseFile {
        name: Some(name.to_string()),
        arch: Arch::Aarch64,
        abi: Abi::Aapcs64,
        instruction_limit: Some(1_000_000),
        timeout_ms: None,
        code: CodeSpec {
            bytes: Some(hex_encode(flat)),
            base: Some(BASE),
            ..Default::default()
        },
        regions: vec![],
        args: args.to_vec(),
        compare,
    };
    let case = Case::from_file(file, Path::new(".")).expect("case");
    let mut at_entry = case.clone();
    let o = (entry - BASE) as usize;
    at_entry.code_base = entry;
    at_entry.code = flat[o..o + 4].to_vec();
    at_entry
        .regions
        .iter_mut()
        .filter(|r| r.name == "code")
        .for_each(|r| r.exec = false);
    (case, at_entry)
}
#[test]
fn switch_pipeline_matches_unicorn() {
    let Some(cdir) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); skipping the end-to-end test");
        return;
    };
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join("recomp-e2e");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/corpus.c");

    // 1. AArch64 shared object.
    let so = work.join("corpus.so");
    run(
        Command::new(cdir.join("clang.exe"))
            .args([
                "--target=aarch64-linux-gnu",
                "-O2",
                "-mgeneral-regs-only",
                "-fno-vectorize",
                "-fno-slp-vectorize",
            ])
            .args(["-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-o"])
            .arg(&so)
            .arg(&src),
        "clang (aarch64)",
    );

    // 2. ELF -> NSO -> ELF -> Image -> CFG -> Program JSON -> lifted C.
    let nso = build_nso(
        &std::fs::read(&so).unwrap(),
        &FromElfOpts { compress: true },
    )
    .expect("from-elf");
    std::fs::write(work.join("corpus.nso"), &nso).unwrap();
    let module = Module::from_bytes(&nso, LoadOpts::default()).expect("NSO parses");
    let elf = to_elf(
        &module,
        &ElfOptions {
            base: BASE,
            apply_relocs: true,
        },
    )
    .expect("to-elf");
    std::fs::write(work.join("corpus.elf"), &elf.bytes).unwrap();
    let img = Image::parse(&elf.bytes).expect("converted ELF parses");
    let (prog, _) = analyze(&img, &Manifest::default(), &Options::default());
    let json = prog.to_json();
    std::fs::write(work.join("program.json"), &json).unwrap();
    let prog = Program::from_json(&json).expect("Program JSON round-trips");

    let corpus = corpus();
    let mut entries = BTreeMap::new(); // name -> entry
    for (name, ..) in &corpus {
        let sym = img
            .symbols
            .iter()
            .find(|s| s.name == *name)
            .unwrap_or_else(|| panic!("symbol {name} missing after NSO round trip"));
        entries.insert(*name, sym.addr.0);
    }
    let abi = AbiConfig::default();
    let mut funcs = Vec::new();
    let mut insns = BTreeMap::new();
    for (name, ..) in &corpus {
        let e = entries[name];
        let (mut f, st) = lift_program(&img, &prog, &[e], true, &abi)
            .unwrap_or_else(|err| panic!("lift {name}: {err}"));
        assert_eq!(st.unhandled, 0, "{name}: unhandled instructions");
        insns.insert(*name, st.insns);
        funcs.append(&mut f);
    }
    let unit = c_backend::emit_unit(&funcs);
    let lifted_names: BTreeMap<u64, String> = funcs
        .iter()
        .map(|f| (f.entry_addr, f.name.clone()))
        .collect();
    std::fs::write(work.join("lifted.c"), &unit).unwrap();
    std::fs::write(work.join("recomp_rt.h"), c_backend::RUNTIME_HEADER).unwrap();
    std::fs::write(
        work.join("stubs.c"),
        r#"#include <stdio.h>
#include <stdlib.h>
#include "recomp_rt.h"
void rf_dispatch(GuestRegsA64 *r, GuestMem *m, uint64_t target) {
    (void)m;
    fprintf(stderr, "rf_dispatch: unexpected call to 0x%llx (lr 0x%llx)\n", (unsigned long long)target, (unsigned long long)r->x[30]);
    abort();
}
void rf_unhandled(GuestRegsA64 *r, GuestMem *m, uint64_t addr, uint32_t word) {
    (void)r; (void)m;
    fprintf(stderr, "rf_unhandled: 0x%08x at 0x%llx\n", word, (unsigned long long)addr);
    abort();
}
"#,
    )
    .unwrap();

    // 3. Host DLL.
    let dll = work.join("lifted.dll");
    run(
        Command::new(cdir.join("x86_64-w64-mingw32-clang.exe"))
            .args(["-O2", "-shared", "-o"])
            .arg(&dll)
            .arg(work.join("lifted.c"))
            .arg(work.join("stubs.c"))
            .arg("-I")
            .arg(&work),
        "clang (host DLL)",
    );

    // 4. Oracle per function.
    let flat = flat_image(&img);
    let mut rows = Vec::new();
    let mut failed = Vec::new();
    for (i, (name, args, ret, mem)) in corpus.iter().enumerate() {
        let e = entries[name];
        // pc is not compared: lifted code returns to its C caller without writing r->pc.
        let compare = CompareSpec {
            ret: *ret,
            callee_saved: true,
            flags: false,
            pc: false,
            vret: 0,
            regions: if *mem { vec!["data".into()] } else { vec![] },
        };
        let (case, at_entry) = cases(&flat, e, name, args, compare);
        let uref = UnicornRef::new(&at_entry).expect("unicorn");
        let mut oracle = Oracle::new(&case, Box::new(uref));
        let mut cand = DllCandidate::load(&dll, &lifted_names[&e]).expect("DLL symbol");
        let rep = run_diff(&mut oracle, &mut cand, INPUTS, 0xE2E0 + i as u64);
        let f = prog
            .function(recomp_core::Addr(e))
            .expect("function in program");
        let ok = rep.first_failure.is_none() && rep.skipped == 0;
        let result = if rep.first_failure.is_some() {
            "MISMATCH".to_string()
        } else if rep.skipped > 0 {
            format!("{} skipped", rep.skipped)
        } else {
            "0 mismatches".to_string()
        };
        rows.push((
            name.to_string(),
            insns[name],
            f.blocks.len(),
            rep.iterations,
            result,
        ));
        if !ok {
            if let Some(m) = &rep.minimal {
                eprintln!(
                    "=== {name}: shrunk failing input {}\n{:#?}",
                    m.input, m.mismatch
                );
                if let Some(t) = &rep.minimal_case_toml {
                    eprintln!("--- case TOML\n{t}");
                }
            }
            let mut c = String::new();
            let fi = funcs.iter().find(|f| f.entry_addr == e).unwrap();
            c_backend::emit_function(fi, &lifted_names, &mut c);
            eprintln!("--- lifted C of {name}\n{c}");
            failed.push(name.to_string());
        }
    }

    let mut table = String::from(
        "| function | guest instructions | blocks | inputs | result |\n|---|---:|---:|---:|---|\n",
    );
    for (n, ins, b, it, r) in &rows {
        table += &format!("| {n} | {ins} | {b} | {it} | {r} |\n");
    }
    println!("\n{table}");

    // Negative control: the oracle must catch a wrong candidate. Check mulhi_u's case
    // against the lifted mulhi_s (differs whenever an operand has its top bit set).
    let (_, args, ..) = corpus.iter().find(|c| c.0 == "mulhi_u").unwrap();
    let e = entries["mulhi_u"];
    let (case, at_entry) = cases(
        &flat,
        e,
        "control",
        args,
        CompareSpec {
            pc: false,
            ..Default::default()
        },
    );
    let mut oracle = Oracle::new(
        &case,
        Box::new(UnicornRef::new(&at_entry).expect("unicorn")),
    );
    let mut wrong =
        DllCandidate::load(&dll, &lifted_names[&entries["mulhi_s"]]).expect("DLL symbol");
    let rep = run_diff(&mut oracle, &mut wrong, INPUTS, 1);
    let m = rep
        .minimal
        .expect("negative control: the oracle missed a wrong candidate");
    println!("negative control (mulhi_u checked against lifted mulhi_s): caught after {} inputs, shrunk to {}", rep.iterations, m.input);
    assert!(
        failed.is_empty(),
        "functions with mismatches or skipped inputs: {failed:?}"
    );
}
