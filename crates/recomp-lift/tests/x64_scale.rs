//! Whole-game scaling features of the x86-64 C backend: cost-balanced shards, isolated big
//! functions, hidden symbols with a generated dispatch table, FS/GS segment bases and CPUID as
//! runtime hooks. The toolchain tests skip with a note when mingw clang or the oracle binary is
//! missing (same lookup as tests/x64_oracle.rs).
use recomp_cfg::{analyze, Manifest, Options};
use recomp_core::{Addr, Arch, Block, Function, Image};
use recomp_lift::c_backend::{self, balance, compile_cost, Exports, ShardOpts};
use recomp_lift::passes::optimize;
use recomp_lift::x64;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn clang_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR") {
        return PathBuf::from(d);
    }
    std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p).find(|d| {
                d.join("x86_64-w64-mingw32-clang.exe").exists()
                    || d.join("x86_64-w64-mingw32-clang").exists()
            })
        })
        .unwrap_or_default()
}

fn clang() -> Option<PathBuf> {
    let cc = clang_dir().join(if cfg!(windows) {
        "x86_64-w64-mingw32-clang.exe"
    } else {
        "x86_64-w64-mingw32-clang"
    });
    cc.exists().then_some(cc)
}

fn oracle_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RECOMP_ORACLE") {
        let p = PathBuf::from(p);
        return p.exists().then_some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let p = exe.parent()?.parent()?.join(if cfg!(windows) {
        "recomp-oracle.exe"
    } else {
        "recomp-oracle"
    });
    p.exists().then_some(p)
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Lift `code` (at `base`) as one single-block function.
fn lift_bytes(base: u64, code: &[u8]) -> recomp_lift::ir::Func {
    let img = Image::from_raw(Arch::X86_64, Addr(base), code.to_vec());
    let f = Function {
        entry: Addr(base),
        name: None,
        blocks: vec![Block {
            start: Addr(base),
            end: Addr(base + code.len() as u64),
            edges: vec![],
        }],
        jump_tables: vec![],
        no_return: false,
    };
    let l = x64::lift_function(&img, &f);
    assert_eq!(l.unhandled, 0, "unhandled instructions in {base:#x}");
    let mut func = l.func;
    optimize(&mut func, &x64::win64_abi(false));
    func
}

#[test]
fn balance_is_even_and_cost_is_superlinear() {
    // Cost: one 10,000-line function costs more than 10 functions of 1,000 lines.
    assert!(compile_cost(10_000) > 10.0 * compile_cost(1_000));
    // 500 pseudo-random items into 20 bins: LPT keeps the heaviest bin within 4/3 of the mean
    // plus the largest item (the classic bound), in practice far tighter.
    let mut x = 12345u64;
    let costs: Vec<f64> = (0..500)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            compile_cost(((x >> 40) % 400) as usize + 1)
        })
        .collect();
    let bins = balance(&costs, 20);
    assert_eq!(
        bins.iter().map(|b| b.len()).sum::<usize>(),
        500,
        "every item placed once"
    );
    let load: Vec<f64> = bins
        .iter()
        .map(|b| b.iter().map(|&i| costs[i]).sum())
        .collect();
    let mean = costs.iter().sum::<f64>() / 20.0;
    let max = load.iter().cloned().fold(0.0, f64::max);
    let item = costs.iter().cloned().fold(0.0, f64::max);
    assert!(
        max <= mean + item,
        "heaviest bin {max} vs mean {mean} + largest item {item}"
    );
    assert!(
        max <= mean * 1.02,
        "LPT is within 2% of the mean here: {max} vs {mean}"
    );
    // Deterministic.
    assert_eq!(bins, balance(&costs, 20));
}

#[test]
fn big_functions_get_their_own_unit_and_symbols_are_hidden() {
    let mut funcs = vec![];
    // 40 small functions: add rax, rcx x (5 + i), ret.
    for i in 0..40u64 {
        let mut code = vec![];
        for _ in 0..(5 + i) {
            code.extend_from_slice(&[0x48, 0x01, 0xc8]);
        }
        code.push(0xc3);
        funcs.push(lift_bytes(0x1000 + i * 0x1000, &code));
    }
    // One big function: 600 adds.
    let mut big = vec![];
    for _ in 0..600 {
        big.extend_from_slice(&[0x48, 0x01, 0xc8]);
    }
    big.push(0xc3);
    funcs.push(lift_bytes(0x80000, &big));
    let big_name = funcs.last().unwrap().name.clone();
    let big_lines = c_backend::emit_unit_x64(&funcs[40..]).lines().count();
    let opts = ShardOpts {
        shards: 6,
        big_fn_lines: big_lines.min(1000),
        big_fn_optnone: true,
        exports: Exports::Only(BTreeSet::from([0x1000u64])),
    };
    let s = c_backend::emit_sharded_x64_opts(&funcs, &opts);
    let bigs: Vec<usize> = (0..s.info.len()).filter(|&i| s.info[i].big).collect();
    assert_eq!(
        bigs.len(),
        1,
        "exactly the 600-add function is big: {:?}",
        s.info
    );
    assert_eq!(s.info[bigs[0]].funcs, 1);
    assert!(s.units[bigs[0]].contains(&format!("void {big_name}(")));
    assert!(
        s.protos
            .contains(&format!("RF_HIDDEN RF_OPTNONE void {big_name}(")),
        "big function: hidden and optnone"
    );
    assert!(s.protos.contains("RF_EXPORT void f_1000("), "chosen export");
    assert!(
        s.protos.contains("RF_HIDDEN void f_2000("),
        "everything else hidden"
    );
    assert_eq!(s.protos.matches("RF_EXPORT void").count(), 1);
    // The others are balanced: heaviest small unit within 1.5x of the lightest.
    let small: Vec<f64> = s.info.iter().filter(|u| !u.big).map(|u| u.cost).collect();
    let (lo, hi) = (
        small.iter().cloned().fold(f64::MAX, f64::min),
        small.iter().cloned().fold(0.0, f64::max),
    );
    assert!(hi <= lo * 1.5, "small units unbalanced: {small:?}");
    assert_eq!(
        s.units.len(),
        7,
        "6 shards plus the big function's own unit"
    );
    // Every function is in exactly one unit, and the dispatch table lists all 41, sorted.
    let total: usize = s
        .units
        .iter()
        .map(|u| u.matches("/* guest function 0x").count())
        .sum();
    assert_eq!(total, 41);
    let addrs: Vec<u64> = s
        .dispatch
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("{0x")?
                .split("ull")
                .next()
                .and_then(|h| u64::from_str_radix(h, 16).ok())
        })
        .collect();
    assert_eq!(addrs.len(), 41);
    assert!(
        addrs.windows(2).all(|w| w[0] < w[1]),
        "dispatch table sorted"
    );
    assert!(s.dispatch.contains("RF_EXPORT RfFn rf_lookup("));
}

/// FS/GS-prefixed moves read the base from `rf_seg_base`, and CPUID calls `rf_cpuid`.
#[test]
fn segment_moves_and_cpuid_use_runtime_hooks() {
    let code: Vec<u8> = [
        &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x58, 0, 0, 0][..], // mov rax, gs:[0x58]
        &[0x64, 0x48, 0x8b, 0x0a],                          // mov rcx, fs:[rdx]
        &[0x65, 0x48, 0x89, 0x04, 0x25, 0x10, 0, 0, 0],     // mov gs:[0x10], rax
        &[0x65, 0x48, 0x89, 0x0c, 0x25, 0x18, 0, 0, 0],     // mov gs:[0x18], rcx
        &[0xb8, 1, 0, 0, 0],                                // mov eax, 1
        &[0x0f, 0xa2],                                      // cpuid
        &[0x65, 0x48, 0x89, 0x1c, 0x25, 0x20, 0, 0, 0],     // mov gs:[0x20], rbx
        &[0x48, 0x8d, 0x72, 0x08],                          // lea rsi, [rdx+8]
        &[0xc3],
    ]
    .concat();
    let f = lift_bytes(0x140001000, &code);
    let text = c_backend::emit_unit_x64(&[f.clone()]);
    assert!(
        text.contains("rf_seg_base(r, 0)") && text.contains("rf_seg_base(r, 1)"),
        "{text}"
    );
    assert!(text.contains("rf_cpuid(r)"), "{text}");
    assert!(!text.contains("rf_unhandled"), "{text}");
    let Some(cc) = clang() else {
        eprintln!("NOTE: no x86_64-w64-mingw32-clang (set RECOMP_CLANG_DIR); skipping the segment-mov run");
        return;
    };
    let dir = scratch("x64_scale_seg");
    std::fs::write(dir.join("recomp_rt.h"), c_backend::runtime_header_x64()).unwrap();
    std::fs::write(dir.join("lifted.c"), c_backend::emit_unit_x64(&[f.clone()])).unwrap();
    let main_c = format!(
        r#"#include "recomp_rt.h"
#include <stdio.h>
#include <string.h>
void f_140001000(GuestRegsX64 *r, GuestMem *m);
/* Stub runtime: FS base 0x1000, GS base 0x2000; cpuid sets rax += 0x100, rbx = 0xB. */
uint64_t rf_seg_base(GuestRegsX64 *r, int seg) {{ (void)r; return seg == 0 ? 0x1000 : 0x2000; }}
void rf_cpuid(GuestRegsX64 *r) {{ r->gpr[0] += 0x100; r->gpr[3] = 0xB; r->gpr[1] = 0xC; r->gpr[2] = 0xD; }}
void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t t) {{ (void)r; (void)m; (void)t; }}
void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t a, uint32_t w) {{ (void)r; (void)m; (void)a; (void)w; }}
int main(void) {{
    static uint8_t mem[0x4000];
    GuestMem m = {{ mem, 0, sizeof mem }};
    GuestRegsX64 r; memset(&r, 0, sizeof r);
    uint64_t gs58 = 0x1122334455667788ull, fs40 = 0xAABBull;
    memcpy(mem + 0x2058, &gs58, 8); memcpy(mem + 0x1040, &fs40, 8);
    r.gpr[2] = 0x40; r.gpr[4] = 0x3f00;
    f_140001000(&r, &m);
    uint64_t a, b, c;
    memcpy(&a, mem + 0x2010, 8); memcpy(&b, mem + 0x2018, 8); memcpy(&c, mem + 0x2020, 8);
    printf("%llx %llx %llx rax=%llx rsi=%llx\n", (unsigned long long)a, (unsigned long long)b, (unsigned long long)c, (unsigned long long)r.gpr[0], (unsigned long long)r.gpr[6]);
    return !(a == gs58 && b == fs40 && c == 0xB && r.gpr[0] == 0x101 && r.gpr[6] == 0x15);
}}
"#
    );
    std::fs::write(dir.join("main.c"), main_c).unwrap();
    let exe = dir.join("seg.exe");
    let out = Command::new(&cc)
        .args(["-O1", "-Wall", "-Werror", "-o"])
        .arg(&exe)
        .args(["lifted.c", "main.c"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert!(
        run.status.success(),
        "segment run failed: {}",
        String::from_utf8_lossy(&run.stdout)
    );
}

// ---------------------------------------------------------------------------------------------
// Multi-unit oracle: the corpus and case list of tests/x64_oracle.rs, read from its source text.

const ORACLE_SRC: &str = include_str!("x64_oracle.rs");

fn corpus_c() -> &'static str {
    let a = ORACLE_SRC
        .find("const CORPUS_C: &str = r#\"")
        .expect("corpus")
        + "const CORPUS_C: &str = r#\"".len();
    let b = a + ORACLE_SRC[a..].find("\"#;").unwrap();
    &ORACLE_SRC[a..b]
}

const I: &str = "[[arg]]\nkind = \"int\"\n";

/// One args term of the oracle case list: `I`, `iN`, `buf(N)`, `int(a, b)`.
fn arg_term(t: &str) -> Option<String> {
    let t = t
        .trim()
        .trim_start_matches('&')
        .trim_end_matches(".clone()")
        .trim_end_matches(".into()");
    if t == "I" {
        return Some(I.into());
    }
    if let Some(n) = t.strip_prefix('i').and_then(|n| n.parse::<usize>().ok()) {
        return Some(I.repeat(n));
    }
    if let Some(n) = t.strip_prefix("buf(").and_then(|n| n.strip_suffix(')')) {
        return Some(format!(
            "[[arg]]\nkind = \"buf\"\nsize = {}\n",
            n.trim().parse::<u32>().ok()?
        ));
    }
    if let Some(n) = t.strip_prefix("int(").and_then(|n| n.strip_suffix(')')) {
        let (lo, hi) = n.split_once(',')?;
        return Some(format!(
            "[[arg]]\nkind = \"int\"\nmin = {}\nmax = {}\n",
            lo.trim().parse::<i64>().ok()?,
            hi.trim().parse::<i64>().ok()?
        ));
    }
    None
}

/// (name, args TOML, ret count) for every case line of `fn cases()` that this parser understands.
fn oracle_cases() -> Vec<(String, String, usize)> {
    let start = ORACLE_SRC.find("fn cases()").expect("cases()");
    let body = &ORACLE_SRC[start..];
    let end = body.find("\n}\n").unwrap();
    let mut v = vec![];
    for line in body[..end].lines() {
        let Some(l) = line
            .trim()
            .strip_prefix("(\"")
            .and_then(|l| l.strip_suffix("),"))
        else {
            continue;
        };
        let Some((name, rest)) = l.split_once('"') else {
            continue;
        };
        let rest = rest.trim_start_matches(", ");
        let parts: Vec<&str> = rest.rsplitn(3, ',').collect();
        if parts.len() != 3 {
            continue;
        }
        let Ok(ret) = parts[1].trim().parse::<usize>() else {
            continue;
        };
        let args: Option<String> = parts[2].split('+').map(arg_term).collect();
        if let Some(args) = args {
            v.push((name.to_string(), args, ret));
        }
    }
    v
}

fn flat_from(img: &Image, from: u64) -> Vec<u8> {
    let end = img
        .sections
        .iter()
        .map(|s| s.vaddr.0 + s.size)
        .max()
        .unwrap();
    let mut out = vec![0u8; (end - from) as usize];
    for s in &img.sections {
        let (lo, hi) = (
            s.vaddr.0.max(from),
            (s.vaddr.0 + s.data.len() as u64).min(end),
        );
        if lo < hi {
            out[(lo - from) as usize..(hi - from) as usize]
                .copy_from_slice(&s.data[(lo - s.vaddr.0) as usize..(hi - s.vaddr.0) as usize]);
        }
    }
    out
}

fn run_ok(cmd: &mut Command, what: &str) {
    let o = cmd.output().unwrap();
    assert!(
        o.status.success(),
        "{what} failed:\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn multi_unit_hidden_build_links_with_chosen_exports_and_matches_unicorn() {
    let Some(cc) = clang() else {
        eprintln!("NOTE: no x86_64-w64-mingw32-clang (set RECOMP_CLANG_DIR); skipping the multi-unit oracle test");
        return;
    };
    let Some(oracle) = oracle_exe() else {
        eprintln!("NOTE: recomp-oracle binary not found (set RECOMP_ORACLE); skipping the multi-unit oracle test");
        return;
    };
    let dir = scratch("x64_scale_oracle");
    std::fs::write(dir.join("corpus.c"), corpus_c()).unwrap();
    let guest = dir.join("corpus.dll");
    run_ok(
        Command::new(&cc)
            .args([
                "-O2",
                "-mgeneral-regs-only",
                "-fno-vectorize",
                "-fno-slp-vectorize",
                "-falign-functions=4096",
                "-ffreestanding",
                "-nostdlib",
                "-shared",
                "-fuse-ld=lld",
                "-Wl,--image-base=0x230000",
                "-o",
            ])
            .arg(&guest)
            .arg(dir.join("corpus.c")),
        "guest build",
    );
    let data = std::fs::read(&guest).unwrap();
    let img = Image::parse(&data).expect("PE parses");
    let exports: Vec<(String, u64)> = {
        use object::Object;
        let obj = object::File::parse(&*data).unwrap();
        obj.exports()
            .unwrap()
            .iter()
            .map(|e| (String::from_utf8_lossy(e.name()).to_string(), e.address()))
            .collect()
    };
    let (prog, _) = analyze(&img, &Manifest::default(), &Options::default());
    let abi = x64::win64_abi(false);
    let cases = oracle_cases();
    assert!(
        cases.len() >= 30,
        "parsed only {} oracle cases",
        cases.len()
    );
    let mut funcs = vec![];
    let mut wrappers = String::from(
        "#include \"protos.h\"\n\
         void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t t) { (void)m; (void)t; r->rip = 0xd15ull; }\n\
         void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t a, uint32_t w) { (void)m; (void)a; (void)w; r->gpr[0] ^= 0xbadull; }\n\
         uint64_t rf_seg_base(GuestRegsX64 *r, int s) { (void)r; (void)s; return 0; }\n\
         void rf_cpuid(GuestRegsX64 *r) { (void)r; }\n",
    );
    let mut chosen = None;
    for (name, args, ret) in &cases {
        let entry = exports
            .iter()
            .find(|e| &e.0 == name)
            .unwrap_or_else(|| panic!("{name} not exported"))
            .1;
        let f = prog
            .function(Addr(entry))
            .unwrap_or_else(|| panic!("no function {name}"));
        let l = x64::lift_function(&img, f);
        assert_eq!(l.unhandled, 0, "{name}");
        let mut opt = l.func.clone();
        optimize(&mut opt, &abi);
        // Wrappers reach the lifted code only through the dispatch table: the lifted functions
        // stay hidden. The first case is also exported by name, to check --export.
        wrappers += &format!(
            "__declspec(dllexport) void w_{name}(GuestRegsX64 *r, GuestMem *m) {{ rf_lookup(0x{entry:x}ull)(r, m); }}\n"
        );
        if chosen.is_none() {
            chosen = Some((opt.name.clone(), entry));
        }
        let hex: String = flat_from(&img, entry)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let regions = if args.contains("\"buf\"") {
            "[\"data\"]"
        } else {
            "[]"
        };
        std::fs::write(
            dir.join(format!("{name}.toml")),
            format!("arch = \"x86_64\"\nabi = \"win64\"\n[code]\nbytes = \"{hex}\"\nbase = {entry}\n{args}[compare]\nret = {ret}\nflags = false\nregions = {regions}\n"),
        )
        .unwrap();
        funcs.push(opt);
    }
    let (chosen_name, chosen_entry) = chosen.unwrap();
    let opts = ShardOpts {
        shards: 5,
        big_fn_lines: 150,
        big_fn_optnone: true,
        exports: Exports::Only(BTreeSet::from([chosen_entry])),
    };
    let s = c_backend::emit_sharded_x64_opts(&funcs, &opts);
    assert!(s.units.len() > 1, "multi-unit");
    std::fs::write(dir.join("recomp_rt.h"), c_backend::runtime_header_x64()).unwrap();
    std::fs::write(dir.join("protos.h"), &s.protos).unwrap();
    std::fs::write(dir.join("dispatch.c"), &s.dispatch).unwrap();
    std::fs::write(dir.join("wrap.c"), wrappers).unwrap();
    // The documented flow: precompile protos.h, then every unit with -include-pch.
    run_ok(
        Command::new(&cc)
            .args([
                "-O2",
                "-w",
                "-x",
                "c-header",
                "protos.h",
                "-o",
                "protos.pch",
            ])
            .current_dir(&dir),
        "pch",
    );
    let mut srcs: Vec<String> = vec!["dispatch.c".into(), "wrap.c".into()];
    for (i, u) in s.units.iter().enumerate() {
        std::fs::write(dir.join(format!("unit_{i:04}.c")), u).unwrap();
        srcs.push(format!("unit_{i:04}.c"));
    }
    let mut objs = vec![];
    for src in &srcs {
        let obj = src.replace(".c", ".o");
        run_ok(
            Command::new(&cc)
                .args([
                    "-O2",
                    "-Wall",
                    "-Werror",
                    "-include-pch",
                    "protos.pch",
                    "-c",
                    src,
                    "-o",
                    &obj,
                ])
                .current_dir(&dir),
            &format!("compile {src}"),
        );
        objs.push(obj);
    }
    let dll = dir.join("lifted_host.dll");
    // No --exclude-all-symbols: hidden visibility alone keeps the export table to what we chose.
    run_ok(
        Command::new(&cc)
            .args(["-shared", "-o"])
            .arg(&dll)
            .args(&objs)
            .current_dir(&dir),
        "link",
    );
    let exported: BTreeSet<String> = {
        use object::Object;
        let bytes = std::fs::read(&dll).unwrap();
        let obj = object::File::parse(&*bytes).unwrap();
        obj.exports()
            .unwrap()
            .iter()
            .map(|e| String::from_utf8_lossy(e.name()).to_string())
            .collect()
    };
    let mut want: BTreeSet<String> = cases.iter().map(|c| format!("w_{}", c.0)).collect();
    want.extend(["rf_lookup", "rf_dispatch_table", "rf_dispatch_count"].map(String::from));
    want.insert(chosen_name);
    assert_eq!(exported, want, "export table is exactly the chosen symbols");
    let mut failed = vec![];
    for (name, _, _) in &cases {
        let out = Command::new(&oracle)
            .arg("run")
            .arg(dir.join(format!("{name}.toml")))
            .arg("--candidate")
            .arg(&dll)
            .args([
                "--symbol",
                &format!("w_{name}"),
                "--iters",
                "2000",
                "--seed",
                "11",
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        if !(out.status.success()
            && err.contains("all inputs matched")
            && err.contains("2000 inputs run, 0 skipped"))
        {
            failed.push(format!("--- {name}\n{err}"));
        }
    }
    eprintln!(
        "multi-unit oracle: {} cases over {} units, {} exports, {} mismatching",
        cases.len(),
        s.units.len(),
        exported.len(),
        failed.len()
    );
    assert!(
        failed.is_empty(),
        "{} functions differ from Unicorn:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
