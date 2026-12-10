//! Ground-truth corpus: compile tests/corpus/corpus.c with clang (x86-64 PE with COFF symbols,
//! DWARF and .pdata; AArch64 static ELF), analyze with the symbol table ignored, and score the
//! function starts and ranges against the symbols and DWARF. Every jump table clang emitted
//! (read from its own assembly output) must be recovered with the same entry count and the
//! same number of distinct targets. Skips with a note when clang is not installed.
//! The clang bin directory comes from RECOMP_CLANG_DIR, else clang is looked up on PATH.

use recomp_cfg::{analyze, score, Manifest, Options};
use recomp_core::{Image, Program};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang_on_path() -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .find(|d| d.join("clang.exe").exists() || d.join("clang").exists())
        .map(|d| d.to_string_lossy().into_owned())
}

fn clang_dir() -> Option<PathBuf> {
    let d = PathBuf::from(std::env::var("RECOMP_CLANG_DIR").ok().or_else(clang_on_path)?);
    d.join("clang.exe").exists().then_some(d.clone()).or_else(|| d.join("clang").exists().then_some(d))
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    let w = dir.join(format!("{name}.exe"));
    if w.exists() {
        w
    } else {
        dir.join(name)
    }
}

fn run(cmd: &mut Command) {
    let o = cmd.output().unwrap_or_else(|e| panic!("running {cmd:?}: {e}"));
    assert!(o.status.success(), "{cmd:?} failed:\n{}", String::from_utf8_lossy(&o.stderr));
}

/// Jump tables in clang assembly: (function, case target labels in table order).
fn asm_tables(asm: &str) -> Vec<(String, Vec<String>)> {
    let (mut func, mut out, mut cur): (String, Vec<(String, Vec<String>)>, Option<(String, Vec<String>)>) =
        (String::new(), Vec::new(), None);
    for line in asm.lines() {
        let l = line.trim();
        let first = l.split_whitespace().next().unwrap_or("");
        if let Some(lab) = first.strip_suffix(':') {
            out.extend(cur.take());
            if lab.starts_with(".LJTI") {
                cur = Some((func.clone(), Vec::new()));
            } else if !lab.starts_with('.') && !lab.starts_with('$') && !lab.starts_with('"') {
                func = lab.to_string();
            }
            continue;
        }
        if let Some((_, v)) = cur.as_mut() {
            let data = matches!(first, ".long" | ".word" | ".byte" | ".hword" | ".short" | ".quad" | ".xword");
            match l.find(".LBB") {
                Some(i) if data => {
                    v.push(l[i..].chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect())
                }
                _ => out.extend(cur.take()),
            }
        }
    }
    out.extend(cur.take());
    out
}

struct Case {
    name: &'static str,
    bin: PathBuf,
    asm: PathBuf,
}

fn check(c: &Case) -> (score::Score, usize) {
    let bytes = std::fs::read(&c.bin).unwrap();
    let img = Image::parse(&bytes).unwrap();
    let t0 = std::time::Instant::now();
    let (p, st) = analyze(&img, &Manifest::default(), &Options { ignore_symbols: true, ..Default::default() });
    let dt = t0.elapsed();
    let truth = score::truth(&bytes).unwrap();
    let s = score::score(&p, &truth);
    eprintln!("== {} ({:.1} ms)\n{s}\n{st}", c.name, dt.as_secs_f64() * 1e3);
    for (a, n) in s.missed.iter().take(30) {
        eprintln!("  missed {a:#x} {n}");
    }
    for a in s.extra.iter().take(30) {
        eprintln!("  extra  {a:#x}");
    }
    for (a, te, oe, n) in s.range_diff.iter().take(30) {
        eprintln!("  range  {a:#x} true end {te:#x} ours {oe:#x} {n}");
    }

    // Jump tables: clang's (from its assembly) against ours, per function.
    let name_at: HashMap<u64, &str> = truth.iter().map(|t| (t.start, t.name.as_str())).collect();
    let range_of: HashMap<&str, (u64, Option<u64>)> = truth.iter().map(|t| (t.name.as_str(), (t.start, t.end))).collect();
    let mut want: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    for (f, labels) in asm_tables(&std::fs::read_to_string(&c.asm).unwrap()) {
        let mut d = labels.clone();
        d.sort();
        d.dedup();
        want.entry(f).or_default().push((labels.len(), d.len()));
    }
    // Only functions defined in the corpus source (the CRT has its own tables).
    let asm = std::fs::read_to_string(&c.asm).unwrap();
    let defined: std::collections::HashSet<String> = asm
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.strip_suffix(':').map(str::to_string))
        .filter(|l| !l.starts_with('.'))
        .collect();
    let mut got: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    for f in &p.functions {
        for jt in &f.jump_tables {
            let name = name_at.get(&f.entry.0).copied().unwrap_or("?").to_string();
            if !defined.contains(&name) {
                continue;
            }
            let mut d = jt.targets.clone();
            d.sort();
            d.dedup();
            if let Some(&(s0, Some(e0))) = range_of.get(name.as_str()) {
                for t in &jt.targets {
                    assert!(t.0 >= s0 && t.0 < e0, "{}: table target {t} outside {name}", c.name);
                }
            }
            got.entry(name).or_default().push((jt.targets.len(), d.len()));
        }
    }
    for v in want.values_mut().chain(got.values_mut()) {
        v.sort();
    }
    let n_tables: usize = want.values().map(|v| v.len()).sum();
    eprintln!("jump tables: clang {want:?}\n             ours  {got:?}");
    assert!(n_tables >= 6, "{}: expected clang to emit at least 6 jump tables, found {n_tables}", c.name);
    assert_eq!(want, got, "{}: jump tables differ from clang's (entries, distinct targets)", c.name);
    let _ = Program::from_json(&p.to_json()).unwrap();
    (s, n_tables)
}

#[test]
fn clang_corpus_scores() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); corpus test skipped");
        return;
    };
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/corpus.c");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("corpus");
    std::fs::create_dir_all(&out).unwrap();
    let mut cases = Vec::new();

    let mingw = exe(&cd, "x86_64-w64-mingw32-clang");
    if mingw.exists() {
        let (bin, asm) = (out.join("corpus_x64.exe"), out.join("corpus_x64.s"));
        run(Command::new(&mingw).args(["-O2", "-g"]).arg(&src).arg("-o").arg(&bin));
        run(Command::new(&mingw).args(["-O2", "-S"]).arg(&src).arg("-o").arg(&asm));
        cases.push(Case { name: "x86-64 PE (mingw clang -O2 -g)", bin, asm });
    } else {
        eprintln!("NOTE: x86_64-w64-mingw32-clang not found; x86-64 case skipped");
    }
    let clang = exe(&cd, "clang");
    // AArch64 clang only builds tables from 13 cases by default; lower it so the small switches
    // become tables too (ldrb/ldrh entry styles).
    let a64 = ["--target=aarch64-linux-gnu", "-O2", "-mllvm", "-aarch64-min-jump-table-entries=4", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-static", "-Wl,-e,main"];
    let (bin, asm) = (out.join("corpus_a64.elf"), out.join("corpus_a64.s"));
    run(Command::new(&clang).args(a64).arg("-g").arg(&src).arg("-o").arg(&bin));
    run(Command::new(&clang).args(["--target=aarch64-linux-gnu", "-O2", "-mllvm", "-aarch64-min-jump-table-entries=4", "-ffreestanding", "-S"]).arg(&src).arg("-o").arg(&asm));
    cases.push(Case { name: "AArch64 ELF (clang -O2, static, nostdlib)", bin: bin.clone(), asm });

    for c in &cases {
        let (s, n) = check(c);
        eprintln!(
            "SCORE {}: precision {:.4} recall {:.4} exact ranges {}/{} blocks/fn {:.2} jump tables {n}/{n}",
            c.name, s.precision, s.recall, s.exact, s.ranged, s.blocks_per_fn
        );
        assert!(s.precision >= 0.95 && s.recall >= 0.95, "{}: precision {:.4} recall {:.4}", c.name, s.precision, s.recall);
    }

    // The CLI path: analyze without symbols, then `score`.
    let pj = out.join("corpus_a64.json");
    run(Command::new(env!("CARGO_BIN_EXE_recomp-cfg")).arg(&bin).args(["--no-symbols", "-o"]).arg(&pj));
    let o = Command::new(env!("CARGO_BIN_EXE_recomp-cfg")).arg("score").arg(&pj).arg("--truth").arg(&bin).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("start recall") && text.contains("exact ranges"), "{text}");
}
