//! Compiles tests/corpus.cpp with clang for x86_64-pc-windows-msvc (PE DLL, no RTTI, symbols
//! ignored) and x86_64-linux-gnu (shared object with RTTI and symbols), matches them, and checks
//! every reported match against the export and symbol tables. A second test matches corpus v1
//! against v2 (same compiler). Skipped with a note when clang or ld.lld is missing.

use object::{Object, ObjectSymbol};
use recomp_match::side::display_name;
use recomp_match::{pair_sides, MatchMap, Mode, PairOptions, Side, SideOptions};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(name: &str) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = match std::env::var_os("RECOMP_CLANG_DIR") {
        Some(d) => vec![PathBuf::from(d)],
        None => std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default(),
    };
    dirs.iter().find_map(|d| [format!("{name}.exe"), name.to_string()].iter().map(|n| d.join(n)).find(|p| p.exists()))
}

fn run(c: &mut Command) {
    let o = c.output().unwrap_or_else(|e| panic!("cannot run {c:?}: {e}"));
    assert!(o.status.success(), "command failed: {c:?}\n{}", String::from_utf8_lossy(&o.stderr));
}

fn build(windows: bool, v2: bool) -> Option<PathBuf> {
    let (Some(clang), Some(ld)) = (tool("clang++"), tool("ld.lld")) else {
        eprintln!("NOTE: clang++/ld.lld not found (set RECOMP_CLANG_DIR); test skipped");
        return None;
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("recomp-match");
    std::fs::create_dir_all(&dir).unwrap();
    let tag = format!("{}{}", if windows { "win" } else { "lin" }, if v2 { "-v2" } else { "" });
    let obj = dir.join(format!("corpus-{tag}.o"));
    let out = dir.join(format!("corpus-{tag}.bin"));
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus.cpp");
    let mut c = Command::new(clang);
    c.args(["-O1", "-c", "-fno-exceptions", "-std=c++17"]);
    if windows {
        c.args(["--target=x86_64-pc-windows-msvc", "-fno-rtti"]);
    } else {
        c.args(["--target=x86_64-linux-gnu", "-fPIC", "-fno-semantic-interposition"]);
    }
    if v2 {
        c.arg("-DV2");
    }
    run(c.arg(&src).arg("-o").arg(&obj));
    let mut l = Command::new(ld);
    if windows {
        l.args(["-m", "i386pep", "--dll", "--entry=sink"]);
    } else {
        l.args(["-shared", "-Bsymbolic"]);
    }
    run(l.arg(&obj).arg("-o").arg(&out));
    Some(out)
}

/// Readable key for a symbol or export name ("Class::method", "Class::Class" or the C name).
fn key(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("??0") {
        let c = rest.split("@@").next().unwrap_or(rest);
        return format!("{c}::{c}");
    }
    display_name(raw).split(" const").next().unwrap().to_string()
}

/// Address -> keys, from PE exports or ELF function symbols.
fn truth(p: &Path) -> HashMap<u64, HashSet<String>> {
    let data = std::fs::read(p).unwrap();
    let f = object::File::parse(&*data).unwrap();
    let mut m: HashMap<u64, HashSet<String>> = HashMap::new();
    if f.format() == object::BinaryFormat::Pe {
        for e in f.exports().unwrap() {
            let n = String::from_utf8_lossy(e.name()).into_owned();
            m.entry(e.address()).or_default().insert(key(&n));
        }
    } else {
        for s in f.symbols() {
            if s.kind() == object::SymbolKind::Text && s.size() > 0 {
                m.entry(s.address()).or_default().insert(key(s.name().unwrap()));
            }
        }
    }
    m
}

struct Score {
    wrong: Vec<String>,
    unknown: usize,
    right: HashSet<String>,
}

fn score(m: &MatchMap, ta: &HashMap<u64, HashSet<String>>, tb: &HashMap<u64, HashSet<String>>) -> Score {
    let mut s = Score { wrong: vec![], unknown: 0, right: HashSet::new() };
    for r in &m.matches {
        match (ta.get(&r.a_addr.0), tb.get(&r.b_addr.0)) {
            (Some(ka), Some(kb)) => {
                let common: Vec<&String> = ka.intersection(kb).collect();
                if common.is_empty() {
                    s.wrong.push(format!("{ka:?} -> {kb:?} ({} {:?})", r.kind, r.evidence));
                } else {
                    s.right.extend(common.into_iter().cloned());
                }
            }
            _ => s.unknown += 1,
        }
    }
    s
}

#[test]
fn cross_compiler_msvc_pe_vs_linux_elf() {
    let (Some(win), Some(lin)) = (build(true, false), build(false, false)) else { return };
    let a = Side::load(&win, &SideOptions { strip: true, program: None }).unwrap();
    let b = Side::load(&lin, &SideOptions::default()).unwrap();
    assert!(b.rtti_classes >= 4, "linux build should carry RTTI, got {}", b.rtti_classes);
    let opts = PairOptions { mode: Some(Mode::Cross), names_from: Some("b".into()), ..Default::default() };
    let m = pair_sides(&a, &b, &opts).unwrap();
    let (ta, tb) = (truth(&win), truth(&lin));
    let s = score(&m, &ta, &tb);
    eprintln!("kinds {:?}, matched {}, unknown {}", m.by_kind(), m.matches.len(), s.unknown);
    assert!(s.wrong.is_empty(), "wrong matches:\n{}", s.wrong.join("\n"));
    // recall over non-trivial exported functions that exist on both sides
    let keys_b: HashSet<&String> = tb.values().flatten().collect();
    let mut total = 0;
    let mut missed = vec![];
    for f in &a.funcs {
        let Some(k) = ta.get(&f.entry) else { continue };
        if f.size < 16 || !k.iter().any(|x| keys_b.contains(x)) {
            continue;
        }
        total += 1;
        if !k.iter().any(|x| s.right.contains(x)) {
            missed.push(format!("{k:?}"));
        }
    }
    let recall = (total - missed.len()) as f64 / total as f64;
    eprintln!("recall {:.1}% of {total}; missed {missed:?}", recall * 100.0);
    assert!(total >= 30, "too few comparable functions: {total}");
    assert!(recall >= 0.8, "recall {recall:.2} below 0.8; missed {missed:?}");
    // names were carried over from the Linux build
    let named = m.matches.iter().filter(|r| r.name.as_deref().is_some_and(|n| n.contains("::"))).count();
    assert!(named >= 8, "class methods named: {named}");
    #[cfg(feature = "behavior")]
    assert!(m.by_kind().contains_key("behavior"), "no behavior matches: {:?}", m.by_kind());
}

#[test]
fn same_compiler_versions_report_changes() {
    let (Some(v1), Some(v2)) = (build(true, false), build(true, true)) else { return };
    let strip = SideOptions { strip: true, program: None };
    let a = Side::load(&v1, &strip).unwrap();
    let b = Side::load(&v2, &strip).unwrap();
    let m = pair_sides(&a, &b, &PairOptions::default()).unwrap();
    assert_eq!(m.mode, Mode::Same);
    let (ta, tb) = (truth(&v1), truth(&v2));
    let s = score(&m, &ta, &tb);
    eprintln!("kinds {:?}, matched {}", m.by_kind(), m.matches.len());
    assert!(s.wrong.is_empty(), "wrong matches:\n{}", s.wrong.join("\n"));
    let addr_of = |t: &HashMap<u64, HashSet<String>>, k: &str| *t.iter().find(|(_, v)| v.contains(k)).unwrap().0;
    for k in ["compute_total", "load_cargo"] {
        let a_addr = addr_of(&ta, k);
        let r = m.matches.iter().find(|r| r.a_addr.0 == a_addr).unwrap_or_else(|| panic!("{k} not matched"));
        assert_eq!(r.b_addr.0, addr_of(&tb, k), "{k} matched to the wrong function");
        assert_eq!(r.status.as_deref(), Some("changed"), "{k} should be reported as changed");
    }
    for k in ["process_order", "run_sim", "hash_u", "Circle::area"] {
        let a_addr = addr_of(&ta, k);
        let r = m.matches.iter().find(|r| r.a_addr.0 == a_addr).unwrap_or_else(|| panic!("{k} not matched"));
        assert_eq!(r.status.as_deref(), Some("same"), "{k} unchanged");
    }
    assert!(m.only_a.iter().any(|x| x.0 == addr_of(&ta, "legacy_check")), "removed function not in only_a");
    for k in ["new_feature", "new_helper"] {
        let r = m.matches.iter().find(|r| r.b_addr.0 == addr_of(&tb, k));
        assert!(r.is_none(), "added {k} matched: {r:?} a-side {:?}", r.map(|r| ta.get(&r.a_addr.0)));
    }
    // recall over exported functions present in both versions
    let keys_b: HashSet<&String> = tb.values().flatten().collect();
    let mut total = 0;
    let mut missed = vec![];
    for f in &a.funcs {
        let Some(k) = ta.get(&f.entry) else { continue };
        if !k.iter().any(|x| keys_b.contains(x)) {
            continue;
        }
        total += 1;
        if !k.iter().any(|x| s.right.contains(x)) {
            missed.push(format!("{k:?} {}b", f.size));
        }
    }
    eprintln!("same-compiler recall {} of {total}; missed {missed:?}", total - missed.len());
    assert!((total - missed.len()) * 10 >= total * 9, "same-compiler recall too low: {missed:?}");
}
