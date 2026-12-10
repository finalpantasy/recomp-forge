//! Compiles tests/shapes.cpp with clang for MSVC x64/x86 (linked to a DLL with lld in mingw mode)
//! and Itanium x86-64/AArch64 (linked to a shared object), then checks every class, base, offset
//! and slot count against what the source says. Skipped with a note when clang is missing.

use recomp_core::{Addr, Function, Program};
use recomp_rtti::model::{Class, Output};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(name: &str) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = match std::env::var_os("RECOMP_CLANG_DIR") {
        Some(d) => vec![PathBuf::from(d)],
        None => std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default(),
    };
    dirs.iter().find_map(|d| {
        [format!("{name}.exe"), name.to_string()]
            .iter()
            .map(|n| d.join(n))
            .find(|p| p.exists())
    })
}

fn run(c: &mut Command) -> bool {
    match c.output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            eprintln!(
                "command failed: {:?}\n{}",
                c,
                String::from_utf8_lossy(&o.stderr)
            );
            false
        }
        Err(e) => {
            eprintln!("cannot run {:?}: {e}", c);
            false
        }
    }
}

fn tmp() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/shapes.cpp")
}

/// Returns the linked image path, or None (with a printed note) if the toolchain is missing.
fn build(target: &str, tag: &str) -> Option<PathBuf> {
    let (Some(clang), Some(ld)) = (tool("clang++"), tool("ld.lld")) else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); {tag} test skipped");
        return None;
    };
    let obj = tmp().join(format!("shapes-{tag}.o"));
    let out = tmp().join(format!("shapes-{tag}.bin"));
    let ok = run(Command::new(clang)
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(if target.contains("windows") {
            vec![]
        } else {
            vec!["-fPIC"]
        })
        .arg(src())
        .arg("-o")
        .arg(&obj));
    assert!(ok, "compile failed for {tag}");
    let ok = if target.contains("windows-msvc") {
        let (wrapper, entry) = if target.starts_with("i686") {
            ("i686-w64-mingw32-ld", "_sink")
        } else {
            ("x86_64-w64-mingw32-ld", "sink")
        };
        // the mingw-mode wrapper is a shell script; run the same lld flavor directly
        let m = if target.starts_with("i686") {
            "i386pe"
        } else {
            "i386pep"
        };
        let _ = wrapper;
        run(Command::new(&ld)
            .args(["-m", m, "--dll", &format!("--entry={entry}")])
            .arg(&obj)
            .arg("-o")
            .arg(&out))
    } else {
        run(Command::new(&ld)
            .args(["-shared"])
            .arg(&obj)
            .arg("-o")
            .arg(&out))
    };
    assert!(ok, "link failed for {tag}");
    Some(out)
}

fn get<'a>(o: &'a Output, name: &str) -> &'a Class {
    let v = o.find_classes(name);
    assert_eq!(
        v.len(),
        1,
        "class {name}: found {} ({:?})",
        v.len(),
        o.classes.iter().map(|c| &c.name).collect::<Vec<_>>()
    );
    v[0]
}

fn slots(c: &Class) -> Vec<(i64, usize)> {
    let mut v: Vec<_> = c
        .vtables
        .iter()
        .map(|v| (v.offset_to_top, v.slots.len()))
        .collect();
    v.sort();
    v.reverse();
    v
}

fn bases(c: &Class) -> Vec<(String, i64, bool, bool)> {
    c.bases
        .iter()
        .map(|b| (b.name.clone(), b.offset, b.r#virtual, b.direct))
        .collect()
}

fn check(o: &Output, ptr: i64, itanium: bool) {
    let n = |s: &str| s.to_string();
    // single class
    let a = get(o, "A");
    assert!(a.bases.is_empty());
    assert_eq!(slots(a), vec![(0, 2)]);
    // single inheritance, adds a virtual
    let b = get(o, "B");
    assert_eq!(bases(b), vec![(n("A"), 0, false, true)]);
    assert_eq!(slots(b), vec![(0, 3)]);
    // multiple inheritance: A at 0, C after A (vptr + int, padded)
    let c_off = if ptr == 8 { 16 } else { 8 };
    let d = get(o, "D");
    assert_eq!(
        bases(d),
        vec![(n("A"), 0, false, true), (n("C"), c_off, false, true)]
    );
    // Itanium also gives D::c1 its own primary slot (it overrides a non-primary base); MSVC does not
    assert_eq!(
        slots(d),
        vec![(0, if itanium { 4 } else { 3 }), (-c_off, 1)]
    );
    assert_eq!(slots(get(o, "C")), vec![(0, 1)]);
    // pure virtual
    // Itanium drops the abstract base's own vtable when no complete P exists
    assert_eq!(
        slots(get(o, "P")),
        if itanium { vec![] } else { vec![(0, 1)] }
    );
    let q = get(o, "Q");
    assert_eq!(bases(q), vec![(n("P"), 0, false, true)]);
    assert_eq!(slots(q), vec![(0, 1)]);
    // templates and namespaces
    assert_eq!(slots(get(o, "ns::T1<int>")), vec![(0, 1)]);
    let nn = get(o, "ns::N");
    assert_eq!(bases(nn), vec![(n("A"), 0, false, true)]);
    assert_eq!(slots(nn), vec![(0, 2)]);
    // virtual inheritance
    for vd in ["VD1", "VD2"] {
        let c = get(o, vd);
        assert_eq!(c.bases.len(), 1, "{vd}");
        assert_eq!(
            (
                c.bases[0].name.as_str(),
                c.bases[0].r#virtual,
                c.bases[0].direct
            ),
            ("VB", true, true)
        );
        assert!(
            c.vtables
                .iter()
                .any(|v| v.offset_to_top == 0 && !v.slots.is_empty()),
            "{vd} primary vtable: {:?}",
            slots(c)
        );
    }
    let dia = get(o, "Dia");
    let mut got = bases(&dia.clone());
    got.sort();
    let direct: Vec<_> = got.iter().filter(|b| b.3).map(|b| b.0.as_str()).collect();
    assert_eq!(direct, vec!["VD1", "VD2"]);
    assert!(dia
        .bases
        .iter()
        .any(|b| b.name == "VB" && b.r#virtual && !b.direct));
    assert!(!dia.vtables.is_empty());
    if itanium {
        assert_eq!(a.kind, "class_type_info");
        assert_eq!(b.kind, "si_class_type_info");
        assert_eq!(d.kind, "vmi_class_type_info");
        assert_eq!(get(o, "VB").mangled, "2VB");
    }
}

fn scan_file(p: &Path) -> Output {
    recomp_rtti::scan(&std::fs::read(p).unwrap()).unwrap()
}

#[test]
fn msvc_x64() {
    let Some(p) = build("x86_64-pc-windows-msvc", "msvc64") else {
        return;
    };
    let o = scan_file(&p);
    assert_eq!(o.abi, "msvc");
    check(&o, 8, false);
    // queries, TSV and --program annotation
    let d = get(&o, "D");
    let slot = d
        .vtables
        .iter()
        .find(|v| v.offset_to_top == 0)
        .unwrap()
        .slots[2];
    assert!(o.class_of(slot).iter().any(|x| x.0 == "D"));
    assert!(o.tsv().lines().any(|l| l.starts_with("D\t")));
    let mut prog = Program::new(o.arch, o.image_base, "test");
    prog.functions.push(Function {
        entry: slot,
        name: Some("D::d".into()),
        blocks: vec![],
        jump_tables: vec![],
        no_return: false,
    });
    let mut o2 = o.clone();
    recomp_rtti::annotate(&mut o2, &prog);
    let info = get(&o2, "D")
        .vtables
        .iter()
        .find(|v| v.offset_to_top == 0)
        .unwrap()
        .slot_info
        .clone()
        .unwrap();
    assert!(info[2].is_function && info[2].name.as_deref() == Some("D::d") && !info[0].is_function);
    let _ = Addr(0);
}

#[test]
fn msvc_x86() {
    let Some(p) = build("i686-pc-windows-msvc", "msvc32") else {
        return;
    };
    let o = scan_file(&p);
    assert_eq!(o.abi, "msvc");
    check(&o, 4, false);
}

#[test]
fn itanium_x86_64() {
    let Some(p) = build("x86_64-linux-gnu", "it64") else {
        return;
    };
    let o = scan_file(&p);
    assert_eq!(o.abi, "itanium");
    check(&o, 8, true);
}

#[test]
fn itanium_aarch64() {
    let Some(p) = build("aarch64-linux-gnu", "ita64") else {
        return;
    };
    let o = scan_file(&p);
    assert_eq!(o.abi, "itanium");
    check(&o, 8, true);
}
