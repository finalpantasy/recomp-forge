//! bpcov on a generated fixture: compile tests/fixtures/modes.c with clang (RECOMP_CLANG_DIR, else
//! PATH; skipped with a note when absent), analyze it, record two modes, diff them, and detach
//! mid-run. Windows only.
#![cfg(windows)]

use recomp_core::{Image, Program};
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang_dir() -> Option<PathBuf> {
    let has = |d: &Path| d.join("x86_64-w64-mingw32-clang.exe").exists();
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from) {
        return has(&d).then_some(d);
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find(|d| has(d))
}

fn cov(prog: &Path, out: &Path, extra: &[&str], exe: &Path, mode: &str) -> serde_json::Value {
    let o = Command::new(env!("CARGO_BIN_EXE_recomp-trace"))
        .args(["cov", "--json", "--program"])
        .arg(prog)
        .arg("-o")
        .arg(out)
        .args(extra)
        .arg("--launch")
        .arg(exe)
        .arg(mode)
        .output()
        .unwrap();
    assert!(o.status.success(), "cov failed: {}", String::from_utf8_lossy(&o.stderr));
    eprintln!("{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn diff(a: &Path, b: &Path, prog: &Path) -> serde_json::Value {
    let o = Command::new(env!("CARGO_BIN_EXE_recomp-trace")).args(["diff", "--json"]).arg(a).arg(b).arg("--program").arg(prog).output().unwrap();
    assert!(o.status.success(), "diff failed: {}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn names(d: &serde_json::Value, new_only: bool) -> Vec<String> {
    let mut v: Vec<String> = d["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| !new_only || r["new_function"] == true)
        .map(|r| r["name"].as_str().unwrap_or("?").trim_start_matches('_').to_string())
        .collect();
    v.sort();
    v
}

#[test]
fn bpcov_fixture() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: x86_64-w64-mingw32-clang not found (set RECOMP_CLANG_DIR); bpcov test skipped");
        return;
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bpcov");
    std::fs::create_dir_all(&dir).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/modes.c");
    let exe = dir.join("modes.exe");
    let o = Command::new(cd.join("x86_64-w64-mingw32-clang.exe"))
        .args(["-O1", "-ffreestanding", "-fno-builtin", "-nostdlib", "-fno-asynchronous-unwind-tables", "-Wl,--entry=start"])
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .arg("-lkernel32")
        .output()
        .unwrap();
    assert!(o.status.success(), "clang: {}", String::from_utf8_lossy(&o.stderr));

    let img = Image::load(&exe).unwrap();
    let (prog, _) = recomp_cfg::analyze(&img, &recomp_cfg::Manifest::default(), &recomp_cfg::Options::default());
    let pj = dir.join("prog.json");
    prog.save(&pj).unwrap();
    let _ = Program::load(&pj).unwrap();

    // reference exit codes without any debugger
    let direct = |m: &str| Command::new(&exe).arg(m).status().unwrap().code().unwrap();
    assert_eq!((direct("1"), direct("2"), direct("3")), (11, 12, 7));

    // function level
    let (t1, t2) = (dir.join("m1.trace"), dir.join("m2.trace"));
    let r1 = cov(&pj, &t1, &[], &exe, "1");
    let r2 = cov(&pj, &t2, &[], &exe, "2");
    assert_eq!(r1["exit_code"], 11, "{r1}");
    assert_eq!(r2["exit_code"], 12, "{r2}");
    assert!(r1["hits"].as_u64().unwrap() >= 4, "{r1}");
    let d = diff(&t1, &t2, &pj);
    assert_eq!(names(&d, true), ["only_m2_a", "only_m2_b"], "{d}");
    assert_eq!(names(&diff(&t2, &t1, &pj), true), ["only_m1_a"]);
    assert_eq!(names(&diff(&t1, &t1, &pj), true), Vec::<String>::new());

    // block level sees at least the function entries
    let (b1, b2) = (dir.join("b1.trace"), dir.join("b2.trace"));
    let rb = cov(&pj, &b1, &["--level", "block"], &exe, "1");
    cov(&pj, &b2, &["--level", "block"], &exe, "2");
    assert!(rb["hits"].as_u64().unwrap() >= r1["hits"].as_u64().unwrap());
    assert_eq!(names(&diff(&b1, &b2, &pj), true), ["only_m2_a", "only_m2_b"]);

    // detach mid-run: the process sleeps 1.5 s, cov leaves after 0.6 s; it must still finish with
    // its own exit code and no trap byte may remain
    let t3 = dir.join("m3.trace");
    let r3 = cov(&pj, &t3, &["--seconds", "0.6"], &exe, "3");
    assert_eq!(r3["detached"], true, "{r3}");
    assert_eq!(r3["exit_code"], 7, "{r3}");
    assert_eq!(r3["left_behind"], 0, "{r3}");
    assert!(r3["restored"].as_u64().unwrap() >= 3, "unhit points restored: {r3}");
    let d3 = diff(&t1, &t3, &pj);
    assert!(!names(&d3, false).iter().any(|n| n == "late_fn"), "late_fn ran after detach: {d3}");
}
