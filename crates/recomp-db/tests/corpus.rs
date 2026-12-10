//! Generated corpus: compile tests/corpus/db.c with clang for x86-64 PE and AArch64 ELF, build a
//! database, and check known callers, string xrefs, a field offset, a constant, a vtable, an
//! import, a path and the file format round trip. Skips with a note when clang is absent
//! (RECOMP_CLANG_DIR, else PATH).

use recomp_db::Db;
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang_dir() -> Option<PathBuf> {
    let has = |d: &Path| d.join("clang.exe").exists() || d.join("clang").exists();
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from) {
        return has(&d).then_some(d);
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find(|d| has(d))
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    let w = dir.join(format!("{name}.exe"));
    if w.exists() { w } else { dir.join(name) }
}

fn run(c: &mut Command) {
    let o = c.output().unwrap_or_else(|e| panic!("running {c:?}: {e}"));
    assert!(o.status.success(), "{c:?} failed:\n{}", String::from_utf8_lossy(&o.stderr));
}

fn addr(db: &Db, name: &str) -> u64 {
    db.resolve(name).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn names(rows: &[serde_json::Value], key: &str) -> Vec<String> {
    let mut v: Vec<String> = rows.iter().map(|r| r[key].as_str().unwrap().to_string()).collect();
    v.sort();
    v
}

fn common(db: &Db, a64: bool) {
    // callers: leaf is called from mid_a and mid_b only
    let leaf = addr(db, "leaf");
    let callers = db.callers(leaf);
    assert_eq!(names(&callers, "caller_name"), ["mid_a", "mid_b"], "callers of leaf: {callers:?}");
    let callees = db.callees(addr(db, "top"));
    assert!(names(&callees, "callee_name").contains(&"mid_a".to_string()), "{callees:?}");
    // path
    let p = db.path(addr(db, "start"), leaf).expect("path start -> leaf");
    let pn: Vec<String> = p.iter().map(|&a| db.describe(a)).collect();
    assert_eq!(pn.first().unwrap(), "start");
    assert_eq!(pn.last().unwrap(), "leaf");
    assert_eq!(pn.len(), 4, "start -> top -> mid_x -> leaf: {pn:?}");
    assert!(db.path(leaf, addr(db, "start")).is_none());
    // strings and their xrefs
    let (_, s) = db.strings(Some("hello-corpus"), true, 10).unwrap();
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(s[0]["enc"], "ascii");
    let refs = s[0]["xrefs"].as_array().unwrap();
    assert!(refs.iter().any(|r| r["fn_name"] == "get_msg"), "string xrefs: {refs:?}");
    let (_, w) = db.strings(Some("wide_txt$"), true, 10).unwrap();
    assert_eq!(w.len(), 1, "utf-16 string: {w:?}");
    assert_eq!(w[0]["enc"], "utf16le");
    assert!(w[0]["xrefs"].as_array().unwrap().iter().any(|r| r["fn_name"] == "get_wide"), "{w:?}");
    // field offset 0x48, 4 bytes, used by get_hot (read) and set_hot (write)
    let f = db.fields(0x48, Some(4), false);
    let users = names(&f, "fn_name");
    assert!(users.contains(&"get_hot".to_string()) && users.contains(&"set_hot".to_string()), "field users: {f:?}");
    assert!(f.iter().any(|r| r["fn_name"] == "set_hot" && r["write"] == true), "{f:?}");
    assert!(db.fields(0x48, Some(8), false).iter().all(|r| r["fn_name"] != "get_hot"));
    // constant
    let c = db.consts(0x13572468);
    assert!(c.iter().any(|r| r["fn_name"] == "leaf"), "const users: {c:?}");
    // vtable: three function pointers op_a, op_b, op_c, referenced from call_table
    let vt = db.vtables(3, usize::MAX).1;
    let hit = vt.iter().find(|v| v["entries"].as_array().is_some_and(|e| e.len() >= 3 && e[0]["name"] == "op_a" && e[1]["name"] == "op_b" && e[2]["name"] == "op_c"));
    let hit = hit.unwrap_or_else(|| panic!("vtable not found: {vt:?}"));
    assert!(hit["xrefs"].as_array().unwrap().iter().any(|r| r["fn_name"] == "call_table"), "vtable xrefs: {hit:?}");
    // xrefs-to a function includes its callers
    assert!(db.xrefs_to(leaf).iter().filter(|r| r["type"] == "call").count() == 2);
    // xrefs-from lists the string
    let xf = db.xrefs_from(addr(db, "get_msg"));
    assert!(xf.iter().any(|r| r["string"].as_str().is_some_and(|s| s.contains("hello-corpus"))) || a64, "{xf:?}");
    assert!(xf.iter().all(|r| r["site"].is_string()));
    assert_eq!(db.stats()["functions"].as_u64().unwrap() > 10, true);
}

#[test]
fn x86_64_pe_corpus() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); corpus test skipped");
        return;
    };
    let mingw = exe(&cd, "x86_64-w64-mingw32-clang");
    if !mingw.exists() {
        eprintln!("NOTE: x86_64-w64-mingw32-clang not found; x86-64 case skipped");
        return;
    }
    let out = std::env::temp_dir().join("recomp-db-test-x64");
    std::fs::create_dir_all(&out).unwrap();
    let bin = out.join("db.exe");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/db.c");
    run(Command::new(&mingw).args(["-O1", "-nostdlib", "-fno-asynchronous-unwind-tables", "-Wl,-e,start", "-Wl,--entry=start"]).arg(&src).arg("-o").arg(&bin).arg("-lkernel32"));
    let bytes = std::fs::read(&bin).unwrap();
    let t0 = std::time::Instant::now();
    let data = recomp_db::build_from_bytes(&bytes, None).unwrap();
    eprintln!("x86-64 build {:?}, {} bytes", t0.elapsed(), data.len());
    let rdb = out.join("db.rdb");
    std::fs::write(&rdb, &data).unwrap();
    let db = Db::open(&rdb).unwrap();
    common(&db, false);
    // imports and call sites through the IAT
    let imps = db.imports(Some("GetTickCount")).unwrap();
    assert_eq!(imps.len(), 1, "{imps:?}");
    assert_eq!(imps[0]["name"], "kernel32.dll!GetTickCount");
    let sites = imps[0]["sites"].as_array().unwrap();
    assert!(sites.iter().any(|s| s["fn_name"] == "tick"), "{sites:?}");
    // the CLI runs against the file
    let o = Command::new(env!("CARGO_BIN_EXE_recomp-db")).args(["--db"]).arg(&rdb).args(["callers", "leaf", "--json"]).output().unwrap();
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
    // a truncated file is rejected, not misread
    assert!(Db::from_bytes(data[..200].to_vec()).is_err());
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn aarch64_elf_corpus() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); corpus test skipped");
        return;
    };
    let out = std::env::temp_dir().join("recomp-db-test-a64");
    std::fs::create_dir_all(&out).unwrap();
    let bin = out.join("db.elf");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/db.c");
    run(Command::new(exe(&cd, "clang")).args(["--target=aarch64-linux-gnu", "-O1", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-static", "-Wl,-e,main"]).arg(&src).arg("-o").arg(&bin));
    let bytes = std::fs::read(&bin).unwrap();
    let data = recomp_db::build_from_bytes(&bytes, None).unwrap();
    let db = Db::from_bytes(data).unwrap();
    common(&db, true);
    let _ = std::fs::remove_dir_all(&out);
}
