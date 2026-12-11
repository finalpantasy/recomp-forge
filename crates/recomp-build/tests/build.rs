use recomp_build::*;
use std::path::PathBuf;

fn clang() -> Option<PathBuf> {
    let p = PathBuf::from("A:/dev/toolchains/llvm-mingw/bin/x86_64-w64-mingw32-clang.exe");
    p.exists().then_some(p).or_else(|| std::env::var_os("RB_TEST_CC").map(PathBuf::from))
}

fn tmpdir(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("recomp-build-test-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn ordering_longest_first() {
    let mut v = vec![("a".to_string(), 10, None), ("b".into(), 5, Some(900)), ("c".into(), 99, None), ("d".into(), 7, Some(10))];
    order_longest_first(&mut v);
    let names: Vec<_> = v.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, ["b", "d", "c", "a"]);
}

#[test]
fn hash_changes_with_source_and_env() {
    let e = blake3::hash(b"env");
    assert_eq!(unit_hash(&e, b"x"), unit_hash(&e, b"x"));
    assert_ne!(unit_hash(&e, b"x"), unit_hash(&e, b"y"));
    assert_ne!(unit_hash(&e, b"x"), unit_hash(&blake3::hash(b"e2"), b"x"));
}

#[test]
fn sync_copies_only_changes() {
    let a = tmpdir("sa");
    let b = tmpdir("sb");
    std::fs::write(a.join("u1.c"), "1").unwrap();
    std::fs::write(a.join("u2.c"), "2").unwrap();
    assert_eq!(sync_changed(&a, &b).unwrap(), 2);
    std::fs::write(a.join("u2.c"), "22").unwrap();
    assert_eq!(sync_changed(&a, &b).unwrap(), 1);
    assert_eq!(sync_changed(&a, &b).unwrap(), 0);
}

fn opts(d: &PathBuf, cc: PathBuf) -> Opts {
    Opts {
        out_dir: d.clone(), cc, jobs: 3, opt: "O1".into(), link: Some(d.join("out.dll")),
        cflags: vec![], ldflags: vec![], lld: false, extra_src: vec![], includes: vec![],
        cache_dir: None, relift_cmd: None, big_opt: None, big_bytes: 0,
    }
}

#[test]
fn compile_cache_and_incremental() {
    let Some(cc) = clang() else { return };
    let d = tmpdir("cc");
    std::fs::write(d.join("rt.h"), "int helper(int);\n").unwrap();
    for i in 0..6 {
        std::fs::write(d.join(format!("unit_{i}.c")), format!("#include \"rt.h\"\n__declspec(dllexport) int fn{i}(int x){{return x+{i};}}\n")).unwrap();
    }
    let o = opts(&d, cc);
    let t = run(&o).unwrap();
    assert_eq!((t.built, t.hits, t.failed), (6, 0, 0));
    assert!(d.join("out.dll").exists());
    let t = run(&o).unwrap();
    assert_eq!((t.built, t.hits), (0, 6));
    // one unit changes: only it rebuilds
    std::fs::write(d.join("unit_3.c"), "#include \"rt.h\"\n__declspec(dllexport) int fn3(int x){return x*3;}\n").unwrap();
    let t = run(&o).unwrap();
    assert_eq!((t.built, t.hits), (1, 5));
    // a header change dirties all
    std::fs::write(d.join("rt.h"), "int helper(int);\nint more(void);\n").unwrap();
    let t = run(&o).unwrap();
    assert_eq!(t.built, 6);
    // a failing unit is reported and no link happens
    std::fs::write(d.join("unit_1.c"), "this is not C\n").unwrap();
    let t = run(&o).unwrap();
    assert_eq!(t.failed, 1);
}

#[test]
fn big_opt_applies_by_size_and_changes_key() {
    let Some(cc) = clang() else { return };
    let d = tmpdir("big");
    std::fs::write(d.join("small.c"), "__declspec(dllexport) int s(void){return 1;}\n").unwrap();
    let pad = "/* pad */\n".repeat(200);
    std::fs::write(d.join("big.c"), format!("{pad}__declspec(dllexport) int b(void){{return 2;}}\n")).unwrap();
    let mut o = opts(&d, cc);
    o.link = None;
    assert_eq!(run(&o).unwrap().built, 2);
    o.big_opt = Some("O0".into());
    o.big_bytes = 1000;
    let t = run(&o).unwrap();
    assert_eq!((t.built, t.hits), (1, 1), "only the big unit changes level");
    assert_eq!(run(&o).unwrap().hits, 2);
}
