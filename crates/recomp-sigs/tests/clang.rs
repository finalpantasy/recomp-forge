//! Real compiler output: build a small static lib with clang, link an exe, match names back.
use recomp_core::Image;
use recomp_sigs::{gen_file_bytes, match_image, Db, GenOptions, GenStats};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(name: &str) -> Option<PathBuf> {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    if let Ok(d) = std::env::var("RECOMP_CLANG_DIR") {
        let p = Path::new(&d).join(&exe);
        if p.exists() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(&exe)).find(|p| p.exists())
}

const LIB: &str = r#"
#define N __attribute__((noinline))
static volatile int sink;
N int lib_alpha(int *a, int n) { int s = 0; for (int i = 0; i < n; i++) { s += a[i] * 7 + (a[i] ^ 0x1234); a[i] = s; } sink = s; return s * 31 + n; }
N int lib_beta(int *a, int n) { int s = 1; for (int i = 0; i < n; i++) { s = s * 13 + a[i] - 0x77; a[i] = s ^ i; } sink = s; return s - 5 * n; }
N int lib_gamma(int x) { sink = x; return lib_alpha((int*)&sink, 1) + lib_beta((int*)&sink, 2) + x * 3 + 0x5151; }
N int lib_delta(int x) { sink = x * 3; return lib_alpha((int*)&sink, 3) + lib_beta((int*)&sink, 4) + x * 9 + 0x6161; }
N int lib_twin1(int x) { int s = 0; for (int i = 0; i < x; i++) s += i * 5 + (s >> 3) + 0x2222; sink = s; return s + x * 11; }
N int lib_twin2(int x) { int s = 0; for (int i = 0; i < x; i++) s += i * 5 + (s >> 3) + 0x2222; sink = s; return s + x * 11; }
"#;
const MAIN: &str = r#"
extern int lib_alpha(int*,int), lib_beta(int*,int), lib_gamma(int), lib_delta(int), lib_twin1(int), lib_twin2(int);
int main(int argc, char **argv) { int a[8] = {1,2,3}; return lib_alpha(a, argc) + lib_beta(a, argc) + lib_gamma(argc) + lib_delta(argc) + lib_twin1(argc) + lib_twin2(argc*2); }
"#;

#[test]
fn clang_lib_names_match_without_false_positives() {
    let Some(clang) = tool("clang") else {
        eprintln!("SKIP: clang not found (set RECOMP_CLANG_DIR or put it on PATH)");
        return;
    };
    let ar = tool("llvm-ar").or_else(|| tool("ar"));
    let Some(ar) = ar else {
        eprintln!("SKIP: no ar tool");
        return;
    };
    let dir = std::env::temp_dir().join(format!("recomp-sigs-clang-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("lib.c"), LIB).unwrap();
    std::fs::write(dir.join("main.c"), MAIN).unwrap();
    let run = |c: &mut Command| {
        let o = c.output().unwrap();
        if !o.status.success() {
            eprintln!("SKIP: toolchain cannot build here: {}", String::from_utf8_lossy(&o.stderr));
            return false;
        }
        true
    };
    let ok = run(Command::new(&clang).current_dir(&dir).args(["-O1", "-ffunction-sections", "-c", "lib.c", "-o", "lib.o"]))
        && run(Command::new(&ar).current_dir(&dir).args(["rcs", "lib.a", "lib.o"]))
        && run(Command::new(&clang).current_dir(&dir).args(["-O1", "main.c", "lib.a", "-o", "t.exe"]));
    if !ok {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let mut db = Db::new();
    let mut st = GenStats::default();
    let opts = GenOptions { min_fixed: 8, min_distinct: 3 };
    gen_file_bytes(&std::fs::read(dir.join("lib.a")).unwrap(), &opts, &mut db, &mut st).unwrap();
    assert!(db.sigs.len() >= 6, "sigs generated: {}", db.sigs.len());
    let img = Image::load(dir.join("t.exe")).unwrap();
    let rep = match_image(&db, &img, None);
    let names: Vec<&str> = rep.matches.iter().map(|m| m.name.trim_start_matches('_')).collect();
    for n in ["lib_alpha", "lib_beta", "lib_gamma", "lib_delta"] {
        assert!(names.contains(&n), "{n} missing from {names:?}");
    }
    // Every reported name must be a library function (0 false positives); main is never named.
    for m in &rep.matches {
        let n = m.name.trim_start_matches('_');
        assert!(n.starts_with("lib_"), "false positive {n}");
        if n.starts_with("lib_twin") {
            assert!(m.ambiguous > 0 || m.confidence < 1.0, "identical twins must be flagged: {m:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
