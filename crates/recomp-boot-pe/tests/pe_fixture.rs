//! End to end on a generated PE: compile a small Win32 program with llvm-mingw, recompile it
//! (recomp-cfg -> recomp-lift C shards -> clang with this crate's hooks.c), run it under recomp-boot-pe,
//! and compare stdout and the exit code with the native run.
//!
//! Needs llvm-mingw (LLVM_MINGW or A:/dev/toolchains/llvm-mingw) and the recomp-cfg and
//! recomp-lift binaries (RECOMP_CFG / RECOMP_LIFT, or built in this target directory with
//! `cargo build --release -p recomp-cfg -p recomp-lift`). The C path (recomp-lift + clang) is used
//! because `recomp-clift build` optimizes with the System V register model, which drops
//! restores of rsi/rdi/xmm6-15 that Win64 code relies on.. Skips with a message when missing.
use std::path::{Path, PathBuf};
use std::process::Command;

const SRC: &str = r#"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
extern IMAGE_DOS_HEADER __ImageBase;
static int enum_count;
static BOOL CALLBACK enum_cb(HWND h, LPARAM lp) { (void)h; enum_count++; return enum_count < (int)lp; }
static DWORD WINAPI worker(LPVOID p) {
    int n = *(int *)p; DWORD s = 0;
    for (int i = 1; i <= n; i++) s += (DWORD)i;
    return s;
}
static double scale(double x, float y) { return x * (double)y; }
static double (*volatile scale_ptr)(double, float) = scale;
static void at_exit_fn(void) { printf("atexit ran\n"); fflush(stdout); }

int main(int argc, char **argv) {
    int v[10] = {5, 3, 9, 1, 7, 2, 8, 4, 0, 6};
    qsort(v, 10, sizeof v[0], cmp_int);
    printf("sorted:");
    for (int i = 0; i < 10; i++) printf(" %d", v[i]);
    printf("\n");
    EnumWindows(enum_cb, 3);
    printf("enum stopped at %d\n", enum_count);
    int n = 1000; DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, worker, &n, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    printf("thread sum %lu\n", (unsigned long)code);
    char buf[64];
    wsprintfA(buf, "%s-%d", "wsprintf", 42);
    printf("%s len %d\n", buf, lstrlenA(buf));
    printf("math %.4f %.4f\n", sqrt(2.0) * argc, scale_ptr(1.5, 2.25f));
    printf("argc %d last %s\n", argc, argv[argc - 1]);
    printf("module handle is image %d\n", GetModuleHandleA(NULL) == (HMODULE)&__ImageBase);
    atexit(at_exit_fn);
    fflush(stdout);
    return 7;
}
"#;

fn llvm_mingw() -> Option<PathBuf> {
    let d = std::env::var_os("LLVM_MINGW").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("A:/dev/toolchains/llvm-mingw"));
    let cc = d.join("bin/x86_64-w64-mingw32-clang.exe");
    cc.exists().then_some(cc)
}

fn tool(env: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(env) {
        return Some(PathBuf::from(p));
    }
    // <target>/<profile>/deps/<test>.exe -> <target>/{release,debug}/<name>.exe
    let exe = std::env::current_exe().ok()?;
    let target = exe.parent()?.parent()?.parent()?;
    ["release", "debug"].iter().map(|p| target.join(p).join(format!("{name}.exe"))).find(|p| p.exists())
}

fn run(cmd: &mut Command) -> std::process::Output {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    out
}

fn ok(cmd: &mut Command) -> std::process::Output {
    let out = run(cmd);
    assert!(out.status.success(), "{cmd:?} failed: {}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    out
}

#[test]
fn win32_program_runs_recompiled_like_native() {
    let Some(cc) = llvm_mingw() else {
        eprintln!("SKIP: llvm-mingw not found (set LLVM_MINGW)");
        return;
    };
    let (Some(cfg), Some(lift)) = (tool("RECOMP_CFG", "recomp-cfg"), tool("RECOMP_LIFT", "recomp-lift")) else {
        eprintln!("SKIP: recomp-cfg / recomp-lift not built (cargo build --release -p recomp-cfg -p recomp-lift, or set RECOMP_CFG and RECOMP_LIFT)");
        return;
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("pe_fixture");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fixture.c");
    std::fs::write(&src, SRC).unwrap();
    let exe = dir.join("fixture.exe");
    ok(Command::new(&cc).args(["-O1", "-o"]).arg(&exe).arg(&src).arg("-luser32"));

    let native = run(Command::new(&exe).arg("hello world"));
    assert_eq!(native.status.code(), Some(7), "native run: {}", String::from_utf8_lossy(&native.stderr));

    let program = dir.join("program.json");
    ok(Command::new(&cfg).arg(&exe).arg("--scan-gaps").arg("-o").arg(&program));
    let hooks = Path::new(env!("CARGO_MANIFEST_DIR")).join("c/hooks.c");
    let out = dir.join("lifted");
    let csrc = out.join("c");
    ok(Command::new(&lift).arg(&exe).arg("--program").arg(&program).arg("-o").arg(&csrc).args(["--shards", "4"]));
    let mut objs = Vec::new();
    let mut units: Vec<PathBuf> = std::fs::read_dir(&csrc).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "c")).collect();
    units.push(hooks);
    for u in &units {
        let o = csrc.join(format!("{}.o", u.file_stem().unwrap().to_string_lossy()));
        ok(Command::new(&cc).args(["-O1", "-w", "-c"]).arg("-I").arg(&csrc).arg(u).arg("-o").arg(&o));
        objs.push(o);
    }
    ok(Command::new(&cc).args(["-shared", "-Wl,--exclude-all-symbols"]).args(&objs).arg("-o").arg(out.join("lifted.dll")));

    let rec = run(Command::new(env!("CARGO_BIN_EXE_recomp-boot-pe"))
        .arg("run")
        .arg(&exe)
        .arg("--lib")
        .arg(out.join("lifted.dll"))
        .args(["--seconds", "60", "--", "hello world"]));
    let (ns, rs) = (String::from_utf8_lossy(&native.stdout), String::from_utf8_lossy(&rec.stdout));
    let err = String::from_utf8_lossy(&rec.stderr);
    eprintln!("native stdout:\n{ns}\nrecompiled stdout:\n{rs}\nloader stderr:\n{err}");
    assert!(ns.contains("thread sum 500500") && ns.contains("atexit ran"), "native output unexpected");
    assert_eq!(ns, rs, "recompiled stdout differs from native");
    assert_eq!(rec.status.code(), Some(7), "recompiled exit code");
    assert!(err.contains("override: ") && err.contains("guest exit via exit, code 7"), "loader report");
}

#[test]
fn png_writer_round_trip_header() {
    // the PNG writer lives in the binary; check the file it writes in the e2e flow is sane by
    // decoding nothing here, only that the stored-deflate math is consistent for a tiny image.
    let rgb = vec![255u8, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255];
    let p = png_for_test(2, 2, &rgb);
    assert_eq!(&p[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(&p[12..16], b"IHDR");
    assert_eq!(&p[p.len() - 8..p.len() - 4], b"IEND");
}

#[path = "../src/shot.rs"]
#[allow(dead_code)]
mod shot;
fn png_for_test(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    shot::png(w, h, rgb)
}
