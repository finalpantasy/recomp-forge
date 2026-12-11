//! Lift the selected functions and compile them into one test DLL.

use anyhow::{bail, Context, Result};
use recomp_core::{Image, Program};
use recomp_lift::{c_backend, lift_program, x64};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Runtime hooks the lifted code may call. Calls are counted so the harness can tell that a
/// function reached an instruction or dispatch the test cannot model.
const STUBS: &str = r#"#include "recomp_rt.h"
#include <stddef.h>
RF_EXPORT uint64_t rf_regs_layout[6] = { sizeof(GuestRegsX64), offsetof(GuestRegsX64, xmm), offsetof(GuestRegsX64, mxcsr), offsetof(GuestRegsX64, x87), offsetof(GuestRegsX64, x87_sw), offsetof(GuestRegsX64, ymmh) };
RF_EXPORT uint64_t rf_unh_count = 0;
RF_EXPORT uint64_t rf_unh_last = 0;
uint64_t rf_oob_count = 0;
uint8_t rf_dummy[64];
/* An unmodeled hook or an out-of-window access ends the run (longjmp out of the lifted code), so the
   lifted code never keeps executing on state it could not compute. */
static void *rf_jb[5];
static int rf_jb_on = 0;
static void rf_stop(void) { if (rf_jb_on) { rf_jb_on = 0; __builtin_longjmp(rf_jb, 1); } }
void rf_oob_abort(void) { rf_oob_count++; rf_stop(); }
RF_EXPORT int rf_call(RfFn f, GuestRegsX64 *r, GuestMem *m) {
  if (__builtin_setjmp(rf_jb) == 0) { rf_jb_on = 1; f(r, m); rf_jb_on = 0; return 0; }
  rf_jb_on = 0; return 1;
}
void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t target) { (void)r; (void)m; rf_unh_count++; rf_unh_last = target; rf_stop(); }
void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t addr, uint32_t word) { (void)r; (void)m; (void)word; rf_unh_count++; rf_unh_last = addr; rf_stop(); }
uint64_t rf_seg_base(GuestRegsX64 *r, int seg) { (void)r; (void)seg; rf_unh_count++; rf_stop(); return 0; }
void rf_cpuid(GuestRegsX64 *r) { (void)r; rf_unh_count++; rf_stop(); }
void rf_syscall(GuestRegsX64 *r) { (void)r; rf_unh_count++; rf_stop(); }
void rf_rdtsc(GuestRegsX64 *r) { (void)r; rf_unh_count++; rf_stop(); }
void rf_xgetbv(GuestRegsX64 *r) { (void)r; rf_unh_count++; rf_stop(); }
"#;

pub const DEFAULT_CC: &str = "A:/dev/toolchains/llvm-mingw/bin/x86_64-w64-mingw32-clang.exe";

/// Find a mingw clang: `RECOMP_CLANG_DIR`, PATH, then the machine default.
pub fn find_cc() -> Option<PathBuf> {
    let names = ["x86_64-w64-mingw32-clang.exe", "x86_64-w64-mingw32-clang"];
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from) {
        for n in names {
            if d.join(n).exists() {
                return Some(d.join(n));
            }
        }
    }
    if let Some(p) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&p) {
            for n in names {
                if d.join(n).exists() {
                    return Some(d.join(n));
                }
            }
        }
    }
    let d = PathBuf::from(DEFAULT_CC);
    d.exists().then_some(d)
}

/// Lift `prog` (already reduced to the functions to build) and write C into `dir`.
/// Returns the number of unit files and the lift statistics line.
pub fn lift_to_dir(img: &Image, prog: &Program, dir: &Path, shards: usize) -> Result<(usize, String)> {
    std::fs::create_dir_all(dir)?;
    let abi = x64::sysv_abi(false, false);
    let (funcs, stats) = lift_program(img, prog, &[], true, &abi)?;
    write_checked_header(dir)?;
    let opts = c_backend::ShardOpts {
        shards,
        big_fn_lines: 5000,
        big_fn_optnone: false,
        exports: c_backend::Exports::All,
    };
    let sh = c_backend::emit_sharded_x64_opts(&funcs, &opts);
    std::fs::write(dir.join("protos.h"), &sh.protos)?;
    std::fs::write(dir.join("dispatch.c"), &sh.dispatch)?;
    std::fs::write(dir.join("stubs.c"), STUBS)?;
    for (i, u) in sh.units.iter().enumerate() {
        std::fs::write(dir.join(format!("unit_{i:04}.c")), u)?;
    }
    Ok((sh.units.len(), stats.summary()))
}

/// Compile every `.c` in `dir` (parallel) and link `difftest.dll`.
pub fn compile_dir(dir: &Path, cc: &Path, jobs: usize) -> Result<PathBuf> {
    let mut srcs: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "c"))
        .collect();
    srcs.sort();
    let next = AtomicUsize::new(0);
    let errs = std::sync::Mutex::new(Vec::<String>::new());
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(src) = srcs.get(i) else { break };
                let obj = src.with_extension("o");
                let mut c = Command::new(cc);
                c.args(["-c", "-O1", "-w", "-DRF_X86_X87_NAN=1", "-I"]).arg(dir).arg(src).arg("-o").arg(&obj);
                low_priority(&mut c);
                match c.output() {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => errs.lock().unwrap().push(format!(
                        "{}: {}",
                        src.display(),
                        String::from_utf8_lossy(&o.stderr).chars().take(2000).collect::<String>()
                    )),
                    Err(e) => errs.lock().unwrap().push(format!("{}: {e}", src.display())),
                }
            });
        }
    });
    let errs = errs.into_inner().unwrap();
    if !errs.is_empty() {
        bail!("{} compile error(s), first:\n{}", errs.len(), errs[0]);
    }
    let dll = dir.join("difftest.dll");
    let mut c = Command::new(cc);
    c.arg("-shared").arg("-o").arg(&dll);
    for s in &srcs {
        c.arg(s.with_extension("o"));
    }
    // Cranelift objects (backend clift): link them too and export every symbol, since the
    // harness looks functions up by name and Cranelift objects carry no dllexport.
    let mut extra: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("clift_") && n.to_string_lossy().ends_with(".o")))
        .collect();
    extra.sort();
    if !extra.is_empty() {
        c.arg("-Wl,--export-all-symbols");
        c.args(&extra);
    }
    low_priority(&mut c);
    let o = c.output().context("linking")?;
    if !o.status.success() {
        bail!("link failed: {}", String::from_utf8_lossy(&o.stderr));
    }
    Ok(dll)
}

/// BelowNormal priority for child processes (Windows).
pub fn low_priority(c: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x4000 | 0x0800_0000);
    }
    #[cfg(not(windows))]
    let _ = c;
}

/// Lift and compile in one step.
pub fn build_dll(img: &Image, prog: &Program, dir: &Path, cc: &Path, jobs: usize, shards: usize) -> Result<(PathBuf, String)> {
    let (_, stats) = lift_to_dir(img, prog, dir, shards)?;
    let dll = compile_dir(dir, cc, jobs)?;
    Ok((dll, stats))
}

/// The test copy of `recomp_rt.h`: `rf_host` is bounds-checked (an access outside the window
/// lands in a dummy buffer and is counted), so a wild address costs one input, not the worker.
fn write_checked_header(dir: &Path) -> Result<()> {
    let header = c_backend::runtime_header_x64();
    let plain = "static inline uint8_t *rf_host(GuestMem *m, uint64_t a) { return m->base + (a - m->guest_base); }";
    if !header.contains(plain) {
        bail!("recomp_rt.h changed: rf_host not found, update recomp-difftest/src/build.rs");
    }
    let checked = "extern RF_EXPORT uint64_t rf_oob_count;\nextern uint8_t rf_dummy[64];\nvoid rf_oob_abort(void);\nRF_EXPORT int rf_call(RfFn f, GuestRegsX64 *r, GuestMem *m);\nstatic inline uint8_t *rf_host(GuestMem *m, uint64_t a) { uint64_t o = a - m->guest_base; if (o > m->size - 64) { rf_oob_abort(); return rf_dummy; } return m->base + o; }";
    std::fs::write(dir.join("recomp_rt.h"), header.replacen(plain, checked, 1))?;
    Ok(())
}

/// Cranelift backend: the same functions as [`lift_to_dir`], compiled by recomp-clift into
/// `clift_NNNN.o` objects (the code `recomp-clift build` ships: x86-64-v2, opt speed, register
/// promotion) with the same bounds check as the test `rf_host`. The C side (stubs, dispatch,
/// helper wrappers) is written as `.c` for [`compile_dir`].
pub fn clift_to_dir(img: &Image, prog: &Program, dir: &Path, shards: usize, jobs: usize) -> Result<String> {
    std::fs::create_dir_all(dir)?;
    let abi = x64::sysv_abi(false, false);
    let (funcs, stats) = lift_program(img, prog, &[], true, &abi)?;
    write_checked_header(dir)?;
    let entries: Vec<u64> = funcs.iter().map(|f| f.entry_addr).collect();
    let (protos, dispatch) = recomp_clift::aot::protos_and_dispatch(&entries);
    std::fs::write(dir.join("protos.h"), protos)?;
    std::fs::write(dir.join("dispatch.c"), dispatch)?;
    std::fs::write(dir.join("stubs.c"), STUBS)?;
    std::fs::write(dir.join("rfc_support.c"), recomp_clift::aot::SUPPORT_C)?;
    let opts = recomp_clift::Options {
        mode: recomp_clift::Mode::Native,
        promote: true,
        native_fp: true,
        checked_mem: true,
        oracle_nan: true,
    };
    recomp_clift::aot::compile_objects(&funcs, dir, "clift_", shards, jobs, opts, recomp_clift::Cpu::V2, "speed")?;
    Ok(stats.summary())
}
