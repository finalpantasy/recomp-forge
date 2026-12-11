//! Round-2 tests, one per family. Inputs are generated here; nothing comes from a game.

use crate::boot;
use crate::regs::*;
use crate::runtime::*;
use crate::syscall as sc;
use crate::tests::{imp, rt_with};
use crate::{resolve, Kind};
use std::sync::Arc;

const BASE: u64 = 0x400000;
const MARK: u64 = BASE + 0x1800;
const MAIN_FN: u64 = BASE + 0x1000;
const INIT_FN: u64 = BASE + 0x1100;
const HANDLER_FN: u64 = BASE + 0x1200;
const CMP_FN: u64 = BASE + 0x1300;

struct G2;
impl Dispatch for G2 {
    fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, target: u64) {
        match target {
            // int main(argc, argv, envp): register an exit handler, return argc + 41
            MAIN_FN => {
                assert_eq!(rt.mem.read_u64(MARK), 0x1111, "init must run before main");
                imp(rt, r, "atexit", &[HANDLER_FN]);
                r.gpr[RAX] = rt.mem.read_u64(MARK + 16) + 41;
            }
            INIT_FN => {
                rt.mem.write_u64(MARK, 0x1111);
                rt.mem.write_u64(MARK + 16, r.gpr[RDI]); // argc
            }
            HANDLER_FN => {
                // runs at exit: records that main already ran (MARK+8 = 7) and bumps a counter
                rt.mem.write_u64(MARK + 8, 7 + rt.mem.read_u64(MARK + 8));
            }
            CMP_FN => {
                let (a, b) = (rt.mem.read_u32(r.gpr[RDI]) as i32, rt.mem.read_u32(r.gpr[RSI]) as i32);
                r.gpr[RAX] = a.wrapping_sub(b) as i64 as u64;
            }
            _ => panic!("no guest function at {target:#x}"),
        }
    }
}

fn put(rt: &Arc<Runtime>, b: &[u8]) -> u64 {
    let p = rt.heap_alloc(b.len() as u64 + 1, 16);
    let mut v = b.to_vec();
    v.push(0);
    rt.mem.write(p, &v);
    p
}
fn gets(rt: &Arc<Runtime>, p: u64) -> String {
    String::from_utf8_lossy(&rt.mem.cstr(p).unwrap()).into_owned()
}
fn errno(rt: &Arc<Runtime>, r: &Regs) -> u32 {
    rt.mem.read_u32(r.fs_base + 0x30)
}
fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rtl2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn data_map(d: &std::path::Path) -> PathMap {
    PathMap { rules: vec![("/data".into(), d.to_path_buf())], ..Default::default() }
}

#[test]
fn boot_path_runs_init_main_and_exit_handlers() {
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(G2));
    let (argc, argv) = boot::build_argv(&rt, &["prog", "-x"]);
    assert_eq!(argc, 2);
    assert_eq!(gets(&rt, rt.mem.read_u64(argv + 8)), "-x");
    let rc = imp(&rt, &mut r, "__libc_start_main", &[MAIN_FN, argc, argv, INIT_FN, 0, 0]);
    assert_eq!(rc as i32, 43);
    assert_eq!(rt.exited(), Some(43));
    assert_eq!(rt.mem.read_u64(MARK + 8), 7, "atexit handler ran once");
    // exit() runs handlers too, then records the code
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(G2));
    imp(&rt, &mut r, "__cxa_atexit", &[HANDLER_FN, 0, 0]);
    imp(&rt, &mut r, "exit", &[9]);
    assert_eq!(rt.exited(), Some(9));
    assert_eq!(rt.mem.read_u64(MARK + 8), 7);
    // __assert_fail records abort status
    let (rt, mut r) = rt_with(PathMap::default());
    let (a, f, g) = (put(&rt, b"x > 0"), put(&rt, b"a.c"), put(&rt, b"fn"));
    imp(&rt, &mut r, "__assert_fail", &[a, f, 12, g]);
    assert_eq!(rt.exited(), Some(134));
    assert!(rt.log.lock().unwrap().iter().any(|l| l.contains("a.c:12: fn: Assertion `x > 0' failed.")));
}

#[test]
fn stdio_roundtrip_with_printf_and_scanf() {
    let d = tmpdir("stdio");
    let (rt, mut r) = rt_with(data_map(&d));
    let (path, mw) = (put(&rt, b"/data/t.txt"), put(&rt, b"w+"));
    let fp = imp(&rt, &mut r, "fopen", &[path, mw]);
    assert_ne!(fp, 0);
    let fmt = put(&rt, b"%d %s %.2f|%-4x|%05d|%+d|%5s|%c\n");
    let s = put(&rt, b"abc");
    let five = put(&rt, b"ab");
    r.xmm[0][0] = 2.5f64.to_bits();
    r.gpr[RAX] = 1;
    // fprintf(fp, fmt, -12, "abc", 2.5, 0x1f, 42, 7, "ab", 'Z'): the stack carries args past r9
    r.gpr[RDI] = fp;
    r.gpr[RSI] = fmt;
    r.gpr[RDX] = -12i64 as u64;
    r.gpr[RCX] = s;
    r.gpr[R8] = 0x1f;
    r.gpr[R9] = 42;
    let base = r.gpr[RSP] - 64;
    rt.mem.write_u64(base + 8, 7);
    rt.mem.write_u64(base + 16, five);
    rt.mem.write_u64(base + 24, b'Z' as u64);
    let saved = r.gpr[RSP];
    r.gpr[RSP] = base; // [rsp] holds the return address; stack arguments start at rsp+8
    let t = rt.import_addr("fprintf");
    let n = {
        rt.mem.write_u64(r.gpr[RSP], RETURN_SENTINEL);
        rt.invoke(&mut r, t);
        r.gpr[RAX]
    };
    r.gpr[RSP] = saved;
    let expect = "-12 abc 2.50|1f  |00042|+7|   ab|Z\n";
    assert_eq!(n as usize, expect.len());
    assert_eq!(imp(&rt, &mut r, "fclose", &[fp]), 0);
    assert_eq!(std::fs::read_to_string(d.join("t.txt")).unwrap(), expect);
    // read back: fgets, ftell, fseek, fread, feof
    let mr = put(&rt, b"r");
    let fp = imp(&rt, &mut r, "fopen", &[path, mr]);
    let buf = rt.heap_alloc(128, 16);
    assert_eq!(imp(&rt, &mut r, "fgets", &[buf, 128, fp]), buf);
    assert_eq!(gets(&rt, buf), expect);
    assert_eq!(imp(&rt, &mut r, "ftell", &[fp]) as usize, expect.len());
    assert_eq!(imp(&rt, &mut r, "fgetc", &[fp]) as i64, -1);
    assert_eq!(imp(&rt, &mut r, "feof", &[fp]), 1);
    assert_eq!(imp(&rt, &mut r, "fseek", &[fp, 4, 0]), 0);
    assert_eq!(imp(&rt, &mut r, "ftell", &[fp]), 4);
    assert_eq!(imp(&rt, &mut r, "fread", &[buf, 1, 3, fp]), 3);
    assert_eq!(rt.mem.read_vec(buf, 3).unwrap(), b"abc");
    assert_eq!(imp(&rt, &mut r, "ftell", &[fp]), 7);
    imp(&rt, &mut r, "fclose", &[fp]);
    assert_eq!(imp(&rt, &mut r, "fopen", &[put(&rt, b"/data/none"), mr]), 0);
    assert_eq!(errno(&rt, &r), 2);
    // snprintf truncates but returns the full length
    let out = rt.heap_alloc(16, 16);
    let f2 = put(&rt, b"%s-%d");
    assert_eq!(imp(&rt, &mut r, "snprintf", &[out, 5, f2, s, 12345]), 9);
    assert_eq!(gets(&rt, out), "abc-");
    // %g, %e and %%
    let f3 = put(&rt, b"%g %e %% %10.3f|");
    r.xmm[0][0] = 0.0001234f64.to_bits();
    r.xmm[1][0] = 12345.678f64.to_bits();
    r.xmm[2][0] = (-3.14159f64).to_bits();
    r.gpr[RAX] = 3;
    let big = rt.heap_alloc(64, 16);
    imp(&rt, &mut r, "sprintf", &[big, f3]);
    assert_eq!(gets(&rt, big), "0.0001234 1.234568e+04 %     -3.142|");
    // sscanf
    let src = put(&rt, b"  17 0x1f word 2.5e1,tail");
    let sf = put(&rt, b"%d %i %s");
    let (a, b, w) = (rt.heap_alloc(8, 8), rt.heap_alloc(8, 8), rt.heap_alloc(16, 8));
    r.gpr[RAX] = 0;
    assert_eq!(imp(&rt, &mut r, "sscanf", &[src, sf, a, b, w]), 3);
    assert_eq!(rt.mem.read_u32(a), 17);
    assert_eq!(rt.mem.read_u32(b), 0x1f);
    assert_eq!(gets(&rt, w), "word");
    let (dv, cv) = (rt.heap_alloc(8, 8), rt.heap_alloc(8, 8));
    let f4 = put(&rt, b"%lf,%[a-z]");
    assert_eq!(imp(&rt, &mut r, "sscanf", &[put(&rt, b" 2.5e1,tail9"), f4, dv, cv]), 2);
    assert_eq!(f64::from_bits(rt.mem.read_u64(dv)), 25.0);
    assert_eq!(gets(&rt, cv), "tail");
    let none = put(&rt, b"");
    assert_eq!(imp(&rt, &mut r, "sscanf", &[none, put(&rt, b"%d"), a]) as i64, -1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn va_list_formatting_uses_reg_save_area_then_overflow() {
    let (rt, mut r) = rt_with(PathMap::default());
    // register save area: 6 gp slots then xmm slots; gp_offset 40 leaves one gp register
    let save = rt.heap_alloc(176, 16);
    rt.mem.write_u64(save + 40, 99);
    rt.mem.write_u64(save + 48, 1.5f64.to_bits());
    let ov = rt.heap_alloc(32, 16);
    rt.mem.write_u64(ov, 1000);
    rt.mem.write_u64(ov + 8, 2000);
    let va = rt.heap_alloc(24, 8);
    rt.mem.write_u32(va, 40);
    rt.mem.write_u32(va + 4, 48);
    rt.mem.write_u64(va + 8, ov);
    rt.mem.write_u64(va + 16, save);
    let out = rt.heap_alloc(64, 16);
    let fmt = put(&rt, b"%d %.1f %d %d");
    let n = imp(&rt, &mut r, "vsnprintf", &[out, 64, fmt, va]);
    assert_eq!(gets(&rt, out), "99 1.5 1000 2000");
    assert_eq!(n, 16);
    // vsscanf walks the same structure
    rt.mem.write_u32(va, 48); // all gp registers used: pointers come from the overflow area
    let (c1, c2) = (rt.heap_alloc(8, 8), rt.heap_alloc(8, 8));
    rt.mem.write_u64(ov, c1);
    rt.mem.write_u64(ov + 8, c2);
    rt.mem.write_u64(va + 8, ov);
    let n = imp(&rt, &mut r, "vsscanf", &[put(&rt, b"5 6"), put(&rt, b"%d %d"), va]);
    assert_eq!((n, rt.mem.read_u32(c1), rt.mem.read_u32(c2)), (2, 5, 6));
}

#[test]
fn setjmp_longjmp_and_signal_bookkeeping() {
    let (rt, mut r) = rt_with(PathMap::default());
    let env = rt.heap_alloc(200, 16);
    r.gpr[RBX] = 0x1234;
    r.gpr[12] = 0x5678;
    assert_eq!(imp(&rt, &mut r, "_setjmp", &[env]), 0);
    r.gpr[RBX] = 0;
    r.gpr[12] = 0;
    assert_eq!(imp(&rt, &mut r, "longjmp", &[env, 0]), 1, "longjmp(env, 0) returns 1");
    assert_eq!((r.gpr[RBX], r.gpr[12]), (0x1234, 0x5678));
    assert_eq!(boot::take_longjmp(), Some(RETURN_SENTINEL));
    assert_eq!(boot::take_longjmp(), None);
    assert_eq!(imp(&rt, &mut r, "longjmp", &[env, 5]), 5);
    boot::take_longjmp();
    // sigaction records the handler and returns the old one
    let act = rt.heap_alloc(152, 16);
    rt.mem.write(act, &[0u8; 152]);
    rt.mem.write_u64(act, 0xdead);
    let old = rt.heap_alloc(152, 16);
    assert_eq!(imp(&rt, &mut r, "sigaction", &[2, act, 0]), 0);
    assert_eq!(rt.sig_handler(2), 0xdead);
    assert_eq!(imp(&rt, &mut r, "signal", &[2, 0xbeef]), 0xdead);
    assert_eq!(imp(&rt, &mut r, "sigaction", &[2, 0, old]), 0);
    assert_eq!(rt.mem.read_u64(old), 0xbeef);
    assert_eq!(imp(&rt, &mut r, "sigaction", &[9, act, 0]) as i64, -1);
    assert_eq!(errno(&rt, &r), 22);
    // sigset helpers
    let set = rt.heap_alloc(128, 16);
    imp(&rt, &mut r, "sigemptyset", &[set]);
    imp(&rt, &mut r, "sigaddset", &[set, 10]);
    assert_eq!(rt.mem.read_u64(set), 1 << 9);
    assert_eq!(imp(&rt, &mut r, "sigismember", &[set, 10]), 1);
    imp(&rt, &mut r, "sigprocmask", &[0, set, 0]);
    imp(&rt, &mut r, "sigprocmask", &[1, set, old]);
    assert_eq!(rt.mem.read_u64(old), 1 << 9);
    assert_eq!(imp(&rt, &mut r, "raise", &[2]), 0);
}

#[test]
fn files_dirs_stat_fcntl_rwlock_through_pathmap() {
    let d = tmpdir("fs");
    std::fs::write(d.join("a.txt"), b"12345").unwrap();
    std::fs::create_dir(d.join("sub")).unwrap();
    let (rt, mut r) = rt_with(data_map(&d));
    // opendir / readdir / closedir
    let dir = imp(&rt, &mut r, "opendir", &[put(&rt, b"/data")]);
    assert_ne!(dir, 0);
    let mut names = Vec::new();
    loop {
        let e = imp(&rt, &mut r, "readdir", &[dir]);
        if e == 0 {
            break;
        }
        names.push((gets(&rt, e + 19), rt.mem.read_vec(e + 18, 1).unwrap()[0]));
    }
    assert_eq!(names, vec![(".".into(), 4), ("..".into(), 4), ("a.txt".into(), 8), ("sub".into(), 4)]);
    assert_eq!(imp(&rt, &mut r, "closedir", &[dir]), 0);
    assert_eq!(imp(&rt, &mut r, "opendir", &[put(&rt, b"/nope")]), 0);
    // stat family
    let st = rt.heap_alloc(144, 16);
    assert_eq!(imp(&rt, &mut r, "__xstat", &[1, put(&rt, b"/data/a.txt"), st]), 0);
    assert_eq!(rt.mem.read_u64(st + 48), 5);
    assert_eq!(rt.mem.read_u32(st + 24) & 0o170000, 0o100000);
    assert!(rt.mem.read_u64(st + 88) > 1_000_000_000, "mtime set");
    assert_eq!(imp(&rt, &mut r, "stat", &[put(&rt, b"/data/sub"), st]), 0);
    assert_eq!(rt.mem.read_u32(st + 24) & 0o170000, 0o040000);
    assert_eq!(imp(&rt, &mut r, "stat", &[put(&rt, b"/data/zz"), st]) as i64, -1);
    assert_eq!(errno(&rt, &r), 2);
    assert_eq!(imp(&rt, &mut r, "stat", &[put(&rt, b"/etc/passwd"), st]) as i64, -1, "unmapped paths are refused");
    // mkdir / rename / remove / rmdir
    assert_eq!(imp(&rt, &mut r, "mkdir", &[put(&rt, b"/data/new"), 0o755]), 0);
    assert!(d.join("new").is_dir());
    assert_eq!(imp(&rt, &mut r, "rename", &[put(&rt, b"/data/a.txt"), put(&rt, b"/data/b.txt")]), 0);
    assert_eq!(imp(&rt, &mut r, "remove", &[put(&rt, b"/data/b.txt")]), 0);
    assert_eq!(imp(&rt, &mut r, "rmdir", &[put(&rt, b"/data/new")]), 0);
    assert!(!d.join("b.txt").exists() && !d.join("new").exists());
    // fcntl and dup on an open fd
    let fd = imp(&rt, &mut r, "open", &[put(&rt, b"/data/f.bin"), 0o102, 0o644]);
    assert!(fd >= 3);
    assert_eq!(imp(&rt, &mut r, "fcntl", &[fd, 1]), 0); // F_GETFD
    assert_eq!(imp(&rt, &mut r, "fcntl", &[fd, 2, 1]), 0); // F_SETFD
    let fd2 = imp(&rt, &mut r, "fcntl", &[fd, 0, 10]); // F_DUPFD >= 10
    assert!(fd2 >= 10);
    assert_eq!(imp(&rt, &mut r, "fcntl", &[77, 1]) as i64, -1);
    assert_eq!(errno(&rt, &r), 9);
    assert_eq!(imp(&rt, &mut r, "ftruncate", &[fd, 100]), 0);
    assert_eq!(std::fs::metadata(d.join("f.bin")).unwrap().len(), 100);
    imp(&rt, &mut r, "close", &[fd]);
    imp(&rt, &mut r, "close", &[fd2]);
    // rwlock: shared readers, exclusive writer
    let rw = rt.heap_alloc(64, 16);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_init", &[rw, 0]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_rdlock", &[rw]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_tryrdlock", &[rw]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_trywrlock", &[rw]), 16);
    imp(&rt, &mut r, "pthread_rwlock_unlock", &[rw]);
    imp(&rt, &mut r, "pthread_rwlock_unlock", &[rw]);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_wrlock", &[rw]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_tryrdlock", &[rw]), 16);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_unlock", &[rw]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_rwlock_destroy", &[rw]), 0);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn numbers_strings_time_locale_wchar_qsort_atomics() {
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(G2));
    // strtol / strtoul
    let end = rt.heap_alloc(8, 8);
    let s = put(&rt, b"  -0x1Fzz");
    assert_eq!(imp(&rt, &mut r, "strtol", &[s, end, 0]) as i64, -31);
    assert_eq!(rt.mem.read_u64(end), s + 7);
    let big = put(&rt, b"99999999999999999999");
    assert_eq!(imp(&rt, &mut r, "strtol", &[big, 0, 10]) as i64, i64::MAX);
    assert_eq!(errno(&rt, &r), 34);
    assert_eq!(imp(&rt, &mut r, "strtoul", &[put(&rt, b"-1"), 0, 10]), u64::MAX);
    // strtod
    let d = put(&rt, b"3.5e2xyz");
    imp(&rt, &mut r, "strtod", &[d, end]);
    assert_eq!(r.xmm_f64(0), 350.0);
    assert_eq!(rt.mem.read_u64(end), d + 5);
    // rand matches glibc's sequence for seed 1
    imp(&rt, &mut r, "srand", &[1]);
    assert_eq!(imp(&rt, &mut r, "rand", &[]), 1804289383);
    assert_eq!(imp(&rt, &mut r, "rand", &[]), 846930886);
    // time: 2021-03-04 05:06:07 UTC = 1614834367
    let tm = rt.heap_alloc(64, 16);
    let tp = rt.heap_alloc(8, 8);
    rt.mem.write_u64(tp, 1614834367);
    imp(&rt, &mut r, "gmtime_r", &[tp, tm]);
    assert_eq!(rt.mem.read_vec(tm, 36).unwrap().chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>(), vec![7, 6, 5, 4, 2, 121, 4, 62, 0]);
    assert_eq!(imp(&rt, &mut r, "mktime", &[tm]), 1614834367);
    let out = rt.heap_alloc(64, 16);
    let n = imp(&rt, &mut r, "strftime", &[out, 64, put(&rt, b"%Y-%m-%d %H:%M:%S %a %b %j"), tm]);
    assert_eq!(gets(&rt, out), "2021-03-04 05:06:07 Thu Mar 063");
    assert_eq!(n, 31);
    // environment
    imp(&rt, &mut r, "setenv", &[put(&rt, b"K"), put(&rt, b"v1"), 1]);
    assert_eq!(gets(&rt, imp(&rt, &mut r, "getenv", &[put(&rt, b"K")])), "v1");
    imp(&rt, &mut r, "setenv", &[put(&rt, b"K"), put(&rt, b"v2"), 0]);
    assert_eq!(gets(&rt, imp(&rt, &mut r, "getenv", &[put(&rt, b"K")])), "v1");
    assert_eq!(imp(&rt, &mut r, "getenv", &[put(&rt, b"NOPE")]), 0);
    // strtok, strspn
    let t = put(&rt, b"a,b;;c");
    let delim = put(&rt, b",;");
    let first = imp(&rt, &mut r, "strtok", &[t, delim]);
    assert_eq!(gets(&rt, first), "a");
    assert_eq!(gets(&rt, imp(&rt, &mut r, "strtok", &[0, delim])), "b");
    assert_eq!(gets(&rt, imp(&rt, &mut r, "strtok", &[0, delim])), "c");
    assert_eq!(imp(&rt, &mut r, "strtok", &[0, delim]), 0);
    assert_eq!(imp(&rt, &mut r, "strspn", &[put(&rt, b"aabbc"), put(&rt, b"ab")]), 4);
    // qsort + bsearch with a guest comparator
    let arr = rt.heap_alloc(32, 16);
    for (i, v) in [5i32, -2, 9, 0, 3, 3].iter().enumerate() {
        rt.mem.write_u32(arr + 4 * i as u64, *v as u32);
    }
    imp(&rt, &mut r, "qsort", &[arr, 6, 4, CMP_FN]);
    let sorted: Vec<i32> = (0..6).map(|i| rt.mem.read_u32(arr + 4 * i) as i32).collect();
    assert_eq!(sorted, vec![-2, 0, 3, 3, 5, 9]);
    let key = rt.heap_alloc(4, 4);
    rt.mem.write_u32(key, 5);
    assert_eq!(imp(&rt, &mut r, "bsearch", &[key, arr, 6, 4, CMP_FN]), arr + 16);
    rt.mem.write_u32(key, 4);
    assert_eq!(imp(&rt, &mut r, "bsearch", &[key, arr, 6, 4, CMP_FN]), 0);
    // locale and multibyte
    assert_eq!(gets(&rt, imp(&rt, &mut r, "setlocale", &[6, put(&rt, b"")])), "C");
    assert_eq!(gets(&rt, imp(&rt, &mut r, "setlocale", &[6, put(&rt, b"en_US.UTF-8")])), "en_US.UTF-8");
    assert_eq!(imp(&rt, &mut r, "setlocale", &[6, put(&rt, b"xx_YY")]), 0);
    let loc = imp(&rt, &mut r, "newlocale", &[0x1fff, put(&rt, b"C"), 0]);
    assert_ne!(loc, 0);
    assert_eq!(imp(&rt, &mut r, "uselocale", &[loc]), u64::MAX);
    assert_eq!(imp(&rt, &mut r, "uselocale", &[0]), loc);
    let wc = rt.heap_alloc(8, 8);
    let euro = put(&rt, "\u{20ac}x".as_bytes());
    assert_eq!(imp(&rt, &mut r, "mbrtowc", &[wc, euro, 4, 0]), 3);
    assert_eq!(rt.mem.read_u32(wc), 0x20ac);
    assert_eq!(imp(&rt, &mut r, "mbrtowc", &[wc, put(&rt, &[0xe2, 0x82]), 2, 0]) as i64, -2);
    assert_eq!(imp(&rt, &mut r, "mbrtowc", &[wc, put(&rt, &[0xff]), 1, 0]) as i64, -1);
    assert_eq!(errno(&rt, &r), 84);
    let mb = rt.heap_alloc(8, 8);
    assert_eq!(imp(&rt, &mut r, "wcrtomb", &[mb, 0x20ac, 0]), 3);
    assert_eq!(rt.mem.read_vec(mb, 3).unwrap(), "\u{20ac}".as_bytes());
    let wbuf = rt.heap_alloc(32, 16);
    assert_eq!(imp(&rt, &mut r, "mbstowcs", &[wbuf, euro, 8]), 2);
    assert_eq!(imp(&rt, &mut r, "wcslen", &[wbuf]), 2);
    let back = rt.heap_alloc(16, 16);
    assert_eq!(imp(&rt, &mut r, "wcstombs", &[back, wbuf, 16]), 4);
    assert_eq!(gets(&rt, back), "\u{20ac}x");
    assert_eq!(imp(&rt, &mut r, "towupper_l", &[b'a' as u64, 0]), b'A' as u64);
    // 16-byte atomics
    let cell = rt.heap_alloc(16, 16);
    imp(&rt, &mut r, "__atomic_store_16", &[cell, 11, 22, 5]);
    imp(&rt, &mut r, "__atomic_load_16", &[cell, 5]);
    assert_eq!((r.gpr[RAX], r.gpr[RDX]), (11, 22));
    let exp = rt.heap_alloc(16, 16);
    rt.mem.write_u64(exp, 11);
    rt.mem.write_u64(exp + 8, 22);
    assert_eq!(imp(&rt, &mut r, "__atomic_compare_exchange_16", &[cell, exp, 33, 44, 0, 5]), 1);
    assert_eq!(rt.mem.read_u64(cell + 8), 44);
    assert_eq!(imp(&rt, &mut r, "__atomic_compare_exchange_16", &[cell, exp, 1, 2, 0, 5]), 0);
    assert_eq!(rt.mem.read_u64(exp), 33, "expected is updated on failure");
    // _ITM_* and transactional new/delete forward to plain loads and malloc
    assert_eq!(imp(&rt, &mut r, "_ITM_RU8", &[cell]), 33);
    let p = imp(&rt, &mut r, "_ZGTtnam", &[24]);
    assert_ne!(p, 0);
    imp(&rt, &mut r, "_ZGTtdlPv", &[p]);
    assert_eq!(resolve("_ITM_registerTMCloneTable").0, Kind::Stubbed);
}

#[test]
fn munmap_reuses_zeroed_ranges_and_brk_grows() {
    let (rt, mut r) = rt_with(PathMap::default());
    let m = |rt: &Arc<Runtime>, r: &mut Regs| sc::sys(rt, r, 9, [0, 8192, 3, 0x22, u64::MAX, 0]) as u64;
    let a = m(&rt, &mut r);
    let b = m(&rt, &mut r);
    assert_eq!(b, a + 8192);
    rt.mem.write_u64(a + 100, 0xabcd);
    assert_eq!(imp(&rt, &mut r, "munmap", &[a, 8192]), 0);
    let c = m(&rt, &mut r);
    assert_eq!(c, a, "the freed range is reused");
    assert_eq!(rt.mem.read_u64(a + 100), 0, "and comes back zeroed");
    // partial unmap then coalesce: free both halves, one 16 KiB request fits
    imp(&rt, &mut r, "munmap", &[a, 4096]);
    imp(&rt, &mut r, "munmap", &[a + 4096, 4096]);
    imp(&rt, &mut r, "munmap", &[b, 8192]);
    let big = sc::sys(&rt, &mut r, 9, [0, 16384, 3, 0x22, u64::MAX, 0]) as u64;
    assert_eq!(big, a);
    assert_eq!(imp(&rt, &mut r, "munmap", &[a + 1, 4096]) as i64, -1);
    // brk
    let start = sc::sys(&rt, &mut r, 12, [0; 6]) as u64;
    assert_ne!(start, 0);
    assert_eq!(imp(&rt, &mut r, "brk", &[start + 8192]), 0);
    rt.mem.write_u64(start + 4096, 77);
    assert_eq!(sc::sys(&rt, &mut r, 12, [0; 6]) as u64, start + 8192);
    assert_eq!(imp(&rt, &mut r, "sbrk", &[0]), start + 8192);
    assert_eq!(imp(&rt, &mut r, "sbrk", &[4096]), start + 8192);
    assert_eq!(imp(&rt, &mut r, "brk", &[start]), 0);
    assert_eq!(imp(&rt, &mut r, "brk", &[start + 8192]), 0);
    assert_eq!(rt.mem.read_u64(start + 4096), 0, "shrunk memory is zero when regrown");
    assert_eq!(imp(&rt, &mut r, "brk", &[start + (1 << 40)]) as i64, -1);
}

#[test]
fn sockets_and_fork_are_logged_errors() {
    let (rt, mut r) = rt_with(PathMap::default());
    for n in ["socket", "connect", "bind", "getaddrinfo", "fork", "waitpid", "pipe"] {
        assert_eq!(resolve(n).0, Kind::Stubbed, "{n}");
    }
    assert_eq!(imp(&rt, &mut r, "socket", &[2, 1, 0]) as i64, -1);
    assert_eq!(errno(&rt, &r), 97);
    assert_eq!(imp(&rt, &mut r, "getaddrinfo", &[0, 0, 0, 0]) as i64, -4);
    assert_eq!(imp(&rt, &mut r, "fork", &[]) as i64, -1);
    assert_eq!(errno(&rt, &r), 38);
}

#[test]
fn pthread_exit_returns_its_value_to_join() {
    // the worker calls pthread_exit(0x55) from inside a guest function
    struct W;
    impl Dispatch for W {
        fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, _t: u64) {
            imp(rt, r, "pthread_exit", &[0x55]);
            unreachable!();
        }
    }
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(W));
    let tid = rt.heap_alloc(8, 8);
    let ret = rt.heap_alloc(8, 8);
    assert_eq!(imp(&rt, &mut r, "pthread_create", &[tid, 0, BASE + 0x1500, 0]), 0);
    assert_eq!(imp(&rt, &mut r, "pthread_join", &[rt.mem.read_u64(tid), ret]), 0);
    assert_eq!(rt.mem.read_u64(ret), 0x55);
}

#[test]
fn big_anonymous_mmap_is_reserved_and_committed_on_touch() {
    use crate::mem::{GuestMem, PAGE};
    let m = GuestMem::reserve(0x1000_0000, PAGE, 1 << 30).unwrap();
    let a = m.arena_reserve(256 << 20, 1 << 16).unwrap();
    // a small allocation after it is committed as usual and lies past the reserved range
    let s = m.arena_alloc(64, 16).unwrap();
    assert!(s >= a + (256 << 20));
    assert!(m.write_u64(s, 7));
    // the reserved range: commit the chunk the "fault" names, then the bytes read as zero and take writes
    let mid = a + (100 << 20) + 24;
    let host = m.ptr(mid, 8).unwrap() as u64;
    assert!(m.commit_fault(host));
    assert_eq!(m.read_u64(mid), 0);
    assert!(m.write_u64(mid, 0x1234));
    assert_eq!(m.read_u64(mid), 0x1234);
    // past the bump pointer: not handed out, so not committed
    let past = m.ptr(s + (4 << 20), 8).unwrap() as u64;
    assert!(!m.commit_fault(past));
    // decommit drops the page; recommitting reads zero again
    let page = mid & !(PAGE - 1);
    assert!(m.decommit(page, PAGE));
    assert!(m.commit_fault(host));
    assert_eq!(m.read_u64(mid), 0);
}

#[test]
fn host_call_restores_rsp_after_many_guest_callbacks() {
    // a lifted callee pops its return address on `ret`; rt.call must leave rsp where it was and never
    // write above it (qsort ran its comparator 1500 times on one register copy)
    struct P;
    impl Dispatch for P {
        fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, _t: u64) {
            assert_eq!(rt.mem.read_u64(r.gpr[RSP]), RETURN_SENTINEL);
            r.gpr[RSP] += 8;
        }
    }
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(P));
    let sp = r.gpr[RSP];
    rt.mem.write_u64(sp, 0xabcd);
    for _ in 0..50 {
        rt.call(&mut r, BASE + 0x1600);
    }
    assert_eq!(r.gpr[RSP], sp);
    assert_eq!(rt.mem.read_u64(sp), 0xabcd);
}

#[test]
fn signal_frame_matches_the_glibc_layout() {
    use crate::sigframe::*;
    let (rt, r) = rt_with(PathMap::default());
    let mut gpr = [0u64; 16];
    for (i, v) in gpr.iter_mut().enumerate() {
        *v = 0x1000 + i as u64;
    }
    gpr[RSP] = r.gpr[RSP];
    let xmm = [[7u64, 8u64]; 16];
    let f = write_frame(&rt.mem, &gpr, 0x401234, 0x246, 0x1f80, &xmm, 8, 1, 0x401234, 0).unwrap();
    assert!(f.sp % 16 == 0 && f.sp < f.info && f.info < f.uc && f.uc + UC_SIZE <= gpr[RSP] - 128);
    assert_eq!(rt.mem.read_u32(f.info), 8);
    assert_eq!(rt.mem.read_u32(f.info + 8), 1);
    assert_eq!(rt.mem.read_u64(f.info + 16), 0x401234);
    // gregs: REG_R8 = 0, REG_RDI = 8, REG_RAX = 13, REG_RSP = 15, REG_RIP = 16
    let g = f.uc + UC_MCONTEXT;
    assert_eq!(rt.mem.read_u64(g), 0x1000 + R8 as u64);
    assert_eq!(rt.mem.read_u64(g + 8 * 8), 0x1000 + RDI as u64);
    assert_eq!(rt.mem.read_u64(g + 13 * 8), 0x1000);
    assert_eq!(rt.mem.read_u64(g + 15 * 8), gpr[RSP]);
    assert_eq!(rt.mem.read_u64(g + 16 * 8), 0x401234);
    let fp = rt.mem.read_u64(f.uc + UC_FPREGS_PTR);
    assert_eq!(rt.mem.read_u32(fp + 24), 0x1f80);
    assert_eq!(rt.mem.read_u64(fp + 160), 7);
    let (back, rip, efl) = read_frame(&rt.mem, f.uc);
    assert_eq!((back, rip, efl), (gpr, 0x401234, 0x246));
}
