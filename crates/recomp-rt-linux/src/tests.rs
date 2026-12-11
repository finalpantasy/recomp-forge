use crate::elf::ElfImage;
use crate::mem::GuestMem;
use crate::regs::*;
use crate::runtime::*;
use crate::syscall;
use std::sync::Arc;

const BASE: u64 = 0x400000;
const HELLO: u64 = BASE + 0x100;
const TDATA: u64 = 0xdead_beef_cafe_f00d;

/// Generated ELF64: one PT_LOAD at 0x400000 holding "hello\0" at +0x100 and 8 bytes of .tdata at
/// +0x108, and a PT_TLS (filesz 8, memsz 16, align 8).
fn build_elf() -> Vec<u8> {
    let mut f = vec![0u8; 0x200];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[18..20].copy_from_slice(&62u16.to_le_bytes());
    f[24..32].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&2u16.to_le_bytes());
    let ph = |f: &mut Vec<u8>, i: usize, ty: u32, off: u64, va: u64, fsz: u64, msz: u64, al: u64| {
        let o = 64 + i * 56;
        f[o..o + 4].copy_from_slice(&ty.to_le_bytes());
        f[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        f[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        f[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
        f[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
        f[o + 48..o + 56].copy_from_slice(&al.to_le_bytes());
    };
    ph(&mut f, 0, 1, 0, BASE, 0x200, 0x2000, 0x1000);
    ph(&mut f, 1, 7, 0x108, BASE + 0x108, 8, 16, 8);
    f[0x100..0x106].copy_from_slice(b"hello\0");
    f[0x108..0x110].copy_from_slice(&TDATA.to_le_bytes());
    f
}

pub(crate) fn rt_with(path_map: PathMap) -> (Arc<Runtime>, Regs) {
    let file = build_elf();
    let img = ElfImage::parse(&file).unwrap();
    let cfg = Config { arena_len: 256 << 20, path_map, ..Default::default() };
    let rt = Runtime::new(&img, &file, cfg).unwrap();
    let regs = rt.new_main_regs().unwrap();
    (rt, regs)
}

/// What lifted code does for `call name`: load the SysV argument registers, call the stub address.
pub(crate) fn imp(rt: &Arc<Runtime>, r: &mut Regs, name: &str, args: &[u64]) -> u64 {
    for (i, a) in args.iter().enumerate() {
        r.gpr[ARG_REGS[i]] = *a;
    }
    let t = rt.import_addr(name);
    rt.call(r, t)
}

struct Guest;
const MAIN_FN: u64 = BASE + 0x1000;
const WORKER_FN: u64 = BASE + 0x1100;

impl Dispatch for Guest {
    fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, target: u64) {
        match target {
            // uint64 main(void): p = malloc(64); memcpy(p, "hello", 6); lock/unlock a mutex;
            // return strlen(p) * 1000 + (fs:0 == fs_base) * 100 + low byte of tdata
            MAIN_FN => {
                let p = imp(rt, r, "malloc", &[64]);
                imp(rt, r, "memcpy", &[p, HELLO, 6]);
                let m = p + 16;
                imp(rt, r, "pthread_mutex_init", &[m, 0]);
                assert_eq!(imp(rt, r, "pthread_mutex_lock", &[m]), 0);
                assert_eq!(imp(rt, r, "pthread_mutex_unlock", &[m]), 0);
                let n = imp(rt, r, "strlen", &[p]);
                let tp_ok = (rt.fs_read64(r, 0) == r.fs_base) as u64;
                let tv = rt.mem.read_u64(rt.tls_get_addr(r, 0)) & 0xff;
                r.gpr[RAX] = n * 1000 + tp_ok * 100 + tv;
            }
            // void *worker(void *arg): lock arg+0x100 mutex, ++*(u64*)arg, unlock, return 7
            WORKER_FN => {
                let arg = r.gpr[RDI];
                let m = arg + 16;
                imp(rt, r, "pthread_mutex_lock", &[m]);
                rt.mem.write_u64(arg, rt.mem.read_u64(arg) + 1);
                imp(rt, r, "pthread_mutex_unlock", &[m]);
                r.gpr[RAX] = 7;
            }
            _ => panic!("no guest function at {target:#x}"),
        }
    }
}

#[test]
fn parses_generated_elf() {
    let img = ElfImage::parse(&build_elf()).unwrap();
    assert_eq!(img.segments.len(), 1);
    assert_eq!(img.tls.as_ref().unwrap().memsz, 16);
    assert_eq!(img.span(), (BASE, BASE + 0x2000));
}

#[test]
fn guest_function_calls_malloc_memcpy_mutex() {
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(Guest));
    assert_eq!(rt.mem.read_vec(HELLO, 5).unwrap(), b"hello");
    // 5 chars * 1000 + fs:0 self pointer ok * 100 + low byte of .tdata (0x0d)
    assert_eq!(rt.call(&mut r, MAIN_FN), 5000 + 100 + 0x0d);
}

#[test]
fn tls_template_is_copied_per_thread() {
    let (rt, r) = rt_with(PathMap::default());
    let r2 = rt.new_main_regs().unwrap();
    assert_ne!(r.fs_base, r2.fs_base);
    for t in [&r, &r2] {
        assert_eq!(rt.mem.read_u64(rt.tls_get_addr(t, 0)), TDATA);
        assert_eq!(rt.mem.read_u64(rt.tls_get_addr(t, 8)), 0); // .tbss part is zero
        assert_eq!(rt.fs_read64(t, 0), t.fs_base);
        assert_eq!(rt.fs_read64(t, -16), TDATA); // %fs:-16 is the template start (memsz 16)
    }
    // writing one thread's copy leaves the other alone
    rt.fs_write64(&r, -16, 1);
    assert_eq!(rt.fs_read64(&r2, -16), TDATA);
}

#[test]
fn threads_and_mutex_counter() {
    let (rt, mut r) = rt_with(PathMap::default());
    rt.set_dispatch(Arc::new(Guest));
    let shared = imp(&rt, &mut r, "calloc", &[1, 64]);
    imp(&rt, &mut r, "pthread_mutex_init", &[shared + 16, 0]);
    let tids = imp(&rt, &mut r, "malloc", &[64]);
    for i in 0..4 {
        assert_eq!(imp(&rt, &mut r, "pthread_create", &[tids + i * 8, 0, WORKER_FN, shared]), 0);
    }
    let out = tids + 40;
    for i in 0..4 {
        let t = rt.mem.read_u64(tids + i * 8);
        assert_eq!(imp(&rt, &mut r, "pthread_join", &[t, out]), 0);
        assert_eq!(rt.mem.read_u64(out), 7);
    }
    assert_eq!(rt.mem.read_u64(shared), 4);
}

#[test]
fn heap_realloc_calloc_strings() {
    let (rt, mut r) = rt_with(PathMap::default());
    let p = imp(&rt, &mut r, "malloc", &[10]);
    imp(&rt, &mut r, "memcpy", &[p, HELLO, 6]);
    let q = imp(&rt, &mut r, "realloc", &[p, 5000]);
    assert_eq!(rt.mem.read_vec(q, 6).unwrap(), b"hello\0");
    let z = imp(&rt, &mut r, "calloc", &[10, 10]);
    assert_eq!(rt.mem.read_vec(z, 100).unwrap(), vec![0; 100]);
    assert_eq!(imp(&rt, &mut r, "strcmp", &[q, HELLO]), 0);
    assert_eq!(imp(&rt, &mut r, "memcmp", &[q, HELLO, 5]), 0);
    assert_eq!(imp(&rt, &mut r, "strchr", &[q, b'l' as u64]), q + 2);
    assert_eq!(imp(&rt, &mut r, "strstr", &[q, q + 3]), q + 3);
    imp(&rt, &mut r, "memset", &[q, b'x' as u64, 3]);
    assert_eq!(rt.mem.read_vec(q, 6).unwrap(), b"xxxlo\0");
    assert_eq!(imp(&rt, &mut r, "strncmp", &[q, HELLO, 3]) as i64 > 0, true);
    imp(&rt, &mut r, "free", &[q]);
    let again = imp(&rt, &mut r, "malloc", &[5000]);
    assert_eq!(again, q); // freed block of the same class is reused
}

#[test]
fn math_and_clock() {
    let (rt, mut r) = rt_with(PathMap::default());
    r.set_xmm_f64(0, 2.0);
    r.set_xmm_f64(1, 10.0);
    imp(&rt, &mut r, "pow", &[]);
    assert_eq!(r.xmm_f64(0), 1024.0);
    r.set_xmm_f32(0, 9.0);
    imp(&rt, &mut r, "sqrtf", &[]);
    assert_eq!(r.xmm_f32(0), 3.0);
    r.set_xmm_f64(0, 16.0);
    imp(&rt, &mut r, "__pow_finite", &[]); // finite alias exists; (16, 10) -> big, just must not panic
    let ts = imp(&rt, &mut r, "malloc", &[16]);
    assert_eq!(imp(&rt, &mut r, "clock_gettime", &[1, ts]), 0);
    let a = rt.mem.read_u64(ts) * 1_000_000_000 + rt.mem.read_u64(ts + 8);
    imp(&rt, &mut r, "clock_gettime", &[1, ts]);
    let b = rt.mem.read_u64(ts) * 1_000_000_000 + rt.mem.read_u64(ts + 8);
    assert!(b >= a && a > 0);
}

#[test]
fn files_with_path_mapping_and_syscalls() {
    let dir = std::env::temp_dir().join(format!("rtlinux-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"0123456789").unwrap();
    let pm = PathMap { rules: vec![("/game".into(), dir.clone())], ..Default::default() };
    let (rt, mut r) = rt_with(pm);
    let buf = imp(&rt, &mut r, "malloc", &[64]);
    rt.mem.write(buf, b"/game/a.txt\0");
    let fd = imp(&rt, &mut r, "open", &[buf, 0, 0]);
    assert!(fd >= 3);
    assert_eq!(imp(&rt, &mut r, "lseek", &[fd, 4, 0]), 4);
    assert_eq!(imp(&rt, &mut r, "read", &[fd, buf + 32, 3]), 3);
    assert_eq!(rt.mem.read_vec(buf + 32, 3).unwrap(), b"456");
    // fstat through the raw syscall instruction path: rax=5, rdi=fd, rsi=buf
    r.gpr[RAX] = 5;
    r.gpr[RDI] = fd;
    r.gpr[RSI] = buf + 8;
    syscall::syscall_insn(&rt, &mut r);
    assert_eq!(r.gpr[RAX], 0);
    assert_eq!(rt.mem.read_u64(buf + 8 + 48), 10);
    // write through open(O_CREAT|O_WRONLY)
    rt.mem.write(buf, b"/game/b.txt\0");
    let w = imp(&rt, &mut r, "open", &[buf, 0o101, 0o644]);
    rt.mem.write(buf + 32, b"abc");
    assert_eq!(imp(&rt, &mut r, "write", &[w, buf + 32, 3]), 3);
    imp(&rt, &mut r, "close", &[w]);
    assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"abc");
    // unmapped and escaping paths are refused with errno
    rt.mem.write(buf, b"/etc/passwd\0");
    assert_eq!(imp(&rt, &mut r, "open", &[buf, 0, 0]) as i64, -1);
    assert_eq!(rt.mem.read_u32(r.fs_base + crate::libc::ERRNO_OFF), 2);
    rt.mem.write(buf, b"/game/../x\0");
    assert_eq!(imp(&rt, &mut r, "open", &[buf, 0, 0]) as i64, -1);
    // libc syscall(): number in rdi. getpid = 39
    assert_eq!(imp(&rt, &mut r, "syscall", &[39]), std::process::id() as u64);
    // mmap anonymous is zero and page aligned
    let m = imp(&rt, &mut r, "mmap", &[0, 8192, 3, 0x22, u64::MAX, 0]);
    assert_eq!(m % 4096, 0);
    assert_eq!(rt.mem.read_vec(m, 16).unwrap(), vec![0; 16]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stubs_log_and_succeed_and_dlsym() {
    let (rt, mut r) = rt_with(PathMap::default());
    for n in ["SteamAPI_Init", "_ZN4FMOD6System4initEijPv", "XOpenDisplay", "vkCreateInstance"] {
        assert_eq!(rt.imports.write().unwrap().bind(n) > 0, true);
        assert_eq!(imp(&rt, &mut r, n, &[1, 2]), 0);
    }
    assert!(rt.log.lock().unwrap().iter().any(|l| l == "Stubbed: XOpenDisplay"));
    let buf = imp(&rt, &mut r, "malloc", &[64]);
    rt.mem.write(buf, b"libvulkan.so.1\0");
    let h = imp(&rt, &mut r, "dlopen", &[buf, 2]);
    assert_ne!(h, 0);
    rt.mem.write(buf + 32, b"vkGetInstanceProcAddr\0");
    let f = imp(&rt, &mut r, "dlsym", &[h, buf + 32]);
    assert_ne!(f, 0);
    assert_eq!(rt.call(&mut r, f), 0); // calling the dlsym result runs the logging stub
    rt.mem.write(buf + 32, b"no_such_symbol\0");
    assert_eq!(imp(&rt, &mut r, "dlsym", &[h, buf + 32]), 0);
}

#[test]
fn syscall_numbers_in_use() {
    let (rt, mut r) = rt_with(PathMap::default());
    let b = imp(&rt, &mut r, "malloc", &[64]);
    // 39 getpid, 186 gettid, 78 getdents, 89 readlink, 61 wait4, 22 pipe, 234 tgkill
    let a = [0u64; 6];
    assert_eq!(syscall::sys(&rt, &mut r, 39, a), std::process::id() as i64);
    assert_eq!(syscall::sys(&rt, &mut r, 186, a), r.fs_base as i64);
    assert_eq!(syscall::sys(&rt, &mut r, 78, a), 0);
    assert_eq!(syscall::sys(&rt, &mut r, 89, a), -syscall::EFAULT);
    let p = rt.guest_str("/proc/self/exe");
    let buf = rt.heap_alloc(64, 16);
    let n = syscall::sys(&rt, &mut r, 89, [p, buf, 64, 0, 0, 0]);
    assert_eq!(rt.mem.read_vec(buf, n as usize).unwrap(), b"/game/bin/linux_x64/amtrucks");
    assert_eq!(syscall::sys(&rt, &mut r, 61, a), -syscall::ECHILD);
    assert_eq!(syscall::sys(&rt, &mut r, 22, a), -syscall::ENOSYS);
    assert_eq!(syscall::sys(&rt, &mut r, 234, a), 0);
    assert_eq!(syscall::sys(&rt, &mut r, 9999, a), -syscall::ENOSYS);
    // write(1) of a guest buffer, exit_group records the status
    rt.mem.write(b, b"x");
    assert_eq!(syscall::sys(&rt, &mut r, 1, [1, b, 1, 0, 0, 0]), 1);
    syscall::sys(&rt, &mut r, 231, [3, 0, 0, 0, 0, 0]);
    assert_eq!(rt.exited(), Some(3));
}

#[test]
fn reserve_is_translating_and_bounded() {
    let m = GuestMem::reserve(0x10000000, 0x2000, 1 << 20).unwrap();
    assert!(m.write_u64(0x10000010, 42));
    assert_eq!(m.read_u64(0x10000010), 42);
    assert!(!m.write_u64(0x10000000 + (1 << 21), 1));
}

#[test]
fn heap_is_safe_from_foreign_threads() {
    let (rt, _) = rt_with(PathMap::default());
    let hs: Vec<_> = (0..8)
        .map(|t| {
            let rt = rt.clone();
            std::thread::spawn(move || {
                let mut seen = vec![];
                for i in 0..500u64 {
                    let p = rt.heap_alloc(16 + (i % 7) * 40, 16);
                    assert!(p != 0);
                    rt.mem.write_u64(p, t * 1000 + i);
                    seen.push(p);
                    if i % 3 == 0 {
                        let q = seen.swap_remove(0);
                        rt.heap_free(q);
                    }
                }
                for p in &seen {
                    assert!(rt.mem.read_u64(*p) / 1000 == t);
                }
                seen
            })
        })
        .collect();
    let mut all: Vec<u64> = hs.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let n = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), n, "two live blocks share an address");
}
