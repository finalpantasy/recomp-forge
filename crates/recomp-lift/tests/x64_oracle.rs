//! x86-64 proof by oracle: the C corpus at the end of this file is compiled twice with
//! `clang --target=x86_64-w64-mingw32` (-O2 and -O1) into a DLL, recomp-cfg builds the
//! Program, every exported function is lifted with the x64 frontend, emitted as C, rebuilt
//! for the host as a DLL and diffed against Unicorn by the `recomp-oracle` binary on 2,000
//! inputs each (edge values included). The -O1 build keeps the flags live at return and
//! compares rflags for the cases marked so. Skips with a note when a toolchain or the oracle
//! binary is missing.
use recomp_cfg::{analyze, Manifest, Options};
use recomp_core::Image;
use recomp_lift::passes::optimize;
use recomp_lift::{c_backend, x64};
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR") {
        return PathBuf::from(d);
    }
    std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p).find(|d| {
                d.join("x86_64-w64-mingw32-clang.exe").exists()
                    || d.join("x86_64-w64-mingw32-clang").exists()
            })
        })
        .unwrap_or_default()
}

fn oracle_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RECOMP_ORACLE") {
        let p = PathBuf::from(p);
        return p.exists().then_some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.parent()?;
    let p = dir.join(if cfg!(windows) {
        "recomp-oracle.exe"
    } else {
        "recomp-oracle"
    });
    p.exists().then_some(p)
}

const I: &str = "[[arg]]\nkind = \"int\"\n";
fn int(min: i64, max: i64) -> String {
    format!("[[arg]]\nkind = \"int\"\nmin = {min}\nmax = {max}\n")
}
fn buf(size: u32) -> String {
    format!("[[arg]]\nkind = \"buf\"\nsize = {size}\n")
}

/// (function, args TOML, compared return registers, compare rflags in the -O1 build)
fn cases() -> Vec<(&'static str, String, usize, bool)> {
    let i2 = I.repeat(2);
    let i3 = I.repeat(3);
    let i4 = I.repeat(4);
    vec![
        ("sum_arr", buf(64) + &int(0, 16), 1, true),
        ("poly", i3.clone(), 1, true),
        ("sw", int(-3, 15), 1, false),
        ("mulhi_u", i2.clone(), 1, false),
        ("mulhi_s", i2.clone(), 1, false),
        ("divc_u", I.into(), 1, false),
        ("divc_s", I.into(), 1, false),
        ("divc_u64", I.into(), 1, false),
        ("divv_u", i2.clone(), 1, false),
        ("divv_s", i2.clone(), 1, false),
        ("divv_s64", i2.clone(), 1, false),
        ("divv_u32", i2.clone(), 1, false),
        ("bits", I.into(), 1, false),
        ("bits_hw", i2.clone(), 1, false),
        ("bswaps", i2.clone(), 1, true),
        ("shv", i2.clone(), 1, true),
        ("shv32", i2.clone(), 1, true),
        ("shv_small", i3.clone(), 1, true),
        ("rot", i2.clone(), 1, false),
        ("sel", i3.clone(), 1, true),
        ("minmax", i4.clone(), 1, true),
        ("cmps", i2.clone(), 1, true),
        ("bt_ops", i2.clone(), 1, false),
        ("buf_rw", buf(48), 0, false),
        ("fill", buf(64) + I + &int(0, 64), 0, false),
        ("copy", buf(64) + &buf(64) + &int(0, 64), 0, false),
        ("add128", i4.clone(), 1, true),
        ("absdiff", i2.clone(), 1, true),
        ("nots", i2.clone(), 1, true),
        ("strlen_n", buf(32) + &int(0, 32), 1, true),
        ("gcd", i2.clone(), 1, false),
        ("kbits", I.into(), 1, true),
        ("sext_mix", i3.clone(), 1, false),
        ("sdiv_pow2", i2.clone(), 1, false),
        ("fields", buf(16), 1, false),
        ("bytes", i2.clone(), 1, true),
        ("xchg_t", i2.clone(), 1, false),
        ("mul32", i4.clone(), 1, false),
        ("imul3", i2.clone(), 1, false),
        ("md_small", i2.clone(), 1, false),
    ]
}

/// The image bytes from `from` to the end of the last section (zero gaps), so jump tables in
/// .rdata come along with the code.
fn flat_from(img: &Image, from: u64) -> Vec<u8> {
    let end = img
        .sections
        .iter()
        .map(|s| s.vaddr.0 + s.size)
        .max()
        .unwrap();
    let mut out = vec![0u8; (end - from) as usize];
    for s in &img.sections {
        let (lo, hi) = (
            s.vaddr.0.max(from),
            (s.vaddr.0 + s.data.len() as u64).min(end),
        );
        if lo < hi {
            let src = &s.data[(lo - s.vaddr.0) as usize..(hi - s.vaddr.0) as usize];
            out[(lo - from) as usize..(hi - from) as usize].copy_from_slice(src);
        }
    }
    out
}

/// Mismatch lists of one build level: (lifted vs Unicorn, lifted vs native hardware, native vs Unicorn).
struct Level {
    unicorn: Vec<String>,
    native: Vec<String>,
    refs: Vec<String>,
    native_ran: bool,
}

fn run_level(level: &str, flags_live: bool, cc: &Path, oracle: &Path) -> Level {
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("x64_oracle_{level}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("corpus.c"), CORPUS_C).unwrap();
    let guest = dir.join("corpus.dll");
    let out = Command::new(cc)
        .args([
            &format!("-{level}"),
            "-mgeneral-regs-only",
            "-fno-vectorize",
            "-fno-slp-vectorize",
            "-falign-functions=4096",
            "-ffreestanding",
            "-nostdlib",
            "-shared",
            "-fuse-ld=lld",
            "-Wl,--image-base=0x230000",
            "-o",
        ])
        .arg(&guest)
        .arg(dir.join("corpus.c"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "guest build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let data = std::fs::read(&guest).unwrap();
    let img = Image::parse(&data).expect("PE parses");
    let exports: Vec<(String, u64)> = {
        use object::Object;
        let obj = object::File::parse(&*data).unwrap();
        obj.exports()
            .unwrap()
            .iter()
            .map(|e| (String::from_utf8_lossy(e.name()).to_string(), e.address()))
            .collect()
    };
    let (prog, _) = analyze(&img, &Manifest::default(), &Options::default());
    let abi = x64::win64_abi(flags_live);
    let mut funcs = vec![];
    let mut unhandled = vec![];
    let mut wrappers = String::from(
        "#include \"recomp_rt.h\"\n\
         void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t t) { (void)m; (void)t; r->rip = 0xd15ull; }\n\
         void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t a, uint32_t w) { (void)m; (void)a; (void)w; r->gpr[0] ^= 0xbadull; }\n",
    );
    let mut names = vec![];
    for (name, args, ret, fl) in cases() {
        let entry = exports
            .iter()
            .find(|e| e.0 == name)
            .unwrap_or_else(|| panic!("{name} not exported"))
            .1;
        let f = prog
            .function(recomp_core::Addr(entry))
            .unwrap_or_else(|| panic!("recomp-cfg found no function {name} at {entry:#x}"));
        let l = x64::lift_function(&img, f);
        for (a, _) in &l.unhandled_words {
            let m = x64::decode_at(&img, *a)
                .map(|i| format!("{:?}", i.mnemonic()))
                .unwrap_or_default();
            unhandled.push(format!("{level} {name} {a:#x}: {m}"));
        }
        let mut opt = l.func.clone();
        optimize(&mut opt, &abi);
        wrappers += &format!(
            "void {f}(GuestRegsX64 *r, GuestMem *m);\n__declspec(dllexport) void w_{name}(GuestRegsX64 *r, GuestMem *m) {{ {f}(r, m); }}\n",
            f = opt.name
        );
        let code = flat_from(&img, entry);
        let hex: String = code.iter().map(|b| format!("{b:02x}")).collect();
        let flags = fl && flags_live;
        let regions = if args.contains("\"buf\"") {
            "[\"data\"]"
        } else {
            "[]"
        };
        let toml = format!(
            "arch = \"x86_64\"\nabi = \"win64\"\n[code]\nbytes = \"{hex}\"\nbase = {entry}\n{args}[compare]\nret = {ret}\nflags = {flags}\nregions = {regions}\n"
        );
        std::fs::write(dir.join(format!("{name}.toml")), toml).unwrap();
        funcs.push(opt);
        names.push((name, flags));
    }
    assert!(
        unhandled.is_empty(),
        "unhandled instructions:\n{}",
        unhandled.join("\n")
    );
    std::fs::write(dir.join("recomp_rt.h"), c_backend::runtime_header_x64()).unwrap();
    std::fs::write(dir.join("lifted.c"), c_backend::emit_unit_x64(&funcs)).unwrap();
    std::fs::write(dir.join("wrap.c"), wrappers).unwrap();
    let dll = dir.join("lifted_host.dll");
    let out = Command::new(cc)
        .args(["-O2", "-Wall", "-Werror", "-shared", "-o"])
        .arg(&dll)
        .args(["lifted.c", "wrap.c"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "host build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let native_dll = dll.clone(); // the integer corpus has no NaN rule: one build serves both references
    let mut failed = vec![];
    let mut lv = Level {
        unicorn: vec![],
        native: vec![],
        refs: vec![],
        native_ran: cfg!(all(windows, target_arch = "x86_64")),
    };
    for (name, flags) in names {
        let out = Command::new(oracle)
            .arg("run")
            .arg(dir.join(format!("{name}.toml")))
            .arg("--candidate")
            .arg(&dll)
            .args([
                "--symbol",
                &format!("w_{name}"),
                "--iters",
                "2000",
                "--seed",
                "11",
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        let ok = out.status.success()
            && err.contains("all inputs matched")
            && err.contains("2000 inputs run, 0 skipped");
        eprintln!(
            "-{level} {name:<10} {}{}",
            if ok { "2000/2000 match" } else { "MISMATCH" },
            if flags { " (rflags compared)" } else { "" }
        );
        if !ok {
            failed.push(format!("--- -{level} {name}\n{err}"));
        }
        if lv.native_ran {
            let out = Command::new(oracle)
                .arg("run")
                .arg(dir.join(format!("{name}.toml")))
                .arg("--candidate")
                .arg(&native_dll)
                .args([
                    "--symbol",
                    &format!("w_{name}"),
                    "--iters",
                    "2000",
                    "--seed",
                    "11",
                    "--ref",
                    "native",
                ])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            let ok = out.status.success()
                && err.contains("all inputs matched")
                && err.contains("2000 inputs run, 0 skipped");
            eprintln!(
                "-{level} {name:<10} lifted vs native hardware: {}",
                if ok { "2000/2000 match" } else { "MISMATCH" }
            );
            if !ok {
                lv.native.push(format!(
                    "--- -{level} {name} (native)\n{}",
                    err.lines().take(14).collect::<Vec<_>>().join("\n")
                ));
            }
            let out = Command::new(oracle)
                .arg("compare-refs")
                .arg(dir.join(format!("{name}.toml")))
                .args(["--iters", "2000", "--seed", "11"])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            let ok = out.status.success() && err.contains("2000 inputs run, 0 skipped");
            eprintln!(
                "-{level} {name:<10} native vs Unicorn: {}",
                if ok { "2000/2000 match" } else { "DIFFER" }
            );
            if !ok {
                lv.refs.push(format!(
                    "--- -{level} {name} (native vs Unicorn)\n{}",
                    err.lines().take(14).collect::<Vec<_>>().join("\n")
                ));
            }
        }
    }
    lv.unicorn = failed;
    lv
}

#[test]
fn x64_lifted_c_matches_unicorn() {
    let dir_c = clang_dir();
    let cc = dir_c.join(if cfg!(windows) {
        "x86_64-w64-mingw32-clang.exe"
    } else {
        "x86_64-w64-mingw32-clang"
    });
    if !cc.exists() {
        eprintln!("NOTE: no x86_64-w64-mingw32-clang (set RECOMP_CLANG_DIR); skipping the x64 oracle test");
        return;
    }
    let Some(oracle) = oracle_exe() else {
        eprintln!("NOTE: recomp-oracle binary not found (build it next to this test or set RECOMP_ORACLE); skipping");
        return;
    };
    let (o2, o1) = (
        run_level("O2", false, &cc, &oracle),
        run_level("O1", true, &cc, &oracle),
    );
    let native_ran = o2.native_ran;
    let (mut failed, mut native, mut refs) = (o2.unicorn, o2.native, o2.refs);
    failed.extend(o1.unicorn);
    native.extend(o1.native);
    refs.extend(o1.refs);
    eprintln!(
        "x64 oracle: {} cases x 2 builds, {} mismatching",
        cases().len(),
        failed.len()
    );
    if native_ran {
        eprintln!(
            "NATIVE: lifted vs native hardware: {} mismatching of {} (2 builds)",
            native.len(),
            2 * cases().len()
        );
        eprintln!(
            "NATIVE: native vs Unicorn: {} differing of {} (2 builds)",
            refs.len(),
            2 * cases().len()
        );
        for r in &refs {
            eprintln!("{r}");
        }
        assert!(
            native.is_empty(),
            "{} functions differ from native hardware:\n{}",
            native.len(),
            native.join("\n")
        );
    } else {
        eprintln!("NOTE: no native x86-64 Windows host; skipped the native-hardware pass");
    }
    assert!(
        failed.is_empty(),
        "{} functions differ from Unicorn:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

const CORPUS_C: &str = r#"/* x86-64 integer oracle corpus: compiled by tests/x64_oracle.rs, lifted, rebuilt for the
   host and diffed against Unicorn. Leaf functions only, no libc. */
typedef unsigned long long u64; typedef long long i64; typedef unsigned int u32;
typedef unsigned short u16; typedef unsigned char u8;
#define E __declspec(dllexport)
int __stdcall DllMainCRTStartup(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }

E int sum_arr(const int *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i] * (i + 1); return s; }
E u64 poly(u64 x, u64 a, u64 b) { return x * x * a + x * b - (x >> 3); }
E int sw(int x) {
    switch (x) {
    case 0: return 11; case 1: return 27; case 2: return -3; case 3: return 99;
    case 4: return x * 7; case 5: return 1234; case 6: return -77; case 7: return 5;
    case 8: return 64; case 9: return 3; case 10: return 888; case 11: return x ^ 0x55;
    default: return -1;
    }
}
E u64 mulhi_u(u64 a, u64 b) { return (u64)(((unsigned __int128)a * b) >> 64); }
E i64 mulhi_s(i64 a, i64 b) { return (i64)(((__int128)a * b) >> 64); }
E u32 divc_u(u32 x) { return x / 7 + x % 13 + x / 1000; }
E int divc_s(int x) { return x / -9 + x % 5 + x / 16; }
E u64 divc_u64(u64 x) { return x / 10 + x % 3; }
E u64 divv_u(u64 a, u64 b) { return b ? a / b + a % b * 3 : 0; }
E int divv_s(int a, int b) { return (b == 0 || (a == (-2147483647 - 1) && b == -1)) ? 0 : (a / b) ^ (a % b); }
E i64 divv_s64(i64 a, i64 b) { return (b == 0 || (a == (-9223372036854775807LL - 1) && b == -1)) ? 0 : (a / b) + (a % b); }
E u32 divv_u32(u32 a, u32 b) { return b ? a / b * 5 + a % b : 7; }
E int bits(u64 x) { return __builtin_popcountll(x) + (x ? __builtin_ctzll(x) * 3 + __builtin_clzll(x) * 5 : 1); }
__attribute__((target("popcnt,lzcnt,bmi"))) E int bits_hw(u64 x, u32 y) {
    int a = x ? __builtin_clzll(x) : 64, b = x ? __builtin_ctzll(x) : 64;
    int c = y ? __builtin_clz(y) : 32, d = y ? __builtin_ctz(y) : 32;
    return __builtin_popcountll(x) * 7 + a * 3 + b * 5 + c * 11 + d * 13 + __builtin_popcount(y);
}
E u64 bswaps(u64 x, u32 y) { return __builtin_bswap64(x) ^ __builtin_bswap32(y); }
E u64 shv(u64 a, int s) { return (a << (s & 63)) ^ (a >> ((s * 3) & 63)) ^ (u64)((i64)a >> ((s >> 2) & 63)); }
E u32 shv32(u32 a, int s) { return (a << (s & 31)) + (a >> ((s >> 5) & 31)) + (u32)((int)a >> ((s >> 10) & 31)); }
E u32 shv_small(u16 a, u8 b, int s) {
    u16 x = (u16)(a << (s & 15)); u8 y = (u8)(b >> (s & 7)); signed char z = (signed char)((signed char)b >> ((s >> 3) & 7));
    return x * 3u + y + (u32)z;
}
E u64 rot(u64 a, int s) {
    return __builtin_rotateleft64(a, s & 63) ^ __builtin_rotateright32((u32)a, (s >> 6) & 31)
         ^ __builtin_rotateleft16((u16)a, (s >> 11) & 15) ^ __builtin_rotateright8((u8)a, 3);
}
E i64 sel(i64 a, i64 b, i64 c) { return a < b ? c : a + b; }
E u64 minmax(u64 a, u64 b, i64 c, i64 d) { u64 m = a < b ? a : b; i64 n = c > d ? c : d; return m * 3 + (u64)n; }
E int cmps(i64 a, i64 b) {
    u64 ua = (u64)a, ub = (u64)b; int ia = (int)a, ib = (int)b;
    return (a < b) + 2 * (ua < ub) + 4 * (a == b) + 8 * (ia > ib) + 16 * ((u32)ia <= (u32)ib)
         + 32 * ((short)a < (short)b) + 64 * ((u8)a > (u8)b) + 128 * (a >= 0);
}
E u64 bt_ops(u64 x, int n) {
    u64 r = (x >> (n & 63)) & 1; x |= 1ull << ((n >> 6) & 63); x &= ~(1ull << ((n >> 12) & 63));
    return x * 2 + r;
}
E void buf_rw(u8 *p) {
    u32 a = *(u32 *)(p + 4); u16 b = *(u16 *)(p + 10); signed char c = (signed char)p[1]; u64 d = *(u64 *)(p + 16);
    *(u64 *)(p + 24) = d + a; *(u16 *)(p + 2) = (u16)(b * 3 + c); p[0] = (u8)(a >> 5); *(int *)(p + 32) = c * b;
}
E void fill(u8 *p, int c, u64 n) { __asm__ volatile("rep stosb" : "+D"(p), "+c"(n) : "a"(c) : "memory"); }
E void copy(u8 *d, const u8 *s, u64 n) { __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory"); }
E u64 add128(u64 alo, u64 ahi, u64 blo, u64 bhi) {
    unsigned __int128 a = ((unsigned __int128)ahi << 64) | alo, b = ((unsigned __int128)bhi << 64) | blo;
    unsigned __int128 c = a + b, d = a - b;
    return (u64)(c >> 64) ^ (u64)d ^ (u64)(d >> 64) ^ (u64)(a < b);
}
E int absdiff(int a, int b) { int d = a - b; return d < 0 ? -d : d; }
E u64 nots(u64 a, int b) { return ~a ^ (u64)(-(i64)b); }
E int strlen_n(const char *s, int n) { int i = 0; while (i < n && s[i]) i++; return i; }
E u32 gcd(u32 a, u32 b) { while (b) { u32 t = a % b; a = b; b = t; } return a; }
E int kbits(u64 x) { int n = 0; while (x) { x &= x - 1; n++; } return n; }
E i64 sext_mix(int a, short b, signed char c) { return (i64)a * 3 + (i64)b * (i64)c + ((i64)a >> 1); }
E i64 sdiv_pow2(i64 a, int b) { return a / 8 + (i64)b / 4 + a % 16; }
struct S { char a; short b; int c; long long d; };
E long long fields(struct S *s) { s->a += 1; s->b = (short)(s->b * 3); s->c ^= s->a; s->d += s->c; return s->d + s->b; }
E u8 bytes(u8 a, u8 b) { return (u8)(a * b) ^ (u8)(a + b) ^ (u8)(a > b); }
E u64 xchg_t(u64 a, u64 b) { __asm__("xchg %0, %1" : "+r"(a), "+r"(b)); return a * 3 + b; }
E u64 mul32(u32 a, u32 b, int c, int d) { return (u64)a * b + (u64)((i64)c * d); }
E u64 imul3(u64 a, int b) { return a * 13 + (u64)(b * -7) + a * 1000; }
E u64 md_small(u32 a, u32 b) {
    u32 r1 = a, bb = (b & 0x7f) | 1;
    __asm__("mulb %b1" : "+a"(r1) : "q"(bb) : "cc");
    u32 r2 = a, sb = b >> 8;
    __asm__("imulb %b1" : "+a"(r2) : "q"(sb) : "cc");
    u32 q = (a >> 8) & 0xffff, rem = 0, dd = (b >> 16) | 0x100;
    __asm__("divw %w2" : "+a"(q), "+d"(rem) : "r"(dd) : "cc");
    i64 sq = (short)(a >> 3), sr = sq < 0 ? -1 : 0; i64 sd = (signed char)(b >> 24) | 1;
    __asm__("idivq %2" : "+a"(sq), "+d"(sr) : "r"(sd) : "cc");
    return ((u64)(r1 & 0xffff) << 48) ^ ((u64)(r2 & 0xffff) << 32) ^ ((u64)(q & 0xffff) << 16) ^ (rem & 0xffff) ^ (u64)sq ^ ((u64)sr << 7);
}
"#;
