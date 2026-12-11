//! x86-64 SSE/SSE2, atomics and wide-integer proof by oracle: the C corpus at the end of this
//! file is compiled twice with `clang --target=x86_64-w64-mingw32 -msse2` (-O2 and -O1) into a
//! DLL, recomp-cfg builds the Program, every exported function is lifted with the x64
//! frontend, emitted as C, rebuilt for the host as a DLL and diffed against Unicorn by the
//! `recomp-oracle` binary on 2,000 inputs each. Float arguments and buffers get NaNs with
//! random payloads (quiet and signaling), infinities, denormals, signed zeros and values far
//! outside the integer range. The -O1 build keeps the flags live at return and compares rflags
//! for the cases marked so.
//!
//! The host build defines `RF_X86_X87_NAN=1`: Unicorn (QEMU 5) picks between two NaN operands
//! of an SSE op with the x87 rule, where hardware returns the first operand (Intel SDM vol. 1
//! table 4-7). The default build of `recomp_rt.h` follows hardware.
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
const F: &str = "[[arg]]\nkind = \"float\"\n";
const D: &str = "[[arg]]\nkind = \"float\"\ndouble = true\n";
fn int(min: i64, max: i64) -> String {
    format!("[[arg]]\nkind = \"int\"\nmin = {min}\nmax = {max}\n")
}
fn buf(size: u32) -> String {
    format!("[[arg]]\nkind = \"buf\"\nsize = {size}\n")
}
fn fbuf(size: u32, double: bool) -> String {
    format!(
        "[[arg]]\nkind = \"buf\"\nsize = {size}\nfloats = \"{}\"\n",
        if double { "f64" } else { "f32" }
    )
}

/// (function, args TOML, compared integer return registers, compared xmm registers, compare
/// rflags in the -O1 build)
fn cases() -> Vec<(&'static str, String, usize, usize, bool)> {
    let f2 = F.repeat(2);
    let f3 = F.repeat(3);
    let d2 = D.repeat(2);
    vec![
        ("dot3", fbuf(32, false), 0, 1, false),
        ("cross3", fbuf(48, false), 0, 0, false),
        ("norm3", fbuf(32, false), 0, 0, false),
        ("mat4v", fbuf(96, false), 0, 0, false),
        ("mat4v_d", fbuf(192, true), 0, 0, false),
        ("lerpf", f3.clone(), 0, 1, false),
        ("clampf", f3.clone(), 0, 1, false),
        ("fmin_d", d2.clone(), 0, 1, false),
        ("f2i", F.into(), 1, 0, false),
        ("d2i", D.into(), 1, 0, false),
        ("f2l", F.into(), 1, 0, false),
        ("d2l", D.into(), 1, 0, false),
        ("i2f", I.into(), 0, 1, false),
        ("l2d", I.into(), 0, 1, false),
        ("u2f", I.into(), 0, 1, false),
        ("f2u", F.into(), 1, 0, false),
        ("d2u", D.into(), 1, 0, false),
        ("f2d", F.into(), 0, 1, false),
        ("d2f", D.into(), 0, 1, false),
        ("fcmp_lt", f2.clone(), 1, 0, true),
        ("fcmp_eq", d2.clone(), 1, 0, true),
        ("fsel", F.repeat(4), 0, 1, false),
        ("fmix", D.repeat(3), 0, 1, false),
        ("rint_ss", F.to_string() + D, 1, 0, false),
        ("rcp_ss", F.into(), 0, 1, false),
        ("shuf", fbuf(128, false), 0, 0, false),
        ("cmpmask", fbuf(128, false), 1, 0, false),
        ("ps_ops", fbuf(192, false), 0, 0, false),
        ("pd_ops", fbuf(192, true), 1, 0, false),
        ("ivec", buf(320), 1, 0, false),
        ("ivec16", buf(320), 0, 0, false),
        ("cvt_vec", fbuf(160, false), 0, 0, false),
        ("ss_ops", fbuf(128, false), 1, 0, true),
        ("at_add", buf(16) + I, 1, 0, true),
        ("at_cas", buf(16) + I + I, 1, 0, false),
        ("at_cas64", buf(16) + I + I, 1, 0, true),
        ("at_xchg", buf(32) + I, 1, 0, false),
        ("at_rmw", buf(32) + I, 1, 0, false),
        ("udiv128", I.repeat(3), 1, 0, false),
        ("sdiv128", I.repeat(3), 1, 0, false),
        ("shl128", I.repeat(2) + &int(0, 200), 1, 0, false),
        ("shld64", I.repeat(2) + &int(0, 200), 1, 0, true),
        ("shrd32", I.repeat(2) + &int(0, 200), 1, 0, true),
        ("csr", String::new(), 1, 0, false),
    ]
}

/// The image bytes from `from` to the end of the last section (zero gaps), so constants in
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
        .join(format!("x64_sse_oracle_{level}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("corpus.c"), CORPUS_C).unwrap();
    let guest = dir.join("corpus.dll");
    let out = Command::new(cc)
        .args([
            &format!("-{level}"),
            "-msse2",
            "-fno-math-errno",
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
    for (name, args, ret, vret, fl) in cases() {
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
                .map(|i| format!("{:?} ({:?})", i.mnemonic(), i.code()))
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
            "arch = \"x86_64\"\nabi = \"win64\"\n[code]\nbytes = \"{hex}\"\nbase = {entry}\n{args}[compare]\nret = {ret}\nvret = {vret}\nflags = {flags}\nregions = {regions}\n"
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
        .args([
            "-O2",
            "-Wall",
            "-Werror",
            "-DRF_X86_X87_NAN=1",
            "-shared",
            "-o",
        ])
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
    // Second build WITHOUT RF_X86_X87_NAN: the shipped default, which follows hardware NaN selection.
    let native_dll = dir.join("lifted_hw.dll");
    let out = Command::new(cc)
        .args(["-O2", "-Wall", "-Werror", "-shared", "-o"])
        .arg(&native_dll)
        .args(["lifted.c", "wrap.c"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "hardware-rule host build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
            failed.push(format!(
                "--- -{level} {name}\n{}",
                err.lines().take(12).collect::<Vec<_>>().join("\n")
            ));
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
fn x64_sse_lifted_c_matches_unicorn() {
    let dir_c = clang_dir();
    let cc = dir_c.join(if cfg!(windows) {
        "x86_64-w64-mingw32-clang.exe"
    } else {
        "x86_64-w64-mingw32-clang"
    });
    if !cc.exists() {
        eprintln!("NOTE: no x86_64-w64-mingw32-clang (set RECOMP_CLANG_DIR); skipping the x64 SSE oracle test");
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
        "x64 SSE oracle: {} cases x 2 builds, {} mismatching",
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
        // Findings, not lifter changes: shld/shrd leave AF undefined. (rcpss/rsqrtss run the host
        // instruction in this build, so their vendor-specific estimates match.)
        const FINDINGS: [&str; 1] = ["shld64"];
        let (known, unknown): (Vec<_>, Vec<_>) = native.iter().partition(|m| {
            FINDINGS.iter().any(|n| {
                m.starts_with(&format!("--- -O1 {n} ")) || m.starts_with(&format!("--- -O2 {n} "))
            }) || m.contains(" shrd32 ")
        });
        eprintln!(
            "NATIVE: {} known findings (undefined AF on shld/shrd), {} others",
            known.len(),
            unknown.len()
        );
        assert!(
            unknown.is_empty(),
            "{} functions differ from native hardware:\n{}",
            unknown.len(),
            unknown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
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

const CORPUS_C: &str = r#"/* x86-64 SSE/SSE2, atomics and wide-integer oracle corpus: compiled by
   tests/x64_sse_oracle.rs, lifted, rebuilt for the host and diffed against Unicorn. Leaf
   functions only, no libc. Out-of-range float-to-int casts are deliberate: they compile to
   cvtt* and test the integer indefinite. */
#include <xmmintrin.h>
#include <emmintrin.h>
typedef unsigned long long u64;
typedef long long i64;
#define X __declspec(dllexport)
int DllMainCRTStartup(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }

X float dot3(const float *v) { return v[0] * v[3] + v[1] * v[4] + v[2] * v[5]; }
X void cross3(float *v) {
    float a0 = v[0], a1 = v[1], a2 = v[2], b0 = v[3], b1 = v[4], b2 = v[5];
    v[6] = a1 * b2 - a2 * b1; v[7] = a2 * b0 - a0 * b2; v[8] = a0 * b1 - a1 * b0;
}
X void norm3(float *v) {
    float l = __builtin_sqrtf(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
    float k = 1.0f / l;
    v[3] = v[0] * k; v[4] = v[1] * k; v[5] = v[2] * k; v[6] = l;
}
X void mat4v(float *m) {
    for (int r = 0; r < 4; r++)
        m[20 + r] = m[r * 4] * m[16] + m[r * 4 + 1] * m[17] + m[r * 4 + 2] * m[18] + m[r * 4 + 3] * m[19];
}
X void mat4v_d(double *m) {
    for (int r = 0; r < 4; r++)
        m[20 + r] = m[r * 4] * m[16] + m[r * 4 + 1] * m[17] + m[r * 4 + 2] * m[18] + m[r * 4 + 3] * m[19];
}
X float lerpf(float a, float b, float t) { return a + (b - a) * t; }
X float clampf(float x, float lo, float hi) { return __builtin_fminf(__builtin_fmaxf(x, lo), hi); }
X double fmin_d(double a, double b) { return __builtin_fmin(a, b) + __builtin_fmax(a, b) * 0.5; }
X int f2i(float f) { return (int)f; }
X int d2i(double d) { return (int)d; }
X i64 f2l(float f) { return (i64)f; }
X i64 d2l(double d) { return (i64)d; }
X float i2f(int i) { return (float)i; }
X double l2d(i64 i) { return (double)i; }
X float u2f(u64 u) { return (float)u; }
X unsigned f2u(float f) { return (unsigned)f; }
X u64 d2u(double d) { return (u64)d; }
X double f2d(float f) { return (double)f * 3.0; }
X float d2f(double d) { return (float)d; }
X int fcmp_lt(float a, float b) { return a < b; }
X int fcmp_eq(double a, double b) { return (a == b) + 2 * (a != b) + 4 * (a >= b); }
X float fsel(float a, float b, float c, float d) { return a < b ? c : d; }
X double fmix(double a, double b, double c) { return __builtin_sqrt(a) / b - c * a; }
X int rint_ss(float x, double y) { return _mm_cvtss_si32(_mm_set_ss(x)) + (int)_mm_cvtsd_si64(_mm_set_sd(y)); }
X float rcp_ss(float x) { return _mm_cvtss_f32(_mm_rcp_ss(_mm_set_ss(x))) + _mm_cvtss_f32(_mm_rsqrt_ss(_mm_set_ss(x))); }

X void shuf(float *p) {
    __m128 a = _mm_loadu_ps(p), b = _mm_loadu_ps(p + 4);
    _mm_storeu_ps(p + 8, _mm_shuffle_ps(a, b, 0x1b));
    _mm_storeu_ps(p + 12, _mm_unpacklo_ps(a, b));
    _mm_storeu_ps(p + 16, _mm_unpackhi_ps(a, b));
    _mm_storeu_ps(p + 20, _mm_movehl_ps(a, b));
    _mm_storeu_ps(p + 24, _mm_movelh_ps(a, b));
    _mm_storeu_ps(p + 28, _mm_move_ss(a, b));
}
X int cmpmask(float *p) {
    __m128 a = _mm_loadu_ps(p), b = _mm_loadu_ps(p + 4);
    __m128 lt = _mm_cmplt_ps(a, b), le = _mm_cmple_ps(a, b), un = _mm_cmpunord_ps(a, b), ne = _mm_cmpneq_ps(a, b);
    _mm_storeu_ps(p + 8, _mm_and_ps(lt, a));
    _mm_storeu_ps(p + 12, _mm_andnot_ps(le, b));
    _mm_storeu_ps(p + 16, _mm_or_ps(un, ne));
    _mm_storeu_ps(p + 20, _mm_xor_ps(a, b));
    _mm_storeu_ps(p + 24, _mm_cmpnlt_ps(a, b));
    _mm_storeu_ps(p + 28, _mm_cmpord_ps(a, b));
    return _mm_movemask_ps(lt) | _mm_movemask_ps(un) << 4 | _mm_movemask_ps(_mm_cmpeq_ps(a, b)) << 8;
}
X void ps_ops(float *p) {
    __m128 a = _mm_loadu_ps(p), b = _mm_loadu_ps(p + 4);
    _mm_storeu_ps(p + 8, _mm_add_ps(a, b));
    _mm_storeu_ps(p + 12, _mm_sub_ps(a, b));
    _mm_storeu_ps(p + 16, _mm_mul_ps(a, b));
    _mm_storeu_ps(p + 20, _mm_div_ps(a, b));
    _mm_storeu_ps(p + 24, _mm_min_ps(a, b));
    _mm_storeu_ps(p + 28, _mm_max_ps(a, b));
    _mm_storeu_ps(p + 32, _mm_sqrt_ps(a));
    _mm_storeu_ps(p + 36, _mm_rcp_ps(b));
    _mm_storeu_ps(p + 40, _mm_rsqrt_ps(b));
}
X int pd_ops(double *p) {
    __m128d a = _mm_loadu_pd(p), b = _mm_loadu_pd(p + 2);
    _mm_storeu_pd(p + 4, _mm_add_pd(a, b));
    _mm_storeu_pd(p + 6, _mm_mul_pd(a, b));
    _mm_storeu_pd(p + 8, _mm_div_pd(a, b));
    _mm_storeu_pd(p + 10, _mm_min_pd(a, b));
    _mm_storeu_pd(p + 12, _mm_max_pd(a, b));
    _mm_storeu_pd(p + 14, _mm_sqrt_pd(a));
    _mm_storeu_pd(p + 16, _mm_shuffle_pd(a, b, 1));
    _mm_storeu_pd(p + 18, _mm_unpacklo_pd(a, b));
    _mm_storeu_pd(p + 20, _mm_unpackhi_pd(a, b));
    _mm_storeu_pd(p + 22, _mm_and_pd(_mm_cmplt_pd(a, b), a));
    return _mm_movemask_pd(_mm_cmpunord_pd(a, b)) | _mm_movemask_pd(_mm_cmple_pd(a, b)) << 2;
}
X int ivec(int *p) {
    __m128i a = _mm_loadu_si128((__m128i *)p), b = _mm_loadu_si128((__m128i *)(p + 4));
    __m128i *o = (__m128i *)(p + 8);
    __m128i cnt = _mm_cvtsi32_si128(p[0] & 63);
    _mm_storeu_si128(o + 0, _mm_add_epi32(a, b));
    _mm_storeu_si128(o + 1, _mm_sub_epi32(a, b));
    _mm_storeu_si128(o + 2, _mm_add_epi64(a, b));
    _mm_storeu_si128(o + 3, _mm_cmpeq_epi32(a, _mm_shuffle_epi32(b, 0x4e)));
    _mm_storeu_si128(o + 4, _mm_cmpgt_epi32(a, b));
    _mm_storeu_si128(o + 5, _mm_shuffle_epi32(a, 0x1b));
    _mm_storeu_si128(o + 6, _mm_srli_epi32(a, 7));
    _mm_storeu_si128(o + 7, _mm_slli_epi32(b, 3));
    _mm_storeu_si128(o + 8, _mm_srli_si128(a, 5));
    _mm_storeu_si128(o + 9, _mm_slli_si128(b, 3));
    _mm_storeu_si128(o + 10, _mm_unpacklo_epi8(a, b));
    _mm_storeu_si128(o + 11, _mm_unpackhi_epi16(a, b));
    _mm_storeu_si128(o + 12, _mm_unpacklo_epi32(a, b));
    _mm_storeu_si128(o + 13, _mm_unpackhi_epi64(a, b));
    _mm_storeu_si128(o + 14, _mm_xor_si128(_mm_and_si128(a, b), _mm_or_si128(a, _mm_srai_epi32(b, 9))));
    _mm_storeu_si128(o + 15, _mm_andnot_si128(a, _mm_sll_epi32(b, cnt)));
    _mm_storeu_si128(o + 16, _mm_srl_epi64(a, cnt));
    _mm_storeu_si128(o + 17, _mm_sra_epi32(b, cnt));
    return _mm_movemask_epi8(a) ^ _mm_cvtsi128_si32(b);
}
X void ivec16(short *p) {
    __m128i a = _mm_loadu_si128((__m128i *)p), b = _mm_loadu_si128((__m128i *)(p + 8));
    __m128i *o = (__m128i *)(p + 16);
    __m128i cnt = _mm_cvtsi32_si128(p[0] & 31);
    _mm_storeu_si128(o + 0, _mm_add_epi16(a, b));
    _mm_storeu_si128(o + 1, _mm_add_epi8(a, b));
    _mm_storeu_si128(o + 2, _mm_cmpeq_epi8(a, _mm_unpacklo_epi64(b, a)));
    _mm_storeu_si128(o + 3, _mm_mullo_epi16(a, b));
    _mm_storeu_si128(o + 4, _mm_mulhi_epi16(a, b));
    _mm_storeu_si128(o + 5, _mm_max_epi16(a, b));
    _mm_storeu_si128(o + 6, _mm_min_epu8(a, b));
    _mm_storeu_si128(o + 7, _mm_shufflelo_epi16(a, 0x1b));
    _mm_storeu_si128(o + 8, _mm_shufflehi_epi16(b, 0x39));
    _mm_storeu_si128(o + 9, _mm_packs_epi32(a, b));
    _mm_storeu_si128(o + 10, _mm_packus_epi16(a, b));
    _mm_storeu_si128(o + 11, _mm_packs_epi16(a, b));
    _mm_storeu_si128(o + 12, _mm_avg_epu8(a, b));
    _mm_storeu_si128(o + 13, _mm_insert_epi16(a, p[1], 5));
    _mm_storeu_si128(o + 14, _mm_srl_epi16(a, cnt));
    _mm_storeu_si128(o + 15, _mm_sra_epi16(b, cnt));
    _mm_storeu_si128(o + 16, _mm_mul_epu32(a, b));
    _mm_storel_epi64(o + 17, _mm_loadl_epi64((__m128i *)(p + 3)));
    p[2] = (short)_mm_extract_epi16(b, 6);
}
X void cvt_vec(float *p) {
    __m128 a = _mm_loadu_ps(p);
    __m128d d = _mm_loadu_pd((double *)(p + 4));
    _mm_storeu_si128((__m128i *)(p + 8), _mm_cvtps_epi32(a));
    _mm_storeu_si128((__m128i *)(p + 12), _mm_cvttps_epi32(a));
    _mm_storeu_ps(p + 16, _mm_cvtepi32_ps(_mm_castps_si128(a)));
    _mm_storeu_pd((double *)(p + 20), _mm_cvtps_pd(a));
    _mm_storeu_ps(p + 24, _mm_cvtpd_ps(d));
    _mm_storeu_si128((__m128i *)(p + 28), _mm_cvttpd_epi32(d));
    _mm_storeu_si128((__m128i *)(p + 32), _mm_cvtpd_epi32(d));
    _mm_storeu_pd((double *)(p + 36), _mm_cvtepi32_pd(_mm_castps_si128(a)));
}
X int ss_ops(float *p) {
    __m128 a = _mm_loadu_ps(p), b = _mm_loadu_ps(p + 4);
    _mm_storeu_ps(p + 8, _mm_add_ss(a, b));
    _mm_storeu_ps(p + 12, _mm_min_ss(a, b));
    _mm_storeu_ps(p + 16, _mm_max_ss(a, b));
    _mm_storeu_ps(p + 20, _mm_cmplt_ss(a, b));
    _mm_storeu_ps(p + 24, _mm_sqrt_ss(b));
    _mm_storeu_ps(p + 28, _mm_div_ss(a, b));
    return _mm_comilt_ss(a, b) + 2 * _mm_ucomieq_ss(a, b) + 4 * _mm_comige_ss(b, a);
}

X int at_add(int *p, int v) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); }
X int at_cas(int *p, int o, int n) {
    if (o & 1) o = *p;
    return __sync_val_compare_and_swap(p, o, n) + 3 * __sync_bool_compare_and_swap(p + 1, o, n);
}
X i64 at_cas64(i64 *p, i64 o, i64 n) {
    if (o & 1) o = *p;
    return __sync_val_compare_and_swap(p, o, n);
}
X i64 at_xchg(i64 *p, i64 v) {
    return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST) + __atomic_exchange_n((short *)(p + 1), (short)v, __ATOMIC_SEQ_CST);
}
X int at_rmw(int *p, int v) {
    __atomic_fetch_or(p, v, __ATOMIC_SEQ_CST);
    __atomic_fetch_and(p + 1, v, __ATOMIC_SEQ_CST);
    __atomic_fetch_xor(p + 2, v, __ATOMIC_SEQ_CST);
    __atomic_fetch_sub(p + 3, v, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(p + 4, 1, __ATOMIC_SEQ_CST);
    __atomic_sub_fetch(p + 5, 1, __ATOMIC_SEQ_CST);
    return __atomic_fetch_or(p + 6, v, __ATOMIC_SEQ_CST);
}

X u64 udiv128(u64 lo, u64 hi, u64 d) {
    u64 q, r;
    if (!d) return 0;
    hi %= d;
    __asm__("divq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "rm"(d));
    return q ^ (r * 0x9e3779b97f4a7c15ull);
}
X i64 sdiv128(i64 lo, i64 hi, i64 d) {
    i64 q, r, h = d / 4;
    if (h == 0) return 0;
    hi = h == -1 ? 0 : hi % h;
    __asm__("idivq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "rm"(d));
    return q ^ (r * 0x9e3779b97f4a7c15ll);
}
X u64 shl128(u64 lo, u64 hi, int n) {
    unsigned __int128 x = ((unsigned __int128)hi << 64) | lo, l, r;
    n &= 127;
    l = x << n;
    r = x >> n;
    return (u64)l ^ (u64)(l >> 64) ^ (u64)r * 3 ^ (u64)(r >> 64);
}
X u64 shld64(u64 a, u64 b, int n) { n &= 63; return n ? (a << n) | (b >> (64 - n)) : a; }
X unsigned shrd32(unsigned a, unsigned b, int n) { n &= 31; return n ? (a >> n) | (b << (32 - n)) : a; }
X int csr(void) { unsigned c = _mm_getcsr(); _mm_setcsr(c); return (int)c; }
"#;
