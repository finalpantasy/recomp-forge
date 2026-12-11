//! FP/SIMD proof by oracle: the C corpus at the end of this file is compiled for AArch64, every function is
//! lifted to C, rebuilt for the host as a DLL and diffed against Unicorn by the
//! `recomp-oracle` binary on 2,000 random inputs each (NaNs, infinities, denormals and -0
//! included). Skips with a note when a toolchain or the oracle binary is missing.

use recomp_core::{Image, SymbolKind};
use recomp_lift::a64::{lift_function, simple_function};
use recomp_lift::c_backend;
use recomp_lift::passes::{optimize, AbiConfig};
use std::path::PathBuf;
use std::process::Command;

fn clang_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR") {
        return PathBuf::from(d);
    }
    std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p)
                .find(|d| d.join("clang.exe").exists() || d.join("clang").exists())
        })
        .unwrap_or_default()
}

fn oracle_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.parent()?;
    let p = dir.join(if cfg!(windows) {
        "recomp-oracle.exe"
    } else {
        "recomp-oracle"
    });
    p.exists().then_some(p)
}

const F: &str = "[[arg]]\nkind = \"float\"\n";
const D: &str = "[[arg]]\nkind = \"float\"\ndouble = true\n";
const I: &str = "[[arg]]\nkind = \"int\"\n";
const I32: &str = "[[arg]]\nkind = \"int\"\nmin = -2147483648\nmax = 2147483647\n";
const U32: &str = "[[arg]]\nkind = \"int\"\nmin = 0\nmax = 4294967295\n";

fn buf(size: u32, floats: &str) -> String {
    if floats.is_empty() {
        format!("[[arg]]\nkind = \"buf\"\nsize = {size}\n")
    } else {
        format!("[[arg]]\nkind = \"buf\"\nsize = {size}\nfloats = \"{floats}\"\n")
    }
}

/// (function, args TOML, compared x registers, compared v registers)
fn cases() -> Vec<(&'static str, String, usize, usize)> {
    let f3 = F.repeat(3);
    let d3 = D.repeat(3);
    vec![
        ("dot4", buf(16, "f32") + &buf(16, "f32"), 0, 1),
        (
            "matvec4",
            buf(16, "") + &buf(64, "f32") + &buf(16, "f32"),
            0,
            0,
        ),
        ("lerpf", f3.clone(), 0, 1),
        ("lerpd", d3.clone(), 0, 1),
        ("clamp_sel", f3.clone(), 0, 1),
        ("clamp_seld", d3.clone(), 0, 1),
        ("clamp_minmax", f3.clone(), 0, 1),
        ("clamp_nm", f3.clone(), 0, 1),
        ("f2i_d", D.into(), 1, 0),
        ("f2u_s", F.into(), 1, 0),
        ("f2i_s", F.into(), 1, 0),
        ("f2u_d", D.into(), 1, 0),
        ("i2d", I.into(), 0, 1),
        ("u2f", I.into(), 0, 1),
        ("i2f", I32.into(), 0, 1),
        ("u2d", U32.into(), 0, 1),
        ("s2d", F.into(), 0, 1),
        ("d2s", D.into(), 0, 1),
        ("rsqrt_nr", F.into(), 0, 1),
        ("recip_nr", F.into(), 0, 1),
        ("rsqrt_nr_d", D.into(), 0, 1),
        ("recip_nr_d", D.into(), 0, 1),
        ("fsqrt_div", F.repeat(2), 0, 1),
        ("fms", d3.clone(), 0, 1),
        ("fnm", f3.clone(), 0, 1),
        (
            "vec_ops",
            buf(16, "") + &buf(16, "f32") + &buf(16, "f32"),
            0,
            0,
        ),
        ("ld1x4_copy", buf(64, "") + &buf(64, ""), 0, 0),
        (
            "ld1x2x3_xor",
            buf(48, "") + &buf(64, "") + &buf(64, ""),
            0,
            0,
        ),
        ("ld1x4_loop", buf(64, "") + &buf(256, ""), 0, 0),
        ("vec_shuffle", buf(16, "") + &buf(32, "f32"), 0, 0),
        ("hsum", buf(16, "f32"), 0, 1),
        (
            "vec_d",
            buf(16, "") + &buf(16, "f64") + &buf(16, "f64"),
            0,
            0,
        ),
        (
            "vec_cvt",
            buf(16, "") + &buf(16, "") + &buf(16, "f32") + &buf(16, ""),
            0,
            0,
        ),
    ]
}

#[test]
fn fp_simd_lifted_c_matches_unicorn() {
    let dir_c = clang_dir();
    let clang = dir_c.join(if cfg!(windows) { "clang.exe" } else { "clang" });
    let host_cc = dir_c.join(if cfg!(windows) {
        "x86_64-w64-mingw32-clang.exe"
    } else {
        "x86_64-w64-mingw32-clang"
    });
    if !clang.exists() || !host_cc.exists() {
        eprintln!(
            "NOTE: no clang in {} (set RECOMP_CLANG_DIR); skipping the FP oracle test",
            dir_c.display()
        );
        return;
    }
    let Some(oracle) = oracle_exe() else {
        eprintln!("NOTE: recomp-oracle binary not built next to this test; run `cargo test -p recomp-lift -p recomp-oracle`");
        return;
    };
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("fp_oracle");
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("fp.c");
    std::fs::write(&src, FP_C).unwrap();
    let elf = dir.join("fp.elf");
    let out = Command::new(&clang)
        .args([
            "--target=aarch64-linux-gnu",
            "-O2",
            "-fno-math-errno",
            "-ffreestanding",
            "-nostdlib",
            "-fuse-ld=lld",
            "-static",
            "-Wl,-e,0",
            "-o",
        ])
        .arg(&elf)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "aarch64 build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let img = Image::load(&elf).expect("ELF parses");
    let abi = AbiConfig::default();
    let mut funcs = vec![];
    let mut wrappers = String::from(
        "#include \"recomp_rt.h\"\n\
         void rf_dispatch(GuestRegsA64 *r, GuestMem *m, uint64_t t) { (void)m; (void)t; r->pc = 0xd15ull; }\n\
         void rf_unhandled(GuestRegsA64 *r, GuestMem *m, uint64_t a, uint32_t w) { (void)m; (void)a; (void)w; r->x[0] ^= 0xbadull; }\n",
    );
    let mut meta = vec![];
    let mut unhandled = vec![];
    for (name, args, ret, vret) in cases() {
        let sym = img
            .symbols
            .iter()
            .find(|s| s.name == name && s.kind == SymbolKind::Function)
            .unwrap_or_else(|| panic!("{name} missing"));
        let (entry, end) = (sym.addr.0, sym.addr.0 + sym.size);
        let f = simple_function(&img, entry, end, vec![]);
        let l = lift_function(&img, &f);
        for (a, w) in &l.unhandled_words {
            unhandled.push(format!("{name} 0x{a:x}: {w:08x}"));
        }
        let mut opt = l.func.clone();
        optimize(&mut opt, &abi);
        wrappers += &format!(
            "void {fname}(GuestRegsA64 *r, GuestMem *m);\n__declspec(dllexport) void w_{name}(GuestRegsA64 *r, GuestMem *m) {{ {fname}(r, m); r->pc = r->x[30]; }}\n",
            fname = opt.name
        );
        let code = img.read(sym.addr, sym.size as usize).unwrap();
        let hex: String = code.iter().map(|b| format!("{b:02x}")).collect();
        let toml = format!(
            "arch = \"aarch64\"\nabi = \"aapcs64\"\n[code]\nbytes = \"{hex}\"\n{args}[compare]\nret = {ret}\nvret = {vret}\nregions = [\"data\"]\n"
        );
        std::fs::write(dir.join(format!("{name}.toml")), toml).unwrap();
        funcs.push(opt);
        meta.push(name);
    }
    assert!(
        unhandled.is_empty(),
        "unhandled instructions:\n{}",
        unhandled.join("\n")
    );
    std::fs::write(dir.join("recomp_rt.h"), c_backend::RUNTIME_HEADER).unwrap();
    std::fs::write(dir.join("lifted.c"), c_backend::emit_unit(&funcs)).unwrap();
    std::fs::write(dir.join("wrap.c"), wrappers).unwrap();
    let dll = dir.join("fp_lifted.dll");
    let out = Command::new(&host_cc)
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
    let mut failed = vec![];
    for name in meta {
        let out = Command::new(&oracle)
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
                "7",
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        let ok = out.status.success()
            && err.contains("all inputs matched")
            && err.contains("2000 inputs run, 0 skipped");
        eprintln!(
            "{name:<14} {}",
            if ok { "2000/2000 match" } else { "MISMATCH" }
        );
        if !ok {
            failed.push(format!("--- {name}\n{err}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} functions differ from Unicorn:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

const FP_C: &str = r#"/* FP/SIMD oracle corpus: compiled for aarch64 by tests/fp_oracle.rs, lifted, rebuilt for the
   host and diffed against Unicorn. Freestanding: no libm calls. */
typedef float v4 __attribute__((vector_size(16)));
typedef double v2 __attribute__((vector_size(16)));
typedef int i4 __attribute__((vector_size(16)));

float dot4(const float *a, const float *b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3]; }

void matvec4(float *out, const float *m, const float *v) {
    v4 c0, c1, c2, c3, x;
    __builtin_memcpy(&c0, m, 16);
    __builtin_memcpy(&c1, m + 4, 16);
    __builtin_memcpy(&c2, m + 8, 16);
    __builtin_memcpy(&c3, m + 12, 16);
    x = c0 * v[0] + c1 * v[1] + c2 * v[2] + c3 * v[3];
    __builtin_memcpy(out, &x, 16);
}

float lerpf(float a, float b, float t) { return a + t * (b - a); }
double lerpd(double a, double b, double t) { return a + t * (b - a); }

float clamp_sel(float x, float lo, float hi) { return x < lo ? lo : (x > hi ? hi : x); }
double clamp_seld(double x, double lo, double hi) { return x < lo ? lo : (x > hi ? hi : x); }
float clamp_minmax(float x, float lo, float hi) {
    float r;
    __asm__("fmax %s0, %s1, %s2\n\tfmin %s0, %s0, %s3" : "=&w"(r) : "w"(x), "w"(lo), "w"(hi));
    return r;
}
float clamp_nm(float x, float lo, float hi) { return __builtin_fminf(__builtin_fmaxf(x, lo), hi); }

long long f2i_d(double d) { return (long long)d; }
unsigned f2u_s(float f) { return (unsigned)f; }
int f2i_s(float f) { return (int)f; }
unsigned long long f2u_d(double d) { return (unsigned long long)d; }
double i2d(long long x) { return (double)x; }
float u2f(unsigned long long x) { return (float)x; }
float i2f(int x) { return (float)x; }
double u2d(unsigned x) { return (double)x; }
double s2d(float f) { return f; }
float d2s(double d) { return (float)d; }

float rsqrt_nr(float x) {
    float e, s;
    __asm__("frsqrte %s0, %s1" : "=w"(e) : "w"(x));
    __asm__("fmul %s0, %s1, %s2\n\tfrsqrts %s0, %s0, %s2" : "=&w"(s) : "w"(x), "w"(e));
    return e * s;
}
float recip_nr(float x) {
    float e, s;
    __asm__("frecpe %s0, %s1" : "=w"(e) : "w"(x));
    __asm__("frecps %s0, %s1, %s2" : "=w"(s) : "w"(x), "w"(e));
    return e * s;
}
double rsqrt_nr_d(double x) {
    double e, s;
    __asm__("frsqrte %d0, %d1" : "=w"(e) : "w"(x));
    __asm__("fmul %d0, %d1, %d2\n\tfrsqrts %d0, %d0, %d2" : "=&w"(s) : "w"(x), "w"(e));
    return e * s;
}
double recip_nr_d(double x) {
    double e, s;
    __asm__("frecpe %d0, %d1" : "=w"(e) : "w"(x));
    __asm__("frecps %d0, %d1, %d2" : "=w"(s) : "w"(x), "w"(e));
    return e * s;
}
float fsqrt_div(float a, float b) { return __builtin_sqrtf(a) / b - a; }
double fms(double a, double b, double c) { return c - a * b; }
float fnm(float a, float b, float c) { return -(a * b) - c; }

void vec_ops(float *out, const float *a, const float *b) {
    v4 x, y, r;
    __builtin_memcpy(&x, a, 16);
    __builtin_memcpy(&y, b, 16);
    r = (x - y) / (x + y) * x + (v4){1.0f, 1.0f, 1.0f, 1.0f};
    r = __builtin_elementwise_abs(r) - (-y);
    __builtin_memcpy(out, &r, 16);
}
void vec_shuffle(float *out, const float *a) {
    v4 x, r;
    __builtin_memcpy(&x, a, 16);
    r = __builtin_shufflevector(x, x, 1, 2, 3, 0) * x[2];
    r[3] = a[5];
    r = r + __builtin_shufflevector(r, r, 0, 0, 0, 0);
    __builtin_memcpy(out, &r, 16);
}
float hsum(const float *a) {
    v4 x;
    __builtin_memcpy(&x, a, 16);
    return (x[0] + x[1]) + (x[2] + x[3]);
}
void vec_d(double *out, const double *a, const double *b) {
    v2 x, y, r;
    __builtin_memcpy(&x, a, 16);
    __builtin_memcpy(&y, b, 16);
    r = x * y + x / y;
    r = __builtin_elementwise_sqrt(r) - y;
    __builtin_memcpy(out, &r, 16);
}
void vec_cvt(int *out, float *fout, const float *a, const int *b) {
    v4 x;
    i4 y, r;
    __builtin_memcpy(&x, a, 16);
    __builtin_memcpy(&y, b, 16);
    r = __builtin_convertvector(x, i4);
    x = __builtin_convertvector(y, v4);
    __builtin_memcpy(out, &r, 16);
    __builtin_memcpy(fout, &x, 16);
}
#include <arm_neon.h>
void ld1x4_copy(unsigned char *out, const unsigned char *in) {
    uint8x16x4_t v = vld1q_u8_x4(in);
    vst1q_u8_x4(out, v);
}
void ld1x2x3_xor(unsigned char *out, const unsigned char *a, const unsigned char *b) {
    uint8x16x2_t x = vld1q_u8_x2(a);
    uint8x16x2_t y = vld1q_u8_x2(b);
    uint8x16x3_t r = vld1q_u8_x3(a + 32);
    r.val[0] = veorq_u8(r.val[0], x.val[0]);
    r.val[1] = veorq_u8(r.val[1], y.val[1]);
    r.val[2] = vaddq_u8(r.val[2], veorq_u8(x.val[1], y.val[0]));
    vst1q_u8_x3(out, r);
}
void ld1x4_loop(unsigned char *out, const unsigned char *in) {
    uint8x16x4_t acc = vld1q_u8_x4(in);
    for (int i = 1; i < 4; i++) {
        uint8x16x4_t v = vld1q_u8_x4(in + 64 * i);
        for (int k = 0; k < 4; k++) acc.val[k] = vaddq_u8(acc.val[k], v.val[k]);
    }
    vst1q_u8_x4(out, acc);
}
"#;
