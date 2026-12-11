//! Hot-loop benchmark functions: hand-assembled x86-64 loops lifted by the real x86-64
//! frontend and optimized with the System V ABI, plus a C driver for the clang comparison.

use recomp_core::{Addr, Arch, Block, Function, Image, Perms, Section};
use recomp_lift::ir::Func;
use recomp_lift::{passes, x64};

pub const BASE: u64 = 0x1000;

pub struct Hot {
    pub name: &'static str,
    pub code: &'static [u8],
    /// Block start offsets (from BASE), plus the end.
    pub splits: &'static [u64],
}

/// memcpy, one byte per iteration: rdi = dst, rsi = src, rdx = n.
const MEMCPY_B: &[u8] = &[
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x0f, // jz end
    0x8a, 0x06, // loop: mov al, [rsi]
    0x88, 0x07, // mov [rdi], al
    0x48, 0xff, 0xc6, // inc rsi
    0x48, 0xff, 0xc7, // inc rdi
    0x48, 0xff, 0xca, // dec rdx
    0x75, 0xf1, // jnz loop
    0xc3, // end: ret
];

/// memcpy, one qword per iteration: rdx = qword count.
const MEMCPY_Q: &[u8] = &[
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x13, // jz end
    0x48, 0x8b, 0x06, // loop: mov rax, [rsi]
    0x48, 0x89, 0x07, // mov [rdi], rax
    0x48, 0x83, 0xc6, 0x08, // add rsi, 8
    0x48, 0x83, 0xc7, 0x08, // add rdi, 8
    0x48, 0xff, 0xca, // dec rdx
    0x75, 0xed, // jnz loop
    0xc3, // end: ret
];

/// FNV-1a over rsi bytes at rdi, result in rax.
const FNV1A: &[u8] = &[
    0x48, 0xb8, 0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb, // mov rax, offset basis
    0x49, 0xb8, 0xb3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, prime
    0x48, 0x85, 0xf6, // test rsi, rsi
    0x74, 0x12, // jz end
    0x0f, 0xb6, 0x0f, // loop: movzx ecx, byte [rdi]
    0x48, 0x31, 0xc8, // xor rax, rcx
    0x49, 0x0f, 0xaf, 0xc0, // imul rax, r8
    0x48, 0xff, 0xc7, // inc rdi
    0x48, 0xff, 0xce, // dec rsi
    0x75, 0xee, // jnz loop
    0xc3, // end: ret
];

pub const HOTS: [Hot; 3] = [
    Hot {
        name: "hot_memcpy_b",
        code: MEMCPY_B,
        splits: &[0, 5, 0x14, 0x15],
    },
    Hot {
        name: "hot_memcpy_q",
        code: MEMCPY_Q,
        splits: &[0, 5, 0x18, 0x19],
    },
    Hot {
        name: "hot_fnv1a",
        code: FNV1A,
        splits: &[0, 0x19, 0x2b, 0x2c],
    },
];

/// Lift and optimize one hot loop the way the ATS build does.
pub fn lift(h: &Hot) -> Func {
    let img = Image {
        arch: Arch::X86_64,
        base: Addr(BASE),
        entry: Addr(BASE),
        sections: vec![Section {
            name: ".text".into(),
            vaddr: Addr(BASE),
            size: h.code.len() as u64,
            perms: Perms::RX,
            data: h.code.to_vec(),
        }],
        symbols: vec![],
    };
    let f = Function {
        entry: Addr(BASE),
        name: None,
        blocks: h
            .splits
            .windows(2)
            .map(|w| Block {
                start: Addr(BASE + w[0]),
                end: Addr(BASE + w[1]),
                edges: vec![],
            })
            .collect(),
        jump_tables: vec![],
        no_return: false,
    };
    let l = x64::lift_function(&img, &f);
    assert_eq!(l.unhandled, 0, "{}", h.name);
    let mut func = l.func;
    passes::optimize(&mut func, &x64::sysv_abi(false, false));
    func.name = h.name.to_string();
    func
}

/// Benchmark sizes shared by the Rust and C drivers.
pub const GUEST_BASE: u64 = 0x10_0000;
pub const BUF: usize = 0x40_0000;
pub const SRC: u64 = GUEST_BASE + 0x1000;
pub const DST: u64 = GUEST_BASE + 0x20_0000;
pub const STACK: u64 = GUEST_BASE + 0x3f_0000;
pub const N_BYTES: u64 = 64 * 1024;
pub const ITERS: u32 = 2000;

/// (rdi, rsi, rdx) for each hot loop.
pub fn args(i: usize) -> (u64, u64, u64) {
    match i {
        0 => (DST, SRC, N_BYTES),
        1 => (DST, SRC, N_BYTES / 8),
        _ => (SRC, N_BYTES, 0),
    }
}

/// A C driver (main) for the clang build of the same functions.
pub fn c_driver() -> String {
    let mut s = String::from(
        "#include \"recomp_rt.h\"\n#include <stdio.h>\n#include <stdlib.h>\n#include <time.h>\n",
    );
    for h in &HOTS {
        s += &format!("void {}(GuestRegsX64 *r, GuestMem *m);\n", h.name);
    }
    s += r#"
void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t t) { (void)r; (void)m; (void)t; }
void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t a, uint32_t w) { (void)r; (void)m; (void)a; (void)w; }
uint64_t rf_seg_base(GuestRegsX64 *r, int s) { (void)r; return s; }
void rf_cpuid(GuestRegsX64 *r) { (void)r; }
void rf_syscall(GuestRegsX64 *r) { (void)r; }
void rf_rdtsc(GuestRegsX64 *r) { (void)r; }
void rf_xgetbv(GuestRegsX64 *r) { (void)r; }
RfFn rf_lookup(uint64_t a) { (void)a; return 0; }
static double now(void) { struct timespec ts; timespec_get(&ts, TIME_UTC); return ts.tv_sec + ts.tv_nsec * 1e-9; }
typedef void (*Hf)(GuestRegsX64 *, GuestMem *);
int main(void) {
"#;
    s += &format!(
        "  uint8_t *buf = calloc(1, {BUF}); for (int i = 0; i < {BUF}; i++) buf[i] = (uint8_t)(i * 131 + 7);\n  GuestMem m = {{ buf, {GUEST_BASE}ull, {BUF}ull }};\n"
    );
    s += "  Hf fns[3] = { hot_memcpy_b, hot_memcpy_q, hot_fnv1a };\n";
    s += "  const char *names[3] = { \"hot_memcpy_b\", \"hot_memcpy_q\", \"hot_fnv1a\" };\n";
    for i in 0..3 {
        let (a, b, c) = args(i);
        s += &format!("  uint64_t a{i}[3] = {{ {a}ull, {b}ull, {c}ull }};\n");
    }
    s += &format!(
        r#"  uint64_t *as[3] = {{ a0, a1, a2 }};
  for (int k = 0; k < 3; k++) {{
    static GuestRegsX64 r; uint64_t sum = 0;
    double best = 1e9;
    for (int rep = 0; rep < 5; rep++) {{
      double t0 = now();
      for (unsigned it = 0; it < {ITERS}u; it++) {{
        memset(&r, 0, sizeof r);
        r.gpr[7] = as[k][0]; r.gpr[6] = as[k][1]; r.gpr[2] = as[k][2]; r.gpr[4] = {STACK}ull;
        fns[k](&r, &m);
        sum += r.gpr[0];
      }}
      double t = (now() - t0) / {ITERS}.0 / {N_BYTES}.0 * 1e9;
      if (t < best) best = t;
    }}
    uint64_t chk = 0; for (int i = 0; i < {N_BYTES}; i++) chk = chk * 31 + buf[{DST} - {GUEST_BASE} + i];
    printf("%s %.4f ns/byte rax_sum %llu dst_chk %llu\n", names[k], best, (unsigned long long)sum, (unsigned long long)chk);
  }}
  return 0;
}}
"#
    );
    s
}
