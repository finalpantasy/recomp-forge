//! C backend: one C function per guest function, gotos between blocks, a `switch` for
//! recovered jump tables. Memory and flag helpers live in the emitted `recomp_rt.h`.

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const RUNTIME_HEADER: &str = concat!(
    r#"/* recomp_rt.h: runtime ABI for code emitted by recomp-lift (generated, do not edit). */
#ifndef RECOMP_RT_H
#define RECOMP_RT_H
#include <stdint.h>
#include <string.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "recomp_rt.h: guest memory helpers assume a little-endian host"
#endif

/* nzcv holds the flags in bits 31..28, as in PSTATE. */
/* v[n] is the 128-bit SIMD&FP register (little-endian bytes); fpcr/fpsr as in the Arm ARM.
   The vector state is appended after nzcv so the integer offsets never move. */
typedef struct { uint64_t x[31]; uint64_t sp; uint64_t pc; uint64_t nzcv; uint8_t v[32][16]; uint32_t fpcr; uint32_t fpsr; } GuestRegsA64;
typedef GuestRegsA64 GuestRegs;
/* host address = base + (guest - guest_base) */
typedef struct { uint8_t *base; uint64_t guest_base; uint64_t size; } GuestMem;

/* Provided by the runtime. rf_dispatch runs guest code at `target` until it returns. */
void rf_dispatch(GuestRegsA64 *r, GuestMem *m, uint64_t target);
/* Called for an instruction the lifter does not handle; may read and write all state. */
void rf_unhandled(GuestRegsA64 *r, GuestMem *m, uint64_t addr, uint32_t word);

static inline uint8_t *rf_host(GuestMem *m, uint64_t a) { return m->base + (a - m->guest_base); }
static inline uint64_t rf_ld8(GuestMem *m, uint64_t a) { uint8_t v; memcpy(&v, rf_host(m, a), 1); return v; }
static inline uint64_t rf_ld16(GuestMem *m, uint64_t a) { uint16_t v; memcpy(&v, rf_host(m, a), 2); return v; }
static inline uint64_t rf_ld32(GuestMem *m, uint64_t a) { uint32_t v; memcpy(&v, rf_host(m, a), 4); return v; }
static inline uint64_t rf_ld64(GuestMem *m, uint64_t a) { uint64_t v; memcpy(&v, rf_host(m, a), 8); return v; }
static inline void rf_st8(GuestMem *m, uint64_t a, uint64_t v) { uint8_t t = (uint8_t)v; memcpy(rf_host(m, a), &t, 1); }
static inline void rf_st16(GuestMem *m, uint64_t a, uint64_t v) { uint16_t t = (uint16_t)v; memcpy(rf_host(m, a), &t, 2); }
static inline void rf_st32(GuestMem *m, uint64_t a, uint64_t v) { uint32_t t = (uint32_t)v; memcpy(rf_host(m, a), &t, 4); }
static inline void rf_st64(GuestMem *m, uint64_t a, uint64_t v) { memcpy(rf_host(m, a), &v, 8); }

static inline uint64_t rf_sext8(uint64_t v) { return (uint64_t)(int64_t)(int8_t)(uint8_t)v; }
static inline uint64_t rf_sext16(uint64_t v) { return (uint64_t)(int64_t)(int16_t)(uint16_t)v; }
static inline uint64_t rf_sext32(uint64_t v) { return (uint64_t)(int64_t)(int32_t)(uint32_t)v; }

static inline uint64_t rf_shl64(uint64_t a, uint64_t s) { return a << (s & 63); }
static inline uint64_t rf_lsr64(uint64_t a, uint64_t s) { return a >> (s & 63); }
static inline uint64_t rf_asr64(uint64_t a, uint64_t s) { return (uint64_t)((int64_t)a >> (s & 63)); }
static inline uint64_t rf_ror64(uint64_t a, uint64_t s) { s &= 63; return s ? (a >> s) | (a << (64 - s)) : a; }
static inline uint64_t rf_shl32(uint64_t a, uint64_t s) { return (uint32_t)((uint32_t)a << (s & 31)); }
static inline uint64_t rf_lsr32(uint64_t a, uint64_t s) { return (uint32_t)a >> (s & 31); }
static inline uint64_t rf_asr32(uint64_t a, uint64_t s) { return (uint32_t)((int32_t)(uint32_t)a >> (s & 31)); }
static inline uint64_t rf_ror32(uint64_t a, uint64_t s) { uint32_t x = (uint32_t)a; s &= 31; return s ? (uint32_t)((x >> s) | (x << (32 - s))) : x; }
static inline uint64_t rf_umulh64(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }
static inline uint64_t rf_smulh64(uint64_t a, uint64_t b) { return (uint64_t)(((__int128)(int64_t)a * (int64_t)b) >> 64); }
static inline uint64_t rf_umulh32(uint64_t a, uint64_t b) { return ((uint64_t)(uint32_t)a * (uint32_t)b) >> 32; }
static inline uint64_t rf_smulh32(uint64_t a, uint64_t b) { return (uint32_t)(((int64_t)(int32_t)(uint32_t)a * (int32_t)(uint32_t)b) >> 32); }
static inline uint64_t rf_udiv64(uint64_t a, uint64_t b) { return b ? a / b : 0; }
static inline uint64_t rf_sdiv64(uint64_t a, uint64_t b) {
    if (!b) return 0;
    if ((int64_t)a == INT64_MIN && (int64_t)b == -1) return a;
    return (uint64_t)((int64_t)a / (int64_t)b);
}
static inline uint64_t rf_udiv32(uint64_t a, uint64_t b) { return (uint32_t)b ? (uint32_t)a / (uint32_t)b : 0; }
static inline uint64_t rf_sdiv32(uint64_t a, uint64_t b) {
    int32_t x = (int32_t)(uint32_t)a, y = (int32_t)(uint32_t)b;
    if (!y) return 0;
    if (x == INT32_MIN && y == -1) return (uint32_t)x;
    return (uint32_t)(x / y);
}

/* Flags. `bits` is 32 or 64. */
static inline uint64_t rf_wmask(int bits) { return bits == 64 ? ~0ull : 0xffffffffull; }
static inline uint64_t rf_nz(uint64_t r, int bits) {
    return (((r >> (bits - 1)) & 1) << 31) | ((uint64_t)(r == 0) << 30);
}
static inline uint64_t rf_nzcv_add(uint64_t a, uint64_t b, int bits) {
    uint64_t m = rf_wmask(bits), s = 1ull << (bits - 1);
    a &= m; b &= m;
    uint64_t r = (a + b) & m;
    uint64_t c = bits == 64 ? (r < a) : ((a + b) >> 32) & 1;
    uint64_t v = ((a ^ r) & (b ^ r) & s) != 0;
    return rf_nz(r, bits) | (c << 29) | (v << 28);
}
static inline uint64_t rf_nzcv_sub(uint64_t a, uint64_t b, int bits) {
    uint64_t m = rf_wmask(bits), s = 1ull << (bits - 1);
    a &= m; b &= m;
    uint64_t r = (a - b) & m;
    uint64_t c = a >= b;
    uint64_t v = ((a ^ b) & (a ^ r) & s) != 0;
    return rf_nz(r, bits) | (c << 29) | (v << 28);
}
static inline uint64_t rf_nzcv_logic(uint64_t r, int bits) { return rf_nz(r & rf_wmask(bits), bits); }
static inline uint64_t rf_nzcv_adc(uint64_t a, uint64_t b, uint64_t cin, int bits) {
    uint64_t m = rf_wmask(bits), s = 1ull << (bits - 1);
    a &= m; b &= m; cin &= 1;
    unsigned __int128 sum = (unsigned __int128)a + b + cin;
    uint64_t r = (uint64_t)sum & m;
    uint64_t c = bits == 64 ? (uint64_t)(sum >> 64) : (uint64_t)(sum >> 32) & 1;
    uint64_t v = ((a ^ r) & (b ^ r) & s) != 0;
    return rf_nz(r, bits) | (c << 29) | (v << 28);
}

/* Bit and byte operations. */
static inline uint64_t rf_clz64(uint64_t a) { return a ? (uint64_t)__builtin_clzll(a) : 64; }
static inline uint64_t rf_clz32(uint64_t a) { return (uint32_t)a ? (uint64_t)__builtin_clz((uint32_t)a) : 32; }
static inline uint64_t rf_cls64(uint64_t a) { return rf_clz64((a ^ (a << 1)) | 1); }
static inline uint64_t rf_cls32(uint64_t a) { return rf_clz32((uint32_t)(a ^ (a << 1)) | 1); }
static inline uint64_t rf_rbit64(uint64_t a) {
    a = ((a >> 1) & 0x5555555555555555ull) | ((a & 0x5555555555555555ull) << 1);
    a = ((a >> 2) & 0x3333333333333333ull) | ((a & 0x3333333333333333ull) << 2);
    a = ((a >> 4) & 0x0f0f0f0f0f0f0f0full) | ((a & 0x0f0f0f0f0f0f0f0full) << 4);
    return __builtin_bswap64(a);
}
static inline uint64_t rf_rbit32(uint64_t a) { return rf_rbit64(a) >> 32; }
static inline uint64_t rf_rev64(uint64_t a) { return __builtin_bswap64(a); }
static inline uint64_t rf_rev32(uint64_t a) { return __builtin_bswap32((uint32_t)a); }
static inline uint64_t rf_rev16_64(uint64_t a) { return ((a >> 8) & 0x00ff00ff00ff00ffull) | ((a & 0x00ff00ff00ff00ffull) << 8); }
static inline uint64_t rf_rev16_32(uint64_t a) { return (uint32_t)rf_rev16_64(a); }
static inline uint64_t rf_rev32_64(uint64_t a) { uint64_t b = __builtin_bswap64(a); return (b >> 32) | (b << 32); }
static inline uint64_t rf_rev32_32(uint64_t a) { return __builtin_bswap32((uint32_t)a); }
static inline uint64_t rf_cond(uint64_t nzcv, int cond) {
    int n = (nzcv >> 31) & 1, z = (nzcv >> 30) & 1, c = (nzcv >> 29) & 1, v = (nzcv >> 28) & 1, r;
    switch (cond >> 1) {
    case 0: r = z; break;
    case 1: r = c; break;
    case 2: r = n; break;
    case 3: r = v; break;
    case 4: r = c && !z; break;
    case 5: r = n == v; break;
    case 6: r = !z && n == v; break;
    default: r = 1; break;
    }
    if ((cond & 1) && cond != 15) r = !r;
    return (uint64_t)r;
}
"#,
    include_str!("rt_fp.h"),
    "#endif\n"
);

pub fn val(v: Val) -> String {
    match v {
        Val::T(t) => format!("t{t}"),
        Val::C(c) if c < 10 => format!("{c}ull"),
        Val::C(c) => format!("0x{c:x}ull"),
    }
}

fn reg(r: u8) -> String {
    match r {
        REG_SP => "r->sp".into(),
        REG_NZCV => "r->nzcv".into(),
        REG_FPCR => "r->fpcr".into(),
        REG_FPSR => "r->fpsr".into(),
        n => format!("r->x[{n}]"),
    }
}

fn bin(op: BinOp, w: W, a: &str, b: &str) -> String {
    let w64 = w == W::W64;
    let infix = |o: &str| {
        if w64 {
            format!("{a} {o} {b}")
        } else {
            format!("(uint32_t)({a} {o} {b})")
        }
    };
    let call = |n: &str| format!("rf_{n}{}({a}, {b})", if w64 { 64 } else { 32 });
    match op {
        BinOp::Add => infix("+"),
        BinOp::Sub => infix("-"),
        BinOp::And => infix("&"),
        BinOp::Or => infix("|"),
        BinOp::Xor => infix("^"),
        BinOp::Mul => infix("*"),
        BinOp::Shl => call("shl"),
        BinOp::Lshr => call("lsr"),
        BinOp::Ashr => call("asr"),
        BinOp::Ror => call("ror"),
        BinOp::UMulH => call("umulh"),
        BinOp::SMulH => call("smulh"),
        BinOp::UDiv => call("udiv"),
        BinOp::SDiv => call("sdiv"),
    }
}

fn cmp(op: CmpOp, w: W, a: &str, b: &str) -> String {
    let (u, s) = if w == W::W64 {
        ("uint64_t", "int64_t")
    } else {
        ("uint32_t", "int32_t")
    };
    let (o, signed) = match op {
        CmpOp::Eq => ("==", false),
        CmpOp::Ne => ("!=", false),
        CmpOp::Ult => ("<", false),
        CmpOp::Ule => ("<=", false),
        CmpOp::Ugt => (">", false),
        CmpOp::Uge => (">=", false),
        CmpOp::Slt => ("<", true),
        CmpOp::Sle => ("<=", true),
        CmpOp::Sgt => (">", true),
        CmpOp::Sge => (">=", true),
    };
    if signed {
        format!("(uint64_t)(({s})({u}){a} {o} ({s})({u}){b})")
    } else if w == W::W64 {
        format!("(uint64_t)({a} {o} {b})")
    } else {
        format!("(uint64_t)(({u}){a} {o} ({u}){b})")
    }
}

fn nzcv_expr(kind: FlagKind, w: W, a: &str, b: &str, res: &str) -> String {
    let bits = w.bits();
    match kind {
        FlagKind::Add => format!("rf_nzcv_add({a}, {b}, {bits})"),
        FlagKind::Sub => format!("rf_nzcv_sub({a}, {b}, {bits})"),
        FlagKind::Logic => format!("rf_nzcv_logic({res}, {bits})"),
        FlagKind::Raw => format!("({a} & 0xf0000000ull)"),
        FlagKind::Adc => format!("rf_nzcv_adc({a}, {b}, {res}, {bits})"),
    }
}

fn sel_expr(nzcv: &str, f: FlagSel) -> String {
    match f {
        FlagSel::N => format!("(({nzcv} >> 31) & 1)"),
        FlagSel::Z => format!("(({nzcv} >> 30) & 1)"),
        FlagSel::C => format!("(({nzcv} >> 29) & 1)"),
        FlagSel::V => format!("(({nzcv} >> 28) & 1)"),
        FlagSel::Nzcv => format!("({nzcv} & 0xf0000000ull)"),
        FlagSel::Cond(c) => format!("rf_cond({nzcv}, {c})"),
    }
}

/// A flag read straight from the operands: compare instructions become plain C compares.
fn flag_of(f: FlagSel, kind: FlagKind, w: W, a: &str, b: &str, res: &str) -> String {
    if let (FlagSel::Cond(c), FlagKind::Sub) = (f, kind) {
        let op = match c {
            0 => Some(CmpOp::Eq),
            1 => Some(CmpOp::Ne),
            2 => Some(CmpOp::Uge),
            3 => Some(CmpOp::Ult),
            8 => Some(CmpOp::Ugt),
            9 => Some(CmpOp::Ule),
            10 => Some(CmpOp::Sge),
            11 => Some(CmpOp::Slt),
            12 => Some(CmpOp::Sgt),
            13 => Some(CmpOp::Sle),
            _ => None,
        };
        if let Some(op) = op {
            return cmp(op, w, a, b);
        }
    }
    if let (FlagSel::Cond(c @ (0 | 1)), FlagKind::Logic) = (f, kind) {
        return cmp(if c == 0 { CmpOp::Eq } else { CmpOp::Ne }, w, res, "0");
    }
    sel_expr(&nzcv_expr(kind, w, a, b, res), f)
}

fn call_stmt(target: u64, lifted: &BTreeMap<u64, String>) -> String {
    match lifted.get(&target) {
        Some(name) => format!("{name}(r, m);"),
        None => format!("rf_dispatch(r, m, 0x{target:x}ull);"),
    }
}

fn op_line(op: &Op, lifted: &BTreeMap<u64, String>, x64: bool) -> String {
    if x64 {
        if let Some(s) = x64_op_line(op) {
            return s;
        }
    }
    let d = |t: &Temp| format!("uint64_t t{t} = ");
    match op {
        Op::ReadReg { dst, reg: r } if (REG_V0..REG_FPCR).contains(r) => {
            format!("{}rf_vget(r, {});", d(dst), r - REG_V0)
        }
        Op::WriteReg { reg: r, v } if (REG_V0..REG_FPCR).contains(r) => {
            format!("rf_vset(r, {}, {});", r - REG_V0, val(*v))
        }
        Op::Fp {
            dst,
            op,
            ty,
            a,
            b,
            c,
        } => format!(
            "{}rf_fpop_{}({}, {}, {}, {});",
            d(dst),
            match ty {
                FTy::S => "s",
                FTy::D => "d",
                FTy::S2 => "s2",
            },
            op.code(),
            val(*a),
            val(*b),
            val(*c)
        ),
        Op::ReadReg { dst, reg: r } => format!("{}{};", d(dst), reg(*r)),
        Op::WriteReg { reg: r, v } => format!("{} = {};", reg(*r), val(*v)),
        Op::Bin { dst, op, w, a, b } => format!("{}{};", d(dst), bin(*op, *w, &val(*a), &val(*b))),
        Op::Un { dst, op, w, a } => {
            let e = match op {
                UnOp::Not => format!("~{}", val(*a)),
                UnOp::Neg => format!("0 - {}", val(*a)),
                _ => {
                    let n = match op {
                        UnOp::Clz => "clz",
                        UnOp::Cls => "cls",
                        UnOp::Rbit => "rbit",
                        UnOp::Rev => "rev",
                        UnOp::Rev16 => "rev16_",
                        _ => "rev32_",
                    };
                    return format!("{}rf_{n}{}({});", d(dst), w.bits(), val(*a));
                }
            };
            if *w == W::W64 {
                format!("{}{e};", d(dst))
            } else {
                format!("{}(uint32_t)({e});", d(dst))
            }
        }
        Op::Ext {
            dst,
            a,
            bits,
            signed,
        } => {
            let e = match (*bits, *signed) {
                (64, _) => val(*a),
                (b, true) => format!("rf_sext{b}({})", val(*a)),
                (b, false) => format!("(uint{b}_t){}", val(*a)),
            };
            format!("{}{e};", d(dst))
        }
        Op::Cmp { dst, op, w, a, b } => format!("{}{};", d(dst), cmp(*op, *w, &val(*a), &val(*b))),
        Op::Select { dst, c, a, b } => {
            format!("{}{} ? {} : {};", d(dst), val(*c), val(*a), val(*b))
        }
        Op::Load {
            dst,
            addr,
            size,
            signed,
        } => {
            let l = format!("rf_ld{}(m, {})", *size * 8, val(*addr));
            if *signed && *size < 8 {
                format!("{}rf_sext{}({l});", d(dst), *size * 8)
            } else {
                format!("{}{l};", d(dst))
            }
        }
        Op::Store { addr, v, size } => {
            format!("rf_st{}(m, {}, {});", *size * 8, val(*addr), val(*v))
        }
        Op::SetFlags { kind, w, a, b, res } => {
            format!(
                "r->nzcv = {};",
                nzcv_expr(*kind, *w, &val(*a), &val(*b), &val(*res))
            )
        }
        Op::ReadFlag { dst, f } => format!("{}{};", d(dst), sel_expr("r->nzcv", *f)),
        Op::FlagOf {
            dst,
            f,
            kind,
            w,
            a,
            b,
            res,
        } => {
            format!(
                "{}{};",
                d(dst),
                flag_of(*f, *kind, *w, &val(*a), &val(*b), &val(*res))
            )
        }
        Op::Call {
            target: CallTarget::Direct(t),
        } => call_stmt(*t, lifted),
        Op::Call {
            target: CallTarget::Indirect(v),
        } => format!("rf_dispatch(r, m, {});", val(*v)),
        Op::Unhandled { addr, word } => {
            format!("r->pc = 0x{addr:x}ull; rf_unhandled(r, m, 0x{addr:x}ull, 0x{word:08x}u);")
        }
    }
}

/// The operands the C text of `op` mentions (flag ops skip the ones their kind ignores).
fn emitted_vals(op: &Op) -> Vec<Val> {
    match *op {
        Op::SetFlags {
            kind, a, b, res, ..
        }
        | Op::FlagOf {
            kind, a, b, res, ..
        } => match kind {
            FlagKind::Add | FlagKind::Sub => vec![a, b],
            FlagKind::Logic => vec![res],
            FlagKind::Raw => vec![a],
            FlagKind::Adc => vec![a, b, res],
        },
        _ => op.vals(),
    }
}

/// Emit one function. `lifted` lists the guest entries that have a C function in the output;
/// calls to anything else go through `rf_dispatch`.
pub fn emit_function(f: &Func, lifted: &BTreeMap<u64, String>, out: &mut String) {
    emit_function_arch(f, lifted, false, out)
}

fn emit_function_arch(f: &Func, lifted: &BTreeMap<u64, String>, x64: bool, out: &mut String) {
    let mut targets: BTreeSet<BlockId> = BTreeSet::new();
    for b in f.blocks.values() {
        targets.extend(b.term.succs());
    }
    let mut used: BTreeSet<Temp> = BTreeSet::new();
    for b in f.blocks.values() {
        let vals = b
            .insts
            .iter()
            .flat_map(|i| emitted_vals(&i.op))
            .chain(b.term.vals());
        used.extend(vals.filter_map(|v| if let Val::T(t) = v { Some(t) } else { None }));
    }
    let _ = writeln!(out, "/* guest function 0x{:x} */", f.entry_addr);
    let _ = writeln!(out, "void {}({} *r, GuestMem *m) {{", f.name, regs_ty(x64));
    let mut order: Vec<BlockId> = vec![f.entry];
    order.extend(f.blocks.keys().filter(|&&k| k != f.entry));
    for id in order {
        let b = &f.blocks[&id];
        if targets.contains(&id) {
            let _ = writeln!(out, "{}:;", b.label());
        } else {
            let _ = writeln!(out, "/* {} */", b.label());
        }
        let _ = writeln!(out, "  {{");
        let mut last_addr = None;
        let mut comment = |out: &mut String, a: u64| {
            if last_addr != Some(a) {
                last_addr = Some(a);
                if let Some(t) = f.asm.get(&a) {
                    let _ = writeln!(out, "    /* {a:x}: {t} */");
                }
            }
        };
        for i in &b.insts {
            comment(&mut *out, i.addr);
            match i.op.dst() {
                Some(t) if !used.contains(&t) => {
                    let _ = writeln!(out, "    {} (void)t{t};", op_line(&i.op, lifted, x64));
                }
                _ => {
                    let _ = writeln!(out, "    {}", op_line(&i.op, lifted, x64));
                }
            }
        }
        if !b.synthetic {
            comment(&mut *out, b.term_addr);
        }
        let lbl = |id: &BlockId| f.blocks[id].label();
        match &b.term {
            Term::Jump(t) => {
                let _ = writeln!(out, "    goto {};", lbl(t));
            }
            Term::Br { c, t, f: fl } => {
                let _ = writeln!(out, "    if ({}) goto {};", val(*c), lbl(t));
                let _ = writeln!(out, "    goto {};", lbl(fl));
            }
            Term::Switch { v, cases } => {
                let _ = writeln!(out, "    switch ({}) {{", val(*v));
                for (a, t) in cases {
                    let _ = writeln!(out, "    case 0x{a:x}ull: goto {};", lbl(t));
                }
                let _ = writeln!(out, "    default: rf_dispatch(r, m, {}); return;", val(*v));
                let _ = writeln!(out, "    }}");
            }
            Term::Return => {
                let _ = writeln!(out, "    return;");
            }
            Term::Dispatch(v) => {
                let _ = writeln!(out, "    rf_dispatch(r, m, {}); return;", val(*v));
            }
            Term::TailCall(a) => {
                let _ = writeln!(out, "    {} return;", call_stmt(*a, lifted));
            }
        }
        let _ = writeln!(out, "  }}");
    }
    let _ = writeln!(out, "}}\n");
}

/// A whole translation unit: prototypes for every function, then the bodies.
pub fn emit_unit(funcs: &[Func]) -> String {
    emit_unit_arch(funcs, false)
}

/// A translation unit for x86-64 functions (use with [`runtime_header_x64`]).
pub fn emit_unit_x64(funcs: &[Func]) -> String {
    emit_unit_arch(funcs, true)
}

fn emit_unit_arch(funcs: &[Func], x64: bool) -> String {
    let lifted: BTreeMap<u64, String> = funcs
        .iter()
        .map(|f| (f.entry_addr, f.name.clone()))
        .collect();
    let mut out =
        String::from("/* Generated by recomp-lift. Do not edit. */\n#include \"recomp_rt.h\"\n\n");
    for f in funcs {
        let _ = writeln!(out, "void {}({} *r, GuestMem *m);", f.name, regs_ty(x64));
    }
    out.push('\n');
    for f in funcs {
        emit_function_arch(f, &lifted, x64, &mut out);
    }
    out
}

fn regs_ty(x64: bool) -> &'static str {
    if x64 {
        "GuestRegsX64"
    } else {
        "GuestRegsA64"
    }
}

/// x86-64 register file access: `gpr[n]`, `rip`, and the flag registers as rflags bits.
fn x64_op_line(op: &Op) -> Option<String> {
    use crate::x64::{flag_bit, MXCSR, RIP, X87_SW, X87_ST0, X87_TOP, XMM0, YMMH0};
    Some(match *op {
        Op::ReadReg { dst, reg } if (XMM0..XMM0 + 32).contains(&reg) => {
            format!("uint64_t t{dst} = rf_xget(r, {});", reg - XMM0)
        }
        Op::WriteReg { reg, v } if (XMM0..XMM0 + 32).contains(&reg) => {
            format!("rf_xset(r, {}, {});", reg - XMM0, val(v))
        }
        Op::ReadReg { dst, reg } if (YMMH0..YMMH0 + 32).contains(&reg) => {
            format!("uint64_t t{dst} = rf_yget(r, {});", reg - YMMH0)
        }
        Op::WriteReg { reg, v } if (YMMH0..YMMH0 + 32).contains(&reg) => {
            format!("rf_yset(r, {}, {});", reg - YMMH0, val(v))
        }
        Op::ReadReg {
            dst,
            reg: crate::x64::FS_BASE,
        } => format!("uint64_t t{dst} = rf_seg_base(r, 0);"),
        Op::ReadReg {
            dst,
            reg: crate::x64::GS_BASE,
        } => format!("uint64_t t{dst} = rf_seg_base(r, 1);"),
        Op::ReadReg { dst, reg } if (X87_ST0..X87_ST0 + 8).contains(&reg) => {
            format!("uint64_t t{dst} = r->x87[{}];", reg - X87_ST0)
        }
        Op::WriteReg { reg, v } if (X87_ST0..X87_ST0 + 8).contains(&reg) => {
            format!("r->x87[{}] = {};", reg - X87_ST0, val(v))
        }
        Op::ReadReg { dst, reg: X87_TOP } => format!("uint64_t t{dst} = r->x87_top;"),
        Op::WriteReg { reg: X87_TOP, v } => format!("r->x87_top = {} & 7ull;", val(v)),
        Op::ReadReg { dst, reg: X87_SW } => format!("uint64_t t{dst} = r->x87_sw;"),
        Op::WriteReg { reg: X87_SW, v } => format!("r->x87_sw = {} & 0x4700ull;", val(v)),
        Op::ReadReg { dst, reg: MXCSR } => format!("uint64_t t{dst} = r->mxcsr;"),
        Op::WriteReg { reg: MXCSR, v } => format!("r->mxcsr = {} & 0xffffffffull;", val(v)),
        Op::ReadReg { dst, reg } => match flag_bit(reg) {
            Some(b) => format!("uint64_t t{dst} = (r->rflags >> {b}) & 1;"),
            None if reg == RIP => format!("uint64_t t{dst} = r->rip;"),
            None => format!("uint64_t t{dst} = r->gpr[{reg}];"),
        },
        Op::WriteReg { reg, v } => match flag_bit(reg) {
            Some(b) => format!(
                "r->rflags = (r->rflags & ~(1ull << {b})) | (({} & 1) << {b});",
                val(v)
            ),
            None if reg == RIP => format!("r->rip = {};", val(v)),
            None => format!("r->gpr[{reg}] = {};", val(v)),
        },
        Op::Unhandled { addr, word } if word == crate::x64::CPUID_WORD => {
            format!("r->rip = 0x{addr:x}ull; rf_cpuid(r);")
        }
        Op::Unhandled { addr, word } if word == crate::x64::RDTSC_WORD => {
            format!("r->rip = 0x{addr:x}ull; rf_rdtsc(r);")
        }
        Op::Unhandled { addr, word } if word == crate::x64::XGETBV_WORD => {
            format!("r->rip = 0x{addr:x}ull; rf_xgetbv(r);")
        }
        Op::Unhandled { addr, word } if word & 0xffff == crate::x64::RAND_WORD => {
            let bits = 16 << (word >> 16 & 3);
            format!(
                "r->rip = 0x{addr:x}ull; rf_rdrand(r, {}, {bits}, {});",
                word >> 24,
                word >> 18 & 1
            )
        }
        Op::Unhandled { addr, word } if word == crate::x64::SYSCALL_WORD => {
            format!("r->rip = 0x{addr:x}ull; rf_syscall(r);")
        }
        Op::Unhandled { addr, word } => {
            format!("r->rip = 0x{addr:x}ull; rf_unhandled(r, m, 0x{addr:x}ull, 0x{word:08x}u);")
        }
        _ => return None,
    })
}

/// `recomp_rt.h` for x86-64 output: the shared helpers plus `GuestRegsX64` (the oracle's
/// layout: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15, rip, rflags, xmm0-15 as 16 bytes each,
/// mxcsr, x87[8] (ST0..ST7 as f64 bits, logical order), x87_top, x87_sw, ymmh[16][16] (bits 255..128 of ymm0-15); later fields are appended and do not move these).
pub fn runtime_header_x64() -> String {
    let h = RUNTIME_HEADER
        .replace(
            "typedef GuestRegsA64 GuestRegs;",
            "typedef struct { uint64_t gpr[16]; uint64_t rip; uint64_t rflags; uint8_t xmm[16][16]; uint64_t mxcsr; uint64_t x87[8]; uint64_t x87_top; uint64_t x87_sw; uint8_t ymmh[16][16]; } GuestRegsX64;\ntypedef GuestRegsX64 GuestRegs;\n/* xmm<n> is IR registers 2n (bits 63..0) and 2n+1 (bits 127..64). */\nstatic inline uint64_t rf_xget(const GuestRegsX64 *r, int i) { uint64_t x; __builtin_memcpy(&x, &r->xmm[i >> 1][(i & 1) * 8], 8); return x; }\nstatic inline void rf_xset(GuestRegsX64 *r, int i, uint64_t x) { __builtin_memcpy(&r->xmm[i >> 1][(i & 1) * 8], &x, 8); }\n/* Bits 255..128 of ymm<n>: IR registers 2n (bits 191..128) and 2n+1 (bits 255..192) of the upper halves. */\nstatic inline uint64_t rf_yget(const GuestRegsX64 *r, int i) { uint64_t x; __builtin_memcpy(&x, &r->ymmh[i >> 1][(i & 1) * 8], 8); return x; }\nstatic inline void rf_yset(GuestRegsX64 *r, int i, uint64_t x) { __builtin_memcpy(&r->ymmh[i >> 1][(i & 1) * 8], &x, 8); }",
        )
        .replace("void rf_dispatch(GuestRegsA64 *r", "void rf_dispatch(GuestRegsX64 *r")
        .replace("void rf_unhandled(GuestRegsA64 *r", "void rf_unhandled(GuestRegsX64 *r")
        .replace("static inline uint8_t *rf_host", X64_HOOKS_DECL);
    debug_assert!(h.contains("GuestRegsX64 GuestRegs") && h.contains("rf_unhandled(GuestRegsX64"));
    h
}

/// Runtime hooks and the dispatch lookup declared in the x86-64 `recomp_rt.h`. The hooks belong to
/// the runtime (the HLE layer): `rf_seg_base` returns the FS (0) or GS (1) base of the running
/// guest thread, `rf_cpuid` runs CPUID on the register file (reads rax and rcx, writes rax, rbx,
/// rcx, rdx). `rf_lookup` is generated (`dispatch.c`) and maps a guest address to its lifted function.
const X64_HOOKS_DECL: &str =
    "/* Symbol visibility of generated functions: hidden unless chosen for export. */
#define RF_HIDDEN __attribute__((visibility(\"hidden\")))
#ifdef _WIN32
#define RF_EXPORT __declspec(dllexport)
#else
#define RF_EXPORT __attribute__((visibility(\"default\")))
#endif
#define RF_OPTNONE __attribute__((optnone, noinline))
/* Runtime hooks (HLE layer). */
uint64_t rf_seg_base(GuestRegsX64 *r, int seg); /* 0 = FS, 1 = GS */
void rf_cpuid(GuestRegsX64 *r);
void rf_syscall(GuestRegsX64 *r); /* rax = number, rdi rsi rdx r10 r8 r9 = args; writes rax, rcx, r11 */
void rf_rdtsc(GuestRegsX64 *r); /* writes rax, rdx */
void rf_xgetbv(GuestRegsX64 *r); /* rcx = register index; writes rax, rdx */
typedef void (*RfFn)(GuestRegsX64 *r, GuestMem *m);
/* Generated (dispatch.c): the lifted function at a guest entry address, or NULL. */
RF_EXPORT RfFn rf_lookup(uint64_t addr);

/* RDRAND / RDSEED: writes GPR `reg` (`bits` wide, merged like the instruction) and sets CF = success, clears OF SF ZF AF PF.
   The default uses the host instruction on x86-64 and reports failure (CF = 0, result 0) elsewhere; a runtime that wants its own
   source defines RF_EXTERNAL_RDRAND and provides rf_rdrand. */
#ifdef RF_EXTERNAL_RDRAND
void rf_rdrand(GuestRegsX64 *r, int reg, int bits, int seed);
#else
#if defined(__x86_64__)
__attribute__((target(\"rdrnd,rdseed\"))) static inline int rf_rand_hw(uint64_t *o, int seed) {
    unsigned long long v = 0; int ok = 0;
    for (int i = 0; i < 10 && !ok; i++) ok = seed ? __builtin_ia32_rdseed64_step(&v) : __builtin_ia32_rdrand64_step(&v);
    *o = ok ? v : 0; return ok;
}
#else
static inline int rf_rand_hw(uint64_t *o, int seed) { (void)seed; *o = 0; return 0; }
#endif
static inline void rf_rdrand(GuestRegsX64 *r, int reg, int bits, int seed) {
    uint64_t v; int ok = rf_rand_hw(&v, seed);
    if (bits == 16) r->gpr[reg] = (r->gpr[reg] & ~0xffffull) | (v & 0xffffull);
    else if (bits == 32) r->gpr[reg] = v & 0xffffffffull;
    else r->gpr[reg] = v;
    r->rflags = (r->rflags & ~0x8d5ull) | (uint64_t)ok;
}
#endif
static inline uint8_t *rf_host";

/// Which lifted functions get exported symbols (the rest are hidden).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exports {
    /// Every function exported (the old behavior).
    All,
    /// Only these guest entries; every other function is hidden. The dispatch table is always exported.
    Only(BTreeSet<u64>),
}

/// Options for [`emit_sharded_x64_opts`].
#[derive(Clone, Debug)]
pub struct ShardOpts {
    /// Number of units for the ordinary functions (each big function adds one more unit).
    pub shards: usize,
    /// A function with at least this many emitted lines gets a unit of its own.
    pub big_fn_lines: usize,
    /// Mark big functions `optnone, noinline` so the compiler skips their optimization passes.
    pub big_fn_optnone: bool,
    pub exports: Exports,
}

impl Default for ShardOpts {
    fn default() -> Self {
        ShardOpts {
            shards: 8,
            big_fn_lines: 5000,
            big_fn_optnone: false,
            exports: Exports::Only(BTreeSet::new()),
        }
    }
}

/// One generated unit and why it is the size it is.
#[derive(Clone, Debug)]
pub struct UnitInfo {
    pub lines: usize,
    pub cost: f64,
    pub funcs: usize,
    pub big: bool,
}

/// Output of [`emit_sharded_x64_opts`].
#[derive(Clone, Debug)]
pub struct Sharded {
    pub protos: String,
    /// `dispatch.c`: the sorted address table, `rf_lookup`, and the table exports.
    pub dispatch: String,
    pub units: Vec<String>,
    pub info: Vec<UnitInfo>,
}

/// Estimated compile cost of a function of `lines` emitted lines. Compiler passes (register
/// allocation, CSE, dominator work) grow faster than linearly in function size, so a long function
/// costs more than the same lines spread over many small ones.
pub fn compile_cost(lines: usize) -> f64 {
    let l = lines as f64;
    l * (1.0 + l / 3000.0)
}

const PROTOS_PRELUDE: &str = "#ifndef RF_PROTOS_H
#define RF_PROTOS_H
#include \"recomp_rt.h\"
";

const UNIT_PRELUDE: &str =
    "/* Generated by recomp-lift. Do not edit. */\n#include \"protos.h\"\n\n";

/// Assign items (cost, index) to `bins` bins, largest first into the lightest bin (LPT). Returns
/// the item indexes per bin, each in ascending index order.
pub fn balance(costs: &[f64], bins: usize) -> Vec<Vec<usize>> {
    let bins = bins.max(1);
    let mut order: Vec<usize> = (0..costs.len()).collect();
    order.sort_by(|&a, &b| costs[b].total_cmp(&costs[a]).then(a.cmp(&b)));
    let mut load = vec![0.0f64; bins];
    let mut out = vec![Vec::new(); bins];
    for i in order {
        let k = (0..bins)
            .min_by(|&a, &b| load[a].total_cmp(&load[b]).then(a.cmp(&b)))
            .unwrap();
        load[k] += costs[i];
        out[k].push(i);
    }
    for b in &mut out {
        b.sort_unstable();
    }
    out
}

/// x86-64 output as `protos.h`, `dispatch.c` and compile units balanced by estimated compile cost
/// ([`compile_cost`] of the emitted lines). Functions at or over `big_fn_lines` lines each get a
/// unit; the rest share the remaining units. Every function is hidden unless listed in
/// `exports`; indirect calls resolve through `rf_lookup` in `dispatch.c`, so no function needs an
/// exported symbol (a PE exports table stops at 65,535 names).
pub fn emit_sharded_x64_opts(funcs: &[Func], o: &ShardOpts) -> Sharded {
    emit_sharded_inner(funcs, o, false)
}

/// Like [`emit_sharded_x64_opts`] but built for fast, incremental compiles: `protos.h` is only the
/// runtime include, each unit declares just the functions it defines or calls, and small functions
/// go to unit `hash(entry) % shards` (so one changed function dirties one unit; the big-function
/// units follow the shard units). `dispatch.c` carries its own full declarations.
pub fn emit_sharded_x64_stable(funcs: &[Func], o: &ShardOpts) -> Sharded {
    emit_sharded_inner(funcs, o, true)
}

fn emit_sharded_inner(funcs: &[Func], o: &ShardOpts, stable: bool) -> Sharded {
    let lifted: BTreeMap<u64, String> = funcs
        .iter()
        .map(|f| (f.entry_addr, f.name.clone()))
        .collect();
    let bodies: Vec<String> = funcs
        .iter()
        .map(|f| {
            let mut s = String::new();
            emit_function_arch(f, &lifted, true, &mut s);
            s
        })
        .collect();
    let lines: Vec<usize> = bodies
        .iter()
        .map(|s| s.bytes().filter(|&b| b == b'\n').count())
        .collect();
    let big: Vec<bool> = lines
        .iter()
        .map(|&l| o.big_fn_lines > 0 && l >= o.big_fn_lines)
        .collect();
    let nbig = big.iter().filter(|&&b| b).count();

    let mut protos = String::from(PROTOS_PRELUDE);
    let mut decls: Vec<String> = Vec::with_capacity(funcs.len());
    for (f, &b) in funcs.iter().zip(&big) {
        let vis = match &o.exports {
            Exports::All => "RF_EXPORT",
            Exports::Only(s) if s.contains(&f.entry_addr) => "RF_EXPORT",
            _ => "RF_HIDDEN",
        };
        let opt = if b && o.big_fn_optnone {
            " RF_OPTNONE"
        } else {
            ""
        };
        decls.push(format!(
            "{vis}{opt} void {}({} *r, GuestMem *m);\n",
            f.name,
            regs_ty(true)
        ));
    }
    if !stable {
        for d in &decls {
            protos.push_str(d);
        }
    }
    protos.push_str("#endif\n");

    let small: Vec<usize> = (0..funcs.len()).filter(|&i| !big[i]).collect();
    let costs: Vec<f64> = small.iter().map(|&i| compile_cost(lines[i])).collect();
    let bins = if stable {
        let n = o.shards.max(1);
        let mut v = vec![Vec::new(); n];
        for (k, &i) in small.iter().enumerate() {
            v[(mix64(funcs[i].entry_addr) % n as u64) as usize].push(k);
        }
        v
    } else {
        balance(&costs, o.shards.max(1))
    };
    let by_name: std::collections::HashMap<&str, usize> = funcs
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();

    let mut units = Vec::new();
    let mut info = Vec::new();
    let mut make = |idx: &[usize], is_big: bool| {
        let mut s = String::from(UNIT_PRELUDE);
        if stable {
            let mut need: BTreeSet<usize> = idx.iter().copied().collect();
            for &i in idx {
                for_each_ident(&bodies[i], |id| {
                    if let Some(&k) = by_name.get(id) {
                        need.insert(k);
                    }
                });
            }
            for k in need {
                s.push_str(&decls[k]);
            }
            s.push('\n');
        }
        let (mut l, mut c) = (0, 0.0);
        for &i in idx {
            s.push_str(&bodies[i]);
            l += lines[i];
            c += compile_cost(lines[i]);
        }
        units.push(s);
        info.push(UnitInfo {
            lines: l,
            cost: c,
            funcs: idx.len(),
            big: is_big,
        });
    };
    if !stable {
        for i in (0..funcs.len()).filter(|&i| big[i]) {
            make(&[i], true);
        }
    }
    for bin in &bins {
        let idx: Vec<usize> = bin.iter().map(|&k| small[k]).collect();
        if stable || !idx.is_empty() {
            make(&idx, false);
        }
    }
    if stable {
        for i in (0..funcs.len()).filter(|&i| big[i]) {
            make(&[i], true);
        }
    }

    let mut sorted: Vec<&Func> = funcs.iter().collect();
    sorted.sort_by_key(|f| f.entry_addr);
    let mut d = String::from(UNIT_PRELUDE);
    if stable {
        for x in &decls {
            d.push_str(x);
        }
    }
    d.push_str("typedef struct { uint64_t addr; RfFn fn; } RfDispEnt;\n");
    d.push_str("RF_EXPORT const RfDispEnt rf_dispatch_table[] = {\n");
    for f in &sorted {
        let _ = writeln!(d, "    {{0x{:x}ull, {}}},", f.entry_addr, f.name);
    }
    if sorted.is_empty() {
        d.push_str("    {0, 0},\n");
    }
    let _ = write!(
        d,
        "}};\nRF_EXPORT const uint64_t rf_dispatch_count = {};\n\
         RF_EXPORT RfFn rf_lookup(uint64_t addr) {{\n\
         \x20   uint64_t lo = 0, hi = rf_dispatch_count;\n\
         \x20   while (lo < hi) {{\n\
         \x20       uint64_t mid = lo + (hi - lo) / 2;\n\
         \x20       if (rf_dispatch_table[mid].addr < addr) lo = mid + 1; else hi = mid;\n\
         \x20   }}\n\
         \x20   return lo < rf_dispatch_count && rf_dispatch_table[lo].addr == addr ? rf_dispatch_table[lo].fn : (RfFn)0;\n\
         }}\n",
        sorted.len()
    );
    Sharded {
        protos,
        dispatch: d,
        units,
        info,
    }
}

/// Compatibility form: every function exported, no big-function handling beyond the defaults.
/// Returns (`protos.h` text, one source text per non-empty unit). Each unit includes `protos.h`;
/// `dispatch.c` is not part of the result (use [`emit_sharded_x64_opts`]).
pub fn emit_sharded_x64(funcs: &[Func], n: usize) -> (String, Vec<String>) {
    let s = emit_sharded_x64_opts(
        funcs,
        &ShardOpts {
            shards: n,
            exports: Exports::All,
            ..ShardOpts::default()
        },
    );
    (s.protos, s.units)
}

/// A `build.ninja` for a sharded output directory: precompiled `protos.h`, one compile per unit and
/// `dispatch.c`, a response-file link into `out_dll`. Run `ninja` in the directory. `cc`, `cflags`
/// and `ldflags` are ninja variables, overridable with `ninja -t` or by editing the file.
pub fn ninja_build(units: usize, cc: &str, cflags: &str, out_dll: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Generated by recomp-lift. `ninja` builds {out_dll}; protos.h is a precompiled header."
    );
    let _ = writeln!(s, "cc = {cc}\ncflags = {cflags}\nldflags = -shared\n");
    s.push_str(
        "rule pch\n  command = $cc $cflags -x c-header $in -o $out\n  description = PCH $in\n\n",
    );
    s.push_str("rule cc\n  command = $cc $cflags -include-pch protos.pch -c $in -o $out\n  description = CC $in\n\n");
    s.push_str("rule link\n  command = $cc $ldflags -o $out @$out.rsp\n  rspfile = $out.rsp\n  rspfile_content = $in\n  description = LINK $out\n\n");
    s.push_str("build protos.pch: pch protos.h | recomp_rt.h\n");
    let mut objs = Vec::new();
    for i in 0..units {
        let _ = writeln!(s, "build unit_{i:04}.o: cc unit_{i:04}.c | protos.pch");
        objs.push(format!("unit_{i:04}.o"));
    }
    s.push_str("build dispatch.o: cc dispatch.c | protos.pch\n");
    objs.push("dispatch.o".into());
    let _ = writeln!(
        s,
        "build {out_dll}: link {}\ndefault {out_dll}",
        objs.join(" ")
    );
    s
}

/// SplitMix64 finalizer: spreads entry addresses evenly over the shard units.
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Calls `f` with every identifier-shaped token in `s` that starts with `f`.
fn for_each_ident(s: &str, mut f: impl FnMut(&str)) {
    let b = s.as_bytes();
    let (mut i, n) = (0, b.len());
    while i < n {
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let st = i;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if b[st] == b'f' {
                f(&s[st..i]);
            }
        } else {
            i += 1;
        }
    }
}
