//! Equivalence, coverage and throughput tests.
//!
//! The specs come from a Ghidra install named by `GHIDRA_INSTALL_DIR`. Without one every test
//! prints SKIP and passes, unless `RECOMP_PCODE_REQUIRE_SPECS=1` makes that a failure.
//!
//! Equivalence: random straight-line and forward-branching programs (hand-assembled from the
//! encodings in the MIPS32 and Power ISA manuals) run on random register and memory states
//! through (1) the reference p-code interpreter, (2) recomp-lift's IR interpreter on the raw
//! translation, (3) the IR interpreter after recomp-lift's passes. Final registers, written
//! memory and the call/dispatch trace must match exactly.

use rand::{rngs::StdRng, Rng, SeedableRng};
use recomp_lift::interp::{self, Mem, State};
use recomp_lift::ir::NUM_REGS;
use recomp_lift::passes::{self, AbiConfig};
use recomp_pcode::lower::{Translator, OPCODES};
use recomp_pcode::pinterp::RefInterp;
use recomp_pcode::{Arch, Spec};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;

fn spec(arch: Arch) -> Option<&'static Spec> {
    static MIPS: OnceLock<Option<Spec>> = OnceLock::new();
    static PPC: OnceLock<Option<Spec>> = OnceLock::new();
    let cell = match arch {
        Arch::Ppc32Be => &PPC,
        _ => &MIPS,
    };
    cell.get_or_init(|| {
        let Some(g) = recomp_pcode::ghidra_from_env() else {
            if std::env::var_os("RECOMP_PCODE_REQUIRE_SPECS").is_some() {
                panic!("RECOMP_PCODE_REQUIRE_SPECS set but GHIDRA_INSTALL_DIR is not");
            }
            eprintln!("SKIP: set GHIDRA_INSTALL_DIR to a Ghidra install to run the p-code tests");
            return None;
        };
        let t = Instant::now();
        let s = Spec::load(&g, arch).unwrap_or_else(|e| panic!("{e:#}"));
        eprintln!("{}: spec compiled in {:.2}s", arch.name(), t.elapsed().as_secs_f64());
        Some(s)
    })
    .as_ref()
}

fn be_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

// ------------------------------------------------------------------ MIPS32 encoder

mod mips {
    pub fn r(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
        rs << 21 | rt << 16 | rd << 11 | sa << 6 | funct
    }
    pub fn i(op: u32, rs: u32, rt: u32, imm: u32) -> u32 {
        op << 26 | rs << 21 | rt << 16 | (imm & 0xffff)
    }
    pub fn sp2(rs: u32, rt: u32, rd: u32, funct: u32) -> u32 {
        28 << 26 | rs << 21 | rt << 16 | rd << 11 | funct
    }
    pub fn fr(fmt: u32, ft: u32, fs: u32, fd: u32, funct: u32) -> u32 {
        17 << 26 | fmt << 21 | ft << 16 | fs << 11 | fd << 6 | funct
    }
    pub const JR_RA: u32 = 0x03e0_0008;
}

/// A random non-branch MIPS instruction.
fn mips_plain(g: &mut StdRng) -> u32 {
    use mips::*;
    let reg = |g: &mut StdRng| g.gen_range(0..32u32);
    let dst = |g: &mut StdRng| g.gen_range(1..32u32);
    let fpr = |g: &mut StdRng| 2 * g.gen_range(0..16u32);
    let imm = |g: &mut StdRng| g.gen::<u32>() & 0xffff;
    match g.gen_range(0..44) {
        0..=13 => {
            const F: [u32; 14] = [33, 35, 36, 37, 38, 39, 42, 43, 4, 6, 7, 10, 11, 32];
            r(reg(g), reg(g), dst(g), 0, F[g.gen_range(0..F.len())])
        }
        14 => r(0, reg(g), dst(g), g.gen_range(0..32), [0, 2, 3][g.gen_range(0..3)]),
        15 => r(reg(g), reg(g), 0, 0, [24, 25, 26, 27][g.gen_range(0..4)]),
        16 => r(0, 0, dst(g), 0, [16, 18][g.gen_range(0..2)]),
        17 => r(reg(g), 0, 0, 0, [17, 19][g.gen_range(0..2)]),
        18..=24 => {
            const O: [u32; 7] = [9, 10, 11, 12, 13, 14, 8];
            i(O[g.gen_range(0..O.len())], reg(g), dst(g), imm(g))
        }
        25 => i(15, 0, dst(g), imm(g)),
        26..=29 => {
            // loads (including the unaligned lwl/lwr pair)
            const O: [u32; 7] = [32, 33, 34, 35, 36, 37, 38];
            i(O[g.gen_range(0..O.len())], reg(g), dst(g), imm(g))
        }
        30..=31 => {
            const O: [u32; 5] = [40, 41, 42, 43, 46];
            i(O[g.gen_range(0..O.len())], reg(g), reg(g), imm(g))
        }
        32 => {
            let d = dst(g);
            sp2(reg(g), reg(g), d, 2) // mul
        }
        33 => {
            let d = dst(g);
            sp2(reg(g), d, d, [32, 33][g.gen_range(0..2)]) // clz, clo
        }
        34 => sp2(reg(g), reg(g), 0, [0, 1, 4, 5][g.gen_range(0..4)]), // madd(u), msub(u)
        35 => {
            // add.fmt sub mul div (s, d)
            let fmt = [16, 17][g.gen_range(0..2)];
            fr(fmt, fpr(g), fpr(g), fpr(g), g.gen_range(0..4))
        }
        36 => {
            // sqrt abs mov neg
            let fmt = [16, 17][g.gen_range(0..2)];
            fr(fmt, 0, fpr(g), fpr(g), [4, 5, 6, 7][g.gen_range(0..4)])
        }
        37 => {
            // cvt.s.d cvt.d.s cvt.s.w cvt.d.w trunc.w.s trunc.w.d
            let (fmt, f) = [(17, 32), (16, 33), (20, 32), (20, 33), (16, 13), (17, 13)][g.gen_range(0..6)];
            fr(fmt, 0, fpr(g), fpr(g), f)
        }
        38 => {
            // c.eq/c.lt/c.le .s/.d -> fcc0
            let fmt = [16, 17][g.gen_range(0..2)];
            fr(fmt, fpr(g), fpr(g), 0, [50, 60, 62][g.gen_range(0..3)])
        }
        39 => 17 << 26 | [0, 4][g.gen_range(0..2)] << 21 | dst(g) << 16 | fpr(g) << 11, // mfc1 / mtc1
        40 => i([49, 57][g.gen_range(0..2)], reg(g), fpr(g), imm(g)),          // lwc1 / swc1
        41 => i([53, 61][g.gen_range(0..2)], reg(g), fpr(g), imm(g)),          // ldc1 / sdc1
        42 => r(reg(g), reg(g), dst(g), 0, 33), // addu again (common)
        _ => 0, // nop
    }
}

/// Random MIPS program: `n` body instructions (forward branches, calls, delay slots), then
/// `jr ra; nop`.
fn mips_program(g: &mut StdRng, n: usize, base: u64) -> Vec<u32> {
    use mips::*;
    let mut w = Vec::with_capacity(n + 2);
    let mut i = 0;
    while i < n {
        if i + 1 < n && g.gen_ratio(1, 5) {
            let t = g.gen_range(i + 2..=n) as i64;
            let off = (t - (i as i64 + 1)) as u32;
            let rs = g.gen_range(0..32);
            let rt = g.gen_range(0..32);
            let word = match g.gen_range(0..12) {
                0 => i_(4, rs, rt, off),
                1 => i_(5, rs, rt, off),
                2 => i_(6, rs, 0, off),
                3 => i_(7, rs, 0, off),
                4 => i_(1, rs, 0, off),  // bltz
                5 => i_(1, rs, 1, off),  // bgez
                6 => i_(20, rs, rt, off), // beql (likely: annuls the slot)
                7 => i_(21, rs, rt, off), // bnel
                8 => 17 << 26 | 8 << 21 | g.gen_range(0..2u32) << 16 | (off & 0xffff), // bc1f/bc1t
                9 => 3 << 26 | ((0x8010_0000u64 >> 2) as u32 & 0x03ff_ffff), // jal outside
                10 => r(rs, 0, 31, 0, 9),                                     // jalr rs
                _ => 2 << 26 | (((base + 4 * t as u64) >> 2) as u32 & 0x03ff_ffff), // j forward
            };
            w.push(word);
            w.push(mips_plain(g));
            i += 2;
        } else {
            w.push(mips_plain(g));
            i += 1;
        }
    }
    w.push(JR_RA);
    w.push(0);
    w
}
fn i_(op: u32, rs: u32, rt: u32, imm: u32) -> u32 {
    mips::i(op, rs, rt, imm)
}

// ------------------------------------------------------------------ PowerPC encoder

mod ppc {
    pub fn d(op: u32, rt: u32, ra: u32, imm: u32) -> u32 {
        op << 26 | rt << 21 | ra << 16 | (imm & 0xffff)
    }
    pub fn x(xo: u32, rt: u32, ra: u32, rb: u32, rc: u32) -> u32 {
        31 << 26 | rt << 21 | ra << 16 | rb << 11 | xo << 1 | rc
    }
    pub fn xo(xo: u32, rt: u32, ra: u32, rb: u32, oe: u32, rc: u32) -> u32 {
        31 << 26 | rt << 21 | ra << 16 | rb << 11 | oe << 10 | xo << 1 | rc
    }
    pub fn m(op: u32, rs: u32, ra: u32, sh: u32, mb: u32, me: u32, rc: u32) -> u32 {
        op << 26 | rs << 21 | ra << 16 | sh << 11 | mb << 6 | me << 1 | rc
    }
    pub fn a(op: u32, frt: u32, fra: u32, frb: u32, frc: u32, xo: u32) -> u32 {
        op << 26 | frt << 21 | fra << 16 | frb << 11 | frc << 6 | xo << 1
    }
    pub fn spr(xo: u32, rt: u32, spr: u32) -> u32 {
        31 << 26 | rt << 21 | (spr & 31) << 16 | (spr >> 5) << 11 | xo << 1
    }
    pub fn bc(bo: u32, bi: u32, bd: u32, lk: u32) -> u32 {
        16 << 26 | bo << 21 | bi << 16 | (bd & 0xfffc) | lk
    }
    pub const BLR: u32 = 0x4e80_0020;
}

fn ppc_plain(g: &mut StdRng) -> u32 {
    use ppc::*;
    let reg = |g: &mut StdRng| g.gen_range(0..32u32);
    let nz = |g: &mut StdRng| g.gen_range(1..32u32);
    let imm = |g: &mut StdRng| g.gen::<u32>() & 0xffff;
    let rc = |g: &mut StdRng| g.gen_range(0..2u32);
    let fpr = |g: &mut StdRng| g.gen_range(0..32u32);
    match g.gen_range(0..40) {
        0..=5 => {
            const O: [u32; 13] = [14, 15, 12, 13, 8, 7, 28, 29, 24, 25, 26, 27, 14];
            d(O[g.gen_range(0..O.len())], reg(g), reg(g), imm(g))
        }
        6..=11 => {
            const X: [u32; 13] = [266, 10, 138, 202, 40, 8, 136, 104, 235, 75, 11, 491, 459];
            let k = X[g.gen_range(0..X.len())];
            let rb = if matches!(k, 104 | 202) { 0 } else { reg(g) };
            let oe = if matches!(k, 75 | 11) { 0 } else { rc(g) };
            xo(k, reg(g), reg(g), rb, oe, rc(g))
        }
        12..=16 => {
            const X: [u32; 15] = [28, 60, 444, 412, 316, 476, 124, 284, 24, 536, 792, 824, 26, 954, 922];
            let k = X[g.gen_range(0..X.len())];
            let rb = if matches!(k, 26 | 954 | 922) { 0 } else { reg(g) };
            x(k, reg(g), reg(g), rb, rc(g))
        }
        17..=18 => m([21, 20, 23][g.gen_range(0..3)], reg(g), reg(g), reg(g), reg(g), reg(g), rc(g)),
        19 => {
            let crf = g.gen_range(0..8u32);
            match g.gen_range(0..4) {
                0 => x(0, crf << 2, reg(g), reg(g), 0),
                1 => x(32, crf << 2, reg(g), reg(g), 0),
                2 => d(11, crf << 2, reg(g), imm(g)),
                _ => d(10, crf << 2, reg(g), imm(g)),
            }
        }
        20 => 19 << 26 | reg(g) << 21 | reg(g) << 16 | reg(g) << 11 | [257, 449, 193, 225, 289, 129][g.gen_range(0..6)] << 1,
        21 => match g.gen_range(0..2) {
            0 => x(19, nz(g), 0, 0, 0),                              // mfcr
            _ => 31 << 26 | reg(g) << 21 | g.gen_range(0..256u32) << 12 | 144 << 1, // mtcrf
        },
        22 => spr([339, 467][g.gen_range(0..2)], reg(g), [1, 8, 9][g.gen_range(0..3)]),
        23..=26 => {
            const O: [u32; 8] = [32, 34, 40, 42, 36, 38, 44, 32];
            d(O[g.gen_range(0..O.len())], reg(g), reg(g), imm(g))
        }
        27 => {
            // update forms: ra != 0, ra != rt
            let ra = nz(g);
            let mut rt = reg(g);
            if rt == ra {
                rt = (rt + 1) % 32;
            }
            d([33, 37][g.gen_range(0..2)], rt, ra, imm(g))
        }
        28 => x([23, 151, 534, 662, 790, 87, 215][g.gen_range(0..7)], reg(g), reg(g), reg(g), 0),
        29..=31 => {
            match g.gen_range(0..8) {
                0 => a(63, fpr(g), fpr(g), fpr(g), 0, [21, 20, 18][g.gen_range(0..3)]),
                1 => a(63, fpr(g), fpr(g), 0, fpr(g), 25),
                2 => a(63, fpr(g), fpr(g), fpr(g), fpr(g), [29, 28][g.gen_range(0..2)]),
                3 => a(59, fpr(g), fpr(g), fpr(g), 0, [21, 20, 18][g.gen_range(0..3)]),
                4 => a(59, fpr(g), fpr(g), 0, fpr(g), 25),
                5 => 63 << 26 | fpr(g) << 21 | fpr(g) << 11 | [40, 264, 72, 12, 15][g.gen_range(0..5)] << 1,
                6 => 63 << 26 | g.gen_range(0..8u32) << 23 | fpr(g) << 16 | fpr(g) << 11, // fcmpu
                _ => 63 << 26 | fpr(g) << 21 | fpr(g) << 11 | 72 << 1,
            }
        }
        32..=33 => d([48, 50, 52, 54][g.gen_range(0..4)], fpr(g), reg(g), imm(g)),
        _ => xo(266, reg(g), reg(g), reg(g), 0, 0),
    }
}

/// Random PowerPC program: `n` body instructions with forward conditional branches, calls,
/// conditional returns, then `blr`.
fn ppc_program(g: &mut StdRng, n: usize) -> Vec<u32> {
    use ppc::*;
    let mut w = Vec::with_capacity(n + 1);
    for i in 0..n {
        if g.gen_ratio(1, 6) {
            let t = g.gen_range(i + 1..=n);
            let bd = (4 * (t - i)) as u32;
            let bi = g.gen_range(0..32u32);
            w.push(match g.gen_range(0..8) {
                0 | 1 => bc([12, 4][g.gen_range(0..2)], bi, bd, 0),
                2 => bc(16, 0, bd, 0),                         // bdnz
                3 => 18 << 26 | (bd & 0x03ff_fffc),            // b forward
                4 => 18 << 26 | (0x0010_0000 & 0x03ff_fffc) | 1, // bl outside (+1 MiB)
                5 => 0x4e80_0421,                              // bctrl
                6 => 19 << 26 | 12 << 21 | bi << 16 | 16 << 1, // beqlr-style conditional return
                _ => bc([12, 4][g.gen_range(0..2)], bi, bd, 1), // conditional call (bcl) forward
            });
        } else {
            w.push(ppc_plain(g));
        }
    }
    w.push(BLR);
    w
}

// ------------------------------------------------------------------ equivalence harness

#[derive(Default, Debug)]
struct Tally {
    programs: u64,
    runs: u64,
    insns_executed: u64,
    mismatches: u64,
    fallbacks: BTreeMap<String, u64>,
}

fn compare(
    tr: &Translator,
    what: &str,
    r: &[u64; NUM_REGS],
    rm: &Mem,
    rt: &[interp::Event],
    o: &interp::Outcome,
) -> Option<String> {
    if rt != o.trace.as_slice() {
        let k = rt.iter().zip(o.trace.iter()).position(|(a, b)| a != b);
        let detail = match k.map(|k| (&rt[k], &o.trace[k])) {
            Some((
                interp::Event::Call { args: a, sp: s1, lr: l1, .. },
                interp::Event::Call { args: b, sp: s2, lr: l2, .. },
            )) => {
                let idx: Vec<_> = (0..9).filter(|&i| a[i] != b[i]).map(|i| format!("r{i} ref {:#x} ir {:#x}", a[i], b[i])).collect();
                format!("call args {idx:?} sp {s1:#x}/{s2:#x} lr {l1:#x}/{l2:#x}")
            }
            _ => format!("ref {rt:?} ir {:?}", o.trace),
        };
        return Some(format!("{what}: trace differs at event {k:?}: {detail}"));
    }
    for (i, s) in tr.regs.slots.iter().enumerate() {
        if let Some(s) = s {
            let m = s.mask;
            if r[i] & m != o.state.r[i] & m {
                return Some(format!(
                    "{what}: {} (ir r{i}) ref {:#x} ir {:#x}",
                    s.name,
                    r[i] & m,
                    o.state.r[i] & m
                ));
            }
        }
    }
    if rm.written != o.mem.written {
        return Some(format!("{what}: memory differs"));
    }
    if rt != o.trace.as_slice() {
        return Some(format!("{what}: trace differs: ref {rt:?} ir {:?}", o.trace));
    }
    None
}

fn equivalence(arch: Arch, relaxed: bool, programs: usize, states: usize, seed: u64) -> Option<Tally> {
    let spec = spec(arch)?;
    let mut g = StdRng::seed_from_u64(seed);
    let mut tally = Tally::default();
    let base = 0x8000_0000u64;
    let mut shown = 0;
    for p in 0..programs {
        let words = match arch {
            Arch::Ppc32Be => ppc_program(&mut g, 24),
            _ => mips_program(&mut g, 24, base),
        };
        let code = be_bytes(&words);
        let mut tr = Translator::with_options(spec, relaxed);
        let out = tr.translate_func(&code, base, base, &format!("p{p}"));
        if !out.fallbacks.is_empty() {
            for (a, why) in &out.fallbacks {
                let w = words[((a - base) / 4) as usize];
                *tally.fallbacks.entry(format!("{w:08x}: {why}")).or_default() += 1;
            }
            continue;
        }
        tally.programs += 1;
        let mut opt = out.func.clone();
        passes::optimize(&mut opt, &AbiConfig::conservative());
        for _ in 0..states {
            let mut regs = [0u64; NUM_REGS];
            for r in regs.iter_mut() {
                *r = g.gen();
            }
            let mseed: u64 = g.gen();
            let refo = match RefInterp::new(spec, &tr.userops, &tr.regs, &out, regs, Mem::new(mseed)).run(base, 10_000) {
                Ok(o) => o,
                Err(e) => panic!("reference interpreter failed on program {p}: {e}"),
            };
            tally.runs += 1;
            tally.insns_executed += refo.insns;
            for (what, f) in [("raw", &out.func), ("optimized", &opt)] {
                let o = interp::run(f, State { r: regs }, Mem::new(mseed), 1_000_000)
                    .unwrap_or_else(|e| panic!("IR interpreter failed on program {p}: {e}"));
                if let Some(msg) = compare(&tr, what, &refo.regs, &refo.mem, &refo.trace, &o) {
                    tally.mismatches += 1;
                    if shown < 5 {
                        shown += 1;
                        eprintln!("MISMATCH {} program {p}: {msg}", arch.name());
                        for (a, d) in &out.insns {
                            eprintln!("  {a:#x}: {:08x} pcode {:?}", d.word, d.pcode);
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "{} equivalence: {} programs, {} runs x 2 IR variants, {} instructions executed, {} mismatches, {} programs skipped for fallbacks",
        arch.name(),
        tally.programs,
        tally.runs,
        tally.insns_executed,
        tally.mismatches,
        programs as u64 - tally.programs
    );
    for (k, n) in tally.fallbacks.iter().take(20) {
        eprintln!("  fallback x{n}: {k}");
    }
    Some(tally)
}

#[test]
fn mips_equivalence() {
    if let Some(t) = equivalence(Arch::Mips32Be, false, 300, 8, 0x5eed_0001) {
        assert_eq!(t.mismatches, 0, "MIPS mismatches");
        assert!(t.fallbacks.is_empty(), "MIPS test instructions fell back: {:?}", t.fallbacks);
        assert!(t.programs >= 300);
    }
}

#[test]
fn ppc_equivalence() {
    if let Some(t) = equivalence(Arch::Ppc32Be, true, 300, 8, 0x5eed_0002) {
        assert_eq!(t.mismatches, 0, "PPC mismatches");
        assert!(t.fallbacks.is_empty(), "PPC test instructions fell back: {:?}", t.fallbacks);
        assert!(t.programs >= 300);
    }
}

// ------------------------------------------------------------------ coverage and speed

fn random_word_coverage(arch: Arch, relaxed: bool, n: usize) {
    let Some(spec) = spec(arch) else { return };
    let mut g = StdRng::seed_from_u64(7);
    let mut tr = Translator::with_options(spec, relaxed);
    tr.want_disasm = true;
    let mut temps = 0u32;
    let mut mn_total: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for _ in 0..n {
        let w: u32 = g.gen();
        let mut bytes = w.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 0]); // a nop-ish delay slot
        if let Some(d) = tr.decode(0x8000_0000, &bytes) {
            // Per-instruction coverage: a fresh register file each time (capacity is reported
            // separately by the throughput test, which shares one map).
            tr.regs = recomp_pcode::regmap::RegMap::new(spec);
            let ok = tr.lower(&d, &mut temps).is_ok();
            let mn = d
                .disasm
                .as_deref()
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("?")
                .to_string();
            let e = mn_total.entry(mn).or_default();
            e.0 += 1;
            e.1 += ok as u64;
        }
    }
    let s = &tr.stats;
    let full = mn_total.values().filter(|v| v.0 == v.1).count();
    eprintln!(
        "{} (relaxed FP flags: {relaxed}) random-word sample: {n} words, {} decode, {} translated ({:.2}%), {} fallback; mnemonics {} seen, {} fully covered ({:.1}%)",
        arch.name(),
        s.insns,
        s.translated,
        100.0 * s.translated as f64 / s.insns.max(1) as f64,
        s.fallback,
        mn_total.len(),
        full,
        100.0 * full as f64 / mn_total.len().max(1) as f64
    );
    let mut reasons: Vec<_> = s.reasons.iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(a.1));
    for (r, k) in reasons.iter().take(8) {
        eprintln!("  {k:>7}  {r}");
    }
    let mut worst: Vec<_> = mn_total.iter().filter(|(_, v)| v.1 < v.0).collect();
    worst.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    let list: Vec<String> = worst.iter().take(25).map(|(m, v)| format!("{m}({})", v.0 - v.1)).collect();
    eprintln!("  top uncovered mnemonics: {}", list.join(" "));
    let seen: Vec<_> = s.opcodes_seen.keys().collect();
    eprintln!("  p-code opcodes seen: {} {:?}", seen.len(), seen);
    assert!(s.insns > 0);
}

#[test]
fn coverage_report() {
    let in_scope: Vec<_> = OPCODES.iter().filter(|o| !o.2.starts_with("out of scope")).collect();
    let handled = in_scope.iter().filter(|o| o.1).count();
    eprintln!(
        "p-code opcodes: {} total, {} in scope, {} handled ({:.1}%); not handled: {:?}",
        OPCODES.len(),
        in_scope.len(),
        handled,
        100.0 * handled as f64 / in_scope.len() as f64,
        in_scope.iter().filter(|o| !o.1).map(|o| (o.0, o.2)).collect::<Vec<_>>()
    );
    random_word_coverage(Arch::Mips32Be, false, 200_000);
    random_word_coverage(Arch::Ppc32Be, false, 200_000);
    random_word_coverage(Arch::Ppc32Be, true, 200_000);
}

fn throughput(arch: Arch, n: usize) {
    let Some(spec) = spec(arch) else { return };
    let mut g = StdRng::seed_from_u64(11);
    let base = 0x8000_0000u64;
    // A synthetic "binary": the generator's instruction mix, n instructions.
    let mut words = Vec::with_capacity(n + 64);
    while words.len() < n {
        match arch {
            Arch::Ppc32Be => words.extend(ppc_program(&mut g, 60)),
            _ => words.extend(mips_program(&mut g, 60, base + 4 * words.len() as u64)),
        }
    }
    let code = be_bytes(&words);
    let mut tr = Translator::new(spec);
    let mut temps = 0u32;
    let t = Instant::now();
    let mut off = 0;
    let mut ok = 0u64;
    while off + 4 <= code.len() {
        if let Some(d) = tr.decode(base + off as u64, &code[off..code.len().min(off + 16)]) {
            ok += tr.lower(&d, &mut temps).is_ok() as u64;
        }
        off += 4;
    }
    let secs = t.elapsed().as_secs_f64();
    let s = &tr.stats;
    eprintln!(
        "{} throughput: {} insns in {:.3}s = {:.0} insn/s decode+lift+translate (decode+lift {:.0}/s, translate {:.0}/s); {} translated; {:.1} p-code ops and {:.1} IR ops per insn",
        arch.name(),
        s.insns,
        secs,
        s.insns as f64 / secs,
        s.insns as f64 / s.decode_secs,
        s.insns as f64 / s.lower_secs,
        ok,
        s.pcode_ops as f64 / s.insns as f64,
        s.ir_ops as f64 / ok.max(1) as f64
    );
    // Whole-function path on the same bytes: one big region, entry at the start.
    let t = Instant::now();
    let mut tr2 = Translator::new(spec);
    let f = tr2.translate_func(&code, base, base, "big");
    eprintln!(
        "{} translate_func: {} reachable insns, {} blocks in {:.3}s; IR registers used by the sweep: {}",
        arch.name(),
        f.insns.len(),
        f.func.blocks.len(),
        t.elapsed().as_secs_f64(),
        tr.regs.used()
    );
}

#[test]
fn throughput_report() {
    throughput(Arch::Mips32Be, 200_000);
    throughput(Arch::Ppc32Be, 200_000);
}

#[test]
fn c_backend_accepts_translation() {
    let Some(spec) = spec(Arch::Mips32Be) else { return };
    let mut g = StdRng::seed_from_u64(3);
    let words = mips_program(&mut g, 30, 0x8000_0000);
    let mut tr = Translator::new(spec);
    let mut out = tr.translate_func(&be_bytes(&words), 0x8000_0000, 0x8000_0000, "mips_fn");
    passes::optimize(&mut out.func, &AbiConfig::conservative());
    let mut c = tr.regs.c_struct("GuestRegs");
    recomp_lift::c_backend::emit_function(&out.func, &Default::default(), &mut c);
    assert!(c.contains("mips_fn"), "{c}");
    assert!(c.contains("/* sp (4 bytes"), "{c}");
}

#[test]
fn delay_slot_and_branch_shapes() {
    let Some(spec) = spec(Arch::Mips32Be) else { return };
    // addiu v0, zero, 5 ; beq v0, v0, +2 ; addiu v1, zero, 7 (delay slot) ; addiu v0, zero, 9 ;
    // jr ra ; nop
    let words = [
        i_(9, 0, 2, 5),
        i_(4, 2, 2, 2),
        i_(9, 0, 3, 7),
        i_(9, 0, 2, 9),
        mips::JR_RA,
        0,
    ];
    let mut tr = Translator::new(spec);
    let out = tr.translate_func(&be_bytes(&words), 0x1000, 0x1000, "ds");
    assert!(out.fallbacks.is_empty(), "{:?}", out.fallbacks);
    // The branch's p-code carries the delay slot, so 0x1008 is not decoded on its own path and
    // 0x100c (skipped by the taken branch) is still reached through the not-taken edge.
    assert!(out.insns.contains_key(&0x1004));
    assert_eq!(out.insns[&0x1004].next, 0x100c);
    let o = interp::run(&out.func, State { r: [0; NUM_REGS] }, Mem::new(1), 10_000).unwrap();
    assert_eq!(o.state.r[2] & 0xffff_ffff, 5, "v0 keeps 5: the branch skips addiu v0, 9");
    assert_eq!(o.state.r[3] & 0xffff_ffff, 7, "the delay slot ran");
}
