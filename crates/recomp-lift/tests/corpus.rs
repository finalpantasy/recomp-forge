//! Real-compiler check: compile tests/corpus/corpus.c for AArch64 with clang -O2, lift every
//! function, and check the IR interpreter (before and after all passes) against a Rust
//! reference implementation of each function on 1000 seeded random inputs. Then compile the
//! emitted C with -Wall -Werror and parse the emitted Rust with syn.
//!
//! Skips with a printed note when clang (with an AArch64 target and lld) is missing.

use rand::{rngs::StdRng, Rng, SeedableRng};
use recomp_core::{Addr, Image, JumpTable, SymbolKind};
use recomp_lift::a64::{lift_function, simple_function};
use recomp_lift::interp::{run, Event, Mem, Outcome, State};
use recomp_lift::ir::*;
use recomp_lift::passes::{optimize, sweep_temps, AbiConfig, PassStats};
use recomp_lift::{c_backend, rust_backend};
use std::path::{Path, PathBuf};

fn find_clang() -> Option<PathBuf> {
    let dirs = std::env::var_os("RECOMP_CLANG_DIR")
        .into_iter()
        .chain(std::env::var_os("PATH"));
    for d in dirs.flat_map(|v| std::env::split_paths(&v).collect::<Vec<_>>()) {
        for n in ["clang.exe", "clang"] {
            if d.join(n).is_file() {
                return Some(d.join(n));
            }
        }
    }
    None
}

fn build_corpus(clang: &Path, dir: &Path) -> Option<Image> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/corpus.c");
    let elf = dir.join("corpus.elf");
    let out = std::process::Command::new(clang)
        .args([
            "--target=aarch64-linux-gnu",
            "-O2",
            "-mgeneral-regs-only",
            "-fno-vectorize",
            "-fno-slp-vectorize",
        ])
        .args([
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
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "NOTE: clang could not build the AArch64 corpus; skipping:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(Image::load(&elf).expect("corpus ELF parses"))
}

// ------------------------------------------------------------------ Rust references

/// What a function returns: low 32 bits of x0, all of x0, or x0 and x1.
#[derive(Clone, Copy)]
enum Ret {
    W,
    X,
    X2,
    Void,
}

type RefFn = fn(&[u64; 8], &mut Mem) -> [u64; 2];
type Constrain = fn(&mut [u64; 8], &mut StdRng, &mut Mem);

fn ptr(r: &mut StdRng) -> u64 {
    0x1000_0000 + (r.gen::<u64>() & 0xffff) * 8
}
fn none(_: &mut [u64; 8], _: &mut StdRng, _: &mut Mem) {}

fn r_sum_u32(a: &[u64; 8], m: &mut Mem) -> [u64; 2] {
    let n = a[1] as u32 as u64;
    [
        (0..n).fold(0u64, |s, i| {
            s.wrapping_add(m.read(a[0].wrapping_add(4 * i), 4))
        }),
        0,
    ]
}
fn r_dispatch16(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let (x, y) = (a[1] as i64, a[2] as i64);
    let v = match a[0] as u32 {
        0 => x.wrapping_add(y),
        1 => x.wrapping_sub(y),
        2 => x.wrapping_mul(y),
        3 => x ^ y,
        4 => x & !y,
        5 => (x << 3).wrapping_add(y),
        6 => ((x as u64 >> 7) as i64).wrapping_sub(y),
        7 => x | (y >> 2),
        8 => x.wrapping_mul(3).wrapping_sub(y),
        9 => (x >> 1) ^ (y << 1),
        10 => x.wrapping_add(0x1234),
        11 => y.wrapping_sub(77),
        12 => x & y,
        13 => (!x).wrapping_add(y),
        14 => (x << 9) | (y & 0xff),
        15 => x.wrapping_mul(y).wrapping_add(5),
        _ => -1,
    };
    [v as u64, 0]
}
fn r_mulhi_u(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [((a[0] as u128 * a[1] as u128) >> 64) as u64, 0]
}
fn r_mulhi_s(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [
        ((a[0] as i64 as i128 * a[1] as i64 as i128) >> 64) as u64,
        0,
    ]
}
fn r_add128(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let x = a[0] as u128 | (a[1] as u128) << 64;
    let y = a[2] as u128 | (a[3] as u128) << 64;
    let s = x.wrapping_add(y);
    [s as u64, (s >> 64) as u64]
}
fn r_lt128(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let x = a[0] as u128 | (a[1] as u128) << 64;
    let y = a[2] as u128 | (a[3] as u128) << 64;
    [(x < y) as u64, 0]
}
fn c_lt128(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    if r.gen::<bool>() {
        a[3] = a[1]; // equal high halves exercise the borrow chain
    }
}
fn r_bits_mix(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let x = a[0];
    let r = (a[1] as u32 & 63) as u32;
    let p = x & x.wrapping_sub(1);
    let b = (x | 1).leading_zeros() as u64;
    let c = (x | 1 << 63).trailing_zeros() as u64;
    let d = x.swap_bytes() ^ (x as u32).swap_bytes() as u64;
    let e = x.rotate_left(r);
    [
        p.wrapping_add(b * 3)
            .wrapping_add(c * 5)
            .wrapping_add(d)
            .wrapping_add(e),
        0,
    ]
}
fn r_popcount32(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [(a[0] as u32).count_ones() as u64, 0]
}
fn r_max3(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [(a[0] as i64).max(a[1] as i64).max(a[2] as i64) as u64, 0]
}
fn r_umin_abs(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [
        (a[0] as u32 as i32)
            .unsigned_abs()
            .min((a[1] as u32 as i32).unsigned_abs()) as u64,
        0,
    ]
}
// struct Rec { u32 a @0; u16 b @4; i8 c @6; u8 flags @7; u64 d @8; i32 e @16 }
fn r_rec_read(a: &[u64; 8], m: &mut Mem) -> [u64; 2] {
    let p = a[0];
    let v = (m.read(p, 4) as i64)
        .wrapping_add(m.read(p + 4, 2) as i64)
        .wrapping_add(m.read(p + 6, 1) as u8 as i8 as i64)
        .wrapping_add(m.read(p + 8, 8) as i64)
        .wrapping_add(m.read(p + 16, 4) as u32 as i32 as i64)
        .wrapping_add((m.read(p + 7, 1) & 4) as i64);
    [v as u64, 0]
}
fn r_rec_update(a: &[u64; 8], m: &mut Mem) -> [u64; 2] {
    let (p, v) = (a[0], a[1] as u32);
    let ra = (m.read(p, 4) as u32).wrapping_add(v);
    let c = (m.read(p + 6, 1) as u8 as i8 as i32).wrapping_mul(3) as u8;
    let fl = (m.read(p + 7, 1) as u8 & 0xf0) | (v as u8 & 0x0f);
    let d = m
        .read(p + 8, 8)
        .wrapping_mul(7)
        .wrapping_add(m.read(p + 16, 4) as u32 as i32 as i64 as u64);
    m.write(p, ra as u64, 4);
    m.write(p + 4, (v >> 3) as u16 as u64, 2);
    m.write(p + 6, c as u64, 1);
    m.write(p + 7, fl as u64, 1);
    m.write(p + 8, d, 8);
    [0, 0]
}
fn c_ptr0(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    a[0] = ptr(r);
}
fn r_gcd(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let (mut x, mut y) = (a[0], a[1]);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    [x, 0]
}
fn c_gcd(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    if r.gen::<bool>() {
        a[0] &= 0xffff;
        a[1] &= 0xff;
    }
}
fn r_div7(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [((a[0] as u32 as i32) / 7) as u32 as u64, 0]
}
fn r_udiv10(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [(a[0] as u32 / 10) as u64, 0]
}
fn r_field_ops(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let (x, y) = (a[0], a[1]);
    [((x >> 5) & 0x3f) ^ ((x & !0xff0) | ((y & 0xff) << 4)), 0]
}
fn r_pick(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    [
        if a[0] as u32 == 1 || a[1] as u32 == 2 {
            10
        } else {
            20
        },
        0,
    ]
}
fn c_pick(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    if r.gen::<bool>() {
        a[0] = (a[0] & !0xffff_ffff) | 1;
    }
    if r.gen::<bool>() {
        a[1] = (a[1] & !0xffff_ffff) | 2;
    }
}
fn r_sext_mix(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let (x, y) = (a[0], a[1]);
    let v = (x as i8 as i64)
        .wrapping_add(y as i16 as i64)
        .wrapping_add(x as i64 >> 13)
        .wrapping_add(y as i32 as i64);
    [v as u64, 0]
}
fn r_bounded_strlen(a: &[u64; 8], m: &mut Mem) -> [u64; 2] {
    let mut n = 0u64;
    while n < 64 && m.read(a[0] + n, 1) != 0 {
        n += 1;
    }
    [n, 0]
}
fn c_strlen(a: &mut [u64; 8], r: &mut StdRng, m: &mut Mem) {
    a[0] = ptr(r);
    if r.gen::<bool>() {
        m.write(a[0] + r.gen_range(0..70), 0, 1);
    }
}
fn r_bit_test(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let (x, mut r) = (a[0], a[1]);
    if x & (1 << 5) != 0 {
        r = r.wrapping_add(100);
    }
    if x & (1 << 40) != 0 {
        r ^= 0x55;
    }
    if x & 1 == 0 {
        r = r.wrapping_mul(3);
    }
    [r, 0]
}
fn r_widen_mul(a: &[u64; 8], _: &mut Mem) -> [u64; 2] {
    let u = (a[0] as u32 as u64) * (a[1] as u32 as u64);
    let s = (a[2] as u32 as i32 as i64) * (a[3] as u32 as i32 as i64);
    [u.wrapping_add(s as u64), 0]
}
fn r_fill_u16(a: &[u64; 8], m: &mut Mem) -> [u64; 2] {
    let (p, n, v) = (a[0], a[1] as u32 as u64, a[2] as u16);
    for i in 0..n {
        m.write(p + 2 * i, v.wrapping_add(i as u16) as u64, 2);
    }
    [0, 0]
}
fn c_ptr_len(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    a[0] = ptr(r);
    a[1] = (a[1] & !0xffff_ffff) | r.gen_range(0..40);
}
fn c_op(a: &mut [u64; 8], r: &mut StdRng, _: &mut Mem) {
    if r.gen_range(0..8) != 0 {
        a[0] = (a[0] & !0xffff_ffff) | r.gen_range(0..16);
    }
}

fn corpus() -> Vec<(&'static str, Ret, RefFn, Constrain)> {
    vec![
        (
            "sum_u32",
            Ret::X,
            r_sum_u32 as RefFn,
            c_ptr_len as Constrain,
        ),
        ("dispatch16", Ret::X, r_dispatch16, c_op),
        ("mulhi_u", Ret::X, r_mulhi_u, none),
        ("mulhi_s", Ret::X, r_mulhi_s, none),
        ("add128", Ret::X2, r_add128, none),
        ("lt128", Ret::W, r_lt128, c_lt128),
        ("bits_mix", Ret::X, r_bits_mix, none),
        ("popcount32", Ret::W, r_popcount32, none),
        ("max3", Ret::X, r_max3, none),
        ("umin_abs", Ret::W, r_umin_abs, none),
        ("rec_read", Ret::X, r_rec_read, c_ptr0),
        ("rec_update", Ret::Void, r_rec_update, c_ptr0),
        ("gcd", Ret::X, r_gcd, c_gcd),
        ("div7", Ret::W, r_div7, none),
        ("udiv10", Ret::W, r_udiv10, none),
        ("field_ops", Ret::X, r_field_ops, none),
        ("pick", Ret::W, r_pick, c_pick),
        ("sext_mix", Ret::X, r_sext_mix, none),
        ("bounded_strlen", Ret::W, r_bounded_strlen, c_strlen),
        ("bit_test", Ret::X, r_bit_test, none),
        ("widen_mul", Ret::X, r_widen_mul, none),
        ("fill_u16", Ret::Void, r_fill_u16, c_ptr_len),
    ]
}

// ------------------------------------------------------------------ lifting

fn image_mem(img: &Image, seed: u64) -> Mem {
    let mut m = Mem::new(seed);
    for s in &img.sections {
        for (i, b) in s.data.iter().enumerate() {
            m.written.insert(s.vaddr.0 + i as u64, *b);
        }
    }
    m
}

fn random_state(r: &mut StdRng) -> State {
    let mut s = State { r: [0; NUM_REGS] };
    for i in 0..31 {
        s.r[i] = r.gen();
    }
    s.r[REG_SP as usize] = 0x7fff_0000 + (r.gen::<u64>() & 0xfff0);
    s.r[REG_NZCV as usize] = r.gen::<u64>() & 0xf000_0000;
    s
}

/// Recover the jump table behind an unresolved `br`: the block before it bounds-checks one
/// register against a constant (`cmp wN, #k; b.hi default`), so run the function with that
/// register set to each index and record where the `br` goes.
fn recover_jump_tables(img: &Image, f: &recomp_core::Function, func: &Func) -> Vec<JumpTable> {
    let mut out = Vec::new();
    for (&id, b) in &func.blocks {
        if !matches!(b.term, Term::Dispatch(_)) {
            continue;
        }
        let guard = func
            .blocks
            .values()
            .find(|p| matches!(p.term, Term::Br { f, .. } if f == id));
        let Some(g) = guard else { continue };
        let mut found = None;
        for i in &g.insts {
            if let Op::SetFlags {
                kind: FlagKind::Sub,
                a: Val::T(t),
                b: Val::C(k),
                ..
            } = i.op
            {
                let reg = g.insts.iter().find_map(|j| match j.op {
                    Op::ReadReg { dst, reg } if dst == t => Some(reg),
                    _ => None,
                });
                if let Some(reg) = reg {
                    found = Some((reg, k));
                }
            }
        }
        let Some((reg, k)) = found else { continue };
        let mut rng = StdRng::seed_from_u64(1);
        let mut targets = Vec::new();
        for idx in 0..=k {
            let mut st = random_state(&mut rng);
            st.r[reg as usize] = idx;
            let o = run(func, st, image_mem(img, 1), 100_000).expect("jump-table probe runs");
            match o.trace.iter().find_map(|e| {
                if let Event::Dispatch { target, .. } = e {
                    Some(*target)
                } else {
                    None
                }
            }) {
                Some(t)
                    if f.contains(Addr(t))
                        || (t >= f.entry.0 && t < f.blocks.last().unwrap().end.0) =>
                {
                    targets.push(Addr(t))
                }
                _ => break,
            }
        }
        if targets.len() as u64 == k + 1 {
            out.push(JumpTable {
                jump: Addr(b.term_addr),
                table: None,
                targets,
            });
        }
    }
    out
}

struct Lifted {
    name: &'static str,
    ret: Ret,
    reference: RefFn,
    constrain: Constrain,
    base: Func,
    opt: Func,
    stats: PassStats,
    unhandled: Vec<(u64, u32, String)>,
    jump_tables: usize,
}

fn lift_corpus(img: &Image) -> Vec<Lifted> {
    let abi = AbiConfig::default();
    let mut out = Vec::new();
    for (name, ret, reference, constrain) in corpus() {
        let sym = img
            .symbols
            .iter()
            .find(|s| s.name == name && s.kind == SymbolKind::Function)
            .unwrap_or_else(|| panic!("symbol {name} missing from the corpus ELF"));
        let (entry, end) = (sym.addr.0, sym.addr.0 + sym.size);
        let mut f = simple_function(img, entry, end, vec![]);
        let first = lift_function(img, &f);
        let jts = recover_jump_tables(img, &f, &first.func);
        let jump_tables = jts.len();
        if !jts.is_empty() {
            f = simple_function(img, entry, end, jts);
            f.jump_tables
                .iter()
                .for_each(|j| assert!(!j.targets.is_empty()));
        }
        let l = lift_function(img, &f);
        let unhandled = l
            .unhandled_words
            .iter()
            .map(|&(a, w)| (a, w, l.func.asm[&a].clone()))
            .collect();
        let mut opt = l.func.clone();
        let stats = optimize(&mut opt, &abi);
        out.push(Lifted {
            name,
            ret,
            reference,
            constrain,
            base: l.func,
            opt,
            stats,
            unhandled,
            jump_tables,
        });
    }
    out
}

fn check(l: &Lifted, f: &Func, img: &Image, which: &str) {
    let mut rng = StdRng::seed_from_u64(0xc0ffee ^ l.name.len() as u64);
    for seed in 0..1000u64 {
        let mut st = random_state(&mut rng);
        let mut mem = image_mem(img, seed);
        let mut args = [0u64; 8];
        args.copy_from_slice(&st.r[0..8]);
        (l.constrain)(&mut args, &mut rng, &mut mem);
        st.r[0..8].copy_from_slice(&args);
        let mut want_mem = mem.clone();
        let want = (l.reference)(&args, &mut want_mem);
        let o: Outcome = run(f, st.clone(), mem, 1_000_000)
            .unwrap_or_else(|e| panic!("{} ({which}): {e}", l.name));
        let ctx = || format!("{} ({which}), seed {seed}, args {args:x?}", l.name);
        assert!(
            o.trace.is_empty(),
            "{}: unexpected calls {:?}",
            ctx(),
            o.trace
        );
        match l.ret {
            Ret::W => assert_eq!(o.state.r[0] as u32 as u64, want[0], "{}", ctx()),
            Ret::X => assert_eq!(o.state.r[0], want[0], "{}", ctx()),
            Ret::X2 => assert_eq!([o.state.r[0], o.state.r[1]], want, "{}", ctx()),
            Ret::Void => {}
        }
        for r in (19..=29).chain([REG_SP as usize]) {
            assert_eq!(
                o.state.r[r],
                st.r[r],
                "{}: callee-saved reg {r} changed",
                ctx()
            );
        }
        // memory: everything the reference wrote matches, and nothing else changed outside
        // the stack red zone below sp
        let sp = st.r[REG_SP as usize];
        for (a, v) in &o.mem.written {
            if *a < sp && *a >= sp - 0x1000 {
                continue;
            }
            let w = want_mem.byte(*a);
            assert_eq!(*v, w, "{}: byte at {a:#x}", ctx());
        }
        for a in want_mem.written.keys() {
            assert_eq!(
                o.mem.byte(*a),
                want_mem.byte(*a),
                "{}: byte at {a:#x} not written",
                ctx()
            );
        }
    }
}

#[test]
fn clang_corpus_matches_reference() {
    let Some(clang) = find_clang() else {
        eprintln!("NOTE: clang not found; skipping the corpus check");
        return;
    };
    let dir = std::env::temp_dir().join(format!("recomp-lift-corpus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(img) = build_corpus(&clang, &dir) else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    let lifted = lift_corpus(&img);

    // 1. no unhandled instructions
    let unhandled: Vec<_> = lifted
        .iter()
        .flat_map(|l| l.unhandled.iter().map(move |u| (l.name, u)))
        .collect();
    let insns: usize = lifted.iter().map(|l| l.base.asm.len()).sum();
    eprintln!(
        "corpus: {} functions, {insns} instructions, {} unhandled",
        lifted.len(),
        unhandled.len()
    );
    for (n, (a, w, t)) in &unhandled {
        eprintln!("  unhandled in {n}: {a:#x} {w:08x} {t}");
    }
    assert!(
        unhandled.is_empty(),
        "unhandled instructions in the clang corpus"
    );
    let jt: usize = lifted.iter().map(|l| l.jump_tables).sum();
    assert!(jt >= 1, "the corpus switch should compile to a jump table");

    // 2. pass statistics
    let mut s = PassStats::default();
    for l in &lifted {
        let p = &l.stats;
        s.blocks_before += p.blocks_before;
        s.blocks_after += p.blocks_after;
        s.merged += p.merged;
        s.ops_before += p.ops_before;
        s.ops_after += p.ops_after;
        s.consts_folded += p.consts_folded;
        s.addrs_folded += p.addrs_folded;
        s.flag_reads_forwarded += p.flag_reads_forwarded;
        s.flag_ops_removed += p.flag_ops_removed;
        s.dead_writes_removed += p.dead_writes_removed;
    }
    eprintln!(
        "corpus pass stats: jump tables {jt}; blocks {} -> {} ({} merged); ops {} -> {}; consts folded {}, \
         addrs folded {}; flag reads forwarded {}, flag ops removed {}, dead writes removed {}",
        s.blocks_before,
        s.blocks_after,
        s.merged,
        s.ops_before,
        s.ops_after,
        s.consts_folded,
        s.addrs_folded,
        s.flag_reads_forwarded,
        s.flag_ops_removed,
        s.dead_writes_removed
    );

    // 3. the interpreter agrees with the Rust reference before and after all passes
    for l in &lifted {
        check(l, &l.base, &img, "raw");
        check(l, &l.opt, &img, "optimized");
    }

    // 4. the emitted C compiles cleanly; the emitted Rust parses
    let mut funcs = Vec::new();
    for l in &lifted {
        let mut raw = l.base.clone();
        sweep_temps(&mut raw);
        raw.name = format!("{}_raw", l.name);
        let mut opt = l.opt.clone();
        opt.name = format!("{}_opt", l.name);
        funcs.push(raw);
        funcs.push(opt);
    }
    let c = c_backend::emit_unit(&funcs);
    assert!(
        c.contains("switch ("),
        "jump table should become a C switch"
    );
    std::fs::write(dir.join("recomp_rt.h"), c_backend::RUNTIME_HEADER).unwrap();
    std::fs::write(dir.join("lifted.c"), &c).unwrap();
    let out = std::process::Command::new(&clang)
        .args([
            "-c", "-O2", "-Wall", "-Werror", "lifted.c", "-o", "lifted.o",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clang rejected the lifted corpus:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rs = rust_backend::emit_unit(&funcs);
    syn::parse_file(&rs).unwrap_or_else(|e| panic!("emitted Rust does not parse: {e}"));
    let _ = std::fs::remove_dir_all(&dir);
}
