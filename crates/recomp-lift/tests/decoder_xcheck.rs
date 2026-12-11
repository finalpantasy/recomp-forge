//! Decoder cross-check against the independent `disarm64` decoder: for 5 million seeded random
//! words, every word our decoder claims to handle must decode in disarm64 to the same
//! instruction (base mnemonic, or the preferred alias it prints).

use disarm64::decoder;
use disarm64::format_insn::format_insn_pc;
use disarm64::InsnOpcode;
use rand::{rngs::StdRng, Rng, SeedableRng};
use recomp_lift::a64::{lift_insn, Lb};
use recomp_lift::ir::Op;
use std::collections::BTreeMap;

/// The architectural instruction names an alias we print can stand for.
fn bases(m: &str) -> &'static [&'static str] {
    match m {
        "mov" => &["orr", "add", "movz", "movn"],
        "cmp" => &["subs"],
        "cmn" => &["adds"],
        "tst" => &["ands"],
        "mvn" => &["orn"],
        "lsl" | "lsr" | "asr" => &["ubfm", "sbfm", "lslv", "lsrv", "asrv"],
        "ror" => &["extr", "rorv"],
        "uxtb" | "uxth" | "ubfx" | "ubfiz" => &["ubfm"],
        "sxtb" | "sxth" | "sxtw" | "sbfx" | "sbfiz" => &["sbfm"],
        "mul" => &["madd"],
        "mneg" => &["msub"],
        "smull" => &["smaddl"],
        "umull" => &["umaddl"],
        "smnegl" => &["smsubl"],
        "umnegl" => &["umsubl"],
        "cset" | "cinc" => &["csinc"],
        "csetm" => &["csinv"],
        "nop" => &["hint", "nop"],
        "ngc" => &["sbc"],
        "ngcs" => &["sbcs"],
        "prfm" => &["prfm", "rprfm"],
        _ => &[],
    }
}

#[test]
fn decoder_agrees_with_disarm64() {
    const N: usize = 5_000_000;
    let mut rng = StdRng::seed_from_u64(0xa64_dec0de);
    let mut handled = 0usize;
    let mut mismatches: BTreeMap<(String, String), (usize, u32)> = BTreeMap::new();
    let mut per_mnemonic: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..N {
        let w: u32 = rng.gen();
        let mut b = Lb::new(0);
        let (txt, _) = lift_insn(&mut b, w, 0x10_0000);
        if b.insts.iter().any(|i| matches!(i.op, Op::Unhandled { .. })) {
            continue;
        }
        handled += 1;
        let mine = txt.split_whitespace().next().unwrap_or("").to_string();
        *per_mnemonic.entry(mine.clone()).or_default() += 1;
        let theirs = match decoder::decode(w) {
            None => "<undefined>".to_string(),
            Some(op) => {
                let base = op.definition().mnemonic.to_string();
                let mut s = String::new();
                let _ = format_insn_pc(0x10_0000, &mut s, &op);
                let shown = s.split_whitespace().next().unwrap_or("").to_string();
                let ok = base == mine
                    || shown == mine
                    || bases(&mine).contains(&base.as_str())
                    || (mine.starts_with("b.")
                        && (base == "b.c" || base.starts_with("b.") || shown == mine))
                    // disarm64 names every LD1/ST1 (multiple structures) word LD4/ST4 (its LD4 mask ignores the opcode); LLVM and
                    // the Arm ARM disagree (see ld1_st1_multiple_agree_with_llvm)
                    || ((w & 0xbfbf_0000 == 0x0c00_0000 || w & 0xbfa0_0000 == 0x0c80_0000)
                        && ((mine == "ld1" && base == "ld4") || (mine == "st1" && base == "st4")))
                    || (mine == "hint" && op.definition().opcode & 0xffff_f01f == 0xd503_201f);
                if ok {
                    continue;
                }
                format!("{base}/{shown}")
            }
        };
        mismatches.entry((mine, theirs)).or_insert((0, w)).0 += 1;
    }
    eprintln!(
        "decoder cross-check: {N} words, {handled} handled by recomp-lift, {} handled forms",
        per_mnemonic.len()
    );
    let total: usize = mismatches.values().map(|v| v.0).sum();
    for ((m, t), (n, w)) in mismatches.iter().take(40) {
        eprintln!("  ours {m:<8} disarm64 {t:<24} x{n} (e.g. {w:08x})");
    }
    assert!(
        handled > 100_000,
        "too few handled words ({handled}): the random sample is not exercising the decoder"
    );
    assert_eq!(total, 0, "{total} words disagree with disarm64");
}

/// LD1/ST1 multiple structures (Arm ARM C4.1.69, opcode bits 15:12 = 0111, 1010, 0110, 0010), with and
/// without post-index, all sizes and Q. Every word must lift as ld1/st1. Against disarm64 the
/// forms are all named LD4/ST4 (its LD4/ST4 pattern ignores the opcode field)
/// instead, which LLVM's disassembler contradicts (checked by `ld1_st1_multiple_agree_with_llvm`).
#[test]
fn ld1_st1_multiple_agree_with_disarm64() {
    let mut rng = StdRng::seed_from_u64(0x1d1);
    let mut tally: BTreeMap<(bool, u32, String), usize> = BTreeMap::new();
    for _ in 0..200_000 {
        let post = rng.gen::<bool>();
        let opcode = [7u32, 10, 6, 2][rng.gen_range(0..4)];
        let mut w = 0x0c00_0000u32
            | (rng.gen::<u32>() & 0x4000_0000)
            | (rng.gen::<u32>() & 0x0040_0000)
            | (rng.gen::<u32>() & 0x0000_0fff)
            | (opcode << 12);
        if post {
            w |= 0x0080_0000 | (rng.gen_range(0..32u32) << 16);
        }
        let mut b = Lb::new(0);
        let (txt, _) = lift_insn(&mut b, w, 0x10_0000);
        assert!(
            !b.insts.iter().any(|i| matches!(i.op, Op::Unhandled { .. })),
            "{w:08x} unhandled"
        );
        let mine = txt.split_whitespace().next().unwrap();
        assert!(mine == "ld1" || mine == "st1", "{w:08x} lifted as {mine}");
        let theirs = decoder::decode(w)
            .map(|o| o.definition().mnemonic.to_string())
            .unwrap_or_default();
        if theirs != mine {
            *tally.entry((post, opcode, theirs)).or_default() += 1;
        }
    }
    eprintln!("ld1/st1 multiple, words where disarm64 differs: {tally:?}");
    assert!(
        tally.keys().all(|(_, _, t)| t == "ld4" || t == "st4"),
        "unexpected disarm64 disagreement: {tally:?}"
    );
}

/// The same words through LLVM's disassembler (clang + llvm-objdump from RECOMP_CLANG_DIR or PATH):
/// the independent reference for LD1/ST1 multiple structures. Skips with a note when absent.
#[test]
fn ld1_st1_multiple_agree_with_llvm() {
    let has =
        |d: &std::path::Path, n: &str| d.join(format!("{n}.exe")).exists() || d.join(n).exists();
    let dirs: Vec<std::path::PathBuf> = match std::env::var_os("RECOMP_CLANG_DIR") {
        Some(d) => vec![d.into()],
        None => std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect(),
    };
    let Some(dir) = dirs
        .iter()
        .find(|d| has(d, "clang") && has(d, "llvm-objdump"))
    else {
        eprintln!(
            "NOTE: clang/llvm-objdump not found (set RECOMP_CLANG_DIR); LLVM LD1/ST1 check skipped"
        );
        return;
    };
    let tool = |n: &str| {
        if dir.join(format!("{n}.exe")).exists() {
            dir.join(format!("{n}.exe"))
        } else {
            dir.join(n)
        }
    };
    let mut rng = StdRng::seed_from_u64(0x11d);
    let words: Vec<u32> = (0..4000)
        .map(|_| {
            let opcode = [7u32, 10, 6, 2][rng.gen_range(0..4)];
            let mut w = 0x0c00_0000u32
                | (rng.gen::<u32>() & 0x4040_0000)
                | (rng.gen::<u32>() & 0x0000_0fff)
                | (opcode << 12);
            if rng.gen::<bool>() {
                w |= 0x0080_0000 | (rng.gen_range(0..32u32) << 16);
            }
            w
        })
        .collect();
    let out = std::env::temp_dir().join("recomp-lift-ld1-llvm");
    std::fs::create_dir_all(&out).unwrap();
    let s: String = words.iter().map(|w| format!(".inst 0x{w:08x}\n")).collect();
    std::fs::write(out.join("t.s"), s).unwrap();
    let c = std::process::Command::new(tool("clang"))
        .args(["--target=aarch64-linux-gnu", "-c"])
        .arg(out.join("t.s"))
        .arg("-o")
        .arg(out.join("t.o"))
        .output()
        .unwrap();
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let d = std::process::Command::new(tool("llvm-objdump"))
        .arg("-d")
        .arg(out.join("t.o"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&d.stdout);
    let theirs: Vec<(u32, &str, usize)> = text
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let _addr = it.next()?.strip_suffix(':')?;
            let w = u32::from_str_radix(it.next()?, 16).ok()?;
            let m = it.next()?;
            // register count: names inside the braces
            let regs = l
                .split('{')
                .nth(1)
                .map(|r| r.split('}').next().unwrap_or("").matches('v').count())
                .unwrap_or(0);
            Some((w, m, regs))
        })
        .collect();
    assert_eq!(theirs.len(), words.len(), "disassembly length");
    for (w, m, regs) in theirs {
        let mut b = Lb::new(0);
        let (txt, _) = lift_insn(&mut b, w, 0x10_0000);
        let mine = txt.split_whitespace().next().unwrap();
        assert_eq!(mine, m, "word {w:08x}");
        let nregs = match (w >> 12) & 0xf {
            7 => 1,
            10 => 2,
            6 => 3,
            _ => 4,
        };
        assert_eq!(regs, nregs, "register count of {w:08x}");
    }
    let _ = std::fs::remove_dir_all(&out);
}
