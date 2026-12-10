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
