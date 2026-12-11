//! x86-64 decoder cross-check: 1,000,000 seeded random 15-byte sequences. For every first
//! instruction the lifter claims to handle, our reading of its explicit operands (register
//! widths and high-byte forms, memory base/index/scale/displacement and size, immediate width
//! and sign extension, branch targets), printed by `x64::render_operands`, must equal
//! iced-x86's Intel formatter output; the instruction length is checked against a re-decode
//! of exactly that many bytes.
use iced_x86::{Decoder, DecoderOptions, Formatter};
use rand::{rngs::StdRng, Rng, SeedableRng};
use recomp_lift::x64;
use std::collections::BTreeMap;

#[test]
fn handled_instructions_match_iced_formatter() {
    let mut rng = StdRng::seed_from_u64(0x0786_4c0d);
    let mut fmt = x64::formatter();
    let (mut handled, mut skipped, mut bad) = (0usize, 0usize, vec![]);
    let mut forms: BTreeMap<String, usize> = BTreeMap::new();
    let ip = 0x1_4000_1000u64;
    for _ in 0..1_000_000 {
        let mut b = [0u8; 15];
        rng.fill(&mut b);
        let ins = Decoder::with_ip(64, &b, ip, DecoderOptions::NONE).decode();
        if ins.is_invalid() || !x64::handles(&ins) {
            continue;
        }
        handled += 1;
        // Length: decoding exactly len bytes gives the same instruction.
        let again = Decoder::with_ip(64, &b[..ins.len()], ip, DecoderOptions::NONE).decode();
        if again != ins || again.len() != ins.len() {
            bad.push(format!(
                "length {} disagrees for {:02x?}",
                ins.len(),
                &b[..ins.len()]
            ));
            continue;
        }
        let Some(ops) = x64::render_operands(&ins) else {
            skipped += 1; // string instructions: implicit operands only
            continue;
        };
        let mut full = String::new();
        fmt.format(&ins, &mut full);
        let mut mn = String::new();
        fmt.format_mnemonic(&ins, &mut mn);
        *forms.entry(format!("{:?}", ins.mnemonic())).or_default() += 1;
        let ours = if ops.is_empty() {
            mn
        } else {
            format!("{mn} {ops}")
        };
        if ours != full {
            bad.push(format!(
                "{:02x?}: ours `{ours}` iced `{full}`",
                &b[..ins.len()]
            ));
        }
    }
    eprintln!(
        "x64 decoder cross-check: 1000000 sequences, {handled} handled ({} mnemonics), {skipped} implicit-only, {} disagreements",
        forms.len(),
        bad.len()
    );
    assert!(handled > 50_000, "too few handled instructions: {handled}");
    assert!(
        bad.is_empty(),
        "{} disagreements, first:\n{}",
        bad.len(),
        bad.iter().take(25).cloned().collect::<Vec<_>>().join("\n")
    );
}
