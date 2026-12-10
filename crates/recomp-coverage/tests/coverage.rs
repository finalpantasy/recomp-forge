use recomp_core::{Addr, Arch, Block, Function, Image, Program};
use recomp_coverage::scan::{scan, Supported};
use recomp_coverage::{a64, x86, Category};
use std::process::Command;

const BASE: u64 = 0x10000;

// AArch64 words written from the Arm ARM encodings.
const ADD_X0_X1_1: u32 = 0x9100_0420; // ADD X0, X1, #1
const LDR_X0_X1: u32 = 0xF940_0020; // LDR X0, [X1]
const B_EQ_8: u32 = 0x5400_0040; // B.EQ +8
const FADD_D: u32 = 0x1E62_2820; // FADD D0, D1, D2
const ADD_V4S: u32 = 0x4EA2_8420; // ADD V0.4S, V1.4S, V2.4S
const SVE_ADD: u32 = 0x04A2_0020; // ADD Z0.S, Z1.S, Z2.S
const NOP: u32 = 0xD503_201F;
const RET: u32 = 0xD65F_03C0;

fn undecodable_word() -> u32 {
    (1u32..).map(|i| i << 12).find(|w| a64::decode(*w, 0).is_none()).expect("some word is undecodable")
}

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn program(arch: Arch, blocks: &[(u64, u64)]) -> Program {
    let mut p = Program::new(arch, Addr(BASE), "test");
    p.functions.push(Function {
        entry: Addr(blocks[0].0),
        name: None,
        blocks: blocks.iter().map(|(s, e)| Block { start: Addr(*s), end: Addr(*e), edges: vec![] }).collect(),
        jump_tables: vec![],
        no_return: false,
    });
    p
}

fn a64_fixture() -> (Image, Program) {
    let bad = undecodable_word();
    // words 0..=7 are code, word 8 is data (undecodable), word 9 is RET in a second block.
    let code = words(&[ADD_X0_X1_1, ADD_X0_X1_1, LDR_X0_X1, B_EQ_8, FADD_D, ADD_V4S, SVE_ADD, NOP, bad, RET]);
    let img = Image::from_raw(Arch::Aarch64, Addr(BASE), code);
    let p = program(Arch::Aarch64, &[(BASE, BASE + 32), (BASE + 36, BASE + 40)]);
    (img, p)
}

#[test]
fn a64_decode_known_words() {
    let cases = [
        (ADD_X0_X1_1, "add", Category::IntAlu, "x0, x1, #0x1"),
        (LDR_X0_X1, "ldr", Category::LoadStore, ""),
        (B_EQ_8, "b.c", Category::Branch, ""),
        (FADD_D, "fadd", Category::Fp, "d0, d1, d2"),
        (ADD_V4S, "add", Category::Simd, ""),
        (SVE_ADD, "add", Category::Sve, ""),
        (NOP, "hint", Category::System, ""),
        (RET, "ret", Category::Branch, ""),
    ];
    for (w, m, c, ops) in cases {
        let i = a64::decode(w, 0x1000).unwrap_or_else(|| panic!("{w:#x} undecodable"));
        assert_eq!(i.mnemonic, m, "{w:#x}");
        assert_eq!(i.category, c, "{w:#x} {}", i.encoding);
        assert!(i.operands.starts_with(ops), "{w:#x}: {:?}", i.operands);
    }
    // same mnemonic, different encodings
    let a = a64::decode(ADD_X0_X1_1, 0).unwrap();
    let b = a64::decode(ADD_V4S, 0).unwrap();
    assert_eq!(a.mnemonic, b.mnemonic);
    assert_ne!(a.encoding, b.encoding);
    assert!(a64::decode(undecodable_word(), 0).is_none());
}

#[test]
fn a64_program_mode_counts() {
    let (img, p) = a64_fixture();
    let r = scan(&img, Some(&p)).unwrap();
    assert!(!r.approximate);
    assert_eq!(r.mode, "program");
    assert_eq!(r.total_instructions, 9); // 8 in block one, RET in block two
    assert_eq!(r.undecodable_count, 0); // the data word is outside every block
    let add = r.mnemonics.iter().find(|m| m.name == "add").unwrap();
    assert_eq!(add.count, 4); // 2 ADD imm + vector ADD + SVE ADD
    assert_eq!(add.first, Addr(BASE));
    assert_eq!(add.samples, vec![Addr(BASE), Addr(BASE + 4), Addr(BASE + 20), Addr(BASE + 24)]);
    assert_eq!(r.encodings.iter().filter(|e| e.mnemonic == "add").count(), 3);
    assert_eq!(r.categories["int_alu"], 2);
    assert_eq!(r.categories["branch"], 2); // B.EQ, RET
    for (c, n) in [("load_store", 1), ("fp", 1), ("simd", 1), ("sve", 1), ("system", 1)] {
        assert_eq!(r.categories[c], n, "{c}");
    }
}

#[test]
fn a64_linear_mode_is_approximate_and_sees_the_data_word() {
    let (img, _) = a64_fixture();
    let r = scan(&img, None).unwrap();
    assert!(r.approximate);
    assert_eq!(r.mode, "linear");
    assert_eq!(r.total_instructions, 9);
    assert_eq!(r.undecodable_count, 1);
    assert_eq!(r.undecodable, vec![Addr(BASE + 32)]);
}

#[test]
fn a64_gap_report_and_exit_code() {
    let (img, p) = a64_fixture();
    let mut r = scan(&img, Some(&p)).unwrap();
    let all = r.encodings.iter().map(|e| e.name.clone()).collect::<Vec<_>>().join("\n");
    // Everything supported: no gaps, exit 0.
    r.apply_supported(&Supported::parse(&all));
    assert!(r.gap.as_ref().unwrap().gaps.is_empty());
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.gap.as_ref().unwrap().covered_percent_by_count, 100.0);

    // add:* and mnemonic lines, comments and blank lines; fadd, sve add and nop missing.
    let list = "# supported\nadd:*\nLDR  # load\n\nb.c\nret\n";
    let mut r = scan(&img, Some(&p)).unwrap();
    r.apply_supported(&Supported::parse(list));
    let g = r.gap.as_ref().unwrap();
    let names: Vec<&str> = g.gaps.iter().map(|x| x.mnemonic.as_str()).collect();
    assert_eq!(g.gaps.len(), 2, "{names:?}");
    assert!(names.contains(&"fadd") && names.contains(&"hint"));
    assert_eq!(g.unsupported_instructions, 2);
    assert!((g.covered_percent_by_count - 100.0 * 7.0 / 9.0).abs() < 1e-9);
    // 8 distinct encodings (add x3, ldr, b.c, fadd, hint, ret), 2 missing.
    assert!((g.covered_percent_by_encodings - 100.0 * 6.0 / 8.0).abs() < 1e-9);
    assert_eq!(r.exit_code(), 2);

    // Encoding-level support: list only the immediate ADD encoding, not the vector one.
    let imm = a64::decode(ADD_X0_X1_1, 0).unwrap().encoding;
    let mut r = scan(&img, Some(&p)).unwrap();
    r.apply_supported(&Supported::parse(&format!("{imm}\nldr\nb.c\nret\nfadd\nhint\n")));
    let names: Vec<String> = r.gap.as_ref().unwrap().gaps.iter().map(|g| g.name.clone()).collect();
    assert_eq!(names.len(), 2); // vector ADD and SVE ADD encodings
    assert!(names.iter().all(|n| n.starts_with("add:") && *n != imm));
}

#[test]
fn a64_undecodable_in_a_block_is_a_gap() {
    let bad = undecodable_word();
    let img = Image::from_raw(Arch::Aarch64, Addr(BASE), words(&[ADD_X0_X1_1, bad]));
    let p = program(Arch::Aarch64, &[(BASE, BASE + 8)]);
    let mut r = scan(&img, Some(&p)).unwrap();
    assert_eq!(r.undecodable, vec![Addr(BASE + 4)]);
    r.apply_supported(&Supported::parse("add"));
    let g = r.gap.as_ref().unwrap();
    assert_eq!(g.gaps[0].name, "<undecodable>");
    assert_eq!(r.exit_code(), 2);
}

fn x86_fixture() -> (Image, Program, usize) {
    let code: Vec<u8> = [
        &[0x48, 0x83, 0xC0, 0x01][..],           // add rax, 1
        &[0x48, 0x8B, 0x03],                     // mov rax, [rbx]
        &[0x74, 0x02],                           // je +2
        &[0xD9, 0xC0],                           // fld st0
        &[0x0F, 0x58, 0xC1],                     // addps xmm0, xmm1
        &[0xC5, 0xF0, 0x58, 0xC2],               // vaddps xmm0, xmm1, xmm2
        &[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1],   // vaddps zmm0, zmm0, zmm1
        &[0xC3],                                 // ret
        &[0x06],                                 // invalid in 64-bit mode
        &[0xC3],                                 // ret (second block)
    ]
    .concat();
    let n = code.len();
    let img = Image::from_raw(Arch::X86_64, Addr(BASE), code);
    // First block: everything up to and including the first ret (offset 24); the 0x06 is a data byte.
    let p = program(Arch::X86_64, &[(BASE, BASE + 25), (BASE + 26, BASE + 27)]);
    (img, p, n)
}

#[test]
fn x86_decode_known_bytes() {
    let cases: [(&[u8], &str, Category); 7] = [
        (&[0x48, 0x83, 0xC0, 0x01], "add", Category::IntAlu),
        (&[0x48, 0x8B, 0x03], "mov", Category::LoadStore),
        (&[0x74, 0x02], "je", Category::Branch),
        (&[0xD9, 0xC0], "fld", Category::X87),
        (&[0x0F, 0x58, 0xC1], "addps", Category::Sse),
        (&[0xC5, 0xF0, 0x58, 0xC2], "vaddps", Category::Avx),
        (&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1], "vaddps", Category::Avx512),
    ];
    for (b, m, c) in cases {
        let i = x86::decode(b, 64, 0x1000).unwrap_or_else(|| panic!("{b:02x?} undecodable"));
        assert_eq!(i.mnemonic, m, "{b:02x?}");
        assert_eq!(i.category, c, "{b:02x?} {}", i.encoding);
        assert_eq!(i.len, b.len());
    }
    let avx = x86::decode(&[0xC5, 0xF0, 0x58, 0xC2], 64, 0).unwrap();
    let evex = x86::decode(&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1], 64, 0).unwrap();
    assert_ne!(avx.encoding, evex.encoding);
    assert!(x86::decode(&[0x06], 64, 0).is_none());
}

#[test]
fn x86_program_mode_gap_and_exit_code() {
    let (img, p, _) = x86_fixture();
    let mut r = scan(&img, Some(&p)).unwrap();
    assert_eq!(r.total_instructions, 9);
    assert_eq!(r.undecodable_count, 0);
    assert_eq!(r.mnemonics.iter().find(|m| m.name == "ret").unwrap().count, 2);
    for (c, n) in [("avx512", 1), ("avx", 1), ("sse", 1), ("x87", 1), ("load_store", 1), ("branch", 3)] {
        assert_eq!(r.categories[c], n, "{c}");
    }
    r.apply_supported(&Supported::parse("add\nmov\nje\nfld\naddps\nret\nvaddps:*\n"));
    assert_eq!(r.exit_code(), 0);

    let mut r = scan(&img, Some(&p)).unwrap();
    r.apply_supported(&Supported::parse("add\nmov\nje\nfld\nret\n# no simd\n"));
    let g = r.gap.as_ref().unwrap();
    assert_eq!(g.gaps.len(), 3); // addps, vaddps (VEX), vaddps (EVEX)
    assert_eq!(g.unsupported_instructions, 3);
    assert_eq!(r.exit_code(), 2);
}

#[test]
fn x86_linear_mode_is_approximate() {
    let (img, _, n) = x86_fixture();
    let r = scan(&img, None).unwrap();
    assert!(r.approximate);
    assert_eq!(r.undecodable_count, 1);
    assert_eq!(r.undecodable, vec![Addr(BASE + 25)]);
    assert_eq!(r.total_instructions, 9);
    assert!(n > 0);
}

#[test]
fn arch_mismatch_is_an_error() {
    let (img, p, _) = x86_fixture();
    let mut p2 = p;
    p2.arch = Arch::Aarch64;
    assert!(scan(&img, Some(&p2)).is_err());
}

#[test]
fn cli_exit_codes() {
    let dir = std::env::temp_dir().join(format!("recomp-coverage-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (img, p) = a64_fixture();
    let blob = dir.join("code.bin");
    std::fs::write(&blob, &img.sections[0].data).unwrap();
    let prog = dir.join("prog.json");
    p.save(&prog).unwrap();
    let sup = dir.join("sup.txt");
    let out = dir.join("out.json");
    let run = |list: &str| {
        std::fs::write(&sup, list).unwrap();
        Command::new(env!("CARGO_BIN_EXE_recomp-coverage"))
            .arg(&blob)
            .args(["--raw", "aarch64", "--base", "0x10000", "--program"])
            .arg(&prog)
            .arg("--supported")
            .arg(&sup)
            .arg("-o")
            .arg(&out)
            .output()
            .unwrap()
    };
    let o = run("add:*\nldr\nb.c\nfadd\nhint\nret\n");
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let o = run("add:*\nldr\n");
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("GAPS"));
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(j["total_instructions"], 9);
    assert_eq!(j["gap"]["gaps"].as_array().unwrap().len(), 4); // b.c, fadd, hint, ret
    std::fs::remove_dir_all(&dir).ok();
}

/// Run with `cargo test --release -p recomp-coverage -- --ignored --nocapture bench_64mib`.
#[test]
#[ignore]
fn bench_64mib() {
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut code = Vec::with_capacity(64 << 20);
    while code.len() < 64 << 20 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        code.extend_from_slice(&(x as u32).to_le_bytes());
    }
    let img = Image::from_raw(Arch::Aarch64, Addr(0x100000), code);
    let t = std::time::Instant::now();
    let r = scan(&img, None).unwrap();
    let dt = t.elapsed();
    eprintln!(
        "BENCH 64 MiB aarch64: {:.3} s, {} instructions, {} undecodable, {} encodings, {} threads",
        dt.as_secs_f64(),
        r.total_instructions,
        r.undecodable_count,
        r.encodings.len(),
        rayon::current_num_threads()
    );
}

#[test]
fn shipped_supported_list_parses() {
    let text = include_str!("../supported/recomp-lift-a64.txt");
    let mut lines = 0;
    for (i, raw) in text.lines().enumerate() {
        let l = raw.split('#').next().unwrap().trim();
        if l.is_empty() {
            continue;
        }
        lines += 1;
        assert!(
            l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == ':' || c == '*'),
            "line {}: bad token {l:?}",
            i + 1
        );
        assert!(!l.contains(char::is_whitespace), "line {}: more than one token", i + 1);
    }
    assert!(lines > 100);
    let s = Supported::parse(text);
    for m in ["add", "ldp", "b.ne", "adrp", "ret"] {
        assert!(s.covers(m, "x:0"), "{m} missing");
    }
    assert!(s.covers("fadd", "fadd:1e602800"));
    assert!(!s.covers("aese", "aese:4e284820"));
}
