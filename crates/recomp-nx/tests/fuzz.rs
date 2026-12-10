//! Seeded mutation test: parsers must return errors, never panic or hang.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use recomp_nx::elf::{section_infos, to_elf, ElfOptions};
use recomp_nx::module::{LoadOpts, Module};
use recomp_nx::{containers, nca, testgen};
use std::panic::{catch_unwind, AssertUnwindSafe};

const INTERESTING: [u32; 8] = [0, 1, 0xFFFF_FFFF, 0x8000_0000, 0x7FFF_FFFF, 0x1000, 0x0FFF_FFF0, 0x100];

fn mutate(rng: &mut StdRng, v: &mut Vec<u8>) {
    if v.is_empty() {
        return;
    }
    let hdr = v.len().min(0x200);
    match rng.gen_range(0..7) {
        0 | 1 => {
            for _ in 0..rng.gen_range(1..=4) {
                let i = rng.gen_range(0..hdr);
                v[i] = rng.gen();
            }
        }
        2 | 3 => {
            if hdr >= 4 {
                let i = rng.gen_range(0..hdr - 3) & !3;
                let val = INTERESTING[rng.gen_range(0..INTERESTING.len())];
                v[i..i + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
        4 => {
            if hdr >= 8 {
                let i = rng.gen_range(0..hdr - 7) & !7;
                let val = (INTERESTING[rng.gen_range(0..8)] as u64) << rng.gen_range(0..2) * 32 | INTERESTING[rng.gen_range(0..8)] as u64;
                v[i..i + 8].copy_from_slice(&val.to_le_bytes());
            }
        }
        5 => {
            let n = rng.gen_range(0..=v.len());
            v.truncate(n);
        }
        _ => {
            let i = rng.gen_range(0..v.len());
            v[i] ^= 1 << rng.gen_range(0..8);
        }
    }
}

fn exercise(b: &[u8], full: bool) {
    for verify in [true, false] {
        if let Ok(m) = Module::from_bytes(b, LoadOpts { verify }) {
            let _ = m.symbols();
            let _ = m.relocs();
            let _ = section_infos(&m, 0x7100000000);
            if full && m.data_end() < 16 << 20 {
                let _ = to_elf(&m, &ElfOptions { base: 0x7100000000, apply_relocs: true });
            }
        }
    }
    if let Ok(c) = containers::parse(b) {
        for e in &c.entries {
            let _ = c.data(b, e).len();
        }
    }
}

#[test]
fn twenty_thousand_header_mutations_do_not_panic() {
    let bases: Vec<Vec<u8>> = vec![
        testgen::build_nso(1, 7, true, 0),
        testgen::build_nso(2, 0, true, 0),
        testgen::build_nso(3, 5, false, 0x8000_0000),
        testgen::build_nro(4, true),
        testgen::build_pfs0(&[("a.nca", b"hello"), ("b.tik", b"x")]),
        testgen::build_hfs0(&[("secure", &[1u8; 300])]),
    ];
    let mut rng = StdRng::seed_from_u64(0x5EED_0001);
    let (mut ok, mut err) = (0u32, 0u32);
    for it in 0..20_000u32 {
        let mut b = bases[rng.gen_range(0..bases.len())].clone();
        for _ in 0..rng.gen_range(1..=3) {
            mutate(&mut rng, &mut b);
        }
        let r = catch_unwind(AssertUnwindSafe(|| exercise(&b, it % 16 == 0)));
        if r.is_err() {
            panic!("panic at iteration {it}; first bytes {:02x?}", &b[..b.len().min(0x80)]);
        }
        if Module::from_bytes(&b, LoadOpts { verify: false }).is_ok() || containers::parse(&b).is_ok() {
            ok += 1;
        } else {
            err += 1;
        }
    }
    eprintln!("mutations: {ok} still parsed, {err} rejected");
    assert!(err > 1000, "mutations should reject a fair share ({err})");
}

#[test]
fn nca_header_mutations_do_not_panic() {
    let mut rng = StdRng::seed_from_u64(7);
    let mut key = [0u8; 32];
    rng.fill(&mut key);
    let base = testgen::build_nca_header(&key);
    for it in 0..2_000 {
        let mut b = base.clone();
        mutate(&mut rng, &mut b);
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = nca::parse_header(&b, &key);
            let _ = nca::parse_header(&b, &[0u8; 31]);
        }));
        assert!(r.is_ok(), "NCA panic at {it}");
    }
}
