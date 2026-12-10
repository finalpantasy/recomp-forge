//! Behavioral matching ("blanket execution", Egele et al., USENIX Security 2014): run each
//! anchorless pure leaf function of both builds on the same random integer inputs in Unicorn
//! (through recomp-oracle), with arguments placed by each side's ABI (Win64 for PE, SysV for
//! ELF). Two functions whose result vectors are equal and unique on both sides are a match.

use crate::matcher::Matcher;
use crate::side::{hash_of, Side};
use rand::{rngs::StdRng, Rng, SeedableRng};
use rayon::prelude::*;
use recomp_oracle::case::{hex_encode, Abi, ArgSpecRaw, ArgVal, Arch, Case, CaseFile, CodeSpec, CompareSpec};
use recomp_oracle::emu::UnicornRef;
use recomp_oracle::{GuestMem, GuestRegs, Reference};
use std::collections::HashMap;
use std::path::Path;

pub const MAX_LEAF: u64 = 2048;

pub fn inputs(n: usize, seed: u64) -> Vec<[i64; 4]> {
    let mut r = StdRng::seed_from_u64(seed);
    (0..n)
        .map(|k| {
            let mut v = [0i64; 4];
            for x in &mut v {
                *x = match (k + r.gen_range(0..3)) % 3 {
                    0 => r.gen_range(-8..64),
                    1 => r.gen::<u32>() as i64,
                    _ => r.gen::<i64>(),
                };
            }
            v
        })
        .collect()
}

/// Low 32 bits of RAX per input (u64::MAX for a fault or a run that did not return).
/// None when the function cannot be set up or returns the same value for every input.
pub fn signature(code: &[u8], abi: Abi, inputs: &[[i64; 4]]) -> Option<u64> {
    let file = CaseFile {
        name: None,
        arch: Arch::X86_64,
        abi,
        instruction_limit: Some(20_000),
        timeout_ms: Some(200),
        code: CodeSpec { bytes: Some(hex_encode(code)), ..Default::default() },
        regions: vec![],
        args: (0..4).map(|_| ArgSpecRaw::Int { min: Some(i64::MIN), max: Some(i64::MAX), value: None }).collect(),
        compare: CompareSpec::default(),
    };
    let case = Case::from_file(file, Path::new(".")).ok()?;
    let mut uc = UnicornRef::new(&case).ok()?;
    let first: Vec<ArgVal> = inputs[0].iter().map(|v| ArgVal::Int(*v)).collect();
    let mut img = case.build_image(&first);
    let mut outs = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let input: Vec<ArgVal> = inp.iter().map(|v| ArgVal::Int(*v)).collect();
        let mut regs = case.build_regs(&input, &mut img);
        let mut mem = GuestMem { base: img.as_mut_ptr(), guest_base: case.span_base, size: case.span_size };
        let ok = uc.run(&mut regs, &mut mem).is_ok();
        outs.push(match (ok, &regs) {
            (true, GuestRegs::X64(x)) => x.rax as u32 as u64,
            _ => u64::MAX,
        });
    }
    if outs.iter().all(|o| *o == outs[0]) {
        return None;
    }
    Some(hash_of(&outs))
}

fn sigs(side: &Side, cands: Vec<usize>, ins: &[[i64; 4]]) -> HashMap<u64, Vec<usize>> {
    let abi = if side.format == "pe" { Abi::Win64 } else { Abi::Sysv64 };
    let got: Vec<(usize, u64)> = cands
        .into_par_iter()
        .filter_map(|i| {
            let (s, e) = side.funcs[i].range?;
            let code = side.image.read(recomp_core::Addr(s), (e - s) as usize)?;
            signature(code, abi, ins).map(|h| (i, h))
        })
        .collect();
    let mut m: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, h) in got {
        m.entry(h).or_default().push(i);
    }
    m
}

pub fn run(m: &mut Matcher) -> usize {
    let ins = inputs(m.cfg.behavior_inputs, m.cfg.seed);
    let pick = |s: &Side, it: Vec<usize>| -> Vec<usize> {
        it.into_iter().filter(|&i| s.funcs[i].pure_leaf && s.funcs[i].size <= MAX_LEAF).collect()
    };
    let ca = pick(m.a, m.unmatched_a().collect());
    let cb = pick(m.b, m.unmatched_b().collect());
    let (sa, sb) = (sigs(m.a, ca, &ins), sigs(m.b, cb, &ins));
    let mut n = 0;
    let mut pairs: Vec<(usize, usize)> = sa
        .iter()
        .filter(|(_, v)| v.len() == 1)
        .filter_map(|(h, v)| sb.get(h).filter(|w| w.len() == 1).map(|w| (v[0], w[0])))
        .collect();
    pairs.sort_unstable();
    for (x, y) in pairs {
        if m.accept_behavior(x, y, ins.len()) {
            n += 1;
        }
    }
    n
}
