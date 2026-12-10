//! Behavioral matching ("blanket execution", Egele et al., USENIX Security 2014): run each
//! anchorless pure leaf function of both builds on the same random inputs in Unicorn (through
//! recomp-oracle), with arguments placed by each side's ABI (Win64 for PE, SysV for ELF): four
//! integer arguments and four floating-point arguments (xmm0-3; even inputs carry doubles, odd
//! inputs carry a float in both halves of the register). The result vector is RAX (low 32 bits)
//! and, when the function changes xmm0, xmm0 (low 32 bits). Two functions whose result vectors are
//! equal and unique on both sides are a match.
//!
//! One Unicorn instance per worker thread and ABI is mapped once; each function only swaps the
//! code bytes (`UnicornRef::reload_code`).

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

/// One input: four integer arguments and four float arguments (bit patterns, loaded into the low
/// 64 bits of xmm0-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inp {
    pub i: [i64; 4],
    pub f: [u64; 4],
}

pub fn inputs(n: usize, seed: u64) -> Vec<Inp> {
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
            let mut f = [0u64; 4];
            for x in &mut f {
                let val: f64 = match r.gen_range(0..5) {
                    0 => r.gen_range(-8..64) as f64,
                    1 => r.gen_range(-1.0..1.0),
                    2 => r.gen_range(-1000.0..1000.0),
                    3 => [0.0, -0.0, 1.0, -1.0, 0.5, 2.0, 1e10, 1e-10][r.gen_range(0..8)],
                    _ => r.gen_range(-1e6..1e6),
                };
                *x = if k % 2 == 0 {
                    val.to_bits()
                } else {
                    let b = (val as f32).to_bits() as u64;
                    b | (b << 32)
                };
            }
            Inp { i: v, f }
        })
        .collect()
}

/// A reusable emulator for one ABI: the case, the Unicorn instance and a memory image.
pub struct Runner {
    case: Case,
    uc: UnicornRef,
    img: Vec<u8>,
    /// Byte range of the data and stack regions in `img`, cleared before every input.
    clear: (usize, usize),
}

impl Runner {
    pub fn new(abi: Abi) -> Option<Runner> {
        let file = CaseFile {
            name: None,
            arch: Arch::X86_64,
            abi,
            instruction_limit: Some(20_000),
            timeout_ms: Some(200),
            code: CodeSpec { bytes: Some(hex_encode(&vec![0xccu8; 4096])), ..Default::default() },
            regions: vec![],
            args: (0..4).map(|_| ArgSpecRaw::Int { min: Some(i64::MIN), max: Some(i64::MAX), value: None }).collect(),
            compare: CompareSpec::default(),
        };
        let case = Case::from_file(file, Path::new(".")).ok()?;
        let uc = UnicornRef::new(&case).ok()?;
        let img = case.build_image(&vec![]);
        let (d, s) = (case.region("data"), case.region("stack"));
        let lo = (d.addr.min(s.addr) - case.span_base) as usize;
        let hi = (d.end().max(s.end()) - case.span_base) as usize;
        Some(Runner { case, uc, img, clear: (lo, hi) })
    }

    /// Per input: RAX low 32 bits (u64::MAX for a fault or a run that did not return), xmm0 low
    /// 32 bits after the run, and xmm0 low 32 bits before it. None when the code cannot be loaded.
    fn run_all(&mut self, code: &[u8], ins: &[Inp]) -> Option<Vec<(u64, u32, u32)>> {
        self.uc.reload_code(code, self.case.entry()).ok()?;
        let mut outs = Vec::with_capacity(ins.len());
        for inp in ins {
            self.img[self.clear.0..self.clear.1].fill(0);
            let input: Vec<ArgVal> = inp.i.iter().map(|v| ArgVal::Int(*v)).collect();
            let mut regs = self.case.build_regs(&input, &mut self.img);
            if let GuestRegs::X64(x) = &mut regs {
                for (k, b) in inp.f.iter().enumerate() {
                    x.xmm[k][..8].copy_from_slice(&b.to_le_bytes());
                }
            }
            let mut mem = GuestMem { base: self.img.as_mut_ptr(), guest_base: self.case.span_base, size: self.case.span_size };
            let ok = self.uc.run(&mut regs, &mut mem).is_ok();
            outs.push(match (ok, &regs) {
                (true, GuestRegs::X64(x)) => {
                    (x.rax as u32 as u64, u32::from_le_bytes(x.xmm[0][..4].try_into().unwrap()), inp.f[0] as u32)
                }
                _ => (u64::MAX, 0, 0),
            });
        }
        Some(outs)
    }

    /// Hash of the result vector. A function that leaves xmm0 as it was, or constant, contributes
    /// RAX only, so scratch use of xmm0 by an integer function does not matter. None when the
    /// code cannot be set up or every input gives the same result.
    pub fn signature(&mut self, code: &[u8], ins: &[Inp]) -> Option<u64> {
        let outs = self.run_all(code, ins)?;
        let float_ret = outs.iter().any(|o| o.1 != o.2) && outs.iter().any(|o| o.1 != outs[0].1);
        let words: Vec<(u64, u32)> = outs.iter().map(|o| (o.0, if float_ret { o.1 } else { 0 })).collect();
        if words.iter().all(|o| *o == words[0]) {
            return None;
        }
        Some(hash_of(&words))
    }
}

fn sigs(side: &Side, cands: Vec<usize>, ins: &[Inp]) -> HashMap<u64, Vec<usize>> {
    let abi = if side.format == "pe" { Abi::Win64 } else { Abi::Sysv64 };
    let got: Vec<(usize, u64)> = cands
        .into_par_iter()
        .map_init(
            || Runner::new(abi),
            |rn, i| {
                let (s, e) = side.funcs[i].range?;
                let code = side.image.read(recomp_core::Addr(s), (e - s) as usize)?;
                rn.as_mut()?.signature(code, ins).map(|h| (i, h))
            },
        )
        .filter_map(|x| x)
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
