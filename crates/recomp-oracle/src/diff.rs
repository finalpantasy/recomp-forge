//! Diff loop: random inputs, comparison, shrinking, report.

use crate::abi::{GuestMem, GuestRegs};
use crate::case::{Abi, ArgSpec, ArgVal, Arch, Case, Input, SENTINEL};
use crate::emu::{Candidate, Reference};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct RegDiff {
    pub reg: String,
    pub expected: u64,
    pub actual: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct MemDiff {
    pub region: String,
    pub addr: u64,
    pub expected: u8,
    pub actual: u8,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Mismatch {
    pub regs: Vec<RegDiff>,
    pub mem: Vec<MemDiff>,
    pub mem_total: usize,
}
impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for d in &self.regs {
            writeln!(f, "  reg {:<8} expected {:#018x} actual {:#018x}", d.reg, d.expected, d.actual)?;
        }
        for d in &self.mem {
            writeln!(f, "  mem {}+{:#x} ({:#x}) expected {:#04x} actual {:#04x}", d.region, d.addr, d.addr, d.expected, d.actual)?;
        }
        if self.mem_total > self.mem.len() {
            writeln!(f, "  ... {} differing bytes in all", self.mem_total)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub iterations: u64,
    pub skipped: u64,
    pub seed: u64,
    pub first_failure: Option<Failure>,
    pub minimal: Option<Failure>,
    pub minimal_case_toml: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Failure {
    pub input: String,
    pub mismatch: Mismatch,
}

pub struct Oracle<'a> {
    pub case: &'a Case,
    pub reference: Box<dyn Reference + 'a>,
}

fn reg_names_and_vals(case: &Case, r: &GuestRegs) -> Vec<(String, u64)> {
    let c = &case.compare;
    let mut out = vec![];
    match (r, case.abi) {
        (GuestRegs::A64(r), _) => {
            for i in 0..c.ret.min(8) {
                out.push((format!("x{i}"), r.x[i]));
            }
            if c.callee_saved {
                for i in 19..=29 {
                    out.push((format!("x{i}"), r.x[i]));
                }
                out.push(("sp".into(), r.sp));
            }
            if c.flags {
                out.push(("nzcv".into(), r.nzcv & 0xF000_0000));
            }
            for i in 0..c.vret.min(32) {
                let lo = u64::from_le_bytes(r.v[i][..8].try_into().unwrap());
                let hi = u64::from_le_bytes(r.v[i][8..].try_into().unwrap());
                out.push((format!("v{i}.lo"), lo));
                out.push((format!("v{i}.hi"), hi));
            }
            if c.pc {
                out.push(("pc".into(), r.pc));
            }
        }
        (GuestRegs::X64(r), abi) => {
            if c.ret >= 1 {
                out.push(("rax".into(), r.rax));
            }
            if c.ret >= 2 {
                out.push(("rdx".into(), r.rdx));
            }
            if c.callee_saved {
                out.push(("rbx".into(), r.rbx));
                out.push(("rbp".into(), r.rbp));
                out.push(("r12".into(), r.r12));
                out.push(("r13".into(), r.r13));
                out.push(("r14".into(), r.r14));
                out.push(("r15".into(), r.r15));
                if abi == Abi::Win64 {
                    out.push(("rsi".into(), r.rsi));
                    out.push(("rdi".into(), r.rdi));
                }
                out.push(("rsp".into(), r.rsp));
            }
            if c.flags {
                out.push(("rflags".into(), r.rflags & 0x8D5));
            }
            for i in 0..c.vret.min(16) {
                let lo = u64::from_le_bytes(r.xmm[i][..8].try_into().unwrap());
                let hi = u64::from_le_bytes(r.xmm[i][8..].try_into().unwrap());
                out.push((format!("xmm{i}.lo"), lo));
                out.push((format!("xmm{i}.hi"), hi));
            }
            if c.pc {
                out.push(("rip".into(), r.rip));
            }
        }
    }
    out
}

impl<'a> Oracle<'a> {
    pub fn new(case: &'a Case, reference: Box<dyn Reference + 'a>) -> Self {
        Oracle { case, reference }
    }

    /// Ok(None): match. Ok(Some): mismatch. Err: the reference could not run this input.
    pub fn check(&mut self, cand: &mut dyn Candidate, input: &Input) -> Result<Option<Mismatch>, String> {
        let case = self.case;
        let mut img_r = case.build_image(input);
        let regs0 = case.build_regs(input, &mut img_r);
        let mut img_c = img_r.clone();
        let mk = |img: &mut Vec<u8>| GuestMem { base: img.as_mut_ptr(), guest_base: case.span_base, size: case.span_size };
        let mut regs_r = regs0;
        let mut mem_r = mk(&mut img_r);
        self.reference.run(&mut regs_r, &mut mem_r)?;
        let mut regs_c = regs0;
        let mut mem_c = mk(&mut img_c);
        cand.run(&mut regs_c, &mut mem_c);

        let mut mm = Mismatch::default();
        let er = reg_names_and_vals(case, &regs_r);
        let ac = reg_names_and_vals(case, &regs_c);
        for ((n, e), (_, a)) in er.iter().zip(&ac) {
            if e != a {
                mm.regs.push(RegDiff { reg: n.clone(), expected: *e, actual: *a });
            }
        }
        for name in &case.compare.regions {
            let r = case.region(name);
            let o = (r.addr - case.span_base) as usize;
            if img_r[o..o + r.size as usize] == img_c[o..o + r.size as usize] {
                continue;
            }
            for i in 0..r.size as usize {
                if img_r[o + i] != img_c[o + i] {
                    mm.mem_total += 1;
                    if mm.mem.len() < 16 {
                        mm.mem.push(MemDiff {
                            region: name.clone(),
                            addr: r.addr + i as u64,
                            expected: img_r[o + i],
                            actual: img_c[o + i],
                        });
                    }
                }
            }
        }
        Ok(if mm.regs.is_empty() && mm.mem_total == 0 { None } else { Some(mm) })
    }

    pub fn fails(&mut self, cand: &mut dyn Candidate, input: &Input) -> Option<Mismatch> {
        self.check(cand, input).ok().flatten()
    }
}

pub fn gen_input(case: &Case, rng: &mut StdRng) -> Input {
    case.args
        .iter()
        .map(|a| match a {
            ArgSpec::Int { min, max } => {
                let special = [*min, *max, min.saturating_add(1), max.saturating_sub(1), 0, 1, -1];
                if rng.gen_range(0..5) == 0 {
                    let v = special[rng.gen_range(0..special.len())];
                    ArgVal::Int(v.clamp(*min, *max))
                } else if rng.gen_range(0..4) == 0 && (*min).max(-128) <= (*max).min(128) {
                    ArgVal::Int(rng.gen_range((*min).max(-128)..=(*max).min(128)))
                } else {
                    ArgVal::Int(rng.gen_range(*min..=*max))
                }
            }
            ArgSpec::Float { double, min, max, bits } => ArgVal::Float(match bits {
                Some(b) => *b,
                None => gen_float(rng, *double, *min, *max),
            }),
            ArgSpec::Buf { size, data: None, floats: f @ (4 | 8), .. } => {
                let mut b = vec![0u8; *size as usize];
                for c in b.chunks_mut(*f as usize) {
                    let v = gen_float(rng, *f == 8, 0.0, 0.0);
                    let n = c.len();
                    c.copy_from_slice(&v.to_le_bytes()[..n]);
                }
                ArgVal::Buf(b)
            }
            ArgSpec::Buf { size, data, .. } => match data {
                Some(d) => ArgVal::Buf(d.clone()),
                None => {
                    let mut b = vec![0u8; *size as usize];
                    match rng.gen_range(0..4) {
                        0 => {}
                        1 => b.fill(0xff),
                        _ => rng.fill_bytes(&mut b),
                    }
                    ArgVal::Buf(b)
                }
            },
        })
        .collect()
}

/// A float bit pattern: specials (signed zeros, infinities, quiet and signaling NaNs with
/// random payloads, denormals, extremes) mixed with ordinary values; `min < max` adds values
/// from that range.
pub fn gen_float(rng: &mut StdRng, double: bool, min: f64, max: f64) -> u64 {
    let (sign, exp_all, qbit, fbits) =
        if double { (1u64 << 63, 0x7ffu64 << 52, 1u64 << 51, 52) } else { (1u64 << 31, 0xffu64 << 23, 1u64 << 22, 23) };
    let fmask = (1u64 << fbits) - 1;
    let s = if rng.gen_range(0..2) == 0 { 0 } else { sign };
    let enc = |x: f64| if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
    match rng.gen_range(0..10) {
        0 => s,
        1 => s | exp_all,
        2 => s | exp_all | qbit | (rng.gen::<u64>() & fmask & !qbit) * rng.gen_range(0..2),
        3 => s | exp_all | ((rng.gen::<u64>() & fmask & !qbit) | 1),
        4 => s | (rng.gen::<u64>() & fmask).max(1),
        5 => rng.gen::<u64>() & if double { u64::MAX } else { 0xffff_ffff },
        6 => s | enc([1.0, 0.5, 2.0, 1.5, 3.0, f64::MAX, f64::MIN_POSITIVE][rng.gen_range(0..7)]) & !sign,
        _ if min < max => enc(rng.gen_range(min..max)),
        _ => enc(rng.gen_range(-1000.0..1000.0)),
    }
}

pub fn input_to_string(case: &Case, input: &Input) -> String {
    let _ = case;
    input
        .iter()
        .map(|v| match v {
            ArgVal::Int(i) => format!("{i} ({:#x})", *i as u64),
            ArgVal::Float(b) => format!("float {b:#x}"),
            ArgVal::Buf(b) => format!("buf[{}]={}", b.len(), crate::case::hex_encode(&b[..b.len().min(32)]) + if b.len() > 32 { "..." } else { "" }),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Candidate values for an int, simplest first.
fn int_steps(v: i64, min: i64, max: i64) -> Vec<i64> {
    let target = 0i64.clamp(min, max);
    if v == target {
        return vec![];
    }
    let mut out = vec![target];
    let mut d = (v as i128 - target as i128) / 2;
    while d != 0 {
        out.push((v as i128 - d) as i64);
        d /= 2;
    }
    let step = if v > target { v - 1 } else { v + 1 };
    out.push(step);
    out.dedup();
    out
}

/// Greedy shrink: keep any simplification that still fails.
pub fn shrink(oracle: &mut Oracle, cand: &mut dyn Candidate, mut input: Input) -> Input {
    for _pass in 0..64 {
        let mut changed = false;
        for i in 0..input.len() {
            match (&oracle.case.args[i], input[i].clone()) {
                (ArgSpec::Int { min, max }, ArgVal::Int(v)) => {
                    for s in int_steps(v, *min, *max) {
                        let mut t = input.clone();
                        t[i] = ArgVal::Int(s);
                        if oracle.fails(cand, &t).is_some() {
                            input = t;
                            changed = true;
                            break;
                        }
                    }
                }
                (ArgSpec::Buf { data: None, .. }, ArgVal::Buf(b)) => {
                    if b.iter().any(|x| *x != 0) {
                        let mut t = input.clone();
                        t[i] = ArgVal::Buf(vec![0; b.len()]);
                        if oracle.fails(cand, &t).is_some() {
                            input = t;
                            changed = true;
                            continue;
                        }
                    }
                    if b.iter().any(|x| *x > 1) {
                        let mut t = input.clone();
                        t[i] = ArgVal::Buf(vec![1; b.len()]);
                        if oracle.fails(cand, &t).is_some() {
                            input = t;
                            changed = true;
                            continue;
                        }
                    }
                    for j in 0..b.len() {
                        let cur = match &input[i] {
                            ArgVal::Buf(x) => x[j],
                            _ => 0,
                        };
                        for nv in [0u8, 1, cur / 2] {
                            if nv >= cur {
                                continue;
                            }
                            let mut t = input.clone();
                            if let ArgVal::Buf(x) = &mut t[i] {
                                x[j] = nv;
                            }
                            if oracle.fails(cand, &t).is_some() {
                                input = t;
                                changed = true;
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // Joint step: a length-like int and the buffer tail shrink together (the last
        // nonzero byte moves down so the buffer still ends in it).
        for bi in 0..input.len() {
            for ii in 0..input.len() {
                let (b, v, (imin, imax)) = match (&input[bi], &input[ii], &oracle.case.args[ii]) {
                    (ArgVal::Buf(b), ArgVal::Int(v), ArgSpec::Int { min, max }) => (b.clone(), *v, (*min, *max)),
                    _ => continue,
                };
                let Some(j) = b.iter().rposition(|x| *x != 0) else { continue };
                for l in int_steps(v, imin, imax) {
                    if l <= 0 || l as usize > b.len() {
                        continue;
                    }
                    let mut nb = b.clone();
                    let k = (l as usize - 1).min(j);
                    nb[k] = b[j];
                    if k != j {
                        nb[j] = 0;
                    }
                    let mut t = input.clone();
                    t[bi] = ArgVal::Buf(nb);
                    t[ii] = ArgVal::Int(l);
                    if oracle.fails(cand, &t).is_some() {
                        input = t;
                        changed = true;
                        break;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    input
}

/// Run `iters` random inputs; shrink the first failure.
pub fn run_diff(oracle: &mut Oracle, cand: &mut dyn Candidate, iters: u64, seed: u64) -> Report {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut skipped = 0;
    let mut done = 0;
    let _ = (Arch::Aarch64, SENTINEL);
    for _ in 0..iters {
        let input = gen_input(oracle.case, &mut rng);
        done += 1;
        match oracle.check(cand, &input) {
            Err(_) => skipped += 1,
            Ok(None) => {}
            Ok(Some(mm)) => {
                let first = Failure { input: input_to_string(oracle.case, &input), mismatch: mm };
                let small = shrink(oracle, cand, input);
                let mm2 = oracle.fails(cand, &small).unwrap_or_default();
                let toml = oracle.case.to_toml_with_input(&small).ok();
                return Report {
                    iterations: done,
                    skipped,
                    seed,
                    first_failure: Some(first),
                    minimal: Some(Failure { input: input_to_string(oracle.case, &small), mismatch: mm2 }),
                    minimal_case_toml: toml,
                };
            }
        }
    }
    Report { iterations: done, skipped, seed, first_failure: None, minimal: None, minimal_case_toml: None }
}
