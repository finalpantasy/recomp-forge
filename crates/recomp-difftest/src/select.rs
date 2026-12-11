//! Choose the functions to test: leaves and near-leaves from a CFG program.

use crate::types::{Sel, Selection};
use anyhow::Result;
use iced_x86::{Code, CpuidFeature, Decoder, DecoderOptions, Mnemonic, Register};
use recomp_core::{EdgeKind, Function, Image, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Debug)]
pub struct SelectOpts {
    /// Most functions to test.
    pub max: usize,
    /// Skip functions with more instructions than this.
    pub max_insns: usize,
    /// Try to include each mnemonic in at least this many selected functions.
    pub min_per_mnemonic: usize,
    pub seed: u64,
    /// Deepest call level (0: leaves only).
    pub max_level: u8,
}

impl Default for SelectOpts {
    fn default() -> Self {
        SelectOpts { max: 3000, max_insns: 400, min_per_mnemonic: 8, seed: 1, max_level: 2 }
    }
}

pub fn mix(a: u64, b: u64) -> u64 {
    let mut x = a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Why an instruction keeps a function out (it cannot be compared on both sides).
fn banned(i: &iced_x86::Instruction) -> Option<&'static str> {
    use Mnemonic::*;
    if i.is_invalid() {
        return Some("invalid instruction");
    }
    match i.mnemonic() {
        Cpuid | Syscall | Sysenter | Rdtsc | Rdtscp | Xgetbv | In | Out | Insb | Insw | Insd | Outsb | Outsw
        | Outsd | Hlt | Ud0 | Ud1 | Ud2 | Int | Int3 | Into | Rdrand | Rdseed | Rdpmc | Xsave | Xrstor | Xsavec
        | Xsaveopt | Fxsave | Fxrstor | Ldmxcsr | Stmxcsr | Fnstenv | Fldenv | Rdfsbase | Rdgsbase | Wrfsbase | Wrgsbase
        | Xbegin | Xend | Xabort | Xtest => Some("system or environment instruction"),
        _ => {
            let seg = i.segment_prefix();
            if seg == Register::FS || seg == Register::GS {
                return Some("fs/gs segment access");
            }
            if i.code() == Code::Cmpxchg16b_m128 {
                return Some("cmpxchg16b");
            }
            if i.cpuid_features().contains(&CpuidFeature::FPU) {
                return Some("x87 (state not compared)");
            }
            None
        }
    }
}

struct Info {
    callees: Vec<u64>,
    bad: Option<String>,
    blocks: Vec<(u64, u64)>,
    ninsn: usize,
    mn: BTreeSet<String>,
}

fn inspect(img: &Image, f: &Function, max_insns: usize) -> Info {
    let mut info = Info {
        callees: vec![],
        bad: None,
        blocks: f.blocks.iter().map(|b| (b.start.0, b.end.0)).collect(),
        ninsn: 0,
        mn: BTreeSet::new(),
    };
    if f.no_return {
        info.bad = Some("no_return".into());
        return info;
    }
    for b in &f.blocks {
        for e in &b.edges {
            match e.kind {
                EdgeKind::IndirectCall => info.bad = Some("indirect call".into()),
                EdgeKind::IndirectJump => info.bad = Some("unresolved indirect jump".into()),
                EdgeKind::NoReturnCall => info.bad = Some("no-return call".into()),
                EdgeKind::Call | EdgeKind::TailCall => match e.target {
                    Some(t) => info.callees.push(t.0),
                    None => info.bad = Some("call without target".into()),
                },
                _ => {}
            }
        }
    }
    if info.bad.is_some() {
        return info;
    }
    for b in &f.blocks {
        let len = (b.end.0 - b.start.0) as usize;
        let Some(bytes) = img.read(b.start, len) else {
            info.bad = Some("bytes outside the image".into());
            return info;
        };
        let mut d = Decoder::with_ip(64, bytes, b.start.0, DecoderOptions::NONE);
        while d.can_decode() {
            let i = d.decode();
            info.ninsn += 1;
            if let Some(why) = banned(&i) {
                info.bad = Some(why.into());
                return info;
            }
            info.mn.insert(format!("{:?}", i.mnemonic()).to_lowercase());
        }
        if info.ninsn > max_insns {
            info.bad = Some("too large".into());
            return info;
        }
    }
    info
}

pub fn select(prog: &Program, img: &Image, o: &SelectOpts) -> Result<Selection> {
    let entries: HashMap<u64, usize> = prog.functions.iter().enumerate().map(|(i, f)| (f.entry.0, i)).collect();
    let infos: Vec<Info> = prog.functions.iter().map(|f| inspect(img, f, o.max_insns)).collect();
    let mut excluded: BTreeMap<String, usize> = BTreeMap::new();
    for i in &infos {
        if let Some(b) = &i.bad {
            *excluded.entry(b.clone()).or_default() += 1;
        }
    }
    // Levels: 0 = no calls; k = every callee has a level below k.
    let mut level: Vec<Option<u8>> = vec![None; infos.len()];
    for (i, inf) in infos.iter().enumerate() {
        if inf.bad.is_none() && inf.callees.is_empty() {
            level[i] = Some(0);
        }
    }
    for k in 1..=o.max_level {
        let mut up = vec![];
        for (i, inf) in infos.iter().enumerate() {
            if level[i].is_some() || inf.bad.is_some() {
                continue;
            }
            let ok = inf.callees.iter().all(|c| {
                *c != prog.functions[i].entry.0 && entries.get(c).map(|&j| level[j].is_some_and(|l| l < k)).unwrap_or(false)
            });
            if ok {
                up.push(i);
            }
        }
        for i in up {
            level[i] = Some(k);
        }
    }
    *excluded.entry("call to a function that is not testable".into()).or_default() +=
        (0..infos.len()).filter(|&i| infos[i].bad.is_none() && level[i].is_none()).count();

    // Candidate order: pseudo-random but reproducible.
    let mut cand: Vec<usize> = (0..infos.len()).filter(|&i| level[i].is_some() && infos[i].ninsn > 0).collect();
    cand.sort_by_key(|&i| mix(prog.functions[i].entry.0, o.seed));
    let mut chosen: Vec<usize> = vec![];
    let mut taken = vec![false; infos.len()];
    let mut count: HashMap<&str, usize> = HashMap::new();
    // Pass 1: coverage of rare mnemonics (smaller functions first within the same hash order is not needed).
    let mut by_size = cand.clone();
    by_size.sort_by_key(|&i| (infos[i].ninsn > 60, infos[i].mn.len() == 0));
    for &i in &by_size {
        if chosen.len() >= o.max {
            break;
        }
        let need = infos[i].mn.iter().any(|m| count.get(m.as_str()).copied().unwrap_or(0) < o.min_per_mnemonic);
        if need {
            for m in &infos[i].mn {
                *count.entry(m.as_str()).or_default() += 1;
            }
            chosen.push(i);
            taken[i] = true;
        }
    }
    for &i in &cand {
        if chosen.len() >= o.max {
            break;
        }
        if !taken[i] {
            chosen.push(i);
            taken[i] = true;
        }
    }
    chosen.sort_by_key(|&i| prog.functions[i].entry.0);

    let mut lift: BTreeSet<u64> = BTreeSet::new();
    let mut stack: Vec<u64> = chosen.iter().map(|&i| prog.functions[i].entry.0).collect();
    while let Some(a) = stack.pop() {
        if lift.insert(a) {
            let j = entries[&a];
            stack.extend(infos[j].callees.iter().copied());
        }
    }
    let tested: Vec<Sel> = chosen
        .iter()
        .map(|&i| Sel {
            entry: prog.functions[i].entry.0,
            blocks: infos[i].blocks.clone(),
            level: level[i].unwrap(),
            ninsn: infos[i].ninsn,
            mnemonics: infos[i].mn.iter().cloned().collect(),
        })
        .collect();
    let tset: BTreeSet<u64> = tested.iter().map(|t| t.entry).collect();
    let lift_only = lift.into_iter().filter(|a| !tset.contains(a)).collect();
    Ok(Selection { tested, lift_only, excluded: excluded.into_iter().collect() })
}

/// A program with only the functions that go into the DLL.
pub fn subprogram(prog: &Program, sel: &Selection) -> Program {
    let want: BTreeSet<u64> = sel.tested.iter().map(|t| t.entry).chain(sel.lift_only.iter().copied()).collect();
    let mut p = Program::new(prog.arch, prog.image_base, "recomp-difftest");
    p.functions = prog.functions.iter().filter(|f| want.contains(&f.entry.0)).cloned().collect();
    p
}
