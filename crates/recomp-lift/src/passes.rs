//! Optimization passes. Each one is a separate function and each is checked by the
//! equivalence tests (IR interpreted before and after on random states).

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub type RegSet = u128;
pub const NZCV_BIT: RegSet = 1 << REG_NZCV;
pub const ALL_REGS: RegSet = (1u128 << NUM_REGS) - 1;

pub fn regs(r: impl IntoIterator<Item = u8>) -> RegSet {
    r.into_iter().fold(0, |s, x| s | 1u128 << x)
}

/// Vector registers `v<n>`: the low halves, plus the high halves when `hi`.
pub fn vregs(r: std::ops::RangeInclusive<u32>, hi: bool) -> RegSet {
    r.fold(0, |s, n| {
        s | 1u128 << vreg(n, false) | if hi { 1u128 << vreg(n, true) } else { 0 }
    })
}
/// High halves of v8-v15 (clobbered by calls: AAPCS64 saves only the low 64 bits).
pub const VHI_8_15: RegSet = {
    let mut s = 0u128;
    let mut n = 8;
    while n <= 15 {
        s |= 1u128 << (REG_V0 as u32 + 2 * n + 1);
        n += 1;
    }
    s
};

/// Which registers calls and returns read and clobber. The default is AAPCS64.
#[derive(Clone, Copy, Debug)]
pub struct AbiConfig {
    /// Read by a call: argument registers, x8 (indirect result), sp, lr.
    pub call_uses: RegSet,
    /// Clobbered by a call: x0-x17 and the flags.
    pub call_defs: RegSet,
    /// Read by a return (observable results and callee-saved state).
    pub ret_uses: RegSet,
    /// Bytes below the stack pointer that a leaf function may use without moving it (System V:
    /// 128). A runtime that pushes onto the guest stack, for a signal, a host callback or a
    /// trampoline, must skip them. 0 for Win64 and AAPCS64.
    pub red_zone: u64,
}

impl Default for AbiConfig {
    fn default() -> Self {
        AbiConfig {
            // v0-v7 carry FP/SIMD arguments and results; v8-v15 low halves are callee-saved,
            // everything else in the vector file is caller-saved. FPCR is preserved.
            call_uses: regs(0..=8) | regs([REG_SP, 30]) | vregs(0..=7, true) | regs([REG_FPCR]),
            call_defs: regs(0..=17)
                | NZCV_BIT
                | vregs(0..=7, true)
                | vregs(16..=31, true)
                | VHI_8_15
                | regs([REG_FPSR]),
            ret_uses: regs(0..=7)
                | regs(18..=30)
                | regs([REG_SP])
                | vregs(0..=7, true)
                | vregs(8..=15, false)
                | regs([REG_FPCR]),
            red_zone: 0,
        }
    }
}

impl AbiConfig {
    /// Everything is live everywhere: DCE removes nothing it cannot prove dead within the
    /// function itself. Use when the calling convention is unknown.
    pub fn conservative() -> Self {
        AbiConfig {
            call_uses: ALL_REGS,
            call_defs: 0,
            ret_uses: ALL_REGS,
            red_zone: 0,
        }
    }
    fn exit_uses(&self) -> RegSet {
        self.call_uses | (self.ret_uses & !self.call_defs)
    }
    pub fn term_uses(&self, t: &Term) -> RegSet {
        match t {
            Term::Return => self.ret_uses,
            Term::Dispatch(_) | Term::TailCall(_) | Term::Switch { .. } => self.exit_uses(),
            Term::Jump(_) | Term::Br { .. } => 0,
        }
    }
}

/// Live-out register sets per block (backward dataflow to a fixpoint).
pub fn liveness(f: &Func, abi: &AbiConfig) -> BTreeMap<BlockId, RegSet> {
    let mut live_in: BTreeMap<BlockId, RegSet> = f.blocks.keys().map(|&k| (k, 0)).collect();
    let mut live_out: BTreeMap<BlockId, RegSet> = live_in.clone();
    loop {
        let mut changed = false;
        for (&id, b) in f.blocks.iter().rev() {
            let out = b
                .term
                .succs()
                .iter()
                .fold(0, |s, x| s | live_in.get(x).copied().unwrap_or(0));
            let mut live = out | abi.term_uses(&b.term);
            for i in b.insts.iter().rev() {
                live = step_back(live, &i.op, abi);
            }
            if live != live_in[&id] || out != live_out[&id] {
                live_in.insert(id, live);
                live_out.insert(id, out);
                changed = true;
            }
        }
        if !changed {
            return live_out;
        }
    }
}

fn step_back(live: RegSet, op: &Op, abi: &AbiConfig) -> RegSet {
    match op {
        Op::ReadReg { reg, .. } => live | 1u128 << *reg,
        Op::WriteReg { reg, .. } => live & !(1u128 << *reg),
        Op::SetFlags { .. } => live & !NZCV_BIT,
        Op::ReadFlag { .. } => live | NZCV_BIT,
        Op::Call { .. } => (live & !abi.call_defs) | abi.call_uses,
        Op::Unhandled { .. } => ALL_REGS,
        _ => live,
    }
}

/// Remove register writes (when `regs_too`) and flag definitions that no path reads.
/// Returns (dead register writes removed, flag definitions removed).
pub fn dead_writes(f: &mut Func, abi: &AbiConfig, regs_too: bool) -> (usize, usize) {
    let live_out = liveness(f, abi);
    let (mut nw, mut nf) = (0, 0);
    for (id, b) in f.blocks.iter_mut() {
        let mut live = live_out[id] | abi.term_uses(&b.term);
        let mut keep = vec![true; b.insts.len()];
        for (k, i) in b.insts.iter().enumerate().rev() {
            match &i.op {
                Op::WriteReg { reg, .. } if regs_too && live & (1u128 << *reg) == 0 => {
                    keep[k] = false;
                    nw += 1;
                    continue;
                }
                Op::SetFlags { .. } if live & NZCV_BIT == 0 => {
                    keep[k] = false;
                    nf += 1;
                    continue;
                }
                _ => {}
            }
            live = step_back(live, &i.op, abi);
        }
        let mut it = keep.iter();
        b.insts.retain(|_| *it.next().unwrap());
    }
    sweep_temps(f);
    (nw, nf)
}

/// Remove pure ops whose result is unused. Temps are block-local SSA, so one backward walk
/// per block is enough.
pub fn sweep_temps(f: &mut Func) -> usize {
    let mut n = 0;
    for b in f.blocks.values_mut() {
        let mut used: HashSet<Temp> = HashSet::new();
        for v in b.term.vals() {
            if let Val::T(t) = v {
                used.insert(t);
            }
        }
        let mut keep = vec![true; b.insts.len()];
        for (k, i) in b.insts.iter().enumerate().rev() {
            if let Some(d) = i.op.dst() {
                if i.op.is_pure() && !used.contains(&d) {
                    keep[k] = false;
                    n += 1;
                    continue;
                }
            }
            for v in i.op.vals() {
                if let Val::T(t) = v {
                    used.insert(t);
                }
            }
        }
        let mut it = keep.iter();
        b.insts.retain(|_| *it.next().unwrap());
    }
    n
}

/// Lazy flags: a flag read whose definition is earlier in the same block is computed straight
/// from the recorded operands (no NZCV register traffic); flag definitions that no path reads
/// are then dropped, using liveness across blocks. Returns (reads forwarded, definitions removed).
pub fn lazy_flags(f: &mut Func, abi: &AbiConfig) -> (usize, usize) {
    let mut fwd = 0;
    for b in f.blocks.values_mut() {
        let mut last: Option<(FlagKind, W, Val, Val, Val)> = None;
        for i in b.insts.iter_mut() {
            match i.op.clone() {
                Op::SetFlags { kind, w, a, b, res } => last = Some((kind, w, a, b, res)),
                Op::Call { .. } | Op::Unhandled { .. } => last = None,
                Op::ReadFlag { dst, f: sel } => {
                    if let Some((kind, w, a, b2, res)) = last {
                        i.op = Op::FlagOf {
                            dst,
                            f: sel,
                            kind,
                            w,
                            a,
                            b: b2,
                            res,
                        };
                        fwd += 1;
                    }
                }
                _ => {}
            }
        }
    }
    let (_, removed) = dead_writes(f, abi, false);
    (fwd, removed)
}

/// Merge a block into its only predecessor when that predecessor ends in an unconditional
/// jump to it and it is not the entry or a jump-table target. Returns blocks merged.
pub fn merge_blocks(f: &mut Func) -> usize {
    let mut merged = 0;
    loop {
        let mut preds: HashMap<BlockId, usize> = HashMap::new();
        let mut jt: BTreeSet<BlockId> = BTreeSet::new();
        for b in f.blocks.values() {
            for s in b.term.succs() {
                *preds.entry(s).or_default() += 1;
            }
            if let Term::Switch { cases, .. } = &b.term {
                jt.extend(cases.iter().map(|c| c.1));
            }
        }
        let pick = f.blocks.iter().find_map(|(&id, b)| match b.term {
            Term::Jump(s)
                if s != id && s != f.entry && preds.get(&s) == Some(&1) && !jt.contains(&s) =>
            {
                Some((id, s))
            }
            _ => None,
        });
        let Some((id, s)) = pick else { return merged };
        let sb = f.blocks.remove(&s).unwrap();
        let b = f.blocks.get_mut(&id).unwrap();
        b.insts.extend(sb.insts);
        b.term = sb.term;
        b.term_addr = sb.term_addr;
        merged += 1;
    }
}

/// Constant propagation and folding inside each block: register values written as constants
/// (ADRP, MOVZ, ADR) flow into later reads, so ADRP+ADD and ADRP+LDR pairs become absolute
/// addresses. Returns (ops folded, memory addresses that became constant).
pub fn fold_constants(f: &mut Func, _abi: &AbiConfig) -> (usize, usize) {
    let (mut folded, mut addrs) = (0, 0);
    for b in f.blocks.values_mut() {
        let mut known: [Option<u64>; NUM_REGS] = [None; NUM_REGS];
        let mut sub: HashMap<Temp, Val> = HashMap::new();
        let mut out = Vec::with_capacity(b.insts.len());
        for mut i in std::mem::take(&mut b.insts) {
            let addr_was_const = match &i.op {
                Op::Load { addr, .. } | Op::Store { addr, .. } => addr.konst().is_some(),
                _ => true,
            };
            for v in i.op.vals_mut() {
                if let Val::T(t) = *v {
                    if let Some(r) = sub.get(&t) {
                        *v = *r;
                    }
                }
            }
            let value: Option<Val> = match &i.op {
                Op::ReadReg { reg, .. } => known[*reg as usize].map(Val::C),
                Op::Bin {
                    op,
                    w,
                    a: Val::C(a),
                    b: Val::C(c),
                    ..
                } => Some(Val::C(eval_bin(*op, *w, *a, *c))),
                Op::Un {
                    op,
                    w,
                    a: Val::C(a),
                    ..
                } => Some(Val::C(eval_un(*op, *w, *a))),
                Op::Ext {
                    a: Val::C(a),
                    bits,
                    signed,
                    ..
                } => Some(Val::C(eval_ext(*a, *bits, *signed))),
                Op::Cmp {
                    op,
                    w,
                    a: Val::C(a),
                    b: Val::C(c),
                    ..
                } => Some(Val::C(eval_cmp(*op, *w, *a, *c))),
                Op::Select {
                    c: Val::C(c), a, b, ..
                } => Some(if *c != 0 { *a } else { *b }),
                Op::FlagOf {
                    f: sel,
                    kind,
                    w,
                    a: Val::C(a),
                    b: Val::C(c),
                    res: Val::C(r),
                    ..
                } => Some(Val::C(flag_sel(nzcv_of(*kind, *w, *a, *c, *r), *sel))),
                _ => None,
            };
            if let (Some(v), Some(d)) = (value, i.op.dst()) {
                sub.insert(d, v);
                folded += 1;
                continue;
            }
            match &i.op {
                Op::WriteReg { reg, v } => known[*reg as usize] = v.konst(),
                // A callee may clobber any register as far as constants go (the ABI set is only
                // trusted for liveness), so nothing stays known across a call.
                Op::Call { .. } | Op::Unhandled { .. } => known = [None; NUM_REGS],
                Op::Load {
                    addr: Val::C(_), ..
                }
                | Op::Store {
                    addr: Val::C(_), ..
                } if !addr_was_const => addrs += 1,
                _ => {}
            }
            out.push(i);
        }
        b.insts = out;
        for v in b.term.vals_mut() {
            if let Val::T(t) = *v {
                if let Some(r) = sub.get(&t) {
                    *v = *r;
                }
            }
        }
        match b.term.clone() {
            Term::Br {
                c: Val::C(c),
                t,
                f: fl,
            } => {
                b.term = Term::Jump(if c != 0 { t } else { fl });
                folded += 1;
            }
            Term::Switch {
                v: Val::C(v),
                cases,
            } => {
                if let Some(&(_, t)) = cases.iter().find(|c| c.0 == v) {
                    b.term = Term::Jump(t);
                    folded += 1;
                }
            }
            _ => {}
        }
    }
    remove_unreachable(f);
    sweep_temps(f);
    (folded, addrs)
}

/// Drop blocks no path from the entry reaches.
pub fn remove_unreachable(f: &mut Func) -> usize {
    let mut seen = BTreeSet::from([f.entry]);
    let mut work = vec![f.entry];
    while let Some(b) = work.pop() {
        if let Some(bl) = f.blocks.get(&b) {
            for s in bl.term.succs() {
                if seen.insert(s) {
                    work.push(s);
                }
            }
        }
    }
    let before = f.blocks.len();
    f.blocks.retain(|k, _| seen.contains(k));
    before - f.blocks.len()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassStats {
    pub blocks_before: usize,
    pub blocks_after: usize,
    pub merged: usize,
    pub consts_folded: usize,
    pub addrs_folded: usize,
    pub flag_reads_forwarded: usize,
    pub flag_ops_removed: usize,
    pub dead_writes_removed: usize,
    pub ops_before: usize,
    pub ops_after: usize,
}

/// The full pipeline in its fixed order.
pub fn optimize(f: &mut Func, abi: &AbiConfig) -> PassStats {
    let mut s = PassStats {
        blocks_before: f.blocks.len(),
        ops_before: f.op_count(),
        ..Default::default()
    };
    s.merged = merge_blocks(f);
    let (c, a) = fold_constants(f, abi);
    s.consts_folded = c;
    s.addrs_folded = a;
    s.merged += merge_blocks(f);
    let (fw, fr) = lazy_flags(f, abi);
    s.flag_reads_forwarded = fw;
    s.flag_ops_removed = fr;
    let (dw, df) = dead_writes(f, abi, true);
    s.dead_writes_removed = dw;
    s.flag_ops_removed += df;
    sweep_temps(f);
    s.blocks_after = f.blocks.len();
    s.ops_after = f.op_count();
    s
}
