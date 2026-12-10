//! IR interpreter, used to prove the passes preserve semantics.
//!
//! Memory is sparse: unwritten bytes read as a hash of (seed, address), so any address is
//! valid and two runs with the same seed see the same memory. Calls, tail calls and dispatches
//! go to a deterministic hook that records the event (target and argument registers) and then
//! clobbers the caller-saved registers and flags the way the default ABI says it may.

use crate::ir::*;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// x0..x30, sp, nzcv
    pub r: [u64; NUM_REGS],
}

impl State {
    pub fn get(&self, reg: u8) -> u64 {
        self.r[reg as usize]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    pub seed: u64,
    pub written: BTreeMap<u64, u8>,
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

impl Mem {
    pub fn new(seed: u64) -> Self {
        Mem {
            seed,
            written: BTreeMap::new(),
        }
    }
    pub fn byte(&self, a: u64) -> u8 {
        self.written
            .get(&a)
            .copied()
            .unwrap_or_else(|| mix(a ^ self.seed.rotate_left(17)) as u8)
    }
    pub fn read(&self, a: u64, size: u8) -> u64 {
        (0..size as u64).fold(0, |v, i| {
            v | (self.byte(a.wrapping_add(i)) as u64) << (8 * i)
        })
    }
    pub fn write(&mut self, a: u64, v: u64, size: u8) {
        for i in 0..size as u64 {
            self.written.insert(a.wrapping_add(i), (v >> (8 * i)) as u8);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Call {
        target: u64,
        args: [u64; 9],
        sp: u64,
        lr: u64,
    },
    Dispatch {
        target: u64,
        args: [u64; 9],
        sp: u64,
    },
    Unhandled {
        addr: u64,
        word: u32,
        regs: [u64; NUM_REGS],
    },
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub state: State,
    pub mem: Mem,
    pub trace: Vec<Event>,
    pub steps: u64,
}

fn args(st: &State) -> [u64; 9] {
    let mut a = [0; 9];
    a.copy_from_slice(&st.r[0..9]);
    a
}

/// The clobber the hook applies after any call: x0 = f(target, args), x1..x17 and the flags
/// get target-derived values. Matches `AbiConfig::default().call_defs`.
fn clobber(st: &mut State, target: u64) {
    let h = args(st).iter().fold(mix(target), |h, &x| mix(h ^ x));
    st.r[0] = h;
    for r in 1..=17 {
        st.r[r] = mix(target.wrapping_add(r as u64));
    }
    st.r[REG_NZCV as usize] = mix(target) & 0xf000_0000;
    let defs = crate::passes::AbiConfig::default().call_defs;
    for r in REG_V0 as usize..NUM_REGS {
        if defs >> r & 1 == 1 {
            st.r[r] = mix(target ^ (r as u64) << 40);
        }
    }
}

pub fn run(f: &Func, mut st: State, mut mem: Mem, max_steps: u64) -> Result<Outcome, String> {
    let mut t = vec![0u64; f.next_temp as usize];
    let mut trace = Vec::new();
    let mut steps = 0u64;
    let mut cur = f.entry;
    let v = |t: &Vec<u64>, x: Val| match x {
        Val::C(c) => c,
        Val::T(i) => t[i as usize],
    };
    loop {
        let b = f
            .blocks
            .get(&cur)
            .ok_or_else(|| format!("no block {cur}"))?;
        for i in &b.insts {
            steps += 1;
            if steps > max_steps {
                return Err("step limit".into());
            }
            match &i.op {
                Op::ReadReg { dst, reg } => t[*dst as usize] = st.get(*reg),
                Op::WriteReg { reg, v: x } => st.r[*reg as usize] = v(&t, *x),
                Op::Bin { dst, op, w, a, b } => {
                    t[*dst as usize] = eval_bin(*op, *w, v(&t, *a), v(&t, *b))
                }
                Op::Un { dst, op, w, a } => t[*dst as usize] = eval_un(*op, *w, v(&t, *a)),
                Op::Ext {
                    dst,
                    a,
                    bits,
                    signed,
                } => t[*dst as usize] = eval_ext(v(&t, *a), *bits, *signed),
                Op::Cmp { dst, op, w, a, b } => {
                    t[*dst as usize] = eval_cmp(*op, *w, v(&t, *a), v(&t, *b))
                }
                Op::Select { dst, c, a, b } => {
                    t[*dst as usize] = if v(&t, *c) != 0 { v(&t, *a) } else { v(&t, *b) }
                }
                Op::Load {
                    dst,
                    addr,
                    size,
                    signed,
                } => {
                    let x = mem.read(v(&t, *addr), *size);
                    t[*dst as usize] = eval_ext(x, *size * 8, *signed);
                }
                Op::Store { addr, v: x, size } => mem.write(v(&t, *addr), v(&t, *x), *size),
                Op::SetFlags { kind, w, a, b, res } => {
                    st.r[REG_NZCV as usize] = nzcv_of(*kind, *w, v(&t, *a), v(&t, *b), v(&t, *res))
                }
                Op::ReadFlag { dst, f: sel } => t[*dst as usize] = flag_sel(st.get(REG_NZCV), *sel),
                Op::FlagOf {
                    dst,
                    f: sel,
                    kind,
                    w,
                    a,
                    b,
                    res,
                } => {
                    t[*dst as usize] =
                        flag_sel(nzcv_of(*kind, *w, v(&t, *a), v(&t, *b), v(&t, *res)), *sel)
                }
                Op::Call { target } => {
                    let tg = match target {
                        CallTarget::Direct(a) => *a,
                        CallTarget::Indirect(x) => v(&t, *x),
                    };
                    trace.push(Event::Call {
                        target: tg,
                        args: args(&st),
                        sp: st.get(REG_SP),
                        lr: st.get(30),
                    });
                    clobber(&mut st, tg);
                }
                Op::Fp {
                    dst,
                    op,
                    ty,
                    a,
                    b,
                    c,
                } => t[*dst as usize] = eval_fp(*op, *ty, v(&t, *a), v(&t, *b), v(&t, *c)),
                Op::Unhandled { addr, word } => trace.push(Event::Unhandled {
                    addr: *addr,
                    word: *word,
                    regs: st.r,
                }),
            }
        }
        steps += 1;
        let dispatch = |st: &mut State, trace: &mut Vec<Event>, tg: u64| {
            trace.push(Event::Dispatch {
                target: tg,
                args: args(st),
                sp: st.get(REG_SP),
            });
            clobber(st, tg);
        };
        match &b.term {
            Term::Jump(n) => cur = *n,
            Term::Br { c, t: tt, f: ff } => cur = if v(&t, *c) != 0 { *tt } else { *ff },
            Term::Switch { v: x, cases } => {
                let tg = v(&t, *x);
                match cases.iter().find(|c| c.0 == tg) {
                    Some(c) => cur = c.1,
                    None => {
                        dispatch(&mut st, &mut trace, tg);
                        break;
                    }
                }
            }
            Term::Return => break,
            Term::Dispatch(x) => {
                let tg = v(&t, *x);
                dispatch(&mut st, &mut trace, tg);
                break;
            }
            Term::TailCall(a) => {
                dispatch(&mut st, &mut trace, *a);
                break;
            }
        }
    }
    Ok(Outcome {
        state: st,
        mem,
        trace,
        steps,
    })
}
