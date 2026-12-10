//! Streaming differ: finds the first (and with `resync`, later) divergence of two event streams.
use crate::format::*;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io;

#[derive(Clone, Debug)]
pub struct DiffOptions {
    /// Events whose address (after offset mapping) is in one of these [lo, hi) ranges are dropped
    /// from both sides (nondeterministic code).
    pub ignore_ranges: Vec<(u64, u64)>,
    /// Bit mask of event kinds dropped from both sides.
    pub ignore_kinds: u32,
    /// Compare only Block events (frame markers still tracked for the report).
    pub blocks_only: bool,
    /// B's addresses are A's plus this offset (different load base).
    pub offset_b: i64,
    /// After a divergence, look for the next place the streams agree again and continue.
    pub resync: bool,
    pub resync_window: usize,
    pub resync_run: usize,
    pub max_divergences: usize,
    pub context_before: usize,
    pub context_after: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        DiffOptions {
            ignore_ranges: Vec::new(),
            ignore_kinds: 0,
            blocks_only: false,
            offset_b: 0,
            resync: false,
            resync_window: 1024,
            resync_run: 8,
            max_divergences: 100,
            context_before: 20,
            context_after: 10,
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StackFrame {
    pub call_site: u64,
    pub target: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Divergence {
    /// Number of events that matched before this point.
    pub compared: u64,
    /// Raw event index in trace A / B of the first mismatching event (end of trace = event count).
    pub index_a: u64,
    pub index_b: u64,
    /// Last frame marker value seen in the common prefix (0 if none).
    pub frame: u64,
    /// Last common events, oldest first (A's addresses; B's are the same after mapping).
    pub common: Vec<Event>,
    pub next_a: Vec<Event>,
    pub next_b: Vec<Event>,
    /// Call stack at this point (shared by both sides), outermost first.
    pub call_stack: Vec<StackFrame>,
    /// Events skipped on each side to resynchronize (None for the last one or without --resync).
    pub resync_skip: Option<(u64, u64)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiffReport {
    pub divergences: Vec<Divergence>,
    pub compared: u64,
    pub events_read_a: u64,
    pub events_read_b: u64,
    /// A divergence was found but no resync point was within the window.
    pub unresolved: bool,
}

struct Item {
    ev: Event,
    idx: u64,
    frame: u64,
}

struct Side<'o, I> {
    src: I,
    buf: VecDeque<Item>,
    raw: u64,
    frame: u64,
    done: bool,
    opt: &'o DiffOptions,
    off: i64,
}

#[inline]
fn in_ranges(r: &[(u64, u64)], a: u64) -> bool {
    r.iter().any(|&(lo, hi)| a >= lo && a < hi)
}

impl<I: Iterator<Item = io::Result<Event>>> Side<'_, I> {
    fn fill(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n && !self.done {
            let Some(r) = self.src.next() else {
                self.done = true;
                break;
            };
            let ev = r?;
            let idx = self.raw;
            self.raw += 1;
            if let Event::Marker { kind: MARKER_FRAME, value } = &ev {
                self.frame = *value;
            }
            if self.opt.ignore_kinds & (1u32 << ev.kind()) != 0 {
                continue;
            }
            if self.opt.blocks_only && !matches!(ev, Event::Block(_)) {
                continue;
            }
            let ev = if self.off != 0 { ev.map_addr(self.off) } else { ev };
            if !self.opt.ignore_ranges.is_empty() {
                if let Some(a) = ev.addr() {
                    if in_ranges(&self.opt.ignore_ranges, a) {
                        continue;
                    }
                }
            }
            self.buf.push_back(Item { ev, idx, frame: self.frame });
        }
        Ok(())
    }
}

fn hash_ev(e: &Event) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    e.hash(&mut h);
    h.finish()
}

/// Smallest (skip_a + skip_b) such that `run` events agree afterwards.
fn find_resync(a: &VecDeque<Item>, b: &VecDeque<Item>, window: usize, run: usize) -> Option<(usize, usize)> {
    let la = a.len().min(window + run);
    let lb = b.len().min(window + run);
    if run == 0 || la < run || lb < run {
        return None;
    }
    let ha: Vec<u64> = a.iter().take(la).map(|i| hash_ev(&i.ev)).collect();
    let hb: Vec<u64> = b.iter().take(lb).map(|i| hash_ev(&i.ev)).collect();
    let win = |h: &[u64], i: usize| -> u64 {
        let mut x = 0xcbf2_9ce4_8422_2325u64;
        for k in 0..run {
            x = (x ^ h[i + k]).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(23);
        }
        x
    };
    let mut map: HashMap<u64, usize> = HashMap::new();
    for i in 0..=la - run {
        map.entry(win(&ha, i)).or_insert(i);
    }
    let mut best: Option<(usize, usize)> = None;
    for j in 0..=lb - run {
        if let Some((bi, bj)) = best {
            if j > bi + bj {
                break;
            }
        }
        if let Some(&i) = map.get(&win(&hb, j)) {
            if i == 0 && j == 0 {
                continue;
            }
            if (0..run).all(|k| a[i + k].ev == b[j + k].ev) && best.map_or(true, |(bi, bj)| i + j < bi + bj) {
                best = Some((i, j));
            }
        }
    }
    best
}

fn apply(stack: &mut Vec<StackFrame>, last_block: &mut u64, ev: &Event) {
    match ev {
        Event::Block(a) => *last_block = *a,
        Event::Call(t) => stack.push(StackFrame { call_site: *last_block, target: *t }),
        Event::Ret => {
            stack.pop();
        }
        _ => {}
    }
}

pub fn diff<A, B>(a: A, b: B, opt: &DiffOptions) -> io::Result<DiffReport>
where
    A: Iterator<Item = io::Result<Event>>,
    B: Iterator<Item = io::Result<Event>>,
{
    let mut sa = Side { src: a, buf: VecDeque::new(), raw: 0, frame: 0, done: false, opt, off: 0 };
    let mut sb = Side { src: b, buf: VecDeque::new(), raw: 0, frame: 0, done: false, opt, off: opt.offset_b };
    let mut ring: VecDeque<Event> = VecDeque::with_capacity(opt.context_before + 1);
    let mut stack: Vec<StackFrame> = Vec::new();
    let mut last_block = 0u64;
    let mut cur_frame = 0u64;
    let mut compared = 0u64;
    let mut divs: Vec<Divergence> = Vec::new();
    let mut unresolved = false;

    loop {
        sa.fill(1)?;
        sb.fill(1)?;
        match (sa.buf.front(), sb.buf.front()) {
            (None, None) => break,
            (Some(x), Some(y)) if x.ev == y.ev => {
                let it = sa.buf.pop_front().unwrap();
                sb.buf.pop_front();
                apply(&mut stack, &mut last_block, &it.ev);
                cur_frame = it.frame;
                compared += 1;
                if opt.context_before > 0 {
                    if ring.len() == opt.context_before {
                        ring.pop_front();
                    }
                    ring.push_back(it.ev);
                }
            }
            _ => {
                sa.fill(opt.context_after.max(1))?;
                sb.fill(opt.context_after.max(1))?;
                let ia = sa.buf.front().map_or(sa.raw, |i| i.idx);
                let ib = sb.buf.front().map_or(sb.raw, |i| i.idx);
                let mut d = Divergence {
                    compared,
                    index_a: ia,
                    index_b: ib,
                    frame: cur_frame,
                    common: ring.iter().cloned().collect(),
                    next_a: sa.buf.iter().take(opt.context_after).map(|i| i.ev.clone()).collect(),
                    next_b: sb.buf.iter().take(opt.context_after).map(|i| i.ev.clone()).collect(),
                    call_stack: stack.clone(),
                    resync_skip: None,
                };
                if !opt.resync || divs.len() + 1 >= opt.max_divergences {
                    divs.push(d);
                    break;
                }
                sa.fill(opt.resync_window + opt.resync_run)?;
                sb.fill(opt.resync_window + opt.resync_run)?;
                match find_resync(&sa.buf, &sb.buf, opt.resync_window, opt.resync_run) {
                    Some((da, db)) => {
                        d.resync_skip = Some((da as u64, db as u64));
                        divs.push(d);
                        sa.buf.drain(..da);
                        sb.buf.drain(..db);
                    }
                    None => {
                        divs.push(d);
                        unresolved = true;
                        break;
                    }
                }
            }
        }
    }
    Ok(DiffReport { divergences: divs, compared, events_read_a: sa.raw, events_read_b: sb.raw, unresolved })
}
