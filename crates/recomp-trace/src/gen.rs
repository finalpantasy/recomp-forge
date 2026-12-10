//! Deterministic fake-CFG random walk used for tests and benchmarks.
use crate::format::*;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
struct Node {
    succ: [u32; 2],
    callee: Option<u32>,
    ret: bool,
}

pub const GEN_BASE: u64 = 0x40_0000;

pub struct Gen {
    rng: u64,
    nodes: Vec<Node>,
    cur: usize,
    stack: Vec<usize>,
    q: VecDeque<Event>,
    since_frame: u32,
    frame: u64,
    frame_len: u32,
}

impl Gen {
    pub fn new(seed: u64, nodes: usize) -> Gen {
        let n = nodes.max(8);
        let mut g = Gen {
            rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            nodes: Vec::new(),
            cur: 0,
            stack: Vec::new(),
            q: VecDeque::new(),
            since_frame: 0,
            frame: 0,
            frame_len: 64,
        };
        for _ in 0..n {
            let (a, b, c, d) = (g.rnd(), g.rnd(), g.rnd(), g.rnd());
            g.nodes.push(Node {
                succ: [(a % n as u64) as u32, (b % n as u64) as u32],
                callee: if c % 6 == 0 { Some((c / 6 % (n as u64 / 5).max(1)) as u32) } else { None },
                ret: d % 9 == 0,
            });
        }
        g
    }
    fn rnd(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn addr(n: usize) -> u64 {
        GEN_BASE + n as u64 * 0x18
    }
    fn step(&mut self) {
        if self.since_frame >= self.frame_len {
            self.frame += 1;
            self.since_frame = 0;
            self.q.push_back(Event::Marker { kind: MARKER_FRAME, value: self.frame });
            return;
        }
        self.since_frame += 1;
        let node = self.nodes[self.cur];
        self.q.push_back(Event::Block(Self::addr(self.cur)));
        let r = self.rnd();
        if r % 8 == 0 {
            self.q.push_back(Event::Write {
                addr: 0x1000_0000 + ((r >> 8) & 0xffff) * 8,
                size: [1u8, 2, 4, 8][((r >> 24) & 3) as usize],
                value: (r >> 32) & 0xffff_ffff,
            });
        }
        if let (Some(c), true) = (node.callee, self.stack.len() < 48) {
            self.stack.push(node.succ[0] as usize);
            self.q.push_back(Event::Call(Self::addr(c as usize)));
            self.cur = c as usize;
        } else if node.ret && !self.stack.is_empty() {
            self.q.push_back(Event::Ret);
            self.cur = self.stack.pop().unwrap();
        } else {
            self.cur = node.succ[((r >> 40) & 1) as usize] as usize;
        }
    }
}

impl Iterator for Gen {
    type Item = Event;
    #[inline]
    fn next(&mut self) -> Option<Event> {
        loop {
            if let Some(e) = self.q.pop_front() {
                return Some(e);
            }
            self.step();
        }
    }
}
