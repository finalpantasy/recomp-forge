//! Round-2 runtime state: stdio streams, directory handles, rwlocks, signal handlers, the
//! environment, the mmap free list and brk, rand and strtok state.

use crate::runtime::Runtime;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Condvar, Mutex};

pub struct Stream {
    pub fd: i32,
    pub eof: bool,
    pub err: bool,
    /// Read-ahead buffer; the OS file position is `len - pos` bytes ahead of the stream position.
    pub rbuf: Vec<u8>,
    pub rpos: usize,
}

pub struct Dir {
    /// (name, is_dir)
    pub entries: Vec<(String, bool)>,
    pub pos: usize,
    /// Guest `struct dirent` returned by readdir.
    pub dirent: u64,
}

pub struct RwState {
    /// (active readers, writer held)
    pub st: Mutex<(u32, bool)>,
    pub cv: Condvar,
}

/// glibc's TYPE_3 additive feedback generator, so `srand(1); rand()` gives the usual sequence.
pub struct RandState {
    r: Vec<i32>,
    f: usize,
    b: usize,
}
impl Default for RandState {
    fn default() -> Self {
        let mut s = RandState { r: Vec::new(), f: 0, b: 0 };
        s.seed(1);
        s
    }
}
impl RandState {
    pub fn seed(&mut self, seed: u32) {
        let seed = if seed == 0 { 1 } else { seed };
        let mut r = vec![0i32; 31];
        r[0] = seed as i32;
        for i in 1..31 {
            let hi = r[i - 1] as i64 / 127773;
            let lo = r[i - 1] as i64 % 127773;
            let mut w = 16807 * lo - 2836 * hi;
            if w < 0 {
                w += 2147483647;
            }
            r[i] = w as i32;
        }
        self.r = r;
        self.f = 3;
        self.b = 0;
        for _ in 0..310 {
            self.next();
        }
    }
    pub fn next(&mut self) -> i32 {
        let v = (self.r[self.f] as u32).wrapping_add(self.r[self.b] as u32);
        self.r[self.f] = v as i32;
        let out = (v >> 1) as i32;
        self.f = (self.f + 1) % 31;
        self.b = (self.b + 1) % 31;
        out
    }
}

#[derive(Default)]
pub struct Extra {
    pub streams: Mutex<HashMap<u64, Stream>>,
    pub std: Mutex<[u64; 3]>,
    pub dirs: Mutex<HashMap<u64, Dir>>,
    pub rwlocks: Mutex<HashMap<u64, Arc<RwState>>>,
    /// signal number -> raw 152-byte `struct sigaction`
    pub sigs: Mutex<HashMap<i32, Vec<u8>>>,
    pub sigmask: Mutex<u64>,
    pub env: Mutex<BTreeMap<String, u64>>,
    pub strs: Mutex<HashMap<String, u64>>,
    /// Free mmap ranges: start -> length.
    pub mmap_free: Mutex<BTreeMap<u64, u64>>,
    /// (start, capacity, current break); start 0 until the first brk.
    pub brk: Mutex<(u64, u64, u64)>,
    pub rand: Mutex<RandState>,
    pub strtok: Mutex<u64>,
    pub cwd: Mutex<String>,
    pub thread_dtors: Mutex<Vec<(u64, u64)>>,
    pub locale: Mutex<u64>,
}

impl Runtime {
    /// A NUL-terminated copy of `s` in guest memory, allocated once per distinct string.
    pub fn guest_str(&self, s: &str) -> u64 {
        if let Some(&p) = self.x.strs.lock().unwrap().get(s) {
            return p;
        }
        let p = self.heap_alloc(s.len() as u64 + 1, 16);
        if p != 0 {
            let mut b = s.as_bytes().to_vec();
            b.push(0);
            self.mem.write(p, &b);
            self.x.strs.lock().unwrap().insert(s.to_string(), p);
        }
        p
    }
    /// Signal handler recorded by sigaction/signal (0 = default). Delivery is not implemented.
    pub fn sig_handler(&self, sig: i32) -> u64 {
        self.x.sigs.lock().unwrap().get(&sig).map_or(0, |b| u64::from_le_bytes(b[..8].try_into().unwrap()))
    }
}
