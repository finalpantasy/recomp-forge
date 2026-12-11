//! Run one function on random states through Unicorn (original bytes) and through the lifted
//! DLL, and compare.
//!
//! Memory: one window holds the program image at its own addresses, then a 64 KiB heap, a stack
//! zone and a sentinel page. Unicorn maps the same window, so both sides see identical bytes.
//! The reference runs first; an input where it faults or runs too long is skipped and never
//! reaches the lifted code.

use crate::select::mix;
use crate::types::{Diff, FuncResult, Sel, Status, Suspect};
use anyhow::{anyhow, Context, Result};
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, InstructionInfoFactory, IntelFormatter, OpAccess, Register};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use recomp_core::Image;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::Path;
use std::rc::Rc;
use unicorn_engine::unicorn_const::{HookType, Prot};
use unicorn_engine::{RegisterX86 as X, Unicorn};

/// Mirror of the lifter's `GuestRegsX64` (x87 fields included, so the lifted code never writes past it).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regs {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub xmm: [[u8; 16]; 16],
    pub mxcsr: u64,
    pub x87: [u64; 8],
    pub x87_top: u64,
    pub x87_sw: u64,
    /// Bits 255..128 of ymm0-15; a lifted `vzeroupper` writes here, so the mirror must have it.
    pub ymmh: [[u8; 16]; 16],
}

impl Regs {
    pub fn zero() -> Regs {
        Regs { gpr: [0; 16], rip: 0, rflags: 0x202, xmm: [[0; 16]; 16], mxcsr: 0x1F80, x87: [0; 8], x87_top: 0, x87_sw: 0, ymmh: [[0; 16]; 16] }
    }
}

#[repr(C)]
pub struct Mem {
    base: *mut u8,
    guest_base: u64,
    size: u64,
}

type RawFn = unsafe extern "C" fn(*mut Regs, *mut Mem);

const GPR: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const GPR_X: [X; 16] = [
    X::RAX, X::RCX, X::RDX, X::RBX, X::RSP, X::RBP, X::RSI, X::RDI, X::R8, X::R9, X::R10, X::R11, X::R12, X::R13,
    X::R14, X::R15,
];
const GPR_I: [Register; 16] = [
    Register::RAX, Register::RCX, Register::RDX, Register::RBX, Register::RSP, Register::RBP, Register::RSI,
    Register::RDI, Register::R8, Register::R9, Register::R10, Register::R11, Register::R12, Register::R13,
    Register::R14, Register::R15,
];
/// Return value, callee-saved registers and the stack pointer.
fn gpr_tier(i: usize) -> u8 {
    if matches!(i, 0 | 2 | 3 | 4 | 5 | 12..=15) {
        1
    } else {
        2
    }
}

pub const HEAP_SIZE: u64 = 0x10000;
pub const STACK_ZONE: u64 = 0x10000;
const PAGE: u64 = 0x1000;

#[derive(Clone, Debug)]
pub struct TestOpts {
    /// Inputs that must run to the end in the original code.
    pub inputs: u32,
    pub seed: u64,
    /// Instruction limit per run of the original code.
    pub limit: usize,
}

impl Default for TestOpts {
    fn default() -> Self {
        TestOpts { inputs: 24, seed: 1, limit: 200_000 }
    }
}

pub struct Input {
    pub regs: Regs,
    pub heap: Vec<u8>,
    pub stack: Vec<u8>,
}

pub struct Rig {
    pub lo: u64,
    img_hi: u64,
    pub heap: u64,
    pub stack_top: u64,
    pub sentinel: u64,
    hi: u64,
    cand: Vec<u8>,
    orig: Vec<u8>,
    /// Writable image ranges (start, end).
    rw: Vec<(u64, u64)>,
    /// Addresses worth pointing arguments at: (start, len) of every image section with bytes.
    data_spans: Vec<(u64, u64)>,
    uc: Unicorn<'static, ()>,
    dirty: Rc<RefCell<Vec<u64>>>,
    lib: libloading::Library,
}

fn ue<T>(r: Result<T, unicorn_engine::uc_error>, what: &str) -> Result<T> {
    r.map_err(|e| anyhow!("unicorn {what}: {e:?}"))
}

enum RefFail {
    Fault,
    Limit,
}

impl Rig {
    pub fn new(img: &Image, dll: &Path) -> Result<Rig> {
        let lo = img.sections.iter().filter(|s| s.vaddr.0 != 0 && s.size > 0).map(|s| s.vaddr.0).min().context("image has no sections")? & !(PAGE - 1);
        let img_end = img.sections.iter().filter(|s| s.vaddr.0 != 0 && s.size > 0).map(|s| s.vaddr.0 + s.size).max().unwrap();
        let img_hi = (img_end + PAGE - 1) & !(PAGE - 1);
        // Heap and stack zone follow the image with no gap, so every byte a run can reach is reset and compared.
        let heap = img_hi;
        let stack_top = heap + HEAP_SIZE + STACK_ZONE;
        let sentinel = stack_top;
        let hi = sentinel + PAGE;
        let mut cand = vec![0u8; (hi - lo) as usize];
        let mut rw = vec![];
        let mut data_spans = vec![];
        for s in &img.sections {
            if s.vaddr.0 < lo || s.vaddr.0 == 0 {
                continue;
            }
            let o = (s.vaddr.0 - lo) as usize;
            cand[o..o + s.data.len()].copy_from_slice(&s.data);
            if s.perms.w {
                rw.push((s.vaddr.0, s.vaddr.0 + s.size));
            }
            if s.size > 0 && s.perms.r {
                data_spans.push((s.vaddr.0, s.size));
            }
        }
        let orig = cand[..(img_hi - lo) as usize].to_vec();
        let mut uc = ue(Unicorn::new(unicorn_engine::unicorn_const::Arch::X86, unicorn_engine::unicorn_const::Mode::MODE_64), "new")?;
        ue(uc.mem_map(lo, hi - lo, Prot::ALL), "mem_map")?;
        ue(uc.mem_write(lo, &orig), "mem_write image")?;
        let dirty: Rc<RefCell<Vec<u64>>> = Rc::new(RefCell::new(vec![]));
        let d2 = dirty.clone();
        ue(
            uc.add_mem_hook(HookType::MEM_WRITE, lo, img_hi - 1, move |_, _, addr, size, _| {
                let mut d = d2.borrow_mut();
                d.push(addr / PAGE);
                d.push((addr + size.max(1) as u64 - 1) / PAGE);
                true
            }),
            "mem hook",
        )?;
        let lib = unsafe { libloading::Library::new(dll) }.with_context(|| format!("loading {}", dll.display()))?;
        check_regs_layout(&lib)?;
        Ok(Rig { lo, img_hi, heap, stack_top, sentinel, hi, cand, orig, rw, data_spans, uc, dirty, lib })
    }

    fn put(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        ue(self.uc.mem_write(addr, data), "mem_write")?;
        let o = (addr - self.lo) as usize;
        self.cand[o..o + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn rand_val(&self, rng: &mut StdRng) -> u64 {
        match rng.gen_range(0..14) {
            0 => 0,
            1 => 1,
            2 => rng.gen_range(0..16),
            3 => rng.gen_range(0..300),
            4 => rng.gen::<u32>() as u64,
            5 => (-(rng.gen_range(1..64) as i64)) as u64,
            6 | 7 => self.heap + rng.gen_range(0..HEAP_SIZE / 2),
            8 => self.heap + (rng.gen_range(0..HEAP_SIZE / 2) & !7),
            9 => self.stack_top - STACK_ZONE + rng.gen_range(0..STACK_ZONE / 4),
            10 => {
                let (a, n) = self.data_spans[rng.gen_range(0..self.data_spans.len())];
                a + rng.gen_range(0..n)
            }
            11 => rng.gen::<u64>() | (1 << 47),
            // No 2^63 edge values: Unicorn drops address bits above 47, so 0x8000_0000_0000_0010 would hit
            // low memory in the original while the lifted code (full 64-bit addresses) leaves the window.
            12 => [0x7fff_ffffu64, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000, 0x7fff_ffff_ffff][rng.gen_range(0..5)],
            _ => rng.gen_range(0..4096),
        }
    }

    fn rand_xmm(&self, rng: &mut StdRng) -> [u8; 16] {
        let mut out = [0u8; 16];
        let lane = |rng: &mut StdRng| -> u64 {
            match rng.gen_range(0..8) {
                0 => 0,
                1 => (rng.gen_range(-1000.0f64..1000.0)).to_bits(),
                2 => {
                    let a = rng.gen_range(-1000.0f32..1000.0).to_bits() as u64;
                    let b = rng.gen_range(-1000.0f32..1000.0).to_bits() as u64;
                    a | (b << 32)
                }
                3 => rng.gen_range(0..256),
                4 => (rng.gen_range(-1.0f64..1.0)).to_bits(),
                5 => {
                    // Sparse bytes: lots of zero lanes and 0xff lanes for compare and shuffle ops.
                    let mut v = 0u64;
                    for b in 0..8 {
                        v |= (match rng.gen_range(0..3) { 0 => 0u64, 1 => 0xff, _ => rng.gen_range(0..256) }) << (8 * b);
                    }
                    v
                }
                _ => rng.gen(),
            }
        };
        out[..8].copy_from_slice(&lane(rng).to_le_bytes());
        out[8..].copy_from_slice(&lane(rng).to_le_bytes());
        out
    }

    pub fn gen_input(&self, seed: u64, entry: u64, idx: u32) -> Input {
        let mut rng = StdRng::seed_from_u64(mix(mix(seed, entry), idx as u64 + 1));
        let mut r = Regs::zero();
        for i in 0..16 {
            if i != 4 {
                r.gpr[i] = self.rand_val(&mut rng);
            }
        }
        // rax is rarely meaningful on entry, but varargs functions read al.
        if rng.gen_range(0..4) != 0 {
            r.gpr[0] = rng.gen_range(0..9);
        }
        let sp = (self.stack_top - 0x1000 - 16 * rng.gen_range(0..64u64) - 8) & !0xf | 8;
        r.gpr[4] = sp;
        r.rip = 0;
        r.rflags = 0x202 | (rng.gen::<u64>() & 0x8D5);
        for i in 0..16 {
            r.xmm[i] = self.rand_xmm(&mut rng);
        }
        let mut heap = vec![0u8; HEAP_SIZE as usize];
        match rng.gen_range(0..6) {
            0 => rng.fill(&mut heap[..]),
            4 | 5 => {
                // Words that are mostly pointers into the heap itself, so two-level structures work.
                for c in heap.chunks_exact_mut(8) {
                    let v: u64 = match rng.gen_range(0..4) {
                        0 | 1 => self.heap + rng.gen_range(0..HEAP_SIZE - 64),
                        2 => rng.gen_range(0..64),
                        _ => rng.gen::<u32>() as u64,
                    };
                    c.copy_from_slice(&v.to_le_bytes());
                }
            }
            1 => {
                for c in heap.chunks_exact_mut(4) {
                    c.copy_from_slice(&rng.gen_range(0u32..100).to_le_bytes());
                }
            }
            2 => {
                for _ in 0..(HEAP_SIZE / 16) {
                    let o = rng.gen_range(0..HEAP_SIZE as usize);
                    heap[o] = rng.gen();
                }
            }
            _ => {
                for c in heap.chunks_exact_mut(8) {
                    c.copy_from_slice(&rng.gen_range(-100.0f64..100.0).to_bits().to_le_bytes());
                }
            }
        }
        let mut stack = vec![0u8; STACK_ZONE as usize];
        let so = (sp - (self.stack_top - STACK_ZONE)) as usize;
        stack[so..so + 8].copy_from_slice(&self.sentinel.to_le_bytes());
        for b in &mut stack[so + 8..so + 0x108] {
            *b = rng.gen();
        }
        Input { regs: r, heap, stack }
    }

    fn load_state(&mut self, inp: &Input) -> Result<()> {
        let (h, s) = (self.heap, self.stack_top - STACK_ZONE);
        self.put(h, &inp.heap)?;
        let sentinel = self.sentinel;
        self.put(sentinel, &[0u8; PAGE as usize])?;
        self.put(s, &inp.stack)
    }

    fn ref_run(&mut self, entry: u64, regs: &Regs, limit: usize) -> Result<std::result::Result<Regs, RefFail>> {
        for i in 0..16 {
            ue(self.uc.reg_write(GPR_X[i], regs.gpr[i]), "reg_write")?;
        }
        ue(self.uc.reg_write(X::EFLAGS, regs.rflags), "eflags")?;
        for i in 0..16 {
            ue(self.uc.reg_write_long(X::XMM0 as i32 + i as i32, &regs.xmm[i]), "xmm")?;
        }
        ue(self.uc.reg_write(X::MXCSR, regs.mxcsr & 0xffff_ffff), "mxcsr")?;
        match self.uc.emu_start(entry, self.sentinel, 0, limit) {
            Ok(()) => {}
            Err(_) => return Ok(Err(RefFail::Fault)),
        }
        let pc = ue(self.uc.reg_read(X::RIP), "rip")?;
        if pc != self.sentinel {
            return Ok(Err(RefFail::Limit));
        }
        let mut o = Regs::zero();
        for i in 0..16 {
            o.gpr[i] = ue(self.uc.reg_read(GPR_X[i]), "reg_read")?;
        }
        o.rip = pc;
        o.rflags = ue(self.uc.reg_read(X::EFLAGS), "eflags")?;
        for i in 0..16 {
            let q = ue(self.uc.reg_read_long(X::XMM0 as i32 + i as i32), "xmm")?;
            o.xmm[i].copy_from_slice(&q[..16]);
        }
        o.mxcsr = ue(self.uc.reg_read(X::MXCSR), "mxcsr")?;
        Ok(Ok(o))
    }

    fn take_dirty(&mut self) -> Vec<u64> {
        let mut d = std::mem::take(&mut *self.dirty.borrow_mut());
        d.sort_unstable();
        d.dedup();
        d
    }

    fn restore_pages(&mut self, pages: &[u64]) -> Result<()> {
        for &p in pages {
            let a = p * PAGE;
            if a < self.lo || a >= self.img_hi {
                continue;
            }
            let o = (a - self.lo) as usize;
            let page = self.orig[o..o + PAGE as usize].to_vec();
            ue(self.uc.mem_write(a, &page), "restore")?;
            self.cand[o..o + PAGE as usize].copy_from_slice(&page);
        }
        Ok(())
    }

    fn read_ref(&self, addr: u64, n: usize) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        ue(self.uc.mem_read(addr, &mut v), "mem_read")?;
        Ok(v)
    }

    fn compare(&self, want: &Regs, got: &Regs, dirty: &[u64], diffs: &mut Vec<Diff>) -> Result<()> {
        let hx = |v: u64| format!("{v:#x}");
        for i in 0..16 {
            if want.gpr[i] != got.gpr[i] {
                diffs.push(Diff { loc: GPR[i].into(), tier: gpr_tier(i), expect: hx(want.gpr[i]), got: hx(got.gpr[i]) });
            }
        }
        if want.rip != got.rip {
            diffs.push(Diff { loc: "rip".into(), tier: 1, expect: hx(want.rip), got: hx(got.rip) });
        }
        for i in 0..16 {
            if want.xmm[i] != got.xmm[i] {
                let f = |b: &[u8; 16]| format!("{:032x}", u128::from_le_bytes(*b));
                diffs.push(Diff { loc: format!("xmm{i}"), tier: if i < 2 { 1 } else { 2 }, expect: f(&want.xmm[i]), got: f(&got.xmm[i]) });
            }
        }
        // Control bits only: the lifted code does not model the sticky exception flags.
        if (want.mxcsr ^ got.mxcsr) & 0xFFC0 != 0 {
            diffs.push(Diff { loc: "mxcsr".into(), tier: 1, expect: hx(want.mxcsr), got: hx(got.mxcsr) });
        }
        let mut regions: Vec<(u64, usize)> = vec![(self.heap, HEAP_SIZE as usize), (self.stack_top - STACK_ZONE, STACK_ZONE as usize), (self.sentinel, PAGE as usize)];
        for &p in dirty {
            regions.push((p * PAGE, PAGE as usize));
        }
        for (a, n) in regions {
            let w = self.read_ref(a, n)?;
            let g = &self.cand[(a - self.lo) as usize..][..n];
            if w != g {
                let k = w.iter().zip(g).position(|(x, y)| x != y).unwrap();
                diffs.push(Diff {
                    loc: format!("mem[{:#x}]", a + k as u64),
                    tier: 1,
                    expect: format!("{:02x}", w[k]),
                    got: format!("{:02x}", g[k]),
                });
                break;
            }
        }
        Ok(())
    }

    /// Test one function. Never panics on a candidate difference; an `Err` is a harness failure.
    pub fn test(&mut self, s: &Sel, o: &TestOpts) -> Result<FuncResult> {
        let mut res = FuncResult::new(s);
        let sym = format!("f_{:x}\0", s.entry);
        let f: RawFn = unsafe { *self.lib.get::<RawFn>(sym.as_bytes()).with_context(|| format!("symbol f_{:x}", s.entry))? };
        let unh: *mut u64 = unsafe { *self.lib.get::<*mut u64>(b"rf_unh_count\0").context("rf_unh_count")? };
        let call: unsafe extern "C" fn(RawFn, *mut Regs, *mut Mem) -> i32 = unsafe { *self.lib.get(b"rf_call\0").context("rf_call")? };
        let oob: *mut u64 = unsafe { *self.lib.get::<*mut u64>(b"rf_oob_count\0").context("rf_oob_count")? };
        let mut oob_runs = 0u32;
        let mut ever_dirty: BTreeSet<u64> = BTreeSet::new();
        let mut first_bad: Option<(u32, Vec<Diff>)> = None;
        let mut unhandled = 0u32;
        let mut idx = 0u32;
        let max_attempts = o.inputs * 4;
        while res.runs < o.inputs && idx < max_attempts {
            let inp = self.gen_input(o.seed, s.entry, idx);
            idx += 1;
            if std::env::var_os("RF_TRACE").is_some() {
                eprintln!("input {} of {:#x}: rdi={:#x} rsi={:#x} rdx={:#x} rcx={:#x} rsp={:#x}", idx - 1, s.entry, inp.regs.gpr[7], inp.regs.gpr[6], inp.regs.gpr[2], inp.regs.gpr[1], inp.regs.gpr[4]);
            }
            self.load_state(&inp)?;
            self.take_dirty();
            let want = match self.ref_run(s.entry, &inp.regs, o.limit)? {
                Ok(r) => r,
                Err(why) => {
                    match why {
                        RefFail::Fault => res.skipped_fault += 1,
                        RefFail::Limit => res.skipped_limit += 1,
                    }
                    let d = self.take_dirty();
                    self.restore_pages(&d)?;
                    continue;
                }
            };
            let dirty = self.take_dirty();
            ever_dirty.extend(dirty.iter().copied());
            let mut regs = inp.regs;
            regs.rip = s.entry;
            let mut mem = Mem { base: self.cand.as_mut_ptr(), guest_base: self.lo, size: self.hi - self.lo };
            if std::env::var_os("RF_TRACE").is_some() {
                eprintln!("  ref ok, calling lifted");
            }
            unsafe {
                *unh = 0;
                *oob = 0;
                call(f, &mut regs, &mut mem);
            }
            res.runs += 1;
            if unsafe { *oob } > 0 {
                // The original ran fine but the lifted code left the window (Unicorn drops address bits above 47).
                oob_runs += 1;
                self.restore_pages(&dirty)?;
                continue;
            }
            if unsafe { *unh } > 0 {
                unhandled += 1;
                self.restore_pages(&dirty)?;
                continue;
            }
            let mut diffs = vec![];
            self.compare(&want, &regs, &dirty, &mut diffs)?;
            self.restore_pages(&dirty)?;
            if diffs.iter().any(|d| d.tier == 1) {
                res.bad_t1 += 1;
            } else if !diffs.is_empty() {
                res.bad_t2 += 1;
            }
            if !diffs.is_empty() && (first_bad.is_none() || (diffs.iter().any(|d| d.tier == 1) && first_bad.as_ref().unwrap().1.iter().all(|d| d.tier != 1))) {
                first_bad = Some((idx - 1, diffs));
            }
        }
        if std::env::var_os("RF_CHECK_IMAGE").is_some() {
            let mut v = vec![0u8; self.orig.len()];
            ue(self.uc.mem_read(self.lo, &mut v), "mem_read image")?;
            if let Some(k) = v.iter().zip(&self.orig).position(|(a, b)| a != b) {
                res.note = format!("{} image byte(s) in Unicorn differ from pristine, first at {:#x}", v.iter().zip(&self.orig).filter(|(a, b)| a != b).count(), self.lo + k as u64);
            }
        }
        // Stray writes: image pages the lifted code changed that the original never wrote.
        let strays = self.scan_stray();
        if !strays.is_empty() {
            res.bad_t1 += 1;
            res.diffs.push(Diff {
                loc: format!("mem[{:#x}]", strays[0] * PAGE),
                tier: 1,
                expect: "unchanged".into(),
                got: "written by lifted code only".into(),
            });
            self.restore_pages(&strays)?;
        }
        if let Some((k, diffs)) = first_bad {
            res.suspect = match self.attribute(s, o, k, &diffs) {
                Ok(x) => x,
                Err(e) => {
                    res.note = format!("attribution failed: {e:#}");
                    None
                }
            };
            res.repro = Some((o.seed, k));
            res.diffs.extend(diffs);
        }
        if oob_runs > 0 {
            res.note = format!("{oob_runs} run(s) left the window in the lifted code only; not compared");
            if oob_runs >= 4 && oob_runs * 2 > res.runs {
                res.bad_t1 += 1;
                res.diffs.push(Diff { loc: "mem-oob".into(), tier: 1, expect: "inside the window".into(), got: format!("outside on {oob_runs} of {} runs", res.runs) });
            }
        }
        res.status = if unhandled > 0 && res.bad_t1 + res.bad_t2 == 0 {
            res.note = format!("{unhandled} run(s) reached an unhandled instruction or hook");
            Status::Unhandled
        } else if res.bad_t1 + res.bad_t2 > 0 {
            Status::Mismatch
        } else if res.runs == 0 {
            Status::Untestable
        } else {
            Status::Clean
        };
        Ok(res)
    }

    fn scan_stray(&self) -> Vec<u64> {
        let mut out = vec![];
        // The whole image, not only writable sections: the original (RWX in Unicorn) is allowed to write
        // anywhere, and a write only the lifted code makes would leak into later functions.
        for &(a, b) in &[(self.lo, self.img_hi)] {
            let mut p = a / PAGE;
            while p * PAGE < b {
                let pa = p * PAGE;
                if pa >= self.lo && pa + PAGE <= self.img_hi {
                    let o = (pa - self.lo) as usize;
                    if self.cand[o..o + PAGE as usize] != self.orig[o..o + PAGE as usize] {
                        out.push(p);
                    }
                }
                p += 1;
            }
        }
        out.dedup();
        out
    }

    /// Re-run input `k` in Unicorn with a trace, and find the original instruction that last wrote
    /// the first differing location.
    fn attribute(&mut self, s: &Sel, o: &TestOpts, k: u32, diffs: &[Diff]) -> Result<Option<Suspect>> {
        let Some(first) = diffs.iter().find(|d| d.tier == 1).or(diffs.first()) else { return Ok(None) };
        let inp = self.gen_input(o.seed, s.entry, k);
        self.load_state(&inp)?;
        self.take_dirty();
        let trace: Rc<RefCell<Vec<u64>>> = Rc::new(RefCell::new(vec![]));
        let cur = Rc::new(Cell::new(0u64));
        let writes: Rc<RefCell<Vec<(u64, usize, u64)>>> = Rc::new(RefCell::new(vec![]));
        let (t2, c2) = (trace.clone(), cur.clone());
        let h1 = ue(
            self.uc.add_code_hook(self.lo, self.img_hi - 1, move |_, addr, _| {
                c2.set(addr);
                let mut t = t2.borrow_mut();
                if t.len() < 400_000 {
                    t.push(addr);
                }
            }),
            "code hook",
        )?;
        let (w2, c3) = (writes.clone(), cur.clone());
        let h2 = ue(
            self.uc.add_mem_hook(HookType::MEM_WRITE, self.lo, self.hi - 1, move |_, _, addr, size, _| {
                w2.borrow_mut().push((addr, size, c3.get()));
                true
            }),
            "write hook",
        )?;
        // Blocks translated earlier carry no hooks; drop them before and after the traced run.
        let _ = self.uc.ctl_remove_cache(self.lo, self.img_hi);
        let r = self.ref_run(s.entry, &inp.regs, o.limit);
        let _ = self.uc.ctl_remove_cache(self.lo, self.img_hi);
        let _ = self.uc.remove_hook(h1);
        let _ = self.uc.remove_hook(h2);
        let d = self.take_dirty();
        self.restore_pages(&d)?;
        if !matches!(r, Ok(Ok(_))) {
            return Ok(None);
        }
        let trace = trace.borrow();
        let decode = |ip: u64| -> Option<Instruction> {
            let off = ip.checked_sub(self.lo)? as usize;
            let bytes = self.orig.get(off..(off + 15).min(self.orig.len()))?;
            let mut dec = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
            let i = dec.decode();
            (!i.is_invalid()).then_some(i)
        };
        let suspect_at = |pc: u64, why: String| -> Option<Suspect> {
            let i = decode(pc)?;
            let mut text = String::new();
            IntelFormatter::new().format(&i, &mut text);
            Some(Suspect { addr: pc, mnemonic: format!("{:?}", i.mnemonic()).to_lowercase(), text, why })
        };
        if let Some(a) = first.loc.strip_prefix("mem[").and_then(|x| x.strip_suffix(']')).and_then(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()) {
            let w = writes.borrow();
            return Ok(w.iter().rev().find(|(wa, n, _)| a >= *wa && a < wa + *n as u64).and_then(|(_, _, pc)| suspect_at(*pc, format!("last store to {:#x}", a))));
        }
        if first.loc == "rip" || first.loc == "mxcsr" {
            return Ok(trace.last().and_then(|&pc| suspect_at(pc, format!("last instruction ({})", first.loc))));
        }
        let target = if let Some(i) = GPR.iter().position(|n| *n == first.loc) {
            GPR_I[i].full_register()
        } else if let Some(n) = first.loc.strip_prefix("xmm").and_then(|n| n.parse::<u32>().ok()) {
            (Register::XMM0 + n).full_register()
        } else {
            return Ok(None);
        };
        let mut fac = InstructionInfoFactory::new();
        for &pc in trace.iter().rev() {
            let Some(i) = decode(pc) else { continue };
            let info = fac.info(&i);
            let wrote = info.used_registers().iter().any(|u| {
                u.register().full_register() == target
                    && matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
            });
            if wrote {
                return Ok(suspect_at(pc, format!("last writer of {}", first.loc)));
            }
        }
        Ok(None)
    }
}

/// Expected `GuestRegsX64` layout as (size, xmm, mxcsr, x87, x87_sw, ymmh) byte offsets, from the Rust mirror.
fn mirror_layout() -> [u64; 6] {
    use std::mem::{offset_of, size_of};
    [
        size_of::<Regs>() as u64,
        offset_of!(Regs, xmm) as u64,
        offset_of!(Regs, mxcsr) as u64,
        offset_of!(Regs, x87) as u64,
        offset_of!(Regs, x87_sw) as u64,
        offset_of!(Regs, ymmh) as u64,
    ]
}

/// The built DLL exports `rf_regs_layout` from the lifter's own struct; a mirror that drifted from it
/// lets lifted code write past the Rust `Regs`, so refuse to run.
fn check_regs_layout(lib: &libloading::Library) -> Result<()> {
    let p: *const [u64; 6] = unsafe { *lib.get::<*const [u64; 6]>(b"rf_regs_layout\0").context("rf_regs_layout")? };
    let c = unsafe { *p };
    anyhow::ensure!(c == mirror_layout(), "Regs mirror {:?} != lifter GuestRegsX64 {:?} (size, xmm, mxcsr, x87, x87_sw, ymmh)", mirror_layout(), c);
    Ok(())
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    /// Parse the lifter's generated `GuestRegsX64` typedef and compare the layout with the Rust mirror.
    #[test]
    fn regs_mirror_matches_lifter_struct() {
        let h = recomp_lift::c_backend::runtime_header_x64();
        let start = h.find("typedef struct { uint64_t gpr[16];").expect("GuestRegsX64 typedef");
        let body = &h[start + "typedef struct {".len()..];
        let body = &body[..body.find('}').unwrap()];
        let (mut off, mut offs, mut names) = (0u64, vec![], vec![]);
        for f in body.split(';').map(str::trim).filter(|f| !f.is_empty()) {
            let (ty, rest) = f.split_once(' ').unwrap();
            let sz: u64 = match ty { "uint64_t" => 8, "uint8_t" => 1, t => panic!("type {t}") };
            let (name, n) = match rest.split_once('[') {
                None => (rest, 1),
                Some((n, dims)) => (n, dims.trim_end_matches(']').split("][").map(|d| d.parse::<u64>().unwrap()).product()),
            };
            offs.push(off);
            names.push(name.to_string());
            off += sz * n;
        }
        let at = |n: &str| offs[names.iter().position(|x| x == n).unwrap()];
        assert_eq!(names.first().map(String::as_str), Some("gpr"));
        assert_eq!([off, at("xmm"), at("mxcsr"), at("x87"), at("x87_sw"), at("ymmh")], mirror_layout());
    }
}
