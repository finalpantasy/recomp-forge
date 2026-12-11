//! The runtime object: guest memory, TLS template, import table, heap, files, threads.

use crate::elf::{ElfImage, Tls};
use crate::mem::{align_up, GuestMem};
use crate::regs::*;
use anyhow::Result;
use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Instant;

/// A host function behind an import: reads System V arguments from `Regs`, writes the result.
pub type HostFn = fn(&Arc<Runtime>, &mut Regs);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Real host behavior.
    Forwarded,
    /// Logs, returns 0 (success).
    Stubbed,
    /// Name not known: logs, returns 0, and shows up in the missing report.
    Missing,
}

/// Runs guest code at an address (the lifted-code dispatch table lives behind this).
/// Returns when the guest function returns; the result is in `regs.gpr[RAX]`.
pub trait Dispatch: Send + Sync {
    fn call(&self, rt: &Arc<Runtime>, regs: &mut Regs, target: u64);
}

/// Address pushed as the return address of host-initiated calls.
pub const RETURN_SENTINEL: u64 = 0xFFFF_FFFF_FFFF_F000;
/// Synthetic guest addresses of imports: STUB_BASE + 16 * index.
pub const STUB_BASE: u64 = 0x7ff0_0000_0000;
pub const STUB_SIZE: u64 = 16;

pub struct Import {
    pub name: String,
    pub kind: Kind,
    pub f: HostFn,
}

pub type Resolver = Arc<dyn Fn(&str) -> Option<(Kind, HostFn)> + Send + Sync>;

#[derive(Default)]
pub struct ImportTable {
    pub imports: Vec<Import>,
    /// Consulted before the built-in resolution when a name is first bound.
    pub resolver: Option<Resolver>,
    by_name: HashMap<String, usize>,
}

impl ImportTable {
    /// Guest address for `name`, creating the entry on first use.
    pub fn bind(&mut self, name: &str) -> u64 {
        if let Some(&i) = self.by_name.get(name) {
            return STUB_BASE + i as u64 * STUB_SIZE;
        }
        let (kind, f) = self.resolver.as_ref().and_then(|r| r(name)).unwrap_or_else(|| crate::resolve(name));
        self.imports.push(Import { name: name.to_string(), kind, f });
        let i = self.imports.len() - 1;
        self.by_name.insert(name.to_string(), i);
        STUB_BASE + i as u64 * STUB_SIZE
    }
    pub fn at(&self, addr: u64) -> Option<&Import> {
        if addr < STUB_BASE || (addr - STUB_BASE) % STUB_SIZE != 0 {
            return None;
        }
        self.imports.get(((addr - STUB_BASE) / STUB_SIZE) as usize)
    }
}

/// Guest path -> host path. First matching prefix wins; unmatched paths are refused.
#[derive(Default, Clone)]
pub struct PathMap {
    pub rules: Vec<(String, std::path::PathBuf)>,
    /// Guest prefixes that refuse writes (EACCES).
    pub readonly: Vec<String>,
}

impl PathMap {
    /// "/" and the ancestors of mapped prefixes (/home for /home/ats): they exist but are not host dirs.
    pub fn is_virtual_dir(&self, guest: &str) -> bool {
        let g = guest.trim_end_matches('/');
        g.is_empty() || self.rules.iter().any(|(p, _)| p.len() > g.len() && p.starts_with(g) && p.as_bytes()[g.len()] == b'/')
    }

    pub fn is_readonly(&self, guest: &str) -> bool {
        self.readonly.iter().any(|p| guest == p || guest.strip_prefix(p.as_str()).map_or(false, |r| r.starts_with('/')))
    }

    pub fn map(&self, guest: &str) -> Option<std::path::PathBuf> {
        if let Some((_, home)) = self.rules.iter().find(|(p, _)| p == "/home/ats") {
            if let Some(s) = crate::synth::path(&home.join(".synth"), guest) {
                return Some(s);
            }
        }
        for (prefix, host) in &self.rules {
            if guest == prefix {
                return Some(host.clone());
            }
            let p = prefix.trim_end_matches('/');
            if let Some(rest) = guest.strip_prefix(p) {
                if rest.starts_with('/') && !rest.split('/').any(|c| c == "..") {
                    return Some(host.join(rest.trim_start_matches('/')));
                }
            }
        }
        None
    }
}

pub struct Config {
    pub arena_len: u64,
    pub path_map: PathMap,
    pub main_stack: u64,
    pub thread_stack: u64,
}
impl Default for Config {
    fn default() -> Self {
        Config { arena_len: 1 << 30, path_map: PathMap::default(), main_stack: 8 << 20, thread_stack: 2 << 20 }
    }
}

#[derive(Default)]
pub struct Heap {
    free: HashMap<u32, Vec<u64>>,
}

pub struct Files {
    pub next_fd: i32,
    pub open: HashMap<i32, File>,
}

pub struct Lock {
    pub state: Mutex<(u64, u32)>, // (owner thread block, depth)
    pub cv: Condvar,
    pub kind: u32,
}
pub struct CondVar {
    pub seq: Mutex<u64>,
    pub cv: Condvar,
}

pub struct Runtime {
    pub mem: GuestMem,
    pub tls: Tls,
    pub tls_image: Vec<u8>,
    pub entry: u64,
    pub imports: RwLock<ImportTable>,
    pub dispatch: RwLock<Option<Arc<dyn Dispatch>>>,
    pub heap: Mutex<Heap>,
    pub files: Mutex<Files>,
    pub path_map: PathMap,
    pub log: Mutex<Vec<String>>,
    pub start: Instant,
    pub exit_code: AtomicI64,
    pub next_tid: AtomicU64,
    pub threads: Mutex<HashMap<u64, std::thread::JoinHandle<u64>>>,
    pub locks: Mutex<HashMap<u64, Arc<Lock>>>,
    pub conds: Mutex<HashMap<u64, Arc<CondVar>>>,
    pub keys: Mutex<(u32, HashMap<(u64, u32), u64>)>,
    pub futex: (Mutex<HashMap<u64, u64>>, Condvar),
    pub atexit: Mutex<Vec<(u64, u64)>>,
    pub x: crate::state::Extra,
    pub thread_stack: u64,
    pub main_stack: u64,
}

thread_local! {
    static CUR_IMPORT: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// Import id (index in `ImportTable::imports`) of the host function now running on this thread.
pub fn current_import() -> usize {
    CUR_IMPORT.with(|c| c.get())
}

pub const NO_EXIT: i64 = i64::MIN;
const CANARY: u64 = 0x5eed_c0de_1234_5600;

impl Runtime {
    /// Map the image's PT_LOAD segments at their virtual addresses and build the runtime.
    pub fn new(elf: &ElfImage, file: &[u8], cfg: Config) -> Result<Arc<Runtime>> {
        let (lo, hi) = elf.span();
        let mem = GuestMem::reserve(lo, hi - lo, cfg.arena_len)?;
        for s in &elf.segments {
            let bytes = &file[s.file_off as usize..(s.file_off + s.filesz) as usize];
            anyhow::ensure!(mem.write(s.vaddr, bytes), "segment at {:#x} outside the reservation", s.vaddr);
        }
        let (tls, tls_image) = match &elf.tls {
            Some(t) => (
                t.clone(),
                file[t.file_off as usize..(t.file_off + t.filesz) as usize].to_vec(),
            ),
            None => (Tls { align: 1, ..Default::default() }, Vec::new()),
        };
        Ok(Arc::new(Runtime {
            mem,
            tls,
            tls_image,
            entry: elf.entry,
            imports: RwLock::new(ImportTable::default()),
            dispatch: RwLock::new(None),
            heap: Mutex::new(Heap::default()),
            files: Mutex::new(Files { next_fd: 3, open: HashMap::new() }),
            path_map: cfg.path_map,
            log: Mutex::new(Vec::new()),
            start: Instant::now(),
            exit_code: AtomicI64::new(NO_EXIT),
            next_tid: AtomicU64::new(1000),
            threads: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            conds: Mutex::new(HashMap::new()),
            keys: Mutex::new((1, HashMap::new())),
            futex: (Mutex::new(HashMap::new()), Condvar::new()),
            atexit: Mutex::new(Vec::new()),
            x: Default::default(),
            thread_stack: cfg.thread_stack,
            main_stack: cfg.main_stack,
        }))
    }

    pub fn log(&self, s: impl Into<String>) {
        self.log.lock().unwrap().push(s.into());
    }

    // ---- imports -------------------------------------------------------------------------

    /// Guest address a call to import `name` should target.
    pub fn import_addr(&self, name: &str) -> u64 {
        self.imports.write().unwrap().bind(name)
    }
    /// Write the stub address of `name` into a GOT/IAT slot (u64) of guest memory.
    pub fn bind_got(&self, slot: u64, name: &str) -> bool {
        let a = self.import_addr(name);
        self.mem.write_u64(slot, a)
    }

    /// Install a resolver tried before the built-in one for names bound from now on.
    pub fn set_resolver(&self, r: Resolver) {
        self.imports.write().unwrap().resolver = Some(r);
    }

    pub fn set_dispatch(&self, d: Arc<dyn Dispatch>) {
        *self.dispatch.write().unwrap() = Some(d);
    }

    /// Run `target` as the callee: an import runs its host function; anything else goes to the
    /// guest dispatcher. No return address is pushed or popped (lifted code already did `call`).
    pub fn invoke(self: &Arc<Self>, regs: &mut Regs, target: u64) {
        let hit = {
            let t = self.imports.read().unwrap();
            t.at(target).map(|i| (i.f, i.kind, i.name.clone()))
        };
        if let Some((f, kind, name)) = hit {
            if kind != Kind::Forwarded {
                self.log(format!("{kind:?}: {name}"));
            }
            let id = ((target - STUB_BASE) / STUB_SIZE) as usize;
            CUR_IMPORT.with(|c| c.set(id));
            f(self, regs);
            return;
        }
        let d = self.dispatch.read().unwrap().clone();
        match d {
            Some(d) => d.call(self, regs, target),
            None => {
                self.log(format!("call to {target:#x} with no dispatcher"));
                regs.set_ret(0);
            }
        }
    }

    /// Host-initiated call: pushes the sentinel return address, invokes, pops it.
    /// The caller's rsp is restored, not adjusted: a lifted callee's `ret` already pops the sentinel
    /// while a host import does not, and a `+= 8` after a popping callee walked rsp up 8 bytes per call
    /// (qsort with many comparisons then wrote sentinels over its caller's frame).
    pub fn call(self: &Arc<Self>, regs: &mut Regs, target: u64) -> u64 {
        let sp = regs.gpr[RSP];
        regs.gpr[RSP] = sp - 8;
        self.mem.write_u64(regs.gpr[RSP], RETURN_SENTINEL);
        self.invoke(regs, target);
        regs.gpr[RSP] = sp;
        regs.gpr[RAX]
    }

    // ---- threads, stack, TLS -------------------------------------------------------------

    /// Total bytes of the static TLS area below the thread pointer.
    pub fn tls_below(&self) -> u64 {
        align_up(self.tls.memsz, self.tls.align.max(16))
    }

    /// Build a thread block: PT_TLS template below `tp`, self pointers at `tp+0` and `tp+0x10`,
    /// stack canary at `tp+0x28`. Returns `tp` (the value of fs_base).
    pub fn new_tls_block(&self) -> Option<u64> {
        let below = self.tls_below();
        let align = self.tls.align.max(64);
        let base = self.mem.arena_alloc(below + 0x800 + align, align)?;
        let tp = align_up(base + below, align);
        self.mem.write(tp - below, &self.tls_image);
        self.mem.write_u64(tp, tp);
        self.mem.write_u64(tp + 0x10, tp);
        self.mem.write_u64(tp + 0x28, CANARY);
        Some(tp)
    }

    /// Fresh register file with its own stack and TLS block. `rsp` is 16-byte aligned.
    pub fn new_thread_regs(&self, stack: u64) -> Option<Regs> {
        let lo = self.mem.arena_alloc(stack, 4096)?;
        let mut r = Regs::default();
        r.gpr[RSP] = (lo + stack - 64) & !0xf;
        r.fs_base = self.new_tls_block()?;
        r.rflags = 0x202;
        Some(r)
    }
    pub fn new_main_regs(&self) -> Option<Regs> {
        self.new_thread_regs(self.main_stack)
    }

    /// Address of `%fs:off` (offset as the CPU adds it; negative offsets are TLS variables).
    pub fn fs_addr(&self, regs: &Regs, off: i64) -> u64 {
        regs.fs_base.wrapping_add(off as u64)
    }
    pub fn fs_read64(&self, regs: &Regs, off: i64) -> u64 {
        self.mem.read_u64(self.fs_addr(regs, off))
    }
    pub fn fs_write64(&self, regs: &Regs, off: i64, v: u64) -> bool {
        self.mem.write_u64(self.fs_addr(regs, off), v)
    }
    pub fn fs_read32(&self, regs: &Regs, off: i64) -> u32 {
        self.mem.read_u32(self.fs_addr(regs, off))
    }
    /// General-dynamic TLS lookup for the main executable (module 1): `tp - below + offset`.
    pub fn tls_get_addr(&self, regs: &Regs, offset: u64) -> u64 {
        regs.fs_base - self.tls_below() + offset
    }

    pub fn exited(&self) -> Option<i64> {
        let v = self.exit_code.load(Ordering::SeqCst);
        (v != NO_EXIT).then_some(v)
    }

    // ---- heap ----------------------------------------------------------------------------

    fn class_of(n: u64) -> u32 {
        (n.max(32).next_power_of_two()).trailing_zeros()
    }

    /// malloc: 16-byte header (class, magic), power-of-two size classes, never returned to the OS.
    pub fn heap_alloc(&self, n: u64, align: u64) -> u64 {
        let align = align.max(16);
        let class = Self::class_of(n.checked_add(align + 16).unwrap_or(u64::MAX));
        if class >= 40 {
            return 0;
        }
        let popped = self.heap.lock().unwrap().free.get_mut(&class).and_then(|v| v.pop());
        let reused = popped.is_some();
        let blk = match popped {
            Some(b) => b,
            None => match self.mem.arena_alloc(1u64 << class, align.max(16)) {
                Some(b) => b,
                None => return 0,
            },
        };
        // payload sits at the first `align` boundary that leaves room for the 16-byte header
        let payload = align_up(blk + 16, align);
        if reused {
            // recycled blocks start zeroed, like fresh pages (code that reads uninitialized memory gets the same
            // answer whatever the allocation history was)
            let len = (1u64 << class) - (payload - blk);
            if let Some(p) = self.mem.ptr(payload, len) {
                unsafe { std::ptr::write_bytes(p, 0, len as usize) };
            }
        }
        self.mem.write_u64(payload - 16, blk);
        self.mem.write_u64(payload - 8, class as u64 | 0xA11C_0000_0000);
        payload
    }
    pub fn heap_size(&self, p: u64) -> Option<u64> {
        let tag = self.mem.read_u64(p.checked_sub(8)?);
        if tag >> 32 != 0xA11C {
            return None;
        }
        let class = (tag & 0xffff_ffff) as u32;
        let blk = self.mem.read_u64(p - 16);
        Some((1u64 << class) - (p - blk))
    }
    pub fn heap_free(&self, p: u64) {
        if p == 0 {
            return;
        }
        let tag = self.mem.read_u64(p - 8);
        if tag >> 32 != 0xA11C {
            self.log(format!("free({p:#x}): not a heap block"));
            return;
        }
        let class = (tag & 0xffff_ffff) as u32;
        let blk = self.mem.read_u64(p - 16);
        self.mem.write_u64(p - 8, 0);
        self.heap.lock().unwrap().free.entry(class).or_default().push(blk);
    }
}
