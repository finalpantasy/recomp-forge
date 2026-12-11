//! recomp-rt-linux-bridge: FMOD and Steam imports of a recompiled Linux binary, forwarded to the
//! Windows DLLs the player already has (loaded from the install at run time, never copied).
//!
//! The guest calls an import through a stub address (System V ABI). `register` rebinds the FMOD
//! and Steam import names to thunks here: each thunk reads the System V arguments from `Regs`
//! (integer registers, xmm registers and stack, walked by the row's signature), converts them
//! (guest pointers to host pointers, C++ `bool` to FMOD_BOOL, callbacks to native trampolines),
//! calls the DLL export through the Win64 trampoline and writes the result back.
//!
//! FMOD: the Linux binary uses the C++ API (Itanium names); the DLLs export the C API, so
//! `Class::method` maps to `FMOD5_Class_Method` (Studio: `FMOD_Studio_Class_Method`).
//! Steam: the flat `SteamAPI_*` and `SteamInternal_*` calls; interface pointers are wrapped in a
//! guest-side proxy whose vtable slots forward to the native interface.
mod fmod_rows;
mod slots;
mod steam;
mod steam_if;
mod steam_tables;
pub mod win;

use recomp_rt_linux::regs::*;
use recomp_rt_linux::runtime::{STUB_BASE, STUB_SIZE};
use recomp_rt_linux::{HostFn, Kind, Runtime};
use std::cell::RefCell;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub struct Row {
    pub name: &'static str,
    pub cname: &'static str,
    pub dll: &'static str,
    pub sig: &'static str,
    /// i = 32-bit result, b = bool, v = void.
    pub ret: char,
}

/// Returned to the guest when a row has no export in the DLL (not an FMOD code).
pub const ERR_NO_EXPORT: u64 = 0xFFFF;

pub(crate) fn row(n: usize) -> &'static Row {
    if n < fmod_rows::FMOD_ROWS.len() {
        &fmod_rows::FMOD_ROWS[n]
    } else {
        &steam::STEAM_ROWS[n - fmod_rows::FMOD_ROWS.len()]
    }
}

#[derive(Debug, Default, Clone)]
pub struct LibReport {
    /// Rows whose DLL export was found.
    pub mapped: usize,
    /// Rows bound to a thunk with no DLL export (calls log and return ERR_NO_EXPORT).
    pub stubbed: Vec<String>,
}
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub fmod: LibReport,
    pub steam: LibReport,
    pub dlls: Vec<(String, bool)>,
}

pub(crate) static PROCS: OnceLock<Vec<u64>> = OnceLock::new();
static DLLS: OnceLock<Vec<(String, u64)>> = OnceLock::new();

/// Bind `name` to `f` in the runtime's import table and return the guest stub address.
pub fn bind(rt: &Arc<Runtime>, name: &str, f: HostFn) -> u64 {
    let a = rt.import_addr(name);
    let i = ((a - STUB_BASE) / STUB_SIZE) as usize;
    let mut t = rt.imports.write().unwrap();
    t.imports[i].f = f;
    t.imports[i].kind = Kind::Forwarded;
    a
}

/// Load the three DLLs from `dll_dir` (read-only) and rebind every FMOD and Steam import.
pub fn register(rt: &Arc<Runtime>, dll_dir: &Path) -> Report {
    let mut rep = Report::default();
    let dlls = DLLS.get_or_init(|| {
        ["fmod", "fmodstudio", "steam_api64"]
            .iter()
            .map(|n| (n.to_string(), win::load(&dll_dir.join(format!("{n}.dll")))))
            .collect()
    });
    for (n, h) in dlls {
        rep.dlls.push((n.clone(), *h != 0));
    }
    let module = |d: &str| {
        dlls.iter()
            .find(|(n, _)| n == d || (d == "steam" && n == "steam_api64"))
            .map_or(0, |x| x.1)
    };
    let procs = PROCS.get_or_init(|| {
        (0..slots::N_THUNKS)
            .map(|n| {
                let r = row(n);
                let m = module(if r.dll == "steam_api64" {
                    "steam_api64"
                } else {
                    r.dll
                });
                let mut p = win::proc(m, r.cname);
                if p == 0 && r.cname.starts_with("FMOD5_") {
                    p = win::proc(m, &r.cname.replacen("FMOD5_", "FMOD_", 1));
                }
                p
            })
            .collect()
    });
    for n in 0..slots::N_THUNKS {
        let r = row(n);
        if let Ok(skip) = std::env::var("RECOMP_BRIDGE_SKIP") {
            let steam = r.dll == "steam_api64";
            if (skip == "steam" && steam) || (skip == "fmod" && !steam) {
                continue;
            }
        }
        if std::env::var("RECOMP_BRIDGE_SKIPNAME").map_or(false, |s| s == r.name) {
            continue;
        }
        bind(rt, r.name, slots::THUNKS[n]);
        let lib = if r.dll == "steam_api64" {
            &mut rep.steam
        } else {
            &mut rep.fmod
        };
        // Steam rows that are implemented here (not a straight export call) count as mapped.
        if procs[n] != 0 || steam::is_native(r.name) {
            lib.mapped += 1;
        } else {
            lib.stubbed.push(r.name.to_string());
        }
    }
    steam::bind_slots(rt);
    rep
}

fn hp(rt: &Runtime, v: u64) -> u64 {
    if v != 0 && rt.mem.contains(v, 1) {
        rt.mem.ptr(v, 1).unwrap() as u64
    } else {
        v
    }
}

/// Read System V argument `k` (integer class) from registers, then the stack.
pub(crate) struct ArgWalk {
    ni: usize,
    nf: usize,
    ns: u64,
}
impl ArgWalk {
    pub fn new() -> Self {
        ArgWalk {
            ni: 0,
            nf: 0,
            ns: 0,
        }
    }
    pub fn int(&mut self, rt: &Runtime, r: &Regs) -> u64 {
        if self.ni < 6 {
            self.ni += 1;
            r.gpr[ARG_REGS[self.ni - 1]]
        } else {
            self.ns += 1;
            rt.mem.read_u64(r.rsp() + 8 + 8 * (self.ns - 1))
        }
    }
    pub fn double(&mut self, rt: &Runtime, r: &Regs) -> u64 {
        if self.nf < 8 {
            self.nf += 1;
            r.xmm[self.nf - 1][0]
        } else {
            self.ns += 1;
            rt.mem.read_u64(r.rsp() + 8 + 8 * (self.ns - 1))
        }
    }
    pub fn float(&mut self, rt: &Runtime, r: &Regs) -> u64 {
        if self.nf < 8 {
            self.nf += 1;
            r.xmm[self.nf - 1][0] & 0xffff_ffff
        } else {
            self.ns += 1;
            rt.mem.read_u64(r.rsp() + 8 + 8 * (self.ns - 1)) & 0xffff_ffff
        }
    }
}

pub(crate) fn thunk<const N: usize>(rt: &Arc<Runtime>, r: &mut Regs) {
    let row = row(N);
    if steam::try_special(rt, r, row, N) {
        return;
    }
    let proc = PROCS.get().map_or(0, |p| p[N]);
    if proc == 0 {
        rt.log(format!("bridge: no export for {}", row.cname));
        r.set_ret(ERR_NO_EXPORT);
        return;
    }
    let mut walk = ArgWalk::new();
    let mut win = Vec::with_capacity(row.sig.len());
    let temps = [0i32; 8];
    let mut outs: Vec<(usize, u64)> = Vec::new();
    let mut raw: Vec<u64> = Vec::new();
    for c in row.sig.chars() {
        let mut graw = 0;
        let v = match c {
            'f' => walk.float(rt, r),
            'i' => walk.int(rt, r) & 0xffff_ffff,
            'u' => walk.int(rt, r),
            'b' => ((walk.int(rt, r) & 0xff) != 0) as u64,
            'B' => {
                let g = walk.int(rt, r);
                if g == 0 {
                    0
                } else {
                    let k = outs.len();
                    outs.push((k, g));
                    &temps[k] as *const i32 as u64
                }
            }
            _ => {
                graw = walk.int(rt, r);
                hp(rt, graw)
            }
        };
        raw.push(if c == 'p' { graw } else { v });
        win.push(v);
    }
    // Callback-bearing structs: FMOD_CREATESOUNDEXINFO and FMOD_STUDIO_BANK_INFO.
    let mut keep: Vec<Vec<u8>> = Vec::new();
    match row.cname {
        "FMOD5_System_CreateSound" | "FMOD5_System_CreateStream" => {
            if let Some(b) = translate_struct(rt, raw[3], StructKind::ExInfo) {
                win[3] = b.as_ptr() as u64;
                keep.push(b);
            }
        }
        "FMOD_Studio_System_LoadBankCustom" => {
            if let Some(b) = translate_struct(rt, raw[1], StructKind::BankInfo) {
                win[1] = b.as_ptr() as u64;
                keep.push(b);
            }
        }
        _ => {}
    }
    let (rax, _) = win::call(proc, &win);
    for (k, g) in outs {
        if let Some(p) = rt.mem.ptr(g, 1) {
            unsafe { *p = (temps[k] != 0) as u8 };
        }
    }
    drop(keep);
    r.set_ret(match row.ret {
        'b' => rax & 0xff,
        'v' => 0,
        _ => rax & 0xffff_ffff,
    });
}

#[derive(Clone, Copy)]
enum StructKind {
    ExInfo,
    BankInfo,
}

/// Copy a guest struct, translate its guest pointers and swap guest callbacks for native ones.
fn translate_struct(rt: &Arc<Runtime>, g: u64, kind: StructKind) -> Option<Vec<u8>> {
    if g == 0 {
        return None;
    }
    let size = rt.mem.read_u32(g) as usize;
    let mut b = rt.mem.read_vec(g, size.clamp(4, 1024))?;
    let mut put = |b: &mut Vec<u8>, off: usize, v: u64| {
        if off + 8 <= b.len() {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
    };
    let get = |b: &Vec<u8>, off: usize| -> u64 {
        if off + 8 <= b.len() {
            u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
        } else {
            0
        }
    };
    let cb =
        |b: &mut Vec<u8>, off: usize, k: CbKind, put: &mut dyn FnMut(&mut Vec<u8>, usize, u64)| {
            let t = get(b, off);
            if t != 0 {
                let n = native_cb(rt, t, k);
                put(b, off, n);
            }
        };
    match kind {
        StructKind::ExInfo => {
            for off in [40usize, 80, 88, 184] {
                let v = get(&b, off);
                put(&mut b, off, hp(rt, v));
            }
            cb(&mut b, 56, CbKind::PcmRead, &mut put);
            cb(&mut b, 64, CbKind::Plain, &mut put);
            cb(&mut b, 72, CbKind::Plain, &mut put);
            cb(&mut b, 120, CbKind::FileOpen, &mut put);
            cb(&mut b, 128, CbKind::Plain, &mut put);
            cb(&mut b, 136, CbKind::FileRead, &mut put);
            cb(&mut b, 144, CbKind::Plain, &mut put);
            cb(&mut b, 152, CbKind::Plain, &mut put);
            cb(&mut b, 160, CbKind::Plain, &mut put);
        }
        StructKind::BankInfo => {
            // With userdatalength > 0 FMOD copies the bytes into its own (host) memory and hands the
            // callbacks a pointer to that copy, which guest code cannot read. Keep the bytes in guest
            // memory instead (a copy that outlives the call, like FMOD's) and pass that pointer with
            // length 0, which FMOD forwards to the callbacks unchanged. One small copy per bank load.
            let ud = get(&b, 8);
            let ulen = if b.len() >= 20 { u32::from_le_bytes(b[16..20].try_into().unwrap()) } else { 0 };
            if ud != 0 && ulen > 0 {
                if let Some(bytes) = rt.mem.read_vec(ud, ulen as usize) {
                    let copy = rt.heap_alloc(ulen as u64, 16);
                    if copy != 0 {
                        rt.mem.write(copy, &bytes);
                        put(&mut b, 8, copy);
                        b[16..20].copy_from_slice(&0u32.to_le_bytes());
                    }
                }
            }
            cb(&mut b, 24, CbKind::FileOpen, &mut put);
            cb(&mut b, 32, CbKind::Plain, &mut put);
            cb(&mut b, 40, CbKind::FileRead, &mut put);
            cb(&mut b, 48, CbKind::Plain, &mut put);
        }
    }
    Some(b)
}

// ---- native callbacks that re-enter guest code ---------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CbKind {
    /// Arguments pass through unchanged (handles, ints, userdata).
    Plain,
    /// (const char* name, unsigned* filesize, void** handle, void* userdata)
    FileOpen,
    /// (void* handle, void* buffer, unsigned size, unsigned* bytesread, void* userdata)
    FileRead,
    /// (FMOD_SOUND*, void* data, unsigned len)
    PcmRead,
}

struct CbSlot {
    rt: Arc<Runtime>,
    target: u64,
    kind: CbKind,
}
static CBS: Mutex<Vec<CbSlot>> = Mutex::new(Vec::new());

/// Native (Win64) function pointer that calls guest function `target`; 0 when the pool is full.
pub(crate) fn native_cb(rt: &Arc<Runtime>, target: u64, kind: CbKind) -> u64 {
    let mut v = CBS.lock().unwrap();
    if let Some(i) = v
        .iter()
        .position(|s| Arc::ptr_eq(&s.rt, rt) && s.target == target && s.kind == kind)
    {
        return slots::CB_SLOTS[i] as usize as u64;
    }
    if v.len() >= slots::N_CB {
        rt.log("bridge: native callback pool full");
        return 0;
    }
    v.push(CbSlot {
        rt: rt.clone(),
        target,
        kind,
    });
    slots::CB_SLOTS[v.len() - 1] as usize as u64
}

thread_local! {
    static TREGS: RefCell<Option<(usize, Regs)>> = const { RefCell::new(None) };
}

/// Run guest `target` on the calling host thread with its own guest stack and TLS block.
pub(crate) fn call_guest(rt: &Arc<Runtime>, target: u64, args: &[u64]) -> u64 {
    let id = Arc::as_ptr(rt) as usize;
    let mut regs = TREGS
        .with(|t| t.borrow_mut().take())
        .filter(|(i, _)| *i == id)
        .map(|x| x.1)
        .or_else(|| rt.new_thread_regs(rt.thread_stack))
        .expect("guest arena exhausted");
    for (i, a) in args.iter().enumerate().take(6) {
        regs.gpr[ARG_REGS[i]] = *a;
    }
    let ret = rt.call(&mut regs, target);
    TREGS.with(|t| *t.borrow_mut() = Some((id, regs)));
    ret
}

pub(crate) extern "system" fn cb_entry<const K: usize>(
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
) -> u64 {
    let (rt, target, kind) = {
        let v = CBS.lock().unwrap();
        let s = &v[K];
        (s.rt.clone(), s.target, s.kind)
    };
    let wr = |p: u64, data: &[u8]| unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), p as *mut u8, data.len())
    };
    match kind {
        CbKind::Plain => call_guest(&rt, target, &[a, b, c, d, e]),
        CbKind::FileOpen => {
            let name = unsafe { std::ffi::CStr::from_ptr(a as *const _) }
                .to_bytes_with_nul()
                .to_vec();
            let gname = rt.heap_alloc(name.len() as u64, 16);
            let gtmp = rt.heap_alloc(16, 16);
            rt.mem.write(gname, &name);
            rt.mem.write(gtmp, &[0; 16]);
            let ret = call_guest(&rt, target, &[gname, gtmp, gtmp + 8, d]);
            if b != 0 {
                wr(b, &rt.mem.read_u32(gtmp).to_le_bytes());
            }
            if c != 0 {
                wr(c, &rt.mem.read_u64(gtmp + 8).to_le_bytes());
            }
            rt.heap_free(gname);
            rt.heap_free(gtmp);
            ret & 0xffff_ffff
        }
        CbKind::FileRead => {
            let size = c & 0xffff_ffff;
            let gbuf = rt.heap_alloc(size.max(1), 16);
            let gbr = rt.heap_alloc(8, 16);
            rt.mem.write(gbr, &[0; 8]);
            let ret = call_guest(&rt, target, &[a, gbuf, size, gbr, e]);
            let got = (rt.mem.read_u32(gbr) as u64).min(size);
            if let Some(h) = rt.mem.read_vec(gbuf, got as usize) {
                wr(b, &h);
            }
            if d != 0 {
                wr(d, &(got as u32).to_le_bytes());
            }
            rt.heap_free(gbuf);
            rt.heap_free(gbr);
            ret & 0xffff_ffff
        }
        CbKind::PcmRead => {
            let len = c & 0xffff_ffff;
            let g = rt.heap_alloc(len.max(1), 16);
            let ret = call_guest(&rt, target, &[a, g, len]);
            if let Some(h) = rt.mem.read_vec(g, len as usize) {
                wr(b, &h);
            }
            rt.heap_free(g);
            ret & 0xffff_ffff
        }
    }
}

pub(crate) fn steam_slot<const K: usize>(rt: &Arc<Runtime>, r: &mut Regs) {
    steam::slot(rt, r, K)
}

#[cfg(test)]
mod tests;
