//! Exceptions in a recompiled PE: C++ throw and catch, `__try/__except/__finally`, setjmp/longjmp.
//!
//! The guest stack is the thread's real stack and every guest frame on it is a faithful x64 frame,
//! so the OS unwinder can walk it when it knows the guest's `.pdata` (registered here with
//! `RtlAddFunctionTable`). The lifted code itself runs on a separate lift stack, so two things make
//! this work:
//!
//! 1. `rfp_host_call` lays out the frame of a host call so that the unwinder sees the guest call
//!    site as its caller (unwind data for it is registered here, `HC`): the guest's callee-saved
//!    registers and xmm6-15 are loaded for the call and saved where its unwind codes find them.
//!    `RaiseException`, `RtlUnwindEx`, `_Unwind_RaiseException` in a host libunwind and the handlers
//!    they call then run unmodified over the guest's frames. Handlers, filters and termination
//!    funclets are lifted functions entered through their patched entry points.
//! 2. When the unwinder finally jumps to a landing pad, that address (found statically from the
//!    exception tables, `pe::Pads`) holds an `int3`: the vectored handler catches it, works out
//!    which lifted C frame belongs to the guest function that owns the pad (both chains are walked
//!    with the OS unwinder and aligned from their common bottom), discards the C frames below it
//!    and continues in the lifted pad function (a function the lifter was told to start at the
//!    pad address) on that C frame's own callee-saved registers, so that when the pad function
//!    returns, the owner's caller continues as if the owner had returned.
//!
//! Needs the lifted code built without inlining and without sibling-call optimization (every guest
//! call is then exactly one lifted C frame). An exception that unwinds through a host callback (a
//! guest function called by host code) cannot land in a frame beyond that boundary.
use crate::rt::{self, CRegs};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::OnceLock;

#[link(name = "kernel32")]
extern "system" {
    fn RtlAddFunctionTable(table: *const c_void, count: u32, base: u64) -> u8;
    fn RtlLookupFunctionEntry(pc: u64, base: *mut u64, hist: *mut c_void) -> *const u32;
    fn RtlVirtualUnwind(kind: u32, base: u64, pc: u64, fe: *const u32, ctx: *mut Context, hd: *mut *mut c_void, frame: *mut u64, ptrs: *mut c_void) -> *mut c_void;
    fn RtlRestoreContext(ctx: *const Context, rec: *const c_void) -> !;
}

pub const CTX_FULL: u32 = 0x10_000B;

/// An x64 CONTEXT.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct Context(pub [u8; 1232]);

impl Context {
    pub fn zeroed() -> Context {
        let mut c = Context([0; 1232]);
        c.set32(0x30, CTX_FULL);
        c.set32(0x34, 0x1f80);
        c.set32(0x44, 0x202);
        c
    }
    pub fn get(&self, o: usize) -> u64 {
        u64::from_le_bytes(self.0[o..o + 8].try_into().unwrap())
    }
    pub fn set(&mut self, o: usize, v: u64) {
        self.0[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    pub fn set32(&mut self, o: usize, v: u32) {
        self.0[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    pub fn gpr(&self, i: usize) -> u64 {
        self.get(0x78 + 8 * i)
    }
    pub fn set_gpr(&mut self, i: usize, v: u64) {
        self.set(0x78 + 8 * i, v)
    }
    pub fn rip(&self) -> u64 {
        self.get(0xF8)
    }
    pub fn set_rip(&mut self, v: u64) {
        self.set(0xF8, v)
    }
    pub fn rsp(&self) -> u64 {
        self.get(0x98)
    }
    pub fn xmm(&self, i: usize) -> [u8; 16] {
        self.0[0x1A0 + 16 * i..0x1A0 + 16 * i + 16].try_into().unwrap()
    }
    pub fn set_xmm(&mut self, i: usize, v: [u8; 16]) {
        self.0[0x1A0 + 16 * i..0x1A0 + 16 * i + 16].copy_from_slice(&v);
    }
}

pub struct Eh {
    /// guest code ranges
    pub exec: Vec<(u64, u64)>,
    /// landing pads (each holds an int3 in the image)
    pub pads: HashSet<u64>,
    /// lifted C function address -> guest address
    pub cfn: HashMap<u64, u64>,
}

static EH: OnceLock<Eh> = OnceLock::new();

pub fn state() -> Option<&'static Eh> {
    EH.get()
}

/// Register the guest's `.pdata` with the OS unwinder. The unwind data of `rfp_host_call` and `rfp_land` is in this
/// executable's own `.pdata` (the `.seh_*` directives next to their code in rt.rs): the OS only consults dynamic
/// function tables for addresses that are not inside a loaded image.
pub unsafe fn register_tables(pdata: Option<(u64, u32)>, image_base: u64) {
    if let Some((p, n)) = pdata {
        RtlAddFunctionTable(p as *const c_void, n, image_base);
    }
}

/// `cfn`: (lifted C function, guest address) pairs; each is keyed to the begin of the `.pdata` function that contains its
/// guest address, so a landing-pad function counts as the guest function that owns the pad.
pub fn init(exec: Vec<(u64, u64)>, pads: HashSet<u64>, cfn: Vec<(u64, u64)>) {
    let mut map = HashMap::new();
    for (c, g) in cfn {
        let mut base = 0u64;
        let fe = unsafe { RtlLookupFunctionEntry(g, &mut base, std::ptr::null_mut()) };
        let owner = if fe.is_null() { g } else { base + unsafe { *fe } as u64 };
        map.insert(c, owner);
    }
    let _ = EH.set(Eh { exec, pads, cfn: map });
}

fn in_guest(eh: &Eh, a: u64) -> bool {
    eh.exec.iter().any(|&(s, e)| a >= s && a < e)
}

/// Unwind one frame of `ctx`; the begin address of the function that was unwound, or None at the end.
unsafe fn unwind_one(ctx: &mut Context) -> Option<u64> {
    let pc = ctx.rip();
    let mut base = 0u64;
    let fe = RtlLookupFunctionEntry(pc, &mut base, std::ptr::null_mut());
    if fe.is_null() {
        return None;
    }
    let begin = base + *fe as u64;
    let (mut hd, mut frame) = (std::ptr::null_mut(), 0u64);
    RtlVirtualUnwind(0, base, pc, fe, ctx, &mut hd, &mut frame, std::ptr::null_mut());
    Some(begin)
}

/// The lifted C frames above `ctx`, innermost first: (guest function, the context a return from
/// that frame resumes).
unsafe fn c_chain(eh: &Eh, mut ctx: Context) -> Vec<(u64, Context)> {
    let mut out = Vec::new();
    for _ in 0..100_000 {
        let Some(begin) = unwind_one(&mut ctx) else { break };
        if let Some(&g) = eh.cfn.get(&begin) {
            out.push((g, ctx.clone()));
        }
        if ctx.rip() == 0 {
            break;
        }
    }
    out
}

/// The C context at the call into `rfp_host_call` that `rec` describes.
unsafe fn record_ctx(rec: u64) -> Context {
    let rd = |a: u64| *(a as *const u64);
    let entry_rsp = rd(rec + 32);
    let mut c = Context::zeroed();
    c.set_rip(rd(entry_rsp));
    c.set(0x98, entry_rsp + 8);
    // rbp rbx rsi rdi r12 r13 r14 r15 were pushed in this order
    for (k, i) in [5usize, 3, 6, 7, 12, 13, 14, 15].iter().enumerate() {
        c.set_gpr(*i, rd(entry_rsp - 8 * (k as u64 + 1)));
    }
    for i in 6..16 {
        let mut v = [0u8; 16];
        std::ptr::copy_nonoverlapping((rec + 48 + 16 * (i as u64 - 6)) as *const u8, v.as_mut_ptr(), 16);
        c.set_xmm(i, v);
    }
    c
}

/// Guest frames at and above `ctx`: the begin of the function `ctx` is in, then the functions of the frames above
/// it, innermost first.
unsafe fn guest_chain(eh: &Eh, ctx: &Context) -> Option<(u64, Vec<u64>)> {
    let mut c = ctx.clone();
    let first = unwind_one(&mut c)?;
    let mut above = Vec::new();
    while in_guest(eh, c.rip()) {
        let Some(b) = unwind_one(&mut c) else { break };
        above.push(b);
        if above.len() > 100_000 {
            return None;
        }
    }
    Some((first, above))
}

/// Leave the guest function that owns `pad` for the lifted function at `pad`: `ctx` is the register
/// state at the pad (what the unwinder restored). Returns the context to continue with (rip = `rfp_land`).
pub unsafe fn land(ctx: &Context, pad: u64, cur: Option<(Context, u64)>) -> Result<Context, String> {
    let eh = state().ok_or("no exception state")?;
    let (owner, above_fns) = guest_chain(eh, ctx).ok_or("cannot walk the guest frames at the landing pad")?;
    let th = rt::rfp_th();
    let mut rec = (*th).hc;
    let mut tried = 0;
    let mut seen: Vec<String> = Vec::new();
    let mut cur = cur;
    while rec != 0 || cur.is_some() {
        let (start, regs, rec_now) = match cur.take() {
            Some((c, r)) => (c, r, 0),
            None => (record_ctx(rec), *((rec + 16) as *const u64), rec),
        };
        let chain = c_chain(eh, start);
        tried += 1;
        seen.push(format!("[{}]", chain.iter().take(6).map(|c| format!("{:#x}", c.0)).collect::<Vec<_>>().join(",")));
        // Lifted frames and guest frames pair up from the outermost end, except that a guest tail jump (an import
        // thunk, mainCRTStartup jumping to __tmainCRTStartup) leaves a lifted frame with no guest frame: skip those.
        let mut want = above_fns.iter().rev().copied().chain(std::iter::once(owner));
        let mut next = want.next();
        let mut found = None;
        for k in (0..chain.len()).rev() {
            if Some(chain[k].0) == next {
                next = want.next();
                if next.is_none() {
                    found = Some(k);
                    break;
                }
            }
        }
        if let Some(k) = found {
            let (_, resume) = &chain[k];
            {
                let r = &mut *(regs as *mut CRegs);
                for i in 0..16 {
                    r.gpr[i] = ctx.gpr(i);
                }
                for i in 0..16 {
                    let x = ctx.xmm(i);
                    r.xmm[i] = [u64::from_le_bytes(x[..8].try_into().unwrap()), u64::from_le_bytes(x[8..].try_into().unwrap())];
                }
                r.rip = pad;
                r.rflags = 0x202;
                (*th).land_regs = regs;
                (*th).land_pad = pad;
                                if rec_now != 0 {
                    (*th).lift_sp = *(rec_now as *const u64);
                    (*th).hc = *((rec_now + 8) as *const u64);
                }
                let mut out = ctx.clone();
                out.set_rip(rt::rfp_land as *const () as u64);
                out.set(0x98, resume.rsp() - 8);
                for i in [3usize, 5, 6, 7, 12, 13, 14, 15] {
                    out.set_gpr(i, resume.gpr(i));
                }
                for i in 6..16 {
                    out.set_xmm(i, resume.xmm(i));
                }
                return Ok(out);
            }
        }
        if rec_now != 0 {
            rec = *((rec + 8) as *const u64);
        }
    }
    Err(format!("no lifted frame for the function {owner:#x} that owns pad {pad:#x} ({} guest frames above it; {tried} host-call records tried: {}): the exception crosses a host callback, or the code was built with inlining", above_fns.len(), seen.join(" ")))
}

pub unsafe fn restore(c: &Context) -> ! {
    RtlRestoreContext(c, std::ptr::null())
}

/// The frames the OS unwinder finds from `ctx` (for RECOMP_PE_LOG_EXC).
pub unsafe fn debug_chain(ctx: &Context) -> String {
    let mut c = ctx.clone();
    let mut out = String::new();
    for _ in 0..40 {
        let pc = c.rip();
        match unwind_one(&mut c) {
            Some(b) => out.push_str(&format!(" {pc:#x}(fn {b:#x} rsp {:#x})", c.rsp())),
            None => {
                out.push_str(&format!(" {pc:#x}(no unwind data)"));
                break;
            }
        }
    }
    out
}
