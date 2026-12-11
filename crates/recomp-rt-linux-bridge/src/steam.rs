//! Steam flat API. Straight calls (`SteamAPI_Init*`, `IsSteamRunning`, `RunCallbacks`, ...) go
//! through the generic thunk. The calls that carry C++ objects are handled here:
//! callbacks (`CCallbackBase` objects built by the guest) get a native proxy with an MSVC vtable
//! that re-enters guest code; interface pointers returned to the guest are wrapped in a
//! guest-side proxy whose vtable slots forward to the native interface.
use crate::{bind, call_guest, hp, win, Row, PROCS};
use recomp_rt_linux::regs::*;
use recomp_rt_linux::{Regs, Runtime};
use std::sync::{Arc, Mutex};

macro_rules! s {
    ($n:expr, $sig:expr, $ret:expr) => {
        Row {
            name: $n,
            cname: $n,
            dll: "steam_api64",
            sig: $sig,
            ret: $ret,
        }
    };
}

pub static STEAM_ROWS: [Row; 14] = [
    s!("SteamAPI_GetHSteamUser", "", 'i'),
    s!("SteamAPI_InitSafe", "", 'b'),
    s!("SteamAPI_IsSteamRunning", "", 'b'),
    s!("SteamAPI_RestartAppIfNecessary", "i", 'b'),
    s!("SteamAPI_RunCallbacks", "", 'v'),
    s!("SteamAPI_Shutdown", "", 'v'),
    s!("SteamAPI_RegisterCallback", "pi", 'v'),
    s!("SteamAPI_UnregisterCallback", "p", 'v'),
    s!("SteamAPI_RegisterCallResult", "pu", 'v'),
    s!("SteamAPI_UnregisterCallResult", "pu", 'v'),
    s!("SteamInternal_ContextInit", "p", 'u'),
    s!("SteamInternal_CreateInterface", "p", 'u'),
    s!("SteamInternal_FindOrCreateGameServerInterface", "ip", 'u'),
    s!("SteamInternal_FindOrCreateUserInterface", "ip", 'u'),
];

pub fn is_native(name: &str) -> bool {
    matches!(
        name,
        "SteamInternal_ContextInit"
            | "SteamAPI_RegisterCallback"
            | "SteamAPI_UnregisterCallback"
            | "SteamAPI_RegisterCallResult"
            | "SteamAPI_UnregisterCallResult"
    ) || name.contains("Interface")
}

// ---- callback proxies ------------------------------------------------------------------------

/// Native stand-in for a guest `CCallbackBase` (vptr, u8 flags, i32 callback id).
#[repr(C)]
struct Proxy {
    vt: *const Vt,
    flags: u8,
    pad: [u8; 3],
    icb: i32,
    guest: u64,
    rt: Arc<Runtime>,
}

// MSVC lays overloaded virtuals out in reverse declaration order:
// [Run(pv, bIOFailure, hCall), Run(pv), GetCallbackSizeBytes].
#[repr(C)]
struct Vt([*const (); 3]);
unsafe impl Sync for Vt {}
static VT: Vt = Vt([
    run_cr as *const (),
    run_cb as *const (),
    size_cb as *const (),
]);

static PROXIES: Mutex<Vec<(u64, bool, usize)>> = Mutex::new(Vec::new());

fn guest_slot(p: &Proxy, i: u64) -> u64 {
    let vt = p.rt.mem.read_u64(p.guest);
    p.rt.mem.read_u64(vt + 8 * i)
}

// Itanium vtable of the guest object: [Run(pv), Run(pv, bool, call), GetCallbackSizeBytes].
extern "system" fn size_cb(this: *mut Proxy) -> i32 {
    let p = unsafe { &*this };
    call_guest(&p.rt, guest_slot(p, 2), &[p.guest]) as i32
}

fn run_guest(this: *mut Proxy, slot: u64, pv: u64, extra: &[u64]) {
    let p = unsafe { &*this };
    let n = size_cb(this).max(1) as u64;
    let g = p.rt.heap_alloc(n, 16);
    if let Some(dst) = p.rt.mem.ptr(g, n) {
        unsafe { std::ptr::copy_nonoverlapping(pv as *const u8, dst, n as usize) };
    }
    let mut args = vec![p.guest, g];
    args.extend_from_slice(extra);
    call_guest(&p.rt, guest_slot(p, slot), &args);
    p.rt.heap_free(g);
}

extern "system" fn run_cb(this: *mut Proxy, pv: u64) {
    run_guest(this, 0, pv, &[]);
}
extern "system" fn run_cr(this: *mut Proxy, pv: u64, io_failure: u64, call: u64) {
    run_guest(this, 1, pv, &[io_failure & 0xff, call]);
}

fn proxy_for(rt: &Arc<Runtime>, guest: u64, cr: bool, make: bool) -> Option<*mut Proxy> {
    let mut v = PROXIES.lock().unwrap();
    if let Some(e) = v.iter().find(|e| e.0 == guest && e.1 == cr) {
        return Some(e.2 as *mut Proxy);
    }
    if !make {
        return None;
    }
    let p = Box::into_raw(Box::new(Proxy {
        vt: &VT,
        flags: 0,
        pad: [0; 3],
        icb: 0,
        guest,
        rt: rt.clone(),
    }));
    v.push((guest, cr, p as usize));
    Some(p)
}

fn sync_to_guest(rt: &Runtime, p: *mut Proxy) {
    let p = unsafe { &*p };
    rt.mem.write(p.guest + 8, &[p.flags]);
    rt.mem.write_u32(p.guest + 12, p.icb as u32);
}

// ---- interface proxies -------------------------------------------------------------------------

static WRAPPED: Mutex<Vec<(usize, u64, u64, u64)>> = Mutex::new(Vec::new());

pub(crate) fn wrap(rt: &Arc<Runtime>, native: u64, version: u64) -> u64 {
    if native == 0 {
        return 0;
    }
    let id = Arc::as_ptr(rt) as usize;
    if let Some(e) = WRAPPED
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.0 == id && e.1 == native && e.3 == version)
    {
        return e.2;
    }
    let obj = rt.heap_alloc(32, 16);
    let vt = rt.heap_alloc(8 * crate::slots::N_ST as u64, 16);
    for k in 0..crate::slots::N_ST {
        rt.mem.write_u64(
            vt + 8 * k as u64,
            rt.import_addr(&format!("recomp_bridge_steam_slot_{k}")),
        );
    }
    rt.mem.write_u64(obj, vt);
    rt.mem.write_u64(obj + 8, native);
    rt.mem.write_u64(obj + 16, version);
    WRAPPED.lock().unwrap().push((id, native, obj, version));
    obj
}

pub fn bind_slots(rt: &Arc<Runtime>) {
    for k in 0..crate::slots::N_ST {
        bind(
            rt,
            &format!("recomp_bridge_steam_slot_{k}"),
            crate::slots::ST_SLOTS[k],
        );
    }
}

/// Guest called slot `k` of a wrapped interface. Argument types are not known per method, so up
/// to 5 integer-class arguments after `this` and 4 stack slots are forwarded as 64-bit values;
/// guest pointers are translated, floats are not forwarded (see the report).
pub fn slot(rt: &Arc<Runtime>, r: &mut Regs, k: usize) {
    // Itanium passes the hidden return pointer of a struct return before `this`.
    let id = Arc::as_ptr(rt) as usize;
    let this = {
        let w = WRAPPED.lock().unwrap();
        if w.iter().any(|e| e.0 == id && e.2 == r.gpr[RDI]) {
            r.gpr[RDI]
        } else {
            r.gpr[RSI]
        }
    };
    let native = rt.mem.read_u64(this + 8);
    let t = rt.mem.read_u64(this + 16);
    if t != u64::MAX && crate::steam_if::forward(rt, r, t as usize, k) {
        return;
    }
    let (nvt, f);
    unsafe {
        nvt = *(native as *const u64);
        f = *((nvt + 8 * k as u64) as *const u64);
    }
    let mut a = vec![native];
    for i in 1..6 {
        a.push(hp(rt, r.gpr[ARG_REGS[i]]));
    }
    for s in 0..4 {
        a.push(hp(rt, rt.mem.read_u64(r.rsp() + 8 + 8 * s)));
    }
    r.set_ret(win::call(f, &a).0);
}

/// Handle the rows that are not a straight export call. Returns false for the generic path.
pub fn try_special(rt: &Arc<Runtime>, r: &mut Regs, row: &Row, n: usize) -> bool {
    if !is_native(row.name) {
        return false;
    }
    let proc = PROCS.get().and_then(|p| p.get(n).copied()).unwrap_or(0);
    let (a0, a1) = (r.gpr[RDI], r.gpr[RSI]);
    match row.name {
        "SteamInternal_ContextInit" => {
            if rt.mem.read_u64(a0 + 8) == 0 {
                rt.mem.write_u64(a0 + 8, 1);
                call_guest(rt, rt.mem.read_u64(a0), &[a0 + 16]);
            }
            r.set_ret(a0 + 16);
        }
        "SteamInternal_CreateInterface" => {
            let nat = if proc == 0 {
                0
            } else {
                win::call(proc, &[hp(rt, a0)]).0
            };
            r.set_ret(wrap(rt, nat, version_of(rt, a0)));
        }
        "SteamInternal_FindOrCreateGameServerInterface"
        | "SteamInternal_FindOrCreateUserInterface" => {
            let nat = if proc == 0 {
                0
            } else {
                win::call(proc, &[a0 & 0xffff_ffff, hp(rt, a1)]).0
            };
            r.set_ret(wrap(rt, nat, version_of(rt, a1)));
        }
        "SteamAPI_RegisterCallback" | "SteamAPI_RegisterCallResult" => {
            let cr = row.name.ends_with("Result");
            let p = proxy_for(rt, a0, cr, true).unwrap();
            if proc != 0 {
                let arg = if cr { a1 } else { a1 & 0xffff_ffff };
                win::call(proc, &[p as u64, arg]);
                sync_to_guest(rt, p);
            }
            r.set_ret(0);
        }
        _ => {
            let cr = row.name.ends_with("Result");
            if let Some(p) = proxy_for(rt, a0, cr, false) {
                if proc != 0 {
                    win::call(proc, &[p as u64, a1]);
                    sync_to_guest(rt, p);
                }
                PROXIES
                    .lock()
                    .unwrap()
                    .retain(|e| !(e.0 == a0 && e.1 == cr));
                drop(unsafe { Box::from_raw(p) });
            }
            r.set_ret(0);
        }
    }
    true
}

/// Method table index for the interface version string the guest passed (u64::MAX: unknown, the
/// proxy then forwards integer-class arguments only).
pub(crate) fn version_of(rt: &Runtime, guest_str: u64) -> u64 {
    let s = rt.mem.cstr(guest_str).unwrap_or_default();
    crate::steam_if::lookup(&String::from_utf8_lossy(&s)).map_or(u64::MAX, |i| i as u64)
}
