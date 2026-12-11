//! Steam C++ interface proxies. Method tables (steam_tables.rs, generated from the public
//! Steamworks SDK headers isteamuser.h, isteamutils.h, isteamfriends.h, isteamapps.h,
//! isteamuserstats.h and isteamremotestorage.h) list every virtual method in declaration order.
//! The guest (Itanium ABI) calls slot k = declaration order. The native DLL (MSVC ABI) has the same
//! methods, except that overloads of one name are grouped at the first overload's position in
//! reverse declaration order; `M::msvc` is that slot. These interfaces have no virtual
//! destructors (Itanium would add two slots, MSVC one), so no other shift exists.
use crate::{hp, win, ArgWalk};
use recomp_rt_linux::regs::*;
use recomp_rt_linux::{Regs, Runtime};
use std::sync::{Arc, Mutex};

/// One virtual method. `sig` classes after `this`: i = 32-bit int/enum, l = 64-bit int
/// (CSteamID, handles), b = bool, p = pointer (guest to native), f = float, d = double,
/// h = the guest warning-message hook (passed through a host trampoline), H = any other guest function pointer (not supported, passed as null). `ret`: v i l b f d, I = interface pointer from a GetISteamXxx getter (wrapped by the version string argument), T = struct returned through a hidden pointer, P = other native pointer (returned as null), x = virtual destructor (never forwarded), c = `const char *`
/// (copied into guest memory), S = CSteamID/CGameID (hidden return pointer on the MSVC side).
pub struct M {
    pub name: &'static str,
    pub flat: &'static str,
    pub msvc: u16,
    pub sig: &'static str,
    pub ret: char,
}

pub struct Iface {
    pub class: &'static str,
    pub version: &'static str,
    pub methods: &'static [M],
}

pub fn lookup(version: &str) -> Option<usize> {
    crate::steam_tables::ALL
        .iter()
        .position(|t| t.version == version)
}

impl Iface {
    /// Itanium slot of the method with this name or flat name.
    pub fn index(&self, name: &str) -> Option<usize> {
        self.methods
            .iter()
            .position(|m| m.flat == name || m.name == name)
    }
}

/// (runtime id, native pointer, guest buffer, capacity)
static STRINGS: Mutex<Vec<(usize, u64, u64, u64)>> = Mutex::new(Vec::new());

/// Copy a native C string into guest memory (one cached buffer per native pointer).
fn guest_cstr(rt: &Arc<Runtime>, nat: u64) -> u64 {
    if nat == 0 {
        return 0;
    }
    let s = unsafe { std::ffi::CStr::from_ptr(nat as *const std::ffi::c_char) }
        .to_bytes_with_nul()
        .to_vec();
    let id = Arc::as_ptr(rt) as usize;
    let mut v = STRINGS.lock().unwrap();
    if let Some(i) = v.iter().position(|e| e.0 == id && e.1 == nat) {
        if v[i].3 >= s.len() as u64 {
            rt.mem.write(v[i].2, &s);
            return v[i].2;
        }
        rt.heap_free(v[i].2);
        v.remove(i);
    }
    let cap = (s.len() as u64 + 31) & !15;
    let g = rt.heap_alloc(cap, 16);
    rt.mem.write(g, &s);
    v.push((id, nat, g, cap));
    g
}

/// Forward guest call of Itanium slot `k` of interface table `t` to the native MSVC slot.
/// Returns false when the table has no such method.
pub fn forward(rt: &Arc<Runtime>, r: &mut Regs, t: usize, k: usize) -> bool {
    let tbl = crate::steam_tables::ALL[t];
    let Some(m) = tbl.methods.get(k) else {
        return false;
    };
    if m.ret == 'x' {
        return false; // destructors are never forwarded
    }
    // Itanium passes the hidden return pointer of a struct return first, then `this`.
    let this_reg = if m.ret == 'T' { RSI } else { RDI };
    let native = rt.mem.read_u64(r.gpr[this_reg] + 8);
    let f = unsafe { *((*(native as *const u64) + 8 * m.msvc as u64) as *const u64) };
    let mut walk = ArgWalk::new();
    let mut sret_g = 0u64;
    if m.ret == 'T' {
        sret_g = walk.int(rt, r);
    }
    walk.int(rt, r); // `this`
                     // MSVC returns CSteamID/CGameID (8-byte classes with constructors) through a hidden pointer
                     // that follows `this` (rcx = this, rdx = return slot, as the DLL's own flat wrappers do);
                     // Itanium returns them in rax. Larger structs use a hidden pointer in both ABIs: the native
                     // side writes straight into the guest buffer.
    let mut sret = 0u64;
    let mut a = match m.ret {
        'S' => vec![native, &mut sret as *mut u64 as u64],
        'T' => vec![native, hp(rt, sret_g)],
        _ => vec![native],
    };
    let mut last_ptr = 0u64;
    for c in m.sig.chars() {
        a.push(match c {
            'i' => walk.int(rt, r) & 0xffff_ffff,
            'l' => walk.int(rt, r),
            'b' => ((walk.int(rt, r) & 0xff) != 0) as u64,
            'f' => walk.float(rt, r),
            'd' => walk.double(rt, r),
            'h' => {
                let g = walk.int(rt, r);
                set_warning_hook(rt, g)
            }
            'H' => {
                walk.int(rt, r); // other guest function pointers are not supported: passed as null
                0
            }
            _ => {
                last_ptr = walk.int(rt, r);
                hp(rt, last_ptr)
            }
        });
    }
    let (rax, xmm) = win::call(f, &a);
    match m.ret {
        'v' => r.set_ret(0),
        'b' => r.set_ret(rax & 0xff),
        'i' => r.set_ret(rax & 0xffff_ffff),
        'l' => r.set_ret(rax),
        'S' => r.set_ret(sret),
        'T' => r.set_ret(sret_g),
        // interface getters (ISteamClient::GetISteamXxx): wrap by the version string argument
        'I' => {
            let v = crate::steam::version_of(rt, last_ptr);
            r.set_ret(crate::steam::wrap(rt, rax, v))
        }
        // a native pointer the guest cannot dereference
        'P' => {
            rt.log(format!(
                "bridge: {}::{} returns a native pointer; returned null",
                tbl.class, m.name
            ));
            r.set_ret(0)
        }
        'c' => {
            let g = guest_cstr(rt, rax);
            r.set_ret(g)
        }
        'f' => {
            r.xmm[0][0] = xmm & 0xffff_ffff;
            r.set_ret(0)
        }
        _ => {
            r.xmm[0][0] = xmm;
            r.set_ret(0)
        }
    }
    true
}

/// The guest's warning-message hook (`void hook(int severity, const char *message)`), called
/// from native threads through `warning_trampoline`.
static WARNING_HOOK: Mutex<Option<(Arc<Runtime>, u64)>> = Mutex::new(None);

/// Native (MSVC x64) entry the Steam DLL calls; runs the guest hook with the message copied into
/// guest memory.
extern "system" fn warning_trampoline(severity: i32, msg: *const std::ffi::c_char) {
    let Some((rt, f)) = WARNING_HOOK.lock().unwrap().clone() else {
        return;
    };
    let s = if msg.is_null() {
        b"\0".to_vec()
    } else {
        unsafe { std::ffi::CStr::from_ptr(msg) }
            .to_bytes_with_nul()
            .to_vec()
    };
    let g = rt.heap_alloc(s.len() as u64, 16);
    rt.mem.write(g, &s);
    crate::call_guest(&rt, f, &[severity as u32 as u64, g]);
    rt.heap_free(g);
}

/// Install (or clear, for 0) the guest hook and return the native function pointer to hand to Steam.
fn set_warning_hook(rt: &Arc<Runtime>, guest_fn: u64) -> u64 {
    let mut h = WARNING_HOOK.lock().unwrap();
    if guest_fn == 0 {
        *h = None;
        return 0;
    }
    *h = Some((rt.clone(), guest_fn));
    warning_trampoline as extern "system" fn(i32, *const std::ffi::c_char) as usize as u64
}

/// Test hook: the native trampoline for the warning hook of `rt`'s guest function.
#[cfg(test)]
pub fn warning_hook_for_test(rt: &Arc<Runtime>, guest_fn: u64) -> u64 {
    set_warning_hook(rt, guest_fn)
}
