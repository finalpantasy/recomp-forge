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
/// h = guest function pointer (not supported, passed as null). `ret`: v i l b f d, c = `const char *`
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
    let native = rt.mem.read_u64(r.gpr[RDI] + 8);
    let f = unsafe { *((*(native as *const u64) + 8 * m.msvc as u64) as *const u64) };
    let mut walk = ArgWalk::new();
    walk.int(rt, r); // `this`
                     // MSVC returns CSteamID/CGameID (8-byte classes with constructors) through a hidden pointer
                     // that follows `this` (rcx = this, rdx = return slot, as the DLL's own flat wrappers do); Itanium returns them in rax.
    let mut sret = 0u64;
    let mut a = if m.ret == 'S' {
        vec![native, &mut sret as *mut u64 as u64]
    } else {
        vec![native]
    };
    for c in m.sig.chars() {
        a.push(match c {
            'i' => walk.int(rt, r) & 0xffff_ffff,
            'l' => walk.int(rt, r),
            'b' => ((walk.int(rt, r) & 0xff) != 0) as u64,
            'f' => walk.float(rt, r),
            'd' => walk.double(rt, r),
            'h' => {
                walk.int(rt, r);
                0
            }
            _ => hp(rt, walk.int(rt, r)),
        });
    }
    let (rax, xmm) = win::call(f, &a);
    match m.ret {
        'v' => r.set_ret(0),
        'b' => r.set_ret(rax & 0xff),
        'i' => r.set_ret(rax & 0xffff_ffff),
        'l' => r.set_ret(rax),
        'S' => r.set_ret(sret),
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
