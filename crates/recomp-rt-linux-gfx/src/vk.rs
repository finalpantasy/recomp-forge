//! Vulkan: the guest loads `libvulkan` through dlopen/dlsym and asks `vkGetInstanceProcAddr` for
//! every command. Names are answered from the real `vulkan-1.dll`; the Xlib surface extension is
//! rewritten to the Win32 one. Everything else is forwarded by pool thunks.

use crate::pool::{self, float_sig, to_host};
use crate::x11;
use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::win::{GetProcAddress, LoadLibraryA};

static INSTANCE: AtomicUsize = AtomicUsize::new(0);
const VK_ERROR_SURFACE_LOST: i32 = -1000000000;
const VK_ERROR_INCOMPATIBLE_DRIVER: i32 = -9;

fn lib() -> usize {
    unsafe { LoadLibraryA(b"vulkan-1.dll\0".as_ptr()) }
}
type Gipa = unsafe extern "system" fn(usize, *const u8) -> usize;
fn gipa() -> Option<Gipa> {
    let p = unsafe { GetProcAddress(lib(), b"vkGetInstanceProcAddr\0".as_ptr()) };
    (p != 0).then(|| unsafe { std::mem::transmute::<usize, Gipa>(p) })
}
fn real_proc(instance: usize, name: &str) -> usize {
    let Some(g) = gipa() else { return 0 };
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    let p = unsafe { g(instance, n.as_ptr()) };
    if p != 0 || instance == 0 {
        return p;
    }
    unsafe { g(0, n.as_ptr()) }
}
/// Host entry point for a Vulkan command (instance-level lookup once an instance exists).
pub fn resolve_proc(name: &str) -> usize {
    real_proc(INSTANCE.load(Ordering::Relaxed), name)
}

fn cstring(rt: &Runtime, a: u64) -> String {
    rt.mem.cstr(a).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
fn ret(r: &mut Regs, v: i32) {
    r.set_ret(v as u32 as u64);
}

const INTERCEPTED: &[&str] = &[
    "vkGetInstanceProcAddr",
    "vkGetDeviceProcAddr",
    "vkCreateInstance",
    "vkEnumerateInstanceExtensionProperties",
    "vkCreateXlibSurfaceKHR",
    "vkGetPhysicalDeviceXlibPresentationSupportKHR",
];

fn vk_get_proc_addr(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = cstring(rt, r.arg(1));
    // vkGetDeviceProcAddr: argument 0 is a device, never an instance
    let device_query = r.arg(0) != 0 && INSTANCE.load(Ordering::Relaxed) != 0 && r.arg(0) as usize != INSTANCE.load(Ordering::Relaxed) && !name.starts_with("vkGetInstance");
    let instance = if device_query { INSTANCE.load(Ordering::Relaxed) } else { r.arg(0) as usize };
    let ok = if INTERCEPTED.contains(&name.as_str()) {
        match name.as_str() {
            "vkCreateXlibSurfaceKHR" | "vkGetPhysicalDeviceXlibPresentationSupportKHR" => {
                real_proc(if instance != 0 { instance } else { INSTANCE.load(Ordering::Relaxed) }, "vkCreateWin32SurfaceKHR") != 0 || instance == 0
            }
            _ => true,
        }
    } else if name.starts_with("vk") {
        real_proc(if instance != 0 { instance } else { INSTANCE.load(Ordering::Relaxed) }, &name) != 0
    } else {
        false
    };
    r.set_ret(if ok { rt.import_addr(&name) } else { 0 });
}

/// `vkCreateInstance`: the whole `VkInstanceCreateInfo` (pNext chain, application info, layer and
/// extension names, debug callbacks) is rebuilt with host pointers; `pAllocator` is translated.
fn vk_create_instance(rt: &Arc<Runtime>, r: &mut Regs) {
    let (info, alloc, out) = (r.arg(0), r.arg(1), r.arg(2));
    let mut x = crate::vkxlate::Xlate::new(rt, true);
    let host_info = x.structure(info);
    if host_info == 0 {
        return ret(r, -3);
    }
    let p = real_proc(0, "vkCreateInstance");
    if p == 0 {
        return ret(r, VK_ERROR_INCOMPATIBLE_DRIVER);
    }
    let _g = crate::cb::enter(rt, r);
    let f: unsafe extern "system" fn(u64, u64, *mut usize) -> i32 = unsafe { std::mem::transmute(p) };
    let mut inst = 0usize;
    let res = unsafe { f(host_info, crate::cb::vk_allocator(rt, alloc), &mut inst) };
    if res == 0 {
        INSTANCE.store(inst, Ordering::Relaxed);
        rt.mem.write_u64(out, inst as u64);
    }
    drop(x);
    ret(r, res);
}

/// Pool-thunk commands that carry nested guest pointers: `vkCreateDevice` and the debug messenger
/// creators translate their create-info, and every command with a `pAllocator` gets a host one.
pub fn special(rt: &Arc<Runtime>, r: &mut Regs, name: &str, target: usize) -> bool {
    if let Some(i) = out_chain_arg(name) {
        return out_chain_call(rt, r, target, i);
    }
    let (info, alloc) = (crate::vkxlate::info_arg(name), crate::vkxlate::allocator_arg(name));
    // other Vk structs passed by pointer: their pNext chains are switched to host addresses in
    // place for the call (nested arrays and strings inside them are not translated here)
    let mut saved = vec![];
    for i in 1..6 {
        if Some(i) != info && Some(i) != alloc && looks_like_vk_struct(rt, r.arg(i)) {
            saved.extend(chain_to_host(rt, r.arg(i)));
        }
    }
    if info.is_none() && alloc.is_none() {
        if saved.is_empty() {
            return false;
        }
        let a = pool::read_args(rt, r, float_sig(name));
        let ret = unsafe { pool::call_win64(target, &a, matches!(float_sig(name).as_bytes().first(), Some(b'f' | b'd'))) };
        restore(rt, saved);
        r.set_ret(ret);
        return true;
    }
    let mut a = pool::read_args(rt, r, "");
    let mut x = crate::vkxlate::Xlate::new(rt, false);
    if let Some(i) = info {
        a[i] = x.structure(r.arg(i));
    }
    if let Some(i) = alloc {
        a[i] = crate::cb::vk_allocator(rt, r.arg(i));
    }
    let ret = unsafe { pool::call_win64(target, &a, false) };
    drop(x);
    restore(rt, saved);
    r.set_ret(ret);
    true
}

fn vk_enum_instance_exts(rt: &Arc<Runtime>, r: &mut Regs) {
    let p = real_proc(0, "vkEnumerateInstanceExtensionProperties");
    if p == 0 {
        return ret(r, VK_ERROR_INCOMPATIBLE_DRIVER);
    }
    let f: unsafe extern "system" fn(*const i8, *mut u32, *mut u8) -> i32 = unsafe { std::mem::transmute(p) };
    let layer = to_host(rt, r.arg(0)) as *const i8;
    let (count_p, props) = (to_host(rt, r.arg(1)) as *mut u32, to_host(rt, r.arg(2)) as *mut u8);
    let res = unsafe { f(layer, count_p, props) };
    if !props.is_null() && res >= 0 {
        let n = unsafe { *count_p } as usize;
        for i in 0..n {
            let e = unsafe { std::slice::from_raw_parts_mut(props.add(i * 260), 256) };
            if e.starts_with(b"VK_KHR_win32_surface\0") {
                let new = b"VK_KHR_xlib_surface\0";
                e[..new.len()].copy_from_slice(new);
            }
        }
    }
    ret(r, res);
}

fn vk_create_xlib_surface(rt: &Arc<Runtime>, r: &mut Regs) {
    let (instance, info, out) = (r.arg(0) as usize, r.arg(1), r.arg(3));
    let window = rt.mem.read_u64(info + 32);
    let Some(hwnd) = x11::hwnd_of(window) else { return ret(r, VK_ERROR_SURFACE_LOST) };
    let p = real_proc(instance, "vkCreateWin32SurfaceKHR");
    if p == 0 {
        return ret(r, VK_ERROR_INCOMPATIBLE_DRIVER);
    }
    // VkWin32SurfaceCreateInfoKHR: sType, pNext, flags, hinstance, hwnd
    let mut ci = [0u8; 40];
    ci[0..4].copy_from_slice(&1000009000u32.to_le_bytes());
    ci[24..32].copy_from_slice(&(crate::win::instance() as u64).to_le_bytes());
    ci[32..40].copy_from_slice(&(hwnd as u64).to_le_bytes());
    let f: unsafe extern "system" fn(usize, *const u8, usize, *mut u64) -> i32 = unsafe { std::mem::transmute(p) };
    let mut surf = 0u64;
    let res = unsafe { f(instance, ci.as_ptr(), 0, &mut surf) };
    if res == 0 {
        rt.mem.write_u64(out, surf);
    }
    ret(r, res);
}

fn vk_xlib_presentation_support(_: &Arc<Runtime>, r: &mut Regs) {
    let p = real_proc(INSTANCE.load(Ordering::Relaxed), "vkGetPhysicalDeviceWin32PresentationSupportKHR");
    if p == 0 {
        return r.set_ret(0);
    }
    let f: unsafe extern "system" fn(usize, u32) -> u32 = unsafe { std::mem::transmute(p) };
    r.set_ret(unsafe { f(r.arg(0) as usize, r.arg(1) as u32) } as u64);
}

pub fn lookup(name: &str) -> Option<HostFn> {
    Some(match name {
        "vkGetInstanceProcAddr" | "vkGetDeviceProcAddr" => vk_get_proc_addr,
        "vkCreateInstance" => vk_create_instance,
        "vkEnumerateInstanceExtensionProperties" => vk_enum_instance_exts,
        "vkCreateXlibSurfaceKHR" => vk_create_xlib_surface,
        "vkGetPhysicalDeviceXlibPresentationSupportKHR" => vk_xlib_presentation_support,
        n if n.len() > 2 && n.starts_with("vk") && n.as_bytes()[2].is_ascii_uppercase() => return pool::thunk_for(n, float_sig(n)),
        _ => return None,
    })
}

/// Query commands whose output struct (argument index) carries a `pNext` chain of output structs
/// the driver fills (VkPhysicalDeviceProperties2 and friends). Their sizes are not needed: the
/// chain stays in guest memory and only its `pNext` links are switched to host addresses.
fn out_chain_arg(name: &str) -> Option<usize> {
    let n = name.strip_suffix("KHR").unwrap_or(name);
    Some(match n {
        "vkGetPhysicalDeviceProperties2" | "vkGetPhysicalDeviceFeatures2" | "vkGetPhysicalDeviceMemoryProperties2" => 1,
        "vkGetPhysicalDeviceFormatProperties2" => 2,
        _ => return None,
    })
}

/// Rewrite every `pNext` in the guest chain at `g` to its host address; returns the originals.
fn chain_to_host(rt: &Runtime, g: u64) -> Vec<(u64, u64)> {
    let mut saved = vec![];
    let mut s = g;
    while s != 0 && saved.len() < 64 && rt.mem.handed_out(s, 16) {
        let next = rt.mem.read_u64(s + 8);
        if next == 0 || !rt.mem.handed_out(next, 16) {
            break;
        }
        saved.push((s + 8, next));
        rt.mem.write_u64(s + 8, to_host(rt, next));
        s = next;
    }
    saved
}

fn out_chain_call(rt: &Arc<Runtime>, r: &mut Regs, target: usize, i: usize) -> bool {
    let a = pool::read_args(rt, r, "");
    let saved = chain_to_host(rt, r.arg(i));
    let ret = unsafe { pool::call_win64(target, &a, false) };
    for (field, v) in saved.into_iter().rev() {
        rt.mem.write_u64(field, v);
    }
    r.set_ret(ret);
    true
}

fn restore(rt: &Runtime, saved: Vec<(u64, u64)>) {
    for (field, v) in saved.into_iter().rev() {
        rt.mem.write_u64(field, v);
    }
}

/// A guest pointer to something shaped like a Vulkan struct: a core or extension `sType` and a
/// `pNext` that is null or another guest address holding a plausible `sType`.
fn looks_like_vk_struct(rt: &Runtime, p: u64) -> bool {
    let st_ok = |s: u32| s != 0 && (s < 1000 || (1_000_000_000..1_001_000_000).contains(&s));
    if p == 0 || !rt.mem.handed_out(p, 16) {
        return false;
    }
    let next = rt.mem.read_u64(p + 8);
    st_ok(rt.mem.read_u32(p)) && next != 0 && rt.mem.handed_out(next, 16) && st_ok(rt.mem.read_u32(next))
}
