//! Vulkan: the guest loads `libvulkan` through dlopen/dlsym and asks `vkGetInstanceProcAddr` for
//! every command. Names are answered from the real `vulkan-1.dll`; the Xlib surface extension is
//! rewritten to the Win32 one. Everything else is forwarded by pool thunks.

use crate::pool::{self, float_sig, to_host};
use crate::x11;
use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::ffi::CString;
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
    let instance = r.arg(0) as usize;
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

fn read_cstr_array(rt: &Runtime, arr: u64, n: u32, remap: bool) -> Vec<CString> {
    (0..n as u64)
        .map(|i| {
            let s = cstring(rt, rt.mem.read_u64(arr + 8 * i));
            let s = if remap && s == "VK_KHR_xlib_surface" { "VK_KHR_win32_surface".to_string() } else { s };
            CString::new(s).unwrap_or_default()
        })
        .collect()
}

/// `VkInstanceCreateInfo` is 64 bytes in both ABIs; only the two string arrays need rebuilding.
fn vk_create_instance(rt: &Arc<Runtime>, r: &mut Regs) {
    let (info, out) = (r.arg(0), r.arg(2));
    let Some(mut b) = rt.mem.read_vec(info, 64) else { return ret(r, -3) };
    let u32at = |b: &Vec<u8>, o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64at = |b: &Vec<u8>, o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let (nl, layers, ne, exts) = (u32at(&b, 32), u64at(&b, 40), u32at(&b, 48), u64at(&b, 56));
    let layer_s = read_cstr_array(rt, layers, nl, false);
    let ext_s = read_cstr_array(rt, exts, ne, true);
    let lp: Vec<*const i8> = layer_s.iter().map(|c| c.as_ptr()).collect();
    let ep: Vec<*const i8> = ext_s.iter().map(|c| c.as_ptr()).collect();
    let app = to_host(rt, u64at(&b, 24));
    b[24..32].copy_from_slice(&app.to_le_bytes());
    b[40..48].copy_from_slice(&(lp.as_ptr() as u64).to_le_bytes());
    b[56..64].copy_from_slice(&(ep.as_ptr() as u64).to_le_bytes());
    let p = real_proc(0, "vkCreateInstance");
    if p == 0 {
        return ret(r, VK_ERROR_INCOMPATIBLE_DRIVER);
    }
    let f: unsafe extern "system" fn(*const u8, usize, *mut usize) -> i32 = unsafe { std::mem::transmute(p) };
    let mut inst = 0usize;
    let res = unsafe { f(b.as_ptr(), 0, &mut inst) };
    if res == 0 {
        INSTANCE.store(inst, Ordering::Relaxed);
        rt.mem.write_u64(out, inst as u64);
    }
    ret(r, res);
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
