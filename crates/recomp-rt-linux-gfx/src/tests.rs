use crate::pool::{call_win64, SLOTS};
use crate::win::*;
use crate::x11;
use recomp_rt_linux::elf::ElfImage;
use recomp_rt_linux::regs::*;
use recomp_rt_linux::runtime::{Config, Dispatch};
use recomp_rt_linux::{Regs, Runtime};
use std::sync::Arc;

const BASE: u64 = 0x400000;
const PRED: u64 = BASE + 0x1100;

fn build_elf() -> Vec<u8> {
    let mut f = vec![0u8; 0x200];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[18..20].copy_from_slice(&62u16.to_le_bytes());
    f[24..32].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    let o = 64;
    f[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
    f[o + 16..o + 24].copy_from_slice(&BASE.to_le_bytes());
    f[o + 32..o + 40].copy_from_slice(&0x200u64.to_le_bytes());
    f[o + 40..o + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    f[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    f
}

/// Guest predicate for XCheckIfEvent: accepts events whose type equals `arg` (rdx).
struct Guest;
impl Dispatch for Guest {
    fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, target: u64) {
        assert_eq!(target, PRED);
        let ty = rt.mem.read_u32(r.arg(1)) as u64;
        r.set_ret((ty == r.arg(2)) as u64);
    }
}

fn setup() -> (Arc<Runtime>, Regs) {
    let file = build_elf();
    let img = ElfImage::parse(&file).unwrap();
    let rt = Runtime::new(&img, &file, Config { arena_len: 64 << 20, ..Default::default() }).unwrap();
    rt.set_dispatch(Arc::new(Guest));
    let regs = rt.new_main_regs().unwrap();
    (rt, regs)
}

/// What lifted code does for `call name`: register args, extra args on the guest stack.
fn call(rt: &Arc<Runtime>, r: &mut Regs, name: &str, args: &[u64]) -> u64 {
    let f = crate::lookup(name).unwrap_or_else(|| panic!("no host fn {name}"));
    for (i, a) in args.iter().take(6).enumerate() {
        r.gpr[ARG_REGS[i]] = *a;
    }
    let saved = r.gpr[RSP];
    let extra = args.len().saturating_sub(6) as u64;
    let sp = (saved - 8 * (extra + 1)) & !0xF;
    rt.mem.write_u64(sp, 0);
    for (i, a) in args.iter().skip(6).enumerate() {
        rt.mem.write_u64(sp + 8 + 8 * i as u64, *a);
    }
    r.gpr[RSP] = sp;
    f(rt, r);
    r.gpr[RSP] = saved;
    r.gpr[RAX]
}

fn gstr(rt: &Arc<Runtime>, s: &str) -> u64 {
    let a = rt.mem.arena_alloc(s.len() as u64 + 1, 1).unwrap();
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    rt.mem.write(a, &b);
    a
}

fn open_window(rt: &Arc<Runtime>, r: &mut Regs) -> (u64, u64) {
    crate::set_hidden(true);
    let dpy = call(rt, r, "XOpenDisplay", &[0]);
    assert_ne!(dpy, 0);
    // Screen* is reachable through the public Display layout
    let screen = rt.mem.read_u64(dpy + 232);
    let root = rt.mem.read_u64(screen + 16);
    assert_eq!(root, x11::ROOT_WINDOW as u64);
    let win = call(rt, r, "XCreateWindow", &[dpy, root, 0, 0, 320, 200, 0, 24, 1, 0, 0, 0]);
    assert_ne!(win, 0);
    call(rt, r, "XMapWindow", &[dpy, win]);
    (dpy, win)
}

#[test]
fn x11_hidden_window_key_event() {
    let (rt, mut r) = setup();
    let (dpy, win) = open_window(&rt, &mut r);
    let hwnd = x11::hwnd_of(win).expect("window has an HWND");
    let ev = rt.mem.arena_alloc(192, 16).unwrap();
    // MapNotify was queued by XMapWindow
    assert_eq!(call(&rt, &mut r, "XCheckIfEvent", &[dpy, ev, PRED, x11::MAP_NOTIFY as u64]), 1);
    assert_eq!(rt.mem.read_u32(ev), x11::MAP_NOTIFY);
    // 'A' key down: scan code 0x1E -> evdev 30 -> X keycode 38
    unsafe { SendMessageW(hwnd, 0x100, 0x41, 1 | (0x1E << 16)) };
    assert_eq!(call(&rt, &mut r, "XCheckIfEvent", &[dpy, ev, PRED, x11::KEY_PRESS as u64]), 1);
    assert_eq!(rt.mem.read_u32(ev), x11::KEY_PRESS);
    assert_eq!(rt.mem.read_u64(ev + 32), win);
    assert_eq!(rt.mem.read_u64(ev + 24), dpy);
    assert_eq!(rt.mem.read_u32(ev + 84), 38);
    let sym = call(&rt, &mut r, "XkbKeycodeToKeysym", &[dpy, 38, 0, 0]);
    assert_ne!(sym, 0);
    let (buf, ks, status) = (rt.mem.arena_alloc(16, 8).unwrap(), rt.mem.arena_alloc(8, 8).unwrap(), rt.mem.arena_alloc(8, 8).unwrap());
    let n = call(&rt, &mut r, "Xutf8LookupString", &[0, ev, buf, 16, ks, status]);
    assert!(n >= 1, "text for key");
    assert_eq!(rt.mem.read_u64(ks), sym);
    // key up, then a close request becomes WM_DELETE_WINDOW
    unsafe { SendMessageW(hwnd, 0x101, 0x41, 1 | (0x1E << 16) | (3 << 30)) };
    assert_eq!(call(&rt, &mut r, "XCheckIfEvent", &[dpy, ev, PRED, x11::KEY_RELEASE as u64]), 1);
    unsafe { SendMessageW(hwnd, WM_CLOSE, 0, 0) };
    assert_eq!(call(&rt, &mut r, "XCheckIfEvent", &[dpy, ev, PRED, x11::CLIENT_MESSAGE as u64]), 1);
    let del = call(&rt, &mut r, "XInternAtom", &[dpy, gstr(&rt, "WM_DELETE_WINDOW"), 0]);
    assert_eq!(rt.mem.read_u64(ev + 56), del);
    // a mouse move arrives with client coordinates
    unsafe { SendMessageW(hwnd, 0x200, 0, 17 | (23 << 16)) };
    assert_eq!(call(&rt, &mut r, "XCheckIfEvent", &[dpy, ev, PRED, x11::MOTION_NOTIFY as u64]), 1);
    assert_eq!((rt.mem.read_u32(ev + 64), rt.mem.read_u32(ev + 68)), (17, 23));
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

#[test]
fn vulkan_instance_and_win32_surface_through_proc_addr() {
    let (rt, mut r) = setup();
    let (dpy, win) = open_window(&rt, &mut r);
    // dlsym path: the guest asks for the loader entry, then for commands by name
    let gipa = call(&rt, &mut r, "vkGetInstanceProcAddr", &[0, gstr(&rt, "vkCreateInstance")]);
    assert_ne!(gipa, 0);
    assert_eq!(rt.imports.read().unwrap().at(gipa).unwrap().name, "vkCreateInstance");
    assert_eq!(call(&rt, &mut r, "vkGetInstanceProcAddr", &[0, gstr(&rt, "vkNoSuchCommandXYZ")]), 0);
    // instance with the Xlib surface extension
    let names = rt.mem.arena_alloc(16, 8).unwrap();
    rt.mem.write_u64(names, gstr(&rt, "VK_KHR_surface"));
    rt.mem.write_u64(names + 8, gstr(&rt, "VK_KHR_xlib_surface"));
    let ci = rt.mem.arena_alloc(64, 8).unwrap();
    rt.mem.write_u32(ci, 1); // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
    rt.mem.write_u32(ci + 48, 2);
    rt.mem.write_u64(ci + 56, names);
    let out = rt.mem.arena_alloc(8, 8).unwrap();
    // extension list reports the Xlib name
    let cnt = rt.mem.arena_alloc(8, 8).unwrap();
    assert_eq!(call(&rt, &mut r, "vkEnumerateInstanceExtensionProperties", &[0, cnt, 0]) as u32, 0);
    let n = rt.mem.read_u32(cnt) as u64;
    let props = rt.mem.arena_alloc(n * 260 + 8, 8).unwrap();
    assert_eq!(call(&rt, &mut r, "vkEnumerateInstanceExtensionProperties", &[0, cnt, props]) as u32, 0);
    let all: Vec<String> = (0..n).map(|i| String::from_utf8_lossy(&rt.mem.cstr(props + i * 260).unwrap()).into_owned()).collect();
    assert!(all.iter().any(|s| s == "VK_KHR_xlib_surface"), "{all:?}");
    assert!(!all.iter().any(|s| s == "VK_KHR_win32_surface"));
    let res = call(&rt, &mut r, "vkCreateInstance", &[ci, 0, out]) as u32 as i32;
    assert_eq!(res, 0, "vkCreateInstance");
    let inst = rt.mem.read_u64(out);
    assert_ne!(inst, 0);
    // VkXlibSurfaceCreateInfoKHR { sType, pNext, flags, dpy, window }
    let sci = rt.mem.arena_alloc(40, 8).unwrap();
    rt.mem.write_u32(sci, 1000004000);
    rt.mem.write_u64(sci + 24, dpy);
    rt.mem.write_u64(sci + 32, win);
    let surf = rt.mem.arena_alloc(8, 8).unwrap();
    let res = call(&rt, &mut r, "vkCreateXlibSurfaceKHR", &[inst, sci, 0, surf]) as u32 as i32;
    assert_eq!(res, 0, "vkCreateXlibSurfaceKHR");
    assert_ne!(rt.mem.read_u64(surf), 0);
    // generic pool thunk path: destroy surface and instance through the driver
    call(&rt, &mut r, "vkDestroySurfaceKHR", &[inst, rt.mem.read_u64(surf), 0]);
    call(&rt, &mut r, "vkDestroyInstance", &[inst, 0]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

extern "C" fn probe(a: u64, b: f32, c: u64, d: f64, e: u64, f: u64, g: f32, h: u64) -> u64 {
    // checksum that depends on every argument and its position
    a + (b * 10.0) as u64 + c * 100 + (d * 1000.0) as u64 + e * 10000 + f * 100000 + (g * 1000000.0) as u64 + h * 10000000
}
extern "C" fn probe_f0(a: f32, b: u64, c: f64) -> u64 {
    (a * 2.0) as u64 + b * 10 + (c * 100.0) as u64
}

#[test]
fn win64_trampoline_places_ints_floats_and_stack_args() {
    let mut a = [0u64; SLOTS];
    a[0] = 1;
    a[1] = 2.5f32.to_bits() as u64;
    a[2] = 3;
    a[3] = 4.0f64.to_bits();
    a[4] = 5;
    a[5] = 6;
    a[6] = 7.0f32.to_bits() as u64;
    a[7] = 8;
    let want = probe(1, 2.5, 3, 4.0, 5, 6, 7.0, 8);
    assert_eq!(unsafe { call_win64(probe as *const () as usize, &a, false) }, want);
    let mut b = [0u64; SLOTS];
    b[0] = 3.0f32.to_bits() as u64;
    b[1] = 9;
    b[2] = 1.5f64.to_bits();
    assert_eq!(unsafe { call_win64(probe_f0 as *const () as usize, &b, true) }, probe_f0(3.0, 9, 1.5));
}

#[test]
fn glx_context_on_wgl_forwards_float_and_string_calls() {
    let (rt, mut r) = setup();
    let (dpy, win) = open_window(&rt, &mut r);
    let cfgs = call(&rt, &mut r, "glXChooseFBConfig", &[dpy, 0, 0, rt.mem.arena_alloc(8, 8).unwrap()]);
    assert_ne!(cfgs, 0);
    let ctx = call(&rt, &mut r, "glXCreateContext", &[dpy, 0, 0, 1]);
    assert_eq!(call(&rt, &mut r, "glXMakeCurrent", &[dpy, win, ctx]), 1, "make current");
    let s = call(&rt, &mut r, "glGetString", &[0x1F02]); // GL_VERSION
    assert_ne!(s, 0);
    let ver = String::from_utf8_lossy(&rt.mem.cstr(s).unwrap()).into_owned();
    assert!(ver.chars().next().unwrap().is_ascii_digit(), "{ver}");
    // float arguments arrive in xmm0..3 on the guest side
    for (i, v) in [0.25f32, 0.5, 0.75, 1.0].iter().enumerate() {
        r.set_xmm_f32(i, *v);
    }
    call(&rt, &mut r, "glClearColor", &[]);
    let out = rt.mem.arena_alloc(16, 16).unwrap();
    call(&rt, &mut r, "glGetFloatv", &[0x0C22, out]); // GL_COLOR_CLEAR_VALUE
    let got: Vec<f32> = (0..4).map(|i| f32::from_bits(rt.mem.read_u32(out + 4 * i))).collect();
    assert_eq!(got, vec![0.25, 0.5, 0.75, 1.0]);
    call(&rt, &mut r, "glXSwapBuffers", &[dpy, win]);
    call(&rt, &mut r, "glXMakeCurrent", &[dpy, 0, 0]);
    call(&rt, &mut r, "glXDestroyContext", &[dpy, ctx]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}
