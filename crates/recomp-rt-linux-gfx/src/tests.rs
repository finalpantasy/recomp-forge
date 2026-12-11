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
const DEBUG_CB: u64 = BASE + 0x1200;
const ALLOC_CB: u64 = BASE + 0x1300;
const FREE_CB: u64 = BASE + 0x1400;
const REALLOC_CB: u64 = BASE + 0x1500;
static DBG: std::sync::Mutex<Vec<(u64, u64, String, u64)>> = std::sync::Mutex::new(Vec::new());
static FREED: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
impl Dispatch for Guest {
    fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, target: u64) {
        match target {
            PRED => {
                let ty = rt.mem.read_u32(r.arg(1)) as u64;
                r.set_ret((ty == r.arg(2)) as u64);
            }
            DEBUG_CB => {
                // every pointer the callback sees must be a guest address
                assert!(rt.mem.contains(r.arg(5), 1), "message pointer is not a guest address");
                let msg = String::from_utf8_lossy(&rt.mem.cstr(r.arg(5)).unwrap()).into_owned();
                let user = rt.mem.read_u64(r.rsp() + 8);
                DBG.lock().unwrap().push((r.arg(0), r.arg(3), msg, user));
            }
            ALLOC_CB => {
                // 16-byte header holds the size so reallocation can copy
                let p = rt.heap_alloc(r.arg(1) + 16, 16);
                rt.mem.write_u64(p, r.arg(1));
                r.set_ret(p + 16);
            }
            REALLOC_CB => {
                let p = rt.heap_alloc(r.arg(2) + 16, 16);
                rt.mem.write_u64(p, r.arg(2));
                if r.arg(1) != 0 {
                    let n = rt.mem.read_u64(r.arg(1) - 16).min(r.arg(2));
                    let old = rt.mem.read_vec(r.arg(1), n as usize).unwrap();
                    rt.mem.write(p + 16, &old);
                }
                r.set_ret(p + 16);
            }
            FREE_CB => FREED.lock().unwrap().push(r.arg(1)),
            t => panic!("unexpected guest call {t:#x}"),
        }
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

// ---- guest and host addresses differ -------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(p: *mut std::ffi::c_void, n: usize, ty: u32, prot: u32) -> *mut std::ffi::c_void;
}

/// Runtime whose guest range is not at the same address in the host (the image address is taken
/// before the runtime reserves it).
fn setup_offset() -> (Arc<Runtime>, Regs) {
    unsafe { VirtualAlloc(BASE as *mut _, 80 << 20, 0x2000, 4) }; // MEM_RESERVE; leaked on purpose
    let (rt, r) = setup();
    assert!(!crate::cb::identity(&rt), "guest range must be offset from the host range");
    (rt, r)
}

fn gl_context(rt: &Arc<Runtime>, r: &mut Regs, debug: bool) -> (u64, u64, u64) {
    let (dpy, win) = open_window(rt, r);
    let attribs = rt.mem.arena_alloc(64, 8).unwrap();
    for (i, v) in [0x2091u32, 4, 0x2092, 3, 0x2094, if debug { 4 } else { 0 }, 0, 0].iter().enumerate() {
        rt.mem.write_u32(attribs + 4 * i as u64, *v);
    }
    let ctx = call(rt, r, "glXCreateContextAttribsARB", &[dpy, 0, 0, 1, attribs]);
    assert_eq!(call(rt, r, "glXMakeCurrent", &[dpy, win, ctx]), 1, "make current");
    (dpy, win, ctx)
}

#[test]
fn offset_gl_map_buffer_range_write_and_read_back() {
    let (rt, mut r) = setup_offset();
    let (dpy, win, ctx) = gl_context(&rt, &mut r, false);
    let id = rt.mem.arena_alloc(8, 8).unwrap();
    call(&rt, &mut r, "glGenBuffers", &[1, id]);
    let buf = rt.mem.read_u32(id) as u64;
    assert_ne!(buf, 0);
    const ARRAY: u64 = 0x8892;
    call(&rt, &mut r, "glBindBuffer", &[ARRAY, buf]);
    call(&rt, &mut r, "glBufferData", &[ARRAY, 64, 0, 0x88E4]);
    // write: invalidate-range + write; the returned pointer is a guest address
    let p = call(&rt, &mut r, "glMapBufferRange", &[ARRAY, 0, 64, 2 | 4]);
    assert!(rt.mem.contains(p, 64), "map returned {p:#x}, not a guest address");
    let pat: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
    rt.mem.write(p, &pat);
    assert_eq!(call(&rt, &mut r, "glUnmapBuffer", &[ARRAY]) & 0xFF, 1);
    // the driver holds the bytes
    let out = rt.mem.arena_alloc(64, 16).unwrap();
    call(&rt, &mut r, "glGetBufferSubData", &[ARRAY, 0, 64, out]);
    assert_eq!(rt.mem.read_vec(out, 64).unwrap(), pat, "driver side after unmap");
    // read: a read mapping shows them in guest memory; glGetBufferPointerv reports the same guest address
    let q = call(&rt, &mut r, "glMapBufferRange", &[ARRAY, 0, 64, 1]);
    assert_eq!(rt.mem.read_vec(q, 64).unwrap(), pat, "read mapping");
    let pp = rt.mem.arena_alloc(8, 8).unwrap();
    call(&rt, &mut r, "glGetBufferPointerv", &[ARRAY, 0x88BD, pp]);
    assert_eq!(rt.mem.read_u64(pp), q);
    assert_eq!(call(&rt, &mut r, "glUnmapBuffer", &[ARRAY]) & 0xFF, 1);
    // legacy glMapBuffer, read-write, with an explicit partial write kept
    let m = call(&rt, &mut r, "glMapBuffer", &[ARRAY, 0x88BA]);
    assert!(rt.mem.contains(m, 64));
    assert_eq!(rt.mem.read_vec(m, 64).unwrap(), pat);
    rt.mem.write(m + 8, &[0xEE; 8]);
    call(&rt, &mut r, "glUnmapBuffer", &[ARRAY]);
    call(&rt, &mut r, "glGetBufferSubData", &[ARRAY, 0, 64, out]);
    let got = rt.mem.read_vec(out, 64).unwrap();
    assert_eq!(&got[8..16], &[0xEE; 8]);
    assert_eq!(&got[..8], &pat[..8]);
    call(&rt, &mut r, "glXMakeCurrent", &[dpy, 0, 0]);
    call(&rt, &mut r, "glXDestroyContext", &[dpy, ctx]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

#[test]
fn offset_gl_debug_message_callback_reaches_guest() {
    let (rt, mut r) = setup_offset();
    let (dpy, win, ctx) = gl_context(&rt, &mut r, true);
    let user = gstr(&rt, "user-token"); // a guest pointer the driver must hand back untouched
    call(&rt, &mut r, "glEnable", &[0x92E0]); // GL_DEBUG_OUTPUT
    call(&rt, &mut r, "glEnable", &[0x8242]); // GL_DEBUG_OUTPUT_SYNCHRONOUS
    call(&rt, &mut r, "glDebugMessageCallback", &[DEBUG_CB, user]);
    let msg = gstr(&rt, "hello from guest");
    call(&rt, &mut r, "glDebugMessageInsert", &[0x824A, 0x8251, 7, 0x826B, (-1i64) as u64, msg]);
    let log = DBG.lock().unwrap().clone();
    let hit = log.iter().find(|e| e.2 == "hello from guest").unwrap_or_else(|| panic!("callback never ran: {log:?}"));
    assert_eq!((hit.0, hit.1, hit.3), (0x824A, 0x826B, user), "source, severity and the guest's own user pointer");
    call(&rt, &mut r, "glXMakeCurrent", &[dpy, 0, 0]);
    call(&rt, &mut r, "glXDestroyContext", &[dpy, ctx]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

#[test]
fn offset_x_set_wm_normal_hints_fixes_window_size() {
    let (rt, mut r) = setup_offset();
    let (dpy, win) = open_window(&rt, &mut r);
    let hwnd = x11::hwnd_of(win).unwrap();
    let style = |h| unsafe { GetWindowLongPtrW(h, -16) } as u32;
    assert_ne!(style(hwnd) & 0x40000, 0, "resizable at first");
    let hints = call(&rt, &mut r, "XAllocSizeHints", &[]);
    rt.mem.write_u64(hints, 16 | 32); // PMinSize | PMaxSize
    for (o, v) in [(24, 640u32), (28, 480), (32, 640), (36, 480)] {
        rt.mem.write_u32(hints + o, v);
    }
    call(&rt, &mut r, "XSetWMNormalHints", &[dpy, win, hints]);
    assert_eq!(style(hwnd) & (0x40000 | 0x10000), 0, "no thick frame or maximize box");
    let mut rc = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rc) };
    assert_eq!((rc.right - rc.left, rc.bottom - rc.top), (640, 480));
    assert_eq!(x11::size_of(win), Some((640, 480)));
    // limits only: resizable again, and WM_GETMINMAXINFO reports the minimum track size
    rt.mem.write_u64(hints, 16);
    rt.mem.write_u32(hints + 24, 400);
    rt.mem.write_u32(hints + 28, 300);
    call(&rt, &mut r, "XSetWMNormalHints", &[dpy, win, hints]);
    assert_ne!(style(hwnd) & 0x40000, 0, "resizable again");
    let mut mm = [0i32; 10];
    unsafe { SendMessageW(hwnd, 0x24, 0, mm.as_mut_ptr() as isize) };
    assert!(mm[6] >= 400 && mm[7] >= 300, "min track {:?}", &mm[6..8]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

#[test]
fn offset_vulkan_pnext_chain_and_allocator_are_translated() {
    use crate::vkxlate::Xlate;
    let (rt, mut r) = setup_offset();
    let w = |a: u64, o: u64, v: u64| rt.mem.write_u64(a + o, v);
    // guest structures: instance info -> validation features -> unknown -> (end)
    let unknown = rt.mem.arena_alloc(32, 8).unwrap();
    rt.mem.write_u32(unknown, 9999);
    let enabled = rt.mem.arena_alloc(8, 8).unwrap();
    rt.mem.write_u32(enabled, 5);
    let feats = rt.mem.arena_alloc(48, 8).unwrap();
    rt.mem.write_u32(feats, 1000247000);
    w(feats, 8, unknown);
    rt.mem.write_u32(feats + 16, 1);
    w(feats, 24, enabled);
    let app = rt.mem.arena_alloc(48, 8).unwrap();
    rt.mem.write_u32(app, 0);
    w(app, 16, gstr(&rt, "guest-app"));
    rt.mem.write_u32(app + 44, 1 << 22); // apiVersion 1.0
    let names = rt.mem.arena_alloc(16, 8).unwrap();
    w(names, 0, gstr(&rt, "VK_KHR_surface"));
    w(names, 8, gstr(&rt, "VK_KHR_xlib_surface"));
    let ci = rt.mem.arena_alloc(64, 8).unwrap();
    rt.mem.write_u32(ci, 1);
    w(ci, 8, feats);
    w(ci, 24, app);
    rt.mem.write_u32(ci + 48, 2);
    w(ci, 56, names);
    // translated copy: every pointer is a host pointer
    let mut x = Xlate::new(&rt, true);
    let h = x.structure(ci);
    assert!(h != 0 && !rt.mem.contains(h, 1));
    let hp = |p: u64, o: usize| unsafe { *((p as usize + o) as *const u64) };
    let (hfeats, happ, hnames) = (hp(h, 8), hp(h, 24), hp(h, 56));
    for p in [hfeats, happ, hnames, hp(happ, 16), hp(hfeats, 24)] {
        assert!(p != 0 && !rt.mem.contains(p, 1), "{p:#x} still a guest address");
    }
    assert_eq!(unsafe { *(hfeats as *const u32) }, 1000247000);
    assert_eq!(hp(hfeats, 8), 0, "unknown sType dropped from the chain");
    assert_eq!(unsafe { *(hp(hfeats, 24) as *const u32) }, 5);
    let cs = |p: u64| unsafe { std::ffi::CStr::from_ptr(p as *const _) }.to_str().unwrap().to_string();
    assert_eq!(cs(hp(happ, 16)), "guest-app");
    assert_eq!((cs(hp(hnames, 0)), cs(hp(hnames, 8))), ("VK_KHR_surface".into(), "VK_KHR_win32_surface".into()));
    drop(x);
    // allocator: guest function pointers become host trampolines with the user value preserved
    let ga = rt.mem.arena_alloc(48, 8).unwrap();
    for (i, v) in [0x55u64, ALLOC_CB, REALLOC_CB, FREE_CB, 0, 0].iter().enumerate() {
        w(ga, 8 * i as u64, *v);
    }
    let ha = crate::cb::vk_allocator(&rt, ga);
    assert!(ha != 0 && !rt.mem.contains(ha, 1));
    let (user, alloc, free) = (hp(ha, 0), hp(ha, 8), hp(ha, 24));
    assert_eq!(hp(ha, 32), 0);
    let alloc: unsafe extern "system" fn(usize, usize, usize, u32) -> usize = unsafe { std::mem::transmute(alloc as usize) };
    let free: unsafe extern "system" fn(usize, usize) = unsafe { std::mem::transmute(free as usize) };
    let m = unsafe { alloc(user as usize, 128, 16, 1) } as u64;
    assert_eq!(crate::cb::to_guest(&rt, m) & 0xF, 0);
    assert!(rt.mem.ptr(crate::cb::to_guest(&rt, m), 128).map(|p| p as u64) == Some(m), "allocator result is a host pointer into guest memory");
    unsafe { free(user as usize, m as usize) };
    assert_eq!(FREED.lock().unwrap().last().copied(), Some(crate::cb::to_guest(&rt, m)), "free got a guest address");
    // end to end through the real loader: chain, application info, extension remap, allocator
    let out = rt.mem.arena_alloc(8, 8).unwrap();
    let res = call(&rt, &mut r, "vkCreateInstance", &[ci, ga, out]) as u32 as i32;
    assert_eq!(res, 0, "vkCreateInstance with a pNext chain");
    let inst = rt.mem.read_u64(out);
    assert_ne!(inst, 0);
    call(&rt, &mut r, "vkDestroyInstance", &[inst, 0]);
}

/// Minimal SPIR-V module: an empty `main` for the given execution model (0 vertex, 4 fragment).
fn spirv_empty_main(model: u32) -> Vec<u8> {
    let mut w: Vec<u32> = vec![0x0723_0203, 0x0001_0000, 0, 5, 0];
    w.extend([(2 << 16) | 17, 1]); // Capability Shader
    w.extend([(3 << 16) | 14, 0, 1]); // MemoryModel Logical GLSL450
    w.extend([(5 << 16) | 15, model, 1, 0x6e69_616d, 0]); // EntryPoint %1 "main"
    if model == 4 {
        w.extend([(3 << 16) | 16, 1, 7]); // ExecutionMode OriginUpperLeft
    }
    w.extend([(2 << 16) | 19, 2]); // TypeVoid
    w.extend([(3 << 16) | 33, 3, 2]); // TypeFunction
    w.extend([(5 << 16) | 54, 2, 1, 0, 3]); // Function
    w.extend([(2 << 16) | 248, 4, (1 << 16) | 253, (1 << 16) | 56]);
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// The call sequence a runtime-loaded Vulkan renderer makes: commands fetched by name through
/// `vkGetInstanceProcAddr` / `vkGetDeviceProcAddr`, instance, physical device and features chain,
/// device, swapchain on the hidden window, render pass, pipeline from SPIR-V, one frame, present.
#[test]
fn vulkan_device_sequence_presents_a_frame_through_swapchain() {
    // Own process: other tests leave the identity-mapped guest range reserved, and structures the
    // driver fills (pNext chains) need guest pointers to be host pointers.
    if std::env::var_os("RECOMP_VK_SEQ_CHILD").is_none() {
        let st = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::vulkan_device_sequence_presents_a_frame_through_swapchain", "--test-threads=1"])
            .env("RECOMP_VK_SEQ_CHILD", "1")
            .status()
            .unwrap();
        assert!(st.success(), "device sequence child: {st:?}");
        return;
    }
    let (rt, mut r) = setup();
    assert!(crate::cb::identity(&rt), "guest range must be identity-mapped");
    let (dpy, win) = open_window(&rt, &mut r);
    let z = |n: u64| {
        let a = rt.mem.arena_alloc(n.max(8), 16).unwrap();
        rt.mem.write(a, &vec![0u8; n.max(8) as usize]);
        a
    };
    let (w32, w64) = (|a: u64, o: u64, v: u32| rt.mem.write_u32(a + o, v), |a: u64, o: u64, v: u64| rt.mem.write_u64(a + o, v));
    let gp = |rt: &Arc<Runtime>, r: &mut Regs, dev: u64, n: &str| call(rt, r, if dev == 0 { "vkGetInstanceProcAddr" } else { "vkGetDeviceProcAddr" }, &[dev, gstr(rt, n)]);
    let vk = |rt: &Arc<Runtime>, r: &mut Regs, n: &str, a: &[u64]| -> i32 {
        // through the address the guest would have been handed
        let addr = call(rt, r, "vkGetInstanceProcAddr", &[INST.load(std::sync::atomic::Ordering::Relaxed), gstr(rt, n)]);
        assert_ne!(addr, 0, "{n} not resolved");
        let name = rt.imports.read().unwrap().at(addr).unwrap().name.clone();
        call(rt, r, &name, a) as u32 as i32
    };
    // instance, Vulkan 1.2
    let names = z(16);
    w64(names, 0, gstr(&rt, "VK_KHR_surface"));
    w64(names, 8, gstr(&rt, "VK_KHR_xlib_surface"));
    let app = z(48);
    w32(app, 44, (1 << 22) | (2 << 12));
    let ci = z(64);
    w32(ci, 0, 1);
    w64(ci, 24, app);
    w32(ci, 48, 2);
    w64(ci, 56, names);
    let out = z(8);
    assert_eq!(call(&rt, &mut r, "vkCreateInstance", &[ci, 0, out]) as u32, 0);
    let inst = rt.mem.read_u64(out);
    INST.store(inst, std::sync::atomic::Ordering::Relaxed);
    // surface
    let sci = z(40);
    w32(sci, 0, 1000004000);
    w64(sci, 24, dpy);
    w64(sci, 32, win);
    let surf_p = z(8);
    assert_eq!(vk(&rt, &mut r, "vkCreateXlibSurfaceKHR", &[inst, sci, 0, surf_p]), 0);
    let surf = rt.mem.read_u64(surf_p);
    // physical device
    let cnt = z(8);
    assert_eq!(vk(&rt, &mut r, "vkEnumeratePhysicalDevices", &[inst, cnt, 0]), 0);
    let n = rt.mem.read_u32(cnt) as u64;
    assert!(n > 0, "no physical device");
    let pds = z(8 * n);
    assert_eq!(vk(&rt, &mut r, "vkEnumeratePhysicalDevices", &[inst, cnt, pds]) & !5, 0);
    let pd = rt.mem.read_u64(pds);
    // properties2 with a Vulkan 1.2 properties element: output chain filled by the driver
    let p12 = z(736);
    w32(p12, 0, 52);
    let props = z(840);
    w32(props, 0, 1000059001);
    w64(props, 8, p12);
    call(&rt, &mut r, "vkGetPhysicalDeviceProperties2", &[pd, props]);
    let api = rt.mem.read_u32(props + 16);
    assert!(api >= (1 << 22) | (2 << 12), "device api {api:#x} below 1.2");
    // features2 + 1.2 features, then the same chain enables them at device creation
    let f12 = z(208);
    w32(f12, 0, 51);
    let f2 = z(240);
    w32(f2, 0, 1000059000);
    w64(f2, 8, f12);
    call(&rt, &mut r, "vkGetPhysicalDeviceFeatures2", &[pd, f2]);
    let (dual_src, indep) = (rt.mem.read_u32(f2 + 16 + 4 * 4), rt.mem.read_u32(f2 + 16 + 4 * 5));
    assert!(dual_src <= 1 && indep <= 1);
    // queue family with graphics and present
    call(&rt, &mut r, "vkGetPhysicalDeviceQueueFamilyProperties", &[pd, cnt, 0]);
    let nq = rt.mem.read_u32(cnt) as u64;
    let qf = z(24 * nq);
    call(&rt, &mut r, "vkGetPhysicalDeviceQueueFamilyProperties", &[pd, cnt, qf]);
    let sup = z(8);
    let family = (0..nq as u32)
        .find(|&i| {
            rt.mem.read_u32(qf + 24 * i as u64) & 1 != 0 && {
                vk(&rt, &mut r, "vkGetPhysicalDeviceSurfaceSupportKHR", &[pd, i as u64, surf, sup]);
                rt.mem.read_u32(sup) != 0
            }
        })
        .expect("graphics+present family") as u64;
    // device
    let prio = z(8);
    rt.mem.write(prio, &1f32.to_le_bytes());
    let qci = z(40);
    w32(qci, 0, 2);
    w32(qci, 20, family as u32);
    w32(qci, 24, 1);
    w64(qci, 32, prio);
    let dext = z(8);
    w64(dext, 0, gstr(&rt, "VK_KHR_swapchain"));
    let dci = z(72);
    w32(dci, 0, 3);
    w64(dci, 8, f2);
    w32(dci, 20, 1);
    w64(dci, 24, qci);
    w32(dci, 48, 1);
    w64(dci, 56, dext);
    let dev_p = z(8);
    assert_eq!(vk(&rt, &mut r, "vkCreateDevice", &[pd, dci, 0, dev_p]), 0, "vkCreateDevice");
    let dev = rt.mem.read_u64(dev_p);
    // the device table: every command a renderer fetches resolves to a guest thunk
    for n in [
        "vkCreateSwapchainKHR", "vkGetSwapchainImagesKHR", "vkAcquireNextImageKHR", "vkQueuePresentKHR", "vkCreateRenderPass", "vkCreateGraphicsPipelines",
        "vkCmdSetDepthBias", "vkCmdSetBlendConstants", "vkCmdSetLineWidth", "vkCmdSetDepthBounds", "vkCmdPipelineBarrier", "vkGetBufferMemoryRequirements2",
    ] {
        assert_ne!(gp(&rt, &mut r, dev, n), 0, "{n}");
    }
    assert_eq!(gp(&rt, &mut r, dev, "vkNotACommand"), 0);
    let q = z(8);
    call(&rt, &mut r, "vkGetDeviceQueue", &[dev, family, 0, q]);
    let queue = rt.mem.read_u64(q);
    assert_ne!(queue, 0);
    // swapchain
    let caps = z(52);
    assert_eq!(vk(&rt, &mut r, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR", &[pd, surf, caps]), 0);
    let (min_img, ext_w, ext_h) = (rt.mem.read_u32(caps), rt.mem.read_u32(caps + 8), rt.mem.read_u32(caps + 12));
    let (ext_w, ext_h) = if ext_w == 0xFFFF_FFFF || ext_w == 0 { (320, 200) } else { (ext_w, ext_h) };
    vk(&rt, &mut r, "vkGetPhysicalDeviceSurfaceFormatsKHR", &[pd, surf, cnt, 0]);
    let nf = rt.mem.read_u32(cnt) as u64;
    let fm = z(8 * nf);
    vk(&rt, &mut r, "vkGetPhysicalDeviceSurfaceFormatsKHR", &[pd, surf, cnt, fm]);
    let (format, space) = (rt.mem.read_u32(fm), rt.mem.read_u32(fm + 4));
    let sci = z(104);
    w32(sci, 0, 1000001000);
    w64(sci, 24, surf);
    w32(sci, 32, min_img.max(2));
    w32(sci, 36, format);
    w32(sci, 40, space);
    w32(sci, 44, ext_w);
    w32(sci, 48, ext_h);
    w32(sci, 52, 1);
    w32(sci, 56, 0x10); // color attachment
    w32(sci, 80, 1); // identity transform
    w32(sci, 84, 1); // opaque
    w32(sci, 88, 2); // FIFO
    w32(sci, 92, 1);
    let sc_p = z(8);
    assert_eq!(vk(&rt, &mut r, "vkCreateSwapchainKHR", &[dev, sci, 0, sc_p]), 0, "vkCreateSwapchainKHR");
    let sc = rt.mem.read_u64(sc_p);
    call(&rt, &mut r, "vkGetSwapchainImagesKHR", &[dev, sc, cnt, 0]);
    let ni = rt.mem.read_u32(cnt) as u64;
    assert!(ni >= 1);
    let imgs = z(8 * ni);
    call(&rt, &mut r, "vkGetSwapchainImagesKHR", &[dev, sc, cnt, imgs]);
    // render pass: one color attachment, cleared, presented
    let att = z(36);
    w32(att, 4, format);
    w32(att, 8, 1);
    w32(att, 12, 1); // clear
    w32(att, 16, 0); // store
    w32(att, 20, 2);
    w32(att, 24, 1);
    w32(att, 32, 1000001002);
    let aref = z(8);
    w32(aref, 4, 2);
    let sub = z(72);
    w32(sub, 24, 1);
    w64(sub, 32, aref);
    let rpci = z(64);
    w32(rpci, 0, 38);
    w32(rpci, 20, 1);
    w64(rpci, 24, att);
    w32(rpci, 32, 1);
    w64(rpci, 40, sub);
    let h = z(8);
    assert_eq!(call(&rt, &mut r, "vkCreateRenderPass", &[dev, rpci, 0, h]) as u32, 0);
    let rp = rt.mem.read_u64(h);
    // image views and framebuffers
    let mut fbs = vec![];
    for i in 0..ni {
        let ivci = z(80);
        w32(ivci, 0, 15);
        w64(ivci, 24, rt.mem.read_u64(imgs + 8 * i));
        w32(ivci, 32, 1);
        w32(ivci, 36, format);
        w32(ivci, 56, 1);
        w32(ivci, 64, 1);
        w32(ivci, 72, 1);
        assert_eq!(call(&rt, &mut r, "vkCreateImageView", &[dev, ivci, 0, h]) as u32, 0);
        let view = z(8);
        w64(view, 0, rt.mem.read_u64(h));
        let fci = z(64);
        w32(fci, 0, 37);
        w64(fci, 24, rp);
        w32(fci, 32, 1);
        w64(fci, 40, view);
        w32(fci, 48, ext_w);
        w32(fci, 52, ext_h);
        w32(fci, 56, 1);
        assert_eq!(call(&rt, &mut r, "vkCreateFramebuffer", &[dev, fci, 0, h]) as u32, 0);
        fbs.push(rt.mem.read_u64(h));
    }
    // pipeline from SPIR-V
    let mut mods = vec![];
    for model in [0u32, 4] {
        let code = spirv_empty_main(model);
        let c = z(code.len() as u64);
        rt.mem.write(c, &code);
        let smci = z(40);
        w32(smci, 0, 16);
        w64(smci, 24, code.len() as u64);
        w64(smci, 32, c);
        assert_eq!(call(&rt, &mut r, "vkCreateShaderModule", &[dev, smci, 0, h]) as u32, 0, "vkCreateShaderModule");
        mods.push(rt.mem.read_u64(h));
    }
    let plci = z(48);
    w32(plci, 0, 30);
    assert_eq!(call(&rt, &mut r, "vkCreatePipelineLayout", &[dev, plci, 0, h]) as u32, 0);
    let layout = rt.mem.read_u64(h);
    let stages = z(96);
    for (i, (stage, m)) in [(1u32, mods[0]), (0x10, mods[1])].into_iter().enumerate() {
        let s = stages + 48 * i as u64;
        w32(s, 0, 18);
        w32(s, 20, stage);
        w64(s, 24, m);
        w64(s, 32, gstr(&rt, "main"));
    }
    let vi = z(48);
    w32(vi, 0, 19);
    let ia = z(32);
    w32(ia, 0, 20);
    w32(ia, 20, 3);
    let vp = z(48);
    w32(vp, 0, 22);
    w32(vp, 20, 1);
    w32(vp, 32, 1);
    let rs = z(64);
    w32(rs, 0, 23);
    rt.mem.write(rs + 56, &1f32.to_le_bytes());
    let ms = z(48);
    w32(ms, 0, 24);
    w32(ms, 20, 1);
    let cba = z(32);
    w32(cba, 28, 0xF);
    let cb = z(56);
    w32(cb, 0, 26);
    w32(cb, 28, 1);
    w64(cb, 32, cba);
    let dyns = z(16);
    for (i, d) in [0u32, 1, 2, 3, 4].iter().enumerate() {
        w32(dyns, 4 * i as u64, *d); // viewport, scissor, line width, depth bias, blend constants
    }
    let dy = z(32);
    w32(dy, 0, 27);
    w32(dy, 20, 5);
    w64(dy, 24, dyns);
    let gpci = z(144);
    w32(gpci, 0, 28);
    w32(gpci, 20, 2);
    for (o, v) in [(24, stages), (32, vi), (40, ia), (56, vp), (64, rs), (72, ms), (88, cb), (96, dy), (104, layout), (112, rp)] {
        w64(gpci, o, v);
    }
    w32(gpci, 136, 0xFFFF_FFFF);
    assert_eq!(call(&rt, &mut r, "vkCreateGraphicsPipelines", &[dev, 0, 1, gpci, 0, h]) as u32, 0, "vkCreateGraphicsPipelines");
    let pipe = rt.mem.read_u64(h);
    // command buffer
    let cpci = z(24);
    w32(cpci, 0, 39);
    w32(cpci, 20, family as u32);
    assert_eq!(call(&rt, &mut r, "vkCreateCommandPool", &[dev, cpci, 0, h]) as u32, 0);
    let pool = rt.mem.read_u64(h);
    let cbai = z(32);
    w32(cbai, 0, 40);
    w64(cbai, 16, pool);
    w32(cbai, 28, 1);
    assert_eq!(call(&rt, &mut r, "vkAllocateCommandBuffers", &[dev, cbai, h]) as u32, 0);
    let cmd = rt.mem.read_u64(h);
    let sem_ci = z(24);
    w32(sem_ci, 0, 9);
    let (sem_acq, sem_done) = (z(8), z(8));
    call(&rt, &mut r, "vkCreateSemaphore", &[dev, sem_ci, 0, sem_acq]);
    call(&rt, &mut r, "vkCreateSemaphore", &[dev, sem_ci, 0, sem_done]);
    let idx = z(8);
    assert_eq!(call(&rt, &mut r, "vkAcquireNextImageKHR", &[dev, sc, u64::MAX, rt.mem.read_u64(sem_acq), 0, idx]) as u32 & !0x3, 0, "acquire");
    let frame = rt.mem.read_u32(idx) as usize;
    let bi = z(32);
    w32(bi, 0, 42);
    assert_eq!(call(&rt, &mut r, "vkBeginCommandBuffer", &[cmd, bi]) as u32, 0);
    let clear = z(16);
    rt.mem.write(clear, &0.2f32.to_le_bytes());
    rt.mem.write(clear + 8, &0.8f32.to_le_bytes());
    rt.mem.write(clear + 12, &1f32.to_le_bytes());
    let rbi = z(64);
    w32(rbi, 0, 43);
    w64(rbi, 16, rp);
    w64(rbi, 24, fbs[frame]);
    w32(rbi, 40, ext_w);
    w32(rbi, 44, ext_h);
    w32(rbi, 48, 1);
    w64(rbi, 56, clear);
    call(&rt, &mut r, "vkCmdBeginRenderPass", &[cmd, rbi, 0]);
    call(&rt, &mut r, "vkCmdBindPipeline", &[cmd, 0, pipe]);
    let viewport = z(24);
    rt.mem.write(viewport + 8, &(ext_w as f32).to_le_bytes());
    rt.mem.write(viewport + 12, &(ext_h as f32).to_le_bytes());
    rt.mem.write(viewport + 20, &1f32.to_le_bytes());
    call(&rt, &mut r, "vkCmdSetViewport", &[cmd, 0, 1, viewport]);
    let scissor = z(16);
    w32(scissor, 8, ext_w);
    w32(scissor, 12, ext_h);
    call(&rt, &mut r, "vkCmdSetScissor", &[cmd, 0, 1, scissor]);
    // floats arrive in XMM registers under System V
    r.xmm[0][0] = 1f32.to_bits() as u64;
    call(&rt, &mut r, "vkCmdSetLineWidth", &[cmd]);
    r.xmm[0][0] = 0;
    r.xmm[1][0] = 0;
    r.xmm[2][0] = 0;
    call(&rt, &mut r, "vkCmdSetDepthBias", &[cmd]);
    call(&rt, &mut r, "vkCmdSetBlendConstants", &[cmd, z(16)]);
    call(&rt, &mut r, "vkCmdDraw", &[cmd, 3, 1, 0, 0]);
    call(&rt, &mut r, "vkCmdEndRenderPass", &[cmd]);
    assert_eq!(call(&rt, &mut r, "vkEndCommandBuffer", &[cmd]) as u32, 0);
    let (cbs, stage_mask, waits, sigs) = (z(8), z(8), z(8), z(8));
    w64(cbs, 0, cmd);
    w32(stage_mask, 0, 0x400);
    w64(waits, 0, rt.mem.read_u64(sem_acq));
    w64(sigs, 0, rt.mem.read_u64(sem_done));
    let si = z(72);
    w32(si, 0, 4);
    w32(si, 16, 1);
    w64(si, 24, waits);
    w64(si, 32, stage_mask);
    w32(si, 40, 1);
    w64(si, 48, cbs);
    w32(si, 56, 1);
    w64(si, 64, sigs);
    assert_eq!(call(&rt, &mut r, "vkQueueSubmit", &[queue, 1, si, 0]) as u32, 0, "vkQueueSubmit");
    let (scs, ids) = (z(8), z(8));
    w64(scs, 0, sc);
    w32(ids, 0, frame as u32);
    let pi = z(64);
    w32(pi, 0, 1000001001);
    w32(pi, 16, 1);
    w64(pi, 24, sigs);
    w32(pi, 32, 1);
    w64(pi, 40, scs);
    w64(pi, 48, ids);
    let pres = call(&rt, &mut r, "vkQueuePresentKHR", &[queue, pi]) as u32 as i32;
    assert!(pres == 0 || pres == 1000001003, "vkQueuePresentKHR -> {pres}");
    assert_eq!(call(&rt, &mut r, "vkQueueWaitIdle", &[queue]) as u32, 0);
    call(&rt, &mut r, "vkDeviceWaitIdle", &[dev]);
    call(&rt, &mut r, "vkDestroySwapchainKHR", &[dev, sc, 0]);
    call(&rt, &mut r, "vkDestroyDevice", &[dev, 0]);
    call(&rt, &mut r, "vkDestroySurfaceKHR", &[inst, surf, 0]);
    call(&rt, &mut r, "vkDestroyInstance", &[inst, 0]);
    call(&rt, &mut r, "XDestroyWindow", &[dpy, win]);
}

static INST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
