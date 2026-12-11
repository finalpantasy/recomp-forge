//! Xlib on Win32: `Display`, `Window` and `XEvent` structures are built in guest memory with the
//! public Xlib.h layouts (LP64); windows live on the UI thread (see `win`); Win32 messages become
//! queued XEvents that `XCheckIfEvent` / `XNextEvent` hand to the guest.

use crate::win::*;
use recomp_rt_linux::regs::*;
use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

pub const KEY_PRESS: u32 = 2;
pub const KEY_RELEASE: u32 = 3;
pub const BUTTON_PRESS: u32 = 4;
pub const BUTTON_RELEASE: u32 = 5;
pub const MOTION_NOTIFY: u32 = 6;
pub const FOCUS_IN: u32 = 9;
pub const FOCUS_OUT: u32 = 10;
pub const EXPOSE: u32 = 12;
pub const DESTROY_NOTIFY: u32 = 17;
pub const MAP_NOTIFY: u32 = 19;
pub const CONFIGURE_NOTIFY: u32 = 22;
pub const CLIENT_MESSAGE: u32 = 33;
pub const EVENT_SIZE: usize = 192;

pub const ROOT_WINDOW: u32 = 0x100;
const FIRST_XID: u32 = 0x400000;
const FIRST_ATOM: u32 = 0x100;

pub type XEvent = [u8; EVENT_SIZE];

struct Win {
    hwnd: usize,
    hdc: usize,
    display: u64,
    blank_cursor: bool,
    delete_atom: bool,
    w: i32,
    h: i32,
    x: i32,
    y: i32,
    overlapped: bool,
    fullscreen: bool,
    saved: (isize, RECT),
    /// Windowed style (`WS_*`) without the visible bit; changed by `XSetWMNormalHints`.
    style: u32,
    /// Min and max client size from the size hints, for `WM_GETMINMAXINFO`.
    min: Option<(i32, i32)>,
    max: Option<(i32, i32)>,
}

#[derive(Default)]
struct State {
    wins: HashMap<u32, Win>,
    by_hwnd: HashMap<usize, u32>,
    atoms: Vec<String>,
    queue: VecDeque<(u64, XEvent)>,
    next_id: u32,
    serial: u64,
    ev_id: u64,
    pixmaps: HashMap<u32, Vec<u8>>,
    cursors: HashMap<u32, bool>,
    contexts: HashMap<(u32, i32), u64>,
    hidden: bool,
    next_quark: u64,
}

fn st() -> std::sync::MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    let m = S.get_or_init(|| {
        let mut s = State { next_id: FIRST_XID, next_quark: 1, ..Default::default() };
        for n in ["WM_PROTOCOLS", "WM_DELETE_WINDOW", "_NET_WM_STATE", "_NET_WM_STATE_FULLSCREEN", "_NET_WM_NAME", "UTF8_STRING"] {
            s.atoms.push(n.to_string());
        }
        Mutex::new(s)
    });
    m.lock().unwrap_or_else(|e| e.into_inner())
}

const A_WM_PROTOCOLS: u32 = FIRST_ATOM;
const A_WM_DELETE: u32 = FIRST_ATOM + 1;
const A_NET_WM_STATE: u32 = FIRST_ATOM + 2;
const A_NET_WM_FULLSCREEN: u32 = FIRST_ATOM + 3;
const A_NET_WM_NAME: u32 = FIRST_ATOM + 4;

/// When set, `XMapWindow` does not show the window (tests, headless runs).
pub fn set_hidden(h: bool) {
    st().hidden = h;
}

pub fn hwnd_of(window: u64) -> Option<usize> {
    st().wins.get(&(window as u32)).map(|w| w.hwnd)
}
pub fn hdc_of(window: u64) -> Option<usize> {
    st().wins.get(&(window as u32)).map(|w| w.hdc)
}
pub fn size_of(window: u64) -> Option<(i32, i32)> {
    st().wins.get(&(window as u32)).map(|w| (w.w, w.h))
}

// ---- event construction ------------------------------------------------------------------

fn put32(e: &mut XEvent, off: usize, v: u32) {
    e[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(e: &mut XEvent, off: usize, v: u64) {
    e[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn get32(e: &XEvent, off: usize) -> u32 {
    u32::from_le_bytes(e[off..off + 4].try_into().unwrap())
}
pub fn get64(e: &XEvent, off: usize) -> u64 {
    u64::from_le_bytes(e[off..off + 8].try_into().unwrap())
}

fn base_event(ty: u32, display: u64, window: u32, serial: u64) -> XEvent {
    let mut e = [0u8; EVENT_SIZE];
    put32(&mut e, 0, ty);
    put64(&mut e, 8, serial);
    put64(&mut e, 24, display);
    put64(&mut e, 32, window as u64);
    e
}

fn push(s: &mut State, e: XEvent) {
    s.ev_id += 1;
    let id = s.ev_id;
    s.queue.push_back((id, e));
    if s.queue.len() > 4096 {
        s.queue.pop_front();
    }
}

fn modifier_state() -> u32 {
    let down = |vk: i32| unsafe { GetKeyState(vk) } < 0;
    let on = |vk: i32| unsafe { GetKeyState(vk) } & 1 != 0;
    let mut m = 0;
    if down(0x10) {
        m |= 1;
    }
    if on(0x14) {
        m |= 2;
    }
    if down(0x11) {
        m |= 4;
    }
    if down(0x12) {
        m |= 8;
    }
    if on(0x90) {
        m |= 16;
    }
    if down(0x5B) || down(0x5C) {
        m |= 64;
    }
    if down(1) {
        m |= 0x100;
    }
    if down(4) {
        m |= 0x200;
    }
    if down(2) {
        m |= 0x400;
    }
    m
}

/// evdev code -> (scan code, extended) as Windows reports it.
fn evdev_to_scan(code: u32) -> Option<(u32, bool)> {
    const EXT: [(u32, u32); 18] = [
        (96, 0x1C), (97, 0x1D), (98, 0x35), (99, 0x37), (100, 0x38), (102, 0x47), (103, 0x48), (104, 0x49), (105, 0x4B),
        (106, 0x4D), (107, 0x4F), (108, 0x50), (109, 0x51), (110, 0x52), (111, 0x53), (125, 0x5B), (126, 0x5C), (127, 0x5D),
    ];
    if let Some(&(_, s)) = EXT.iter().find(|(e, _)| *e == code) {
        return Some((s, true));
    }
    if (1..=0x58).contains(&code) {
        return Some((code, false));
    }
    None
}
fn scan_to_evdev(scan: u32, ext: bool) -> Option<u32> {
    if !ext {
        return if (1..=0x58).contains(&scan) { Some(scan) } else { None };
    }
    (96..=127).find(|c| evdev_to_scan(*c) == Some((scan, true)))
}

fn mouse_event(s: &mut State, id: u32, ty: u32, lp: isize, button_or_hint: u32, hwnd: usize, screen_coords: bool) {
    let Some(w) = s.wins.get(&id) else { return };
    let mut p = POINT { x: (lp & 0xFFFF) as i16 as i32, y: ((lp >> 16) & 0xFFFF) as i16 as i32 };
    let mut sp = p;
    unsafe {
        if screen_coords {
            ScreenToClient(hwnd, &mut p);
        } else {
            ClientToScreen(hwnd, &mut sp);
        }
    }
    let mut e = base_event(ty, w.display, id, s.serial);
    put64(&mut e, 40, ROOT_WINDOW as u64);
    put32(&mut e, 56, unsafe { GetTickCount() });
    put32(&mut e, 64, p.x as u32);
    put32(&mut e, 68, p.y as u32);
    put32(&mut e, 72, sp.x as u32);
    put32(&mut e, 76, sp.y as u32);
    put32(&mut e, 80, modifier_state());
    put32(&mut e, 84, button_or_hint);
    put32(&mut e, 88, 1);
    s.serial += 1;
    push(s, e);
}

fn key_event(s: &mut State, id: u32, ty: u32, lp: isize) {
    let Some(w) = s.wins.get(&id) else { return };
    let scan = ((lp >> 16) & 0xFF) as u32;
    let ext = (lp >> 24) & 1 != 0;
    let Some(code) = scan_to_evdev(scan, ext) else { return };
    let mut e = base_event(ty, w.display, id, s.serial);
    put64(&mut e, 40, ROOT_WINDOW as u64);
    put32(&mut e, 56, unsafe { GetTickCount() });
    put32(&mut e, 80, modifier_state());
    put32(&mut e, 84, code + 8);
    put32(&mut e, 88, 1);
    s.serial += 1;
    push(s, e);
}

fn configure_event(s: &mut State, id: u32, hwnd: usize) {
    let mut cr = RECT::default();
    let mut o = POINT::default();
    unsafe {
        GetClientRect(hwnd, &mut cr);
        ClientToScreen(hwnd, &mut o);
    }
    let Some(w) = s.wins.get_mut(&id) else { return };
    w.w = cr.right - cr.left;
    w.h = cr.bottom - cr.top;
    w.x = o.x;
    w.y = o.y;
    let (display, ww, wh, wx, wy) = (w.display, w.w, w.h, w.x, w.y);
    let mut e = base_event(CONFIGURE_NOTIFY, display, id, s.serial);
    put64(&mut e, 40, id as u64);
    put32(&mut e, 48, wx as u32);
    put32(&mut e, 52, wy as u32);
    put32(&mut e, 56, ww as u32);
    put32(&mut e, 60, wh as u32);
    s.serial += 1;
    push(s, e);
}

/// Window procedure hook: turn a Win32 message into XEvents. `Some` = handled with that result.
pub fn on_message(hwnd: usize, msg: u32, wp: usize, lp: isize) -> Option<isize> {
    let mut s = st();
    let id = *s.by_hwnd.get(&hwnd)?;
    match msg {
        0x24 => {
            // WM_GETMINMAXINFO: outer track sizes from the min and max client sizes of the hints
            let (style, min, max) = { let w = s.wins.get(&id)?; (w.style, w.min, w.max) };
            let outer = |c: (i32, i32)| {
                let mut rc = RECT { left: 0, top: 0, right: c.0, bottom: c.1 };
                unsafe { AdjustWindowRectEx(&mut rc, style, 0, 0) };
                (rc.right - rc.left, rc.bottom - rc.top)
            };
            let mm = lp as *mut i32;
            if let Some(m) = min {
                let o = outer(m);
                unsafe { *mm.add(6) = o.0; *mm.add(7) = o.1 };
            }
            if let Some(m) = max {
                let o = outer(m);
                unsafe { *mm.add(8) = o.0; *mm.add(9) = o.1 };
            }
            Some(0)
        }
        0x100 | 0x104 => {
            let ty = if lp & (1 << 30) != 0 { KEY_RELEASE } else { 0 };
            if ty == KEY_RELEASE {
                key_event(&mut s, id, KEY_RELEASE, lp); // X reports autorepeat as release + press
            }
            key_event(&mut s, id, KEY_PRESS, lp);
            Some(if msg == 0x104 { 0 } else { 0 })
        }
        0x101 | 0x105 => {
            key_event(&mut s, id, KEY_RELEASE, lp);
            Some(0)
        }
        0x200 => {
            mouse_event(&mut s, id, MOTION_NOTIFY, lp, 0, hwnd, false);
            Some(0)
        }
        0x201 | 0x204 | 0x207 => {
            let b = match msg {
                0x201 => 1,
                0x207 => 2,
                _ => 3,
            };
            mouse_event(&mut s, id, BUTTON_PRESS, lp, b, hwnd, false);
            Some(0)
        }
        0x202 | 0x205 | 0x208 => {
            let b = match msg {
                0x202 => 1,
                0x208 => 2,
                _ => 3,
            };
            mouse_event(&mut s, id, BUTTON_RELEASE, lp, b, hwnd, false);
            Some(0)
        }
        0x20A => {
            let delta = ((wp >> 16) & 0xFFFF) as i16;
            let b = if delta > 0 { 4 } else { 5 };
            for _ in 0..(delta.unsigned_abs() as u32 / 120).max(1) {
                mouse_event(&mut s, id, BUTTON_PRESS, lp, b, hwnd, true);
                mouse_event(&mut s, id, BUTTON_RELEASE, lp, b, hwnd, true);
            }
            Some(0)
        }
        7 | 8 => {
            let display = s.wins[&id].display;
            let mut e = base_event(if msg == 7 { FOCUS_IN } else { FOCUS_OUT }, display, id, s.serial);
            put32(&mut e, 44, 3);
            s.serial += 1;
            push(&mut s, e);
            None
        }
        3 | 5 => {
            configure_event(&mut s, id, hwnd);
            None
        }
        0xF => {
            let display = s.wins[&id].display;
            let (w, h) = (s.wins[&id].w, s.wins[&id].h);
            let mut e = base_event(EXPOSE, display, id, s.serial);
            put32(&mut e, 48, w as u32);
            put32(&mut e, 52, h as u32);
            s.serial += 1;
            push(&mut s, e);
            None
        }
        0x14 => Some(1),
        0x20 => {
            if (lp & 0xFFFF) == 1 && s.wins[&id].blank_cursor {
                unsafe { SetCursor(0) };
                Some(1)
            } else {
                None
            }
        }
        0x10 => {
            let display = s.wins[&id].display;
            let mut e = base_event(CLIENT_MESSAGE, display, id, s.serial);
            put64(&mut e, 40, A_WM_PROTOCOLS as u64);
            put32(&mut e, 48, 32);
            put64(&mut e, 56, A_WM_DELETE as u64);
            put64(&mut e, 64, unsafe { GetTickCount() } as u64);
            s.serial += 1;
            push(&mut s, e);
            Some(0)
        }
        2 => {
            let display = s.wins[&id].display;
            let mut e = base_event(DESTROY_NOTIFY, display, id, s.serial);
            put64(&mut e, 40, id as u64);
            s.serial += 1;
            push(&mut s, e);
            None
        }
        _ => None,
    }
}

/// Queue an event as if the window system had sent it (used by tests and `XSendEvent`).
pub fn inject(e: XEvent) {
    push(&mut st(), e);
}

// ---- guest memory helpers ------------------------------------------------------------------

fn w32(rt: &Runtime, a: u64, v: u32) {
    rt.mem.write_u32(a, v);
}
fn w64(rt: &Runtime, a: u64, v: u64) {
    rt.mem.write_u64(a, v);
}
fn wstr(rt: &Runtime, a: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    rt.mem.write(a, &b);
}
fn stack_arg(rt: &Runtime, r: &Regs, i: u64) -> u64 {
    rt.mem.read_u64(r.rsp() + 8 + 8 * i)
}
fn cstring(rt: &Runtime, a: u64) -> String {
    rt.mem.cstr(a).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
fn alloc(rt: &Runtime, n: u64) -> u64 {
    rt.mem.arena_alloc(n, 16).unwrap_or(0)
}

/// Screen size of the primary monitor.
fn screen_size() -> (i32, i32) {
    unsafe { (GetSystemMetrics(0), GetSystemMetrics(1)) }
}

// ---- display ---------------------------------------------------------------------------

/// Layout from the public Xlib.h `_XDisplay` / `Screen` / `Visual` / `Depth` structs (LP64).
pub fn x_open_display(rt: &Arc<Runtime>, r: &mut Regs) {
    let base = alloc(rt, 1024);
    if base == 0 {
        return r.set_ret(0);
    }
    let (sw, sh) = screen_size();
    let (disp, screen, visual, depth, fmt, vendor, name) = (base, base + 256, base + 384, base + 448, base + 464, base + 512, base + 544);
    wstr(rt, vendor, "The X.Org Foundation");
    wstr(rt, name, ":0");
    w32(rt, disp + 16, 3); // fd
    w32(rt, disp + 24, 11); // proto_major_version
    w64(rt, disp + 32, vendor);
    w32(rt, disp + 84, 32); // bitmap_unit
    w32(rt, disp + 88, 32); // bitmap_pad
    w32(rt, disp + 96, 1); // nformats
    w64(rt, disp + 104, fmt);
    w32(rt, disp + 116, 12101004); // release
    w64(rt, disp + 192, 65535); // max_request_size
    w64(rt, disp + 216, name);
    w32(rt, disp + 224, 0); // default_screen
    w32(rt, disp + 228, 1); // nscreens
    w64(rt, disp + 232, screen);
    w64(rt, screen + 8, disp);
    w64(rt, screen + 16, ROOT_WINDOW as u64);
    w32(rt, screen + 24, sw as u32);
    w32(rt, screen + 28, sh as u32);
    w32(rt, screen + 32, (sw * 254 / 960) as u32);
    w32(rt, screen + 36, (sh * 254 / 960) as u32);
    w32(rt, screen + 40, 1); // ndepths
    w64(rt, screen + 48, depth);
    w32(rt, screen + 56, 24); // root_depth
    w64(rt, screen + 64, visual);
    w64(rt, screen + 88, 0xFFFFFF); // white_pixel
    w32(rt, screen + 104, 1);
    w32(rt, screen + 108, 1);
    w64(rt, visual + 8, 0x21); // visualid
    w32(rt, visual + 16, 4); // TrueColor
    w64(rt, visual + 24, 0xFF0000);
    w64(rt, visual + 32, 0xFF00);
    w64(rt, visual + 40, 0xFF);
    w32(rt, visual + 48, 8);
    w32(rt, visual + 52, 256);
    w32(rt, depth, 24);
    w32(rt, depth + 4, 1);
    w64(rt, depth + 8, visual);
    w32(rt, fmt + 8, 24);
    w32(rt, fmt + 12, 32);
    w32(rt, fmt + 16, 32);
    r.set_ret(disp);
}

fn zero(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(0);
}
fn one(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(1);
}

fn x_intern_atom(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = cstring(rt, r.arg(1));
    let only_if_exists = r.arg(2) as u32 != 0;
    let mut s = st();
    let idx = match s.atoms.iter().position(|a| *a == name) {
        Some(i) => i,
        None if only_if_exists => return r.set_ret(0),
        None => {
            s.atoms.push(name);
            s.atoms.len() - 1
        }
    };
    r.set_ret(FIRST_ATOM as u64 + idx as u64);
}

fn x_alloc_size_hints(rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(alloc(rt, 80));
}

fn x_create_window(rt: &Arc<Runtime>, r: &mut Regs) {
    let dpy = r.arg(0);
    let (mut x, mut y) = (r.arg(2) as i32, r.arg(3) as i32);
    let (w, h) = ((r.arg(4) as i32).max(1), (r.arg(5) as i32).max(1));
    let valuemask = stack_arg(rt, r, 4);
    let attrs = stack_arg(rt, r, 5);
    let override_redirect = valuemask & (1 << 9) != 0 && attrs != 0 && rt.mem.read_u32(attrs + 88) != 0;
    let (style, overlapped) = if override_redirect { (WS_POPUP, false) } else { (WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, true) };
    let default_pos = overlapped && x == 0 && y == 0;
    if default_pos {
        x = 0x8000_0000u32 as i32;
        y = 0x8000_0000u32 as i32;
    }
    let (hwnd, hdc) = on_ui(|| unsafe {
        let mut rc = RECT { left: 0, top: 0, right: w, bottom: h };
        AdjustWindowRectEx(&mut rc, style, 0, 0);
        let cls = class_name();
        let title = wide("");
        let hwnd = CreateWindowExW(0, cls.as_ptr(), title.as_ptr(), style, x, y, rc.right - rc.left, rc.bottom - rc.top, 0, 0, instance(), std::ptr::null_mut());
        (hwnd, if hwnd != 0 { GetDC(hwnd) } else { 0 })
    });
    if hwnd == 0 {
        return r.set_ret(0);
    }
    let mut s = st();
    let id = s.next_id;
    s.next_id += 1;
    s.wins.insert(
        id,
        Win { hwnd, hdc, display: dpy, blank_cursor: false, delete_atom: false, w, h, x, y, overlapped, fullscreen: false, saved: (0, RECT::default()), style, min: None, max: None },
    );
    s.by_hwnd.insert(hwnd, id);
    r.set_ret(id as u64);
}

fn x_destroy_window(_: &Arc<Runtime>, r: &mut Regs) {
    let id = r.arg(1) as u32;
    let hwnd = {
        let s = st();
        s.wins.get(&id).map(|w| w.hwnd)
    };
    if let Some(h) = hwnd {
        on_ui(|| unsafe { DestroyWindow(h) });
        let mut s = st();
        s.wins.remove(&id);
        s.by_hwnd.remove(&h);
    }
    r.set_ret(1);
}

fn x_map_window(_: &Arc<Runtime>, r: &mut Regs) {
    let id = r.arg(1) as u32;
    let (hwnd, hidden, display) = {
        let s = st();
        match s.wins.get(&id) {
            Some(w) => (w.hwnd, s.hidden, w.display),
            None => return r.set_ret(0),
        }
    };
    if !hidden {
        on_ui(|| unsafe { ShowWindow(hwnd, 5) });
    }
    let mut s = st();
    let ser = s.serial;
    let mut m = base_event(MAP_NOTIFY, display, id, ser);
    put64(&mut m, 40, id as u64);
    push(&mut s, m);
    let (w, h) = (s.wins[&id].w, s.wins[&id].h);
    let mut e = base_event(EXPOSE, display, id, ser);
    put32(&mut e, 48, w as u32);
    put32(&mut e, 52, h as u32);
    push(&mut s, e);
    if hidden {
        push(&mut s, base_event(FOCUS_IN, display, id, ser));
    }
    s.serial += 1;
    r.set_ret(1);
}

fn x_unmap_window(_: &Arc<Runtime>, r: &mut Regs) {
    if let Some(h) = hwnd_of(r.arg(1)) {
        on_ui(|| unsafe { ShowWindow(h, 0) });
    }
    r.set_ret(1);
}

fn move_resize(id: u32, x: Option<i32>, y: Option<i32>, size: Option<(i32, i32)>) {
    let (hwnd, ov, cur) = {
        let s = st();
        match s.wins.get(&id) {
            Some(w) => (w.hwnd, w.overlapped.then_some(w.style), (w.x, w.y, w.w, w.h)),
            None => return,
        }
    };
    let (x, y) = (x.unwrap_or(cur.0), y.unwrap_or(cur.1));
    let (w, h) = size.unwrap_or((cur.2, cur.3));
    on_ui(|| unsafe {
        let mut rc = RECT { left: 0, top: 0, right: w, bottom: h };
        if let Some(st) = ov {
            AdjustWindowRectEx(&mut rc, st, 0, 0);
        }
        // SWP_NOZORDER | SWP_NOACTIVATE
        SetWindowPos(hwnd, 0, x + rc.left, y + rc.top, rc.right - rc.left, rc.bottom - rc.top, 0x14);
    });
}

fn x_move_window(_: &Arc<Runtime>, r: &mut Regs) {
    move_resize(r.arg(1) as u32, Some(r.arg(2) as i32), Some(r.arg(3) as i32), None);
    r.set_ret(1);
}
fn x_move_resize_window(_: &Arc<Runtime>, r: &mut Regs) {
    move_resize(r.arg(1) as u32, Some(r.arg(2) as i32), Some(r.arg(3) as i32), Some((r.arg(4) as i32, r.arg(5) as i32)));
    r.set_ret(1);
}

fn x_store_name(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = cstring(rt, r.arg(2));
    if let Some(h) = hwnd_of(r.arg(1)) {
        let w = wide(&name);
        on_ui(|| unsafe { SetWindowTextW(h, w.as_ptr()) });
    }
    r.set_ret(1);
}

fn x_change_property(rt: &Arc<Runtime>, r: &mut Regs) {
    // (dpy, w, property, type, format, mode, data, nelements)
    let (prop, format) = (r.arg(2) as u32, r.arg(4) as u32);
    let (data, n) = (stack_arg(rt, r, 1), stack_arg(rt, r, 2) as usize);
    if prop == A_NET_WM_NAME && format == 8 {
        if let Some(b) = rt.mem.read_vec(data, n) {
            let s = String::from_utf8_lossy(&b).into_owned();
            if let Some(h) = hwnd_of(r.arg(1)) {
                let w = wide(&s);
                on_ui(|| unsafe { SetWindowTextW(h, w.as_ptr()) });
            }
        }
    }
    r.set_ret(1);
}

fn x_set_wm_protocols(rt: &Arc<Runtime>, r: &mut Regs) {
    let (arr, n) = (r.arg(2), r.arg(3) as usize);
    let mut del = false;
    for i in 0..n.min(32) {
        if rt.mem.read_u64(arr + 8 * i as u64) as u32 == A_WM_DELETE {
            del = true;
        }
    }
    if let Some(w) = st().wins.get_mut(&(r.arg(1) as u32)) {
        w.delete_atom = del;
    }
    r.set_ret(1);
}

fn x_set_input_focus(_: &Arc<Runtime>, r: &mut Regs) {
    if let Some(h) = hwnd_of(r.arg(1)) {
        on_ui(|| unsafe {
            SetForegroundWindow(h);
            SetFocus(h)
        });
    }
    r.set_ret(1);
}

fn set_fullscreen(id: u32, on: bool) {
    let (hwnd, cur, wstyle) = {
        let s = st();
        match s.wins.get(&id) {
            Some(w) => (w.hwnd, w.fullscreen, w.style),
            None => return,
        }
    };
    if cur == on {
        return;
    }
    let saved = on_ui(|| unsafe {
        if on {
            let mut rc = RECT::default();
            GetWindowRect(hwnd, &mut rc);
            let (sw, sh) = screen_size();
            SetWindowLongPtrW(hwnd, -16, (WS_POPUP | 0x10000000) as isize);
            SetWindowPos(hwnd, 0, 0, 0, sw, sh, 0x24);
            Some(rc)
        } else {
            SetWindowLongPtrW(hwnd, -16, (wstyle | 0x10000000) as isize);
            None
        }
    });
    let restore = {
        let mut s = st();
        match s.wins.get_mut(&id) {
            Some(w) => {
                w.fullscreen = on;
                if let Some(rc) = saved {
                    w.saved.1 = rc;
                    None
                } else {
                    Some(w.saved.1)
                }
            }
            None => None,
        }
    };
    if let Some(rc) = restore {
        on_ui(|| unsafe { SetWindowPos(hwnd, 0, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, 0x24) });
    }
}

fn x_send_event(rt: &Arc<Runtime>, r: &mut Regs) {
    let dest = r.arg(1) as u32;
    let Some(bytes) = rt.mem.read_vec(r.arg(4), EVENT_SIZE) else { return r.set_ret(0) };
    let mut e: XEvent = [0; EVENT_SIZE];
    e.copy_from_slice(&bytes);
    let ty = get32(&e, 0);
    if ty == CLIENT_MESSAGE && get64(&e, 40) as u32 == A_NET_WM_STATE {
        let (action, a1) = (get64(&e, 56), get64(&e, 64) as u32);
        let target = get64(&e, 32) as u32;
        if a1 == A_NET_WM_FULLSCREEN {
            let cur = st().wins.get(&target).map_or(false, |w| w.fullscreen);
            set_fullscreen(target, match action {
                0 => false,
                1 => true,
                _ => !cur,
            });
        }
    } else if st().wins.contains_key(&dest) {
        put32(&mut e, 16, 1);
        inject(e);
    }
    r.set_ret(1);
}

// ---- event retrieval ---------------------------------------------------------------------

fn x_check_if_event(rt: &Arc<Runtime>, r: &mut Regs) {
    let (dpy, out, pred, arg) = (r.arg(0), r.arg(1), r.arg(2), r.arg(3));
    let mut i = 0;
    loop {
        let item = st().queue.get(i).cloned();
        let Some((id, e)) = item else { return r.set_ret(0) };
        rt.mem.write(out, &e);
        let mut rr = r.clone();
        rr.gpr[RDI] = dpy;
        rr.gpr[RSI] = out;
        rr.gpr[RDX] = arg;
        let hit = rt.call(&mut rr, pred) as u32 != 0;
        if hit {
            let mut s = st();
            if let Some(p) = s.queue.iter().position(|(q, _)| *q == id) {
                s.queue.remove(p);
            }
            return r.set_ret(1);
        }
        i += 1;
    }
}

fn x_next_event(rt: &Arc<Runtime>, r: &mut Regs) {
    loop {
        if let Some((_, e)) = st().queue.pop_front() {
            rt.mem.write(r.arg(1), &e);
            return r.set_ret(0);
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn x_pending(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(st().queue.len() as u64);
}

// ---- pointer -----------------------------------------------------------------------------

fn x_query_pointer(rt: &Arc<Runtime>, r: &mut Regs) {
    let mut p = POINT::default();
    unsafe { GetCursorPos(&mut p) };
    let mut wp = p;
    if let Some(h) = hwnd_of(r.arg(1)) {
        unsafe { ScreenToClient(h, &mut wp) };
    }
    let outs = [(r.arg(2), ROOT_WINDOW), (r.arg(3), 0)];
    for (a, v) in outs {
        if a != 0 {
            w64(rt, a, v as u64);
        }
    }
    let ptrs = [(r.arg(4), p.x), (r.arg(5), p.y), (stack_arg(rt, r, 0), wp.x), (stack_arg(rt, r, 1), wp.y)];
    for (a, v) in ptrs {
        if a != 0 {
            w32(rt, a, v as u32);
        }
    }
    let m = stack_arg(rt, r, 2);
    if m != 0 {
        w32(rt, m, modifier_state());
    }
    r.set_ret(1);
}

fn x_warp_pointer(rt: &Arc<Runtime>, r: &mut Regs) {
    let dest = r.arg(2);
    let (dx, dy) = (stack_arg(rt, r, 1) as i32, stack_arg(rt, r, 2) as i32);
    unsafe {
        let mut p = POINT::default();
        if dest == 0 {
            GetCursorPos(&mut p);
        } else if let Some(h) = hwnd_of(dest) {
            ClientToScreen(h, &mut p);
        }
        SetCursorPos(p.x + dx, p.y + dy);
    }
    r.set_ret(1);
}

fn x_grab_pointer(rt: &Arc<Runtime>, r: &mut Regs) {
    let win = r.arg(1);
    let confine = stack_arg(rt, r, 0);
    if let Some(h) = hwnd_of(win) {
        unsafe {
            SetCapture(h);
            if confine != 0 {
                let mut rc = RECT::default();
                GetClientRect(h, &mut rc);
                let mut a = POINT { x: rc.left, y: rc.top };
                let mut b = POINT { x: rc.right, y: rc.bottom };
                ClientToScreen(h, &mut a);
                ClientToScreen(h, &mut b);
                let clip = RECT { left: a.x, top: a.y, right: b.x, bottom: b.y };
                ClipCursor(&clip);
            }
        }
    }
    r.set_ret(0);
}
fn x_ungrab_pointer(_: &Arc<Runtime>, r: &mut Regs) {
    unsafe {
        ClipCursor(std::ptr::null());
        ReleaseCapture();
    }
    r.set_ret(1);
}

fn x_create_bitmap_from_data(rt: &Arc<Runtime>, r: &mut Regs) {
    let (data, w, h) = (r.arg(2), r.arg(3) as usize, r.arg(4) as usize);
    let n = w.div_ceil(8) * h;
    let bytes = rt.mem.read_vec(data, n).unwrap_or_default();
    let mut s = st();
    let id = s.next_id;
    s.next_id += 1;
    s.pixmaps.insert(id, bytes);
    r.set_ret(id as u64);
}
fn x_create_pixmap_cursor(_: &Arc<Runtime>, r: &mut Regs) {
    let mut s = st();
    let empty = |p: u64| s.pixmaps.get(&(p as u32)).map_or(false, |d| d.iter().all(|b| *b == 0));
    let blank = empty(r.arg(1)) || empty(r.arg(2));
    let id = s.next_id;
    s.next_id += 1;
    s.cursors.insert(id, blank);
    r.set_ret(id as u64);
}
fn x_define_cursor(_: &Arc<Runtime>, r: &mut Regs) {
    let mut s = st();
    let blank = s.cursors.get(&(r.arg(2) as u32)).copied().unwrap_or(false);
    if let Some(w) = s.wins.get_mut(&(r.arg(1) as u32)) {
        w.blank_cursor = blank;
    }
    r.set_ret(1);
}
fn x_undefine_cursor(_: &Arc<Runtime>, r: &mut Regs) {
    if let Some(w) = st().wins.get_mut(&(r.arg(1) as u32)) {
        w.blank_cursor = false;
    }
    r.set_ret(1);
}
fn x_new_id(_: &Arc<Runtime>, r: &mut Regs) {
    let mut s = st();
    let id = s.next_id;
    s.next_id += 1;
    r.set_ret(id as u64);
}

// ---- contexts, input methods, misc ------------------------------------------------------

fn x_save_context(_: &Arc<Runtime>, r: &mut Regs) {
    st().contexts.insert((r.arg(1) as u32, r.arg(2) as i32), r.arg(3));
    r.set_ret(0);
}
fn x_delete_context(_: &Arc<Runtime>, r: &mut Regs) {
    st().contexts.remove(&(r.arg(1) as u32, r.arg(2) as i32));
    r.set_ret(0);
}
fn x_find_context(rt: &Arc<Runtime>, r: &mut Regs) {
    match st().contexts.get(&(r.arg(1) as u32, r.arg(2) as i32)).copied() {
        Some(v) => {
            w64(rt, r.arg(3), v);
            r.set_ret(0)
        }
        None => r.set_ret(2),
    }
}
fn x_unique_quark(_: &Arc<Runtime>, r: &mut Regs) {
    let mut s = st();
    s.next_quark += 1;
    r.set_ret(s.next_quark);
}
fn x_query_keymap(rt: &Arc<Runtime>, r: &mut Regs) {
    let mut bits = [0u8; 32];
    for code in 1..128u32 {
        if let Some((scan, ext)) = evdev_to_scan(code) {
            let vk = unsafe { MapVirtualKeyW(scan | if ext { 0xE000 } else { 0 }, 3) };
            if vk != 0 && unsafe { GetAsyncKeyState(vk as i32) } < 0 {
                let k = (code + 8) as usize;
                bits[k / 8] |= 1 << (k % 8);
            }
        }
    }
    rt.mem.write(r.arg(1), &bits);
    r.set_ret(1);
}

// ---- keyboard ------------------------------------------------------------------------------

fn vk_keysym(vk: u32, ext: bool) -> Option<u32> {
    Some(match vk {
        0x08 => 0xFF08,
        0x09 => 0xFF09,
        0x0D => if ext { 0xFF8D } else { 0xFF0D },
        0x13 => 0xFF13,
        0x14 => 0xFFE5,
        0x1B => 0xFF1B,
        0x20 => 0x20,
        0x21 => 0xFF55,
        0x22 => 0xFF56,
        0x23 => 0xFF57,
        0x24 => 0xFF50,
        0x25 => 0xFF51,
        0x26 => 0xFF52,
        0x27 => 0xFF53,
        0x28 => 0xFF54,
        0x2D => 0xFF63,
        0x2E => 0xFFFF,
        0x5B => 0xFFEB,
        0x5C => 0xFFEC,
        0x5D => 0xFF67,
        0x60..=0x69 => 0xFFB0 + (vk - 0x60),
        0x6A => 0xFFAA,
        0x6B => 0xFFAB,
        0x6D => 0xFFAD,
        0x6E => 0xFFAE,
        0x6F => 0xFFAF,
        0x70..=0x87 => 0xFFBE + (vk - 0x70),
        0x90 => 0xFF7F,
        0x91 => 0xFF14,
        0xA0 | 0x10 => 0xFFE1,
        0xA1 => 0xFFE2,
        0xA2 | 0x11 => 0xFFE3,
        0xA3 => 0xFFE4,
        0xA4 | 0x12 => 0xFFE9,
        0xA5 => 0xFFEA,
        _ => return None,
    })
}

/// (keysym, text) for an X keycode at shift level 0 or 1, from the active Windows layout.
pub fn keycode_to_keysym(keycode: u32, shift: bool) -> (u32, Option<char>) {
    let Some((scan, ext)) = keycode.checked_sub(8).and_then(evdev_to_scan) else { return (0, None) };
    let vk = unsafe { MapVirtualKeyW(scan | if ext { 0xE000 } else { 0 }, 3) };
    if vk == 0 {
        return (0, None);
    }
    if let Some(k) = vk_keysym(vk, ext) {
        return (k, if k == 0x20 { Some(' ') } else { None });
    }
    let mut state = [0u8; 256];
    if shift {
        state[0x10] = 0x80;
    }
    let mut buf = [0u16; 4];
    let n = unsafe { ToUnicode(vk, scan, state.as_ptr(), buf.as_mut_ptr(), 4, 4) };
    if n >= 1 {
        if let Some(c) = char::decode_utf16(buf[..1].iter().copied()).next().and_then(|c| c.ok()) {
            let cp = c as u32;
            return (if cp < 0x100 { cp } else { 0x0100_0000 + cp }, Some(c));
        }
    }
    (0, None)
}

fn x_xkb_keycode_to_keysym(_: &Arc<Runtime>, r: &mut Regs) {
    let (k, _) = keycode_to_keysym(r.arg(1) as u32 & 0xFF, r.arg(3) as u32 & 1 != 0);
    r.set_ret(k as u64);
}

fn x_utf8_lookup_string(rt: &Arc<Runtime>, r: &mut Regs) {
    // (ic, XKeyEvent*, buf, bytes, KeySym*, Status*)
    let ev = r.arg(1);
    let (state, keycode) = (rt.mem.read_u32(ev + 80), rt.mem.read_u32(ev + 84));
    let (sym, text) = keycode_to_keysym(keycode, state & 1 != 0);
    let (buf, cap, symp, statp) = (r.arg(2), r.arg(3) as usize, r.arg(4), stack_arg(rt, r, 0));
    if symp != 0 {
        w64(rt, symp, sym as u64);
    }
    let mut n = 0;
    if let Some(c) = text.filter(|c| !c.is_control()) {
        let mut b = [0u8; 4];
        let s = c.encode_utf8(&mut b);
        if s.len() <= cap && buf != 0 {
            rt.mem.write(buf, s.as_bytes());
            n = s.len();
        }
    }
    if statp != 0 {
        w32(rt, statp, match (sym != 0, n > 0) {
            (true, true) => 4,
            (true, false) => 3,
            (false, true) => 2,
            _ => 1,
        });
    }
    r.set_ret(n as u64);
}

const XKB_NAMES: &[(u32, &str)] = &[
    (1, "ESC"), (2, "AE01"), (3, "AE02"), (4, "AE03"), (5, "AE04"), (6, "AE05"), (7, "AE06"), (8, "AE07"), (9, "AE08"),
    (10, "AE09"), (11, "AE10"), (12, "AE11"), (13, "AE12"), (14, "BKSP"), (15, "TAB"), (16, "AD01"), (17, "AD02"),
    (18, "AD03"), (19, "AD04"), (20, "AD05"), (21, "AD06"), (22, "AD07"), (23, "AD08"), (24, "AD09"), (25, "AD10"),
    (26, "AD11"), (27, "AD12"), (28, "RTRN"), (29, "LCTL"), (30, "AC01"), (31, "AC02"), (32, "AC03"), (33, "AC04"),
    (34, "AC05"), (35, "AC06"), (36, "AC07"), (37, "AC08"), (38, "AC09"), (39, "AC10"), (40, "AC11"), (41, "TLDE"),
    (42, "LFSH"), (43, "BKSL"), (44, "AB01"), (45, "AB02"), (46, "AB03"), (47, "AB04"), (48, "AB05"), (49, "AB06"),
    (50, "AB07"), (51, "AB08"), (52, "AB09"), (53, "AB10"), (54, "RTSH"), (55, "KPMU"), (56, "LALT"), (57, "SPCE"),
    (58, "CAPS"), (59, "FK01"), (60, "FK02"), (61, "FK03"), (62, "FK04"), (63, "FK05"), (64, "FK06"), (65, "FK07"),
    (66, "FK08"), (67, "FK09"), (68, "FK10"), (69, "NMLK"), (70, "SCLK"), (71, "KP7"), (72, "KP8"), (73, "KP9"),
    (74, "KPSU"), (75, "KP4"), (76, "KP5"), (77, "KP6"), (78, "KPAD"), (79, "KP1"), (80, "KP2"), (81, "KP3"),
    (82, "KP0"), (83, "KPDL"), (86, "LSGT"), (87, "FK11"), (88, "FK12"), (96, "KPEN"), (97, "RCTL"), (98, "KPDV"),
    (99, "PRSC"), (100, "RALT"), (102, "HOME"), (103, "UP"), (104, "PGUP"), (105, "LEFT"), (106, "RGHT"), (107, "END"),
    (108, "DOWN"), (109, "PGDN"), (110, "INS"), (111, "DELE"), (119, "PAUS"), (125, "LWIN"), (126, "RWIN"), (127, "COMP"),
];

/// `XkbDescRec` with min/max key codes; `names` is filled by `XkbGetNames`.
fn x_xkb_get_map(rt: &Arc<Runtime>, r: &mut Regs) {
    let d = alloc(rt, 128);
    w64(rt, d, r.arg(0));
    rt.mem.write(d + 12, &[8u8, 255]);
    r.set_ret(d);
}
fn x_xkb_get_names(rt: &Arc<Runtime>, r: &mut Regs) {
    let desc = r.arg(2);
    if desc == 0 {
        return r.set_ret(1);
    }
    let names = alloc(rt, 512);
    let keys = alloc(rt, 256 * 4);
    for (evdev, n) in XKB_NAMES {
        let mut b = [0u8; 4];
        b[..n.len()].copy_from_slice(n.as_bytes());
        rt.mem.write(keys + 4 * (*evdev as u64 + 8), &b);
    }
    w64(rt, names + 456, keys); // keys
    rt.mem.write(names + 488, &[255u8]); // num_keys
    w64(rt, desc + 48, names);
    r.set_ret(0);
}

pub fn lookup(name: &str) -> Option<HostFn> {
    Some(match name {
        "XOpenDisplay" => x_open_display,
        "XCloseDisplay" | "XFlush" | "XSync" | "XFree" | "XResetScreenSaver" | "XQueryColors" | "XSetICFocus" | "XDestroyIC" | "XFilterEvent" | "XFreeCursor" | "XFreePixmap" | "XkbFreeKeyboard"
        | "XkbFreeNames" | "XDeleteProperty" => zero,
        "XSetWMNormalHints" => x_set_wm_normal_hints,
        "XInitThreads" | "XSetTransientForHint" => one,
        "XInternAtom" => x_intern_atom,
        "XAllocSizeHints" => x_alloc_size_hints,
        "XCreateWindow" => x_create_window,
        "XDestroyWindow" => x_destroy_window,
        "XMapWindow" => x_map_window,
        "XUnmapWindow" => x_unmap_window,
        "XMoveWindow" => x_move_window,
        "XMoveResizeWindow" => x_move_resize_window,
        "XStoreName" => x_store_name,
        "XChangeProperty" => x_change_property,
        "XSetWMProtocols" => x_set_wm_protocols,
        "XSetInputFocus" => x_set_input_focus,
        "XSendEvent" => x_send_event,
        "XCheckIfEvent" => x_check_if_event,
        "XNextEvent" => x_next_event,
        "XPending" | "XEventsQueued" => x_pending,
        "XQueryPointer" => x_query_pointer,
        "XWarpPointer" => x_warp_pointer,
        "XGrabPointer" => x_grab_pointer,
        "XUngrabPointer" => x_ungrab_pointer,
        "XCreateBitmapFromData" => x_create_bitmap_from_data,
        "XCreatePixmapCursor" => x_create_pixmap_cursor,
        "XDefineCursor" => x_define_cursor,
        "XUndefineCursor" => x_undefine_cursor,
        "XCreateColormap" | "XOpenIM" | "XCreateIC" => x_new_id,
        "XSaveContext" => x_save_context,
        "XDeleteContext" => x_delete_context,
        "XFindContext" => x_find_context,
        "XrmUniqueQuark" => x_unique_quark,
        "XQueryKeymap" => x_query_keymap,
        "XkbKeycodeToKeysym" => x_xkb_keycode_to_keysym,
        "Xutf8LookupString" => x_utf8_lookup_string,
        "XkbGetMap" => x_xkb_get_map,
        "XkbGetNames" => x_xkb_get_names,
        _ => return None,
    })
}

/// Names `lookup` maps to a no-op or constant (reported as stubbed).
pub const STUBBED: &[&str] = &[
    "XCloseDisplay", "XFlush", "XSync", "XFree", "XResetScreenSaver", "XQueryColors", "XSetICFocus", "XDestroyIC", "XFilterEvent", "XFreeCursor", "XFreePixmap", "XkbFreeKeyboard", "XkbFreeNames",
    "XDeleteProperty", "XInitThreads", "XSetTransientForHint", "XCreateColormap", "XOpenIM", "XCreateIC",
];

/// `XSetWMNormalHints(dpy, window, XSizeHints*)`. Layout from Xlib.h/Xutil.h (64-bit): flags
/// (long) at 0, min size at 24, max size at 32, width and height at 16 and 20. PMinSize (16) and
/// PMaxSize (32) give the limits; equal limits fix the window: no thick frame, no maximize box,
/// client area resized to that size. PSize (8) without limits only sets the client size.
fn x_set_wm_normal_hints(rt: &Arc<Runtime>, r: &mut Regs) {
    let (id, h) = (r.arg(1) as u32, r.arg(2));
    r.set_ret(0);
    if h == 0 {
        return;
    }
    let flags = rt.mem.read_u64(h);
    let rd = |o: u64| rt.mem.read_u32(h + o) as i32;
    let min = (flags & 16 != 0).then(|| (rd(24).max(1), rd(28).max(1)));
    let max = (flags & 32 != 0).then(|| (rd(32).max(1), rd(36).max(1)));
    let fixed = matches!((min, max), (Some(a), Some(b)) if a == b);
    let (hwnd, style0, overlapped) = {
        let s = st();
        match s.wins.get(&id) {
            Some(w) => (w.hwnd, w.style, w.overlapped),
            None => return,
        }
    };
    if !overlapped {
        return;
    }
    const THICK_MAX: u32 = 0x0004_0000 | 0x0001_0000; // WS_THICKFRAME | WS_MAXIMIZEBOX
    let style = if fixed { style0 & !THICK_MAX } else { style0 | THICK_MAX };
    let target = if fixed { min } else { None };
    on_ui(|| unsafe {
        if style != style0 {
            let cur = GetWindowLongPtrW(hwnd, -16) as u32;
            SetWindowLongPtrW(hwnd, -16, ((cur & 0x1000_0000) | style) as isize);
        }
        if let Some(c) = target {
            let mut rc = RECT { left: 0, top: 0, right: c.0, bottom: c.1 };
            AdjustWindowRectEx(&mut rc, style, 0, 0);
            // SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
            SetWindowPos(hwnd, 0, 0, 0, rc.right - rc.left, rc.bottom - rc.top, 0x36);
        } else if style != style0 {
            SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x37); // frame change only
        }
    });
    let mut s = st();
    if let Some(w) = s.wins.get_mut(&id) {
        w.style = style;
        w.min = min;
        w.max = max;
        if let Some(c) = target {
            w.w = c.0;
            w.h = c.1;
        }
    }
}
