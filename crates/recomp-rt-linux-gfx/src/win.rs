//! Hand-declared Win32 entry points and the UI thread. Every window is created on one dedicated
//! thread that runs the message loop; other threads call `on_ui` to run a closure there.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::sync::OnceLock;

pub type HWND = usize;
pub type WNDPROC = unsafe extern "system" fn(HWND, u32, usize, isize) -> isize;

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cb_size: u32,
    pub style: u32,
    pub wnd_proc: WNDPROC,
    pub cls_extra: i32,
    pub wnd_extra: i32,
    pub instance: usize,
    pub icon: usize,
    pub cursor: usize,
    pub background: usize,
    pub menu_name: *const u16,
    pub class_name: *const u16,
    pub icon_sm: usize,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}
#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt: POINT,
    pub private: u32,
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(c: *const WNDCLASSEXW) -> u16;
    pub fn CreateWindowExW(ex: u32, class: *const u16, title: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32, parent: HWND, menu: usize, inst: usize, param: *mut c_void) -> HWND;
    pub fn DefWindowProcW(h: HWND, m: u32, w: usize, l: isize) -> isize;
    pub fn DestroyWindow(h: HWND) -> i32;
    pub fn ShowWindow(h: HWND, cmd: i32) -> i32;
    pub fn SetWindowPos(h: HWND, after: HWND, x: i32, y: i32, w: i32, hh: i32, flags: u32) -> i32;
    pub fn GetClientRect(h: HWND, r: *mut RECT) -> i32;
    pub fn GetWindowRect(h: HWND, r: *mut RECT) -> i32;
    pub fn ClientToScreen(h: HWND, p: *mut POINT) -> i32;
    pub fn ScreenToClient(h: HWND, p: *mut POINT) -> i32;
    pub fn GetCursorPos(p: *mut POINT) -> i32;
    pub fn SetCursorPos(x: i32, y: i32) -> i32;
    pub fn GetMessageW(m: *mut MSG, h: HWND, lo: u32, hi: u32) -> i32;
    pub fn DispatchMessageW(m: *const MSG) -> isize;
    pub fn SendMessageW(h: HWND, m: u32, w: usize, l: isize) -> isize;
    pub fn PostMessageW(h: HWND, m: u32, w: usize, l: isize) -> i32;
    pub fn SetWindowTextW(h: HWND, t: *const u16) -> i32;
    pub fn SetFocus(h: HWND) -> HWND;
    pub fn SetForegroundWindow(h: HWND) -> i32;
    pub fn GetDC(h: HWND) -> usize;
    pub fn GetSystemMetrics(i: i32) -> i32;
    pub fn AdjustWindowRectEx(r: *mut RECT, style: u32, menu: i32, ex: u32) -> i32;
    pub fn SetCapture(h: HWND) -> HWND;
    pub fn ReleaseCapture() -> i32;
    pub fn ClipCursor(r: *const RECT) -> i32;
    pub fn SetCursor(c: usize) -> usize;
    pub fn LoadCursorW(inst: usize, name: usize) -> usize;
    pub fn GetKeyState(vk: i32) -> i16;
    pub fn GetAsyncKeyState(vk: i32) -> i16;
    pub fn MapVirtualKeyW(code: u32, ty: u32) -> u32;
    pub fn ToUnicode(vk: u32, scan: u32, state: *const u8, buf: *mut u16, n: i32, flags: u32) -> i32;
    pub fn SetWindowLongPtrW(h: HWND, idx: i32, v: isize) -> isize;
    pub fn GetWindowLongPtrW(h: HWND, idx: i32) -> isize;
    pub fn GetTickCount() -> u32;
}
#[link(name = "gdi32")]
extern "system" {
    pub fn ChoosePixelFormat(dc: usize, pfd: *const u8) -> i32;
    pub fn SetPixelFormat(dc: usize, fmt: i32, pfd: *const u8) -> i32;
    pub fn SwapBuffers(dc: usize) -> i32;
}
#[link(name = "opengl32")]
extern "system" {
    pub fn wglCreateContext(dc: usize) -> usize;
    pub fn wglDeleteContext(rc: usize) -> i32;
    pub fn wglMakeCurrent(dc: usize, rc: usize) -> i32;
    pub fn wglGetProcAddress(name: *const u8) -> usize;
}
#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryA(name: *const u8) -> usize;
    pub fn GetProcAddress(m: usize, name: *const u8) -> usize;
    pub fn GetModuleHandleW(name: *const u16) -> usize;
}

pub const WM_APP: u32 = 0x8000;
pub const WM_CLOSE: u32 = 0x10;
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF0000;
pub const WS_POPUP: u32 = 0x80000000;
pub const WS_CLIPCHILDREN: u32 = 0x02000000;
pub const WS_CLIPSIBLINGS: u32 = 0x04000000;
pub const CS_OWNDC: u32 = 0x20;
pub const HWND_MESSAGE: HWND = (-3isize) as usize;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Ui {
    ctl: HWND,
}
static UI: OnceLock<Ui> = OnceLock::new();

const CLASS: &str = "RecompGfxWindow";

unsafe extern "system" fn wndproc(h: HWND, m: u32, w: usize, l: isize) -> isize {
    if m == WM_APP + 1 {
        let job = &mut *(l as *mut Option<Box<dyn FnOnce()>>);
        if let Some(f) = job.take() {
            f();
        }
        return 0;
    }
    match crate::x11::on_message(h, m, w, l) {
        Some(r) => r,
        None => DefWindowProcW(h, m, w, l),
    }
}

fn ui() -> &'static Ui {
    UI.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("recomp-gfx-ui".into())
            .spawn(move || unsafe {
                let inst = GetModuleHandleW(std::ptr::null());
                let cls = wide(CLASS);
                let wc = WNDCLASSEXW {
                    cb_size: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: CS_OWNDC,
                    wnd_proc: wndproc,
                    cls_extra: 0,
                    wnd_extra: 0,
                    instance: inst,
                    icon: 0,
                    cursor: LoadCursorW(0, 32512),
                    background: 0,
                    menu_name: std::ptr::null(),
                    class_name: cls.as_ptr(),
                    icon_sm: 0,
                };
                RegisterClassExW(&wc);
                let ctl = CreateWindowExW(0, cls.as_ptr(), cls.as_ptr(), 0, 0, 0, 0, 0, HWND_MESSAGE, 0, inst, std::ptr::null_mut());
                tx.send(ctl).ok();
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    DispatchMessageW(&msg);
                }
            })
            .expect("ui thread");
        Ui { ctl: rx.recv().expect("ui window") }
    })
}

/// Run `f` on the UI thread and wait for its result. Never call with a lock held that
/// `x11::on_message` takes.
pub fn on_ui<R>(f: impl FnOnce() -> R) -> R {
    let u = ui();
    let mut out: Option<R> = None;
    {
        let mut job: Option<Box<dyn FnOnce() + '_>> = Some(Box::new(|| out = Some(f())));
        let p = &mut job as *mut Option<Box<dyn FnOnce() + '_>> as isize;
        unsafe { SendMessageW(u.ctl, WM_APP + 1, 0, p) };
    }
    out.expect("ui job did not run")
}

pub fn class_name() -> Vec<u16> {
    wide(CLASS)
}
pub fn instance() -> usize {
    unsafe { GetModuleHandleW(std::ptr::null()) }
}
