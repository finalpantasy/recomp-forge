//! GLX on WGL. Contexts are recorded by `glXCreateContext*` and created lazily on the first
//! `glXMakeCurrent` (a pixel format has to be set on the window's DC first). Every other `gl*`
//! command is a pool thunk forwarding to the driver through `wglGetProcAddress`.

use crate::pool::{self, float_sig};
use crate::win::*;
use crate::x11;
use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

#[link(name = "opengl32")]
extern "system" {
    fn wglGetCurrentContext() -> usize;
}

struct Ctx {
    attribs: Vec<i32>,
    share: u64,
    hglrc: usize,
}
#[derive(Default)]
struct Gl {
    ctxs: HashMap<u64, Ctx>,
    next: u64,
    formatted: HashSet<usize>,
    strings: HashMap<usize, u64>,
}
fn gl() -> std::sync::MutexGuard<'static, Gl> {
    static G: OnceLock<Mutex<Gl>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(Gl { next: 0x1000, ..Default::default() })).lock().unwrap_or_else(|e| e.into_inner())
}

fn wgl_name(name: &str) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.push(0);
    v
}

/// Host entry point of a GL command (0 when the driver has none, or no context is current for
/// an extension function).
pub fn resolve_proc(name: &str) -> usize {
    let n = wgl_name(name);
    unsafe {
        let p = wglGetProcAddress(n.as_ptr());
        if !matches!(p, 0 | 1 | 2 | 3 | usize::MAX) {
            return p;
        }
        let lib = LoadLibraryA(b"opengl32.dll\0".as_ptr());
        GetProcAddress(lib, n.as_ptr())
    }
}

fn set_pixel_format(hdc: usize) {
    if !gl().formatted.insert(hdc) {
        return;
    }
    let mut pfd = [0u8; 40];
    pfd[0..2].copy_from_slice(&40u16.to_le_bytes());
    pfd[2..4].copy_from_slice(&1u16.to_le_bytes());
    // PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER
    pfd[4..8].copy_from_slice(&0x25u32.to_le_bytes());
    pfd[9] = 32;
    pfd[16] = 8;
    pfd[23] = 24;
    pfd[24] = 8;
    unsafe {
        let f = ChoosePixelFormat(hdc, pfd.as_ptr());
        SetPixelFormat(hdc, f, pfd.as_ptr());
    }
}

fn ensure_ctx(id: u64, hdc: usize) -> usize {
    let (attribs, share, have) = match gl().ctxs.get(&id) {
        Some(c) => (c.attribs.clone(), c.share, c.hglrc),
        None => return 0,
    };
    if have != 0 {
        return have;
    }
    let share_rc = if share != 0 { ensure_ctx(share, hdc) } else { 0 };
    set_pixel_format(hdc);
    let rc = unsafe {
        let tmp = wglCreateContext(hdc);
        if tmp == 0 {
            return 0;
        }
        wglMakeCurrent(hdc, tmp);
        let p = wglGetProcAddress(b"wglCreateContextAttribsARB\0".as_ptr());
        let rc = if !matches!(p, 0 | 1 | 2 | 3 | usize::MAX) && !attribs.is_empty() {
            let f: unsafe extern "system" fn(usize, usize, *const i32) -> usize = std::mem::transmute(p);
            let mut a = attribs.clone();
            a.push(0);
            f(hdc, share_rc, a.as_ptr())
        } else {
            0
        };
        wglMakeCurrent(0, 0);
        if rc != 0 {
            wglDeleteContext(tmp);
            rc
        } else {
            tmp
        }
    };
    if let Some(c) = gl().ctxs.get_mut(&id) {
        c.hglrc = rc;
    }
    rc
}

fn visual_info(rt: &Runtime, dpy: u64) -> u64 {
    let Some(p) = rt.mem.arena_alloc(64, 16) else { return 0 };
    let screen = rt.mem.read_u64(dpy + 232);
    rt.mem.write_u64(p, rt.mem.read_u64(screen + 64));
    rt.mem.write_u64(p + 8, 0x21);
    rt.mem.write_u32(p + 20, 24);
    rt.mem.write_u32(p + 24, 4);
    rt.mem.write_u64(p + 32, 0xFF0000);
    rt.mem.write_u64(p + 40, 0xFF00);
    rt.mem.write_u64(p + 48, 0xFF);
    rt.mem.write_u32(p + 56, 256);
    rt.mem.write_u32(p + 60, 8);
    p
}

fn glx_choose_fbconfig(rt: &Arc<Runtime>, r: &mut Regs) {
    let arr = rt.mem.arena_alloc(8, 8).unwrap_or(0);
    rt.mem.write_u64(arr, 1);
    if r.arg(3) != 0 {
        rt.mem.write_u32(r.arg(3), 1);
    }
    r.set_ret(arr);
}
fn glx_get_fbconfig_attrib(rt: &Arc<Runtime>, r: &mut Regs) {
    let v: u32 = match r.arg(2) as u32 {
        5 | 0x8012 | 0x20B2 => 1,
        8..=11 => 8,
        12 => 24,
        13 => 8,
        0x8010 | 0x8011 | 0x8013 => 1,
        0x800B => 0x21,
        _ => 0,
    };
    rt.mem.write_u32(r.arg(3), v);
    r.set_ret(0);
}
fn glx_visual(rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(visual_info(rt, r.arg(0)));
}
fn glx_create_context(_: &Arc<Runtime>, r: &mut Regs) {
    let mut g = gl();
    let id = g.next;
    g.next += 1;
    g.ctxs.insert(id, Ctx { attribs: Vec::new(), share: r.arg(2), hglrc: 0 });
    r.set_ret(id);
}
fn glx_create_context_attribs(rt: &Arc<Runtime>, r: &mut Regs) {
    let mut attribs = Vec::new();
    let mut a = r.arg(4);
    while a != 0 && attribs.len() < 64 {
        let k = rt.mem.read_u32(a) as i32;
        if k == 0 {
            break;
        }
        attribs.push(k);
        attribs.push(rt.mem.read_u32(a + 4) as i32);
        a += 8;
    }
    let mut g = gl();
    let id = g.next;
    g.next += 1;
    g.ctxs.insert(id, Ctx { attribs, share: r.arg(2), hglrc: 0 });
    r.set_ret(id);
}
fn glx_destroy_context(_: &Arc<Runtime>, r: &mut Regs) {
    if let Some(c) = gl().ctxs.remove(&r.arg(1)) {
        if c.hglrc != 0 {
            unsafe { wglDeleteContext(c.hglrc) };
        }
    }
    r.set_ret(0);
}
fn glx_make_current(_: &Arc<Runtime>, r: &mut Regs) {
    let (drawable, ctx) = (r.arg(1), r.arg(2));
    if ctx == 0 {
        return r.set_ret(unsafe { wglMakeCurrent(0, 0) } as u64);
    }
    let Some(hdc) = x11::hdc_of(drawable) else { return r.set_ret(0) };
    set_pixel_format(hdc);
    let rc = ensure_ctx(ctx, hdc);
    r.set_ret(if rc != 0 { unsafe { wglMakeCurrent(hdc, rc) as u64 } } else { 0 });
}
fn glx_swap_buffers(_: &Arc<Runtime>, r: &mut Regs) {
    if let Some(hdc) = x11::hdc_of(r.arg(1)) {
        unsafe { SwapBuffers(hdc) };
    }
    r.set_ret(0);
}
fn swap_interval(i: i32) {
    let p = unsafe { wglGetProcAddress(b"wglSwapIntervalEXT\0".as_ptr()) };
    if !matches!(p, 0 | 1 | 2 | 3 | usize::MAX) {
        let f: unsafe extern "system" fn(i32) -> i32 = unsafe { std::mem::transmute(p) };
        unsafe { f(i) };
    }
}
fn glx_swap_interval_ext(_: &Arc<Runtime>, r: &mut Regs) {
    swap_interval(r.arg(2) as i32);
    r.set_ret(0);
}
fn glx_swap_interval_sgi(_: &Arc<Runtime>, r: &mut Regs) {
    swap_interval(r.arg(0) as i32);
    r.set_ret(0);
}
fn glx_query_extension(rt: &Arc<Runtime>, r: &mut Regs) {
    for i in [1, 2] {
        if r.arg(i) != 0 {
            rt.mem.write_u32(r.arg(i), 0);
        }
    }
    r.set_ret(1);
}
fn glx_query_version(rt: &Arc<Runtime>, r: &mut Regs) {
    rt.mem.write_u32(r.arg(1), 1);
    rt.mem.write_u32(r.arg(2), 4);
    r.set_ret(1);
}
fn glx_query_extensions_string(rt: &Arc<Runtime>, r: &mut Regs) {
    let s = b"GLX_ARB_create_context GLX_ARB_create_context_profile GLX_ARB_get_proc_address GLX_ARB_framebuffer_sRGB GLX_EXT_swap_control GLX_MESA_swap_control GLX_SGI_swap_control\0";
    let p = rt.mem.arena_alloc(s.len() as u64, 1).unwrap_or(0);
    rt.mem.write(p, s);
    r.set_ret(p);
}
fn glx_query_drawable(rt: &Arc<Runtime>, r: &mut Regs) {
    let (w, h) = x11::size_of(r.arg(1)).unwrap_or((0, 0));
    let v = match r.arg(2) as u32 {
        0x801D => w,
        0x801E => h,
        _ => 0,
    };
    rt.mem.write_u32(r.arg(3), v as u32);
    r.set_ret(0);
}
fn glx_get_proc_address(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = rt.mem.cstr(r.arg(0)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let known = name.starts_with("gl") && name.len() > 2;
    let ok = known && (unsafe { wglGetCurrentContext() } == 0 || resolve_proc(&name) != 0 || name.starts_with("glX"));
    r.set_ret(if ok { rt.import_addr(&name) } else { 0 });
}
fn zero(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(0);
}

pub fn lookup(name: &str) -> Option<HostFn> {
    Some(match name {
        "glXChooseFBConfig" => glx_choose_fbconfig,
        "glXGetFBConfigAttrib" => glx_get_fbconfig_attrib,
        "glXGetVisualFromFBConfig" | "glXChooseVisual" => glx_visual,
        "glXCreateContext" => glx_create_context,
        "glXCreateContextAttribsARB" => glx_create_context_attribs,
        "glXDestroyContext" => glx_destroy_context,
        "glXMakeCurrent" => glx_make_current,
        "glXSwapBuffers" => glx_swap_buffers,
        "glXSwapIntervalEXT" => glx_swap_interval_ext,
        "glXSwapIntervalMESA" | "glXSwapIntervalSGI" => glx_swap_interval_sgi,
        "glXQueryExtension" => glx_query_extension,
        "glXQueryVersion" => glx_query_version,
        "glXQueryExtensionsString" => glx_query_extensions_string,
        "glXQueryDrawable" => glx_query_drawable,
        "glXGetProcAddress" | "glXGetProcAddressARB" => glx_get_proc_address,
        "glXGetContextGPUIDAMD" | "glXGetGPUIDsAMD" | "glXGetGPUInfoAMD" => zero,
        n if n.starts_with("glX") => return None,
        n if n.len() > 2 && n.starts_with("gl") && n.as_bytes()[2].is_ascii_uppercase() => return pool::thunk_for(n, float_sig(n)),
        _ => return None,
    })
}

/// Commands that need more than argument forwarding. Returns true when handled.
pub fn special(rt: &Arc<Runtime>, r: &mut Regs, name: &str, target: usize) -> bool {
    match name {
        // The callback is a guest function: the driver gets a host trampoline whose user pointer
        // is a record holding the guest function and the guest's own `userParam`.
        "glDebugMessageCallback" | "glDebugMessageCallbackARB" => {
            let (cbk, user) = (r.arg(0), r.arg(1));
            let (f, rec) = if cbk == 0 { (0, 0) } else { (crate::cb::gl_debug_tramp as *const () as usize as u64, crate::cb::gl_debug_record(rt, cbk, user)) };
            let mut a = [0u64; pool::SLOTS];
            a[0] = f;
            a[1] = rec;
            unsafe { pool::call_win64(target, &a, false) };
            r.set_ret(0);
            true
        }
        "glGetString" | "glGetStringi" => {
            let p = pool::forward(rt, r, target, "");
            if p == 0 {
                r.set_ret(0);
                return true;
            }
            let cached = gl().strings.get(&(p as usize)).copied();
            let g = cached.unwrap_or_else(|| {
                let len = (0..4096).take_while(|i| unsafe { *(p as *const u8).add(*i) } != 0).count();
                let a = rt.mem.arena_alloc(len as u64 + 1, 1).unwrap_or(0);
                rt.mem.write(a, unsafe { std::slice::from_raw_parts(p as *const u8, len) });
                gl().strings.insert(p as usize, a);
                a
            });
            r.set_ret(g);
            true
        }
        _ if !crate::cb::identity(rt) => special_translated(rt, r, name, target),
        _ => false,
    }
}

/// `(count argument, array-of-pointers argument)` of commands that take an array of guest pointers.
fn pointer_array(name: &str) -> Option<(usize, usize)> {
    Some(match name {
        "glShaderSource" | "glCreateShaderProgramv" | "glTransformFeedbackVaryings" | "glGetUniformIndices" => (1, 2),
        "glMultiDrawElements" | "glMultiDrawElementsBaseVertex" => (4, 3),
        _ => return None,
    })
}

/// Commands with nested guest pointers or mapped memory, when guest and host addresses differ.
fn special_translated(rt: &Arc<Runtime>, r: &mut Regs, name: &str, target: usize) -> bool {
    let mut a = pool::read_args(rt, r, "");
    untranslate_ints(rt, r, name, &mut a);
    let raw = [r.arg(0), r.arg(1), r.arg(2), r.arg(3), r.arg(4), r.arg(5)];
    if let Some(v) = crate::glmap::special(rt, name, target, &a, &raw) {
        r.set_ret(v);
        return true;
    }
    let Some((ci, ai)) = pointer_array(name) else { return false };
    let (count, arr) = (a[ci] as usize & 0xFFFF_FFFF, raw_arg(rt, r, ai));
    let host: Vec<u64> = (0..count.min(4096)).map(|i| pool::to_host(rt, rt.mem.read_u64(arr + 8 * i as u64))).collect();
    a[ai] = host.as_ptr() as u64;
    let ret = unsafe { pool::call_win64(target, &a, false) };
    r.set_ret(ret);
    true
}

/// Guest value of integer argument `i` (register or stack), untranslated.
fn raw_arg(rt: &Runtime, r: &Regs, i: usize) -> u64 {
    if i < 6 { r.arg(i) } else { rt.mem.read_u64(r.rsp() + 8 + 8 * (i as u64 - 6)) }
}

/// Integer arguments (by position) that `read_args` must not treat as guest pointers: sizes,
/// offsets and timeouts (GLsizeiptr, GLintptr, GLuint64). The generic reader maps any value inside
/// the guest range to a host pointer, and with the guest range starting at 4 MiB a 5 MiB buffer
/// length became a host address (glMapBufferRange then failed with GL_OUT_OF_MEMORY).
fn int_args(name: &str) -> &'static [usize] {
    match name {
        "glBufferData" | "glNamedBufferData" | "glBufferStorage" | "glNamedBufferStorage" => &[1],
        "glBufferSubData" | "glNamedBufferSubData" | "glGetBufferSubData" | "glGetNamedBufferSubData" | "glMapBufferRange"
        | "glMapNamedBufferRange" | "glFlushMappedBufferRange" | "glFlushMappedNamedBufferRange" | "glInvalidateBufferSubData" => &[1, 2],
        "glCopyBufferSubData" | "glCopyNamedBufferSubData" => &[2, 3, 4],
        "glBindBufferRange" | "glTexBufferRange" | "glTextureBufferRange" => &[3, 4],
        "glBindVertexBuffer" => &[2],
        "glVertexArrayVertexBuffer" => &[3],
        "glClientWaitSync" | "glWaitSync" => &[2],
        "glClearBufferSubData" | "glClearNamedBufferSubData" => &[2, 3],
        "glDispatchComputeIndirect" => &[0],
        "glMultiDrawArraysIndirectCount" => &[2],
        "glMultiDrawElementsIndirectCount" => &[3],
        _ => &[],
    }
}

/// Pointer arguments that are byte offsets when a buffer is bound to the named binding point
/// (GL_ELEMENT_ARRAY_BUFFER, GL_DRAW_INDIRECT_BUFFER, GL_ARRAY_BUFFER, pixel pack/unpack).
fn offset_arg(name: &str) -> Option<(usize, u32)> {
    const ELEM: u32 = 0x8895;
    const INDIRECT: u32 = 0x8F43;
    const ARRAY: u32 = 0x8894;
    const PACK: u32 = 0x88ED;
    const UNPACK: u32 = 0x88EF;
    Some(match name {
        "glDrawElements" | "glDrawElementsInstanced" | "glDrawElementsBaseVertex" | "glDrawElementsInstancedBaseVertex"
        | "glDrawElementsInstancedBaseInstance" | "glDrawElementsInstancedBaseVertexBaseInstance" => (3, ELEM),
        "glDrawRangeElements" | "glDrawRangeElementsBaseVertex" => (5, ELEM),
        "glDrawArraysIndirect" | "glMultiDrawArraysIndirect" | "glMultiDrawArraysIndirectCount" => (1, INDIRECT),
        "glDrawElementsIndirect" | "glMultiDrawElementsIndirect" | "glMultiDrawElementsIndirectCount" => (2, INDIRECT),
        "glVertexAttribPointer" => (5, ARRAY),
        "glVertexAttribIPointer" | "glVertexAttribLPointer" => (4, ARRAY),
        "glTexImage2D" | "glTexSubImage2D" | "glTextureSubImage2D" | "glCompressedTexSubImage2D" | "glCompressedTextureSubImage2D" => (8, UNPACK),
        "glTexImage3D" | "glCompressedTexImage3D" => (9, UNPACK),
        "glTexSubImage3D" | "glTextureSubImage3D" | "glCompressedTexSubImage3D" | "glCompressedTextureSubImage3D" => (10, UNPACK),
        "glCompressedTexImage2D" => (7, UNPACK),
        "glTexImage1D" | "glTexSubImage1D" => (7, UNPACK),
        "glReadPixels" => (6, PACK),
        "glGetTexImage" => (4, PACK),
        "glGetCompressedTexImage" => (2, PACK),
        _ => return None,
    })
}

fn bound(binding: u32) -> bool {
    let p = resolve_proc("glGetIntegerv");
    if p == 0 {
        return false;
    }
    let mut v = 0i32;
    let mut a = [0u64; pool::SLOTS];
    a[0] = binding as u64;
    a[1] = &mut v as *mut i32 as u64;
    unsafe { pool::call_win64(p, &a, false) };
    v != 0
}

/// Put back the untranslated guest value of integer-typed (and bound-buffer offset) arguments.
pub fn untranslate_ints(rt: &Runtime, r: &Regs, name: &str, a: &mut [u64; pool::SLOTS]) {
    if crate::cb::identity(rt) {
        return;
    }
    for &i in int_args(name) {
        a[i] = raw_arg(rt, r, i);
    }
    if let Some((i, binding)) = offset_arg(name) {
        if bound(binding) {
            a[i] = raw_arg(rt, r, i);
        }
    }
}
