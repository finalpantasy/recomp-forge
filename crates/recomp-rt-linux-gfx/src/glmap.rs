//! Buffer mapping when guest and host addresses differ. The driver's mapped pointer is not a
//! guest address, so a map returns a shadow block in the guest heap: filled from the mapping
//! when the access reads or keeps old contents, written back at unmap, at an explicit flush, and
//! (persistent mappings) around draw, dispatch, fence and finish calls.

use crate::cb;
use crate::pool::{call_win64, SLOTS};
use recomp_rt_linux::Runtime;
use std::sync::{Arc, Mutex};

const MAP_READ: u32 = 1;
const MAP_WRITE: u32 = 2;
const MAP_INVALIDATE: u32 = 4 | 8;
const MAP_FLUSH_EXPLICIT: u32 = 0x10;
const MAP_PERSISTENT: u32 = 0x40;

struct Map {
    /// 0 = bound to a target, 1 = named buffer
    named: bool,
    key: u32,
    host: u64,
    guest: u64,
    len: usize,
    flags: u32,
    rt: usize,
}
static MAPS: Mutex<Vec<Map>> = Mutex::new(Vec::new());

fn maps() -> std::sync::MutexGuard<'static, Vec<Map>> {
    MAPS.lock().unwrap_or_else(|e| e.into_inner())
}

fn real(name: &str) -> usize {
    crate::gl::resolve_proc(name)
}
fn call(p: usize, args: &[u64]) -> u64 {
    let mut a = [0u64; SLOTS];
    a[..args.len()].copy_from_slice(args);
    unsafe { call_win64(p, &a, false) }
}

fn is_map(name: &str) -> Option<(bool, bool)> {
    // (named, ranged)
    Some(match name {
        "glMapBuffer" => (false, false),
        "glMapBufferRange" => (false, true),
        "glMapNamedBuffer" => (true, false),
        "glMapNamedBufferRange" => (true, true),
        _ => return None,
    })
}

fn legacy_flags(access: u32) -> u32 {
    match access {
        0x88B8 => MAP_READ,
        0x88B9 => MAP_WRITE,
        _ => MAP_READ | MAP_WRITE,
    }
}

fn map_length(named: bool, key: u32) -> usize {
    let mut v = 0i64;
    let p = real(if named { "glGetNamedBufferParameteri64v" } else { "glGetBufferParameteri64v" });
    if p != 0 {
        call(p, &[key as u64, 0x9120, &mut v as *mut i64 as u64]); // GL_BUFFER_MAP_LENGTH
    }
    v.max(0) as usize
}

/// Handles map, unmap, flush and pointer-query commands. `a` holds the translated arguments;
/// `raw` the guest ones. Returns the guest-visible result.
pub fn special(rt: &Arc<Runtime>, name: &str, target: usize, a: &[u64; SLOTS], raw: &[u64; 6]) -> Option<u64> {
    if cb::identity(rt) {
        return None;
    }
    let rid = Arc::as_ptr(rt) as usize;
    if let Some((named, ranged)) = is_map(name) {
        let p = call(target, &a[..4]);
        if p == 0 {
            let e = real("glGetError");
            let err = if e != 0 { call(e, &[]) & 0xffff } else { 0 };
            rt.log(format!("{name}({:#x}, {:#x}, {:#x}, {:#x}) failed: glGetError {err:#x}", a[0], a[1], a[2], a[3]));
            return Some(0);
        }
        let (flags, len) = if ranged { (a[3] as u32, a[2] as usize) } else { (legacy_flags(a[1] as u32), map_length(named, a[0] as u32)) };
        let g = rt.heap_alloc(len.max(1) as u64, 16);
        if g == 0 {
            return Some(0);
        }
        if flags & MAP_READ != 0 || (flags & MAP_WRITE != 0 && flags & MAP_INVALIDATE == 0) {
            rt.mem.write(g, unsafe { std::slice::from_raw_parts(p as *const u8, len) });
        }
        maps().push(Map { named, key: a[0] as u32, host: p, guest: g, len, flags, rt: rid });
        return Some(g);
    }
    let named = name.contains("Named");
    match name {
        "glUnmapBuffer" | "glUnmapNamedBuffer" => {
            let key = a[0] as u32;
            let m = {
                let mut v = maps();
                v.iter().position(|m| m.rt == rid && m.named == named && m.key == key).map(|i| v.remove(i))
            };
            if let Some(m) = m {
                if m.flags & MAP_WRITE != 0 && m.flags & MAP_FLUSH_EXPLICIT == 0 {
                    copy_to_host(rt, &m, 0, m.len);
                }
                rt.heap_free(m.guest);
            }
            Some(call(target, &a[..1]) & 0xFF)
        }
        "glFlushMappedBufferRange" | "glFlushMappedNamedBufferRange" => {
            let key = a[0] as u32;
            if let Some(m) = maps().iter().find(|m| m.rt == rid && m.named == named && m.key == key) {
                copy_to_host(rt, m, a[1] as usize, a[2] as usize);
            }
            Some(call(target, &a[..3]))
        }
        "glGetBufferPointerv" | "glGetNamedBufferPointerv" if a[1] == 0x88BD => {
            let key = a[0] as u32;
            let g = maps().iter().find(|m| m.rt == rid && m.named == named && m.key == key).map(|m| m.guest);
            match g {
                Some(g) => {
                    rt.mem.write_u64(raw[2], g);
                    Some(0)
                }
                None => None,
            }
        }
        _ => None,
    }
}

fn copy_to_host(rt: &Runtime, m: &Map, off: usize, len: usize) {
    let end = (off + len).min(m.len);
    if off >= end {
        return;
    }
    if let Some(b) = rt.mem.read_vec(m.guest + off as u64, end - off) {
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), (m.host as *mut u8).add(off), b.len()) };
    }
}

fn syncs_up(name: &str) -> bool {
    name.starts_with("glDraw") || name.starts_with("glMultiDraw") || name.starts_with("glDispatch") || matches!(name, "glFenceSync" | "glFlush" | "glFinish" | "glMemoryBarrier" | "glFlushMappedBufferRange")
}
fn syncs_down(name: &str) -> bool {
    matches!(name, "glClientWaitSync" | "glWaitSync" | "glFinish" | "glGetSynciv")
}

/// Persistent write mappings: guest writes become visible before work that may read them.
pub fn before(rt: &Arc<Runtime>, name: &str) {
    if !syncs_up(name) {
        return;
    }
    let rid = Arc::as_ptr(rt) as usize;
    for m in maps().iter().filter(|m| m.rt == rid && m.flags & MAP_PERSISTENT != 0 && m.flags & MAP_WRITE != 0) {
        copy_to_host(rt, m, 0, m.len);
    }
}
/// Persistent read mappings: refresh the shadow once the GPU is known to be done.
pub fn after(rt: &Arc<Runtime>, name: &str) {
    if !syncs_down(name) {
        return;
    }
    let rid = Arc::as_ptr(rt) as usize;
    for m in maps().iter().filter(|m| m.rt == rid && m.flags & MAP_PERSISTENT != 0 && m.flags & MAP_READ != 0) {
        rt.mem.write(m.guest, unsafe { std::slice::from_raw_parts(m.host as *const u8, m.len) });
    }
}
