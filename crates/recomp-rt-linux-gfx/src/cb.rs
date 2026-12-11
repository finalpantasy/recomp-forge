//! Host callbacks that re-enter guest code. A driver calls a plain Win64 function; the callback
//! record travels in the callback's own user-data argument (the host function gets a leaked
//! record pointer where the guest passed its `userParam`), so no fixed slot pool is needed.
//! The record keeps the guest function and the guest's real user value. `call_guest` runs the
//! guest function through `Runtime::call` (and so the `Dispatch` trait) on a copy of the register
//! file of the guest thread that is inside the driver call, or on a per-thread guest stack when
//! the driver calls from its own thread.

use recomp_rt_linux::regs::*;
use recomp_rt_linux::{Regs, Runtime};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

// ---- pointer translation ----------------------------------------------------------------

fn host_base(rt: &Runtime) -> u64 {
    rt.mem.ptr(rt.mem.guest_base, 1).map_or(0, |p| p as u64)
}
/// True when guest addresses are host addresses (no translation needed).
pub fn identity(rt: &Runtime) -> bool {
    host_base(rt) == rt.mem.guest_base
}
/// Host pointer to guest address (inverse of `pool::to_host`); other values pass through.
pub fn to_guest(rt: &Runtime, p: u64) -> u64 {
    let hb = host_base(rt);
    if hb != 0 && p >= hb && p < hb + rt.mem.size {
        p - hb + rt.mem.guest_base
    } else {
        p
    }
}

/// Stable host-side storage for translated structs, alive until dropped (one driver call).
#[derive(Default)]
pub struct Keep(Vec<Box<[u64]>>);
impl Keep {
    pub fn put(&mut self, data: &[u8]) -> u64 {
        let mut b = vec![0u64; data.len().div_ceil(8).max(1)].into_boxed_slice();
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), b.as_mut_ptr() as *mut u8, data.len()) };
        let p = b.as_ptr() as u64;
        self.0.push(b);
        p
    }
}

/// Copy `data` into the guest heap; returns the guest address (0 when the heap is exhausted).
pub fn gput(rt: &Runtime, data: &[u8]) -> u64 {
    let a = rt.heap_alloc(data.len() as u64 + 1, 16);
    if a != 0 {
        rt.mem.write(a, data);
    }
    a
}
/// Host C string to a guest heap copy (0 for null).
pub unsafe fn gstr(rt: &Runtime, p: *const u8) -> u64 {
    if p.is_null() {
        return 0;
    }
    let mut n = 0;
    while *p.add(n) != 0 && n < 1 << 20 {
        n += 1;
    }
    let mut v = std::slice::from_raw_parts(p, n).to_vec();
    v.push(0);
    gput(rt, &v)
}

// ---- calling guest code from a host thread -----------------------------------------------

thread_local! {
    static CUR: Cell<(usize, *const Regs)> = const { Cell::new((0, std::ptr::null())) };
    static TREGS: RefCell<Option<(usize, Regs)>> = const { RefCell::new(None) };
}

/// Marks the guest thread that is inside a driver call (restores the previous mark on drop).
pub struct InCall(usize, (usize, *const Regs));
pub fn enter(rt: &Arc<Runtime>, r: &Regs) -> InCall {
    let id = Arc::as_ptr(rt) as usize;
    InCall(id, CUR.with(|c| c.replace((id, r as *const Regs))))
}
impl Drop for InCall {
    fn drop(&mut self) {
        CUR.with(|c| c.set(self.1));
    }
}

/// Run guest function `target` with integer arguments (SysV: six in registers, the rest on the
/// guest stack). Returns RAX.
pub fn call_guest(rt: &Arc<Runtime>, target: u64, args: &[u64]) -> u64 {
    let id = Arc::as_ptr(rt) as usize;
    let (cid, p) = CUR.with(|c| c.get());
    let mut own = false;
    let mut regs = if cid == id && !p.is_null() {
        unsafe { (*p).clone() }
    } else {
        own = true;
        TREGS
            .with(|t| t.borrow_mut().take())
            .filter(|(i, _)| *i == id)
            .map(|x| x.1)
            .or_else(|| rt.new_thread_regs(rt.thread_stack))
            .expect("guest arena exhausted")
    };
    let extra = args.len().saturating_sub(6) as u64;
    // below the red zone; rsp0 % 16 == 0 so the callee sees rsp % 16 == 8 after the call pushes
    let rsp0 = (regs.gpr[RSP].wrapping_sub(512 + 8 * extra)) & !0xF;
    for (i, a) in args.iter().skip(6).enumerate() {
        rt.mem.write_u64(rsp0 + 8 * i as u64, *a);
    }
    regs.gpr[RSP] = rsp0;
    for (i, a) in args.iter().take(6).enumerate() {
        regs.gpr[ARG_REGS[i]] = *a;
    }
    let ret = rt.call(&mut regs, target);
    if own {
        regs.gpr[RSP] = (regs.gpr[RSP] + 512 + 8 * extra + 15) & !0xF; // back near the top for reuse
        TREGS.with(|t| *t.borrow_mut() = Some((id, regs)));
    }
    ret
}

// ---- OpenGL KHR_debug --------------------------------------------------------------------

pub struct GlDebugRec {
    rt: Arc<Runtime>,
    cb: u64,
    user: u64,
}

/// `GLDEBUGPROC` for the driver.
pub unsafe extern "system" fn gl_debug_tramp(source: u32, ty: u32, id: u32, sev: u32, len: i32, msg: *const u8, user: *const std::ffi::c_void) {
    let rec = &*(user as *const GlDebugRec);
    let g = if len >= 0 && !msg.is_null() {
        let mut v = std::slice::from_raw_parts(msg, len as usize).to_vec();
        v.push(0);
        gput(&rec.rt, &v)
    } else {
        gstr(&rec.rt, msg)
    };
    call_guest(&rec.rt, rec.cb, &[source as u64, ty as u64, id as u64, sev as u64, len as i64 as u64, g, rec.user]);
    rec.rt.heap_free(g);
}

/// Host record pointer for a guest `(callback, userParam)` pair (same pair, same record).
pub fn gl_debug_record(rt: &Arc<Runtime>, cb: u64, user: u64) -> u64 {
    static RECS: OnceLock<Mutex<HashMap<(usize, u64, u64), usize>>> = OnceLock::new();
    let mut m = RECS.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    *m.entry((Arc::as_ptr(rt) as usize, cb, user)).or_insert_with(|| Box::leak(Box::new(GlDebugRec { rt: rt.clone(), cb, user })) as *const _ as usize) as u64
}

// ---- Vulkan callbacks --------------------------------------------------------------------

pub struct VkDebugRec {
    rt: Arc<Runtime>,
    cb: u64,
    user: u64,
}
pub fn vk_debug_record(rt: &Arc<Runtime>, cb: u64, user: u64) -> u64 {
    Box::leak(Box::new(VkDebugRec { rt: rt.clone(), cb, user })) as *const _ as u64
}

unsafe fn rd32(p: *const u8, o: usize) -> u32 {
    (p.add(o) as *const u32).read_unaligned()
}
unsafe fn rd64(p: *const u8, o: usize) -> u64 {
    (p.add(o) as *const u64).read_unaligned()
}

/// Deep copy of `VkDebugUtilsMessengerCallbackDataEXT` into guest heap blocks; returns the
/// struct and every block to free afterwards.
unsafe fn vk_utils_data_to_guest(rt: &Runtime, d: *const u8, blocks: &mut Vec<u64>) -> u64 {
    let put = |b: &[u8], blocks: &mut Vec<u64>| {
        let a = gput(rt, b);
        blocks.push(a);
        a
    };
    let s = |p: u64, blocks: &mut Vec<u64>| {
        let a = gstr(rt, p as *const u8);
        if a != 0 {
            blocks.push(a);
        }
        a
    };
    let mut out = vec![0u8; 96];
    out[0..4].copy_from_slice(&rd32(d, 0).to_le_bytes());
    out[16..20].copy_from_slice(&rd32(d, 16).to_le_bytes());
    out[24..32].copy_from_slice(&s(rd64(d, 24), blocks).to_le_bytes());
    out[32..36].copy_from_slice(&rd32(d, 32).to_le_bytes());
    out[40..48].copy_from_slice(&s(rd64(d, 40), blocks).to_le_bytes());
    // labels: VkDebugUtilsLabelEXT { sType, pNext, pLabelName, color[4] } = 40 bytes
    for (cnt_o, ptr_o) in [(48usize, 56usize), (64, 72)] {
        let n = rd32(d, cnt_o) as usize;
        let src = rd64(d, ptr_o) as *const u8;
        out[cnt_o..cnt_o + 4].copy_from_slice(&(n as u32).to_le_bytes());
        if n > 0 && !src.is_null() {
            let mut arr = vec![0u8; 40 * n];
            for i in 0..n {
                let e = src.add(40 * i);
                arr[40 * i..40 * i + 4].copy_from_slice(&rd32(e, 0).to_le_bytes());
                arr[40 * i + 16..40 * i + 24].copy_from_slice(&s(rd64(e, 16), blocks).to_le_bytes());
                arr[40 * i + 24..40 * i + 40].copy_from_slice(std::slice::from_raw_parts(e.add(24), 16));
            }
            out[ptr_o..ptr_o + 8].copy_from_slice(&put(&arr, blocks).to_le_bytes());
        }
    }
    // objects: VkDebugUtilsObjectNameInfoEXT { sType, pNext, objectType, objectHandle, pObjectName } = 40
    let n = rd32(d, 80) as usize;
    let src = rd64(d, 88) as *const u8;
    out[80..84].copy_from_slice(&(n as u32).to_le_bytes());
    if n > 0 && !src.is_null() {
        let mut arr = vec![0u8; 40 * n];
        for i in 0..n {
            let e = src.add(40 * i);
            arr[40 * i..40 * i + 4].copy_from_slice(&rd32(e, 0).to_le_bytes());
            arr[40 * i + 16..40 * i + 20].copy_from_slice(&rd32(e, 16).to_le_bytes());
            arr[40 * i + 24..40 * i + 32].copy_from_slice(&rd64(e, 24).to_le_bytes());
            arr[40 * i + 32..40 * i + 40].copy_from_slice(&s(rd64(e, 32), blocks).to_le_bytes());
        }
        out[88..96].copy_from_slice(&put(&arr, blocks).to_le_bytes());
    }
    put(&out, blocks)
}

/// `PFN_vkDebugUtilsMessengerCallbackEXT`.
pub unsafe extern "system" fn vk_utils_tramp(sev: u32, ty: u32, data: *const u8, user: *const std::ffi::c_void) -> u32 {
    let rec = &*(user as *const VkDebugRec);
    let mut blocks = Vec::new();
    let g = if data.is_null() { 0 } else { vk_utils_data_to_guest(&rec.rt, data, &mut blocks) };
    let r = call_guest(&rec.rt, rec.cb, &[sev as u64, ty as u64, g, rec.user]);
    for b in blocks {
        rec.rt.heap_free(b);
    }
    r as u32
}

/// `PFN_vkDebugReportCallbackEXT`.
pub unsafe extern "system" fn vk_report_tramp(flags: u32, obj_ty: u32, obj: u64, loc: usize, code: i32, prefix: *const u8, msg: *const u8, user: *const std::ffi::c_void) -> u32 {
    let rec = &*(user as *const VkDebugRec);
    let (gp, gm) = (gstr(&rec.rt, prefix), gstr(&rec.rt, msg));
    let r = call_guest(&rec.rt, rec.cb, &[flags as u64, obj_ty as u64, obj, loc as u64, code as i64 as u64, gp, gm, rec.user]);
    rec.rt.heap_free(gp);
    rec.rt.heap_free(gm);
    r as u32
}

/// Host `VkAllocationCallbacks` made from a guest one. The host `pUserData` is the record.
pub struct AllocRec {
    rt: Arc<Runtime>,
    user: u64,
    f: [u64; 5], // allocation, reallocation, free, internalAllocation, internalFree
}
unsafe extern "system" fn vk_alloc(u: usize, size: usize, align: usize, scope: u32) -> usize {
    let r = &*(u as *const AllocRec);
    crate::pool::to_host(&r.rt, call_guest(&r.rt, r.f[0], &[r.user, size as u64, align as u64, scope as u64])) as usize
}
unsafe extern "system" fn vk_realloc(u: usize, orig: usize, size: usize, align: usize, scope: u32) -> usize {
    let r = &*(u as *const AllocRec);
    let o = to_guest(&r.rt, orig as u64);
    crate::pool::to_host(&r.rt, call_guest(&r.rt, r.f[1], &[r.user, o, size as u64, align as u64, scope as u64])) as usize
}
unsafe extern "system" fn vk_free(u: usize, mem: usize) {
    let r = &*(u as *const AllocRec);
    call_guest(&r.rt, r.f[2], &[r.user, to_guest(&r.rt, mem as u64)]);
}
unsafe extern "system" fn vk_int_alloc(u: usize, size: usize, ty: u32, scope: u32) {
    let r = &*(u as *const AllocRec);
    call_guest(&r.rt, r.f[3], &[r.user, size as u64, ty as u64, scope as u64]);
}
unsafe extern "system" fn vk_int_free(u: usize, size: usize, ty: u32, scope: u32) {
    let r = &*(u as *const AllocRec);
    call_guest(&r.rt, r.f[4], &[r.user, size as u64, ty as u64, scope as u64]);
}

/// Host `VkAllocationCallbacks*` for a guest one (0 stays 0). Equal guest structs share one host struct.
pub fn vk_allocator(rt: &Arc<Runtime>, g: u64) -> u64 {
    if g == 0 {
        return 0;
    }
    let mut w = [0u64; 6];
    for (i, v) in w.iter_mut().enumerate() {
        *v = rt.mem.read_u64(g + 8 * i as u64);
    }
    static CACHE: OnceLock<Mutex<HashMap<(usize, [u64; 6]), usize>>> = OnceLock::new();
    let mut m = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    *m.entry((Arc::as_ptr(rt) as usize, w)).or_insert_with(|| {
        let rec = Box::leak(Box::new(AllocRec { rt: rt.clone(), user: w[0], f: [w[1], w[2], w[3], w[4], w[5]] }));
        let nz = |g: u64, f: usize| if g != 0 { f } else { 0 };
        let host = Box::leak(Box::new([
            rec as *const AllocRec as usize,
            nz(w[1], vk_alloc as *const () as usize),
            nz(w[2], vk_realloc as *const () as usize),
            nz(w[3], vk_free as *const () as usize),
            nz(w[4], vk_int_alloc as *const () as usize),
            nz(w[5], vk_int_free as *const () as usize),
        ]));
        host.as_ptr() as usize
    }) as u64
}
