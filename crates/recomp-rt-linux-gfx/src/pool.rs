//! Generic forwarding of GL and Vulkan calls. `resolve` hands out one pool thunk per imported
//! name (a fixed array of const-generic functions); each thunk knows its name, finds the Windows
//! entry point lazily and calls it with the guest's System V arguments re-laid for Win64.

use crate::table::TABLE;
use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const POOL_SIZE: usize = 96 * 16;
pub const SLOTS: usize = 12;

pub struct Entry {
    pub name: String,
    /// One letter per leading argument: 'i' integer or pointer, 'f' float, 'd' double.
    pub sig: &'static str,
    pub target: AtomicUsize,
}

const EMPTY: OnceLock<Entry> = OnceLock::new();
static POOL: [OnceLock<Entry>; POOL_SIZE] = [EMPTY; POOL_SIZE];
static NAMES: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

/// Thunk for `name`, allocating a pool slot on first use. `None` when the pool is full.
pub fn thunk_for(name: &str, sig: &'static str) -> Option<HostFn> {
    let mut g = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    let idx = match map.get(name) {
        Some(&i) => i,
        None => {
            let i = map.len();
            if i >= POOL_SIZE {
                return None;
            }
            POOL[i].set(Entry { name: name.to_string(), sig, target: AtomicUsize::new(0) }).ok();
            map.insert(name.to_string(), i);
            i
        }
    };
    Some(TABLE[idx / 16][idx % 16])
}

pub fn pool_thunk<const N: usize>(rt: &Arc<Runtime>, r: &mut Regs) {
    let Some(e) = POOL[N].get() else { return r.set_ret(0) };
    let mut t = e.target.load(Ordering::Relaxed);
    if t == 0 {
        t = if e.name.starts_with("vk") { crate::vk::resolve_proc(&e.name) } else { crate::gl::resolve_proc(&e.name) };
        if t == 0 {
            rt.log(format!("{}: no host entry point", e.name));
            return r.set_ret(0);
        }
        e.target.store(t, Ordering::Relaxed);
    }
    let name = e.name.as_str();
    let _in_call = crate::cb::enter(rt, r);
    if name.starts_with("vk") {
        if crate::vk::special(rt, r, name, t) {
            return;
        }
    } else {
        crate::glmap::before(rt, name);
        if crate::gl::special(rt, r, name, t) {
            return;
        }
    }
    let ret = if name.starts_with("vk") {
        forward(rt, r, t, e.sig)
    } else {
        let mut a = read_args(rt, r, e.sig);
        crate::gl::untranslate_ints(rt, r, name, &mut a);
        unsafe { call_win64(t, &a, matches!(e.sig.as_bytes().first(), Some(b'f' | b'd'))) }
    };
    if !name.starts_with("vk") {
        crate::glmap::after(rt, name);
    }
    r.set_ret(ret);
}

/// Guest pointer to host pointer when the guest range is not identity-mapped.
pub fn to_host(rt: &Runtime, v: u64) -> u64 {
    if rt.mem.guest_base != 0 && v >= rt.mem.guest_base && v < rt.mem.guest_base + rt.mem.size {
        if let Some(p) = rt.mem.ptr(v, 1) {
            return p as u64;
        }
    }
    v
}

/// Read up to `SLOTS` arguments out of the System V register file / stack, by signature.
pub fn read_args(rt: &Runtime, r: &Regs, sig: &str) -> [u64; SLOTS] {
    let (mut ni, mut nx, mut ns) = (0usize, 0usize, 0u64);
    let mut out = [0u64; SLOTS];
    let sig = sig.as_bytes();
    for (pos, slot) in out.iter_mut().enumerate() {
        let k = sig.get(pos).copied().unwrap_or(b'i');
        let mut stack = || {
            let v = rt.mem.read_u64(r.rsp() + 8 + 8 * ns);
            ns += 1;
            v
        };
        *slot = match k {
            b'f' | b'd' => {
                if nx < 8 {
                    nx += 1;
                    let v = r.xmm[nx - 1][0];
                    if k == b'f' { v & 0xFFFF_FFFF } else { v }
                } else {
                    stack()
                }
            }
            _ => {
                if ni < 6 {
                    ni += 1;
                    to_host(rt, r.arg(ni - 1))
                } else {
                    to_host(rt, stack())
                }
            }
        };
    }
    out
}

pub fn forward(rt: &Runtime, r: &Regs, target: usize, sig: &str) -> u64 {
    let a = read_args(rt, r, sig);
    unsafe { call_win64(target, &a, matches!(sig.as_bytes().first(), Some(b'f' | b'd'))) }
}

/// Call a Win64 function with `SLOTS` 8-byte argument slots. Every slot after the first is
/// passed as a variadic double carrying the raw bits: the Win64 variadic convention puts such a
/// value in both the integer and the XMM register of its position (and the same stack slot), so
/// the callee finds an integer, float or double argument wherever it expects one.
///
/// # Safety
/// `target` must be a function that accepts these arguments.
pub unsafe fn call_win64(target: usize, a: &[u64; SLOTS], first_is_float: bool) -> u64 {
    let d = |i: usize| f64::from_bits(a[i]);
    if first_is_float {
        let f: unsafe extern "C" fn(f64, ...) -> u64 = std::mem::transmute(target);
        f(d(0), d(1), d(2), d(3), d(4), d(5), d(6), d(7), d(8), d(9), d(10), d(11))
    } else {
        let f: unsafe extern "C" fn(u64, ...) -> u64 = std::mem::transmute(target);
        f(a[0], d(1), d(2), d(3), d(4), d(5), d(6), d(7), d(8), d(9), d(10), d(11))
    }
}

/// Argument signature (leading floats and doubles) of a GL or Vulkan command.
pub fn float_sig(name: &str) -> &'static str {
    match name {
        "glUniform1f" | "glVertexAttrib1f" | "glProgramUniform1f_" => "if",
        "glUniform2f" | "glVertexAttrib2f" => "iff",
        "glUniform3f" | "glVertexAttrib3f" => "ifff",
        "glUniform4f" | "glVertexAttrib4f" => "iffff",
        "glProgramUniform1f" => "iif",
        "glProgramUniform2f" => "iiff",
        "glProgramUniform3f" => "iifff",
        "glProgramUniform4f" => "iiffff",
        "glClearColor" | "glBlendColor" => "ffff",
        "glPolygonOffset" | "glDepthRangef" => "ff",
        "glPolygonOffsetClamp" => "fff",
        "glLineWidth" | "glPointSize" | "glClearDepthf" | "glMinSampleShading" | "glSampleCoverage" => "f",
        "glSamplerParameterf" | "glTexParameterf" | "glTextureParameterf" | "glTexEnvf" | "glPixelStoref_" => "iif",
        "glPixelStoref" => "if",
        "glClearBufferfi" => "iifi",
        "glDepthRange" | "glDepthBounds" | "glDepthBoundsEXT" => "dd",
        "glClearDepth" => "d",
        "glFrustum" | "glOrtho" => "dddddd",
        "glUniform1d" => "id",
        "glUniform2d" => "idd",
        "glUniform3d" => "iddd",
        "glUniform4d" => "idddd",
        "vkCmdSetLineWidth" | "vkCmdSetExtraPrimitiveOverestimationSizeEXT" => "if",
        "vkCmdSetDepthBias" => "ifff",
        "vkCmdSetDepthBounds" => "iff",
        "vkSetDeviceMemoryPriorityEXT" => "iif",
        _ => "",
    }
}
