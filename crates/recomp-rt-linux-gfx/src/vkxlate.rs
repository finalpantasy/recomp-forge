//! Deep translation of guest Vulkan structures to host ones: `pNext` chains, nested struct
//! pointers, string arrays, flat arrays, arrays of structs and callbacks. Layouts are the 64-bit
//! ones from vulkan_core.h, listed per `sType`. A chain element of an unknown `sType` is dropped
//! (and logged) rather than passed with guest pointers inside.

use crate::cb::{self, Keep};
use recomp_rt_linux::Runtime;
use std::sync::Arc;

#[derive(Clone, Copy)]
enum Cbk {
    Utils,
    Report,
}
#[derive(Clone, Copy)]
enum K {
    /// Nested struct, type read from its own `sType`.
    Struct,
    Str,
    /// Array of C strings; count is the u32 at the offset.
    StrArr(usize),
    /// Flat array: count u32 at offset, element size.
    Blob(usize, usize),
    BlobFixed(usize),
    /// Array of structs of a known sType; count u32 at offset.
    StructArr(usize, u32),
    /// Function pointer replaced by a host trampoline; the user-data field (offset) by its record.
    Callback(Cbk, usize),
}
type Layout = (usize, &'static [(usize, K)]);

pub const ST_INSTANCE_CI: u32 = 1;
pub const ST_DEVICE_CI: u32 = 3;

fn layout(stype: u32) -> Option<Layout> {
    use K::*;
    Some(match stype {
        0 => (48, &[(16, Str), (32, Str)]),
        1 => (64, &[(24, Struct), (40, StrArr(32)), (56, StrArr(48))]),
        2 => (40, &[(32, Blob(24, 4))]),
        3 => (72, &[(24, StructArr(20, 2)), (40, StrArr(32)), (56, StrArr(48)), (64, BlobFixed(220))]),
        49 => (64, &[]),
        51 => (208, &[]),
        53 => (80, &[]),
        1000011000 => (40, &[(24, Callback(Cbk::Report, 32))]),
        1000059000 => (240, &[]),
        1000061000 => (32, &[(24, Blob(16, 4))]),
        1000128004 => (48, &[(32, Callback(Cbk::Utils, 40))]),
        1000247000 => (48, &[(24, Blob(16, 4)), (40, Blob(32, 4))]),
        _ => return None,
    })
}

pub struct Xlate<'a> {
    pub rt: &'a Arc<Runtime>,
    pub keep: Keep,
    /// Map `VK_KHR_xlib_surface` to `VK_KHR_win32_surface` in string arrays.
    pub remap_xlib: bool,
}

fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

impl<'a> Xlate<'a> {
    pub fn new(rt: &'a Arc<Runtime>, remap_xlib: bool) -> Self {
        Xlate { rt, keep: Keep::default(), remap_xlib }
    }

    fn cstr(&mut self, g: u64) -> u64 {
        if g == 0 {
            return 0;
        }
        let mut s = self.rt.mem.cstr(g).unwrap_or_default();
        if self.remap_xlib && s == b"VK_KHR_xlib_surface" {
            s = b"VK_KHR_win32_surface".to_vec();
        }
        s.push(0);
        self.keep.put(&s)
    }

    /// Host pointer of a deep copy of the struct at guest `g` (0 when null or of unknown type).
    pub fn structure(&mut self, g: u64) -> u64 {
        match self.bytes(g, 0) {
            Some((b, _)) => self.keep.put(&b),
            None => 0,
        }
    }

    /// Patched bytes of the struct at `g` and its sType.
    fn bytes(&mut self, g: u64, depth: u32) -> Option<(Vec<u8>, u32)> {
        if g == 0 || depth > 32 {
            return None;
        }
        let st = self.rt.mem.read_u32(g);
        let Some((size, fields)) = layout(st) else {
            self.rt.log(format!("vulkan: unknown sType {st} at {g:#x} dropped"));
            return None;
        };
        let mut b = self.rt.mem.read_vec(g, size)?;
        // pNext: skip unknown elements, translate the first known one
        let mut n = self.rt.mem.read_u64(g + 8);
        let mut next = 0;
        while n != 0 && depth < 32 {
            if let Some((nb, _)) = self.bytes(n, depth + 1) {
                next = self.keep.put(&nb);
                break;
            }
            n = self.rt.mem.read_u64(n + 8); // dropped element: continue with its successor
        }
        put_u64(&mut b, 8, next);
        for &(off, k) in fields {
            let p = self.rt.mem.read_u64(g + off as u64);
            let cnt = |s: &Self, o: usize| s.rt.mem.read_u32(g + o as u64) as usize;
            let v = match k {
                K::Struct => self.bytes(p, depth + 1).map_or(0, |(nb, _)| self.keep.put(&nb)),
                K::Str => self.cstr(p),
                K::StrArr(co) => {
                    let n = cnt(self, co).min(4096);
                    if p == 0 || n == 0 {
                        0
                    } else {
                        let mut arr = Vec::with_capacity(8 * n);
                        for i in 0..n as u64 {
                            let e = self.rt.mem.read_u64(p + 8 * i);
                            arr.extend_from_slice(&self.cstr(e).to_le_bytes());
                        }
                        self.keep.put(&arr)
                    }
                }
                K::Blob(co, es) => {
                    let n = cnt(self, co).min(1 << 20) * es;
                    if p == 0 || n == 0 { 0 } else { self.rt.mem.read_vec(p, n).map_or(0, |d| self.keep.put(&d)) }
                }
                K::BlobFixed(n) => {
                    if p == 0 { 0 } else { self.rt.mem.read_vec(p, n).map_or(0, |d| self.keep.put(&d)) }
                }
                K::StructArr(co, est) => {
                    let n = cnt(self, co).min(4096);
                    let es = layout(est).map_or(0, |l| l.0);
                    if p == 0 || n == 0 || es == 0 {
                        0
                    } else {
                        let mut arr = Vec::with_capacity(es * n);
                        for i in 0..n as u64 {
                            match self.bytes(p + es as u64 * i, depth + 1) {
                                Some((eb, _)) if eb.len() == es => arr.extend_from_slice(&eb),
                                _ => arr.extend(std::iter::repeat(0).take(es)),
                            }
                        }
                        self.keep.put(&arr)
                    }
                }
                K::Callback(kind, uo) => {
                    let user = self.rt.mem.read_u64(g + uo as u64);
                    if p == 0 {
                        put_u64(&mut b, uo, user);
                        0
                    } else {
                        put_u64(&mut b, uo, cb::vk_debug_record(self.rt, p, user));
                        match kind {
                            Cbk::Utils => cb::vk_utils_tramp as *const () as usize as u64,
                            Cbk::Report => cb::vk_report_tramp as *const () as usize as u64,
                        }
                    }
                }
            };
            put_u64(&mut b, off, v);
        }
        Some((b, st))
    }
}

/// Which argument of a `vkCreate*`/`vkDestroy*`/memory call is `pAllocator`.
pub fn allocator_arg(name: &str) -> Option<usize> {
    Some(match name {
        "vkCreateInstance" | "vkDestroyInstance" | "vkDestroyDevice" => 1,
        "vkCreateSharedSwapchainsKHR" => 3,
        n if n.starts_with("vkCreate") && n.ends_with("Pipelines") => 4,
        n if n.starts_with("vkCreate") && n.ends_with("PipelinesKHR") => 5,
        "vkAllocateMemory" | "vkFreeMemory" => 2,
        n if n.starts_with("vkCreate") || n.starts_with("vkDestroy") => 2,
        _ => return None,
    })
}

/// Argument index of the create-info for commands that take a translated struct.
pub fn info_arg(name: &str) -> Option<usize> {
    Some(match name {
        "vkCreateInstance" => 0,
        "vkCreateDevice" | "vkCreateDebugUtilsMessengerEXT" | "vkCreateDebugReportCallbackEXT" => 1,
        _ => return None,
    })
}
