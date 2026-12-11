//! Log-and-succeed imports: steam_api, fmod, X11, and dlopen/dlsym of GL and Vulkan. The real
//! handling of each comes later; today a call is recorded in `Runtime::log` and returns 0.

use crate::regs::*;
use crate::runtime::Runtime;
use std::sync::Arc;

pub fn is_stub_name(n: &str) -> bool {
    n.starts_with("SteamAPI_")
        || n.starts_with("SteamInternal_")
        || n.contains("FMOD")
        || is_x11(n)
        || prefixed(n, "vk")
        || prefixed(n, "gl")
        || matches!(n, "_ITM_registerTMCloneTable" | "_ITM_deregisterTMCloneTable" | "_ITM_addUserCommitAction" | "__gmon_start__")
        || n.starts_with("ZSTD_trace_")
}

fn prefixed(n: &str, p: &str) -> bool {
    n.strip_prefix(p).map_or(false, |r| r.starts_with(|c: char| c.is_ascii_uppercase()))
}

fn is_x11(n: &str) -> bool {
    n.starts_with('X') && n.len() > 1 && n.as_bytes()[1].is_ascii_alphabetic()
}

pub fn stub_generic(_rt: &Arc<Runtime>, r: &mut Regs) {
    // `Runtime::invoke` logs the import name for every non-forwarded kind.
    r.set_ret(0);
}

pub fn missing(rt: &Arc<Runtime>, r: &mut Regs) {
    rt.log("call to an unresolved import");
    r.set_ret(0);
}

/// Libraries whose dlopen succeeds with a fake handle (the guest then dlsym's function tables).
fn known_lib(n: &str) -> bool {
    ["libGL", "libvulkan", "libudev", "libXrandr", "libXinerama", "libcuda", "libX11", "libfmod", "libsteam_api", "libGLX", "libEGL"]
        .iter()
        .any(|p| n.contains(p))
}

pub fn dlopen(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = rt.mem.cstr(r.arg(0)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    rt.log(format!("dlopen({name:?})"));
    // handle = a nonzero token unique per library name
    r.set_ret(if known_lib(&name) || name.is_empty() { 0x1000 + (name.len() as u64) * 16 } else { 0 });
}

/// dlsym returns the stub address of the named symbol: real forwards for libc names, the generic
/// logging stub for GL/Vulkan/X11/FMOD/Steam names, 0 otherwise.
pub fn dlsym(rt: &Arc<Runtime>, r: &mut Regs) {
    let name = rt.mem.cstr(r.arg(1)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let (kind, _) = crate::resolve(&name);
    rt.log(format!("dlsym({name:?}) -> {kind:?}"));
    if kind == crate::Kind::Missing {
        r.set_ret(0);
    } else {
        r.set_ret(rt.import_addr(&name));
    }
}
