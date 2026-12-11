//! recomp-rt-linux-gfx: the window and graphics layer for recompiled Linux x86-64 programs
//! running as native Windows processes.
//!
//! * [`x11`]: Xlib entry points on Win32 (UI thread, message pump to `XEvent`s, keyboard, pointer).
//! * [`gl`]: GLX on WGL; every other `gl*` command forwards to the driver.
//! * [`vk`]: `vkGetInstanceProcAddr` answered from `vulkan-1.dll`, Xlib surfaces made Win32 ones.
//!
//! Wiring: call [`lookup`] from `recomp_rt_linux::resolve`, before the log-and-succeed stubs.

#[cfg(not(windows))]
compile_error!("recomp-rt-linux-gfx needs Windows");

pub mod gl;
pub mod cb;
mod glmap;
pub mod pool;
mod vkxlate;
mod table;
pub mod vk;
pub mod win;
pub mod x11;
pub mod xrandr;

#[cfg(test)]
mod tests;

pub use recomp_rt_linux::{HostFn, Kind};

/// Host function for an X11, GLX, GL or Vulkan import name.
pub fn lookup(name: &str) -> Option<HostFn> {
    x11::lookup(name).or_else(|| xrandr::lookup(name)).or_else(|| gl::lookup(name)).or_else(|| vk::lookup(name))
}

/// Like [`lookup`], with the import kind: log-and-succeed X11 entries are `Stubbed`.
pub fn lookup_kind(name: &str) -> Option<(Kind, HostFn)> {
    let f = lookup(name)?;
    Some((if x11::STUBBED.contains(&name) || name.starts_with("glXGet") && name.ends_with("AMD") { Kind::Stubbed } else { Kind::Forwarded }, f))
}

/// Do not show windows (tests, headless runs).
pub fn set_hidden(h: bool) {
    x11::set_hidden(h);
}
