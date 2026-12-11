//! recomp-rt-linux: runtime for code lifted from a Linux x86-64 ELF, run as a native Windows
//! process.
//!
//! Layout: [`regs`] is the guest register file (same prefix as the oracle `RegsX64`), [`mem`] the
//! reserved guest address space (ELF PT_LOAD segments at their virtual addresses, then an arena
//! for stacks, TLS blocks, heap and mmap), [`elf`] the program-header parser, [`runtime`] ties
//! them to the import table, [`libc`]/[`pthread`] are host forwards written from the man pages and
//! the System V x86-64 ABI, [`syscall`] is the raw `syscall` handler and [`stubs`] the log-and-succeed
//! imports (steam, fmod, X11, GL/Vulkan through dlopen).

pub mod boot;
pub mod cstd;
pub mod elf;
pub mod fmt;
pub mod libc;
pub mod mem;
pub mod pthread;
pub mod regs;
pub mod runtime;
pub mod state;
pub mod stdio;
pub mod stubs;
pub mod synth;
pub mod sysx;
pub mod sigframe;
pub mod syscall;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests2;

pub use regs::Regs;
pub use runtime::{Dispatch, HostFn, Kind, Runtime};

/// Import name -> host behavior: forwards first, then the log-and-succeed stubs, then a missing
/// marker.
pub fn resolve(name: &str) -> (Kind, HostFn) {
    let name = if name == "__pthread_key_create" { "pthread_key_create" } else { name };
    if let Some(f) = boot::lookup(name)
        .or_else(|| stdio::lookup(name))
        .or_else(|| sysx::lookup(name))
        .or_else(|| cstd::lookup(name))
        .or_else(|| libc::lookup(name))
        .or_else(|| pthread::lookup(name))
    {
        return (Kind::Forwarded, f);
    }
    if stubs::is_stub_name(name) {
        return (Kind::Stubbed, stubs::stub_generic);
    }
    if let Some(f) = sysx::error_stub(name) {
        return (Kind::Stubbed, f);
    }
    (Kind::Missing, stubs::missing)
}
