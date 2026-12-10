//! Candidate loaded from a native library with the shared C ABI:
//! `void f(void *regs, GuestMem *m)`.

use crate::abi::{GuestMem, GuestRegs};
use crate::emu::Candidate;
use anyhow::{Context, Result};

type RawFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut GuestMem);

pub struct DllCandidate {
    f: RawFn,
    _lib: libloading::Library,
}

impl DllCandidate {
    pub fn load(path: &std::path::Path, symbol: &str) -> Result<DllCandidate> {
        unsafe {
            let lib = libloading::Library::new(path).with_context(|| format!("loading {}", path.display()))?;
            let f: RawFn = *lib
                .get::<RawFn>(symbol.as_bytes())
                .with_context(|| format!("symbol `{symbol}` not found"))?;
            Ok(DllCandidate { f, _lib: lib })
        }
    }
}

impl Candidate for DllCandidate {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) {
        unsafe { (self.f)(regs.as_mut_ptr(), mem as *mut GuestMem) }
    }
}
