//! C-ABI register and memory structs shared with the lifter's emitted code.

/// AArch64 guest registers. `nzcv` holds the flags in bits 31..28.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestRegsA64 {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u64,
    /// SIMD&FP registers v0-v31 (little-endian bytes), FPCR and FPSR. Appended after nzcv so
    /// the integer offsets never move (same layout as recomp-lift's `recomp_rt.h`).
    pub v: [[u8; 16]; 32],
    pub fpcr: u32,
    pub fpsr: u32,
}

/// x86-64 guest registers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestRegsX64 {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    /// xmm0-xmm15 (little-endian bytes). Appended after rflags so the integer offsets never move.
    pub xmm: [[u8; 16]; 16],
    /// MXCSR (low 32 bits used). Appended after xmm; reset value 0x1F80 (round to nearest,
    /// all exceptions masked).
    pub mxcsr: u64,
}

impl Default for GuestRegsX64 {
    fn default() -> Self {
        GuestRegsX64 {
            rax: 0, rcx: 0, rdx: 0, rbx: 0, rsp: 0, rbp: 0, rsi: 0, rdi: 0, r8: 0, r9: 0, r10: 0, r11: 0,
            r12: 0, r13: 0, r14: 0, r15: 0, rip: 0, rflags: 0, xmm: [[0; 16]; 16], mxcsr: 0x1F80,
        }
    }
}

impl Default for GuestRegsA64 {
    fn default() -> Self {
        GuestRegsA64 { x: [0; 31], sp: 0, pc: 0, nzcv: 0, v: [[0; 16]; 32], fpcr: 0, fpsr: 0 }
    }
}

/// Guest memory window: host address = `base + (guest - guest_base)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GuestMem {
    pub base: *mut u8,
    pub guest_base: u64,
    pub size: u64,
}

impl GuestMem {
    pub fn contains(&self, guest: u64, len: usize) -> bool {
        guest >= self.guest_base && guest - self.guest_base + len as u64 <= self.size
    }
    /// Read guest bytes. Panics when out of range.
    pub fn read(&self, guest: u64, out: &mut [u8]) {
        assert!(self.contains(guest, out.len()), "guest read {guest:#x} out of range");
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.base.add((guest - self.guest_base) as usize),
                out.as_mut_ptr(),
                out.len(),
            )
        }
    }
    /// Write guest bytes. Panics when out of range.
    pub fn write(&mut self, guest: u64, data: &[u8]) {
        assert!(self.contains(guest, data.len()), "guest write {guest:#x} out of range");
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.base.add((guest - self.guest_base) as usize),
                data.len(),
            )
        }
    }
    pub fn read_u8(&self, guest: u64) -> u8 {
        let mut b = [0u8; 1];
        self.read(guest, &mut b);
        b[0]
    }
    pub fn read_u64(&self, guest: u64) -> u64 {
        let mut b = [0u8; 8];
        self.read(guest, &mut b);
        u64::from_le_bytes(b)
    }
    pub fn write_u64(&mut self, guest: u64, v: u64) {
        self.write(guest, &v.to_le_bytes());
    }
}

/// Registers of either architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestRegs {
    A64(GuestRegsA64),
    X64(GuestRegsX64),
}

impl GuestRegs {
    pub fn a64(&mut self) -> &mut GuestRegsA64 {
        match self {
            GuestRegs::A64(r) => r,
            _ => panic!("not an AArch64 register file"),
        }
    }
    pub fn x64(&mut self) -> &mut GuestRegsX64 {
        match self {
            GuestRegs::X64(r) => r,
            _ => panic!("not an x86-64 register file"),
        }
    }
    pub fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
        match self {
            GuestRegs::A64(r) => r as *mut _ as *mut _,
            GuestRegs::X64(r) => r as *mut _ as *mut _,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_a64() {
        assert_eq!(size_of::<GuestRegsA64>(), 34 * 8 + 32 * 16 + 8);
        assert_eq!(offset_of!(GuestRegsA64, v), 34 * 8);
        assert_eq!(offset_of!(GuestRegsA64, fpcr), 34 * 8 + 32 * 16);
        assert_eq!(offset_of!(GuestRegsA64, fpsr), 34 * 8 + 32 * 16 + 4);
        assert_eq!(offset_of!(GuestRegsA64, x), 0);
        assert_eq!(offset_of!(GuestRegsA64, sp), 31 * 8);
        assert_eq!(offset_of!(GuestRegsA64, pc), 32 * 8);
        assert_eq!(offset_of!(GuestRegsA64, nzcv), 33 * 8);
    }

    #[test]
    fn layout_x64() {
        assert_eq!(size_of::<GuestRegsX64>(), 18 * 8 + 16 * 16 + 8);
        assert_eq!(offset_of!(GuestRegsX64, mxcsr), 18 * 8 + 16 * 16);
        assert_eq!(offset_of!(GuestRegsX64, xmm), 18 * 8);
        assert_eq!(offset_of!(GuestRegsX64, rax), 0);
        assert_eq!(offset_of!(GuestRegsX64, rsp), 4 * 8);
        assert_eq!(offset_of!(GuestRegsX64, rdi), 7 * 8);
        assert_eq!(offset_of!(GuestRegsX64, r15), 15 * 8);
        assert_eq!(offset_of!(GuestRegsX64, rip), 16 * 8);
        assert_eq!(offset_of!(GuestRegsX64, rflags), 17 * 8);
    }

    #[test]
    fn layout_mem() {
        assert_eq!(size_of::<GuestMem>(), 24);
        assert_eq!(offset_of!(GuestMem, base), 0);
        assert_eq!(offset_of!(GuestMem, guest_base), 8);
        assert_eq!(offset_of!(GuestMem, size), 16);
    }
}
