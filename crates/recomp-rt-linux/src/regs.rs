//! Guest register file. The first three fields match recomp-oracle's `GuestRegsX64`
//! (gpr in x86 encoding order, rip, rflags); the rest is what System V code needs on top.

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;
pub const R10: usize = 10;
pub const R11: usize = 11;

/// System V integer argument registers, in order.
pub const ARG_REGS: [usize; 6] = [RDI, RSI, RDX, RCX, R8, R9];

#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct Regs {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    /// xmm0..xmm15 as (low, high) 64-bit halves.
    pub xmm: [[u64; 2]; 16],
    /// Base of the guest thread block (`%fs:0`).
    pub fs_base: u64,
}

impl Regs {
    pub fn arg(&self, i: usize) -> u64 {
        self.gpr[ARG_REGS[i]]
    }
    pub fn set_ret(&mut self, v: u64) {
        self.gpr[RAX] = v;
    }
    pub fn rsp(&self) -> u64 {
        self.gpr[RSP]
    }
    /// Low 64 bits of xmm n as f64.
    pub fn xmm_f64(&self, n: usize) -> f64 {
        f64::from_bits(self.xmm[n][0])
    }
    pub fn xmm_f32(&self, n: usize) -> f32 {
        f32::from_bits(self.xmm[n][0] as u32)
    }
    pub fn set_xmm_f64(&mut self, n: usize, v: f64) {
        self.xmm[n] = [v.to_bits(), 0];
    }
    pub fn set_xmm_f32(&mut self, n: usize, v: f32) {
        self.xmm[n] = [v.to_bits() as u64, 0];
    }
}
