//! Linux x86-64 signal frame for delivering a synchronous signal (SIGILL, SIGFPE, SIGSEGV) to a
//! guest handler: `siginfo_t` and `ucontext_t` laid out as in the kernel/glibc ABI
//! (`<sys/ucontext.h>`, `<bits/siginfo.h>`), written on the guest stack below the red zone.

use crate::mem::GuestMem;
use crate::regs::*;

/// glibc `ucontext_t` offsets (x86-64).
pub const UC_MCONTEXT: u64 = 40; // gregs[23]
pub const UC_FPREGS_PTR: u64 = 40 + 23 * 8; // fpregset_t
pub const UC_SIGMASK: u64 = 296;
pub const UC_FPREGS_MEM: u64 = 424; // struct _libc_fpstate (fxsave image, 512 bytes)
pub const UC_SIZE: u64 = 968;
pub const SIGINFO_SIZE: u64 = 128;

/// `REG_*` index in `gregs` for each register of [`Regs::gpr`] order (rax rcx rdx rbx rsp rbp rsi rdi r8..r15).
const GREG_OF_GPR: [u64; 16] = [13, 14, 12, 11, 15, 10, 9, 8, 0, 1, 2, 3, 4, 5, 6, 7];
pub const REG_RIP: u64 = 16;
pub const REG_EFL: u64 = 17;
pub const REG_ERR: u64 = 19;
pub const REG_TRAPNO: u64 = 20;
pub const REG_CR2: u64 = 22;

/// What the handler gets.
#[derive(Clone, Copy, Debug)]
pub struct Frame {
    pub info: u64,
    pub uc: u64,
    /// rsp for the handler call (16-byte aligned; `Runtime::call` pushes the return address).
    pub sp: u64,
}

/// Write siginfo and ucontext for signal `sig` (si_code `code`, fault address `addr`) below
/// `gpr[RSP] - 128`. `trapno`: 6 (#UD), 0 (#DE), 14 (#PF).
#[allow(clippy::too_many_arguments)]
pub fn write_frame(mem: &GuestMem, gpr: &[u64; 16], rip: u64, rflags: u64, mxcsr: u32, xmm: &[[u64; 2]; 16], sig: i32, code: i32, addr: u64, trapno: u64) -> Option<Frame> {
    let top = gpr[RSP].checked_sub(128)?;
    let uc = (top - UC_SIZE) & !0x3f;
    let info = (uc - SIGINFO_SIZE) & !0xf;
    let sp = (info - 64) & !0xf;
    if !mem.contains(sp, top - sp) {
        return None;
    }
    mem.write(sp, &vec![0u8; (top - sp) as usize]);
    // siginfo: si_signo, si_errno, si_code, then the fault union (si_addr at 16)
    mem.write_u32(info, sig as u32);
    mem.write_u32(info + 8, code as u32);
    mem.write_u64(info + 16, addr);
    // ucontext: uc_flags 0, uc_link 0, uc_stack {sp 0, flags SS_DISABLE (2), size 0}
    mem.write_u32(uc + 16 + 8, 2);
    let g = uc + UC_MCONTEXT;
    for (i, v) in gpr.iter().enumerate() {
        mem.write_u64(g + 8 * GREG_OF_GPR[i], *v);
    }
    mem.write_u64(g + 8 * REG_RIP, rip);
    mem.write_u64(g + 8 * REG_EFL, rflags);
    mem.write_u64(g + 8 * REG_TRAPNO, trapno);
    if sig == 11 {
        mem.write_u64(g + 8 * REG_CR2, addr);
        mem.write_u64(g + 8 * REG_ERR, 4);
    }
    // fpregs -> the fxsave image in __fpregs_mem: fcw 0x37f, mxcsr, mxcsr_mask, xmm0-15 at 160
    let fp = uc + UC_FPREGS_MEM;
    mem.write_u64(uc + UC_FPREGS_PTR, fp);
    mem.write(fp, &0x37fu16.to_le_bytes());
    mem.write_u32(fp + 24, mxcsr);
    mem.write_u32(fp + 28, 0xffff);
    for (i, x) in xmm.iter().enumerate() {
        mem.write_u64(fp + 160 + 16 * i as u64, x[0]);
        mem.write_u64(fp + 168 + 16 * i as u64, x[1]);
    }
    Some(Frame { info, uc, sp })
}

/// Registers as the handler left them in the ucontext (rip, rsp and the rest), for resuming.
pub fn read_frame(mem: &GuestMem, uc: u64) -> ([u64; 16], u64, u64) {
    let g = uc + UC_MCONTEXT;
    let mut gpr = [0u64; 16];
    for (i, r) in gpr.iter_mut().enumerate() {
        *r = mem.read_u64(g + 8 * GREG_OF_GPR[i]);
    }
    (gpr, mem.read_u64(g + 8 * REG_RIP), mem.read_u64(g + 8 * REG_EFL))
}
