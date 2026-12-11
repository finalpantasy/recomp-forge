//! Execution core: stack switching between the guest stack (the thread's real stack) and the
//! lift stack (where the lifted C/Cranelift frames live), host calls from lifted code, and
//! host-to-guest callbacks through patched guest entry points.
//!
//! Layout per guest thread:
//! - the guest stack is the thread's own Windows stack, so host DLLs called by the guest run on
//!   a normal stack (TEB limits, guard pages, SEH inside the host DLL all work);
//! - lifted code runs on a separate committed "lift stack" allocated top-down, so it sits above
//!   the TEB stack range and `__chkstk` never probes it.
//!
//! A host call (`rfp_host_call`) moves rsp to the guest rsp + 8 (the guest's return-address slot
//! becomes the host function's return-address slot, stack arguments line up), loads rcx rdx r8 r9
//! and xmm0-3 from the guest registers, calls, and stores rax and xmm0 back.
//!
//! A callback (`rfp_cb_entry`) is entered from host code through a patched guest entry point
//! with r11 = guest address; it copies the argument registers into a register file on the lift
//! stack below every live lifted frame and runs the lifted function there.
use std::ffi::c_void;

#[repr(C)]
#[derive(Clone)]
pub struct CRegs {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub xmm: [[u64; 2]; 16],
    pub mxcsr: u64,
    pub x87: [u64; 8],
    pub x87_top: u64,
    pub x87_sw: u64,
    pub ymmh: [[u64; 2]; 16],
}

impl CRegs {
    pub fn zeroed() -> CRegs {
        CRegs { gpr: [0; 16], rip: 0, rflags: 0x202, xmm: [[0; 2]; 16], mxcsr: 0x1f80, x87: [0; 8], x87_top: 0, x87_sw: 0, ymmh: [[0; 2]; 16] }
    }
}

pub const RSP: usize = 4;
pub const RAX: usize = 0;

#[repr(C)]
pub struct CMem {
    pub base: *mut u8,
    pub guest_base: u64,
    pub size: u64,
}

/// Per-thread state; the asm reads `lift_sp` at offset 16.
#[repr(C)]
pub struct Th {
    pub lift_lo: u64,
    pub lift_hi: u64,
    pub lift_sp: u64,
    /// the innermost host call in progress (its record on the lift stack); the asm links and unlinks it
    pub hc: u64,
    /// set by eh.rs for `rfp_land_run`: the register file, the entry to run and where to resume
    pub land_regs: u64,
    pub land_pad: u64,
    pub land_ret: u64,
    pub tls_done: u64,
    pub tls_old: u64,
    pub tls_new: u64,
    pub depth: u64,
}

pub const LIFT_STACK: usize = 64 << 20;

std::arch::global_asm!(
    // rfp_call_on(sp, f, arg): run f(arg) with rsp = sp.
    ".globl rfp_call_on",
    "rfp_call_on:",
    "push rbp",
    "mov rbp, rsp",
    "mov rsp, rcx",
    "and rsp, -16",
    "sub rsp, 32",
    "mov rcx, r8",
    "call rdx",
    "mov rsp, rbp",
    "pop rbp",
    "ret",
    // rfp_host_call(regs, target, th): call a host function with the guest registers loaded.
    // The host function runs on the guest stack in a frame BELOW the guest frame, laid out so the
    // OS unwinder (see eh.rs, which registers unwind data for this function) sees the guest call
    // site as its caller:
    //   guest rsp -> [return address into guest code]   (left untouched)
    //   rsp-64    -> 8 saved callee-saved registers (guest values)
    //   rsp-72    -> pad; rsp-232 -> xmm6-15 (guest values); rsp-240 -> pointer to the C record
    //   rsp-488.. -> copy of the guest shadow space and stack arguments (31 qwords)
    //   rsp-496   -> return address into this function
    // The C record (on the lift stack) holds the C-side callee-saved registers and xmm6-15.
    ".globl rfp_host_call",
    "rfp_host_call:",
    ".seh_proc rfp_host_call",
    ".seh_pushreg rbp",
    ".seh_pushreg rbx",
    ".seh_pushreg rsi",
    ".seh_pushreg rdi",
    ".seh_pushreg r12",
    ".seh_pushreg r13",
    ".seh_pushreg r14",
    ".seh_pushreg r15",
    ".seh_stackalloc 424",
    ".seh_savexmm xmm6, 256",
    ".seh_savexmm xmm7, 272",
    ".seh_savexmm xmm8, 288",
    ".seh_savexmm xmm9, 304",
    ".seh_savexmm xmm10, 320",
    ".seh_savexmm xmm11, 336",
    ".seh_savexmm xmm12, 352",
    ".seh_savexmm xmm13, 368",
    ".seh_savexmm xmm14, 384",
    ".seh_savexmm xmm15, 400",
    ".seh_endprologue",
    "push rbp",
    "push rbx",
    "push rsi",
    "push rdi",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 208",
    "movdqu [rsp + 48], xmm6",
    "movdqu [rsp + 64], xmm7",
    "movdqu [rsp + 80], xmm8",
    "movdqu [rsp + 96], xmm9",
    "movdqu [rsp + 112], xmm10",
    "movdqu [rsp + 128], xmm11",
    "movdqu [rsp + 144], xmm12",
    "movdqu [rsp + 160], xmm13",
    "movdqu [rsp + 176], xmm14",
    "movdqu [rsp + 192], xmm15",
    "mov rax, [r8 + 16]",
    "mov [rsp], rax",
    "mov rax, [r8 + 24]",
    "mov [rsp + 8], rax",
    "mov [rsp + 16], rcx",
    "mov [rsp + 24], r8",
    "lea rax, [rsp + 272]",
    "mov [rsp + 32], rax",
    "lea rax, [rsp - 128]",
    "and rax, -16",
    "mov [r8 + 16], rax",
    "mov [r8 + 24], rsp",
    "mov r10, rsp",
    "mov r11, rdx",
    "mov rbx, rcx",
    "mov rax, [rbx + 32]",
    "lea rdi, [rax - 488]",
    "lea rsi, [rax + 8]",
    "mov rcx, 31",
    "rep movsq",
    "mov [rax - 240], r10",
    "mov rcx, [rbx + 120]",
    "mov [rax - 64], rcx",
    "mov rcx, [rbx + 112]",
    "mov [rax - 56], rcx",
    "mov rcx, [rbx + 104]",
    "mov [rax - 48], rcx",
    "mov rcx, [rbx + 96]",
    "mov [rax - 40], rcx",
    "mov rcx, [rbx + 56]",
    "mov [rax - 32], rcx",
    "mov rcx, [rbx + 48]",
    "mov [rax - 24], rcx",
    "mov rcx, [rbx + 24]",
    "mov [rax - 16], rcx",
    "mov rcx, [rbx + 40]",
    "mov [rax - 8], rcx",
    "movdqu xmm4, [rbx + 240]",
    "movdqu [rax - 232], xmm4",
    "movdqu xmm4, [rbx + 256]",
    "movdqu [rax - 216], xmm4",
    "movdqu xmm4, [rbx + 272]",
    "movdqu [rax - 200], xmm4",
    "movdqu xmm4, [rbx + 288]",
    "movdqu [rax - 184], xmm4",
    "movdqu xmm4, [rbx + 304]",
    "movdqu [rax - 168], xmm4",
    "movdqu xmm4, [rbx + 320]",
    "movdqu [rax - 152], xmm4",
    "movdqu xmm4, [rbx + 336]",
    "movdqu [rax - 136], xmm4",
    "movdqu xmm4, [rbx + 352]",
    "movdqu [rax - 120], xmm4",
    "movdqu xmm4, [rbx + 368]",
    "movdqu [rax - 104], xmm4",
    "movdqu xmm4, [rbx + 384]",
    "movdqu [rax - 88], xmm4",
    "lea rsp, [rax - 488]",
    "movdqu xmm6, [rbx + 240]",
    "movdqu xmm7, [rbx + 256]",
    "movdqu xmm8, [rbx + 272]",
    "movdqu xmm9, [rbx + 288]",
    "movdqu xmm10, [rbx + 304]",
    "movdqu xmm11, [rbx + 320]",
    "movdqu xmm12, [rbx + 336]",
    "movdqu xmm13, [rbx + 352]",
    "movdqu xmm14, [rbx + 368]",
    "movdqu xmm15, [rbx + 384]",
    "mov r8, [rbx + 64]",
    "mov r9, [rbx + 72]",
    "mov rcx, [rbx + 8]",
    "mov rdx, [rbx + 16]",
    "movdqu xmm0, [rbx + 144]",
    "movdqu xmm1, [rbx + 160]",
    "movdqu xmm2, [rbx + 176]",
    "movdqu xmm3, [rbx + 192]",
    "mov rbp, [rbx + 40]",
    "mov rsi, [rbx + 48]",
    "mov rdi, [rbx + 56]",
    "mov r12, [rbx + 96]",
    "mov r13, [rbx + 104]",
    "mov r14, [rbx + 112]",
    "mov r15, [rbx + 120]",
    "mov rax, [rbx]",
    "mov rbx, [rbx + 24]",
    "call r11",
    ".globl rfp_host_call_ret",
    "rfp_host_call_ret:",
    "mov r10, [rsp + 248]",
    "mov r11, [r10 + 16]",
    "mov [r11], rax",
    "movdqu [r11 + 144], xmm0",
    "mov rsp, r10",
    "movdqu xmm6, [rsp + 48]",
    "movdqu xmm7, [rsp + 64]",
    "movdqu xmm8, [rsp + 80]",
    "movdqu xmm9, [rsp + 96]",
    "movdqu xmm10, [rsp + 112]",
    "movdqu xmm11, [rsp + 128]",
    "movdqu xmm12, [rsp + 144]",
    "movdqu xmm13, [rsp + 160]",
    "movdqu xmm14, [rsp + 176]",
    "movdqu xmm15, [rsp + 192]",
    "mov r8, [rsp + 24]",
    "mov rax, [rsp]",
    "mov [r8 + 16], rax",
    "mov rax, [rsp + 8]",
    "mov [r8 + 24], rax",
    "add rsp, 208",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rdi",
    "pop rsi",
    "pop rbx",
    "pop rbp",
    "ret",
    ".seh_endproc",
    ".globl rfp_host_call_end",
    "rfp_host_call_end:",
    // rfp_land: eh.rs jumps here with rsp at the return-address slot of the C call to the guest function being left
    // (the slot still holds that call's return address) and its unwound callee-saved registers: run the landing
    // function in the leaver's place, then return to its caller.
    ".globl rfp_land",
    "rfp_land:",
    ".seh_proc rfp_land",
    "sub rsp, 40",
    ".seh_stackalloc 40",
    ".seh_endprologue",
    "call rfp_land_run",
    "add rsp, 40",
    "ret",
    ".seh_endproc",
    ".globl rfp_land_end",
    "rfp_land_end:",
    // rfp_cb_entry: host code called a guest function pointer; r11 = guest address, rsp = E.
    ".globl rfp_cb_entry",
    "rfp_cb_entry:",
    "sub rsp, 168",
    "mov [rsp + 32], rcx",
    "mov [rsp + 40], rdx",
    "mov [rsp + 48], r8",
    "mov [rsp + 56], r9",
    "mov [rsp + 64], r11",
    "mov [rsp + 72], rax",
    "movdqu [rsp + 80], xmm0",
    "movdqu [rsp + 96], xmm1",
    "movdqu [rsp + 112], xmm2",
    "movdqu [rsp + 128], xmm3",
    "call rfp_th",
    "mov r10, [rax + 16]",
    "sub r10, 832",
    "and r10, -16",
    "mov [r10 + 32], rbp",
    "lea rbp, [rsp + 168]",
    "mov [r10 + 40], rbp",
    // register file at r10 + 48
    "mov rax, [rsp + 72]",
    "mov [r10 + 48], rax",
    "mov rax, [rsp + 32]",
    "mov [r10 + 56], rax",
    "mov rax, [rsp + 40]",
    "mov [r10 + 64], rax",
    "mov [r10 + 72], rbx",
    "mov [r10 + 80], rbp",
    "mov rax, [r10 + 32]",
    "mov [r10 + 88], rax",
    "mov [r10 + 96], rsi",
    "mov [r10 + 104], rdi",
    "mov rax, [rsp + 48]",
    "mov [r10 + 112], rax",
    "mov rax, [rsp + 56]",
    "mov [r10 + 120], rax",
    "mov qword ptr [r10 + 128], 0",
    "mov rax, [rsp + 64]",
    "mov [r10 + 136], rax",
    "mov [r10 + 144], r12",
    "mov [r10 + 152], r13",
    "mov [r10 + 160], r14",
    "mov [r10 + 168], r15",
    "mov [r10 + 176], rax",
    "movdqu xmm0, [rsp + 80]",
    "movdqu [r10 + 192], xmm0",
    "movdqu xmm0, [rsp + 96]",
    "movdqu [r10 + 208], xmm0",
    "movdqu xmm0, [rsp + 112]",
    "movdqu [r10 + 224], xmm0",
    "movdqu xmm0, [rsp + 128]",
    "movdqu [r10 + 240], xmm0",
    "movdqu [r10 + 256], xmm4",
    "movdqu [r10 + 272], xmm5",
    "movdqu [r10 + 288], xmm6",
    "movdqu [r10 + 304], xmm7",
    "movdqu [r10 + 320], xmm8",
    "movdqu [r10 + 336], xmm9",
    "movdqu [r10 + 352], xmm10",
    "movdqu [r10 + 368], xmm11",
    "movdqu [r10 + 384], xmm12",
    "movdqu [r10 + 400], xmm13",
    "movdqu [r10 + 416], xmm14",
    "movdqu [r10 + 432], xmm15",
    "mov rsp, r10",
    "lea rcx, [rsp + 48]",
    "call rfp_cb",
    "mov rax, [rsp + 48]",
    "movdqu xmm0, [rsp + 192]",
    "mov rbp, [rsp + 32]",
    "mov rsp, [rsp + 40]",
    "ret",
);

extern "C" {
    pub fn rfp_call_on(sp: u64, f: extern "C" fn(*mut c_void), arg: *mut c_void);
    pub fn rfp_host_call(regs: *mut CRegs, target: u64, th: *mut Th);
    pub fn rfp_cb_entry();
}

#[link(name = "kernel32")]
extern "system" {
    fn VirtualAlloc(a: *mut c_void, size: usize, ty: u32, prot: u32) -> *mut c_void;
}

thread_local! {
    static TH: std::cell::Cell<*mut Th> = const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// This thread's state; the first call on a thread allocates its lift stack.
#[no_mangle]
pub extern "C" fn rfp_th() -> *mut Th {
    TH.with(|t| {
        if t.get().is_null() {
            let p = unsafe { VirtualAlloc(std::ptr::null_mut(), LIFT_STACK, 0x3000 | 0x10_0000, 4) } as u64;
            if p == 0 {
                crate::stop("cannot allocate a lift stack", 97);
            }
            let hi = p + LIFT_STACK as u64;
            t.set(Box::into_raw(Box::new(Th { lift_lo: p, lift_hi: hi, lift_sp: hi - 64, hc: 0, land_regs: 0, land_pad: 0, land_ret: 0, tls_done: 0, tls_old: 0, tls_new: 0, depth: 0 })));
        }
        t.get()
    })
}

/// Called by `rfp_cb_entry` on the lift stack with the guest register file (rip = guest function).
#[no_mangle]
pub extern "C" fn rfp_cb(r: *mut CRegs) {
    let c = unsafe { &mut *r };
    crate::thread_enter(c.gpr[RSP], 2);
    c.rflags = 0x202;
    c.mxcsr = 0x1f80;
    c.x87 = [0; 8];
    c.x87_top = 0;
    c.x87_sw = 0;
    c.ymmh = [[0; 2]; 16];
    let target = c.rip;
    crate::run_guest(r, target, "host callback");
    crate::thread_leave(false);
}

extern "C" {
    pub fn rfp_land();
}

/// Called by `rfp_land` on the unwound C frame: run the landing function, return the C address to resume.
#[no_mangle]
pub extern "C" fn rfp_land_run() {
    let th = unsafe { &*rfp_th() };
    let (regs, pad) = (th.land_regs, th.land_pad);
    crate::run_guest(regs as *mut CRegs, pad, "exception landing");
}
