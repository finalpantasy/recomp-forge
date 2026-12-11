//! Native-hardware reference: runs the ORIGINAL x86-64 machine code of a case directly on the host
//! CPU (Windows x86-64 only). Unlike Unicorn it follows real hardware, for example the SSE rule
//! that two NaN operands return the first one (Intel SDM vol. 1 table 4-7).
//!
//! How it runs: every case region is mapped with `VirtualAlloc` at its own guest address (the
//! code at its preferred base, so RIP-relative data and jump tables resolve with no relocation).
//! A case whose addresses are already taken in this process is refused with a clear error. A
//! `global_asm!` trampoline saves the host callee-saved state, loads every GPR, xmm0-15, MXCSR
//! and the arithmetic flags, switches RSP to the guest stack and jumps to the entry. The return
//! address on the guest stack is the sentinel page, which holds a `jmp` back into the trampoline;
//! it stores all state and restores the host. A vectored exception handler turns access
//! violations, #DE, int3 and other error exceptions into an `Err` (the input is skipped), never a
//! crash.
//!
//! Limits: no instruction limit (an endless loop hangs: corpus code only), regions are mapped RW
//! (read-only data regions are not enforced), one run at a time per process, the guest must not
//! change segment or x87 state. Never point it at code you do not trust.
#![cfg(all(windows, target_arch = "x86_64"))]

use crate::abi::{GuestMem, GuestRegs, GuestRegsX64};
use crate::case::{Arch, Case, SENTINEL};
use crate::emu::Reference;
use std::arch::global_asm;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, Once};

#[repr(C)]
struct Slots {
    regs: u64,
    host_rsp: u64,
    scratch: u64,
    entry: u64,
    fault: u64,
}
static mut SLOTS: Slots = Slots { regs: 0, host_rsp: 0, scratch: 0, entry: 0, fault: 0 };

const _: () = {
    assert!(std::mem::offset_of!(GuestRegsX64, rsp) == 32);
    assert!(std::mem::offset_of!(GuestRegsX64, rip) == 128);
    assert!(std::mem::offset_of!(GuestRegsX64, rflags) == 136);
    assert!(std::mem::offset_of!(GuestRegsX64, xmm) == 144);
    assert!(std::mem::offset_of!(GuestRegsX64, mxcsr) == 400);
};

global_asm!(
    ".text",
    ".p2align 4",
    ".globl rfo_native_call",
    "rfo_native_call:",
    "push rbx", "push rbp", "push rdi", "push rsi", "push r12", "push r13", "push r14", "push r15",
    "sub rsp, 168",
    "movups [rsp], xmm6", "movups [rsp+16], xmm7", "movups [rsp+32], xmm8", "movups [rsp+48], xmm9",
    "movups [rsp+64], xmm10", "movups [rsp+80], xmm11", "movups [rsp+96], xmm12", "movups [rsp+112], xmm13",
    "movups [rsp+128], xmm14", "movups [rsp+144], xmm15",
    "stmxcsr [rsp+160]",
    "mov [rip + {s}], rcx",
    "mov [rip + {s} + 8], rsp",
    "mov rax, rcx",
    "mov rdx, [rax+128]",
    "mov [rip + {s} + 24], rdx",
    "ldmxcsr [rax+400]",
    "movups xmm0, [rax+144]", "movups xmm1, [rax+160]", "movups xmm2, [rax+176]", "movups xmm3, [rax+192]",
    "movups xmm4, [rax+208]", "movups xmm5, [rax+224]", "movups xmm6, [rax+240]", "movups xmm7, [rax+256]",
    "movups xmm8, [rax+272]", "movups xmm9, [rax+288]", "movups xmm10, [rax+304]", "movups xmm11, [rax+320]",
    "movups xmm12, [rax+336]", "movups xmm13, [rax+352]", "movups xmm14, [rax+368]", "movups xmm15, [rax+384]",
    "push qword ptr [rax+136]",
    "popfq",
    "mov rsp, [rax+32]",
    "mov rcx, [rax+8]", "mov rdx, [rax+16]", "mov rbx, [rax+24]", "mov rbp, [rax+40]",
    "mov rsi, [rax+48]", "mov rdi, [rax+56]", "mov r8, [rax+64]", "mov r9, [rax+72]",
    "mov r10, [rax+80]", "mov r11, [rax+88]", "mov r12, [rax+96]", "mov r13, [rax+104]",
    "mov r14, [rax+112]", "mov r15, [rax+120]",
    "mov rax, [rax]",
    "jmp qword ptr [rip + {s} + 24]",
    ".p2align 4",
    ".globl rfo_native_ret",
    "rfo_native_ret:",
    "mov [rip + {s} + 16], rax",
    "mov rax, [rip + {s}]",
    "mov [rax+8], rcx", "mov [rax+16], rdx", "mov [rax+24], rbx", "mov [rax+32], rsp", "mov [rax+40], rbp",
    "mov [rax+48], rsi", "mov [rax+56], rdi", "mov [rax+64], r8", "mov [rax+72], r9",
    "mov [rax+80], r10", "mov [rax+88], r11", "mov [rax+96], r12", "mov [rax+104], r13",
    "mov [rax+112], r14", "mov [rax+120], r15",
    "mov rsp, [rip + {s} + 8]",
    "pushfq",
    "pop qword ptr [rax+136]",
    "mov rcx, [rip + {s} + 16]",
    "mov [rax], rcx",
    "movups [rax+144], xmm0", "movups [rax+160], xmm1", "movups [rax+176], xmm2", "movups [rax+192], xmm3",
    "movups [rax+208], xmm4", "movups [rax+224], xmm5", "movups [rax+240], xmm6", "movups [rax+256], xmm7",
    "movups [rax+272], xmm8", "movups [rax+288], xmm9", "movups [rax+304], xmm10", "movups [rax+320], xmm11",
    "movups [rax+336], xmm12", "movups [rax+352], xmm13", "movups [rax+368], xmm14", "movups [rax+384], xmm15",
    "stmxcsr [rax+400]",
    "mov dword ptr [rax+404], 0",
    "jmp 2f",
    ".p2align 4",
    ".globl rfo_native_fault",
    "rfo_native_fault:",
    "mov rsp, [rip + {s} + 8]",
    "2:",
    "cld",
    "movups xmm6, [rsp]", "movups xmm7, [rsp+16]", "movups xmm8, [rsp+32]", "movups xmm9, [rsp+48]",
    "movups xmm10, [rsp+64]", "movups xmm11, [rsp+80]", "movups xmm12, [rsp+96]", "movups xmm13, [rsp+112]",
    "movups xmm14, [rsp+128]", "movups xmm15, [rsp+144]",
    "ldmxcsr [rsp+160]",
    "add rsp, 168",
    "pop r15", "pop r14", "pop r13", "pop r12", "pop rsi", "pop rdi", "pop rbp", "pop rbx",
    "mov eax, dword ptr [rip + {s} + 32]",
    "ret",
    s = sym SLOTS,
);

extern "C" {
    fn rfo_native_call(regs: *mut GuestRegsX64) -> u32;
    fn rfo_native_ret();
    fn rfo_native_fault();
}

#[allow(non_snake_case)]
extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, ty: u32, prot: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, ty: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, size: usize, prot: u32, old: *mut u32) -> i32;
    fn AddVectoredExceptionHandler(first: u32, h: unsafe extern "system" fn(*mut [*mut c_void; 2]) -> i32) -> *mut c_void;
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
}
const MEM_RESERVE: u32 = 0x2000;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_RW: u32 = 0x04;
const PAGE_RX: u32 = 0x20;
const CTX_RIP: usize = 0xF8;

static IN_RUN: AtomicBool = AtomicBool::new(false);
static RUN_TID: AtomicU32 = AtomicU32::new(0);
static LAST_FAULT: AtomicU32 = AtomicU32::new(0);
static LAST_FAULT_RIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static RUN_LOCK: Mutex<()> = Mutex::new(());
static INSTALL: Once = Once::new();

unsafe extern "system" fn veh(p: *mut [*mut c_void; 2]) -> i32 {
    if !IN_RUN.load(Ordering::SeqCst) || GetCurrentThreadId() != RUN_TID.load(Ordering::SeqCst) {
        return 0; // EXCEPTION_CONTINUE_SEARCH
    }
    let code = *((*p)[0] as *const u32);
    // Error-severity codes (access violation, #DE, illegal instruction, FP traps...), int3, single step.
    if code >> 28 != 0xC && code != 0x8000_0003 && code != 0x8000_0004 {
        return 0;
    }
    let ctx = (*p)[1] as *mut u8;
    let rip = ctx.add(CTX_RIP) as *mut u64;
    LAST_FAULT.store(code, Ordering::SeqCst);
    LAST_FAULT_RIP.store(*rip, Ordering::SeqCst);
    (*(&raw mut SLOTS)).fault = 1;
    *rip = rfo_native_fault as *const () as usize as u64;
    -1 // EXCEPTION_CONTINUE_EXECUTION
}

/// Why `NativeRef::new` refused a case.
pub fn supported(case: &Case) -> Result<(), String> {
    if case.arch != Arch::X86_64 {
        return Err("the native reference runs x86-64 cases only".into());
    }
    Ok(())
}

pub struct NativeRef {
    /// 64 KiB allocation granules reserved (addresses are not 64 KiB aligned in general).
    granules: Vec<u64>,
    /// Writable data regions synced in and out of the oracle's memory image each run.
    data: Vec<(u64, u64)>,
}

impl NativeRef {
    pub fn new(case: &Case) -> Result<NativeRef, String> {
        supported(case)?;
        let mut me = NativeRef { granules: vec![], data: vec![] };
        INSTALL.call_once(|| unsafe {
            AddVectoredExceptionHandler(1, veh);
        });
        // Reserve each merged run of 64 KiB granules as one allocation, then commit region by region.
        let mut runs: Vec<(u64, u64)> = case.regions.iter().map(|r| (r.addr & !0xFFFF, (r.end() + 0xFFFF) & !0xFFFF)).collect();
        runs.sort();
        let mut merged: Vec<(u64, u64)> = vec![];
        for (a, b) in runs {
            match merged.last_mut() {
                Some(l) if a <= l.1 => l.1 = l.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        for (a, b) in merged {
            let p = unsafe { VirtualAlloc(a as *mut c_void, (b - a) as usize, MEM_RESERVE, PAGE_RW) };
            if p as u64 != a {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "native reference needs guest addresses {a:#x}..{b:#x} at the same host address, but they are taken in this process (error {err}); the case is not relocated"
                ));
            }
            me.granules.push(a);
        }
        for r in &case.regions {
            let mut ok = true;
            let mut err = 0;
            let bad = r.addr;
            let p = unsafe { VirtualAlloc(r.addr as *mut c_void, r.size as usize, MEM_COMMIT, PAGE_RW) };
            if p as u64 != r.addr {
                ok = false;
                err = unsafe { GetLastError() };
            }
            if !ok {
                // `me` drops and frees what was mapped so far.
                return Err(format!(
                    "native reference needs guest address {:#x}..{:#x} (region {}) at the same host address, but it is taken in this process (error {err} at {bad:#x}); the case is not relocated",
                    r.addr,
                    r.end(),
                    r.name
                ));
            }
            if !r.exec {
                me.data.push((r.addr, r.size));
            }
            unsafe {
                std::ptr::write_bytes(r.addr as *mut u8, r.fill, r.size as usize);
            }
        }
        unsafe {
            std::ptr::copy_nonoverlapping(case.code.as_ptr(), case.code_base as *mut u8, case.code.len());
            // Sentinel page: `jmp qword ptr [rip+0]` then the absolute address of the trampoline return.
            let s = SENTINEL as *mut u8;
            let stub: [u8; 6] = [0xFF, 0x25, 0, 0, 0, 0];
            std::ptr::copy_nonoverlapping(stub.as_ptr(), s, 6);
            std::ptr::write_unaligned(s.add(6) as *mut u64, rfo_native_ret as *const () as usize as u64);
            for r in case.regions.iter().filter(|r| r.exec) {
                let mut old = 0u32;
                if VirtualProtect(r.addr as *mut c_void, r.size as usize, PAGE_RX, &mut old) == 0 {
                    return Err(format!("VirtualProtect failed for region {}", r.name));
                }
            }
        }
        Ok(me)
    }
}

impl Drop for NativeRef {
    fn drop(&mut self) {
        for &a in &self.granules {
            unsafe {
                VirtualFree(a as *mut c_void, 0, MEM_RELEASE);
            }
        }
    }
}

impl Reference for NativeRef {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) -> Result<(), String> {
        let GuestRegs::X64(r) = regs else {
            return Err("native reference: not an x86-64 register file".into());
        };
        let _g = RUN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for &(addr, size) in &self.data {
            let dst = unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, size as usize) };
            mem.read(addr, dst);
        }
        let mut c = *r;
        c.rflags = (c.rflags & 0xCD5) | 2; // arithmetic flags and DF only
        c.mxcsr &= 0xFFFF_FFFF;
        unsafe {
            (*(&raw mut SLOTS)).fault = 0;
            RUN_TID.store(GetCurrentThreadId(), Ordering::SeqCst);
            IN_RUN.store(true, Ordering::SeqCst);
            let f = rfo_native_call(&mut c);
            IN_RUN.store(false, Ordering::SeqCst);
            if f != 0 {
                return Err(format!(
                    "native fault: exception {:#010x} at host rip {:#x}",
                    LAST_FAULT.load(Ordering::SeqCst),
                    LAST_FAULT_RIP.load(Ordering::SeqCst)
                ));
            }
        }
        for &(addr, size) in &self.data {
            let src = unsafe { std::slice::from_raw_parts(addr as *const u8, size as usize) };
            mem.write(addr, src);
        }
        c.rip = SENTINEL;
        *r = c;
        Ok(())
    }
}
