//! Windows side: library loading and a Win64 call trampoline that takes a flat argument array.
use std::arch::global_asm;
use std::ffi::c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

extern "C" {
    fn recomp_bridge_win64_call(f: u64, args: *const u64, n: u64, ret: *mut u64);
}

// Win64 callee reads argument i from rcx/rdx/r8/r9 (integer class) or xmm0..3 (float class). The
// trampoline loads both register files from the first four slots, so one entry point serves
// every signature. Slots 5.. go on the stack above the 32-byte shadow space. Returns rax and xmm0.
global_asm!(
    ".globl recomp_bridge_win64_call",
    "recomp_bridge_win64_call:",
    "push rbp",
    "mov rbp, rsp",
    "push rbx",
    "push r12",
    "mov r10, rcx",
    "mov r11, rdx",
    "mov r12, r8",
    "mov rbx, r9",
    "xor eax, eax",
    "cmp r12, 4",
    "jbe 1f",
    "lea rax, [r12 - 4]",
    "1:",
    "lea rax, [rax * 8 + 47]",
    "and rax, -16",
    "sub rsp, rax",
    "mov rcx, 4",
    "2:",
    "cmp rcx, r12",
    "jae 3f",
    "mov rax, [r11 + rcx * 8]",
    "mov [rsp + rcx * 8], rax",
    "inc rcx",
    "jmp 2b",
    "3:",
    "mov rcx, [r11]",
    "mov rdx, [r11 + 8]",
    "mov r8, [r11 + 16]",
    "mov r9, [r11 + 24]",
    "movq xmm0, rcx",
    "movq xmm1, rdx",
    "movq xmm2, r8",
    "movq xmm3, r9",
    "call r10",
    "mov [rbx], rax",
    "movq [rbx + 8], xmm0",
    "lea rsp, [rbp - 16]",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

/// Call a Win64 function with up to any number of 64-bit argument slots. Floats are passed as
/// their bit pattern in the slot (f32 in the low 32 bits). Returns (rax, xmm0 low 64 bits).
pub fn call(f: u64, args: &[u64]) -> (u64, u64) {
    let mut a = [0u64; 32];
    let n = args.len().min(32).max(4);
    a[..args.len().min(32)].copy_from_slice(&args[..args.len().min(32)]);
    let mut ret = [0u64; 2];
    unsafe { recomp_bridge_win64_call(f, a.as_ptr(), n as u64, ret.as_mut_ptr()) };
    (ret[0], ret[1])
}

pub fn load(path: &std::path::Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // LOAD_WITH_ALTERED_SEARCH_PATH: dependent DLLs resolve next to the loaded one.
    unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), 0x8) as u64 }
}

pub fn proc(module: u64, name: &str) -> u64 {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    unsafe { GetProcAddress(module as *mut c_void, n.as_ptr()) as u64 }
}
