//! Hand-assembled guest functions and matching Rust candidates (tests and self-test).

use crate::abi::{GuestMem, GuestRegs};
use crate::case::SENTINEL;

pub const A64_ADD: &str = "0000018b c0035fd6"; // add x0,x0,x1 ; ret
pub const A64_SUM: &str = "020080d2 a1000 0b4 03144038 4200038b 2104 00f1 a1ffff54 e00302aa c0035fd6";
pub const A64_MAX: &str = "1f00 01eb 00c0 819a c0035fd6"; // cmp x0,x1 ; csel x0,x0,x1,gt ; ret
pub const X64_ADD: &str = "4889f8 4801f0 c3"; // mov rax,rdi ; add rax,rsi ; ret
pub const X64_SUM: &str = "31c0 4885f6 740e 0fb617 4801d0 48ffc7 48ffce 75f2 c3";
pub const X64_MAX: &str = "4839f7 4889f0 480f4fc7 c3";

pub fn case_toml(arch: &str, abi: &str, code: &str, args: &str, regions: &str) -> String {
    format!(
        "arch = \"{arch}\"\nabi = \"{abi}\"\n[code]\nbytes = \"{}\"\n{args}\n[compare]\nregions = [{regions}]\n",
        code.replace(' ', "")
    )
}

pub const ARGS_TWO: &str =
    "[[arg]]\nkind = \"int\"\nmin = -1000\nmax = 1000\n[[arg]]\nkind = \"int\"\nmin = -1000\nmax = 1000\n";
pub const ARGS_BUF: &str =
    "[[arg]]\nkind = \"buf\"\nsize = 64\n[[arg]]\nkind = \"int\"\nmin = 0\nmax = 64\n";

/// Return like the guest would: AArch64 `ret` or x86-64 `ret`.
pub fn do_return(r: &mut GuestRegs, m: &GuestMem) {
    match r {
        GuestRegs::A64(a) => a.pc = SENTINEL,
        GuestRegs::X64(x) => {
            let ret = m.read_u64(x.rsp);
            x.rsp += 8;
            x.rip = ret;
        }
    }
}

fn ret_reg(r: &mut GuestRegs, v: u64) {
    match r {
        GuestRegs::A64(a) => a.x[0] = v,
        GuestRegs::X64(x) => x.rax = v,
    }
}
/// (arg0, arg1) per ABI of the register file (sysv64 for x86-64).
fn args(r: &mut GuestRegs) -> (u64, u64) {
    match r {
        GuestRegs::A64(a) => (a.x[0], a.x[1]),
        GuestRegs::X64(x) => (x.rdi, x.rsi),
    }
}

/// `wrong_at`: Some(t) makes the result off by one when arg0 >= t (a boundary bug).
pub fn add_candidate(wrong_at: Option<i64>) -> impl FnMut(&mut GuestRegs, &mut GuestMem) {
    move |r, m| {
        let (a, b) = args(r);
        let mut v = a.wrapping_add(b);
        if wrong_at.map_or(false, |t| a as i64 >= t) {
            v = v.wrapping_add(1);
        }
        ret_reg(r, v);
        do_return(r, m);
    }
}

pub fn max_candidate(wrong_at: Option<i64>) -> impl FnMut(&mut GuestRegs, &mut GuestMem) {
    move |r, m| {
        let (a, b) = args(r);
        let mut v = (a as i64).max(b as i64);
        if wrong_at.map_or(false, |t| a as i64 >= t) {
            v -= 1;
        }
        ret_reg(r, v as u64);
        do_return(r, m);
    }
}

/// Sums `n` bytes at the pointer; `wrong_n`: skips the last byte when n >= it.
pub fn sum_candidate(wrong_n: Option<u64>) -> impl FnMut(&mut GuestRegs, &mut GuestMem) {
    move |r, m| {
        let (p, n) = args(r);
        let mut s = 0u64;
        let mut n_eff = n;
        if wrong_n.map_or(false, |t| n >= t) && n > 0 {
            n_eff -= 1;
        }
        for i in 0..n_eff {
            s += m.read_u8(p + i) as u64;
        }
        // Clobbers like the guest: x2/x3 (AArch64) or rdx/rsi (x86-64) are caller-saved.
        ret_reg(r, s);
        do_return(r, m);
    }
}
