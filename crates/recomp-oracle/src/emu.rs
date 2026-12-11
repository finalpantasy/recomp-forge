//! Reference (emulator) and candidate interfaces, plus the Unicorn backend.

use crate::abi::{GuestMem, GuestRegs};
use crate::case::Case;

/// A recompiled version of the function under test.
pub trait Candidate {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem);
}
impl<F: FnMut(&mut GuestRegs, &mut GuestMem)> Candidate for F {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) {
        self(regs, mem)
    }
}

/// The ground truth: runs the guest code, may fail (bad access, limit hit).
pub trait Reference {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) -> Result<(), String>;
}

/// Mock backend: a closure plays the emulator (used when Unicorn is absent).
pub struct MockRef<F: FnMut(&mut GuestRegs, &mut GuestMem) -> Result<(), String>>(pub F);
impl<F: FnMut(&mut GuestRegs, &mut GuestMem) -> Result<(), String>> Reference for MockRef<F> {
    fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) -> Result<(), String> {
        (self.0)(regs, mem)
    }
}

#[cfg(feature = "unicorn")]
pub use uc::UnicornRef;

#[cfg(feature = "unicorn")]
mod uc {
    use super::*;
    use crate::case::{Arch, SENTINEL};
    use unicorn_engine::unicorn_const::{Arch as UArch, Mode, Prot};
    use unicorn_engine::{RegisterARM64 as A, RegisterX86 as X, Unicorn};

    const A64_X: [A; 31] = [
        A::X0, A::X1, A::X2, A::X3, A::X4, A::X5, A::X6, A::X7, A::X8, A::X9, A::X10, A::X11, A::X12,
        A::X13, A::X14, A::X15, A::X16, A::X17, A::X18, A::X19, A::X20, A::X21, A::X22, A::X23, A::X24,
        A::X25, A::X26, A::X27, A::X28, A::X29, A::X30,
    ];
    // Same order as GuestRegsX64 up to r15.
    const X64_R: [X; 16] = [
        X::RAX, X::RCX, X::RDX, X::RBX, X::RSP, X::RBP, X::RSI, X::RDI, X::R8, X::R9, X::R10, X::R11,
        X::R12, X::R13, X::R14, X::R15,
    ];

    fn e<T: std::fmt::Debug>(r: Result<T, unicorn_engine::uc_error>, what: &str) -> Result<T, String> {
        r.map_err(|x| format!("unicorn {what}: {x:?}"))
    }

    pub struct UnicornRef {
        uc: Unicorn<'static, ()>,
        arch: Arch,
        /// (guest addr, size) of writable regions that are synced each run.
        data: Vec<(u64, u64)>,
        entry: u64,
        code_region: (u64, u64),
        limit: u64,
        timeout_us: u64,
    }

    impl UnicornRef {
        pub fn new(case: &Case) -> Result<UnicornRef, String> {
            let (ua, mode) = match case.arch {
                Arch::Aarch64 => (UArch::ARM64, Mode::LITTLE_ENDIAN),
                Arch::X86_64 => (UArch::X86, Mode::MODE_64),
            };
            let mut uc = e(Unicorn::new(ua, mode), "new")?;
            let mut data = vec![];
            for r in &case.regions {
                // Writable while loading; data regions stay RW so the per-run sync works.
                e(uc.mem_map(r.addr, r.size, Prot::ALL), "mem_map")?;
                if !r.exec {
                    data.push((r.addr, r.size));
                }
            }
            e(uc.mem_write(case.code_base, &case.code), "mem_write(code)")?;
            for r in case.regions.iter().filter(|r| r.exec) {
                e(uc.mem_protect(r.addr, r.size, Prot::READ | Prot::EXEC), "mem_protect")?;
            }
            Ok(UnicornRef {
                uc,
                arch: case.arch,
                data,
                entry: case.entry(),
                code_region: (case.code_base, case.region("code").size),
                limit: case.instruction_limit,
                timeout_us: case.timeout_us,
            })
        }
    }

    impl UnicornRef {
        /// Swap the function: write `code` (zero-padded to the original code region) and run from
        /// `entry`. Everything else stays mapped; data and stack are re-synced on every run, so a
        /// reloaded instance behaves like a fresh one. `code` must fit the code region.
        pub fn reload_code(&mut self, code: &[u8], entry: u64) -> Result<(), String> {
            let (base, size) = self.code_region;
            if code.len() as u64 > size {
                return Err(format!("code of {} bytes does not fit the {size}-byte code region", code.len()));
            }
            let mut buf = vec![0u8; size as usize];
            buf[..code.len()].copy_from_slice(code);
            e(self.uc.mem_protect(base, size, Prot::ALL), "mem_protect")?;
            e(self.uc.mem_write(base, &buf), "mem_write(code)")?;
            e(self.uc.mem_protect(base, size, Prot::READ | Prot::EXEC), "mem_protect")?;
            self.entry = entry;
            // Translated blocks of the previous function would otherwise still run.
            e(self.uc.ctl_remove_cache(base, base + size), "remove_cache")?;
            Ok(())
        }
    }

    impl Reference for UnicornRef {
        fn run(&mut self, regs: &mut GuestRegs, mem: &mut GuestMem) -> Result<(), String> {
            let mut buf = Vec::new();
            for &(addr, size) in &self.data {
                buf.resize(size as usize, 0);
                mem.read(addr, &mut buf);
                e(self.uc.mem_write(addr, &buf), "mem_write")?;
            }
            match regs {
                GuestRegs::A64(r) => {
                    for i in 0..31 {
                        e(self.uc.reg_write(A64_X[i], r.x[i]), "reg_write")?;
                    }
                    e(self.uc.reg_write(A::SP, r.sp), "reg_write sp")?;
                    e(self.uc.reg_write(A::NZCV, r.nzcv & 0xF000_0000), "reg_write nzcv")?;
                    for i in 0..32 {
                        e(self.uc.reg_write_long(A::Q0 as i32 + i as i32, &r.v[i]), "reg_write q")?;
                    }
                    e(self.uc.reg_write(A::FPCR, r.fpcr as u64), "reg_write fpcr")?;
                    e(self.uc.reg_write(A::FPSR, r.fpsr as u64), "reg_write fpsr")?;
                }
                GuestRegs::X64(r) => {
                    let arr: [u64; 16] = [
                        r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11,
                        r.r12, r.r13, r.r14, r.r15,
                    ];
                    for i in 0..16 {
                        e(self.uc.reg_write(X64_R[i], arr[i]), "reg_write")?;
                    }
                    e(self.uc.reg_write(X::EFLAGS, r.rflags), "reg_write eflags")?;
                    for i in 0..16 {
                        e(self.uc.reg_write_long(X::XMM0 as i32 + i as i32, &r.xmm[i]), "reg_write xmm")?;
                    }
                    e(self.uc.reg_write(X::MXCSR, r.mxcsr & 0xffff_ffff), "reg_write mxcsr")?;
                }
            }
            let r = self.uc.emu_start(self.entry, SENTINEL, self.timeout_us, self.limit as usize);
            e(r, "emu_start")?;
            let pc = match self.arch {
                Arch::Aarch64 => e(self.uc.reg_read(A::PC), "pc")?,
                Arch::X86_64 => e(self.uc.reg_read(X::RIP), "rip")?,
            };
            if pc != SENTINEL {
                return Err(format!("stopped at {pc:#x}, not the sentinel (instruction limit or timeout)"));
            }
            match regs {
                GuestRegs::A64(r) => {
                    for i in 0..31 {
                        r.x[i] = e(self.uc.reg_read(A64_X[i]), "reg_read")?;
                    }
                    r.sp = e(self.uc.reg_read(A::SP), "reg_read sp")?;
                    r.nzcv = e(self.uc.reg_read(A::NZCV), "reg_read nzcv")? & 0xF000_0000;
                    for i in 0..32 {
                        let q = e(self.uc.reg_read_long(A::Q0 as i32 + i as i32), "reg_read q")?;
                        r.v[i].copy_from_slice(&q[..16]);
                    }
                    r.fpcr = e(self.uc.reg_read(A::FPCR), "reg_read fpcr")? as u32;
                    r.fpsr = e(self.uc.reg_read(A::FPSR), "reg_read fpsr")? as u32;
                    r.pc = pc;
                }
                GuestRegs::X64(r) => {
                    let mut arr = [0u64; 16];
                    for i in 0..16 {
                        arr[i] = e(self.uc.reg_read(X64_R[i]), "reg_read")?;
                    }
                    r.rax = arr[0];
                    r.rcx = arr[1];
                    r.rdx = arr[2];
                    r.rbx = arr[3];
                    r.rsp = arr[4];
                    r.rbp = arr[5];
                    r.rsi = arr[6];
                    r.rdi = arr[7];
                    r.r8 = arr[8];
                    r.r9 = arr[9];
                    r.r10 = arr[10];
                    r.r11 = arr[11];
                    r.r12 = arr[12];
                    r.r13 = arr[13];
                    r.r14 = arr[14];
                    r.r15 = arr[15];
                    r.rflags = e(self.uc.reg_read(X::EFLAGS), "reg_read eflags")?;
                    for i in 0..16 {
                        let q = e(self.uc.reg_read_long(X::XMM0 as i32 + i as i32), "reg_read xmm")?;
                        r.xmm[i].copy_from_slice(&q[..16]);
                    }
                    r.mxcsr = e(self.uc.reg_read(X::MXCSR), "reg_read mxcsr")?;
                    r.rip = pc;
                }
            }
            for &(addr, size) in &self.data {
                buf.resize(size as usize, 0);
                e(self.uc.mem_read(addr, &mut buf), "mem_read")?;
                mem.write(addr, &buf);
            }
            Ok(())
        }
    }
}
