//! Guest address space: one reservation covering the ELF image at its virtual addresses and an
//! arena above it (stacks, TLS blocks, heap, mmap). Pages are committed on demand. The host
//! address of guest address `a` is `host_base + (a - guest_base)`; when the OS gives us the
//! preferred address the two are equal.

use std::ffi::c_void;
use std::sync::Mutex;

#[cfg(windows)]
extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, ty: u32, prot: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, ty: u32) -> i32;
}
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_DECOMMIT: u32 = 0x4000;
const PAGE_READWRITE: u32 = 4;

pub const PAGE: u64 = 4096;
pub fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) / a * a
}

struct Arena {
    next: u64,
    committed: u64,
    end: u64,
}

pub struct GuestMem {
    host_base: *mut u8,
    pub guest_base: u64,
    pub size: u64,
    /// Guest address where the image ends and the arena begins.
    pub arena_start: u64,
    arena: Mutex<Arena>,
}

unsafe impl Send for GuestMem {}
unsafe impl Sync for GuestMem {}

impl GuestMem {
    /// Reserve `[guest_base, guest_base + image_len + arena_len)`; the image part is committed.
    pub fn reserve(guest_base: u64, image_len: u64, arena_len: u64) -> anyhow::Result<GuestMem> {
        let guest_base = guest_base & !0xfff;
        let image_len = align_up(image_len, PAGE);
        let total = image_len + arena_len;
        let p = Self::os_reserve(guest_base, total as usize);
        if p.is_null() {
            anyhow::bail!("could not reserve {total:#x} bytes of guest address space");
        }
        let m = GuestMem {
            host_base: p,
            guest_base,
            size: total,
            arena_start: guest_base + image_len,
            arena: Mutex::new(Arena {
                next: guest_base + image_len,
                committed: guest_base + image_len,
                end: guest_base + total,
            }),
        };
        m.commit(guest_base, image_len)?;
        Ok(m)
    }

    #[cfg(windows)]
    fn os_reserve(want: u64, len: usize) -> *mut u8 {
        unsafe {
            let p = VirtualAlloc(want as *mut c_void, len, MEM_RESERVE, PAGE_READWRITE);
            if p.is_null() {
                VirtualAlloc(std::ptr::null_mut(), len, MEM_RESERVE, PAGE_READWRITE) as *mut u8
            } else {
                p as *mut u8
            }
        }
    }
    #[cfg(not(windows))]
    fn os_reserve(_want: u64, _len: usize) -> *mut u8 {
        std::ptr::null_mut()
    }

    #[cfg(windows)]
    fn commit(&self, addr: u64, len: u64) -> anyhow::Result<()> {
        let p = unsafe {
            VirtualAlloc(
                self.host_base.add((addr - self.guest_base) as usize) as *mut c_void,
                len as usize,
                MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if p.is_null() {
            anyhow::bail!("commit of {len:#x} bytes at guest {addr:#x} failed");
        }
        Ok(())
    }
    #[cfg(not(windows))]
    fn commit(&self, _a: u64, _l: u64) -> anyhow::Result<()> {
        anyhow::bail!("recomp-rt-linux needs Windows (VirtualAlloc)")
    }

    /// Inside the image or arena space already handed out (reserved arena past the bump pointer is
    /// not), so a read cannot fault. For probing values that may or may not be pointers.
    pub fn handed_out(&self, addr: u64, len: u64) -> bool {
        if !self.contains(addr, len) {
            return false;
        }
        addr + len <= self.arena_start || self.arena.try_lock().map_or(false, |a| addr + len <= a.next)
    }

    pub fn contains(&self, addr: u64, len: u64) -> bool {
        addr >= self.guest_base
            && addr.checked_add(len).map_or(false, |e| e <= self.guest_base + self.size)
    }

    /// Host pointer for a guest range, `None` outside the reservation.
    pub fn ptr(&self, addr: u64, len: u64) -> Option<*mut u8> {
        if !self.contains(addr, len) {
            return None;
        }
        Some(unsafe { self.host_base.add((addr - self.guest_base) as usize) })
    }

    pub fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        match self.ptr(addr, out.len() as u64) {
            Some(p) => {
                unsafe { std::ptr::copy_nonoverlapping(p, out.as_mut_ptr(), out.len()) };
                true
            }
            None => false,
        }
    }
    pub fn write(&self, addr: u64, data: &[u8]) -> bool {
        match self.ptr(addr, data.len() as u64) {
            Some(p) => {
                unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
                true
            }
            None => false,
        }
    }
    pub fn read_u64(&self, a: u64) -> u64 {
        let mut b = [0; 8];
        self.read(a, &mut b);
        u64::from_le_bytes(b)
    }
    pub fn read_u32(&self, a: u64) -> u32 {
        let mut b = [0; 4];
        self.read(a, &mut b);
        u32::from_le_bytes(b)
    }
    pub fn write_u64(&self, a: u64, v: u64) -> bool {
        self.write(a, &v.to_le_bytes())
    }
    pub fn write_u32(&self, a: u64, v: u32) -> bool {
        self.write(a, &v.to_le_bytes())
    }
    pub fn read_vec(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = vec![0; len];
        self.read(addr, &mut v).then_some(v)
    }
    /// Bytes of the NUL-terminated string at `addr` (without the NUL).
    pub fn cstr(&self, addr: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut a = addr;
        loop {
            let mut b = [0u8; 1];
            if !self.read(a, &mut b) {
                return None;
            }
            if b[0] == 0 {
                return Some(out);
            }
            out.push(b[0]);
            a += 1;
        }
    }
    /// Length of the C string at `addr`, scanning host memory directly.
    pub fn strlen(&self, addr: u64) -> Option<u64> {
        let p = self.ptr(addr, 1)?;
        let max = self.guest_base + self.size - addr;
        let mut n = 0;
        while n < max {
            if unsafe { *p.add(n as usize) } == 0 {
                return Some(n);
            }
            n += 1;
        }
        None
    }

    /// Take `len` bytes (aligned) from the arena, committed and zero (never reused by this call).
    pub fn arena_alloc(&self, len: u64, align: u64) -> Option<u64> {
        let mut a = self.arena.lock().unwrap();
        let start = align_up(a.next, align.max(16));
        let end = start.checked_add(len.max(1))?;
        if end > a.end {
            return None;
        }
        if end > a.committed {
            let want = align_up(end - a.committed, 1 << 20).min(a.end - a.committed);
            let c = a.committed;
            self.commit(c, want).ok()?;
            a.committed = c + want;
        }
        a.next = end;
        Some(start)
    }

    /// Large anonymous mappings are reserved only; their pages are committed when first touched
    /// (`commit_fault`, called from the host's access-violation handler).
    pub const LAZY_MIN: u64 = 16 << 20;

    /// Take `len` bytes (aligned) from the arena without committing them. Pages below the commit
    /// watermark are no longer all committed after this; `commit_fault` fills them in on first touch.
    pub fn arena_reserve(&self, len: u64, align: u64) -> Option<u64> {
        let mut a = self.arena.lock().unwrap();
        let start = align_up(a.next, align.max(PAGE));
        let end = start.checked_add(len.max(1))?;
        if end > a.end {
            return None;
        }
        // later small allocations commit from here up
        a.committed = a.committed.max(align_up(end, PAGE));
        a.next = end;
        Some(start)
    }

    /// Commit the 1 MiB chunk holding host address `host` when it lies in the guest reservation.
    /// Returns false for addresses outside it or when the commit fails.
    pub fn commit_fault(&self, host: u64) -> bool {
        let base = self.host_base as u64;
        if host < base || host >= base + self.size {
            return false;
        }
        // only handed-out arena space (a stray pointer past the bump pointer still faults)
        if let Ok(a) = self.arena.try_lock() {
            let g = self.guest_base + (host - base);
            if g < self.arena_start || g >= a.next {
                return false;
            }
        }
        let off = (host - base) & !((1u64 << 20) - 1);
        let len = (1u64 << 20).min(self.size - off);
        self.commit(self.guest_base + off, len).is_ok()
    }

    /// Release the pages of `[addr, addr+len)` (page-aligned); they read as zero when touched again.
    #[cfg(windows)]
    pub fn decommit(&self, addr: u64, len: u64) -> bool {
        let Some(p) = self.ptr(addr, len) else { return false };
        unsafe { VirtualFree(p as *mut c_void, len as usize, MEM_DECOMMIT) != 0 }
    }
    #[cfg(not(windows))]
    pub fn decommit(&self, _addr: u64, _len: u64) -> bool {
        false
    }
}

impl Drop for GuestMem {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            VirtualFree(self.host_base as *mut c_void, 0, MEM_RELEASE);
        }
    }
}
