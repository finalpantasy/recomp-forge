//! Window capture: PrintWindow of a process's main top-level window into a PNG.
use anyhow::{bail, Result};
use std::ffi::c_void;
use std::path::Path;

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    xppm: i32,
    yppm: i32,
    clr_used: u32,
    clr_important: u32,
}

#[link(name = "user32")]
extern "system" {
    fn EnumWindows(cb: extern "system" fn(isize, isize) -> i32, lp: isize) -> i32;
    fn GetWindowThreadProcessId(h: isize, pid: *mut u32) -> u32;
    fn IsWindowVisible(h: isize) -> i32;
    fn GetWindowRect(h: isize, r: *mut [i32; 4]) -> i32;
    fn PrintWindow(h: isize, dc: isize, flags: u32) -> i32;
    fn GetWindowTextW(h: isize, s: *mut u16, n: i32) -> i32;
}
#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(dc: isize) -> isize;
    fn CreateDIBSection(dc: isize, bi: *const BitmapInfoHeader, usage: u32, bits: *mut *mut c_void, sec: isize, off: u32) -> isize;
    fn SelectObject(dc: isize, o: isize) -> isize;
    fn DeleteObject(o: isize) -> i32;
    fn DeleteDC(dc: isize) -> i32;
}

struct Find {
    pid: u32,
    best: isize,
    area: i64,
}

extern "system" fn enum_cb(h: isize, lp: isize) -> i32 {
    let f = unsafe { &mut *(lp as *mut Find) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(h, &mut pid) };
    if pid == f.pid && unsafe { IsWindowVisible(h) } != 0 {
        let mut r = [0i32; 4];
        unsafe { GetWindowRect(h, &mut r) };
        let a = (r[2] - r[0]) as i64 * (r[3] - r[1]) as i64;
        if a > f.area {
            f.area = a;
            f.best = h;
        }
    }
    1
}

/// The largest visible top-level window of `pid`, if any.
pub fn main_window(pid: u32) -> Option<isize> {
    let mut f = Find { pid, best: 0, area: 0 };
    unsafe { EnumWindows(enum_cb, &mut f as *mut Find as isize) };
    (f.best != 0).then_some(f.best)
}

pub fn window_title(h: isize) -> String {
    let mut b = [0u16; 256];
    let n = unsafe { GetWindowTextW(h, b.as_mut_ptr(), 256) };
    String::from_utf16_lossy(&b[..n.max(0) as usize])
}

/// Capture window `h` (PrintWindow with PW_RENDERFULLCONTENT) to `out` as PNG; returns (w, h, distinct colors seen).
pub fn capture(h: isize, out: &Path) -> Result<(u32, u32, usize)> {
    let mut r = [0i32; 4];
    unsafe { GetWindowRect(h, &mut r) };
    let (w, ht) = ((r[2] - r[0]).max(1), (r[3] - r[1]).max(1));
    let bi = BitmapInfoHeader { size: 40, width: w, height: -ht, planes: 1, bit_count: 32, compression: 0, size_image: 0, xppm: 0, yppm: 0, clr_used: 0, clr_important: 0 };
    let mut bits: *mut c_void = std::ptr::null_mut();
    let rgb = unsafe {
        let dc = CreateCompatibleDC(0);
        let bmp = CreateDIBSection(dc, &bi, 0, &mut bits, 0, 0);
        if bmp == 0 || bits.is_null() {
            DeleteDC(dc);
            bail!("CreateDIBSection failed");
        }
        let old = SelectObject(dc, bmp);
        let ok = PrintWindow(h, dc, 2);
        let px = std::slice::from_raw_parts(bits as *const u8, (w * ht * 4) as usize);
        let mut rgb = Vec::with_capacity((w * ht * 3) as usize);
        for p in px.chunks_exact(4) {
            rgb.extend_from_slice(&[p[2], p[1], p[0]]);
        }
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        if ok == 0 {
            bail!("PrintWindow failed");
        }
        rgb
    };
    let mut colors = std::collections::HashSet::new();
    for p in rgb.chunks_exact(3).step_by(7) {
        colors.insert([p[0], p[1], p[2]]);
        if colors.len() > 1000 {
            break;
        }
    }
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(out, png(w as u32, ht as u32, &rgb))?;
    Ok((w as u32, ht as u32, colors.len()))
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

/// RGB8 PNG with stored (uncompressed) deflate blocks.
pub fn png(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rgb.len() + h as usize);
    for row in rgb.chunks_exact(w as usize * 3) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (i, b) in blocks.iter().enumerate() {
        z.push((i + 1 == blocks.len()) as u8);
        let n = b.len() as u16;
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&(!n).to_le_bytes());
        z.extend_from_slice(b);
    }
    let (mut a, mut bsum) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65521;
        bsum = (bsum + a) % 65521;
    }
    z.extend_from_slice(&((bsum << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |ty: &[u8], d: &[u8]| {
        out.extend_from_slice(&(d.len() as u32).to_be_bytes());
        let mut c = ty.to_vec();
        c.extend_from_slice(d);
        out.extend_from_slice(&c);
        out.extend_from_slice(&crc32(&c).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    out
}
