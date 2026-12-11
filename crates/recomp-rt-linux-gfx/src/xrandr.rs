//! XRandR and Xinerama over the Win32 monitor list. Struct layouts are from the public
//! Xrandr.h / Xinerama.h headers (LP64). Ids: outputs 1000+i, crtcs 2000+i, modes 3000+k.

use recomp_rt_linux::{HostFn, Regs, Runtime};
use std::sync::{Arc, OnceLock};

#[repr(C)]
struct Rect {
    l: i32,
    t: i32,
    r: i32,
    b: i32,
}
#[repr(C)]
struct MonInfo {
    size: u32,
    mon: Rect,
    work: Rect,
    flags: u32,
    device: [u16; 32],
}
#[link(name = "user32")]
extern "system" {
    fn EnumDisplayMonitors(dc: usize, clip: *const Rect, cb: unsafe extern "system" fn(usize, usize, *const Rect, isize) -> i32, data: isize) -> i32;
    fn GetMonitorInfoW(m: usize, mi: *mut MonInfo) -> i32;
    fn EnumDisplaySettingsW(dev: *const u16, n: u32, dm: *mut u8) -> i32;
}

struct Mon {
    name: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    hz: u32,
    /// (width, height, hz) mode ids index `Mons::modes`.
    modes: Vec<usize>,
    cur: usize,
}
struct Mons {
    mons: Vec<Mon>,
    modes: Vec<(u32, u32, u32)>,
}

unsafe extern "system" fn mon_cb(m: usize, _dc: usize, _r: *const Rect, data: isize) -> i32 {
    let v = &mut *(data as *mut Vec<(MonInfo, usize)>);
    let mut mi: MonInfo = std::mem::zeroed();
    mi.size = std::mem::size_of::<MonInfo>() as u32;
    if GetMonitorInfoW(m, &mut mi) != 0 {
        v.push((mi, m));
    }
    1
}

fn devmode(dev: &[u16; 32], n: u32) -> Option<(u32, u32, u32)> {
    let mut dm = [0u8; 220];
    dm[68..70].copy_from_slice(&220u16.to_le_bytes());
    if unsafe { EnumDisplaySettingsW(dev.as_ptr(), n, dm.as_mut_ptr()) } == 0 {
        return None;
    }
    let g = |o: usize| u32::from_le_bytes(dm[o..o + 4].try_into().unwrap());
    Some((g(172), g(176), g(184)))
}

fn mons() -> &'static Mons {
    static M: OnceLock<Mons> = OnceLock::new();
    M.get_or_init(|| {
        let mut v: Vec<(MonInfo, usize)> = Vec::new();
        unsafe { EnumDisplayMonitors(0, std::ptr::null(), mon_cb, &mut v as *mut _ as isize) };
        v.sort_by_key(|(mi, _)| mi.flags & 1 == 0); // primary first
        let mut modes: Vec<(u32, u32, u32)> = Vec::new();
        let mut out = Vec::new();
        for (i, (mi, _)) in v.iter().enumerate() {
            let cur = devmode(&mi.device, u32::MAX).unwrap_or(((mi.mon.r - mi.mon.l) as u32, (mi.mon.b - mi.mon.t) as u32, 60));
            let mut ids = Vec::new();
            let mut add = |m: (u32, u32, u32), ids: &mut Vec<usize>| {
                let k = modes.iter().position(|x| *x == m).unwrap_or_else(|| {
                    modes.push(m);
                    modes.len() - 1
                });
                if !ids.contains(&k) {
                    ids.push(k);
                }
                k
            };
            let curk = add(cur, &mut ids);
            let mut n = 0;
            while let Some(m) = devmode(&mi.device, n) {
                if m.0 >= 640 && m.1 >= 480 && m.2 >= 24 {
                    add(m, &mut ids);
                }
                n += 1;
            }
            let end = mi.device.iter().position(|&c| c == 0).unwrap_or(32);
            out.push(Mon {
                name: format!("DP-{}", i + 1),
                x: mi.mon.l,
                y: mi.mon.t,
                w: mi.mon.r - mi.mon.l,
                h: mi.mon.b - mi.mon.t,
                hz: cur.2,
                modes: ids,
                cur: curk,
            });
            let _ = end;
        }
        if out.is_empty() {
            modes.push((1920, 1080, 60));
            out.push(Mon { name: "DP-1".into(), x: 0, y: 0, w: 1920, h: 1080, hz: 60, modes: vec![0], cur: 0 });
        }
        Mons { mons: out, modes }
    })
}

fn alloc(rt: &Runtime, n: u64) -> u64 {
    rt.mem.arena_alloc(n, 16).unwrap_or(0)
}
fn w32(rt: &Runtime, a: u64, v: u32) {
    let _ = rt.mem.write_u32(a, v);
}
fn w64(rt: &Runtime, a: u64, v: u64) {
    let _ = rt.mem.write_u64(a, v);
}
fn wp(rt: &Runtime, a: u64, v: u32) {
    if a != 0 {
        w32(rt, a, v)
    }
}
fn ids(rt: &Runtime, vals: impl Iterator<Item = u64>) -> u64 {
    let v: Vec<u64> = vals.collect();
    let p = alloc(rt, 8 * v.len().max(1) as u64);
    for (i, x) in v.iter().enumerate() {
        w64(rt, p + 8 * i as u64, *x);
    }
    p
}

fn query_extension(rt: &Arc<Runtime>, r: &mut Regs) {
    wp(rt, r.arg(1), 89); // event base
    wp(rt, r.arg(2), 147); // error base
    r.set_ret(1);
}
fn query_version(rt: &Arc<Runtime>, r: &mut Regs) {
    wp(rt, r.arg(1), 1);
    wp(rt, r.arg(2), 5);
    r.set_ret(1);
}
fn get_resources(rt: &Arc<Runtime>, r: &mut Regs) {
    let m = mons();
    let p = alloc(rt, 64);
    w64(rt, p, 1);
    w64(rt, p + 8, 1);
    w32(rt, p + 16, m.mons.len() as u32);
    w64(rt, p + 24, ids(rt, (0..m.mons.len() as u64).map(|i| 2000 + i)));
    w32(rt, p + 32, m.mons.len() as u32);
    w64(rt, p + 40, ids(rt, (0..m.mons.len() as u64).map(|i| 1000 + i)));
    w32(rt, p + 48, m.modes.len() as u32);
    let mi = alloc(rt, 80 * m.modes.len() as u64);
    for (k, &(w, h, hz)) in m.modes.iter().enumerate() {
        let a = mi + 80 * k as u64;
        let name = format!("{w}x{h}");
        let np = alloc(rt, 16 + name.len() as u64);
        let mut b = name.as_bytes().to_vec();
        b.push(0);
        rt.mem.write(np, &b);
        let (ht, vt) = (w + 160, h + 40);
        w64(rt, a, 3000 + k as u64);
        w32(rt, a + 8, w);
        w32(rt, a + 12, h);
        w64(rt, a + 16, ht as u64 * vt as u64 * hz.max(1) as u64);
        w32(rt, a + 24, w + 48);
        w32(rt, a + 28, w + 80);
        w32(rt, a + 32, ht);
        w32(rt, a + 40, h + 3);
        w32(rt, a + 44, h + 8);
        w32(rt, a + 48, vt);
        w64(rt, a + 56, np);
        w32(rt, a + 64, name.len() as u32);
    }
    w64(rt, p + 56, mi);
    r.set_ret(p);
}
fn get_output_info(rt: &Arc<Runtime>, r: &mut Regs) {
    let m = mons();
    let i = r.arg(2).wrapping_sub(1000) as usize;
    let Some(mo) = m.mons.get(i) else { return r.set_ret(0) };
    let p = alloc(rt, 96);
    let np = alloc(rt, 32);
    let mut b = mo.name.as_bytes().to_vec();
    b.push(0);
    rt.mem.write(np, &b);
    w64(rt, p, 1);
    w64(rt, p + 8, 2000 + i as u64);
    w64(rt, p + 16, np);
    w32(rt, p + 24, mo.name.len() as u32);
    w64(rt, p + 32, (mo.w as u64) * 254 / 960);
    w64(rt, p + 40, (mo.h as u64) * 254 / 960);
    rt.mem.write(p + 48, &[0, 0]); // RR_Connected
    w32(rt, p + 52, 1);
    w64(rt, p + 56, ids(rt, std::iter::once(2000 + i as u64)));
    w32(rt, p + 80, mo.modes.len() as u32);
    w32(rt, p + 84, 1);
    w64(rt, p + 88, ids(rt, mo.modes.iter().map(|&k| 3000 + k as u64)));
    r.set_ret(p);
}
fn get_crtc_info(rt: &Arc<Runtime>, r: &mut Regs) {
    let m = mons();
    let i = r.arg(2).wrapping_sub(2000) as usize;
    let Some(mo) = m.mons.get(i) else { return r.set_ret(0) };
    let p = alloc(rt, 64);
    w64(rt, p, 1);
    w32(rt, p + 8, mo.x as u32);
    w32(rt, p + 12, mo.y as u32);
    w32(rt, p + 16, mo.w as u32);
    w32(rt, p + 20, mo.h as u32);
    w64(rt, p + 24, 3000 + mo.cur as u64);
    rt.mem.write(p + 32, &[1, 0]); // RR_Rotate_0
    w32(rt, p + 36, 1);
    w64(rt, p + 40, ids(rt, std::iter::once(1000 + i as u64)));
    rt.mem.write(p + 48, &[1, 0]);
    w32(rt, p + 52, 1);
    w64(rt, p + 56, ids(rt, std::iter::once(1000 + i as u64)));
    let _ = mo.hz;
    r.set_ret(p);
}
fn primary(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(1000);
}
fn size_range(rt: &Arc<Runtime>, r: &mut Regs) {
    wp(rt, r.arg(2), 320);
    wp(rt, r.arg(3), 200);
    wp(rt, r.arg(4), 16384);
    wp(rt, r.arg(5), 16384);
    r.set_ret(1);
}
fn zero(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(0);
}
fn xin_active(_: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret((mons().mons.len() > 1) as u64);
}
fn xin_screens(rt: &Arc<Runtime>, r: &mut Regs) {
    let m = mons();
    let p = alloc(rt, 12 * m.mons.len() as u64);
    for (i, mo) in m.mons.iter().enumerate() {
        let a = p + 12 * i as u64;
        w32(rt, a, i as u32);
        rt.mem.write(a + 4, &(mo.x as i16).to_le_bytes());
        rt.mem.write(a + 6, &(mo.y as i16).to_le_bytes());
        rt.mem.write(a + 8, &(mo.w as i16).to_le_bytes());
        rt.mem.write(a + 10, &(mo.h as i16).to_le_bytes());
    }
    wp(rt, r.arg(1), m.mons.len() as u32);
    r.set_ret(p);
}

/// `XRRGetProviderResources(dpy, window)`: XRRProviderResources { Time timestamp; int nproviders;
/// RRProvider *providers; } with no providers (the Windows driver does the GPU routing; there is no
/// offload or sink provider to report).
fn provider_resources(rt: &Arc<Runtime>, r: &mut Regs) {
    let p = alloc(rt, 32);
    w64(rt, p, 1);
    w32(rt, p + 8, 0);
    w64(rt, p + 16, alloc(rt, 16));
    r.set_ret(p);
}

/// `XRRGetProviderInfo`: never asked for when there are no providers; null like a bad provider id.
fn provider_info(_rt: &Arc<Runtime>, r: &mut Regs) {
    r.set_ret(0);
}

pub fn lookup(name: &str) -> Option<HostFn> {
    Some(match name {
        "XRRQueryExtension" | "XineramaQueryExtension" => query_extension,
        "XRRQueryVersion" | "XineramaQueryVersion" => query_version,
        "XRRGetScreenResources" | "XRRGetScreenResourcesCurrent" => get_resources,
        "XRRGetOutputInfo" => get_output_info,
        "XRRGetCrtcInfo" => get_crtc_info,
        "XRRGetOutputPrimary" => primary,
        "XRRGetScreenSizeRange" => size_range,
        "XRRFreeScreenResources" | "XRRFreeOutputInfo" | "XRRFreeCrtcInfo" | "XRRSelectInput" => zero,
        "XineramaIsActive" => xin_active,
        "XineramaQueryScreens" => xin_screens,
        "XRRGetProviderResources" => provider_resources,
        "XRRGetProviderInfo" => provider_info,
        "XRRFreeProviderResources" | "XRRFreeProviderInfo" => zero,
        _ => return None,
    })
}
