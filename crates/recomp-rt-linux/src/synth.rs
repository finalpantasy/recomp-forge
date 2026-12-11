//! Files the guest expects from Linux (`/dev/urandom`, `/proc/meminfo`, cpufreq) written once
//! from the host's real values into a directory, plus `readlink /proc/self/exe`.

use std::path::{Path, PathBuf};

#[repr(C)]
struct MemStatus {
    len: u32,
    load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page: u64,
    avail_page: u64,
    total_virt: u64,
    avail_virt: u64,
    avail_ext: u64,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(m: *mut MemStatus) -> i32;
}
#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(alg: *mut u8, buf: *mut u8, n: u32, flags: u32) -> i32;
}

/// Fill `buf` from the OS random source.
pub fn os_random(buf: &mut [u8]) {
    #[cfg(windows)]
    unsafe {
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 2
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, 2);
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(buf);
        }
    }
}

fn host_mem() -> (u64, u64) {
    #[cfg(windows)]
    unsafe {
        let mut m = MemStatus { len: std::mem::size_of::<MemStatus>() as u32, load: 0, total_phys: 0, avail_phys: 0, total_page: 0, avail_page: 0, total_virt: 0, avail_virt: 0, avail_ext: 0 };
        if GlobalMemoryStatusEx(&mut m) != 0 {
            return (m.total_phys, m.avail_phys);
        }
    }
    (16 << 30, 8 << 30)
}

fn host_khz() -> u64 {
    #[cfg(windows)]
    {
        let o = std::process::Command::new("reg")
            .args(["query", r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "/v", "~MHz"])
            .output();
        if let Ok(o) = o {
            let s = String::from_utf8_lossy(&o.stdout);
            if let Some(h) = s.split_whitespace().last().and_then(|x| x.strip_prefix("0x")) {
                if let Ok(v) = u64::from_str_radix(h, 16) {
                    return v * 1000;
                }
            }
        }
    }
    3_000_000
}

/// Host file standing in for `guest`, created under `dir` on first use.
pub fn path(dir: &Path, guest: &str) -> Option<PathBuf> {
    let name = match guest {
        "/dev/urandom" | "/dev/random" => "urandom",
        "/proc/meminfo" => "meminfo",
        g if g.starts_with("/sys/devices/system/cpu/cpu") && g.contains("/cpufreq/") => "cpufreq_khz",
        _ => return None,
    };
    let p = dir.join(name);
    if !p.exists() {
        std::fs::create_dir_all(dir).ok()?;
        let data = match name {
            "urandom" => {
                let mut b = vec![0u8; 1 << 20];
                os_random(&mut b);
                b
            }
            "meminfo" => {
                let (t, a) = host_mem();
                let (t, a) = (t / 1024, a / 1024);
                format!(
                    "MemTotal:       {t} kB\nMemFree:        {a} kB\nMemAvailable:   {a} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n"
                )
                .into_bytes()
            }
            _ => format!("{}\n", host_khz()).into_bytes(),
        };
        std::fs::write(&p, data).ok()?;
    }
    Some(p)
}

/// Target of `readlink(guest)`.
pub fn readlink(guest: &str) -> Option<&'static str> {
    (guest == "/proc/self/exe").then_some("/game/bin/linux_x64/amtrucks")
}
