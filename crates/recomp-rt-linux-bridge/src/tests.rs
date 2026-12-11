use super::*;
use recomp_rt_linux::elf::ElfImage;
use recomp_rt_linux::runtime::{Config, Dispatch};
use std::sync::Mutex;

const BASE: u64 = 0x400000;
const GUEST_OPEN: u64 = BASE + 0x1000;
const DIR: &str = "F:/Steam/steamapps/common/American Truck Simulator/bin/win_x64";

/// Generated ELF64 with one PT_LOAD at 0x400000 (no TLS).
fn build_elf() -> Vec<u8> {
    let mut f = vec![0u8; 0x200];
    f[0..4].copy_from_slice(b"\x7fELF");
    f[4] = 2;
    f[5] = 1;
    f[18..20].copy_from_slice(&62u16.to_le_bytes());
    f[24..32].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    let o = 64;
    f[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
    f[o + 8..o + 16].copy_from_slice(&0u64.to_le_bytes());
    f[o + 16..o + 24].copy_from_slice(&BASE.to_le_bytes());
    f[o + 32..o + 40].copy_from_slice(&0x200u64.to_le_bytes());
    f[o + 40..o + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    f[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    f
}

static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Guest;
impl Dispatch for Guest {
    fn call(&self, rt: &Arc<Runtime>, r: &mut Regs, target: u64) {
        match target {
            // FMOD_RESULT fileopen(const char *name, unsigned *size, void **handle, void *ud):
            // record the name (read through guest memory) and return FMOD_ERR_FILE_NOTFOUND (19).
            GUEST_OPEN => {
                let name = rt.mem.cstr(r.gpr[RDI]).expect("name must be a guest pointer");
                OPENED.lock().unwrap().push(String::from_utf8(name).unwrap());
                assert!(rt.mem.contains(r.gpr[RSI], 4) && rt.mem.contains(r.gpr[RDX], 8));
                r.set_ret(19);
            }
            _ => panic!("no guest function at {target:#x}"),
        }
    }
}

fn setup() -> (Arc<Runtime>, Regs, Report) {
    let file = build_elf();
    let img = ElfImage::parse(&file).unwrap();
    let rt = Runtime::new(&img, &file, Config { arena_len: 256 << 20, ..Default::default() }).unwrap();
    rt.set_dispatch(Arc::new(Guest));
    let regs = rt.new_main_regs().unwrap();
    let rep = register(&rt, Path::new(DIR));
    (rt, regs, rep)
}

fn imp(rt: &Arc<Runtime>, r: &mut Regs, name: &str, args: &[u64]) -> u64 {
    for (i, a) in args.iter().enumerate() {
        r.gpr[ARG_REGS[i]] = *a;
    }
    let t = rt.import_addr(name);
    rt.call(r, t)
}

fn export(lib: &str, name: &str) -> u64 {
    let m = DLLS.get().unwrap().iter().find(|(n, _)| n == lib).unwrap().1;
    win::proc(m, name)
}

#[test]
fn trampoline_passes_ints_floats_and_stack() {
    // Win64 callee: (i64 a, f64 b, i64 c, f64 d, i64 e, i64 f) -> a + c + e + f + (b + d) as i64
    extern "system" fn callee(a: i64, b: f64, c: i64, d: f64, e: i64, f: i64) -> i64 {
        a + c + e + f + (b + d) as i64
    }
    let args = [1u64, 2.0f64.to_bits(), 3, 4.0f64.to_bits(), 5, 6];
    assert_eq!(win::call(callee as *const () as usize as u64, &args).0 as i64, 1 + 3 + 5 + 6 + 6);
}

#[test]
fn fmod_studio_system_nosound_and_guest_callback() {
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let (rt, mut r, rep) = setup();
    eprintln!("{rep:#?}");
    assert!(rep.dlls.iter().all(|d| d.1), "dlls: {:?}", rep.dlls);
    assert!(rep.fmod.stubbed.is_empty(), "no export: {:?}", rep.fmod.stubbed);
    assert_eq!(rep.fmod.mapped, 75);

    // Studio::System::create(System**, headerversion): try header versions until the DLL accepts.
    let slot = rt.heap_alloc(16, 16);
    let mut ok_version = 0;
    for v in (0x0001_0000u64..=0x0002_0500).rev() {
        rt.mem.write_u64(slot, 0);
        let cr = imp(&rt, &mut r, "_ZN4FMOD6Studio6System6createEPPS1_j", &[slot, v]);
        if cr != 20 {
            eprintln!("create({v:#x}) -> {cr}");
        }
        if cr == 0 {
            ok_version = v;
            break;
        }
    }
    assert_ne!(ok_version, 0, "no header version accepted");
    eprintln!("studio create accepted header version {ok_version:#x}");
    let sys = rt.mem.read_u64(slot);
    assert_ne!(sys, 0);

    // core system, output NOSOUND (muted), then initialize through the thunk
    assert_eq!(imp(&rt, &mut r, "_ZNK4FMOD6Studio6System13getCoreSystemEPPNS_6SystemE", &[sys, slot + 8]), 0);
    let core = rt.mem.read_u64(slot + 8);
    assert_ne!(core, 0);
    let set_output = export("fmod", "FMOD5_System_SetOutput");
    assert_eq!(win::call(set_output, &[core, 2]).0 & 0xffff_ffff, 0, "SetOutput(NOSOUND)");
    assert_eq!(imp(&rt, &mut r, "_ZN4FMOD6Studio6System10initializeEijjPv", &[sys, 32, 0, 0, 0]), 0, "initialize");
    assert_eq!(imp(&rt, &mut r, "_ZN4FMOD6Studio6System6updateEv", &[sys]), 0);

    // getNumDrivers: out int written through a guest pointer
    rt.mem.write_u32(slot + 12, 0xdead);
    assert_eq!(imp(&rt, &mut r, "_ZN4FMOD6System13getNumDriversEPi", &[core, slot + 12]), 0);
    assert_ne!(rt.mem.read_u32(slot + 12), 0xdead, "out param must be written");

    // FMOD callback into guest code: createSound with a guest file-open callback
    let ex = rt.heap_alloc(256, 16);
    rt.mem.write(ex, &[0u8; 256]);
    rt.mem.write_u32(ex, 224); // cbsize
    // FMOD uses user file callbacks only when open, close, read and seek are all set
    for off in [120u64, 128, 136, 144] {
        rt.mem.write_u64(ex + off, GUEST_OPEN);
    }
    let name = rt.heap_alloc(32, 16);
    rt.mem.write(name, b"bridge_test_missing.wav\0");
    let ver = export("fmod", "FMOD5_System_GetVersion");
    rt.mem.write_u64(slot + 32, 0);
    let gv = win::call(ver, &[core, rt.mem.ptr(slot + 32, 8).unwrap() as u64, rt.mem.ptr(slot + 36, 4).unwrap() as u64]);
    eprintln!("dll version {:#x} (call {})", rt.mem.read_u32(slot + 32), gv.0 as u32);
    let snd = slot + 16;
    let res = imp(&rt, &mut r, "_ZN4FMOD6System11createSoundEPKcjP22FMOD_CREATESOUNDEXINFOPPNS_5SoundE", &[core, name, 0, ex, snd]);
    eprintln!("createSound -> {res}");
    assert_eq!(OPENED.lock().unwrap().as_slice(), ["bridge_test_missing.wav"], "guest open callback must run once");
    assert_eq!(res, 19, "guest result FMOD_ERR_FILE_NOTFOUND comes back through FMOD");

    assert_eq!(imp(&rt, &mut r, "_ZN4FMOD6Studio6System13flushCommandsEv", &[sys]), 0);
    assert_eq!(imp(&rt, &mut r, "_ZN4FMOD6Studio6System7releaseEv", &[sys]), 0, "release");
}

#[test]
fn steam_flat_api() {
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let (rt, mut r, rep) = setup();
    eprintln!("{:#?}", rep.steam);
    assert!(rep.steam.stubbed.is_empty(), "no export: {:?}", rep.steam.stubbed);
    assert_eq!(rep.steam.mapped, 14);
    let running = imp(&rt, &mut r, "SteamAPI_IsSteamRunning", &[]);
    assert!(running <= 1, "bool result must be normalized, got {running}");
    // independent check: the Steam client process
    let out = std::process::Command::new("tasklist").args(["/FI", "IMAGENAME eq steam.exe", "/NH"]).output().unwrap();
    let client = String::from_utf8_lossy(&out.stdout).to_lowercase().contains("steam.exe");
    assert_eq!(running == 1, client, "IsSteamRunning must agree with the steam.exe process list");
    // not initialized yet: no user handle
    assert_eq!(imp(&rt, &mut r, "SteamAPI_GetHSteamUser", &[]), 0);
    // InitSafe returns the real result (needs the Steam client and an app id); never faked
    let init = imp(&rt, &mut r, "SteamAPI_InitSafe", &[]);
    eprintln!("SteamAPI_InitSafe -> {init} (client running: {client})");
    assert!(init <= 1);
    if init == 0 {
        assert_eq!(imp(&rt, &mut r, "SteamAPI_GetHSteamUser", &[]), 0);
    }
}

