use super::*;
use recomp_rt_linux::elf::ElfImage;
use recomp_rt_linux::runtime::{Config, Dispatch};
use std::sync::Mutex;

const BASE: u64 = 0x400000;
const GUEST_OPEN: u64 = BASE + 0x1000;
const GUEST_CB_RUN: u64 = BASE + 0x1100;
const GUEST_CB_RUN_CR: u64 = BASE + 0x1110;
const GUEST_CB_SIZE: u64 = BASE + 0x1120;
const GUEST_WARN: u64 = BASE + 0x1130;
static WARNINGS: Mutex<Vec<(u64, Vec<u8>)>> = Mutex::new(Vec::new());

/// Guest `CCallbackBase` calls seen: (slot name, pv bytes read from guest memory, extra args).
static CB_EVENTS: Mutex<Vec<(&'static str, Vec<u8>, u64, u64)>> = Mutex::new(Vec::new());
const CB_SIZE_BYTES: u64 = 24;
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
                let name = rt
                    .mem
                    .cstr(r.gpr[RDI])
                    .expect("name must be a guest pointer");
                OPENED
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(name).unwrap());
                assert!(rt.mem.contains(r.gpr[RSI], 4) && rt.mem.contains(r.gpr[RDX], 8));
                r.set_ret(19);
            }
            GUEST_CB_SIZE => r.set_ret(CB_SIZE_BYTES),
            GUEST_WARN => {
                let m = rt
                    .mem
                    .cstr(r.gpr[RSI])
                    .expect("message must be a guest pointer");
                WARNINGS.lock().unwrap().push((r.gpr[RDI], m));
            }
            GUEST_CB_RUN | GUEST_CB_RUN_CR => {
                assert!(
                    rt.mem.contains(r.gpr[RSI], CB_SIZE_BYTES),
                    "pv must be a guest copy"
                );
                let pv = rt.mem.read_vec(r.gpr[RSI], CB_SIZE_BYTES as usize).unwrap();
                let cr = target == GUEST_CB_RUN_CR;
                let ev = (
                    if cr { "run_cr" } else { "run" },
                    pv,
                    r.gpr[RDX],
                    r.gpr[RCX],
                );
                CB_EVENTS.lock().unwrap().push(ev);
            }
            _ => panic!("no guest function at {target:#x}"),
        }
    }
}

fn setup() -> (Arc<Runtime>, Regs, Report) {
    let file = build_elf();
    let img = ElfImage::parse(&file).unwrap();
    let rt = Runtime::new(
        &img,
        &file,
        Config {
            arena_len: 256 << 20,
            ..Default::default()
        },
    )
    .unwrap();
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
    let m = DLLS
        .get()
        .unwrap()
        .iter()
        .find(|(n, _)| n == lib)
        .unwrap()
        .1;
    win::proc(m, name)
}

#[test]
fn trampoline_passes_ints_floats_and_stack() {
    // Win64 callee: (i64 a, f64 b, i64 c, f64 d, i64 e, i64 f) -> a + c + e + f + (b + d) as i64
    extern "system" fn callee(a: i64, b: f64, c: i64, d: f64, e: i64, f: i64) -> i64 {
        a + c + e + f + (b + d) as i64
    }
    let args = [1u64, 2.0f64.to_bits(), 3, 4.0f64.to_bits(), 5, 6];
    assert_eq!(
        win::call(callee as *const () as usize as u64, &args).0 as i64,
        1 + 3 + 5 + 6 + 6
    );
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
    assert!(
        rep.fmod.stubbed.is_empty(),
        "no export: {:?}",
        rep.fmod.stubbed
    );
    assert_eq!(rep.fmod.mapped, 77);

    // Studio::System::create(System**, headerversion): try header versions until the DLL accepts.
    let slot = rt.heap_alloc(16, 16);
    let mut ok_version = 0;
    for v in (0x0001_0000u64..=0x0002_0500).rev() {
        rt.mem.write_u64(slot, 0);
        let cr = imp(
            &rt,
            &mut r,
            "_ZN4FMOD6Studio6System6createEPPS1_j",
            &[slot, v],
        );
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
    assert_eq!(
        imp(
            &rt,
            &mut r,
            "_ZNK4FMOD6Studio6System13getCoreSystemEPPNS_6SystemE",
            &[sys, slot + 8]
        ),
        0
    );
    let core = rt.mem.read_u64(slot + 8);
    assert_ne!(core, 0);
    let set_output = export("fmod", "FMOD5_System_SetOutput");
    assert_eq!(
        win::call(set_output, &[core, 2]).0 & 0xffff_ffff,
        0,
        "SetOutput(NOSOUND)"
    );
    assert_eq!(
        imp(
            &rt,
            &mut r,
            "_ZN4FMOD6Studio6System10initializeEijjPv",
            &[sys, 32, 0, 0, 0]
        ),
        0,
        "initialize"
    );
    assert_eq!(
        imp(&rt, &mut r, "_ZN4FMOD6Studio6System6updateEv", &[sys]),
        0
    );

    // getNumDrivers: out int written through a guest pointer
    rt.mem.write_u32(slot + 12, 0xdead);
    assert_eq!(
        imp(
            &rt,
            &mut r,
            "_ZN4FMOD6System13getNumDriversEPi",
            &[core, slot + 12]
        ),
        0
    );
    assert_ne!(
        rt.mem.read_u32(slot + 12),
        0xdead,
        "out param must be written"
    );

    // getDriverInfo(this, id, name, namelen, guid, rate, mode, channels): the last two arguments
    // are System V stack arguments and must reach the DLL (out values written through guest pointers).
    let (nm, guid, out) = (
        rt.heap_alloc(128, 16),
        rt.heap_alloc(16, 16),
        rt.heap_alloc(16, 16),
    );
    rt.mem.write(nm, &[0xAAu8; 128]);
    rt.mem.write(out, &[0xEEu8; 16]);
    let sp = r.rsp();
    rt.mem.write_u64(sp, out + 8); // mode: written by the DLL as a 32-bit value
    rt.mem.write_u64(sp + 8, out + 12); // channels
    assert_eq!(
        imp(
            &rt,
            &mut r,
            "_ZN4FMOD6System13getDriverInfoEiPciP9FMOD_GUIDPiP16FMOD_SPEAKERMODES4_",
            &[core, 0, nm, 128, guid, out]
        ),
        0,
        "getDriverInfo"
    );
    let first = rt.mem.read_vec(nm, 128).unwrap();
    assert!(
        first.iter().position(|&b| b == 0).is_some_and(|n| n < 128) && first[0] != 0xAA,
        "driver name must be written: {:?}",
        &first[..16]
    );
    assert_ne!(rt.mem.read_u32(out), 0xEEEE_EEEE, "system rate");
    assert_ne!(
        rt.mem.read_u32(out + 8),
        0xEEEE_EEEE,
        "speaker mode (stack arg 7)"
    );
    assert_ne!(
        rt.mem.read_u32(out + 12),
        0xEEEE_EEEE,
        "channels (stack arg 8)"
    );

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
    let gv = win::call(
        ver,
        &[
            core,
            rt.mem.ptr(slot + 32, 8).unwrap() as u64,
            rt.mem.ptr(slot + 36, 4).unwrap() as u64,
        ],
    );
    eprintln!(
        "dll version {:#x} (call {})",
        rt.mem.read_u32(slot + 32),
        gv.0 as u32
    );
    let snd = slot + 16;
    let res = imp(
        &rt,
        &mut r,
        "_ZN4FMOD6System11createSoundEPKcjP22FMOD_CREATESOUNDEXINFOPPNS_5SoundE",
        &[core, name, 0, ex, snd],
    );
    eprintln!("createSound -> {res}");
    assert_eq!(
        OPENED.lock().unwrap().as_slice(),
        ["bridge_test_missing.wav"],
        "guest open callback must run once"
    );
    assert_eq!(
        res, 19,
        "guest result FMOD_ERR_FILE_NOTFOUND comes back through FMOD"
    );

    assert_eq!(
        imp(
            &rt,
            &mut r,
            "_ZN4FMOD6Studio6System13flushCommandsEv",
            &[sys]
        ),
        0
    );
    assert_eq!(
        imp(&rt, &mut r, "_ZN4FMOD6Studio6System7releaseEv", &[sys]),
        0,
        "release"
    );
}

static STEAM_LOCK: Mutex<()> = Mutex::new(());
static STEAM_INIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[test]
fn steam_flat_api() {
    let _lock = STEAM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let (rt, mut r, rep) = setup();
    eprintln!("{:#?}", rep.steam);
    assert!(
        rep.steam.stubbed.is_empty(),
        "no export: {:?}",
        rep.steam.stubbed
    );
    assert_eq!(rep.steam.mapped, 14);
    let running = imp(&rt, &mut r, "SteamAPI_IsSteamRunning", &[]);
    assert!(
        running <= 1,
        "bool result must be normalized, got {running}"
    );
    // independent check: the Steam client process
    let out = std::process::Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq steam.exe", "/NH"])
        .output()
        .unwrap();
    let client = String::from_utf8_lossy(&out.stdout)
        .to_lowercase()
        .contains("steam.exe");
    assert_eq!(
        running == 1,
        client,
        "IsSteamRunning must agree with the steam.exe process list"
    );
    // not initialized yet: no user handle
    if !STEAM_INIT.load(std::sync::atomic::Ordering::SeqCst) {
        assert_eq!(imp(&rt, &mut r, "SteamAPI_GetHSteamUser", &[]), 0);
    }
    // InitSafe returns the real result (needs the Steam client and an app id); never faked
    let init = imp(&rt, &mut r, "SteamAPI_InitSafe", &[]);
    eprintln!("SteamAPI_InitSafe -> {init} (client running: {client})");
    assert!(init <= 1);
    if init == 1 {
        STEAM_INIT.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    if init == 0 {
        assert_eq!(imp(&rt, &mut r, "SteamAPI_GetHSteamUser", &[]), 0);
    }
}

// ---- Steam C++ interface proxies --------------------------------------------------------------

/// Decode a flat-API wrapper in the DLL (`mov rax,[rcx]; jmp [rax+disp]`) to its vtable slot.
fn flat_slot(proc: u64) -> Option<u64> {
    let b = unsafe { std::slice::from_raw_parts(proc as *const u8, 12) };
    if b[..3] != [0x48, 0x8b, 0x01] || b[3..5] != [0x48, 0xff] {
        return None;
    }
    let disp = match b[5] {
        0x20 => 0,
        0x60 => b[6] as u64,
        0xa0 => u32::from_le_bytes(b[6..10].try_into().unwrap()) as u64,
        _ => return None,
    };
    Some(disp / 8)
}

/// Call guest vtable slot `k` of a wrapped interface through the guest-visible vtable.
fn vcall(rt: &Arc<Runtime>, r: &mut Regs, obj: u64, k: usize, args: &[u64]) -> u64 {
    let vt = rt.mem.read_u64(obj);
    let target = rt.mem.read_u64(vt + 8 * k as u64);
    r.gpr[RDI] = obj;
    for (i, a) in args.iter().enumerate() {
        r.gpr[ARG_REGS[i + 1]] = *a;
    }
    rt.call(r, target)
}

fn guest_str(rt: &Arc<Runtime>, s: &str) -> u64 {
    let g = rt.heap_alloc(s.len() as u64 + 1, 16);
    rt.mem.write(g, s.as_bytes());
    rt.mem.write(g + s.len() as u64, &[0]);
    g
}

/// The MSVC slot numbers in the generated tables must equal what the DLL's own flat-API wrappers
/// use, for every method whose wrapper exists in this DLL.
#[test]
fn steam_tables_match_dll_slots() {
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let _lock = STEAM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_rt, _r, _rep) = setup();
    let (mut checked, mut bad, mut missing) = (0, Vec::new(), 0);
    for t in crate::steam_tables::ALL {
        for (i, m) in t.methods.iter().enumerate() {
            let p = export("steam_api64", &format!("SteamAPI_{}_{}", t.class, m.flat));
            if p == 0 {
                missing += 1;
                continue;
            }
            match flat_slot(p) {
                Some(s) => {
                    checked += 1;
                    if s != m.msvc as u64 {
                        bad.push(format!(
                            "{} {} (itanium {i}): table msvc {} dll {s}",
                            t.class, m.flat, m.msvc
                        ));
                    }
                }
                None => missing += 1,
            }
        }
    }
    eprintln!(
        "flat wrappers decoded: {checked}, not decodable or absent: {missing}, mismatches: {}",
        bad.len()
    );
    for b in &bad {
        eprintln!("  {b}");
    }
    assert!(checked > 150, "too few wrappers decoded: {checked}");
    assert!(bad.is_empty(), "slot mismatches: {bad:?}");
}

#[test]
fn steam_interfaces_and_callbacks() {
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let _lock = STEAM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Standard development procedure: the app id comes from the environment (no steam_appid.txt).
    std::env::set_var("SteamAppId", "270880");
    let (rt, mut r, _rep) = setup();
    let init = imp(&rt, &mut r, "SteamAPI_InitSafe", &[]);
    assert_eq!(init, 1, "SteamAPI_InitSafe needs the Steam client running");
    STEAM_INIT.store(true, std::sync::atomic::Ordering::SeqCst);
    let hu = imp(&rt, &mut r, "SteamAPI_GetHSteamUser", &[]);
    assert_ne!(hu, 0);

    let user = imp(
        &rt,
        &mut r,
        "SteamInternal_FindOrCreateUserInterface",
        &[hu, guest_str(&rt, "SteamUser023")],
    );
    let utils = imp(
        &rt,
        &mut r,
        "SteamInternal_FindOrCreateUserInterface",
        &[hu, guest_str(&rt, "SteamUtils010")],
    );
    let stats = imp(
        &rt,
        &mut r,
        "SteamInternal_FindOrCreateUserInterface",
        &[hu, guest_str(&rt, "STEAMUSERSTATS_INTERFACE_VERSION012")],
    );
    assert!(user != 0 && utils != 0 && stats != 0);
    // a second request for the same interface returns the same guest proxy
    assert_eq!(
        user,
        imp(
            &rt,
            &mut r,
            "SteamInternal_FindOrCreateUserInterface",
            &[hu, guest_str(&rt, "SteamUser023")]
        )
    );
    let native = |o: u64| rt.mem.read_u64(o + 8);

    let tbl = |c: &str| {
        crate::steam_tables::ALL
            .iter()
            .find(|t| t.class == c)
            .unwrap()
    };
    // ISteamUser: BLoggedOn (bool) and GetSteamID (CSteamID returned by value in rax)
    let logged_on = vcall(
        &rt,
        &mut r,
        user,
        tbl("ISteamUser").index("BLoggedOn").unwrap(),
        &[],
    );
    let flat_logged_on = win::call(
        export("steam_api64", "SteamAPI_ISteamUser_BLoggedOn"),
        &[native(user)],
    )
    .0 & 0xff;
    assert_eq!(logged_on, flat_logged_on);
    eprintln!("flat bloggedon {flat_logged_on}");
    let sid = vcall(
        &rt,
        &mut r,
        user,
        tbl("ISteamUser").index("GetSteamID").unwrap(),
        &[],
    );
    let flat_sid = win::call(
        export("steam_api64", "SteamAPI_ISteamUser_GetSteamID"),
        &[native(user)],
    )
    .0;
    eprintln!(
        "BLoggedOn {logged_on}, steam id universe {} type {}",
        sid >> 56,
        (sid >> 52) & 15
    );
    assert_eq!(
        sid, flat_sid,
        "GetSteamID through the proxy equals the DLL's own flat call"
    );
    assert_eq!(sid >> 56, 1, "universe must be Public");
    assert_eq!((sid >> 52) & 15, 1, "account type must be Individual");

    // ISteamFriends: const char * results and a CSteamID argument, compared with the DLL's flat API
    let friends = imp(
        &rt,
        &mut r,
        "SteamInternal_FindOrCreateUserInterface",
        &[hu, guest_str(&rt, "SteamFriends017")],
    );
    let ft = tbl("ISteamFriends");
    let pn = vcall(
        &rt,
        &mut r,
        friends,
        ft.index("GetPersonaName").unwrap(),
        &[],
    );
    let pn = rt.mem.cstr(pn).unwrap();
    let fpn = vcall(
        &rt,
        &mut r,
        friends,
        ft.index("GetFriendPersonaName").unwrap(),
        &[sid],
    );
    let fpn = rt.mem.cstr(fpn).unwrap();
    let flat = win::call(
        export("steam_api64", "SteamAPI_ISteamFriends_GetFriendPersonaName"),
        &[native(friends), sid],
    )
    .0 as *const std::ffi::c_char;
    let flat = unsafe { std::ffi::CStr::from_ptr(flat) }
        .to_bytes()
        .to_vec();
    eprintln!("persona name length {}", pn.len());
    assert!(!pn.is_empty());
    assert_eq!(
        fpn, flat,
        "GetFriendPersonaName(CSteamID) through the proxy equals the DLL's flat call"
    );
    assert_eq!(fpn, pn, "own name");

    // ISteamUtils: GetAppID (uint32) and GetIPCountry (const char * copied into guest memory)
    let ut = tbl("ISteamUtils");
    let app = vcall(&rt, &mut r, utils, ut.index("GetAppID").unwrap(), &[]);
    assert_eq!(app, 270880);
    let ip = vcall(&rt, &mut r, utils, ut.index("GetIPCountry").unwrap(), &[]);
    let cc = rt
        .mem
        .cstr(ip)
        .expect("country string must be guest memory");
    eprintln!("GetIPCountry -> {}", String::from_utf8_lossy(&cc));
    assert_eq!(cc.len(), 2);
    // pointer out-parameters: GetImageSize(0) is a bool failure with both outputs untouched
    let out = rt.heap_alloc(16, 16);
    rt.mem.write_u32(out, 0xdead);
    let ok = vcall(
        &rt,
        &mut r,
        utils,
        ut.index("GetImageSize").unwrap(),
        &[0, out, out + 4],
    );
    assert_eq!(ok, 0, "invalid image handle");

    // Callbacks: a guest CCallbackBase object {vptr, flags, iCallback}, registered through
    // SteamAPI_RegisterCallback; ISteamUserStats::RequestCurrentStats provokes UserStatsReceived_t.
    let gvt = rt.heap_alloc(24, 16);
    for (i, f) in [GUEST_CB_RUN, GUEST_CB_RUN_CR, GUEST_CB_SIZE]
        .into_iter()
        .enumerate()
    {
        rt.mem.write_u64(gvt + 8 * i as u64, f);
    }
    let cb = rt.heap_alloc(16, 16);
    rt.mem.write_u64(cb, gvt);
    rt.mem.write_u64(cb + 8, 0);
    CB_EVENTS.lock().unwrap().clear();
    imp(&rt, &mut r, "SteamAPI_RegisterCallback", &[cb, 1101]);
    assert_eq!(
        rt.mem.read_u32(cb + 8) & 1,
        1,
        "k_ECallbackFlagsRegistered must be written back to the guest object"
    );
    assert_eq!(rt.mem.read_u32(cb + 12), 1101);

    // Call result: RequestGlobalAchievementPercentages returns a SteamAPICall_t; the result is
    // delivered through Run(pv, bIOFailure, call).
    let st = tbl("ISteamUserStats");
    let gvt2 = rt.heap_alloc(24, 16);
    for (i, f) in [GUEST_CB_RUN, GUEST_CB_RUN_CR, GUEST_CB_SIZE]
        .into_iter()
        .enumerate()
    {
        rt.mem.write_u64(gvt2 + 8 * i as u64, f);
    }
    let cr = rt.heap_alloc(16, 16);
    rt.mem.write_u64(cr, gvt2);
    rt.mem.write_u64(cr + 8, 0);
    let call = vcall(
        &rt,
        &mut r,
        stats,
        st.index("RequestGlobalAchievementPercentages").unwrap(),
        &[],
    );
    assert_ne!(call, 0, "SteamAPICall_t");
    imp(&rt, &mut r, "SteamAPI_RegisterCallResult", &[cr, call]);
    let req = vcall(
        &rt,
        &mut r,
        stats,
        st.index("RequestCurrentStats").unwrap(),
        &[],
    );
    eprintln!("RequestCurrentStats -> {req}, call {call:#x}");

    let t0 = std::time::Instant::now();
    let seen = |name: &str| CB_EVENTS.lock().unwrap().iter().any(|e| e.0 == name);
    while t0.elapsed().as_secs() < 25 && !(seen("run") && seen("run_cr")) {
        imp(&rt, &mut r, "SteamAPI_RunCallbacks", &[]);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let ev = CB_EVENTS.lock().unwrap().clone();
    eprintln!(
        "callback events: {:?}",
        ev.iter().map(|e| (e.0, e.2, e.3)).collect::<Vec<_>>()
    );
    let run = ev
        .iter()
        .find(|e| e.0 == "run")
        .expect("RegisterCallback: Run(pv) must reach the guest");
    // UserStatsReceived_t { uint64 gameID; EResult result; CSteamID user } (pack 4)
    assert_eq!(
        u64::from_le_bytes(run.1[0..8].try_into().unwrap()) & 0xff_ffff,
        270880,
        "m_nGameID"
    );
    assert_eq!(
        u64::from_le_bytes(run.1[12..20].try_into().unwrap()) >> 56,
        1,
        "m_steamIDUser universe"
    );
    let rcr = ev
        .iter()
        .find(|e| e.0 == "run_cr")
        .expect("RegisterCallResult: Run(pv, io, call) must reach the guest");
    assert_eq!(
        rcr.3, call,
        "hSteamAPICall handed to the guest Run overload"
    );
    // The achievement-percentages request fails with an IO failure for this app (no achievements);
    // what matters is that the DLL used the three-argument overload with the right call handle.
    eprintln!("call result: bIOFailure {}", rcr.2 & 0xff);
    assert!(rcr.2 & 0xff <= 1, "bIOFailure is a bool");
    imp(&rt, &mut r, "SteamAPI_UnregisterCallback", &[cb]);
    imp(&rt, &mut r, "SteamAPI_UnregisterCallResult", &[cr, call]);
}

/// SetWarningMessageHook: the guest function is called through a host trampoline with the
/// severity and a guest copy of the message.
#[test]
fn steam_warning_hook_trampoline() {
    if !Path::new(DIR).exists() {
        eprintln!("skipped: no ATS install");
        return;
    }
    let _lock = STEAM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (rt, _r, _rep) = setup();
    let tramp = crate::steam_if::warning_hook_for_test(&rt, GUEST_WARN);
    assert_ne!(tramp, 0);
    let msg = b"hello from steam\0";
    // the DLL calls it with the MSVC x64 convention
    win::call(tramp, &[1, msg.as_ptr() as u64]);
    let w = WARNINGS.lock().unwrap();
    assert_eq!(w.last().unwrap().0, 1);
    assert_eq!(w.last().unwrap().1, b"hello from steam");
    drop(w);
    assert_eq!(crate::steam_if::warning_hook_for_test(&rt, 0), 0);
}

#[test]
fn bank_info_userdata_stays_in_guest_memory() {
    // FMOD_STUDIO_BANK_INFO { int size; void *userdata; int userdatalength; 4 callbacks }: FMOD would
    // copy userdatalength bytes to host memory and give the guest callback a host pointer
    let (rt, _r, _rep) = setup();
    let info = rt.heap_alloc(56, 16);
    let ud = rt.heap_alloc(16, 16);
    rt.mem.write(ud, b"/sound/x.bank\0");
    rt.mem.write_u32(info, 56);
    rt.mem.write_u64(info + 8, ud);
    rt.mem.write_u32(info + 16, 14);
    let b = translate_struct(&rt, info, StructKind::BankInfo).unwrap();
    let p = u64::from_le_bytes(b[8..16].try_into().unwrap());
    assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 0, "length 0: FMOD passes the pointer through");
    assert!(rt.mem.contains(p, 14), "userdata must be a guest address");
    assert_ne!(p, ud, "a copy that outlives the caller's buffer");
    assert_eq!(rt.mem.read_vec(p, 14).unwrap(), b"/sound/x.bank\0");
}
