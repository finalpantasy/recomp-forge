//! Generates `src/steam_tables.rs` (the Steam C++ interface method tables) from the public
//! Steamworks SDK interface headers. The headers are read from the directories given on the
//! command line and are never part of this repository.
//!
//!   steam-gen <out.rs> <sdk-dir>...
//!
//! The first directory that holds a header wins. The committed table uses the v1.59 headers for
//! isteamuser, isteamutils, isteamfriends, isteamapps, isteamuserstats and isteamremotestorage
//! (those two interfaces gained methods after v1.56 under the same version string) and the v1.56
//! headers for everything else (the last SDK whose version strings are the ones the Linux
//! American Truck Simulator binary names: SteamClient020, STEAMUGC_INTERFACE_VERSION017,
//! SteamInput006, ...).
//!
//! Rules (checked against the flat-API wrappers of the Windows DLL by the test
//! `steam_tables_match_dll_slots`): the Itanium slot of a method is its declaration order; the
//! MSVC slot groups the overloads of one name at the first overload's position in reverse
//! declaration order; a virtual destructor takes two Itanium slots and one MSVC slot.

use std::collections::BTreeSet;

/// (header, class)
const CLASSES: &[(&str, &str)] = &[
    ("isteamuser", "ISteamUser"),
    ("isteamutils", "ISteamUtils"),
    ("isteamfriends", "ISteamFriends"),
    ("isteamapps", "ISteamApps"),
    ("isteamuserstats", "ISteamUserStats"),
    ("isteamremotestorage", "ISteamRemoteStorage"),
    ("isteamclient", "ISteamClient"),
    ("isteamugc", "ISteamUGC"),
    ("isteaminput", "ISteamInput"),
    ("isteamcontroller", "ISteamController"),
    ("isteamhttp", "ISteamHTTP"),
    ("isteaminventory", "ISteamInventory"),
    ("isteammusic", "ISteamMusic"),
    ("isteammusicremote", "ISteamMusicRemote"),
    ("isteamscreenshots", "ISteamScreenshots"),
    ("isteamparentalsettings", "ISteamParentalSettings"),
    ("isteamvideo", "ISteamVideo"),
    ("isteamapplist", "ISteamAppList"),
    ("isteamnetworking", "ISteamNetworking"),
    ("isteammatchmaking", "ISteamMatchmaking"),
    ("isteammatchmaking", "ISteamMatchmakingServers"),
    ("isteammatchmaking", "ISteamGameSearch"),
    ("isteamnetworkingsockets", "ISteamNetworkingSockets"),
    ("isteamnetworkingutils", "ISteamNetworkingUtils"),
    ("isteamhtmlsurface", "ISteamHTMLSurface"),
];

/// Types passed or returned as 64-bit integers.
const L64: &[&str] = &[
    "uint64",
    "int64",
    "CSteamID",
    "CGameID",
    "SteamAPICall_t",
    "PublishedFileId_t",
    "PublishedFileUpdateHandle_t",
    "UGCHandle_t",
    "SteamLeaderboard_t",
    "SteamLeaderboardEntries_t",
    "UGCFileWriteStreamHandle_t",
    "uint64_t",
    "int64_t",
    "SteamID_t",
    "UGCQueryHandle_t",
    "UGCUpdateHandle_t",
    "InputHandle_t",
    "InputActionSetHandle_t",
    "InputDigitalActionHandle_t",
    "InputAnalogActionHandle_t",
    "ControllerHandle_t",
    "ControllerActionSetHandle_t",
    "ControllerDigitalActionHandle_t",
    "ControllerAnalogActionHandle_t",
    "SteamInventoryResult_t",
    "SteamItemInstanceID_t",
    "SteamInventoryUpdateHandle_t",
    "HHTMLBrowser",
    "SNetSocket_t",
    "SNetListenSocket_t",
    "ScreenshotHandle",
    "SteamNetworkingMicroseconds",
    "SteamNetworkingPOPID",
    "HSteamNetConnection",
    "HSteamListenSocket",
    "HSteamNetPollGroup",
    "HServerListRequest",
    "HServerQuery",
    "HTTPRequestHandle",
    "HTTPCookieContainerHandle",
    "SteamNetworkingErrMsg",
    "size_t",
    "intptr_t",
    "uintptr_t",
];

/// Hidden-pointer struct returns (both ABIs): the host writes straight into the guest buffer.
const SRET: &[&str] = &[
    "InputAnalogActionData_t",
    "InputMotionData_t",
    "InputMotionDataV2_t",
    "ControllerAnalogActionData_t",
    "ControllerMotionData_t",
    "SteamIPAddress_t",
    "SteamNetworkingIdentity",
    "SteamNetworkingIPAddr",
    "SteamNetConnectionInfo_t",
    "SteamNetConnectionRealTimeStatus_t",
];
/// Small structs returned in rax by both ABIs.
const SMALL: &[&str] = &["InputDigitalActionData_t", "ControllerDigitalActionData_t"];

fn strip(s: &str) -> String {
    let mut out = String::new();
    let mut in_c = false;
    let mut skip_ps3 = false;
    for line in s.lines() {
        let t = line.trim();
        if t.starts_with("#ifdef _PS3") {
            skip_ps3 = true;
            continue;
        }
        if skip_ps3 {
            if t.starts_with("#endif") {
                skip_ps3 = false;
            }
            continue;
        }
        if t.starts_with('#') {
            // keep version defines, drop everything else
            if !t.contains("_INTERFACE_V") {
                continue;
            }
        }
        let mut l = line.to_string();
        if !in_c {
            if let Some(i) = l.find("//") {
                if !l[..i].contains("/*") {
                    l.truncate(i);
                }
            }
        }
        let b: Vec<char> = l.chars().collect();
        let mut i = 0;
        let mut res = String::new();
        while i < b.len() {
            if in_c {
                if b[i] == '*' && i + 1 < b.len() && b[i + 1] == '/' {
                    in_c = false;
                    i += 1;
                }
            } else if b[i] == '/' && i + 1 < b.len() && b[i + 1] == '*' {
                in_c = true;
                i += 1;
            } else {
                res.push(b[i]);
            }
            i += 1;
        }
        out.push_str(&res);
        out.push('\n');
    }
    out
}

fn base(t: &str) -> &str {
    let t = t.trim();
    let t = t.strip_prefix("const ").unwrap_or(t).trim();
    t.strip_prefix("struct ").unwrap_or(t).trim()
}

fn cls(t: &str, seen: &mut BTreeSet<String>) -> char {
    let t = base(t);
    seen.insert(t.to_string());
    if t.contains("WarningMessageHook") {
        return 'h';
    }
    if t.contains("(*)") {
        return 'H';
    }
    if t.contains('*') || t.contains('&') {
        return 'p';
    }
    if t.starts_with("Fn")
        || t.starts_with("FSteam")
        || t.starts_with("SteamAPI_") && t.ends_with("_t")
    {
        return 'H';
    }
    match t {
        "float" => 'f',
        "double" => 'd',
        "bool" => 'b',
        "void" => 'v',
        _ if L64.contains(&t) => 'l',
        _ => 'i',
    }
}

struct Method {
    name: String,
    flat: String,
    sig: String,
    ret: char,
    dtor: bool,
}

/// Body of `class <name> { ... }` with comments and conditionals removed.
fn class_body<'a>(src: &'a str, class: &str) -> &'a str {
    let key = format!("class {class}");
    let mut from = 0;
    let start = loop {
        let i = src[from..].find(&key).expect("class not found") + from;
        let after = &src[i + key.len()..];
        let next = after.trim_start().chars().next();
        if next == Some('{') {
            break i + key.len() + (after.len() - after.trim_start().len()) + 1;
        }
        from = i + key.len();
    };
    let mut depth = 1;
    for (k, c) in src[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[start..start + k];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated class {class}");
}

fn parse(body: &str, seen: &mut BTreeSet<String>, seen_ret: &mut BTreeSet<String>) -> Vec<Method> {
    let mut ms = Vec::new();
    let mut flat = String::new();
    let mut rest = body;
    loop {
        let v = rest
            .find("virtual")
            .filter(|&i| rest[i + 7..].starts_with(char::is_whitespace));
        let f2 = rest.find("STEAM_FLAT_NAME");
        let Some(i) = (match (v, f2) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }) else {
            break;
        };
        rest = &rest[i..];
        if rest.starts_with("STEAM_FLAT_NAME") {
            let s = rest.find('(').unwrap();
            let e = rest.find(')').unwrap();
            flat = rest[s + 1..e].trim().to_string();
            rest = &rest[e..];
            continue;
        }
        let end = rest.find(|c| c == ';' || c == '{').unwrap();
        let decl: String = rest[7..end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        rest = &rest[end..];
        if decl.starts_with('~') {
            let n = decl.split('(').next().unwrap().to_string();
            ms.push(Method {
                name: n.clone(),
                flat: n,
                sig: String::new(),
                ret: 'x',
                dtor: true,
            });
            continue;
        }
        let p = decl.find('(').unwrap();
        let head = decl[..p].trim();
        let cut = head
            .rfind(|c: char| c == ' ' || c == '*' || c == '&')
            .unwrap();
        let (rt, name) = if head.as_bytes()[cut] == b' ' {
            (head[..cut].to_string(), head[cut + 1..].to_string())
        } else {
            (head[..=cut].to_string(), head[cut + 1..].to_string())
        };
        let close = decl.rfind(')').unwrap();
        let params = &decl[p + 1..close];
        let (mut depth, mut cur, mut ps) = (0, String::new(), Vec::new());
        for c in params.chars() {
            match c {
                '(' => {
                    depth += 1;
                    cur.push(c)
                }
                ')' => {
                    depth -= 1;
                    cur.push(c)
                }
                ',' if depth == 0 => {
                    ps.push(cur.clone());
                    cur.clear()
                }
                _ => cur.push(c),
            }
        }
        if !cur.trim().is_empty() {
            ps.push(cur);
        }
        let mut sig = String::new();
        for pr in ps {
            let pr = pr.split('=').next().unwrap().trim().to_string();
            if pr == "void" || pr.is_empty() {
                continue;
            }
            // drop the parameter name (last identifier) unless the parameter is a bare type
            let t = match pr.rfind(|c: char| c == ' ' || c == '*' || c == '&') {
                Some(k) if pr.as_bytes()[k] == b' ' => pr[..k].to_string(),
                _ => pr.clone(),
            };
            let t = if t.trim_end().ends_with("const") {
                pr.clone()
            } else {
                t
            };
            let c = cls(&t, seen);
            sig.push(c);
        }
        seen_ret.insert(rt.clone());
        let rb = base(&rt).to_string();
        let ret = if name.starts_with("GetISteam") {
            'I'
        } else if rb == "CSteamID" || rb == "CGameID" {
            'S'
        } else if SRET.contains(&rb.as_str()) {
            'T'
        } else if SMALL.contains(&rb.as_str()) {
            'l'
        } else if rb == "char *" || rb == "char*" || rb == "const char *" {
            'c'
        } else if rb.contains('*') {
            'P'
        } else {
            cls(&rb, &mut BTreeSet::new())
        };
        ms.push(Method {
            name: name.clone(),
            flat: if flat.is_empty() { name } else { flat.clone() },
            sig,
            ret,
            dtor: false,
        });
        flat.clear();
    }
    ms
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        eprintln!("usage: steam-gen <out.rs> <sdk-dir>...");
        std::process::exit(2);
    }
    let dirs = &a[2..];
    let (mut seen, mut seen_ret) = (BTreeSet::new(), BTreeSet::new());
    let mut out = String::from(
        "// Generated from the public Steamworks SDK interface headers by the steam-gen tool; regenerate, do not edit.\nuse crate::steam_if::{Iface, M};\n\n",
    );
    let mut names = Vec::new();
    for (file, class) in CLASSES {
        let path = dirs
            .iter()
            .map(|d| format!("{d}/{file}.h"))
            .find(|p| std::path::Path::new(p).exists())
            .unwrap_or_else(|| panic!("{file}.h not in any directory"));
        let src = strip(&String::from_utf8_lossy(&std::fs::read(&path).unwrap()));
        let key = format!(
            "STEAM{}_INTERFACE_VERSION",
            class.trim_start_matches("ISteam").to_uppercase()
        );
        let at = src
            .find(&format!("#define {key}"))
            .unwrap_or_else(|| panic!("{key} in {path}"));
        let ver = src[at..].split('"').nth(1).unwrap().to_string();
        let ms = parse(class_body(&src, class), &mut seen, &mut seen_ret);
        // Itanium slots: declaration order, a destructor takes two. MSVC: overloads grouped at the
        // first one's position in reverse declaration order, a destructor takes one.
        let mut rows: Vec<(String, String, u16, String, char)> = Vec::new();
        let mut order: Vec<usize> = Vec::new(); // method index per MSVC position
        let mut done = vec![false; ms.len()];
        for i in 0..ms.len() {
            if done[i] {
                continue;
            }
            let grp: Vec<usize> = if ms[i].dtor {
                vec![i]
            } else {
                (i..ms.len())
                    .filter(|&j| !ms[j].dtor && ms[j].name == ms[i].name)
                    .collect()
            };
            for &j in grp.iter().rev() {
                order.push(j);
                done[j] = true;
            }
        }
        let mut msvc = vec![0u16; ms.len()];
        for (pos, &j) in order.iter().enumerate() {
            msvc[j] = pos as u16;
        }
        for (i, m) in ms.iter().enumerate() {
            if m.dtor {
                // complete-object destructor (never forwarded: ret 'x'), then the deleting one
                rows.push((m.name.clone(), m.flat.clone(), msvc[i], String::new(), 'x'));
                rows.push((
                    format!("{} (deleting)", m.name),
                    m.flat.clone(),
                    msvc[i],
                    String::new(),
                    'x',
                ));
            } else {
                rows.push((
                    m.name.clone(),
                    m.flat.clone(),
                    msvc[i],
                    m.sig.clone(),
                    m.ret,
                ));
            }
        }
        let id = class.to_uppercase();
        out.push_str(&format!(
            "pub static {id}: Iface = Iface {{\n    class: \"{class}\",\n    version: \"{ver}\",\n    methods: &[\n"
        ));
        for (i, (n, fl, ms, s, r)) in rows.iter().enumerate() {
            out.push_str(&format!(
                "        M {{\n            name: \"{n}\",\n            flat: \"{fl}\",\n            msvc: {ms},\n            sig: \"{s}\",\n            ret: '{r}',\n        }}, // {i}\n"
            ));
        }
        out.push_str("    ],\n};\n\n");
        eprintln!("{class:28} {ver:45} {} slots", rows.len());
        names.push(id);
    }
    out.push_str(&format!("pub static ALL: [&Iface; {}] = [\n", names.len()));
    for n in &names {
        out.push_str(&format!("    &{n},\n"));
    }
    out.push_str("];\n");
    std::fs::write(&a[1], out).unwrap();
    eprintln!("param types: {seen:?}");
    eprintln!("ret types: {seen_ret:?}");
}
