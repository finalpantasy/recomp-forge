//! End-to-end on generated fixtures: tiny image, map, CFG, lifted C and boot logs.
use recomp_core::{Addr, Arch, Image, Perms, Section};
use recomp_triage::{crash, csrc, hang, logp, map::MapIndex, prog::ProgIndex, whereis, Ctx};
use serde_json::json;
use std::path::PathBuf;

const MAP: &str = "Address  Size     Align Out     In      Symbol\n\
00001000 00100000  4096 .text\n\
00001000 00000100    16         o/dispatch.o:(.text)\n\
00001000 00000000     0                 rf_dispatch\n\
00001100 00000400    16         o/unit_0001.o:(.text)\n\
00001100 00000000     0                 f_1000\n\
00001200 00000000     0                 f_1100\n\
00001300 00000000     0                 f_1180\n\
00101000 00000100  4096 .rdata\n";

fn image() -> Image {
    let mut code = vec![0xccu8; 0x200];
    // f_1000: push rbp; mov rbp,rsp; lea rdi,[rip+X]; mov rax,[rbx+8]; mov rcx,[rax+0x10]; pop rbp; ret
    let f: Vec<u8> = {
        let mut v = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x3d];
        v.extend(((0x3000i64 - 0x100b) as i32).to_le_bytes());
        v.extend([0x48, 0x8b, 0x43, 0x08, 0x48, 0x8b, 0x48, 0x10, 0x5d, 0xc3]);
        v
    };
    code[..f.len()].copy_from_slice(&f);
    // f_1100: call 0x1000; call 0x1180; ret
    let mut g = vec![0xe8];
    g.extend(((0x1000i64 - 0x1105) as i32).to_le_bytes());
    g.push(0xe8);
    g.extend(((0x1180i64 - 0x110a) as i32).to_le_bytes());
    g.push(0xc3);
    code[0x100..0x100 + g.len()].copy_from_slice(&g);
    code[0x180] = 0xc3; // plt stub
    let mut img = Image::from_raw(Arch::X86_64, Addr(0x1000), code);
    let mut s = b"[gfx] failed to initialize device!\0".to_vec();
    s.resize(0x100, 0);
    img.sections.push(Section { name: ".rodata".into(), vaddr: Addr(0x3000), size: 0x100, perms: Perms::R, data: s });
    img
}

fn program() -> ProgIndex {
    let blk = |s: u64, e: u64, edges: serde_json::Value| json!({"start": format!("0x{s:x}"), "end": format!("0x{e:x}"), "edges": edges});
    let j = json!({"schema": 1, "arch": "x86_64", "image_base": "0x0", "functions": [
        {"entry": "0x1000", "blocks": [blk(0x1000, 0x1015, json!([{"kind": "return"}]))]},
        {"entry": "0x1100", "blocks": [
            blk(0x1100, 0x1105, json!([{"kind": "call", "target": "0x1000"}])),
            blk(0x1105, 0x110a, json!([{"kind": "call", "target": "0x1180"}])),
            blk(0x110a, 0x110b, json!([{"kind": "return"}]))]},
        {"entry": "0x1180", "name": "gettimeofday@plt", "blocks": [blk(0x1180, 0x1181, json!([{"kind": "return"}]))]}
    ]});
    ProgIndex::from_json(j.to_string().as_bytes()).unwrap()
}

fn c_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("recomp-triage-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = "void f_1000(GuestRegsX64 *r, GuestMem *m) {\n  {\n    /* 1000: push rbp */\n    a;\n    b;\n    rf_st64(m, t2, t0);\n    /* 1001: mov rbp, rsp */\n    c;\n    d;\n    /* 1004: lea rdi, [rip+0x1ff5] */\n    e;\n    f;\n    /* 100b: mov rax, [rbx+8] */\n    g;\n    h;\n    uint64_t v = rf_ld64(m, x);\n    /* 100f: mov rcx, [rax+0x10] */\n    i;\n    j;\n    uint64_t w = rf_ld64(m, y);\n    /* 1013: pop rbp */\n    k;\n    l;\n    /* 1014: ret */\n    n;\n  }\n}\n";
    std::fs::write(d.join("unit_0001.c"), src).unwrap();
    d
}

fn ctx() -> Ctx {
    Ctx { map: Some(MapIndex::parse(MAP)), prog: Some(program()), img: Some(image()), c_dir: Some(c_dir()), ..Default::default() }
}

const LOG: &str = "image 0x400000\nrt: Stubbed: XRRQueryExtension\n\
STOP: host exception 0xc0000005 at rip 0x7ff800001170 (lifted.dll rva 0x1170), access 0 address 0x44e, rsp 0x10, pc-ish 0x0\n\
import calls so far: 100\nlast import calls (oldest first):\n  gettimeofday\n  gettimeofday\n  nanosleep\nmost called imports:\n      90 gettimeofday\n       6 strlen\n";

#[test]
fn crash_names_function_and_load() {
    let c = ctx();
    let r = crash::analyze(&c, &logp::parse(LOG), 5);
    let l = r.lifted.as_ref().unwrap();
    assert_eq!((l.symbol.as_str(), l.offset, l.guest_fn), ("f_1000", 0x70, Some(0x1000)));
    // 0x70 of 0x100 = 44% of 15 lines lands on the first load (0x100b) or second; both are loads
    let g = r.guest.as_ref().unwrap();
    assert!(g.addr == 0x100b || g.addr == 0x100f, "{:x}", g.addr);
    assert!(!g.exact);
    assert!(g.window.iter().any(|w| w.text.contains("rax+0x10")));
    assert_eq!(r.function.as_ref().unwrap().callers, vec!["f_1100".to_string()]);
    assert!(r.function.as_ref().unwrap().strings[0].contains("failed to initialize device"));
    assert_eq!(r.last_stub.as_deref(), Some("XRRQueryExtension"));
    let text = crash::render(&r);
    assert!(text.contains("f_1000") && text.contains(">>"), "{text}");
    assert!(text.lines().count() <= 24);
}

#[test]
fn exact_guest_rip_wins() {
    let c = ctx();
    let log = format!("{LOG}guest rip: 0x1013\n");
    let r = crash::analyze(&c, &logp::parse(&log), 2);
    let g = r.guest.unwrap();
    assert!(g.exact);
    assert_eq!(g.addr, 0x1013);
    assert_eq!(g.window.len(), 4);
}

#[test]
fn rip_outside_lifted_dll_names_bridge() {
    let c = ctx();
    let log = "STOP: host exception 0xc0000005 at rip 0x7ffac2458fe8 (lifted.dll rva 0x43588fe8), access 1 address 0x44e, rsp 0x1, pc-ish 0x0\nlast import calls (oldest first):\n  SteamInternal_ContextInit\n  recomp_bridge_steam_slot_2\nmost called imports:\n";
    let r = crash::analyze(&c, &logp::parse(log), 5);
    assert_eq!(r.host.region, "outside");
    assert!(r.host.module.as_deref().unwrap().contains("Steam"));
    assert!(r.lifted.is_none());
}

#[test]
fn hang_finds_dominant_import_and_caller() {
    let c = ctx();
    let r = hang::analyze(&c, &logp::parse(LOG));
    assert!(r.dominant.as_deref().unwrap().contains("gettimeofday"));
    assert_eq!(r.suspects[0].callers, vec!["f_1100".to_string()]);
}

#[test]
fn hang_names_function_printing_repeated_line() {
    let mut c = ctx();
    // make the format string start with the repeated prefix and reference it from f_1000
    let d = std::env::temp_dir().join(format!("recomp-triage-gl-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let gl = d.join("game.log.txt");
    let mut t = String::new();
    for i in 0..60 {
        t.push_str(&format!("00:00:01.000 : [gfx] failed {i}\n"));
    }
    std::fs::write(&gl, t).unwrap();
    c.game_log = Some(gl);
    let r = hang::analyze(&c, &logp::parse(LOG));
    assert_eq!(r.repeated_lines[0].count, 60);
    assert!(r.repeated_lines[0].strings_at.contains(&0x3000));
    assert_eq!(r.repeated_lines[0].functions, vec!["f_1000".to_string()]);
}

#[test]
fn where_reports_callers_callees_strings() {
    let c = ctx();
    let w = whereis::analyze(&c, "f_1100", 0);
    assert_eq!(w.callees, vec!["f_1000".to_string(), "gettimeofday@plt (f_1180)".to_string()]);
    let w = whereis::analyze(&c, "0x1005", 3);
    assert_eq!((w.entry, w.offset), (Some(0x1000), 5));
    assert_eq!(w.callers, vec!["f_1100".to_string()]);
    assert!(w.strings[0].contains("failed to initialize device"));
    assert_eq!(w.code.len(), 3);
    assert!(whereis::analyze(&c, "gettimeofday@plt", 0).entry == Some(0x1180));
}

#[test]
fn csrc_estimate_is_public() {
    assert!(csrc::parse_function("void f_1(a) {\n}\n", "f_1").unwrap().is_empty());
}

#[test]
fn names_label_unnamed_functions() {
    let mut c = ctx();
    let nf = recomp_names::NamesFile::from_json(
        &json!({"schema": 1, "tool": "t", "arch": "x86_64", "stats": {"functions": 3, "unnamed_functions": 2, "named": 1, "share_of_unnamed": 0.5, "by_rule": {}, "loggers": [], "seconds_scan": 0.0, "seconds_rules": 0.0},
            "names": [{"addr": "0x1000", "name": "Widget::vfunc_2", "ident": "Widget_vfunc_2", "confidence": 0.9, "rule": "vtable-slot", "evidence": "x"}]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(c.prog.as_mut().unwrap().apply_names(&nf), 1);
    let w = whereis::analyze(&c, "f_1100", 0);
    assert_eq!(w.callees[0], "Widget::vfunc_2 [vtable-slot 0.90] (f_1000)");
    let w = whereis::analyze(&c, "Widget::vfunc_2", 0);
    assert_eq!(w.entry, Some(0x1000));
    assert!(whereis::render(&w).contains("vtable-slot 0.90"));
}
