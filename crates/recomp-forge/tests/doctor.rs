//! Generated fixtures only: small PE and ELF images built here.

use recomp_forge::{doctor, tools, Options};

const CODE: u32 = 0x6000_0020;
const DATA: u32 = 0xC000_0040;
const RDATA: u32 = 0x4000_0040;

struct Sec {
    name: &'static str,
    data: Vec<u8>,
    chars: u32,
}

fn sec(name: &'static str, data: Vec<u8>, chars: u32) -> Sec {
    Sec { name, data, chars }
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn align(v: usize, a: usize) -> usize {
    (v + a - 1) / a * a
}

/// Import section bytes for `dlls` laid out at `rva`, plus the directory size.
fn import_section(rva: u32, dlls: &[(&str, &[&str])]) -> Vec<u8> {
    let mut buf = vec![0u8; (dlls.len() + 1) * 20];
    for (i, (dll, funcs)) in dlls.iter().enumerate() {
        let ilt_off = buf.len();
        buf.extend(vec![0u8; (funcs.len() + 1) * 8]);
        let iat_off = buf.len();
        buf.extend(vec![0u8; (funcs.len() + 1) * 8]);
        for (k, f) in funcs.iter().enumerate() {
            let hn = buf.len();
            buf.extend([0u8, 0]);
            buf.extend(f.as_bytes());
            buf.push(0);
            if buf.len() % 2 == 1 {
                buf.push(0);
            }
            put64(&mut buf, ilt_off + k * 8, rva as u64 + hn as u64);
            put64(&mut buf, iat_off + k * 8, rva as u64 + hn as u64);
        }
        let name_off = buf.len();
        buf.extend(dll.as_bytes());
        buf.push(0);
        let d = i * 20;
        put32(&mut buf, d, rva + ilt_off as u32);
        put32(&mut buf, d + 12, rva + name_off as u32);
        put32(&mut buf, d + 16, rva + iat_off as u32);
    }
    buf
}

/// A PE32+ x86-64 image. Entry point is the start of section 0. `com` sets the .NET directory.
fn build_pe(mut secs: Vec<Sec>, dlls: &[(&str, &[&str])], com_flags: Option<u32>) -> Vec<u8> {
    let import_rva = 0x1000 * (secs.len() as u32 + 1);
    let mut import_len = 0;
    if !dlls.is_empty() {
        let d = import_section(import_rva, dlls);
        import_len = d.len();
        secs.push(sec(".idata", d, RDATA));
    }
    // Put the COR header at the start of the last data section if asked.
    let mut com_rva = 0;
    if let Some(f) = com_flags {
        let mut h = vec![0u8; 72];
        put32(&mut h, 0, 72);
        put32(&mut h, 16, f);
        com_rva = 0x1000 * (secs.len() as u32 + 1);
        secs.push(sec(".cor", h, RDATA));
    }
    let hdr = 0x400;
    let mut out = vec![0u8; hdr];
    out[0] = b'M';
    out[1] = b'Z';
    put32(&mut out, 0x3c, 0x80);
    let pe = 0x80;
    out[pe..pe + 4].copy_from_slice(b"PE\0\0");
    put16(&mut out, pe + 4, 0x8664);
    put16(&mut out, pe + 6, secs.len() as u16);
    put16(&mut out, pe + 20, 240);
    put16(&mut out, pe + 22, 0x22);
    let opt = pe + 24;
    put16(&mut out, opt, 0x20b);
    put32(&mut out, opt + 16, 0x1000);
    put64(&mut out, opt + 24, 0x1_4000_0000);
    put32(&mut out, opt + 32, 0x1000);
    put32(&mut out, opt + 36, 0x200);
    put32(&mut out, opt + 56, 0x1000 * (secs.len() as u32 + 2));
    put32(&mut out, opt + 60, 0x400);
    put16(&mut out, opt + 68, 3);
    put32(&mut out, opt + 108, 16);
    if !dlls.is_empty() {
        put32(&mut out, opt + 112 + 8, import_rva);
        put32(&mut out, opt + 112 + 12, import_len as u32);
    }
    if com_flags.is_some() {
        put32(&mut out, opt + 112 + 14 * 8, com_rva);
        put32(&mut out, opt + 112 + 14 * 8 + 4, 72);
    }
    let table = opt + 240;
    let mut raw = hdr;
    for (i, s) in secs.iter().enumerate() {
        let o = table + i * 40;
        let n = s.name.as_bytes();
        out[o..o + n.len()].copy_from_slice(n);
        let rawsize = align(s.data.len(), 0x200);
        put32(&mut out, o + 8, s.data.len() as u32);
        put32(&mut out, o + 12, 0x1000 * (i as u32 + 1));
        put32(&mut out, o + 16, rawsize as u32);
        put32(&mut out, o + 20, raw as u32);
        put32(&mut out, o + 36, s.chars);
        let mut d = s.data.clone();
        d.resize(rawsize, 0);
        out.extend(d);
        raw += rawsize;
    }
    out
}

/// A deterministic noise buffer (xorshift): entropy near 8.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E3779B97F4A7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn text() -> Vec<u8> {
    // A repetitive, low-entropy stand-in for code.
    (0..4096u32).map(|i| [0x55u8, 0x48, 0x89, 0xE5, 0x90, 0xC3][(i % 6) as usize]).collect()
}

fn run(b: &[u8]) -> recomp_forge::Doctor {
    doctor(b, "fixture.bin", &Options { deep: false, no_rtti: true })
}

#[test]
fn plain_pe_is_partial_with_imports_summarized() {
    let pe = build_pe(
        vec![sec(".text", text(), CODE), sec(".data", b"steam_api64.dll\0fmodstudio.dll\0".to_vec(), DATA)],
        &[("D3D11.dll", &["D3D11CreateDevice"]), ("KERNEL32.dll", &["ExitProcess", "GetTickCount"])],
        None,
    );
    let d = run(&pe);
    assert_eq!(d.report.format, "pe32+");
    assert_eq!(d.report.arch, "x86_64");
    assert_eq!(d.report.imports.symbols, 3, "{:?}", d.report.imports);
    assert!(d.report.imports.libraries.contains(&"d3d11.dll".to_string()));
    assert!(d.report.graphics.contains(&"D3D11".to_string()));
    assert!(d.report.audio.contains(&"FMOD".to_string()));
    assert!(d.report.services.contains(&"Steamworks".to_string()));
    assert!(d.report.protections.is_empty(), "{:?}", d.report.protections);
    assert_eq!(d.plan.verdict, "recompile-pe");
    assert_eq!(d.plan.status, "partial");
    assert!(d.plan.steps.iter().any(|s| s.cmd.starts_with("recomp-cfg fixture.bin")));
}

#[test]
fn fake_bind_section_is_protected() {
    let pe = build_pe(vec![sec(".text", text(), CODE), sec(".bind", noise(4096), CODE)], &[], None);
    let d = run(&pe);
    let p = d.report.protections.iter().find(|p| p.kind.starts_with("SteamStub")).expect("steamstub flagged");
    assert_eq!(p.confidence, "certain");
    assert_eq!(d.plan.status, "out-of-scope");
    assert!(d.plan.warnings[0].contains("protected"), "{:?}", d.plan.warnings);
    assert!(d.plan.warnings[0].contains("unprotected build"));
}

#[test]
fn upx_layout_is_packed() {
    let pe = build_pe(vec![sec("UPX0", Vec::new(), 0xE000_0080), sec("UPX1", noise(8192), 0xE000_0040)], &[], None);
    let d = run(&pe);
    assert!(d.report.protections.iter().any(|p| p.kind == "UPX" && p.confidence == "certain"));
    assert_eq!(d.plan.status, "out-of-scope");
}

#[test]
fn big_noise_code_is_a_suspect_not_a_verdict() {
    let pe = build_pe(vec![sec(".text", noise(3 << 20), CODE), sec(".data", vec![1; 64], DATA)], &[], None);
    let d = run(&pe);
    let p = d.report.protections.iter().find(|p| p.kind.contains("Denuvo")).expect("entropy sign");
    assert_eq!(p.confidence, "suspect");
    // Suspects warn but do not flip the status.
    assert_ne!(d.plan.status, "out-of-scope");
    assert!(d.plan.warnings.iter().any(|w| w.contains("possible packing")));
}

#[test]
fn il_only_dotnet_is_not_a_target() {
    let pe = build_pe(vec![sec(".text", text(), CODE)], &[("mscoree.dll", &["_CorExeMain"])], Some(1));
    let d = run(&pe);
    assert_eq!(d.report.managed.as_deref(), Some("IL-only"));
    assert_eq!(d.plan.verdict, "managed");
    assert_eq!(d.plan.status, "not-a-target");
    assert!(d.plan.steps.is_empty());
}

#[test]
fn mixed_mode_is_flagged_but_native() {
    let pe = build_pe(vec![sec(".text", text(), CODE)], &[("mscoree.dll", &["_CorDllMain"])], Some(0));
    let d = run(&pe);
    assert!(d.report.managed.as_deref().unwrap().starts_with("mixed"));
    assert_eq!(d.plan.verdict, "recompile-pe");
    assert!(d.plan.warnings.iter().any(|w| w.contains("mixed-mode")));
}

fn build_elf(code: &[u8], comment: &str, extra: &[u8]) -> Vec<u8> {
    // ELF64 x86-64 ET_DYN with .text, .comment, .shstrtab and no program headers.
    let shstr = b"\0.text\0.comment\0.shstrtab\0";
    let mut out = vec![0u8; 64];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    put16(&mut out, 16, 3);
    put16(&mut out, 18, 62);
    put32(&mut out, 20, 1);
    put64(&mut out, 24, 0x1000);
    put16(&mut out, 52, 64);
    put16(&mut out, 58, 64);
    put16(&mut out, 60, 4);
    put16(&mut out, 62, 3);
    let text_off = out.len();
    out.extend(code);
    let comment_off = out.len();
    out.extend(comment.as_bytes());
    out.push(0);
    let str_off = out.len();
    out.extend(shstr);
    out.extend(extra);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let sh = out.len();
    put64(&mut out, 40, sh as u64);
    let mut hdrs = vec![0u8; 64 * 4];
    let mut set = |i: usize, name: u32, ty: u32, flags: u64, addr: u64, off: usize, size: usize| {
        let o = i * 64;
        put32(&mut hdrs, o, name);
        put32(&mut hdrs, o + 4, ty);
        put64(&mut hdrs, o + 8, flags);
        put64(&mut hdrs, o + 16, addr);
        put64(&mut hdrs, o + 24, off as u64);
        put64(&mut hdrs, o + 32, size as u64);
        put64(&mut hdrs, o + 48, 1);
    };
    set(1, 1, 1, 6, 0x1000, text_off, code.len());
    set(2, 7, 1, 0, 0, comment_off, comment.len() + 1);
    set(3, 16, 3, 0, 0, str_off, shstr.len());
    out.extend(hdrs);
    out
}

#[test]
fn elf64_gcc_is_the_linux_pipeline() {
    let elf = build_elf(&text(), "GCC: (GNU) 12.2.0", &[]);
    let d = run(&elf);
    assert_eq!(d.report.format, "elf64");
    assert_eq!(d.report.arch, "x86_64");
    assert!(d.report.compiler.iter().any(|c| c.starts_with("GCC")), "{:?}", d.report.compiler);
    assert!(d.report.symbols.stripped);
    assert_eq!(d.plan.verdict, "recompile-linux");
    assert_eq!(d.plan.status, "ready");
    assert!(d.plan.steps.iter().any(|s| s.cmd.starts_with("recomp-boot-linux")));
    assert!(d.plan.steps.iter().any(|s| s.cmd.starts_with("recomp-clift build")));
}

#[test]
fn elf_with_upx_marker_is_protected() {
    let elf = build_elf(&text(), "GCC: (GNU) 12.2.0", b"UPX!\x0d\x16");
    let d = run(&elf);
    assert!(d.report.protections.iter().any(|p| p.kind == "UPX"));
    assert_eq!(d.plan.status, "out-of-scope");
}

#[test]
fn switch_and_raw_inputs() {
    let mut nso = vec![0u8; 0x100];
    nso[..4].copy_from_slice(b"NSO0");
    let d = run(&nso);
    assert_eq!(d.report.format, "nso");
    assert_eq!(d.plan.verdict, "recompile-switch");
    assert!(d.plan.steps[0].cmd.starts_with("recomp-nx info"));

    let mut nro = vec![0u8; 0x100];
    nro[0x10..0x14].copy_from_slice(b"NRO0");
    assert_eq!(run(&nro).report.format, "nro");

    let mut pfs = vec![0u8; 0x100];
    pfs[..4].copy_from_slice(b"PFS0");
    assert_eq!(run(&pfs).plan.verdict, "switch-container");

    let raw = run(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(raw.report.format, "raw");
    assert_eq!(raw.plan.verdict, "raw");
}

#[test]
fn json_has_report_and_plan() {
    let d = run(&build_elf(&text(), "GCC: (GNU) 12.2.0", &[]));
    let v: serde_json::Value = serde_json::to_value(&d).unwrap();
    assert_eq!(v["report"]["format"], "elf64");
    assert_eq!(v["plan"]["verdict"], "recompile-linux");
}

#[test]
fn catalog_matches_crates_and_docs() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Every crate in the workspace has a catalog row (the front door itself included).
    for e in std::fs::read_dir(root.join("crates")).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        assert!(tools::find(&name).is_some(), "crate {name} is missing from the tool table");
    }
    // Every catalog row is mentioned in the guide.
    let guide = std::fs::read_to_string(root.join("docs/choose-a-tool.md")).expect("docs/choose-a-tool.md");
    for t in tools::TOOLS {
        assert!(guide.contains(t.name), "docs/choose-a-tool.md never mentions {}", t.name);
    }
}
