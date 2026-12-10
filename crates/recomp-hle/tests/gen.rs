use object::write::{Object, Symbol, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};
use recomp_hle::codegen::{gen_ipc, gen_stubs, Output};
use recomp_hle::imports::{parse_nx, parse_pe, Abi};
use recomp_hle::ipc::Catalog;
use recomp_hle::sigs::Sigs;

enum E {
    N(&'static str),
    O(u16),
}

/// Minimal hand-built PE with one section holding the import table at RVA 0x200.
fn build_pe(is64: bool, base: u64, dlls: &[(&str, Vec<E>)]) -> Vec<u8> {
    let ptr = if is64 { 8 } else { 4 };
    let mut d = vec![0u8; (dlls.len() + 1) * 20];
    let rva = |off: usize| 0x200u32 + off as u32;
    let mut ilt_off = Vec::new();
    for (_, es) in dlls {
        ilt_off.push((d.len(), d.len() + (es.len() + 1) * ptr));
        d.resize(d.len() + 2 * (es.len() + 1) * ptr, 0);
    }
    for (i, (dll, es)) in dlls.iter().enumerate() {
        let name_off = d.len();
        d.extend_from_slice(dll.as_bytes());
        d.push(0);
        let (ilt, iat) = ilt_off[i];
        for (j, e) in es.iter().enumerate() {
            let v: u64 = match e {
                E::O(o) => (1u64 << (ptr * 8 - 1)) | u64::from(*o),
                E::N(n) => {
                    if d.len() % 2 == 1 {
                        d.push(0);
                    }
                    let o = d.len();
                    d.extend_from_slice(&[0, 0]);
                    d.extend_from_slice(n.as_bytes());
                    d.push(0);
                    u64::from(rva(o))
                }
            };
            for at in [ilt + j * ptr, iat + j * ptr] {
                d[at..at + ptr].copy_from_slice(&v.to_le_bytes()[..ptr]);
            }
        }
        let b = i * 20;
        d[b..b + 4].copy_from_slice(&rva(ilt).to_le_bytes());
        d[b + 12..b + 16].copy_from_slice(&rva(name_off).to_le_bytes());
        d[b + 16..b + 20].copy_from_slice(&rva(iat).to_le_bytes());
    }
    while d.len() % 0x200 != 0 {
        d.push(0);
    }
    let mut f = vec![0u8; 0x40];
    f[0..2].copy_from_slice(b"MZ");
    f[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    f.extend_from_slice(b"PE\0\0");
    let opt_size: u16 = if is64 { 240 } else { 224 };
    f.extend_from_slice(&(if is64 { 0x8664u16 } else { 0x14cu16 }).to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&[0u8; 12]);
    f.extend_from_slice(&opt_size.to_le_bytes());
    f.extend_from_slice(&0x0102u16.to_le_bytes());
    let mut o = Vec::new();
    o.extend_from_slice(&(if is64 { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
    o.extend_from_slice(&[0u8; 2]);
    o.extend_from_slice(&[0u8; 12]); // code, init, uninit sizes
    o.extend_from_slice(&0u32.to_le_bytes()); // entry
    o.extend_from_slice(&0u32.to_le_bytes()); // base of code
    if is64 {
        o.extend_from_slice(&base.to_le_bytes());
    } else {
        o.extend_from_slice(&0u32.to_le_bytes()); // base of data
        o.extend_from_slice(&(base as u32).to_le_bytes());
    }
    o.extend_from_slice(&0x200u32.to_le_bytes()); // section align
    o.extend_from_slice(&0x200u32.to_le_bytes()); // file align
    o.extend_from_slice(&[0u8; 16]); // versions
    o.extend_from_slice(&(0x200 + d.len() as u32).to_le_bytes()); // image size
    o.extend_from_slice(&0x200u32.to_le_bytes()); // headers
    o.extend_from_slice(&0u32.to_le_bytes()); // checksum
    o.extend_from_slice(&3u16.to_le_bytes()); // subsystem
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&vec![0u8; ptr * 4]); // stack/heap
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&16u32.to_le_bytes());
    let mut dirs = vec![0u8; 128];
    dirs[8..12].copy_from_slice(&0x200u32.to_le_bytes());
    dirs[12..16].copy_from_slice(&(((dlls.len() + 1) * 20) as u32).to_le_bytes());
    o.extend_from_slice(&dirs);
    assert_eq!(o.len(), opt_size as usize);
    f.extend_from_slice(&o);
    let mut sh = [0u8; 40];
    sh[..6].copy_from_slice(b".idata");
    sh[8..12].copy_from_slice(&(d.len() as u32).to_le_bytes());
    sh[12..16].copy_from_slice(&0x200u32.to_le_bytes());
    sh[16..20].copy_from_slice(&(d.len() as u32).to_le_bytes());
    sh[20..24].copy_from_slice(&0x200u32.to_le_bytes());
    sh[36..40].copy_from_slice(&0xC000_0040u32.to_le_bytes());
    f.extend_from_slice(&sh);
    f.resize(0x200, 0);
    f.extend_from_slice(&d);
    f
}

fn file<'a>(o: &'a Output, name: &str) -> &'a str {
    &o.files.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no {name}")).1
}

fn parses(o: &Output) {
    for (n, t) in &o.files {
        syn::parse_file(t).unwrap_or_else(|e| panic!("{n}: {e}\n{t}"));
    }
}

#[test]
fn pe64_stubs() {
    let pe = build_pe(
        true,
        0x1_4000_0000,
        &[
            ("KERNEL32.dll", vec![E::N("CreateFileW"), E::N("GetLastError"), E::N("NoSigFunc")]),
            ("USER32.dll", vec![E::O(5)]),
        ],
    );
    let set = parse_pe(&pe).unwrap();
    assert_eq!(set.abi, Abi::Win64);
    assert_eq!(set.imports.len(), 4);
    assert_eq!(set.imports[0].module, "kernel32");
    assert_eq!(set.imports[0].slot, 0x1_4000_0000 + 0x200 + 92);
    assert_eq!(set.imports[1].slot, set.imports[0].slot + 8);
    assert_eq!(set.imports[3].ordinal, Some(5));
    let out = gen_stubs(&set, &Sigs::starter());
    parses(&out);
    let k = file(&out, "kernel32.rs");
    assert!(k.contains("pub fn kernel32_CreateFileW("));
    assert!(k.contains("cpu.gpr(x64::RCX)") && k.contains("cpu.gpr(x64::R9)"));
    assert!(k.contains("stack_u64(&*cpu, &*mem, x64::RSP, 40)"));
    assert!(k.contains("stack_u64(&*cpu, &*mem, x64::RSP, 56)"));
    assert!(k.contains("read_wstr(&*mem, a0)"));
    assert!(k.contains("pub fn kernel32_NoSigFunc(") && k.contains("ret_x64(cpu, mem)"));
    assert!(file(&out, "user32.rs").contains("pub fn user32_ord_5("));
    let m = file(&out, "mod.rs");
    assert!(m.contains("HLE_TABLE") && m.contains("kernel32::kernel32_CreateFileW") && m.contains("slot: 0x140000"));
    assert_eq!(gen_stubs(&set, &Sigs::starter()).files, out.files, "deterministic");
}

#[test]
fn pe32_stdcall_and_decorated() {
    let pe = build_pe(
        false,
        0x40_0000,
        &[("kernel32.dll", vec![E::N("CreateFileW")]), ("MSVCRT.dll", vec![E::N("malloc"), E::N("_Foo@12")])],
    );
    let set = parse_pe(&pe).unwrap();
    assert_eq!(set.abi, Abi::X86);
    assert_eq!(set.imports[0].slot, 0x40_0000 + 0x200 + 3 * 20 + 8);
    let foo = set.imports.iter().find(|i| i.base == "Foo").unwrap();
    assert_eq!(foo.arg_bytes, Some(12));
    let out = gen_stubs(&set, &Sigs::starter());
    parses(&out);
    let k = file(&out, "kernel32.rs");
    assert!(k.contains("x86_arg32(&*cpu, &*mem, 4)") && k.contains("x86_arg32(&*cpu, &*mem, 28)"));
    assert!(k.contains("ret_x86(cpu, mem, 28)"));
    let c = file(&out, "msvcrt.rs");
    assert!(c.contains("pub fn msvcrt_malloc(") && c.contains("ret_x86(cpu, mem, 0)"));
    assert!(c.contains("pub fn msvcrt_Foo(") && c.contains("ret_x86(cpu, mem, 12)"));
}

#[test]
fn nx_symbols_and_aarch64_args() {
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::Aarch64, Endianness::Little);
    for n in ["_ZN2nn2fs8MountRomEPKc", "_ZN2nn3hid4PollEv", "_ZN2nn2fs5CloseEi", "memcpy"] {
        obj.add_symbol(Symbol {
            name: n.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
    }
    let elf = obj.write().unwrap();
    let set = parse_nx(&elf).unwrap();
    assert_eq!(set.abi, Abi::Aarch64);
    let mods: Vec<_> = set.imports.iter().map(|i| (i.module.as_str(), i.base.as_str())).collect();
    assert!(mods.contains(&("nn::fs", "MountRom")) && mods.contains(&("nn::hid", "Poll")) && mods.contains(&("c", "memcpy")));
    let sigs = Sigs::parse(
        r#"["nn::fs".MountRom]
args = ["cstr","u64","f32","i32","i32","i32","i32","i32","i32","u32"]
ret = "u32"
"#,
    )
    .unwrap();
    let out = gen_stubs(&set, &sigs);
    parses(&out);
    let f = file(&out, "nn_fs.rs");
    assert!(f.contains("pub fn nn_fs_MountRom(") && f.contains("pub fn nn_fs_Close("));
    assert!(f.contains("read_cstr(&*mem, a0)") && f.contains("cpu.gpr(0)") && f.contains("cpu.gpr(1)"));
    assert!(f.contains("f32::from_bits((cpu.fpr(0)) as u32)"));
    assert!(f.contains("stack_u64(&*cpu, &*mem, a64::SP, 0)") && f.contains("ret_a64(cpu)"));
    assert!(file(&out, "nn_hid.rs").contains("pub fn nn_hid_Poll("));
    assert!(file(&out, "mod.rs").contains("pub mod nn_fs;"));
}

#[test]
fn ipc_catalog() {
    let cat = Catalog::parse(
        r#"
[service."demo:srv"]
[[service."demo:srv".command]]
id = 1
name = "SetThing"
in_raw = 8
[[service."demo:srv".command]]
id = 0
name = "GetThing"
out_raw = 4
buffers = ["out:data"]
out_handles = 1
"#,
    )
    .unwrap();
    let out = gen_ipc(&cat);
    parses(&out);
    let s = file(&out, "demo_srv.rs");
    assert!(s.contains("0 => cmd0_GetThing(req, resp),") && s.contains("1 => cmd1_SetThing(req, resp),"));
    assert!(s.contains("resp.raw = vec![0; 4];") && s.contains("UnknownCommand"));
    assert!(file(&out, "mod.rs").contains("SERVICES"));
    assert!(Catalog::parse("[service.a]\n[[service.a.command]]\nid=1\nname=\"x\"\nbuffers=[\"sideways\"]").is_err());
}

#[test]
fn prelude_and_sigs_parse() {
    syn::parse_file(recomp_hle::HLE_RT).unwrap();
    assert!(Sigs::starter().get("kernel32", "CreateFileW").is_some());
    assert!(Sigs::parse("[a.b]\nargs=[\"void\"]").is_err());
}

#[test]
fn template_return_type_is_not_a_namespace() {
    let (ns, base) = recomp_hle::imports::split_demangled("void nn::hid::Foo<int>(int)");
    assert_eq!((ns.as_str(), base.as_str()), ("nn::hid", "Foo<int>"));
}

#[test]
fn arg_kinds_from_demangled() {
    use recomp_hle::imports::arg_kinds;
    use recomp_hle::sigs::Ty::*;
    assert_eq!(arg_kinds("nn::fs::MountRom(char const*, void*, unsigned long)").unwrap(), vec![Cstr, Ptr, U64]);
    assert_eq!(arg_kinds("nn::hid::Poll(float, bool)").unwrap(), vec![F32, Bool]);
    assert_eq!(arg_kinds("nn::os::Foo::~Foo()").unwrap(), vec![Ptr]);
    assert_eq!(arg_kinds("nn::os::Foo::Get(int) const").unwrap(), vec![Ptr, I32]);
    assert_eq!(arg_kinds("nn::os::Init(void)").unwrap(), vec![]);
    assert!(arg_kinds("printf(char const*, ...)").is_none());
    assert!(arg_kinds("_start").is_none());
}
