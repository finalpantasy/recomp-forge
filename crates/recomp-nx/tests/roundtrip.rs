use object::{Object, ObjectSymbol};
use recomp_core::{Addr, Arch, Image};
use recomp_nx::elf::{to_elf, ElfOptions, DEFAULT_BASE, IMPORT_MARKER};
use recomp_nx::module::{Kind, LoadOpts, Module};
use recomp_nx::{containers, nca, testgen};

fn nso_mem(seed: u64) -> Vec<u8> {
    testgen::build_mem(seed, 0x100)
}

#[test]
fn nso_all_compression_modes() {
    for compress in [0u32, 7, 1, 2, 4, 5] {
        let f = testgen::build_nso(42, compress, true, 0);
        let m = Module::from_bytes(&f, LoadOpts::default()).unwrap();
        assert_eq!(m.kind, Kind::Nso);
        assert_eq!(m.mem(), nso_mem(42), "compress mask {compress}");
        assert_eq!(m.bss_size, testgen::BSS_SIZE);
        assert_eq!(m.mod0_off, Some(0x100));
        assert_eq!(m.dynamic, Some((0x2000, 128)));
        assert_eq!(m.eh_frame_hdr, Some((0x1600, 0x20)));
        assert_eq!(m.dynsym, Some((0x1200, 96)));
        assert!(m.warnings.is_empty(), "{:?}", m.warnings);
        let s = m.symbols();
        assert_eq!(s.len(), 3);
        assert!(s[0].imported && s[0].name == "imp_a");
        assert!(s[1].imported && s[1].name == "imp_b");
        assert!(s[2].exported && s[2].name == testgen::EXPORT_NAME && s[2].value == testgen::EXPORT_VALUE);
        assert_eq!(m.relocs().len(), 3);
    }
}

#[test]
fn nso_hash_mismatch_and_unknown_flags() {
    let mut f = testgen::build_nso(1, 0, true, 0);
    f[0x100 + 5] ^= 0xFF; // corrupt text
    assert!(Module::from_bytes(&f, LoadOpts::default()).is_err());
    let m = Module::from_bytes(&f, LoadOpts { verify: false }).unwrap();
    assert!(m.warnings.iter().any(|w| w.contains("SHA-256")));
    let g = testgen::build_nso(1, 3, false, 0x8000_0000);
    let m = Module::from_bytes(&g, LoadOpts::default()).unwrap();
    assert!(m.warnings.iter().any(|w| w.contains("unknown NSO flag")));
}

#[test]
fn nro_with_assets() {
    let f = testgen::build_nro(9, true);
    let m = Module::from_bytes(&f, LoadOpts::default()).unwrap();
    assert_eq!(m.kind, Kind::Nro);
    assert_eq!(m.mod0_off, Some(0x80));
    assert_eq!(m.assets.len(), 2);
    assert_eq!(&f[m.assets[0].1 as usize..][..8], b"ICON0000");
    assert_eq!(m.symbols().len(), 3);
    assert_eq!(m.dynamic.unwrap().0, 0x2000);
}

#[test]
fn elf_roundtrip_via_image_load() {
    for (name, f) in [("nso", testgen::build_nso(5, 7, true, 0)), ("nro", testgen::build_nro(5, false))] {
        let m = Module::from_bytes(&f, LoadOpts::default()).unwrap();
        let mem = m.mem();
        let r = to_elf(&m, &ElfOptions { base: DEFAULT_BASE, apply_relocs: true }).unwrap();
        assert_eq!((r.relocs_applied, r.relocs_skipped), (3, 0));
        let dir = std::env::temp_dir().join(format!("recomp-nx-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.elf");
        std::fs::write(&p, &r.bytes).unwrap();
        let img = Image::load(&p).unwrap();
        assert_eq!(img.arch, Arch::Aarch64);
        assert_eq!(img.entry, Addr(DEFAULT_BASE));
        let text = Addr(DEFAULT_BASE);
        assert!(img.is_exec(text) && img.is_exec(Addr(DEFAULT_BASE + 0xfff)));
        assert!(!img.is_exec(Addr(DEFAULT_BASE + 0x1000)));
        assert_eq!(img.read(text, 0x1000).unwrap(), &mem[..0x1000]);
        // rodata outside the patched dynsym matches
        assert_eq!(img.read(Addr(DEFAULT_BASE + 0x1000), 0x100).unwrap(), &mem[0x1000..0x1100]);
        // relocations applied
        assert_eq!(img.read_u64(Addr(DEFAULT_BASE + testgen::SLOT_REL1 as u64)), Some(DEFAULT_BASE + 0x40));
        assert_eq!(img.read_u64(Addr(DEFAULT_BASE + testgen::SLOT_REL2 as u64)), Some(DEFAULT_BASE + 0x1000));
        assert_eq!(img.read_u64(Addr(DEFAULT_BASE + testgen::SLOT_GLOB as u64)), Some(IMPORT_MARKER | 1));
        // bss present and writable
        let bss = img.sections.iter().find(|s| s.name == ".bss").unwrap();
        assert_eq!((bss.vaddr, bss.size, bss.perms.w), (Addr(DEFAULT_BASE + 0x3000), 0x2000, true));
        // the exported function survives as a symbol
        let sym = img.symbols.iter().find(|s| s.name == testgen::EXPORT_NAME).unwrap();
        assert_eq!((sym.addr, sym.size), (Addr(DEFAULT_BASE + testgen::EXPORT_VALUE), 8));
        // imports survive in .dynsym (checked with the object crate)
        let obj = object::File::parse(&r.bytes[..]).unwrap();
        let dynsyms: Vec<_> = obj.dynamic_symbols().filter_map(|s| Some((s.name().ok()?.to_string(), s.is_undefined()))).collect();
        assert!(dynsyms.contains(&("imp_a".into(), true)) && dynsyms.contains(&("imp_b".into(), true)));
        assert!(dynsyms.contains(&(testgen::EXPORT_NAME.into(), false)));
        // section names present
        for n in [".text", ".rodata", ".data", ".bss", ".dynamic", ".dynsym", ".dynstr", ".rela.dyn", ".eh_frame_hdr"] {
            assert!(img.sections.iter().any(|s| s.name == n) || n == ".dynsym" || n == ".dynstr", "{n} missing");
        }
        // sections do not overlap
        let mut v: Vec<_> = img.sections.iter().map(|s| (s.vaddr.0, s.vaddr.0 + s.size)).collect();
        v.sort();
        assert!(v.windows(2).all(|w| w[0].1 <= w[1].0), "{v:x?}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn elf_without_relocs_keeps_slots_and_other_base() {
    let m = Module::from_bytes(&testgen::build_nso(5, 0, false, 0), LoadOpts::default()).unwrap();
    let r = to_elf(&m, &ElfOptions { base: 0x8000_0000, apply_relocs: false }).unwrap();
    let img = Image::parse(&r.bytes).unwrap();
    assert_eq!(img.entry, Addr(0x8000_0000));
    assert_eq!(img.read_u64(Addr(0x8000_0000 + testgen::SLOT_REL1 as u64)), Some(0));
}

#[test]
fn pfs0_and_hfs0() {
    let ents: [(&str, &[u8]); 3] = [("a.nca", b"hello"), ("b.tik", b""), ("c.cnmt.nca", &[7u8; 1000])];
    for (b, kind) in [(testgen::build_pfs0(&ents), containers::ContainerKind::Pfs0), (testgen::build_hfs0(&ents), containers::ContainerKind::Hfs0)] {
        let c = containers::parse(&b).unwrap();
        assert_eq!(c.kind, kind);
        assert_eq!(c.entries.len(), 3);
        for (e, (n, d)) in c.entries.iter().zip(&ents) {
            assert_eq!(&e.name, n);
            assert_eq!(c.data(&b, e), *d);
        }
        let dir = std::env::temp_dir().join(format!("recomp-nx-ext-{kind:?}-{}", std::process::id()));
        let out = containers::extract(&b, &dir, &["c.cnmt.nca".to_string()]).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(std::fs::read(&out[0]).unwrap(), vec![7u8; 1000]);
        std::fs::remove_dir_all(&dir).ok();
    }
    // path traversal refused, truncation refused
    let bad = testgen::build_pfs0(&[("../x", b"1")]);
    assert!(containers::extract(&bad, &std::env::temp_dir().join("recomp-nx-bad"), &[]).is_err());
    let b = testgen::build_pfs0(&ents);
    assert!(containers::parse(&b[..b.len() - 1]).is_err());
}

#[test]
fn nca_header_with_random_key() {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let h = testgen::build_nca_header(&key);
    let text = format!("# comment\nheader_key = {}\n", recomp_nx::hex(&key));
    let keys = nca::parse_keys(&text);
    let info = nca::parse_header(&h, nca::header_key_from(&keys).unwrap()).unwrap();
    assert_eq!(info.magic, "NCA3");
    assert_eq!(info.program_id, "0100000000001234");
    assert_eq!(info.sections.len(), 1);
    let s = &info.sections[0];
    assert_eq!((s.offset, s.size, s.encryption_type, s.hash_type), (0xC00, 0x20 * 0x200, 3, 3));
    key[0] ^= 1;
    assert!(nca::parse_header(&h, &key).is_err());
}
