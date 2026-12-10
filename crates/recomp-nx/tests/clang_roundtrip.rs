//! Real compiler output: C -> AArch64 ELF (clang) -> NSO (from-elf) -> ELF (to-elf) -> compare.
//! Skipped with a printed note when clang is not installed.

use object::{Object, ObjectSection, ObjectSymbol, SectionFlags, SectionKind};
use recomp_core::{Addr, Image};
use recomp_nx::elf::{to_elf, ElfOptions, DEFAULT_BASE, IMPORT_MARKER};
use recomp_nx::fromelf::{build_nso, FromElfOpts};
use recomp_nx::module::{LoadOpts, Module};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const CLANG: &str = "A:/dev/toolchains/llvm-mingw/bin/clang.exe";
const B: u64 = DEFAULT_BASE;

const SRC: &str = r#"
extern int ext_log(int);
static int sq(int x) { return x * x; }
int add3(int a, int b, int c) { return a + b + c; }
int mul2(int a) { return a * 2; }
int neg(int a) { return -a; }
int call_ext(int v) { return ext_log(v) + sq(v); }
int (*const fn_table[])(int) = { mul2, call_ext, neg };
int (*cb)(int) = call_ext;
void *ext_ptr = (void *)ext_log;
int counter = 5;
int zeros[64];
const char msg[] = "hello nx";
int use_all(int i) { return fn_table[i % 3](counter) + add3(1, 2, 3) + zeros[i & 63] + msg[0]; }
"#;

fn span(img: &Image, a: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < len {
        let b = img.bytes_at(Addr(a + out.len() as u64));
        assert!(!b.is_empty(), "no data at {:#x}", a + out.len() as u64);
        let n = b.len().min(len - out.len());
        out.extend_from_slice(&b[..n]);
    }
    out
}

fn check(orig: &[u8], newelf: &[u8]) {
    let o = object::File::parse(orig).unwrap();
    let img = Image::parse(newelf).unwrap();
    let dynsyms: Vec<_> = o.dynamic_symbols().collect();

    // Expected value of every dynamic relocation slot at base B.
    let mut patches: BTreeMap<u64, u64> = BTreeMap::new();
    for name in [".rela.dyn", ".rela.plt"] {
        let Some(s) = o.section_by_name(name) else { continue };
        for c in s.data().unwrap().chunks_exact(24) {
            let off = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let info = u64::from_le_bytes(c[8..16].try_into().unwrap());
            let add = u64::from_le_bytes(c[16..24].try_into().unwrap());
            let (ty, si) = (info as u32, (info >> 32) as usize);
            let sym = dynsyms.iter().find(|d| d.index().0 == si);
            let v = match (ty, sym) {
                (1027, _) => B + add,
                (257, None) => B + add,
                (257 | 1025 | 1026, Some(s)) if s.is_undefined() => IMPORT_MARKER | si as u64,
                (257 | 1025 | 1026, Some(s)) => B + s.address() + add,
                other => panic!("unhandled relocation {other:?}"),
            };
            patches.insert(off, v);
        }
    }
    assert!(patches.len() >= 4, "expected relocations, got {}", patches.len());

    let mut compared = 0;
    for s in o.sections() {
        let SectionFlags::Elf { sh_flags } = s.flags() else { continue };
        if sh_flags & 2 == 0 || s.address() == 0 && s.size() == 0 {
            continue;
        }
        let (addr, size) = (s.address(), s.size() as usize);
        if matches!(s.kind(), SectionKind::UninitializedData | SectionKind::UninitializedTls) {
            // zero-fill: every byte reads as zero or lies in the new .bss
            let bss = img.sections.iter().find(|x| x.name == ".bss");
            for a in addr..addr + size as u64 {
                let inb = bss.is_some_and(|b| b.contains(Addr(B + a)));
                assert!(inb || img.bytes_at(Addr(B + a)).first() == Some(&0), "orig .bss byte {a:#x} not zero");
            }
            continue;
        }
        if s.name().unwrap() == ".dynsym" {
            continue; // values are rebased, checked as symbols below
        }
        let mut want = s.data().unwrap().to_vec();
        for (&slot, &v) in patches.range(addr..addr + size as u64) {
            let i = (slot - addr) as usize;
            want[i..i + 8].copy_from_slice(&v.to_le_bytes());
        }
        assert_eq!(span(&img, B + addr, size), want, "section {} differs", s.name().unwrap());
        compared += 1;
    }
    assert!(compared >= 5, "only {compared} sections compared");

    // Symbols: same names, rebased addresses, same sizes.
    let mut n = 0;
    for s in dynsyms.iter().filter(|s| !s.is_undefined() && s.address() != 0 && !s.name().unwrap().is_empty()) {
        let name = s.name().unwrap();
        let hit = img.symbols.iter().any(|x| x.name == name && x.addr.0 == B + s.address() && x.size == s.size());
        assert!(hit, "symbol {name} missing or moved");
        n += 1;
    }
    assert!(n >= 8, "only {n} symbols checked");
    for name in ["ext_log"] {
        assert!(o.dynamic_symbols().any(|s| s.name() == Ok(name) && s.is_undefined()));
    }

    // Independent of the original: the pointer table holds the rebased function addresses.
    let addr = |n: &str| img.symbols.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("no symbol {n}")).addr;
    let t = addr("fn_table");
    for (i, f) in ["mul2", "call_ext", "neg"].iter().enumerate() {
        assert_eq!(img.read_u64(Addr(t.0 + 8 * i as u64)), Some(addr(f).0), "fn_table[{i}]");
    }
    assert_eq!(img.read_u64(addr("cb")), Some(addr("call_ext").0));
    let ep = img.read_u64(addr("ext_ptr")).unwrap();
    assert_eq!(ep & 0xFFFF_0000_0000_0000, IMPORT_MARKER, "ext_ptr should carry the import marker, got {ep:#x}");
}

#[test]
fn clang_elf_nso_elf_roundtrip() {
    if !Path::new(CLANG).exists() {
        eprintln!("SKIP clang_elf_nso_elf_roundtrip: {CLANG} not found");
        return;
    }
    let dir = std::env::temp_dir().join(format!("recomp-nx-clang-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, elf) = (dir.join("t.c"), dir.join("t.elf"));
    std::fs::write(&c, SRC).unwrap();
    let out = Command::new(CLANG)
        .args(["--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", "-Wl,-z,max-page-size=4096", "-o"])
        .arg(&elf)
        .arg(&c)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang failed: {}", String::from_utf8_lossy(&out.stderr));
    let orig = std::fs::read(&elf).unwrap();

    // Library path, uncompressed.
    let nso = build_nso(&orig, &FromElfOpts { compress: false }).unwrap();
    let m = Module::from_bytes(&nso, LoadOpts::default()).unwrap();
    assert!(m.warnings.is_empty(), "{:?}", m.warnings);
    let r = to_elf(&m, &ElfOptions { base: B, apply_relocs: true }).unwrap();
    assert!(r.relocs_applied >= 4 && r.relocs_skipped == 0, "applied {} skipped {}", r.relocs_applied, r.relocs_skipped);
    check(&orig, &r.bytes);

    // CLI path, compressed.
    let (nso2, back) = (dir.join("t.nso"), dir.join("back.elf"));
    let exe = env!("CARGO_BIN_EXE_recomp-nx");
    let st = Command::new(exe).arg("from-elf").arg(&elf).arg("-o").arg(&nso2).arg("--compress").status().unwrap();
    assert!(st.success());
    let st = Command::new(exe).arg("to-elf").arg(&nso2).arg("-o").arg(&back).arg("--apply-relocs").status().unwrap();
    assert!(st.success());
    assert!(std::fs::metadata(&nso2).unwrap().len() < nso.len() as u64, "compressed NSO should be smaller");
    check(&orig, &std::fs::read(&back).unwrap());
    std::fs::remove_dir_all(&dir).ok();
}
