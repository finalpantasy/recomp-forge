//! Compiles generated modules for real: writes a throwaway crate and runs `cargo check` on it.
use recomp_hle::codegen::{gen_ipc, gen_stubs, Output};
use recomp_hle::imports::{Abi, Import, ImportSet};
use recomp_hle::ipc::Catalog;
use recomp_hle::sigs::Sigs;
use std::path::PathBuf;

fn imp(module: &str, name: &str, slot: u64, ab: Option<u32>, dem: Option<&str>) -> Import {
    Import {
        module: module.into(),
        name: Some(name.into()),
        ordinal: None,
        slot,
        arg_bytes: ab,
        demangled: dem.map(Into::into),
        base: name.into(),
    }
}

fn dump(root: &PathBuf, sub: &str, o: &Output) {
    let d = root.join("src").join(sub);
    std::fs::create_dir_all(&d).unwrap();
    for (n, c) in &o.files {
        let n = if n == "mod.rs" { "mod.rs" } else { n };
        std::fs::write(d.join(n), c).unwrap();
    }
}

#[test]
fn generated_code_compiles() {
    let root = PathBuf::from(std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into()))
        .join("hle-compile-check");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"hle-compile-check\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .unwrap();
    let w64 = ImportSet {
        abi: Abi::Win64,
        imports: vec![imp("kernel32", "CreateFileW", 0x1000, None, None), imp("kernel32", "GetLastError", 0x1008, None, None)],
    };
    let w32 = ImportSet {
        abi: Abi::X86,
        imports: vec![imp("user32", "_MessageBoxA@16", 0x2000, Some(16), None), imp("msvcrt", "malloc", 0x2004, None, None)],
    };
    let nx = ImportSet {
        abi: Abi::Aarch64,
        imports: vec![
            imp("nn::fs", "_ZN2nn2fs8MountRomEPKcPvm", 0x3000, None, Some("nn::fs::MountRom(char const*, void*, unsigned long)")),
            imp("nn::hid", "_ZN2nn3hid4PollEfb", 0x3008, None, Some("nn::hid::Poll(float, bool)")),
        ],
    };
    let s = Sigs::starter();
    dump(&root, "w64", &gen_stubs(&w64, &s));
    dump(&root, "w32", &gen_stubs(&w32, &s));
    dump(&root, "nx", &gen_stubs(&nx, &s));
    let cat = Catalog::parse(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/sigs/example-ipc.toml")).unwrap()).unwrap();
    dump(&root, "ipc", &gen_ipc(&cat));
    let lib = "#[path = \"w64/mod.rs\"] pub mod w64;\n#[path = \"w32/mod.rs\"] pub mod w32;\n#[path = \"nx/mod.rs\"] pub mod nx;\n#[path = \"ipc/mod.rs\"] pub mod ipc;\n";
    std::fs::write(root.join("src/lib.rs"), lib).unwrap();
    let out = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["check", "--offline", "--quiet"])
        .current_dir(&root)
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
