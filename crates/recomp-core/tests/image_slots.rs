//! Image import slots and PE exports on generated fixtures (clang from RECOMP_CLANG_DIR or PATH;
//! each test skips with a note when the tool is missing).

use recomp_core::{pe_exports, pe_import_slots, Image, SymbolKind};
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang_dir() -> Option<PathBuf> {
    let has = |d: &Path| d.join("clang.exe").exists() || d.join("clang").exists();
    if let Some(d) = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from) {
        return has(&d).then_some(d);
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find(|d| has(d))
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    let w = dir.join(format!("{name}.exe"));
    if w.exists() { w } else { dir.join(name) }
}

fn run(c: &mut Command) {
    let o = c.output().unwrap_or_else(|e| panic!("running {c:?}: {e}"));
    assert!(o.status.success(), "{c:?} failed:\n{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn pe_import_slots_and_exports() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); PE slot test skipped");
        return;
    };
    let mingw = exe(&cd, "x86_64-w64-mingw32-clang");
    if !mingw.exists() {
        eprintln!("NOTE: x86_64-w64-mingw32-clang not found; PE slot test skipped");
        return;
    }
    let out = std::env::temp_dir().join("recomp-core-test-pe");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("d.c"),
        "unsigned long __stdcall GetTickCount(void);\n\
         __declspec(dllexport) unsigned long ex_tick(void) { return GetTickCount(); }\n\
         __declspec(dllexport) int ex_two(void) { return 2; }\n",
    )
    .unwrap();
    std::fs::write(out.join("d.def"), "EXPORTS\nex_tick\nex_two\nfwd = kernel32.GetCurrentProcessId\n").unwrap();
    let dll = out.join("d.dll");
    run(Command::new(&mingw)
        .args(["-O1", "-shared", "-nostdlib", "-Wl,--entry=ex_two"])
        .arg(out.join("d.c"))
        .arg(out.join("d.def"))
        .arg("-o")
        .arg(&dll)
        .arg("-lkernel32"));
    let bytes = std::fs::read(&dll).unwrap();
    let img = Image::parse(&bytes).unwrap();

    // import slot: a real address inside a mapped section, and it matches pe_import_slots
    let imp = img.symbols.iter().find(|s| s.kind == SymbolKind::Import && s.name == "kernel32.dll!GetTickCount").expect("import");
    assert_ne!(imp.addr.0, 0);
    assert!(img.section_at(imp.addr).is_some(), "slot {:#x} is not in a section", imp.addr.0);
    let slots = pe_import_slots(&bytes);
    assert!(slots.iter().any(|(a, n)| *a == imp.addr && n == "kernel32.dll!GetTickCount"));
    // the import thunk in .text jumps through the slot: an `ff 25` / `ff 15` rel32 targets it
    let ex = img.symbols.iter().find(|s| s.name == "ex_tick" && s.kind == SymbolKind::Function).expect("ex_tick");
    let code = img.bytes_at(ex.addr); let base = ex.addr.0;
    let hit = (0..code.len().saturating_sub(5)).any(|i| {
        code[i] == 0xff && (code[i + 1] == 0x15 || code[i + 1] == 0x25) && {
            let rel = i32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap()) as i64;
            (base as i64 + i as i64 + 6 + rel) as u64 == imp.addr.0
        }
    });
    assert!(hit, "no jump or call through slot {:#x} in .text (ex_tick {:#x}, {} bytes, base {:#x}, first bytes {:02x?})", imp.addr.0, ex.addr.0, code.len(), img.base.0, &code[..code.len().min(48)]);

    // exports: names as Function symbols, forwarder flagged and not given a code address
    let ex2 = img.symbols.iter().find(|s| s.name == "ex_two" && s.kind == SymbolKind::Function).expect("ex_two");
    assert!(img.is_exec(ex2.addr));
    let list = pe_exports(&bytes);
    assert_eq!(list.len(), 3, "{list:?}");
    let fwd = list.iter().find(|e| e.name.as_deref() == Some("fwd")).expect("fwd export");
    assert_eq!(fwd.forwarder.as_deref(), Some("kernel32.GetCurrentProcessId"));
    assert!(list.iter().filter(|e| e.forwarder.is_none()).all(|e| e.addr.0 != 0));
    assert!(!img.symbols.iter().any(|s| s.name == "fwd"));
    // JSON stays readable: the forwarder field is omitted when absent
    let j = serde_json::to_string(&list[0]).unwrap();
    assert_eq!(j.contains("forwarder"), list[0].forwarder.is_some());
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn elf_import_got_slots() {
    let Some(cd) = clang_dir() else {
        eprintln!("NOTE: clang not found (set RECOMP_CLANG_DIR); ELF slot test skipped");
        return;
    };
    let out = std::env::temp_dir().join("recomp-core-test-elf");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("e.c"), "extern int ext_fn(int);\nint call_it(int x) { return ext_fn(x) + 1; }\n").unwrap();
    let so = out.join("e.so");
    run(Command::new(exe(&cd, "clang"))
        .args(["--target=aarch64-linux-gnu", "-O1", "-fPIC", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-shared", "-Wl,-z,notext"])
        .arg(out.join("e.c"))
        .arg("-o")
        .arg(&so));
    let img = Image::load(&so).unwrap();
    let imp = img.symbols.iter().find(|s| s.kind == SymbolKind::Import && s.name.ends_with("ext_fn")).expect("ext_fn import");
    assert_ne!(imp.addr.0, 0, "GOT slot address missing");
    assert!(img.section_at(imp.addr).is_some(), "slot {:#x} is not mapped", imp.addr.0);
    let _ = std::fs::remove_dir_all(&out);
}
