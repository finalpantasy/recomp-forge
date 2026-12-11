//! FunctionID: generated fixtures, hash/relation scoring, and a stripped-PE ground-truth run.
use object::write::{Object, Relocation, Symbol, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, RelocationEncoding, RelocationFlags, RelocationKind, SectionKind, SymbolFlags, SymbolKind, SymbolScope};
use recomp_core::{Addr, Arch, Image};
use recomp_sigs::fid::{self, Builder, FidDb, Library};
use std::path::{Path, PathBuf};
use std::process::Command;

fn lib() -> Library {
    Library { family: "fixture".into(), version: "1".into(), variant: String::new() }
}

// fn_a: 9 units, one call (field at CALL_AT). fn_b: 7 units.
const A: &[u8] = &[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0x47, 0x08, 0xE8, 0, 0, 0, 0, 0x83, 0xC0, 0x05, 0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3];
const CALL_AT: usize = 12;
const B: &[u8] = &[0x53, 0x89, 0xFB, 0x6B, 0xC3, 0x07, 0x35, 0x55, 0, 0, 0, 0x8D, 0x44, 0x58, 0x03, 0x5B, 0xC3];
const B_OFF: usize = 0x20;

fn layout() -> Vec<u8> {
    let mut code = A.to_vec();
    code.resize(B_OFF, 0xCC);
    code.extend(B);
    code
}

fn fixture_object() -> Vec<u8> {
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = obj.add_section(vec![], b".text".to_vec(), SectionKind::Text);
    obj.append_section_data(text, &layout(), 16);
    let mut sym = |name: &str, value: u64, size: u64| {
        obj.add_symbol(Symbol { name: name.as_bytes().to_vec(), value, size, kind: SymbolKind::Text, scope: SymbolScope::Linkage, weak: false, section: SymbolSection::Section(text), flags: SymbolFlags::None })
    };
    let a = sym("fx_outer", 0, A.len() as u64);
    let b = sym("fx_inner", B_OFF as u64, B.len() as u64);
    let _ = a;
    obj.add_relocation(
        text,
        Relocation { offset: CALL_AT as u64, symbol: b, addend: -4, flags: RelocationFlags::Generic { kind: RelocationKind::PltRelative, encoding: RelocationEncoding::X86Branch, size: 32 } },
    )
    .unwrap();
    obj.write().unwrap()
}

fn linked_image(base: u64) -> Image {
    let mut code = layout();
    let rel = (B_OFF as i64 - (CALL_AT as i64 + 4)) as i32;
    code[CALL_AT..CALL_AT + 4].copy_from_slice(&rel.to_le_bytes());
    Image::from_raw(Arch::X86_64, Addr(base), code)
}

fn fixture_db() -> FidDb {
    let mut b = Builder::new(Arch::X86_64, lib());
    b.add_file_bytes(&fixture_object()).unwrap();
    let (db, st) = b.finish();
    assert_eq!(st.hashed, 2, "{st:?}");
    assert_eq!(st.relations, 1, "{st:?}");
    db
}

#[test]
fn object_to_db_to_names_with_relations() {
    let db = fixture_db();
    let img = linked_image(0x1_4000_1000);
    let starts = [Addr(0x1_4000_1000), Addr(0x1_4000_1000 + B_OFF as u64)];
    let rep = fid::match_image(&[db.clone()], &img, &starts);
    let names: Vec<_> = rep.matches.iter().map(|m| (m.addr.0, m.name.as_str())).collect();
    assert_eq!(names, vec![(0x1_4000_1000, "fx_outer"), (0x1_4000_1000 + B_OFF as u64, "fx_inner")]);
    // Outer scores its own units (8, call excluded) plus the matching child's units (7) plus specifics.
    let outer = &rep.matches[0];
    assert!(outer.score >= 8.0 + 7.0, "score {}", outer.score);
    assert!(outer.evidence.contains("7 child units"), "{}", outer.evidence);
    let inner = &rep.matches[1];
    assert!(inner.evidence.contains("8 parent units"), "{}", inner.evidence);
    // The same code at another base address hashes the same.
    let rep2 = fid::match_image(&[db], &linked_image(0x40_0000), &[Addr(0x40_0000), Addr(0x40_0000 + B_OFF as u64)]);
    assert_eq!(rep2.matches.len(), 2);
}

#[test]
fn changed_constant_still_matches_but_scores_lower() {
    let db = fixture_db();
    let mut img = linked_image(0x1000);
    img.sections[0].data[B_OFF + 5] = 0x09; // imul by 9 instead of 7: full hash equal, specific differs
    // Alone fn_b has 7 units (< 14.6); its parent fn_a (8 units) lifts it over the threshold.
    let alone = fid::match_image(std::slice::from_ref(&db), &img, &[Addr(0x1000 + B_OFF as u64)]);
    assert!(alone.matches.is_empty());
    let rep = fid::match_image(&[db], &img, &[Addr(0x1000), Addr(0x1000 + B_OFF as u64)]);
    let m = rep.matches.iter().find(|m| m.name == "fx_inner").expect("inner named through its parent");
    assert!(m.evidence.contains("no specific"));
}

#[test]
fn unrelated_code_is_not_named() {
    let db = fixture_db();
    let mut img = linked_image(0x1000);
    img.sections[0].data[B_OFF + 1] = 0x89;
    img.sections[0].data[B_OFF + 2] = 0xF3; // different registers: full hash changes
    let rep = fid::match_image(&[db], &img, &[Addr(0x1000 + B_OFF as u64)]);
    assert!(rep.matches.is_empty());
}

#[test]
fn db_bytes_roundtrip_and_names_json_shape() {
    let db = fixture_db();
    let back = FidDb::from_bytes(&db.to_bytes()).unwrap();
    assert_eq!(back.funcs.len(), db.funcs.len());
    assert_eq!(back.superior, db.superior);
    assert_eq!(back.inferior, db.inferior);
    let img = linked_image(0x1000);
    let rep = fid::match_image(&[back], &img, &[Addr(0x1000), Addr(0x1000 + B_OFF as u64)]);
    let v = fid::names_json(&rep, Arch::X86_64, None, 0.5);
    assert_eq!(v["schema"], 1);
    assert_eq!(v["names"][0]["rule"], "signature");
    assert_eq!(v["names"][0]["ident"], "fx_outer");
    for k in ["functions", "unnamed_functions", "named", "share_of_unnamed", "by_rule", "loggers", "seconds_scan", "seconds_rules"] {
        assert!(v["stats"].get(k).is_some(), "stats.{k}");
    }
}

#[test]
fn ghidra_fidbf_reads_when_supplied() {
    // Point RECOMP_GHIDRA_FIDB at any .fidb/.fidbf (Ghidra ships some under Features/FunctionID/data).
    let Some(p) = std::env::var_os("RECOMP_GHIDRA_FIDB") else {
        eprintln!("SKIP: set RECOMP_GHIDRA_FIDB to a Ghidra FunctionID database");
        return;
    };
    let db = FidDb::load(PathBuf::from(p)).unwrap();
    assert!(db.funcs.len() > 1000, "{} functions", db.funcs.len());
    assert!(!db.libs.is_empty());
    assert!(!db.superior.is_empty() && !db.inferior.is_empty());
    assert!(db.funcs.iter().all(|f| !f.name.is_empty()));
}

// ---------------------------------------------------------------- stripped PE ground truth

fn tool(name: &str) -> Option<PathBuf> {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    if let Ok(d) = std::env::var("RECOMP_CLANG_DIR") {
        let p = Path::new(&d).join(&exe);
        if p.exists() {
            return Some(p);
        }
    }
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(&exe)).find(|p| p.exists())
}

const CPP: &str = r#"
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cstdio>
#include <sstream>
struct Rec { std::string k; int v; };
__attribute__((noinline)) int user_score(const std::vector<Rec>& r) { int s = 0; for (auto& x : r) s += x.v * 31 + (int)x.k.size(); return s; }
int main(int argc, char** argv) {
  std::map<std::string, int> m; std::vector<Rec> v; std::ostringstream os;
  for (int i = 0; i < argc + 5; i++) { std::string k = "key" + std::to_string(i * 7); m[k] = i; v.push_back({k, i}); }
  std::sort(v.begin(), v.end(), [](const Rec& a, const Rec& b) { return a.k < b.k; });
  for (auto& p : m) os << p.first << '=' << p.second << ';';
  std::printf("%s %d\n", os.str().c_str(), user_score(v));
  return 0;
}
"#;

#[test]
fn stripped_mingw_pe_names_match_symbols() {
    let Some(cxx) = tool("x86_64-w64-mingw32-clang++") else {
        eprintln!("SKIP: x86_64-w64-mingw32-clang++ not found (set RECOMP_CLANG_DIR or put llvm-mingw on PATH)");
        return;
    };
    let strip = tool("x86_64-w64-mingw32-strip").or_else(|| tool("llvm-strip"));
    let dir = std::env::temp_dir().join(format!("recomp-sigs-fid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.cpp"), CPP).unwrap();
    let o = Command::new(&cxx).current_dir(&dir).args(["-O2", "-static", "t.cpp", "-o", "t.exe"]).output().unwrap();
    if !o.status.success() {
        eprintln!("SKIP: cannot build with libc++ here: {}", String::from_utf8_lossy(&o.stderr));
        return;
    }
    let Some(strip) = strip else {
        eprintln!("SKIP: no strip tool");
        return;
    };
    std::fs::copy(dir.join("t.exe"), dir.join("s.exe")).unwrap();
    assert!(Command::new(strip).current_dir(&dir).arg("s.exe").status().unwrap().success());

    let mut b = Builder::new(Arch::X86_64, lib());
    for l in ["libc++.a", "libc++abi.a", "libunwind.a", "libmingw32.a", "libmingwex.a"] {
        let out = Command::new(&cxx).arg(format!("-print-file-name={l}")).output().unwrap();
        let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if p.is_absolute() && p.exists() {
            b.add_file_bytes(&std::fs::read(&p).unwrap()).unwrap();
        }
    }
    let (db, st) = b.finish();
    assert!(st.hashed > 500, "library functions hashed: {st:?}");

    let unstripped = Image::load(dir.join("t.exe")).unwrap();
    let stripped = Image::load(dir.join("s.exe")).unwrap();
    assert!(stripped.symbols.iter().all(|s| s.kind != recomp_core::SymbolKind::Function), "strip left function symbols");
    let truth = fid::truth_from_image(&unstripped);
    let starts: Vec<Addr> = truth.keys().map(|&a| Addr(a)).collect();
    let rep = fid::match_image(std::slice::from_ref(&db), &stripped, &starts);
    let s = fid::score_against(&rep, &truth, std::slice::from_ref(&db));
    eprintln!("stripped PE: {}", serde_json::to_string(&s).unwrap());
    assert!(s.emitted_confident >= 200, "{s:?}");
    assert!(s.precision_confident >= 0.95, "precision {:.3} {s:?}", s.precision_confident);
    assert!(s.recall_in_db >= 0.4, "recall {:.3} {s:?}", s.recall_in_db);
    let _ = std::fs::remove_dir_all(&dir);
}
