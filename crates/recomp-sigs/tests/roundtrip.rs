//! Generate -> link -> match round trips on objects written by `object::write`.

use object::write::{Object, Relocation, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationEncoding, RelocationFlags, RelocationKind, SectionKind,
    SymbolFlags, SymbolKind, SymbolScope,
};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use recomp_core::{Addr, Arch, Function, Image, Program};
use recomp_sigs::{apply_to_program, gen_file_bytes, match_image, Db, GenOptions, GenStats, RefKind};
use std::collections::HashMap;

struct F {
    name: String,
    body: Vec<u8>,
    /// (offset in body, target symbol, ELF r_type; ignored for x86)
    relocs: Vec<(usize, String, u32)>,
}

// ---------- x86-64 ----------

fn x64_func(rng: &mut StdRng, name: &str, calls: &[&str], datas: &[&str]) -> F {
    let mut b = vec![0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20];
    let mut relocs = Vec::new();
    for _ in 0..6 {
        b.push(0xB8); // mov eax, imm32
        b.extend_from_slice(&rng.gen::<u32>().to_le_bytes());
        b.extend_from_slice(&[0x48, 0x8B, 0x45, rng.gen()]); // mov rax,[rbp+d8]
    }
    for c in calls {
        b.push(0xE8);
        relocs.push((b.len(), c.to_string(), 0));
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&[0x89, 0xC1]);
    }
    for d in datas {
        b.extend_from_slice(&[0x48, 0x8D, 0x05]); // lea rax,[rip+disp32]
        relocs.push((b.len(), d.to_string(), 0));
        b.extend_from_slice(&[0; 4]);
    }
    b.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3]);
    F { name: name.into(), body: b, relocs }
}

fn write_obj(fmt: BinaryFormat, arch: Architecture, funcs: &[F], align: u64, elf_flags: bool) -> Vec<u8> {
    let mut obj = Object::new(fmt, arch, Endianness::Little);
    let text = obj.add_section(vec![], b".text".to_vec(), SectionKind::Text);
    let mut ids = HashMap::new();
    let mut offs = Vec::new();
    for f in funcs {
        let off = obj.append_section_data(text, &f.body, align);
        offs.push(off);
        let id = obj.add_symbol(Symbol {
            name: f.name.clone().into_bytes(),
            value: off,
            size: f.body.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        ids.insert(f.name.clone(), id);
    }
    for (f, off) in funcs.iter().zip(&offs) {
        for (ro, target, rt) in &f.relocs {
            let sym = *ids.entry(target.clone()).or_insert_with(|| {
                obj.add_symbol(Symbol {
                    name: target.clone().into_bytes(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Text,
                    scope: SymbolScope::Unknown,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                })
            });
            let flags = if elf_flags {
                RelocationFlags::Elf { r_type: *rt }
            } else {
                RelocationFlags::Generic { kind: RelocationKind::Relative, encoding: RelocationEncoding::Generic, size: 32 }
            };
            obj.add_relocation(text, Relocation { offset: off + *ro as u64, symbol: sym, addend: if elf_flags { 0 } else { -4 }, flags })
                .unwrap();
        }
    }
    obj.write().unwrap()
}

// ---------- AArch64 ----------

const R_CALL26: u32 = 283;
const R_ADRP: u32 = 275;
const R_ADD_LO12: u32 = 277;
const R_LDST64_LO12: u32 = 286;

fn a64_func(rng: &mut StdRng, name: &str, calls: &[&str], datas: &[&str]) -> F {
    let mut w: Vec<u32> = vec![0xA9BF7BFD, 0x910003FD]; // stp x29,x30,[sp,#-16]! ; mov x29,sp
    let mut relocs: Vec<(usize, String, u32)> = Vec::new();
    for _ in 0..6 {
        w.push(0x9100_0021 | (rng.gen_range(1..4000u32) << 10)); // add x1,x1,#imm
        w.push(0xD280_0002 | (rng.gen_range(0..0xFFFFu32) << 5)); // movz x2,#imm
    }
    for c in calls {
        relocs.push((w.len() * 4, c.to_string(), R_CALL26));
        w.push(0x9400_0000); // bl
    }
    for d in datas {
        relocs.push((w.len() * 4, d.to_string(), R_ADRP));
        w.push(0x9000_0000); // adrp x0
        relocs.push((w.len() * 4, d.to_string(), R_ADD_LO12));
        w.push(0x9100_0000); // add x0,x0,#0
        relocs.push((w.len() * 4, d.to_string(), R_LDST64_LO12));
        w.push(0xF940_0001); // ldr x1,[x0]
    }
    w.extend_from_slice(&[0xA8C17BFD, 0xD65F03C0]); // ldp ; ret
    F { name: name.into(), body: w.iter().flat_map(|x| x.to_le_bytes()).collect(), relocs }
}

// ---------- ar ----------

fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, "100644", data.len()).into_bytes();
    assert_eq!(h.len(), 60);
    h.extend_from_slice(data);
    if data.len() % 2 == 1 {
        h.push(b'\n');
    }
    h
}

/// MSVC-style archive: "/" linker member, "//" long names, "/0" long-named member, short names.
fn make_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut longnames = Vec::new();
    let mut refs = Vec::new();
    for (n, _) in members {
        if n.len() > 15 {
            refs.push(format!("/{}", longnames.len()));
            longnames.extend_from_slice(n.as_bytes());
            longnames.extend_from_slice(b"/\n");
        } else {
            refs.push(format!("{n}/"));
        }
    }
    let mut out = b"!<arch>\n".to_vec();
    out.extend(ar_member("/", &[0, 0, 0, 0]));
    out.extend(ar_member("//", &longnames));
    for ((_, d), r) in members.iter().zip(&refs) {
        out.extend(ar_member(r, d));
    }
    out
}

// ---------- image ----------

fn filler(rng: &mut StdRng, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rng.fill_bytes(&mut v);
    v
}

fn gen_db(data: &[u8]) -> (Db, GenStats) {
    let (mut db, mut st) = (Db::new(), GenStats::default());
    gen_file_bytes(data, &GenOptions::default(), &mut db, &mut st).unwrap();
    db.dedupe();
    (db, st)
}

#[test]
fn x86_64_coff_archive_round_trip() {
    let mut rng = StdRng::seed_from_u64(1);
    let funcs = vec![
        x64_func(&mut rng, "helper", &[], &[]),
        x64_func(&mut rng, "func_a", &["helper"], &["g_data"]),
        x64_func(&mut rng, "func_b", &["helper", "func_a", "helper"], &[]),
        x64_func(&mut rng, "func_c", &["not_in_image"], &["g_data", "g_other"]),
        F { name: "tiny".into(), body: vec![0x31, 0xC0, 0xC3], relocs: vec![] },
    ];
    let coff = write_obj(BinaryFormat::Coff, Architecture::X86_64, &funcs, 16, false);
    let ar = make_ar(&[("a_really_long_member_name.obj", &coff), ("junk.obj", b"not an object at all")]);
    let (db, st) = gen_db(&ar);
    assert_eq!(st.functions, 5);
    assert_eq!(st.skipped_short, 1, "tiny must be skipped");
    assert_eq!(st.unparsed, 1, "junk member counted");
    assert_eq!(db.sigs.len(), 4);
    let a = db.sigs.iter().find(|s| s.name == "func_a").unwrap();
    assert!(a.refs.iter().any(|r| r.kind == RefKind::Call && r.target == "helper"));
    // Trailing alignment zeros were trimmed: pattern ends with ret.
    assert_eq!(*a.bytes.last().unwrap(), 0xC3);

    // Link: place at distinct addresses, patch relocation sites with arbitrary values.
    let base = 0x1_4000_0000u64;
    let mut img_bytes = filler(&mut rng, 1 << 20);
    let mut addr_of: HashMap<String, u64> = HashMap::new();
    let mut offs = Vec::new();
    for (i, f) in funcs.iter().enumerate() {
        let o = 0x4000 + i * 0x3000 + rng.gen_range(0..64usize) * 16;
        offs.push(o);
        addr_of.insert(f.name.clone(), base + o as u64);
    }
    let mut link = |wrong_call: bool, rng: &mut StdRng| {
        let mut img = img_bytes.clone();
        for (f, &o) in funcs.iter().zip(&offs) {
            let mut b = f.body.clone();
            let site0 = base + o as u64;
            for (ro, t, _) in &f.relocs {
                let target = if wrong_call && f.name == "func_a" && t == "helper" {
                    Some(addr_of["func_c"])
                } else {
                    addr_of.get(t).copied()
                };
                let disp: i32 = match target {
                    Some(t) => (t as i64 - (site0 + *ro as u64 + 4) as i64) as i32,
                    None => rng.gen(),
                };
                b[*ro..*ro + 4].copy_from_slice(&disp.to_le_bytes());
            }
            img[o..o + b.len()].copy_from_slice(&b);
        }
        Image::from_raw(Arch::X86_64, Addr(base), img)
    };
    let image = link(false, &mut rng);
    let rep = match_image(&db, &image, None);
    eprintln!("x64 stats: {:?}", rep.stats);
    let names: Vec<_> = rep.matches.iter().map(|m| (m.addr.0, m.name.as_str())).collect();
    assert_eq!(rep.matches.len(), 4, "exactly the 4 long functions, no false positives: {names:?}");
    for f in funcs.iter().filter(|f| f.name != "tiny") {
        let m = rep.matches.iter().find(|m| m.name == f.name).unwrap_or_else(|| panic!("{} not found", f.name));
        assert_eq!(m.addr.0, addr_of[&f.name]);
        assert_eq!(m.length as usize, f.body.len());
    }
    let good = rep.matches.iter().find(|m| m.name == "func_a").unwrap().clone();
    assert_eq!((good.calls_agree, good.calls_disagree), (1, 0));
    let b = rep.matches.iter().find(|m| m.name == "func_b").unwrap();
    assert_eq!(b.calls_agree, 3);

    // A call that lands on a differently named function lowers confidence.
    let image2 = link(true, &mut rng);
    let rep2 = match_image(&db, &image2, None);
    let bad = rep2.matches.iter().find(|m| m.name == "func_a").unwrap();
    assert_eq!(bad.calls_disagree, 1);
    assert!(bad.confidence < good.confidence, "{} < {}", bad.confidence, good.confidence);

    // Program starts + apply.
    let mut prog = Program::new(Arch::X86_64, Addr(base), "test");
    for f in funcs.iter().filter(|f| f.name != "tiny") {
        prog.functions.push(Function { entry: Addr(addr_of[&f.name]), name: None, blocks: vec![], jump_tables: vec![], no_return: false });
    }
    prog.functions.push(Function { entry: Addr(base + 0x20), name: Some("keep".into()), blocks: vec![], jump_tables: vec![], no_return: false });
    let starts: Vec<Addr> = prog.functions.iter().map(|f| f.entry).collect();
    let rep3 = match_image(&db, &image, Some(&starts));
    assert_eq!(rep3.matches.len(), 4);
    assert_eq!(apply_to_program(&mut prog, &rep3, 0.5, false), 4);
    assert_eq!(prog.function(Addr(addr_of["helper"])).unwrap().name.as_deref(), Some("helper"));
    assert_eq!(prog.function(Addr(base + 0x20)).unwrap().name.as_deref(), Some("keep"));
    let _ = &mut img_bytes;
}

fn a64_mask(rt: u32) -> u32 {
    match rt {
        R_CALL26 => 0x03FF_FFFF,
        R_ADRP => 0x60FF_FFE0,
        _ => 0x003F_FC00,
    }
}

#[test]
fn aarch64_elf_archive_round_trip() {
    let mut rng = StdRng::seed_from_u64(2);
    let funcs = vec![
        a64_func(&mut rng, "leaf", &[], &[]),
        a64_func(&mut rng, "uses_leaf", &["leaf"], &["table"]),
        a64_func(&mut rng, "uses_both", &["leaf", "uses_leaf"], &["table", "other"]),
        F { name: "stub".into(), body: 0xD65F03C0u32.to_le_bytes().to_vec(), relocs: vec![] },
    ];
    let elf = write_obj(BinaryFormat::Elf, Architecture::Aarch64, &funcs, 4, true);
    let x64 = write_obj(BinaryFormat::Coff, Architecture::X86_64, &[x64_func(&mut rng, "x64_only", &[], &[])], 16, false);
    let ar = make_ar(&[("arm.o", &elf), ("a_very_long_x64_member.obj", &x64)]);
    let (db, st) = gen_db(&ar);
    assert_eq!(st.skipped_short, 1);
    assert_eq!(db.sigs.iter().filter(|s| s.arch == Arch::Aarch64).count(), 3);

    let base = 0x40_0000u64;
    let mut img = filler(&mut rng, 1 << 20);
    let mut addr_of: HashMap<String, u64> = HashMap::new();
    let mut offs = Vec::new();
    for (i, f) in funcs.iter().enumerate() {
        let o = 0x2000 + i * 0x2000 + rng.gen_range(0..64usize) * 4;
        offs.push(o);
        addr_of.insert(f.name.clone(), base + o as u64);
    }
    for (f, &o) in funcs.iter().zip(&offs) {
        let mut b = f.body.clone();
        for (ro, t, rt) in &f.relocs {
            let w = u32::from_le_bytes(b[*ro..*ro + 4].try_into().unwrap());
            let m = a64_mask(*rt);
            let nw = match (rt, addr_of.get(t)) {
                (&R_CALL26, Some(&ta)) => {
                    let d = (ta as i64 - (base + o as u64 + *ro as u64) as i64) / 4;
                    (w & !m) | (d as u32 & m)
                }
                _ => (w & !m) | (rng.gen::<u32>() & m),
            };
            b[*ro..*ro + 4].copy_from_slice(&nw.to_le_bytes());
        }
        img[o..o + b.len()].copy_from_slice(&b);
    }
    let image = Image::from_raw(Arch::Aarch64, Addr(base), img);
    let rep = match_image(&db, &image, None);
    eprintln!("a64 stats: {:?}", rep.stats);
    let names: Vec<_> = rep.matches.iter().map(|m| (m.addr.0, m.name.as_str())).collect();
    assert_eq!(rep.matches.len(), 3, "{names:?}");
    for n in ["leaf", "uses_leaf", "uses_both"] {
        let m = rep.matches.iter().find(|m| m.name == n).unwrap();
        assert_eq!(m.addr.0, addr_of[n]);
    }
    let ub = rep.matches.iter().find(|m| m.name == "uses_both").unwrap();
    assert_eq!((ub.calls_agree, ub.calls_disagree), (2, 0));
}

#[test]
fn db_binary_json_merge_collisions() {
    let mut rng = StdRng::seed_from_u64(3);
    let f = x64_func(&mut rng, "orig", &["x"], &[]);
    let mut g = F { name: "twin".into(), body: f.body.clone(), relocs: f.relocs.clone() };
    g.relocs[0].1 = "y".into();
    let h = x64_func(&mut rng, "other", &[], &[]);
    let d1 = gen_db(&write_obj(BinaryFormat::Coff, Architecture::X86_64, &[f, h], 16, false)).0;
    let d2 = gen_db(&write_obj(BinaryFormat::Coff, Architecture::X86_64, &[g], 16, false)).0;
    assert_eq!(d1.sigs.len(), 2);
    let mut m = Db::merge([d1.clone(), d2, d1.clone()]);
    assert_eq!(m.sigs.len(), 2, "same name collapses, different names alias");
    let c = m.sigs.iter().find(|s| s.is_collision()).unwrap();
    assert_eq!((c.name.as_str(), c.aliases.as_slice()), ("orig", &["twin".to_string()][..]));
    let back = Db::from_bytes(&m.to_bytes()).unwrap();
    assert_eq!(back.sigs, m.sigs);
    assert!(m.to_json().contains("\"twin\""));
    assert!(Db::from_bytes(b"RFSG\x09\0\0\0").is_err());
    assert_eq!(m.drop_collisions(), 1);
    assert_eq!(m.sigs.len(), 1);
}
