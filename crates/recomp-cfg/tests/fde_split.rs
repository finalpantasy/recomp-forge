//! Function boundaries from `.eh_frame` FDE ranges: a branch target in the middle of a
//! function stays a block of that function, even when a pointer seed, a jump from a fragment
//! or an explicit entry also names it.
//!
//! Generated x86-64 ELF-style image, `.text` at T:
//! ```text
//! +00 55                 push rbp
//! +01 31 C0              xor eax, eax
//! +03 85 FF              test edi, edi
//! +05 0F 9F C0           setg al                 ; index from flag bits: no compare bound
//! +08 85 F6              test esi, esi
//! +0A 7E 1A              jle +26 (E)             ; mid-function branch to the shared epilogue
//! +0C FF 24 C5 TABLE     jmp [rax*8 + TABLE]
//! +13 B8 01000000        case 0: mov eax, 1
//! +18 EB 0C              jmp +26 (E)
//! +1A B8 02000000        case 1: mov eax, 2
//! +1F EB 05              jmp +26 (E)
//! +21 CC x5              padding
//! +26 5D                 E: pop rbp
//! +27 C3                 ret
//! ```
//! One FDE covers [T, T+0x28). TABLE holds T+0x13, T+0x1A, then 0.

use recomp_cfg::{analyze, score, seeds, Manifest, Options};
use recomp_core::{Addr, Arch, EdgeKind, Image, Perms, Program, Section};

const T: u64 = 0x40_1000;
const TABLE: u64 = 0x40_2000;
const EH: u64 = 0x40_3000;

fn sec(name: &str, vaddr: u64, perms: Perms, data: Vec<u8>) -> Section {
    Section { name: name.into(), vaddr: Addr(vaddr), size: data.len() as u64, perms, data }
}

/// One CIE ("zR", pc-relative sdata4 FDE pointers) and one FDE per `(start, len)`.
fn eh_frame(va: u64, fdes: &[(u64, u64)]) -> Vec<u8> {
    let cie = [0u8, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 0x10, 1, 0x1b, 0, 0, 0];
    let mut v = (cie.len() as u32).to_le_bytes().to_vec();
    v.extend(cie);
    for &(s, len) in fdes {
        v.extend(16u32.to_le_bytes());
        let ptr = v.len();
        v.extend((ptr as u32).to_le_bytes());
        let pc = v.len() as u64;
        v.extend(((s as i64 - (va + pc) as i64) as i32).to_le_bytes());
        v.extend((len as u32).to_le_bytes());
        v.extend([0u8, 0, 0, 0]);
    }
    v.extend(0u32.to_le_bytes());
    v
}

fn image() -> Image {
    let mut code = vec![0x55, 0x31, 0xc0, 0x85, 0xff, 0x0f, 0x9f, 0xc0, 0x85, 0xf6, 0x7e, 0x1a, 0xff, 0x24, 0xc5];
    code.extend((TABLE as u32).to_le_bytes());
    code.extend([0xb8, 1, 0, 0, 0, 0xeb, 0x0c, 0xb8, 2, 0, 0, 0, 0xeb, 0x05, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x5d, 0xc3]);
    assert_eq!(code.len(), 0x28);
    let mut ro = Vec::new();
    for p in [T + 0x13, T + 0x1a, 0] {
        ro.extend(p.to_le_bytes());
    }
    let sections = vec![
        sec(".text", T, Perms::RX, code),
        sec(".rodata", TABLE, Perms::R, ro),
        sec(".eh_frame", EH, Perms::R, eh_frame(EH, &[(T, 0x28)])),
    ];
    Image { arch: Arch::X86_64, base: Addr(0x40_0000), entry: Addr(T), sections, symbols: Vec::new() }
}

fn edges(p: &Program, f: u64) -> Vec<(EdgeKind, Option<u64>)> {
    let f = p.function(Addr(f)).unwrap_or_else(|| panic!("no function at {f:#x}"));
    f.blocks.iter().flat_map(|b| &b.edges).map(|e| (e.kind, e.target.map(|t| t.0))).collect()
}

#[test]
fn fde_bounds_an_unbounded_table_and_keeps_the_epilogue_local() {
    let img = image();
    assert_eq!(seeds::eh_frame(&img), vec![(T, T + 0x28)]);
    let (p, st) = analyze(&img, &Manifest::default(), &Options::default());
    let entries: Vec<u64> = p.functions.iter().map(|f| f.entry.0).collect();
    assert_eq!(entries, vec![T], "table targets and the epilogue are blocks, not functions");
    let e = edges(&p, T);
    assert!(e.contains(&(EdgeKind::CondTaken, Some(T + 0x26))), "{e:?}");
    assert!(e.contains(&(EdgeKind::JumpTable, Some(T + 0x13))));
    assert!(e.contains(&(EdgeKind::JumpTable, Some(T + 0x1a))));
    assert!(!e.iter().any(|x| x.0 == EdgeKind::TailCall), "{e:?}");
    let f = p.function(Addr(T)).unwrap();
    assert_eq!(f.jump_tables.len(), 1);
    assert_eq!(f.jump_tables[0].table, Some(Addr(TABLE)));
    assert_eq!(f.jump_tables[0].targets, vec![Addr(T + 0x13), Addr(T + 0x1a)]);
    assert_eq!(st.interior_entries, 0);
    let s = score::fde_score(&p, &seeds::eh_frame(&img));
    assert_eq!((s.at_start, s.interior, s.outside, s.local_tails), (1, 0, 0, 0));
    assert_eq!(s.precision, 1.0);
    assert_eq!(s.recall, 1.0);
}

#[test]
fn entry_inside_an_fde_is_an_alternate_entry_not_a_split() {
    // The epilogue and a case block are also named as entries (as a pointer seed or a jump
    // from elsewhere would). The owner still branches to them locally, and each alternate entry
    // lifts the owner's code it reaches instead of tail-calling back into the middle.
    let opts = Options { extra_entries: vec![T + 0x26, T + 0x13], ..Default::default() };
    let (p, st) = analyze(&image(), &Manifest::default(), &opts);
    let e = edges(&p, T);
    assert!(e.contains(&(EdgeKind::CondTaken, Some(T + 0x26))), "{e:?}");
    assert!(!e.iter().any(|x| x.0 == EdgeKind::TailCall), "{e:?}");
    assert_eq!(p.function(Addr(T)).unwrap().jump_tables.len(), 1);
    let frag = edges(&p, T + 0x13);
    assert_eq!(frag, vec![(EdgeKind::Jump, Some(T + 0x26)), (EdgeKind::Return, None)]);
    assert_eq!(edges(&p, T + 0x26), vec![(EdgeKind::Return, None)]);
    assert_eq!(st.interior_entries, 2);
    let s = score::fde_score(&p, &seeds::eh_frame(&image()));
    assert_eq!((s.at_start, s.interior, s.local_tails), (1, 2, 0));
}

#[test]
fn without_an_fde_a_mid_function_target_still_splits_as_before() {
    // No unwind info: the old heuristics apply (an explicit entry is a function boundary).
    let mut img = image();
    img.sections.retain(|s| s.name != ".eh_frame");
    let opts = Options { extra_entries: vec![T + 0x26], ..Default::default() };
    let (p, _) = analyze(&img, &Manifest::default(), &opts);
    assert!(edges(&p, T).contains(&(EdgeKind::TailCall, Some(T + 0x26))));
}
