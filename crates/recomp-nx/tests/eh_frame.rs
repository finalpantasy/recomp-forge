//! `.eh_frame` section and absolute `.dynamic` pointers in converted ELF files.

use object::{Object, ObjectSection};
use recomp_nx::elf::{to_elf, ElfOptions, DEFAULT_BASE};
use recomp_nx::module::{LoadOpts, Module};
use recomp_nx::testgen;

const HDR: usize = 0x1600;
const EH: usize = 0x1640;

fn put32(m: &mut [u8], o: usize, v: u32) {
    m[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Memory with a real header (pcrel pointer, datarel table) and a hand-made `.eh_frame`:
/// one CIE, two FDEs, zero terminator (64 bytes).
fn mem_with_eh_frame() -> Vec<u8> {
    let mut m = testgen::build_mem(7, 0x100);
    // CIE: length 16, id 0, version 1, "zR", code align 1, data align -4, RA 30, aug len 1, enc 0x1b, 3 nops.
    let cie = [16u32.to_le_bytes().to_vec(), vec![0; 4], vec![1, b'z', b'R', 0, 1, 0x7c, 30, 1, 0x1b, 0, 0, 0]].concat();
    assert_eq!(cie.len(), 20);
    m[EH..EH + 20].copy_from_slice(&cie);
    for (i, pc) in [0x100u64, 0x200].iter().enumerate() {
        let at = EH + 20 + 20 * i;
        put32(&mut m, at, 16); // length
        put32(&mut m, at + 4, (at + 4 - EH) as u32); // distance back to the CIE
        put32(&mut m, at + 8, (*pc as i64 - (at as i64 + 8)) as i32 as u32); // pcrel initial location
        put32(&mut m, at + 12, 0x40); // range
        m[at + 16..at + 20].copy_from_slice(&[0, 0, 0, 0]); // aug len 0 + nops
    }
    put32(&mut m, EH + 60, 0); // terminator
    // Header: version 1, pcrel sdata4 pointer, udata4 count, datarel sdata4 table.
    m[HDR..HDR + 4].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
    put32(&mut m, HDR + 4, (EH - (HDR + 4)) as u32);
    put32(&mut m, HDR + 8, 2);
    for (i, (pc, fde)) in [(0x100usize, EH + 20), (0x200, EH + 40)].iter().enumerate() {
        put32(&mut m, HDR + 12 + 8 * i, (*pc as i64 - HDR as i64) as i32 as u32);
        put32(&mut m, HDR + 16 + 8 * i, (*fde - HDR) as u32);
    }
    m
}

#[test]
fn eh_frame_section_is_emitted() {
    let mem = mem_with_eh_frame();
    let nso = testgen::build_nso_from_mem(&mem, 0, false, 0);
    let m = Module::from_bytes(&nso, LoadOpts::default()).unwrap();
    assert_eq!(m.eh_frame_hdr, Some((0x1600, 0x20)));
    let r = to_elf(&m, &ElfOptions::default()).unwrap();
    let f = object::File::parse(&*r.bytes).unwrap();
    let s = f.section_by_name(".eh_frame").expect(".eh_frame section");
    assert_eq!(s.address(), DEFAULT_BASE + EH as u64);
    assert_eq!(s.size(), 64);
    assert_eq!(s.data().unwrap(), &mem[EH..EH + 64]);
    assert!(f.section_by_name(".eh_frame_hdr").is_some());
    // The planned sections never overlap.
    let mut v: Vec<_> = f.sections().filter(|s| s.address() != 0).map(|s| (s.address(), s.size())).collect();
    v.sort();
    for w in v.windows(2) {
        assert!(w[0].0 + w[0].1 <= w[1].0, "overlap {w:?}");
    }
}

#[test]
fn bogus_header_pointer_gives_no_eh_frame() {
    // The default fixture header holds junk, so no section may be invented.
    let m = Module::from_bytes(&testgen::build_nso(3, 0, false, 0), LoadOpts::default()).unwrap();
    let r = to_elf(&m, &ElfOptions::default()).unwrap();
    assert!(object::File::parse(&*r.bytes).unwrap().section_by_name(".eh_frame").is_none());
}

#[test]
fn dynamic_pointers_are_absolute() {
    let m = Module::from_bytes(&testgen::build_nso(3, 0, false, 0), LoadOpts::default()).unwrap();
    let r = to_elf(&m, &ElfOptions::default()).unwrap();
    let f = object::File::parse(&*r.bytes).unwrap();
    let d = f.section_by_name(".dynamic").unwrap().data().unwrap().to_vec();
    let got: Vec<(u64, u64)> =
        d.chunks_exact(16).map(|c| (u64::from_le_bytes(c[..8].try_into().unwrap()), u64::from_le_bytes(c[8..].try_into().unwrap()))).collect();
    let b = DEFAULT_BASE;
    // fixture: STRTAB, SYMTAB, STRSZ, SYMENT, RELA, RELASZ, HASH, NULL
    let want = [(5, b + 0x1100), (6, b + 0x1200), (10, 0x40), (11, 24), (7, b + 0x1400), (8, 72), (4, b + 0x1700), (0, 0)];
    assert_eq!(got, want);
}
