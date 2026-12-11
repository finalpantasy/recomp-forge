//! `.eh_frame_hdr` table as a seed source when the image has no `.eh_frame` section.

use recomp_cfg::{analyze, seeds, Manifest, Options};
use recomp_core::{Addr, Arch, Image, Perms, Section};

fn image(with_eh_frame: bool) -> Image {
    // Four 16-byte functions, each `ret` followed by padding.
    let mut text = Vec::new();
    for _ in 0..4 {
        text.extend_from_slice(&0xd65f03c0u32.to_le_bytes());
        text.extend_from_slice(&[0; 12]);
    }
    // Header: version 1, eh_frame_ptr pcrel sdata4, count udata4, table datarel sdata4.
    let hdr_va = 0x2000u64;
    let mut hdr = vec![1u8, 0x1b, 0x03, 0x3b];
    hdr.extend_from_slice(&0x100i32.to_le_bytes()); // eh_frame_ptr (not used for seeds)
    hdr.extend_from_slice(&3u32.to_le_bytes());
    for f in [0x1010u64, 0x1020, 0x1030] {
        hdr.extend_from_slice(&((f as i64 - hdr_va as i64) as i32).to_le_bytes());
        hdr.extend_from_slice(&0x100i32.to_le_bytes()); // FDE address (not used)
    }
    let sec = |name: &str, va: u64, perms: Perms, data: Vec<u8>| Section {
        name: name.into(),
        vaddr: Addr(va),
        size: data.len() as u64,
        perms,
        data,
    };
    let mut sections = vec![sec(".text", 0x1000, Perms::RX, text), sec(".eh_frame_hdr", hdr_va, Perms::R, hdr)];
    if with_eh_frame {
        sections.push(sec(".eh_frame", 0x3000, Perms::R, vec![0; 4]));
    }
    Image { arch: Arch::Aarch64, base: Addr(0x1000), entry: Addr(0x1000), sections, symbols: Vec::new() }
}

#[test]
fn hdr_table_seeds_functions_without_eh_frame() {
    let img = image(false);
    assert_eq!(seeds::eh_frame_hdr(&img), vec![0x1010, 0x1020, 0x1030]);
    let s = seeds::collect(&img, &Manifest::default());
    assert_eq!(s.fde_seeds, 3);
    let (p, st) = analyze(&img, &Manifest::default(), &Options::default());
    assert_eq!(st.fde_seeds, 3);
    for a in [0x1000u64, 0x1010, 0x1020, 0x1030] {
        assert!(p.function(Addr(a)).is_some(), "no function at {a:#x}");
    }
}

#[test]
fn hdr_table_is_ignored_when_eh_frame_exists() {
    let img = image(true);
    let s = seeds::collect(&img, &Manifest::default());
    assert_eq!(s.fde_seeds, 0);
}
