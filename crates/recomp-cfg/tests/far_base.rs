//! Relative jump table whose base register is loaded in an earlier block, above a call:
//! ```text
//! +00 53                   push rbx
//! +01 48 8D 1D rel32       lea rbx, [rip -> TABLE]
//! +08 E8 rel32             call +40
//! +0D 83 E0 03             and eax, 3
//! +10 48 63 04 83          movsxd rax, dword [rbx+rax*4]
//! +14 48 01 D8             add rax, rbx
//! +17 FF E0                jmp rax
//! +19 B8 0k000000 5B C3    case k (k = 0..3, 8 bytes each): mov eax,k; pop rbx; ret
//! +39 CC x7
//! +40 C3                   helper: ret
//! ```

use recomp_cfg::{analyze, Manifest, Options};
use recomp_core::{Addr, Arch, EdgeKind, Image, Perms, Section};

const T: u64 = 0x1_4000_1000;
const TABLE: u64 = 0x1_4000_2000;

fn sec(name: &str, vaddr: u64, perms: Perms, data: Vec<u8>) -> Section {
    Section { name: name.into(), vaddr: Addr(vaddr), size: data.len() as u64, perms, data }
}

#[test]
fn table_base_set_above_a_call_resolves() {
    let mut c = vec![0x53, 0x48, 0x8d, 0x1d];
    c.extend(((TABLE - (T + 8)) as i32).to_le_bytes());
    c.push(0xe8);
    c.extend((0x40i32 - 0x0d).to_le_bytes());
    c.extend([0x83, 0xe0, 0x03, 0x48, 0x63, 0x04, 0x83, 0x48, 0x01, 0xd8, 0xff, 0xe0]);
    for k in 0..4u8 {
        c.extend([0xb8, k, 0, 0, 0, 0x5b, 0xc3, 0xcc]);
    }
    c.truncate(0x39);
    c.resize(0x40, 0xcc);
    c.push(0xc3);
    let mut ro = Vec::new();
    for k in 0..4u64 {
        ro.extend(((T + 0x19 + 8 * k) as i64 - TABLE as i64).to_le_bytes()[..4].to_vec());
    }
    let img = Image {
        arch: Arch::X86_64,
        base: Addr(0x1_4000_0000),
        entry: Addr(T),
        sections: vec![sec(".text", T, Perms::RX, c), sec(".rdata", TABLE, Perms::R, ro)],
        symbols: Vec::new(),
    };
    let (p, st) = analyze(&img, &Manifest::default(), &Options::default());
    assert_eq!(st.unresolved_indirect, 0);
    let f = p.function(Addr(T)).unwrap();
    assert_eq!(f.jump_tables.len(), 1);
    assert_eq!(f.jump_tables[0].table, Some(Addr(TABLE)));
    let want: Vec<Addr> = (0..4).map(|k| Addr(T + 0x19 + 8 * k)).collect();
    assert_eq!(f.jump_tables[0].targets, want);
    let jt: Vec<u64> =
        f.blocks.iter().flat_map(|b| &b.edges).filter(|e| e.kind == EdgeKind::JumpTable).map(|e| e.target.unwrap().0).collect();
    assert_eq!(jt.len(), 4);
}
