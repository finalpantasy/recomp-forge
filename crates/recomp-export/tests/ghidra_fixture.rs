use recomp_core::{Addr, Arch, EdgeKind, Program};

const GHIDRA_JSON: &str = include_str!("fixtures/tiny_ghidra.json");

#[test]
fn ghidra_export_loads_and_has_the_switch() {
    let p = Program::from_json(GHIDRA_JSON).expect("Program::from_json loads the Ghidra export");
    assert_eq!(p.arch, Arch::X86_64);
    assert_eq!(p.image_base, Addr(0x140000000));
    assert!(p.producer.starts_with("ghidra-export"));
    let sw = p.function(Addr(0x140001020)).expect("sw");
    assert_eq!(sw.name.as_deref(), Some("sw"));
    assert_eq!(sw.jump_tables.len(), 1);
    assert_eq!(sw.jump_tables[0].targets.len(), 7);
    let jt_edges = sw.blocks.iter().flat_map(|b| &b.edges).filter(|e| e.kind == EdgeKind::JumpTable).count();
    assert_eq!(jt_edges, 7);
    assert!(sw.blocks.iter().flat_map(|b| &b.edges).any(|e| e.kind == EdgeKind::CondTaken));
    let main = p.function(Addr(0x140001100)).unwrap();
    assert!(main.blocks[0].edges.iter().any(|e| e.kind == EdgeKind::Call));
}

#[test]
fn bundled_script_matches_file() {
    assert!(recomp_export::GHIDRA_SCRIPT.contains("class ExportRecompForge"));
}
