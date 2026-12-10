//! Local check: set RECOMP_NX_ELF to an ELF written by `to-elf`; `Image::load` must read it.
#[test]
fn image_load_local_elf() {
    let Ok(p) = std::env::var("RECOMP_NX_ELF") else { return };
    let img = recomp_core::Image::load(&p).unwrap();
    eprintln!("LOADED sections={} symbols={} entry={:?}", img.sections.len(), img.symbols.len(), img.entry);
    assert!(img.sections.iter().any(|s| s.perms.x));
}
