//! Recover C++ classes, bases and vtables from MSVC or Itanium RTTI.
pub mod itanium;
pub mod mem;
pub mod model;
pub mod msvc;
pub mod msvc_name;

use anyhow::{bail, Result};
use model::{Output, SlotInfo};
use recomp_core::{Addr, Program};

/// Scan a binary (PE, ELF or Mach-O image bytes). Tries MSVC RTTI for PE, Itanium otherwise.
pub fn scan(bytes: &[u8]) -> Result<Output> {
    let m = mem::Mem::parse(bytes)?;
    let mut out = match m.format.as_str() {
        "pe" | "coff" => msvc::scan(&m)?,
        "elf" | "macho" => itanium::scan(&m)?,
        f => bail!("unsupported container {f}"),
    };
    out.finish();
    Ok(out)
}

/// Fill `slot_info` from a recomp-cfg Program: is each slot a function entry, and its name.
pub fn annotate(out: &mut Output, prog: &Program) {
    use std::collections::HashMap;
    let map: HashMap<Addr, Option<&str>> = prog
        .functions
        .iter()
        .map(|f| (f.entry, f.name.as_deref()))
        .collect();
    for c in &mut out.classes {
        for v in &mut c.vtables {
            v.slot_info = Some(
                v.slots
                    .iter()
                    .map(|s| match map.get(s) {
                        Some(n) => SlotInfo {
                            is_function: true,
                            name: n.map(|x| x.to_string()),
                        },
                        None => SlotInfo {
                            is_function: false,
                            name: None,
                        },
                    })
                    .collect(),
            );
        }
    }
}
