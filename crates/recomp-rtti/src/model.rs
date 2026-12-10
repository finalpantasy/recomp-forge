//! Output model (JSON schema 1) and the queries built on it.
//!
//! `offset_to_top` follows the Itanium sign convention for both ABIs: 0 for the primary vtable,
//! negative for the vtable of a base subobject at a positive offset. For MSVC the raw COL offset
//! (the offset of the vftable pointer inside the complete object) is `-offset_to_top`.

use recomp_core::{Addr, Arch};
use serde::{Deserialize, Serialize};

pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Base {
    pub name: String,
    pub mangled: String,
    pub typeinfo: Addr,
    /// Byte offset of the base subobject (non-virtual). For a virtual base: MSVC `mdisp`
    /// (vbptr offset in the object); Itanium the (negative) vbase-offset slot index in the vtable.
    pub offset: i64,
    pub r#virtual: bool,
    /// Declared directly by the class (not inherited through another base).
    pub direct: bool,
    /// MSVC virtual bases: displacement of the vbtable entry. None otherwise.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub vbtable_disp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotInfo {
    pub is_function: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VTable {
    pub address: Addr,
    pub offset_to_top: i64,
    /// MSVC: address of the Complete Object Locator.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub col: Option<Addr>,
    pub slots: Vec<Addr>,
    /// Present with `--program`: whether each slot is a known function entry, and its name.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub slot_info: Option<Vec<SlotInfo>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Class {
    pub name: String,
    pub mangled: String,
    pub typeinfo: Addr,
    /// "class", "struct", "union", "enum" (MSVC) or "class_type_info", "si_class_type_info",
    /// "vmi_class_type_info" (Itanium).
    pub kind: String,
    pub bases: Vec<Base>,
    pub vtables: Vec<VTable>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Output {
    pub schema: u32,
    pub abi: String,
    pub arch: Arch,
    pub format: String,
    pub image_base: Addr,
    pub classes: Vec<Class>,
}

impl Output {
    pub fn totals(&self) -> (usize, usize, usize) {
        let v: usize = self.classes.iter().map(|c| c.vtables.len()).sum();
        let s: usize = self
            .classes
            .iter()
            .flat_map(|c| &c.vtables)
            .map(|v| v.slots.len())
            .sum();
        (self.classes.len(), v, s)
    }

    pub fn finish(&mut self) {
        for c in &mut self.classes {
            c.vtables.sort_by_key(|v| v.address);
        }
        self.classes
            .sort_by(|a, b| a.name.cmp(&b.name).then(a.typeinfo.cmp(&b.typeinfo)));
    }

    pub fn tsv(&self) -> String {
        let mut s = String::from("name\tmangled\ttypeinfo\tkind\tbases\tvtables\tslots\n");
        for c in &self.classes {
            let bases: Vec<&str> = c.bases.iter().map(|b| b.name.as_str()).collect();
            let slots: usize = c.vtables.iter().map(|v| v.slots.len()).sum();
            s.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                c.name,
                c.mangled,
                c.typeinfo,
                c.kind,
                bases.join(","),
                c.vtables.len(),
                slots
            ));
        }
        s
    }

    pub fn find_classes(&self, name: &str) -> Vec<&Class> {
        self.classes
            .iter()
            .filter(|c| c.name == name || c.mangled == name)
            .collect()
    }

    /// Match a vtable address (exact) or a function address (any slot that holds it).
    pub fn class_of(&self, a: Addr) -> Vec<(String, Addr, Option<usize>)> {
        let mut out = Vec::new();
        for c in &self.classes {
            for v in &c.vtables {
                if v.address == a {
                    out.push((c.name.clone(), v.address, None));
                }
                for (i, s) in v.slots.iter().enumerate() {
                    if *s == a {
                        out.push((c.name.clone(), v.address, Some(i)));
                    }
                }
            }
        }
        out
    }
}
