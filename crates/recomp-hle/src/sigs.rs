//! Signature files: per function argument types and return type (TOML, user-editable).
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ty {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Ptr,
    Cstr,
    Wstr,
    Handle,
    Bool,
    /// Pointer-sized unsigned integer (SIZE_T).
    Usize,
    /// Return type only.
    Void,
}

impl Ty {
    pub fn is_float(self) -> bool {
        matches!(self, Ty::F32 | Ty::F64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Sig {
    #[serde(default)]
    pub args: Vec<Ty>,
    pub ret: Option<Ty>,
    /// x86 only: "stdcall" (default for functions with a signature) or "cdecl".
    pub conv: Option<String>,
}

/// module -> function -> signature
#[derive(Debug, Clone, Default)]
pub struct Sigs(pub BTreeMap<String, BTreeMap<String, Sig>>);

impl Sigs {
    pub fn parse(text: &str) -> Result<Sigs> {
        let m: BTreeMap<String, BTreeMap<String, Sig>> = toml::from_str(text).context("signature file")?;
        for (dll, fns) in &m {
            for (f, s) in fns {
                if s.args.contains(&Ty::Void) {
                    bail!("{dll}.{f}: void is only valid as a return type");
                }
                if let Some(c) = &s.conv {
                    if c != "stdcall" && c != "cdecl" {
                        bail!("{dll}.{f}: conv must be stdcall or cdecl");
                    }
                }
            }
        }
        Ok(Sigs(m))
    }

    pub fn starter() -> Sigs {
        Sigs::parse(include_str!("../sigs/win32-starter.toml")).expect("starter sigs are valid")
    }

    /// Entries of `over` replace entries here.
    pub fn merge(&mut self, over: Sigs) {
        for (m, fns) in over.0 {
            self.0.entry(m).or_default().extend(fns);
        }
    }

    pub fn get(&self, module: &str, name: &str) -> Option<&Sig> {
        self.0.get(module)?.get(name)
    }
}
