//! Name stripped functions automatically. Every name carries a confidence in 0..1, the rule that
//! produced it and an evidence string. See [`analyze`].

pub mod rules;
pub mod scan;
pub mod text;

use recomp_core::{Addr, Image, Program};
use recomp_rtti::model::Output as Rtti;
use recomp_sigs::Db;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const SCHEMA: u32 = 1;

pub const R_VFUNC: &str = "vtable-slot";
pub const R_CTOR: &str = "ctor";
pub const R_DTOR: &str = "dtor";
pub const R_LOG: &str = "log";
pub const R_ASSERT: &str = "assert";
pub const R_WRAP: &str = "import-wrapper";
pub const R_PROP: &str = "propagation";
pub const R_SIG: &str = "signature";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alt {
    pub name: String,
    pub confidence: f32,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Name {
    pub addr: Addr,
    /// Unique within the file; `ident` is the same name as a C identifier.
    pub name: String,
    pub ident: String,
    pub confidence: f32,
    pub rule: String,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Alt>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleStat {
    pub candidates: usize,
    pub named: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Logger {
    pub addr: Addr,
    pub arg: usize,
    pub calls: usize,
    pub log_like: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub functions: usize,
    pub unnamed_functions: usize,
    pub named: usize,
    pub share_of_unnamed: f64,
    pub by_rule: BTreeMap<String, RuleStat>,
    pub loggers: Vec<Logger>,
    pub seconds_scan: f64,
    pub seconds_rules: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamesFile {
    pub schema: u32,
    pub tool: String,
    pub arch: recomp_core::Arch,
    pub stats: Stats,
    pub names: Vec<Name>,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub min_confidence: f32,
}

impl Default for Options {
    fn default() -> Self {
        Options { min_confidence: 0.3 }
    }
}

/// Run every rule and merge the candidates into one name per function.
pub fn analyze(img: &Image, prog: &Program, rtti: Option<&Rtti>, sigs: &[Db], opts: &Options) -> NamesFile {
    rules::run(img, prog, rtti, sigs, opts)
}

impl NamesFile {
    pub fn from_json(s: &str) -> anyhow::Result<NamesFile> {
        Ok(serde_json::from_str(s)?)
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("names serialize")
    }

    /// `addr name` lines, one per function, sorted by address.
    pub fn to_map(&self) -> String {
        let mut s = String::new();
        for n in &self.names {
            let _ = writeln!(s, "{:#x} {}", n.addr.0, n.ident);
        }
        s
    }

    /// CSV for a Ghidra import script: `addr,name,confidence,rule`. Names are C identifiers.
    pub fn to_ghidra_csv(&self) -> String {
        let mut s = String::from("address,name,confidence,rule\n");
        for n in &self.names {
            let _ = writeln!(s, "{:#x},{},{:.2},{}", n.addr.0, n.ident, n.confidence, n.rule);
        }
        s
    }

    pub fn summary(&self) -> String {
        let st = &self.stats;
        let mut s = format!(
            "{} of {} unnamed functions named ({:.1}%), scan {:.1}s, rules {:.1}s\n",
            st.named,
            st.unnamed_functions,
            st.share_of_unnamed * 100.0,
            st.seconds_scan,
            st.seconds_rules
        );
        for (r, v) in &st.by_rule {
            let _ = writeln!(s, "  {r:<15} named {:>6}  (candidates {})", v.named, v.candidates);
        }
        for l in &st.loggers {
            let _ = writeln!(s, "  logger {:#x} arg {} calls {} log-like {}", l.addr.0, l.arg, l.calls, l.log_like);
        }
        s
    }
}
