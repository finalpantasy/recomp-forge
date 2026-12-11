//! recomp-forge: the front door. `doctor` inspects a binary and prints a plan; `tools` lists
//! the catalog.

pub mod detect;
pub mod plan;
pub mod tools;

pub use detect::{analyze, Options, Report};
pub use plan::{plan, Plan};

use serde::Serialize;
use std::fmt::Write as _;

#[derive(Serialize)]
pub struct Doctor {
    pub report: Report,
    pub plan: Plan,
}

pub fn doctor(bytes: &[u8], file: &str, o: &Options) -> Doctor {
    let report = analyze(bytes, file, o);
    let plan = plan::plan(&report);
    Doctor { report, plan }
}

fn list(v: &[String]) -> String {
    if v.is_empty() { "none seen".into() } else { v.join(", ") }
}

/// Human text for the terminal.
pub fn render(d: &Doctor) -> String {
    let r = &d.report;
    let p = &d.plan;
    let mut s = String::new();
    let mb = r.size as f64 / 1048576.0;
    let _ = writeln!(s, "{}  ({mb:.1} MB)", r.file);
    let _ = writeln!(s, "format      {} {} {}-bit{}", r.format, r.arch, r.bits, r.os_hint.as_ref().map(|o| format!(", {o}")).unwrap_or_default());
    if let Some(m) = &r.managed {
        let _ = writeln!(s, "managed     .NET {m}");
    }
    let _ = writeln!(s, "toolchain   {}", list(&r.compiler));
    match &r.rtti {
        Some(t) => {
            let _ = writeln!(s, "C++ RTTI    {} ({} classes, {} vtables)", t.kind, t.classes, t.vtables);
        }
        None => {
            let _ = writeln!(s, "C++ RTTI    none found");
        }
    }
    let _ = writeln!(s, "engine      {}", list(&r.engines));
    if !r.embedded.is_empty() {
        let _ = writeln!(s, "embedded    {}", r.embedded.join(", "));
    }
    let sym = &r.symbols;
    let mut parts = Vec::new();
    if sym.symtab > 0 {
        parts.push(format!("{} symbols", sym.symtab));
    }
    if sym.dynsym > 0 {
        parts.push(format!("{} dynamic symbols", sym.dynsym));
    }
    if sym.dwarf {
        parts.push("DWARF".into());
    }
    if let Some(p) = &sym.pdb {
        parts.push(format!("PDB reference {p}"));
    }
    if let Some(d) = &sym.debuglink {
        parts.push(format!("debuglink {d}"));
    }
    let _ = writeln!(s, "symbols     {}", if parts.is_empty() { "stripped".to_string() } else { parts.join(", ") });
    let libs = if r.imports.libraries.is_empty() {
        format!("{} imported symbols", r.imports.symbols)
    } else {
        format!("{} symbols from {} libraries", r.imports.symbols, r.imports.libraries.len())
    };
    let _ = writeln!(s, "imports     {libs}");
    let _ = writeln!(s, "graphics    {}", list(&r.graphics));
    let _ = writeln!(s, "audio       {}", list(&r.audio));
    let _ = writeln!(s, "services    {}", list(&r.services));
    if let Some(f) = &r.functions {
        let _ = writeln!(s, "functions   {}{} ({})", if f.exact { "" } else { "about " }, f.count, f.method);
    }
    if let Some(e) = &r.deep_error {
        let _ = writeln!(s, "deep pass   failed: {e}");
    }
    if r.protections.is_empty() {
        let _ = writeln!(s, "protection  none detected");
    } else {
        for x in &r.protections {
            let _ = writeln!(s, "protection  {} [{}]: {}", x.kind, x.confidence, x.evidence);
        }
    }
    for m in &r.magics {
        let _ = writeln!(s, "magic       {m}");
    }
    for n in &r.notes {
        let _ = writeln!(s, "note        {n}");
    }
    let _ = writeln!(s, "\nverdict     {} ({})", p.verdict, p.status);
    let _ = writeln!(s, "            {}", p.summary);
    for w in &p.warnings {
        let _ = writeln!(s, "warning     {w}");
    }
    if !p.steps.is_empty() {
        let _ = writeln!(s, "\ncommands, in order:");
        for (i, st) in p.steps.iter().enumerate() {
            let _ = writeln!(s, " {}. {}\n      {}", i + 1, st.cmd, st.note);
        }
    }
    if !p.helpers.is_empty() {
        let _ = writeln!(s, "\ntools that help with this binary:");
        for h in &p.helpers {
            let _ = writeln!(s, "  {}: {}\n      {}", h.tool, h.why, h.cmd);
        }
    }
    let _ = writeln!(s, "\nAll tools: recomp-forge tools    Guide: docs/choose-a-tool.md");
    s
}
