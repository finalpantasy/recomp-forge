//! `recomp-triage where`: bounds, call graph and strings of one guest function.
use crate::{guest, map, Ctx};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize, Default)]
pub struct Where {
    pub query: String,
    pub entry: Option<u64>,
    pub offset: u64,
    pub name: Option<String>,
    pub end: u64,
    pub size: u64,
    pub blocks: usize,
    pub method_of: Option<String>,
    pub callers: Vec<String>,
    pub n_callers: usize,
    pub callees: Vec<String>,
    pub n_callees: usize,
    pub strings: Vec<String>,
    pub host: Option<String>,
    pub code: Vec<String>,
    pub notes: Vec<String>,
}

pub fn analyze(ctx: &Ctx, query: &str, disasm: usize) -> Where {
    let mut w = Where { query: query.to_string(), ..Default::default() };
    let Some(p) = &ctx.prog else {
        w.notes.push("needs --program".into());
        return w;
    };
    // hex address (with or without 0x / f_) first, then a symbol name
    let by_addr = crate::parse_addr(query);
    let f = by_addr.and_then(|a| p.by_entry(a).or_else(|| p.containing(a))).or_else(|| p.by_name(query));
    let Some(f) = f else {
        w.notes.push(format!("{query}: no function in program.json"));
        return w;
    };
    if let Some(a) = by_addr {
        if f.contains(a) {
            w.offset = a.saturating_sub(f.entry);
        }
    }
    w.entry = Some(f.entry);
    w.name = f.name.clone();
    w.end = f.hi();
    w.size = f.hi() - f.lo();
    w.blocks = f.blocks.len();
    w.method_of = ctx.method_of(f.entry);
    let callers = p.callers_of(f.entry);
    w.n_callers = callers.len();
    w.callers = callers.iter().take(12).map(|c| c.label()).collect();
    w.n_callees = f.callees.len();
    w.callees = f.callees.iter().take(16).map(|&c| p.label_of(c)).collect();
    if let Some(img) = &ctx.img {
        w.strings = guest::fn_strings(img, f, 10).into_iter().map(|(a, s)| format!("0x{a:x} \"{s}\"")).collect();
        if disasm > 0 {
            w.code = guest::decode_fn(img, f).iter().take(disasm).map(|i| format!("{:x}  {}", i.ip(), guest::fmt(i))).collect();
        }
    } else {
        w.notes.push("no --elf: strings and disassembly skipped".into());
    }
    if let Some(m) = &ctx.map {
        let key = format!("f_{:x}", f.entry);
        if let Some(s) = m.syms.iter().find(|s| s.name == key) {
            let (_, size) = m.find(s.rva).unwrap();
            let unit = m.units.get(s.unit as usize).and_then(|u| map::unit_stem(&u.path)).unwrap_or_default();
            w.host = Some(format!("lifted.dll rva 0x{:x} size 0x{size:x} ({unit})", s.rva));
        }
    }
    w
}

pub fn render(w: &Where) -> String {
    let mut o = String::new();
    let Some(e) = w.entry else {
        for n in &w.notes {
            let _ = writeln!(o, "NOTE    {n}");
        }
        return o;
    };
    let nm = w.name.as_deref().map(|n| format!(" {n}")).unwrap_or_default();
    let off = if w.offset > 0 { format!("   (query is +0x{:x} into it)", w.offset) } else { String::new() };
    let _ = writeln!(o, "FUNC    f_{e:x}{nm}  0x{e:x}..0x{:x}  {} bytes, {} blocks{off}", w.end, w.size, w.blocks);
    if let Some(m) = &w.method_of {
        let _ = writeln!(o, "RTTI    {m}");
    }
    if let Some(h) = &w.host {
        let _ = writeln!(o, "HOST    {h}");
    }
    let more = |n: usize, v: usize| if n > v { format!(", +{} more", n - v) } else { String::new() };
    let _ = writeln!(o, "CALLERS {}{}", if w.callers.is_empty() { "none".into() } else { w.callers.join(", ") }, more(w.n_callers, w.callers.len()));
    let _ = writeln!(o, "CALLEES {}{}", if w.callees.is_empty() { "none".into() } else { w.callees.join(", ") }, more(w.n_callees, w.callees.len()));
    for s in &w.strings {
        let _ = writeln!(o, "STRING  {s}");
    }
    for c in &w.code {
        let _ = writeln!(o, "  {c}");
    }
    for n in &w.notes {
        let _ = writeln!(o, "NOTE    {n}");
    }
    o
}
