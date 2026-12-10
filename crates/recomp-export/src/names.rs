//! Merge names found by recomp-forge tools (sigs, rtti, tables, a match map) into one `names.json`.
//!
//! Every entry is `{addr, name, kind, source, confidence}`. Entries that name the same thing
//! (same address and kind, or same struct field) are grouped; the highest confidence wins, then
//! the source priority order, then the name (so output is deterministic). Every group with more
//! than one distinct name is reported in `conflicts`.

use anyhow::{bail, Context, Result};
use recomp_core::Addr;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const SCHEMA: u32 = 1;
pub const SOURCES: [&str; 4] = ["sigs", "rtti", "tables", "match"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameEntry {
    pub addr: Addr,
    pub name: String,
    /// function, vtable, class, struct-field or label
    pub kind: String,
    pub source: String,
    pub confidence: f64,
    /// struct-field only: owning struct type name.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub struct_name: Option<String>,
    /// struct-field only: byte offset, width and total struct size.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub struct_size: Option<u64>,
    /// struct-field only: the table field kind (name, str, code, data, int).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub field_kind: Option<String>,
}

impl NameEntry {
    pub fn new(addr: u64, name: impl Into<String>, kind: &str, source: &str, confidence: f64) -> Self {
        NameEntry {
            addr: Addr(addr),
            name: name.into(),
            kind: kind.into(),
            source: source.into(),
            confidence: (confidence.clamp(0.0, 1.0) * 1000.0).round() / 1000.0,
            struct_name: None,
            offset: None,
            width: None,
            struct_size: None,
            field_kind: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conflict {
    pub addr: Addr,
    pub kind: String,
    pub winner: NameEntry,
    pub losers: Vec<NameEntry>,
    /// "confidence", "priority" or "name": what decided it.
    pub decided_by: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    pub inputs: usize,
    pub names: usize,
    pub conflicts: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub by_source: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Names {
    pub schema: u32,
    pub names: Vec<NameEntry>,
    pub conflicts: Vec<Conflict>,
    pub stats: Stats,
}

impl Names {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("names serialize")
    }
    pub fn from_json(s: &str) -> Result<Names> {
        Ok(serde_json::from_str(s)?)
    }
    pub fn summary(&self) -> String {
        let mut s = format!("names: {} kept of {} inputs, {} conflicts\n", self.stats.names, self.stats.inputs, self.stats.conflicts);
        for (k, n) in &self.stats.by_kind {
            s += &format!("  kind {k}: {n}\n");
        }
        for (k, n) in &self.stats.by_source {
            s += &format!("  source {k}: {n}\n");
        }
        s
    }
}

fn hex_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let t = s.trim();
            match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => t.parse().ok(),
            }
        }
        _ => None,
    }
}

/// recomp-sigs `match --json`: `{"matches":[{addr,name,confidence}]}`; entries below `min_conf` are dropped.
pub fn from_sigs(json: &str, min_conf: f64) -> Result<Vec<NameEntry>> {
    let v: Value = serde_json::from_str(json).context("sigs JSON")?;
    let arr = v.get("matches").and_then(Value::as_array).context("sigs JSON has no `matches` array")?;
    let mut out = Vec::new();
    for m in arr {
        let (Some(a), Some(n)) = (m.get("addr").and_then(hex_u64), m.get("name").and_then(Value::as_str)) else { continue };
        let c = m.get("confidence").and_then(Value::as_f64).unwrap_or(0.0);
        if c >= min_conf {
            out.push(NameEntry::new(a, n, "function", "sigs", c));
        }
    }
    Ok(out)
}

/// recomp-rtti scan JSON: class (typeinfo) names, vtable labels, and `Class::slotN` for virtual slots.
/// A slot address that several slots point at (shared stubs) gets lower confidence.
pub fn from_rtti(json: &str) -> Result<Vec<NameEntry>> {
    let v: Value = serde_json::from_str(json).context("rtti JSON")?;
    let classes = v.get("classes").and_then(Value::as_array).context("rtti JSON has no `classes` array")?;
    let mut out = Vec::new();
    let mut slot_uses: BTreeMap<u64, usize> = BTreeMap::new();
    for c in classes {
        for vt in c.get("vtables").and_then(Value::as_array).into_iter().flatten() {
            for s in vt.get("slots").and_then(Value::as_array).into_iter().flatten() {
                if let Some(a) = hex_u64(s) {
                    *slot_uses.entry(a).or_default() += 1;
                }
            }
        }
    }
    for c in classes {
        let Some(cname) = c.get("name").and_then(Value::as_str) else { continue };
        if let Some(t) = c.get("typeinfo").and_then(hex_u64) {
            out.push(NameEntry::new(t, format!("{cname}::typeinfo"), "class", "rtti", 0.95));
        }
        let vts = c.get("vtables").and_then(Value::as_array).cloned().unwrap_or_default();
        for (vi, vt) in vts.iter().enumerate() {
            let Some(va) = vt.get("address").and_then(hex_u64) else { continue };
            let vname = if vts.len() == 1 { format!("{cname}::vftable") } else { format!("{cname}::vftable_{vi}") };
            out.push(NameEntry::new(va, vname, "vtable", "rtti", 0.95));
            let slots = vt.get("slot_info").and_then(Value::as_array);
            for (si, s) in vt.get("slots").and_then(Value::as_array).into_iter().flatten().enumerate() {
                let Some(sa) = hex_u64(s) else { continue };
                if slots.and_then(|i| i.get(si)).and_then(|x| x.get("is_function")).and_then(Value::as_bool) == Some(false) {
                    continue;
                }
                let conf = if slot_uses.get(&sa).copied().unwrap_or(1) > 1 {
                    0.3
                } else if vts.len() == 1 {
                    0.6
                } else {
                    0.5
                };
                out.push(NameEntry::new(sa, format!("{cname}::slot{si}"), "function", "rtti", conf));
            }
        }
    }
    Ok(out)
}

fn ident(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// recomp-tables JSON: one struct type per record shape (the best-scoring table of that shape defines it).
/// Emits one `struct-field` entry per non-padding field; `addr` is the field address in that table.
pub fn from_tables(json: &str) -> Result<Vec<NameEntry>> {
    let v: Value = serde_json::from_str(json).context("tables JSON")?;
    let tables = v.get("tables").and_then(Value::as_array).context("tables JSON has no `tables` array")?;
    let mut best: BTreeMap<String, &Value> = BTreeMap::new();
    for t in tables {
        let Some(shape) = t.get("shape").and_then(Value::as_str) else { continue };
        let score = t.get("score").and_then(Value::as_f64).unwrap_or(0.0);
        let better = best.get(shape).map_or(true, |b| score > b.get("score").and_then(Value::as_f64).unwrap_or(0.0));
        if better {
            best.insert(shape.to_string(), t);
        }
    }
    let mut out = Vec::new();
    for (shape, t) in best {
        let (Some(base), Some(stride)) = (t.get("addr").and_then(hex_u64), t.get("stride").and_then(Value::as_u64)) else { continue };
        let sname = format!("tbl_{}", ident(&shape));
        for f in t.get("fields").and_then(Value::as_array).into_iter().flatten() {
            let (Some(off), Some(width)) = (f.get("off").and_then(Value::as_u64), f.get("width").and_then(Value::as_u64)) else { continue };
            let kind = f.get("kind").and_then(Value::as_str).unwrap_or("int");
            if kind == "pad" {
                continue;
            }
            let role = f.get("role").and_then(Value::as_str).unwrap_or("");
            let fname = if role.is_empty() { format!("f{off}") } else { format!("{role}_{off}") };
            let mut e = NameEntry::new(base + off, fname, "struct-field", "tables", 0.7);
            e.struct_name = Some(sname.clone());
            e.offset = Some(off);
            e.width = Some(width as u32);
            e.struct_size = Some(stride);
            e.field_kind = Some(kind.to_string());
            out.push(e);
        }
    }
    Ok(out)
}

/// A match map: a generic list of `{addr, name, score}`, either top-level or under
/// `matches`, `map`, `entries` or `functions`. `confidence` is accepted for `score`; no score means 0.5.
pub fn from_match_map(json: &str) -> Result<Vec<NameEntry>> {
    let v: Value = serde_json::from_str(json).context("match map JSON")?;
    let arr = match &v {
        Value::Array(a) => a,
        Value::Object(o) => ["matches", "map", "entries", "functions"].iter().find_map(|k| o.get(*k).and_then(Value::as_array)).context("match map: no list found")?,
        _ => bail!("match map must be a list or an object holding one"),
    };
    let mut out = Vec::new();
    for m in arr {
        let (Some(a), Some(n)) = (m.get("addr").and_then(hex_u64), m.get("name").and_then(Value::as_str)) else { continue };
        let c = m.get("score").or_else(|| m.get("confidence")).and_then(Value::as_f64).unwrap_or(0.5);
        out.push(NameEntry::new(a, n, "function", "match", c));
    }
    Ok(out)
}

/// Parse a comma-separated priority list, first = strongest. Unknown names are an error.
pub fn parse_priority(s: &str) -> Result<Vec<String>> {
    let v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    for x in &v {
        if !SOURCES.contains(&x.as_str()) {
            bail!("unknown source `{x}` in priority list (known: {})", SOURCES.join(","));
        }
    }
    Ok(v)
}

fn rank(priority: &[String], source: &str) -> usize {
    priority.iter().position(|p| p == source).unwrap_or(priority.len())
}

/// Resolve `entries` into one name per thing. `priority` lists sources strongest first.
pub fn merge(entries: Vec<NameEntry>, priority: &[String]) -> Names {
    let inputs = entries.len();
    // Group key: struct fields by (struct, offset); everything else by (addr, kind).
    let mut groups: BTreeMap<(u64, String, String, u64), Vec<NameEntry>> = BTreeMap::new();
    for e in entries {
        let key = if e.kind == "struct-field" {
            (0, e.kind.clone(), e.struct_name.clone().unwrap_or_default(), e.offset.unwrap_or(0))
        } else {
            (e.addr.0, e.kind.clone(), String::new(), 0)
        };
        groups.entry(key).or_default().push(e);
    }
    let mut names = Vec::new();
    let mut conflicts = Vec::new();
    for (_, mut g) in groups {
        g.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(rank(priority, &a.source).cmp(&rank(priority, &b.source)))
                .then(a.name.cmp(&b.name))
                .then(a.source.cmp(&b.source))
        });
        let winner = g[0].clone();
        let mut losers: Vec<NameEntry> = Vec::new();
        for x in g.iter().skip(1) {
            if x.name != winner.name && !losers.iter().any(|l| l.name == x.name && l.source == x.source) {
                losers.push(x.clone());
            }
        }
        if !losers.is_empty() {
            let r = &losers[0];
            let decided_by = if r.confidence != winner.confidence {
                "confidence"
            } else if rank(priority, &r.source) != rank(priority, &winner.source) {
                "priority"
            } else {
                "name"
            };
            conflicts.push(Conflict { addr: winner.addr, kind: winner.kind.clone(), winner: winner.clone(), losers, decided_by: decided_by.into() });
        }
        names.push(winner);
    }
    names.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.kind.cmp(&b.kind)).then(a.struct_name.cmp(&b.struct_name)).then(a.offset.cmp(&b.offset)));
    let mut by_kind = BTreeMap::new();
    let mut by_source = BTreeMap::new();
    for n in &names {
        *by_kind.entry(n.kind.clone()).or_insert(0) += 1;
        *by_source.entry(n.source.clone()).or_insert(0) += 1;
    }
    let stats = Stats { inputs, names: names.len(), conflicts: conflicts.len(), by_kind, by_source };
    Names { schema: SCHEMA, names, conflicts, stats }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pri(s: &str) -> Vec<String> {
        parse_priority(s).unwrap()
    }

    #[test]
    fn sigs_respects_min_confidence() {
        let j = r#"{"matches":[{"addr":"0x1000","name":"a","confidence":0.95},{"addr":"0x2000","name":"b","confidence":0.5}],"stats":{}}"#;
        let v = from_sigs(j, 0.9).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].addr, Addr(0x1000));
        assert_eq!(v[0].source, "sigs");
        assert_eq!(from_sigs(j, 0.0).unwrap().len(), 2);
    }

    #[test]
    fn rtti_emits_vtable_class_and_slots() {
        let j = r#"{"classes":[{"name":"Foo","typeinfo":"0x3000","vtables":[{"address":"0x2000","slots":["0x1000","0x1010"]}]},
                    {"name":"Bar","typeinfo":"0x3100","vtables":[{"address":"0x2100","slots":["0x1010"]},{"address":"0x2200","slots":[]}]}]}"#;
        let v = from_rtti(j).unwrap();
        let find = |n: &str| v.iter().find(|e| e.name == n).unwrap_or_else(|| panic!("{n}"));
        assert_eq!(find("Foo::vftable").kind, "vtable");
        assert_eq!(find("Bar::vftable_1").addr, Addr(0x2200));
        assert_eq!(find("Foo::typeinfo").kind, "class");
        assert_eq!(find("Foo::slot0").confidence, 0.6);
        // 0x1010 is used twice: shared stub, low confidence.
        assert_eq!(find("Foo::slot1").confidence, 0.3);
        assert_eq!(find("Bar::slot0").addr, Addr(0x1010));
    }

    #[test]
    fn rtti_skips_non_function_slots() {
        let j = r#"{"classes":[{"name":"C","typeinfo":"0x1","vtables":[{"address":"0x2","slots":["0x10","0x20"],"slot_info":[{"is_function":true},{"is_function":false}]}]}]}"#;
        let v = from_rtti(j).unwrap();
        assert!(v.iter().any(|e| e.name == "C::slot0"));
        assert!(!v.iter().any(|e| e.name == "C::slot1"));
    }

    #[test]
    fn tables_make_one_struct_per_shape() {
        let j = r#"{"tables":[
          {"addr":4096,"stride":16,"shape":"16:name,type4","score":1.0,"fields":[{"off":0,"width":8,"kind":"name","role":"name"},{"off":8,"width":4,"kind":"int","role":"type"},{"off":12,"width":4,"kind":"pad","role":""}]},
          {"addr":8192,"stride":16,"shape":"16:name,type4","score":2.0,"fields":[{"off":0,"width":8,"kind":"name","role":"name"},{"off":8,"width":4,"kind":"int","role":"type"},{"off":12,"width":4,"kind":"pad","role":""}]}]}"#;
        let v = from_tables(j).unwrap();
        assert_eq!(v.len(), 2, "pad skipped, one table per shape");
        assert_eq!(v[0].struct_name.as_deref(), Some("tbl_16_name_type4"));
        assert_eq!(v[0].addr, Addr(8192), "best-scoring table defines the struct");
        assert_eq!(v[1].offset, Some(8));
        assert_eq!(v[1].struct_size, Some(16));
    }

    #[test]
    fn match_map_accepts_list_and_object() {
        let a = from_match_map(r#"[{"addr":"0x10","name":"x","score":0.8},{"addr":32,"name":"y"}]"#).unwrap();
        assert_eq!((a[0].confidence, a[1].confidence, a[1].addr), (0.8, 0.5, Addr(32)));
        let b = from_match_map(r#"{"map":[{"addr":"0x10","name":"x","score":2.0}]}"#).unwrap();
        assert_eq!(b[0].confidence, 1.0, "clamped");
        assert!(from_match_map("42").is_err());
    }

    #[test]
    fn higher_confidence_wins_and_conflict_is_reported() {
        let e = vec![NameEntry::new(0x10, "low", "function", "rtti", 0.6), NameEntry::new(0x10, "high", "function", "sigs", 0.95)];
        let n = merge(e, &pri("rtti,sigs"));
        assert_eq!(n.names.len(), 1);
        assert_eq!(n.names[0].name, "high");
        assert_eq!(n.conflicts.len(), 1);
        assert_eq!(n.conflicts[0].decided_by, "confidence");
        assert_eq!(n.conflicts[0].losers[0].name, "low");
    }

    #[test]
    fn priority_breaks_ties() {
        let mk = || vec![NameEntry::new(0x10, "from_sigs", "function", "sigs", 0.9), NameEntry::new(0x10, "from_match", "function", "match", 0.9)];
        let a = merge(mk(), &pri("sigs,match"));
        assert_eq!((a.names[0].name.as_str(), a.conflicts[0].decided_by.as_str()), ("from_sigs", "priority"));
        let b = merge(mk(), &pri("match,sigs"));
        assert_eq!(b.names[0].name, "from_match");
    }

    #[test]
    fn same_name_agrees_without_conflict_and_kinds_do_not_clash() {
        let e = vec![
            NameEntry::new(0x10, "f", "function", "sigs", 0.9),
            NameEntry::new(0x10, "f", "function", "match", 0.7),
            NameEntry::new(0x10, "Foo::vftable", "vtable", "rtti", 0.95),
        ];
        let n = merge(e, &pri("sigs"));
        assert_eq!(n.names.len(), 2);
        assert!(n.conflicts.is_empty());
        assert_eq!(n.stats.inputs, 3);
    }

    #[test]
    fn unknown_priority_source_is_an_error() {
        assert!(parse_priority("sigs,bogus").is_err());
        assert_eq!(parse_priority("rtti, sigs").unwrap(), vec!["rtti", "sigs"]);
    }

    #[test]
    fn json_round_trip_and_hex_addresses() {
        let n = merge(vec![NameEntry::new(0x140001000, "f", "function", "sigs", 0.9)], &pri("sigs"));
        let s = n.to_json();
        assert!(s.contains("\"0x140001000\""), "{s}");
        assert!(!s.contains("struct_name"), "optional fields are omitted");
        assert_eq!(Names::from_json(&s).unwrap(), n);
    }

    #[test]
    fn struct_fields_group_by_struct_and_offset() {
        let mk = |src: &str, name: &str, c: f64| {
            let mut e = NameEntry::new(0x100, name, "struct-field", src, c);
            e.struct_name = Some("S".into());
            e.offset = Some(8);
            e
        };
        let n = merge(vec![mk("tables", "a", 0.7), mk("match", "b", 0.8)], &pri("tables"));
        assert_eq!(n.names.len(), 1);
        assert_eq!(n.names[0].name, "b");
        assert_eq!(n.conflicts.len(), 1);
    }
}
