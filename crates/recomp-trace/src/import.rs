//! Text importers: regex line patterns, presets (hex, csv), and JSON lines.
use crate::format::*;
use anyhow::{anyhow, bail, Context, Result};
use regex::Regex;
use serde_json::Value;
use std::io::{BufRead, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    Hex,
    Csv,
    Jsonl,
}

pub const HEX_PATTERN: &str = r"^\s*(?:0[xX])?(?P<addr>[0-9a-fA-F]+)\s*$";
pub const CSV_PATTERN: &str = r"^\s*(?P<addr>[^,\s]*)\s*,\s*(?P<event>[A-Za-z_]+)\s*,\s*(?P<value>[^,\s]*)\s*(?:,\s*(?P<size>[^,\s]*)\s*)?$";

enum Mode {
    Regex { re: Regex, default_event: String },
    Json,
}

pub struct Importer {
    mode: Mode,
}

#[derive(Debug, Default, Clone)]
pub struct ImportStats {
    pub lines: u64,
    pub imported: u64,
    /// Non-blank lines that did not match or did not parse.
    pub skipped: u64,
    pub first_error: Option<String>,
}

/// Parse a number: `0x` prefix means hex; otherwise hex if `hex_default`, else decimal. Empty = 0.
pub fn parse_num(s: &str, hex_default: bool) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(r) => (r, 16),
        None => (s, if hex_default { 16 } else { 10 }),
    };
    u64::from_str_radix(digits, radix).with_context(|| format!("bad number {s:?}"))
}

/// Event name -> (kind, marker kind for named markers).
fn event_kind(name: &str) -> Result<(u8, Option<u32>)> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "block" | "b" | "bb" | "enter" | "blockenter" | "exec" => (kind::BLOCK, None),
        "call" | "c" => (kind::CALL, None),
        "ret" | "return" | "r" => (kind::RET, None),
        "write" | "w" | "store" | "memwrite" => (kind::WRITE, None),
        "marker" | "m" => (kind::MARKER, None),
        "frame" => (kind::MARKER, Some(MARKER_FRAME)),
        "input" => (kind::MARKER, Some(MARKER_INPUT)),
        "thread" | "t" | "switch" => (kind::THREAD, None),
        other => bail!("unknown event name {other:?}"),
    })
}

fn build(k: u8, mk: Option<u32>, addr: Option<u64>, value: u64, size: Option<u64>, mkind: Option<u64>) -> Result<Event> {
    let need = |a: Option<u64>| a.ok_or_else(|| anyhow!("missing address"));
    Ok(match k {
        kind::BLOCK => Event::Block(need(addr)?),
        kind::CALL => Event::Call(need(addr)?),
        kind::RET => Event::Ret,
        kind::WRITE => Event::Write { addr: need(addr)?, size: size.unwrap_or(8) as u8, value },
        kind::MARKER => Event::Marker { kind: mk.unwrap_or(mkind.unwrap_or(0) as u32), value },
        _ => Event::Thread(value as u32),
    })
}

impl Importer {
    pub fn from_preset(p: Preset) -> Importer {
        match p {
            Preset::Hex => Importer::from_pattern(HEX_PATTERN, Some("block")).unwrap(),
            Preset::Csv => Importer::from_pattern(CSV_PATTERN, None).unwrap(),
            Preset::Jsonl => Importer { mode: Mode::Json },
        }
    }

    /// Captures: `addr` (hex), `event` (name), `value` (0x hex or decimal), `size`, `kind`
    /// (marker kind; for markers without a `kind` group `size` is used). Without an `event` group
    /// every match is `default_event` (default "block").
    pub fn from_pattern(pattern: &str, default_event: Option<&str>) -> Result<Importer> {
        let re = Regex::new(pattern).context("bad --pattern regex")?;
        Ok(Importer { mode: Mode::Regex { re, default_event: default_event.unwrap_or("block").to_string() } })
    }

    /// Ok(None) for blank lines and lines that do not match the pattern.
    pub fn parse_line(&self, line: &str) -> Result<Option<Event>> {
        if line.trim().is_empty() {
            return Ok(None);
        }
        match &self.mode {
            Mode::Regex { re, default_event } => {
                let Some(c) = re.captures(line) else { return Ok(None) };
                let get = |n: &str| c.name(n).map(|m| m.as_str()).filter(|s| !s.trim().is_empty());
                let name = c.name("event").map(|m| m.as_str()).unwrap_or(default_event);
                let (k, mk) = event_kind(name)?;
                let addr = get("addr").map(|s| parse_num(s, true)).transpose()?;
                let value = get("value").map(|s| parse_num(s, false)).transpose()?.unwrap_or(0);
                let size = get("size").map(|s| parse_num(s, false)).transpose()?;
                let mkind = match get("kind") {
                    Some(s) => Some(parse_num(s, false)?),
                    None if k == kind::MARKER => size,
                    None => None,
                };
                Ok(Some(build(k, mk, addr, value, if k == kind::WRITE { size } else { None }, mkind)?))
            }
            Mode::Json => {
                let v: Value = serde_json::from_str(line)?;
                let name = ["ev", "event", "type"]
                    .iter()
                    .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
                    .ok_or_else(|| anyhow!("no ev field"))?;
                let num = |keys: &[&str]| -> Result<Option<u64>> {
                    for k in keys {
                        match v.get(*k) {
                            Some(Value::Number(n)) => return Ok(n.as_u64()),
                            Some(Value::String(s)) => return Ok(Some(parse_num(s, false)?)),
                            _ => {}
                        }
                    }
                    Ok(None)
                };
                if name.eq_ignore_ascii_case("regs") {
                    let mut regs = Vec::new();
                    if let Some(Value::Object(m)) = v.get("regs") {
                        for (k, x) in m {
                            let val = match x {
                                Value::Number(n) => n.as_u64().ok_or_else(|| anyhow!("bad reg value"))?,
                                Value::String(s) => parse_num(s, false)?,
                                _ => bail!("bad reg value"),
                            };
                            regs.push((k.parse::<u32>()?, val));
                        }
                    }
                    regs.sort();
                    return Ok(Some(Event::Regs(regs)));
                }
                let (k, mk) = event_kind(name)?;
                build(k, mk, num(&["addr", "pc"])?, num(&["value", "tid"])?.unwrap_or(0), num(&["size"])?, num(&["kind"])?)
                    .map(Some)
            }
        }
    }

    pub fn import<R: BufRead, W: Write>(&self, r: R, w: &mut TraceWriter<W>) -> Result<ImportStats> {
        let mut st = ImportStats::default();
        for line in r.lines() {
            let line = line?;
            st.lines += 1;
            if line.trim().is_empty() {
                continue;
            }
            match self.parse_line(&line) {
                Ok(Some(ev)) => {
                    w.write_event(&ev)?;
                    st.imported += 1;
                }
                Ok(None) => st.skipped += 1,
                Err(e) => {
                    st.skipped += 1;
                    st.first_error.get_or_insert_with(|| format!("line {}: {e}", st.lines));
                }
            }
        }
        Ok(st)
    }
}

/// One CSV line the `csv` preset reads back; None for Regs (use jsonl).
pub fn format_csv(e: &Event) -> Option<String> {
    Some(match e {
        Event::Block(a) => format!("{a:#x},block,0x0"),
        Event::Call(a) => format!("{a:#x},call,0x0"),
        Event::Ret => ",ret,0x0".to_string(),
        Event::Write { addr, size, value } => format!("{addr:#x},write,{value:#x},{size}"),
        Event::Marker { kind, value } => format!(",marker,{value:#x},{kind}"),
        Event::Thread(t) => format!(",thread,{t:#x}"),
        Event::Regs(_) => return None,
    })
}

/// One JSON line the `jsonl` importer reads back.
pub fn format_jsonl(e: &Event) -> String {
    use serde_json::json;
    match e {
        Event::Block(a) => json!({"ev":"block","addr":a}),
        Event::Call(a) => json!({"ev":"call","addr":a}),
        Event::Ret => json!({"ev":"ret"}),
        Event::Write { addr, size, value } => json!({"ev":"write","addr":addr,"size":size,"value":value}),
        Event::Regs(r) => {
            let m: serde_json::Map<String, Value> = r.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
            json!({"ev":"regs","regs":m})
        }
        Event::Marker { kind, value } => json!({"ev":"marker","kind":kind,"value":value}),
        Event::Thread(t) => json!({"ev":"thread","value":t}),
    }
    .to_string()
}

/// Human-readable line for `dump`.
pub fn format_text(i: u64, e: &Event) -> String {
    match e {
        Event::Block(a) => format!("{i:>10}  block   {a:#x}"),
        Event::Call(a) => format!("{i:>10}  call    {a:#x}"),
        Event::Ret => format!("{i:>10}  ret"),
        Event::Write { addr, size, value } => format!("{i:>10}  write   {addr:#x} size={size} value={value:#x}"),
        Event::Regs(r) => {
            let s: Vec<String> = r.iter().map(|(k, v)| format!("r{k}={v:#x}")).collect();
            format!("{i:>10}  regs    {}", s.join(" "))
        }
        Event::Marker { kind, value } => format!("{i:>10}  marker  kind={kind} value={value}"),
        Event::Thread(t) => format!("{i:>10}  thread  {t}"),
    }
}
