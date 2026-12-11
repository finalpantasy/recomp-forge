use crate::model::{Call, Log};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

fn hex(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse::<u64>().ok().or_else(|| s.parse::<i64>().ok().map(|v| v as u64))
    }
}

/// Strip a glibc symbol version (`name@GLIBC_2.2.5`).
pub fn clean_sym(s: &str) -> &str {
    s.split('@').next().unwrap_or(s)
}

#[derive(Deserialize, Default)]
struct Line {
    n: Option<u64>,
    t: Option<u64>,
    i: Option<u64>,
    s: Option<String>,
    #[serde(default)]
    a: Vec<serde_json::Value>,
    #[serde(default)]
    str: BTreeMap<String, String>,
    /// call line: "r": null for functions that do not return; return line: hex string.
    r: Option<serde_json::Value>,
    x: Option<u64>,
    rs: Option<String>,
}

fn val(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::String(s) => hex(s),
        serde_json::Value::Number(n) => n.as_u64().or_else(|| n.as_i64().map(|i| i as u64)),
        _ => None,
    }
}

/// JSONL as written by `audit/` (and by any loader that adopts the same schema):
/// call `{"n":seq,"t":tid,"i":index,"s":sym,"a":[..],"str":{"0":".."}}`, return `{"t":tid,"x":index,"r":"0x.."}`.
pub fn parse_jsonl(text: &str) -> Result<Log> {
    parse_jsonl_reader(text.as_bytes(), usize::MAX)
}

/// Streaming JSONL reader that stops after `limit` calls (the original run can log tens of millions).
pub fn parse_jsonl_reader<R: std::io::BufRead>(rd: R, limit: usize) -> Result<Log> {
    let mut calls: Vec<Call> = Vec::new();
    let mut by_ti: HashMap<(u64, u64), usize> = HashMap::new();
    let mut bad = 0usize;
    let mut truncated = false;
    for (ln, line) in rd.lines().enumerate() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let l: Line = match serde_json::from_str(line) {
            Ok(l) => l,
            Err(e) => {
                // A run killed by a time limit can leave a half-written last line.
                bad += 1;
                if bad > 3 {
                    return Err(e).with_context(|| format!("line {}", ln + 1));
                }
                continue;
            }
        };
        if let (Some(s), Some(t)) = (&l.s, l.t) {
            if calls.len() >= limit {
                truncated = true;
                break;
            }
            let mut c = Call::new(clean_sym(s));
            c.tid = Some(t);
            c.seq = l.n.unwrap_or(calls.len() as u64);
            c.idx = l.i.unwrap_or(c.seq);
            for (k, a) in l.a.iter().take(6).enumerate() {
                c.args[k] = val(a);
            }
            for (k, v) in &l.str {
                if let Ok(k) = k.parse::<u8>() {
                    c.strs.insert(k, v.clone());
                }
            }
            if let Some(r) = &l.r {
                c.ret = val(r);
            }
            by_ti.insert((t, l.i.unwrap_or(0)), calls.len());
            calls.push(c);
        } else if let (Some(t), Some(x)) = (l.t, l.x) {
            if let Some(&ix) = by_ti.get(&(t, x)) {
                if let Some(r) = &l.r {
                    calls[ix].ret = val(r);
                }
                calls[ix].ret_str = l.rs.clone();
            }
        }
    }
    let attributed = !calls.is_empty() && calls.iter().all(|c| c.tid.is_some());
    let mut notes = vec![format!("jsonl: {} calls, {} threads", calls.len(), {
        let mut t: Vec<_> = calls.iter().filter_map(|c| c.tid).collect();
        t.sort();
        t.dedup();
        t.len()
    })];
    if truncated {
        notes.push(format!("stopped reading after {limit} calls"));
    }
    if bad > 0 {
        notes.push(format!("{bad} unparsable line(s) skipped"));
    }
    Ok(Log { calls, attributed, notes })
}

/// The recompiled loader's run log (`call: NAME`, `arg: NAME("str") fs=..`, `tid: NAME a0=.. a1=.. ret=.. host=ThreadId(N)`).
/// Only the main-phase calls are logged as `call:` lines, after the `init done, calling main` line; thread ids
/// exist only on the `tid:` lines, so most calls are unattributed.
pub fn parse_boot_log(text: &str) -> Result<Log> {
    let mut calls: Vec<Call> = Vec::new();
    let mut seen_main = false;
    let mut pre_main = 0usize;
    let mut fed = 0u64;
    let mut ended = false;
    for line in text.lines() {
        if line.starts_with("init done, calling main") {
            pre_main = calls.len();
            calls.clear();
            seen_main = true;
            continue;
        }
        if line.starts_with("STOP") {
            ended = true;
        }
        if let Some(rest) = line.strip_prefix("call: ") {
            let rest = rest.trim();
            let mut it = rest.split_whitespace();
            let name = it.next().unwrap_or("");
            let mut c = Call::new(clean_sym(name));
            c.seq = fed;
            c.idx = fed;
            fed += 1;
            if name == "syscall" {
                // `call: syscall N` is the loader naming a raw `syscall` instruction in guest code, which the
                // original never shows as a PLT call (a PLT `syscall()` import is logged without a number).
                if let Some(n) = it.next().and_then(|n| n.parse::<u64>().ok()) {
                    c.sym = "syscall_insn".into();
                    c.args[0] = Some(n);
                }
            }
            calls.push(c);
        } else if let Some(rest) = line.strip_prefix("arg: ") {
            // arg: NAME("string") fs=0x..
            let Some(p) = rest.find('(') else { continue };
            let name = clean_sym(&rest[..p]);
            let Some(e) = rest.rfind(")") else { continue };
            let inner = rest[p + 1..e].trim();
            let s = inner.strip_prefix('"').and_then(|x| x.strip_suffix('"')).map(unescape).unwrap_or_else(|| inner.to_string());
            let idx = if name.starts_with("__x") || name.starts_with("__lx") { 1u8 } else { 0 };
            match calls.last_mut() {
                Some(c) if c.sym == name && c.strs.is_empty() => {
                    c.strs.insert(idx, s);
                }
                _ => {
                    // Logged before `call:` lines start (init phase): the arg line is the only record.
                    let mut c = Call::new(name);
                    c.seq = fed;
                    c.idx = fed;
                    fed += 1;
                    c.strs.insert(idx, s);
                    calls.push(c);
                }
            }
        } else if let Some(rest) = line.strip_prefix("tid: ") {
            let mut it = rest.split_whitespace();
            let name = clean_sym(it.next().unwrap_or(""));
            let (mut a0, mut a1, mut ret, mut host) = (None, None, None, None);
            for w in it {
                if let Some(v) = w.strip_prefix("a0=") {
                    a0 = hex(v);
                } else if let Some(v) = w.strip_prefix("a1=") {
                    a1 = hex(v);
                } else if let Some(v) = w.strip_prefix("ret=") {
                    ret = hex(v);
                } else if let Some(v) = w.strip_prefix("host=ThreadId(") {
                    host = v.trim_end_matches(')').parse::<u64>().ok();
                }
            }
            if let Some(c) = calls.iter_mut().rev().take(8).find(|c| c.sym == name && c.ret.is_none()) {
                c.args[0] = a0;
                c.args[1] = a1;
                c.ret = ret;
                c.tid = host;
            }
        }
    }
    let attributed = !calls.is_empty() && calls.iter().all(|c| c.tid.is_some());
    let mut notes = vec![format!(
        "boot log: {} calls after main entry{}, thread known for {}",
        calls.len(),
        if seen_main { String::new() } else { " (no `init done` line: all lines kept)".into() },
        calls.iter().filter(|c| c.tid.is_some()).count()
    )];
    if pre_main > 0 {
        notes.push(format!("{pre_main} init-phase entries before main dropped"));
    }
    if ended {
        notes.push("log has a STOP line".into());
    }
    Ok(Log { calls, attributed, notes })
}

fn unescape(s: &str) -> String {
    // Rust Debug escapes: only \" \\ \n \t \r and \u{..} matter for paths.
    let mut o = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('n') => o.push('\n'),
            Some('t') => o.push('\t'),
            Some('r') => o.push('\r'),
            Some(x) => o.push(x),
            None => {}
        }
    }
    o
}

/// Detect the format from the first non-empty line.
pub fn parse_any(text: &str) -> Result<Log> {
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    if first.trim_start().starts_with('{') {
        parse_jsonl(text)
    } else {
        parse_boot_log(text)
    }
}

/// Read a log file, streaming JSONL and capping it at `limit` calls.
pub fn load_path(path: &str, limit: usize) -> Result<Log> {
    use std::io::{BufRead, BufReader};
    let f = std::fs::File::open(path).with_context(|| format!("open {path}"))?;
    let mut rd = BufReader::with_capacity(1 << 20, f);
    let first = {
        let b = rd.fill_buf()?;
        String::from_utf8_lossy(&b[..b.len().min(64)]).trim_start().to_string()
    };
    if first.starts_with('{') {
        parse_jsonl_reader(rd, limit)
    } else {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut rd, &mut bytes)?;
        parse_boot_log(&String::from_utf8_lossy(&bytes))
    }
}
