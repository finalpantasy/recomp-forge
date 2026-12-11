//! Parser for the boot loader's text log (`run/bootNN.log`).
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stop {
    /// host_exception | guest_exit | time_limit | unhandled_instruction | other
    pub kind: String,
    pub raw: String,
    pub code: Option<u64>,
    pub rip: Option<u64>,
    pub rva: Option<u64>,
    /// 0 read, 1 write, 8 execute (Windows ExceptionInformation[0])
    pub access: Option<u64>,
    pub address: Option<u64>,
    pub rsp: Option<u64>,
    pub exit_via: Option<String>,
    pub exit_code: Option<i64>,
    pub guest_addr: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ParsedLog {
    pub stop: Option<Stop>,
    pub import_calls: Option<u64>,
    pub last_imports: Vec<String>,
    pub most_called: Vec<(String, u64)>,
    /// `rt:` lines before the STOP line (oldest first, last 8).
    pub rt_tail: Vec<String>,
    /// `guest chain:` addresses, innermost first (optional loader line).
    pub chain: Vec<u64>,
    /// `guest rip:` (optional loader line): exact faulting guest instruction.
    pub guest_rip: Option<u64>,
    /// `guest regs:` key=value pairs (optional loader line).
    pub guest_regs: Vec<(String, u64)>,
    /// `guest this:` ptr and vtable (optional loader line).
    pub this_ptr: Option<u64>,
    pub this_vtable: Option<u64>,
    pub modules: Vec<Module>,
    pub lines: usize,
}

pub fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(|c: char| c == ',' || c == ')' || c == ';');
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u64::from_str_radix(s, 16).ok()
}

fn after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.find(key).map(|i| &s[i + key.len()..])
}

fn first_tok(s: &str) -> &str {
    s.split(|c: char| c.is_whitespace() || c == ',' || c == ')').next().unwrap_or("")
}

fn kv_pairs(s: &str) -> Vec<(String, u64)> {
    s.split_whitespace()
        .filter_map(|t| {
            let (k, v) = t.split_once('=')?;
            Some((k.to_string(), parse_hex(v)?))
        })
        .collect()
}

pub fn parse_stop(line: &str) -> Stop {
    let rest = line.trim_start_matches("STOP:").trim();
    let mut s = Stop { kind: "other".into(), raw: rest.to_string(), ..Default::default() };
    if rest.starts_with("host exception") {
        s.kind = "host_exception".into();
        s.code = after(rest, "exception ").and_then(|t| parse_hex(first_tok(t)));
        s.rip = after(rest, "at rip ").and_then(|t| parse_hex(first_tok(t)));
        s.rva = after(rest, "rva ").and_then(|t| parse_hex(first_tok(t)));
        s.access = after(rest, "access ").and_then(|t| first_tok(t).parse().ok());
        s.address = after(rest, "address ").and_then(|t| parse_hex(first_tok(t)));
        s.rsp = after(rest, "rsp ").and_then(|t| parse_hex(first_tok(t)));
    } else if rest.starts_with("guest exit") {
        s.kind = "guest_exit".into();
        s.exit_via = after(rest, "via ").map(|t| first_tok(t).to_string());
        s.exit_code = after(rest, "code ").and_then(|t| first_tok(t).parse().ok());
    } else if rest.starts_with("time limit") {
        s.kind = "time_limit".into();
    } else if rest.starts_with("unhandled instruction") {
        s.kind = "unhandled_instruction".into();
        s.guest_addr = after(rest, "at ").and_then(|t| parse_hex(first_tok(t)));
    }
    s
}

pub fn parse(text: &str) -> ParsedLog {
    let mut p = ParsedLog::default();
    let mut rt: Vec<&str> = Vec::new();
    #[derive(PartialEq)]
    enum Sec {
        None,
        Last,
        Most,
    }
    let mut sec = Sec::None;
    for line in text.lines() {
        p.lines += 1;
        if line.starts_with("STOP:") {
            if p.stop.is_none() {
                p.stop = Some(parse_stop(line));
                p.rt_tail = rt.iter().rev().take(8).rev().map(|s| s.to_string()).collect();
            }
            sec = Sec::None;
            continue;
        }
        if let Some(r) = line.strip_prefix("import calls so far:") {
            p.import_calls = r.trim().parse().ok();
            continue;
        }
        if line.starts_with("last import calls") {
            sec = Sec::Last;
            continue;
        }
        if line.starts_with("most called imports") {
            sec = Sec::Most;
            continue;
        }
        if line.starts_with("  ") && sec != Sec::None {
            let t = line.trim();
            if sec == Sec::Last {
                p.last_imports.push(t.to_string());
            } else if let Some((n, name)) = t.split_once(char::is_whitespace) {
                if let Ok(n) = n.parse::<u64>() {
                    p.most_called.push((name.trim().to_string(), n));
                }
            }
            continue;
        }
        sec = Sec::None;
        if let Some(r) = line.strip_prefix("rt:") {
            if p.stop.is_none() {
                rt.push(r.trim());
            }
        } else if let Some(r) = line.strip_prefix("guest chain:") {
            p.chain = r.split_whitespace().filter_map(parse_hex).collect();
        } else if let Some(r) = line.strip_prefix("guest rip:") {
            p.guest_rip = parse_hex(first_tok(r.trim()));
        } else if let Some(r) = line.strip_prefix("guest regs:") {
            p.guest_regs = kv_pairs(r);
        } else if let Some(r) = line.strip_prefix("guest this:") {
            let kv = kv_pairs(r);
            for (k, v) in kv {
                match k.as_str() {
                    "ptr" => p.this_ptr = Some(v),
                    "vtable" => p.this_vtable = Some(v),
                    _ => {}
                }
            }
        } else if let Some(r) = line.strip_prefix("module:") {
            let name = r.split_whitespace().find_map(|t| t.strip_prefix("name=")).unwrap_or("?").to_string();
            let kv = kv_pairs(r);
            let get = |k: &str| kv.iter().find(|(n, _)| n == k).map(|x| x.1);
            if let (Some(base), Some(size)) = (get("base"), get("size")) {
                p.modules.push(Module { name, base, size });
            }
        }
    }
    p
}

/// Run-length compress adjacent equal names.
pub fn rle(items: &[String]) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    for i in items {
        match out.last_mut() {
            Some((n, c)) if n == i => *c += 1,
            _ => out.push((i.clone(), 1)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_exception_line() {
        let s = parse_stop("STOP: host exception 0xc0000005 at rip 0x7ffa5d756d9b (lifted.dll rva 0x3b06d9b), access 0 address 0x4976552cb18, rsp 0xb84a4fe920, pc-ish 0x7ffa5d756d9b");
        assert_eq!(s.kind, "host_exception");
        assert_eq!(s.code, Some(0xc0000005));
        assert_eq!(s.rva, Some(0x3b06d9b));
        assert_eq!(s.access, Some(0));
        assert_eq!(s.address, Some(0x4976552cb18));
    }

    #[test]
    fn other_stops() {
        let s = parse_stop("STOP: guest exit via abort, code 134");
        assert_eq!((s.exit_via.as_deref(), s.exit_code), (Some("abort"), Some(134)));
        assert_eq!(parse_stop("STOP: time limit 40 s").kind, "time_limit");
        assert_eq!(parse_stop("STOP: unhandled instruction at 0x1eb912e (word 0xc148310f), rsp 0x4e94b40").guest_addr, Some(0x1eb912e));
    }
}
