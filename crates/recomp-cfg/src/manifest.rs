//! Manual overrides. One directive per line, `#` starts a comment:
//!
//! ```text
//! function <addr> [name]          # seed a function (and name it)
//! jumptable <jmp_addr> <t1> <t2>  # targets of an indirect jump, in case order
//! tailcall <jmp_addr>             # this jump (direct or indirect) is a tail call
//! noreturn <addr>                 # function (or import pointer slot) never returns
//! data <start> <end>              # [start, end) is never decoded as code
//! ```
//!
//! Addresses are hex (`0x...`) or decimal. Manifest lines win over analysis.

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct Manifest {
    pub functions: Vec<(u64, Option<String>)>,
    pub jumptables: HashMap<u64, Vec<u64>>,
    pub tailcalls: HashSet<u64>,
    pub noreturn: HashSet<u64>,
    /// Sorted `[start, end)` ranges.
    pub data: Vec<(u64, u64)>,
}

pub fn parse_addr(s: &str) -> Result<u64> {
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(&h.replace('_', ""), 16)
    } else {
        s.replace('_', "").parse::<u64>()
    };
    r.with_context(|| format!("bad address `{s}`"))
}

impl Manifest {
    pub fn load(path: impl AsRef<Path>) -> Result<Manifest> {
        let path = path.as_ref();
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&s).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let mut m = Manifest::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let t: Vec<&str> = line.split_whitespace().collect();
            let ln = n + 1;
            let addr = |i: usize| -> Result<u64> {
                let s = t.get(i).with_context(|| format!("line {ln}: missing address"))?;
                parse_addr(s).with_context(|| format!("line {ln}"))
            };
            match t[0] {
                "function" => m.functions.push((addr(1)?, t.get(2).map(|s| s.to_string()))),
                "jumptable" => {
                    let targets = (2..t.len()).map(&addr).collect::<Result<Vec<_>>>()?;
                    if targets.is_empty() {
                        bail!("line {ln}: jumptable needs at least one target");
                    }
                    m.jumptables.insert(addr(1)?, targets);
                }
                "tailcall" => {
                    m.tailcalls.insert(addr(1)?);
                }
                "noreturn" => {
                    m.noreturn.insert(addr(1)?);
                }
                "data" => {
                    let (s, e) = (addr(1)?, addr(2)?);
                    if e <= s {
                        bail!("line {ln}: data end must be above start");
                    }
                    m.data.push((s, e));
                }
                other => bail!("line {ln}: unknown directive `{other}`"),
            }
        }
        m.data.sort_unstable();
        Ok(m)
    }

    pub fn is_data(&self, a: u64) -> bool {
        let i = self.data.partition_point(|r| r.0 <= a);
        self.data[..i].iter().rev().take(8).any(|&(s, e)| a >= s && a < e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_all_directives() {
        let m = Manifest::parse(
            "# c\nfunction 0x10 main\njumptable 0x20 0x30 48 # tail\ntailcall 0x40\nnoreturn 0x50\ndata 0x60 0x70\n",
        )
        .unwrap();
        assert_eq!(m.functions, vec![(0x10, Some("main".into()))]);
        assert_eq!(m.jumptables[&0x20], vec![0x30, 48]);
        assert!(m.tailcalls.contains(&0x40) && m.noreturn.contains(&0x50));
        assert!(m.is_data(0x60) && m.is_data(0x6f) && !m.is_data(0x70) && !m.is_data(0x5f));
        assert!(Manifest::parse("bogus 1").is_err());
    }
}
