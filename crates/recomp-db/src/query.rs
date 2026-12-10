//! Queries over a mapped `.rdb`. Every query returns JSON rows; the CLI prints them as text or JSON.

use crate::fmt::{t, unbias, Db};
use crate::scan::{A64_REG, K_CALL, K_INDIRECT, K_NORET, K_TAIL};
use anyhow::{bail, Result};
use iced_x86::Register;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};

fn hex(a: u64) -> String {
    format!("{a:#x}")
}

pub fn call_kind(k: u64) -> &'static str {
    match k {
        K_CALL => "call",
        K_TAIL => "tail",
        K_NORET => "noreturn",
        K_INDIRECT => "indirect",
        _ => "?",
    }
}

fn xref_kind(k: u64) -> &'static str {
    match k & 0xFF {
        0 => "read",
        1 => "lea",
        2 => "flow",
        3 => "imm",
        4 => "write",
        _ => "?",
    }
}

pub fn reg_name(code: u32, arch: u32) -> String {
    if code >= A64_REG {
        return match code - A64_REG {
            31 => "sp".into(),
            n => format!("x{n}"),
        };
    }
    let _ = arch;
    Register::values().find(|r| *r as u32 == code).map(|r| format!("{r:?}").to_lowercase()).unwrap_or_else(|| format!("reg{code}"))
}

fn is_stack(code: u32) -> bool {
    matches!(code, c if c == Register::RSP as u32 || c == Register::RBP as u32 || c == Register::ESP as u32 || c == Register::EBP as u32 || c == A64_REG + 31 || c == A64_REG + 29)
}

impl Db {
    pub fn parse_num(s: &str) -> Option<u64> {
        let s = s.trim();
        if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            return u64::from_str_radix(&h.replace('_', ""), 16).ok();
        }
        if let Some(n) = s.strip_prefix('-') {
            return n.parse::<i64>().ok().map(|v| (-v) as u64);
        }
        s.parse::<u64>().ok()
    }

    fn sym_name(&self, i: usize) -> &str {
        let s = self.tab(t::SYMS);
        self.blob(s.w(i, 2), s.w(i, 3))
    }

    /// All symbol addresses with exactly this name.
    pub fn addrs_named(&self, name: &str) -> Vec<u64> {
        let (sn, sy) = (self.tab(t::SYMNAME), self.tab(t::SYMS));
        let (mut lo, mut hi) = (0, sn.n);
        while lo < hi {
            let m = (lo + hi) / 2;
            if self.sym_name(sn.w(m, 0) as usize) < name {
                lo = m + 1
            } else {
                hi = m
            }
        }
        let mut out = Vec::new();
        while lo < sn.n && self.sym_name(sn.w(lo, 0) as usize) == name {
            out.push(sy.w(sn.w(lo, 0) as usize, 0));
            lo += 1;
        }
        out
    }

    /// `0x..` address, a symbol name, or (last resort) bare hex.
    pub fn resolve(&self, s: &str) -> Result<u64> {
        if s.starts_with("0x") || s.starts_with("0X") {
            return Self::parse_num(s).ok_or_else(|| anyhow::anyhow!("bad address {s}"));
        }
        let a = self.addrs_named(s);
        if let Some(&f) = a.iter().find(|&&a| self.func_at_entry(a).is_some()) {
            return Ok(f);
        }
        if let Some(&f) = a.first() {
            return Ok(f);
        }
        if let Ok(v) = u64::from_str_radix(s, 16) {
            return Ok(v);
        }
        bail!("no symbol or address {s:?}")
    }

    fn func_at_entry(&self, a: u64) -> Option<usize> {
        let f = self.tab(t::FUNCS);
        let r = f.eq(a);
        (!r.is_empty()).then_some(r.start)
    }

    /// Function containing `a` (entry <= a < end): its row index.
    pub fn func_containing(&self, a: u64) -> Option<usize> {
        let f = self.tab(t::FUNCS);
        let i = f.lower(a.saturating_add(1));
        // functions may nest by range only through chunks; look at the closest few predecessors
        (i.saturating_sub(4)..i).rev().find(|&k| a >= f.w(k, 0) && a < f.w(k, 1))
    }

    pub fn func_name(&self, row: usize) -> Option<String> {
        let f = self.tab(t::FUNCS);
        (f.w(row, 3) != 0).then(|| self.blob(f.w(row, 2), f.w(row, 3)).to_string())
    }

    /// "name", "name+0x10" or "" for an address.
    pub fn describe(&self, a: u64) -> String {
        let sy = self.tab(t::SYMS);
        let i = sy.lower(a.saturating_add(1));
        for k in (i.saturating_sub(8)..i).rev() {
            let (addr, size) = (sy.w(k, 0), sy.w(k, 1) & ((1 << 56) - 1));
            if addr == a {
                return self.sym_name(k).to_string();
            }
            if a < addr + size {
                return format!("{}+{:#x}", self.sym_name(k), a - addr);
            }
        }
        if let Some(r) = self.func_containing(a) {
            let f = self.tab(t::FUNCS);
            let e = f.w(r, 0);
            let n = self.func_name(r).unwrap_or_else(|| format!("fn_{e:x}"));
            return if e == a { n } else { format!("{n}+{:#x}", a - e) };
        }
        String::new()
    }

    fn import_name(&self, iat: u64) -> Option<&str> {
        let im = self.tab(t::IMPORTS);
        let r = im.eq(iat);
        (!r.is_empty()).then(|| self.blob(im.w(r.start, 1), im.w(r.start, 2)))
    }

    fn string_at(&self, a: u64) -> Option<(u64, String)> {
        let st = self.tab(t::STRINGS);
        let i = st.lower(a.saturating_add(1));
        let k = i.checked_sub(1)?;
        let (addr, meta) = (st.w(k, 0), st.w(k, 1));
        let n = meta >> 8;
        let bytes = if meta & 0xFF == 1 { (n + 1) * 2 } else { n + 1 };
        (a < addr + bytes).then(|| (addr, self.blob(st.w(k, 2), n).to_string()))
    }


    pub fn callers(&self, target: u64) -> Vec<Value> {
        let c = self.tab(t::CALLS_T);
        c.eq(target)
            .map(|i| json!({"site": hex(c.w(i, 1)), "caller": hex(c.w(i, 2)), "caller_name": self.describe(c.w(i, 2)), "kind": call_kind(c.w(i, 3))}))
            .collect()
    }

    pub fn callees(&self, f: u64) -> Vec<Value> {
        let c = self.tab(t::CALLS_C);
        let mut out: Vec<Value> = c
            .eq(f)
            .map(|i| json!({"site": hex(c.w(i, 1)), "callee": hex(c.w(i, 2)), "callee_name": self.describe(c.w(i, 2)), "kind": call_kind(c.w(i, 3))}))
            .collect();
        let x = self.tab(t::XREF_F);
        for i in x.eq(f) {
            if let Some(n) = self.import_name(x.w(i, 2)) {
                out.push(json!({"site": hex(x.w(i, 1)), "callee": hex(x.w(i, 2)), "callee_name": n, "kind": "import"}));
            }
        }
        out
    }

    pub fn xrefs_to(&self, a: u64) -> Vec<Value> {
        let mut out = self.callers(a);
        for v in &mut out {
            v["type"] = json!("call");
        }
        let x = self.tab(t::XREF_T);
        for i in x.eq(a) {
            out.push(json!({"type": "data", "site": hex(x.w(i, 1)), "fn": hex(x.w(i, 2)), "fn_name": self.describe(x.w(i, 2)), "kind": xref_kind(x.w(i, 3)), "size": x.w(i, 3) >> 8}));
        }
        out
    }

    pub fn xrefs_from(&self, f: u64) -> Vec<Value> {
        let x = self.tab(t::XREF_F);
        let mut out: Vec<Value> = x
            .eq(f)
            .map(|i| {
                let tg = x.w(i, 2);
                let mut v = json!({"type": "data", "site": hex(x.w(i, 1)), "target": hex(tg), "kind": xref_kind(x.w(i, 3))});
                if let Some(n) = self.import_name(tg) {
                    v["import"] = json!(n);
                } else if let Some((_, s)) = self.string_at(tg) {
                    v["string"] = json!(s);
                } else {
                    let d = self.describe(tg);
                    if !d.is_empty() {
                        v["name"] = json!(d);
                    }
                }
                v
            })
            .collect();
        let c = self.tab(t::CALLS_C);
        for i in c.eq(f) {
            out.push(json!({"type": "call", "site": hex(c.w(i, 1)), "target": hex(c.w(i, 2)), "name": self.describe(c.w(i, 2)), "kind": call_kind(c.w(i, 3))}));
        }
        out
    }

    pub fn strings(&self, grep: Option<&str>, with_xrefs: bool, limit: usize) -> Result<(usize, Vec<Value>)> {
        let re = grep.map(Regex::new).transpose()?;
        let (st, x) = (self.tab(t::STRINGS), self.tab(t::XREF_T));
        let (mut total, mut out) = (0, Vec::new());
        for i in 0..st.n {
            let (addr, meta) = (st.w(i, 0), st.w(i, 1));
            let n = meta >> 8;
            let txt = self.blob(st.w(i, 2), n);
            if re.as_ref().is_some_and(|r| !r.is_match(txt)) {
                continue;
            }
            total += 1;
            if out.len() >= limit {
                continue;
            }
            let mut v = json!({"addr": hex(addr), "enc": if meta & 0xFF == 1 { "utf16le" } else { "ascii" }, "text": txt});
            if with_xrefs {
                let bytes = if meta & 0xFF == 1 { (n + 1) * 2 } else { n + 1 };
                let refs: Vec<Value> = x.range(addr, addr + bytes - 1).map(|k| json!({"site": hex(x.w(k, 1)), "fn": hex(x.w(k, 2)), "fn_name": self.describe(x.w(k, 2))})).collect();
                v["xrefs"] = Value::Array(refs);
            }
            out.push(v);
        }
        Ok((total, out))
    }

    /// Stored forms of an immediate that the user may have meant (zero- and sign-extended).
    pub fn const_candidates(v: u64) -> Vec<u64> {
        let mut c = vec![v];
        for w in [8u32, 16, 32] {
            let m = (1u64 << w) - 1;
            if v <= m && v >> (w - 1) & 1 == 1 {
                c.push(v | !m);
            }
            if v >> (w - 1) == u64::MAX >> (w - 1) {
                c.push(v & m);
            }
        }
        c.sort_unstable();
        c.dedup();
        c
    }

    pub fn consts(&self, v: u64) -> Vec<Value> {
        let c = self.tab(t::CONSTS);
        let mut out = Vec::new();
        for cand in Self::const_candidates(v) {
            for i in c.eq(cand) {
                out.push(json!({"value": hex(cand), "site": hex(c.w(i, 1)), "fn": hex(c.w(i, 2)), "fn_name": self.describe(c.w(i, 2))}));
            }
        }
        out
    }

    pub fn fields(&self, disp: i64, size: Option<u64>, stack: bool) -> Vec<Value> {
        let f = self.tab(t::FIELDS);
        let mut out = Vec::new();
        for i in f.eq(crate::fmt::bias(disp)) {
            let m = f.w(i, 3);
            let (base, sz, wr) = ((m & 0xFFFF) as u32, (m >> 16) & 0xFF, (m >> 24) & 1);
            if size.is_some_and(|s| s != sz) || (!stack && is_stack(base)) {
                continue;
            }
            out.push(json!({"disp": unbias(f.w(i, 0)), "site": hex(f.w(i, 1)), "fn": hex(f.w(i, 2)), "fn_name": self.describe(f.w(i, 2)), "base": reg_name(base, self.arch), "size": sz, "write": wr == 1}));
        }
        out
    }

    pub fn vtables(&self, min: u64, limit: usize) -> (usize, Vec<Value>) {
        let (vt, ve, x) = (self.tab(t::VTABLES), self.tab(t::VT_ENTRIES), self.tab(t::XREF_T));
        let sel: Vec<usize> = (0..vt.n).filter(|&i| vt.w(i, 1) >= min).collect();
        let rows = sel
            .iter()
            .take(limit)
            .map(|&i| {
                let (addr, n, first) = (vt.w(i, 0), vt.w(i, 1), vt.w(i, 2) as usize);
                let entries: Vec<Value> = (0..n as usize).map(|k| json!({"slot": k, "fn": hex(ve.w(first + k, 0)), "name": self.describe(ve.w(first + k, 0))})).collect();
                let refs: Vec<Value> = x.range(addr, addr + n * self.ptr as u64 - 1).map(|k| json!({"site": hex(x.w(k, 1)), "fn": hex(x.w(k, 2)), "fn_name": self.describe(x.w(k, 2))})).collect();
                json!({"addr": hex(addr), "name": self.describe(addr), "count": n, "entries": entries, "xrefs": refs})
            })
            .collect();
        (sel.len(), rows)
    }

    pub fn imports(&self, grep: Option<&str>) -> Result<Vec<Value>> {
        let re = grep.map(Regex::new).transpose()?;
        let (im, x, th) = (self.tab(t::IMPORTS), self.tab(t::XREF_T), self.tab(t::THUNKS));
        let mut out = Vec::new();
        for i in 0..im.n {
            let (iat, name) = (im.w(i, 0), self.blob(im.w(i, 1), im.w(i, 2)));
            if re.as_ref().is_some_and(|r| !r.is_match(name)) {
                continue;
            }
            let mut sites: Vec<Value> = x.eq(iat).map(|k| json!({"site": hex(x.w(k, 1)), "fn": hex(x.w(k, 2)), "fn_name": self.describe(x.w(k, 2)), "via": "iat"})).collect();
            // jmp [iat] thunks: their callers reach the import too
            for k in 0..th.n {
                if th.w(k, 1) == iat {
                    for c in self.callers(th.w(k, 0)) {
                        let mut c = c;
                        c["via"] = json!("thunk");
                        sites.push(c);
                    }
                }
            }
            out.push(json!({"iat": hex(iat), "name": name, "call_sites": sites.len(), "sites": sites}));
        }
        Ok(out)
    }

    /// Shortest call path (BFS over direct and resolved calls); entries of the path are function addresses.
    pub fn path(&self, from: u64, to: u64) -> Option<Vec<u64>> {
        let c = self.tab(t::CALLS_C);
        let mut prev: HashMap<u64, u64> = HashMap::new();
        let mut q = VecDeque::from([from]);
        prev.insert(from, from);
        while let Some(u) = q.pop_front() {
            if u == to {
                break;
            }
            for i in c.eq(u) {
                let v = c.w(i, 2);
                if let std::collections::hash_map::Entry::Vacant(e) = prev.entry(v) {
                    e.insert(u);
                    q.push_back(v);
                }
            }
        }
        prev.get(&to)?;
        let mut p = vec![to];
        while *p.last().unwrap() != from {
            p.push(prev[p.last().unwrap()]);
        }
        p.reverse();
        Some(p)
    }

    pub fn stats(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("arch".into(), json!(["x86", "x86-64", "aarch64"][self.arch as usize]));
        m.insert("base".into(), json!(hex(self.base)));
        m.insert("file_bytes".into(), json!(self.file_len()));
        for (i, n) in t::NAMES.iter().enumerate() {
            let tb = self.tab(i);
            m.insert((*n).into(), json!(tb.n));
        }
        let c = self.tab(t::CALLS_T);
        let (mut best, mut best_n) = (0, 0);
        let mut i = 0;
        while i < c.n {
            let tg = c.w(i, 0);
            let r = c.eq(tg);
            if r.len() > best_n {
                (best, best_n) = (tg, r.len());
            }
            i = r.end;
        }
        m.insert("most_called".into(), json!({"addr": hex(best), "name": self.describe(best), "callers": best_n}));
        Value::Object(m)
    }
}
