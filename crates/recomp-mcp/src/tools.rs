//! The tool implementations. Every tool takes a JSON argument object and returns compact JSON.
//! Inputs are only read; the one write is `cfg_build` with an explicit `out` path.

use anyhow::{anyhow, bail, Context, Result};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter};
use recomp_cfg::{Manifest, Options};
use recomp_core::{Addr, Arch, Image, Program, SymbolKind};
use recomp_db::Db;
use regex::RegexBuilder;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

pub type Args = Map<String, Value>;

/// Most serialized bytes one page of rows may take.
const BUDGET: usize = 40_000;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 500;

fn hex(a: u64) -> String {
    format!("{a:#x}")
}

// ------------------------------------------------------------------ arguments

fn arg_str<'a>(a: &'a Args, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn need_str<'a>(a: &'a Args, k: &str) -> Result<&'a str> {
    arg_str(a, k).ok_or_else(|| anyhow!("missing string argument `{k}`"))
}

fn arg_bool(a: &Args, k: &str, default: bool) -> bool {
    a.get(k).and_then(Value::as_bool).unwrap_or(default)
}

/// A number given as a JSON number or as a `0x..` / decimal string.
fn parse_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_i64().map(|i| i as u64)),
        Value::String(s) => Db::parse_num(s),
        _ => None,
    }
}

fn arg_u64(a: &Args, k: &str) -> Option<u64> {
    a.get(k).and_then(parse_u64)
}

fn arg_usize(a: &Args, k: &str, default: usize) -> usize {
    arg_u64(a, k).map(|v| v as usize).unwrap_or(default)
}

/// `offset` / `limit` of a paged tool.
fn paging(a: &Args) -> (usize, usize) {
    (arg_usize(a, "offset", 0), arg_usize(a, "limit", DEFAULT_LIMIT).clamp(1, MAX_LIMIT))
}

/// Add one page of `rows` to `out`: `total`, `offset`, `returned`, `items` and, when rows remain,
/// `next_offset` (pass it back as `offset`). A page also stops at a byte budget.
fn put_page(out: &mut Map<String, Value>, rows: &[Value], offset: usize, limit: usize) {
    let mut items = Vec::new();
    let mut bytes = 0;
    for r in rows.iter().skip(offset).take(limit) {
        bytes += r.to_string().len() + 1;
        if bytes > BUDGET && !items.is_empty() {
            break;
        }
        items.push(r.clone());
    }
    let end = offset + items.len();
    out.insert("total".into(), json!(rows.len()));
    out.insert("offset".into(), json!(offset));
    out.insert("returned".into(), json!(items.len()));
    if end < rows.len() {
        out.insert("next_offset".into(), json!(end));
    }
    out.insert("items".into(), Value::Array(items));
}

// ------------------------------------------------------------------ sessions

/// Function discovery result plus the cross-reference index, built once per session.
pub struct Built {
    pub prog: Program,
    pub db: Db,
    by_entry: HashMap<u64, usize>,
    consts: OnceLock<HashMap<u64, Vec<(u64, u64)>>>,
    pub build_ms: u128,
    pub source: &'static str,
}

impl Built {
    fn new(img: &Image, prog: Program, source: &'static str) -> Result<Built> {
        let t = Instant::now();
        let bytes = recomp_db::build::build(img, &prog, None)?;
        let db = Db::from_bytes(bytes)?;
        let by_entry = prog.functions.iter().enumerate().map(|(i, f)| (f.entry.0, i)).collect();
        Ok(Built { prog, db, by_entry, consts: OnceLock::new(), build_ms: t.elapsed().as_millis(), source })
    }

    fn function(&self, entry: u64) -> Option<&recomp_core::Function> {
        self.by_entry.get(&entry).map(|&i| &self.prog.functions[i])
    }

    /// Entry of the function that contains `a` (or `a` itself when it is an entry).
    fn entry_containing(&self, a: u64) -> Option<u64> {
        if self.by_entry.contains_key(&a) {
            return Some(a);
        }
        let row = self.db.func_containing(a)?;
        Some(self.db.tab(recomp_db::fmt::t::FUNCS).w(row, 0))
    }

    fn consts_of(&self, entry: u64) -> &[(u64, u64)] {
        let m = self.consts.get_or_init(|| {
            let t = self.db.tab(recomp_db::fmt::t::CONSTS);
            let mut m: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
            for i in 0..t.n {
                m.entry(t.w(i, 2)).or_default().push((t.w(i, 0), t.w(i, 1)));
            }
            m
        });
        m.get(&entry).map(Vec::as_slice).unwrap_or(&[])
    }
}

pub struct Session {
    pub handle: String,
    pub path: PathBuf,
    pub program_path: Option<PathBuf>,
    pub img: Image,
    is_elf: bool,
    built: Mutex<Option<Arc<Built>>>,
    rtti: OnceLock<std::result::Result<recomp_rtti::model::Output, String>>,
    names: Mutex<Option<Arc<Names>>>,
}

/// A recomp-names file with an address index.
pub struct Names {
    file: recomp_names::NamesFile,
    by_addr: HashMap<u64, usize>,
    path: PathBuf,
}

impl Names {
    fn load(path: &Path) -> Result<Names> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let file = recomp_names::NamesFile::from_json(&text).with_context(|| format!("parsing {}", path.display()))?;
        let by_addr = file.names.iter().enumerate().map(|(i, n)| (n.addr.0, i)).collect();
        Ok(Names { file, by_addr, path: path.to_path_buf() })
    }
    fn get(&self, a: u64) -> Option<&recomp_names::Name> {
        self.by_addr.get(&a).map(|&i| &self.file.names[i])
    }
}

impl Session {
    fn names_opt(&self) -> Option<Arc<Names>> {
        self.names.lock().unwrap().clone()
    }

    fn built_opt(&self) -> Option<Arc<Built>> {
        self.built.lock().unwrap().clone()
    }

    /// The analysis, running function discovery on first use.
    fn built(&self) -> Result<Arc<Built>> {
        if let Some(b) = self.built_opt() {
            return Ok(b);
        }
        let b = Arc::new(self.discover()?.0);
        *self.built.lock().unwrap() = Some(b.clone());
        Ok(b)
    }

    fn discover(&self) -> Result<(Built, Value)> {
        let elf = if self.img.arch == Arch::X86_64 {
            let bytes = std::fs::read(&self.path).with_context(|| format!("reading {}", self.path.display()))?;
            recomp_cfg::elf::read(&bytes, &self.img)
        } else {
            Default::default()
        };
        let opts = Options {
            extra_entries: elf.stubs.iter().map(|s| s.addr).collect(),
            names: elf.stubs.iter().map(|s| (s.addr, format!("{}@plt", s.name))).collect(),
            ..Default::default()
        };
        let (prog, st) = recomp_cfg::analyze(&self.img, &Manifest::default(), &opts);
        let stats = json!({
            "functions": st.functions, "blocks": st.blocks, "jump_tables": st.jump_tables,
            "unresolved_indirect": st.unresolved_indirect, "tail_calls": st.tail_calls,
            "no_return": st.no_return, "rounds": st.rounds, "analysis_ms": st.elapsed.as_millis(),
        });
        Ok((Built::new(&self.img, prog, "recomp-cfg")?, stats))
    }

    /// An address from a number, `0x..` string, or a symbol / function name.
    fn addr(&self, v: &Value) -> Result<u64> {
        match v {
            Value::Number(_) => return parse_u64(v).ok_or_else(|| anyhow!("bad address")),
            Value::String(s) if s.starts_with("0x") || s.starts_with("0X") || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit())) => {
                return parse_u64(v).ok_or_else(|| anyhow!("bad address {s}"));
            }
            _ => {}
        }
        let name = v.as_str().ok_or_else(|| anyhow!("expected an address or a name"))?;
        if let Some(b) = self.built_opt() {
            return b.db.resolve(name);
        }
        let hits: Vec<_> = self.img.symbols.iter().filter(|s| s.name == name && s.addr.0 != 0).collect();
        if let Some(s) = hits.iter().find(|s| s.kind == SymbolKind::Function).or(hits.first()) {
            return Ok(s.addr.0);
        }
        self.built()?.db.resolve(name)
    }

    fn describe(&self, a: u64) -> String {
        match self.built_opt() {
            Some(b) => b.db.describe(a),
            None => self.img.symbol_at(Addr(a)).map(|s| s.name.clone()).unwrap_or_default(),
        }
    }
}

#[derive(Default)]
pub struct Registry {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    next: Mutex<u32>,
}

fn arch_name(a: Arch) -> &'static str {
    match a {
        Arch::X86 => "x86",
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

impl Registry {
    fn session(&self, a: &Args) -> Result<Arc<Session>> {
        let h = need_str(a, "handle")?;
        self.sessions.lock().unwrap().get(h).cloned().ok_or_else(|| anyhow!("unknown handle {h:?}; call open_binary first"))
    }

    /// Run one tool. The error string is for the agent.
    pub fn call(&self, name: &str, a: &Args) -> std::result::Result<Value, String> {
        self.dispatch(name, a).map_err(|e| format!("{e:#}"))
    }

    fn dispatch(&self, name: &str, a: &Args) -> Result<Value> {
        match name {
            "open_binary" => return self.open_binary(a),
            "close_binary" => {
                let h = need_str(a, "handle")?;
                let gone = self.sessions.lock().unwrap().remove(h).is_some();
                return Ok(json!({ "closed": gone }));
            }
            _ => {}
        }
        let s = self.session(a)?;
        let s = &*s;
        match name {
            "cfg_build" => cfg_build(s, a),
            "function_info" => function_info(s, a),
            "xrefs" => xrefs(s, a),
            "search_strings" => search_strings(s, a),
            "find_constant" => find_constant(s, a),
            "disassemble" => disassemble(s, a),
            "lift_function" => lift_function(s, a),
            "rtti_classes" => rtti_classes(s, a),
            "coverage" => coverage(s, a),
            "load_names" => load_names(s, a),
            "find_function" => find_function(s, a),
            "names_stats" => names_stats(s),
            other => bail!("unknown tool {other:?}"),
        }
    }

    fn open_binary(&self, a: &Args) -> Result<Value> {
        let t = Instant::now();
        let path = PathBuf::from(need_str(a, "path")?);
        let program_path = arg_str(a, "program").map(PathBuf::from);
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let (cp, cpp) = (canon(&path), program_path.as_deref().map(canon));
        if let Some(s) = self.sessions.lock().unwrap().values().find(|s| canon(&s.path) == cp && s.program_path.as_deref().map(canon) == cpp) {
            let mut v = summary(s);
            v["cached"] = json!(true);
            return Ok(v);
        }
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let is_elf = bytes.starts_with(b"\x7fELF");
        let img = Image::parse(&bytes).with_context(|| format!("parsing {}", path.display()))?;
        drop(bytes);
        let built = match &program_path {
            Some(p) => {
                let prog = Program::load(p)?;
                if prog.arch != img.arch {
                    bail!("program arch {:?} does not match the binary's {:?}", prog.arch, img.arch);
                }
                Some(Arc::new(Built::new(&img, prog, "program.json")?))
            }
            None => None,
        };
        let handle = {
            let mut n = self.next.lock().unwrap();
            *n += 1;
            format!("b{n}")
        };
        let s = Arc::new(Session { handle: handle.clone(), path, program_path, img, is_elf, built: Mutex::new(built), rtti: OnceLock::new(), names: Mutex::new(None) });
        if let Some(np) = arg_str(a, "names") {
            *s.names.lock().unwrap() = Some(Arc::new(Names::load(Path::new(np))?));
        }
        let mut v = summary(&s);
        v["open_ms"] = json!(t.elapsed().as_millis());
        self.sessions.lock().unwrap().insert(handle, s);
        Ok(v)
    }
}

fn summary(s: &Session) -> Value {
    let img = &s.img;
    let mut v = json!({
        "handle": s.handle,
        "path": s.path.display().to_string(),
        "arch": arch_name(img.arch),
        "format": if s.is_elf { "elf" } else { "pe" },
        "base": hex(img.base.0),
        "entry": hex(img.entry.0),
        "sections": img.sections.len(),
        "exec_sections": img.exec_sections().count(),
        "symbols": img.symbols.len(),
    });
    match s.built_opt() {
        Some(b) => {
            v["functions"] = json!(b.prog.functions.len());
            v["analysis"] = json!(b.source);
            v["index_ms"] = json!(b.build_ms);
        }
        None => {
            v["analysis"] = json!("none yet: run cfg_build, or call any query tool and discovery runs on first use");
        }
    }
    v
}

// ------------------------------------------------------------------ names

fn load_names(s: &Session, a: &Args) -> Result<Value> {
    let n = Names::load(Path::new(need_str(a, "path")?))?;
    let v = json!({"path": n.path.display().to_string(), "names": n.file.names.len(), "tool": n.file.tool});
    *s.names.lock().unwrap() = Some(Arc::new(n));
    Ok(v)
}

fn need_names(s: &Session) -> Result<Arc<Names>> {
    s.names_opt().ok_or_else(|| anyhow!("no names loaded: call load_names (or open_binary with `names`) first"))
}

fn find_function(s: &Session, a: &Args) -> Result<Value> {
    let n = need_names(s)?;
    let re = regex_of(a, "name_pattern")?;
    let min = a.get("min_confidence").and_then(Value::as_f64).unwrap_or(0.0) as f32;
    let rule = arg_str(a, "rule");
    let (offset, limit) = paging(a);
    let rows: Vec<Value> = n
        .file
        .names
        .iter()
        .filter(|x| x.confidence >= min && rule.is_none_or(|r| x.rule == r) && re.is_match(&x.name))
        .map(|x| json!({"addr": hex(x.addr.0), "name": x.name, "rule": x.rule, "confidence": (x.confidence as f64 * 100.0).round() / 100.0, "evidence": x.evidence}))
        .collect();
    let mut out = Map::new();
    put_page(&mut out, &rows, offset, limit);
    Ok(Value::Object(out))
}

fn names_stats(s: &Session) -> Result<Value> {
    let n = need_names(s)?;
    let st = &n.file.stats;
    let mut bands = [0usize; 4];
    for x in &n.file.names {
        bands[if x.confidence >= 0.8 { 0 } else if x.confidence >= 0.6 { 1 } else if x.confidence >= 0.4 { 2 } else { 3 }] += 1;
    }
    Ok(json!({
        "path": n.path.display().to_string(), "tool": n.file.tool, "named": n.file.names.len(),
        "functions": st.functions, "unnamed_functions": st.unnamed_functions, "share_of_unnamed": st.share_of_unnamed,
        "by_rule": st.by_rule, "loggers": st.loggers,
        "confidence_bands": {"0.8+": bands[0], "0.6-0.8": bands[1], "0.4-0.6": bands[2], "below 0.4": bands[3]},
    }))
}

// ------------------------------------------------------------------ cfg_build

fn cfg_build(s: &Session, a: &Args) -> Result<Value> {
    let t = Instant::now();
    let (b, mut v) = s.discover()?;
    v["index_ms"] = json!(b.build_ms);
    if let Some(out) = arg_str(a, "out") {
        let mut p = b.prog.clone();
        p.sort();
        p.save(out).with_context(|| format!("writing {out}"))?;
        v["wrote"] = json!(out);
    }
    *s.built.lock().unwrap() = Some(Arc::new(b));
    v["total_ms"] = json!(t.elapsed().as_millis());
    Ok(v)
}

// ------------------------------------------------------------------ function_info

fn function_info(s: &Session, a: &Args) -> Result<Value> {
    let b = s.built()?;
    let target = a.get("addr_or_name").ok_or_else(|| anyhow!("missing `addr_or_name`"))?;
    let given = s.addr(target)?;
    let entry = b.entry_containing(given).ok_or_else(|| anyhow!("{} is not inside any discovered function", hex(given)))?;
    let f = b.function(entry).ok_or_else(|| anyhow!("no function at {}", hex(entry)))?;
    let limit = arg_usize(a, "limit", 25).clamp(1, MAX_LIMIT);
    let start = f.blocks.iter().map(|x| x.start.0).min().unwrap_or(entry);
    let end = f.blocks.iter().map(|x| x.end.0).max().unwrap_or(entry);
    let generated = s.names_opt().and_then(|n| n.get(entry).cloned());
    let name = f.name.clone().filter(|n| !n.is_empty()).or_else(|| generated.as_ref().map(|g| g.name.clone())).unwrap_or_else(|| b.db.describe(entry));

    let blocks: Vec<Value> = f
        .blocks
        .iter()
        .map(|x| {
            let edges: Vec<Value> = x
                .edges
                .iter()
                .map(|e| match e.target {
                    Some(t) => json!([format!("{:?}", e.kind), hex(t.0)]),
                    None => json!([format!("{:?}", e.kind)]),
                })
                .collect();
            json!({"start": hex(x.start.0), "end": hex(x.end.0), "edges": edges})
        })
        .collect();

    let all_callers = b.db.callers(entry);
    let (mut callees, mut seen) = (Vec::new(), std::collections::HashSet::new());
    let (mut strings, mut imports, mut data_named) = (Vec::new(), Vec::new(), 0usize);
    let (mut str_seen, mut imp_seen) = (std::collections::HashSet::new(), std::collections::HashSet::new());
    for x in b.db.xrefs_from(entry) {
        let target = x["target"].as_str().unwrap_or("").to_string();
        if x["type"] == "call" {
            if seen.insert(target.clone()) {
                callees.push(json!({"target": target, "name": x["name"], "kind": x["kind"]}));
            }
        } else if let Some(t) = x.get("string") {
            if str_seen.insert(target.clone()) {
                strings.push(json!({"addr": target, "site": x["site"], "text": t}));
            }
        } else if let Some(n) = x.get("import") {
            if imp_seen.insert(target.clone()) {
                imports.push(json!({"slot": target, "name": n}));
            }
        } else if x.get("name").is_some() {
            data_named += 1;
        }
    }
    let mut cs: Vec<Value> = b.consts_of(entry).iter().map(|&(v, site)| json!({"value": hex(v), "site": hex(site)})).collect();
    cs.sort_by(|x, y| x["site"].as_str().cmp(&y["site"].as_str()));

    let cap = |rows: &[Value]| -> Vec<Value> {
        let mut bytes = 0;
        rows.iter()
            .take(limit)
            .take_while(|r| {
                bytes += r.to_string().len();
                bytes < BUDGET / 5
            })
            .cloned()
            .collect()
    };
    let mut out = json!({
        "entry": hex(entry), "name": name, "start": hex(start), "end": hex(end), "size": end - start,
        "no_return": f.no_return, "jump_tables": f.jump_tables.len(),
        "block_count": blocks.len(), "blocks": cap(&blocks),
        "caller_count": all_callers.len(), "callers": cap(&all_callers),
        "callee_count": callees.len(), "callees": cap(&callees),
        "string_count": strings.len(), "strings": cap(&strings),
        "constant_count": cs.len(), "constants": cap(&cs),
        "import_count": imports.len(), "imports": cap(&imports),
        "named_data_refs": data_named,
    });
    if given != entry {
        out["queried"] = json!(hex(given));
    }
    if let Some(g) = generated {
        out["generated"] = json!({"name": g.name, "rule": g.rule, "confidence": (g.confidence as f64 * 100.0).round() / 100.0, "evidence": g.evidence, "alternatives": g.alternatives});
    }
    Ok(out)
}

// ------------------------------------------------------------------ xrefs, strings, constants

fn xrefs(s: &Session, a: &Args) -> Result<Value> {
    let b = s.built()?;
    let addr = s.addr(a.get("addr").ok_or_else(|| anyhow!("missing `addr`"))?)?;
    let dir = arg_str(a, "direction").unwrap_or("to");
    let (offset, limit) = paging(a);
    let rows = match dir {
        "to" => b.db.xrefs_to(addr),
        "from" => {
            let e = b.entry_containing(addr).ok_or_else(|| anyhow!("{} is not inside a function", hex(addr)))?;
            b.db.xrefs_from(e)
        }
        other => bail!("direction must be `to` or `from`, got {other:?}"),
    };
    let mut out = Map::new();
    out.insert("addr".into(), json!(hex(addr)));
    out.insert("name".into(), json!(b.db.describe(addr)));
    out.insert("direction".into(), json!(dir));
    put_page(&mut out, &rows, offset, limit);
    Ok(Value::Object(out))
}

fn regex_of(a: &Args, key: &str) -> Result<regex::Regex> {
    let p = need_str(a, key)?;
    let ci = !arg_bool(a, "case_sensitive", false);
    RegexBuilder::new(p).case_insensitive(ci).build().with_context(|| format!("bad regex {p:?}"))
}

fn search_strings(s: &Session, a: &Args) -> Result<Value> {
    let (offset, limit) = paging(a);
    let re = regex_of(a, "pattern")?;
    let mut out = Map::new();
    if arg_bool(a, "raw", false) {
        // Every printable run in the data sections (no function references; ASCII, UTF-16, UTF-8, Shift-JIS).
        let mut rows = Vec::new();
        for sec in s.img.sections.iter().filter(|x| !x.perms.x && !x.data.is_empty()) {
            let (hits, _) = recomp_sniff::strings::find(&sec.data, &[(0, sec.data.len())], 4, 100_000);
            for h in hits.into_iter().filter(|h| re.is_match(&h.text)) {
                rows.push(json!({"addr": hex(sec.vaddr.0 + h.offset), "enc": h.enc, "section": sec.name, "text": h.text}));
            }
        }
        rows.sort_by(|x, y| x["addr"].as_str().cmp(&y["addr"].as_str()));
        out.insert("mode".into(), json!("raw"));
        put_page(&mut out, &rows, offset, limit);
        return Ok(Value::Object(out));
    }
    let b = s.built()?;
    let (total, rows) = b.db.strings(Some(&format!("{}{}", if arg_bool(a, "case_sensitive", false) { "" } else { "(?i)" }, need_str(a, "pattern")?)), true, offset + limit)?;
    let _ = re;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(Value::Array(x)) = r.get_mut("xrefs") {
                x.truncate(20);
            }
            r
        })
        .collect();
    out.insert("mode".into(), json!("referenced"));
    let mut page = Map::new();
    put_page(&mut page, &rows, offset, limit);
    page.insert("total".into(), json!(total));
    if let Some(Value::Number(r)) = page.get("returned") {
        let end = offset + r.as_u64().unwrap_or(0) as usize;
        if end < total {
            page.insert("next_offset".into(), json!(end));
        } else {
            page.remove("next_offset");
        }
    }
    out.extend(page);
    Ok(Value::Object(out))
}

fn find_constant(s: &Session, a: &Args) -> Result<Value> {
    let b = s.built()?;
    let v = a.get("value").and_then(parse_u64).ok_or_else(|| anyhow!("missing numeric `value` (number or 0x string)"))?;
    let (offset, limit) = paging(a);
    let rows = b.db.consts(v);
    let mut out = Map::new();
    out.insert("value".into(), json!(hex(v)));
    put_page(&mut out, &rows, offset, limit);
    Ok(Value::Object(out))
}

// ------------------------------------------------------------------ disassemble

fn disassemble(s: &Session, a: &Args) -> Result<Value> {
    let addr = s.addr(a.get("addr").ok_or_else(|| anyhow!("missing `addr`"))?)?;
    let count = arg_usize(a, "count", 20).clamp(1, MAX_LIMIT);
    let img = &s.img;
    let bytes = img.bytes_at(Addr(addr));
    if bytes.is_empty() {
        bail!("{} is not in a mapped section with file data", hex(addr));
    }
    let mut rows = Vec::new();
    match img.arch {
        Arch::Aarch64 => {
            for k in 0..count {
                let at = addr + 4 * k as u64;
                let Some(w) = img.read_u32(Addr(at)) else { break };
                match recomp_coverage::a64::decode(w, at) {
                    Some(i) => rows.push(json!({"addr": hex(at), "bytes": format!("{w:08x}"), "text": format!("{} {}", i.mnemonic, i.operands).trim_end()})),
                    None => rows.push(json!({"addr": hex(at), "bytes": format!("{w:08x}"), "text": format!(".word {w:#x}")})),
                }
            }
        }
        arch => {
            let slice = &bytes[..bytes.len().min(count * 15)];
            let mut d = Decoder::with_ip(arch.bitness(), slice, addr, DecoderOptions::NONE);
            let mut f = IntelFormatter::new();
            f.options_mut().set_space_after_operand_separator(true);
            let mut ins = iced_x86::Instruction::default();
            while d.can_decode() && rows.len() < count {
                d.decode_out(&mut ins);
                let off = (ins.ip() - addr) as usize;
                let raw: String = slice[off..off + ins.len()].iter().map(|x| format!("{x:02x}")).collect();
                let mut text = String::new();
                if ins.is_invalid() {
                    text.push_str("(bad)");
                } else {
                    f.format(&ins, &mut text);
                }
                let mut row = json!({"addr": hex(ins.ip()), "bytes": raw, "text": text});
                let target = match ins.flow_control() {
                    FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                        Some(ins.near_branch_target()).filter(|t| *t != 0)
                    }
                    _ if ins.is_ip_rel_memory_operand() => Some(ins.ip_rel_memory_address()),
                    _ => None,
                };
                if let Some(t) = target {
                    row["ref"] = json!(hex(t));
                    let n = s.describe(t);
                    if !n.is_empty() {
                        row["ref_name"] = json!(n);
                    }
                }
                rows.push(row);
            }
        }
    }
    let name = s.describe(addr);
    Ok(json!({"addr": hex(addr), "name": name, "arch": arch_name(img.arch), "count": rows.len(), "instructions": rows}))
}

// ------------------------------------------------------------------ lift_function

fn lift_function(s: &Session, a: &Args) -> Result<Value> {
    let b = s.built()?;
    let given = s.addr(a.get("addr").ok_or_else(|| anyhow!("missing `addr`"))?)?;
    let entry = b.entry_containing(given).ok_or_else(|| anyhow!("{} is not inside any discovered function", hex(given)))?;
    let x64 = b.prog.arch == Arch::X86_64;
    let abi = if x64 && s.is_elf {
        recomp_lift::x64::sysv_abi(false, false)
    } else if x64 {
        recomp_lift::x64::win64_abi(false)
    } else {
        recomp_lift::passes::AbiConfig::default()
    };
    let optimize = arg_bool(a, "optimize", true);
    let (funcs, st) = recomp_lift::lift_program(&s.img, &b.prog, &[entry], optimize, &abi)?;
    let c = match b.prog.arch {
        Arch::X86_64 => recomp_lift::c_backend::emit_unit_x64(&funcs),
        Arch::Aarch64 => recomp_lift::c_backend::emit_unit(&funcs),
        o => bail!("no lifter for {o:?}"),
    };
    let lines: Vec<&str> = c.lines().collect();
    let offset = arg_usize(a, "offset", 0);
    let limit = arg_usize(a, "limit", 400).clamp(1, 4000);
    let (mut text, mut n) = (String::new(), 0);
    for l in lines.iter().skip(offset).take(limit) {
        if text.len() + l.len() > BUDGET * 2 && n > 0 {
            break;
        }
        text.push_str(l);
        text.push('\n');
        n += 1;
    }
    let mut v = json!({
        "entry": hex(entry), "name": b.db.describe(entry), "optimized": optimize,
        "instructions": st.insns, "unhandled": st.unhandled,
        "unhandled_at": st.unhandled_at.iter().take(50).map(|x| hex(*x)).collect::<Vec<_>>(),
        "total_lines": lines.len(), "offset": offset, "returned_lines": n,
        "c": text,
    });
    if offset + n < lines.len() {
        v["next_offset"] = json!(offset + n);
    }
    Ok(v)
}

// ------------------------------------------------------------------ rtti_classes

fn rtti_classes(s: &Session, a: &Args) -> Result<Value> {
    let (offset, limit) = paging(a);
    let r = s.rtti.get_or_init(|| {
        let bytes = std::fs::read(&s.path).map_err(|e| e.to_string())?;
        let mut o = recomp_rtti::scan(&bytes).map_err(|e| format!("{e:#}"))?;
        if let Some(b) = s.built_opt() {
            recomp_rtti::annotate(&mut o, &b.prog);
        }
        Ok(o)
    });
    let o = match r {
        Ok(o) => o,
        // A binary without RTTI (C code, stripped, no vtables) is a normal answer, not a failure.
        Err(e) => return Ok(json!({"all_classes": 0, "total": 0, "offset": 0, "returned": 0, "items": [], "note": e})),
    };
    let filter = arg_str(a, "filter").unwrap_or("").to_lowercase();
    let with_slots = arg_bool(a, "slots", false);
    let rows: Vec<Value> = o
        .classes
        .iter()
        .filter(|c| filter.is_empty() || c.name.to_lowercase().contains(&filter) || c.mangled.to_lowercase().contains(&filter))
        .map(|c| {
            let vts: Vec<Value> = c
                .vtables
                .iter()
                .map(|v| {
                    let mut j = json!({"addr": hex(v.address.0), "slots": v.slots.len(), "offset_to_top": v.offset_to_top});
                    if with_slots {
                        j["slot_addrs"] = json!(v.slots.iter().take(64).map(|x| hex(x.0)).collect::<Vec<_>>());
                    }
                    j
                })
                .collect();
            let bases: Vec<Value> = c.bases.iter().map(|x| json!({"name": x.name, "offset": x.offset, "virtual": x.r#virtual})).collect();
            json!({"name": c.name, "kind": c.kind, "typeinfo": hex(c.typeinfo.0), "bases": bases, "vtables": vts})
        })
        .collect();
    let mut out = Map::new();
    out.insert("abi".into(), json!(o.abi));
    out.insert("all_classes".into(), json!(o.classes.len()));
    put_page(&mut out, &rows, offset, limit);
    Ok(Value::Object(out))
}

// ------------------------------------------------------------------ coverage

/// Instructions the lifter does not handle, grouped by mnemonic. Whole program, or one function
/// when `addr` is given.
fn coverage(s: &Session, a: &Args) -> Result<Value> {
    let t = Instant::now();
    let b = s.built()?;
    let (offset, limit) = paging(a);
    let only = match a.get("addr") {
        Some(v) => {
            let g = s.addr(v)?;
            Some(b.entry_containing(g).ok_or_else(|| anyhow!("{} is not inside a function", hex(g)))?)
        }
        None => None,
    };
    struct Acc {
        count: u64,
        first: u64,
        functions: std::collections::BTreeSet<u64>,
    }
    let mut by: BTreeMap<String, Acc> = BTreeMap::new();
    let (mut total, mut unhandled, mut funcs) = (0u64, 0u64, 0u64);
    let note = |m: String, at: u64, f: u64, by: &mut BTreeMap<String, Acc>| {
        let e = by.entry(m).or_insert(Acc { count: 0, first: at, functions: Default::default() });
        e.count += 1;
        e.first = e.first.min(at);
        e.functions.insert(f);
    };
    match b.prog.arch {
        Arch::X86_64 | Arch::X86 => {
            for f in b.prog.functions.iter().filter(|f| only.map_or(true, |e| f.entry.0 == e)) {
                funcs += 1;
                for blk in &f.blocks {
                    let bytes = s.img.bytes_at(blk.start);
                    let n = ((blk.end.0 - blk.start.0) as usize).min(bytes.len());
                    let mut d = Decoder::with_ip(b.prog.arch.bitness(), &bytes[..n], blk.start.0, DecoderOptions::NONE);
                    while d.can_decode() {
                        let ins = d.decode();
                        total += 1;
                        if b.prog.arch == Arch::X86_64 && !recomp_lift::x64::handles(&ins) {
                            unhandled += 1;
                            note(recomp_coverage::x86::mnemonic_name(ins.mnemonic()), ins.ip(), f.entry.0, &mut by);
                        }
                    }
                }
            }
        }
        Arch::Aarch64 => {
            let select: Vec<u64> = only.into_iter().collect();
            let (fs, st) = recomp_lift::lift_program(&s.img, &b.prog, &select, false, &recomp_lift::passes::AbiConfig::default())?;
            funcs = fs.len() as u64;
            total = st.insns as u64;
            for at in st.unhandled_at {
                let Some(w) = s.img.read_u32(Addr(at)) else { continue };
                let m = recomp_coverage::a64::decode(w, at).map(|i| i.mnemonic.to_string()).unwrap_or_else(|| "(undecodable)".into());
                unhandled += 1;
                let f = b.entry_containing(at).unwrap_or(0);
                note(m, at, f, &mut by);
            }
        }
    }
    let mut rows: Vec<(String, Acc)> = by.into_iter().collect();
    rows.sort_by(|x, y| y.1.count.cmp(&x.1.count).then(x.0.cmp(&y.0)));
    let rows: Vec<Value> = rows
        .iter()
        .map(|(m, e)| json!({"mnemonic": m, "count": e.count, "functions": e.functions.len(), "first": hex(e.first)}))
        .collect();
    let mut out = Map::new();
    out.insert("arch".into(), json!(arch_name(b.prog.arch)));
    out.insert("functions_scanned".into(), json!(funcs));
    out.insert("instructions".into(), json!(total));
    out.insert("unhandled".into(), json!(unhandled));
    out.insert("ms".into(), json!(t.elapsed().as_millis()));
    if b.prog.arch == Arch::X86 {
        out.insert("note".into(), json!("no x86-32 lifter: counts decode only"));
    }
    put_page(&mut out, &rows, offset, limit);
    Ok(Value::Object(out))
}
