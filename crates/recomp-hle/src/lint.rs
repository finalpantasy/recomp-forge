//! Static lint of hand-written Linux import implementations against the signature DB.
//!
//! The extractor is a token-level scanner, not a Rust parser: it finds match arms of the form
//! `"name" | "other" => <handler>` where the handler is a closure, a function name or a macro
//! call, then records how the body reads the guest register file (`r.arg(N)` = rdi, rsi, rdx,
//! rcx, r8, r9; `r.xmm_f64(N)`; `r.xmm_f32(N)`; `r.gpr[RDI]`...) and what it writes back. Calls
//! that pass the register file to another function are followed up to four levels deep.

use crate::sigdb::{Db, Kind, Sig};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub struct Src {
    pub path: String,
    pub text: Vec<u8>,
}

impl Src {
    fn line(&self, pos: usize) -> usize {
        self.text[..pos.min(self.text.len())].iter().filter(|&&c| c == b'\n').count() + 1
    }
}

/// Load `*.rs` files under each dir (skipping `tests*` files).
pub fn load_sources(dirs: &[PathBuf]) -> std::io::Result<Vec<Src>> {
    let mut out = vec![];
    for d in dirs {
        let mut files: Vec<_> = std::fs::read_dir(d)?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        files.sort();
        for p in files {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if p.extension().and_then(|e| e.to_str()) != Some("rs") || stem.starts_with("tests") {
                continue;
            }
            out.push(Src { path: display_path(&p), text: std::fs::read(&p)? });
        }
    }
    Ok(out)
}

fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    match s.find("crates/") {
        Some(i) => s[i..].to_string(),
        None => s,
    }
}

// ---- scanner helpers -------------------------------------------------------------------------

fn is_id(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// If a comment or literal starts at `i`, the index just past it.
fn skip_lit(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    match b[i] {
        b'/' if i + 1 < n && b[i + 1] == b'/' => Some(b[i..].iter().position(|&c| c == b'\n').map_or(n, |p| i + p)),
        b'/' if i + 1 < n && b[i + 1] == b'*' => Some(find(b, i + 2, b"*/").map_or(n, |p| p + 2)),
        b'r' if i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'#') && (i == 0 || !is_id(b[i - 1])) => {
            let mut j = i + 1;
            let mut h = 0;
            while j < n && b[j] == b'#' {
                h += 1;
                j += 1;
            }
            if j >= n || b[j] != b'"' {
                return None;
            }
            let mut close = vec![b'"'];
            close.extend(std::iter::repeat(b'#').take(h));
            Some(find(b, j + 1, &close).map_or(n, |p| p + close.len()))
        }
        b'"' => {
            let mut j = i + 1;
            while j < n && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            Some((j + 1).min(n))
        }
        b'\'' => {
            if i + 2 < n && b[i + 1] != b'\\' && b[i + 2] == b'\'' {
                Some(i + 3)
            } else if i + 1 < n && b[i + 1] == b'\\' {
                let end = (i + 12).min(n);
                b[i + 2..end].iter().position(|&c| c == b'\'').map(|p| i + 3 + p)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn find(b: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    if from >= b.len() {
        return None;
    }
    b[from..].windows(pat.len()).position(|w| w == pat).map(|p| p + from)
}

/// Index just past the bracket that closes the one at `open`.
fn balanced(b: &[u8], open: usize) -> usize {
    let mut d = 0i32;
    let mut i = open;
    while i < b.len() {
        if let Some(j) = skip_lit(b, i) {
            i = j;
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => d += 1,
            b')' | b']' | b'}' => {
                d -= 1;
                if d == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    b.len()
}

/// End of an expression starting at `i`: the first depth-0 `,` or unmatched closer.
fn expr_end(b: &[u8], mut i: usize) -> usize {
    let mut d = 0i32;
    while i < b.len() {
        if let Some(j) = skip_lit(b, i) {
            i = j;
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => d += 1,
            b')' | b']' | b'}' => {
                if d == 0 {
                    return i;
                }
                d -= 1;
            }
            b',' if d == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    b.len()
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn ident_at(b: &[u8], i: usize) -> &[u8] {
    let mut j = i;
    while j < b.len() && is_id(b[j]) {
        j += 1;
    }
    &b[i..j]
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ---- index of functions and macros -------------------------------------------------------------

#[derive(Clone)]
struct FnDef {
    src: usize,
    reg: String,
    body: (usize, usize),
}

#[derive(Default)]
struct Index {
    fns: HashMap<String, Vec<FnDef>>,
    macros: HashMap<String, (usize, usize, usize)>,
}

fn build_index(srcs: &[Src]) -> Index {
    let mut ix = Index::default();
    for (si, src) in srcs.iter().enumerate() {
        let b = &src.text;
        let mut i = 0;
        while i < b.len() {
            if let Some(j) = skip_lit(b, i) {
                i = j;
                continue;
            }
            if is_id(b[i]) && (i == 0 || !is_id(b[i - 1])) {
                let id = ident_at(b, i);
                let after = i + id.len();
                if id == b"fn" && b.get(after) == Some(&b' ') {
                    let ns = skip_ws(b, after);
                    let name = s(ident_at(b, ns));
                    let mut p = ns + name.len();
                    if b.get(p) == Some(&b'<') {
                        let mut d = 0;
                        while p < b.len() {
                            match b[p] {
                                b'<' => d += 1,
                                b'>' if b[p - 1] != b'-' => {
                                    d -= 1;
                                    if d == 0 {
                                        p += 1;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            p += 1;
                        }
                    }
                    if b.get(p) == Some(&b'(') {
                        let pe = balanced(b, p);
                        let params = s(&b[p + 1..pe - 1]);
                        let reg = params.split(',').find(|x| x.contains("Regs")).and_then(|x| x.split(':').next()).map(|x| x.trim().trim_start_matches("mut ").to_string());
                        let mut q = pe;
                        while q < b.len() && b[q] != b'{' && b[q] != b';' {
                            q += 1;
                        }
                        if let (Some(reg), true) = (reg, q < b.len() && b[q] == b'{') {
                            let be = balanced(b, q);
                            ix.fns.entry(name).or_default().push(FnDef { src: si, reg, body: (q, be) });
                        }
                    }
                } else if id == b"macro_rules" && b.get(after) == Some(&b'!') {
                    let ns = skip_ws(b, after + 1);
                    let name = s(ident_at(b, ns));
                    let mut q = ns + name.len();
                    while q < b.len() && b[q] != b'{' {
                        q += 1;
                    }
                    let be = balanced(b, q);
                    ix.macros.insert(name, (si, q, be));
                }
                i = after;
                continue;
            }
            i += 1;
        }
    }
    ix
}

// ---- register-use extraction ---------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
pub struct Usage {
    /// gpr arg slot -> casts seen on reads
    pub gpr: BTreeMap<usize, Width>,
    /// xmm slot -> widths read (32 or 64)
    pub xmm: BTreeMap<usize, BTreeSet<u8>>,
    pub dynamic: bool,
    pub unresolved: bool,
    pub ret_int: bool,
    pub ret_float: BTreeSet<u8>,
}

#[derive(Default, Clone, Debug)]
pub struct Width {
    pub narrow: bool,
    pub wide: bool,
}

const GPR_NAMES: [&str; 6] = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"];

fn cast_after(b: &[u8], i: usize) -> Option<&'static str> {
    let j = skip_ws(b, i);
    if b.get(j..j + 3) != Some(b"as ") {
        return None;
    }
    let t = s(ident_at(b, skip_ws(b, j + 2)));
    Some(match t.as_str() {
        "i8" | "u8" | "i16" | "u16" | "i32" | "u32" | "bool" | "c_int" => "narrow",
        "i64" | "u64" | "usize" | "isize" => "wide",
        _ => return None,
    })
}

fn scan_usage(srcs: &[Src], ix: &Index, si: usize, range: (usize, usize), reg: &str, depth: u32, u: &mut Usage) {
    let b = &srcs[si].text[..range.1];
    let r = reg.as_bytes();
    let mut i = range.0;
    while i < b.len() {
        if let Some(j) = skip_lit(b, i) {
            i = j;
            continue;
        }
        let at_word = is_id(b[i]) && (i == 0 || (!is_id(b[i - 1]) && b[i - 1] != b'.' && b[i - 1] != b'$'));
        if !at_word {
            i += 1;
            continue;
        }
        let id = ident_at(b, i);
        let end = i + id.len();
        if id != r {
            i = end;
            continue;
        }
        if b.get(end) == Some(&b'.') {
            let m = s(ident_at(b, end + 1));
            let mut p = end + 1 + m.len();
            match m.as_str() {
                "arg" if b.get(p) == Some(&b'(') => {
                    let close = balanced(b, p);
                    let inner = s(&b[p + 1..close - 1]);
                    match inner.trim().parse::<usize>() {
                        Ok(n) if n < 6 => {
                            let w = u.gpr.entry(n).or_default();
                            classify_read(b, close, i, w);
                        }
                        _ => u.dynamic = true,
                    }
                    p = close;
                }
                "xmm_f64" | "xmm_f32" if b.get(p) == Some(&b'(') => {
                    let close = balanced(b, p);
                    if let Ok(n) = s(&b[p + 1..close - 1]).trim().parse::<usize>() {
                        u.xmm.entry(n).or_default().insert(if m == "xmm_f32" { 32 } else { 64 });
                    } else {
                        u.dynamic = true;
                    }
                    p = close;
                }
                "xmm" if b.get(p) == Some(&b'[') => {
                    let close = balanced(b, p);
                    if let Ok(n) = s(&b[p + 1..close - 1]).trim().parse::<usize>() {
                        u.xmm.entry(n).or_default().insert(64);
                    }
                    p = close;
                }
                "gpr" if b.get(p) == Some(&b'[') => {
                    let close = balanced(b, p);
                    let k = s(&b[p + 1..close - 1]);
                    let k = k.trim();
                    if let Some(n) = GPR_NAMES.iter().position(|g| *g == k) {
                        let w = u.gpr.entry(n).or_default();
                        classify_read(b, close, i, w);
                    } else if k == "RAX" {
                        u.ret_int = true;
                    }
                    p = close;
                }
                "set_ret" => u.ret_int = true,
                "set_xmm_f64" => {
                    u.ret_float.insert(64);
                }
                "set_xmm_f32" => {
                    u.ret_float.insert(32);
                }
                _ => {}
            }
            i = p.max(end + 1);
            continue;
        }
        // register file passed along as a call argument?
        let prev = {
            let mut k = i;
            while k > 0 && b[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            k
        };
        let next = skip_ws(b, end);
        let passed = matches!(b.get(next), Some(b',') | Some(b')')) && prev > 0 && matches!(b[prev - 1], b'(' | b',' | b'&' | b'*' | b't');
        if passed {
            let mut d = 0i32;
            let mut k = i;
            let mut open = None;
            while k > 0 {
                k -= 1;
                match b[k] {
                    b')' | b']' | b'}' => d += 1,
                    b'(' | b'[' | b'{' => {
                        if d == 0 {
                            open = Some(k);
                            break;
                        }
                        d -= 1;
                    }
                    _ => {}
                }
            }
            let mut callee = String::new();
            if let Some(o) = open {
                let mut e = o;
                while e > 0 && b[e - 1].is_ascii_whitespace() {
                    e -= 1;
                }
                let mut st = e;
                while st > 0 && is_id(b[st - 1]) {
                    st -= 1;
                }
                callee = s(&b[st..e]);
                if st > 0 && b[st - 1] == b'!' {
                    callee.clear();
                }
            }
            match (ix.fns.get(&callee), depth < 4) {
                (Some(defs), true) => {
                    let d = defs.iter().find(|d| d.src == si).unwrap_or(&defs[0]).clone();
                    scan_usage(srcs, ix, d.src, d.body, &d.reg, depth + 1, u);
                }
                _ => u.unresolved = true,
            }
        }
        i = end;
    }
}

/// Record the width class of an `arg(N)` read ending at `close` (read began at `start`).
fn classify_read(b: &[u8], close: usize, start: usize, w: &mut Width) {
    if let Some(c) = cast_after(b, close) {
        if c == "narrow" {
            w.narrow = true;
        } else {
            w.wide = true;
        }
        return;
    }
    // `let x = r.arg(N);` then every use of x is cast narrow
    let mut k = start;
    while k > 0 && b[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if k > 0 && b[k - 1] == b'=' {
        let mut e = k - 1;
        while e > 0 && b[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        let mut st = e;
        while st > 0 && is_id(b[st - 1]) {
            st -= 1;
        }
        let var = &b[st..e];
        let semi = skip_ws(b, close);
        if !var.is_empty() && semi < b.len() && b[semi] == b';' {
            let mut narrow = 0;
            let mut other = 0;
            let mut j = semi + 1;
            let stop = (j + 4000).min(b.len());
            while j < stop {
                if is_id(b[j]) && !is_id(b[j - 1]) {
                    let id = ident_at(b, j);
                    if id == var && b[j - 1] != b'.' {
                        match cast_after(b, j + id.len()) {
                            Some("narrow") => narrow += 1,
                            _ => other += 1,
                        }
                    }
                    j += id.len();
                } else {
                    j += 1;
                }
            }
            if narrow > 0 && other == 0 {
                w.narrow = true;
            }
        }
    }
}

// ---- arms ------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct Impl {
    pub names: Vec<String>,
    pub file: String,
    pub line: usize,
    #[serde(skip)]
    pub usage: Usage,
}

/// Find every `"name" | "name" => handler` arm whose handler reads the register file.
pub fn extract(srcs: &[Src]) -> Vec<Impl> {
    let ix = build_index(srcs);
    let mut out = vec![];
    for (si, src) in srcs.iter().enumerate() {
        let b = &src.text;
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'"' {
                let mut ls = i;
                while ls > 0 && matches!(b[ls - 1], b' ' | b'\t') {
                    ls -= 1;
                }
                let starts_arm = ls == 0 || matches!(b[ls - 1], b'\n' | b'{' | b',');
                if starts_arm {
                    if let Some((names, after)) = parse_pattern(b, i) {
                        if let Some(usage) = handler(srcs, &ix, si, after) {
                            out.push(Impl { names, file: src.path.clone(), line: src.line(i), usage });
                        }
                        i = after;
                        continue;
                    }
                }
            }
            if let Some(j) = skip_lit(b, i) {
                i = j;
                continue;
            }
            i += 1;
        }
    }
    out
}

fn parse_pattern(b: &[u8], mut i: usize) -> Option<(Vec<String>, usize)> {
    let mut names = vec![];
    loop {
        if b.get(i) != Some(&b'"') {
            return None;
        }
        let e = skip_lit(b, i)?;
        let name = s(&b[i + 1..e - 1]);
        if name.is_empty() || !name.bytes().all(|c| is_id(c) || c == b'@' || c == b'.') {
            return None;
        }
        names.push(name);
        i = skip_ws(b, e);
        while b.get(i) == Some(&b'/') {
            i = skip_ws(b, skip_lit(b, i)?);
        }
        match b.get(i) {
            Some(b'|') => i = skip_ws(b, i + 1),
            Some(b'=') if b.get(i + 1) == Some(&b'>') => return Some((names, skip_ws(b, i + 2))),
            _ => return None,
        }
        while b.get(i) == Some(&b'/') {
            i = skip_ws(b, skip_lit(b, i)?);
        }
    }
}

fn handler(srcs: &[Src], ix: &Index, si: usize, at: usize) -> Option<Usage> {
    let b = &srcs[si].text;
    let mut u = Usage::default();
    let mut p = at;
    if b.get(p) == Some(&b'|') || (b.get(p..p + 5) == Some(b"move ") && b.get(p + 5) == Some(&b'|')) {
        if b[p] != b'|' {
            p += 5;
        }
        let close = b[p + 1..].iter().position(|&c| c == b'|')? + p + 1;
        let params = s(&b[p + 1..close]);
        let reg = params.split(',').nth(1)?.split(':').next()?.trim().trim_start_matches("mut ").to_string();
        let end = expr_end(b, skip_ws(b, close + 1));
        scan_usage(srcs, ix, si, (close + 1, end), &reg, 0, &mut u);
        return Some(u);
    }
    if !is_id(*b.get(p)?) {
        return None;
    }
    let id = s(ident_at(b, p));
    let mut q = p + id.len();
    let mut last = id;
    while b.get(q) == Some(&b':') && b.get(q + 1) == Some(&b':') {
        last = s(ident_at(b, q + 2));
        q += 2 + last.len();
    }
    if b.get(q) == Some(&b'!') {
        let &(ms, ob, oe) = ix.macros.get(&last)?;
        let mb = &srcs[ms].text;
        let bar = mb[ob..oe].iter().position(|&c| c == b'|')? + ob;
        let close = mb[bar + 1..].iter().position(|&c| c == b'|')? + bar + 1;
        let reg = s(&mb[bar + 1..close]).split(',').nth(1)?.trim().to_string();
        scan_usage(srcs, ix, ms, (ob, oe), &reg, 0, &mut u);
        return Some(u);
    }
    let after = skip_ws(b, q);
    if !matches!(b.get(after), Some(b',') | Some(b'}')) {
        return None;
    }
    let defs = ix.fns.get(&last)?;
    let d = defs.iter().find(|d| d.src == si).unwrap_or(&defs[0]);
    scan_usage(srcs, ix, d.src, d.body, &d.reg, 0, &mut u);
    Some(u)
}

// ---- comparison --------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub symbol: String,
    pub rule: &'static str,
    pub severity: &'static str,
    pub detail: String,
    pub file: String,
    pub line: usize,
    pub calls: u64,
    pub db: String,
}

fn is_xlib(lib: &str) -> bool {
    matches!(lib, "libx11" | "libxrandr" | "xinerama" | "libxext" | "libxcursor" | "libxi" | "libxxf86vm" | "libxrender" | "libxfixes")
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

/// Compare one implementation against a DB signature.
pub fn compare(name: &str, im: &Impl, sig: &Sig) -> Vec<Finding> {
    let u = &im.usage;
    let mut out = vec![];
    let mut push = |rule: &'static str, severity: &'static str, detail: String| {
        out.push(Finding { symbol: name.to_string(), rule, severity, detail, file: im.file.clone(), line: im.line, calls: 0, db: crate::sigdb::render(name, sig) });
    };
    let mut gslots: Vec<(usize, Kind, u8)> = vec![];
    let mut xslots: Vec<(usize, Kind)> = vec![];
    for (k, w) in sig.args.iter().zip(&sig.widths) {
        match k {
            Kind::Float | Kind::Double => xslots.push((xslots.len(), *k)),
            Kind::LongDouble => {}
            _ if gslots.len() < 6 => gslots.push((gslots.len(), *k, *w)),
            _ => {}
        }
    }
    let ng = gslots.len();
    let nx = xslots.len();
    if !sig.variadic && !u.dynamic {
        for g in u.gpr.keys() {
            if *g >= ng {
                push("extra-int-arg", "high", format!("reads integer arg {g} ({}) but the DB signature has {ng} integer-class args", GPR_NAMES[*g].to_lowercase()));
            }
        }
        for x in u.xmm.keys() {
            if *x >= nx {
                push("extra-float-arg", "high", format!("reads xmm{x} but the DB signature has {nx} float args"));
            }
        }
    }
    for &(x, k) in &xslots {
        if let Some(ws) = u.xmm.get(&x) {
            let want = if k == Kind::Float { 32 } else { 64 };
            if !ws.contains(&want) || ws.len() > 1 {
                push("float-width", "high", format!("xmm{x} is {k:?} in the DB ({want}-bit) but the impl reads it as {ws:?}-bit"));
            }
        }
    }
    let xlib = is_xlib(&sig.lib);
    let reads_any =!u.gpr.is_empty() || !u.xmm.is_empty();
    if reads_any && !u.dynamic && !u.unresolved {
        let first_int = gslots.first().is_some_and(|s| s.1 == Kind::Int);
        for &(g, k, _) in &gslots {
            if k == Kind::Pointer && !u.gpr.contains_key(&g) {
                // Display* is routinely ignored; an ignored trailing out-pointer after a leading
                // int is the signature of a shifted argument list (the __fxstat bug)
                if xlib && g == 0 {
                    continue;
                }
                let sev = if g + 1 == ng && !first_int { "low" } else { "medium" };
                push("unused-pointer-arg", sev,format!("DB arg in {} is a pointer but the impl never reads it (reads {:?})", GPR_NAMES[g].to_lowercase(), u.gpr.keys().collect::<Vec<_>>()));
            }
        }
        for &(x, k) in &xslots {
            if !u.xmm.contains_key(&x) {
                push("unused-float-arg", "medium", format!("DB xmm{x} is {k:?} but the impl never reads it"));
            }
        }
    }
    for &(g, k, w) in &gslots {
        let Some(wd) = u.gpr.get(&g) else { continue };
        if matches!(k, Kind::Pointer | Kind::Long) && wd.narrow && !wd.wide && !(xlib && k == Kind::Long) {
            let sev = if k == Kind::Pointer { "high" } else { "low" };
            push("truncated-arg", sev,format!("DB arg in {} is {} (64-bit) but the impl casts it to 32 bits or less", GPR_NAMES[g].to_lowercase(), format!("{k:?}").to_lowercase()));
        }
        if k == Kind::Int && w <= 32 && wd.wide && !wd.narrow {
            push("wide-int-arg", "low", format!("DB arg in {} is a {w}-bit int but the impl reads all 64 bits (upper half is undefined)", GPR_NAMES[g].to_lowercase()));
        }
    }
    if !u.unresolved {
        match sig.ret {
            Kind::Float | Kind::Double => {
                let want = if sig.ret == Kind::Float { 32 } else { 64 };
                if u.ret_float.is_empty() {
                    if u.ret_int || reads_any {
                        push("return-reg", "high", format!("DB returns {:?} in xmm0 but the impl never writes xmm0", sig.ret));
                    }
                } else if !u.ret_float.contains(&want) {
                    push("return-width", "high", format!("DB returns {:?} ({want}-bit) but the impl writes {:?}-bit", sig.ret, u.ret_float));
                }
            }
            Kind::Int | Kind::Long | Kind::Pointer => {
                if !u.ret_float.is_empty() && !u.ret_int {
                    push("return-reg", "high", format!("DB returns {:?} in rax but the impl only writes xmm0", sig.ret));
                }
            }
            _ => {}
        }
    }
    out
}

/// Call counts from the "most called imports:" section of a boot log.
pub fn parse_calls(log: &str) -> HashMap<String, u64> {
    let mut m = HashMap::new();
    let mut on = false;
    for l in log.lines() {
        if l.contains("most called imports:") {
            on = true;
            continue;
        }
        if !on {
            continue;
        }
        let mut it = l.split_whitespace();
        match (it.next().and_then(|c| c.parse::<u64>().ok()), it.next(), it.next()) {
            (Some(c), Some(n), None) => {
                m.insert(n.to_string(), c);
            }
            _ => break,
        }
    }
    m
}

#[derive(Serialize)]
pub struct Report {
    pub imports_total: usize,
    pub imports_in_db: usize,
    pub coverage_pct: f64,
    pub imports_with_impl: usize,
    pub imports_linted: usize,
    pub not_in_db: Vec<String>,
    pub findings: Vec<Finding>,
}

pub fn run(db: &Db, srcs: &[Src], imports: &[String], calls: &HashMap<String, u64>) -> Report {
    let impls = extract(srcs);
    let mut by_name: HashMap<&str, Vec<&Impl>> = HashMap::new();
    for im in &impls {
        for n in &im.names {
            by_name.entry(n).or_default().push(im);
        }
    }
    let mut findings = vec![];
    for (n, v) in &by_name {
        let Some(sig) = db.get(n) else { continue };
        for im in v {
            for mut f in compare(n, im, sig) {
                f.calls = calls.get(*n).copied().unwrap_or(0);
                findings.push(f);
            }
        }
    }
    findings.sort_by(|a, b| b.calls.cmp(&a.calls).then(sev_rank(a.severity).cmp(&sev_rank(b.severity))).then(a.symbol.cmp(&b.symbol)).then(a.line.cmp(&b.line)));
    let in_db = imports.iter().filter(|n| db.get(n).is_some()).count();
    let mut not_in_db: Vec<String> = imports.iter().filter(|n| db.get(n).is_none()).cloned().collect();
    not_in_db.sort_by(|a, b| calls.get(b).unwrap_or(&0).cmp(calls.get(a).unwrap_or(&0)).then(a.cmp(b)));
    Report {
        imports_total: imports.len(),
        imports_in_db: in_db,
        coverage_pct: if imports.is_empty() { 0.0 } else { 100.0 * in_db as f64 / imports.len() as f64 },
        imports_with_impl: imports.iter().filter(|n| by_name.contains_key(n.as_str())).count(),
        imports_linted: imports.iter().filter(|n| by_name.contains_key(n.as_str()) && db.get(n).is_some()).count(),
        not_in_db,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigdb::{parse_header, Db};

    fn lint(code: &str, hdr: &str) -> Vec<Finding> {
        let mut db = Db::default();
        parse_header("libc", hdr, &mut db);
        let srcs = vec![Src { path: "x.rs".into(), text: code.as_bytes().to_vec() }];
        let mut out = vec![];
        for im in extract(&srcs) {
            for n in &im.names {
                if let Some(s) = db.get(n) {
                    out.extend(compare(n, &im, s));
                }
            }
        }
        out
    }

    #[test]
    fn catches_the_fxstat_shift() {
        let code = r#"
fn lookup(name: &str) -> Option<HostFn> {
    Some(match name {
        "__fxstat" | "__fxstat64" => |rt, r| {
            let v = sc::sys_fstat(rt, r.arg(0) as i32, r.arg(1));
            ret_sys(rt, r, v)
        },
        "fstat" => |rt, r| {
            let v = sc::sys_fstat(rt, r.arg(0) as i32, r.arg(1));
            ret_sys(rt, r, v)
        },
        _ => return None,
    })
}
fn ret_sys(rt: &Runtime, r: &mut Regs, v: i64) { r.set_ret(v as u64) }
"#;
        let f = lint(code, "GOM(__fxstat, iFEiip)\nGOM(fstat, iFEip)\n");
        assert!(f.iter().any(|x| x.symbol == "__fxstat" && x.rule == "unused-pointer-arg" && x.line == 4), "{f:?}");
        assert!(f.iter().all(|x| x.symbol != "fstat"), "{f:?}");
    }

    #[test]
    fn catches_extra_arg_and_float_mixups() {
        let code = r#"
match name {
    "foo" => |_, r| r.set_ret(r.arg(2)),
    "sinf" => |_, r| { let v = r.xmm_f64(0); r.set_xmm_f64(0, v) },
    "ldexp" => ldx,
    "lroundf" => |_, r| r.set_xmm_f32(0, 1.0),
}
fn ldx(_rt: &Runtime, r: &mut Regs) { let a = r.xmm_f64(0); let n = r.arg(0) as i32; r.set_xmm_f64(0, a + n as f64) }
"#;
        let f = lint(code, "GO(foo, iFi)\nGO(sinf, fFf)\nGO(ldexp, dFdi)\nGO(lroundf, lFf)\n");
        let has = |s: &str, r: &str| f.iter().any(|x| x.symbol == s && x.rule == r);
        assert!(has("foo", "extra-int-arg"), "{f:?}");
        assert!(has("sinf", "float-width"), "{f:?}");
        assert!(!f.iter().any(|x| x.symbol == "ldexp"), "{f:?}");
        assert!(has("lroundf", "return-reg"), "{f:?}");
    }

    #[test]
    fn follows_register_passing_and_macros() {
        let code = r#"
macro_rules! m1 { ($f:expr) => {{ let f: HostFn = |_, r| { let v = r.xmm_f64(0); r.set_xmm_f64(0, v); }; f }}; }
match name {
    "sin" => m1!(f64::sin),
    "puts" => puts_impl,
    "bad" => |rt, r| helper(rt, r),
}
fn puts_impl(rt: &Runtime, r: &mut Regs) { do_it(rt, r, 1) }
fn do_it(rt: &Runtime, regs: &mut Regs, k: u32) { regs.set_ret(regs.arg(0)); }
fn helper(rt: &Runtime, r: &mut Regs) { r.set_ret(r.arg(1) as u32 as u64) }
"#;
        let f = lint(code, "GO(sin, dFd)\nGO(puts, iFp)\nGO(bad, pFpL)\n");
        assert!(f.iter().all(|x| x.symbol != "sin" && x.symbol != "puts"), "{f:?}");
        assert!(f.iter().any(|x| x.symbol == "bad" && x.rule == "truncated-arg"), "{f:?}");
        assert!(f.iter().any(|x| x.symbol == "bad" && x.rule == "unused-pointer-arg"), "{f:?}");
    }

    #[test]
    fn parses_call_counts() {
        let m = parse_calls("x\nmost called imports:\n   10 strcmp\n  3 free\n\nrest 5 6\n");
        assert_eq!(m["strcmp"], 10);
        assert_eq!(m["free"], 3);
    }
}
