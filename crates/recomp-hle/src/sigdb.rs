//! Typed signature database for Linux (System V x86-64) library functions.
//!
//! The table is derived from the wrapper signature headers of Box64 (MIT, Copyright (c) 2020
//! ptitSeb), see `sigdb/NOTICE-box64.txt`. A Box64 type string such as `iFEpip` reads: return
//! `i`, convention `F`, then the arguments (`E` is Box64's emulator handle and is not an
//! argument). `V` means a variadic tail.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const LICENSE_NOTE: &str = "Derived from Box64 wrapper tables (https://github.com/ptitSeb/box64), MIT License, Copyright (c) 2020 ptitSeb. See NOTICE-box64.txt.";

/// Libraries (Box64 header stem) kept by default.
pub const DEFAULT_LIBS: &[&str] = &[
    "libc", "libm", "libpthread", "libdl", "libx11", "libxrandr", "xinerama", "libxext", "libgl", "libglx", "vulkan",
    "libxcursor", "libxi", "libglu", "libxxf86vm", "libxrender", "libxfixes", "librt", "libutil",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Void,
    /// 8, 16 or 32-bit integer (width in `Sig::box64` letters c/w/i, C/W/u)
    Int,
    /// 64-bit integer (long, size_t, int64)
    Long,
    Pointer,
    Float,
    Double,
    LongDouble,
    /// Anything the table cannot express as one register (struct letters, 128-bit)
    Other,
}

impl Kind {
    pub fn is_float(self) -> bool {
        matches!(self, Kind::Float | Kind::Double)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Sig {
    pub lib: String,
    pub ret: Kind,
    pub args: Vec<Kind>,
    pub variadic: bool,
    /// Original Box64 type string, e.g. `iFEiip`
    pub box64: String,
    /// Width in bits of each integer argument (8/16/32/64; 0 for float and other kinds)
    pub widths: Vec<u8>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Db {
    pub license: String,
    pub source: String,
    /// symbol -> one entry per library that declares it
    pub symbols: BTreeMap<String, Vec<Sig>>,
}

fn letter(c: char) -> (Kind, u8) {
    match c {
        'v' => (Kind::Void, 0),
        'c' | 'C' => (Kind::Int, 8),
        'w' | 'W' => (Kind::Int, 16),
        'i' | 'u' | 'O' => (Kind::Int, 32),
        'I' | 'U' | 'l' | 'L' => (Kind::Long, 64),
        'p' | 'S' | 'P' | 'A' | 'N' => (Kind::Pointer, 64),
        'f' => (Kind::Float, 32),
        'd' => (Kind::Double, 64),
        'D' => (Kind::LongDouble, 0),
        _ => (Kind::Other, 0),
    }
}

/// Parse one Box64 type string (`iFEpip`). `structs` expands fake struct letters from `//%S`.
pub fn parse_sig(lib: &str, t: &str, structs: &HashMap<char, String>) -> Option<Sig> {
    let mut it = t.chars();
    let (ret, _) = letter(it.next()?);
    let conv = it.next()?;
    if conv != 'F' && conv != 'W' {
        return None;
    }
    let mut args = vec![];
    let mut widths = vec![];
    let mut variadic = false;
    let mut chars: Vec<char> = vec![];
    for c in it {
        match structs.get(&c) {
            Some(exp) => chars.extend(exp.chars()),
            None => chars.push(c),
        }
    }
    for c in chars {
        match c {
            'E' => {}
            'v' => {}
            'V' => variadic = true,
            _ => {
                let (k, w) = letter(c);
                args.push(k);
                widths.push(w);
            }
        }
    }
    Some(Sig { lib: lib.to_string(), ret, args, variadic, box64: t.to_string(), widths })
}

/// Parse the text of one `wrapped*_private.h`.
pub fn parse_header(lib: &str, text: &str, db: &mut Db) {
    let mut structs: HashMap<char, String> = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("//%S ") {
            let p: Vec<&str> = rest.split_whitespace().collect();
            if p.len() >= 3 {
                if let Some(c) = p[0].chars().next() {
                    structs.insert(c, p[2].to_string());
                }
            }
        }
    }
    for line in text.lines() {
        let line = line.trim();
        let Some(open) = line.find('(') else { continue };
        let mac = &line[..open];
        if !mac.starts_with("GO") || !mac.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let Some(close) = line.rfind(')') else { continue };
        let inner = &line[open + 1..close];
        let mut parts = inner.split(',').map(str::trim);
        let (Some(name), Some(sig)) = (parts.next(), parts.next()) else { continue };
        if name.is_empty() {
            continue;
        }
        if let Some(s) = parse_sig(lib, sig, &structs) {
            let v = db.symbols.entry(name.to_string()).or_default();
            if !v.iter().any(|e| e.lib == s.lib && e.box64 == s.box64) {
                v.push(s);
            }
        }
    }
}

/// Build the DB from a Box64 checkout (`src/wrapped/wrapped<stem>_private.h`).
pub fn build(box64: &Path, libs: &[String]) -> Result<Db> {
    let dir = box64.join("src").join("wrapped");
    let mut db = Db { license: LICENSE_NOTE.into(), source: "box64 src/wrapped/*_private.h".into(), ..Default::default() };
    for stem in libs {
        let p = dir.join(format!("wrapped{stem}_private.h"));
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(_) => {
                eprintln!("sigdb: no header for {stem} ({})", p.display());
                continue;
            }
        };
        parse_header(stem, &text, &mut db);
    }
    // Box64 declares a few C-variadic functions as `(void)`; mark them variadic.
    for name in ["syscall"] {
        if let Some(v) = db.symbols.get_mut(name) {
            for s in v {
                if s.args.is_empty() {
                    s.variadic = true;
                }
            }
        }
    }
    // Box64 declares a few C-variadic functions as `(void)`; mark them variadic.
    for name in ["syscall"] {
        for s in db.symbols.get_mut(name).into_iter().flatten() {
            if s.args.is_empty() {
                s.variadic = true;
            }
        }
    }
    Ok(db)
}

impl Db {
    pub fn load(p: &Path) -> Result<Db> {
        serde_json::from_slice(&std::fs::read(p).with_context(|| p.display().to_string())?).context("parse sigdb json")
    }
    pub fn get(&self, name: &str) -> Option<&Sig> {
        let v = self.symbols.get(name)?;
        // libc wins when several libraries declare the same name
        v.iter().find(|s| s.lib == "libc").or(v.first())
    }
    pub fn libs(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for v in self.symbols.values() {
            for s in v {
                *m.entry(s.lib.clone()).or_insert(0) += 1;
            }
        }
        m
    }
}

/// Human form: `int fstat(int, ptr)`.
pub fn render(name: &str, s: &Sig) -> String {
    let a: Vec<String> = s.args.iter().map(|k| format!("{k:?}").to_lowercase()).collect();
    let v = if s.variadic { ", ..." } else { "" };
    format!("{:?} {name}({}{v})  [{} {}]", s.ret, a.join(", "), s.lib, s.box64).replacen(&format!("{:?}", s.ret), &format!("{:?}", s.ret).to_lowercase(), 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_box64_strings() {
        let s = parse_sig("libc", "iFEiip", &HashMap::new()).unwrap();
        assert_eq!(s.ret, Kind::Int);
        assert_eq!(s.args, vec![Kind::Int, Kind::Int, Kind::Pointer]);
        let s = parse_sig("libc", "iFEpLpV", &HashMap::new()).unwrap();
        assert!(s.variadic);
        assert_eq!(s.args, vec![Kind::Pointer, Kind::Long, Kind::Pointer]);
        let s = parse_sig("libm", "dFdd", &HashMap::new()).unwrap();
        assert_eq!((s.ret, s.args.clone()), (Kind::Double, vec![Kind::Double, Kind::Double]));
        let s = parse_sig("libc", "vFv", &HashMap::new()).unwrap();
        assert!(s.args.is_empty());
    }

    #[test]
    fn header_parse_handles_macros_and_structs() {
        let t = "//%S X Thing ppu\nGO(a, iFX)\nGOM(b, vFEp)\nGO2(c, pFEip, my_c)\nDATA(d, 8)\n#ifdef X\nGOW(e, dFd)\n";
        let mut db = Db::default();
        parse_header("libt", t, &mut db);
        assert_eq!(db.get("a").unwrap().args.len(), 3);
        assert_eq!(db.get("b").unwrap().args, vec![Kind::Pointer]);
        assert_eq!(db.get("c").unwrap().ret, Kind::Pointer);
        assert!(db.get("d").is_none());
        assert_eq!(db.get("e").unwrap().args, vec![Kind::Double]);
    }
}

#[cfg(test)]
mod db_file_tests {
    use super::*;

    #[test]
    fn committed_db_loads_and_has_known_symbols() {
        let db: Db = serde_json::from_str(include_str!("../sigdb/linux-box64.json")).unwrap();
        assert!(db.license.contains("MIT"));
        let f = db.get("__fxstat").unwrap();
        assert_eq!(f.args, vec![Kind::Int, Kind::Int, Kind::Pointer]);
        assert_eq!(db.get("XOpenDisplay").unwrap().lib, "libx11");
        assert!(db.get("syscall").unwrap().variadic);
        assert!(db.get("vkCreateInstance").is_some());
        assert!(db.symbols.len() > 5000);
    }
}
