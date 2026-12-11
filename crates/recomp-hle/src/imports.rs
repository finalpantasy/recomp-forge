//! Import discovery: PE import tables and ELF undefined symbols (Switch NSO converted to ELF).
use anyhow::{bail, Context, Result};
use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
use object::read::pe::{ImageNtHeaders, ImageThunkData, PeFile};
use object::{LittleEndian, FileKind, Object, ObjectSymbol, RelocationTarget};
use crate::sigs::Ty;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Abi {
    Win64,
    X86,
    Aarch64,
    /// System V x86-64 (Linux ELF).
    SysV64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Import {
    /// DLL name lowercased without `.dll` (PE) or namespace group such as `nn::fs` (NX).
    pub module: String,
    /// Exact symbol as found (mangled for NX); `None` for ordinal imports.
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// Virtual address of the IAT slot / GOT slot (0 when unknown).
    pub slot: u64,
    /// stdcall argument bytes inferred from a decorated name `_Name@12`.
    pub arg_bytes: Option<u32>,
    /// Demangled form (NX only).
    pub demangled: Option<String>,
    /// Base function name without namespace or parameters.
    pub base: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSet {
    pub abi: Abi,
    pub imports: Vec<Import>,
}

pub fn dll_module(dll: &str) -> String {
    let l = dll.to_ascii_lowercase();
    l.strip_suffix(".dll").unwrap_or(&l).to_string()
}

/// `_Name@12` / `Name@12` / `@Name@8` -> (Name, 12)
pub fn decorated(name: &str) -> Option<(String, u32)> {
    let (head, tail) = name.rsplit_once('@')?;
    let n: u32 = tail.parse().ok()?;
    let base = head.trim_start_matches(['_', '@']);
    if base.is_empty() || head.contains('?') {
        return None;
    }
    Some((base.to_string(), n))
}

pub fn parse_pe(data: &[u8]) -> Result<ImportSet> {
    match FileKind::parse(data).context("not a recognized binary")? {
        FileKind::Pe32 => pe_imports::<ImageNtHeaders32>(data, Abi::X86, 4),
        FileKind::Pe64 => pe_imports::<ImageNtHeaders64>(data, Abi::Win64, 8),
        k => bail!("expected PE, found {k:?}"),
    }
}

fn pe_imports<P: ImageNtHeaders>(data: &[u8], abi: Abi, ptr: u64) -> Result<ImportSet> {
    let file = PeFile::<P>::parse(data)?;
    let base = file.relative_address_base();
    let mut out = Vec::new();
    if let Some(table) = file.import_table()? {
        let mut descs = table.descriptors()?;
        while let Some(d) = descs.next()? {
            let dll = String::from_utf8_lossy(table.name(d.name.get(LittleEndian))?).into_owned();
            let module = dll_module(&dll);
            let first = u64::from(d.first_thunk.get(LittleEndian));
            let orig = d.original_first_thunk.get(LittleEndian);
            let lookup = if orig != 0 { orig } else { first as u32 };
            let mut thunks = table.thunks(lookup)?;
            let mut i = 0u64;
            while let Some(t) = thunks.next::<P>()? {
                let slot = base + first + i * ptr;
                i += 1;
                if t.is_ordinal() {
                    let ord = t.ordinal();
                    out.push(Import {
                        module: module.clone(),
                        name: None,
                        ordinal: Some(ord),
                        slot,
                        arg_bytes: None,
                        demangled: None,
                        base: format!("ord_{ord}"),
                    });
                } else {
                    let (_, nm) = table.hint_name(t.address())?;
                    let name = String::from_utf8_lossy(nm).into_owned();
                    let (b, ab) = match (abi, decorated(&name)) {
                        (Abi::X86, Some((b, n))) => (b, Some(n)),
                        _ => (name.clone(), None),
                    };
                    out.push(Import {
                        module: module.clone(),
                        name: Some(name),
                        ordinal: None,
                        slot,
                        arg_bytes: ab,
                        demangled: None,
                        base: b,
                    });
                }
            }
        }
    }
    Ok(ImportSet { abi, imports: out })
}

/// Split a demangled C++ name into (namespace group, base name).
pub fn split_demangled(d: &str) -> (String, String) {
    // cut parameters at the first '(' outside <>
    let mut depth = 0i32;
    let mut end = d.len();
    for (i, c) in d.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            '(' if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    let head = strip_ret(&d[..end]);
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    let b = head.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && i + 1 < b.len() && b[i + 1] == b':' => {
                parts.push(&head[start..i]);
                i += 1;
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let last = head[start..].trim().to_string();
    let ns: Vec<&str> = parts.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).take(2).collect();
    (if ns.is_empty() { "c".into() } else { ns.join("::") }, last)
}

pub fn parse_nx(data: &[u8]) -> Result<ImportSet> {
    parse_elf_imports(data, false)
}

/// Undefined dynamic symbols of an x86-64 Linux ELF, as System V imports.
pub fn parse_elf64(data: &[u8]) -> Result<ImportSet> {
    parse_elf_imports(data, true)
}

fn parse_elf_imports(data: &[u8], sysv: bool) -> Result<ImportSet> {
    let file = object::File::parse(data).context("not an ELF")?;
    if file.format() != object::BinaryFormat::Elf {
        bail!("expected ELF");
    }
    let mut got: BTreeMap<String, u64> = BTreeMap::new();
    let mut names: BTreeMap<String, ()> = BTreeMap::new();
    let mut dynsyms: Vec<_> = file.dynamic_symbols().filter(|s| s.is_undefined()).collect();
    let dynamic = !dynsyms.is_empty();
    if !dynamic {
        // relocatable or stripped dynamic table: fall back to the static symbol table
        dynsyms = file.symbols().filter(|s| s.is_undefined()).collect();
    }
    let mut idx_name = BTreeMap::new();
    for s in &dynsyms {
        if let Ok(n) = s.name() {
            if !n.is_empty() {
                names.insert(n.to_string(), ());
                idx_name.insert(s.index().0, n.to_string());
            }
        }
    }
    for (off, r) in file.dynamic_relocations().into_iter().flatten() {
        if let RelocationTarget::Symbol(i) = r.target() {
            if let Some(n) = idx_name.get(&i.0) {
                got.entry(n.clone()).or_insert(off);
            }
        }
    }
    let mut imports = Vec::new();
    for (n, _) in names {
        let demangled = cpp_demangle::Symbol::new(n.as_bytes()).ok().map(|s| s.to_string());
        let (module, base) = match &demangled {
            Some(d) => split_demangled(d),
            None => ("c".to_string(), n.clone()),
        };
        imports.push(Import {
            slot: got.get(&n).copied().unwrap_or(0),
            module,
            name: Some(n),
            ordinal: None,
            arg_bytes: None,
            demangled,
            base,
        });
    }
    imports.sort_by(|a, b| (&a.module, &a.name).cmp(&(&b.module, &b.name)));
    Ok(ImportSet { abi: if sysv { Abi::SysV64 } else { Abi::Aarch64 }, imports })
}

/// Drop a leading return type ("void nn::hid::F<int>") from a demangled head; keeps `operator new`.
fn strip_ret(head: &str) -> &str {
    let mut depth = 0i32;
    let mut cut = 0usize;
    for (i, c) in head.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth -= 1,
            ' ' if depth == 0 && !head[..i].ends_with("operator") => cut = i + 1,
            _ => {}
        }
    }
    &head[cut..]
}

fn split_top(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0usize, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = s[start..].trim();
    if !last.is_empty() {
        out.push(last);
    }
    out
}

fn param_kind(p: &str) -> Ty {
    let p = p.trim();
    if p == "char const*" {
        return Ty::Cstr;
    }
    if p.contains('*') || p.contains('&') {
        return Ty::Ptr;
    }
    let p = p.trim_start_matches("const ").trim_end_matches(" const").trim();
    match p {
        "bool" => Ty::Bool,
        "char" | "signed char" => Ty::I8,
        "unsigned char" => Ty::U8,
        "short" => Ty::I16,
        "unsigned short" | "wchar_t" | "char16_t" => Ty::U16,
        "int" => Ty::I32,
        "unsigned int" | "char32_t" => Ty::U32,
        "long" | "long long" => Ty::I64,
        "unsigned long" | "unsigned long long" => Ty::U64,
        "float" => Ty::F32,
        "double" => Ty::F64,
        _ => Ty::U64,
    }
}

/// Argument kinds read from a demangled Itanium signature. `None` when there is no
/// parameter list or it is variadic. Constructors, destructors and `const` members get a
/// leading pointer for `this`; other member functions cannot be told from free functions.
pub fn arg_kinds(demangled: &str) -> Option<Vec<Ty>> {
    let d = demangled.lines().next()?;
    let mut depth = 0i32;
    let mut open = None;
    for (i, c) in d.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            '(' if depth == 0 => {
                open = Some(i);
                break;
            }
            _ => {}
        }
    }
    let open = open?;
    let close = d.rfind(')')?;
    if close < open {
        return None;
    }
    let params = &d[open + 1..close];
    let tail = &d[close + 1..];
    let mut out = Vec::new();
    let head = strip_ret(&d[..open]);
    let parts: Vec<&str> = head.rsplit("::").collect();
    let base = parts.first().copied().unwrap_or("");
    let class = parts.get(1).copied().unwrap_or("");
    let class_plain = class.split('<').next().unwrap_or("");
    if base.starts_with('~') || (!class_plain.is_empty() && base.split('<').next() == Some(class_plain)) || tail.contains("const") {
        out.push(Ty::Ptr);
    }
    if params.trim() != "void" {
        for p in split_top(params) {
            if p == "..." {
                return None;
            }
            out.push(param_kind(p));
        }
    }
    Some(out)
}
