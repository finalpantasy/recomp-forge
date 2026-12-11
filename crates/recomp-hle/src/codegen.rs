//! Rust code generation: stub modules, registry table, runtime prelude, IPC server skeletons.
use crate::imports::{Abi, Import, ImportSet};
use crate::ipc::Catalog;
use crate::sigs::{Sig, Sigs, Ty};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

#[derive(Debug, Default)]
pub struct Output {
    /// (relative path, contents), sorted by path.
    pub files: Vec<(String, String)>,
}

const KEYWORDS: &[&str] = &[
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static", "struct", "super",
    "trait", "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn",
];

pub fn ident(s: &str) -> String {
    let mut o: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if o.is_empty() || o.as_bytes()[0].is_ascii_digit() {
        o.insert_str(0, "m_");
    }
    if KEYWORDS.contains(&o.as_str()) {
        o.push('_');
    }
    o
}

fn rust_ty(t: Ty) -> &'static str {
    match t {
        Ty::I8 => "i8",
        Ty::U8 => "u8",
        Ty::I16 => "i16",
        Ty::U16 => "u16",
        Ty::I32 => "i32",
        Ty::U32 | Ty::Bool => "u32",
        Ty::I64 => "i64",
        Ty::U64 | Ty::Ptr | Ty::Cstr | Ty::Wstr | Ty::Handle | Ty::Usize => "u64",
        Ty::F32 => "f32",
        Ty::F64 => "f64",
        Ty::Void => "()",
    }
}

fn is_wide(t: Ty) -> bool {
    matches!(t, Ty::I64 | Ty::U64 | Ty::F64)
}

/// Rust expression turning raw u64 `raw` into the typed value.
fn convert(t: Ty, raw: &str) -> String {
    match t {
        Ty::F32 => format!("f32::from_bits(({raw}) as u32)"),
        Ty::F64 => format!("f64::from_bits({raw})"),
        Ty::Bool => format!("u32::from((({raw}) as u32) != 0)"),
        Ty::Ptr | Ty::Cstr | Ty::Wstr | Ty::Handle | Ty::Usize | Ty::U64 => format!("{raw}"),
        _ => format!("({raw}) as {}", rust_ty(t)),
    }
}

/// Raw argument expressions, one per type, per the calling convention.
pub fn arg_exprs(abi: Abi, tys: &[Ty]) -> Vec<String> {
    let mut v = Vec::new();
    match abi {
        Abi::Win64 => {
            const REGS: [&str; 4] = ["RCX", "RDX", "R8", "R9"];
            for (i, t) in tys.iter().enumerate() {
                v.push(if i < 4 {
                    if t.is_float() {
                        format!("cpu.fpr({i})")
                    } else {
                        format!("cpu.gpr(x64::{})", REGS[i])
                    }
                } else {
                    format!("stack_u64(&*cpu, &*mem, x64::RSP, {})", 40 + 8 * (i - 4))
                });
            }
        }
        Abi::X86 => {
            let mut off = 4u32;
            for t in tys {
                if is_wide(*t) {
                    v.push(format!("x86_arg64(&*cpu, &*mem, {off})"));
                    off += 8;
                } else {
                    v.push(format!("x86_arg32(&*cpu, &*mem, {off})"));
                    off += 4;
                }
            }
        }
        Abi::SysV64 => {
            const REGS: [&str; 6] = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"];
            let (mut ni, mut nf, mut ns) = (0usize, 0usize, 0usize);
            for t in tys {
                if t.is_float() && nf < 8 {
                    v.push(format!("cpu.fpr({nf})"));
                    nf += 1;
                } else if !t.is_float() && ni < 6 {
                    v.push(format!("cpu.gpr(x64::{})", REGS[ni]));
                    ni += 1;
                } else {
                    v.push(format!("stack_u64(&*cpu, &*mem, x64::RSP, {})", 8 + 8 * ns));
                    ns += 1;
                }
            }
        }
        Abi::Aarch64 => {
            let (mut ni, mut nf, mut ns) = (0usize, 0usize, 0u32);
            for t in tys {
                let in_reg = if t.is_float() { nf < 8 } else { ni < 8 };
                if in_reg {
                    if t.is_float() {
                        v.push(format!("cpu.fpr({nf})"));
                        nf += 1;
                    } else {
                        v.push(format!("cpu.gpr({ni})"));
                        ni += 1;
                    }
                } else {
                    v.push(format!("stack_u64(&*cpu, &*mem, a64::SP, {})", ns * 8));
                    ns += 1;
                }
            }
        }
    }
    v
}

struct Stub {
    fn_name: String,
    display: String,
    doc: String,
}

fn lookup_sig<'a>(sigs: &'a Sigs, abi: Abi, i: &Import) -> Option<&'a Sig> {
    if abi == Abi::Aarch64 {
        return sigs.get(&i.module, &i.base).or_else(|| sigs.get("", i.name.as_deref()?));
    }
    i.name
        .as_deref()
        .and_then(|n| sigs.get(&i.module, n))
        .or_else(|| sigs.get(&i.module, &i.base))
}

fn emit_stub(out: &mut String, abi: Abi, imp: &Import, sig: Option<&Sig>, s: &Stub) {
    let (tys, ret, pop): (Vec<Ty>, Option<Ty>, u32) = match sig {
        Some(sg) => {
            let bytes: u32 = sg.args.iter().map(|t| if is_wide(*t) { 8 } else { 4 }).sum();
            let pop = if sg.conv.as_deref() == Some("cdecl") { 0 } else { bytes };
            (sg.args.clone(), sg.ret, pop)
        }
        None => match (abi, imp.arg_bytes) {
            (Abi::Aarch64, _) => (imp.demangled.as_deref().and_then(crate::imports::arg_kinds).unwrap_or_default(), None, 0),
            (Abi::X86, Some(n)) => (vec![Ty::U32; (n / 4) as usize], None, n),
            _ => (vec![], None, 0),
        },
    };
    let _ = writeln!(out, "/// {}", s.doc);
    let _ = writeln!(out, "pub fn {}(cpu: &mut dyn GuestCpu, mem: &mut dyn GuestMem) -> HleResult {{", s.fn_name);
    let raws = arg_exprs(abi, &tys);
    for (i, (t, r)) in tys.iter().zip(&raws).enumerate() {
        let _ = writeln!(out, "    let a{i}: {} = {};", rust_ty(*t), convert(*t, r));
    }
    let mut fmt = Vec::new();
    let mut vals = Vec::new();
    for (i, t) in tys.iter().enumerate() {
        match t {
            Ty::Cstr => {
                fmt.push(format!("a{i}={{:?}}"));
                vals.push(format!("read_cstr(&*mem, a{i})"));
            }
            Ty::Wstr => {
                fmt.push(format!("a{i}={{:?}}"));
                vals.push(format!("read_wstr(&*mem, a{i})"));
            }
            Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64 | Ty::F32 | Ty::F64 | Ty::Bool => {
                fmt.push(format!("a{i}={{}}"));
                vals.push(format!("a{i}"));
            }
            _ => {
                fmt.push(format!("a{i}={{:#x}}"));
                vals.push(format!("a{i}"));
            }
        }
    }
    if tys.is_empty() {
        let _ = writeln!(out, "    trace({:?}, \"\");", s.display);
    } else {
        let _ = writeln!(out, "    trace(");
        let _ = writeln!(out, "        {:?},", s.display);
        let _ = writeln!(out, "        &format!({:?}, {}),", fmt.join(", "), vals.join(", "));
        let _ = writeln!(out, "    );");
    }
    let _ = writeln!(out, "    count_unimplemented({:?});", s.display);
    match ret {
        Some(Ty::Void) => {}
        Some(Ty::F32) | Some(Ty::F64) => {
            let _ = writeln!(out, "    cpu.set_fpr(0, 0);");
        }
        _ => {
            let reg = match abi {
                Abi::Win64 | Abi::SysV64 => "x64::RAX",
                Abi::X86 => "x86::EAX",
                Abi::Aarch64 => "a64::X0",
            };
            let _ = writeln!(out, "    cpu.set_gpr({reg}, 0);");
        }
    }
    match abi {
        Abi::Win64 | Abi::SysV64 => {
            let _ = writeln!(out, "    ret_x64(cpu, mem);");
        }
        Abi::X86 => {
            let _ = writeln!(out, "    ret_x86(cpu, mem, {pop});");
        }
        Abi::Aarch64 => {
            let _ = writeln!(out, "    ret_a64(cpu);");
        }
    }
    let _ = writeln!(out, "    Ok(())\n}}\n");
}

const HEADER: &str = "// Generated by recomp-hle. Edit the stubs you implement; regenerate into a new directory to compare.\n";

pub fn gen_stubs(set: &ImportSet, sigs: &Sigs) -> Output {
    let abi = set.abi;
    // module -> stub key (name or ord) -> (Stub, representative import)
    let mut mods: BTreeMap<String, BTreeMap<String, (Stub, Import)>> = BTreeMap::new();
    for imp in &set.imports {
        let key = imp.name.clone().unwrap_or_else(|| imp.base.clone());
        mods.entry(imp.module.clone()).or_default().entry(key).or_insert_with(|| {
            (Stub { fn_name: String::new(), display: String::new(), doc: String::new() }, imp.clone())
        });
    }
    // module name uniqueness
    let mut mod_ident: BTreeMap<String, String> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for m in mods.keys() {
        let mut id = ident(&m.replace("::", "_"));
        while !used.insert(id.clone()) {
            id.push('_');
        }
        mod_ident.insert(m.clone(), id);
    }
    let mut files = vec![("hle_rt.rs".to_string(), crate::HLE_RT.to_string())];
    let mut fn_of: BTreeMap<(String, String), String> = BTreeMap::new();
    for (m, fns) in &mut mods {
        let mid = &mod_ident[m];
        let mut names = BTreeSet::new();
        for (key, (stub, imp)) in fns.iter_mut() {
            let mut f = format!("{}_{}", mid, ident(&imp.base));
            while !names.insert(f.clone()) {
                f.push('_');
            }
            stub.fn_name = f.clone();
            stub.display = format!("{}.{}", m, imp.base);
            stub.doc = match (&imp.demangled, imp.ordinal) {
                (Some(d), _) => format!("`{}` (`{}`)", d.replace('\n', " "), key),
                (_, Some(o)) => format!("{m}!#{o}"),
                _ => format!("{m}!{key}"),
            };
            fn_of.insert((m.clone(), key.clone()), f);
        }
        let mut s = String::from(HEADER);
        s.push_str("#![allow(unused_variables, non_snake_case, clippy::all)]\n\nuse super::hle_rt::*;\n\n");
        for (stub, imp) in fns.values() {
            emit_stub(&mut s, abi, imp, lookup_sig(sigs, abi, imp), stub);
        }
        files.push((format!("{mid}.rs"), s));
    }
    // registry
    let mut r = String::from(HEADER);
    r.push_str("\npub mod hle_rt;\n");
    for id in mod_ident.values().collect::<BTreeSet<_>>() {
        let _ = writeln!(r, "pub mod {id};");
    }
    r.push_str("\nuse hle_rt::HleEntry;\n\npub static HLE_TABLE: &[HleEntry] = &[\n");
    let mut entries: Vec<(&Import, &String)> = Vec::new();
    for imp in &set.imports {
        let key = imp.name.clone().unwrap_or_else(|| imp.base.clone());
        entries.push((imp, &fn_of[&(imp.module.clone(), key)]));
    }
    entries.sort_by(|a, b| (&a.0.module, &a.0.base, a.0.slot).cmp(&(&b.0.module, &b.0.base, b.0.slot)));
    for (imp, f) in entries {
        let _ = writeln!(
            r,
            "    HleEntry {{\n        module: {:?},\n        name: {:?},\n        slot: {:#x},\n        handler: {}::{},\n    }},",
            imp.module, imp.base, imp.slot, mod_ident[&imp.module], f
        );
    }
    r.push_str(
        "];\n\npub fn by_slot(slot: u64) -> Option<&'static HleEntry> {\n    HLE_TABLE.iter().find(|e| e.slot != 0 && e.slot == slot)\n}\n\n\
         pub fn by_name(module: &str, name: &str) -> Option<&'static HleEntry> {\n    HLE_TABLE.iter().find(|e| e.module == module && e.name == name)\n}\n",
    );
    files.push(("mod.rs".into(), r));
    files.sort();
    Output { files }
}

pub fn gen_ipc(cat: &Catalog) -> Output {
    let mut files = vec![("hle_rt.rs".to_string(), crate::HLE_RT.to_string())];
    let mut r = String::from(HEADER);
    r.push_str("\npub mod hle_rt;\n");
    let mut used = BTreeSet::new();
    let mut table = String::new();
    for (sname, svc) in &cat.service {
        let mut id = ident(sname);
        while !used.insert(id.clone()) {
            id.push('_');
        }
        let mut s = String::from(HEADER);
        let _ = writeln!(s, "#![allow(unused_variables, non_snake_case, clippy::all)]\n\nuse super::hle_rt::*;\n");
        let _ = writeln!(s, "pub const SERVICE_NAME: &str = {sname:?};\n");
        let _ = writeln!(s, "/// Dispatch one request by command id.");
        let _ = writeln!(
            s,
            "pub fn dispatch(cmd_id: u32, req: &IpcRequest, resp: &mut IpcResponse) -> HleResult {{\n    match cmd_id {{"
        );
        let mut names = BTreeSet::new();
        let mut stubs = String::new();
        for c in &svc.command {
            let mut f = format!("cmd{}_{}", c.id, ident(&c.name));
            while !names.insert(f.clone()) {
                f.push('_');
            }
            let _ = writeln!(s, "        {} => {f}(req, resp),", c.id);
            let _ = writeln!(
                stubs,
                "/// {sname}#{} {}: raw in {} B, raw out {} B, buffers {:?}, handles in {} out {}\npub fn {f}(req: &IpcRequest, resp: &mut IpcResponse) -> HleResult {{",
                c.id, c.name, c.in_raw, c.out_raw, c.buffers, c.in_handles, c.out_handles
            );
            let disp = format!("{sname}#{} {}", c.id, c.name);
            let _ = writeln!(
                stubs,
                "    trace(\n        {disp:?},\n        &format!(\"raw_in={{}} B buffers={{}} handles={{}}\", req.raw.len(), req.buffers.len(), req.handles.len()),\n    );"
            );
            let _ = writeln!(stubs, "    count_unimplemented({disp:?});");
            let _ = writeln!(stubs, "    resp.raw = vec![0; {}];", c.out_raw);
            let _ = writeln!(stubs, "    resp.handles = vec![0; {}];", c.out_handles);
            let _ = writeln!(stubs, "    resp.result = 0;\n    Ok(())\n}}\n");
        }
        let _ = writeln!(
            s,
            "        id => Err(HleError::UnknownCommand {{\n            service: SERVICE_NAME,\n            id,\n        }}),\n    }}\n}}\n"
        );
        s.push_str(&stubs);
        let _ = writeln!(r, "pub mod {id};");
        let _ = writeln!(table, "    ({sname:?}, {id}::dispatch),");
        files.push((format!("{id}.rs"), s));
    }
    let _ = write!(
        r,
        "\npub type DispatchFn = fn(u32, &hle_rt::IpcRequest, &mut hle_rt::IpcResponse) -> hle_rt::HleResult;\n\n\
         /// service name -> dispatcher\npub static SERVICES: &[(&str, DispatchFn)] = &[\n{table}];\n"
    );
    files.push(("mod.rs".into(), r));
    files.sort();
    Output { files }
}

/// Write the files, then format them with rustfmt when it is installed.
/// Returns whether rustfmt ran.
pub fn write_output(dir: &Path, out: &Output) -> Result<bool> {
    std::fs::create_dir_all(dir)?;
    let mut paths = Vec::new();
    for (name, text) in &out.files {
        let p = dir.join(name);
        std::fs::write(&p, text)?;
        paths.push(p);
    }
    let ok = std::process::Command::new("rustfmt")
        .args(["--edition", "2021"])
        .args(&paths)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    Ok(ok)
}
