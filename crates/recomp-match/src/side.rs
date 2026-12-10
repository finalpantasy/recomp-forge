//! One build's view: functions with their match features, imports and vtables.

use anyhow::{Context, Result};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, MemorySize, OpKind, Register};
use rayon::prelude::*;
use recomp_core::{EdgeKind, Image, Program};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::Path;

/// Per-function features.
#[derive(Debug, Clone, Default)]
pub struct Func {
    pub entry: u64,
    /// Symbol name (raw) and a readable form (demangled, parameters dropped).
    pub name: Option<String>,
    pub display: Option<String>,
    pub size: u64,
    pub blocks: u32,
    pub edges: u32,
    /// Direct callees and address-taken functions, unique, in address order of the call site.
    pub callees: Vec<usize>,
    pub callers: Vec<usize>,
    /// Exact-anchor tokens: `s:` string, `i:` import, `c:` constant, `f:` float bits.
    pub tokens: BTreeSet<String>,
    /// Data addresses the code refers to (used for vtable references).
    pub drefs: Vec<u64>,
    /// Indices into `Side::vtables` this function refers to (constructors, destructors).
    pub vt_refs: Vec<usize>,
    /// Normalized instruction hash (operands kept, addresses masked) and mnemonic-only hash.
    pub insn_hash: u64,
    pub mnem_hash: u64,
    /// No calls, no RIP-relative or absolute data access, contiguous, no jump tables.
    pub pure_leaf: bool,
    /// Contiguous code range when `pure_leaf`.
    pub range: Option<(u64, u64)>,
    /// `jmp [import slot]` thunk: the import name.
    pub thunk_import: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VTable {
    pub addr: u64,
    /// Slot functions (None: slot is not a known function).
    pub slots: Vec<Option<usize>>,
    /// Class name when the vtable came from RTTI.
    pub class: Option<String>,
}

pub struct Side {
    pub path: String,
    pub image: Image,
    pub format: String,
    pub funcs: Vec<Func>,
    pub by_entry: HashMap<u64, usize>,
    pub vtables: Vec<VTable>,
    /// `Class::vfuncN` names from RTTI vtables for functions without a symbol name.
    pub rtti_names: HashMap<usize, String>,
    pub rtti_classes: usize,
    pub imports: HashMap<u64, String>,
    pub timings: Vec<(String, f64)>,
}

#[derive(Debug, Clone, Default)]
pub struct SideOptions {
    /// Drop the image's symbols before analysis (simulates a stripped build).
    pub strip: bool,
    /// Use this Program JSON instead of running recomp-cfg.
    pub program: Option<String>,
}

pub fn hash_of<T: Hash>(t: &T) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// Readable name: Itanium names demangled, MSVC `?name@Class@@...` cut to `Class::name`;
/// parameters dropped in both.
pub fn display_name(raw: &str) -> String {
    if raw.starts_with("_Z") {
        if let Ok(s) = cpp_demangle::Symbol::new(raw) {
            let o = cpp_demangle::DemangleOptions::new().no_params().no_return_type();
            if let Ok(d) = s.demangle(&o) {
                return d;
            }
        }
    }
    if let Some(rest) = raw.strip_prefix('?') {
        if !rest.starts_with('?') {
            if let Some(end) = rest.find("@@") {
                let mut parts: Vec<&str> = rest[..end].split('@').collect();
                parts.reverse();
                return parts.join("::");
            }
        }
    }
    raw.to_string()
}

fn norm_import(n: &str) -> String {
    let n = n.rsplit('!').next().unwrap_or(n);
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    let n = n.split('@').next().unwrap_or(n);
    n.trim_start_matches('_').to_string()
}

/// Import slot address -> import name (PE IAT entries, ELF GOT/JUMP_SLOT relocations).
fn imports(bytes: &[u8]) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    let _ = (|| -> Result<()> {
        use object::read::pe::{Import, PeFile64};
        use object::Object;
        use object::LittleEndian as LE;
        let pe = PeFile64::parse(bytes)?;
        let base = pe.relative_address_base();
        if let Some(tab) = pe.import_table()? {
            let mut descs = tab.descriptors()?;
            while let Some(d) = descs.next()? {
                let first = d.first_thunk.get(LE);
                let orig = d.original_first_thunk.get(LE);
                let mut th = tab.thunks(if orig != 0 { orig } else { first })?;
                let mut i = 0u64;
                while let Some(t) = th.next::<object::pe::ImageNtHeaders64>()? {
                    if let Ok(Import::Name(_, name)) = tab.import::<object::pe::ImageNtHeaders64>(t) {
                        out.insert(base + first as u64 + i * 8, norm_import(&String::from_utf8_lossy(name)));
                    }
                    i += 1;
                }
            }
        }
        Ok(())
    })();
    if !out.is_empty() {
        return out;
    }
    let _ = (|| -> Result<()> {
        use object::{Object, ObjectSymbol, RelocationTarget};
        let f = object::File::parse(bytes)?;
        if f.format() != object::BinaryFormat::Elf {
            return Ok(());
        }
        let dynsyms: HashMap<usize, (String, bool, u64)> =
            f.dynamic_symbols().map(|s| (s.index().0, (s.name().unwrap_or("").to_string(), !s.is_undefined(), s.address()))).collect();
        if let Some(rel) = f.dynamic_relocations() {
            for (off, r) in rel {
                if let RelocationTarget::Symbol(i) = r.target() {
                    if let Some((n, def, addr)) = dynsyms.get(&i.0) {
                        if *def && *addr != 0 {
                            // GOT slot of a symbol defined here: "@target"
                            out.insert(off, format!("@{:x}", addr.wrapping_add(r.addend() as u64)));
                        } else if !n.is_empty() {
                            out.insert(off, norm_import(n));
                        }
                    }
                }
            }
        }
        Ok(())
    })();
    out
}

fn c_string(img: &Image, a: u64) -> Option<String> {
    let b = img.bytes_at(recomp_core::Addr(a));
    let mut n = 0;
    while n < b.len() && n < 256 {
        let c = b[n];
        if c == 0 {
            break;
        }
        if !(0x20..0x7f).contains(&c) && c != b'\t' && c != b'\n' && c != b'\r' {
            return None;
        }
        n += 1;
    }
    if n >= 4 && n < b.len() && b[n] == 0 {
        Some(String::from_utf8_lossy(&b[..n]).into_owned())
    } else {
        None
    }
}

fn is_imm(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

impl Side {
    pub fn load(path: &Path, opts: &SideOptions) -> Result<Side> {
        let mut timings = vec![];
        let t = std::time::Instant::now();
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let mut image = Image::parse(&bytes)?;
        if opts.strip {
            image.symbols.clear();
        }
        let format = match object::File::parse(&*bytes).map(|f| f.format()) {
            Ok(object::BinaryFormat::Pe) | Ok(object::BinaryFormat::Coff) => "pe",
            Ok(object::BinaryFormat::Elf) => "elf",
            Ok(object::BinaryFormat::MachO) => "macho",
            _ => "raw",
        }
        .to_string();
        let prog: Program = match &opts.program {
            Some(p) => serde_json::from_slice(&std::fs::read(p)?).with_context(|| format!("parsing {p}"))?,
            None => recomp_cfg::analyze(&image, &recomp_cfg::Manifest::default(), &recomp_cfg::Options::default()).0,
        };
        timings.push(("cfg".into(), t.elapsed().as_secs_f64()));
        let t = std::time::Instant::now();
        let imports = imports(&bytes);
        let rtti = if opts.strip { None } else { recomp_rtti::scan(&bytes).ok() };
        let mut side = Side::build(path.display().to_string(), image, format, &prog, imports, rtti);
        timings.push(("features".into(), t.elapsed().as_secs_f64()));
        side.timings = timings;
        Ok(side)
    }

    pub fn build(
        path: String,
        image: Image,
        format: String,
        prog: &Program,
        imports: HashMap<u64, String>,
        rtti: Option<recomp_rtti::model::Output>,
    ) -> Side {
        let by_entry: HashMap<u64, usize> = prog.functions.iter().enumerate().map(|(i, f)| (f.entry.0, i)).collect();
        // non-allocated ELF sections sit at address 0; they must not widen the image range
        let lo = image.sections.iter().filter(|s| s.vaddr.0 != 0).map(|s| s.vaddr.0).min().unwrap_or(0);
        let hi = image.sections.iter().map(|s| s.end().0).max().unwrap_or(0);
        let img = &image;
        let mut funcs: Vec<Func> = prog
            .functions
            .par_iter()
            .map(|f| {
                let mut x = Func {
                    entry: f.entry.0,
                    name: f.name.clone(),
                    display: f.name.as_deref().map(display_name),
                    ..Default::default()
                };
                let mut blocks: Vec<_> = f.blocks.iter().collect();
                blocks.sort_by_key(|b| b.start.0);
                let mut callees = vec![];
                let mut hi_h = DefaultHasher::new();
                let mut mn_h = DefaultHasher::new();
                let mut touches_data = false;
                // memory through a register other than the stack: random inputs only fault
                let mut mem_arg = false;
                let mut calls = false;
                let (mut bmin, mut bmax) = (u64::MAX, 0u64);
                let mut ins = Instruction::default();
                let mut first_insn = true;
                for b in &blocks {
                    x.size += b.end.0.saturating_sub(b.start.0);
                    bmin = bmin.min(b.start.0);
                    bmax = bmax.max(b.end.0);
                    x.blocks += 1;
                    x.edges += b.edges.len() as u32;
                    for e in &b.edges {
                        if matches!(e.kind, EdgeKind::Call | EdgeKind::NoReturnCall | EdgeKind::TailCall | EdgeKind::IndirectCall) {
                            calls = true;
                        }
                        if matches!(e.kind, EdgeKind::Call | EdgeKind::NoReturnCall | EdgeKind::TailCall) {
                            if let Some(t) = e.target {
                                if let Some(&i) = by_entry.get(&t.0) {
                                    callees.push(i);
                                }
                            }
                        }
                    }
                    let len = b.end.0.saturating_sub(b.start.0) as usize;
                    let code = img.bytes_at(b.start);
                    let code = &code[..len.min(code.len())];
                    let mut d = Decoder::with_ip(64, code, b.start.0, DecoderOptions::NONE);
                    while d.can_decode() {
                        d.decode_out(&mut ins);
                        (ins.mnemonic() as u32).hash(&mut hi_h);
                        (ins.mnemonic() as u32).hash(&mut mn_h);
                        let mut data_addr: Option<u64> = None;
                        for i in 0..ins.op_count() {
                            let k = ins.op_kind(i);
                            (k as u32).hash(&mut hi_h);
                            match k {
                                OpKind::Register => (ins.op_register(i) as u32).hash(&mut hi_h),
                                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                                    let t = ins.near_branch_target();
                                    if t >= f.entry.0 && f.contains(recomp_core::Addr(t)) {
                                        (t - f.entry.0).hash(&mut hi_h);
                                    }
                                }
                                OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI | OpKind::MemorySegDI | OpKind::MemorySegEDI | OpKind::MemorySegRDI | OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI => mem_arg = true,
                                OpKind::Memory => {
                                    (ins.memory_base() as u32, ins.memory_index() as u32, ins.memory_index_scale())
                                        .hash(&mut hi_h);
                                    if ins.is_ip_rel_memory_operand() {
                                        data_addr = Some(ins.ip_rel_memory_address());
                                    } else if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                                        let a = ins.memory_displacement64();
                                        if a >= lo && a < hi {
                                            data_addr = Some(a);
                                        }
                                    } else {
                                        ins.memory_displacement64().hash(&mut hi_h);
                                        if ins.mnemonic() != iced_x86::Mnemonic::Lea && !matches!(ins.memory_base(), Register::RSP | Register::RBP) {
                                            mem_arg = true;
                                        }
                                    }
                                }
                                k if is_imm(k) => {
                                    let v = ins.immediate(i);
                                    if v >= lo && v < hi && lo > 0x10000 {
                                        data_addr = Some(v);
                                    } else {
                                        v.hash(&mut hi_h);
                                        let sv = v as i64;
                                        let v32 = if v >> 32 == 0 || (sv < 0 && sv >= i32::MIN as i64) { Some(v as u32) } else { None };
                                        let big = match v32 {
                                            Some(u) => (u as i32).unsigned_abs() >= 0x10000,
                                            None => true,
                                        };
                                        if big && !matches!(ins.mnemonic(), iced_x86::Mnemonic::Sub | iced_x86::Mnemonic::Add)
                                            || big && v32.is_none()
                                        {
                                            x.tokens.insert(match v32 {
                                                Some(u) => format!("c:{u:x}"),
                                                None => format!("c:{v:x}"),
                                            });
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        if let Some(a) = data_addr {
                            let a = match imports.get(&a) {
                                Some(n) if n.starts_with('@') => u64::from_str_radix(&n[1..], 16).unwrap_or(a),
                                _ => a,
                            };
                            touches_data = true;
                            if let Some(n) = imports.get(&a) {
                                x.tokens.insert(format!("i:{n}"));
                                if first_insn && ins.flow_control() == FlowControl::IndirectBranch {
                                    x.thunk_import = Some(n.clone());
                                }
                            } else if by_entry.contains_key(&a) {
                                if let Some(&i) = by_entry.get(&a) {
                                    callees.push(i);
                                }
                            } else if let Some(s) = c_string(img, a) {
                                x.tokens.insert(format!("s:{s}"));
                            } else {
                                let ms = ins.memory_size();
                                if ms == MemorySize::Float32 {
                                    if let Some(v) = img.read_u32(recomp_core::Addr(a)) {
                                        x.tokens.insert(format!("f:{}", f32::from_bits(v) as f64));
                                    }
                                } else if ms == MemorySize::Float64 {
                                    if let Some(v) = img.read_u64(recomp_core::Addr(a)) {
                                        x.tokens.insert(format!("f:{}", f64::from_bits(v)));
                                    }
                                }
                                x.drefs.push(a);
                            }
                        }
                        first_insn = false;
                    }
                }
                // single-precision and double-precision forms of the same literal agree
                x.tokens.retain(|t| !matches!(t.as_str(), "f:0" | "f:1" | "f:-0" | "f:-1" | "f:0.5" | "f:2"));
                let mut seen = HashSet::new();
                x.callees = callees.into_iter().filter(|c| seen.insert(*c)).collect();
                x.insn_hash = hi_h.finish();
                x.mnem_hash = mn_h.finish();
                let contiguous = bmax > bmin && bmax - bmin == x.size;
                x.pure_leaf = !mem_arg && !calls && !touches_data && contiguous && f.jump_tables.is_empty() && x.size >= 4;
                if x.pure_leaf {
                    x.range = Some((bmin, bmax));
                }
                x
            })
            .collect();
        for i in 0..funcs.len() {
            for c in funcs[i].callees.clone() {
                if c != i {
                    funcs[c].callers.push(i);
                }
            }
        }
        // calls to import thunks count as import references
        for i in 0..funcs.len() {
            let add: Vec<String> = funcs[i]
                .callees
                .iter()
                .filter_map(|&c| funcs[c].thunk_import.as_ref().map(|n| format!("i:{n}")))
                .collect();
            funcs[i].tokens.extend(add);
        }

        // vtables: RTTI first, then runs of function pointers the code refers to
        let mut vtables: Vec<VTable> = vec![];
        let mut rtti_names = HashMap::new();
        let mut rtti_classes = 0;
        let mut seen_vt = HashSet::new();
        if let Some(o) = &rtti {
            rtti_classes = o.classes.len();
            for c in &o.classes {
                for v in &c.vtables {
                    if !seen_vt.insert(v.address.0) {
                        continue;
                    }
                    let slots: Vec<Option<usize>> = v.slots.iter().map(|s| by_entry.get(&s.0).copied()).collect();
                    for (k, s) in slots.iter().enumerate() {
                        if let Some(i) = s {
                            if funcs[*i].name.is_none() {
                                rtti_names.entry(*i).or_insert_with(|| format!("{}::vfunc{k}", c.name));
                            }
                        }
                    }
                    vtables.push(VTable { addr: v.address.0, slots, class: Some(c.name.clone()) });
                }
            }
        }
        let referenced: BTreeSet<u64> = funcs.iter().flat_map(|f| f.drefs.iter().copied()).collect();
        for s in image.sections.iter().filter(|s| s.perms.r && !s.perms.x) {
            let n = s.data.len() / 8;
            let mut k = 0;
            while k < n {
                let rd = |k: usize| u64::from_le_bytes(s.data[k * 8..k * 8 + 8].try_into().unwrap());
                if !by_entry.contains_key(&rd(k)) {
                    k += 1;
                    continue;
                }
                let start = k;
                while k < n && by_entry.contains_key(&rd(k)) {
                    k += 1;
                }
                // split the run at every address the code refers to
                let a0 = s.vaddr.0 + start as u64 * 8;
                let a1 = s.vaddr.0 + k as u64 * 8;
                let cuts: Vec<u64> = referenced.range(a0..a1).copied().filter(|a| (a - a0) % 8 == 0).collect();
                for (ci, &c) in cuts.iter().enumerate() {
                    let end = cuts.get(ci + 1).copied().unwrap_or(a1);
                    if !seen_vt.insert(c) {
                        continue;
                    }
                    let slots = (c..end).step_by(8).map(|a| by_entry.get(&rd(((a - s.vaddr.0) / 8) as usize)).copied()).collect();
                    vtables.push(VTable { addr: c, slots, class: None });
                }
            }
        }
        let vt_at: HashMap<u64, usize> = vtables.iter().enumerate().map(|(i, v)| (v.addr, i)).collect();
        for f in &mut funcs {
            // Itanium code may point at the vtable symbol, 16 bytes before the address point
            let mut v: Vec<usize> = f.drefs.iter().filter_map(|a| vt_at.get(a).or_else(|| vt_at.get(&(a + 16))).copied()).collect();
            v.sort_unstable();
            v.dedup();
            f.vt_refs = v;
        }
        Side {
            path,
            image,
            format,
            funcs,
            by_entry,
            vtables,
            rtti_names,
            rtti_classes,
            imports,
            timings: vec![],
        }
    }

    /// Best available name for a function: symbol (readable form) or RTTI slot name.
    pub fn name_of(&self, i: usize) -> Option<String> {
        self.funcs[i].display.clone().or_else(|| self.rtti_names.get(&i).cloned())
    }

    pub fn named_count(&self) -> usize {
        (0..self.funcs.len()).filter(|&i| self.name_of(i).is_some()).count()
    }
}
