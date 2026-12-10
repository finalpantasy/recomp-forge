//! Generic miner for name -> offset -> type registration tables.
//!
//! Two forms are found:
//! * data tables: arrays of fixed-stride records (8..=64 bytes, 8-aligned) in non-code sections
//!   where one column is a pointer to an identifier-like C string and other columns are small
//!   integers or pointers;
//! * code tables: x86-64 call sites that pass (string pointer, small immediate) to the same callee.
//!
//! Layout output turns each table into `name @ offset : type-id` lines.

use anyhow::Result;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use recomp_core::{Arch, Image, Section};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

pub struct Options {
    pub min_rows: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { min_rows: 3 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    /// Byte offset inside the record (the name pointer is at 0).
    pub off: u32,
    pub width: u8,
    /// name, str, code, data, int, pad
    pub kind: String,
    /// name, offset, type, size, extra, or empty
    pub role: String,
    pub min: u64,
    pub max: u64,
    pub distinct: usize,
    #[serde(skip)]
    vals: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub name: String,
    pub offset: Option<u64>,
    pub type_id: Option<u64>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Table {
    pub section: String,
    pub addr: u64,
    pub stride: usize,
    pub rows: usize,
    pub shape: String,
    pub score: f64,
    pub owner: Option<String>,
    pub fields: Vec<Field>,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeEntry {
    pub name: String,
    pub offset: u64,
    pub site: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeTable {
    pub callee: u64,
    pub callee_name: Option<String>,
    pub rows: usize,
    pub entries: Vec<CodeEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShapeGroup {
    pub shape: String,
    pub tables: usize,
    pub rows: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tables: Vec<Table>,
    pub code_tables: Vec<CodeTable>,
    pub shapes: Vec<ShapeGroup>,
    pub ms_data: u128,
    pub ms_code: u128,
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = String::new();
        let rows: usize = self.tables.iter().map(|t| t.rows).sum();
        let _ = writeln!(
            s,
            "{} data tables ({} rows) in {} shapes; {} code tables ({} calls); data {} ms, code {} ms",
            self.tables.len(),
            rows,
            self.shapes.len(),
            self.code_tables.len(),
            self.code_tables.iter().map(|t| t.rows).sum::<usize>(),
            self.ms_data,
            self.ms_code
        );
        for g in self.shapes.iter().take(12) {
            let _ = writeln!(s, "  shape {:<44} tables {:>5} rows {:>7}", g.shape, g.tables, g.rows);
        }
        s
    }
}

/// Load a PE or ELF and apply ELF relative relocations so pointer columns hold addresses.
pub fn load(path: impl AsRef<Path>) -> Result<Image> {
    let bytes = std::fs::read(path.as_ref())?;
    let mut img = Image::parse(&bytes)?;
    use object::{Object, RelocationKind};
    if let Ok(obj) = object::File::parse(&*bytes) {
        if let Some(relocs) = obj.dynamic_relocations() {
            for (addr, r) in relocs {
                if r.kind() == RelocationKind::Relative && r.size() == 64 {
                    let v = r.addend() as u64;
                    if let Some(s) = img.sections.iter_mut().find(|s| addr >= s.vaddr.0 && addr + 8 <= s.vaddr.0 + s.data.len() as u64) {
                        let o = (addr - s.vaddr.0) as usize;
                        s.data[o..o + 8].copy_from_slice(&v.to_le_bytes());
                    }
                }
            }
        }
    }
    Ok(img)
}

// ---------------------------------------------------------------- strings

struct Ctx<'a> {
    img: &'a Image,
    lo: u64,
    hi: u64,
}

fn ident_ok(b: &[u8]) -> bool {
    if b.len() < 2 || b.len() > 80 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'[' | b']'))
}

impl<'a> Ctx<'a> {
    fn new(img: &'a Image) -> Self {
        let lo = img.sections.iter().filter(|s| !s.data.is_empty()).map(|s| s.vaddr.0).min().unwrap_or(0).max(0x10000);
        let hi = img.sections.iter().map(|s| s.vaddr.0 + s.size).max().unwrap_or(0);
        Ctx { img, lo, hi }
    }
    fn sec(&self, a: u64) -> Option<&'a Section> {
        if a < self.lo || a >= self.hi {
            return None;
        }
        self.img.sections.iter().find(|s| !s.data.is_empty() && s.contains(recomp_core::Addr(a)))
    }
    /// The identifier-like C string that starts exactly at `a`, if any.
    fn name_at(&self, a: u64) -> Option<&'a str> {
        let s = self.sec(a)?;
        if s.perms.x {
            return None;
        }
        let off = (a - s.vaddr.0) as usize;
        if off >= s.data.len() || (off > 0 && s.data[off - 1] != 0) {
            return None;
        }
        let rest = &s.data[off..];
        let n = rest.iter().take(81).position(|&c| c == 0)?;
        let b = &rest[..n];
        ident_ok(b).then(|| std::str::from_utf8(b).unwrap())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pc {
    Str,
    Code,
    Data,
}

fn word(d: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(d[i * 8..i * 8 + 8].try_into().unwrap())
}

// ---------------------------------------------------------------- data tables

struct Cand {
    sec: usize,
    start: usize,
    w: usize,
    rows: usize,
}

fn stats(vals: &[u64]) -> (u64, u64, usize) {
    let mut v = vals.to_vec();
    let (mn, mx) = (*v.iter().min().unwrap_or(&0), *v.iter().max().unwrap_or(&0));
    v.sort_unstable();
    v.dedup();
    (mn, mx, v.len())
}

fn mk_field(off: u32, width: u8, kind: &str, vals: Vec<u64>) -> Field {
    let (min, max, distinct) = stats(&vals);
    Field { off, width, kind: kind.into(), role: String::new(), min, max, distinct, vals }
}

enum Out {
    Table(Table),
    Split(Vec<usize>),
    None,
}

fn analyze(cx: &Ctx, sidx: usize, c: &Cand, min_rows: usize) -> Out {
    let sec = &cx.img.sections[sidx];
    let n = c.rows;
    let w = c.w;
    let mut fields = vec![mk_field(0, 8, "name", (0..n).map(|r| word(&sec.data, c.start + r * w)).collect())];
    for col in 1..w {
        let vals: Vec<u64> = (0..n).map(|r| word(&sec.data, c.start + r * w + col)).collect();
        let nz: Vec<u64> = vals.iter().copied().filter(|&v| v != 0).collect();
        if nz.is_empty() {
            fields.push(mk_field((col * 8) as u32, 8, "pad", vals));
            continue;
        }
        let classes: Vec<Option<Pc>> = nz
            .iter()
            .map(|&v| {
                if v < 0x10000 {
                    return None;
                }
                let s = cx.sec(v)?;
                Some(if s.perms.x {
                    Pc::Code
                } else if cx.name_at(v).is_some() {
                    Pc::Str
                } else {
                    Pc::Data
                })
            })
            .collect();
        let ptrs = classes.iter().flatten().count();
        if ptrs * 10 >= nz.len() * 9 {
            let mut cnt = [0usize; 3];
            for c in classes.iter().flatten() {
                cnt[*c as usize] += 1;
            }
            let k = ["str", "code", "data"][(0..3).max_by_key(|&i| cnt[i]).unwrap()];
            fields.push(mk_field((col * 8) as u32, 8, k, vals));
            continue;
        }
        // integers: split each 8-byte column into u32 halves, and a half into two u16 when it looks packed
        for (base, shift) in [(0u32, 0u32), (4, 32)] {
            let u: Vec<u64> = vals.iter().map(|v| (v >> shift) & 0xffff_ffff).collect();
            let b: Vec<u64> = u.iter().map(|v| v >> 16).collect();
            let off = (col * 8) as u32 + base;
            if b.iter().any(|&x| x != 0) && b.iter().all(|&x| x <= 0x1000) {
                let a: Vec<u64> = u.iter().map(|v| v & 0xffff).collect();
                fields.push(mk_field(off, 2, "int", a));
                fields.push(mk_field(off + 2, 2, "int", b));
            } else if u.iter().all(|&x| x == 0) {
                fields.push(mk_field(off, 4, "pad", u));
            } else {
                fields.push(mk_field(off, 4, "int", u));
            }
        }
    }

    // adjacent tables of one shape merge into one run: split where a bounded column restarts
    if min_rows > 0 {
        for f in fields.iter().filter(|f| f.kind == "int" && f.max < 0x10000 && f.distinct >= 3) {
            let mut cuts = vec![0usize];
            for r in 1..n {
                if f.vals[r] < f.vals[r - 1] {
                    cuts.push(r);
                }
            }
            cuts.push(n);
            let lens: Vec<usize> = cuts.windows(2).map(|p| p[1] - p[0]).collect();
            if lens.len() >= 2 && lens.iter().all(|&l| l >= min_rows) {
                return Out::Split(lens);
            }
        }
    }
    // informative columns: a non-string column that is not constant
    if !fields.iter().any(|f| matches!(f.kind.as_str(), "int" | "code" | "data") && f.distinct >= 2) {
        return Out::None;
    }
    // names
    let names: Vec<&str> = fields[0].vals.iter().map(|&v| cx.name_at(v).unwrap_or("")).collect();
    let uniq: BTreeSet<&str> = names.iter().copied().collect();
    if uniq.len() * 2 < n {
        return Out::None;
    }
    // roles
    let ints: Vec<usize> = (1..fields.len()).filter(|&i| fields[i].kind == "int").collect();
    let monotone = |v: &[u64]| v.windows(2).all(|p| p[0] <= p[1]);
    let off_i = ints
        .iter()
        .copied()
        .find(|&i| {
            let f = &fields[i];
            f.max < 0x10000 && f.distinct >= 2.max(n / 2) && monotone(&f.vals)
        })
        .or_else(|| {
            ints.iter().copied().filter(|&i| fields[i].max < 0x10000 && fields[i].distinct * 10 >= n * 6).max_by_key(|&i| (fields[i].distinct, usize::MAX - i))
        });
    let mut size_i = None;
    if let Some(o) = off_i {
        let ov = &fields[o].vals;
        size_i = ints.iter().copied().find(|&i| {
            i != o && {
                let sv = &fields[i].vals;
                let hit = (0..n - 1).filter(|&r| ov[r] + sv[r] == ov[r + 1]).count();
                hit * 10 >= (n - 1) * 7
            }
        });
    }
    let rest: Vec<usize> = ints.iter().copied().filter(|&i| Some(i) != off_i && Some(i) != size_i).collect();
    let type_i = rest.first().copied();
    if size_i.is_none() {
        size_i = rest.get(1).copied();
    }
    fields[0].role = "name".into();
    for (i, f) in fields.iter_mut().enumerate() {
        if Some(i) == off_i {
            f.role = "offset".into();
        } else if Some(i) == type_i {
            f.role = "type".into();
        } else if Some(i) == size_i {
            f.role = "size".into();
        } else if f.kind != "pad" && i != 0 {
            f.role = "extra".into();
        }
    }
    let get = |i: Option<usize>, r: usize| i.map(|i| fields[i].vals[r]);
    let entries: Vec<Entry> = (0..n)
        .map(|r| Entry { name: names[r].to_string(), offset: get(off_i, r), type_id: get(type_i, r), size: get(size_i, r) })
        .collect();
    let shape = format!(
        "{}:{}",
        c.w * 8,
        fields
            .iter()
            .filter(|f| f.kind != "pad")
            .map(|f| match (f.kind.as_str(), f.role.as_str()) {
                ("name", _) => "name".to_string(),
                ("int", "offset" | "type" | "size") => format!("{}{}", f.role, f.width),
                ("int", _) => format!("i{}", f.width),
                (k, _) => k.to_string(),
            })
            .collect::<Vec<_>>()
            .join(",")
    );
    let score = (n as f64).ln() * (uniq.len() as f64 / n as f64) * (1.0 + 0.5 * off_i.is_some() as u8 as f64 + 0.3 * type_i.is_some() as u8 as f64 + 0.1 * fields.iter().filter(|f| f.kind == "code").count() as f64);
    Out::Table(Table {
        section: sec.name.clone(),
        addr: sec.vaddr.0 + (c.start * 8) as u64,
        stride: c.w * 8,
        rows: n,
        shape,
        score,
        owner: None,
        fields,
        entries,
    })
}

fn scan_data(cx: &Ctx, min_rows: usize) -> Vec<Table> {
    let mut out = Vec::new();
    for (si, sec) in cx.img.sections.iter().enumerate() {
        if sec.perms.x || sec.data.len() < 64 {
            continue;
        }
        let nw = sec.data.len() / 8;
        let isname: Vec<bool> = (0..nw)
            .map(|i| {
                let v = word(&sec.data, i);
                v >= cx.lo && v < cx.hi && cx.name_at(v).is_some()
            })
            .collect();
        let mut claimed = vec![false; nw];
        for w in 1..=8usize {
            let mut i = 0;
            while i + w < nw {
                if isname[i] && isname[i + w] && (i < w || !isname[i - w]) {
                    let mut j = i;
                    while j < nw && isname[j] {
                        j += w;
                    }
                    let rows = (j - i) / w;
                    let end = i + rows * w;
                    let next = end; // continue after this run
                    if rows >= min_rows {
                        let pos: Vec<usize> = (0..rows).map(|r| i + r * w).collect();
                        let cl = pos.iter().filter(|&&p| claimed[p]).count();
                        // a stride-8 run is a pure string array: never a table
                        if w > 1 && cl * 2 < rows {
                            // the last row must have its whole record inside the section
                            let mut rws = rows;
                            while rws > 0 && i + (rws - 1) * w + w > nw {
                                rws -= 1;
                            }
                            for (st, len) in consistent_segments(cx, sec, i, w, rws, min_rows) {
                                match analyze(cx, si, &Cand { sec: si, start: st, w, rows: len }, min_rows) {
                                    Out::Table(t) => out.push(t),
                                    Out::Split(lens) => {
                                        let mut p = st;
                                        for l in lens {
                                            if let Out::Table(t) = analyze(cx, si, &Cand { sec: si, start: p, w, rows: l }, 0) {
                                                out.push(t);
                                            }
                                            p += l * w;
                                        }
                                    }
                                    Out::None => continue,
                                }
                                for k in st..st + len * w {
                                    claimed[k] = true;
                                }
                            }
                        }
                    }
                    i = next.max(i + 1);
                } else {
                    i += 1;
                }
            }
        }
    }
    out
}

/// Link tables to the closest string next to a pointer that references the table start, else a data symbol.
fn find_owners(cx: &Ctx, tables: &mut [Table]) {
    let starts: HashMap<u64, usize> = tables.iter().enumerate().map(|(i, t)| (t.addr, i)).collect();
        let mut owner: HashMap<usize, String> = HashMap::new();
    for sec in cx.img.sections.iter().filter(|s| !s.perms.x && s.data.len() >= 8) {
        let nw = sec.data.len() / 8;
        for i in 0..nw {
            let v = word(&sec.data, i);
            let Some(&ti) = starts.get(&v) else { continue };
            if owner.contains_key(&ti) {
                continue;
            }
            for d in [1isize, -1, 2, -2, 3, -3, 4, -4] {
                let j = i as isize + d;
                if j < 0 || j as usize >= nw {
                    continue;
                }
                let loc = sec.vaddr.0 + (j as u64) * 8;
                if loc >= tables[ti].addr && loc < tables[ti].addr + (tables[ti].rows * tables[ti].stride) as u64 {
                    continue;
                }
                if let Some(s) = cx.name_at(word(&sec.data, j as usize)) {
                    owner.insert(ti, s.to_string());
                    break;
                }
            }
        }
    }
    let syms: HashMap<u64, &str> = cx
        .img
        .symbols
        .iter()
        .filter(|s| s.kind == recomp_core::SymbolKind::Data && !s.name.is_empty())
        .map(|s| (s.addr.0, s.name.as_str()))
        .collect();
    for (i, t) in tables.iter_mut().enumerate() {
        t.owner = owner.remove(&i).or_else(|| syms.get(&t.addr).map(|s| s.to_string()));
    }
}

// ---------------------------------------------------------------- code tables

#[derive(Clone, Copy, PartialEq)]
enum Rs {
    Other,
    Str(u64),
    Imm(u64),
}

const WIN: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const SYSV: [Register; 6] = [Register::RDI, Register::RSI, Register::RDX, Register::RCX, Register::R8, Register::R9];

fn reg_index(r: Register) -> Option<usize> {
    let f = r.full_register();
    (f.is_gpr64()).then(|| f.number())
}

fn scan_code(cx: &Ctx, min_rows: usize) -> Vec<CodeTable> {
    if cx.img.arch != Arch::X86_64 {
        return Vec::new();
    }
    let mut by_callee: BTreeMap<u64, BTreeSet<(String, u64, u64)>> = BTreeMap::new();
    let mut info = InstructionInfoFactory::new();
    for sec in cx.img.exec_sections() {
        let mut dec = Decoder::with_ip(64, &sec.data, sec.vaddr.0, DecoderOptions::NONE);
        let mut st = [Rs::Other; 16];
        while dec.can_decode() {
            let ins = dec.decode();
            if ins.is_invalid() {
                st = [Rs::Other; 16];
                continue;
            }
            match ins.flow_control() {
                FlowControl::Call => {
                    if ins.op0_kind() == OpKind::NearBranch64 {
                        let callee = ins.near_branch_target();
                        for abi in [&WIN[..], &SYSV[..]] {
                            let get = |k: usize| reg_index(abi[k]).map(|i| st[i]);
                            let Some(si) = (0..abi.len()).find(|&k| matches!(get(k), Some(Rs::Str(_)))) else { continue };
                            let Some(Rs::Str(sp)) = get(si) else { continue };
                            let imm = (si + 1..abi.len()).find_map(|k| if let Some(Rs::Imm(v)) = get(k) { Some(v) } else { None });
                            if let (Some(imm), Some(name)) = (imm, cx.name_at(sp)) {
                                by_callee.entry(callee).or_default().insert((name.to_string(), imm, ins.ip()));
                                break;
                            }
                        }
                    }
                    st = [Rs::Other; 16];
                    continue;
                }
                FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Exception | FlowControl::Interrupt => {
                    st = [Rs::Other; 16];
                    continue;
                }
                _ => {}
            }
            let writes: Vec<usize> = info
                .info(&ins)
                .used_registers()
                .iter()
                .filter(|u| matches!(u.access(), OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite))
                .filter_map(|u| reg_index(u.register()))
                .collect();
            for i in writes {
                st[i] = Rs::Other;
            }
            let dst = if ins.op0_kind() == OpKind::Register { reg_index(ins.op0_register()) } else { None };
            let Some(d) = dst else { continue };
            match ins.mnemonic() {
                Mnemonic::Mov if ins.op_count() == 2 && matches!(ins.op1_kind(), OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64 | OpKind::Immediate8to64 | OpKind::Immediate8to32) => {
                    let v = ins.immediate(1);
                    let v = if ins.op0_register().is_gpr32() { v & 0xffff_ffff } else { v };
                    st[d] = if cx.name_at(v).is_some() { Rs::Str(v) } else if v < 0x10000 { Rs::Imm(v) } else { Rs::Other };
                }
                Mnemonic::Xor if ins.op_count() == 2 && ins.op1_kind() == OpKind::Register && ins.op0_register().full_register() == ins.op1_register().full_register() => {
                    st[d] = Rs::Imm(0);
                }
                Mnemonic::Lea if ins.code() != Code::INVALID => {
                    let target = if ins.is_ip_rel_memory_operand() {
                        Some(ins.ip_rel_memory_address())
                    } else if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                        Some(ins.memory_displacement64())
                    } else {
                        None
                    };
                    if let Some(t) = target {
                        if cx.name_at(t).is_some() {
                            st[d] = Rs::Str(t);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let syms: HashMap<u64, &str> = cx.img.symbols.iter().filter(|s| s.addr.0 != 0).map(|s| (s.addr.0, s.name.as_str())).collect();
    let mut out = Vec::new();
    for (callee, set) in by_callee {
        let names: BTreeSet<&str> = set.iter().map(|e| e.0.as_str()).collect();
        let imms: BTreeSet<u64> = set.iter().map(|e| e.1).collect();
        if names.len() < min_rows || imms.len() < 2 {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut entries: Vec<CodeEntry> = set.into_iter().filter(|(n, o, _)| seen.insert((n.clone(), *o))).map(|(name, offset, site)| CodeEntry { name, offset, site }).collect();
        entries.sort_by_key(|e| (e.offset, e.site));
        out.push(CodeTable { callee, callee_name: syms.get(&callee).map(|s| s.to_string()), rows: entries.len(), entries });
    }
    out
}

// ---------------------------------------------------------------- driver and output

pub fn scan(img: &Image, opts: &Options) -> Report {
    let cx = Ctx::new(img);
    let t0 = Instant::now();
    let mut tables = scan_data(&cx, opts.min_rows);
    find_owners(&cx, &mut tables);
    tables.sort_by_key(|t| t.addr);
    let ms_data = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let code_tables = scan_code(&cx, opts.min_rows);
    let ms_code = t1.elapsed().as_millis();
    let mut g: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for t in &tables {
        let e = g.entry(t.shape.as_str()).or_default();
        e.0 += 1;
        e.1 += t.rows;
    }
    let mut shapes: Vec<ShapeGroup> = g.into_iter().map(|(s, (t, r))| ShapeGroup { shape: s.to_string(), tables: t, rows: r }).collect();
    shapes.sort_by(|a, b| b.rows.cmp(&a.rows));
    Report { tables, code_tables, shapes, ms_data, ms_code }
}

fn fmt_struct(out: &mut String, title: &str, comment: &str, rows: &mut Vec<(String, Option<u64>, Option<u64>, Option<u64>)>) {
    rows.sort_by_key(|r| r.1.unwrap_or(u64::MAX));
    let size = rows.iter().filter_map(|r| r.1.map(|o| o + r.3.unwrap_or(0))).max();
    let _ = writeln!(out, "// {comment}");
    let _ = writeln!(out, "struct {title} {{{}", size.map(|s| format!(" // size >= {s:#x}")).unwrap_or_default());
    for (n, o, t, s) in rows.iter() {
        let _ = write!(out, "    {n}");
        if let Some(o) = o {
            let _ = write!(out, " @ {o:#x}");
        }
        if let Some(t) = t {
            let _ = write!(out, " : t{t}");
        }
        if let Some(s) = s {
            let _ = write!(out, " ({s} bytes)");
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "}}");
}

fn ident(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// Every table as a struct: `name @ offset : type-id`, sorted by offset.
pub fn layout(rep: &Report) -> String {
    let mut out = String::new();
    for t in &rep.tables {
        let title = match &t.owner {
            Some(o) => format!("{}_{:x}", ident(o), t.addr),
            None => format!("tbl_{:x}", t.addr),
        };
        let mut rows: Vec<_> = t.entries.iter().map(|e| (e.name.clone(), e.offset, e.type_id, e.size)).collect();
        fmt_struct(&mut out, &title, &format!("{} {:#x}, {} rows x {} bytes, shape {}", t.section, t.addr, t.rows, t.stride, t.shape), &mut rows);
    }
    for t in &rep.code_tables {
        let title = match &t.callee_name {
            Some(n) => format!("reg_{}", ident(n)),
            None => format!("reg_{:x}", t.callee),
        };
        let mut rows: Vec<_> = t.entries.iter().map(|e| (e.name.clone(), Some(e.offset), None, None)).collect();
        fmt_struct(&mut out, &title, &format!("calls to {:#x}, {} sites", t.callee, t.rows), &mut rows);
    }
    out
}

/// Names (and name+offset pairs) that two builds have in common.
pub fn compare(a: &Report, b: &Report) -> String {
    let pairs = |r: &Report| -> (BTreeSet<String>, BTreeSet<(String, u64)>) {
        let mut n = BTreeSet::new();
        let mut p = BTreeSet::new();
        for t in &r.tables {
            for e in &t.entries {
                n.insert(e.name.clone());
                if let Some(o) = e.offset {
                    p.insert((e.name.clone(), o));
                }
            }
        }
        for t in &r.code_tables {
            for e in &t.entries {
                n.insert(e.name.clone());
                p.insert((e.name.clone(), e.offset));
            }
        }
        (n, p)
    };
    let (na, pa) = pairs(a);
    let (nb, pb) = pairs(b);
    format!(
        "names: A {} B {} shared {}\nname+offset: A {} B {} shared {}",
        na.len(),
        nb.len(),
        na.intersection(&nb).count(),
        pa.len(),
        pb.len(),
        pa.intersection(&pb).count()
    )
}

/// Cell class used to find rows that do not look like their neighbors.
fn cell_class(cx: &Ctx, v: u64) -> u8 {
    if v == 0 {
        return 0;
    }
    if v < 0x1_0000_0000 && (v < 0x10000 || cx.sec(v).is_none()) {
        return 1; // small integer
    }
    match cx.sec(v) {
        Some(s) if s.perms.x => 2,
        Some(_) if cx.name_at(v).is_some() => 3,
        Some(_) => 4,
        None => 5,
    }
}

/// Split a run of rows into stretches whose columns agree with the column majority; a pointer
/// array that happens to follow a table does not join it.
fn consistent_segments(cx: &Ctx, sec: &Section, start: usize, w: usize, rows: usize, min_rows: usize) -> Vec<(usize, usize)> {
    let mut majority = vec![0u8; w];
    for (c, m) in majority.iter_mut().enumerate().skip(1) {
        let mut cnt = [0usize; 6];
        for r in 0..rows {
            cnt[cell_class(cx, word(&sec.data, start + r * w + c)) as usize] += 1;
        }
        cnt[0] = 0;
        *m = (0..6).max_by_key(|&k| (cnt[k], 6 - k)).unwrap() as u8;
    }
    let ok: Vec<bool> = (0..rows)
        .map(|r| (1..w).all(|c| {
            let k = cell_class(cx, word(&sec.data, start + r * w + c));
            k == 0 || k == majority[c]
        }))
        .collect();
    let mut out = Vec::new();
    let mut r = 0;
    while r < rows {
        if !ok[r] {
            r += 1;
            continue;
        }
        let s = r;
        while r < rows && ok[r] {
            r += 1;
        }
        if r - s >= min_rows {
            out.push((start + s * w, r - s));
        }
    }
    out
}
