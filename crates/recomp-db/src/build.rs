//! Builds the `.rdb` bytes from an Image and a Program.

use crate::fmt::{bias, t, Writer};
use crate::scan::{scan_function, Acc, Ctx};
use anyhow::Result;
use object::read::pe::{ImageNtHeaders, ImageThunkData};
use rayon::prelude::*;
use recomp_core::{Arch, Image, Program, SymbolKind};
use std::collections::{HashMap, HashSet};

const LE: object::LittleEndian = object::LittleEndian;

#[derive(Default)]
struct Blob {
    b: Vec<u8>,
    seen: HashMap<String, (u64, u64)>,
}
impl Blob {
    fn name(&mut self, s: &str) -> (u64, u64) {
        if let Some(&r) = self.seen.get(s) {
            return r;
        }
        let r = (self.b.len() as u64, s.len() as u64);
        self.b.extend_from_slice(s.as_bytes());
        self.seen.insert(s.to_string(), r);
        r
    }
    fn raw(&mut self, s: &str) -> u64 {
        let o = self.b.len() as u64;
        self.b.extend_from_slice(s.as_bytes());
        o
    }
}

fn pe_imports<'a, Pe: ImageNtHeaders>(f: &object::read::pe::PeFile<'a, Pe, &'a [u8]>, base: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let psz = std::mem::size_of::<Pe::ImageThunkData>() as u64;
    let Ok(Some(table)) = f.data_directories().import_table(f.data(), &f.section_table()) else { return out };
    let Ok(mut descs) = table.descriptors() else { return out };
    while let Ok(Some(d)) = descs.next() {
        let lib = table.name(d.name.get(LE)).map(|n| String::from_utf8_lossy(n).to_lowercase()).unwrap_or_default();
        let first = d.first_thunk.get(LE);
        let orig = match d.original_first_thunk.get(LE) {
            0 => first,
            o => o,
        };
        let Ok(mut thunks) = table.thunks(orig) else { continue };
        let mut i = 0u64;
        while let Ok(Some(th)) = thunks.next::<Pe>() {
            let name = if th.is_ordinal() {
                format!("{lib}!#{}", th.ordinal())
            } else {
                match table.hint_name(th.address()) {
                    Ok((_, n)) => format!("{lib}!{}", String::from_utf8_lossy(n)),
                    Err(_) => format!("{lib}!?"),
                }
            };
            out.push((base + first as u64 + i * psz, name));
            i += 1;
        }
    }
    out
}

fn imports(bytes: &[u8], base: u64) -> Vec<(u64, String)> {
    match object::File::parse(bytes) {
        Ok(object::File::Pe64(f)) => pe_imports::<object::pe::ImageNtHeaders64>(&f, base),
        Ok(object::File::Pe32(f)) => pe_imports::<object::pe::ImageNtHeaders32>(&f, base),
        _ => Vec::new(),
    }
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || matches!(b, 9 | 10 | 13)
}

fn scan_strings(img: &Image, blob: &mut Blob) -> Vec<[u64; 3]> {
    let mut out = Vec::new();
    for s in img.sections.iter().filter(|s| !s.perms.x) {
        let d = &s.data;
        let mut i = 0;
        while i < d.len() {
            if !printable(d[i]) {
                i += 1;
                continue;
            }
            let mut j = i;
            while j < d.len() && printable(d[j]) && j - i < 65536 {
                j += 1;
            }
            if j - i >= 4 && (j == d.len() || d[j] == 0) {
                let o = blob.raw(&String::from_utf8_lossy(&d[i..j]));
                out.push([s.vaddr.0 + i as u64, ((j - i) as u64) << 8, o]);
            }
            i = j + 1;
        }
        let mut i = 0;
        while i + 1 < d.len() {
            if !(printable(d[i]) && d[i + 1] == 0) {
                i += 2;
                continue;
            }
            let mut j = i;
            while j + 1 < d.len() && printable(d[j]) && d[j + 1] == 0 && (j - i) / 2 < 65536 {
                j += 2;
            }
            let n = (j - i) / 2;
            if n >= 4 && (j + 1 >= d.len() || (d[j] == 0 && d[j + 1] == 0)) {
                let txt: String = d[i..j].iter().step_by(2).map(|&c| c as char).collect();
                let o = blob.raw(&txt);
                out.push([s.vaddr.0 + i as u64, 1 | (n as u64) << 8, o]);
            }
            i = j + 2;
        }
    }
    out.sort_unstable();
    out
}

fn scan_vtables(img: &Image, entries: &HashSet<u64>) -> (Vec<[u64; 4]>, Vec<[u64; 1]>) {
    let (mut vt, mut ent) = (Vec::new(), Vec::new());
    let ps = img.arch.pointer_size();
    for s in img.sections.iter().filter(|s| !s.perms.x && (!s.perms.w || s.name.starts_with(".data.rel.ro"))) {
        let word = |o: usize| -> u64 {
            if ps == 4 {
                u32::from_le_bytes(s.data[o..o + 4].try_into().unwrap()) as u64
            } else {
                u64::from_le_bytes(s.data[o..o + 8].try_into().unwrap())
            }
        };
        let mut o = 0;
        while o + ps <= s.data.len() {
            if !entries.contains(&word(o)) {
                o += ps;
                continue;
            }
            let st = o;
            while o + ps <= s.data.len() && entries.contains(&word(o)) {
                o += ps;
            }
            let n = (o - st) / ps;
            if n >= 2 {
                vt.push([s.vaddr.0 + st as u64, n as u64, ent.len() as u64, 0]);
                for k in 0..n {
                    ent.push([word(st + k * ps)]);
                }
            }
        }
    }
    (vt, ent)
}

/// Build the database bytes. `file_bytes` is the original binary (used for PE import tables).
pub fn build(img: &Image, prog: &Program, file_bytes: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut blob = Blob::default();
    let cx = Ctx { img, ranges: img.sections.iter().map(|s| (s.vaddr.0, s.vaddr.0 + s.size)).collect() };
    let acc = prog
        .functions
        .par_iter()
        .fold(Acc::default, |mut a, f| {
            scan_function(&cx, f, &mut a);
            a
        })
        .reduce(Acc::default, Acc::merge);

    // symbols and function names
    let mut sym_rows: Vec<[u64; 4]> = Vec::new();
    let mut fn_sym: HashMap<u64, &str> = HashMap::new();
    for s in img.symbols.iter().filter(|s| s.kind != SymbolKind::Import && s.addr.0 != 0) {
        let (o, l) = blob.name(&s.name);
        let k = match s.kind {
            SymbolKind::Function => 1u64,
            SymbolKind::Data => 2,
            _ => 0,
        };
        sym_rows.push([s.addr.0, s.size | k << 56, o, l]);
        if s.kind == SymbolKind::Function || !fn_sym.contains_key(&s.addr.0) {
            fn_sym.insert(s.addr.0, &s.name);
        }
    }
    sym_rows.sort_unstable();
    sym_rows.dedup();
    let mut order: Vec<u64> = (0..sym_rows.len() as u64).collect();
    {
        let b = &blob.b;
        let key = |i: &u64| {
            let r = sym_rows[*i as usize];
            &b[r[2] as usize..(r[2] + r[3]) as usize]
        };
        order.sort_by(|a, c| key(a).cmp(key(c)).then(a.cmp(c)));
    }
    let symname: Vec<[u64; 1]> = order.into_iter().map(|i| [i]).collect();

    let mut funcs: Vec<[u64; 4]> = Vec::with_capacity(prog.functions.len());
    for f in &prog.functions {
        let end = f.blocks.iter().map(|b| b.end.0).max().unwrap_or(f.entry.0);
        let nm = f.name.as_deref().or_else(|| fn_sym.get(&f.entry.0).copied());
        let (o, l) = nm.map(|n| blob.name(n)).unwrap_or((0, 0));
        funcs.push([f.entry.0, end, o, l]);
    }
    funcs.sort_unstable();

    // imports
    let mut imps: Vec<[u64; 3]> = Vec::new();
    if let Some(b) = file_bytes {
        for (a, n) in imports(b, img.base.0) {
            let (o, l) = blob.name(&n);
            imps.push([a, o, l]);
        }
    }
    imps.sort_unstable();

    let strings = scan_strings(img, &mut blob);
    let entries: HashSet<u64> = prog.functions.iter().map(|f| f.entry.0).collect();
    let (vt, vte) = scan_vtables(img, &entries);

    let mut calls_t: Vec<[u64; 4]> = acc.calls.iter().map(|c| [c[2], c[1], c[0], c[3]]).collect();
    let mut calls_c = acc.calls;
    let mut xrefs_t = acc.xrefs.clone();
    let mut xrefs_f: Vec<[u64; 4]> = acc.xrefs.iter().map(|x| [x[2], x[1], x[0], x[3]]).collect();
    let (mut consts, mut fields, mut thunks) = (acc.consts, acc.fields, acc.thunks);
    rayon::scope(|s| {
        s.spawn(|_| calls_t.par_sort_unstable());
        s.spawn(|_| calls_c.par_sort_unstable());
        s.spawn(|_| xrefs_t.par_sort_unstable());
        s.spawn(|_| xrefs_f.par_sort_unstable());
        s.spawn(|_| consts.par_sort_unstable());
        s.spawn(|_| fields.par_sort_unstable());
        s.spawn(|_| thunks.par_sort_unstable());
    });
    for v in [&mut calls_t, &mut calls_c] {
        v.dedup();
    }
    xrefs_t.dedup();
    xrefs_f.dedup();
    consts.dedup();
    fields.dedup();
    thunks.dedup();

    let mut w = Writer::new();
    w.set(t::FUNCS, &funcs);
    w.set(t::CALLS_T, &calls_t);
    w.set(t::CALLS_C, &calls_c);
    w.set(t::XREF_T, &xrefs_t);
    w.set(t::XREF_F, &xrefs_f);
    w.set(t::STRINGS, &strings);
    w.set(t::CONSTS, &consts);
    w.set(t::FIELDS, &fields);
    w.set(t::VTABLES, &vt);
    w.set(t::VT_ENTRIES, &vte);
    w.set(t::IMPORTS, &imps);
    w.set(t::THUNKS, &thunks);
    w.set(t::SYMS, &sym_rows);
    w.set(t::SYMNAME, &symname);
    w.set_blob(t::BLOB, blob.b);
    let arch = match img.arch {
        Arch::X86 => 0,
        Arch::X86_64 => 1,
        Arch::Aarch64 => 2,
    };
    let _ = bias(0);
    Ok(w.finish(arch, img.base.0, img.entry.0, img.arch.pointer_size() as u32))
}
