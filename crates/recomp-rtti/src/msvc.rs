//! MSVC RTTI: TypeDescriptor, Complete Object Locator, Class Hierarchy Descriptor, Base Class
//! Array, and the vftable that follows a COL pointer. Layouts as publicly documented
//! (x64: 32-bit image-relative offsets, COL signature 1; x86: absolute pointers, signature 0).

use crate::mem::Mem;
use crate::model::*;
use crate::msvc_name::demangle_td;
use anyhow::Result;
use rayon::prelude::*;
use recomp_core::{Addr, Arch};
use std::collections::HashMap;

struct Col {
    addr: u64,
    offset: u32,
    td: u64,
    chd: u64,
}

fn u32_at(m: &Mem, a: u64) -> Option<u32> {
    m.img.read_u32(Addr(a))
}

/// Resolve a field that is an RVA on x64 and an absolute pointer on x86.
fn target(m: &Mem, a: u64) -> Option<u64> {
    let v = u32_at(m, a)? as u64;
    Some(if m.ptr == 8 { m.img.base.0 + v } else { v })
}

pub fn scan(m: &Mem) -> Result<Output> {
    let ptr = m.ptr as u64;
    let x64 = m.ptr == 8;
    let base = m.img.base.0;
    // 1. TypeDescriptors: [vftable ptr][spare ptr][".?AV..."]
    let tds: HashMap<u64, String> = m
        .data_sections()
        .par_bridge()
        .flat_map_iter(|s| {
            let mut v = Vec::new();
            let d = &s.data;
            let mut i = 2 * m.ptr;
            while i + 4 < d.len() {
                if d[i] == b'.'
                    && d[i + 1] == b'?'
                    && d[i + 2] == b'A'
                    && matches!(d[i + 3], b'V' | b'U' | b'T' | b'W')
                {
                    if let Some(end) = d[i..].iter().take(4096).position(|&c| c == 0) {
                        let name = &d[i..i + end];
                        if end > 5
                            && name.ends_with(b"@@")
                            && name.iter().all(|&c| (0x20..0x7f).contains(&c))
                        {
                            v.push((
                                s.vaddr.0 + (i as u64) - 2 * ptr,
                                String::from_utf8_lossy(name).into_owned(),
                            ));
                        }
                    }
                    i += 4;
                } else {
                    i += 1;
                }
            }
            v
        })
        .collect();
    // 2. Complete Object Locators
    let want_sig = if x64 { 1 } else { 0 };
    let cols: Vec<Col> = m
        .data_sections()
        .par_bridge()
        .flat_map_iter(|s| {
            let mut v = Vec::new();
            let d = &s.data;
            let mut i = 0;
            while i + 24 <= d.len() {
                let w = |o: usize| u32::from_le_bytes(d[i + o..i + o + 4].try_into().unwrap());
                if w(0) == want_sig && w(4) < 0x100_0000 && w(8) < 0x100_0000 {
                    let a = s.vaddr.0 + i as u64;
                    let td = if x64 {
                        base + w(12) as u64
                    } else {
                        w(12) as u64
                    };
                    let chd = if x64 {
                        base + w(16) as u64
                    } else {
                        w(16) as u64
                    };
                    let self_ok = !x64 || w(20) as u64 == a - base;
                    if self_ok && tds.contains_key(&td) && m.img.section_at(Addr(chd)).is_some() {
                        v.push(Col {
                            addr: a,
                            offset: w(4),
                            td,
                            chd,
                        });
                    }
                }
                i += 4;
            }
            v
        })
        .collect();
    let col_idx: HashMap<u64, usize> = cols.iter().enumerate().map(|(i, c)| (c.addr, i)).collect();
    // 3. vftables: the pointer slot after a pointer to a COL
    let mut vt_of_col: HashMap<usize, Vec<u64>> = HashMap::new();
    let found: Vec<(usize, u64)> = m
        .data_sections()
        .par_bridge()
        .flat_map_iter(|s| {
            let mut v = Vec::new();
            let d = &s.data;
            let step = m.ptr;
            let mut i = 0;
            while i + step <= d.len() {
                let w = if x64 {
                    u64::from_le_bytes(d[i..i + 8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(d[i..i + 4].try_into().unwrap()) as u64
                };
                if let Some(&ci) = col_idx.get(&w) {
                    v.push((ci, s.vaddr.0 + i as u64 + ptr));
                }
                i += step;
            }
            v
        })
        .collect();
    for (ci, a) in found {
        vt_of_col.entry(ci).or_default().push(a);
    }
    // 4. assemble classes keyed by TypeDescriptor
    let mut by_td: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, c) in cols.iter().enumerate() {
        by_td.entry(c.td).or_default().push(i);
    }
    let name_of = |td: u64| -> (String, String, String) {
        let raw = tds.get(&td).cloned().unwrap_or_default();
        match demangle_td(&raw) {
            Some((n, k)) => (n, raw, k.to_string()),
            None => (raw.clone(), raw, "class".into()),
        }
    };
    let mut classes = Vec::new();
    for (td, cis) in &by_td {
        let (name, mangled, kind) = name_of(*td);
        let mut vtables = Vec::new();
        for &ci in cis {
            let col = &cols[ci];
            for &va in vt_of_col.get(&ci).map(|v| v.as_slice()).unwrap_or(&[]) {
                let mut slots = Vec::new();
                let mut p = va;
                while let Some(w) = m.word(p) {
                    if !m.img.is_exec(Addr(w)) {
                        break;
                    }
                    slots.push(Addr(w));
                    p += ptr;
                }
                vtables.push(VTable {
                    address: Addr(va),
                    offset_to_top: -(col.offset as i64),
                    col: Some(Addr(col.addr)),
                    slots,
                    slot_info: None,
                });
            }
        }
        // bases from the first COL's hierarchy descriptor
        let mut bases = Vec::new();
        let chd = cols[cis[0]].chd;
        if let (Some(n), Some(arr)) = (u32_at(m, chd + 8), target(m, chd + 12)) {
            let n = (n as usize).min(4096);
            let mut entries = Vec::new();
            for k in 0..n {
                let Some(bcd) = target(m, arr + (k as u64) * 4) else {
                    break;
                };
                let (Some(btd), Some(contained)) = (target(m, bcd), u32_at(m, bcd + 4)) else {
                    break;
                };
                let mdisp = u32_at(m, bcd + 8).unwrap_or(0) as i32 as i64;
                let pdisp = u32_at(m, bcd + 12).unwrap_or(0) as i32 as i64;

                entries.push((btd, contained as usize, mdisp, pdisp));
            }
            // entry 0 is the class itself; the rest is a preorder list, `contained` = descendants
            let mut direct = vec![false; entries.len()];
            let mut k = 1;
            while k < entries.len() {
                direct[k] = true;
                k += 1 + entries[k].1;
            }
            for (k, (btd, _, mdisp, pdisp)) in entries.iter().enumerate().skip(1) {
                let (bn, bm, _) = name_of(*btd);
                let virt = *pdisp >= 0;
                bases.push(Base {
                    name: bn,
                    mangled: bm,
                    typeinfo: Addr(*btd),
                    offset: *mdisp,
                    r#virtual: virt,
                    direct: direct[k],
                    vbtable_disp: virt.then_some(*pdisp),
                });
            }
        }
        classes.push(Class {
            name,
            mangled,
            typeinfo: Addr(*td),
            kind,
            bases,
            vtables,
        });
    }
    Ok(Output {
        schema: SCHEMA,
        abi: "msvc".into(),
        arch: if x64 { Arch::X86_64 } else { Arch::X86 },
        format: m.format.clone(),
        image_base: m.img.base,
        classes,
    })
}
