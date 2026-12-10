//! Itanium C++ ABI RTTI: `std::type_info` objects (`__class_type_info`, `__si_class_type_info`,
//! `__vmi_class_type_info`) and vtables (offset_to_top, typeinfo pointer, slots).
//!
//! type_info objects are found by shape, not by symbol: word 1 points at a mangled type-name
//! string, and the first word (the vptr) takes only three values for classes. Symbols (static
//! or dynamic) override the shape-based guess when they name the cxxabi vtables.

use crate::mem::Mem;
use crate::model::*;
use anyhow::{bail, Result};
use rayon::prelude::*;
use recomp_core::Addr;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
struct Cand {
    addr: u64,
    vptr: u64,
    name: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Class,
    Si,
    Vmi,
}

fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    let s0 = if b.first() == Some(&b'*') { &b[1..] } else { b };
    s0.len() >= 2
        && (s0[0].is_ascii_digit()
            || s0[0] == b'N'
            || s0.starts_with(b"St")
            || s0.starts_with(b"Sa")
            || s0.starts_with(b"Ss"))
}

fn demangle_name(raw: &str) -> String {
    let r = raw.strip_prefix('*').unwrap_or(raw);
    match cpp_demangle::Symbol::new(format!("_ZTS{r}")) {
        Ok(s) => {
            let t = s.to_string();
            t.strip_prefix("typeinfo name for ")
                .unwrap_or(&t)
                .to_string()
        }
        Err(_) => raw.to_string(),
    }
}

pub fn scan(m: &Mem) -> Result<Output> {
    if m.ptr != 8 {
        bail!("only 64-bit Itanium targets are supported");
    }
    // 1. candidates: [vptr][name ptr -> mangled name string]
    let cands: Vec<Cand> = m
        .data_sections()
        .par_bridge()
        .flat_map_iter(|s| {
            let mut v = Vec::new();
            let d = &s.data;
            let mut i = 0;
            while i + 16 <= d.len() {
                let vptr = u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
                let name = u64::from_le_bytes(d[i + 8..i + 16].try_into().unwrap());
                if vptr != 0 && name != 0 && m.img.section_at(Addr(name)).is_some() {
                    if let Some(st) = m.cstr(name, 4096) {
                        if valid_name(st) {
                            v.push(Cand {
                                addr: s.vaddr.0 + i as u64,
                                vptr,
                                name,
                            });
                        }
                    }
                }
                i += 8;
            }
            v
        })
        .collect();
    let cand_at: HashMap<u64, Cand> = cands.iter().map(|c| (c.addr, *c)).collect();
    // 2. group by vptr and classify
    let mut groups: HashMap<u64, Vec<Cand>> = HashMap::new();
    for c in &cands {
        groups.entry(c.vptr).or_default().push(*c);
    }
    let frac = |g: &[Cand], f: &dyn Fn(&Cand) -> bool| {
        g.iter().filter(|c| f(c)).count() as f64 / g.len() as f64
    };
    let mut si: Vec<(u64, usize)> = Vec::new();
    let mut vmi: Vec<(u64, usize)> = Vec::new();
    let mut plain: Vec<u64> = Vec::new();
    for (vp, g) in &groups {
        let si_like = frac(g, &|c| {
            m.word(c.addr + 16)
                .is_some_and(|b| cand_at.contains_key(&b))
        });
        let vmi_like = frac(g, &|c| {
            let fl = m.img.read_u32(Addr(c.addr + 16));
            let n = m.img.read_u32(Addr(c.addr + 20));
            matches!((fl, n), (Some(f), Some(n)) if f < 8 && (1..256).contains(&n))
                && m.word(c.addr + 24)
                    .is_some_and(|b| cand_at.contains_key(&b))
        });
        if si_like >= 0.9 {
            si.push((*vp, g.len()));
        } else if vmi_like >= 0.9 {
            vmi.push((*vp, g.len()));
        } else {
            plain.push(*vp);
        }
    }
    let by_sym = |needle: &str| -> Option<u64> {
        groups
            .keys()
            .copied()
            .find(|&vp| m.symbol_covering(vp).is_some_and(|n| n.contains(needle)))
    };
    let sym_class = by_sym("__cxxabiv117__class_type_info");
    let sym_si = by_sym("__cxxabiv120__si_class_type_info");
    let sym_vmi = by_sym("__cxxabiv121__vmi_class_type_info");
    let vp_si = sym_si.or_else(|| si.iter().max_by_key(|x| x.1).map(|x| x.0));
    let vp_vmi = sym_vmi.or_else(|| vmi.iter().max_by_key(|x| x.1).map(|x| x.0));
    let vp_class = sym_class.or_else(|| {
        // the plain group most often named as a single-inheritance base
        let mut tally: HashMap<u64, usize> = HashMap::new();
        for c in groups
            .get(&vp_si?)?
            .iter()
            .chain(vp_vmi.and_then(|v| groups.get(&v)).into_iter().flatten())
        {
            if let Some(b) = m.word(c.addr + 16).and_then(|b| cand_at.get(&b)) {
                *tally.entry(b.vptr).or_default() += 1;
            }
        }
        plain
            .iter()
            .copied()
            .max_by_key(|vp| (tally.get(vp).copied().unwrap_or(0), groups[vp].len()))
    });
    let mut roles: HashMap<u64, Role> = HashMap::new();
    if let Some(v) = vp_class {
        roles.insert(v, Role::Class);
    }
    if let Some(v) = vp_si {
        roles.insert(v, Role::Si);
    }
    if let Some(v) = vp_vmi {
        roles.insert(v, Role::Vmi);
    }
    if roles.is_empty() {
        bail!("no Itanium class type_info objects found");
    }
    // 3. parse type_info objects
    struct Ti {
        addr: u64,
        raw: String,
        role: Role,
        bases: Vec<(u64, i64, bool)>,
        end: u64,
    }
    let mut tis: HashMap<u64, Ti> = HashMap::new();
    for c in &cands {
        let Some(&role) = roles.get(&c.vptr) else {
            continue;
        };
        let raw = m.cstr(c.name, 4096).unwrap_or("").to_string();
        let mut bases = Vec::new();
        let mut end = c.addr + 16;
        match role {
            Role::Class => {}
            Role::Si => {
                if let Some(b) = m.word(c.addr + 16) {
                    bases.push((b, 0, false));
                }
                end += 8;
            }
            Role::Vmi => {
                let n = m.img.read_u32(Addr(c.addr + 20)).unwrap_or(0) as u64;
                for k in 0..n {
                    let (Some(b), Some(of)) =
                        (m.word(c.addr + 24 + k * 16), m.word(c.addr + 32 + k * 16))
                    else {
                        break;
                    };
                    bases.push((b, (of as i64) >> 8, of & 1 != 0));
                }
                end = c.addr + 24 + n * 16;
            }
        }
        tis.insert(
            c.addr,
            Ti {
                addr: c.addr,
                raw,
                role,
                bases,
                end,
            },
        );
    }
    let in_ti: HashSet<u64> = tis
        .values()
        .flat_map(|t| (t.addr..t.end).step_by(8))
        .collect();
    // 4. vtables: [offset_to_top][typeinfo ptr][slots...]
    let found: Vec<(u64, i64, u64)> = m
        .data_sections()
        .par_bridge()
        .flat_map_iter(|s| {
            let mut v = Vec::new();
            let d = &s.data;
            let mut i = 0;
            while i + 16 <= d.len() {
                let a = s.vaddr.0 + i as u64;
                let ti = u64::from_le_bytes(d[i + 8..i + 16].try_into().unwrap());
                if tis.contains_key(&ti) && !in_ti.contains(&a) {
                    let off = i64::from_le_bytes(d[i..i + 8].try_into().unwrap());
                    if (-(1 << 24)..=0).contains(&off) {
                        v.push((a + 16, off, ti));
                    }
                }
                i += 8;
            }
            v
        })
        .collect();
    let mut vts: HashMap<u64, Vec<VTable>> = HashMap::new();
    for (va, off, ti) in found {
        let mut slots = Vec::new();
        let mut p = va;
        while let Some(w) = m.word(p) {
            if !m.is_code(w) {
                break;
            }
            slots.push(Addr(w));
            p += 8;
        }
        vts.entry(ti).or_default().push(VTable {
            address: Addr(va),
            offset_to_top: off,
            col: None,
            slots,
            slot_info: None,
        });
    }
    // 5. classes
    let nm = |a: u64| tis.get(&a).map(|t| (demangle_name(&t.raw), t.raw.clone()));
    let mut classes = Vec::new();
    for t in tis.values() {
        let mut bases = Vec::new();
        for &(b, off, virt) in &t.bases {
            let (bn, bm) = nm(b).unwrap_or_else(|| (format!("{b:#x}"), String::new()));
            bases.push(Base {
                name: bn,
                mangled: bm,
                typeinfo: Addr(b),
                offset: off,
                r#virtual: virt,
                direct: true,
                vbtable_disp: None,
            });
        }
        let (name, mangled) = nm(t.addr).unwrap();
        let kind = match t.role {
            Role::Class => "class_type_info",
            Role::Si => "si_class_type_info",
            Role::Vmi => "vmi_class_type_info",
        };
        classes.push(Class {
            name,
            mangled,
            typeinfo: Addr(t.addr),
            kind: kind.into(),
            bases,
            vtables: vts.remove(&t.addr).unwrap_or_default(),
        });
    }
    add_transitive(&mut classes);
    Ok(Output {
        schema: SCHEMA,
        abi: "itanium".into(),
        arch: m.img.arch,
        format: m.format.clone(),
        image_base: m.img.base,
        classes,
    })
}

/// Itanium type_info lists only direct bases; add the inherited ones (direct = false) so both
/// ABIs report the full set. Offsets add up along non-virtual paths.
fn add_transitive(classes: &mut [Class]) {
    let direct: HashMap<Addr, Vec<Base>> = classes
        .iter()
        .map(|c| (c.typeinfo, c.bases.clone()))
        .collect();
    for c in classes.iter_mut() {
        let mut seen: HashSet<Addr> = c.bases.iter().map(|b| b.typeinfo).collect();
        let mut stack: Vec<(Addr, i64)> = c.bases.iter().map(|b| (b.typeinfo, b.offset)).collect();
        while let Some((ti, off)) = stack.pop() {
            for b in direct.get(&ti).into_iter().flatten() {
                if seen.insert(b.typeinfo) {
                    let o = if b.r#virtual {
                        b.offset
                    } else {
                        off + b.offset
                    };
                    let mut nb = b.clone();
                    nb.offset = o;
                    nb.direct = false;
                    c.bases.push(nb);
                    stack.push((b.typeinfo, o));
                }
            }
        }
    }
}
