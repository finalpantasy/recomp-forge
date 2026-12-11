//! Sleigh registers to IR registers.
//!
//! icicle's runtime gives every non-overlapping Sleigh register a `VarId` (aliases such as a
//! sub-field become a byte offset inside the parent). recomp-lift IR registers are 64-bit:
//!
//! * a register of 4 bytes or more gets one IR register per 8-byte chunk ("own" cell). A chunk
//!   narrower than 8 bytes (a 4-byte GPR) keeps its value zero-extended in the low bytes; a
//!   write covering the whole register replaces the IR register, narrower writes merge.
//! * registers of 1 or 2 bytes (condition-register fields, XER and FPSCR bits, FP condition
//!   codes) are packed by their Sleigh register-space offset: all small registers in one
//!   8-byte-aligned window of the Sleigh register space share one IR register, byte
//!   `offset % 8` from the bottom. PowerPC's ~40 one-byte flag registers then take a handful of
//!   IR registers instead of one each.
//!
//! Numbering: the arch's pinned registers (its GPRs) take 0..=31, everything else is
//! allocated on first use from 32 up to [`GUEST_LIMIT`]; the top [`crate::lower::SCRATCH`]
//! registers hold p-code temporaries that live across internal p-code branches.

use crate::Spec;
use pcode::VarNode;
use std::collections::HashMap;
use std::fmt::Write as _;

/// IR registers available to guest state (the rest are scratch).
pub const GUEST_LIMIT: usize = recomp_lift::ir::NUM_REGS - crate::lower::SCRATCH;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    /// (VarId, 8-byte chunk) of a register of 4+ bytes.
    Own(i16, u8),
    /// 8-byte window (Sleigh register-space offset / 8) of packed small registers.
    Packed(u32),
}

#[derive(Clone, Debug)]
pub struct Slot {
    pub key: Key,
    /// Bytes a write must cover to replace the whole IR register (8 for packed cells, so
    /// writes to packed registers always merge).
    pub width: u8,
    /// Bits of the IR register that hold guest state seen so far.
    pub mask: u64,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct RegMap {
    /// Indexed by IR register.
    pub slots: Vec<Option<Slot>>,
    index: HashMap<Key, u8>,
    next: usize,
}

/// Where a register varnode lives: IR register, byte offset inside it, write width.
#[derive(Clone, Copy, Debug)]
pub struct Loc {
    pub ir: u8,
    pub inoff: u8,
    pub width: u8,
}

fn bytes_mask(n: u8) -> u64 {
    if n >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * n as u32)) - 1
    }
}

/// The cell key and in-cell byte offset of a register varnode.
pub fn key_of(spec: &Spec, v: VarNode) -> Result<(Key, u8), String> {
    let info = spec
        .sleigh
        .registers
        .get(v.id as usize)
        .filter(|_| v.id > 0)
        .ok_or_else(|| format!("bad register id {}", v.id))?;
    let (key, inoff) = if info.size >= 4 {
        (Key::Own(v.id, v.offset / 8), v.offset % 8)
    } else {
        let a = info.offset + v.offset as u32;
        (Key::Packed(a / 8), (a % 8) as u8)
    };
    if v.size == 0 || inoff + v.size > 8 {
        return Err(format!(
            "varnode wider than 8 bytes or straddling a chunk ({} bytes)",
            v.size
        ));
    }
    Ok((key, inoff))
}

impl RegMap {
    pub fn new(spec: &Spec) -> RegMap {
        let mut m = RegMap {
            slots: vec![None; GUEST_LIMIT],
            index: HashMap::new(),
            next: 0,
        };
        for (i, name) in spec.pinned.iter().enumerate() {
            if let Some(v) = spec.sleigh.get_varnode(name) {
                if let Ok((k, 0)) = key_of(spec, v) {
                    if !m.index.contains_key(&k) {
                        m.put(spec, i as u8, k, v);
                    }
                }
            }
        }
        m.next = spec.pinned.len().min(GUEST_LIMIT);
        m
    }

    fn put(&mut self, spec: &Spec, ir: u8, key: Key, v: VarNode) {
        let info = &spec.sleigh.registers[v.id as usize];
        let rname = spec.sleigh.get_str(info.name);
        let (width, name) = match key {
            Key::Own(_, chunk) => {
                let w = (info.size as i32 - 8 * chunk as i32).clamp(1, 8) as u8;
                let n = if info.size > 8 {
                    format!("{rname}_{chunk}")
                } else {
                    rname.to_string()
                };
                (w, n)
            }
            Key::Packed(_) => (8, String::new()),
        };
        self.slots[ir as usize] = Some(Slot {
            key,
            width,
            mask: if matches!(key, Key::Own(..)) {
                bytes_mask(width)
            } else {
                0
            },
            name,
        });
        self.index.insert(key, ir);
    }

    /// Record a packed register's bytes and name in its cell.
    fn note_packed(&mut self, spec: &Spec, ir: u8, v: VarNode, inoff: u8) {
        let info = &spec.sleigh.registers[v.id as usize];
        let full = (spec.sleigh.registers[v.id as usize].offset % 8) as u8;
        let m = bytes_mask(info.size) << (8 * full as u32);
        let _ = inoff;
        if let Some(s) = self.slots[ir as usize].as_mut() {
            if s.mask & m != m {
                s.mask |= m;
                let n = spec.sleigh.get_str(info.name);
                if !s.name.split('+').any(|x| x == n) {
                    if !s.name.is_empty() {
                        s.name.push('+');
                    }
                    s.name.push_str(n);
                }
            }
        }
    }

    /// Location of an already-mapped register varnode.
    pub fn lookup(&self, spec: &Spec, v: VarNode) -> Result<Loc, String> {
        let (k, inoff) = key_of(spec, v)?;
        let ir = *self
            .index
            .get(&k)
            .ok_or_else(|| format!("register {} has no IR slot", v.id))?;
        Ok(Loc {
            ir,
            inoff,
            width: self.width(ir),
        })
    }

    /// Location of a register varnode, allocating an IR register on first use.
    pub fn locate(&mut self, spec: &Spec, v: VarNode) -> Result<Loc, String> {
        let (k, inoff) = key_of(spec, v)?;
        let ir = match self.index.get(&k) {
            Some(&r) => r,
            None => {
                while self.next < GUEST_LIMIT && self.slots[self.next].is_some() {
                    self.next += 1;
                }
                if self.next >= GUEST_LIMIT {
                    return Err("register file full (more than 93 register cells)".into());
                }
                let ir = self.next as u8;
                self.put(spec, ir, k, v);
                ir
            }
        };
        if let Key::Packed(_) = k {
            self.note_packed(spec, ir, v, inoff);
        }
        Ok(Loc {
            ir,
            inoff,
            width: self.width(ir),
        })
    }

    pub fn width(&self, ir: u8) -> u8 {
        self.slots
            .get(ir as usize)
            .and_then(|s| s.as_ref())
            .map_or(8, |s| s.width)
    }

    pub fn used(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// The register file as a C struct (`uint64_t` per IR register, guest names as comments).
    pub fn c_struct(&self, name: &str) -> String {
        let mut s = format!("typedef struct {name} {{\n");
        for (i, slot) in self.slots.iter().enumerate() {
            match slot {
                Some(sl) => {
                    let _ = writeln!(
                        s,
                        "    uint64_t r{i}; /* {} ({} bytes, mask {:#x}) */",
                        sl.name, sl.width, sl.mask
                    );
                }
                None => {
                    let _ = writeln!(s, "    uint64_t r{i}; /* unused */");
                }
            }
        }
        for i in GUEST_LIMIT..recomp_lift::ir::NUM_REGS {
            let _ = writeln!(s, "    uint64_t r{i}; /* p-code scratch */");
        }
        let _ = writeln!(s, "}} {name};");
        s
    }
}
