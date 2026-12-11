//! ELF-specific facts: PLT stubs and GOT-relative jumps resolved to named imports, code
//! pointers from dynamic relocations, and a classification of the indirect jumps that stay open.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use object::{Object, ObjectSymbol};
use rayon::prelude::*;
use recomp_core::{Addr, EdgeKind, Image, Program, SymbolKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Sections that hold PLT-style stubs.
const PLT_SECTIONS: &[&str] = &[".plt", ".plt.sec", ".plt.got", ".plt.bnd", ".iplt"];
/// R_X86_64_IRELATIVE: the slot is filled by an ifunc resolver, there is no symbol name.
const R_X86_64_IRELATIVE: u32 = 37;
const R_X86_64_64: u32 = 1;
const R_X86_64_RELATIVE: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PltStub {
    /// First byte of the stub (the `endbr64` when there is one).
    pub addr: u64,
    /// GOT slot the stub jumps through.
    pub slot: u64,
    /// Import name (`ifunc_<slot>` for IRELATIVE slots).
    pub name: String,
}

/// A `jmp`/`call` through a GOT slot (or a register loaded from one) inside ordinary code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSite {
    pub at: u64,
    pub slot: u64,
    pub name: String,
    /// `jmp` or `call`.
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unresolved {
    pub at: u64,
    pub section: String,
    /// Operand shape: `reg`, `mem-indexed`, `mem`, other.
    pub shape: String,
}

#[derive(Debug, Default, Clone)]
pub struct ElfInfo {
    /// GOT slot address to import name (symbol imports and ifunc slots).
    pub slot_names: HashMap<u64, String>,
    pub stubs: Vec<PltStub>,
    /// PLT-section jumps whose slot has no name (PLT0).
    pub unnamed_stub_jumps: usize,
    /// Code addresses stored by dynamic relocations (RELATIVE addends, 64-bit defined symbols).
    pub reloc_ptrs: Vec<u64>,
}

/// Read the relocation tables of an ELF and find the PLT stubs. Non-ELF input gives an empty result.
pub fn read(bytes: &[u8], img: &Image) -> ElfInfo {
    let mut info = ElfInfo::default();
    for s in img.symbols.iter().filter(|s| s.kind == SymbolKind::Import && s.addr.0 != 0) {
        info.slot_names.insert(s.addr.0, s.name.trim_start_matches('!').to_string());
    }
    if let Ok(obj) = object::File::parse(bytes) {
        if matches!(obj, object::File::Elf64(_)) {
            if let Some(relocs) = obj.dynamic_relocations() {
                for (off, r) in relocs {
                    let object::RelocationFlags::Elf { r_type } = r.flags() else { continue };
                    match r_type {
                        R_X86_64_IRELATIVE => {
                            info.slot_names.entry(off).or_insert_with(|| format!("ifunc_{off:x}"));
                            let target = r.addend() as u64;
                            if img.is_exec(Addr(target)) {
                                info.reloc_ptrs.push(target);
                            }
                        }
                        R_X86_64_RELATIVE => {
                            let target = r.addend() as u64;
                            if img.is_exec(Addr(target)) {
                                info.reloc_ptrs.push(target);
                            }
                        }
                        R_X86_64_64 => {
                            if let object::RelocationTarget::Symbol(idx) = r.target() {
                                if let Some(s) = obj.dynamic_symbols().find(|s| s.index() == idx) {
                                    let t = s.address().wrapping_add(r.addend() as u64);
                                    if !s.is_undefined() && img.is_exec(Addr(t)) {
                                        info.reloc_ptrs.push(t);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    info.reloc_ptrs.sort_unstable();
    info.reloc_ptrs.dedup();
    let (stubs, unnamed) = plt_stubs(img, &info.slot_names);
    info.stubs = stubs;
    info.unnamed_stub_jumps = unnamed;
    info
}

/// The GOT slot an instruction reads its target from: `jmp/call [rip+d]` or `[abs]`.
fn mem_slot(i: &Instruction) -> Option<u64> {
    if i.op_count() != 1 || i.op0_kind() != OpKind::Memory || i.memory_index() != Register::None {
        return None;
    }
    match i.memory_base() {
        Register::RIP => Some(i.memory_displacement64()),
        Register::None => Some(i.memory_displacement64()),
        _ => None,
    }
}

/// Find `jmp [slot]` stubs in the PLT sections. Returns the stubs with a known name and the
/// number of jumps through unnamed slots (PLT0).
pub fn plt_stubs(img: &Image, names: &HashMap<u64, String>) -> (Vec<PltStub>, usize) {
    let mut out = Vec::new();
    let mut unnamed = 0;
    for s in img.sections.iter().filter(|s| PLT_SECTIONS.contains(&s.name.as_str())) {
        let mut d = Decoder::with_ip(64, &s.data, s.vaddr.0, DecoderOptions::NONE);
        let mut prev: Option<(Mnemonic, u64)> = None;
        while d.can_decode() {
            let i = d.decode();
            if i.is_invalid() {
                prev = None;
                continue;
            }
            if i.flow_control() == FlowControl::IndirectBranch && i.mnemonic() == Mnemonic::Jmp {
                if let Some(slot) = mem_slot(&i) {
                    match names.get(&slot) {
                        Some(n) => {
                            let start = match prev {
                                Some((Mnemonic::Endbr64, a)) => a,
                                _ => i.ip(),
                            };
                            out.push(PltStub { addr: start, slot, name: n.clone() });
                        }
                        None => unnamed += 1,
                    }
                }
            }
            prev = Some((i.mnemonic(), i.ip()));
        }
    }
    out.sort_by_key(|s| s.addr);
    (out, unnamed)
}

/// The last two instructions of a block, decoded linearly from its start.
fn tail_insns(img: &Image, start: u64, end: u64) -> (Option<Instruction>, Option<Instruction>) {
    let Some(b) = img.read(Addr(start), (end - start) as usize) else { return (None, None) };
    let mut d = Decoder::with_ip(64, b, start, DecoderOptions::NONE);
    let (mut last, mut before) = (None, None);
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        before = last;
        last = Some(i);
    }
    (before, last)
}

/// Slot behind an indirect `jmp`/`call`: `[slot]` directly, or a register loaded from `[slot]` by
/// the instruction before.
fn site_slot(before: Option<Instruction>, last: &Instruction) -> Option<u64> {
    match last.op0_kind() {
        OpKind::Memory => mem_slot(last),
        OpKind::Register => {
            let r = last.op0_register().full_register();
            let b = before?;
            (b.mnemonic() == Mnemonic::Mov
                && b.op_count() == 2
                && b.op0_kind() == OpKind::Register
                && b.op0_register().full_register() == r
                && b.op1_kind() == OpKind::Memory
                && b.memory_index() == Register::None
                && matches!(b.memory_base(), Register::RIP | Register::None))
            .then(|| b.memory_displacement64())
        }
        _ => None,
    }
}

/// GOT-relative jumps and calls in the program that go to a named import.
pub fn import_sites(img: &Image, prog: &Program, names: &HashMap<u64, String>) -> Vec<ImportSite> {
    let mut v: Vec<ImportSite> = prog
        .functions
        .par_iter()
        .flat_map_iter(|f| {
            let mut out = Vec::new();
            for b in &f.blocks {
                let Some(e) = b.edges.iter().find(|e| {
                    e.target.is_none() && matches!(e.kind, EdgeKind::TailCall | EdgeKind::IndirectCall | EdgeKind::IndirectJump)
                }) else {
                    continue;
                };
                let (before, last) = tail_insns(img, b.start.0, b.end.0);
                let Some(last) = last else { continue };
                if !matches!(last.flow_control(), FlowControl::IndirectBranch | FlowControl::IndirectCall) {
                    continue;
                }
                if let Some(slot) = site_slot(before, &last) {
                    if let Some(n) = names.get(&slot) {
                        let kind = if e.kind == EdgeKind::IndirectCall { "call" } else { "jmp" };
                        out.push(ImportSite { at: last.ip(), slot, name: n.clone(), kind: kind.into() });
                    }
                }
            }
            out
        })
        .collect();
    v.sort_by_key(|s| s.at);
    v
}

/// Indirect jumps still open after analysis, with the section they sit in and the operand shape.
pub fn unresolved_jumps(img: &Image, prog: &Program) -> Vec<Unresolved> {
    let mut v: Vec<Unresolved> = prog
        .functions
        .par_iter()
        .flat_map_iter(|f| {
            let mut out = Vec::new();
            for b in &f.blocks {
                if !b.edges.iter().any(|e| e.kind == EdgeKind::IndirectJump) {
                    continue;
                }
                let insns = block_insns(img, b.start.0, b.end.0);
                let Some(last) = insns.last().copied() else { continue };
                let shape: String = match last.op0_kind() {
                    OpKind::Register => reg_shape(&insns, last.op0_register().full_register()),
                    OpKind::Memory if last.memory_index() != Register::None => "mem-indexed".into(),
                    OpKind::Memory => "mem".into(),
                    _ => "other".into(),
                };
                let section = img.section_at(Addr(last.ip())).map(|s| s.name.clone()).unwrap_or_default();
                out.push(Unresolved { at: last.ip(), section, shape });
            }
            out
        })
        .collect();
    v.sort_by_key(|u| u.at);
    v
}

fn block_insns(img: &Image, start: u64, end: u64) -> Vec<Instruction> {
    let Some(b) = img.read(Addr(start), (end - start) as usize) else { return Vec::new() };
    let mut d = Decoder::with_ip(64, b, start, DecoderOptions::NONE);
    let mut v = Vec::new();
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        v.push(i);
    }
    v
}

/// `reg` plus what last wrote the register inside the block (the jump itself is last in `insns`).
fn reg_shape(insns: &[Instruction], r: Register) -> String {
    for i in insns[..insns.len() - 1].iter().rev() {
        if i.op_count() >= 1 && i.op0_kind() == OpKind::Register && i.op0_register().full_register() == r {
            let k = if i.op_count() < 2 {
                "-"
            } else {
                match i.op1_kind() {
                    OpKind::Memory if i.memory_index() != Register::None => "mem-indexed",
                    OpKind::Memory => "mem",
                    OpKind::Register => "reg",
                    _ => "imm",
                }
            };
            return format!("reg<-{:?} {k}", i.mnemonic()).to_lowercase();
        }
    }
    "reg<-(other block)".into()
}

/// Count unresolved jumps by `section shape`.
pub fn summarize(u: &[Unresolved]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for x in u {
        *m.entry(format!("{} {}", x.section, x.shape)).or_insert(0) += 1;
    }
    m
}

/// Function entries that something takes the address of: lea targets, code pointers in data,
/// dynamic relocations. Returns entry to source bits (see `dispatch::SRC_*`).
pub fn address_taken(entries: &HashSet<u64>, code: &[u64], data: &[u64], reloc: &[u64]) -> HashMap<u64, u32> {
    let mut m: HashMap<u64, u32> = HashMap::new();
    for (list, bit) in [(code, crate::dispatch::SRC_CODE), (data, crate::dispatch::SRC_DATA), (reloc, crate::dispatch::SRC_RELOC)] {
        for a in list.iter().filter(|a| entries.contains(a)) {
            *m.entry(*a).or_insert(0) |= bit;
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use recomp_core::{Arch, Perms, Section, Symbol};

    fn img(plt: Vec<u8>) -> Image {
        let mut i = Image::from_raw(Arch::X86_64, Addr(0x400000), vec![0x90; 16]);
        i.sections.push(Section { name: ".plt.sec".into(), vaddr: Addr(0x401000), size: plt.len() as u64, perms: Perms::RX, data: plt });
        i.symbols.push(Symbol { name: "!puts".into(), addr: Addr(0x403018), size: 0, kind: SymbolKind::Import });
        i
    }

    #[test]
    fn plt_sec_stub_with_endbr_resolves_to_name() {
        // endbr64; jmp [rip+0x2012]  (0x40100a + 0x200e = 0x403018)
        let mut code = vec![0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0x0e, 0x20, 0x00, 0x00];
        code.extend([0xcc; 6]);
        let im = img(code);
        let info = read(&[], &im);
        assert_eq!(info.stubs, vec![PltStub { addr: 0x401000, slot: 0x403018, name: "puts".into() }]);
    }

    #[test]
    fn jump_through_unnamed_slot_is_not_a_stub() {
        // jmp [rip+0x2012] at 0x401000 -> 0x403018 is named; shift so slot 0x403020 is unnamed
        let code = vec![0xff, 0x25, 0x1a, 0x20, 0x00, 0x00, 0xcc, 0xcc];
        let im = img(code);
        let info = read(&[], &im);
        assert!(info.stubs.is_empty());
        assert_eq!(info.unnamed_stub_jumps, 1);
    }

    #[test]
    fn register_loaded_from_got_is_a_site() {
        let b = |code: Vec<u8>| {
            let mut d = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
            let a = d.decode();
            let c = d.decode();
            (a, c)
        };
        // mov rax,[rip+0x100]; jmp rax -> slot = 0x1007 + 0x100
        let (a, c) = b(vec![0x48, 0x8b, 0x05, 0x00, 0x01, 0x00, 0x00, 0xff, 0xe0]);
        assert_eq!(site_slot(Some(a), &c), Some(0x1107));
        // jmp [rip+0x10] at 0x1000, len 6 -> 0x1016
        let (a, _) = b(vec![0xff, 0x25, 0x10, 0, 0, 0, 0x90]);
        assert_eq!(site_slot(None, &a), Some(0x1016));
    }

    #[test]
    fn address_taken_keeps_only_entries() {
        let e: HashSet<u64> = [10, 20].into();
        let m = address_taken(&e, &[10, 15], &[20], &[10]);
        assert_eq!(m[&10], crate::dispatch::SRC_CODE | crate::dispatch::SRC_RELOC);
        assert_eq!(m[&20], crate::dispatch::SRC_DATA);
        assert!(!m.contains_key(&15));
    }
}
