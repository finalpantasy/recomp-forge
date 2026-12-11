//! Generated fixture: hand-assembled x86-64 code, generated strings, a hand-built RTTI model.

use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function, Image, Perms, Program, Section};
use recomp_names::*;
use recomp_rtti::model::{Class, Output, VTable};

const TEXT: u64 = 0x1000;
const RODATA: u64 = 0x8000;
const VT: u64 = 0x9000;

struct B {
    text: Vec<u8>,
    ro: Vec<u8>,
    prog: Program,
}

impl B {
    fn new() -> B {
        B { text: Vec::new(), ro: Vec::new(), prog: Program::new(Arch::X86_64, Addr(0), "test") }
    }
    fn s(&mut self, s: &str) -> u64 {
        let a = RODATA + self.ro.len() as u64;
        self.ro.extend_from_slice(s.as_bytes());
        self.ro.push(0);
        while self.ro.len() % 8 != 0 {
            self.ro.push(0);
        }
        a
    }
    fn here(&self) -> u64 {
        TEXT + self.text.len() as u64
    }
    fn ed(kind: EdgeKind, t: Option<u64>) -> Edge {
        Edge { kind, target: t.map(Addr) }
    }
    /// A function: `pre` bytes (rip-relative displacements already resolved by the caller via
    /// `lea`), then an optional call, then `ret`.
    fn func(&mut self, name: Option<&str>, pre: &[u8], call: Option<u64>) -> u64 {
        let e = self.here();
        let mut blocks = Vec::new();
        self.text.extend_from_slice(pre);
        if let Some(t) = call {
            let ip = self.here() + 5;
            self.text.push(0xE8);
            self.text.extend_from_slice(&((t as i64 - ip as i64) as i32).to_le_bytes());
            let end = self.here();
            blocks.push(Block { start: Addr(e), end: Addr(end), edges: vec![B::ed(EdgeKind::Call, Some(t)), B::ed(EdgeKind::Fallthrough, Some(end))] });
            self.text.push(0xC3);
            blocks.push(Block { start: Addr(end), end: Addr(end + 1), edges: vec![B::ed(EdgeKind::Return, None)] });
        } else {
            self.text.push(0xC3);
            let end = self.here();
            blocks.push(Block { start: Addr(e), end: Addr(end), edges: vec![B::ed(EdgeKind::Return, None)] });
        }
        self.prog.functions.push(Function { entry: Addr(e), name: name.map(String::from), blocks, jump_tables: vec![], no_return: false });
        while self.text.len() % 16 != 0 {
            self.text.push(0xCC);
        }
        e
    }
    /// `jmp target` as a tail call.
    fn tail(&mut self, t: u64) -> u64 {
        let e = self.here();
        let ip = e + 5;
        self.text.push(0xE9);
        self.text.extend_from_slice(&((t as i64 - ip as i64) as i32).to_le_bytes());
        self.prog.functions.push(Function {
            entry: Addr(e),
            name: None,
            blocks: vec![Block { start: Addr(e), end: Addr(e + 5), edges: vec![B::ed(EdgeKind::TailCall, Some(t))] }],
            jump_tables: vec![],
            no_return: false,
        });
        while self.text.len() % 16 != 0 {
            self.text.push(0xCC);
        }
        e
    }
    /// `lea reg, [rip+target]` where the instruction will sit at the current end plus `at` bytes.
    fn lea(&self, modrm: u8, rex: u8, at: u64, target: u64) -> Vec<u8> {
        let ip = self.here() + at + 7;
        let mut v = vec![rex, 0x8D, modrm];
        v.extend_from_slice(&((target as i64 - ip as i64) as i32).to_le_bytes());
        v
    }
}
const RDI: u8 = 0x3D;
const RSI: u8 = 0x35;
const RCX: u8 = 0x0D;
const RAX: u8 = 0x05;


fn fixture() -> (Image, Program, Output, Vec<u64>) {
    let mut b = B::new();
    let plt_malloc = b.func(Some("malloc@plt"), &[], None);
    let plt_assert = b.func(Some("__assert_fail@plt"), &[], None);
    let logger = b.func(None, &[], None);
    // 40 functions that log "[sys] load_thing_NN() ..."
    let mut logged = Vec::new();
    for i in 0..40 {
        let st = b.s(&format!("[sys] load_thing_{i:02}() started with %d items"));
        let pre = b.lea(RDI, 0x48, 0, st);
        logged.push(b.func(None, &pre, Some(logger)));
    }
    // an assert user
    let st = b.s("void Gadget::spin(int)");
    let mut pre = b.lea(RCX, 0x48, 0, st);
    let f2 = b.s("src/gadget.cpp");
    let mut p2 = b.lea(RSI, 0x48, 7, f2);
    pre.append(&mut p2);
    let asserter = b.func(None, &pre, Some(plt_assert));
    // import wrapper
    let wrapper = b.tail(plt_malloc);
    // Widget: f_a (slot 0), dtor (slot 1), deleting dtor (slot 2), ctor, helper
    let hs = b.s("widget helper reports an unusual condition here");
    let hpre = b.lea(RSI, 0x48, 0, hs);
    let helper = b.func(None, &hpre, None);
    let f_a = b.func(None, &[], Some(helper));
    let mut dpre = vec![0x48, 0xC7, 0x07];
    dpre.extend_from_slice(&(VT as u32).to_le_bytes());
    let dtor = b.func(None, &dpre, None);
    let del = b.func(None, &[], Some(dtor));
    let mut cpre = b.lea(RAX, 0x48, 0, VT);
    cpre.extend_from_slice(&[0x48, 0x89, 0x07]);
    let ctor = b.func(None, &cpre, None);
    let mut text = b.text.clone();
    while text.len() < 0x400 {
        text.push(0xCC);
    }
    let img = Image {
        arch: Arch::X86_64,
        base: Addr(0),
        entry: Addr(TEXT),
        sections: vec![
            Section { name: ".text".into(), vaddr: Addr(TEXT), size: text.len() as u64, perms: Perms::RX, data: text },
            Section { name: ".rodata".into(), vaddr: Addr(RODATA), size: b.ro.len() as u64, perms: Perms::R, data: b.ro.clone() },
        ],
        symbols: vec![],
    };
    let rtti = Output {
        schema: 1,
        abi: "itanium".into(),
        arch: Arch::X86_64,
        format: "elf".into(),
        image_base: Addr(0),
        classes: vec![Class {
            name: "Widget".into(),
            mangled: "6Widget".into(),
            typeinfo: Addr(0xA000),
            kind: "class_type_info".into(),
            bases: vec![],
            vtables: vec![VTable { address: Addr(VT), offset_to_top: 0, col: None, slots: vec![Addr(f_a), Addr(dtor), Addr(del)], slot_info: None }],
        }],
    };
    (img, b.prog, rtti, vec![logger, logged[0], logged[39], asserter, wrapper, helper, f_a, dtor, del, ctor])
}

#[test]
fn every_rule_fires() {
    let (img, prog, rtti, a) = fixture();
    let (logger, l0, l39, asserter, wrapper, helper, f_a, dtor, del, ctor) = (a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
    let out = analyze(&img, &prog, Some(&rtti), &[], &Options::default());
    let get = |addr: u64| out.names.iter().find(|n| n.addr.0 == addr).unwrap_or_else(|| panic!("{addr:#x} unnamed"));
    // rule 2: log
    assert_eq!(out.stats.loggers.len(), 1);
    assert_eq!(out.stats.loggers[0].addr.0, logger);
    assert_eq!((get(l0).name.as_str(), get(l0).rule.as_str()), ("load_thing_00", R_LOG));
    assert_eq!(get(l39).name, "load_thing_39");
    assert!(get(l0).evidence.contains("logger"));
    assert!(out.names.iter().all(|n| n.addr.0 != logger));
    // assert
    assert_eq!((get(asserter).name.as_str(), get(asserter).rule.as_str()), ("Gadget::spin", R_ASSERT));
    // rule 3
    assert_eq!((get(wrapper).name.as_str(), get(wrapper).rule.as_str()), ("wrap_malloc", R_WRAP));
    // rule 1
    assert_eq!(get(f_a).name, "Widget::vfunc_0");
    assert_eq!(get(dtor).name, "Widget::dtor");
    assert_eq!(get(del).name, "Widget::dtor_deleting");
    assert_eq!(get(ctor).name, "Widget::ctor");
    assert!(get(ctor).confidence >= 0.6 && get(f_a).confidence >= 0.85);
    // rule 4
    assert_eq!(get(helper).name, "Widget::vfunc_0_helper");
    assert_eq!(get(helper).rule, R_PROP);
    assert!(get(helper).confidence < 0.4);
    // plt stubs keep their program names and are not renamed
    assert!(out.names.iter().all(|n| n.rule != "" && !n.name.contains("@plt")));
    // stats
    assert_eq!(out.stats.named, out.names.len());
    assert!(out.stats.by_rule[R_LOG].named >= 40);
    assert_eq!(out.stats.by_rule[R_WRAP].named, 1);
}

#[test]
fn min_confidence_and_formats() {
    let (img, prog, rtti, a) = fixture();
    let helper = a[5];
    let out = analyze(&img, &prog, Some(&rtti), &[], &Options { min_confidence: 0.5 });
    assert!(out.names.iter().all(|n| n.confidence >= 0.5));
    assert!(out.names.iter().all(|n| n.addr.0 != helper));
    let map = out.to_map();
    assert!(map.contains(&format!("{:#x} wrap_malloc", a[4])));
    let csv = out.to_ghidra_csv();
    assert!(csv.starts_with("address,name,confidence,rule\n"));
    assert!(csv.contains("Widget_vfunc_0"));
    // JSON round trip
    let back = NamesFile::from_json(&out.to_json()).unwrap();
    assert_eq!(back.names.len(), out.names.len());
    assert_eq!(back.names[0].addr, out.names[0].addr);
}

#[test]
fn duplicates_get_unique_names() {
    let (img, mut prog, _rtti, _a) = fixture();
    // a second malloc wrapper at an unused address range inside .text
    let t = prog.functions.iter().find(|f| f.name.as_deref() == Some("malloc@plt")).unwrap().entry.0;
    let e = 0x1000 + 0x300;
    let mut img = img;
    let ip = e + 5;
    let d = (t as i64 - ip as i64) as i32;
    let s = &mut img.sections[0].data;
    s[0x300] = 0xE9;
    s[0x301..0x305].copy_from_slice(&d.to_le_bytes());
    prog.functions.push(Function { entry: Addr(e), name: None, blocks: vec![Block { start: Addr(e), end: Addr(e + 5), edges: vec![Edge { kind: EdgeKind::TailCall, target: Some(Addr(t)) }] }], jump_tables: vec![], no_return: false });
    let out = analyze(&img, &prog, None, &[], &Options::default());
    let w: Vec<&Name> = out.names.iter().filter(|n| n.rule == R_WRAP).collect();
    assert_eq!(w.len(), 2);
    assert_ne!(w[0].name, w[1].name);
    assert_eq!(w[1].name, "wrap_malloc_2");
    let mut idents: Vec<&str> = out.names.iter().map(|n| n.ident.as_str()).collect();
    idents.sort();
    idents.dedup();
    assert_eq!(idents.len(), out.names.len());
}
