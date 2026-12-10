//! Hand-assembled fixtures for x86-64 (PE32+ with .pdata), x86 (PE32) and AArch64 (ELF-like
//! with symbols and .eh_frame). Every instruction is named in a comment; addresses in the
//! expectations are offsets from the start of .text.

use recomp_cfg::{analyze, Manifest, Options};
use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, EdgeKind::*, Image, Perms, Program, Section, Symbol, SymbolKind};

fn put(c: &mut [u8], off: usize, b: &[u8]) {
    c[off..off + b.len()].copy_from_slice(b);
}

/// `E8 rel32` from offset `at` to offset `to`.
fn call(at: usize, to: usize) -> Vec<u8> {
    let mut v = vec![0xe8];
    v.extend(((to as i64 - (at as i64 + 5)) as i32).to_le_bytes());
    v
}

fn blk(base: u64, s: u64, e: u64, edges: &[(EdgeKind, Option<u64>)]) -> Block {
    Block {
        start: Addr(base + s),
        end: Addr(base + e),
        edges: edges.iter().map(|&(kind, t)| Edge { kind, target: t.map(|t| Addr(base + t)) }).collect(),
    }
}

fn func<'a>(p: &'a Program, a: u64) -> &'a recomp_core::Function {
    p.function(Addr(a)).unwrap_or_else(|| panic!("no function at {a:#x}"))
}

fn sec(name: &str, vaddr: u64, perms: Perms, data: Vec<u8>) -> Section {
    Section { name: name.into(), vaddr: Addr(vaddr), size: data.len() as u64, perms, data }
}

// ---------------------------------------------------------------- x86-64 (PE32+)

const IB: u64 = 0x1_4000_0000;
const TEXT: u64 = IB + 0x1000;

/// MSVC-style switch, 0x33 bytes:
/// ```text
/// +00 83 F9 03            cmp ecx, 3
/// +03 77 2B               ja  +30 (default)
/// +05 48 63 C1            movsxd rax, ecx
/// +08 48 8D 15 xx         lea rdx, [rip -> __ImageBase]
/// +0F 8B 8C 82 rva        mov ecx, [rdx+rax*4+table_rva]
/// +16 48 01 D1            add rcx, rdx
/// +19 FF E1               jmp rcx
/// +1B B8 00000000 C3      case 0: mov eax,0; ret
/// +21 B8 01000000 C3      case 1
/// +27 B8 02000000 C3      case 2
/// +2D CC CC CC            padding
/// +30 31 C0 C3            default: xor eax,eax; ret
/// ```
fn x64_switch(va: u64, table_va: u64) -> Vec<u8> {
    let mut v = vec![0x83, 0xf9, 0x03, 0x77, 0x2b, 0x48, 0x63, 0xc1, 0x48, 0x8d, 0x15];
    v.extend(((IB as i64 - (va + 0x0f) as i64) as i32).to_le_bytes());
    v.extend([0x8b, 0x8c, 0x82]);
    v.extend(((table_va - IB) as u32).to_le_bytes());
    v.extend([0x48, 0x01, 0xd1, 0xff, 0xe1]);
    v.extend([0xb8, 0, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0x31, 0xc0, 0xc3]);
    assert_eq!(v.len(), 0x33);
    v
}

/// Table entries (RVAs) for `x64_switch` at `va`: case0, case1, case2, default.
fn x64_switch_table(va: u64) -> Vec<u8> {
    [0x1b, 0x21, 0x27, 0x30].iter().flat_map(|o| ((va + o - IB) as u32).to_le_bytes()).collect()
}

fn rdata_rva(code_len: usize) -> u64 {
    (0x1000 + code_len as u64 + 0xfff) & !0xfff
}

/// PE32+ image: .text at IB+0x1000, .rdata after it (`rdata` + 8 zero bytes of UNWIND_INFO),
/// .pdata after that with one RUNTIME_FUNCTION per `(start, end)` text offset pair.
fn pe64(code: Vec<u8>, mut rdata: Vec<u8>, funcs: &[(u64, u64)]) -> Image {
    let rr = rdata_rva(code.len());
    while rdata.len() % 4 != 0 {
        rdata.push(0);
    }
    let unwind = rr + rdata.len() as u64;
    rdata.extend([0u8; 8]);
    let pr = (rr + rdata.len() as u64 + 0xfff) & !0xfff;
    let mut pdata = Vec::new();
    for &(s, e) in funcs {
        pdata.extend(((0x1000 + s) as u32).to_le_bytes());
        pdata.extend(((0x1000 + e) as u32).to_le_bytes());
        pdata.extend((unwind as u32).to_le_bytes());
    }
    let mut img = Image::from_raw(Arch::X86_64, Addr(TEXT), code);
    img.base = Addr(IB);
    img.sections.push(sec(".rdata", IB + rr, Perms::R, rdata));
    img.sections.push(sec(".pdata", IB + pr, Perms::R, pdata));
    img
}

const X64_FUNCS: &[(u64, u64)] =
    &[(0x00, 0x19), (0x20, 0x29), (0x30, 0x63), (0x68, 0x6f), (0x70, 0x72), (0x78, 0x83), (0x88, 0x8e), (0x90, 0x9b)];

fn x64_image() -> Image {
    let mut c = vec![0xccu8; 0xa0];
    // main @00: if/else around two calls
    put(&mut c, 0x00, &[0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
    put(&mut c, 0x04, &[0x85, 0xc9]); // test ecx, ecx
    put(&mut c, 0x06, &[0x74, 0x07]); // je 0x0F
    put(&mut c, 0x08, &call(0x08, 0x20)); // call loop
    put(&mut c, 0x0d, &[0xeb, 0x05]); // jmp 0x14
    put(&mut c, 0x0f, &call(0x0f, 0x30)); // call switch
    put(&mut c, 0x14, &[0x48, 0x83, 0xc4, 0x28]); // add rsp, 0x28
    put(&mut c, 0x18, &[0xc3]); // ret
    // loop @20
    put(&mut c, 0x20, &[0x31, 0xc0]); // xor eax, eax
    put(&mut c, 0x22, &[0x01, 0xc8]); // add eax, ecx
    put(&mut c, 0x24, &[0xff, 0xc9]); // dec ecx
    put(&mut c, 0x26, &[0x75, 0xfa]); // jne 0x22
    put(&mut c, 0x28, &[0xc3]); // ret
    // switch @30
    let rr = rdata_rva(c.len());
    put(&mut c, 0x30, &x64_switch(TEXT + 0x30, IB + rr));
    // tail @68
    put(&mut c, 0x68, &[0x31, 0xc0]); // xor eax, eax
    let mut j = vec![0xe9]; // jmp loop
    j.extend(((0x20i64 - 0x6f) as i32).to_le_bytes());
    put(&mut c, 0x6a, &j);
    // abort @70
    put(&mut c, 0x70, &[0x0f, 0x0b]); // ud2
    // caller @78: calls abort on one path
    put(&mut c, 0x78, &[0x85, 0xc9]); // test ecx, ecx
    put(&mut c, 0x7a, &[0x74, 0x06]); // je 0x82
    put(&mut c, 0x7c, &call(0x7c, 0x70)); // call abort
    put(&mut c, 0x81, &[0x90]); // nop (dead: abort never returns)
    put(&mut c, 0x82, &[0xc3]); // ret
    // fptr @88: tail call through a function pointer
    put(&mut c, 0x88, &[0x48, 0x8b, 0x41, 0x08]); // mov rax, [rcx+8]
    put(&mut c, 0x8c, &[0xff, 0xe0]); // jmp rax
    // disp @90: bounded index into a runtime pointer array (not a static table)
    put(&mut c, 0x90, &[0x83, 0xfa, 0x03]); // cmp edx, 3
    put(&mut c, 0x93, &[0x77, 0x05]); // ja 0x9A
    put(&mut c, 0x95, &[0xff, 0x24, 0xd1]); // jmp [rcx+rdx*8]
    put(&mut c, 0x9a, &[0xc3]); // ret
    pe64(c, x64_switch_table(TEXT + 0x30), X64_FUNCS)
}

#[test]
fn x64_cfg_exact() {
    let img = x64_image();
    let (p, st) = analyze(&img, &Manifest::default(), &Options::default());
    let entries: Vec<u64> = p.functions.iter().map(|f| f.entry.0 - TEXT).collect();
    assert_eq!(entries, X64_FUNCS.iter().map(|f| f.0).collect::<Vec<_>>());
    let b = TEXT;
    assert_eq!(
        func(&p, b).blocks,
        vec![
            blk(b, 0x00, 0x08, &[(CondTaken, Some(0x0f)), (CondFallthrough, Some(0x08))]),
            blk(b, 0x08, 0x0d, &[(Call, Some(0x20)), (Fallthrough, Some(0x0d))]),
            blk(b, 0x0d, 0x0f, &[(Jump, Some(0x14))]),
            blk(b, 0x0f, 0x14, &[(Call, Some(0x30)), (Fallthrough, Some(0x14))]),
            blk(b, 0x14, 0x19, &[(Return, None)]),
        ]
    );
    assert_eq!(
        func(&p, b + 0x20).blocks,
        vec![
            blk(b, 0x20, 0x22, &[(Fallthrough, Some(0x22))]),
            blk(b, 0x22, 0x28, &[(CondTaken, Some(0x22)), (CondFallthrough, Some(0x28))]),
            blk(b, 0x28, 0x29, &[(Return, None)]),
        ]
    );
    let sw = func(&p, b + 0x30);
    assert_eq!(
        sw.blocks,
        vec![
            blk(b, 0x30, 0x35, &[(CondTaken, Some(0x60)), (CondFallthrough, Some(0x35))]),
            blk(b, 0x35, 0x4b, &[(JumpTable, Some(0x4b)), (JumpTable, Some(0x51)), (JumpTable, Some(0x57)), (JumpTable, Some(0x60))]),
            blk(b, 0x4b, 0x51, &[(Return, None)]),
            blk(b, 0x51, 0x57, &[(Return, None)]),
            blk(b, 0x57, 0x5d, &[(Return, None)]),
            blk(b, 0x60, 0x63, &[(Return, None)]),
        ]
    );
    assert_eq!(sw.jump_tables.len(), 1);
    assert_eq!(sw.jump_tables[0].jump, Addr(b + 0x49));
    assert_eq!(sw.jump_tables[0].table, Some(Addr(IB + rdata_rva(0xa0))));
    assert_eq!(sw.jump_tables[0].targets, [0x4b, 0x51, 0x57, 0x60].map(|o| Addr(b + o)).to_vec());
    assert_eq!(func(&p, b + 0x68).blocks, vec![blk(b, 0x68, 0x6f, &[(TailCall, Some(0x20))])]);
    let abort = func(&p, b + 0x70);
    assert_eq!(abort.blocks, vec![blk(b, 0x70, 0x72, &[])]);
    assert!(abort.no_return);
    let caller = func(&p, b + 0x78);
    assert_eq!(
        caller.blocks,
        vec![
            blk(b, 0x78, 0x7c, &[(CondTaken, Some(0x82)), (CondFallthrough, Some(0x7c))]),
            blk(b, 0x7c, 0x81, &[(NoReturnCall, Some(0x70))]),
            blk(b, 0x82, 0x83, &[(Return, None)]),
        ]
    );
    assert!(!caller.no_return && !func(&p, b).no_return);
    let fp = func(&p, b + 0x88);
    assert_eq!(fp.blocks, vec![blk(b, 0x88, 0x8e, &[(TailCall, None)])]);
    assert!(fp.jump_tables.is_empty());
    let d = func(&p, b + 0x90);
    assert_eq!(
        d.blocks,
        vec![
            blk(b, 0x90, 0x95, &[(CondTaken, Some(0x9a)), (CondFallthrough, Some(0x95))]),
            blk(b, 0x95, 0x98, &[(IndirectJump, None)]),
            blk(b, 0x9a, 0x9b, &[(Return, None)]),
        ]
    );
    assert!(d.jump_tables.is_empty());
    assert_eq!((st.jump_tables, st.unresolved_indirect), (1, 1));
}

#[test]
fn manifest_overrides_analysis() {
    let img = x64_image();
    let b = TEXT;
    let man = Manifest::parse(&format!(
        "# the pointer array at disp is really a switch\n\
         jumptable {:#x} {:#x}\n\
         tailcall {:#x}   # the recovered switch jump is declared a tail call\n\
         noreturn {:#x}\n\
         data {:#x} {:#x}\n\
         function {:#x} renamed_main\n",
        b + 0x95,
        b + 0x9a,
        b + 0x49,
        b + 0x20,
        b + 0x88,
        b + 0x8e,
        b
    ))
    .unwrap();
    let (p, _) = analyze(&img, &man, &Options::default());
    let d = func(&p, b + 0x90);
    assert_eq!(d.blocks[1], blk(b, 0x95, 0x98, &[(JumpTable, Some(0x9a))]));
    assert_eq!(d.jump_tables[0].targets, vec![Addr(b + 0x9a)]);
    assert_eq!(d.jump_tables[0].table, None);
    let sw = func(&p, b + 0x30);
    assert_eq!(sw.blocks[1], blk(b, 0x35, 0x4b, &[(TailCall, None)]));
    assert!(sw.jump_tables.is_empty() && sw.blocks.len() == 3);
    let main = func(&p, b);
    assert_eq!(main.name.as_deref(), Some("renamed_main"));
    assert_eq!(main.blocks[1], blk(b, 0x08, 0x0d, &[(NoReturnCall, Some(0x20))]));
    assert!(main.block_at(Addr(b + 0x0d)).is_none());
    assert!(func(&p, b + 0x20).no_return);
    assert!(func(&p, b + 0x68).no_return, "tail call into a no-return function propagates");
    assert!(p.function(Addr(b + 0x88)).is_none(), "data range is never decoded");
}

// ---------------------------------------------------------------- x86 (PE32)

#[test]
fn x86_byte_index_table() {
    const T: u64 = 0x40_1000;
    const R: u64 = 0x40_2000;
    let mut c = vec![0xccu8; 0x30];
    put(&mut c, 0x00, &[0x8b, 0x44, 0x24, 0x04]); // mov eax, [esp+4]
    put(&mut c, 0x04, &[0x83, 0xf8, 0x05]); // cmp eax, 5
    put(&mut c, 0x07, &[0x77, 0x1a]); // ja 0x23 (default)
    put(&mut c, 0x09, &[0x0f, 0xb6, 0x80, 0x00, 0x20, 0x40, 0x00]); // movzx eax, byte [eax+0x402000]
    put(&mut c, 0x10, &[0xff, 0x24, 0x85, 0x08, 0x20, 0x40, 0x00]); // jmp [eax*4+0x402008]
    put(&mut c, 0x17, &[0xb8, 1, 0, 0, 0, 0xc3]); // A: mov eax,1; ret
    put(&mut c, 0x1d, &[0xb8, 2, 0, 0, 0, 0xc3]); // B: mov eax,2; ret
    put(&mut c, 0x23, &[0x31, 0xc0, 0xc3]); // default: xor eax,eax; ret
    let mut rd = vec![0, 1, 2, 0, 2, 1, 0, 0]; // case -> slot (case 0 = A, case 2/4 = default)
    for o in [0x17u64, 0x1d, 0x23] {
        rd.extend(((T + o) as u32).to_le_bytes());
    }
    let mut img = Image::from_raw(Arch::X86, Addr(T), c);
    img.base = Addr(0x40_0000);
    img.sections.push(sec(".rdata", R, Perms::R, rd));
    let (p, _) = analyze(&img, &Manifest::default(), &Options::default());
    let f = func(&p, T);
    assert_eq!(
        f.blocks,
        vec![
            blk(T, 0x00, 0x09, &[(CondTaken, Some(0x23)), (CondFallthrough, Some(0x09))]),
            blk(T, 0x09, 0x17, &[(JumpTable, Some(0x17)), (JumpTable, Some(0x1d)), (JumpTable, Some(0x23))]),
            blk(T, 0x17, 0x1d, &[(Return, None)]),
            blk(T, 0x1d, 0x23, &[(Return, None)]),
            blk(T, 0x23, 0x26, &[(Return, None)]),
        ]
    );
    assert_eq!(f.jump_tables[0].jump, Addr(T + 0x10));
    assert_eq!(f.jump_tables[0].table, Some(Addr(R + 8)));
    assert_eq!(f.jump_tables[0].targets, [0x17, 0x1d, 0x23, 0x17, 0x23, 0x1d].map(|o| Addr(T + o)).to_vec());
}

// ---------------------------------------------------------------- AArch64

const A: u64 = 0x10_0000;

fn a64_code() -> Vec<u8> {
    let words: &[(u64, u32)] = &[
        // main @00
        (0x00, 0xa9bf_7bfd), // stp x29, x30, [sp, #-16]!
        (0x04, 0x3400_0060), // cbz w0, 0x10
        (0x08, 0x9400_0006), // bl loop (0x20)
        (0x0c, 0x1400_0002), // b 0x14
        (0x10, 0x9400_000c), // bl switch (0x40)
        (0x14, 0xa8c1_7bfd), // ldp x29, x30, [sp], #16
        (0x18, 0xd65f_03c0), // ret
        // loop @20
        (0x20, 0x2a1f_03e8), // mov w8, wzr
        (0x24, 0x0b00_0108), // add w8, w8, w0
        (0x28, 0x7100_0400), // subs w0, w0, #1
        (0x2c, 0x54ff_ffc1), // b.ne 0x24
        (0x30, 0x2a08_03e0), // mov w0, w8
        (0x34, 0xd65f_03c0), // ret
        // switch @40 (ldrb table, base = case 0)
        (0x40, 0x7100_0c1f), // cmp w0, #3
        (0x44, 0x5400_01a8), // b.hi 0x78 (default)
        (0x48, 0xb000_0008), // adrp x8, 0x101000
        (0x4c, 0x9100_4108), // add x8, x8, #0x10
        (0x50, 0x3860_4909), // ldrb w9, [x8, w0, uxtw]
        (0x54, 0x1000_006a), // adr x10, 0x60
        (0x58, 0x8b29_894a), // add x10, x10, w9, sxtb #2
        (0x5c, 0xd61f_0140), // br x10
        (0x60, 0x5280_0140), // case 0: mov w0, #10
        (0x64, 0xd65f_03c0), // ret
        (0x68, 0x5280_0160), // case 1: mov w0, #11
        (0x6c, 0xd65f_03c0), // ret
        (0x70, 0x5280_0180), // case 2: mov w0, #12
        (0x74, 0xd65f_03c0), // ret
        (0x78, 0x2a1f_03e0), // default: mov w0, wzr
        (0x7c, 0xd65f_03c0), // ret
        // tail @80
        (0x80, 0x5280_0020), // mov w0, #1
        (0x84, 0x17ff_ffe7), // b loop (0x20)
        // abort @88
        (0x88, 0xd420_0000), // brk #0
        // caller @90
        (0x90, 0x3400_0060), // cbz w0, 0x9c
        (0x94, 0x97ff_fffd), // bl abort (0x88)
        (0x98, 0xd503_201f), // nop (dead)
        (0x9c, 0xd65f_03c0), // ret
        // fptr @a0
        (0xa0, 0xf940_0410), // ldr x16, [x0, #8]
        (0xa4, 0xd61f_0200), // br x16
    ];
    let mut c = vec![0u8; 0xa8]; // gaps are udf #0
    for &(o, w) in words {
        put(&mut c, o as usize, &w.to_le_bytes());
    }
    c
}

/// One CIE ("zR", pc-relative sdata4 FDE pointers) and one FDE per `(start, len)`.
fn eh_frame(va: u64, fdes: &[(u64, u64)]) -> Vec<u8> {
    let cie = [0u8, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 0x1e, 1, 0x1b, 0, 0, 0];
    let mut v = (cie.len() as u32).to_le_bytes().to_vec();
    v.extend(cie);
    for &(s, len) in fdes {
        v.extend(16u32.to_le_bytes());
        let ptr = v.len();
        v.extend((ptr as u32).to_le_bytes()); // CIE pointer: back to offset 0
        let pc = v.len() as u64;
        v.extend(((s as i64 - (va + pc) as i64) as i32).to_le_bytes());
        v.extend((len as u32).to_le_bytes());
        v.extend([0u8, 0, 0, 0]); // augmentation length 0, padding
    }
    v.extend(0u32.to_le_bytes());
    v
}

fn a64_image() -> Image {
    let mut img = Image::from_raw(Arch::Aarch64, Addr(A), a64_code());
    let mut ro = vec![0u8; 0x20];
    put(&mut ro, 0x10, &[0, 2, 4, 6]); // case -> (target - 0x60) / 4; case 3 = default
    img.sections.push(sec(".rodata", A + 0x1000, Perms::R, ro));
    img.sections.push(sec(".eh_frame", A + 0x2000, Perms::R, eh_frame(A + 0x2000, &[(A + 0x80, 8), (A + 0xa0, 8)])));
    for (o, n) in [(0x88u64, "abort"), (0x90, "caller")] {
        img.symbols.push(Symbol { name: n.into(), addr: Addr(A + o), size: 0, kind: SymbolKind::Function });
    }
    img
}

#[test]
fn eh_frame_ranges() {
    let r = recomp_cfg::seeds::eh_frame(&a64_image());
    assert_eq!(r, vec![(A + 0x80, A + 0x88), (A + 0xa0, A + 0xa8)]);
}

#[test]
fn a64_cfg_exact() {
    let (p, _) = analyze(&a64_image(), &Manifest::default(), &Options::default());
    let entries: Vec<u64> = p.functions.iter().map(|f| f.entry.0 - A).collect();
    assert_eq!(entries, vec![0x00, 0x20, 0x40, 0x80, 0x88, 0x90, 0xa0]);
    assert_eq!(
        func(&p, A).blocks,
        vec![
            blk(A, 0x00, 0x08, &[(CondTaken, Some(0x10)), (CondFallthrough, Some(0x08))]),
            blk(A, 0x08, 0x0c, &[(Call, Some(0x20)), (Fallthrough, Some(0x0c))]),
            blk(A, 0x0c, 0x10, &[(Jump, Some(0x14))]),
            blk(A, 0x10, 0x14, &[(Call, Some(0x40)), (Fallthrough, Some(0x14))]),
            blk(A, 0x14, 0x1c, &[(Return, None)]),
        ]
    );
    assert_eq!(
        func(&p, A + 0x20).blocks,
        vec![
            blk(A, 0x20, 0x24, &[(Fallthrough, Some(0x24))]),
            blk(A, 0x24, 0x30, &[(CondTaken, Some(0x24)), (CondFallthrough, Some(0x30))]),
            blk(A, 0x30, 0x38, &[(Return, None)]),
        ]
    );
    let sw = func(&p, A + 0x40);
    assert_eq!(
        sw.blocks,
        vec![
            blk(A, 0x40, 0x48, &[(CondTaken, Some(0x78)), (CondFallthrough, Some(0x48))]),
            blk(A, 0x48, 0x60, &[(JumpTable, Some(0x60)), (JumpTable, Some(0x68)), (JumpTable, Some(0x70)), (JumpTable, Some(0x78))]),
            blk(A, 0x60, 0x68, &[(Return, None)]),
            blk(A, 0x68, 0x70, &[(Return, None)]),
            blk(A, 0x70, 0x78, &[(Return, None)]),
            blk(A, 0x78, 0x80, &[(Return, None)]),
        ]
    );
    assert_eq!(sw.jump_tables[0].jump, Addr(A + 0x5c));
    assert_eq!(sw.jump_tables[0].table, Some(Addr(A + 0x1010)));
    assert_eq!(sw.jump_tables[0].targets, [0x60, 0x68, 0x70, 0x78].map(|o| Addr(A + o)).to_vec());
    assert_eq!(func(&p, A + 0x80).blocks, vec![blk(A, 0x80, 0x88, &[(TailCall, Some(0x20))])]);
    let abort = func(&p, A + 0x88);
    assert_eq!(abort.blocks, vec![blk(A, 0x88, 0x8c, &[])]);
    assert!(abort.no_return && abort.name.as_deref() == Some("abort"));
    assert_eq!(
        func(&p, A + 0x90).blocks,
        vec![
            blk(A, 0x90, 0x94, &[(CondTaken, Some(0x9c)), (CondFallthrough, Some(0x94))]),
            blk(A, 0x94, 0x98, &[(NoReturnCall, Some(0x88))]),
            blk(A, 0x9c, 0xa0, &[(Return, None)]),
        ]
    );
    let fp = func(&p, A + 0xa0);
    assert_eq!(fp.blocks, vec![blk(A, 0xa0, 0xa8, &[(TailCall, None)])]);
    assert!(fp.jump_tables.is_empty());
}

// ---------------------------------------------------------------- CLI and scale

#[test]
fn cli_writes_loadable_program() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("recomp-cfg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("code.bin");
    let out = dir.join("program.json");
    std::fs::write(&bin, a64_code()).unwrap();
    let st = std::process::Command::new(env!("CARGO_BIN_EXE_recomp-cfg"))
        .args([bin.to_str().unwrap(), "--raw", "aarch64", "--base", "0x100000", "--stats", "-o", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    let p = Program::load(&out).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(p.arch, Arch::Aarch64);
    assert_eq!(func(&p, A).blocks.len(), 5);
    // No .rodata in a raw blob: the table cannot be read, so the jump stays unresolved.
    assert_eq!(func(&p, A + 0x40).blocks[1].edges, vec![Edge { kind: IndirectJump, target: None }]);
}

#[test]
fn large_synthetic_x64() {
    const N: usize = 20_000;
    let code_len = N * 0x40;
    let rr = rdata_rva(code_len);
    let mut c = vec![0xccu8; code_len];
    let mut rd = Vec::with_capacity(N * 16);
    let mut funcs = Vec::with_capacity(N);
    for k in 0..N {
        let off = (k * 0x40) as u64;
        put(&mut c, off as usize, &x64_switch(TEXT + off, IB + rr + 16 * k as u64));
        rd.extend(x64_switch_table(TEXT + off));
        funcs.push((off, off + 0x33));
    }
    let img = pe64(c, rd, &funcs);
    let (p, st) = analyze(&img, &Manifest::default(), &Options::default());
    eprintln!("large_synthetic_x64: {N} functions, {} blocks, {} tables in {:.3} s", st.blocks, st.jump_tables, st.elapsed.as_secs_f64());
    assert_eq!(p.functions.len(), N);
    assert_eq!(st.jump_tables, N);
    assert_eq!(st.blocks, N * 6);
    assert_eq!(st.unresolved_indirect, 0);
}

// ---------------------------------------------------------------- straight line, gap scan, JSON

#[test]
fn x64_straight_line_and_gap_scan() {
    const B: u64 = 0x1000;
    let mut c = vec![0xccu8; 0x19];
    put(&mut c, 0x00, &[0xb8, 1, 0, 0, 0]); // mov eax, 1
    put(&mut c, 0x05, &[0x83, 0xc0, 0x02]); // add eax, 2
    put(&mut c, 0x08, &[0xc3]); // ret
    // unreferenced function @10 (found only by --scan-gaps)
    put(&mut c, 0x10, &[0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
    put(&mut c, 0x14, &[0x48, 0x83, 0xc4, 0x28]); // add rsp, 0x28
    put(&mut c, 0x18, &[0xc3]); // ret
    let img = Image::from_raw(Arch::X86_64, Addr(B), c);
    let (p, _) = analyze(&img, &Manifest::default(), &Options::default());
    assert_eq!(p.functions.len(), 1);
    assert_eq!(func(&p, B).blocks, vec![blk(B, 0x00, 0x09, &[(Return, None)])]);
    assert!(!func(&p, B).no_return);
    let (p, _) = analyze(&img, &Manifest::default(), &Options { scan_gaps: true, ..Default::default() });
    assert_eq!(p.functions.len(), 2);
    assert_eq!(func(&p, B + 0x10).blocks, vec![blk(B, 0x10, 0x19, &[(Return, None)])]);
}

#[test]
fn a64_straight_line() {
    let mut c = Vec::new();
    for w in [
        0x5280_0020u32, // mov w0, #1
        0x1100_0800,    // add w0, w0, #2
        0xd65f_03c0,    // ret
    ] {
        c.extend(w.to_le_bytes());
    }
    let (p, _) = analyze(&Image::from_raw(Arch::Aarch64, Addr(A), c), &Manifest::default(), &Options::default());
    assert_eq!(p.functions.len(), 1);
    assert_eq!(func(&p, A).blocks, vec![blk(A, 0x00, 0x0c, &[(Return, None)])]);
}

/// A call that runs straight into the next function's entry does not swallow that function.
#[test]
fn x64_call_then_next_function() {
    const B: u64 = 0x1000;
    let mut c = vec![0xccu8; 0x12];
    put(&mut c, 0x00, &call(0x00, 0x10)); // call f2
    put(&mut c, 0x05, &[0x31, 0xc0]); // f1: xor eax, eax
    put(&mut c, 0x07, &[0xc3]); // ret
    put(&mut c, 0x10, &[0x90]); // f2: nop
    put(&mut c, 0x11, &[0xc3]); // ret
    let img = Image::from_raw(Arch::X86_64, Addr(B), c);
    let man = Manifest::parse(&format!("function {:#x} f1\n", B + 5)).unwrap();
    let (p, _) = analyze(&img, &man, &Options::default());
    assert_eq!(p.functions.iter().map(|f| f.entry.0 - B).collect::<Vec<_>>(), vec![0x00, 0x05, 0x10]);
    assert_eq!(func(&p, B).blocks, vec![blk(B, 0x00, 0x05, &[(Call, Some(0x10)), (TailCall, Some(0x05))])]);
    assert_eq!(func(&p, B + 5).blocks, vec![blk(B, 0x05, 0x08, &[(Return, None)])]);
}

#[test]
fn program_json_round_trip() {
    for img in [x64_image(), a64_image()] {
        let (p, _) = analyze(&img, &Manifest::default(), &Options::default());
        let json = p.to_json();
        let back = Program::from_json(&json).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.arch, img.arch);
        assert!(json.contains("\"jump_table\"") && json.contains("\"tail_call\"") && json.contains("\"no_return_call\""));
        assert!(back.functions.iter().any(|f| !f.jump_tables.is_empty()));
    }
}
