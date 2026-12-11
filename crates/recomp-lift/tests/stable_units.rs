//! `emit_sharded_x64_stable`: tiny protos.h, per-unit declarations, and unit assignment that does
//! not move when one function changes.
use recomp_core::{Addr, Arch, Block, Function, Image};
use recomp_lift::c_backend::{self, Exports, ShardOpts};
use recomp_lift::passes::optimize;
use recomp_lift::x64;
use std::collections::BTreeSet;

fn lift_bytes(base: u64, code: &[u8]) -> recomp_lift::ir::Func {
    let img = Image::from_raw(Arch::X86_64, Addr(base), code.to_vec());
    let f = Function {
        entry: Addr(base),
        name: None,
        blocks: vec![Block { start: Addr(base), end: Addr(base + code.len() as u64), edges: vec![] }],
        jump_tables: vec![],
        no_return: false,
    };
    let l = x64::lift_function(&img, &f);
    assert_eq!(l.unhandled, 0);
    let mut func = l.func;
    optimize(&mut func, &x64::win64_abi(false));
    func
}

/// 60 functions; function i calls function i+1 (a direct call), then does `adds(i)` adds.
fn corpus(extra_adds_in: Option<usize>) -> Vec<recomp_lift::ir::Func> {
    (0..60u64)
        .map(|i| {
            let base = 0x1000 + i * 0x1000;
            let mut code = vec![0xe8];
            let target = 0x1000 + (i + 1) * 0x1000;
            let rel = (target as i64 - (base as i64 + 5)) as i32;
            code.extend_from_slice(&rel.to_le_bytes());
            let n = 3 + (i % 5) as usize + if Some(i as usize) == extra_adds_in { 40 } else { 0 };
            for _ in 0..n {
                code.extend_from_slice(&[0x48, 0x01, 0xc8]);
            }
            code.push(0xc3);
            lift_bytes(base, &code)
        })
        .collect()
}

fn opts() -> ShardOpts {
    ShardOpts {
        shards: 8,
        big_fn_lines: 0,
        big_fn_optnone: false,
        exports: Exports::Only(BTreeSet::new()),
    }
}

#[test]
fn per_unit_declarations_and_tiny_protos() {
    let funcs = corpus(None);
    let s = c_backend::emit_sharded_x64_stable(&funcs, &opts());
    assert!(!s.protos.contains("void f_"), "protos.h carries no prototypes");
    assert!(s.protos.len() < 200);
    assert_eq!(s.units.len(), 8, "empty bins keep their index");
    let mut defined = 0;
    for u in &s.units {
        let decls = u.matches("RF_HIDDEN void f_").count();
        assert!(decls < funcs.len(), "a unit declares only what it uses");
        defined += u.matches("\nvoid f_").count();
    }
    assert_eq!(defined, funcs.len(), "every function defined exactly once");
    // every callee a unit calls is declared in it
    for u in &s.units {
        for l in u.lines().filter(|l| l.contains("f_") && l.contains("(r, m)")) {
            let name: String = l.trim().chars().skip_while(|c| *c != 'f').take_while(|c| *c != '(').collect();
            if name.starts_with("f_") {
                assert!(u.contains(&format!("void {name}(")), "{name} declared");
            }
        }
    }
    for f in &funcs {
        assert!(s.dispatch.contains(&format!("void {}(", f.name)), "dispatch.c declares all");
    }
}

#[test]
fn one_changed_function_dirties_one_unit() {
    let a = c_backend::emit_sharded_x64_stable(&corpus(None), &opts());
    let b = c_backend::emit_sharded_x64_stable(&corpus(Some(23)), &opts());
    assert_eq!(a.units.len(), b.units.len());
    let changed = (0..a.units.len()).filter(|&i| a.units[i] != b.units[i]).count();
    assert_eq!(changed, 1, "exactly one unit changes");
    // the balanced layout is not stable under the same edit in general; the stable one is by construction
    assert_eq!(a.protos, b.protos);
}
