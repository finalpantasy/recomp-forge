//! `recomp-clift build`: the lifted DLL's objects from Cranelift instead of clang.
//!
//! Output directory:
//! - `o/clift_NNNN.o`: one object per shard, functions `f_<addr>` (global, not dllexported, as
//!   the C backend's RF_HIDDEN functions under `--exclude-all-symbols`).
//! - `c/recomp_rt.h`, `c/protos.h`, `c/dispatch.c`: the same dispatch-table contract as the C
//!   backend (`rf_dispatch_table`, `rf_dispatch_count`, `rf_lookup`).
//! - `c/clift_support.c`: out-of-line wrappers for the header's inline helpers the objects call
//!   (`rfc_fpop_s/d/s2`, `rfc_rdrand`).
//! The runtime hooks (`rf_dispatch`, `rf_unhandled`, `rf_seg_base`, ...) come from the loader's
//! hooks.c as before.

use anyhow::{bail, Result};
use cranelift_module::{default_libcall_names, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use recomp_clift::{isa_for, Cpu, Mode, Options, Translator};
use recomp_lift::ir::{CallTarget, Func, Op, Term, Val};
use recomp_core::{Image, Program};
use recomp_lift::{c_backend, passes, x64};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

pub const SUPPORT_C: &str = r#"/* Out-of-line copies of recomp_rt.h inline helpers, for Cranelift-built objects. */
#include "recomp_rt.h"
uint64_t rfc_fpop_s(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_s(op, a, b, c); }
uint64_t rfc_fpop_d(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_d(op, a, b, c); }
uint64_t rfc_fpop_s2(int op, uint64_t a, uint64_t b, uint64_t c) { return rf_fpop_s2(op, a, b, c); }
void rfc_rdrand(GuestRegsX64 *r, int reg, int bits, int seed) { rf_rdrand(r, reg, bits, seed); }
"#;

#[derive(Default)]
struct Tot {
    lift_s: f64,
    cl_s: f64,
    emit_s: f64,
    funcs: usize,
    insns: usize,
    bytes: usize,
    unsupported: Vec<(u64, &'static str)>,
}

#[allow(clippy::too_many_arguments)]
pub fn build(
    img: &Image,
    prog: &Program,
    out: &Path,
    jobs: usize,
    shards: usize,
    opt: &str,
    promote: bool,
    cpu: Cpu,
    hot: &HashSet<u64>,
) -> Result<()> {
    let t0 = Instant::now();
    std::fs::create_dir_all(out.join("o"))?;
    std::fs::create_dir_all(out.join("c"))?;
    for e in std::fs::read_dir(out.join("o"))? {
        let p = e?.path();
        if p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("clift_") || n.to_string_lossy().starts_with("hot_")) {
            std::fs::remove_file(p)?;
        }
    }
    let abi = x64::sysv_abi(false, false);
    let lifted: HashSet<u64> = prog.functions.iter().map(|f| f.entry.0).collect();
    // Balance shards by code bytes (a proxy for instructions).
    let costs: Vec<f64> = prog
        .functions
        .iter()
        .map(|f| f.blocks.iter().map(|b| b.end.0.saturating_sub(b.start.0)).sum::<u64>() as f64 + 16.0)
        .collect();
    let bins = c_backend::balance(&costs, shards);
    let next = AtomicUsize::new(0);
    let tot = Mutex::new(Tot::default());
    let hot_funcs: Mutex<Vec<Func>> = Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::Relaxed);
                if k >= bins.len() {
                    break;
                }
                let mut t = Tot::default();
                let b = ObjectBuilder::new(isa_for(cpu, opt), format!("clift_{k:04}"), default_libcall_names())
                    .expect("object builder");
                let mut m = ObjectModule::new(b);
                let mut tr = Translator::new(
                    Options {
                        mode: Mode::Native,
                        promote,
                        native_fp: true,
                    },
                    m.target_config().default_call_conv,
                );
                tr.lifted = lifted.clone();
                tr.import_linkage = Linkage::Hidden;
                let mut ctx = m.make_context();
                for &i in &bins[k] {
                    let f = &prog.functions[i];
                    let a = Instant::now();
                    let l = x64::lift_function(img, f);
                    let mut func = l.func;
                    passes::optimize(&mut func, &abi);
                    let b0 = Instant::now();
                    t.lift_s += (b0 - a).as_secs_f64();
                    t.insns += l.insns;
                    if hot.contains(&f.entry.0) {
                        hot_funcs.lock().unwrap().push(func);
                        continue;
                    }
                    if let Err(e) = tr.build(&mut m, &func, &mut ctx) {
                        t.unsupported.push((f.entry.0, e));
                        continue;
                    }
                    let id = m
                        .declare_function(&func.name, Linkage::Export, &tr.fn_sig())
                        .expect("declare");
                    m.define_function(id, &mut ctx)
                        .unwrap_or_else(|e| panic!("cranelift rejected {}: {e:?}", func.name));
                    m.clear_context(&mut ctx);
                    t.cl_s += b0.elapsed().as_secs_f64();
                    t.funcs += 1;
                }
                let e = Instant::now();
                let bytes = m.finish().emit().expect("emit object");
                std::fs::write(out.join("o").join(format!("clift_{k:04}.o")), &bytes).expect("write object");
                t.emit_s += e.elapsed().as_secs_f64();
                t.bytes += bytes.len();
                let mut g = tot.lock().unwrap();
                g.lift_s += t.lift_s;
                g.cl_s += t.cl_s;
                g.emit_s += t.emit_s;
                g.funcs += t.funcs;
                g.insns += t.insns;
                g.bytes += t.bytes;
                g.unsupported.extend(t.unsupported);
            });
        }
    });
    let t = tot.into_inner().unwrap();
    if !t.unsupported.is_empty() {
        for (a, e) in t.unsupported.iter().take(10) {
            eprintln!("unsupported f_{a:x}: {e}");
        }
        bail!(
            "{} functions unsupported (no C fallback wired into `build` yet)",
            t.unsupported.len()
        );
    }

    // C side: header, prototypes, dispatch table (same text as c_backend's dispatch.c), support.
    let c = out.join("c");
    std::fs::write(c.join("recomp_rt.h"), c_backend::runtime_header_x64())?;
    let mut entries: Vec<u64> = prog.functions.iter().map(|f| f.entry.0).collect();
    entries.sort_unstable();
    entries.dedup();
    let mut protos = String::from("#ifndef RF_PROTOS_H\n#define RF_PROTOS_H\n#include \"recomp_rt.h\"\n");
    for a in &entries {
        let _ = writeln!(protos, "RF_HIDDEN void f_{a:x}(GuestRegsX64 *r, GuestMem *m);");
    }
    protos.push_str("#endif\n");
    std::fs::write(c.join("protos.h"), protos)?;
    let mut d = String::from("/* Generated by recomp-clift. Do not edit. */\n#include \"protos.h\"\n\n");
    d.push_str("typedef struct { uint64_t addr; RfFn fn; } RfDispEnt;\n");
    d.push_str("RF_EXPORT const RfDispEnt rf_dispatch_table[] = {\n");
    for a in &entries {
        let _ = writeln!(d, "    {{0x{a:x}ull, f_{a:x}}},");
    }
    let _ = write!(
        d,
        "}};\nRF_EXPORT const uint64_t rf_dispatch_count = {};\n\
         RF_EXPORT RfFn rf_lookup(uint64_t addr) {{\n\
         \x20   uint64_t lo = 0, hi = rf_dispatch_count;\n\
         \x20   while (lo < hi) {{\n\
         \x20       uint64_t mid = lo + (hi - lo) / 2;\n\
         \x20       if (rf_dispatch_table[mid].addr < addr) lo = mid + 1; else hi = mid;\n\
         \x20   }}\n\
         \x20   return lo < rf_dispatch_count && rf_dispatch_table[lo].addr == addr ? rf_dispatch_table[lo].fn : (RfFn)0;\n\
         }}\n",
        entries.len()
    );
    std::fs::write(c.join("dispatch.c"), d)?;
    std::fs::write(c.join("clift_support.c"), SUPPORT_C)?;
    for e in std::fs::read_dir(&c)? {
        let p = e?.path();
        if p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("hot_")) {
            std::fs::remove_file(p)?;
        }
    }
    let mut hf = hot_funcs.into_inner().unwrap();
    hf.sort_by_key(|f| f.entry_addr);
    let all: HashSet<u64> = entries.iter().copied().collect();
    for (i, chunk) in hf.chunks(150).enumerate() {
        let src = link_direct(&c_backend::emit_unit_x64(chunk), &all);
        std::fs::write(c.join(format!("hot_{i:04}.c")), format!("#include \"protos.h\"\n{src}"))?;
    }
    if !hf.is_empty() {
        println!("hot: {} functions routed to C (c/hot_*.c, for clang -O2)", hf.len());
    }
    let wall = t0.elapsed().as_secs_f64();
    println!(
        "build: {} functions, {} instructions, {} objects, {:.1} MB; wall {:.1} s on {} threads; \
         cpu: lift+optimize {:.1} s, cranelift {:.1} s, object emit {:.1} s",
        t.funcs,
        t.insns,
        bins.len(),
        t.bytes as f64 / 1e6,
        wall,
        jobs,
        t.lift_s,
        t.cl_s,
        t.emit_s
    );
    Ok(())
}

/// Turn the C backend's `rf_dispatch(r, m, 0x<a>ull);` for a lifted entry into a direct call
/// `f_<a>(r, m);` (the unit only knows its own functions; the rest are in other objects).
pub fn link_direct(src: &str, lifted: &HashSet<u64>) -> String {
    const PAT: &str = "rf_dispatch(r, m, 0x";
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(i) = rest.find(PAT) {
        out.push_str(&rest[..i]);
        let after = &rest[i + PAT.len()..];
        let hex_len = after.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
        let tail = &after[hex_len..];
        match (u64::from_str_radix(&after[..hex_len], 16), tail.starts_with("ull);")) {
            (Ok(a), true) if lifted.contains(&a) => {
                let _ = write!(out, "f_{a:x}(r, m);");
                rest = &tail[5..];
            }
            _ => {
                out.push_str(PAT);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Hot-list heuristic: guest functions that call the `top` most-called imports of a boot log
/// (through their PLT stub or a `call [slot]`), most call sites first, at most `max`.
pub fn hot_list(img: &Image, prog: &Program, boot_log: &Path, imports: &Path, top: usize, max: usize) -> Result<Vec<u64>> {
    let log = std::fs::read_to_string(boot_log)?;
    let names: Vec<String> = log
        .lines()
        .skip_while(|l| !l.starts_with("most called imports"))
        .skip(1)
        .take(top)
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_string))
        .collect();
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(imports)?)?;
    let slots: HashSet<u64> = j["imports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| names.iter().any(|n| i["name"].as_str() == Some(n)))
        .filter_map(|i| i["slot"].as_u64())
        .collect();
    eprintln!("hot imports {names:?}: {} slots", slots.len());
    let abi = x64::sysv_abi(false, false);
    let funcs: Vec<Func> = prog
        .functions
        .iter()
        .map(|f| {
            let mut func = x64::lift_function(img, f).func;
            passes::optimize(&mut func, &abi);
            func
        })
        .collect();
    let loads_slot = |f: &Func| {
        f.blocks.values().flat_map(|b| &b.insts).filter(|i| {
            matches!(i.op, Op::Load { addr: Val::C(a), .. } if slots.contains(&a))
        }).count()
    };
    let stubs: HashSet<u64> = funcs
        .iter()
        .filter(|f| f.op_count() <= 4 && loads_slot(f) > 0)
        .map(|f| f.entry_addr)
        .collect();
    let mut scored: Vec<(usize, u64)> = funcs
        .iter()
        .filter(|f| !stubs.contains(&f.entry_addr))
        .map(|f| {
            let calls = f.blocks.values().map(|b| {
                b.insts.iter().filter(|i| matches!(i.op, Op::Call { target: CallTarget::Direct(t) } if stubs.contains(&t))).count()
                    + matches!(b.term, Term::TailCall(t) if stubs.contains(&t)) as usize
            }).sum::<usize>();
            (calls + loads_slot(f), f.entry_addr)
        })
        .filter(|s| s.0 > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    eprintln!("{} stubs, {} caller functions", stubs.len(), scored.len());
    Ok(scored.into_iter().take(max).map(|s| s.1).collect())
}

/// Compile the C side (dispatch.c, hooks, clift_support.c at -O1; hot units at -O2) with `cc`
/// on `jobs` threads and link every object in `<out>/o` into `<out>/lifted.dll`, with the flags
/// of the C build (`-shared -Wl,--exclude-all-symbols`).
pub fn link(out: &Path, cc: &str, hooks: &Path, jobs: usize) -> Result<()> {
    let t = Instant::now();
    let c = out.join("c");
    let o = out.join("o");
    let mut jobs_list: Vec<(std::path::PathBuf, std::path::PathBuf, &str)> = vec![
        (c.join("dispatch.c"), o.join("dispatch.o"), "-O1"),
        (hooks.to_path_buf(), o.join("hooks.o"), "-O1"),
        (c.join("clift_support.c"), o.join("clift_support.o"), "-O1"),
    ];
    for e in std::fs::read_dir(&c)? {
        let p = e?.path();
        let n = p.file_name().unwrap().to_string_lossy().to_string();
        if n.starts_with("hot_") && n.ends_with(".c") {
            jobs_list.push((p.clone(), o.join(n.replace(".c", ".o")), "-O2"));
        }
    }
    let next = AtomicUsize::new(0);
    let failed = Mutex::new(Vec::<String>::new());
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::Relaxed);
                let Some((src, obj, opt)) = jobs_list.get(k) else { break };
                let st = std::process::Command::new(cc)
                    .args(["-c", opt, "-w", "-I"])
                    .arg(&c)
                    .arg(src)
                    .arg("-o")
                    .arg(obj)
                    .status();
                if !matches!(st, Ok(s) if s.success()) {
                    failed.lock().unwrap().push(src.display().to_string());
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    if !failed.is_empty() {
        bail!("C compile failed: {failed:?}");
    }
    let tc = t.elapsed().as_secs_f64();
    let objs: Vec<std::path::PathBuf> = std::fs::read_dir(&o)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "o"))
        .collect();
    let rsp = out.join("link.rsp");
    std::fs::write(&rsp, objs.iter().map(|p| format!("\"{}\"\n", p.display().to_string().replace('\\', "/"))).collect::<String>())?;
    let st = std::process::Command::new(cc)
        .args(["-shared", "-Wl,--exclude-all-symbols"])
        .arg(format!("-Wl,-Map={}", out.join("lifted.map").display()))
        .arg("-o")
        .arg(out.join("lifted.dll"))
        .arg(format!("@{}", rsp.display()))
        .status()?;
    if !st.success() {
        bail!("link failed");
    }
    println!(
        "link: {} C units in {:.1} s, link {:.1} s -> {}",
        jobs_list.len(),
        tc,
        t.elapsed().as_secs_f64() - tc,
        out.join("lifted.dll").display()
    );
    Ok(())
}
