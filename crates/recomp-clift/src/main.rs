//! recomp-clift: measurements for the Cranelift backend prototype.
//!
//! - `equiv`: lift a random sample of program functions, run each against the interpreter
//!   with random registers and memory, count mismatches.
//! - `speed`: lift every function once and compile it with Cranelift into object files in
//!   several configurations; report throughput and coverage; optionally write the C units of
//!   a sample so clang can be timed on the same functions.
//! - `hot`: run the hot-loop benchmarks under the JIT and write the C build of the same loops.

mod build;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use cranelift_codegen::Context;
use cranelift_module::{default_libcall_names, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use rand::{Rng, SeedableRng};
use recomp_clift::oracle::{compare, GuestMem, GuestRegsX64, NativeJit, OracleJit};
use recomp_clift::{host_isa, hot, Mode, Options, Translator};
use recomp_core::{Image, Program};
use recomp_lift::interp::State;
use recomp_lift::ir::*;
use recomp_lift::{c_backend, passes, x64};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(about = "Cranelift backend prototype for recomp-lift IR")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Equiv {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        #[arg(long, default_value_t = 1000)]
        sample: usize,
        #[arg(long, default_value_t = 8)]
        runs: usize,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 200_000)]
        max_steps: u64,
    },
    Speed {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        /// Stop after this many functions (0 = all).
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// Comma list of opt-promote configs: none-p, none-n, speed-p, speed-n.
        #[arg(long, default_value = "none-p,speed-p")]
        configs: String,
        /// Functions per object file.
        #[arg(long, default_value_t = 2000)]
        unit: usize,
        /// Every k-th function is also part of the clang sample.
        #[arg(long, default_value_t = 50)]
        every: usize,
        /// Write the sample's C units (and recomp_rt.h) here.
        #[arg(long)]
        c_out: Option<PathBuf>,
        /// Write the first object file of each config here.
        #[arg(long)]
        obj_out: Option<PathBuf>,
    },
    /// Build the lifted DLL objects with Cranelift (plus dispatch.c and a support unit).
    Build {
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long, default_value_t = 12)]
        jobs: usize,
        #[arg(long, default_value_t = 96)]
        shards: usize,
        #[arg(long, default_value = "speed")]
        opt: String,
        #[arg(long)]
        no_promote: bool,
        /// native, x86-64-v2 or x86-64-v3.
        #[arg(long, default_value = "x86-64-v2")]
        cpu: recomp_clift::Cpu,
        /// File of guest function addresses (hex, one per line) to build with clang -O2 instead.
        #[arg(long)]
        hot: Option<PathBuf>,
        /// C compiler (clang) for dispatch.c, hooks, support and hot units; with --hooks, also link lifted.dll.
        #[arg(long)]
        cc: Option<String>,
        /// The loader's hooks.c (recomp-boot-linux/c/hooks.c).
        #[arg(long)]
        hooks: Option<PathBuf>,
    },
    /// Write a hot list: callers of the most-called imports of a boot log.
    HotList {
        binary: PathBuf,
        #[arg(long)]
        program: PathBuf,
        #[arg(long)]
        boot_log: PathBuf,
        #[arg(long)]
        imports: PathBuf,
        #[arg(long, default_value_t = 8)]
        top: usize,
        #[arg(long, default_value_t = 2000)]
        max: usize,
        #[arg(short, long)]
        out: PathBuf,
    },
    Hot {
        /// Write hot.c, driver.c and recomp_rt.h here.
        #[arg(long)]
        c_out: PathBuf,
    },
}

fn load(binary: &PathBuf, program: &PathBuf) -> Result<(Image, Program)> {
    let t = Instant::now();
    let img = Image::load(binary)?;
    let prog = Program::load(program).context("program")?;
    eprintln!(
        "loaded {} functions in {:.1} s",
        prog.functions.len(),
        t.elapsed().as_secs_f64()
    );
    Ok((img, prog))
}

fn random_state(rng: &mut impl Rng) -> State {
    let mut st = State { r: [0; NUM_REGS] };
    for r in st.r.iter_mut() {
        *r = match rng.gen_range(0..4) {
            0 => rng.gen_range(0..64),
            1 => rng.gen::<u32>() as u64,
            _ => rng.gen(),
        };
    }
    st
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Equiv {
            binary,
            program,
            sample,
            runs,
            seed,
            max_steps,
        } => equiv(&binary, &program, sample, runs, seed, max_steps),
        Cmd::Speed {
            binary,
            program,
            limit,
            configs,
            unit,
            every,
            c_out,
            obj_out,
        } => speed(&binary, &program, limit, &configs, unit, every, c_out, obj_out),
        Cmd::Hot { c_out } => hot_bench(&c_out),
        Cmd::Build { binary, program, out, jobs, shards, opt, no_promote, cpu, hot, cc, hooks } => {
            let t0 = Instant::now();
            let (img, prog) = load(&binary, &program)?;
            let hot: std::collections::HashSet<u64> = match hot {
                None => Default::default(),
                Some(p) => std::fs::read_to_string(p)?
                    .lines()
                    .filter_map(|l| u64::from_str_radix(l.trim().trim_start_matches("0x"), 16).ok())
                    .collect(),
            };
            build::build(&img, &prog, &out, jobs, shards, &opt, !no_promote, cpu, &hot, &build::abi_for(&binary))?;
            if let (Some(cc), Some(h)) = (cc, hooks) {
                build::link(&out, &cc, &h, jobs)?;
            }
            println!("total wall {:.1} s", t0.elapsed().as_secs_f64());
            Ok(())
        }
        Cmd::HotList { binary, program, boot_log, imports, top, max, out } => {
            let (img, prog) = load(&binary, &program)?;
            let l = build::hot_list(&img, &prog, &build::abi_for(&binary), &boot_log, &imports, top, max)?;
            std::fs::write(&out, l.iter().map(|a| format!("{a:x}\n")).collect::<String>())?;
            eprintln!("wrote {} addresses", l.len());
            Ok(())
        }
    }
}

fn equiv(binary: &PathBuf, program: &PathBuf, sample: usize, runs: usize, seed: u64, max_steps: u64) -> Result<()> {
    let (img, prog) = load(binary, program)?;
    let abi = build::abi_for(binary);
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let mut idx: Vec<usize> = (0..prog.functions.len()).collect();
    for i in 0..idx.len() {
        let j = rng.gen_range(i..idx.len());
        idx.swap(i, j);
    }
    let mut jits = [OracleJit::new("none", false), OracleJit::new("speed", true)];
    let (mut tried, mut unsupported, mut compared, mut runs_ok, mut runs_skipped) = (0, 0, 0, 0, 0);
    let mut mismatched: Vec<(u64, String)> = vec![];
    let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
    let t = Instant::now();
    for &i in &idx {
        if compared >= sample {
            break;
        }
        let f = &prog.functions[i];
        tried += 1;
        let l = x64::lift_function(&img, f);
        let mut func = l.func;
        passes::optimize(&mut func, &abi);
        let mut fn_bad = None;
        let mut any = false;
        for jit in jits.iter_mut() {
            let c = match jit.compile(&func) {
                Ok(c) => c,
                Err(e) => {
                    *reasons.entry(e).or_default() += 1;
                    fn_bad = Some("unsupported".to_string());
                    break;
                }
            };
            for k in 0..runs {
                let st = random_state(&mut rng);
                match compare(jit, &c, &func, &st, seed ^ (k as u64) << 32 ^ i as u64, max_steps) {
                    None => runs_skipped += 1,
                    Some(Ok(())) => {
                        runs_ok += 1;
                        any = true;
                    }
                    Some(Err(e)) => {
                        fn_bad.get_or_insert(e);
                    }
                }
            }
        }
        match fn_bad {
            Some(e) if e == "unsupported" => unsupported += 1,
            Some(e) => {
                compared += 1;
                mismatched.push((f.entry.0, e));
            }
            None if any => compared += 1,
            None => {}
        }
    }
    println!(
        "equiv: tried {tried} functions, unsupported {unsupported}, compared {compared} (2 configs x {runs} random inputs each), \
         runs matched {runs_ok}, runs skipped (interp step limit) {runs_skipped}, mismatching functions {} ({:.1} s)",
        mismatched.len(),
        t.elapsed().as_secs_f64()
    );
    for (a, e) in mismatched.iter().take(20) {
        println!("  mismatch f_{a:x}: {e}");
    }
    for (r, n) in reasons {
        println!("  unsupported: {r}: {n}");
    }
    Ok(())
}

struct Cfg {
    name: String,
    module: Option<ObjectModule>,
    tr: Translator,
    ctx: Context,
    opt: String,
    build_s: f64,
    codegen_s: f64,
    emit_s: f64,
    sample_s: f64,
    bytes: usize,
    objects: usize,
    funcs: usize,
}

fn new_module(opt: &str, n: usize) -> ObjectModule {
    let b = ObjectBuilder::new(host_isa(opt, false), format!("clift_{n}"), default_libcall_names())
        .expect("object builder");
    ObjectModule::new(b)
}

#[allow(clippy::too_many_arguments)]
fn speed(
    binary: &PathBuf,
    program: &PathBuf,
    limit: usize,
    configs: &str,
    unit: usize,
    every: usize,
    c_out: Option<PathBuf>,
    obj_out: Option<PathBuf>,
) -> Result<()> {
    let (img, prog) = load(binary, program)?;
    let abi = build::abi_for(binary);
    let lifted: std::collections::HashSet<u64> = prog.functions.iter().map(|f| f.entry.0).collect();
    let mut cfgs: Vec<Cfg> = configs
        .split(',')
        .map(|c| {
            let (opt, p) = c.split_once('-').expect("config like speed-p");
            let m = new_module(opt, 0);
            let cc = m.target_config().default_call_conv;
            let mut tr = Translator::new(
                Options {
                    mode: Mode::Native,
                    promote: p == "p",
                    native_fp: true,
                    checked_mem: false,
                    oracle_nan: false,
                },
                cc,
            );
            tr.lifted = lifted.clone();
            Cfg {
                name: c.to_string(),
                ctx: m.make_context(),
                module: Some(m),
                tr,
                opt: opt.to_string(),
                build_s: 0.0,
                codegen_s: 0.0,
                emit_s: 0.0,
                sample_s: 0.0,
                bytes: 0,
                objects: 0,
                funcs: 0,
            }
        })
        .collect();
    let n = if limit == 0 { prog.functions.len() } else { limit.min(prog.functions.len()) };
    let (mut lift_s, mut insns, mut sample_insns, mut sample_fns, mut covered, mut covered_insns) =
        (0.0, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut ops = 0usize;
    let (mut fp_native, mut fp_helper, mut fn_fp_helper) = (0usize, 0usize, 0usize);
    let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
    let mut sample: Vec<Func> = vec![];
    let mut c_units = 0usize;
    let mut c_bytes = 0usize;
    if let Some(d) = &c_out {
        std::fs::create_dir_all(d)?;
        std::fs::write(d.join("recomp_rt.h"), c_backend::runtime_header_x64())?;
    }
    let t_all = Instant::now();
    for (i, f) in prog.functions.iter().take(n).enumerate() {
        let t = Instant::now();
        let l = x64::lift_function(&img, f);
        let mut func = l.func;
        passes::optimize(&mut func, &abi);
        lift_s += t.elapsed().as_secs_f64();
        insns += l.insns;
        if let Err(e) = recomp_clift::check(&func, Mode::Native) {
            *reasons.entry(e).or_default() += 1;
            continue;
        }
        covered += 1;
        covered_insns += l.insns;
        ops += func.op_count();
        let in_sample = every > 0 && i % every == 0;
        for (k, c) in cfgs.iter_mut().enumerate() {
            let m = c.module.as_mut().unwrap();
            let t0 = Instant::now();
            let st = c.tr.build(m, &func, &mut c.ctx).expect("checked");
            let t1 = Instant::now();
            let id = m
                .declare_function(&func.name, Linkage::Export, &c.tr.fn_sig())
                .expect("declare");
            m.define_function(id, &mut c.ctx)
                .unwrap_or_else(|e| panic!("cranelift rejected {}: {e:?}", func.name));
            m.clear_context(&mut c.ctx);
            let t2 = Instant::now();
            c.build_s += (t1 - t0).as_secs_f64();
            c.codegen_s += (t2 - t1).as_secs_f64();
            if in_sample {
                c.sample_s += (t2 - t0).as_secs_f64();
            }
            c.funcs += 1;
            if k == 0 {
                fp_native += st.fp_native;
                fp_helper += st.fp_helper;
                fn_fp_helper += (st.fp_helper > 0) as usize;
            }
            if c.funcs % unit == 0 {
                finish_obj(c, obj_out.as_ref())?;
            }
        }
        if in_sample {
            sample_insns += l.insns;
            sample_fns += 1;
            if c_out.is_some() {
                sample.push(func);
                if sample.len() == 160 {
                    c_bytes += write_c(&c_out, &mut sample, &mut c_units)?;
                }
            }
        }
        if (i + 1) % 20000 == 0 {
            eprintln!("  {} functions, {:.0} s", i + 1, t_all.elapsed().as_secs_f64());
        }
    }
    if !sample.is_empty() {
        c_bytes += write_c(&c_out, &mut sample, &mut c_units)?;
    }
    for c in cfgs.iter_mut() {
        finish_obj(c, obj_out.as_ref())?;
    }
    let total = prog.functions.len() as f64;
    println!("speed: {n} of {} functions, {insns} guest instructions, lift+optimize {lift_s:.1} s", prog.functions.len());
    println!(
        "coverage: {covered} of {n} functions ({:.3}%), {covered_insns} instructions ({:.3}%), {ops} IR ops",
        100.0 * covered as f64 / n as f64,
        100.0 * covered_insns as f64 / insns.max(1) as f64
    );
    println!(
        "fp ops: {fp_native} native, {fp_helper} via helper; functions with a helper fp op: {fn_fp_helper}"
    );
    for (r, k) in &reasons {
        println!("  fallback: {r}: {k}");
    }
    println!("| config | build CLIF s | codegen+emit s | total s | fn/s | insn/s | projected full game s | sample s | object MB |");
    for c in &cfgs {
        let tot = c.build_s + c.codegen_s + c.emit_s;
        println!(
            "| {} | {:.2} | {:.2} | {:.2} | {:.0} | {:.0} | {:.0} | {:.2} | {:.1} |",
            c.name,
            c.build_s,
            c.codegen_s + c.emit_s,
            tot,
            c.funcs as f64 / tot,
            covered_insns as f64 / tot,
            tot / c.funcs.max(1) as f64 * total,
            c.sample_s,
            c.bytes as f64 / 1e6
        );
    }
    println!(
        "clang sample: {sample_fns} functions, {sample_insns} instructions, {c_units} C units, {:.1} MB of C",
        c_bytes as f64 / 1e6
    );
    Ok(())
}

fn finish_obj(c: &mut Cfg, obj_out: Option<&PathBuf>) -> Result<()> {
    if c.funcs == 0 && c.objects > 0 {
        return Ok(());
    }
    let t = Instant::now();
    let m = c.module.take().unwrap();
    let bytes = m.finish().emit().map_err(|e| anyhow::anyhow!("{e}"))?;
    c.emit_s += t.elapsed().as_secs_f64();
    c.bytes += bytes.len();
    if c.objects == 0 {
        if let Some(d) = obj_out {
            std::fs::create_dir_all(d)?;
            std::fs::write(d.join(format!("{}.o", c.name)), &bytes)?;
        }
    }
    c.objects += 1;
    // The translator caches FuncIds of the old module: start fresh.
    let nm = new_module(&c.opt, c.objects);
    let mut tr = Translator::new(c.tr.opts, nm.target_config().default_call_conv);
    tr.lifted = std::mem::take(&mut c.tr.lifted);
    c.tr = tr;
    c.ctx = nm.make_context();
    c.module = Some(nm);
    Ok(())
}

fn write_c(dir: &Option<PathBuf>, sample: &mut Vec<Func>, units: &mut usize) -> Result<usize> {
    let d = dir.as_ref().unwrap();
    let s = c_backend::emit_unit_x64(sample);
    std::fs::write(d.join(format!("unit_{:04}.c", *units)), &s)?;
    *units += 1;
    sample.clear();
    Ok(s.len())
}

fn hot_bench(c_out: &PathBuf) -> Result<()> {
    let funcs: Vec<Func> = hot::HOTS.iter().map(hot::lift).collect();
    std::fs::create_dir_all(c_out)?;
    std::fs::write(c_out.join("recomp_rt.h"), c_backend::runtime_header_x64())?;
    std::fs::write(c_out.join("hot.c"), c_backend::emit_unit_x64(&funcs))?;
    std::fs::write(c_out.join("driver.c"), hot::c_driver())?;
    for (opt, promote) in [("none", false), ("none", true), ("speed", false), ("speed", true)] {
        let mut jit = NativeJit::new(opt, promote);
        let mut buf = vec![0u8; hot::BUF];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u32).wrapping_mul(131).wrapping_add(7) as u8;
        }
        let mut m = GuestMem {
            base: buf.as_mut_ptr(),
            guest_base: hot::GUEST_BASE,
            size: hot::BUF as u64,
        };
        for (k, f) in funcs.iter().enumerate() {
            let nf = jit.compile(f).map_err(|e| anyhow::anyhow!(e))?;
            let (a, b, c) = hot::args(k);
            let mut best = f64::MAX;
            let mut sum = 0u64;
            for _ in 0..5 {
                let t = Instant::now();
                for _ in 0..hot::ITERS {
                    let mut r = GuestRegsX64::new();
                    r.0[7] = a;
                    r.0[6] = b;
                    r.0[2] = c;
                    r.0[4] = hot::STACK;
                    jit.call(&nf, &mut r, &mut m);
                    sum = sum.wrapping_add(r.0[0]);
                }
                let ns = t.elapsed().as_secs_f64() / hot::ITERS as f64 / hot::N_BYTES as f64 * 1e9;
                best = best.min(ns);
            }
            let d = (hot::DST - hot::GUEST_BASE) as usize;
            let chk = buf[d..d + hot::N_BYTES as usize]
                .iter()
                .fold(0u64, |h, &x| h.wrapping_mul(31).wrapping_add(x as u64));
            println!(
                "clift opt={opt} promote={promote} {} {best:.4} ns/byte rax_sum {sum} dst_chk {chk}",
                hot::HOTS[k].name
            );
        }
    }
    Ok(())
}
