//! JIT harnesses: [`OracleJit`] runs translated functions against the interpreter's model
//! (flat registers, hashed sparse memory, recording call hooks); [`NativeJit`] runs them with
//! the real runtime layout over a host buffer (benchmarks and layout tests).

use crate::{host_isa, Mode, Options, Translator, Unsupported, FnStats};
use cranelift_codegen::Context;
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{default_libcall_names, Linkage, Module};
use recomp_lift::interp::{Event, Mem, State};
use recomp_lift::ir::*;

/// Runtime context passed as the `m` argument in Oracle mode.
pub struct Ctx {
    pub mem: Mem,
    pub trace: Vec<Event>,
    fp: *const Vec<(FpOp, FTy)>,
}

// Copy of interp's private `mix` and `clobber` (kept identical so the hooks match the oracle).
fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

fn args(r: &[u64; NUM_REGS]) -> [u64; 9] {
    let mut a = [0; 9];
    a.copy_from_slice(&r[0..9]);
    a
}

fn clobber(r: &mut [u64; NUM_REGS], target: u64) {
    let h = args(r).iter().fold(mix(target), |h, &x| mix(h ^ x));
    r[0] = h;
    for i in 1..=17 {
        r[i] = mix(target.wrapping_add(i as u64));
    }
    r[REG_NZCV as usize] = mix(target) & 0xf000_0000;
    let defs = recomp_lift::passes::AbiConfig::default().call_defs;
    for i in REG_V0 as usize..NUM_REGS {
        if defs >> i & 1 == 1 {
            r[i] = mix(target ^ (i as u64) << 40);
        }
    }
}

unsafe extern "C" fn t_ld(c: *mut Ctx, a: u64, size: u32) -> u64 {
    (*c).mem.read(a, size as u8)
}
unsafe extern "C" fn t_st(c: *mut Ctx, a: u64, v: u64, size: u32) {
    (*c).mem.write(a, v, size as u8)
}
unsafe extern "C" fn t_call(r: *mut [u64; NUM_REGS], c: *mut Ctx, target: u64) {
    let r = &mut *r;
    (*c).trace.push(Event::Call {
        target,
        args: args(r),
        sp: r[REG_SP as usize],
        lr: r[30],
    });
    clobber(r, target);
}
unsafe extern "C" fn t_dispatch(r: *mut [u64; NUM_REGS], c: *mut Ctx, target: u64) {
    let r = &mut *r;
    (*c).trace.push(Event::Dispatch {
        target,
        args: args(r),
        sp: r[REG_SP as usize],
    });
    clobber(r, target);
}
unsafe extern "C" fn t_unhandled(r: *mut [u64; NUM_REGS], c: *mut Ctx, addr: u64, word: u32) {
    (*c).trace.push(Event::Unhandled {
        addr,
        word,
        regs: *r,
    });
}
unsafe extern "C" fn t_fp(c: *mut Ctx, id: u32, a: u64, b: u64, x: u64) -> u64 {
    let (op, ty) = (&*(*c).fp)[id as usize];
    eval_fp(op, ty, a, b, x)
}

type Entry = unsafe extern "C" fn(*mut u8, *mut u8);

fn jit(opt: &str, syms: &[(&str, *const u8)]) -> JITModule {
    let mut jb = JITBuilder::with_isa(host_isa(opt, false), default_libcall_names());
    for (n, p) in syms {
        jb.symbol(*n, *p);
    }
    JITModule::new(jb)
}

/// Compiles functions in Oracle mode and runs them like `interp::run`.
pub struct OracleJit {
    module: JITModule,
    tr: Translator,
    ctx: Context,
    n: usize,
}

pub struct Compiled {
    code: Entry,
    pub stats: FnStats,
}

impl OracleJit {
    pub fn new(opt: &str, promote: bool) -> Self {
        let module = jit(
            opt,
            &[
                ("t_ld", t_ld as *const u8),
                ("t_st", t_st as *const u8),
                ("t_call", t_call as *const u8),
                ("t_dispatch", t_dispatch as *const u8),
                ("t_unhandled", t_unhandled as *const u8),
                ("t_fp", t_fp as *const u8),
            ],
        );
        let cc = module.target_config().default_call_conv;
        let opts = Options {
            mode: Mode::Oracle,
            promote,
            native_fp: true,
            checked_mem: false,
            oracle_nan: false,
        };
        OracleJit {
            tr: Translator::new(opts, cc),
            ctx: module.make_context(),
            module,
            n: 0,
        }
    }

    pub fn compile(&mut self, f: &Func) -> Result<Compiled, Unsupported> {
        let stats = self.tr.build(&mut self.module, f, &mut self.ctx)?;
        self.n += 1;
        let sig = self.tr.fn_sig();
        let id = self
            .module
            .declare_function(&format!("g{}", self.n), Linkage::Export, &sig)
            .expect("declare");
        self.module
            .define_function(id, &mut self.ctx)
            .unwrap_or_else(|e| panic!("cranelift rejected {}: {e:?}", f.name));
        self.module.clear_context(&mut self.ctx);
        self.module.finalize_definitions().expect("finalize");
        let p = self.module.get_finalized_function(id);
        Ok(Compiled {
            code: unsafe { std::mem::transmute::<*const u8, Entry>(p) },
            stats,
        })
    }

    /// Run like `interp::run`: final registers, memory and hook trace.
    pub fn run(&self, c: &Compiled, st: &State, mem: Mem) -> (State, Mem, Vec<Event>) {
        let mut regs = Box::new(st.r);
        let mut ctx = Box::new(Ctx {
            mem,
            trace: Vec::new(),
            fp: &self.tr.fp_table as *const _,
        });
        unsafe {
            (c.code)(
                regs.as_mut_ptr() as *mut u8,
                &mut *ctx as *mut Ctx as *mut u8,
            )
        };
        (State { r: *regs }, ctx.mem, ctx.trace)
    }
}

/// `GuestMem` of `recomp_rt.h`.
#[repr(C)]
pub struct GuestMem {
    pub base: *mut u8,
    pub guest_base: u64,
    pub size: u64,
}

/// `GuestRegsX64` of `recomp_rt.h` as raw u64 words (offsets in [`crate`] `loc`).
#[repr(C, align(16))]
pub struct GuestRegsX64(pub [u64; crate::X64_REGS_SIZE / 8]);

impl GuestRegsX64 {
    pub fn new() -> Box<Self> {
        Box::new(GuestRegsX64([0; crate::X64_REGS_SIZE / 8]))
    }
    pub fn rflags(&self) -> u64 {
        self.0[17]
    }
}

pub static NATIVE_EVENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn ev() {
    NATIVE_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}
extern "C" fn n_dispatch(_r: *mut u8, _m: *mut u8, _t: u64) {
    ev()
}
extern "C" fn n_lookup(_a: u64) -> u64 {
    0
}
extern "C" fn n_unhandled(_r: *mut u8, _m: *mut u8, _a: u64, _w: u32) {
    ev()
}
extern "C" fn n_seg(_r: *mut u8, s: u32) -> u64 {
    0x7000_0000 + s as u64
}
extern "C" fn n_r(_r: *mut u8) {
    ev()
}
extern "C" fn n_rdrand(_r: *mut u8, _a: u32, _b: u32, _c: u32) {
    ev()
}
extern "C" fn n_fp(code: u32, a: u64, b: u64, c: u64) -> u64 {
    // Stub: native benchmarks have no helper-lowered fp.
    code as u64 ^ a ^ b ^ c
}

/// Compiles functions in Native mode (runtime layout) with stub runtime hooks.
pub struct NativeJit {
    module: JITModule,
    pub tr: Translator,
    ctx: Context,
    n: usize,
}

pub struct NativeFn(Entry);

impl NativeJit {
    pub fn new(opt: &str, promote: bool) -> Self {
        let module = jit(
            opt,
            &[
                ("rf_dispatch", n_dispatch as *const u8),
                ("rf_lookup", n_lookup as *const u8),
                ("rf_unhandled", n_unhandled as *const u8),
                ("rf_seg_base", n_seg as *const u8),
                ("rf_cpuid", n_r as *const u8),
                ("rf_rdtsc", n_r as *const u8),
                ("rf_xgetbv", n_r as *const u8),
                ("rf_syscall", n_r as *const u8),
                ("rfc_rdrand", n_rdrand as *const u8),
                ("rfc_fpop_s", n_fp as *const u8),
                ("rfc_fpop_d", n_fp as *const u8),
                ("rfc_fpop_s2", n_fp as *const u8),
            ],
        );
        let cc = module.target_config().default_call_conv;
        let opts = Options {
            mode: Mode::Native,
            promote,
            native_fp: true,
            checked_mem: false,
            oracle_nan: false,
        };
        NativeJit {
            tr: Translator::new(opts, cc),
            ctx: module.make_context(),
            module,
            n: 0,
        }
    }

    pub fn compile(&mut self, f: &Func) -> Result<NativeFn, Unsupported> {
        self.tr.build(&mut self.module, f, &mut self.ctx)?;
        self.n += 1;
        let sig = self.tr.fn_sig();
        let id = self
            .module
            .declare_function(&format!("n{}", self.n), Linkage::Export, &sig)
            .expect("declare");
        self.module
            .define_function(id, &mut self.ctx)
            .unwrap_or_else(|e| panic!("cranelift rejected {}: {e:?}", f.name));
        self.module.clear_context(&mut self.ctx);
        self.module.finalize_definitions().expect("finalize");
        let p = self.module.get_finalized_function(id);
        Ok(NativeFn(unsafe { std::mem::transmute::<*const u8, Entry>(p) }))
    }

    pub fn call(&self, f: &NativeFn, r: &mut GuestRegsX64, m: &mut GuestMem) {
        unsafe { (f.0)(r as *mut _ as *mut u8, m as *mut _ as *mut u8) }
    }
}

/// Compare a JIT run with `interp::run`. `None` when the interpreter hits its step limit.
pub fn compare(
    jit: &OracleJit,
    c: &Compiled,
    f: &Func,
    st: &State,
    seed: u64,
    max_steps: u64,
) -> Option<Result<(), String>> {
    let want = recomp_lift::interp::run(f, st.clone(), Mem::new(seed), max_steps).ok()?;
    let (gs, gm, gt) = jit.run(c, st, Mem::new(seed));
    if gs.r != want.state.r {
        let i = (0..NUM_REGS).find(|&i| gs.r[i] != want.state.r[i]).unwrap();
        return Some(Err(format!(
            "reg {i}: jit {:#x} interp {:#x}",
            gs.r[i], want.state.r[i]
        )));
    }
    if gm.written != want.mem.written {
        let a = gm
            .written
            .iter()
            .find(|(a, v)| want.mem.written.get(a) != Some(v))
            .map(|x| *x.0)
            .or_else(|| {
                want.mem
                    .written
                    .keys()
                    .find(|a| !gm.written.contains_key(a))
                    .copied()
            });
        return Some(Err(format!("memory differs at {a:x?}")));
    }
    if gt != want.trace {
        return Some(Err(format!(
            "trace differs: jit {} events, interp {}",
            gt.len(),
            want.trace.len()
        )));
    }
    Some(Ok(()))
}
