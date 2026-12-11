//! recomp-clift: an experimental Cranelift backend for recomp-lift's IR.
//!
//! Each IR function becomes one machine-code function `void f(Regs *r, GuestMem *m)` with the
//! same ABI as the C backend's output, so an object file from here can stand in for a C unit.
//!
//! Two modes:
//! - [`Mode::Native`]: the runtime ABI of `recomp_rt.h` (x86-64): `GuestRegsX64` layout, guest
//!   memory at `m->base + (a - m->guest_base)`, calls to `f_<addr>` / `rf_dispatch` /
//!   `rf_lookup`, runtime hooks for cpuid, syscall and the rest.
//! - [`Mode::Oracle`]: the interpreter's model, for equivalence tests. Registers are a flat
//!   `u64[NUM_REGS]` (IR register numbers), memory and calls go through host hooks that
//!   reproduce `recomp_lift::interp` exactly (see [`oracle`]).
//!
//! With `promote`, every guest register a function touches lives in an SSA variable; it is
//! loaded once at entry and written back only before calls, hooks and returns. The C backend
//! cannot do this (guest memory is a `uint8_t *`, so clang must assume every guest store may
//! alias the register file).

pub mod aot;
pub mod hot;
pub mod oracle;

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::types::{F32, F64, I16, I32, I64, I8};
use cranelift_codegen::ir::{
    AbiParam, Function, InstBuilder, MemFlagsData, Signature, Type, UserFuncName, Value,
};
use cranelift_codegen::isa::{CallConv, OwnedTargetIsa};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::Context;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Switch, Variable};
use cranelift_module::{FuncId, Linkage, Module};
use recomp_lift::ir::*;
use recomp_lift::x64 as xr;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Oracle,
    Native,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub mode: Mode,
    /// Keep guest registers in SSA variables between hooks.
    pub promote: bool,
    /// Lower x86 SSE scalar add/sub/mul/div straight to host instructions (else a helper call).
    pub native_fp: bool,
    /// Native mode: bounds-check guest memory like the difftest copy of `rf_host`: an access
    /// outside `[guest_base, guest_base + size - 64]` calls `rf_oob_abort()`.
    pub checked_mem: bool,
    /// Native mode, oracle builds only: when both operands of a native SSE add/sub/mul/div
    /// are NaN, take the `rfc_fpop_*` helper result instead of the host's. Unicorn (QEMU 5)
    /// applies the x87 NaN pick to SSE; the difftest helpers are built with
    /// `-DRF_X86_X87_NAN=1` to match it. Shipped builds keep the hardware rule.
    pub oracle_nan: bool,
}

/// A Cranelift ISA for the host. `opt` is `none`, `speed` or `speed_and_size`.
pub fn host_isa(opt: &str, pic: bool) -> OwnedTargetIsa {
    let mut fb = settings::builder();
    fb.set("opt_level", opt).expect("opt_level");
    fb.set("enable_verifier", "false").expect("verifier");
    fb.set("is_pic", if pic { "true" } else { "false" }).expect("pic");
    fb.set("enable_probestack", "true").expect("probestack");
    fb.set("probestack_strategy", "inline").expect("probestack strategy");
    let ib = cranelift_native::builder().expect("host isa");
    ib.finish(settings::Flags::new(fb)).expect("isa")
}

/// Why a function cannot be translated (it then falls back to the C backend).
pub type Unsupported = &'static str;

/// Per-function translation counts.
#[derive(Clone, Copy, Debug, Default)]
pub struct FnStats {
    pub ops: usize,
    pub fp_native: usize,
    pub fp_helper: usize,
    pub hooks: usize,
}

fn fp_native_op(op: FpOp, ty: FTy) -> bool {
    matches!(ty, FTy::S | FTy::D)
        && matches!(op, FpOp::XAdd | FpOp::XSub | FpOp::XMul | FpOp::XDiv)
}

/// Check that every op of `f` has a lowering in `mode`.
pub fn check(f: &Func, mode: Mode) -> Result<(), Unsupported> {
    for b in f.blocks.values() {
        for i in &b.insts {
            match &i.op {
                Op::SetFlags { .. } | Op::ReadFlag { .. } | Op::FlagOf { .. } => {
                    return Err("packed NZCV flag op (AArch64 only)")
                }
                Op::WriteReg { reg, .. }
                    if mode == Mode::Native && (*reg == xr::FS_BASE || *reg == xr::GS_BASE) =>
                {
                    return Err("write to fs/gs base")
                }
                Op::Load { size, .. } | Op::Store { size, .. } if !matches!(size, 1 | 2 | 4 | 8) => {
                    return Err("memory access size")
                }
                Op::Ext { bits, .. } if *bits == 0 || *bits > 64 => return Err("ext width"),
                Op::ReadReg { reg, .. } | Op::WriteReg { reg, .. } if *reg as usize >= NUM_REGS => {
                    return Err("register number")
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Where a guest register lives in `GuestRegsX64` (Native) or the flat array (Oracle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    Mem(i32),
    /// A bit of rflags (offset 136).
    Flag(u32),
    /// fs/gs base: `rf_seg_base(r, seg)`.
    Seg(i32),
}

const RFLAGS_OFF: i32 = 136;

fn loc(mode: Mode, reg: u8) -> Loc {
    if mode == Mode::Oracle {
        return Loc::Mem(reg as i32 * 8);
    }
    if let Some(b) = xr::flag_bit(reg) {
        return Loc::Flag(b);
    }
    let r = reg as i32;
    match reg {
        0..=15 => Loc::Mem(r * 8),
        xr::RIP => Loc::Mem(128),
        _ if (xr::XMM0..xr::XMM0 + 32).contains(&reg) => Loc::Mem(144 + (r - xr::XMM0 as i32) * 8),
        xr::MXCSR => Loc::Mem(400),
        _ if (xr::X87_ST0..xr::X87_ST0 + 8).contains(&reg) => {
            Loc::Mem(408 + (r - xr::X87_ST0 as i32) * 8)
        }
        xr::X87_TOP => Loc::Mem(472),
        xr::X87_SW => Loc::Mem(480),
        _ if (xr::YMMH0..xr::YMMH0 + 32).contains(&reg) => Loc::Mem(488 + (r - xr::YMMH0 as i32) * 8),
        xr::FS_BASE => Loc::Seg(0),
        xr::GS_BASE => Loc::Seg(1),
        _ => Loc::Mem(r * 8), // unreachable for x86-64 IR
    }
}

/// The mask the C backend applies when writing `reg` (Native only).
fn write_mask(mode: Mode, reg: u8) -> Option<u64> {
    if mode == Mode::Oracle {
        return None;
    }
    if xr::flag_bit(reg).is_some() {
        return Some(1);
    }
    match reg {
        xr::X87_TOP => Some(7),
        xr::X87_SW => Some(0x4700),
        xr::MXCSR => Some(0xffff_ffff),
        _ => None,
    }
}

/// Size in bytes of `GuestRegsX64` as laid out by `recomp_rt.h`.
pub const X64_REGS_SIZE: usize = 488 + 256;

/// Translates IR functions into a Cranelift module. Helper declarations are cached.
pub struct Translator {
    pub opts: Options,
    fbctx: FunctionBuilderContext,
    ids: HashMap<String, FuncId>,
    /// Oracle mode: the (op, type) of each helper-lowered Fp op, indexed by the id passed to
    /// the `t_fp` hook.
    pub fp_table: Vec<(FpOp, FTy)>,
    fp_ids: HashMap<(FpOp, FTy), u32>,
    /// Native mode: guest entries that have a lifted function `f_<addr>` (direct calls).
    pub lifted: HashSet<u64>,
    pub call_conv: CallConv,
    /// Linkage of imported symbols: `Import` (JIT, any distance) or `Hidden` (same image:
    /// direct rel32 calls).
    pub import_linkage: Linkage,
}

struct Hk {
    name: &'static str,
    params: &'static [Type],
    ret: Option<Type>,
}

macro_rules! hk {
    ($n:literal, [$($p:expr),*], $r:expr) => {
        Hk { name: $n, params: &[$($p),*], ret: $r }
    };
}

impl Translator {
    pub fn new(opts: Options, call_conv: CallConv) -> Self {
        Translator {
            opts,
            fbctx: FunctionBuilderContext::new(),
            ids: HashMap::new(),
            fp_table: Vec::new(),
            fp_ids: HashMap::new(),
            lifted: HashSet::new(),
            call_conv,
            import_linkage: Linkage::Import,
        }
    }

    /// `void (*)(regs, mem)`
    pub fn fn_sig(&self) -> Signature {
        let mut s = Signature::new(self.call_conv);
        s.params.push(AbiParam::new(I64));
        s.params.push(AbiParam::new(I64));
        s
    }

    fn declare<M: Module>(&mut self, m: &mut M, name: &str, params: &[Type], ret: Option<Type>) -> FuncId {
        if let Some(id) = self.ids.get(name) {
            return *id;
        }
        let mut s = Signature::new(self.call_conv);
        s.params.extend(params.iter().map(|t| AbiParam::new(*t)));
        s.returns.extend(ret.map(AbiParam::new));
        let id = m
            .declare_function(name, self.import_linkage, &s)
            .expect("declare import");
        self.ids.insert(name.to_string(), id);
        id
    }

    /// Build `f` into `ctx.func` (not compiled yet). Returns the counts.
    pub fn build<M: Module>(&mut self, m: &mut M, f: &Func, ctx: &mut Context) -> Result<FnStats, Unsupported> {
        check(f, self.opts.mode)?;
        ctx.clear();
        ctx.func.signature = self.fn_sig();
        ctx.func.name = UserFuncName::user(0, 0);
        let mut fbctx = std::mem::take(&mut self.fbctx);
        let r = self.build_inner(m, f, &mut ctx.func, &mut fbctx);
        self.fbctx = fbctx;
        r
    }

    fn build_inner<M: Module>(
        &mut self,
        m: &mut M,
        f: &Func,
        func: &mut Function,
        fbctx: &mut FunctionBuilderContext,
    ) -> Result<FnStats, Unsupported> {
        let mode = self.opts.mode;
        let mut st = FnStats::default();
        let mut b = FunctionBuilder::new(func, fbctx);
        let entry = b.create_block();
        b.append_block_params_for_function_params(entry);
        let blocks: BTreeMap<BlockId, cranelift_codegen::ir::Block> =
            f.blocks.keys().map(|k| (*k, b.create_block())).collect();
        b.switch_to_block(entry);
        let rp = b.block_params(entry)[0];
        let mp = b.block_params(entry)[1];
        let rf = MemFlagsData::trusted();
        let gf = MemFlagsData::new();

        // Helper references (declared lazily, per function).
        let mut refs: HashMap<String, cranelift_codegen::ir::FuncRef> = HashMap::new();
        macro_rules! fref {
            ($h:expr) => {{
                let h: Hk = $h;
                match refs.get(h.name) {
                    Some(r) => *r,
                    None => {
                        let id = self.declare(m, h.name, h.params, h.ret);
                        let r = m.declare_func_in_func(id, b.func);
                        refs.insert(h.name.to_string(), r);
                        r
                    }
                }
            }};
        }

        // Registers used, and promotion variables.
        let mut used: BTreeSet<u8> = BTreeSet::new();
        let mut written: BTreeSet<u8> = BTreeSet::new();
        for blk in f.blocks.values() {
            for i in &blk.insts {
                match i.op {
                    Op::ReadReg { reg, .. } => {
                        used.insert(reg);
                    }
                    Op::WriteReg { reg, .. } => {
                        used.insert(reg);
                        written.insert(reg);
                    }
                    _ => {}
                }
            }
        }
        let mut vars: BTreeMap<u8, Variable> = BTreeMap::new();
        if self.opts.promote {
            for &reg in &used {
                if !matches!(loc(mode, reg), Loc::Seg(_)) {
                    vars.insert(reg, b.declare_var(I64));
                }
            }
        }

        // Raw register file access.
        let load_reg = |b: &mut FunctionBuilder, reg: u8, seg: &mut dyn FnMut(&mut FunctionBuilder, i32) -> Value| -> Value {
            match loc(mode, reg) {
                Loc::Mem(o) => b.ins().load(I64, rf, rp, o),
                Loc::Flag(bit) => {
                    let x = b.ins().load(I64, rf, rp, RFLAGS_OFF);
                    let x = b.ins().ushr_imm_s(x, bit as i64);
                    b.ins().band_imm_s(x, 1)
                }
                Loc::Seg(s) => seg(b, s),
            }
        };
        let store_reg = |b: &mut FunctionBuilder, reg: u8, v: Value| match loc(mode, reg) {
            Loc::Mem(o) => {
                b.ins().store(rf, v, rp, o);
            }
            Loc::Flag(bit) => {
                let x = b.ins().load(I64, rf, rp, RFLAGS_OFF);
                let x = b.ins().band_imm_s(x, !(1i64 << bit));
                let y = b.ins().ishl_imm_s(v, bit as i64);
                let x = b.ins().bor(x, y);
                b.ins().store(rf, x, rp, RFLAGS_OFF);
            }
            Loc::Seg(_) => unreachable!("checked"),
        };

        let seg_hook = |b: &mut FunctionBuilder, s: i32, fr: cranelift_codegen::ir::FuncRef| -> Value {
            let sv = b.ins().iconst(I32, s as i64);
            let c = b.ins().call(fr, &[rp, sv]);
            b.inst_results(c)[0]
        };
        let seg_ref = if mode == Mode::Native
            && (used.contains(&xr::FS_BASE) || used.contains(&xr::GS_BASE))
        {
            Some(fref!(hk!("rf_seg_base", [I64, I32], Some(I64))))
        } else {
            None
        };
        let mut seg = |b: &mut FunctionBuilder, s: i32| seg_hook(b, s, seg_ref.expect("seg ref"));

        // Promotion plan: which registers each flush must store (maybe dirty) and each reload
        // must load (live afterwards). See `promo_plan`.
        let pmask: u128 = vars.keys().fold(0, |m, &r| m | 1u128 << r);
        let plan = promo_plan(f, pmask);
        let mut pf: u128;
        let mut pr: u128;
        macro_rules! flush {
            () => {{
                let mut flags: Vec<(u32, Value)> = vec![];
                for (&reg, &v) in &vars {
                    if pf >> reg & 1 == 1 {
                        let x = b.use_var(v);
                        match loc(mode, reg) {
                            Loc::Flag(bit) => flags.push((bit, x)),
                            _ => store_reg(&mut b, reg, x),
                        }
                    }
                }
                if !flags.is_empty() {
                    let mk: u64 = flags.iter().fold(0, |m, f| m | 1u64 << f.0);
                    let mut x = b.ins().load(I64, rf, rp, RFLAGS_OFF);
                    x = b.ins().band_imm_s(x, !mk as i64);
                    for (bit, v) in flags {
                        let y = b.ins().ishl_imm_s(v, bit as i64);
                        x = b.ins().bor(x, y);
                    }
                    b.ins().store(rf, x, rp, RFLAGS_OFF);
                }
            }};
        }
        macro_rules! reload {
            () => {{
                let mut fl: Option<Value> = None;
                for (&reg, &v) in &vars {
                    if pr >> reg & 1 == 1 {
                        let x = match loc(mode, reg) {
                            Loc::Flag(bit) => {
                                let w = match fl {
                                    Some(w) => w,
                                    None => {
                                        let w = b.ins().load(I64, rf, rp, RFLAGS_OFF);
                                        fl = Some(w);
                                        w
                                    }
                                };
                                let x = b.ins().ushr_imm_s(w, bit as i64);
                                b.ins().band_imm_s(x, 1)
                            }
                            _ => load_reg(&mut b, reg, &mut seg),
                        };
                        b.def_var(v, x);
                    }
                }
            }};
        }

        // Entry: guest memory delta and promoted registers.
        let delta = if mode == Mode::Native {
            let base = b.ins().load(I64, rf, mp, 0);
            let gb = b.ins().load(I64, rf, mp, 8);
            Some(b.ins().isub(base, gb))
        } else {
            None
        };
        let chk = if mode == Mode::Native && self.opts.checked_mem {
            let base = b.ins().load(I64, rf, mp, 0);
            let gb = b.ins().load(I64, rf, mp, 8);
            let sz = b.ins().load(I64, rf, mp, 16);
            let lim = b.ins().iadd_imm_s(sz, -64);
            Some((base, gb, lim))
        } else {
            None
        };
        macro_rules! host {
            ($a:expr) => {{
                let a: Value = $a;
                match chk {
                    None => b.ins().iadd(a, delta.expect("delta")),
                    Some((base, gb, lim)) => {
                        let o = b.ins().isub(a, gb);
                        let hv = b.ins().iadd(base, o);
                        let bad = b.ins().icmp(IntCC::UnsignedGreaterThan, o, lim);
                        let cold = b.create_block();
                        let cont = b.create_block();
                        b.append_block_param(cont, I64);
                        b.ins().brif(bad, cold, &[], cont, &[hv.into()]);
                        b.switch_to_block(cold);
                        b.set_cold_block(cold);
                        let fr = fref!(hk!("rf_oob_abort", [], None));
                        b.ins().call(fr, &[]);
                        b.ins().jump(cont, &[base.into()]);
                        b.switch_to_block(cont);
                        b.block_params(cont)[0]
                    }
                }
            }};
        }
        pr = plan.entry;
        reload!();
        b.ins().jump(blocks[&f.entry], &[]);

        let mut temps: Vec<Option<Value>> = vec![None; f.next_temp as usize];
        for (id, blk) in &f.blocks {
            b.switch_to_block(blocks[id]);
            macro_rules! v {
                ($x:expr) => {
                    match $x {
                        Val::C(c) => b.ins().iconst(I64, c as i64),
                        Val::T(t) => temps[t as usize].expect("temp defined before use"),
                    }
                };
            }
            // Call `target` (an address value or constant) the way a Call op does.
            macro_rules! do_call {
                ($tv:expr, $direct:expr, $dispatch:expr) => {{
                    let tv: Value = $tv;
                    let direct: Option<u64> = $direct;
                    flush!();
                    st.hooks += 1;
                    match mode {
                        Mode::Oracle => {
                            let fr = if $dispatch {
                                fref!(hk!("t_dispatch", [I64, I64, I64], None))
                            } else {
                                fref!(hk!("t_call", [I64, I64, I64], None))
                            };
                            b.ins().call(fr, &[rp, mp, tv]);
                        }
                        Mode::Native => match direct {
                            Some(a) if self.lifted.contains(&a) => {
                                let name = format!("f_{a:x}");
                                let fr = match refs.get(&name) {
                                    Some(r) => *r,
                                    None => {
                                        let sig = self.fn_sig();
                                        let id = match self.ids.get(&name) {
                                            Some(id) => *id,
                                            None => {
                                                let id = m
                                                    .declare_function(&name, self.import_linkage, &sig)
                                                    .expect("declare f_");
                                                self.ids.insert(name.clone(), id);
                                                id
                                            }
                                        };
                                        let r = m.declare_func_in_func(id, b.func);
                                        refs.insert(name, r);
                                        r
                                    }
                                };
                                b.ins().call(fr, &[rp, mp]);
                            }
                            Some(_) => {
                                let fr = fref!(hk!("rf_dispatch", [I64, I64, I64], None));
                                b.ins().call(fr, &[rp, mp, tv]);
                            }
                            None => {
                                // rf_lookup(target) ? fn(r, m) : rf_dispatch(r, m, target)
                                let lk = fref!(hk!("rf_lookup", [I64], Some(I64)));
                                let c = b.ins().call(lk, &[tv]);
                                let fp = b.inst_results(c)[0];
                                let bc = b.create_block();
                                let bd = b.create_block();
                                let bj = b.create_block();
                                b.ins().brif(fp, bc, &[], bd, &[]);
                                b.switch_to_block(bc);
                                let sig = self.fn_sig();
                                let sr = b.import_signature(sig);
                                b.ins().call_indirect(sr, fp, &[rp, mp]);
                                b.ins().jump(bj, &[]);
                                b.switch_to_block(bd);
                                let fr = fref!(hk!("rf_dispatch", [I64, I64, I64], None));
                                b.ins().call(fr, &[rp, mp, tv]);
                                b.ins().jump(bj, &[]);
                                b.switch_to_block(bj);
                            }
                        },
                    }
                }};
            }
            for (ii, inst) in blk.insts.iter().enumerate() {
                st.ops += 1;
                pf = plan.flush.get(&(*id, ii)).copied().unwrap_or(0);
                pr = plan.reload.get(&(*id, ii)).copied().unwrap_or(0);
                match inst.op {
                    Op::ReadReg { dst, reg } => {
                        let x = match vars.get(&reg) {
                            Some(&var) => b.use_var(var),
                            None => load_reg(&mut b, reg, &mut seg),
                        };
                        temps[dst as usize] = Some(x);
                    }
                    Op::WriteReg { reg, v } => {
                        let mut x = v!(v);
                        if let Some(mk) = write_mask(mode, reg) {
                            x = b.ins().band_imm_s(x, mk as i64);
                        }
                        match vars.get(&reg) {
                            Some(&var) => b.def_var(var, x),
                            None => store_reg(&mut b, reg, x),
                        }
                    }
                    Op::Bin { dst, op, w, a, b: bb } => {
                        let (x, y) = (v!(a), v!(bb));
                        temps[dst as usize] = Some(bin(&mut b, op, w, x, y));
                    }
                    Op::Un { dst, op, w, a } => {
                        let x = v!(a);
                        temps[dst as usize] = Some(un(&mut b, op, w, x));
                    }
                    Op::Ext { dst, a, bits, signed } => {
                        let x = v!(a);
                        temps[dst as usize] = Some(ext(&mut b, x, bits, signed));
                    }
                    Op::Cmp { dst, op, w, a, b: bb } => {
                        let (mut x, mut y) = (v!(a), v!(bb));
                        if w == W::W32 {
                            x = b.ins().ireduce(I32, x);
                            y = b.ins().ireduce(I32, y);
                        }
                        let c = b.ins().icmp(intcc(op), x, y);
                        temps[dst as usize] = Some(b.ins().uextend(I64, c));
                    }
                    Op::Select { dst, c, a, b: bb } => {
                        let (c, x, y) = (v!(c), v!(a), v!(bb));
                        temps[dst as usize] = Some(b.ins().select(c, x, y));
                    }
                    Op::Load { dst, addr, size, signed } => {
                        let a = v!(addr);
                        let raw = match mode {
                            Mode::Native => {
                                let h = host!(a);
                                let ty = int_ty(size);
                                let x = b.ins().load(ty, gf, h, 0);
                                if ty == I64 {
                                    x
                                } else if signed {
                                    b.ins().sextend(I64, x)
                                } else {
                                    b.ins().uextend(I64, x)
                                }
                            }
                            Mode::Oracle => {
                                let fr = fref!(hk!("t_ld", [I64, I64, I32], Some(I64)));
                                let sz = b.ins().iconst(I32, size as i64);
                                let c = b.ins().call(fr, &[mp, a, sz]);
                                let x = b.inst_results(c)[0];
                                if signed {
                                    ext(&mut b, x, size * 8, true)
                                } else {
                                    x
                                }
                            }
                        };
                        temps[dst as usize] = Some(raw);
                    }
                    Op::Store { addr, v, size } => {
                        let (a, x) = (v!(addr), v!(v));
                        match mode {
                            Mode::Native => {
                                let h = host!(a);
                                let ty = int_ty(size);
                                let x = if ty == I64 { x } else { b.ins().ireduce(ty, x) };
                                b.ins().store(gf, x, h, 0);
                            }
                            Mode::Oracle => {
                                let fr = fref!(hk!("t_st", [I64, I64, I64, I32], None));
                                let sz = b.ins().iconst(I32, size as i64);
                                b.ins().call(fr, &[mp, a, x, sz]);
                            }
                        }
                    }
                    Op::Call { target } => {
                        let (tv, direct) = match target {
                            CallTarget::Direct(a) => (b.ins().iconst(I64, a as i64), Some(a)),
                            CallTarget::Indirect(x) => (v!(x), None),
                        };
                        do_call!(tv, direct, false);
                        reload!();
                    }
                    Op::Unhandled { addr, word } => {
                        flush!();
                        st.hooks += 1;
                        match mode {
                            Mode::Oracle => {
                                let fr = fref!(hk!("t_unhandled", [I64, I64, I64, I32], None));
                                let a = b.ins().iconst(I64, addr as i64);
                                let w = b.ins().iconst(I32, word as i64);
                                b.ins().call(fr, &[rp, mp, a, w]);
                            }
                            Mode::Native => {
                                let a = b.ins().iconst(I64, addr as i64);
                                b.ins().store(rf, a, rp, 128);
                                if word == xr::CPUID_WORD {
                                    let fr = fref!(hk!("rf_cpuid", [I64], None));
                                    b.ins().call(fr, &[rp]);
                                } else if word == xr::RDTSC_WORD {
                                    let fr = fref!(hk!("rf_rdtsc", [I64], None));
                                    b.ins().call(fr, &[rp]);
                                } else if word == xr::XGETBV_WORD {
                                    let fr = fref!(hk!("rf_xgetbv", [I64], None));
                                    b.ins().call(fr, &[rp]);
                                } else if word == xr::SYSCALL_WORD {
                                    let fr = fref!(hk!("rf_syscall", [I64], None));
                                    b.ins().call(fr, &[rp]);
                                } else if word & 0xffff == xr::RAND_WORD {
                                    let fr = fref!(hk!("rfc_rdrand", [I64, I32, I32, I32], None));
                                    let reg = b.ins().iconst(I32, (word >> 24) as i64);
                                    let bits = b.ins().iconst(I32, (16u32 << (word >> 16 & 3)) as i64);
                                    let sd = b.ins().iconst(I32, (word >> 18 & 1) as i64);
                                    b.ins().call(fr, &[rp, reg, bits, sd]);
                                } else {
                                    let fr = fref!(hk!("rf_unhandled", [I64, I64, I64, I32], None));
                                    let w = b.ins().iconst(I32, word as i64);
                                    b.ins().call(fr, &[rp, mp, a, w]);
                                }
                            }
                        }
                        reload!();
                    }
                    Op::Fp { dst, op, ty, a, b: bb, c } => {
                        let (x, y, z) = (v!(a), v!(bb), v!(c));
                        let r = if self.opts.native_fp && fp_native_op(op, ty) {
                            st.fp_native += 1;
                            let r = fp_native(&mut b, op, ty, x, y);
                            if self.opts.oracle_nan && mode == Mode::Native {
                                let both = both_nan(&mut b, ty, x, y);
                                let cold = b.create_block();
                                let cont = b.create_block();
                                b.append_block_param(cont, I64);
                                b.ins().brif(both, cold, &[], cont, &[r.into()]);
                                b.switch_to_block(cold);
                                b.set_cold_block(cold);
                                let fr = match ty {
                                    FTy::S => fref!(hk!("rfc_fpop_s", [I32, I64, I64, I64], Some(I64))),
                                    _ => fref!(hk!("rfc_fpop_d", [I32, I64, I64, I64], Some(I64))),
                                };
                                let code = b.ins().iconst(I32, op.code() as i64);
                                let cl = b.ins().call(fr, &[code, x, y, z]);
                                let h = b.inst_results(cl)[0];
                                b.ins().jump(cont, &[h.into()]);
                                b.switch_to_block(cont);
                                b.block_params(cont)[0]
                            } else {
                                r
                            }
                        } else {
                            st.fp_helper += 1;
                            match mode {
                                Mode::Oracle => {
                                    let id = match self.fp_ids.get(&(op, ty)) {
                                        Some(i) => *i,
                                        None => {
                                            let i = self.fp_table.len() as u32;
                                            self.fp_table.push((op, ty));
                                            self.fp_ids.insert((op, ty), i);
                                            i
                                        }
                                    };
                                    let fr = fref!(hk!("t_fp", [I64, I32, I64, I64, I64], Some(I64)));
                                    let idv = b.ins().iconst(I32, id as i64);
                                    let cl = b.ins().call(fr, &[mp, idv, x, y, z]);
                                    b.inst_results(cl)[0]
                                }
                                Mode::Native => {
                                    let fr = match ty {
                                        FTy::S => fref!(hk!("rfc_fpop_s", [I32, I64, I64, I64], Some(I64))),
                                        FTy::D => fref!(hk!("rfc_fpop_d", [I32, I64, I64, I64], Some(I64))),
                                        FTy::S2 => fref!(hk!("rfc_fpop_s2", [I32, I64, I64, I64], Some(I64))),
                                    };
                                    let code = b.ins().iconst(I32, op.code() as i64);
                                    let cl = b.ins().call(fr, &[code, x, y, z]);
                                    b.inst_results(cl)[0]
                                }
                            }
                        };
                        temps[dst as usize] = Some(r);
                    }
                    Op::SetFlags { .. } | Op::ReadFlag { .. } | Op::FlagOf { .. } => {
                        unreachable!("checked")
                    }
                }
            }
            pf = plan.term_flush.get(id).copied().unwrap_or(0);
            match &blk.term {
                Term::Jump(t) => {
                    b.ins().jump(blocks[t], &[]);
                }
                Term::Br { c, t, f: fl } => {
                    let c = v!(*c);
                    b.ins().brif(c, blocks[t], &[], blocks[fl], &[]);
                }
                Term::Switch { v, cases } => {
                    let x = v!(*v);
                    let dflt = b.create_block();
                    let mut sw = Switch::new();
                    let mut seen = HashSet::new();
                    for (a, t) in cases {
                        if seen.insert(*a) {
                            sw.set_entry(*a as u128, blocks[t]);
                        }
                    }
                    sw.emit(&mut b, x, dflt);
                    b.switch_to_block(dflt);
                    do_call!(x, Some(u64::MAX), true);
                    b.ins().return_(&[]);
                }
                Term::Return => {
                    flush!();
                    b.ins().return_(&[]);
                }
                Term::Dispatch(v) => {
                    let x = v!(*v);
                    do_call!(x, Some(u64::MAX), true);
                    b.ins().return_(&[]);
                }
                Term::TailCall(a) => {
                    let x = b.ins().iconst(I64, *a as i64);
                    do_call!(x, Some(*a), true);
                    b.ins().return_(&[]);
                }
            }
        }
        b.seal_all_blocks();
        b.finalize(m.target_config());
        Ok(st)
    }
}

fn int_ty(size: u8) -> Type {
    match size {
        1 => I8,
        2 => I16,
        4 => I32,
        _ => I64,
    }
}

fn intcc(op: CmpOp) -> IntCC {
    match op {
        CmpOp::Eq => IntCC::Equal,
        CmpOp::Ne => IntCC::NotEqual,
        CmpOp::Ult => IntCC::UnsignedLessThan,
        CmpOp::Ule => IntCC::UnsignedLessThanOrEqual,
        CmpOp::Ugt => IntCC::UnsignedGreaterThan,
        CmpOp::Uge => IntCC::UnsignedGreaterThanOrEqual,
        CmpOp::Slt => IntCC::SignedLessThan,
        CmpOp::Sle => IntCC::SignedLessThanOrEqual,
        CmpOp::Sgt => IntCC::SignedGreaterThan,
        CmpOp::Sge => IntCC::SignedGreaterThanOrEqual,
    }
}

fn bin(b: &mut FunctionBuilder, op: BinOp, w: W, x: Value, y: Value) -> Value {
    let ty = if w == W::W32 { I32 } else { I64 };
    let (x, y) = if w == W::W32 {
        (b.ins().ireduce(I32, x), b.ins().ireduce(I32, y))
    } else {
        (x, y)
    };
    let r = match op {
        BinOp::Add => b.ins().iadd(x, y),
        BinOp::Sub => b.ins().isub(x, y),
        BinOp::And => b.ins().band(x, y),
        BinOp::Or => b.ins().bor(x, y),
        BinOp::Xor => b.ins().bxor(x, y),
        BinOp::Shl => b.ins().ishl(x, y),
        BinOp::Lshr => b.ins().ushr(x, y),
        BinOp::Ashr => b.ins().sshr(x, y),
        BinOp::Ror => b.ins().rotr(x, y),
        BinOp::Mul => b.ins().imul(x, y),
        BinOp::UMulH => b.ins().umulhi(x, y),
        BinOp::SMulH => b.ins().smulhi(x, y),
        BinOp::UDiv => {
            let z = b.ins().icmp_imm_s(IntCC::Equal, y, 0);
            let one = b.ins().iconst(ty, 1);
            let ys = b.ins().select(z, one, y);
            let q = b.ins().udiv(x, ys);
            let zero = b.ins().iconst(ty, 0);
            b.ins().select(z, zero, q)
        }
        BinOp::SDiv => {
            // b == 0 -> 0; b == -1 -> wrapping negation (MIN / -1 == MIN); else sdiv.
            let z = b.ins().icmp_imm_s(IntCC::Equal, y, 0);
            let m1 = b.ins().icmp_imm_s(IntCC::Equal, y, -1);
            let bad = b.ins().bor(z, m1);
            let one = b.ins().iconst(ty, 1);
            let ys = b.ins().select(bad, one, y);
            let q = b.ins().sdiv(x, ys);
            let n = b.ins().ineg(x);
            let q = b.ins().select(m1, n, q);
            let zero = b.ins().iconst(ty, 0);
            b.ins().select(z, zero, q)
        }
    };
    if w == W::W32 {
        b.ins().uextend(I64, r)
    } else {
        r
    }
}

fn un(b: &mut FunctionBuilder, op: UnOp, w: W, x: Value) -> Value {
    let m = w.mask() as i64;
    let sub = 64 - w.bits() as i64;
    match op {
        UnOp::Not => {
            let r = b.ins().bnot(x);
            mask(b, r, w)
        }
        UnOp::Neg => {
            let r = b.ins().ineg(x);
            mask(b, r, w)
        }
        UnOp::Clz => {
            let y = mask(b, x, w);
            let c = b.ins().clz(y);
            b.ins().iadd_imm_s(c, -sub)
        }
        UnOp::Cls => {
            let s = b.ins().ishl_imm_s(x, 1);
            let y = b.ins().bxor(x, s);
            let y = if w == W::W32 { b.ins().band_imm_s(y, m) } else { y };
            let y = b.ins().bor_imm_s(y, 1);
            let c = b.ins().clz(y);
            b.ins().iadd_imm_s(c, -sub)
        }
        UnOp::Rbit => {
            let r = b.ins().bitrev(x);
            if w == W::W32 {
                b.ins().ushr_imm_s(r, 32)
            } else {
                r
            }
        }
        UnOp::Rev | UnOp::Rev32 if w == W::W32 => {
            let r = b.ins().bswap(x);
            b.ins().ushr_imm_s(r, 32)
        }
        UnOp::Rev => b.ins().bswap(x),
        UnOp::Rev32 => {
            let r = b.ins().bswap(x);
            b.ins().rotl_imm_s(r, 32)
        }
        UnOp::Rev16 => {
            let k = 0x00ff_00ff_00ff_00ffu64 as i64;
            let h = b.ins().ushr_imm_s(x, 8);
            let h = b.ins().band_imm_s(h, k);
            let l = b.ins().band_imm_s(x, k);
            let l = b.ins().ishl_imm_s(l, 8);
            let r = b.ins().bor(h, l);
            mask(b, r, w)
        }
    }
}

fn mask(b: &mut FunctionBuilder, x: Value, w: W) -> Value {
    match w {
        W::W64 => x,
        W::W32 => b.ins().band_imm_s(x, 0xffff_ffff),
    }
}

fn ext(b: &mut FunctionBuilder, x: Value, bits: u8, signed: bool) -> Value {
    match (bits, signed) {
        (64.., _) => x,
        (8 | 16 | 32, _) => {
            let t = int_ty(bits / 8);
            let r = b.ins().ireduce(t, x);
            if signed {
                b.ins().sextend(I64, r)
            } else {
                b.ins().uextend(I64, r)
            }
        }
        (_, false) => b.ins().band_imm_s(x, ((1u64 << bits) - 1) as i64),
        (_, true) => {
            let s = 64 - bits as i64;
            let y = b.ins().ishl_imm_s(x, s);
            b.ins().sshr_imm_s(y, s)
        }
    }
}

/// 1 when both scalar operands (low 32 or 64 bits) are NaN.
fn both_nan(b: &mut FunctionBuilder, ty: FTy, x: Value, y: Value) -> Value {
    let (ity, fty) = match ty {
        FTy::S => (I32, F32),
        _ => (I64, F64),
    };
    let mut nan = |v: Value| {
        let v = if ity == I32 { b.ins().ireduce(I32, v) } else { v };
        let f = b.ins().bitcast(fty, MemFlagsData::new(), v);
        b.ins().fcmp(FloatCC::Unordered, f, f)
    };
    let (nx, ny) = (nan(x), nan(y));
    b.ins().band(nx, ny)
}

fn fp_native(b: &mut FunctionBuilder, op: FpOp, ty: FTy, x: Value, y: Value) -> Value {
    let (ity, fty) = match ty {
        FTy::S => (I32, F32),
        _ => (I64, F64),
    };
    let (x, y) = if ity == I32 {
        (b.ins().ireduce(I32, x), b.ins().ireduce(I32, y))
    } else {
        (x, y)
    };
    let fx = b.ins().bitcast(fty, MemFlagsData::new(), x);
    let fy = b.ins().bitcast(fty, MemFlagsData::new(), y);
    let r = match op {
        FpOp::XAdd => b.ins().fadd(fx, fy),
        FpOp::XSub => b.ins().fsub(fx, fy),
        FpOp::XMul => b.ins().fmul(fx, fy),
        FpOp::XDiv => b.ins().fdiv(fx, fy),
        _ => unreachable!("fp_native_op"),
    };
    let r = b.ins().bitcast(ity, MemFlagsData::new(), r);
    if ity == I32 {
        b.ins().uextend(I64, r)
    } else {
        r
    }
}

/// Register-promotion plan of one function (bit sets over IR register numbers).
#[derive(Default, Debug)]
pub struct PromoPlan {
    /// Registers to load at entry (live there).
    pub entry: u128,
    /// (block, op index) of a Call/Unhandled: registers to store before it (maybe dirty).
    pub flush: HashMap<(BlockId, usize), u128>,
    /// (block, op index) of a Call/Unhandled: registers to load after it (live afterwards).
    pub reload: HashMap<(BlockId, usize), u128>,
    /// Block terminator that leaves the function (Return, Dispatch, TailCall, Switch default):
    /// registers to store first.
    pub term_flush: HashMap<BlockId, u128>,
}

fn leaves(t: &Term) -> bool {
    matches!(t, Term::Return | Term::Dispatch(_) | Term::TailCall(_) | Term::Switch { .. })
}

/// Forward "maybe dirty" (written since the last flush or reload) and backward liveness of the
/// promoted variables, where every flush uses its dirty set and every reload defines all.
pub fn promo_plan(f: &Func, promoted: u128) -> PromoPlan {
    let bit = |r: u8| (1u128 << r) & promoted;
    let mut p = PromoPlan::default();
    // Forward: dirty-in per block.
    let mut din: BTreeMap<BlockId, u128> = f.blocks.keys().map(|k| (*k, 0)).collect();
    loop {
        let mut changed = false;
        for (id, b) in &f.blocks {
            let mut d = din[id];
            for (i, inst) in b.insts.iter().enumerate() {
                match inst.op {
                    Op::WriteReg { reg, .. } => d |= bit(reg),
                    Op::Call { .. } | Op::Unhandled { .. } => {
                        p.flush.insert((*id, i), d);
                        d = 0;
                    }
                    _ => {}
                }
            }
            if leaves(&b.term) {
                p.term_flush.insert(*id, d);
            }
            for s in b.term.succs() {
                let e = din.get_mut(&s).expect("successor block");
                if *e | d != *e {
                    *e |= d;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    // Backward: live-in per block.
    let mut lin: BTreeMap<BlockId, u128> = f.blocks.keys().map(|k| (*k, 0)).collect();
    loop {
        let mut changed = false;
        for (id, b) in f.blocks.iter().rev() {
            let mut live = b.term.succs().iter().fold(0, |l, s| l | lin[s]);
            if leaves(&b.term) {
                live |= p.term_flush[id];
            }
            for (i, inst) in b.insts.iter().enumerate().rev() {
                match inst.op {
                    Op::WriteReg { reg, .. } => live &= !bit(reg),
                    Op::ReadReg { reg, .. } => live |= bit(reg),
                    Op::Call { .. } | Op::Unhandled { .. } => {
                        p.reload.insert((*id, i), live);
                        live = p.flush[&(*id, i)];
                    }
                    _ => {}
                }
            }
            if lin[id] != live {
                lin.insert(*id, live);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    p.entry = lin[&f.entry];
    p
}

/// Target CPU level for generated code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    /// Whatever this host has (cranelift-native detection).
    Native,
    /// x86-64-v2: SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B.
    V2,
    /// x86-64-v3: v2 plus AVX, AVX2, BMI1, BMI2, FMA, LZCNT.
    V3,
}

impl std::str::FromStr for Cpu {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "native" => Ok(Cpu::Native),
            "x86-64-v2" | "v2" => Ok(Cpu::V2),
            "x86-64-v3" | "v3" => Ok(Cpu::V3),
            _ => Err(format!("unknown cpu {s} (native, x86-64-v2, x86-64-v3)")),
        }
    }
}

/// An x86-64 Windows ISA for `cpu` (object files for the lifted DLL, and the JIT on this host).
pub fn isa_for(cpu: Cpu, opt: &str) -> OwnedTargetIsa {
    if cpu == Cpu::Native {
        return host_isa(opt, false);
    }
    let mut fb = settings::builder();
    fb.set("opt_level", opt).expect("opt_level");
    fb.set("enable_verifier", "false").expect("verifier");
    fb.set("is_pic", "false").expect("pic");
    fb.set("enable_probestack", "true").expect("probestack");
    fb.set("probestack_strategy", "inline").expect("probestack strategy");
    let mut ib = cranelift_codegen::isa::lookup_by_name("x86_64-pc-windows-gnu").expect("x86-64 isa");
    let mut feats = vec!["has_sse3", "has_ssse3", "has_cmpxchg16b", "has_sse41", "has_sse42", "has_popcnt"];
    if cpu == Cpu::V3 {
        feats.extend(["has_avx", "has_avx2", "has_bmi1", "has_bmi2", "has_fma", "has_lzcnt"]);
    }
    for f in feats {
        ib.enable(f).unwrap_or_else(|e| panic!("{f}: {e:?}"));
    }
    ib.finish(settings::Flags::new(fb)).expect("isa")
}

#[cfg(test)]
mod tests;
