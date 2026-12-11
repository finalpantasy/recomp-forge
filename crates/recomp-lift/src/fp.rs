//! Floating-point semantics on bit patterns, written from the Arm ARM pseudocode
//! (FPAdd/FPMul/FPMulAdd/FPMax/FPMin/FPMaxNum/FPMinNum/FPSqrt/FPCompare/FPConvert/FPToFixed/
//! FixedToFP/FPRecipEstimate/FPRSqrtEstimate/FPRecipStepFused/FPRSqrtStepFused).
//!
//! Model: FPCR = 0 (round to nearest even, no flush-to-zero, no default-NaN mode), which is the
//! reset value Unicorn uses and what the tests check. NaN rules follow FPProcessNaNs: the first
//! signaling NaN operand (quieted) wins, else the first quiet NaN; an invalid operation on
//! non-NaN inputs gives the Arm default NaN (positive, quiet, zero payload). FPSR exception
//! flags are not modeled. The interpreter uses this module; the C backend's `rf_fpop*` helpers
//! implement the same rules and the oracle tests compare both against Unicorn.

/// Value layout of an FP operation (inputs and result are 64-bit IR values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FTy {
    /// One f32 in bits 31..0; the result is zero-extended.
    S,
    /// One f64.
    D,
    /// Two f32 lanes (bits 31..0 and 63..32), the op applied lane by lane. A 128-bit `4S`
    /// operation is two `S2` operations, one per 64-bit half; `2D` is two `D` operations.
    S2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FpOp {
    Add,
    Sub,
    Mul,
    Div,
    Max,
    Min,
    MaxNm,
    MinNm,
    /// `a + b * c` with one rounding (FPMulAdd: addend `a`). FMSUB/FNMADD/FNMSUB and FMLS
    /// negate operands (sign bit flip, NaNs included) before this op, as the pseudocode does.
    MulAdd,
    Sqrt,
    RecipEst,
    RSqrtEst,
    /// FRECPS: `2 - a * b`, fused.
    RecipStep,
    /// FRSQRTS: `(3 - a * b) / 2`, fused.
    RSqrtStep,
    /// `S2` input: lane 0 + lane 1 as an `S` result (FADDP scalar/pairwise).
    AddPair,
    /// FCMP/FCMPE: packed NZCV (bits 31..28).
    Cmp,
    /// FCVT between precisions: `ty` is the destination, the source is the other one.
    Cvt,
    /// FCVTZS/FCVTZU: round toward zero, saturating, NaN gives 0. Result zero-extended.
    ToInt {
        bits: u8,
        signed: bool,
    },
    /// SCVTF/UCVTF from the low `bits` of `a`, round to nearest even.
    FromInt {
        bits: u8,
        signed: bool,
    },
    // ---- x86 SSE semantics (Intel SDM vol. 1 4.8.3 and 11.5, vol. 2 per instruction), MXCSR
    // = 0x1F80: round to nearest even, exceptions masked, no FTZ/DAZ. NaN operands: the first
    // operand if it is a NaN, else the second, quieted; an invalid operation on non-NaN inputs
    // gives the x86 default NaN (negative quiet NaN, 0xFFC00000 / 0xFFF8000000000000).
    // `a` is the destination (first) operand, `b` the source.
    XAdd,
    XSub,
    XMul,
    XDiv,
    /// SQRTSS/SQRTSD/SQRTPS/SQRTPD of `a`.
    XSqrt,
    /// RCPSS/RCPPS of `a`. The interpreter and non-x86 hosts give the exactly rounded
    /// `1 / a` (QEMU's model); the C runtime on an x86-64 host uses the host's own RCPSS, so
    /// the recomp returns what the player's CPU returns (the bits differ between vendors).
    XRcp,
    /// RSQRTSS/RSQRTPS of `a`: like [`FpOp::XRcp`], with `1 / sqrt(a)` (two roundings).
    XRsqrt,
    /// MINSS & co: `a < b ? a : b` (so a NaN in either operand, or two zeros, give `b`).
    XMin,
    /// MAXSS & co: `a > b ? a : b`.
    XMax,
    /// COMISS/UCOMISS/COMISD/UCOMISD: ZF << 2 | PF << 1 | CF (unordered = 7).
    XComi,
    /// CMPSS/CMPPS predicate 0..=7 (EQ, LT, LE, UNORD, NEQ, NLT, NLE, ORD): all ones or 0.
    XCmp(u8),
    /// CVT(T)SS2SI/CVT(T)SD2SI/CVT(T)PS2DQ: `trunc` rounds toward zero, else to nearest
    /// even; NaN or out of range gives the integer indefinite (0x80000000 / 1 << 63).
    XToInt {
        bits: u8,
        trunc: bool,
    },
    /// Not floating point: 128-by-64 division for x86 DIV/IDIV r/m64 (`a` = rdx, `b` = rax,
    /// `c` = divisor). `part` 0 = quotient, 1 = remainder, 2 = 1 when the instruction faults
    /// (#DE: divisor 0 or quotient out of range). Type is always `D`.
    Div128 {
        signed: bool,
        part: u8,
    },
    /// x87 FPREM on f64 operands `a` (dividend) and `b`: part 0 is the partial remainder `fmod(a, b)`
    /// (NaN gives the x87 real indefinite), part 1 the low three bits of the truncated quotient
    /// (C0 = Q2, C3 = Q1, C1 = Q0). Quotients of 2^64 and above give 0 (the hardware stops at an
    /// exponent difference of 63 and reports C2).
    Fprem {
        part: u8,
    },
}

impl FpOp {
    /// Numeric code shared with the C helpers in `recomp_rt.h`.
    pub fn code(self) -> u32 {
        match self {
            FpOp::Add => 0,
            FpOp::Sub => 1,
            FpOp::Mul => 2,
            FpOp::Div => 3,
            FpOp::Max => 4,
            FpOp::Min => 5,
            FpOp::MaxNm => 6,
            FpOp::MinNm => 7,
            FpOp::MulAdd => 8,
            FpOp::Sqrt => 9,
            FpOp::RecipEst => 10,
            FpOp::RSqrtEst => 11,
            FpOp::RecipStep => 12,
            FpOp::RSqrtStep => 13,
            FpOp::AddPair => 14,
            FpOp::Cmp => 15,
            FpOp::Cvt => 16,
            FpOp::ToInt { bits, signed } => 20 + signed as u32 + 2 * (bits == 64) as u32,
            FpOp::FromInt { bits, signed } => 24 + signed as u32 + 2 * (bits == 64) as u32,
            FpOp::XAdd => 30,
            FpOp::XSub => 31,
            FpOp::XMul => 32,
            FpOp::XDiv => 33,
            FpOp::XSqrt => 34,
            FpOp::XMin => 35,
            FpOp::XMax => 36,
            FpOp::XComi => 37,
            FpOp::XCmp(p) => 40 + (p & 7) as u32,
            FpOp::XRcp => 52,
            FpOp::XRsqrt => 53,
            FpOp::XToInt { bits, trunc } => 48 + trunc as u32 + 2 * (bits == 64) as u32,
            FpOp::Div128 { signed, part } => 60 + signed as u32 + 2 * part as u32,
            FpOp::Fprem { part } => 70 + (part & 1) as u32,
        }
    }
}

const M52: u64 = (1 << 52) - 1;

/// RecipEstimate(): 9-bit input 256..511, result 256..511.
pub fn recip_estimate(a: u64) -> u64 {
    let a = a * 2 + 1;
    let b = (1u64 << 19) / a;
    (b + 1) / 2
}

/// RecipSqrtEstimate(): input 128..511, result 256..511.
pub fn rsqrt_estimate(a: u64) -> u64 {
    let a = if a < 256 {
        a * 2 + 1
    } else {
        ((a >> 1) << 1) * 2 + 2
    };
    // b = largest b with a*(b+1)^2 < 2^28, at least 512; start just below the real root.
    let mut b = ((((1u64 << 28) as f64) / a as f64).sqrt() as u64)
        .saturating_sub(2)
        .max(512);
    while a * (b + 1) * (b + 1) < (1 << 28) {
        b += 1;
    }
    (b + 1) / 2
}

/// The finite, non-zero, in-range part of FPRecipEstimate on a 52-bit fraction.
fn recip_scaled(sign: u64, frac52: u64, exp: i64, is32: bool) -> u64 {
    let (mut fraction, mut exp) = (frac52, exp);
    if exp == 0 {
        if fraction >> 51 & 1 == 0 {
            exp = -1;
            fraction = (fraction << 2) & M52;
        } else {
            fraction = (fraction << 1) & M52;
        }
    }
    let scaled = 256 | (fraction >> 44) & 0xff;
    let mut rexp = if is32 { 253 - exp } else { 2045 - exp };
    let est = recip_estimate(scaled);
    let mut fr = (est & 0xff) << 44;
    if rexp == 0 {
        fr = (1 << 51) | (fr >> 1);
    } else if rexp == -1 {
        fr = (1 << 50) | (fr >> 2);
        rexp = 0;
    }
    if is32 {
        sign << 31 | (rexp as u64 & 0xff) << 23 | fr >> 29
    } else {
        sign << 63 | (rexp as u64 & 0x7ff) << 52 | fr
    }
}

fn rsqrt_scaled(frac52: u64, exp: i64, is32: bool) -> u64 {
    let (mut fraction, mut exp) = (frac52, exp);
    if exp == 0 {
        while fraction >> 51 & 1 == 0 {
            fraction = (fraction << 1) & M52;
            exp -= 1;
        }
        fraction = (fraction << 1) & M52;
    }
    let scaled = if exp & 1 == 0 {
        256 | (fraction >> 44) & 0xff
    } else {
        128 | (fraction >> 45) & 0x7f
    };
    let rexp = if is32 {
        (380 - exp) / 2
    } else {
        (3068 - exp) / 2
    };
    let est = rsqrt_estimate(scaled);
    if is32 {
        (rexp as u64 & 0xff) << 23 | (est & 0xff) << 15
    } else {
        (rexp as u64 & 0x7ff) << 52 | (est & 0xff) << 44
    }
}

macro_rules! fp_width {
    ($name:ident, $f:ty, $u:ty, $bits:expr, $qbit:expr, $dnan:expr, $fbits:expr, $ebits:expr, $tiny:expr) => {
        fn $name(op: FpOp, a: u64, b: u64, c: u64) -> u64 {
            const SIGN: $u = 1 << ($bits - 1);
            const INF: $u = (((1 as $u) << $ebits) - 1) << $fbits;
            let isnan = |x: $u| (x & !SIGN) > INF;
            let issnan = |x: $u| isnan(x) && x & $qbit == 0;
            let nans = |xs: &[$u]| -> Option<$u> {
                xs.iter()
                    .find(|&&x| issnan(x))
                    .map(|&x| x | $qbit)
                    .or_else(|| xs.iter().find(|&&x| isnan(x)).copied())
            };
            let (ua, ub, uc) = (a as $u, b as $u, c as $u);
            let (fa, fb, fc) = (
                <$f>::from_bits(ua),
                <$f>::from_bits(ub),
                <$f>::from_bits(uc),
            );
            let fix = |r: $f| -> u64 {
                let u = r.to_bits();
                (if isnan(u) { $dnan } else { u }) as u64
            };
            let two = |f: &dyn Fn() -> $f| -> u64 {
                match nans(&[ua, ub]) {
                    Some(n) => n as u64,
                    None => fix(f()),
                }
            };
            let inf_zero =
                |x: $f, y: $f| (x.is_infinite() && y == 0.0) || (x == 0.0 && y.is_infinite());
            let exp = ((ua >> $fbits) as u64 & ((1 << $ebits) - 1)) as i64;
            let frac52 = ((ua as u64) & ((1u64 << $fbits) - 1)) << (52 - $fbits);
            let sign = (ua >> ($bits - 1)) as u64;
            match op {
                FpOp::Add => two(&|| fa + fb),
                FpOp::Sub => two(&|| fa - fb),
                FpOp::Mul => two(&|| fa * fb),
                FpOp::Div => two(&|| fa / fb),
                FpOp::Max => two(&|| {
                    if fa == fb {
                        <$f>::from_bits(ua & ub)
                    } else if fa > fb {
                        fa
                    } else {
                        fb
                    }
                }),
                FpOp::Min => two(&|| {
                    if fa == fb {
                        <$f>::from_bits(ua | ub)
                    } else if fa < fb {
                        fa
                    } else {
                        fb
                    }
                }),
                FpOp::MaxNm | FpOp::MinNm => {
                    let q = |x: $u| isnan(x) && !issnan(x);
                    let fill: $u = if op == FpOp::MaxNm { INF | SIGN } else { INF };
                    let x = if q(ua) && !q(ub) { fill } else { ua };
                    let y = if q(ub) && !q(ua) { fill } else { ub };
                    let base = if op == FpOp::MaxNm {
                        FpOp::Max
                    } else {
                        FpOp::Min
                    };
                    $name(base, x as u64, y as u64, 0)
                }
                FpOp::MulAdd => match nans(&[ua, ub, uc]) {
                    Some(_) if isnan(ua) && !issnan(ua) && inf_zero(fb, fc) => $dnan as u64,
                    Some(n) => n as u64,
                    None => fix(fb.mul_add(fc, fa)),
                },
                FpOp::Sqrt => match nans(&[ua]) {
                    Some(n) => n as u64,
                    None => fix(fa.sqrt()),
                },
                FpOp::RecipStep | FpOp::RSqrtStep => {
                    let na = ua ^ SIGN;
                    match nans(&[na, ub]) {
                        Some(n) => n as u64,
                        None if inf_zero(fa, fb) => {
                            (if op == FpOp::RecipStep {
                                (2.0 as $f).to_bits()
                            } else {
                                (1.5 as $f).to_bits()
                            }) as u64
                        }
                        None if op == FpOp::RecipStep => {
                            fix((<$f>::from_bits(na)).mul_add(fb, 2.0))
                        }
                        None => fix(rsqrt_step_round(
                            <$f>::from_bits(na) as f64,
                            fb as f64,
                            $bits == 32,
                        ) as $f),
                    }
                }
                FpOp::RecipEst => {
                    if let Some(n) = nans(&[ua]) {
                        n as u64
                    } else if fa.is_infinite() {
                        (ua & SIGN) as u64
                    } else if fa == 0.0 {
                        ((ua & SIGN) | INF) as u64
                    } else if fa.abs() < <$f>::from_bits($tiny) {
                        ((ua & SIGN) | INF) as u64
                    } else {
                        recip_scaled(sign, frac52, exp, $bits == 32)
                    }
                }
                FpOp::RSqrtEst => {
                    if let Some(n) = nans(&[ua]) {
                        n as u64
                    } else if fa == 0.0 {
                        ((ua & SIGN) | INF) as u64
                    } else if ua & SIGN != 0 {
                        $dnan as u64
                    } else if fa.is_infinite() {
                        0
                    } else {
                        rsqrt_scaled(frac52, exp, $bits == 32)
                    }
                }
                FpOp::XAdd | FpOp::XSub | FpOp::XMul | FpOp::XDiv | FpOp::XSqrt => {
                    const XDNAN: $u = SIGN | $dnan;
                    let unary = op == FpOp::XSqrt;
                    if isnan(ua) {
                        return (ua | $qbit) as u64;
                    }
                    if !unary && isnan(ub) {
                        return (ub | $qbit) as u64;
                    }
                    let r = match op {
                        FpOp::XAdd => fa + fb,
                        FpOp::XSub => fa - fb,
                        FpOp::XMul => fa * fb,
                        FpOp::XDiv => fa / fb,
                        _ => fa.sqrt(),
                    };
                    let u = r.to_bits();
                    (if isnan(u) { XDNAN } else { u }) as u64
                }
                FpOp::XRcp | FpOp::XRsqrt => {
                    let one = (1.0 as $f).to_bits() as u64;
                    let x = if op == FpOp::XRsqrt {
                        $name(FpOp::XSqrt, a, 0, 0)
                    } else {
                        a
                    };
                    $name(FpOp::XDiv, one, x, 0)
                }
                FpOp::XMin => (if fa < fb { ua } else { ub }) as u64,
                FpOp::XMax => (if fa > fb { ua } else { ub }) as u64,
                FpOp::XComi => {
                    if isnan(ua) || isnan(ub) {
                        7
                    } else if fa < fb {
                        1
                    } else if fa == fb {
                        4
                    } else {
                        0
                    }
                }
                FpOp::XCmp(p) => {
                    let un = isnan(ua) || isnan(ub);
                    let r = match p & 3 {
                        0 => fa == fb,
                        1 => fa < fb,
                        2 => fa <= fb,
                        _ => un,
                    };
                    if r != (p & 4 != 0) {
                        <$u>::MAX as u64
                    } else {
                        0
                    }
                }
                FpOp::XToInt { bits, trunc } => {
                    let x = fa as f64;
                    let v = if trunc {
                        x.trunc()
                    } else {
                        x.round_ties_even()
                    };
                    let lim = if bits == 64 {
                        9223372036854775808.0
                    } else {
                        2147483648.0
                    };
                    let ind = if bits == 64 { 1u64 << 63 } else { 0x8000_0000 };
                    if v.is_nan() || v >= lim || v < -lim {
                        ind
                    } else if bits == 64 {
                        v as i64 as u64
                    } else {
                        v as i64 as u64 & 0xffff_ffff
                    }
                }
                FpOp::Div128 { .. } => div128(op, a, b, c),
                FpOp::Fprem { part } => fprem(part, ua as u64, ub as u64),
                FpOp::AddPair => $name(FpOp::Add, a & 0xffff_ffff, a >> 32, 0),
                FpOp::Cmp => {
                    if isnan(ua) || isnan(ub) {
                        0x3000_0000
                    } else if fa == fb {
                        0x6000_0000
                    } else if fa < fb {
                        0x8000_0000
                    } else {
                        0x2000_0000
                    }
                }
                FpOp::Cvt => cvt(a, $bits == 32),
                FpOp::ToInt {
                    bits: 32,
                    signed: true,
                } => fa as i32 as u32 as u64,
                FpOp::ToInt {
                    bits: 32,
                    signed: false,
                } => fa as u32 as u64,
                FpOp::ToInt { signed: true, .. } => fa as i64 as u64,
                FpOp::ToInt { .. } => fa as u64,
                FpOp::FromInt {
                    bits: 32,
                    signed: true,
                } => (a as u32 as i32 as $f).to_bits() as u64,
                FpOp::FromInt {
                    bits: 32,
                    signed: false,
                } => (a as u32 as $f).to_bits() as u64,
                FpOp::FromInt { signed: true, .. } => (a as i64 as $f).to_bits() as u64,
                FpOp::FromInt { .. } => (a as $f).to_bits() as u64,
            }
        }
    };
}

/// FRSQRTS rounding: `(3 + x*y) / 2` computed in f64 (exact product for f32 inputs) then
/// rounded once to the destination. For f64 inputs it is a fused multiply-add then a halving,
/// which differs from a single rounding only for subnormal results or overflow of `3 + x*y`.
fn rsqrt_step_round(x: f64, y: f64, is32: bool) -> f64 {
    if is32 {
        (3.0 + x * y) / 2.0
    } else {
        x.mul_add(y, 3.0) * 0.5
    }
}

/// x86 DIV/IDIV r/m64 on the 128-bit dividend `hi:lo` (see [`FpOp::Div128`]).
fn div128(op: FpOp, hi: u64, lo: u64, d: u64) -> u64 {
    let FpOp::Div128 { signed, part } = op else {
        return 0;
    };
    if d == 0 {
        return (part == 2) as u64;
    }
    let n = (hi as u128) << 64 | lo as u128;
    if signed {
        let (n, dv) = (n as i128, d as i64 as i128);
        let Some(q) = n.checked_div(dv) else {
            return (part == 2) as u64;
        };
        let fault = q < i64::MIN as i128 || q > i64::MAX as i128;
        match part {
            2 => fault as u64,
            _ if fault => 0,
            0 => q as u64,
            _ => (n % dv) as u64,
        }
    } else {
        let q = n / d as u128;
        let fault = q >> 64 != 0;
        match part {
            2 => fault as u64,
            _ if fault => 0,
            0 => q as u64,
            _ => (n % d as u128) as u64,
        }
    }
}

/// x87 FPREM (see [`FpOp::Fprem`]).
fn fprem(part: u8, a: u64, b: u64) -> u64 {
    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
    let r = x % y;
    if r.is_nan() {
        return if part == 0 { 0xfff8_0000_0000_0000 } else { 0 };
    }
    if part == 0 {
        return r.to_bits();
    }
    let q = ((x - r) / y).round().abs();
    if q >= 1.844_674_407_370_955_2e19 {
        0
    } else {
        q as u64 & 7
    }
}

/// FPConvert between f32 and f64; `to32` picks the direction. NaNs keep sign and top payload
/// bits and are quieted.
fn cvt(a: u64, to32: bool) -> u64 {
    if to32 {
        let s = (a >> 63) << 31;
        if (a & !(1u64 << 63)) > 0x7ff0_0000_0000_0000 {
            return s | 0x7fc0_0000 | ((a >> 29) & 0x3f_ffff);
        }
        (f64::from_bits(a) as f32).to_bits() as u64
    } else {
        let a = a as u32 as u64;
        let s = (a >> 31) << 63;
        if (a & 0x7fff_ffff) > 0x7f80_0000 {
            return s | 0x7ff8_0000_0000_0000 | ((a & 0x3f_ffff) << 29);
        }
        (f32::from_bits(a as u32) as f64).to_bits()
    }
}

fp_width!(
    fp32,
    f32,
    u32,
    32,
    0x0040_0000u32,
    0x7fc0_0000u32,
    23,
    8,
    1u32 << 21
);
fp_width!(
    fp64,
    f64,
    u64,
    64,
    0x0008_0000_0000_0000u64,
    0x7ff8_0000_0000_0000u64,
    52,
    11,
    1u64 << 50
);

/// Evaluate one FP op on 64-bit IR values.
pub fn eval_fp(op: FpOp, ty: FTy, a: u64, b: u64, c: u64) -> u64 {
    match ty {
        FTy::S => {
            fp32(op, a, b, c)
                & if matches!(
                    op,
                    FpOp::ToInt { bits: 64, .. } | FpOp::XToInt { bits: 64, .. } | FpOp::Cvt
                ) {
                    u64::MAX
                } else {
                    0xffff_ffff
                }
        }
        FTy::D => fp64(op, a, b, c),
        FTy::S2 if op == FpOp::AddPair => fp32(op, a, 0, 0) & 0xffff_ffff,
        FTy::S2 => {
            let lo = fp32(op, a & 0xffff_ffff, b & 0xffff_ffff, c & 0xffff_ffff) & 0xffff_ffff;
            let hi = fp32(op, a >> 32, b >> 32, c >> 32) & 0xffff_ffff;
            lo | hi << 32
        }
    }
}
