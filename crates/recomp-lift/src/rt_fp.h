
/* ---- SIMD&FP registers: IR register i is half (i & 1) of v[i >> 1]. */
static inline uint64_t rf_vget(const GuestRegsA64 *r, int i) { uint64_t x; memcpy(&x, &r->v[i >> 1][(i & 1) * 8], 8); return x; }
static inline void rf_vset(GuestRegsA64 *r, int i, uint64_t x) { memcpy(&r->v[i >> 1][(i & 1) * 8], &x, 8); }

/* ---- Floating point on bit patterns (recomp-lift src/fp.rs is the reference model).
   Model: FPCR = 0 (round to nearest even, no flush-to-zero, no default-NaN mode); FPSR
   exception flags are not tracked. NaNs follow FPProcessNaNs (first signaling NaN quieted,
   else first quiet NaN); invalid operations give the Arm default NaN. Fused multiply-add uses
   the host FMA instruction (x86-64 hosts need FMA3). Op codes: FpOp::code() in fp.rs. */
#pragma STDC FP_CONTRACT OFF
#if defined(__x86_64__) || defined(__i386__)
#define RF_FMA_ATTR __attribute__((target("fma")))
#else
#define RF_FMA_ATTR
#endif
RF_FMA_ATTR static inline float rf_fmaf(float a, float b, float c) { return __builtin_fmaf(a, b, c); }
RF_FMA_ATTR static inline double rf_fmad(double a, double b, double c) { return __builtin_fma(a, b, c); }
static inline float rf_rsqrts_f32(float x, float y) { return (float)((3.0 + (double)x * (double)y) / 2.0); }
static inline double rf_rsqrts_f64(double x, double y) { return rf_fmad(x, y, 3.0) * 0.5; }

static inline uint64_t rf_cvt(uint64_t a, int to32) {
    if (to32) {
        uint64_t s = (a >> 63) << 31;
        if ((a & ~(1ull << 63)) > 0x7ff0000000000000ull) return s | 0x7fc00000u | ((a >> 29) & 0x3fffff);
        double d; float f; uint32_t u;
        memcpy(&d, &a, 8); f = (float)d; memcpy(&u, &f, 4);
        return u;
    } else {
        uint32_t x = (uint32_t)a;
        uint64_t s = (uint64_t)(x >> 31) << 63, u;
        float f; double d;
        if ((x & 0x7fffffffu) > 0x7f800000u) return s | 0x7ff8000000000000ull | ((uint64_t)(x & 0x3fffff) << 29);
        memcpy(&f, &x, 4); d = f; memcpy(&u, &d, 8);
        return u;
    }
}
/* RecipEstimate / RecipSqrtEstimate (Arm ARM shared pseudocode). */
static inline uint64_t rf_recip_est(uint64_t a) { a = a * 2 + 1; return ((1ull << 19) / a + 1) / 2; }
static inline uint64_t rf_rsqrt_est(uint64_t a) {
    uint64_t b;
    a = a < 256 ? a * 2 + 1 : ((a >> 1) << 1) * 2 + 2;
    b = (uint64_t)__builtin_sqrt((double)(1ull << 28) / (double)a);
    b = b > 514 ? b - 2 : 512;
    while (a * (b + 1) * (b + 1) < (1ull << 28)) b++;
    return (b + 1) / 2;
}
static inline uint64_t rf_recip_scaled(uint64_t sign, uint64_t fr, int64_t exp, int is32) {
    const uint64_t M = (1ull << 52) - 1;
    uint64_t est, f;
    int64_t rexp;
    if (exp == 0) {
        if (!((fr >> 51) & 1)) { exp = -1; fr = (fr << 2) & M; }
        else fr = (fr << 1) & M;
    }
    est = rf_recip_est(256 | ((fr >> 44) & 0xff));
    rexp = is32 ? 253 - exp : 2045 - exp;
    f = (est & 0xff) << 44;
    if (rexp == 0) f = (1ull << 51) | (f >> 1);
    else if (rexp == -1) { f = (1ull << 50) | (f >> 2); rexp = 0; }
    if (is32) return (sign << 31) | (((uint64_t)rexp & 0xff) << 23) | (f >> 29);
    return (sign << 63) | (((uint64_t)rexp & 0x7ff) << 52) | f;
}
static inline uint64_t rf_rsqrt_scaled(uint64_t fr, int64_t exp, int is32) {
    const uint64_t M = (1ull << 52) - 1;
    uint64_t sc, est;
    int64_t rexp;
    if (exp == 0) {
        while (!((fr >> 51) & 1)) { fr = (fr << 1) & M; exp--; }
        fr = (fr << 1) & M;
    }
    sc = (exp & 1) == 0 ? (256 | ((fr >> 44) & 0xff)) : (128 | ((fr >> 45) & 0x7f));
    rexp = is32 ? (380 - exp) / 2 : (3068 - exp) / 2;
    est = rf_rsqrt_est(sc);
    if (is32) return (((uint64_t)rexp & 0xff) << 23) | ((est & 0xff) << 15);
    return (((uint64_t)rexp & 0x7ff) << 52) | ((est & 0xff) << 44);
}

#ifndef RF_X86_X87_NAN
#define RF_X86_X87_NAN 0
#endif
/* RCPSS/RSQRTSS (ops 52, 53): on an x86 host the host instruction, so the recomp returns
   the player's CPU's 12-bit estimate (Intel and AMD differ); elsewhere, or with
   RF_X86_EXACT_RCP=1 (default in RF_X86_X87_NAN oracle builds, since Unicorn computes it
   exactly), the exactly rounded 1 / x and 1 / sqrt(x). */
#ifndef RF_X86_EXACT_RCP
#define RF_X86_EXACT_RCP RF_X86_X87_NAN
#endif
#if (defined(__x86_64__) || defined(__i386__)) && defined(__SSE__) && !RF_X86_EXACT_RCP
#include <xmmintrin.h>
#define RF_HOST_RCP 1
static inline float rf_hrcp(float x, int sq) {
    __m128 v = _mm_set_ss(x);
    return _mm_cvtss_f32(sq ? _mm_rsqrt_ss(v) : _mm_rcp_ss(v));
}
#else
#define RF_HOST_RCP 0
static inline float rf_hrcp(float x, int sq) { (void)sq; return x; }
#endif
/* x86 SSE NaN choice for a two-operand op with at least one NaN, quieted. Hardware (Intel SDM
   vol. 1 table 4-7): the first operand if it is a NaN, else the second. With
   RF_X86_X87_NAN=1 the x87 rule QEMU/Unicorn applies to SSE too: a quiet NaN beats a
   signaling one, then the larger significand, then the positive sign (the oracle tests build
   with it, since Unicorn is their reference). */
#define RF_XPICK_BODY(N, U, SIGN, QB) \
static inline U rf_xpick##N(U a, U b) { \
    U fm = (U)((U)(QB) | ((U)(QB) - 1)), r; \
    int an = rf_isnan##N(a), bn = rf_isnan##N(b); \
    if (RF_X86_X87_NAN && an && bn) { \
        int sa = rf_issnan##N(a), sb = rf_issnan##N(b); \
        if (sa != sb) r = sa ? b : a; \
        else if ((U)(a & fm) != (U)(b & fm)) r = (U)(a & fm) > (U)(b & fm) ? a : b; \
        else r = (a & (U)(SIGN)) ? b : a; \
    } else r = an ? a : b; \
    return (U)(r | (U)(QB)); \
}
#define RF_FPW(N, F, U, SIGN, QB, INF, DNAN, TINY, FB, EB, FMA, SQRT, RSTEP) \
static inline U rf_fbits##N(F f) { U u; memcpy(&u, &f, sizeof u); return u; } \
static inline F rf_ffrom##N(U u) { F f; memcpy(&f, &u, sizeof f); return f; } \
static inline int rf_isnan##N(U x) { return (U)(x & (U)~(U)(SIGN)) > (U)(INF); } \
static inline int rf_issnan##N(U x) { return rf_isnan##N(x) && !(x & (U)(QB)); } \
static inline int rf_nans##N(int k, U a, U b, U c, U *o) { \
    U v[3]; int i; v[0] = a; v[1] = b; v[2] = c; \
    for (i = 0; i < k; i++) if (rf_issnan##N(v[i])) { *o = v[i] | (U)(QB); return 1; } \
    for (i = 0; i < k; i++) if (rf_isnan##N(v[i])) { *o = v[i]; return 1; } \
    return 0; \
} \
static inline uint64_t rf_fix##N(F r) { U u = rf_fbits##N(r); return rf_isnan##N(u) ? (U)(DNAN) : u; } \
static inline int rf_infzero##N(F x, F y) { return (__builtin_isinf(x) && y == 0) || (x == 0 && __builtin_isinf(y)); } \
RF_XPICK_BODY(N, U, SIGN, QB) \
static inline uint64_t rf_fpop##N(int op, uint64_t xa, uint64_t xb, uint64_t xc) { \
    U ua = (U)xa, ub = (U)xb, uc = (U)xc, o, na; \
    F a = rf_ffrom##N(ua), b = rf_ffrom##N(ub), c = rf_ffrom##N(uc); \
    uint64_t frac52 = ((uint64_t)ua & ((1ull << (FB)) - 1)) << (52 - (FB)); \
    int64_t ex = (int64_t)(((uint64_t)ua >> (FB)) & ((1ull << (EB)) - 1)); \
    switch (op) { \
    case 0: return rf_nans##N(2, ua, ub, 0, &o) ? o : rf_fix##N(a + b); \
    case 1: return rf_nans##N(2, ua, ub, 0, &o) ? o : rf_fix##N(a - b); \
    case 2: return rf_nans##N(2, ua, ub, 0, &o) ? o : rf_fix##N(a * b); \
    case 3: return rf_nans##N(2, ua, ub, 0, &o) ? o : rf_fix##N(a / b); \
    case 4: if (rf_nans##N(2, ua, ub, 0, &o)) return o; return a == b ? (U)(ua & ub) : (a > b ? ua : ub); \
    case 5: if (rf_nans##N(2, ua, ub, 0, &o)) return o; return a == b ? (U)(ua | ub) : (a < b ? ua : ub); \
    case 6: case 7: { \
        int qa = rf_isnan##N(ua) && !rf_issnan##N(ua), qb = rf_isnan##N(ub) && !rf_issnan##N(ub); \
        U fill = op == 6 ? (U)((U)(INF) | (U)(SIGN)) : (U)(INF); \
        return rf_fpop##N(op - 2, (qa && !qb) ? fill : ua, (qb && !qa) ? fill : ub, 0); \
    } \
    case 8: \
        if (rf_nans##N(3, ua, ub, uc, &o)) \
            return (rf_isnan##N(ua) && !rf_issnan##N(ua) && rf_infzero##N(b, c)) ? (U)(DNAN) : o; \
        return rf_fix##N(FMA(b, c, a)); \
    case 9: return rf_nans##N(1, ua, 0, 0, &o) ? o : rf_fix##N(SQRT(a)); \
    case 10: \
        if (rf_nans##N(1, ua, 0, 0, &o)) return o; \
        if (__builtin_isinf(a)) return ua & (U)(SIGN); \
        if (a == 0) return (ua & (U)(SIGN)) | (U)(INF); \
        if ((a < 0 ? -a : a) < rf_ffrom##N((U)(TINY))) return (ua & (U)(SIGN)) | (U)(INF); \
        return rf_recip_scaled((uint64_t)(ua >> ((N) - 1)), frac52, ex, (N) == 32); \
    case 11: \
        if (rf_nans##N(1, ua, 0, 0, &o)) return o; \
        if (a == 0) return (ua & (U)(SIGN)) | (U)(INF); \
        if (ua & (U)(SIGN)) return (U)(DNAN); \
        if (__builtin_isinf(a)) return 0; \
        return rf_rsqrt_scaled(frac52, ex, (N) == 32); \
    case 12: case 13: \
        na = ua ^ (U)(SIGN); \
        if (rf_nans##N(2, na, ub, 0, &o)) return o; \
        if (rf_infzero##N(a, b)) return rf_fbits##N(op == 12 ? (F)2.0 : (F)1.5); \
        if (op == 12) return rf_fix##N(FMA(rf_ffrom##N(na), b, (F)2.0)); \
        return rf_fix##N(RSTEP(rf_ffrom##N(na), b)); \
    case 14: return rf_fpop##N(0, xa & 0xffffffffu, xa >> 32, 0); \
    case 15: \
        if (rf_isnan##N(ua) || rf_isnan##N(ub)) return 0x30000000u; \
        return a == b ? 0x60000000u : a < b ? 0x80000000u : 0x20000000u; \
    case 16: return rf_cvt(xa, (N) == 32); \
    case 20: if (!(a > 0)) return 0; if (a >= 4294967296.0) return 0xffffffffu; return (uint32_t)a; \
    case 21: \
        if (a != a) return 0; \
        if (a >= 2147483648.0) return 0x7fffffffu; \
        if (a <= -2147483649.0) return 0x80000000u; \
        return (uint32_t)(int32_t)a; \
    case 22: if (!(a > 0)) return 0; if (a >= 18446744073709551616.0) return ~0ull; return (uint64_t)a; \
    case 23: \
        if (a != a) return 0; \
        if (a >= 9223372036854775808.0) return 0x7fffffffffffffffull; \
        if (a < -9223372036854775808.0) return 0x8000000000000000ull; \
        return (uint64_t)(int64_t)a; \
    case 24: return rf_fbits##N((F)(uint32_t)xa); \
    case 25: return rf_fbits##N((F)(int32_t)(uint32_t)xa); \
    case 26: return rf_fbits##N((F)xa); \
    case 27: return rf_fbits##N((F)(int64_t)xa); \
    case 30: case 31: case 32: case 33: { \
        F r; U u; \
        if (rf_isnan##N(ua) || rf_isnan##N(ub)) return rf_xpick##N(ua, ub); \
        r = op == 30 ? a + b : op == 31 ? a - b : op == 32 ? a * b : a / b; \
        u = rf_fbits##N(r); \
        return rf_isnan##N(u) ? (U)((U)(DNAN) | (U)(SIGN)) : u; \
    } \
    case 34: { \
        U u; \
        if (rf_isnan##N(ua)) return (U)(ua | (U)(QB)); \
        u = rf_fbits##N(SQRT(a)); \
        return rf_isnan##N(u) ? (U)((U)(DNAN) | (U)(SIGN)) : u; \
    } \
    case 52: case 53: { \
        if (RF_HOST_RCP && (N) == 32) { \
            float h = rf_hrcp((float)a, op == 53); uint32_t hb; memcpy(&hb, &h, 4); return hb; \
        } \
        return rf_fpop##N(33, rf_fbits##N((F)1), op == 53 ? rf_fpop##N(34, xa, 0, 0) : xa, 0); \
    } \
    case 35: return a < b ? ua : ub; \
    case 36: return a > b ? ua : ub; \
    case 37: if (rf_isnan##N(ua) || rf_isnan##N(ub)) return 7; return a < b ? 1 : a == b ? 4 : 0; \
    case 40: case 41: case 42: case 43: case 44: case 45: case 46: case 47: { \
        int un = rf_isnan##N(ua) || rf_isnan##N(ub), p = op - 40, t; \
        t = (p & 3) == 0 ? a == b : (p & 3) == 1 ? a < b : (p & 3) == 2 ? a <= b : un; \
        return (t != ((p & 4) != 0)) ? (U)~(U)0 : 0; \
    } \
    case 48: case 49: case 50: case 51: { \
        double x = (double)a, v = (op & 1) ? __builtin_trunc(x) : __builtin_rint(x); \
        double lim = op >= 50 ? 9223372036854775808.0 : 2147483648.0; \
        if (v != v || v >= lim || v < -lim) return op >= 50 ? 0x8000000000000000ull : 0x80000000u; \
        return op >= 50 ? (uint64_t)(int64_t)v : (uint64_t)(uint32_t)(int32_t)v; \
    } \
    default: return 0; \
    } \
}

RF_FPW(32, float, uint32_t, 0x80000000u, 0x00400000u, 0x7f800000u, 0x7fc00000u, 0x00200000u, 23, 8, rf_fmaf, __builtin_sqrtf, rf_rsqrts_f32)
RF_FPW(64, double, uint64_t, 0x8000000000000000ull, 0x0008000000000000ull, 0x7ff0000000000000ull, 0x7ff8000000000000ull, 0x0004000000000000ull, 52, 11, rf_fmad, __builtin_sqrt, rf_rsqrts_f64)

/* One f32 (result zero-extended; 64-bit integer conversions keep 64 bits), one f64, or two
   f32 lanes per 64-bit value. */
static inline uint64_t rf_fpop_s(int op, uint64_t a, uint64_t b, uint64_t c) {
    uint64_t r = rf_fpop32(op, a, b, c);
    return (op == 16 || op == 22 || op == 23 || op == 50 || op == 51) ? r : (uint32_t)r;
}
/* x86 DIV/IDIV r/m64 on the 128-bit dividend hi:lo (FpOp::Div128 in fp.rs): op 60 + signed +
   2 * part, part 0 quotient, 1 remainder, 2 = 1 when the instruction raises #DE. */
static inline uint64_t rf_div128(int op, uint64_t hi, uint64_t lo, uint64_t d) {
    int sg = op & 1, part = (op - 60) >> 1;
    if (d == 0) return part == 2;
    if (sg) {
        __int128 n = (__int128)(((unsigned __int128)hi << 64) | lo), dv = (int64_t)d, q;
        if (dv == -1 && n == (__int128)((unsigned __int128)1 << 127)) return part == 2;
        q = n / dv;
        if (q < (__int128)INT64_MIN || q > (__int128)INT64_MAX) return part == 2;
        return part == 2 ? 0 : part ? (uint64_t)(n % dv) : (uint64_t)q;
    } else {
        unsigned __int128 n = ((unsigned __int128)hi << 64) | lo, q = n / d;
        if (q >> 64) return part == 2;
        return part == 2 ? 0 : part ? (uint64_t)(n % d) : (uint64_t)q;
    }
}
/* x87 FPREM (FpOp::Fprem in fp.rs): op 70 + part, part 0 = fmod, 1 = low 3 quotient bits. */
static inline uint64_t rf_fprem(int part, uint64_t a, uint64_t b) {
    double x, y, r, q; uint64_t o;
    __builtin_memcpy(&x, &a, 8); __builtin_memcpy(&y, &b, 8);
    r = __builtin_fmod(x, y);
    if (r != r) return part ? 0 : 0xfff8000000000000ull;
    if (!part) { __builtin_memcpy(&o, &r, 8); return o; }
    q = __builtin_fabs(__builtin_round((x - r) / y));
    return q >= 18446744073709551616.0 ? 0 : (uint64_t)q & 7;
}
static inline uint64_t rf_fpop_d(int op, uint64_t a, uint64_t b, uint64_t c) { return op >= 70 ? rf_fprem(op - 70, a, b) : op >= 60 ? rf_div128(op, a, b, c) : rf_fpop64(op, a, b, c); }
static inline uint64_t rf_fpop_s2(int op, uint64_t a, uint64_t b, uint64_t c) {
    if (op == 14) return (uint32_t)rf_fpop32(14, a, 0, 0);
    return (uint64_t)(uint32_t)rf_fpop32(op, (uint32_t)a, (uint32_t)b, (uint32_t)c)
         | ((uint64_t)(uint32_t)rf_fpop32(op, a >> 32, b >> 32, c >> 32) << 32);
}
