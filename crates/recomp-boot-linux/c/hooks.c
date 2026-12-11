/* Hooks the lifted code calls (rf_*) and the entry points the Rust loader calls (rfb_*).
   Linked into the lifted DLL. Generic: no game content. */
#include "recomp_rt.h"
#include <cpuid.h>

typedef void (*DispFn)(GuestRegsX64 *, GuestMem *, uint64_t target, uint64_t fs);
typedef void (*UnhFn)(GuestRegsX64 *, uint64_t addr, uint32_t word, uint64_t fs);
typedef void (*SysFn)(GuestRegsX64 *, uint64_t fs);

static DispFn h_disp;
static UnhFn h_unh;
static SysFn h_sys;
static __thread uint64_t tls_fs;

RF_EXPORT void rfb_set_hooks(DispFn d, UnhFn u, SysFn s) { h_disp = d; h_unh = u; h_sys = s; }

/* Run the lifted function at `addr` on this register file; 1 when there is none. */
RF_EXPORT int rfb_call(GuestRegsX64 *r, GuestMem *m, uint64_t addr, uint64_t fs) {
    RfFn f = rf_lookup(addr);
    if (!f) return 1;
    tls_fs = fs;
    f(r, m);
    return 0;
}

uint64_t rf_seg_base(GuestRegsX64 *r, int seg) { (void)r; return seg == 0 ? tls_fs : 0; }
void rf_dispatch(GuestRegsX64 *r, GuestMem *m, uint64_t target) { h_disp(r, m, target, tls_fs); }
void rf_unhandled(GuestRegsX64 *r, GuestMem *m, uint64_t addr, uint32_t word) { (void)m; h_unh(r, addr, word, tls_fs); }
void rf_syscall(GuestRegsX64 *r) { h_sys(r, tls_fs); }

/* Host CPUID with the features the lifter does not model hidden (AVX and later, BMI, SHA, RDRAND). */
void rf_cpuid(GuestRegsX64 *r) {
    unsigned a, b, c, d;
    unsigned leaf = (unsigned)r->gpr[0], sub = (unsigned)r->gpr[1];
    __cpuid_count(leaf, sub, a, b, c, d);
    if (leaf == 1) {
        c &= ~((1u << 1) | (1u << 19) | (1u << 20) | (1u << 25) | (1u << 12) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29) | (1u << 30));
    } else if (leaf == 7) {
        b = 0; c = 0; d = 0;
    } else if (leaf == 0xd) {
        a = b = c = d = 0;
    }
    r->gpr[0] = a; r->gpr[3] = b; r->gpr[1] = c; r->gpr[2] = d;
}

void rf_rdtsc(GuestRegsX64 *r) {
    unsigned long long t = __builtin_ia32_rdtsc();
    r->gpr[0] = t & 0xffffffffu;
    r->gpr[2] = t >> 32;
}
void rf_xgetbv(GuestRegsX64 *r) { r->gpr[0] = 3; r->gpr[2] = 0; }
