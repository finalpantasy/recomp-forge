/* Hooks the lifted code calls (rf_*) and the entry points the Rust loader calls (rfb_*).
   Linked into the lifted DLL. Generic: no game content. */
#include "recomp_rt.h"
#include <cpuid.h>

typedef void (*DispFn)(GuestRegsX64 *, GuestMem *, uint64_t target, uint64_t fs, uint64_t *ctx);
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
    uint64_t saved = tls_fs;
    tls_fs = fs;
    f(r, m);
    tls_fs = saved; /* a nested host-initiated call on another guest thread's registers must not leak its fs base */
    return 0;
}

uint64_t rf_seg_base(GuestRegsX64 *r, int seg) { (void)r; return seg == 0 ? tls_fs : 0; }
void rf_dispatch_c(GuestRegsX64 *r, GuestMem *m, uint64_t target, uint64_t *ctx) { h_disp(r, m, target, tls_fs, ctx); }

/* rf_dispatch saves the callee-saved registers (Win64) in a block on its own frame and hands the
   block to the loader: ctx[0..8] = r15 r14 r13 r12 rsi rdi rbx rbp, ctx[8] = return address into the
   lifted caller. rfb_resume(blk) re-enters that caller as if rf_dispatch had just returned (setjmp
   and longjmp of guest code); blk = 8 saved registers, the address of the return-address slot, the
   return address. */
__asm__(
".text\n.globl rf_dispatch\nrf_dispatch:\n"
" pushq %rbp\n pushq %rbx\n pushq %rdi\n pushq %rsi\n pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n"
" movq %rsp, %r9\n subq $200, %rsp\n"
" movups %xmm6, 32(%rsp)\n movups %xmm7, 48(%rsp)\n movups %xmm8, 64(%rsp)\n movups %xmm9, 80(%rsp)\n movups %xmm10, 96(%rsp)\n"
" movups %xmm11, 112(%rsp)\n movups %xmm12, 128(%rsp)\n movups %xmm13, 144(%rsp)\n movups %xmm14, 160(%rsp)\n movups %xmm15, 176(%rsp)\n"
" callq rf_dispatch_c\n addq $200, %rsp\n"
" popq %r15\n popq %r14\n popq %r13\n popq %r12\n popq %rsi\n popq %rdi\n popq %rbx\n popq %rbp\n retq\n"
".globl rfb_resume_asm\nrfb_resume_asm:\n"
" movq 0(%rcx),%r15\n movq 8(%rcx),%r14\n movq 16(%rcx),%r13\n movq 24(%rcx),%r12\n"
" movq 32(%rcx),%rsi\n movq 40(%rcx),%rdi\n movq 48(%rcx),%rbx\n movq 56(%rcx),%rbp\n"
" movups 80(%rcx),%xmm6\n movups 96(%rcx),%xmm7\n movups 112(%rcx),%xmm8\n movups 128(%rcx),%xmm9\n movups 144(%rcx),%xmm10\n"
" movups 160(%rcx),%xmm11\n movups 176(%rcx),%xmm12\n movups 192(%rcx),%xmm13\n movups 208(%rcx),%xmm14\n movups 224(%rcx),%xmm15\n"
" movq 72(%rcx),%rax\n movq 64(%rcx),%rsp\n addq $8,%rsp\n jmpq *%rax\n");
void rfb_resume_asm(const uint64_t *blk);
RF_EXPORT void rfb_resume(const uint64_t *blk) { rfb_resume_asm(blk); }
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
