/* Integer corpus for the recomp-lift real-compiler check. Built by the test with
 *   clang --target=aarch64-linux-gnu -O2 -mgeneral-regs-only -fno-vectorize -fno-slp-vectorize
 *         -ffreestanding -nostdlib -fuse-ld=lld -static -Wl,-e,0
 * Every function is a leaf (no calls) so the IR interpreter can check it alone. Each one has a
 * Rust reference in tests/corpus.rs. */
#include <stdint.h>

typedef unsigned __int128 u128;
typedef __int128 i128;

uint64_t sum_u32(const uint32_t *p, uint32_t n) {
    uint64_t s = 0;
    for (uint32_t i = 0; i < n; i++) s += p[i];
    return s;
}

int64_t dispatch16(uint32_t op, int64_t a, int64_t b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a ^ b;
    case 4: return a & ~b;
    case 5: return (a << 3) + b;
    case 6: return (int64_t)((uint64_t)a >> 7) - b;
    case 7: return a | (b >> 2);
    case 8: return a * 3 - b;
    case 9: return (a >> 1) ^ (b << 1);
    case 10: return a + 0x1234;
    case 11: return b - 77;
    case 12: return a & b;
    case 13: return ~a + b;
    case 14: return (a << 9) | (b & 0xff);
    case 15: return a * b + 5;
    default: return -1;
    }
}

uint64_t mulhi_u(uint64_t a, uint64_t b) { return (uint64_t)(((u128)a * b) >> 64); }
int64_t mulhi_s(int64_t a, int64_t b) { return (int64_t)(((i128)a * b) >> 64); }

u128 add128(u128 a, u128 b) { return a + b; }
int lt128(u128 a, u128 b) { return a < b; }

uint64_t bits_mix(uint64_t x, uint32_t r) {
    uint64_t a = x & (x - 1);
    uint64_t b = (uint64_t)__builtin_clzll(x | 1);
    uint64_t c = (uint64_t)__builtin_ctzll(x | (1ull << 63));
    uint64_t d = __builtin_bswap64(x) ^ __builtin_bswap32((uint32_t)x);
    r &= 63;
    uint64_t e = (x << r) | (x >> ((64 - r) & 63));
    return a + b * 3 + c * 5 + d + e;
}

uint32_t popcount32(uint32_t x) {
    x = x - ((x >> 1) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    x = (x + (x >> 4)) & 0x0f0f0f0fu;
    return (x * 0x01010101u) >> 24;
}

int64_t max3(int64_t a, int64_t b, int64_t c) {
    int64_t m = a > b ? a : b;
    return m > c ? m : c;
}

uint32_t umin_abs(int32_t a, int32_t b) {
    uint32_t x = a < 0 ? -(uint32_t)a : (uint32_t)a;
    uint32_t y = b < 0 ? -(uint32_t)b : (uint32_t)b;
    return x < y ? x : y;
}

struct Rec {
    uint32_t a;
    uint16_t b;
    int8_t c;
    uint8_t flags;
    uint64_t d;
    int32_t e;
};

int64_t rec_read(const struct Rec *r) { return (int64_t)r->a + r->b + r->c + (int64_t)r->d + r->e + (r->flags & 4); }

void rec_update(struct Rec *r, uint32_t v) {
    r->a += v;
    r->b = (uint16_t)(v >> 3);
    r->c = (int8_t)(r->c * 3);
    r->flags = (uint8_t)((r->flags & 0xf0) | (v & 0x0f));
    r->d = r->d * 7 + (uint64_t)r->e;
}

uint64_t gcd(uint64_t a, uint64_t b) {
    while (b) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

int32_t div7(int32_t x) { return x / 7; }
uint32_t udiv10(uint32_t x) { return x / 10; }

uint64_t field_ops(uint64_t x, uint64_t y) {
    uint64_t f = (x >> 5) & 0x3f;
    uint64_t g = (x & ~0xff0ull) | ((y & 0xff) << 4);
    return f ^ g;
}

int pick(int a, int b) { return (a == 1 || b == 2) ? 10 : 20; }

int64_t sext_mix(uint64_t x, uint64_t y) { return (int64_t)(int8_t)x + (int64_t)(int16_t)y + ((int64_t)x >> 13) + (int32_t)y; }

uint32_t bounded_strlen(const uint8_t *p) {
    uint32_t n = 0;
    while (n < 64 && p[n]) n++;
    return n;
}

uint64_t bit_test(uint64_t x, uint64_t y) {
    uint64_t r = y;
    if (x & (1ull << 5)) r += 100;
    if (x & (1ull << 40)) r ^= 0x55;
    if (!(x & 1)) r = r * 3;
    return r;
}

uint64_t widen_mul(uint32_t a, uint32_t b, int32_t c, int32_t d) { return (uint64_t)a * b + (uint64_t)((int64_t)c * d); }

void fill_u16(uint16_t *p, uint32_t n, uint16_t v) {
    for (uint32_t i = 0; i < n; i++) p[i] = (uint16_t)(v + i);
}
