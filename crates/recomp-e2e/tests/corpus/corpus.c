/* recomp-e2e corpus: leaf integer functions compiled for AArch64 by the test itself.
 * Every function is self-contained (no calls), so the lifted C never needs rf_dispatch. */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

/* Byte sum over a buffer: counted loop with a post-indexed load. */
u64 sum_bytes(const u8 *p, u64 n) {
    u64 s = 0;
    for (u64 i = 0; i < n; i++) s += p[i] * (i + 1);
    return s;
}

/* Collatz step count, capped: data-dependent loop with an odd/even branch. */
u64 collatz_steps(u64 x) {
    u64 steps = 0;
    while (x > 1 && steps < 300) {
        x = (x & 1) ? 3 * x + 1 : x >> 1;
        steps++;
    }
    return steps;
}

/* Dense switch with distinct arithmetic per case: compiled to a jump table. */
i64 classify(u32 k, i64 v) {
    switch (k) {
    case 0: return v + 17;
    case 1: return v * 3 - 1;
    case 2: return v ^ 0x5a5a;
    case 3: return v << 3;
    case 4: return (v >> 2) | 1;
    case 5: return -v;
    case 6: return v & 0xffff0000ll;
    case 7: return v * v;
    case 8: return v - 1000;
    case 9: return ~v;
    case 10: return (v << 7) ^ (v >> 11);
    case 11: return v / 7;
    default: return 0x7777;
    }
}

/* Unsigned and signed 64x64 -> high 64 multiply. */
u64 mulhi_u(u64 a, u64 b) { return (u64)(((unsigned __int128)a * b) >> 64); }
i64 mulhi_s(i64 a, i64 b) { return (i64)(((__int128)a * b) >> 64); }

/* SWAR population count and a xorshift-multiply mix: shifts, masks, constants. */
u64 popcount_swar(u64 x) {
    x = x - ((x >> 1) & 0x5555555555555555ull);
    x = (x & 0x3333333333333333ull) + ((x >> 2) & 0x3333333333333333ull);
    x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0full;
    return (x * 0x0101010101010101ull) >> 56;
}
u64 mix64(u64 x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdull;
    x ^= x >> 33;
    x = (x << 13) | (x >> 51);
    return x ^ (x >> 29);
}

/* Conditional selects: clamp and an absolute-difference max. */
i64 clamp(i64 x, i64 lo, i64 hi) { return x < lo ? lo : (x > hi ? hi : x); }
u64 absdiff_max(i64 a, i64 b, i64 c) {
    u64 d1 = a > b ? (u64)a - (u64)b : (u64)b - (u64)a;
    u64 d2 = b > c ? (u64)b - (u64)c : (u64)c - (u64)b;
    return d1 > d2 ? d1 : d2;
}

/* Buffer writes through a pointer argument. */
void reverse_buf(u8 *p, u64 n) {
    for (u64 i = 0, j = n; i + 1 < j; i++) {
        j--;
        u8 t = p[i];
        p[i] = p[j];
        p[j] = t;
    }
}
u64 xor_stream(u8 *p, u64 n, u64 key) {
    u64 acc = 0;
    for (u64 i = 0; i < n; i++) {
        key = key * 6364136223846793005ull + 1442695040888963407ull;
        p[i] ^= (u8)(key >> 56);
        acc += p[i];
    }
    return acc;
}

/* 32-bit word loads with rotates, then a store of the result. */
u32 checksum_words(u32 *w, u64 n) {
    u32 h = 0x811c9dc5u;
    for (u64 i = 0; i < n; i++) {
        h = (h << 5 | h >> 27) ^ w[i];
        h *= 0x01000193u;
    }
    w[0] = h;
    return h;
}

/* Division with a zero guard, and count-leading-zeros. */
u64 div_mod(u64 a, u64 b) { return b ? (a / b) * 1000 + (a % b) : ~0ull; }
u64 clz_or(u64 x) { return (u64)__builtin_clzll(x | 1) + ((x >> 63) ? 100 : 0); }

/* Early-exit search: returns the index of the first byte equal to c, or n. */
u64 find_byte(const u8 *p, u64 n, u8 c) {
    for (u64 i = 0; i < n; i++)
        if (p[i] == c) return i;
    return n;
}
