/* Ground-truth corpus for recomp-cfg: switches (dense, sparse, with case 0 and default),
 * nested loops, tail calls, no-return calls, function pointers and small leaf functions.
 * Freestanding: no libc, so it links for AArch64 with -nostdlib too. */
#define NI __attribute__((noinline))
volatile int g_sink;
volatile int g_arr[64];

NI void put(int v) { g_sink = v; }
NI int leaf_add(int a, int b) { return a + b; }
NI int leaf_sub(int a, int b) { return a - b; }
NI int leaf_mul(int a, int b) { return a * b; }
NI int leaf_xor(int a, int b) { return a ^ b; }
NI int leaf_neg(int a) { return -a; }
NI int leaf_sq(int a) { return a * a; }

__attribute__((noreturn)) NI void die(int code) {
    for (;;) { g_sink = code; }
}

NI int checked(int x) {
    if (x < 0) die(1);
    return x + 7;
}

NI int sw_dense0(int x) { /* case 0 present, default */
    switch (x) {
    case 0: put(10); return leaf_add(x, 1);
    case 1: put(11); return leaf_sub(x, 2);
    case 2: put(12); return leaf_mul(x, 3);
    case 3: put(13); return leaf_xor(x, 4);
    case 4: put(14); return leaf_neg(x);
    case 5: put(15); return leaf_sq(x);
    case 6: put(16); return x + 100;
    case 7: put(17); return x - 100;
    default: put(-1); return 0;
    }
}

NI int sw_dense_offset(int x) { /* cases 10..19 with holes */
    switch (x) {
    case 10: put(1); break;
    case 11: put(2); break;
    case 12: put(3); break;
    case 14: put(4); break;
    case 15: put(5); break;
    case 17: put(6); break;
    case 18: put(7); break;
    case 19: put(8); break;
    default: put(9); break;
    }
    return g_sink;
}

NI int sw_big(unsigned x) { /* 40 cases: wider entries */
    int r = 0;
    switch (x) {
#define C(n) case n: r = leaf_add((int)x, n * 3 + 1); g_arr[n] = r; break;
    C(0) C(1) C(2) C(3) C(4) C(5) C(6) C(7) C(8) C(9)
    C(10) C(11) C(12) C(13) C(14) C(15) C(16) C(17) C(18) C(19)
    C(20) C(21) C(22) C(23) C(24) C(25) C(26) C(27) C(28) C(29)
    C(30) C(31) C(32) C(33) C(34) C(35) C(36) C(37) C(38) C(39)
#undef C
    default: r = -1; break;
    }
    return r;
}

NI int sw_sparse(int x) { /* compare tree, no table */
    switch (x) {
    case 3: put(1); return 1;
    case 100: put(2); return 2;
    case 1000: put(3); return 3;
    case 77777: put(4); return 4;
    case -5: put(5); return 5;
    default: return 0;
    }
}

NI int sw_char(const char *s) { /* switch in a loop */
    int n = 0;
    for (; *s; ++s) {
        switch (*s) {
        case 'a': n += leaf_add(n, 1); break;
        case 'b': n -= 2; put(n); break;
        case 'c': n = leaf_mul(n, 3); break;
        case 'd': n ^= 0x55; put(n); break;
        case 'e': n = leaf_neg(n); break;
        case 'f': n += 9; put(n); break;
        default: n++; break;
        }
    }
    return n;
}

NI int sw_nested(int a, int b) {
    switch (a) {
    case 0:
        switch (b) {
        case 0: put(100); return leaf_sq(b);
        case 1: put(101); return leaf_neg(b);
        case 2: put(102); return leaf_add(a, b);
        case 3: put(103); return leaf_sub(a, b);
        case 4: put(104); return leaf_mul(a, b);
        default: return 1;
        }
    case 1: put(1); return leaf_xor(a, b);
    case 2: put(2); return leaf_add(b, 7);
    case 3: put(3); return leaf_sub(b, 7);
    case 4: put(4); return leaf_mul(b, 7);
    case 5: put(5); return checked(b);
    default: return 2;
    }
}

NI int sw_noreturn(int x) { /* a case that never returns */
    switch (x) {
    case 0: put(0); return leaf_add(x, 5);
    case 1: put(1); return leaf_sub(x, 5);
    case 2: die(2);
    case 3: put(3); return leaf_mul(x, 5);
    case 4: put(4); return leaf_xor(x, 5);
    case 5: put(5); return leaf_neg(x);
    default: return -9;
    }
}

NI int loops2(int n, int m) {
    int s = 0;
    for (int i = 0; i < n; ++i)
        for (int j = 0; j < m; ++j)
            s += g_arr[(i * m + j) & 63] ^ i;
    return s;
}

NI int loops3(int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) {
        for (int j = i; j < n; ++j) {
            int k = j;
            while (k > i) { s += g_arr[k & 63]; k -= 3; }
            if (s > 100000) goto out;
        }
    }
out:
    return s;
}

NI int do_while(int x) {
    int c = 0;
    do { x = (x & 1) ? 3 * x + 1 : x / 2; ++c; } while (x != 1 && c < 500);
    return c;
}

NI int tail_a(int x) { put(x); return leaf_sq(x + 1); }
NI int tail_b(int x) { if (x & 1) return leaf_neg(x); return leaf_add(x, 3); }
NI int tail_c(int x) { return tail_b(x * 5); }
NI int tail_chain(int x) { g_arr[1] = x; return tail_c(x - 1); }

typedef int (*binop)(int, int);
static binop const ops[4] = {leaf_add, leaf_sub, leaf_mul, leaf_xor};
binop dyn_ops[4];

NI int fp_call(int i, int a, int b) { return ops[i & 3](a, b) + 1; }
NI int fp_tail(int i, int a, int b) { return dyn_ops[i & 3](a, b); } /* jmp reg: not a table */
NI int fp_param(binop f, int a) { return f(a, a); }
NI int fp_bounded(unsigned i, int a) { /* bounded index into function pointers */
    if (i < 4) return ops[i](a, 1);
    return 0;
}

NI int recur(int n) { return n <= 1 ? 1 : n * recur(n - 1); }
NI int mutual_even(int n);
NI int mutual_odd(int n) { return n == 0 ? 0 : mutual_even(n - 1); }
NI int mutual_even(int n) { return n == 0 ? 1 : mutual_odd(n - 1); }

NI int clamp(int x, int lo, int hi) { return x < lo ? lo : x > hi ? hi : x; }
NI int abs_i(int x) { return x < 0 ? -x : x; }
NI int max3(int a, int b, int c) { int m = a > b ? a : b; return m > c ? m : c; }
NI unsigned popc(unsigned x) { unsigned c = 0; while (x) { x &= x - 1; ++c; } return c; }
NI int sum_arr(int n) { int s = 0; for (int i = 0; i < n && i < 64; ++i) s += g_arr[i]; return s; }
NI void fill(int v) { for (int i = 0; i < 64; ++i) g_arr[i] = v + i; }
NI int search(int v) { for (int i = 0; i < 64; ++i) if (g_arr[i] == v) return i; return -1; }

NI int state_machine(const char *s) {
    int st = 0;
    while (*s) {
        switch (st) {
        case 0: st = (*s == 'x') ? 1 : 0; break;
        case 1: st = (*s == 'y') ? 2 : 0; put(st); break;
        case 2: st = (*s == 'z') ? 3 : 1; break;
        case 3: put(99); st = 4; break;
        case 4: st = leaf_add(st, 0) == 4 ? 0 : 5; break;
        case 5: die(5);
        }
        ++s;
    }
    return st;
}

int main(void) {
    dyn_ops[0] = leaf_add; dyn_ops[1] = leaf_sub; dyn_ops[2] = leaf_mul; dyn_ops[3] = leaf_xor;
    int s = g_sink;
    fill(s);
    s += sw_dense0(s) + sw_dense_offset(s) + sw_big((unsigned)s) + sw_sparse(s);
    s += sw_char("abcdef") + sw_nested(s, s + 1) + sw_noreturn(s & 7);
    s += loops2(s & 7, 5) + loops3(s & 15) + do_while(s | 1);
    s += tail_a(s) + tail_chain(s) + fp_call(s, 1, 2) + fp_tail(s, 3, 4) + fp_param(leaf_mul, s);
    s += fp_bounded((unsigned)s, 2) + recur(s & 7) + mutual_even(s & 15);
    s += clamp(s, 0, 9) + abs_i(s) + max3(s, 1, 2) + (int)popc((unsigned)s) + sum_arr(s) + search(s);
    s += state_machine("xyzzy") + checked(s);
    g_sink = s;
    return 0;
}
