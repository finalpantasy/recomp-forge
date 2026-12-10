// Test corpus for recomp-match: compiled for x86_64-pc-windows-msvc (PE DLL, no RTTI, stripped
// by the test) and x86_64-linux-gnu (shared object with RTTI and symbols). -DV2 builds the
// "next version": a few functions edited, one removed, two added.
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
extern "C" int _fltused = 0;
#else
#define EXPORT __attribute__((visibility("default")))
#endif
#define API extern "C" EXPORT __attribute__((noinline))
#define NI __attribute__((noinline))

extern "C" EXPORT void* memset(void* d, int c, unsigned long long n) {
    volatile unsigned char* p = (unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
extern "C" EXPORT void* memcpy(void* d, const void* s, unsigned long long n) {
    volatile unsigned char* p = (unsigned char*)d;
    const unsigned char* q = (const unsigned char*)s;
    while (n--) *p++ = *q++;
    return d;
}

static char g_log[4096];
static int g_pos;
static int g_state[64];

API void log_msg(const char* s) {
    while (*s && g_pos < 4095) g_log[g_pos++] = *s++;
    g_log[g_pos] = 0;
}
API void log_int(const char* tag, int v) {
    log_msg(tag);
    char buf[16];
    int n = 0;
    unsigned u = v < 0 ? -v : v;
    do { buf[n++] = '0' + u % 10; u /= 10; } while (u && n < 15);
    while (n) { char c[2] = {buf[--n], 0}; log_msg(c); }
}

// ---- pure leaves (no anchors: behavior) ----
API int mix2(int a, int b) { return a * 31 + (b ^ (b >> 3)); }
API int gcd_i(int a, int b) { while (b) { int t = a % b; a = b; b = t; } return a; }
API int clamp_i(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
API int popcount_u(unsigned x) { int n = 0; while (x) { x &= x - 1; n++; } return n; }
API long long tri(long long n) { return n * (n + 1) / 2; }
API int sign3(int a, int b, int c) { return (a > b) - (b > c) + (a == c); }
API unsigned rotl7(unsigned x) { return (x << 7) | (x >> 25); }
API int absdiff(int a, int b) { return a > b ? a - b : b - a; }
API int median3(int a, int b, int c) {
    if (a > b) { int t = a; a = b; b = t; }
    if (b > c) { b = c; }
    return a > b ? a : b;
}
API int digits10(unsigned x) { int n = 1; while (x >= 10) { x /= 10; n++; } return n; }

// ---- constant anchors ----
API unsigned hash_u(unsigned x) {
    x ^= x >> 16; x *= 0x45d9f3bu; x ^= x >> 16; x *= 0x45d9f3bu; x ^= x >> 16;
    return x;
}
API unsigned fnv1a(const char* s) {
    unsigned h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}
API double to_mph(double kmh) { return kmh * 0.621371192237334; }
API float gravity_force(float mass) { return mass * 9.80665f; }
API double wheel_rpm(double speed, double radius) { return speed / (radius * 6.283185307179586) * 60.0; }

// ---- string anchors and call chains ----
NI static int parse_digit(char c) { return c >= '0' && c <= '9' ? c - '0' : -1; }
API int parse_number(const char* s) {
    int v = 0, d;
    while ((d = parse_digit(*s++)) >= 0) v = v * 10 + d;
    return v;
}
API int validate_order(int qty, int price) {
    if (qty <= 0) { log_msg("order: bad quantity"); return 0; }
    if (price > 100000) { log_msg("order: price too high"); return 0; }
    return 1;
}
API int compute_total(int qty, int price) {
#ifdef V2
    int t = qty * price + 25;
    if (t > 50000) t -= t / 20;
#else
    int t = qty * price;
    if (t > 10000) t -= t / 10;
#endif
    return t;
}
API int process_order(const char* q, const char* p) {
    int qty = parse_number(q), price = parse_number(p);
    if (!validate_order(qty, price)) return -1;
    int t = compute_total(qty, price);
    log_int("order total ", t);
    return t;
}
API void init_state(int seed) {
    for (int i = 0; i < 64; i++) g_state[i] = seed * (i + 1);
    log_msg("state initialized");
}
API int step_state(int k) {
    int s = 0;
    for (int i = 0; i < 64; i++) { g_state[i] = (g_state[i] * 1103515245 + 12345) & 0x7fffffff; s ^= g_state[i]; }
    return s + k;
}
API int run_sim(int seed, int steps) {
    init_state(seed);
    int acc = 0;
    for (int i = 0; i < steps; i++) acc += step_state(i);
    log_int("sim result ", acc);
    return acc;
}
API int find_route(int from, int to) {
    if (from == to) { log_msg("route: same city"); return 0; }
    int d = absdiff(from, to) * 7 + mix2(from, to) % 5;
    log_int("route distance ", d);
    return d;
}
API int load_cargo(int weight) {
#ifdef V2
    if (weight > 40000) { log_msg("cargo: overweight"); return -2; }
#endif
    if (weight > 44000) { log_msg("cargo: too heavy"); return -1; }
    log_int("cargo loaded ", weight);
    return weight / 1000;
}
#ifndef V2
API int legacy_check(int a) {
    log_msg("legacy check running");
    return a * 3 + 1;
}
#endif
#ifdef V2
API int new_feature(int a) {
    log_msg("new feature enabled");
    return a * 5 - 2;
}
API int new_helper(int a, int b) { return (a << 2) ^ (b * 9) ^ 0x5bd1e995; }
#endif
API int pay_driver(int km) {
    int base = km * 12;
    if (km > 500) base += 200;
    log_int("driver pay ", base);
    return base;
}
API int fuel_needed(int km, int per100) { log_msg("fuel estimate"); return km * per100 / 100; }
API int trip(int from, int to, int weight) {
    int d = find_route(from, to);
    int c = load_cargo(weight);
    if (c < 0) return c;
    return pay_driver(d) + fuel_needed(d, 32);
}

// ---- classes and vtables ----
struct EXPORT Shape {
    int k;
    Shape(int k);
    virtual int area() const;
    virtual int perim() const;
    virtual int sides() const;
    virtual const char* name() const;
};
struct EXPORT Circle : Shape {
    Circle(int r);
    int area() const override;
    int perim() const override;
    int sides() const override;
    const char* name() const override;
};
struct EXPORT Square : Shape {
    Square(int s);
    int area() const override;
    int perim() const override;
    int sides() const override;
    const char* name() const override;
};
struct EXPORT Hexagon : Shape {
    Hexagon(int s);
    int area() const override;
    int perim() const override;
    const char* name() const override;
};
NI Shape::Shape(int k) : k(k) {}
NI int Shape::area() const { return k * k * 5 + 1; }
NI int Shape::perim() const { return k * 9 - 4; }
NI int Shape::sides() const { return k > 0 ? 0 : -1; }
NI const char* Shape::name() const { return "generic shape"; }
NI Circle::Circle(int r) : Shape(r) {}
NI int Circle::area() const { return k * k * 314 / 100; }
NI int Circle::perim() const { return k * 628 / 100; }
NI int Circle::sides() const { return k < 0 ? 1 : 0; }
NI const char* Circle::name() const { return "circle shape"; }
NI Square::Square(int s) : Shape(s) {}
NI int Square::area() const { return k * k; }
NI int Square::perim() const { return k << 2; }
NI int Square::sides() const { return k >= 0 ? 4 : 2; }
NI const char* Square::name() const { return "square shape"; }
NI Hexagon::Hexagon(int s) : Shape(s) {}
NI int Hexagon::area() const { return k * k * 2598 / 1000; }
NI int Hexagon::perim() const { return k * 6 + (k >> 4); }
NI const char* Hexagon::name() const { return "hexagon shape"; }

API int describe(const Shape* s) {
    log_msg(s->name());
    log_int(" area ", s->area());
    log_int(" perim ", s->perim());
    return s->sides();
}
API int shapes_demo(int k) {
    Circle c(k);
    Square q(k + 1);
    Hexagon h(k + 2);
    Shape g(k + 3);
    return describe(&c) + describe(&q) + describe(&h) + describe(&g);
}

API void sink() {
    process_order("12", "300");
    run_sim(7, 3);
    trip(1, 9, 30000);
    shapes_demo(3);
    log_int("x", hash_u(5) + fnv1a("abc") + (int)to_mph(100.0) + (int)gravity_force(2.0f) +
                     (int)wheel_rpm(30.0, 0.5) + gcd_i(12, 18) + clamp_i(5, 0, 3) + popcount_u(255) +
                     (int)tri(9) + sign3(1, 2, 3) + (int)rotl7(3) + median3(3, 1, 2) + digits10(12345));
#ifndef V2
    legacy_check(4);
#else
    new_feature(4);
    new_helper(1, 2);
#endif
}
