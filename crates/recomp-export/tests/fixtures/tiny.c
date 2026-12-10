volatile int sink;
__attribute__((noinline)) void f0(void) { sink += 1; }
__attribute__((noinline)) void f1(void) { sink *= 3; }
__attribute__((noinline)) int sw(int x) {
    switch (x) {
    case 0: f0(); return 11;
    case 1: f1(); return 23;
    case 2: sink ^= 5; return sink;
    case 3: f0(); f1(); return 47;
    case 4: sink -= 9; return 59;
    case 5: sink <<= 2; return sink + 1;
    case 6: f1(); return sink;
    default: return -1;
    }
}
__attribute__((noinline)) int loop(int n) { int s = 0; for (int i = 0; i < n; i++) s += sw(i) ^ i; return s; }
int main(int argc, char **argv) { sink = loop(argc + 3); return sink & 1; }
