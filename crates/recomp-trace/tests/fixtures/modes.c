// bpcov fixture: the mode argument (last character of the command line) selects the functions run.
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void __stdcall Sleep(unsigned);
__declspec(dllimport) char *__stdcall GetCommandLineA(void);

static volatile int sink;
#define F(n, k) __attribute__((noinline)) int n(int x) { sink += x * k; sink ^= k; return x * k + sink; }
F(common_a, 3)
F(common_b, 5)
F(only_m1_a, 7)
F(only_m2_a, 11)
F(only_m2_b, 13)
F(late_fn, 17)

__attribute__((force_align_arg_pointer)) void start(void) {
    const char *c = GetCommandLineA();
    while (c[1]) c++;
    int mode = *c - '0';
    unsigned code;
    common_a(1);
    common_b(2);
    if (mode == 1) {
        only_m1_a(3);
        code = 11;
    } else if (mode == 2) {
        only_m2_a(4);
        only_m2_b(5);
        code = 12;
    } else {
        Sleep(1500);
        late_fn(6);
        code = 7;
    }
    ExitProcess(code);
}
