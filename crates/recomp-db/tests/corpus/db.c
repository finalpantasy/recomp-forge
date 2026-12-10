/* Generated-test corpus for recomp-db. Freestanding; every function noinline. */
#define NI __attribute__((noinline, used))
struct S { char pad[0x48]; int hot; int cold; };
struct ops { int (*a)(int); int (*b)(int); int (*c)(int); };


static const unsigned short wide[] = {'w','i','d','e','_','t','x','t',0};

static volatile int sink;

NI int leaf(int x) { sink = x ^ 0x13572468; return x + 1; }
NI int mid_a(int x) { return leaf(x) + 2; }
NI int mid_b(int x) { return leaf(x * 3) + 5; }
NI int top(int x) { return mid_a(x) + mid_b(x); }
NI int get_hot(struct S *s) { return s->hot; }
NI void set_hot(struct S *s, int v) { s->hot = v; }
NI const char *get_msg(void) { return "hello-corpus-string"; }
NI const unsigned short *get_wide(void) { return wide; }
NI int op_a(int x) { return x + 11; }
NI int op_b(int x) { return x * 12; }
NI int op_c(int x) { return x - 13; }
const struct ops table = { op_a, op_b, op_c };
NI int call_table(int i) { const struct ops *p = &table; __asm__("" : "+r"(p)); return p->b(i); }

#ifdef _WIN32
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);
NI unsigned long tick(void) { return GetTickCount(); }
#endif

NI int start(void) {
  struct S s;
  set_hot(&s, 7);
  int r = top(get_hot(&s)) + call_table(2) + (int)(long)get_msg() + (int)(long)get_wide();
#ifdef _WIN32
  r += (int)tick();
#endif
  return r;
}
#ifndef _WIN32
int main(void) { return start(); }
#endif
