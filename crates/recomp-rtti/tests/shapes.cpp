extern "C" void sink(void*);
struct A { virtual void f(){} virtual void g(){} int a; };
struct B : A { void f() override {} virtual void h(){} };
struct C { virtual void c1(){} };
struct D : A, C { void c1() override {} virtual void d(){} };
struct P { virtual void p()=0; };
struct Q : P { void p() override {} };
namespace ns { template<class T> struct T1 { virtual T get(){ return T(); } }; struct N : A { void g() override {} }; }
struct VB { virtual void vb(){} };
struct VD1 : virtual VB { virtual void d1(){} };
struct VD2 : virtual VB { virtual void d2(){} };
struct Dia : VD1, VD2 { void d1() override {} };
void use(){ C c; sink(&c); VD2 v2; sink(&v2); A a; B b; D d; Q q; ns::T1<int> t; ns::N n; VD1 v; Dia dd; sink(&a);sink(&b);sink(&d);sink(&q);sink(&t);sink(&n);sink(&v);sink(&dd);}
#ifdef _WIN32
extern "C" int _purecall(){return 0;}
#endif
extern "C" __attribute__((noinline, optnone)) void sink(void*){}
#ifdef _WIN32
extern "C" { char tivt[16] __asm__("??_7type_info@@6B@") = {1}; }
#endif
