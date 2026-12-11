# Cranelift backend for recomp-lift IR (prototype)

Crate: `crates/recomp-clift` (branch `claude/clift`). Cranelift 0.136, from crates.io.

## Result

Cranelift compiles the IR of the whole ATS Linux 1.62 binary (161,750 functions, 8.96 M guest
instructions) in **139 cpu-s at `opt_level=speed`** and **107 cpu-s at `opt_level=none`**, one
thread, including object-file emission. The clang `-O1` build of the same game costs 2,635 cpu-s.
On an identical sample of 3,235 functions, Cranelift is 9.2x (speed) to 11.5x (none) faster than
clang `-O1` and 12.5x to 15.5x faster than clang `-O2`. Coverage is 100% of functions. On 1,000
random ATS functions run against the interpreter, there were 0 mismatches.

## What was built

- `Translator`: IR to Cranelift IR for every op the x86-64 frontend emits: integer ALU, widths,
  extensions, compares and selects, loads and stores, calls (direct, indirect through
  `rf_lookup`, `rf_dispatch`), branches, jump-table switches, tail calls, runtime hooks (cpuid,
  rdtsc, xgetbv, syscall, rdrand, unhandled) and fs/gs base. SSE scalar add, sub, mul and div
  (f32 and f64) are lowered to host instructions. Other FP ops call a `rf_fpop_{s,d,s2}(code, a,
  b, c)` helper. The packed-NZCV flag ops (`SetFlags`, `ReadFlag`, `FlagOf`) are AArch64-only and
  never appear in x86-64 IR; they are reported as unsupported, which sends the function back to
  the C path.
- Two modes. **Native** uses the `recomp_rt.h` ABI: `void f_<addr>(GuestRegsX64 *r, GuestMem *m)`,
  rflags bits, the write masks on x87_top, x87_sw and mxcsr, and guest memory at
  `base + (a - guest_base)`. **Oracle** uses flat registers and the interpreter's hashed memory and
  call hooks, so the interpreter can serve as the reference.
- **Register promotion** (`promote`): each guest register a function touches is held in an SSA
  variable. It is loaded at entry and stored only before calls, hooks and returns. clang cannot
  do this for the C output: guest memory is reached through a `uint8_t *`, so every guest store
  may alias the register struct, and clang has to reload `r->gpr[n]` after each one.
- Object output through `cranelift-object` (COFF on this host): one object per 2,000 functions,
  `f_<addr>` exported, everything else imported by name.

## Correctness

| check | result |
|---|---|
| 1,500 random IR functions (every lowered op, branches, switches, calls, hooks, FP), 4 configs (opt none/speed x promote on/off), 3 random inputs each, vs `interp::run` | 0 mismatches (unit test) |
| 3 hot loops lifted from x86 bytes by the real frontend, vs interpreter | 0 mismatches (unit test) |
| Native layout: rflags bits, masks, xmm/ymmh slots, fs base hook, GuestMem loads/stores | passes (unit test) |
| **ATS sample: 1,000 random functions** (seed 1), lifted and optimized as in the build (`sysv_abi`), 2 configs (none + no promote, speed + promote) x 8 random register/memory states, compared on all registers, every written byte and the call/dispatch/unhandled trace | **0 mismatching functions**; 15,731 runs matched, 2,445 runs skipped (interpreter step limit of 200 k); 136 further functions skipped because every run hit the limit |
| Hot loops: native Cranelift code vs the clang build of the C backend's output | identical result checksums (rax sum, destination buffer hash) |

Limit: the oracle is the interpreter of the same IR. These checks validate the backend, not
the lifter. Hooks are counted as equal when they see the same registers. Native-mode
correctness for real runtime calls (`rf_lookup`, a linked `rf_dispatch`) has not been tested
inside the game.

## Compile speed

Single thread, release build, BelowNormal priority on a shared machine (other jobs were running;
treat the numbers as +-15%). Lift + optimize (both paths pay this): 45.7 s for the whole game.

| backend | functions | guest insns | cpu-s | functions/s | insns/s | whole game, cpu-s |
|---|---|---|---|---|---|---|
| Cranelift `none` + promote (CLIF build 9.9 s, codegen+emit 97.2 s) | 161,750 | 8,959,984 | 107.1 | 1,511 | 83,700 | **107** (measured) |
| Cranelift `speed` + promote (CLIF build 9.5 s, codegen+emit 129.4 s) | 161,750 | 8,959,984 | 138.8 | 1,165 | 64,500 | **139** (measured) |
| Cranelift `none`, sample | 3,235 | 173,994 | 1.96 | 1,650 | 88,800 | |
| Cranelift `speed`, sample | 3,235 | 173,994 | 2.44 | 1,326 | 71,300 | |
| clang `-O1`, same sample (21 C units, 30.1 MB, sequential wall time) | 3,235 | 173,994 | 22.5 | 144 | 7,700 | 1,125 (x50 projection); 2,635 (real build) |
| clang `-O2`, same sample | 3,235 | 173,994 | 30.4 | 106 | 5,700 | 1,520 (x50 projection) |

The sample is every 50th function in program order. The real clang build costs more than the
x50 projection because its 797 big-function units are larger, and clang's cost grows faster
than linearly with function size.

Object size: 347 MB of COFF at `speed` (377 MB at `none`) for the whole game, in 81 objects.

## Generated-code speed (hot loops)

64 KiB per call, best of 5 x 2,000 calls, ns per byte. Each loop was hand-assembled in x86-64,
lifted by the real frontend and optimized with `sysv_abi`. The clang build is `hot.c` from
`emit_unit_x64` plus a C driver. Values are from the second and third runs, which agree within
10%. The first run was noisy.

| loop | clang -O1 | clang -O2 | clift none | clift none + promote | clift speed | clift speed + promote |
|---|---|---|---|---|---|---|
| byte memcpy | 0.92-1.01 | 1.01-1.02 | 1.18-1.29 | 0.70-0.78 | 1.00-1.06 | **0.58-0.60** |
| qword memcpy | 0.125 | 0.12 | 0.10-0.13 | 0.073 | 0.09-0.11 | **0.049-0.055** |
| FNV-1a | 0.92-0.93 | 0.86-0.88 | 1.27-1.32 | 0.79 | 1.02-1.05 | **0.77** |

With promotion, Cranelift `speed` beats clang `-O2` on these loops by 1.1x to 2.3x. The gain
comes from keeping registers in host registers instead of from better codegen. Without
promotion, Cranelift runs at 0.85x to 1.3x the speed of clang -O2. These are three small loops, not a measurement
of the whole game. Code that calls an FP helper is slower than clang, which inlines `rf_fpop_*`.
In ATS, 192,699 FP ops in 9,620 functions (5.9%) still go through the helper; 177,874 are native.

## Design: object files or a lazy JIT

**A. Object files in place of C units (AOT).** Emit one COFF/ELF object per shard and link it
into the existing DLL with `dispatch.c` unchanged. Cost: 139 cpu-s for the whole game at
`speed`, against 2,635 cpu-s for clang `-O1`. Spread over 12 threads, that is about 12 s of wall
time against about 4 minutes today. Needed in the runtime: non-inline exported `rf_fpop_s/d/s2`,
`rf_rdrand`, `rf_seg_base` and the other hooks. The C header has these as `static inline`; the
same source compiled once into the runtime would serve. Lifting (45.7 s) becomes the largest
cost and is parallel per function.

**B. Lazy JIT in the runtime.** `rf_lookup` misses, the runtime lifts and compiles that one
function on first call, and the result goes to a disk cache keyed by (function bytes hash,
lifter version). Average cost is 0.86 ms per function at `speed` and 0.66 ms at `none`, plus
about 0.28 ms of lifting. The runtime would need the CFG, the lifter and Cranelift linked in, W^X JIT memory, thread-safe patching of the dispatch table, and a story for
functions the CFG missed. The upside: only reached functions are compiled, and new code (mods,
missed functions) can be lifted at run time. No run-time reach data for ATS exists yet, since
the game currently stops before the first frame. If a session reaches 30,000 functions, the
first run spends about 34 s of lift and compile time spread over startup, with stutter. With the cache,
later runs pay nothing.

**Tier-up.** Promoted Cranelift code already matches or beats clang `-O2` on integer loops, so
a clang tier is only worth it for the hot FP code that still calls helpers. A cheaper fix is
to lower more SSE ops natively (min, max, sqrt, compare and convert are the likely candidates; the per-op histogram of the
192 k helper calls was not collected).

**Recommendation: build A next.** It replaces 2,635 cpu-s with 139 cpu-s and keeps the
runtime, linker, `dispatch.c` and debugging story as they are. It also falls back per function
to the C path for anything unsupported. The lazy JIT (B) solves a problem we no longer have:
when the whole game compiles in about 12 s of wall time, compiling only reached functions saves
seconds, and it adds a JIT, a cache and run-time lifting to the shipped runtime. Keep B for later,
for missed-function recovery and mod support. Before switching the default, link one Cranelift
shard into the DLL and boot to `main` (not done here: the brief excluded running the game).

## Reproduce

```
recomp-clift equiv --binary <amtrucks> --program program.json --sample 1000 --runs 8
recomp-clift speed --binary <amtrucks> --program program.json --configs none-p,speed-p --every 50 --c-out <dir>
recomp-clift hot --c-out <dir>   # then clang -O1/-O2 hot.c driver.c
```
