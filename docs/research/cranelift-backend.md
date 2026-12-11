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
for missed-function recovery and mod support. Phase 2 below links the whole DLL from Cranelift objects and boots it.

## Phase 2: lifted.dll from Cranelift objects, booted

`recomp-clift build <elf> --program program.json -o <dir> --jobs 12` lifts and compiles 96
shards on 12 threads and writes one COFF object per shard. It also writes `protos.h`, a
`dispatch.c` with the same text contract as the C backend (`rf_dispatch_table`,
`rf_dispatch_count`, `rf_lookup`) and `clift_support.c`, which holds out-of-line wrappers
`rfc_fpop_s/d/s2` and `rfc_rdrand` around the header's inline helpers. The objects call
these wrappers. `build-clift/build.sh` then compiles `dispatch.c`, the loader's `hooks.c` and
the support unit with clang `-O1` and links them with the same flags as `build/relift.sh`
(`-shared -Wl,--exclude-all-symbols`). Calls between lifted functions are direct rel32
calls (hidden linkage). Stack probes are inline, so no `__cranelift_probestack` is needed. No
unwind info is emitted, which is fine here because `rfb_resume` restores frames by hand and
nothing uses SEH across lifted frames.

| step | Cranelift path (wall) | clang path (wall, `relift.sh`) |
|---|---|---|
| lift + code generation | 21.2 to 28.6 s (lift 53 to 68 cpu-s, Cranelift 159 to 204 cpu-s, 12 threads) | lift and C emit 60 s, then clang over 997 units: the 540 s `timeout` round ends before all units are done (2,635 cpu-s per full build) |
| dispatch.c + hooks.c + support | 4.9 to 5.5 s | in the above |
| link | 0.8 to 1.2 s | similar |
| **total** | **27 to 35 s** | **over 10 minutes**, needing more than one `relift.sh` round |

The DLL is 333 MB (clang `-O1`: 195 MB). Its export table equals the clang DLL's: the same 6
names (`rf_dispatch_count`, `rf_dispatch_table`, `rf_lookup`, `rfb_call`, `rfb_resume`,
`rfb_set_hooks`), checked with `llvm-objdump -p`. Imported DLLs are identical too.

**Boot** (main eeeb616, same lifter and loader for both, `recomp-boot-linux` from the
linux-boot target, 240 s limit, private home `run-clift/home` for runs 4 and 5):

| run | DLL | stop | game.log lines | import calls |
|---|---|---|---|---|
| clift-0-clang, clift-3-clang, clift-5-clang | clang | host 0xc0000005 in guest `f_1bf3830`+0x143 (read of -1) | 352 | 12,766,683 / 12,749,043 / 12,779,579 |
| clift-1 | Cranelift | same function, same guest registers and call chain | (not kept) | 12,755,077 |
| clift-2, clift-4 | Cranelift | 240 s time limit (no crash) | 14,327 (log size cap) | 449,304,431 / 317,370,135 |

The first 351 game.log lines match between the clang and Cranelift runs, apart from
timestamps. Both reach `[sys] Unable to connect to X server.` and
`[gl] Failed to resolve glXSwapIntervalSGI`. The clang DLL then crashes every time (3 of 3) in
`f_1bf3830`, an X input-method setup function (strings `clientWindow`, `focusWindow`,
`inputStyle`; `recomp-triage crash`), at the same place that 1 of 3 Cranelift runs crash.
The other 2 Cranelift runs continue to `[net] LOG INFO: Started` and
`Setting UI reference mode to: 1440x900`, then enumerate sound drivers without end
(`[sound] Driver 13970 = (0 Hz)`) until the time limit. That loop is an HLE issue for the boot
worker. The crash in `f_1bf3830` is timing- or memory-content-dependent (the X display state
after a failed connect), not a backend bug: both backends hit it in the same guest function
with identical guest state. The boot worker's `boot40` stop in `f_22f0610` was not reproduced
in these runs.

## Round 3: portable CPU level, size, boot time, tier-up

**CPU level.** `--cpu x86-64-v2` (the default) builds the ISA from explicit flags (SSE3,
SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B). `x86-64-v3` adds AVX, AVX2, BMI1, BMI2, FMA and
LZCNT. `native` keeps cranelift-native detection. The v2 DLL and the native DLL differ in size
by 0.1% (180.9 MB and 180.7 MB). Both boot to the same stop as the clang DLL.

**Size.** The 333 MB DLL came from register promotion. Every call stored every register the
function writes and reloaded every register it uses, and each flag write was a separate
read-modify-write of rflags. Two changes fixed this. A forward dataflow pass now tracks
"maybe dirty since the last flush" and a backward pass tracks "live after the reload", so a
flush stores only dirty registers and a reload loads only live ones. Dirty flags are also
merged into one rflags read-modify-write.

| build | DLL | objects | Cranelift cpu-s |
|---|---|---|---|
| round 2: promote, flush all written, reload all used (native) | 332.9 MB | 344.5 MB | 159 to 204 |
| round 3: planned flush and reload, merged flags (v2) | **180.9 MB** | 192.5 MB | 91 to 103 |
| round 3, native CPU | 180.7 MB | 192.2 MB | 106 |
| round 3, no promotion (v2) | 176.5 MB | 188.1 MB | 77 |
| clang -O1 (C backend) | 195.1 MB | | 2,635 (clang) |

The Cranelift DLL is now 7% smaller than the clang one. Promotion costs 2.5% of size over
no promotion. Compile time fell too, because there is less code to compile.

**Boot time** to the game.log line `American Truck Simulator init ver` (the game's own
timestamp, seconds since its log opened). BelowNormal, `run-clift/home`, 30 to 45 s limit, same
loader binary within each block. The machine was shared with other game and build jobs.

| DLL | runs (s) | median |
|---|---|---|
| Cranelift v2, speed | 6.26, 6.14, 6.30; interleaved 6.87, 7.98, 6.65 | 6.48 |
| clang -O1 | 7.59, 6.89, 6.70; interleaved 5.98, 6.25, 6.88 | 6.79 |
| Cranelift native | 6.92, 6.83 | 6.87 |
| tiered (2,000 hot functions through clang -O2) | 7.11, 7.86; interleaved 7.24, 5.61, 5.17 | 7.11 |

The spread within one DLL (about 2 s) is larger than any gap between DLLs, so boot time does
not separate the backends. Up to `init ver`, the time goes mostly to the loader's import
handling (12.7 M import calls before the stop), not to lifted code. Every run of every DLL
produces the same first 351 game.log lines (identical md5 with timestamps stripped, checked on v2, native, clang and tiered). Every run
stops with the same guest call chain and registers in the X input-method function `f_1bf3830`,
except two runs that get past it: tiered interleaved run 2 here, and two Cranelift runs in
round 2. The crash is timing-dependent and not tied to the backend.

**Tier-up prototype.** `--hot <file>` routes the listed functions to clang `-O2` C units
(`c/hot_NNNN.c`, from `emit_unit_x64` with calls to other lifted functions rewritten to direct
calls) in the same DLL. `hot-list` builds the list from a boot log: it takes the callers of the
most-called imports (vsnprintf, malloc, free, mutex lock and unlock, memcpy, bzero, FMOD
getDriverInfo), found through their PLT stubs. That gives 2,607 functions, capped at 2,000.
The tiered DLL boots identically. It does not move boot time measurably, and it lengthens the
build from 18 s to 44 s because of the 14 `-O2` units. The loader has no per-function counts, so
this hot list is a weak proxy. A real tier-up needs a sampling profile or entry counters in
`rfb_call` and `rf_dispatch`.

**One-command build** (v2, speed, 12 threads): `recomp-clift build <elf> --program
program.json -o <dir> --jobs 12 --cc <clang> --hooks <hooks.c>` takes 18.3 s wall (lift +
Cranelift 12.7 s, C units + link 3.9 s). The export table is identical to the clang DLL's.

## Round 4: Cranelift codegen against the real CPU (difftest)

`recomp-difftest run ... --backend clift` builds the test DLL from `recomp-clift` objects in
the shipped Native ABI (promotion, native SSE add/sub/mul/div, v2 ISA) with bounds-checked
guest memory, and runs the same selection, inputs (16 per function), tiers and report as the
C backend against Unicorn. All 44,831 testable functions of the whole-game program, same commit:

| backend | clean | mismatch, tier 1 | mismatch, tier 2 only | crash | hang | unhandled | untestable |
|---|---|---|---|---|---|---|---|
| C (clang -O1) | 41,121 | 0 | 1,143 | 1 | 0 | 0 | 2,566 |
| Cranelift, first run | 41,118 | 16 | 1,131 | 0 | 0 | 0 | 2,566 |
| Cranelift, with `oracle_nan` | 41,122 | 0 | 1,143 | 0 | 0 | 0 | 2,566 |

The tier-2 sets are identical (same 1,143 functions), so they come from the lifter's dead
caller-saved writes, not from either backend.

**The 16 first-run tier-1 failures were the oracle, not Cranelift.** Every one is an SSE
scalar result where both operands are NaN (for example `subss` with a = `0xfffff8ff`,
b = `0xffffffff`: the host CPU returns a, Unicorn returns b). Intel SDM vol. 1 table 4-7 says
SSE returns the first operand; QEMU 5 (Unicorn) applies the x87 larger-significand rule. The C
backend only passed because difftest builds it with `-DRF_X86_X87_NAN=1` to copy Unicorn. The
native Cranelift lowering runs the host instruction, so it already has the hardware rule the
shipped build wants. Fix: `Options::oracle_nan` (difftest only) sends the two-NaN case to the
`rfc_fpop_*` helper, which the oracle build compiles with the Unicorn rule; every other input
still runs the native instruction. After the fix all 16 are clean and the counts match C.

**C-only crash:** one function (195 instructions) segfaults in the C build on input 0 and is
clean under Cranelift (8 runs). Reported to the lifter owner.

**jrcxz / loop probes** (`tests/probe.rs`, `-- --ignored --nocapture`): both are now Clean.
The lifter models jrcxz/jecxz/loop/loope/loopne; the old "Unhandled" was a lifter gap that is
gone, not a harness problem. The probes now assert Clean.

## Reproduce

```
recomp-clift equiv --binary <elf> --program program.json --sample 1000 --runs 8
recomp-clift speed --binary <elf> --program program.json --configs none-p,speed-p --every 50 --c-out <dir>
recomp-clift hot --c-out <dir>   # then clang -O1/-O2 hot.c driver.c
recomp-clift build <elf> --program program.json -o build-clift --jobs 12   # then build-clift/build.sh links lifted.dll
```
