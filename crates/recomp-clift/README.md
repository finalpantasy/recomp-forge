# recomp-clift

Cranelift backend for recomp-lift IR. It turns the lifted IR straight into machine code (COFF
objects), with no C and no clang for the bulk of the game, and links the same `lifted.dll` that
the C backend produces: same `f_<addr>` functions, same `rf_dispatch_table` / `rf_lookup`
contract, same exports.

## One-command build

```
recomp-clift build <elf> --program program.json -o <dir> --jobs 12 \
    --cc <path>/x86_64-w64-mingw32-clang.exe \
    --hooks crates/recomp-boot-linux/c/hooks.c
```

This lifts every function, compiles 96 shards with Cranelift on `--jobs` threads into
`<dir>/o/clift_NNNN.o`, writes `<dir>/c/{recomp_rt.h,protos.h,dispatch.c,clift_support.c}`,
compiles those and `hooks.c` with clang, and links `<dir>/lifted.dll` using the C build's flags
(`-shared -Wl,--exclude-all-symbols`). Leave out `--cc`/`--hooks` to stop after the objects.

Options:

- `--cpu x86-64-v2` (default), `x86-64-v3` or `native`. v2 runs on Intel Nehalem (2008), AMD Bulldozer (2011) and later CPUs.
  The CPU level changes the DLL size by 0.1%.
- `--opt speed` (default) or `none`.
- `--no-promote`: keep guest registers in memory (slightly smaller and slower).
- `--hot <file>`: guest function addresses (hex, one per line) to build as clang `-O2` C units
  (`c/hot_NNNN.c`) inside the same DLL. `recomp-clift hot-list` writes such a file from a boot
  log (callers of the most-called imports).

## Timings (ATS Linux 1.62: 161,750 functions, 8.96 M instructions, 12 threads)

| path | wall | DLL |
|---|---|---|
| `recomp-clift build ... --cc ... --hooks ...` (v2, speed) | **18.3 s** (lift + Cranelift 12.7 s, C + link 3.9 s) | 181 MB |
| same, with 2,000 hot functions through clang -O2 | 44 s | 178 MB |
| clang -O1 C build (`recomp-lift --shards 200` + 997 clang units) | over 10 min (2,635 cpu-s of clang) | 195 MB |

The Cranelift DLL boots ATS to the same stop as the clang DLL: identical game.log text,
identical guest state at the stop, and import-call counts within 0.1%. Boot time to the game's
"init ver" line matches clang within run-to-run noise. Numbers and method are in
`docs/research/cranelift-backend.md`.

## Other commands

- `equiv`: lift a random sample of program functions and compare JIT runs with
  `recomp_lift::interp` on random registers and memory.
- `speed`: compile throughput and coverage per Cranelift configuration. Can also write a C
  sample for clang timing.
- `hot`: hot-loop benchmarks (JIT vs the C build of the same loops).
