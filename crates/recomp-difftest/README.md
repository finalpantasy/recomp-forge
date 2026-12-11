# recomp-difftest

Differential tester for lifted x86-64 (System V ELF) code. It picks leaf and near-leaf functions
from a CFG program, lifts them with `recomp-lift`, compiles one test DLL with mingw clang
(`-DRF_X86_X87_NAN=1`), then runs random register and memory states through Unicorn (original
bytes, same addresses) and through the DLL, and writes a ranked mismatch report.

```
recomp-difftest run <elf> --program program.json -o <out> [--max 3000 --inputs 24 --jobs 6]
recomp-difftest report -o <out>          # rebuild report.md from results.jsonl
recomp-difftest one --binary <elf> --dll <out>/build/difftest.dll --selection <out>/selection.json --entry <hex>
```

Output in `<out>`: `selection.json`, `build/` (lifted C, DLL), `results.jsonl`, `results.json`
(ranked), `report.md`.

- Selection: no indirect calls or jumps, no x87, no cpuid/syscall/rdtsc/FS/GS; callees of near-leaves
  (up to level 2) are lifted too. Picks cover each mnemonic in several functions before filling at random.
- Compared: tier 1 = rax, rdx, callee-saved registers, rsp, rip, xmm0-1, MXCSR control bits and every
  byte of heap, stack and written image pages (plus stray image writes by the lifted code only).
  Tier 2 = other registers the ABI lets a callee clobber (the lifter drops dead writes there, so it is
  informational). Flags are not compared.
- Inputs where the original faults or exceeds the instruction limit are skipped and never reach the
  lifted code. Workers are separate processes: a crash or hang of lifted code costs one function.
- The test copy of `rf_host` is bounds-checked (out-of-window accesses go to a dummy buffer and are
  counted) because Unicorn drops address bits above 47 and so accepts addresses the lifted code
  would not.
- Suspect instruction: the last original instruction that wrote the first differing register or
  byte, found by tracing the original run of the failing input. It marks where the value is produced.
- `--backend clift` builds the same DLL from `recomp-clift` objects instead of lifted C: the
  shipped Native ABI with register promotion and native SSE add/sub/mul/div, plus bounds-checked
  guest memory (`rf_oob_abort`) and the Unicorn NaN pick for two-NaN SSE operands. Selection,
  inputs, tiers and report format are the same as `--backend c`.
- Needs: mingw clang (`RECOMP_CLANG_DIR`, PATH, or `--cc`) and the Unicorn build setup from
  `crates/recomp-oracle/BUILDING.md`. The test `tests/synthetic.rs` skips without clang.

## Build environment (Windows)

`unicorn-engine-sys` runs bindgen and cmake at build time, so a clean target dir needs all of this
(proved on a fresh `CARGO_TARGET_DIR`):

```
PATH += <libclang dir>;<cmake bin>;<llvm-mingw bin>      # libclang.dll and its dependent DLLs together
LIBCLANG_PATH=<libclang dir>
BINDGEN_EXTRA_CLANG_ARGS=-isystem <clang resource include> -isystem <ucrt64 include>
cargo --config <patch.toml> test --release -p recomp-difftest
```

`patch.toml` must patch `unicorn-engine-sys` to the symlink-free copy (see
`crates/recomp-oracle/BUILDING.md`); without it cmake fails on the symlink privilege. A missing
`BINDGEN_EXTRA_CLANG_ARGS` shows up as bindgen not finding libclang or system headers. On this PC the
whole set is in `A:/dev/recomp-forge-targets/b.ps1`. Building without Unicorn is not possible: the
tool exists to run the original code in it.
