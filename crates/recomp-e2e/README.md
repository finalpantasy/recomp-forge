# recomp-e2e

Test-only crate (`publish = false`). It runs the whole Switch pipeline on code we compile
ourselves and checks the recompiled result against the original machine code.

1. `tests/corpus/corpus.c` (15 leaf integer functions: loops, a 12-case jump-table switch,
   multiply-high, SWAR bit tricks, conditional selects, buffer reads and writes through a
   pointer argument) is compiled with
   `clang --target=aarch64-linux-gnu -O2 -mgeneral-regs-only -fno-vectorize -fno-slp-vectorize -fPIC -shared -nostdlib -fuse-ld=lld`.
2. `recomp_nx::fromelf::build_nso` turns the `.so` into an NSO (LZ4-compressed);
   `Module::from_bytes` + `to_elf` (relocations applied, base `0x10000`) turn it back into an
   ELF; `recomp_core::Image::parse` loads it; `recomp_cfg::analyze` builds the CFGs; the
   Program goes through JSON and back; `recomp_lift::lift_program` + `c_backend::emit_unit`
   emit C for every corpus function (0 unhandled instructions is asserted).
3. The emitted C, `recomp_rt.h` and a stub file (`rf_dispatch` / `rf_unhandled` print and
   abort) are built into one DLL with `x86_64-w64-mingw32-clang -O2 -shared`.
4. For each function `recomp_oracle` runs 2,000 seeded random inputs: Unicorn executes the
   original AArch64 code from the converted image, the candidate is the lifted function in
   the DLL. Compared: x0 (not for the `void` function), x19-x29, sp, and the 64-byte argument
   buffer. Any mismatch fails the test and prints the shrunk input, the case TOML and the
   lifted C of that function.
5. A negative control checks `mulhi_u`'s case against the lifted `mulhi_s` and requires the
   oracle to report a mismatch.

## Run

```
CARGO_TARGET_DIR=A:/dev/recomp-forge-targets/e2e \
  cargo --config <patch.toml from crates/recomp-oracle/BUILDING.md> test --release -p recomp-e2e -- --nocapture
```

Unicorn needs the setup in `crates/recomp-oracle/BUILDING.md` (cmake, ninja, `LIBCLANG_PATH`).
The clang directory comes from `RECOMP_CLANG_DIR` (it must hold `clang.exe` and
`x86_64-w64-mingw32-clang.exe`, as llvm-mingw does), else `A:/dev/toolchains/llvm-mingw/bin`;
when neither exists the test prints a note and passes without checking anything. Build
outputs (`corpus.so`, `corpus.nso`, `corpus.elf`, `program.json`, `lifted.c`, `lifted.dll`)
stay in `<target>/tmp/recomp-e2e/`.

## Result (2026-12-10, release build, about 30 s)

| function | guest instructions | blocks | inputs | result |
|---|---:|---:|---:|---|
| sum_bytes | 13 | 5 | 2000 | 0 mismatches |
| collatz_steps | 17 | 6 | 2000 | 0 mismatches |
| classify | 45 | 15 | 2000 | 0 mismatches |
| mulhi_u | 2 | 1 | 2000 | 0 mismatches |
| mulhi_s | 2 | 1 | 2000 | 0 mismatches |
| popcount_swar | 13 | 1 | 2000 | 0 mismatches |
| mix64 | 10 | 1 | 2000 | 0 mismatches |
| clamp | 5 | 1 | 2000 | 0 mismatches |
| absdiff_max | 7 | 1 | 2000 | 0 mismatches |
| reverse_buf | 14 | 4 | 2000 | 0 mismatches |
| xor_stream | 22 | 5 | 2000 | 0 mismatches |
| checksum_words | 14 | 4 | 2000 | 0 mismatches |
| div_mod | 8 | 3 | 2000 | 0 mismatches |
| clz_or | 6 | 1 | 2000 | 0 mismatches |
| find_byte | 14 | 7 | 2000 | 0 mismatches |

Negative control: caught after 1 input, shrunk to `1, -1`.

## Glue this crate does locally (wanted upstream)

* The oracle starts Unicorn at `case.entry()`, which is always the code base. To run a
  function inside a whole image (needed so ADRP pages and jump tables resolve), the test
  gives `UnicornRef` a copy of the case with `code_base` set to the function and the code
  region marked as data, so it is reloaded from the shared window each run. An `entry`
  field in `CodeSpec` (separate from `base`) would remove this.
* The final pc is not compared: lifted C returns to its caller without writing `r->pc`, while
  the oracle expects pc = sentinel by default. Either the C backend writes `r->pc = r->x[30]`
  on `RET`, or lifted candidates are documented as `compare.pc = false`.
