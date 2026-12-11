# recomp-lift

Static lifter core of recomp-forge: guest machine code (AArch64 today) is lifted per function
into an arch-neutral IR, optimized by separate passes, and emitted as C (primary) or Rust.

```
recomp-lift <binary> <program.json> [--func 0x...] [--lang c|rust] [--no-opt] [--conservative-abi] -o <dir>
```

Input is a `recomp_core::Image` plus a `recomp_core::Program` (blocks, edges, jump tables).
The C output is `lifted.c` plus `recomp_rt.h`, with the ABI shared with the oracle crate:

```c
typedef struct { uint64_t x[31]; uint64_t sp; uint64_t pc; uint64_t nzcv; } GuestRegsA64; // nzcv bits 31..28
typedef struct { uint8_t *base; uint64_t guest_base; uint64_t size; } GuestMem; // host = base + (guest - guest_base)
void f_<addr>(GuestRegsA64 *r, GuestMem *m);
```

Every in-function branch target gets a C label, recovered jump tables become a `switch`,
unresolved indirect jumps call `rf_dispatch`, and unknown instructions call `rf_unhandled`
(and are counted in the lift statistics).

## Pipeline

1. `a64`: decoder + lifter to IR (one `Inst` list per block, block-local SSA temps, guest
   registers read and written explicitly, flags as lazy `SetFlags` records).
2. `passes`: block merging, constant and ADRP address folding, lazy flags (flag reads
   forwarded to the operands of the defining op, dead flag ops removed), dead register-write
   removal under an ABI model (`AbiConfig::default()` for AAPCS64, `conservative()` when
   the calling convention is unknown), temp sweep.
3. `c_backend` / `rust_backend`: source emission.
4. `interp`: IR interpreter used by the tests to prove each pass preserves behavior.

## Supported AArch64 instructions (integer subset)

| Group | Instructions |
|---|---|
| PC-relative | ADR, ADRP |
| Add/sub | ADD, ADDS, SUB, SUBS (immediate, shifted register, extended register; CMP, CMN, MOV to/from SP) |
| Carry | ADC, ADCS, SBC, SBCS (NGC, NGCS) |
| Logical | AND, ANDS, ORR, EOR (immediate and shifted register), BIC, BICS, ORN, EON (TST, MOV, MVN) |
| Move wide | MOVZ, MOVN, MOVK |
| Bitfield | SBFM, BFM, UBFM (LSL/LSR/ASR immediate, SXT*/UXT*, SBFX/UBFX, SBFIZ/UBFIZ, BFI/BFXIL), EXTR (ROR immediate) |
| 1-source | CLZ, CLS, RBIT, REV, REV16, REV32 |
| 2-source | UDIV, SDIV, LSLV, LSRV, ASRV, RORV |
| 3-source | MADD, MSUB (MUL, MNEG), SMADDL, SMSUBL, UMADDL, UMSUBL (SMULL, UMULL...), SMULH, UMULH |
| Conditional | CSEL, CSINC, CSINV, CSNEG (CSET, CSETM, CINC, CNEG), CCMP, CCMN (register and immediate) |
| Branches | B, BL, B.cond, CBZ, CBNZ, TBZ, TBNZ, BR, BLR, RET |
| Loads/stores | LDR/STR B/H/W/X, LDRS B/H/W (unsigned offset, unscaled LDUR/STUR, pre/post-index, register offset with extend, unprivileged LDTR/STTR as plain accesses), LDR literal (W, X, SW), LDP/STP/LDPSW/LDNP/STNP (all index modes), PRFM/PRFUM (no-ops) |
| System | NOP and all HINT space (PAC hints treated as no-ops), CLREX, DSB, DMB, ISB, SB (no integer-state effect) |

Not handled yet (become `rf_unhandled`): the FP/SIMD forms not listed below, atomics (LDADD/CAS...), SVC/BRK, system registers
(MRS/MSR), CRC32, CSDB-style speculation barriers beyond SB.

## Verification (`cargo test --release -p recomp-lift`)

* Decoder unit tests: values worked from the Arm ARM pseudocode for every group above.
* Pass equivalence: six hand-assembled fixtures (sum loop, max via CSEL, multiply-high,
  jump-table switch, ADDS + B.cond carry chain, LDP/STP frame with calls) interpreted before
  and after each pass and after the whole pipeline on 1000 seeded random states each; registers
  live at return, memory and the call/dispatch trace must match.
* Real compiler output (`tests/corpus.rs`): `tests/corpus/corpus.c` (22 integer leaf functions:
  loops, a 16-case jump-table switch, 128-bit multiply-high and add/compare, bit tricks,
  conditional selects, struct field loads and stores, division by constants) is compiled
  with `clang --target=aarch64-linux-gnu -O2 -mgeneral-regs-only -fno-vectorize` and linked
  with lld; blocks come from a local linear-sweep splitter, and the jump table is recovered
  by probing the bounds-checked index register through the IR interpreter. Each function's
  IR (raw and optimized) is checked against a Rust reference on 1000 random inputs (return
  value, callee-saved registers, every byte of memory written).
* Emitted C for all fixtures and corpus functions compiles with `clang -c -O2 -Wall -Werror`;
  emitted Rust parses with `syn`.
* Decoder cross-check (`tests/decoder_xcheck.rs`): 5,000,000 seeded random words; for every
  word our decoder handles (about 1.14 million, 130 printed forms), `disarm64` must decode the
  same instruction (base mnemonic or the alias we print). 0 disagreements. This checks
  encoding coverage and identity, not operand semantics; semantics are covered by the unit
  tests and the corpus.

### Pass statistics on the clang corpus (22 functions, 212 instructions, 0 unhandled)

| Measure | Value |
|---|---|
| Blocks before / after merge | 53 / 53 (0 merged: the linear-sweep splitter only cuts at branch targets, so there is nothing to merge; merging fires on Program inputs that split at calls, see the `frame_calls` fixture) |
| IR ops before / after | 661 / 605 |
| Constants folded | 24 |
| Flag reads forwarded to their defining op | 18 |
| Flag ops removed | 18 |
| Dead register writes removed | 12 |
| Jump tables recovered | 1 (16 cases, compiled to a C `switch`) |

## Next: the x86-64 frontend

The IR was kept arch-neutral so an x86-64 frontend is a new module beside `a64.rs`, not a
rewrite. It would decode with `iced-x86` (already a workspace dependency), map RAX..R15, RSP
and RIP-relative addressing onto the same `ReadReg`/`WriteReg`/`Load`/`Store` ops (a
`GuestRegsX64` struct and register numbering in the C runtime header), and express EFLAGS
through the same lazy pair: `SetFlags` records the operands of ADD/SUB/AND/CMP/TEST and new
`FlagKind`s for INC/DEC (CF preserved), shifts, IMUL and ADC/SBB, while `FlagSel` gains the
x86 conditions (including PF and AF, materialized only when read). Sub-register writes (AL,
AX, EAX zero-extension) become explicit masks in the frontend so the passes stay unchanged;
`AbiConfig` gets a Win64 preset (RCX, RDX, R8, R9 arguments, callee-saved RBX, RBP, RDI, RSI,
R12-R15, XMM6-15). The test pattern carries over directly: decoder unit tests, pass-equivalence
fixtures on random states, a clang `--target=x86_64-pc-windows-msvc -O2` corpus checked
against Rust references, and an `iced-x86` vs. second-decoder cross-check.

## FP/SIMD (C backend; the Rust backend lags)

ABI: `GuestRegsA64` gains `uint8_t v[32][16]; uint32_t fpcr; uint32_t fpsr;` after `nzcv`, so
the integer offsets do not move. In the IR, `v<n>` is two 64-bit registers (`vreg(n, false)`
low half, `vreg(n, true)` high half) plus `REG_FPCR`/`REG_FPSR`; `RegSet` is `u128`.
Why halves instead of a 128-bit value type: every existing pass, the interpreter and both
backends stay on `u64` temps, liveness tracks each half (scalar writes zero the high half,
which DCE can then drop), and every lane op the game needs splits cleanly at 64 bits
(`FTy::S2` runs an f32 op on both lanes of a half; `4S` is two `S2` ops, `2D` two `D` ops).
Shuffles (DUP/INS/EXT/LD1 lanes) are integer shift/mask/multiply ops on the halves.

| Group | Instructions |
|---|---|
| Scalar FP | FADD FSUB FMUL FDIV FNMUL FMAX FMIN FMAXNM FMINNM, FMADD FMSUB FNMADD FNMSUB, FABS FNEG FSQRT FMOV (reg, imm, to/from W/X, X<->V.D[1]), FCVT S<->D, FCMP/FCMPE (reg, #0), FCCMP/FCCMPE, FCSEL, FCVTZS/FCVTZU, SCVTF/UCVTF (GPR and SIMD scalar), FRECPE FRSQRTE FRECPS FRSQRTS (scalar), FADDP scalar, FMUL/FMLA/FMLS by element (scalar) |
| Vector FP (2S, 4S, 2D) | FADD FSUB FMUL FDIV FMAX FMIN FMAXNM FMINNM FMLA FMLS FADDP FRECPS FRSQRTS, FMUL/FMLA/FMLS by element, FABS FNEG FSQRT FRECPE FRSQRTE FCVTZS FCVTZU SCVTF UCVTF |
| Vector integer | AND BIC ORR ORN EOR BSL BIT BIF, ADD SUB (all arrangements), MOVI MVNI ORR/BIC (imm) FMOV (vector imm), DUP (element, general, scalar), INS (general, element), UMOV SMOV, EXT |
| SIMD&FP loads/stores | LDR/STR B/H/S/D/Q (unsigned offset, unscaled, pre/post-index, register offset), LDR literal S/D/Q, LDP/STP/LDNP/STNP S/D/Q, LD1R, LD1/ST1 single lane |
| Exclusives | LDXR LDAXR STXR STLXR, LDAR STLR (B/H/W/X): single-thread model, a store exclusive always succeeds (status 0); DMB/DSB/ISB stay no-ops |

Semantics (`src/fp.rs` is the reference; `recomp_rt.h` carries the same rules in C):
* FPCR is modeled as 0: round to nearest even, no flush-to-zero, no default-NaN mode (the
  reset value, and what Unicorn runs). Other FPCR modes are not honored yet; FPSR exception
  flags are not tracked (the oracle does not compare FPSR).
* NaNs follow FPProcessNaNs: the first signaling NaN operand (quieted) wins, else the first
  quiet NaN; invalid operations on non-NaN inputs give the Arm default NaN `0x7fc00000` /
  `0x7ff8000000000000` (x86 would give a negative one). FPMulAdd: a quiet-NaN addend with
  0 x inf gives the default NaN. FMSUB/FNMADD/FMLS/FRECPS/FRSQRTS negate before NaN
  processing, as the pseudocode does. FMIN/FMAX order -0 below +0.
* Fused multiply-add is a single-rounding `fma` (host FMA3 instruction via a
  `target("fma")` helper, so x86-64 hosts need FMA3). FRSQRTS rounds `(3 - a*b)/2` once for
  f32 (exact in f64); for f64 it rounds the FMA and halves, which differs only when the
  result is subnormal or `3 - a*b` overflows.
* FCVTZS/FCVTZU truncate and saturate (NaN gives 0); FRECPE/FRSQRTE use the Arm ARM
  RecipEstimate/RecipSqrtEstimate algorithms (8-bit estimates, FEAT_RPRES not modeled).
* LD1/ST1 (multiple structures) is decoded but switched off: disarm64 (the decoder
  cross-check) reports LD4/ST4 for about a quarter of those random words, and that needs a
  look at the Arm ARM table before the form is trusted. Use LDR Q until then.

Proof: `tests/fp_oracle.rs` compiles 30 float/vector functions (dot product, 4x4
matrix-vector, lerp, three clamps, eight int<->float conversions, FCVT both ways, rsqrt and
reciprocal Newton steps in f32 and f64, vector arithmetic, shuffles, horizontal sum, 2D
math, vector conversions) with clang for AArch64, lifts them, builds the C as a host DLL
and diffs each against Unicorn with `recomp-oracle` on 2,000 random inputs (NaN payloads,
signaling NaNs, infinities, denormals, -0). Clang dir: `RECOMP_CLANG_DIR`, else the first
PATH directory holding clang; skipped with a note when missing.

## x86-64 frontend (`x64`, integer subset)

Decoded with iced-x86. Register file: `gpr[16]` in encoding order (rax, rcx, rdx, rbx, rsp,
rbp, rsi, rdi, r8..r15), `rip`, `rflags`, the same layout as the oracle's `GuestRegsX64`
(C header from `c_backend::runtime_header_x64()`, units from `emit_unit_x64`). Flags are six
0/1 IR registers packed into rflags bits by the C backend; the dead-write pass drops every flag
no jcc/setcc/cmovcc/adc/sbb reads (`x64::win64_abi`), and a condition in the same block as a
cmp/sub/test/logic op compares that op's operands directly. 32-bit writes zero-extend, 8/16-bit
writes merge (AH..BH included). Undefined flags follow Unicorn/QEMU.

Handled: mov/movzx/movsx/movsxd/lea, add/sub/adc/sbb/and/or/xor/not/neg/inc/dec/cmp/test,
imul (1/2/3 operands)/mul/div/idiv (#DE and 128-bit dividends branch to `rf_unhandled`),
shl/sal/shr/sar/rol/ror (imm and cl, x86 count masking and flag rules), bt/bts/btr/btc,
bsf/bsr/tzcnt/lzcnt/popcnt, bswap, cmovcc/setcc/jcc/jmp/call/ret/push/pop/leave,
cbw/cwde/cdqe/cwd/cdq/cqo, xchg, nop/endbr64/pause/prefetch, [rep] movs/stos b/w/d/q (DF = 0).
Not handled: SSE/AVX, atomics (xadd, cmpxchg), shld/shrd, int3/ud2, and 32-bit addressing (FS/GS moves and cpuid are lifted as runtime hooks, see below).

Verification: `tests/x64_oracle.rs` (40 C functions, clang `--target=x86_64-w64-mingw32` at -O2
and -O1, recomp-cfg Program, lifted C rebuilt as a host DLL, 2,000 Unicorn inputs each, rflags
compared for 16 cases in the -O1 build: 0 mismatches, 0 unhandled) and
`tests/x64_decoder_xcheck.rs` (1,000,000 random byte sequences; our operand reading of every
handled instruction equals iced-x86's Intel formatter: 0 disagreements).

Native-hardware pass (Windows x86-64 hosts, `recomp-oracle --ref native`): both oracle tests also diff
the lifted DLL built WITHOUT `-DRF_X86_X87_NAN` (the shipped hardware NaN rule) against the original
code running on the host CPU. Integer corpus: 0 of 80 mismatching; native vs Unicorn 0 of 80 differing.
SSE corpus: the 18 NaN-carrying cases match hardware exactly. RCPSS/RCPPS/RSQRTSS/RSQRTPS run the
host instruction in the shipped build (the estimate differs between Intel and AMD, so the recomp
matches the CPU it runs on) and the exact QEMU value under `-DRF_X86_X87_NAN=1` or
`-DRF_X86_EXACT_RCP=1`. The remaining differences are findings, not lifter edits: `shld64`/`shrd32`
at -O1 (AF is undefined after shld/shrd).

`recomp-lift <pe> --program <json> --stats-only --top-unhandled 25` prints coverage without
writing source.

## Whole-game builds (x86-64 C, `--shards`)

```
recomp-lift game.exe --program prog.json --shards 200 --export-entry --emit-build ninja -o out/
cd out && ninja          # protos.pch, every unit, link -> lifted.dll
```

Output: `recomp_rt.h`, `protos.h`, `dispatch.c`, `unit_NNNN.c` and (with `--emit-build ninja`) `build.ninja`.

- **Symbols.** Every `f_*` is `RF_HIDDEN` (`visibility("hidden")`) unless chosen: `--export a,b,c` (hex or
  decimal guest entries, repeatable), `--export-entry` (the image entry), or `--export-all` (the old
  behavior; a PE export table caps at 65,535 names, so a whole game needs the default). The dispatch
  table is always exported (`rf_dispatch_table`, `rf_dispatch_count`, `rf_lookup`). No
  `--exclude-all-symbols` is needed at link time.
- **Dispatch.** `dispatch.c` holds a sorted `{addr, fnptr}` array and `RfFn rf_lookup(uint64_t addr)`
  (binary search, NULL when the address is not a lifted entry). A runtime's `rf_dispatch` calls it to
  resolve indirect calls without any symbol export.
- **Shards.** `--shards N` makes N units for ordinary functions, balanced by estimated compile cost
  (largest first into the lightest unit; cost = lines x (1 + lines/3000), so long functions weigh more
  than their line count). A function of at least `--big-fn-lines` emitted lines (default 5000, 0 = off)
  gets a unit of its own, added to the N. `--big-fn-optnone` marks those functions
  `optnone, noinline`, so the compiler skips their optimization passes (they dominate the tail).
  The summary line on stderr prints unit count, big-unit count, max and mean cost.
- **Precompiled `protos.h`.** It declares every function, so every unit parses it. Precompile once:
  `clang <flags> -x c-header protos.h -o protos.pch`, then each unit:
  `clang <same flags> -include-pch protos.pch -c unit_0000.c`. `protos.h` has an include guard, so the
  `#include "protos.h"` inside the unit is skipped. The flags must match between the two steps.
  `--emit-build ninja` writes this flow as `build.ninja` (`--build-cc`, `--build-cflags`; default
  `x86_64-w64-mingw32-clang`, `-O1 -w`) with a response-file link into `lifted.dll`.
- **Runtime hooks (HLE layer, later).** FS/GS-prefixed memory operands lift to
  `rf_seg_base(r, 0|1) + offset` (0 = FS, 1 = GS; read as the IR pseudo-registers `FS_BASE` and
  `GS_BASE`, never written by lifted code). `cpuid` lifts to `rf_cpuid(r)` (reads rax and rcx, writes
  rax, rbx, rcx, rdx; an `Op::Unhandled` with `x64::CPUID_WORD`, so every register is treated as
  clobbered around it). Both are declared in `recomp_rt.h` and must be provided by the runtime; the
  HLE layer will own them (TEB/TLS reads such as `gs:[0x58]` need a modelled TEB). A runtime stub
  that returns 0 and does nothing is enough to link. `lea` ignores segment prefixes, as hardware does.
- **Tests.** `tests/x64_scale.rs`: shard balance, big-function isolation and hidden symbols,
  segment moves and cpuid against a stub runtime, and the x64 oracle corpus built as five-plus units
  with PCH, linked with exactly the chosen exports and diffed against Unicorn.
