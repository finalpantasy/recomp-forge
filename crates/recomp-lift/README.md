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

Not handled yet (become `rf_unhandled`): floating point and SIMD, atomics and exclusives
(LDXR/STXR/LDADD/CAS...), acquire/release loads and stores, SVC/BRK, system registers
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
