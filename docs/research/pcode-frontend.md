# Sleigh p-code frontend (`crates/recomp-pcode`)

Status 2026-12-11: MIPS32 (BE/LE) and PowerPC 32 (BE) translate into recomp-lift IR with 0
mismatches against an independent p-code interpreter. Any other Ghidra language loads through
`Spec::load_id` but has no tests yet.

## What it does

1. **Spec.** `Spec::load(ghidra_root, Arch)` compiles a Ghidra `.ldefs` language (for example
   `MIPS:BE:32:default`, `PowerPC:BE:32:default`) from its `.slaspec` sources at run time with
   icicle-emu's pure-Rust SLEIGH compiler. Nothing is vendored: the user points at a Ghidra
   install (`GHIDRA_INSTALL_DIR` or `--ghidra`).
2. **Decode.** icicle's `sleigh-runtime` decodes one instruction and lifts it to icicle's p-code
   dialect. MIPS delay slots arrive inlined: the branch's p-code contains the slot, and
   `inst_next` points past it.
3. **Translate** (`lower.rs`). Each p-code op becomes recomp-lift IR ops. Internal p-code
   branches become IR blocks. A whole function is built by following direct branches inside a
   code region (`Translator::translate_func`).
4. **Register file** (`regmap.rs`). Registers of 4 bytes or more get one IR register per
   8-byte chunk. GPRs are pinned to IR registers 0..=31. Registers of 1 or 2 bytes (PowerPC CR
   and XER and FPSCR bits, MIPS FP condition codes) are packed by Sleigh register-space offset,
   so eight flag bytes share one IR register. `RegMap::c_struct` prints the per-spec `Regs`
   struct. IR registers 93..=100 hold scratch values for p-code temporaries that live across
   internal branches.
5. **Check** (`pinterp.rs`). A p-code interpreter that shares no lowering code. It uses the same
   register layout, the same `recomp_lift::interp::Mem`, and the same call/dispatch events and
   clobbers, so outcomes compare field by field.

## Licenses and sources

| Component | License | How used |
|---|---|---|
| icicle-emu `sleigh-compile`, `sleigh-runtime`, `pcode` | Apache-2.0 OR MIT | git dependency pinned to rev `ee87d6c0` (no code copied) |
| Ghidra `.ldefs`/`.slaspec`/`.sinc` | Apache-2.0 | read at run time from the user's Ghidra install; not in the repo |
| Test programs | this repo | hand-encoded from the MIPS32 and Power ISA encodings inside the tests |

The crates are not on crates.io, so the dependency is `git = ".../icicle-emu", rev = ...`.
Before a crates.io release of recomp-forge, either vendor the three crates (keep their
LICENSE-APACHE/LICENSE-MIT and NOTICE) or publish them under a fork name.

## p-code to IR mapping

Value rule: an IR value for an `n <= 8` byte p-code value is zero-extended. 4- and 8-byte ops
map to `W32`/`W64`. Other sizes run at `W64` (sign-extended first where signedness matters)
and are masked afterwards.

| p-code | IR |
|---|---|
| COPY, ZEXT, SUBPIECE, PIECE (icicle lowers PIECE to shifts and ORs) | `Ext`, `Bin Lshr` |
| SEXT | `Ext signed` + mask |
| INT_ADD/SUB/MUL/AND/OR/XOR, INT_NOT/NEGATE | `Bin`/`Un` at W32/W64 |
| INT_DIV/SDIV/REM/SREM | `UDiv`/`SDiv`; remainder = `a - q*b` (divide by zero: q = 0, r = a) |
| INT_LEFT/RIGHT/SRIGHT | `Shl`/`Lshr`/`Ashr` with `Select` for amounts >= the width (p-code gives 0 or the sign fill; IR shifts are modulo the width) |
| rotates (icicle extension) | `Ror` (left rotate = `Ror` by `-n`); 1- and 2-byte rotates from shifts |
| INT_EQUAL..INT_SLESSEQUAL | `Cmp` |
| INT_CARRY/SCARRY/SBORROW | add/sub at W64 plus bit extraction |
| POPCOUNT | SWAR expansion (no IR popcount) |
| LZCOUNT | `Clz` |
| BOOL_* | `Cmp Ne/Eq 0` on the bitwise result (icicle's semantics) |
| FLOAT_ADD/SUB/MUL/DIV/SQRT | `Fp` with `FTy::S/D` (Arm NaN rules) |
| FLOAT_NEG/ABS | sign-bit xor/clear |
| FLOAT_EQUAL/NOTEQUAL/LESS/LESSEQUAL/NAN | `Fp Cmp` and NZCV bit extraction |
| INT2FLOAT, FLOAT2FLOAT, TRUNC | `FromInt`, `Cvt`, `ToInt` (saturating, NaN to 0) |
| LOAD/STORE (RAM) | `Load`/`Store` + `Rev16`/`Rev` byte swap for big-endian guests |
| BRANCH const | `Jump`, or `TailCall` outside the region |
| CBRANCH | `Br` |
| BRANCHIND | `Dispatch` |
| CALL/CALLIND | `Op::Call` then jump to `inst_next` |
| RETURN | `Return` |
| internal `goto <label>` | IR blocks |

### Ops the IR cannot express (fall back)

The instruction becomes `Op::Unhandled { addr, word }`. The runtime is expected to run that one
instruction through a p-code interpreter helper (`pinterp` is the model for it).

- **CALLOTHER (user-defined ops) and their arguments.** Examples: MIPS COP2 moves, `trap`,
  `syscall`, `break`, `special2`; PowerPC `tw`/`twi`, most AltiVec ops. Two policies avoid
  the fallback:
  - `nop`: cache and prefetch hints, barriers (`sync`, `synch`, `isync`) and MIPS
    `setISAMode`, which only tells the disassembler about the ISA mode while the mode bit is
    a normal register write.
  - `zero`, opt-in through `Translator::with_options(spec, true)`: PowerPC FPSCR
    exception-flag predicates (`floatAddOverflow`, ...) read as 0.
- **FLOAT_CEIL/FLOOR/ROUND**: no round-to-integral `FpOp`.
- **Exception**: no trap-with-code op.
- **Values over 8 bytes**: 16-byte AltiVec/VSX registers, 128-bit loads and stores.
- **LOAD/STORE through a register-space pointer.**
- **Register file over 93 cells.** Not reached in tests: MIPS used 52, PowerPC 74.

## Measured results (release build, 2026-12-11, Ghidra 12.1.4 specs)

`cargo test --release -p recomp-pcode`: 6 passed.

**Equivalence.** 300 random programs per ISA. Each has 24 body instructions with forward
conditional branches, likely-branches, FP-condition branches, direct and indirect calls,
conditional returns (PowerPC) and loads and stores, plus a return. Each program runs on 8
random register and memory states. The reference p-code interpreter is compared with the IR
interpreter on the raw translation and again after `passes::optimize` with
`AbiConfig::conservative()`:

| ISA | programs | runs (x2 IR variants) | instructions executed | mismatches |
|---|---|---|---|---|
| MIPS32 BE | 300 | 2,400 | 36,189 | 0 |
| PowerPC 32 BE | 300 | 2,400 | 40,466 | 0 |

The instruction templates cover, on MIPS,
`lwl`/`lwr`/`swl`/`swr`, `mult`/`div`/`madd`/`msub`, `clz`/`clo`, the `.s`/`.d` FPU ops, the
conversions and `c.cond`. On PowerPC it includes record (`.`) and OE forms, carry chains,
`rlwinm`/`rlwimi`/`rlwnm`, CR logic, `mtcrf`/`mfcr`, `mtspr`/`mfspr`, update and byte-reversed
loads and stores, and the FPU arithmetic, multiply-add, convert and compare ops. A
`delay_slot_and_branch_shapes` test checks MIPS delay-slot semantics by hand.

Bugs the equivalence test found during development:
- shifts left garbage above 32 bits for 4-byte values;
- BOOL_OR on non-0/1 inputs did not match icicle's semantics.

**Opcode coverage.** icicle has 76 opcodes; 68 carry instruction semantics. 61 of those 68
translate (89.7%). The other 7 are FLOAT_CEIL/FLOOR/ROUND, CALLOTHER and its Arg, Exception
and Invalid.

**Instruction coverage.** 200,000 random 32-bit words per ISA:

| ISA | decodable | translated | top fallbacks |
|---|---|---|---|
| MIPS32 BE | 131,249 | 85.46% (161 of 277 mnemonics fully) | COP2 `getCopReg`/`setCopReg` (6.7k/6.3k), `special2` (3.0k), `copFunction` (1.5k), `trap` (0.9k) |
| PowerPC 32 BE | 136,722 | 96.66% (239 of 522 mnemonics fully) | `trapWord` (3.1k), 16-byte vector varnodes, AltiVec user ops |

Random words over-weight rare encodings such as COP2 and the trap family. On the generated
mix of real-code shapes, 100% of instructions translate on both ISAs. A 1 MB random blob
scanned with the CLI as PowerPC translated 96.64% of 342,704 decodable words.

**Throughput.** One thread, release build, 200k-instruction synthetic binaries from the same
instruction mix:

| ISA | decode+lift | translate | end to end | p-code ops/insn | IR ops/insn (before passes) |
|---|---|---|---|---|---|
| MIPS32 BE | 973k insn/s | 935k insn/s | 450k insn/s | 4.5 | 13.5 |
| PowerPC 32 BE | 297k insn/s | 212k insn/s | 120k insn/s | 11.3 | 55.1 |

Loading the language (compiling `.slaspec`) took 0.03-0.04 s per spec in the test runs.
PowerPC is slower because record forms update CR and XER bit by bit in Ghidra's spec. Most
of those writes are dead, and the passes remove them.

Not measured: a real homebrew binary. None was available offline, and none may be committed.
Run `recomp-pcode <file> --arch ppc32be --base <hex>` on any openly licensed DOL text section
or N64 homebrew code to get the same numbers.

## How recomp-cfg would plug in

recomp-cfg discovers functions per arch (`a64.rs`, `x86.rs`). A `pcode.rs` backend needs:

1. **`recomp-core::Arch` variants** for Mips32Be/Le, Ppc32Be (and later Ppc64, SH4, ARM32), plus
   ELF `e_machine` mapping (EM_MIPS 8, EM_PPC 20, EM_PPC64 21, EM_SH 42, EM_ARM 40). This is a
   core request.
2. **An instruction classifier** built on `Translator::decode`: length (including the delay
   slot), fallthrough (`next`), and the branch kind and target from the `Branch(hint)` op and
   its target value. Conditional means a non-constant condition input. Everything the CFG
   needs is already in `Decoded::pcode`. A delay-slot instruction must not start a block of its
   own on the branch's path.
3. **Seeds.** ELF symbols and entry. For MIPS, `jal` targets plus the `$gp`-relative
   `.got`/`.MIPS.stubs` patterns. For PowerPC, `bl` targets, `.eh_frame` (where present), and
   GameCube/Wii DOL entry plus `__init`/`_ctors` tables.
4. **Jump tables.** MIPS `lui/addiu/sll/addu/lw/jr`; PowerPC `lis/addi/rlwinm/lwzx/mtctr/bctr`.
   A constant-propagation pass over the IR (passes already fold constants) can recover
   these, as the AArch64 path does.
5. **Tail calls.** `j`/`b` to another function's entry. `translate_func` already turns
   out-of-region direct jumps into `TailCall`.
6. **ABI tables for the passes.** MIPS o32: args a0..a3 (IR 4..7), returns v0/v1 (2, 3),
   callee-saved s0..s8, sp, gp. PowerPC SysV/EABI: r3..r10 args, r3/r4 returns, r14..r31 and
   f14..f31 callee-saved, CR2..CR4. Today the interpreter's call clobber and `AbiConfig` are
   AArch64-shaped, so the tests use `AbiConfig::conservative()`.

## What an N64 or GameCube runtime needs

**N64 (VR4300, MIPS III, big-endian):**
- Ghidra has no VR4300 language. Use `MIPS:BE:64:default` or the 32-bit one with care: the
  CPU has 64-bit GPRs, and `ld`/`sd`/`dsll` appear in libultra.
- Memory: RDRAM at 0x80000000/0xA0000000 (kseg0/kseg1 mirrors). A fast path is
  `addr & 0x1FFFFFFF` into an 8 MB buffer, with MMIO ranges (RSP, RDP, VI, AI, PI, SI)
  trapping to an HLE layer.
- COP0 (Count, Compare, interrupts) through `Unhandled` helpers: `mfc0`/`mtc0` are CALLOTHER
  here.
- An `osRecvMesg`/thread scheduler HLE layer: libultra thread switches are context saves
  through COP0 and `eret`.
- An RSP microcode HLE layer (graphics and audio, as N64Recomp does).
- `cache` and `sync` are no-ops (the `nop` policy).
- FPU: FR=0 register pairing in 32-bit mode.

**GameCube (Gekko, PowerPC 750CL):**
- Paired singles (`ps_*`, `psq_l`/`psq_st` with GQR scaling) are not in Ghidra's stock
  `PowerPC:BE:32:default`. They need the Gekko/Broadway language from the community Ghidra
  GameCube loader, or a hand-written lifter for opcode 4 and 56..61.
- Locked cache (`dcbz_l`) and the write-gather pipe at 0xCC008000 need MMIO hooks (GX FIFO).
- Memory: 24 MB MEM1 at 0x80000000 (cached) and 0xC0000000 (uncached).
- HLE for the OS (`OSInit`, threads, interrupts, `DVD*`, `PAD*`, `VI*`) and the GX command
  stream to a host renderer.
- FPSCR exception sticky bits are ignored (relaxed mode). Rounding-mode changes through
  `mtfsf` must reach the host FP state, or affected functions must be marked.
- Wii/360/PS3 add AltiVec/VMX128: 16-byte registers need IR support (see the core requests).

## Core requests (recomp-lift IR, not done here)

1. **`Op::Helper { id, args, dst }`.** A pure or side-effecting helper call, so user ops (COP0,
   traps, AltiVec saturating ops) and FLOAT_ROUND/CEIL/FLOOR need not fall back per
   instruction.
2. **A larger, per-frontend register file.** `NUM_REGS` = 101 and `u8` register numbers;
   PowerPC with VMX or FPSCR detail would pass 93 cells. Also an arch-neutral call clobber in
   `interp`: today it is AArch64-shaped.
3. **128-bit values or vector ops**, for VMX/VSX and MIPS 128-bit (PS2 EE) registers.
4. **`UnOp::Popcnt`**, to replace the 12-op SWAR expansion.
5. **`recomp-core::Arch` variants** for MIPS/PowerPC, and per-arch `AbiConfig` constructors.

## Next steps

- A per-ISA random-instruction difftest against icicle-vm (same specs) and Unicorn (MIPS, PPC32)
  through `recomp-difftest`.
- SH4 (`SuperH4:LE:32:default`) and ARM32 (`ARM:LE:32:v7`) languages with the same test
  harness. Both load through `Spec::load_id` today.
- `recomp-cfg` `pcode.rs` plus MIPS/PowerPC ELF loading, then one real openly licensed ELF per
  ISA.
