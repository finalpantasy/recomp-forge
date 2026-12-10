# recomp-cfg

Function discovery and per-function control-flow graphs for x86, x86-64 (PE) and AArch64 (ELF),
written as `recomp_core::Program` JSON.

```
recomp-cfg <binary> [-o program.json] [--stats] [--manifest m.txt] [--scan-gaps] [--no-symbols]
recomp-cfg score <program.json> --truth <binary-with-symbols> [--list]
```

Seeds: entry point, function symbols, x86-64 `.pdata` (chained entries fold into their owner),
`.eh_frame` FDEs, direct call targets, manifest lines, and (last, only where no function covers
the address) code pointers: `lea`/`adr`/`adrp+add` references and PE base-relocation targets
(or aligned data words in ELF). Jump tables are recovered from the code: the bound comes from
`cmp`+`ja/jae/jbe/jb` (`b.hi/b.hs/b.ls/b.lo`) on the dispatch path, or an `and idx, 2^k-1` mask.
An indirect jump that is not a provable table stays an `IndirectJump` (or a `TailCall` through
a single pointer slot); targets that are other functions or leave the unwind range reject the
table.

## Measured accuracy (clang corpus, `tests/corpus.rs`)

`tests/corpus/corpus.c`: 39 functions (dense, offset, 40-case, sparse, nested, in-loop and
no-return switches, nested loops, tail calls and chains, mutual recursion, function pointers,
leaf functions). Analyzed with the symbol table ignored, scored against COFF/ELF symbols and
DWARF. Jump tables are checked against the tables in clang's own `-S` output (entry count and
distinct targets per function).

| Build | Precision | Recall | Exact ranges | Blocks/fn | Jump tables |
|---|---|---|---|---|---|
| x86-64 PE, `x86_64-w64-mingw32-clang -O2 -g` (with mingw CRT) | 1.0000 (92/92) | 0.9892 (92/93) | 63/64 | 6.40 | 9/9 |
| AArch64 ELF, `clang --target=aarch64-linux-gnu -O2 -ffreestanding -nostdlib -static` (`-aarch64-min-jump-table-entries=4`) | 1.0000 (39/39) | 1.0000 (39/39) | 39/39 | 8.31 | 9/9 |

The one x86-64 miss is the CRT's `WinMainCRTStartup`, which nothing references in a console
program. Analysis time: 8-12 ms (x86-64), 4 ms (AArch64), debug build.

## Decoder cross-check

`a64::xcheck` compares the AArch64 branch classifier (B, BL, B.cond, CBZ/CBNZ, TBZ/TBNZ,
BR/BLR/RET and the pointer-authenticated forms, ERET, DRPS, BRK, HLT, UDF) and its branch targets
with the independent `disarm64` decoder over 5,000,000 seeded random words (half forced into
the branch/system space) plus edge cases: 0 disagreements. Branch classes the classifier does not
model yet (BC.cond, the FEAT_CMPBR `CB<cc>` family) are counted and printed, not compared.
