# recomp-coverage

Whole-binary instruction coverage for AArch64 and x86 / x86-64. It answers one question for a
static recompiler: which instructions does this binary use, and which of them does the translator
not handle yet.

```
recomp-coverage game.elf --program prog.json --supported supported.txt --json > cov.json
recomp-coverage blob.bin --raw aarch64 --base 0x100000      # raw code blob, approximate scan
```

Exit code: 0 = no gaps (or no `--supported` given), 2 = at least one used-but-unsupported entry,
1 = error. The human table goes to stderr, JSON to stdout (`--json`) or a file (`-o`).

## Modes

* With `--program` (recomp-core `Program` JSON): decodes only inside function blocks. Accurate. Words
  that do not decode inside a block are reported and count as a gap (`<undecodable>`).
* Without it: AArch64 decodes every 4-byte word of executable sections; x86 does a linear sweep
  (chunks of 1 MiB, each starting at its nominal offset). Output is labelled `approximate`: data in
  code (literal pools, jump tables, padding) is decoded as code. Undecodable words are listed but do
  not count as gaps in this mode.

## Supported list

One mnemonic or encoding id per line, `#` comments, `mnemonic:*` wildcards (case-insensitive).
A mnemonic line covers all its encodings; an encoding line covers only that one.
Encoding ids: AArch64 `<mnemonic>:<opcode hex>` (the disarm64 table entry, e.g. `add:11000000`
for ADD immediate vs `add:0e208400` for vector ADD); x86 the iced `Code` name (`Add_rm64_imm8`).
Percent covered is reported by instruction count and by distinct encodings.

## AArch64 decoder choice: disarm64 0.2

| | disarm64 0.2.0 | yaxpeax-arm 0.5.0 |
|---|---|---|
| License | Unlicense OR MIT | ISC |
| Pure Rust | yes (`no_std`) | yes |
| Tables | generated from the binutils opcode tables: base, FP, Advanced SIMD, crypto, SVE/SVE2, SME | hand-written; AArch64 side covers base, FP and Advanced SIMD, no SVE/SME |
| Encoding id | each table entry has `opcode` + `mask`, class and feature set | none, only an operand enum |
| Speed | project states at least 250 MiB/s on one core | not measured here |

disarm64 was picked because it is the only one with SVE/SME and a per-encoding id (table entry),
which is what a coverage list needs. Only disarm64 was measured here (numbers below); the yaxpeax
row is from its documentation, not a benchmark.

Categories: branch, load_store, int_alu, fp, simd (Advanced SIMD, crypto; x86 MMX), system, sve
(SVE and SME), x87, sse, avx, avx512, other. AArch64 categories come from the disarm64 instruction
class plus a system-mnemonic list; x86 from iced cpuid features, flow control and memory operands.

## Speed

Parallel (rayon) over 1 MiB chunks, one hash map per task, merged at the end. Samples are the
lowest 8 addresses per entry, so results do not depend on thread timing.
