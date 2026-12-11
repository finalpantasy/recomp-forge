# recomp-match

Matches functions between two builds of one program, across versions (same compiler) and
across compilers (MSVC/PE against GCC or Clang/ELF), and carries names from one build to the other.

```
recomp-match pair <a> <b> [--a-program p.json] [--b-program p.json] [--names-from a|b]
                  [--mode same|cross] [--strip-a] [--strip-b] [--sigs db] [--no-behavior] -o map.json
recomp-match stats <map.json>
recomp-match explain <addr> -m <map.json>
```

Without `--a-program`/`--b-program` both builds go through `recomp-cfg`. The mode defaults to
`same` when both builds use one container format.

## Output

`map.json` holds one record per match, `{a_addr, b_addr, name?, score, kind, evidence[], status?}`,
plus `only_a` (removed) and `only_b` (added) entries and timings. `kind` is the evidence that made
the match; `status` (same-compiler mode) is `same` when the normalized instructions are equal and
`changed` otherwise. Names come from the side with more names (`--names-from` overrides): the
symbol name (demangled, parameters dropped) or `Class::vfuncN` from an RTTI vtable slot.

## Evidence, strongest first

1. **Exact anchors.** String literals, imports (PE IAT, ELF GOT and PLT thunks), integer constants
   of 0x10000 or more and float constants, plus library names from `recomp-sigs` (`--sigs`),
   each referenced by exactly one function on each side. A function whose unique tokens point at
   two partners is left alone.
2. **Vtable structure.** Vtables from RTTI (`recomp-rtti`) and runs of function pointers in data
   split at every address the code refers to. A pair needs the same slot count, agreeing
   already-matched slots (shared slot functions count 1/n) and no disagreeing slot, and must be
   the unique best both ways. A vtable match names every slot; the only function that refers to
   each vtable (constructor) is matched too.
3. **Call-graph propagation.** For each matched pair, unmatched callees and callers are scored
   (shared tokens, matched neighbors, vtable references, size, callee count, call position) and
   assigned 1:1 by mutual best with a margin; ties are rejected, different string literals veto a
   pair. Iterated to a fixpoint, re-running the anchors as matches remove competitors.
4. **Behavior** (feature `behavior`, on by default). Pure leaf functions (no calls, no data
   access, contiguous, no jump tables) left unmatched run in Unicorn through `recomp-oracle` on
   the same random integer inputs, with arguments placed by each side's ABI (Win64 for PE, SysV
   for ELF). Equal, non-constant result vectors that are unique on both sides make a match. This
   is blanket execution: M. Egele, M. Woo, P. Chapman, D. Brumley, "Blanket Execution: Dynamic
   Similarity Testing for Program Binaries and Components", USENIX Security 2014.
5. **Same-compiler mode** adds a normalized-instruction hash (addresses and call targets masked)
   and a mnemonic-plus-CFG-shape hash as anchors and as similarity features.

## Limits

* x86-64 only (the feature extractor decodes with iced-x86).
* Behavior runs integer arguments plus xmm0-3 float inputs and compares RAX and, when it
  changes, xmm0. Wider vector arguments are not modeled.
* Vtables whose lengths differ by one are paired by skipping one Itanium destructor slot;
  larger length differences and ambiguous alignments are refused.
* Cross mode: a call-graph-only pair needs at least 2 agreeing matched callees and a size
  ratio of 0.5 or better; on a 30-match spot check of the 1.62 Linux-to-Windows run, 1 was
  doubtful.

## Tests

`tests/pair.rs` compiles `tests/corpus.cpp` with clang (`RECOMP_CLANG_DIR` or PATH; skipped with
a note when missing): MSVC-target PE DLL without RTTI, symbols ignored, against an x86-64 Linux
shared object with RTTI. Every reported match is checked against the export and symbol tables
(precision 100%), recall must be at least 80% of non-trivial functions. A second test matches
corpus v1 against v2 (same compiler) and checks that edited functions are reported `changed`,
the removed one is in `only_a` and the added ones in `only_b`.

Building with Unicorn on Windows: see `crates/recomp-oracle/BUILDING.md`.
