# recomp-shadow

Use the original Linux binary as the reference for a recompiled build: log every call it makes into
a shared library (its PLT imports), then align that log with the recompiled loader's import log per
thread and print where they first differ. Any recompiled Linux game can use it to find runtime (HLE)
bugs: a divergence is a library call the original made that the recompiled run did not (or the other
way round), or the same call with a different string argument, small argument or return value.

1. `audit/` is an LD_AUDIT library (Rust cdylib, built under WSL2 or any Linux:
   `cargo build --release` inside `audit/`). `audit/run-oracle.sh` runs the original under it in a
   private mount namespace so paths match the loader's virtual `/game` and `/home/ats`.
   Output is JSONL: one line per call (`n` global order, `t` tid, `i` per-thread index, `s` symbol,
   `a` six argument registers, `str` string arguments for path/env/format functions) and one line
   per return (`t`, `x` = call index, `r`, `rs` = string result for getenv and similar).
   Only calls whose return address lies in the main program are logged (its own imports).
2. `recomp-shadow diff <orig.jsonl> <recompiled log>` accepts the loader's text log
   (`call:`/`arg:`/`tid:` lines) or JSONL with the same schema. Timing/id calls are ignored, loops
   collapse (`--loop-min`), the start is anchored on the first calls of the recompiled side, threads pair
   by order of first call. The loader's text log has no thread ids, so the single-threaded prefix (up to
   the first `pthread_create`) is compared exactly and the merged streams approximately.
   `--map-orig FROM=TO` rewrites path prefixes, `--json out.json` writes the report, `-n` sets how many
   divergences to show. `recomp-shadow summary <log>` prints per-thread counts and last calls.

Raw `syscall` instructions in guest code appear in the loader log as `syscall N` and are ignored
(`syscall_insn`): the original does not show them as library calls.
