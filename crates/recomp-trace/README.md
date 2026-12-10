# recomp-trace

Execution traces for recompiled games: recorder, text importers, first-divergence differ, and
native coverage for Windows processes.

## Find the code behind a feature (bpcov)

```
recomp-trace cov --program prog.json --level fn --seconds 30 -o menu.trace  --pid 1234
recomp-trace cov --program prog.json --level fn --seconds 30 -o action.trace --pid 1234
recomp-trace diff menu.trace action.trace --db game.rdb
```

`cov` writes 0xCC at every function (`--level fn`) or block (`--level block`) start of a
`Program` (from `recomp-cfg analyze`), relocated to the module's actual load base. The first time
any thread reaches a point, the debugger restores the original byte, rewinds the instruction
pointer, and records address, thread and time. A point never traps twice, so a hot function costs
one exception in total. The technique is the one used by gamozolabs/mesos; no code is copied.

- `--launch <exe> [args]` (put it last) or `--pid <pid>`; x86-64 targets only, Windows only.
- `--module <dll>` instruments a DLL instead of the main executable; it is planted when the
  load event arrives, so late loads work.
- `--seconds N` stops and detaches: unhit bytes are put back first, queued traps are drained,
  then `DebugActiveProcessStop`; the target is never killed (`DebugSetProcessKillOnExit(FALSE)`).
  After a detach the summary reports `left_behind`, the number of trap bytes still in the target
  (read back from its memory); it must be 0.
- The trace uses the `.rft` format: `Marker(time, microseconds)`, `Thread`, `Call` (function
  entry) and `Block` events in program address space, so traces from different runs (ASLR)
  compare directly.

`diff a.trace b.trace [--db x.rdb | --program prog.json] [--json]` lists what runs in B only,
grouped by function, `NEW` (function never seen in A) before `ADD` (new blocks in a function A
also ran), each with the first time B reached it and, with `--db`, the number of distinct callers.
The old first-divergence differ is now `diverge`.

Limits: a trap queued by a thread at the instant of detach can be lost (the hit is not recorded);
unhit points inside code that other code reads as data are patched too; 32-bit targets are not
supported.
