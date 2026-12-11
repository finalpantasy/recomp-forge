---
name: recomp-forge
description: Analyze and statically recompile your own copy of a game binary (ELF or PE, x86-64 or AArch64) with recomp-forge. Use when asked to find, name or lift a function, trace who calls what, search a binary's strings, constants or C++ classes, check what the lifter cannot handle, or work out why a recompiled build stopped at boot. Drives the recomp-mcp server tools (open_binary, function_info, xrefs, search_strings, find_constant, disassemble, lift_function, rtti_classes, coverage) and the recomp-forge command line tools.
---

# recomp-forge

Static recompiler toolkit: a binary goes in, C comes out, you compile it and boot it on a
runtime. This skill covers when to use it, how to name an unknown function quickly, and how to
read a boot stop. The `recomp-mcp` server gives you typed tools instead of shell output; prefer
it for lookups and use the CLI tools for builds.

## Scope rules

- Own copy only: work on a binary the user owns and supplied. Do not fetch game files.
- No DRM, anti-tamper or key removal, and no ownership bypass. If a step needs one, stop and say so.
- No game code or game bytes in a repository: do not commit lifted C, disassembly, program.json
  or strings from a game. Keep them in a work directory outside the repo.
- Tools read the binary and write nothing, except `cfg_build` with `out`.

## When to use

- "What does this function do?", "who calls it?", "where is this string used?"
- "Why did the boot stop?", "what is the lifter missing?"
- Starting a new target: sizing it up (arch, functions, classes, unhandled instructions).

## Pipeline

1. `recomp-cfg <binary> -o work/program.json --stats`: functions, blocks, jump tables.
2. `recomp-lift <binary> --program work/program.json -o work/c --shards 200`: C units.
3. Compile each unit with clang, then link one shared library (see the repo README for the exact lines).
4. `recomp-boot-linux <binary> --lib work/lifted.dll --log work/boot.log ...`: run it.

Steps 1 and 2 have MCP equivalents for single functions: `cfg_build` and `lift_function`.
Run the CLI for the whole program.

## Using the MCP tools

1. `open_binary(path)` returns a `handle`. Pass `program` if you already have a program.json.
2. Everything else takes `handle`. Addresses are `0x` hex strings or numbers; a function or
   symbol name works wherever an address is expected.
3. The first query that needs functions runs discovery (a few seconds on a 160k-function ELF).
   Call `cfg_build` yourself to see the counts and to write program.json (`out`).
4. Lists are paged. If a result has `next_offset`, pass it back as `offset`.
5. Tool errors come back as text with `isError`; read them, they say what to fix.

## Name an unknown function fast

Work from the strongest evidence down; stop when two agree.

0. Run `recomp-names <binary> --program program.json -o names.json` once. It names functions
   from RTTI vtable slots (`Class::vfunc_N`, `ctor`, `dtor`), log and assert strings, thin
   import wrappers, call-graph neighbors and library signatures, each with a confidence, a rule
   and evidence. Then `load_names` (or `names` on `open_binary`): `function_info` shows the
   generated name and its evidence, `find_function(name_pattern)` goes from a name to an
   address, `names_stats` shows what was named per rule. `recomp-triage crash|hang|where
   --names names.json` prints `name [rule confidence]` next to every guest function. Treat
   confidence below 0.6 as a lead, not a fact; `vfunc_N` means "slot N of that class", nothing more.
1. `function_info(addr)`: its strings, imports called, constants, callees. A log format string
   or an imported call (`fopen`, `vkCreateDevice`) often names it outright.
2. `search_strings(pattern)`: search for words you expect (`"out of memory"`, a file name,
   a command name). Each hit lists the functions that use it. `raw: true` finds strings no
   function references (tables, other encodings).
3. `rtti_classes(filter)`: for C++ binaries, class names with vtable addresses and slot counts.
   A function that appears as a vtable slot belongs to that class. `slots: true` lists them.
4. `xrefs(addr)`: callers. A function called only from a named function, or from one vtable, is
   usually part of that subsystem. Walk up two or three levels.
5. `find_constant(value)`: magic numbers, hash seeds, struct sizes, error codes.
6. `disassemble(addr, count)` and `lift_function(addr)`: read the body when the evidence above
   disagrees.

Record the name as you go (in your notes or the user's naming file), not in the repo's source.

## Triage a boot stop

1. Open the boot log (`--log work/boot.log`). Find the line that starts `STOP:`. It gives the
   reason, then the call counts and the last import calls, oldest first.
2. The last import call before the stop names the subsystem. A missing import is a runtime
   gap: find the caller with `xrefs` on the import's stub name, then check what the runtime
   does for it.
3. A crash address: `function_info(addr)` for the containing function, `disassemble` around
   it, `lift_function` to see whether the lifter marked anything unhandled there
   (`unhandled_at`).
4. `coverage()` lists instruction mnemonics the lifter does not handle, with counts. A
   mnemonic with a few hundred uses that appears near the crash is the first suspect.
5. Shortcut: `recomp-triage crash work/boot.log --map lifted.map --program program.json --elf <binary>`
   does steps 2 and 3 in one go (lifted function, guest function, nearest guest instruction, last
   imports, the game log's last error). `recomp-triage hang` finds loops, `recomp-triage where`
   describes one function. The loader's `guest rip` / `guest regs` lines are from the last import
   call, which may be on another thread.

Stop after three failed attempts at one step and report what was tried.

## Setup

Claude Code:

```sh
cargo build --release -p recomp-mcp
claude mcp add recomp-forge -- /path/to/target/release/recomp-mcp
```

(`claude mcp add recomp-forge -- recomp-mcp` works when the binary is on PATH.)

Any other MCP client, `mcp.json`:

```json
{
  "mcpServers": {
    "recomp-forge": {
      "command": "recomp-mcp",
      "args": []
    }
  }
}
```

Tool list and example calls: `docs/mcp.md` in the recomp-forge repo.
