<div align="center">

# recomp-forge

**A static recompiler for PC games. Turn an x86-64 Linux or Windows game you own into native C, compile it, and run it.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![Targets](https://img.shields.io/badge/guest-x86--64%20%7C%20x86%20%7C%20AArch64-informational.svg)](#crates)
[![Status](https://img.shields.io/badge/ATS%201.62-boots%2C%20no%20window%20yet-yellow.svg)](#status)

[Status](#status) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Compared with other tools](#compared-with-other-tools) · [Crates](#crates) · [AI agents](#use-it-from-an-ai-agent) · [Scope and legal](#scope-and-legal) · [FAQ](#faq)

</div>

recomp-forge is a static recompilation toolkit in Rust, built the way N64Recomp and XenonRecomp
work for consoles, but for desktop executables: x86-64 Linux ELF, x86 and x86-64 Windows PE, and
Switch AArch64 NSO / NRO. It finds every function, lifts the machine code to C, compiles it into
one native library, and runs it on a runtime that stands in for the original operating system.
The first full target is the Linux build of American Truck Simulator 1.62: 161,750 functions,
9 million instructions, running on Windows. Each player runs the tools on their own copy; no game
code, data or translated output ships here.

## Status

| | American Truck Simulator 1.62 (Linux x86-64 build, on Windows) |
|---|---|
| Functions found / lifted | 163,398 found, 161,750 lifted to C (8.96 M instructions) |
| Instructions the lifter cannot translate yet | 56 sites in 54 functions |
| Build output | 1.5 GB of C in about 1,000 units, one 186 MB DLL, 0 compile errors |
| Full rebuild time | About 30 s wall with the Cranelift backend (`recomp-clift build`); over 10 min with clang -O1 |
| Runs | Boots through its own startup and writes its own `game.log.txt` |
| Window / first frame | Not yet: display detection works and the X11 window path is reached; the current stop is a crash under diagnosis |

This is real output from the recompiled binary, written by the game's own logger (trimmed;
archive hashes and device ids cut):

```text
00:00:00.000 : [sys] running on x86_64 / Linux
00:00:00.003 : [cpu] AuthenticAMD [AMD Ryzen 9 9950X3D2 16-Core Processor] - 1 package, 12 cores, 24 threads.
00:00:00.004 : [sys] using 9 worker thread(s)
00:00:00.004 : [sys] using CGT CLOCK_MONOTONIC_RAW timer with 1nsec resolution.
00:00:00.005 : [mem] Trying to allocate memory pool (10485760K)
00:00:00.328 : [hashfs] base.scs: Created and validated, 147454 entries
00:00:02.631 : [mod_package_manager] Requesting Steam Workshop content..
00:00:06.157 : American Truck Simulator init ver.1.62.2.2s (rev. 7173c707daa0)
00:00:06.161 : [gfx] Selected rendering device 'gl'.
00:00:06.227 : [x11] xlib: RandR extension not available
00:00:06.227 : <ERROR> [gfx] failed to initialize device! (OpenGL)
00:00:06.268 : [sound] Available drivers: #7
```

The game ran its CPU topology probe, memory pools, worker threads, Steam init, validation of
every `.scs` archive, its config and FMOD driver listing, all as recompiled code.

Since this log was taken, RandR and Xinerama answer from the real Windows monitor list, so the OpenGL error above is gone and the game reaches its window setup. Next: the first frame
on the game's GL or Vulkan device. A screenshot goes here when that frame exists.

## Quick start

You need Rust 1.80+, an LLVM clang for your host (on Windows, llvm-mingw), and your own copy of
the game. Paths are examples.

```sh
cargo build --release

# 1. Find functions and control flow (ELF imports are named from the PLT)
recomp-cfg path/to/amtrucks -o work/program.json --stats

# 2. Lift every function to C, in about 200 units balanced by compile cost
recomp-lift path/to/amtrucks --program work/program.json -o work/c --shards 200

# 3. Compile each unit, dispatch.c and the loader's hooks, then link one library
clang -c -O1 -w -I work/c work/c/unit_0000.c -o work/o/unit_0000.o   # every unit_*.c
clang -c -O1 -w -I work/c work/c/dispatch.c -o work/o/dispatch.o
clang -c -O1 -w -I work/c crates/recomp-boot-linux/c/hooks.c -o work/o/hooks.o
clang -shared -Wl,--exclude-all-symbols -o work/lifted.dll work/o/*.o

# 4. Boot it on the runtime, with the game's own data directory
recomp-boot-linux path/to/amtrucks --lib work/lifted.dll \
    --game-dir "path/to/American Truck Simulator" --home-dir work/home \
    --gfx --bridge-dir "path/to/American Truck Simulator/bin/win_x64" --log work/boot.log
```

`--bridge-dir` loads FMOD and the Steam API from the Windows build in your own install. With the
bridge, the loader sets the `SteamAppId` environment variable, the standard Steamworks
development step. It never fakes ownership: Steam must be running and you must own the game.

All tools print a summary on stderr and take `--json` or `-o` for machine output, so the
steps script cleanly.

## How it works

```mermaid
flowchart LR
    elf["Game binary<br/>ELF / PE / NSO"] --> cfg["recomp-cfg<br/>functions, CFGs,<br/>jump tables"]
    ghidra["Ghidra / REA"] --> export["recomp-export"] --> prog
    cfg --> prog[("program.json")]
    prog --> lift["recomp-lift<br/>x86-64 / AArch64 to IR to C"]
    lift --> cc["clang<br/>~1,000 units"] --> dll["lifted.dll"]
    dll --> boot["recomp-boot-linux"]
    boot --> rt["recomp-rt-linux<br/>libc, pthreads, files,<br/>syscalls, signals"]
    boot --> gfx["recomp-rt-linux-gfx<br/>X11 to Win32, GLX to WGL,<br/>Vulkan"]
    boot --> bridge["recomp-rt-linux-bridge<br/>FMOD and Steam to<br/>your installed DLLs"]
    prog --> analysis["rtti, tables, db,<br/>sigs, match"]
    lift --> check["difftest / oracle / trace<br/>lifted vs real CPU"]
```

1. **Analysis.** `recomp-cfg` finds function starts from symbols and from code pointers in
   instructions and data (optionally also prologue scans), then builds control-flow graphs
   with jump tables and tail calls.
   All tools share one JSON format, `program.json`, so Ghidra or REA output can replace any step.
2. **Lifting.** `recomp-lift` translates each function to an IR (lazy flags, block merging,
   dead-code removal) and emits C. Each guest function becomes one C function over a register
   struct and guest memory; indirect calls go through a dispatch table built from every
   address-taken function.
3. **Runtime.** A PC game already talks to an OS and a GPU API, so recomp-forge translates the
   OS and driver boundary instead of emulating hardware: glibc and pthreads map to Windows, X11
   and GLX to Win32 and WGL, and the game's own GL or Vulkan calls go to your GPU driver with
   pointer and callback translation.
4. **Checking.** `recomp-difftest` runs thousands of lifted functions against the original
   machine code in Unicorn and ranks every mismatch; `recomp-trace` finds the first divergence
   between a recompiled run and an emulator run.

## Use it from an AI agent

`recomp-mcp` is an MCP server over the analysis and lifting crates, so Claude Code or any MCP
client can query a binary directly: open a binary, build its CFG, and ask for a function's
callers, callees, strings and constants, cross-references, disassembly, the lifted C of one
function, RTTI classes, or the instructions the lifter does not handle. Lists are paged and
every tool returns compact JSON.

```sh
cargo build --release -p recomp-mcp
claude mcp add recomp-forge -- target/release/recomp-mcp
```

On the 161,750-function ATS binary, opening takes 38 ms, a repeat `function_info` 0.3 ms and
`lift_function` 2 ms. Tool reference: [docs/mcp.md](docs/mcp.md).

[`skills/recomp-forge/SKILL.md`](skills/recomp-forge/SKILL.md) is an agent skill that teaches
the workflow: run the pipeline, name an unknown function from its strings, RTTI class and
callers, and triage a boot stop with `recomp-triage`.

## Compared with other tools

| Tool | Approach | Output runs as a native program | Guest | Whole-game scale |
|---|---|---|---|---|
| **recomp-forge** | Static recompilation plus an OS-level runtime | Yes | x86-64, x86, AArch64 | 161,750 functions in one build |
| N64Recomp | Static recompilation, N64 runtime (N64ModernRuntime, RT64) | Yes | N64 MIPS | Thousands of functions per game |
| XenonRecomp | Static recompilation to C++, per-game runtime | Yes | Xbox 360 PowerPC | Tens of thousands |
| Ghidra, IDA, Binary Ninja | Decompilers for reading code | No | Many | Per function, for analysis |
| Remill, McSema, rev.ng | Lift machine code to LLVM IR | Small programs (McSema); no OS or game runtime | x86, x86-64, AArch64 | Research and analysis use |
| Box64, FEX-Emu | Dynamic binary translation at run time | Yes, translated while it runs | x86, x86-64 | Whole programs, JIT |
| Wine, Proton | Reimplement the Windows API; game code runs unchanged | Yes, original code | x86, x86-64 Windows | Whole programs |

What recomp-forge adds:

- **Desktop-game scale.** The console recompilers handle thousands to tens of thousands of
  functions. A modern PC game has over 150,000, with vtables, jump tables and callbacks into and
  out of host libraries. The CFG recovery, sharded C output and dispatch table are built for that.
- **The OS boundary, translated.** Instead of a hand-written runtime per game, the runtime
  covers what a Linux game calls: 483 of 484 glibc, pthread, X11 and GL imports for ATS, plus
  FMOD and 25 Steam interfaces forwarded to the Windows libraries you already have.
- **Correctness you can measure.** Differential testing against the real instruction semantics
  runs on thousands of functions from the target itself, not only on hand-written test cases.
- **One toolchain.** Rust crates with small CLIs and a shared JSON format, so each step can be
  scripted, replaced or used on its own (for example, only `recomp-rtti` to recover C++ classes).

## Crates

| Crate | What it does |
|---|---|
| **Analysis** | |
| `recomp-core` | Shared types: `Addr`, `Image` (PE / ELF loader), `Program` (functions, blocks, edges, jump tables) |
| `recomp-cfg` | Function boundaries and CFGs for x86, x86-64 and AArch64: jump tables, tail calls, PLT import names |
| `recomp-coverage` | Which instructions a binary uses and which the lifter does not handle yet |
| `recomp-rtti` | C++ classes, inheritance and vtables from MSVC and Itanium RTTI |
| `recomp-tables` | Name / offset / type registration tables mined into struct layouts |
| `recomp-db` | Cross-reference database (calls, data refs, strings, constants, vtables, imports) with a query CLI |
| `recomp-sigs` | Library signatures: name functions from SDK / CRT libraries you have |
| `recomp-match` | Matches functions between two builds and carries names across |
| `recomp-sniff` | Data-file sniffer: magic, entropy, pointer tables, repeated structs |
| `recomp-export` | Ghidra (Java script) and REA exporters into `program.json` |
| `recomp-nx` | NSO / NRO / NSP / XCI to ELF. NCA needs **your own** keys file; no keys ship here |
| **Translation** | |
| `recomp-lift` | CFG to IR to C or Rust: x86-64 integer, x87, SSE, SHA, AES; AArch64 integer and FP |
| `recomp-hle` | HLE stub generator from a PE import table or Switch `nn::` symbols |
| **Runtime (Linux guest on Windows)** | |
| `recomp-boot-linux` | Loader: maps the ELF's data, applies relocations, binds imports, sets up stack and environment, runs `main` |
| `recomp-rt-linux` | Guest memory, TLS, threads, libc, pthreads, stdio, files through a path map, syscalls, setjmp / longjmp, signals |
| `recomp-rt-linux-gfx` | X11 to Win32 windows and input, GLX to WGL, `dlopen`ed GL and Vulkan forwarded to the Windows drivers |
| `recomp-rt-linux-bridge` | FMOD and Steam API calls forwarded to the Windows DLLs in your own install; `steam-gen` builds method tables from Steamworks SDK headers you supply |
| **Tooling** | |
| `recomp-mcp` | MCP server: functions, xrefs, strings, constants, disassembly, lifted C, RTTI and coverage for AI agents |
| `recomp-triage` | Reads a boot log, link map and CFG and names the guest function and instruction behind a crash or hang |
| `recomp-clift` | Cranelift backend: compiles the lifter IR straight to COFF objects, no C. Builds the whole ATS DLL in about 30 s; it boots through the same startup as the clang build |
| **Verification** | |
| `recomp-difftest` | Runs thousands of lifted functions against the original machine code in Unicorn and ranks every mismatch |
| `recomp-oracle` | Diffs one guest function against its recompiled version on random inputs |
| `recomp-trace` | Finds the first divergence between a recompiled run and an emulator run |
| `recomp-e2e` | End-to-end Switch pipeline test: generated AArch64 corpus to host DLL, checked against Unicorn |

Each crate is a library with a CLI of the same name. Use them from Rust as path or git
dependencies, or from any language through the CLIs and `program.json`.

## Scope and legal

- Run it only on games you own, from your own install.
- No DRM or anti-tamper removal, no key extraction, no ownership faking. Protected executables
  (for example a SteamStub-wrapped Windows exe) are out of scope; the ATS target is the game's
  unprotected Linux build.
- No game code, data, keys or translated output ships in this repository. Test fixtures are
  generated by the tests themselves.
- Not affiliated with or endorsed by SCS Software, Nintendo, Valve or Firelight Technologies.
  Trademarks belong to their owners.

## FAQ

**Is this a decompiler?** No. A decompiler produces readable code for a person. recomp-forge
produces C that compiles and runs with the same behavior as the original machine code. The
analysis crates (`recomp-rtti`, `recomp-db`, `recomp-tables`) help with reverse engineering on
the side.

**Why recompile a game that already runs?** A recompiled game is native code you can build,
profile, debug and patch at the source level: higher frame-rate caps, new renderers, mods that
replace whole functions, ports to new platforms.

**Does it run Windows games?** The analysis and lifting work on PE files today. The runtime
work so far targets Linux ELF guests on Windows. Protected executables are out of scope.

**How do I check that the translation is right?** Run `recomp-difftest` on your build: it
executes lifted functions and the original machine code on the same random inputs and lists
every mismatch.

## Build and test

```sh
cargo build --release
cargo test --release
```

`recomp-difftest`, `recomp-oracle`, `recomp-match` and `recomp-e2e` link Unicorn, whose build
needs libclang (set `LIBCLANG_PATH`). To test everything else:

```sh
cargo test --release --workspace --exclude recomp-difftest --exclude recomp-oracle \
    --exclude recomp-match --exclude recomp-e2e
```

## Contributing

Issues and pull requests are welcome. Keep tests self-contained: fixtures are generated by the
test (hand-assembled bytes, generated ELF / PE), never copied from a game or SDK.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
