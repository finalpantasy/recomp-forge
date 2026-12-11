<div align="center">

# recomp-forge

**Static recompilation and reverse-engineering toolkit for any game binary. Pick the tools your game needs: find functions, name them, lift them to C or machine code, check them against the real CPU, and run the result natively.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![Guests](https://img.shields.io/badge/guest-x86--64%20%7C%20x86%20%7C%20AArch64-informational.svg)](#platform-support)
[![Formats](https://img.shields.io/badge/formats-PE%20%7C%20ELF%20%7C%20NSO%2FNRO-informational.svg)](#platform-support)

[Find the right tool](#find-the-right-tool-for-your-game) · [Platform support](#platform-support) · [Case study](#case-study-a-160000-function-pc-game) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Compared with other tools](#compared-with-other-tools) · [Crates](#crates) · [AI agents](#use-it-from-an-ai-agent) · [FAQ](#faq)

</div>

recomp-forge is a set of Rust tools for static recompilation: taking a compiled game, finding
every function, translating the machine code into C or native code, and running it on a runtime
that stands in for the original platform. It does for PC and Switch binaries what N64Recomp and
XenonRecomp do for consoles, and each tool also works on its own, so a project that only needs
function discovery, class recovery, naming or differential testing can take just that piece.
All tools share one JSON format, `program.json`, so their output feeds each other and Ghidra or
REA output can stand in for any step. You run them on games you own; no game code, data or
translated output ships here.

## Find the right tool for your game

Start with `recomp-forge doctor <file>`: it reads any game binary (PE, ELF, Mach-O, Switch
containers), reports the architecture, compiler, C++ RTTI, engine, graphics and audio APIs, and
any packer or DRM wrapper (which puts the file out of scope), then prints the tools that apply
and the exact commands in order. The full guide by goal and by format is in
[docs/choose-a-tool.md](docs/choose-a-tool.md).

| You want to | Use | Works on |
|---|---|---|
| See what a binary is and which tools apply | `recomp-sniff`, `recomp-coverage` | Any file |
| Find every function and its control flow | `recomp-cfg` (or `recomp-export` from Ghidra / REA) | PE, ELF, NSO / NRO, raw code |
| Recover C++ classes, vtables and inheritance | `recomp-rtti` | MSVC and Itanium RTTI: PE, ELF, Mach-O |
| Name functions in a stripped binary | `recomp-names` (vtable slots, constructors and destructors, log and assert strings, import wrappers; named 48.7% of a stripped 161,000-function game in 3.4 s), `recomp-sigs` (library signatures), `recomp-match` (names from another build), `recomp-tables` (registration tables) | x86, x86-64, AArch64 |
| Query calls, strings, constants and xrefs | `recomp-db`, or `recomp-mcp` from an AI agent | Any `program.json` |
| Translate functions to C or Rust | `recomp-lift` | x86-64, AArch64 |
| Build the whole game fast | `recomp-clift build` (Cranelift, seconds) or `recomp-build` (cached clang) | x86-64 |
| Check the translation against the real CPU | `recomp-difftest`, `recomp-oracle`, `recomp-trace` | x86-64, AArch64 |
| Run a recompiled Linux game on Windows | `recomp-boot-linux` with `recomp-rt-linux`, `-gfx`, `-bridge` | x86-64 ELF |
| Run a recompiled Windows game | `recomp-boot-pe` (imports bind to the host's own DLLs) | x86-64 PE |
| Lift a console CPU Ghidra knows | `recomp-pcode` (Sleigh p-code into the shared IR) | MIPS, PowerPC tested |
| Find where the recompiled run first differs from the original | `recomp-shadow` (logs every library call of the original under WSL2) | x86-64 Linux ELF |
| Find why a recompiled build crashed or hung | `recomp-triage` | Boot logs from any runtime |
| Unpack Switch containers | `recomp-nx` (your own keys) | NSO, NRO, NSP, XCI |
| Generate HLE stubs for imports or OS services, and lint them | `recomp-hle` (stubs; `lint` checks argument counts and widths against 7,945 Box64 signatures) | PE imports, Linux imports, Switch `nn::` symbols |

## Platform support

| Guest | Analysis (cfg, rtti, db, sigs) | Lift to C / machine code | Correctness checks | Runtime |
|---|---|---|---|---|
| x86-64 Linux ELF | Yes | Yes | Yes (Unicorn) | `recomp-boot-linux` on Windows |
| x86-64 Windows PE | Yes | Through C or Cranelift (Win64 ABI) | `recomp-oracle` per function | `recomp-boot-pe`: an open-source Win32 GDI puzzle and an SDL2 C++ game render; SEH, C++ exceptions, TLS and setjmp work |
| x86 (32-bit) PE / ELF | Function discovery (`recomp-cfg`), RTTI | Not yet | Not yet | Not yet |
| Switch AArch64 NSO / NRO | Yes | Yes | Yes (Unicorn, end-to-end test) | HLE stubs only |
| MIPS32, PPC32 (any Sleigh spec) | Not yet | IR through `recomp-pcode` | Reference p-code interpreter, 0 mismatches on 76k random instructions | Not yet |

## Case study: a 160,000-function PC game

<p align="center">
  <img src="docs/img/ats-first-frame.png" alt="American Truck Simulator 1.62 main menu, rendered by the recompiled Linux build running on Windows" width="800">
  <br>
  <sub>The main menu of American Truck Simulator 1.62, drawn by its recompiled Linux build on Windows over OpenGL. Game art and logo &copy; SCS Software.</sub>
</p>

| | American Truck Simulator 1.62 (Linux x86-64 build, on Windows) |
|---|---|
| Functions found / lifted | 157,971 functions, boundaries checked against the binary's `.eh_frame` unwind ranges (precision 0.981, recall 1.0), 8.96 M instructions |
| Instructions the lifter cannot translate yet | 56 sites in 54 functions |
| Build output | 1.5 GB of C in about 1,000 units, one 186 MB DLL, 0 compile errors |
| Full rebuild time | 18 s wall with the Cranelift backend (`recomp-clift build`, 181 MB DLL); 99 s with cached parallel clang -O1 (`recomp-build`) |
| Runs | Boots, loads every archive and DLC, opens its window and renders the main menu over OpenGL; ran 400 s without a crash |
| Not working yet | The Vulkan device (stops at `vkQueueSubmit`); driving has not been tried |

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

That log is from an early run. Since then RandR and Xinerama answer from the real Windows monitor
list, so the OpenGL error is gone, and the game goes on to its loading screen and the main menu
shown above.

## Quick start

You need Rust 1.80+, an LLVM clang for your host (on Windows, llvm-mingw), and your own copy of
the game. Paths are examples.

```sh
cargo build --release

# 0. What is this binary, and which tools apply?
recomp-forge doctor path/to/amtrucks --deep

# 1. Find functions and control flow (ELF imports are named from the PLT)
recomp-cfg path/to/amtrucks -o work/program.json --stats

# 2-3. Lift every function and compile it straight to machine code with Cranelift, then link
#      one library (about 18 s for 161,750 functions on 12 threads). For an optimized
#      clang build instead: recomp-lift --stable-units, then recomp-build.
recomp-clift build path/to/amtrucks --program work/program.json -o work/build --jobs 12 \
    --cc clang --hooks crates/recomp-boot-linux/c/hooks.c

# 4. Boot it on the runtime, with the game's own data directory
recomp-boot-linux path/to/amtrucks --lib work/build/lifted.dll \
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
    lift --> cc["Cranelift (18 s)<br/>or clang"] --> dll["lifted.dll"]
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
| **recomp-forge** | Static recompilation plus an OS-level runtime | Yes | x86-64, x86, AArch64; MIPS and PowerPC through p-code | 157,971 functions in one build |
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
| `recomp-names` | Names functions in a stripped binary from RTTI vtables, constructors and destructors, log and assert strings and import wrappers, each with a confidence and the evidence; JSON, CSV for Ghidra, or a symbol map |
| `recomp-sigs` | Library signatures: name functions from SDK / CRT libraries you have, FID-style, and read Ghidra `.fidb` databases (100% precision on a stripped MinGW test exe) |
| `recomp-match` | Matches functions between two builds and carries names across |
| `recomp-sniff` | Data-file sniffer: magic, entropy, pointer tables, repeated structs |
| `recomp-export` | Ghidra (Java script) and REA exporters into `program.json` |
| `recomp-nx` | NSO / NRO / NSP / XCI to ELF. NCA needs **your own** keys file; no keys ship here |
| **Translation** | |
| `recomp-lift` | CFG to IR to C or Rust: x86-64 integer, x87, SSE, SHA, AES; AArch64 integer and FP |
| `recomp-pcode` | Ghidra Sleigh p-code frontend: lifts MIPS, PowerPC and other Sleigh-described CPUs into the shared IR |
| `recomp-hle` | HLE stub generator from a PE import table or Switch `nn::` symbols; `sigdb` and `lint` check a runtime's argument handling against Box64's signature data |
| **Runtime (Linux guest on Windows)** | |
| `recomp-boot-linux` | Loader: maps the ELF's data, applies relocations, binds imports, sets up stack and environment, runs `main` |
| `recomp-rt-linux` | Guest memory, TLS, threads, libc, pthreads, stdio, files through a path map, syscalls, setjmp / longjmp, signals |
| `recomp-rt-linux-gfx` | X11 to Win32 windows and input, GLX to WGL, `dlopen`ed GL and Vulkan forwarded to the Windows drivers |
| `recomp-rt-linux-bridge` | FMOD and Steam API calls forwarded to the Windows DLLs in your own install; `steam-gen` builds method tables from Steamworks SDK headers you supply |
| **Runtime (Windows guest on Windows)** | |
| `recomp-boot-pe` | Loads a recompiled x86-64 PE at its own base, binds imports to the host DLLs, routes callbacks (window procedures, threads, `qsort`) back into lifted code, and unwinds SEH and C++ exceptions through lifted frames |
| **Tooling** | |
| `recomp-forge` | Front door: `doctor` identifies a binary and prints the plan and commands; `tools` lists every tool |
| `recomp-mcp` | MCP server: functions, xrefs, strings, constants, disassembly, lifted C, RTTI and coverage for AI agents |
| `recomp-triage` | Reads a boot log, link map and CFG and names the guest function and instruction behind a crash or hang |
| `recomp-clift` | Cranelift backend: compiles the lifter IR straight to COFF objects, no C. Builds the whole ATS DLL in 18 s for an x86-64-v2 baseline CPU; this is the build that renders the main menu, and it matches the C backend on 44,831 functions under `recomp-difftest` |
| **Verification** | |
| `recomp-difftest` | Runs thousands of lifted functions against the original machine code in Unicorn and ranks every mismatch |
| `recomp-oracle` | Diffs one guest function against its recompiled version on random inputs |
| `recomp-trace` | Finds the first divergence between a recompiled run and an emulator run |
| `recomp-shadow` | Logs every library call of the original Linux binary under WSL2 (LD_AUDIT) and diffs it against the recompiled run |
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

**Does it run Windows games?** Analysis and lifting work on x86-64 PE files today. A PE runtime
(`recomp-boot-pe`, imports bound to the real Windows DLLs) is in progress; the Linux ELF runtime
runs today. Protected executables are out of scope.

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
