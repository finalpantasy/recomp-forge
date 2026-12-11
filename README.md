# recomp-forge

**Static recompilation toolkit for PC and Switch games, written in Rust.** recomp-forge turns a
game executable you own (x86-64 Linux ELF, x86 / x86-64 Windows PE, or Switch AArch64 NSO / NRO)
into C, compiles it into a native library, and runs it on a runtime that stands in for the
original OS. It works the way N64Recomp and XenonRecomp do for consoles, but for desktop
binaries that are far larger: the first full target has 161,750 functions. Each
player runs the tools on their own copy. No game code, data or translated output ships here.

```
                       ┌──────────────────── analysis ────────────────────┐
 game.elf / .exe ──► recomp-cfg ──► program.json ──► recomp-lift ──► C units ──► clang ──► lifted.dll
 Switch NSO/NRO ──► recomp-nx ──┘        │   ▲                │
 Ghidra / REA ───► recomp-export ────────┘   │                ▼
                                   rtti, tables, db,   difftest / oracle
                                   sigs, match         (lifted vs real CPU in Unicorn)

 lifted.dll ──► recomp-boot-linux ──► recomp-rt-linux       (libc, pthreads, files, syscalls)
                                     recomp-rt-linux-gfx   (X11 → Win32, GLX → WGL, Vulkan)
                                     recomp-rt-linux-bridge (FMOD, Steam → your installed DLLs)
```

## Status

| Target | Functions lifted | Unhandled instruction sites | Runs | Window / frame |
|---|---|---|---|---|
| American Truck Simulator 1.62, Linux x86-64 build, on Windows | 161,750 of 163,398 found (8.96 M instructions, 1.5 GB of C, about 1,000 units, one 186 MB DLL) | 56 | Boots through its own startup and writes its own `game.log.txt`: CPU and memory detection, worker threads, Steam init, validation of every `.scs` archive, config, sound driver list | Not yet: stops at OpenGL device init |

This is real output from the recompiled ATS binary, written by the game's own logger
(trimmed; archive hashes and device ids cut):

```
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

Next: real RandR / Xinerama answers so the GL device comes up, then the first frame on both the
game's GL and Vulkan devices. A screenshot goes here when that frame exists.

## Quick start

You need Rust 1.80+, an LLVM clang that targets your host (for Windows, llvm-mingw), and your
own copy of the game. Paths below are examples.

```
cargo build --release

# 1. Find functions and control flow (ELF imports named from the PLT)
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

`--bridge-dir` loads FMOD and the Steam API from the Windows build in your own install. With
the bridge, the loader sets the `SteamAppId` environment variable, the standard Steamworks
development step. It never fakes ownership: Steam must be running and you must own the game.

Every tool prints a summary on stderr and takes `--json` or `-o` for machine output.

## Crates

| Crate | What it does |
|---|---|
| `recomp-core` | Shared types: `Addr`, `Image` (PE / ELF loader), `Program` (functions, blocks, edges, jump tables) |
| `recomp-cfg` | Function boundaries and CFGs for x86, x86-64 and AArch64: jump tables, tail calls, PLT import names |
| `recomp-lift` | CFG to IR to C or Rust: x86-64 integer, x87, SSE, SHA, AES; AArch64 integer and FP; lazy flags, block merging |
| `recomp-coverage` | Which instructions a binary uses and which the lifter does not handle yet |
| `recomp-difftest` | Runs thousands of lifted functions against the original machine code in Unicorn and ranks every mismatch |
| `recomp-oracle` | Diffs one guest function against its recompiled version on random inputs |
| `recomp-trace` | Finds the first divergence between a recompiled run and an emulator run |
| `recomp-rtti` | C++ classes, inheritance and vtables from MSVC and Itanium RTTI |
| `recomp-tables` | Name / offset / type registration tables mined into struct layouts |
| `recomp-db` | Cross-reference database (calls, data refs, strings, constants, vtables, imports) with a query CLI |
| `recomp-sigs` | Library signatures: name functions from SDK / CRT libraries you have |
| `recomp-match` | Matches functions between two builds and carries names across |
| `recomp-sniff` | Data-file sniffer: magic, entropy, pointer tables, repeated structs |
| `recomp-export` | Ghidra (Java script) and REA exporters into `program.json` |
| `recomp-hle` | HLE stub generator from a PE import table or Switch `nn::` symbols |
| `recomp-nx` | NSO / NRO / NSP / XCI to ELF. NCA needs **your own** keys file; no keys ship here |
| `recomp-e2e` | End-to-end Switch pipeline test: generated AArch64 corpus to host DLL, checked against Unicorn |
| `recomp-rt-linux` | Runtime for recompiled Linux x86-64 programs on Windows: guest memory, TLS, threads, libc, pthreads, stdio, files through a path map, syscalls, setjmp / longjmp, signals |
| `recomp-rt-linux-gfx` | X11 to Win32 windows and input, GLX to WGL, `dlopen`ed GL and Vulkan forwarded to the Windows drivers with pointer and callback translation |
| `recomp-rt-linux-bridge` | Linux FMOD and Steam API calls forwarded to the Windows DLLs from your own install (SysV to Win64 thunks, Itanium to MSVC vtables); `steam-gen` builds method tables from Steamworks SDK headers you supply |
| `recomp-boot-linux` | Loader: maps the ELF's data, applies relocations, binds imports, sets up stack and environment, runs `main` |

## How it compares

| | N64Recomp | XenonRecomp | recomp-forge |
|---|---|---|---|
| Guest | N64 MIPS | Xbox 360 PowerPC | x86-64 and x86 (Linux ELF, Windows PE), Switch AArch64 |
| Program size | thousands of functions | tens of thousands | 160,000+ functions, 9 M instructions |
| Output | C | C++ | C (Rust backend for small programs) |
| Runtime | N64ModernRuntime | A per-game runtime (for example UnleashedRecomp) | OS-level: libc, pthreads, X11, GLX, Vulkan, FMOD and Steam forwarded to native libraries |
| Graphics | RT64 renders the N64 display lists | The per-game runtime translates the console GPU | The game's own GL or Vulkan calls go to the host driver |

A PC game already talks to a GPU API and an OS, so recomp-forge translates the OS and driver
boundary instead of emulating hardware. The harder parts are scale (a whole build is 1.5 GB of
C) and indirect control flow (vtables, jump tables, callbacks into and out of host libraries).

## Scope and legal

- Run it only on games you own, from your own install.
- No DRM or anti-tamper removal, no key extraction, no ownership faking. Protected executables
  (for example a SteamStub-wrapped Windows exe) are out of scope; the ATS target is the
  game's unprotected Linux build.
- No game code, data, keys or translated output ships in this repository. Test fixtures are
  generated by the tests themselves.
- Not affiliated with or endorsed by SCS Software, Nintendo, Valve or Firelight Technologies.
  Trademarks belong to their owners.

## Build and test

```
cargo build --release
cargo test --release
```

`recomp-difftest`, `recomp-oracle` and `recomp-e2e` link Unicorn and need libclang for its
bindings (set `LIBCLANG_PATH`).

## License

Dual-licensed under MIT or Apache-2.0, at your option.
