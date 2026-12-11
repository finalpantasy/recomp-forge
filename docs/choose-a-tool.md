# Choose a tool

Start here: `recomp-forge doctor <game binary>` identifies the file and prints the tools that
apply with the exact commands. `recomp-forge tools` lists everything. This page is the same
advice, by goal and by format.

Commands assume `work/` as your output folder. Every tool prints a summary on stderr and takes
`-o` or `--json` for machine output.

## By goal

| I want to... | Use | Command |
|---|---|---|
| Recompile a game and run it | `recomp-cfg`, then `recomp-clift` (fast) or `recomp-lift` + `recomp-build` (optimized), then `recomp-boot-linux` | `recomp-cfg game -o work/program.json`, `recomp-clift build game --program work/program.json -o work/build --cc clang`, `recomp-boot-linux game --lib work/build/lifted.dll ...` |
| Know whether the lifter can handle it | `recomp-coverage` | `recomp-coverage game --program work/program.json` |
| Read the program (callers, strings, xrefs) | `recomp-db` | `recomp-db build game --program work/program.json -o work/game.rdb`, then `recomp-db work/game.rdb callers <fn>` |
| Let an AI agent explore the binary | `recomp-mcp` | See its README for the client config |
| Recover C++ classes and vtables | `recomp-rtti` | `recomp-rtti scan game -o work/rtti.json` |
| Recover struct layouts from registration tables | `recomp-tables` | `recomp-tables scan game -o work/tables.json` |
| Understand an unknown data file or archive | `recomp-sniff` | `recomp-sniff file` |
| Name functions from a statically linked CRT or SDK | `recomp-sigs` | `recomp-sigs gen libs... -o x.sigs`, then `recomp-sigs match game --db x.sigs --program work/program.json --apply work/named.json` |
| Name functions you already analyzed in Ghidra | `recomp-export` | `recomp-export --help` (import, diff, union, merge names) |
| Port names to a new version of the game | `recomp-match` | `recomp-match pair old new --names-from a -o work/map.json` |
| Find why a recompiled build crashed or hung | `recomp-triage` | `recomp-triage crash work/boot.log --work work` or `hang` |
| Find where two runs first differ | `recomp-trace` | `recomp-trace import` both logs, then `recomp-trace diverge a.rft b.rft` |
| Find which code a game feature runs | `recomp-trace` | `recomp-trace cov` for two states, then `recomp-trace diff` |
| Check the lifter is correct on a real binary | `recomp-difftest` | `recomp-difftest run game --program work/program.json -o work/difftest` (x86-64 ELF) |
| Check one function | `recomp-oracle` | `recomp-oracle --help` |
| See the Switch path work end to end | `recomp-e2e` | `cargo test --release -p recomp-e2e` (needs Unicorn setup, see its README) |
| Rebuild faster | `recomp-clift` (about 18 s whole game) or `recomp-build` (cached; rebuilds only changed units) | `recomp-lift ... --shards 200 --stable-units`, then `recomp-build work/c --cc clang --link work/build/lifted.dll` |
| Know what the OS layer must provide | `recomp-hle` | `recomp-hle pe game` / `recomp-hle elf game` / `recomp-hle nx game.elf` |

## By platform and format

| Input | What works | Start with |
|---|---|---|
| Linux x86-64 ELF | Full pipeline: functions, lift, build, boot on Windows (`recomp-boot-linux` with `recomp-rt-linux`, `recomp-rt-linux-gfx`, `recomp-rt-linux-bridge`) | `recomp-forge doctor game` |
| Windows PE (x86, x86-64) | x86-64: full pipeline through C (`recomp-cfg`, `recomp-lift`, `recomp-build` with `crates/recomp-boot-pe/c/hooks.c`), then `recomp-boot-pe run`. x86: analysis, lift and build only | `recomp-forge doctor game.exe` |
| Switch NSO / NRO | Convert to ELF, analyze, lift AArch64 to C. No Switch OS runtime yet | `recomp-nx info`, `recomp-nx to-elf` |
| Switch NSP / HFS0 / NCA | List and extract; NCA needs a keys file you supply | `recomp-nx ls`, `recomp-nx extract` |
| Other ELF (32-bit, ARM, AArch64) | Analysis and lifting where the CPU is supported; no runtime | `recomp-cfg`, `recomp-coverage` |
| Mach-O | `recomp-rtti` only | `recomp-rtti scan` |
| .NET assembly (IL-only) | Not a recompilation target. Use a .NET decompiler | |
| Unity | Mono: game logic is IL in `Managed/*.dll` (decompile it). IL2CPP: recompile `GameAssembly` as native code, names from `global-metadata.dat` | Run doctor on `GameAssembly` and `UnityPlayer` |
| Packed or DRM-wrapped (UPX, SteamStub, Denuvo, VMProtect, Themida) | Out of scope. Use an unprotected build if the game ships one | `recomp-forge doctor` says what it saw |
| Unknown or raw file | Identify it, or point cfg at raw code | `recomp-sniff`, `recomp-cfg --raw x86_64 --base 0x1000` |

## All tools

The table below is the same one `recomp-forge tools --markdown` prints.

| Tool | Group | Purpose | Use when |
|---|---|---|---|
| `recomp-forge` | front door | Inspect a binary, print the plan and the commands; list the tools. | First, on any game binary. |
| `recomp-sniff` | analysis | Identify unknown data files: magics, entropy, strings, offset tables, record structs. | A game data file or container you cannot name. |
| `recomp-core` | library | Shared types (Image, Program, Addr). No CLI. | Writing your own Rust tool on top of the others. |
| `recomp-cfg` | analysis | Find functions and control-flow graphs (x86, x86-64, AArch64); write program.json. | Step one of every recompile; also the base for db, rtti names, sigs, match. |
| `recomp-coverage` | analysis | List the instructions a binary uses that the lifter cannot translate yet. | After cfg, before lifting: will it lift cleanly? |
| `recomp-rtti` | analysis | Recover C++ classes, bases and vtables from MSVC or Itanium RTTI. | The binary is C++ with RTTI (doctor says so). |
| `recomp-tables` | analysis | Mine name/offset/type registration tables into struct layouts. | Reflection-style engines that register fields by name. |
| `recomp-db` | analysis | Cross-reference database: callers, xrefs, strings, constants, vtables, imports. | You want to read the program: who calls this, who uses this string. |
| `recomp-sigs` | naming | Build signatures from .lib/.a/.obj files you have (or read Ghidra .fidb databases) and name matching functions, FID-style. | Statically linked CRT or middleware whose libraries you own. |
| `recomp-match` | naming | Match functions between two builds and carry names across. | You have names for one version and want them on another. |
| `recomp-export` | naming | Import Ghidra or REA analysis into program.json; diff, union and merge analyses. | You already analyzed the binary in Ghidra, or want to combine name sources. |
| `recomp-nx` | format | Read Switch NSO, NRO, PFS0, HFS0 (NCA with your keys) and convert to an AArch64 ELF. | The binary is a Switch container. |
| `recomp-lift` | translation | Lift functions to IR, then C or Rust source. | After cfg: this makes the recompiled source. |
| `recomp-hle` | translation | Generate stub skeletons for PE imports, Switch symbols, Linux imports, Switch IPC; check an HLE layer against a signature DB (Box64 data) for wrong argument counts and widths. | Listing what the OS or SDK layer must provide, or linting your stubs. |
| `recomp-build` | build | Cached parallel clang build of lifted C into one library. | Optimized (clang) build; rebuilds only changed units. |
| `recomp-clift` | build | Cranelift backend: compile the IR straight to objects and link; no C. | Fast whole-game build (about 18 s for 160k functions). |
| `recomp-boot-pe` | runtime | Load and run a recompiled Windows x64 PE on Windows; imports bind to the host DLLs. | Running the output for a Windows x64 PE guest. |
| `recomp-boot-linux` | runtime | Load and run a recompiled Linux x86-64 ELF on Windows. | Running the output for a Linux ELF guest. |
| `recomp-rt-linux` | runtime | Guest memory, threads, libc, syscalls. Library used by boot-linux. | Extending the Linux runtime. |
| `recomp-rt-linux-gfx` | runtime | X11 to Win32, GLX to WGL, Vulkan forwarding. Library used by boot-linux. | A guest needs a window or GL/Vulkan. |
| `recomp-rt-linux-bridge` | runtime | Forward FMOD and Steam calls to the DLLs in your own install. | A guest uses FMOD or Steamworks. |
| `recomp-triage` | debug | Turn a boot log into the guest function and instruction that crashed or looped. | A recompiled build crashed or hung. |
| `recomp-trace` | debug | Record execution, import text traces, find the first divergence between two runs. | Two runs should match and do not; or find code a feature uses. |
| `recomp-difftest` | verify | Run thousands of lifted functions against the original code in Unicorn; rank mismatches. | Checking lifter correctness on a real binary (x86-64 ELF). |
| `recomp-oracle` | verify | Diff one function against its recompiled version on random inputs, with shrinking. | One function is suspect. |
| `recomp-e2e` | verify | Test-only: the whole Switch pipeline on a generated corpus, checked against Unicorn. | Seeing the Switch path work end to end; regression check. |
| `recomp-names` | analysis | Name stripped functions from RTTI vtables, log and assert strings, import wrappers and call-graph propagation, with confidence and evidence. | The binary has no symbols and you want readable names. |
| `recomp-shadow` | verify | Log every library call of the original Linux binary under WSL2 (LD_AUDIT) and diff it against the recompiled run. | The recompiled build behaves differently and you want the first call where it diverges. |
| `recomp-pcode` | translation | Lift any CPU Ghidra has a Sleigh spec for (MIPS and PowerPC tested) into the shared IR via p-code. | The game is not x86-64 or AArch64: N64, PS1/PS2, GameCube/Wii and other MIPS or PowerPC targets. |
| `recomp-mcp` | agent | MCP server: functions, xrefs, strings, disassembly, lifted C, RTTI, coverage for AI agents. | You want an AI agent to explore a binary. |
