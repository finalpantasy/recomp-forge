//! The tool catalog. One table; `recomp-forge tools`, the plan text and the test that checks
//! docs/choose-a-tool.md all read it.

pub struct Tool {
    pub name: &'static str,
    pub group: &'static str,
    pub purpose: &'static str,
    pub when: &'static str,
}

pub const TOOLS: &[Tool] = &[
    Tool { name: "recomp-forge", group: "front door", purpose: "Inspect a binary, print the plan and the commands; list the tools.", when: "First, on any game binary." },
    Tool { name: "recomp-sniff", group: "analysis", purpose: "Identify unknown data files: magics, entropy, strings, offset tables, record structs.", when: "A game data file or container you cannot name." },
    Tool { name: "recomp-core", group: "library", purpose: "Shared types (Image, Program, Addr). No CLI.", when: "Writing your own Rust tool on top of the others." },
    Tool { name: "recomp-cfg", group: "analysis", purpose: "Find functions and control-flow graphs (x86, x86-64, AArch64); write program.json.", when: "Step one of every recompile; also the base for db, rtti names, sigs, match." },
    Tool { name: "recomp-coverage", group: "analysis", purpose: "List the instructions a binary uses that the lifter cannot translate yet.", when: "After cfg, before lifting: will it lift cleanly?" },
    Tool { name: "recomp-rtti", group: "analysis", purpose: "Recover C++ classes, bases and vtables from MSVC or Itanium RTTI.", when: "The binary is C++ with RTTI (doctor says so)." },
    Tool { name: "recomp-tables", group: "analysis", purpose: "Mine name/offset/type registration tables into struct layouts.", when: "Reflection-style engines that register fields by name." },
    Tool { name: "recomp-db", group: "analysis", purpose: "Cross-reference database: callers, xrefs, strings, constants, vtables, imports.", when: "You want to read the program: who calls this, who uses this string." },
    Tool { name: "recomp-sigs", group: "naming", purpose: "Build signatures from .lib/.a/.obj files you have (or read Ghidra .fidb databases) and name matching functions, FID-style.", when: "Statically linked CRT or middleware whose libraries you own." },
    Tool { name: "recomp-match", group: "naming", purpose: "Match functions between two builds and carry names across.", when: "You have names for one version and want them on another." },
    Tool { name: "recomp-export", group: "naming", purpose: "Import Ghidra or REA analysis into program.json; diff, union and merge analyses.", when: "You already analyzed the binary in Ghidra, or want to combine name sources." },
    Tool { name: "recomp-nx", group: "format", purpose: "Read Switch NSO, NRO, PFS0, HFS0 (NCA with your keys) and convert to an AArch64 ELF.", when: "The binary is a Switch container." },
    Tool { name: "recomp-lift", group: "translation", purpose: "Lift functions to IR, then C or Rust source.", when: "After cfg: this makes the recompiled source." },
    Tool { name: "recomp-hle", group: "translation", purpose: "Generate stub skeletons for PE imports, Switch symbols, Linux imports, Switch IPC; check an HLE layer against a signature DB (Box64 data) for wrong argument counts and widths.", when: "Listing what the OS or SDK layer must provide, or linting your stubs." },
    Tool { name: "recomp-build", group: "build", purpose: "Cached parallel clang build of lifted C into one library.", when: "Optimized (clang) build; rebuilds only changed units." },
    Tool { name: "recomp-clift", group: "build", purpose: "Cranelift backend: compile the IR straight to objects and link; no C.", when: "Fast whole-game build (about 18 s for 160k functions)." },
    Tool { name: "recomp-boot-pe", group: "runtime", purpose: "Load and run a recompiled Windows x64 PE on Windows; imports bind to the host DLLs.", when: "Running the output for a Windows x64 PE guest." },
    Tool { name: "recomp-boot-linux", group: "runtime", purpose: "Load and run a recompiled Linux x86-64 ELF on Windows.", when: "Running the output for a Linux ELF guest." },
    Tool { name: "recomp-rt-linux", group: "runtime", purpose: "Guest memory, threads, libc, syscalls. Library used by boot-linux.", when: "Extending the Linux runtime." },
    Tool { name: "recomp-rt-linux-gfx", group: "runtime", purpose: "X11 to Win32, GLX to WGL, Vulkan forwarding. Library used by boot-linux.", when: "A guest needs a window or GL/Vulkan." },
    Tool { name: "recomp-rt-linux-bridge", group: "runtime", purpose: "Forward FMOD and Steam calls to the DLLs in your own install.", when: "A guest uses FMOD or Steamworks." },
    Tool { name: "recomp-triage", group: "debug", purpose: "Turn a boot log into the guest function and instruction that crashed or looped.", when: "A recompiled build crashed or hung." },
    Tool { name: "recomp-trace", group: "debug", purpose: "Record execution, import text traces, find the first divergence between two runs.", when: "Two runs should match and do not; or find code a feature uses." },
    Tool { name: "recomp-difftest", group: "verify", purpose: "Run thousands of lifted functions against the original code in Unicorn; rank mismatches.", when: "Checking lifter correctness on a real binary (x86-64 ELF)." },
    Tool { name: "recomp-oracle", group: "verify", purpose: "Diff one function against its recompiled version on random inputs, with shrinking.", when: "One function is suspect." },
    Tool { name: "recomp-e2e", group: "verify", purpose: "Test-only: the whole Switch pipeline on a generated corpus, checked against Unicorn.", when: "Seeing the Switch path work end to end; regression check." },
    Tool { name: "recomp-names", group: "analysis", purpose: "Name stripped functions from RTTI vtables, log and assert strings, import wrappers and call-graph propagation, with confidence and evidence.", when: "The binary has no symbols and you want readable names." },
    Tool { name: "recomp-shadow", group: "verify", purpose: "Log every library call of the original Linux binary under WSL2 (LD_AUDIT) and diff it against the recompiled run.", when: "The recompiled build behaves differently and you want the first call where it diverges." },
    Tool { name: "recomp-pcode", group: "translation", purpose: "Lift any CPU Ghidra has a Sleigh spec for (MIPS and PowerPC tested) into the shared IR via p-code.", when: "The game is not x86-64 or AArch64: N64, PS1/PS2, GameCube/Wii and other MIPS or PowerPC targets." },
    Tool { name: "recomp-mcp", group: "agent", purpose: "MCP server: functions, xrefs, strings, disassembly, lifted C, RTTI, coverage for AI agents.", when: "You want an AI agent to explore a binary." },
];

pub fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

/// Plain-text table for the terminal.
pub fn text() -> String {
    let w = TOOLS.iter().map(|t| t.name.len()).max().unwrap_or(0);
    let mut s = String::new();
    let mut group = "";
    for t in TOOLS {
        if t.group != group {
            group = t.group;
            s.push_str(&format!("\n[{group}]\n"));
        }
        s.push_str(&format!("  {:w$}  {}\n  {:w$}  use when: {}\n", t.name, t.purpose, "", t.when, w = w));
    }
    s
}

/// Markdown table, for docs.
pub fn markdown() -> String {
    let mut s = String::from("| Tool | Group | Purpose | Use when |\n|---|---|---|---|\n");
    for t in TOOLS {
        s.push_str(&format!("| `{}` | {} | {} | {} |\n", t.name, t.group, t.purpose, t.when));
    }
    s
}
