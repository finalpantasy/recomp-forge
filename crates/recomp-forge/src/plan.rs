//! Turn a Report into a plan: which pipeline, the exact commands in order, which analysis
//! tools help for this binary.

use crate::detect::{is_protected, Report};
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct Step {
    pub cmd: String,
    pub note: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Helper {
    pub tool: String,
    pub why: String,
    pub cmd: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Plan {
    /// recompile-linux | recompile-pe | recompile-switch | switch-container | managed |
    /// unity-launcher | protected | analysis-only | raw
    pub verdict: String,
    /// ready | coming | not-a-target | out-of-scope | partial
    pub status: String,
    pub summary: String,
    pub steps: Vec<Step>,
    pub helpers: Vec<Helper>,
    pub warnings: Vec<String>,
}

fn q(p: &str) -> String {
    if p.contains(' ') {
        format!("\"{p}\"")
    } else {
        p.to_string()
    }
}

fn step(cmd: String, note: &str) -> Step {
    Step { cmd, note: note.into() }
}

fn helper(tool: &str, why: &str, cmd: String) -> Helper {
    Helper { tool: tool.into(), why: why.into(), cmd }
}

pub fn plan(r: &Report) -> Plan {
    let f = q(&r.file);
    let mut p = Plan::default();
    let native_arch_ok = matches!(r.arch.as_str(), "x86_64" | "x86" | "aarch64");

    // What each format gets, before protections are considered.
    match r.format.as_str() {
        "pe32" | "pe32+" if r.managed.as_deref() == Some("IL-only") => {
            p.verdict = "managed".into();
            p.status = "not-a-target".into();
            p.summary = ".NET IL-only assembly: not a recompilation target. Decompile it with a .NET decompiler (ILSpy, dnSpy); recomp-forge works on machine code.".into();
        }
        "pe32" | "pe32+" if r.unity_launcher => {
            p.verdict = "unity-launcher".into();
            p.status = "not-a-target".into();
            p.summary = "Small Unity launcher exe: there is no game code here. Run doctor on UnityPlayer.dll (engine) and GameAssembly.dll (IL2CPP games) or decompile Managed/Assembly-CSharp.dll (Mono games).".into();
        }
        "pe32" | "pe32+" if r.arch == "x86_64" || r.arch == "x86" => {
            p.verdict = "recompile-pe".into();
            p.status = if r.arch == "x86_64" { "partial" } else { "coming" }.into();
            p.summary = format!(
                "Windows {} PE. recomp-boot-pe runs x86-64 PE guests on Windows (imports bind to the host DLLs); 32-bit PE has no runtime yet. Lift through C: recomp-clift build uses the System V register model, which is wrong for Win64 code.",
                r.arch
            );
            p.steps.push(step(format!("recomp-cfg {f} --scan-gaps -o work/program.json --stats"), "find functions and CFGs; add --manifest with jumptable lines for jumps recomp-boot-pe reports as unresolved"));
            p.steps.push(step(format!("recomp-coverage {f} --program work/program.json --json > work/coverage.json"), "which instructions the lifter cannot translate yet"));
            p.steps.push(step(format!("recomp-hle pe {f}"), "list the imports the runtime must provide"));
            p.steps.push(step(format!("recomp-lift {f} --program work/program.json --shards 200 --stable-units -o work/c"), "lift to C units (Win64 register model for PE)"));
            p.steps.push(step("recomp-build work/c --cc clang --extra-src crates/recomp-boot-pe/c/hooks.c --link work/build/lifted.dll".into(), "compile (cached, parallel) with the PE loader hooks"));
            p.steps.push(step(format!("recomp-boot-pe run {f} --lib work/build/lifted.dll --log work/boot.log"), "run it (x86-64 only); --shot <png> captures the window"));
            p.steps.push(step("recomp-triage crash work/boot.log --work work   (when it stops)".into(), "name the guest function behind a crash or hang"));
        }
        "elf64" if r.arch == "x86_64" => {
            p.verdict = "recompile-linux".into();
            p.status = "ready".into();
            p.summary = "Linux x86-64 ELF: the full pipeline exists (boots on Windows through recomp-boot-linux).".into();
            p.steps.push(step(format!("recomp-cfg {f} -o work/program.json --stats"), "find functions and CFGs; PLT stubs get import names"));
            p.steps.push(step(format!("recomp-coverage {f} --program work/program.json --json > work/coverage.json"), "which instructions the lifter cannot translate yet"));
            p.steps.push(step(
                format!("recomp-clift build {f} --program work/program.json -o work/build --jobs 12 --cc clang --hooks crates/recomp-boot-linux/c/hooks.c"),
                "lift and compile with Cranelift, link one library (fast)",
            ));
            p.steps.push(step(
                format!("recomp-boot-linux {f} --lib work/build/lifted.dll --game-dir <game dir> --home-dir work/home --gfx --log work/boot.log"),
                "run it; add --bridge-dir <win dir> when the game uses FMOD or Steam",
            ));
            p.steps.push(step("recomp-triage crash work/boot.log --work work   (when it stops)".into(), "name the guest function behind a crash or hang"));
            if !r.static_libc {
                p.warnings.push("dynamically linked: the runtime supplies libc, pthread and graphics imports; unsupported imports show in the boot log".into());
            }
        }
        "elf64" if r.arch == "aarch64" => {
            p.verdict = "analysis-only".into();
            p.status = "partial".into();
            p.summary = "AArch64 ELF (not a Switch image): cfg, coverage, lift and db work; there is no AArch64 Linux runtime. A converted Switch NSO takes the Switch path.".into();
            p.steps.push(step(format!("recomp-cfg {f} -o work/program.json --stats"), "functions and CFGs"));
            p.steps.push(step(format!("recomp-coverage {f} --program work/program.json"), "lifter coverage"));
            p.steps.push(step(format!("recomp-lift {f} work/program.json -o work/c"), "lift to C (no runtime to run it)"));
        }
        "elf32" | "elf64" => {
            p.verdict = "analysis-only".into();
            p.status = "partial".into();
            p.summary = format!(
                "{} ELF: analysis tools work where the architecture is x86, x86-64 or AArch64; there is no runtime for it, so the pipeline stops at lifting.",
                r.arch
            );
            if native_arch_ok {
                p.steps.push(step(format!("recomp-cfg {f} -o work/program.json --stats"), "functions and CFGs"));
                p.steps.push(step(format!("recomp-coverage {f} --program work/program.json"), "lifter coverage"));
            }
        }
        "macho" | "macho-fat" => {
            p.verdict = "analysis-only".into();
            p.status = "partial".into();
            p.summary = "Mach-O: only recomp-rtti reads this container; the CFG, lift and runtime stages do not. Use a PE or ELF build of the game if one exists.".into();
        }
        "nso" | "nro" => {
            p.verdict = "recompile-switch".into();
            p.status = "partial".into();
            p.summary = "Switch executable: analysis, lifting and the host build work (proved on a generated corpus by recomp-e2e); there is no Switch OS runtime or game boot yet.".into();
            p.steps.push(step(format!("recomp-nx info {f}"), "segments, build id, symbols"));
            p.steps.push(step(format!("recomp-nx to-elf {f} -o work/game.elf --apply-relocs"), "AArch64 ELF at the default base"));
            p.steps.push(step("recomp-cfg work/game.elf -o work/program.json --stats".into(), "functions and CFGs"));
            p.steps.push(step("recomp-coverage work/game.elf --program work/program.json --json > work/coverage.json".into(), "lifter gaps (AArch64)"));
            p.steps.push(step("recomp-hle nx work/game.elf".into(), "nn:: symbols the HLE layer must cover"));
            p.steps.push(step("recomp-lift work/game.elf work/program.json -o work/c".into(), "lift AArch64 to C (lifted.c); compile it with clang, flags as in the recomp-e2e README"));
            p.warnings.push("recomp-e2e (a cargo test) shows the whole path on a generated AArch64 corpus; read its README first".into());
        }
        "pfs0" | "hfs0" => {
            p.verdict = "switch-container".into();
            p.status = "partial".into();
            p.summary = "Switch container (NSP/HFS0): list and extract, then work on the NSO/NRO inside. Program NCAs are encrypted and need a keys file you supply.".into();
            p.steps.push(step(format!("recomp-nx ls {f}"), "list entries"));
            p.steps.push(step(format!("recomp-nx extract {f} -o work/extract"), "extract entries"));
            p.steps.push(step("recomp-nx nca-info work/extract/<name>.nca --keys <your keys file>".into(), "NCA header (you supply the keys; none ship here)"));
        }
        "xci" => {
            p.verdict = "switch-container".into();
            p.status = "partial".into();
            p.summary = "Switch XCI cartridge image: recomp-nx reads PFS0/HFS0 and NCA, not the XCI wrapper itself. Extract the secure HFS0 partition with your own tooling, then use recomp-nx on it.".into();
        }
        "npdm" => {
            p.verdict = "switch-container".into();
            p.status = "partial".into();
            p.summary = "Switch NPDM metadata: not code. Look for the NSO files next to it.".into();
        }
        _ => {
            p.verdict = "raw".into();
            p.status = "partial".into();
            p.summary = "Not a PE, ELF, Mach-O or Switch executable. If it is a raw code blob, tell recomp-cfg the architecture and base; if it is a data file, use recomp-sniff.".into();
            p.steps.push(step(format!("recomp-sniff {f}"), "identify the data format"));
            p.steps.push(step(format!("recomp-cfg {f} --raw x86_64 --base 0x1000 -o work/program.json"), "only if it is raw machine code (x86, x86_64 or aarch64)"));
        }
    }

    // Protections override the status but keep the steps as "if you have an unprotected build".
    if is_protected(r) {
        let kinds: Vec<&str> = r
            .protections
            .iter()
            .filter(|x| x.confidence != "suspect")
            .map(|x| x.kind.as_str())
            .collect();
        p.warnings.insert(
            0,
            format!(
                "protected ({}): out of scope. recomp-forge does not remove DRM or unpack executables. Use an unprotected build if the game ships one; the steps below apply to that build.",
                kinds.join(", ")
            ),
        );
        p.status = "out-of-scope".into();
    } else if r.protections.iter().any(|x| x.confidence == "suspect") {
        p.warnings.push("possible packing or protection (entropy/layout only). If analysis returns few or garbage functions, the file is probably protected: out of scope, use an unprotected build".into());
    }
    if r.services.iter().any(|s| s.contains("anti-cheat")) {
        p.warnings.push("anti-cheat client present: online play will not work in a recompiled build; single-player paths only".into());
    }
    if r.engines.iter().any(|e| e == "Unity IL2CPP") && p.verdict.starts_with("recompile") {
        p.warnings.push("IL2CPP: native code is generated C++; function names come from global-metadata.dat (use an IL2CPP dumper, then import names with recomp-export names)".into());
    }
    if r.managed.as_deref().map(|m| m.starts_with("mixed")).unwrap_or(false) {
        p.warnings.push("mixed-mode assembly: only the native half can be recompiled; the IL half cannot".into());
    }
    if r.engines.iter().any(|e| e == "Unity Mono") && p.verdict.starts_with("recompile") {
        p.warnings.push("Unity Mono: game logic is managed IL in Managed/*.dll (not a recomp target); this native binary is the engine only".into());
    }

    if p.status == "not-a-target" {
        return p;
    }
    // Analysis helpers by what this binary has.
    let native = matches!(r.format.as_str(), "pe32" | "pe32+" | "elf32" | "elf64" | "nso" | "nro") && r.managed.is_none();
    if native && r.rtti.is_some() {
        let rt = r.rtti.as_ref().unwrap();
        p.helpers.push(helper(
            "recomp-rtti",
            &format!("{} RTTI present: {} classes, {} vtables", rt.kind, rt.classes, rt.vtables),
            format!("recomp-rtti scan {f} --program work/program.json -o work/rtti.json"),
        ));
    }
    if native && r.format != "nso" && r.format != "nro" {
        p.helpers.push(helper(
            "recomp-db",
            "callers, xrefs, strings, constants, vtables for reading the program",
            format!("recomp-db build {f} --program work/program.json -o work/game.rdb"),
        ));
    }
    let static_crt = (r.format.starts_with("pe") && r.compiler.iter().any(|c| c.contains("Rich")) && !r.imports.libraries.iter().any(|l| l.contains("vcruntime") || l.contains("ucrtbase") || l.contains("msvcr") || l.contains("api-ms-win-crt")))
        || (r.format.starts_with("elf") && r.static_libc);
    if native && static_crt {
        p.helpers.push(helper(
            "recomp-sigs",
            "statically linked CRT: name its functions from the .lib/.a files of the matching toolchain (you supply them)",
            format!("recomp-sigs gen <libcmt.lib or libc.a ...> -o crt.sigs  then  recomp-sigs match {f} --db crt.sigs --program work/program.json --apply work/program.named.json"),
        ));
    }
    if native && (r.engines.iter().any(|e| e == "Unreal Engine") || (r.rtti.is_none() && r.size > 10 << 20)) {
        p.helpers.push(helper(
            "recomp-tables",
            "name/offset/type registration tables (Unreal-style reflection, in-house engines) become struct layouts",
            format!("recomp-tables scan {f} -o work/tables.json"),
        ));
    }
    if native {
        p.helpers.push(helper(
            "recomp-match",
            "two versions of this game: carry names from the one you know to the new one",
            format!("recomp-match pair {f} <other version> --names-from a -o work/map.json"),
        ));
        p.helpers.push(helper("recomp-mcp", "let an AI agent query functions, xrefs and lifted C", "recomp-mcp  (see its README for the client config)".into()));
    }
    p.helpers.push(helper(
        "recomp-sniff",
        "identify the game's data files (archives, textures, tables)",
        "recomp-sniff <game data dir>".into(),
    ));
    if p.verdict == "recompile-linux" {
        p.helpers.push(helper(
            "recomp-difftest",
            "check the lifter against the original code in Unicorn",
            format!("recomp-difftest run {f} --program work/program.json -o work/difftest"),
        ));
    }
    p
}
