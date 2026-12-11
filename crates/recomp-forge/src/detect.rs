//! Inspect one binary: container, arch, toolchain and engine hints, symbols, imports,
//! protections. Pure functions over bytes so tests can feed generated fixtures.

use object::{Object, ObjectSection, ObjectSymbol};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Default, Clone, Copy)]
pub struct Options {
    /// Run a quick recomp-cfg pass for a real function count.
    pub deep: bool,
    /// Skip the RTTI scan (it can take seconds on 100 MB binaries).
    pub no_rtti: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
    pub exec: bool,
    pub write: bool,
    /// Shannon entropy of a sample of the section's bytes, 0 to 8.
    pub entropy: f32,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct SymbolInfo {
    pub symtab: usize,
    pub dynsym: usize,
    pub stripped: bool,
    pub dwarf: bool,
    pub pdb: Option<String>,
    pub debuglink: Option<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct ImportInfo {
    pub libraries: Vec<String>,
    pub symbols: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct RttiInfo {
    pub kind: String,
    pub classes: usize,
    pub vtables: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct FunctionEstimate {
    /// Where the number came from: pdata, eh_frame, symbols, size, or cfg (deep).
    pub method: String,
    pub count: u64,
    pub exact: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Protection {
    pub kind: String,
    /// certain (a section name says so), likely (a marker string), or suspect (entropy and layout only).
    pub confidence: String,
    pub evidence: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Report {
    pub file: String,
    pub size: u64,
    /// pe32, pe32+, elf32, elf64, macho, macho-fat, nso, nro, pfs0, hfs0, xci, npdm, raw
    pub format: String,
    pub arch: String,
    pub bits: u32,
    pub os_hint: Option<String>,
    pub entry: Option<u64>,
    pub image_base: Option<u64>,
    pub sections: Vec<SectionInfo>,
    pub compiler: Vec<String>,
    pub rtti: Option<RttiInfo>,
    pub engines: Vec<String>,
    pub embedded: Vec<String>,
    /// .NET: "IL-only" or "mixed-mode ...".
    pub managed: Option<String>,
    pub symbols: SymbolInfo,
    pub imports: ImportInfo,
    pub graphics: Vec<String>,
    pub audio: Vec<String>,
    pub services: Vec<String>,
    pub functions: Option<FunctionEstimate>,
    pub protections: Vec<Protection>,
    /// File-magic hits for raw or unknown input.
    pub magics: Vec<String>,
    pub notes: Vec<String>,
    pub deep_error: Option<String>,
    pub static_libc: bool,
    pub unity_launcher: bool,
}

// ---------------------------------------------------------------- byte scan

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Cat {
    Graphics,
    Audio,
    Service,
    Engine,
    Embedded,
    Compiler,
    Drm,
    Anticheat,
    Platform,
}

/// (category, label, lowercase pattern)
const MARKERS: &[(Cat, &str, &str)] = &[
    (Cat::Graphics, "D3D9", "d3d9.dll"),
    (Cat::Graphics, "D3D10", "d3d10.dll"),
    (Cat::Graphics, "D3D10", "d3d10_1.dll"),
    (Cat::Graphics, "D3D11", "d3d11.dll"),
    (Cat::Graphics, "D3D12", "d3d12.dll"),
    (Cat::Graphics, "OpenGL", "opengl32.dll"),
    (Cat::Graphics, "OpenGL", "libgl.so"),
    (Cat::Graphics, "OpenGL", "libegl.so"),
    (Cat::Graphics, "Vulkan", "vulkan-1.dll"),
    (Cat::Graphics, "Vulkan", "libvulkan.so"),
    (Cat::Graphics, "Metal", "metal.framework"),
    (Cat::Audio, "FMOD", "fmodstudio"),
    (Cat::Audio, "FMOD", "fmodex"),
    (Cat::Audio, "FMOD", "libfmod"),
    (Cat::Audio, "FMOD", "fmod.dll"),
    (Cat::Audio, "FMOD", "fmod64.dll"),
    (Cat::Audio, "Wwise", "aksoundengine"),
    (Cat::Audio, "Wwise", "wwise_"),
    (Cat::Audio, "XAudio2", "xaudio2_"),
    (Cat::Audio, "XAudio2", "xaudio2.dll"),
    (Cat::Audio, "OpenAL", "openal32.dll"),
    (Cat::Audio, "Miles Sound System", "mss64.dll"),
    (Cat::Audio, "Miles Sound System", "mss32.dll"),
    (Cat::Audio, "BASS", "bass.dll"),
    (Cat::Service, "Steamworks", "steam_api"),
    (Cat::Service, "Steamworks", "steamapi_init"),
    (Cat::Service, "Epic Online Services", "eossdk"),
    (Cat::Service, "GOG Galaxy", "galaxy64.dll"),
    (Cat::Service, "Discord SDK", "discord_game_sdk"),
    (Cat::Anticheat, "Easy Anti-Cheat", "easyanticheat"),
    (Cat::Anticheat, "BattlEye", "beclient"),
    (Cat::Anticheat, "BattlEye", "battleye"),
    (Cat::Platform, "SDL2", "sdl2.dll"),
    (Cat::Platform, "SDL2", "libsdl2"),
    (Cat::Platform, "GLFW", "glfw3.dll"),
    (Cat::Engine, "Unity", "unityplayer"),
    (Cat::Engine, "Unity", "unityengine.coremodule"),
    (Cat::Engine, "Unity IL2CPP", "global-metadata.dat"),
    (Cat::Engine, "Unity IL2CPP", "gameassembly.dll"),
    (Cat::Engine, "Unity Mono", "mono-2.0-bdwgc"),
    (Cat::Engine, "Unreal Engine", "/script/coreuobject"),
    (Cat::Engine, "Godot", "godot engine"),
    (Cat::Engine, "CryEngine", "crysystem"),
    (Cat::Engine, "Electron/Chromium", "libcef"),
    (Cat::Embedded, "Lua", "lual_newstate"),
    (Cat::Embedded, "Lua", "lua_pushstring"),
    (Cat::Embedded, "LuaJIT", "luajit"),
    (Cat::Embedded, "Python", "py_initialize"),
    (Cat::Embedded, "Python", "python3"),
    (Cat::Compiler, "GCC", "gcc: ("),
    (Cat::Compiler, "Clang/LLVM", "clang version"),
    (Cat::Compiler, "Rust", "/rustc/"),
    (Cat::Compiler, "Go", "go buildid"),
    (Cat::Compiler, "Delphi/C++Builder", "embarcadero"),
    (Cat::Compiler, "Windows C runtime (UCRT/VC)", "vcruntime140"),
    (Cat::Compiler, "Windows C runtime (UCRT/VC)", "msvcp140"),
    (Cat::Compiler, "Windows C runtime (UCRT/VC)", "ucrtbase.dll"),
    (Cat::Compiler, "Windows C runtime (UCRT/VC)", "api-ms-win-crt"),
    (Cat::Compiler, "Windows C runtime (UCRT/VC)", "msvcr"),
    (Cat::Compiler, "MinGW", "libgcc_s"),
    (Cat::Compiler, "MinGW", "libstdc++-6.dll"),
    (Cat::Compiler, "MSVC RTTI", ".?av"),
    (Cat::Drm, "Denuvo", "denuvo"),
    (Cat::Drm, "VMProtect", "vmprotect"),
    (Cat::Drm, "Themida/WinLicense", "themida"),
    (Cat::Drm, "SteamStub", "steamstub"),
    (Cat::Drm, "UPX", "upx!"),
    (Cat::Drm, "Android", "/system/bin/linker"),
];

/// One pass over the file, all patterns, case-insensitive ASCII.
fn scan_markers(bytes: &[u8]) -> BTreeSet<(Cat, &'static str)> {
    let mut by_first: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
    for (i, (_, _, p)) in MARKERS.iter().enumerate() {
        by_first[p.as_bytes()[0] as usize].push(i);
    }
    let mut found = vec![false; MARKERS.len()];
    let mut remaining = MARKERS.len();
    for (pos, b) in bytes.iter().enumerate() {
        let c = b.to_ascii_lowercase();
        let cand = &by_first[c as usize];
        if cand.is_empty() {
            continue;
        }
        for &i in cand {
            if found[i] {
                continue;
            }
            let p = MARKERS[i].2.as_bytes();
            let narrow = pos + p.len() <= bytes.len()
                && bytes[pos + 1..pos + p.len()].iter().zip(&p[1..]).all(|(a, b)| a.to_ascii_lowercase() == *b);
            // UTF-16LE form: Windows code keeps many DLL names as wide strings.
            let wide = !narrow
                && pos + 2 * p.len() <= bytes.len() && bytes[pos + 1] == 0
                && p.iter().enumerate().skip(1).all(|(k, pc)| bytes[pos + 2 * k].to_ascii_lowercase() == *pc && bytes[pos + 2 * k + 1] == 0);
            if narrow || wide {
                found[i] = true;
                remaining -= 1;
            }
        }
        if remaining == 0 {
            break;
        }
    }
    MARKERS
        .iter()
        .zip(found)
        .filter(|(_, f)| *f)
        .map(|((c, l, _), _)| (*c, *l))
        .collect()
}

// ---------------------------------------------------------------- helpers

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn entropy_sample(d: &[u8]) -> f32 {
    const CH: usize = 64 * 1024;
    if d.is_empty() {
        return 0.0;
    }
    if d.len() <= 4 * CH {
        return recomp_sniff::entropy::shannon(d);
    }
    let mut buf = Vec::with_capacity(4 * CH);
    for q in 0..4 {
        let start = (d.len() - CH) / 3 * q;
        buf.extend_from_slice(&d[start..start + CH]);
    }
    recomp_sniff::entropy::shannon(&buf)
}

fn push_unique(v: &mut Vec<String>, s: impl Into<String>) {
    let s = s.into();
    if !v.contains(&s) {
        v.push(s);
    }
}

// ---------------------------------------------------------------- PE

struct PeSec {
    name: String,
    vsize: u32,
    rva: u32,
    rawsize: u32,
    rawptr: u32,
    chars: u32,
}

struct Pe {
    machine: u16,
    plus: bool,
    entry: u32,
    image_base: u64,
    dirs: Vec<(u32, u32)>,
    secs: Vec<PeSec>,
}

impl Pe {
    fn parse(b: &[u8]) -> Option<Pe> {
        if b.get(0..2)? != b"MZ" {
            return None;
        }
        let pe = u32le(b, 0x3c)? as usize;
        if b.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let machine = u16le(b, pe + 4)?;
        let nsec = u16le(b, pe + 6)? as usize;
        let optsz = u16le(b, pe + 20)? as usize;
        let opt = pe + 24;
        let magic = u16le(b, opt)?;
        let plus = match magic {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let entry = u32le(b, opt + 16)?;
        let image_base = if plus { u64le(b, opt + 24)? } else { u32le(b, opt + 28)? as u64 };
        let (nd_off, d_off) = if plus { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
        let nd = (u32le(b, nd_off)? as usize).min(16);
        let mut dirs = Vec::new();
        for i in 0..nd {
            dirs.push((u32le(b, d_off + i * 8)?, u32le(b, d_off + i * 8 + 4)?));
        }
        let mut secs = Vec::new();
        for i in 0..nsec.min(96) {
            let o = opt + optsz + i * 40;
            let raw = b.get(o..o + 40)?;
            let end = raw[..8].iter().position(|c| *c == 0).unwrap_or(8);
            secs.push(PeSec {
                name: String::from_utf8_lossy(&raw[..end]).into_owned(),
                vsize: u32le(raw, 8)?,
                rva: u32le(raw, 12)?,
                rawsize: u32le(raw, 16)?,
                rawptr: u32le(raw, 20)?,
                chars: u32le(raw, 36)?,
            });
        }
        Some(Pe { machine, plus, entry, image_base, dirs, secs })
    }

    fn data<'a>(&self, b: &'a [u8], s: &PeSec) -> &'a [u8] {
        let start = (s.rawptr as usize).min(b.len());
        let end = (start + s.rawsize as usize).min(b.len());
        &b[start..end]
    }

    fn section_of_rva(&self, rva: u32) -> Option<&PeSec> {
        self.secs.iter().find(|s| rva >= s.rva && rva < s.rva + s.vsize.max(s.rawsize))
    }

    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        self.section_of_rva(rva).map(|s| (rva - s.rva + s.rawptr) as usize)
    }
}

const PE_EXEC: u32 = 0x2000_0000;
const PE_WRITE: u32 = 0x8000_0000;

fn analyze_pe(b: &[u8], pe: &Pe, r: &mut Report) {
    r.format = if pe.plus { "pe32+" } else { "pe32" }.into();
    r.bits = if pe.plus { 64 } else { 32 };
    r.arch = match pe.machine {
        0x8664 => "x86_64",
        0x14c => "x86",
        0xaa64 => "aarch64",
        0x1c4 => "arm",
        _ => "unknown",
    }
    .into();
    r.os_hint = Some("Windows".into());
    r.entry = Some(pe.image_base + pe.entry as u64);
    r.image_base = Some(pe.image_base);
    for s in &pe.secs {
        r.sections.push(SectionInfo {
            name: s.name.clone(),
            size: s.vsize.max(s.rawsize) as u64,
            exec: s.chars & PE_EXEC != 0 || s.chars & 0x20 != 0,
            write: s.chars & PE_WRITE != 0,
            entropy: entropy_sample(pe.data(b, s)),
        });
    }
    // Rich header: written by the MSVC linker.
    if b.get(0x80..0x400.min(b.len())).map(|h| h.windows(4).any(|w| w == b"Rich")).unwrap_or(false) {
        push_unique(&mut r.compiler, "MSVC linker (Rich header)");
    }
    // Managed code: COM descriptor directory (14).
    if let Some(&(rva, _)) = pe.dirs.get(14) {
        if rva != 0 {
            let flags = pe.rva_to_off(rva).and_then(|off| u32le(b, off + 16));
            r.managed = Some(match flags {
                Some(f) if f & 1 != 0 => "IL-only".into(),
                Some(_) => "mixed-mode (native code plus IL)".into(),
                None => "IL (header unreadable)".into(),
            });
        }
    }
    // Import table through `object`, tolerating a broken or packed one.
    if let Ok(f) = object::File::parse(b) {
        if let Ok(imps) = f.imports() {
            let mut libs = BTreeSet::new();
            for i in &imps {
                libs.insert(String::from_utf8_lossy(i.library()).to_lowercase());
            }
            r.imports.symbols = imps.len();
            r.imports.libraries = libs.into_iter().collect();
        }
        if let Ok(Some(cv)) = f.pdb_info() {
            r.symbols.pdb = Some(String::from_utf8_lossy(cv.path()).into_owned());
        }
        r.symbols.symtab = f.symbols().count();
    }
    r.symbols.stripped = r.symbols.pdb.is_none() && r.symbols.symtab == 0;
    // Function estimate: x64 .pdata has one 12-byte entry per function.
    if let Some(&(rva, size)) = pe.dirs.get(3) {
        if size >= 12 && rva != 0 && pe.machine != 0x14c {
            r.functions = Some(FunctionEstimate { method: "pdata".into(), count: (size / 12) as u64, exact: false });
        }
    }
    // Packer signs from layout.
    let known_code = [".text", "text", "code", ".code", ".text0"];
    if let Some(s) = pe.section_of_rva(pe.entry) {
        let nm = s.name.to_lowercase();
        if s.chars & PE_WRITE != 0 && s.chars & PE_EXEC != 0 && !known_code.contains(&nm.as_str()) {
            r.protections.push(Protection {
                kind: "unknown packer".into(),
                confidence: "suspect".into(),
                evidence: format!("entry point is in writable+executable section `{}`", s.name),
            });
        }
    } else if pe.entry != 0 {
        r.protections.push(Protection {
            kind: "unknown packer".into(),
            confidence: "suspect".into(),
            evidence: "entry point lies outside every section".into(),
        });
    }
}

// ---------------------------------------------------------------- ELF / Mach-O (via object)

fn analyze_object(f: &object::File, r: &mut Report) {
    use object::{Architecture as A, BinaryFormat as F};
    r.bits = if f.is_64() { 64 } else { 32 };
    r.arch = match f.architecture() {
        A::X86_64 | A::X86_64_X32 => "x86_64".into(),
        A::I386 => "x86".into(),
        A::Aarch64 => "aarch64".into(),
        A::Arm => "arm".into(),
        A::Riscv64 => "riscv64".into(),
        other => format!("{other:?}").to_lowercase(),
    };
    r.entry = Some(f.entry());
    let elf = f.format() == F::Elf;
    r.format = match f.format() {
        F::Elf => if f.is_64() { "elf64" } else { "elf32" }.into(),
        F::MachO => "macho".into(),
        o => format!("{o:?}").to_lowercase(),
    };
    r.os_hint = match f.format() {
        F::Elf => Some("Linux/Unix".into()),
        F::MachO => Some("macOS/iOS".into()),
        _ => None,
    };
    for s in f.sections() {
        let (exec, write) = match s.flags() {
            object::SectionFlags::Elf { sh_flags } => (sh_flags & 4 != 0, sh_flags & 1 != 0),
            _ => (s.kind() == object::SectionKind::Text, s.kind() == object::SectionKind::Data),
        };
        let name = s.name().unwrap_or("").to_string();
        let data = s.data().unwrap_or(&[]);
        let nobits = s.kind() == object::SectionKind::UninitializedData;
        r.sections.push(SectionInfo {
            name: name.clone(),
            size: s.size(),
            exec,
            write,
            entropy: if nobits { 0.0 } else { entropy_sample(data) },
        });
        if name.starts_with(".debug_info") || name == ".zdebug_info" || name == "__debug_info" {
            r.symbols.dwarf = true;
        }
        if name == ".comment" {
            for part in String::from_utf8_lossy(data).split('\0') {
                let p = part.trim();
                if p.starts_with("GCC:") {
                    push_unique(&mut r.compiler, format!("GCC ({p})"));
                } else if p.contains("clang version") {
                    push_unique(&mut r.compiler, format!("Clang ({p})"));
                } else if p.starts_with("rustc") {
                    push_unique(&mut r.compiler, p.to_string());
                }
            }
        }
        if name == ".go.buildinfo" || name == ".gopclntab" {
            push_unique(&mut r.compiler, "Go");
        }
    }
    r.symbols.symtab = f.symbols().count();
    r.symbols.dynsym = f.dynamic_symbols().count();
    r.symbols.stripped = r.symbols.symtab == 0;
    if let Ok(Some((name, _))) = f.gnu_debuglink() {
        r.symbols.debuglink = Some(String::from_utf8_lossy(name).into_owned());
    }
    let funcs = f.symbols().filter(|s| s.kind() == object::SymbolKind::Text && s.size() > 0).count();
    if elf {
        r.imports.symbols = f.dynamic_symbols().filter(|s| s.is_undefined()).count();
        r.static_libc = r.symbols.dynsym == 0;
        if funcs > 0 {
            r.functions = Some(FunctionEstimate { method: "symbols".into(), count: funcs as u64, exact: false });
        } else if let Some(n) = eh_frame_fdes(f) {
            r.functions = Some(FunctionEstimate { method: "eh_frame".into(), count: n, exact: false });
        }
    } else if funcs > 0 {
        r.functions = Some(FunctionEstimate { method: "symbols".into(), count: funcs as u64, exact: false });
    }
}

/// Count FDEs in `.eh_frame`: one per function in practice.
fn eh_frame_fdes(f: &object::File) -> Option<u64> {
    let s = f.section_by_name(".eh_frame")?;
    let d = s.data().ok()?;
    let (mut o, mut n) = (0usize, 0u64);
    while o + 8 <= d.len() {
        let len = u32le(d, o)? as usize;
        if len == 0 || len == 0xffff_ffff {
            break;
        }
        if u32le(d, o + 4)? != 0 {
            n += 1;
        }
        o += 4 + len;
    }
    Some(n)
}

// ---------------------------------------------------------------- entry point

pub fn analyze(bytes: &[u8], file: &str, o: &Options) -> Report {
    let mut r = Report { file: file.to_string(), size: bytes.len() as u64, ..Default::default() };
    let mut native_image = false;

    // Switch containers first: their magics are exact.
    let switch = if bytes.starts_with(b"NSO0") {
        Some(("nso", "Switch NSO executable"))
    } else if bytes.get(0x10..0x14) == Some(b"NRO0") {
        Some(("nro", "Switch NRO executable"))
    } else if bytes.starts_with(b"PFS0") {
        Some(("pfs0", "Switch PFS0 container (NSP)"))
    } else if bytes.starts_with(b"HFS0") {
        Some(("hfs0", "Switch HFS0 container"))
    } else if bytes.get(0x100..0x104) == Some(b"HEAD") {
        Some(("xci", "Switch XCI cartridge image"))
    } else if bytes.starts_with(b"META") {
        Some(("npdm", "Switch NPDM metadata"))
    } else {
        None
    };

    let is_macho_thin = matches!(
        bytes.get(0..4),
        Some([0xfe, 0xed, 0xfa, 0xce]) | Some([0xfe, 0xed, 0xfa, 0xcf]) | Some([0xce, 0xfa, 0xed, 0xfe]) | Some([0xcf, 0xfa, 0xed, 0xfe])
    );

    if let Some((fmt, note)) = switch {
        r.format = fmt.into();
        r.arch = "aarch64".into();
        r.bits = 64;
        r.os_hint = Some("Nintendo Switch".into());
        r.notes.push(note.into());
    } else if let Some(pe) = Pe::parse(bytes) {
        analyze_pe(bytes, &pe, &mut r);
        native_image = r.managed.as_deref() != Some("IL-only");
    } else if bytes.starts_with(b"\x7fELF") || is_macho_thin {
        match object::File::parse(bytes) {
            Ok(f) => {
                analyze_object(&f, &mut r);
                native_image = true;
            }
            Err(e) => {
                r.format = if bytes.starts_with(b"\x7fELF") { "elf" } else { "macho" }.into();
                r.notes.push(format!("header read by magic only: {e}"));
                if bytes.starts_with(b"\x7fELF") {
                    r.bits = if bytes.get(4) == Some(&2) { 64 } else { 32 };
                    r.arch = match u16le(bytes, 18) {
                        Some(62) => "x86_64",
                        Some(3) => "x86",
                        Some(183) => "aarch64",
                        Some(40) => "arm",
                        _ => "unknown",
                    }
                    .into();
                }
            }
        }
    } else if matches!(bytes.get(0..4), Some([0xca, 0xfe, 0xba, 0xbe]) | Some([0xca, 0xfe, 0xba, 0xbf])) {
        use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
        let mut arches: Vec<String> = Vec::new();
        if bytes[3] == 0xbe {
            if let Ok(f) = MachOFatFile32::parse(bytes) {
                arches = f.arches().iter().map(|a| format!("{:?}", a.architecture()).to_lowercase()).collect();
            }
        } else if let Ok(f) = MachOFatFile64::parse(bytes) {
            arches = f.arches().iter().map(|a| format!("{:?}", a.architecture()).to_lowercase()).collect();
        }
        if arches.is_empty() {
            r.format = "raw".into();
            r.arch = "unknown".into();
            r.notes.push("0xCAFEBABE magic without a valid fat header (Java class?)".into());
        } else {
            r.format = "macho-fat".into();
            r.os_hint = Some("macOS/iOS".into());
            r.arch = arches.join("+");
            r.bits = 64;
        }
    } else {
        r.format = "raw".into();
        r.arch = "unknown".into();
        let sigs = recomp_sniff::magic::SigTable::builtin();
        for h in sigs.detect_at_start(bytes) {
            r.magics.push(format!("{} ({})", h.name, h.note));
        }
    }

    // Byte-marker scan: toolchain, engines, services, protections.
    let hits = scan_markers(bytes);
    let mut compiler = Vec::new();
    let mut drm_hits = Vec::new();
    let mut platform = Vec::new();
    let mut msvc_rtti_text = false;
    for (cat, label) in &hits {
        match cat {
            Cat::Graphics => push_unique(&mut r.graphics, *label),
            Cat::Audio => push_unique(&mut r.audio, *label),
            Cat::Service => push_unique(&mut r.services, *label),
            Cat::Anticheat => push_unique(&mut r.services, format!("{label} (anti-cheat)")),
            Cat::Engine => push_unique(&mut r.engines, *label),
            Cat::Embedded => push_unique(&mut r.embedded, *label),
            Cat::Platform => push_unique(&mut platform, *label),
            Cat::Compiler => {
                if *label == "MSVC RTTI" {
                    msvc_rtti_text = true;
                } else {
                    push_unique(&mut compiler, *label)
                }
            }
            Cat::Drm => drm_hits.push(*label),
        }
    }
    if r.imports.libraries.iter().any(|l| l.contains("fmod")) {
        push_unique(&mut r.audio, "FMOD");
    }
    if r.engines.iter().any(|e| e.starts_with("Unity ")) {
        push_unique(&mut r.engines, "Unity");
    }
    for p in platform {
        push_unique(&mut r.services, p);
    }
    // Static markers only describe the runtime; a Rich header settles MSVC over stray mingw text.
    let rich = r.compiler.iter().any(|c| c.contains("Rich"));
    if r.sections.iter().any(|s| s.name == ".managed") && r.format.starts_with("pe") {
        push_unique(&mut r.compiler, ".NET Native AOT (.managed section)");
    }
    for c in compiler {
        if r.compiler.iter().any(|x| x.starts_with(c.as_str())) {
            continue;
        }
        if rich && (c == "MinGW" || c == "GCC") {
            continue;
        }
        push_unique(&mut r.compiler, c);
    }
    if msvc_rtti_text && r.format.starts_with("pe") {
        push_unique(&mut r.notes, "contains MSVC RTTI type-name strings (.?AV...)");
    }
    // Unity launcher: a small exe that loads the engine DLL.
    if r.format.starts_with("pe")
        && r.engines.iter().any(|e| e == "Unity")
        && bytes.len() < 4 * 1024 * 1024
        && r.managed.is_none()
    {
        r.unity_launcher = true;
        r.notes.push(
            "small Unity launcher: the engine is UnityPlayer.dll; game code is in Managed/*.dll (Mono) or GameAssembly.dll (IL2CPP). Run doctor on those".into(),
        );
    }

    protections(bytes, &mut r, &drm_hits);

    // C++ RTTI (native PE/ELF/Mach-O only).
    if native_image && !o.no_rtti && (r.format.starts_with("pe") || r.format.starts_with("elf")) {
        if let Ok(Ok(out)) = std::panic::catch_unwind(|| recomp_rtti::scan(bytes)) {
            let (classes, vtables, _) = out.totals();
            if classes > 0 {
                r.rtti = Some(RttiInfo { kind: out.abi.clone(), classes, vtables });
            }
        }
    }

    // Function estimate fallback, then the deep pass.
    if r.functions.is_none() {
        let code: u64 = r.sections.iter().filter(|s| s.exec).map(|s| s.size).sum();
        if code > 0 {
            r.functions = Some(FunctionEstimate { method: "size (code bytes / 60)".into(), count: code / 60, exact: false });
        }
    }
    if o.deep && native_image && (r.format.starts_with("pe") || r.format.starts_with("elf")) {
        deep(bytes, &mut r);
    }
    r
}

fn deep(bytes: &[u8], r: &mut Report) {
    let t = std::time::Instant::now();
    let res = std::panic::catch_unwind(|| -> anyhow::Result<usize> {
        let img = recomp_core::Image::parse(bytes)?;
        let mut opts = recomp_cfg::Options::default();
        if img.arch == recomp_core::Arch::X86_64 && bytes.starts_with(b"\x7fELF") {
            let elf = recomp_cfg::elf::read(bytes, &img);
            opts.extra_entries = elf.stubs.iter().map(|s| s.addr).collect();
            opts.names = elf.stubs.iter().map(|s| (s.addr, format!("{}@plt", s.name))).collect();
        }
        let (prog, _) = recomp_cfg::analyze(&img, &recomp_cfg::Manifest::default(), &opts);
        Ok(prog.functions.len())
    });
    match res {
        Ok(Ok(n)) => {
            r.functions = Some(FunctionEstimate {
                method: format!("recomp-cfg ({:.1} s)", t.elapsed().as_secs_f32()),
                count: n as u64,
                exact: true,
            })
        }
        Ok(Err(e)) => r.deep_error = Some(e.to_string()),
        Err(_) => r.deep_error = Some("recomp-cfg panicked on this binary".into()),
    }
}

// ---------------------------------------------------------------- protections

const SECTION_SIGNS: &[(&str, &str)] = &[
    ("upx0", "UPX"),
    ("upx1", "UPX"),
    ("upx2", "UPX"),
    (".bind", "SteamStub (Steam DRM wrapper)"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".themida", "Themida/WinLicense"),
    (".winlice", "Themida/WinLicense"),
    (".enigma1", "Enigma Protector"),
    (".enigma2", "Enigma Protector"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".mpress1", "MPRESS"),
    (".mpress2", "MPRESS"),
    (".nsp0", "NsPack"),
    (".nsp1", "NsPack"),
    ("pec1", "PECompact"),
    ("pec2", "PECompact"),
    (".petite", "Petite"),
    (".arxan", "Arxan"),
];

fn protections(bytes: &[u8], r: &mut Report, drm_hits: &[&'static str]) {
    let names: Vec<String> = r.sections.iter().map(|s| s.name.to_lowercase()).collect();
    let mut found: Vec<Protection> = Vec::new();
    let mut add = |kind: &str, conf: &str, ev: String| {
        if !found.iter().any(|p| p.kind == kind) {
            found.push(Protection { kind: kind.into(), confidence: conf.into(), evidence: ev });
        }
    };
    for (sec, kind) in SECTION_SIGNS {
        if names.iter().any(|n| n == sec) {
            add(kind, "certain", format!("section `{sec}`"));
        }
    }
    for k in drm_hits {
        match *k {
            "UPX" => {
                if bytes.len() >= 4 && (r.format.starts_with("elf") || r.format.starts_with("pe")) {
                    add("UPX", "likely", "`UPX!` marker in the file".into());
                }
            }
            "Android" => {}
            other => add(other, "likely", format!("`{other}` string in the file")),
        }
    }
    // Entropy: executable sections that look encrypted or virtualized.
    let hot: Vec<&SectionInfo> = r.sections.iter().filter(|s| s.exec && s.entropy >= 7.3 && s.size > 256 * 1024).collect();
    let hot_bytes: u64 = hot.iter().map(|s| s.size).sum();
    let exec_count = r.sections.iter().filter(|s| s.exec).count();
    if !hot.is_empty() && (hot_bytes >= 2 * 1024 * 1024 || exec_count == hot.len()) {
        let list: Vec<String> = hot.iter().map(|s| format!("{} ({:.2})", s.name, s.entropy)).collect();
        add(
            "encrypted or virtualized code (Denuvo, VMProtect or similar)",
            "suspect",
            format!("executable sections with entropy >= 7.3: {}", list.join(", ")),
        );
    }
    // Very few imports on a large PE: a loader stub resolves the rest at run time.
    if r.format.starts_with("pe") && r.managed.is_none() && r.size > 4 * 1024 * 1024 && r.imports.symbols > 0 && r.imports.symbols < 25 {
        add(
            "possible packer (tiny import table)",
            "suspect",
            format!("{} imports in a {} MB file", r.imports.symbols, r.size / 1024 / 1024),
        );
    }
    for p in found {
        if !r.protections.iter().any(|q| q.kind == p.kind) {
            r.protections.push(p);
        }
    }
}

/// True when a certain or likely protection was found (suspects alone do not count).
pub fn is_protected(r: &Report) -> bool {
    r.protections.iter().any(|p| p.confidence != "suspect")
}
