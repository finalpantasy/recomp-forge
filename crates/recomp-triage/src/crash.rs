//! `recomp-triage crash`: host fault -> lifted function -> guest function and instruction.
use crate::logp::{self, ParsedLog, Stop};
use crate::{csrc, guest, map, Ctx};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize, Default)]
pub struct WinLine {
    pub addr: u64,
    pub text: String,
    pub target: bool,
    /// instruction has a memory operand
    pub mem: bool,
}

#[derive(Debug, Serialize, Default)]
pub struct Host {
    pub rip: Option<u64>,
    pub rva: Option<u64>,
    pub image_base: Option<u64>,
    /// lifted_code | lifted_other | glue | outside
    pub region: String,
    pub module: Option<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct Lifted {
    pub symbol: String,
    pub offset: u64,
    pub host_size: u64,
    pub unit: Option<String>,
    pub guest_fn: Option<u64>,
}

#[derive(Debug, Serialize, Default)]
pub struct GuestSite {
    pub addr: u64,
    /// true when the loader log gave the guest rip; false when estimated from the host offset
    pub exact: bool,
    pub window: Vec<WinLine>,
}

#[derive(Debug, Serialize, Default)]
pub struct FuncInfo {
    pub entry: u64,
    pub name: Option<String>,
    pub end: u64,
    pub blocks: usize,
    pub method_of: Option<String>,
    pub callers: Vec<String>,
    pub n_callers: usize,
    pub strings: Vec<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct CrashReport {
    pub stop: Stop,
    pub host: Host,
    pub lifted: Option<Lifted>,
    pub guest: Option<GuestSite>,
    pub function: Option<FuncInfo>,
    pub this_class: Option<String>,
    pub chain: Vec<String>,
    pub import_calls: Option<u64>,
    pub last_imports: Vec<(String, usize)>,
    pub last_stub: Option<String>,
    pub rt_tail: Vec<String>,
    pub game_errors: Vec<String>,
    pub notes: Vec<String>,
}

fn module_guess(log: &ParsedLog, rip: Option<u64>) -> Option<String> {
    if let Some(r) = rip {
        if let Some(m) = log.modules.iter().find(|m| r >= m.base && r < m.base + m.size) {
            return Some(format!("{} (from log module table, +0x{:x})", m.name, r - m.base));
        }
    }
    let last = log.last_imports.last()?;
    let l = last.as_str();
    let who = if l.contains("FMOD") || l.starts_with("recomp_bridge_fmod") {
        "FMOD bridge target (fmod / fmodstudio DLL)"
    } else if l.starts_with("SteamAPI") || l.starts_with("SteamInternal") || l.starts_with("recomp_bridge_steam") {
        "Steam bridge target (steam_api DLL)"
    } else if l.starts_with("recomp_bridge_") {
        "recomp bridge DLL"
    } else {
        return None;
    };
    Some(format!("{who}, inferred from last import `{l}` (the log has no module table)"))
}

pub fn analyze(ctx: &Ctx, log: &ParsedLog, context: usize) -> CrashReport {
    let mut r = CrashReport { stop: log.stop.clone().unwrap_or_default(), ..Default::default() };
    r.import_calls = log.import_calls;
    r.notes.extend(ctx.notes.iter().cloned());
    r.last_imports = logp::rle(&log.last_imports).into_iter().rev().take(10).collect::<Vec<_>>().into_iter().rev().collect();
    r.rt_tail = log.rt_tail.iter().rev().take(4).rev().cloned().collect();
    r.last_stub = log.rt_tail.iter().rev().find_map(|l| l.strip_prefix("Stubbed:").map(|s| s.trim().to_string()));
    if let Some(g) = &ctx.game_log {
        r.game_errors = crate::game_log_errors(g, 4);
    }
    if log.stop.is_none() {
        r.notes.push("no STOP line in the log (run killed or log truncated)".into());
    }
    r.chain = log.chain.iter().map(|&a| ctx.prog.as_ref().map(|p| p.label_of(a)).unwrap_or(format!("0x{a:x}"))).collect();
    r.this_class = log.this_vtable.and_then(|v| ctx.class_of_vtable(v));

    // 1. host rip -> lifted symbol
    let s = &r.stop;
    r.host.rip = s.rip;
    r.host.rva = s.rva;
    r.host.image_base = s.rip.zip(s.rva).map(|(a, b)| a.wrapping_sub(b));
    let mut guest_addr: Option<u64> = None;
    let mut host_off: Option<(u64, u64)> = None;
    let mut c_stem: Option<String> = None;
    let mut sym_name: Option<String> = None;
    if let (Some(rva), Some(m)) = (s.rva, ctx.map.as_ref()) {
        if m.in_text(rva) {
            if let Some((sym, size)) = m.find(rva) {
                let off = rva - sym.rva;
                let g = map::guest_of(&sym.name);
                r.host.region = if g.is_some() { "lifted_code" } else { "glue" }.into();
                let unit = m.units.get(sym.unit as usize).and_then(|u| map::unit_stem(&u.path));
                r.lifted = Some(Lifted { symbol: sym.name.clone(), offset: off, host_size: size, unit: unit.clone(), guest_fn: g });
                guest_addr = g;
                host_off = Some((off, size));
                c_stem = unit;
                sym_name = Some(sym.name.clone());
            }
        } else if m.in_image(rva) {
            r.host.region = "lifted_other".into();
            r.host.module = Some("lifted.dll data/other section".into());
        } else {
            r.host.region = "outside".into();
            r.host.module = module_guess(log, s.rip);
            r.notes.push(format!("rip is not in lifted.dll (rva 0x{rva:x} > image end 0x{:x}): the fault is in bridge or Windows code reached from the last import call", m.image_end));
        }
    } else if s.rva.is_some() {
        r.notes.push("no --map: cannot place the host rip".into());
    }
    if s.kind == "unhandled_instruction" {
        guest_addr = s.guest_addr;
        r.host.region = "guest".into();
    }

    // 2. exact guest rip from the log wins over the estimate
    let mut exact = false;
    let mut site_addr: Option<u64> = None;
    if let Some(a) = log.guest_rip {
        site_addr = Some(a);
        exact = true;
        if guest_addr.is_none() {
            guest_addr = ctx.prog.as_ref().and_then(|p| p.containing(a)).map(|f| f.entry);
        }
    }
    // 3. estimate from the lifted C when only the host offset is known
    let mut c_insns: Vec<csrc::CInsn> = Vec::new();
    if site_addr.is_none() || ctx.img.is_none() {
        if let (Some(dir), Some(stem), Some(sym)) = (ctx.c_dir.as_ref(), c_stem.as_ref(), sym_name.as_ref()) {
            let first = csrc::load_function(dir, stem, sym);
            match first {
                Ok(v) => c_insns = v,
                Err(_) => match csrc::find_unit(dir, sym) {
                    Some(u) => {
                        r.notes.push(format!("link map puts {sym} in {stem}.c but {u}.c defines it: the C was regenerated after the DLL was linked, so the estimate may be off"));
                        match csrc::load_function(dir, &u, sym) {
                            Ok(v) => c_insns = v,
                            Err(e) => r.notes.push(format!("lifted C: {e:#}")),
                        }
                    }
                    None => r.notes.push(format!("lifted C: {sym} not found in any unit under {}", dir.display())),
                },
            }
        }
        if site_addr.is_none() && s.kind == "host_exception" {
            if let (Some((off, size)), false) = (host_off, c_insns.is_empty()) {
                if let Some(i) = csrc::estimate(&c_insns, off, size, s.access) {
                    site_addr = Some(c_insns[i].addr);
                }
            }
        }
    }
    if s.kind == "unhandled_instruction" {
        site_addr = s.guest_addr;
        exact = true;
    }

    // 4. function facts and the ±N window
    if let Some(ga) = guest_addr.or(site_addr) {
        if let Some(p) = &ctx.prog {
            let f = p.by_entry(ga).or_else(|| p.containing(ga));
            if let Some(f) = f {
                let callers = p.callers_of(f.entry);
                let mut fi = FuncInfo {
                    entry: f.entry,
                    name: f.name.clone(),
                    end: f.hi(),
                    blocks: f.blocks.len(),
                    method_of: ctx.method_of(f.entry),
                    n_callers: callers.len(),
                    callers: callers.iter().take(5).map(|c| c.label()).collect(),
                    ..Default::default()
                };
                if let Some(img) = &ctx.img {
                    fi.strings = guest::fn_strings(img, f, 3).into_iter().map(|(a, s)| format!("0x{a:x} \"{}\"", s.chars().take(60).collect::<String>())).collect();
                    if let Some(sa) = site_addr {
                        let insns = guest::decode_fn(img, f);
                        if let Some((w, at)) = guest::window(&insns, sa, context) {
                            let hit = w[at].ip();
                            r.guest = Some(GuestSite {
                                addr: hit,
                                exact,
                                window: w.iter().map(|i| WinLine { addr: i.ip(), text: guest::fmt(i), target: i.ip() == hit, mem: guest::has_mem(i) }).collect(),
                            });
                        }
                    }
                }
                r.function = Some(fi);
            } else {
                r.notes.push(format!("0x{ga:x} is in no function of program.json"));
            }
        }
        // no ELF: fall back to the instruction text the lifter left as C comments
        if r.guest.is_none() {
            if let (Some(sa), false) = (site_addr, c_insns.is_empty()) {
                if let Some(at) = c_insns.iter().position(|c| c.addr == sa) {
                    let lo = at.saturating_sub(context);
                    let hi = (at + context + 1).min(c_insns.len());
                    r.guest = Some(GuestSite {
                        addr: sa,
                        exact,
                        window: c_insns[lo..hi].iter().map(|c| WinLine { addr: c.addr, text: c.text.clone(), target: c.addr == sa, mem: c.loads + c.stores > 0 }).collect(),
                    });
                }
            }
        }
    }
    if r.lifted.is_some() && r.guest.is_none() {
        r.notes.push("guest instruction not resolved (need --c-dir for the lifted C and --elf/--program for disassembly)".into());
    }
    if r.guest.as_ref().is_some_and(|g| !g.exact) {
        r.notes.push("guest instruction is an estimate: the loader log has no guest rip (see CORE REQUESTS: `guest rip:`)".into());
    }
    r
}

pub fn render(r: &CrashReport) -> String {
    let mut o = String::new();
    let s = &r.stop;
    let _ = match s.kind.as_str() {
        "host_exception" => {
            let acc = match s.access {
                Some(0) => "read",
                Some(1) => "write",
                Some(8) => "execute",
                _ => "access",
            };
            let hint = s.address.filter(|&a| a < 0x10000).map(|a| format!(" (null + 0x{a:x})")).unwrap_or_default();
            writeln!(o, "STOP    host exception 0x{:x}: {acc} of 0x{:x}{hint}", s.code.unwrap_or(0), s.address.unwrap_or(0))
        }
        "guest_exit" => writeln!(o, "STOP    guest exit via {}, code {}", s.exit_via.as_deref().unwrap_or("?"), s.exit_code.unwrap_or(0)),
        "unhandled_instruction" => writeln!(o, "STOP    {}", s.raw),
        _ => writeln!(o, "STOP    {}", if s.raw.is_empty() { "none found" } else { &s.raw }),
    };
    if let (Some(rip), Some(rva)) = (r.host.rip, r.host.rva) {
        let _ = writeln!(o, "HOST    rip 0x{rip:x} = rva 0x{rva:x}  [{}]", if r.host.region.is_empty() { "unplaced" } else { &r.host.region });
    }
    if let Some(m) = &r.host.module {
        let _ = writeln!(o, "MODULE  {m}");
    }
    if let Some(l) = &r.lifted {
        let _ = writeln!(o, "LIFTED  {}+0x{:x} of 0x{:x}{}", l.symbol, l.offset, l.host_size, l.unit.as_ref().map(|u| format!("  ({u}.c)")).unwrap_or_default());
    }
    if let Some(f) = &r.function {
        let nm = f.name.as_deref().map(|n| format!(" {n}")).unwrap_or_default();
        let _ = writeln!(o, "GUEST   f_{:x}{nm}  0x{:x}..0x{:x}, {} blocks, {} callers", f.entry, f.entry, f.end, f.blocks, f.n_callers);
        if let Some(m) = &f.method_of {
            let _ = writeln!(o, "RTTI    method of {m}");
        }
    }
    if let Some(c) = &r.this_class {
        let _ = writeln!(o, "THIS    {c}");
    }
    if let Some(g) = &r.guest {
        let _ = writeln!(o, "INSN    0x{:x} ({}):", g.addr, if g.exact { "exact" } else { "estimated; * = memory operand" });
        for w in &g.window {
            let _ = writeln!(o, "  {} {:x}  {}{}", if w.target { ">>" } else { "  " }, w.addr, w.text, if w.mem && !w.target { "   *" } else { "" });
        }
    }
    if let Some(f) = &r.function {
        if !f.strings.is_empty() {
            let _ = writeln!(o, "STRINGS {}", f.strings.join(" | "));
        }
        if !f.callers.is_empty() {
            let _ = writeln!(o, "CALLERS {}{}", f.callers.join(", "), if f.n_callers > f.callers.len() { format!(", +{} more", f.n_callers - f.callers.len()) } else { String::new() });
        }
    }
    if !r.chain.is_empty() {
        let _ = writeln!(o, "CHAIN   {}", r.chain.join(" <- "));
    }
    if !r.last_imports.is_empty() {
        let v: Vec<String> = r.last_imports.iter().map(|(n, c)| if *c > 1 { format!("{n} x{c}") } else { n.clone() }).collect();
        let _ = writeln!(o, "IMPORTS {}{}", r.import_calls.map(|c| format!("({c} calls) ")).unwrap_or_default(), v.join(", "));
    }
    if let Some(st) = &r.last_stub {
        let _ = writeln!(o, "STUB    last stubbed import before the stop: {st}");
    }
    for e in &r.game_errors {
        let _ = writeln!(o, "GAMELOG {e}");
    }
    for n in &r.notes {
        let _ = writeln!(o, "NOTE    {n}");
    }
    o
}
