//! recomp-triage: boot log -> guest function and instruction.
//!
//! Inputs are the artifacts a recompiled-game boot leaves behind: the loader log, the lld link
//! map of the lifted DLL, the CFG (`program.json`), the guest ELF, the lifted C and the game's
//! own log. Every input except the boot log is optional; a missing one drops its section.
pub mod crash;
pub mod csrc;
pub mod guest;
pub mod hang;
pub mod logp;
pub mod map;
pub mod prog;
pub mod whereis;

use anyhow::{Context, Result};
use recomp_core::{Addr, Image};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct Ctx {
    pub map: Option<map::MapIndex>,
    pub prog: Option<prog::ProgIndex>,
    pub img: Option<Image>,
    pub c_dir: Option<PathBuf>,
    pub game_log: Option<PathBuf>,
    pub rtti: Option<recomp_rtti::model::Output>,
    pub notes: Vec<String>,
}

/// Paths given on the command line; `work` fills the ones left out
/// (`<work>/build/lifted.map`, `<work>/program.json`, `<work>/build/c`).
#[derive(Default, Clone)]
pub struct Paths {
    pub work: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub program: Option<PathBuf>,
    pub elf: Option<PathBuf>,
    pub c_dir: Option<PathBuf>,
    pub game_log: Option<PathBuf>,
    pub no_rtti: bool,
    /// names.json from recomp-names: labels functions the CFG left unnamed
    pub names: Option<PathBuf>,
}

fn first_existing(c: &[Option<PathBuf>]) -> Option<PathBuf> {
    c.iter().flatten().find(|p| p.exists()).cloned()
}

impl Ctx {
    pub fn load(p: &Paths, boot_log: Option<&Path>, want_prog: bool, want_rtti: bool) -> Result<Ctx> {
        let w = p.work.as_deref();
        let map_p = first_existing(&[p.map.clone(), w.map(|w| w.join("build/lifted.map"))]);
        let prog_p = first_existing(&[p.program.clone(), w.map(|w| w.join("program.json"))]);
        let c_dir = first_existing(&[p.c_dir.clone(), w.map(|w| w.join("build/c")), map_p.as_ref().and_then(|m| m.parent().map(|d| d.join("c")))]);
        let game_log = first_existing(&[
            p.game_log.clone(),
            boot_log.and_then(|b| b.parent()).map(|d| d.join("home/.local/share/American Truck Simulator/game.log.txt")),
        ]);
        let mut ctx = Ctx { c_dir, game_log, ..Default::default() };
        if let (Some(g), Some(b)) = (ctx.game_log.clone(), boot_log) {
            let mt = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            if let (Some(a), Some(c)) = (mt(&g), mt(b)) {
                let d = a.duration_since(c).or_else(|e| Ok::<_, ()>(e.duration())).unwrap();
                if d.as_secs() > 300 {
                    ctx.notes.push(format!("game.log ignored: its mtime is {}s away from the boot log (a different run)", d.as_secs()));
                    ctx.game_log = None;
                }
            }
        }
        if let Some(m) = map_p {
            eprintln!("loading {}", m.display());
            ctx.map = Some(map::MapIndex::load(&m).with_context(|| m.display().to_string())?);
        }
        if want_prog {
            if let Some(pp) = prog_p {
                eprintln!("loading {} ...", pp.display());
                ctx.prog = Some(prog::ProgIndex::load(&pp)?);
                if let (Some(np), Some(pi)) = (&p.names, ctx.prog.as_mut()) {
                    let n = recomp_names::NamesFile::from_json(&std::fs::read_to_string(np).with_context(|| np.display().to_string())?)?;
                    let k = pi.apply_names(&n);
                    eprintln!("names: {k} functions labelled from {}", np.display());
                }
            }
        }
        if let Some(e) = &p.elf {
            eprintln!("loading {}", e.display());
            ctx.img = Some(Image::load(e).with_context(|| e.display().to_string())?);
            if want_rtti && !p.no_rtti {
                let bytes = std::fs::read(e)?;
                match recomp_rtti::scan(&bytes) {
                    Ok(o) => ctx.rtti = Some(o),
                    Err(e) => eprintln!("rtti: {e}"),
                }
            }
        }
        Ok(ctx)
    }

    /// `Class::slot N` when `entry` sits in a vtable.
    pub fn method_of(&self, entry: u64) -> Option<String> {
        let r = self.rtti.as_ref()?;
        let hits = r.class_of(Addr(entry));
        let (name, _, slot) = hits.into_iter().find(|h| h.2.is_some())?;
        Some(format!("{name} vtable slot {}", slot.unwrap()))
    }

    /// Class whose vtable starts at (or 16 bytes before) the given pointer.
    pub fn class_of_vtable(&self, vt: u64) -> Option<String> {
        let r = self.rtti.as_ref()?;
        for a in [vt, vt.wrapping_sub(16), vt.wrapping_sub(8)] {
            if let Some(h) = r.class_of(Addr(a)).into_iter().find(|h| h.2.is_none()) {
                return Some(h.0);
            }
        }
        None
    }
}

/// Last lines of the game's own log worth reading: errors first, else the tail.
pub fn game_log_errors(path: &Path, max: usize) -> Vec<String> {
    let Ok(b) = std::fs::read(path) else { return Vec::new() };
    let text = String::from_utf8_lossy(&b);
    let errs: Vec<&str> = text.lines().filter(|l| l.contains("<ERROR>")).collect();
    let pick: Vec<&str> = if errs.is_empty() { text.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect() } else { errs.iter().rev().take(max).rev().copied().collect() };
    pick.into_iter().map(|s| s.chars().take(180).collect()).collect()
}

pub fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    let t = t.strip_prefix("f_").or_else(|| t.strip_prefix("0x")).or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(t, 16).ok()
}
