//! Match functions between two builds of one program, across versions and across compilers
//! (MSVC/PE vs GCC or Clang/ELF), and carry names from one build to the other.
//!
//! Evidence, strongest first; every match records its evidence and a score:
//! 1. Exact anchors: strings, imports, large integer and float constants (and recomp-sigs
//!    library names) referenced by exactly one function on each side.
//! 2. Vtable structure: RTTI vtables (recomp-rtti) and runs of function pointers the code refers
//!    to, paired by slot count and agreeing already-matched slots; a vtable match names every slot.
//! 3. Call-graph propagation to a fixpoint with mutual-best, margin-checked 1:1 assignment.
//! 4. Behavior (feature `behavior`): blanket execution of anchorless leaf functions in Unicorn.
//! 5. Same-compiler mode adds normalized-instruction hashes and CFG shape.

#[cfg(feature = "behavior")]
pub mod behavior;
pub mod matcher;
pub mod side;

pub use matcher::{Config, MatchMap, MatchRec, Matcher, Mode};
pub use side::{Side, SideOptions};

use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct PairOptions {
    pub a: SideOptions,
    pub b: SideOptions,
    /// None: same compiler when both builds have the same container format.
    pub mode: Option<Mode>,
    /// "a" or "b"; None: the side with more names.
    pub names_from: Option<String>,
    pub no_behavior: bool,
    /// recomp-sigs database for library function names on both sides.
    pub sigs: Option<String>,
}

fn sig_names(db: &recomp_sigs::Db, s: &Side) -> HashMap<usize, String> {
    let starts: Vec<recomp_core::Addr> = s.funcs.iter().map(|f| recomp_core::Addr(f.entry)).collect();
    let r = recomp_sigs::match_image(db, &s.image, Some(&starts));
    r.matches
        .iter()
        .filter(|m| m.confidence >= 0.9)
        .filter_map(|m| s.by_entry.get(&m.addr.0).map(|i| (*i, m.name.clone())))
        .collect()
}

pub fn pair_sides(a: &Side, b: &Side, opts: &PairOptions) -> Result<MatchMap> {
    let mode = opts.mode.unwrap_or(if a.format == b.format { Mode::Same } else { Mode::Cross });
    let cfg = Config { mode, behavior: !opts.no_behavior, ..Default::default() };
    let mut m = Matcher::new(a, b, cfg);
    let sn = match &opts.sigs {
        Some(p) => {
            let db = recomp_sigs::Db::load(p)?;
            Some((sig_names(&db, a), sig_names(&db, b)))
        }
        None => None,
    };
    m.run(sn.as_ref().map(|(x, y)| (x, y)));
    let names_from = opts
        .names_from
        .clone()
        .unwrap_or_else(|| if a.named_count() > b.named_count() { "a".into() } else { "b".into() });
    Ok(m.finish(&names_from))
}

pub fn pair(a: &Path, b: &Path, opts: &PairOptions) -> Result<MatchMap> {
    let (sa, sb) = rayon::join(|| Side::load(a, &opts.a), || Side::load(b, &opts.b));
    pair_sides(&sa?, &sb?, opts)
}
