use crate::align::{Divergence, Kind, Report};
use std::fmt::Write;

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Symbol => "different call",
        Kind::OrigOnly => "original-only call(s)",
        Kind::RecompOnly => "recompiled-only call(s)",
        Kind::Str => "string argument differs",
        Kind::Ret => "return value differs",
        Kind::Arg => "argument differs",
        Kind::RecompEnded => "recompiled log ends",
        Kind::OrigEnded => "original log ends",
        Kind::LostSync => "lost sync",
    }
}

fn side(out: &mut String, tag: &str, calls: &[crate::model::Call], runs: &[usize]) {
    if calls.is_empty() {
        let _ = writeln!(out, "    {tag}: (nothing)");
    }
    for (c, r) in calls.iter().zip(runs.iter().chain(std::iter::repeat(&1))) {
        let rn = if *r > 1 { format!("  [x{r} loop]") } else { String::new() };
        let at = match c.tid {
            Some(t) => format!("thread {t} call #{}", c.idx),
            None => format!("log call #{}", c.idx),
        };
        let _ = writeln!(out, "    {tag} [{at}]: {}{rn}", c.render());
    }
}

pub fn render_div(out: &mut String, n: usize, d: &Divergence) {
    let _ = writeln!(out, "  #{n} {} (original item {}, recompiled item {}): {}", kind_name(d.kind), d.orig_pos, d.recomp_pos, d.note);
    if !d.context.is_empty() {
        let _ = writeln!(out, "    after: {}", d.context.join(" > "));
    }
    side(out, "orig  ", &d.orig, &d.run_orig);
    side(out, "recomp", &d.recomp, &d.run_recomp);
}

pub fn render(rep: &Report) -> String {
    let mut out = String::new();
    for n in &rep.notes {
        let _ = writeln!(out, "note: {n}");
    }
    for t in &rep.threads {
        let _ = writeln!(
            out,
            "\n== {}: {} original calls, {} recompiled, {} aligned, {} skipped at start, {} divergence(s)",
            t.label, t.orig_calls, t.recomp_calls, t.matched, t.anchor_skip, t.divergences.len()
        );
        if let Some(c) = &t.orig_last {
            let _ = writeln!(out, "   original last call:   {}", c.render());
        }
        if let Some(c) = &t.recomp_last {
            let _ = writeln!(out, "   recompiled last call: {}", c.render());
        }
        for (i, d) in t.divergences.iter().enumerate() {
            render_div(&mut out, i + 1, d);
        }
    }
    out
}
