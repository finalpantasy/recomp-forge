//! `recomp-triage hang`: spot import loops and name the guest code that spins.
use crate::logp::{ParsedLog, Stop};
use crate::{guest, Ctx};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct Suspect {
    pub import: String,
    pub count: u64,
    pub share: f64,
    pub plt: Option<String>,
    pub callers: Vec<String>,
    pub n_callers: usize,
}

#[derive(Debug, Serialize)]
pub struct TailLoop {
    pub period: usize,
    pub repeats: usize,
    pub names: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RepeatLine {
    pub prefix: String,
    pub count: usize,
    pub strings_at: Vec<u64>,
    pub functions: Vec<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct HangReport {
    pub stop: Stop,
    pub total_calls: u64,
    pub suspects: Vec<Suspect>,
    pub dominant: Option<String>,
    pub tail_loop: Option<TailLoop>,
    pub repeated_lines: Vec<RepeatLine>,
    pub notes: Vec<String>,
}

/// Smallest period p whose repetition covers the tail of `names` for at least 3 periods and 8 items.
pub fn tail_loop(names: &[String]) -> Option<TailLoop> {
    let n = names.len();
    for p in 1..=16usize {
        if n < 3 * p {
            break;
        }
        let mut span = p; // items known to repeat
        while span < n && names[n - 1 - span] == names[n - 1 - (span % p)] {
            span += 1;
        }
        let reps = span / p;
        if reps >= 3 && span >= 8 {
            return Some(TailLoop { period: p, repeats: reps, names: names[n - p..].to_vec() });
        }
    }
    None
}

/// Group game-log lines by their text up to the first digit; return (prefix, count) with count >= min.
pub fn repeated_prefixes(text: &str, min: usize) -> Vec<(String, usize)> {
    let mut m: HashMap<String, usize> = HashMap::new();
    for l in text.lines() {
        // "00:00:06.268 : message"
        let msg = match l.find(" : ") {
            Some(i) if i <= 14 => &l[i + 3..],
            _ => l,
        };
        let cut = msg.find(|c: char| c.is_ascii_digit()).unwrap_or(msg.len());
        let pre = msg[..cut].trim_end();
        if pre.chars().count() >= 6 {
            *m.entry(pre.to_string()).or_default() += 1;
        }
    }
    let mut v: Vec<_> = m.into_iter().filter(|(_, c)| *c >= min).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

pub fn analyze(ctx: &Ctx, log: &ParsedLog) -> HangReport {
    let mut r = HangReport { stop: log.stop.clone().unwrap_or_default(), ..Default::default() };
    let listed: u64 = log.most_called.iter().map(|x| x.1).sum();
    r.notes.extend(ctx.notes.iter().cloned());
    r.total_calls = log.import_calls.unwrap_or(listed).max(listed);
    if r.total_calls == 0 {
        r.notes.push("no import counts in the log (no 'most called imports' section)".into());
    }
    let mut top: Vec<&(String, u64)> = log.most_called.iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    for (name, count) in top.into_iter().take(3) {
        let share = *count as f64 / r.total_calls.max(1) as f64;
        let plt = format!("{name}@plt");
        let mut s = Suspect { import: name.clone(), count: *count, share, plt: None, callers: vec![], n_callers: 0 };
        if let Some(p) = &ctx.prog {
            if let Some(f) = p.by_name(&plt) {
                let c = p.callers_of(f.entry);
                s.plt = Some(format!("f_{:x}", f.entry));
                s.n_callers = c.len();
                s.callers = c.iter().take(6).map(|x| x.label()).collect();
            }
        }
        r.suspects.push(s);
    }
    if let Some(s) = r.suspects.first() {
        if s.share >= 0.30 {
            r.dominant = Some(format!("{} is {:.0}% of {} import calls: a loop around it", s.import, s.share * 100.0, r.total_calls));
        }
    }
    r.tail_loop = tail_loop(&log.last_imports);

    // repeated game-log lines -> strings -> guest functions that reference them
    if let Some(gl) = &ctx.game_log {
        if let Ok(b) = std::fs::read(gl) {
            let text = String::from_utf8_lossy(&b);
            for (prefix, count) in repeated_prefixes(&text, 50).into_iter().take(3) {
                let mut rl = RepeatLine { prefix: prefix.clone(), count, strings_at: vec![], functions: vec![] };
                if let Some(img) = &ctx.img {
                    rl.strings_at = guest::find_bytes(img, prefix.as_bytes());
                }
                r.repeated_lines.push(rl);
            }
        }
    }
    if let (Some(img), Some(p)) = (&ctx.img, &ctx.prog) {
        let targets: HashSet<u64> = r.repeated_lines.iter().flat_map(|l| l.strings_at.iter().copied()).collect();
        if !targets.is_empty() {
            let mut hits: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for f in &p.fns {
                for i in guest::decode_fn(img, f) {
                    for a in guest::refs(&i) {
                        if targets.contains(&a) {
                            hits.entry(a).or_default().push(f.entry);
                        }
                    }
                }
            }
            for l in &mut r.repeated_lines {
                let mut fs: Vec<u64> = l.strings_at.iter().flat_map(|a| hits.get(a).cloned().unwrap_or_default()).collect();
                fs.sort_unstable();
                fs.dedup();
                l.functions = fs.iter().take(6).map(|&e| p.label_of(e)).collect();
            }
        }
    }
    if ctx.prog.is_none() {
        r.notes.push("no --program: guest callers not resolved".into());
    }
    r
}

pub fn render(r: &HangReport) -> String {
    let mut o = String::new();
    let s = &r.stop;
    let _ = writeln!(o, "STOP    {}", if s.raw.is_empty() { "none found" } else { &s.raw });
    let _ = writeln!(o, "CALLS   {} import calls", r.total_calls);
    if let Some(d) = &r.dominant {
        let _ = writeln!(o, "LOOP    {d}");
    }
    for x in &r.suspects {
        let who = match (&x.plt, x.callers.is_empty()) {
            (Some(p), false) => format!("  stub {p}; guest callers: {}{}", x.callers.join(", "), if x.n_callers > x.callers.len() { format!(", +{} more", x.n_callers - x.callers.len()) } else { String::new() }),
            (Some(p), true) => format!("  stub {p}; no direct callers in program.json"),
            _ => String::new(),
        };
        let _ = writeln!(o, "IMPORT  {:>10} {:>3.0}%  {}{}", x.count, x.share * 100.0, x.import, who);
    }
    if let Some(t) = &r.tail_loop {
        let _ = writeln!(o, "TAIL    last imports repeat every {} call(s) x{}: {}", t.period, t.repeats, t.names.join(", "));
    }
    for l in &r.repeated_lines {
        let _ = writeln!(o, "GAMELOG \"{}\" x{}{}", l.prefix, l.count, if l.functions.is_empty() { String::new() } else { format!("  <- printed by {}", l.functions.join(", ")) });
    }
    for n in &r.notes {
        let _ = writeln!(o, "NOTE    {n}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn finds_period_two() {
        let mut names = v(&["open", "read"]);
        for _ in 0..6 {
            names.extend(v(&["gettimeofday", "nanosleep"]));
        }
        let t = tail_loop(&names).unwrap();
        assert_eq!((t.period, t.repeats), (2, 6));
        assert_eq!(t.names, v(&["gettimeofday", "nanosleep"]));
    }

    #[test]
    fn no_loop_in_varied_tail() {
        assert!(tail_loop(&v(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"])).is_none());
    }

    #[test]
    fn repeated_log_prefix() {
        let mut t = String::new();
        for i in 0..60 {
            t.push_str(&format!("00:00:06.268 : [sound] Driver {i} = Speakers {i} Hz\n"));
        }
        t.push_str("00:00:07.000 : something else 1\n");
        let r = repeated_prefixes(&t, 50);
        assert_eq!(r, vec![("[sound] Driver".to_string(), 60)]);
    }
}
