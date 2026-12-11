//! recomp-sniff: format sniffer for unknown game data files.
pub mod dir;
pub mod entropy;
pub mod magic;
pub mod strings;
pub mod structs;
pub mod tables;

use magic::{MagicHit, SigTable};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct Options {
    pub window: usize,
    pub min_string: usize,
    pub max_strings: usize,
    pub region: Option<(u64, u64)>,
    pub stride: Option<usize>,
    pub align: usize,
    pub min_table: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            window: 4096,
            min_string: 6,
            max_strings: 500,
            region: None,
            stride: None,
            align: 16,
            min_table: 8,
        }
    }
}

#[derive(Serialize, Debug)]
pub struct FileReport {
    pub path: String,
    pub size: u64,
    pub region: (u64, u64),
    pub magic: Vec<MagicHit>,
    pub embedded: Vec<MagicHit>,
    pub entropy: entropy::EntropyReport,
    pub strings: Vec<strings::StringHit>,
    pub strings_truncated: bool,
    pub tables: Vec<tables::TableHit>,
    pub structure: Option<structs::StructReport>,
    pub timings_ms: BTreeMap<String, f64>,
}

pub fn sniff(d: &[u8], path: &str, o: &Options, sigs: &SigTable) -> FileReport {
    let mut t: BTreeMap<String, f64> = BTreeMap::new();
    let mut lap = |name: &str, since: &mut Instant| {
        t.insert(name.to_string(), since.elapsed().as_secs_f64() * 1000.0);
        *since = Instant::now();
    };
    let mut now = Instant::now();
    let (rs, re) = match o.region {
        Some((a, b)) => ((a as usize).min(d.len()), (b as usize).min(d.len())),
        None => (0, d.len()),
    };
    let magic = sigs.detect_at_start(d);
    let embedded = sigs.scan(d, rs, re, o.align, 500);
    lap("magic", &mut now);
    let ent = entropy::compute(d, rs, re, o.window);
    lap("entropy", &mut now);
    // Strings: skip high-entropy runs (compressed or encrypted data only yields noise).
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for r in ent.runs.iter().filter(|r| r.class != "high") {
        match ranges.last_mut() {
            Some(l) if l.1 == r.start as usize => l.1 = r.end as usize,
            _ => ranges.push((r.start as usize, r.end as usize)),
        }
    }
    let (strs, truncated) = strings::find(d, &ranges, o.min_string, o.max_strings);
    lap("strings", &mut now);
    let tabs = tables::find(d, rs, re, o.min_table, 50);
    lap("tables", &mut now);
    let structure = structs::infer(d, rs, re, o.stride, o.region.is_some());
    lap("structure", &mut now);
    let mut entropy = ent;
    if entropy.values.len() > 4096 {
        entropy.values.clear();
    }
    FileReport {
        path: path.to_string(),
        size: d.len() as u64,
        region: (rs as u64, re as u64),
        magic,
        embedded,
        entropy,
        strings: strs,
        strings_truncated: truncated,
        tables: tabs,
        structure,
        timings_ms: t,
    }
}

impl FileReport {
    pub fn summary(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(
            s,
            "{}  {} bytes  region 0x{:x}..0x{:x}",
            self.path, self.size, self.region.0, self.region.1
        );
        if self.magic.is_empty() {
            let _ = writeln!(s, "magic: none at offset 0");
        }
        for m in &self.magic {
            let _ = writeln!(s, "magic: {} {}", m.name, m.note);
        }
        for m in self.embedded.iter().take(20) {
            let _ = writeln!(
                s,
                "  embedded candidate: {} at 0x{:x} {}",
                m.name, m.offset, m.note
            );
        }
        if self.embedded.len() > 20 {
            let _ = writeln!(
                s,
                "  ... {} more embedded candidates",
                self.embedded.len() - 20
            );
        }
        let _ = writeln!(
            s,
            "entropy ({} B windows, _ low .. @ high):\n  {}",
            self.entropy.window, self.entropy.sparkline
        );
        for r in self.entropy.runs.iter().take(30) {
            let _ = writeln!(
                s,
                "  0x{:x}..0x{:x} {} (mean {:.2})",
                r.start, r.end, r.class, r.mean
            );
        }
        let _ = writeln!(
            s,
            "strings: {}{}",
            self.strings.len(),
            if self.strings_truncated {
                "+ (truncated)"
            } else {
                ""
            }
        );
        for h in self.strings.iter().take(10) {
            let t: String = h.text.chars().take(60).collect();
            let _ = writeln!(s, "  0x{:x} {} {:?}", h.offset, h.enc, t);
        }
        for t in &self.tables {
            let _ = writeln!(
                s,
                "table: 0x{:x} u{} {} x{} base {} ({:+}) targets: {}",
                t.offset,
                t.width * 8,
                t.endian,
                t.count,
                t.base,
                t.base_value,
                t.target_desc
            );
        }
        if let Some(st) = &self.structure {
            let _ = writeln!(
                s,
                "records: stride {} rows {} at 0x{:x}..0x{:x}{} score {:.2}",
                st.stride,
                st.rows,
                st.region_start,
                st.region_end,
                if st.auto_region {
                    " (auto, start +-1 stride)"
                } else {
                    ""
                },
                st.score
            );
            for c in &st.columns {
                let _ = writeln!(
                    s,
                    "  +0x{:02x} {:>2}B {} {}",
                    c.offset, c.size, c.kind, c.detail
                );
            }
        }
        let tm: Vec<String> = self
            .timings_ms
            .iter()
            .map(|(k, v)| format!("{k} {v:.0} ms"))
            .collect();
        let _ = writeln!(s, "time: {}", tm.join(", "));
        s
    }
}
