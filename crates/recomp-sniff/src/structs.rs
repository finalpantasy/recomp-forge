//! Repeated-record inference: stride from per-column byte-entropy periodicity, column typing, draft struct.
//!
//! A true record stride makes every byte column (offset mod stride) low-entropy across rows, because a
//! column always holds the same field. The score is the mean normalized column entropy; the smallest
//! stride within a small tolerance of the best score wins (multiples of the true stride tie).
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct Column {
    pub offset: usize,
    pub size: usize,
    /// padding, constant, counter, float32, string_offset, enum, offset, unknown
    pub kind: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct StructReport {
    pub stride: usize,
    pub region_start: u64,
    pub region_end: u64,
    pub rows: usize,
    /// Mean normalized column entropy at the chosen stride (lower is more periodic).
    pub score: f32,
    pub auto_region: bool,
    pub columns: Vec<Column>,
    pub rust: String,
}

fn log2_table(n: usize) -> Vec<f64> {
    (0..=n)
        .map(|c| {
            if c == 0 {
                0.0
            } else {
                (c as f64) * (c as f64).log2()
            }
        })
        .collect()
}

pub fn column_score(sample: &[u8], s: usize) -> f32 {
    let rows = sample.len() / s;
    if rows < 8 || s == 0 {
        return 1.0;
    }
    let tab = log2_table(rows);
    let norm = (rows.min(256) as f64).log2();
    let mut hist = [0u32; 256];
    let mut total = 0.0f64;
    for c in 0..s {
        for r in 0..rows {
            hist[sample[r * s + c] as usize] += 1;
        }
        let mut sum_clog = 0.0;
        for r in 0..rows {
            let b = sample[r * s + c] as usize;
            let cnt = hist[b];
            if cnt > 0 {
                sum_clog += tab[cnt as usize];
                hist[b] = 0;
            }
        }
        let h = (rows as f64).log2() - sum_clog / rows as f64;
        total += (h / norm).min(1.0);
    }
    (total / s as f64) as f32
}

pub fn infer_stride(sample: &[u8], max_stride: usize) -> Option<(usize, f32)> {
    let max_s = max_stride.min(sample.len() / 8);
    if max_s < 4 {
        return None;
    }
    let scores: Vec<f32> = (4..=max_s).map(|s| column_score(sample, s)).collect();
    let best = scores.iter().cloned().fold(f32::MAX, f32::min);
    if best > 0.8 {
        return None;
    }
    let idx = scores.iter().position(|&x| x <= best + 0.02)?;
    Some((idx + 4, scores[idx]))
}

fn looks_string(d: &[u8], t: usize) -> bool {
    t + 3 <= d.len() && d[t..t + 3].iter().all(|&b| (0x20..0x7f).contains(&b))
}

pub fn type_columns(d: &[u8], lo: usize, rows: usize, s: usize) -> Vec<Column> {
    let rows = rows.min(16384);
    let words = s / 4;
    let flen = d.len() as u64;
    let mut cols: Vec<Column> = Vec::new();
    for w in 0..words {
        let vals: Vec<u32> = (0..rows)
            .map(|r| {
                let o = lo + r * s + w * 4;
                u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
            })
            .collect();
        let mut sorted = vals.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let distinct = sorted.len();
        let nonzero: Vec<u32> = vals.iter().copied().filter(|&v| v != 0).collect();
        let (kind, detail) = if nonzero.is_empty() {
            ("padding", String::new())
        } else if distinct == 1 {
            ("constant", format!("0x{:08x}", vals[0]))
        } else {
            let diffs: Vec<i64> = vals.windows(2).map(|p| p[1] as i64 - p[0] as i64).collect();
            let mut best_d = 0i64;
            let mut best_n = 0usize;
            if let Some(&f) = diffs.first() {
                // Most common of the first few diffs.
                for &cand in diffs.iter().take(4) {
                    let n = diffs.iter().filter(|&&x| x == cand).count();
                    if n > best_n {
                        best_n = n;
                        best_d = cand;
                    }
                }
                let _ = f;
            }
            let is_float = |v: u32| {
                let f = f32::from_bits(v);
                f.is_finite() && f.abs() >= 1e-6 && f.abs() <= 1e7
            };
            let nf = nonzero.iter().filter(|&&v| is_float(v)).count();
            let max_nz = *nonzero.iter().max().unwrap() as u64;
            let str_hits = nonzero
                .iter()
                .filter(|&&v| v >= 0x40 && (v as u64) < flen && looks_string(d, v as usize))
                .count();
            if str_hits as f32 >= 0.95 * nonzero.len() as f32 && nonzero.iter().all(|&v| v >= 0x40)
            {
                ("string_offset", format!("{distinct} distinct targets"))
            } else if best_d != 0
                && best_d.abs() <= 65536
                && best_n as f32 >= 0.9 * diffs.len() as f32
            {
                ("counter", format!("step {best_d}, first {}", vals[0]))
            } else if nf as f32 >= 0.9 * nonzero.len() as f32 && nonzero.len() * 2 >= rows {
                let mn = vals
                    .iter()
                    .map(|&v| f32::from_bits(v))
                    .fold(f32::MAX, f32::min);
                let mx = vals
                    .iter()
                    .map(|&v| f32::from_bits(v))
                    .fold(f32::MIN, f32::max);
                ("float32", format!("range {mn:.4} .. {mx:.4}"))
            } else if str_hits as f32 >= 0.95 * nonzero.len() as f32
                && nonzero.iter().all(|&v| v >= 0x40)
            {
                ("string_offset", format!("{distinct} distinct targets"))
            } else if distinct <= 16 {
                ("enum", format!("{distinct} values, max {max_nz}"))
            } else if max_nz < flen && nonzero.iter().all(|&v| v >= 0x40) {
                ("offset", format!("into file, max 0x{max_nz:x}"))
            } else {
                ("unknown", format!("{distinct} distinct"))
            }
        };
        cols.push(Column {
            offset: w * 4,
            size: 4,
            kind: kind.into(),
            detail,
        });
    }
    if s % 4 != 0 {
        cols.push(Column {
            offset: words * 4,
            size: s % 4,
            kind: "unknown".into(),
            detail: "tail bytes".into(),
        });
    }
    // Merge consecutive padding.
    let mut merged: Vec<Column> = Vec::new();
    for c in cols {
        if let Some(l) = merged.last_mut() {
            if l.kind == "padding" && c.kind == "padding" {
                l.size += c.size;
                continue;
            }
        }
        merged.push(c);
    }
    merged
}

pub fn emit_rust(cols: &[Column], stride: usize) -> String {
    let mut out = String::from("#[repr(C)]\n#[derive(Clone, Copy, Debug)]\npub struct Record {\n");
    for c in cols {
        let (ty, name) = match (c.kind.as_str(), c.size) {
            ("padding", n) => (format!("[u8; {n}]"), format!("pad_{:02x}", c.offset)),
            ("float32", _) => ("f32".into(), format!("f_{:02x}", c.offset)),
            (k, 4) => ("u32".into(), format!("{}_{:02x}", k, c.offset)),
            (k, n) => (format!("[u8; {n}]"), format!("{}_{:02x}", k, c.offset)),
        };
        let detail = if c.detail.is_empty() {
            String::new()
        } else {
            format!(": {}", c.detail)
        };
        out.push_str(&format!(
            "    /// +0x{:02x} {}{}\n    pub {}: {},\n",
            c.offset, c.kind, detail, name, ty
        ));
    }
    out.push_str(&format!(
        "}}\nconst _: () = assert!(std::mem::size_of::<Record>() == {stride});\n"
    ));
    out
}

fn build(d: &[u8], lo: usize, hi: usize, s: usize, score: f32, auto: bool) -> Option<StructReport> {
    let rows = (hi.saturating_sub(lo)) / s;
    if rows < 4 {
        return None;
    }
    let columns = type_columns(d, lo, rows, s);
    let rust = emit_rust(&columns, s);
    Some(StructReport {
        stride: s,
        region_start: lo as u64,
        region_end: (lo + rows * s) as u64,
        rows,
        score,
        auto_region: auto,
        columns,
        rust,
    })
}

const WIN: usize = 8192;

/// With `explicit` the region starts on a record boundary. Otherwise the best periodic window is
/// found and grown row by row; its start is only accurate to within one stride.
pub fn infer(
    d: &[u8],
    start: usize,
    end: usize,
    stride: Option<usize>,
    explicit: bool,
) -> Option<StructReport> {
    let end = end.min(d.len());
    if explicit {
        let sample = &d[start..end.min(start + (1 << 20))];
        let (s, score) = match stride {
            Some(s) => (s, column_score(sample, s)),
            None => infer_stride(sample, 1024)?,
        };
        return build(d, start, end, s, score, false);
    }
    // Candidate windows.
    let wins: Vec<usize> = if end.saturating_sub(start) <= WIN {
        vec![start]
    } else {
        let step_max = (end - start - WIN) / 63;
        let step = step_max.max(WIN / 2) / 4096 * 4096;
        let step = step.max(4096);
        (0..)
            .map(|i| start + i * step)
            .take_while(|&o| o + WIN <= end)
            .take(64)
            .collect()
    };
    let mut best: Option<(usize, usize, f32)> = None;
    for &w in &wins {
        let sl = &d[w..(w + WIN).min(end)];
        let h = super::entropy::shannon(sl);
        if !(1.0..=7.2).contains(&h) {
            continue;
        }
        let r = match stride {
            Some(s) => Some((s, column_score(sl, s))),
            None => infer_stride(sl, 512),
        };
        if let Some((s, sc)) = r {
            if sc <= 0.8 && best.map_or(true, |b| sc < b.2) {
                best = Some((w, s, sc));
            }
        }
    }
    let (w, s, score) = best?;
    // Seen-byte sets per column from the window rows.
    let rows_w = WIN.min(end - w) / s;
    let mut seen = vec![[0u64; 4]; s];
    for r in 0..rows_w {
        for c in 0..s {
            let b = d[w + r * s + c] as usize;
            seen[c][b / 64] |= 1 << (b % 64);
        }
    }
    let row_ok = |o: usize| -> bool {
        let hit = (0..s)
            .filter(|&c| seen[c][d[o + c] as usize / 64] >> (d[o + c] % 64) & 1 == 1)
            .count();
        hit as f32 >= 0.85 * s as f32
    };
    let mut lo = w;
    while lo >= start + s && row_ok(lo - s) {
        lo -= s;
    }
    let mut hi = w + rows_w * s;
    while hi + s <= end && row_ok(hi) {
        hi += s;
    }
    build(d, lo, hi, s, score, true)
}
