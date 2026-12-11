//! Pointer / offset table finder: monotonic runs of u32/u64 values that point inside the file.
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct TableHit {
    pub offset: u64,
    pub width: u8,
    pub endian: &'static str,
    pub count: usize,
    /// "file_start", "table_start", "after_table_string_pool" or "common".
    pub base: String,
    /// Value added to each entry to get a file offset.
    pub base_value: i64,
    pub first: u64,
    pub last: u64,
    pub in_file_frac: f32,
    pub target_strings_frac: f32,
    pub target_alignment: u64,
    pub uniform_stride: Option<u64>,
    pub target_desc: String,
}

const MAXGAP: u64 = 1 << 26;
const MAXRUN: usize = 1 << 22;

fn rd(c: &[u8], w: usize, be: bool) -> u64 {
    if w == 4 {
        let a = [c[0], c[1], c[2], c[3]];
        (if be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }) as u64
    } else {
        let a = [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]];
        if be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        }
    }
}

fn str_at(d: &[u8], t: i64) -> bool {
    if t < 0 || (t as usize) + 3 > d.len() {
        return false;
    }
    let t = t as usize;
    d[t..t + 3].iter().all(|&b| (0x20..0x7f).contains(&b))
}

fn pow2_align(g: u64) -> u64 {
    if g == 0 {
        return 0;
    }
    (1u64 << g.trailing_zeros().min(12)).min(4096)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

struct Raw {
    first_idx: usize,
    len: usize,
}

fn scan_combo(s: &[u8], w: usize, be: bool, min_len: usize) -> Vec<Raw> {
    let mut runs = Vec::new();
    let (mut rs, mut len, mut good, mut prev, mut outl) = (0usize, 0usize, 0usize, 0u64, 0usize);
    let mut flush = |rs: usize, good: usize, runs: &mut Vec<Raw>| {
        if good >= min_len {
            runs.push(Raw {
                first_idx: rs,
                len: good,
            });
        }
    };
    for (i, c) in s.chunks_exact(w).enumerate() {
        let v = rd(c, w, be);
        if len == 0 {
            rs = i;
            len = 1;
            good = 1;
            prev = v;
            outl = 0;
            continue;
        }
        if v >= prev && v - prev <= MAXGAP {
            prev = v;
            len += 1;
            good = len;
        } else if len >= 3 && outl < 1 + len / 16 {
            outl += 1;
            len += 1;
        } else {
            flush(rs, good, &mut runs);
            rs = i;
            len = 1;
            good = 1;
            prev = v;
            outl = 0;
        }
    }
    if len > 0 {
        flush(rs, good, &mut runs);
    }
    runs
}

fn evaluate(
    d: &[u8],
    abs_start: usize,
    w: usize,
    be: bool,
    count: usize,
    min_len: usize,
) -> Option<TableHit> {
    let count = count.min(MAXRUN);
    let mut vals: Vec<u64> = (0..count)
        .map(|i| rd(&d[abs_start + i * w..abs_start + (i + 1) * w], w, be))
        .collect();
    let mut start = abs_start;
    while vals.len() > 1 && vals[0] == vals[1] {
        vals.remove(0);
        start += w;
    }
    while vals.len() > 1 && vals[vals.len() - 1] == vals[vals.len() - 2] {
        vals.pop();
    }
    if vals.len() < min_len {
        return None;
    }
    let n = vals.len();
    let mut max_so_far = vals[0];
    let mut incs = 0usize;
    for &v in &vals[1..] {
        if v > max_so_far {
            incs += 1;
            max_so_far = v;
        }
    }
    let minv = vals[0];
    let maxv = max_so_far;
    if (incs as f32) / (n as f32) < 0.75 || ((maxv - minv) as f64) / ((n - 1) as f64) < 4.0 {
        return None;
    }
    let flen = d.len() as i64;
    let table_end = start + n * w;
    // Candidate bases.
    let mut cands: Vec<(&str, i64)> = vec![("file_start", 0), ("table_start", start as i64)];
    // First string start after the table (previous byte NUL or table end): a string pool.
    let mut p = table_end;
    let lim = (table_end + (1 << 16)).min(d.len());
    while p < lim {
        if str_at(d, p as i64) && (d[p - 1] == 0) && d[p] != 0 {
            cands.push(("after_table_string_pool", p as i64));
            break;
        }
        p += 1;
    }
    if minv as i64 >= flen {
        cands.push(("common", -((minv & !0xFFF) as i64)));
    }
    let sample: Vec<u64> = vals.iter().step_by((n / 256).max(1)).copied().collect();
    let mut best: Option<(f32, &str, i64)> = None;
    for &(name, add) in &cands {
        let in_range = vals
            .iter()
            .filter(|&&v| {
                let t = v as i128 + add as i128;
                t >= 0 && t <= flen as i128
            })
            .count();
        if (in_range as f32) / (n as f32) < 0.95 {
            continue;
        }
        let sf = sample
            .iter()
            .filter(|&&v| str_at(d, (v as i128 + add as i128) as i64))
            .count() as f32
            / sample.len() as f32;
        if best.map_or(true, |b| sf > b.0 + 1e-6) {
            best = Some((sf, name, add));
        }
    }
    let (sf, name, add) = best?;
    let targets: Vec<i64> = vals
        .iter()
        .map(|&v| (v as i128 + add as i128) as i64)
        .filter(|&t| t >= 0 && t <= flen)
        .collect();
    let in_file_frac = targets.len() as f32 / n as f32;
    let g = targets.iter().fold(0u64, |a, &t| gcd(a, t as u64));
    let align = pow2_align(g);
    let diffs: Vec<i64> = targets.windows(2).map(|p| p[1] - p[0]).collect();
    let uniform = diffs
        .first()
        .filter(|&&f| f > 0 && diffs.iter().all(|&x| x == f))
        .map(|&f| f as u64);
    let desc = if sf >= 0.5 {
        format!("strings ({:.0}%)", sf * 100.0)
    } else if let Some(s) = uniform {
        format!("fixed-size records, stride {s}")
    } else if align >= 4 {
        format!("aligned to {align}, variable size")
    } else {
        "unknown".to_string()
    };
    Some(TableHit {
        offset: start as u64,
        width: w as u8,
        endian: if be { "be" } else { "le" },
        count: n,
        base: name.to_string(),
        base_value: add,
        first: vals[0],
        last: *vals.last().unwrap(),
        in_file_frac,
        target_strings_frac: sf,
        target_alignment: align,
        uniform_stride: uniform,
        target_desc: desc,
    })
}

pub fn find(d: &[u8], start: usize, end: usize, min_len: usize, max: usize) -> Vec<TableHit> {
    let end = end.min(d.len());
    let min_len = min_len.max(3);
    let mut combos = Vec::new();
    for &w in &[4usize, 8] {
        for &be in &[false, true] {
            for phase in (0..w).step_by(4) {
                combos.push((w, be, phase));
            }
        }
    }
    let mut all: Vec<TableHit> = Vec::new();
    std::thread::scope(|sc| {
        let hs: Vec<_> = combos
            .iter()
            .map(|&(w, be, phase)| {
                sc.spawn(move || {
                    let mut v = Vec::new();
                    if start + phase >= end {
                        return v;
                    }
                    let s = &d[start + phase..end];
                    for r in scan_combo(s, w, be, min_len) {
                        let abs = start + phase + r.first_idx * w;
                        v.extend(evaluate(d, abs, w, be, r.len, min_len));
                    }
                    v
                })
            })
            .collect();
        for h in hs {
            all.extend(h.join().unwrap_or_default());
        }
    });
    all.sort_by(|a, b| b.count.cmp(&a.count).then(a.offset.cmp(&b.offset)));
    let mut kept: Vec<TableHit> = Vec::new();
    for t in all {
        let (a, b) = (t.offset, t.offset + (t.count * t.width as usize) as u64);
        if kept.iter().all(|k| {
            let (c, e) = (k.offset, k.offset + (k.count * k.width as usize) as u64);
            b <= c || a >= e
        }) {
            kept.push(t);
            if kept.len() >= max {
                break;
            }
        }
    }
    kept.sort_by_key(|t| t.offset);
    kept
}
