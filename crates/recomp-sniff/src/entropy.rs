//! Shannon entropy per window, sparkline, run classification.
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct EntropyRun {
    pub start: u64,
    pub end: u64,
    pub class: String,
    pub mean: f32,
}

#[derive(Serialize, Clone, Debug)]
pub struct EntropyReport {
    pub window: usize,
    pub windows: usize,
    pub sparkline: String,
    pub runs: Vec<EntropyRun>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<f32>,
    pub region_start: u64,
}

pub fn shannon(buf: &[u8]) -> f32 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut h = [0u32; 256];
    for &b in buf {
        h[b as usize] += 1;
    }
    let n = buf.len() as f64;
    let mut e = 0.0f64;
    for &c in h.iter() {
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e as f32
}

/// constant (near zero), structured (text, tables, records), dense (code, textures), high (compressed or encrypted).
pub fn classify(h: f32) -> &'static str {
    if h < 0.5 {
        "constant"
    } else if h < 5.5 {
        "structured"
    } else if h < 7.2 {
        "dense"
    } else {
        "high"
    }
}

pub fn compute(d: &[u8], start: usize, end: usize, window: usize) -> EntropyReport {
    let window = window.max(16);
    let end = end.min(d.len());
    let start = start.min(end);
    let region = &d[start..end];
    let chunks: Vec<&[u8]> = region.chunks(window).collect();
    let mut values = vec![0f32; chunks.len()];
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    if chunks.len() > 256 && threads > 1 {
        let per = chunks.len().div_ceil(threads);
        std::thread::scope(|s| {
            for (vs, cs) in values.chunks_mut(per).zip(chunks.chunks(per)) {
                s.spawn(move || {
                    for (v, c) in vs.iter_mut().zip(cs) {
                        *v = shannon(c);
                    }
                });
            }
        });
    } else {
        for (v, c) in values.iter_mut().zip(&chunks) {
            *v = shannon(c);
        }
    }
    // Runs of equal class.
    let mut runs: Vec<EntropyRun> = Vec::new();
    let mut sums: Vec<(f64, usize)> = Vec::new();
    for (i, &h) in values.iter().enumerate() {
        let class = classify(h);
        let s = (start + i * window) as u64;
        let e = (start + ((i + 1) * window).min(region.len())) as u64;
        match runs.last_mut() {
            Some(r) if r.class == class => {
                r.end = e;
                let t = sums.last_mut().unwrap();
                t.0 += h as f64;
                t.1 += 1;
            }
            _ => {
                runs.push(EntropyRun {
                    start: s,
                    end: e,
                    class: class.into(),
                    mean: 0.0,
                });
                sums.push((h as f64, 1));
            }
        }
    }
    for (r, t) in runs.iter_mut().zip(&sums) {
        r.mean = (t.0 / t.1 as f64) as f32;
    }
    EntropyReport {
        window,
        windows: values.len(),
        sparkline: sparkline(&values, 100),
        runs,
        values: if values.len() <= 4096 {
            values
        } else {
            Vec::new()
        },
        region_start: start as u64,
    }
}

pub fn sparkline(values: &[f32], cols: usize) -> String {
    const RAMP: &[u8] = b"_.:-=+*#@";
    if values.is_empty() {
        return String::new();
    }
    let n = values.len().min(cols);
    let mut s = String::with_capacity(n);
    for c in 0..n {
        let a = c * values.len() / n;
        let b = ((c + 1) * values.len() / n).max(a + 1);
        let m = values[a..b].iter().sum::<f32>() / (b - a) as f32;
        let idx = ((m / 8.0) * 8.0).round().clamp(0.0, 8.0) as usize;
        s.push(RAMP[idx] as char);
    }
    s
}
