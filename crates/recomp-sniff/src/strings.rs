//! String runs: ASCII, UTF-16LE, UTF-8 (with multibyte), Shift-JIS (with double-byte).
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct StringHit {
    pub offset: u64,
    pub len: usize,
    pub enc: &'static str,
    pub text: String,
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

fn utf8_multi_len(d: &[u8], i: usize) -> Option<usize> {
    let n = match d[i] {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    if i + n > d.len() {
        return None;
    }
    let s = std::str::from_utf8(&d[i..i + n]).ok()?;
    let c = s.chars().next()?;
    if c.is_control() {
        return None;
    }
    Some(n)
}

fn sjis_len(d: &[u8], i: usize) -> Option<(usize, bool)> {
    let b = d[i];
    if printable(b) {
        return Some((1, false));
    }
    if (0xA1..=0xDF).contains(&b) {
        return Some((1, false));
    }
    if (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b) {
        let t = *d.get(i + 1)?;
        if (0x40..=0x7E).contains(&t) || (0x80..=0xFC).contains(&t) {
            return Some((2, true));
        }
    }
    None
}

/// Scan `ranges` (absolute `[start,end)` pairs). Stops each encoding after `max` hits.
pub fn find(
    d: &[u8],
    ranges: &[(usize, usize)],
    min_len: usize,
    max: usize,
) -> (Vec<StringHit>, bool) {
    let min_len = min_len.max(2);
    let mut out: Vec<StringHit> = Vec::new();
    let mut truncated = false;
    for &(rs, re) in ranges {
        let re = re.min(d.len());
        // ASCII
        let mut i = rs;
        let mut n_ascii = 0;
        while i < re && n_ascii < max {
            if printable(d[i]) {
                let s = i;
                while i < re && printable(d[i]) {
                    i += 1;
                }
                if i - s >= min_len {
                    out.push(StringHit {
                        offset: s as u64,
                        len: i - s,
                        enc: "ascii",
                        text: String::from_utf8_lossy(&d[s..i]).into_owned(),
                    });
                    n_ascii += 1;
                }
            } else {
                i += 1;
            }
        }
        truncated |= n_ascii >= max;
        // UTF-16LE (ASCII-range code units)
        let mut i = rs;
        let mut n = 0;
        while i + 1 < re && n < max {
            if printable(d[i]) && d[i + 1] == 0 {
                let s = i;
                let mut text = String::new();
                while i + 1 < re && printable(d[i]) && d[i + 1] == 0 {
                    text.push(d[i] as char);
                    i += 2;
                }
                if text.len() >= min_len {
                    out.push(StringHit {
                        offset: s as u64,
                        len: i - s,
                        enc: "utf16le",
                        text,
                    });
                    n += 1;
                }
            } else {
                i += 1;
            }
        }
        truncated |= n >= max;
        // UTF-8 with at least one multibyte char
        let mut i = rs;
        let mut n = 0;
        let mut utf8_spans: Vec<(usize, usize)> = Vec::new();
        while i < re && n < max {
            let s = i;
            let (mut chars, mut multi) = (0usize, 0usize);
            while i < re {
                if printable(d[i]) {
                    i += 1;
                } else if let Some(l) = utf8_multi_len(d, i) {
                    i += l;
                    multi += 1;
                } else {
                    break;
                }
                chars += 1;
            }
            if multi > 0 && chars >= min_len {
                out.push(StringHit {
                    offset: s as u64,
                    len: i - s,
                    enc: "utf8",
                    text: String::from_utf8_lossy(&d[s..i]).into_owned(),
                });
                utf8_spans.push((s, i));
                n += 1;
            }
            if i == s {
                i += 1;
            }
        }
        // Shift-JIS with at least two double-byte chars
        let mut i = rs;
        let mut n = 0;
        while i < re && n < max {
            let s = i;
            let (mut chars, mut dbl) = (0usize, 0usize);
            while i < re {
                match sjis_len(d, i) {
                    Some((l, is2)) => {
                        i += l;
                        chars += 1;
                        dbl += is2 as usize;
                    }
                    None => break,
                }
            }
            if dbl >= 2 && chars >= min_len && !utf8_spans.iter().any(|&(a, b)| s < b && i > a) {
                let (t, _, bad) = encoding_rs::SHIFT_JIS.decode(&d[s..i]);
                if !bad {
                    out.push(StringHit {
                        offset: s as u64,
                        len: i - s,
                        enc: "sjis",
                        text: t.into_owned(),
                    });
                    n += 1;
                }
            }
            if i == s {
                i += 1;
            }
        }
    }
    out.sort_by_key(|h| h.offset);
    if out.len() > max {
        out.truncate(max);
        truncated = true;
    }
    (out, truncated)
}
