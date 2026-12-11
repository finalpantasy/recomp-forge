//! Lifted C reader: map a position inside a lifted function back to a guest instruction.
use anyhow::{bail, Context, Result};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct CInsn {
    pub addr: u64,
    pub text: String,
    /// C lines emitted for this guest instruction
    pub lines: usize,
    pub loads: usize,
    pub stores: usize,
}

fn marker(line: &str) -> Option<(u64, String)> {
    let t = line.trim();
    let t = t.strip_prefix("/*")?.strip_suffix("*/")?.trim();
    let (a, rest) = t.split_once(':')?;
    if a.is_empty() || !a.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((u64::from_str_radix(a, 16).ok()?, rest.trim().to_string()))
}

pub fn parse_function(src: &str, fn_name: &str) -> Result<Vec<CInsn>> {
    let head = format!("void {fn_name}(");
    let mut it = src.lines().skip_while(|l| !(l.starts_with(&head) && l.trim_end().ends_with('{')));
    if it.next().is_none() {
        bail!("{fn_name} not found in lifted C");
    }
    let mut out: Vec<CInsn> = Vec::new();
    for l in it {
        if l == "}" {
            break;
        }
        if let Some((addr, text)) = marker(l) {
            out.push(CInsn { addr, text, lines: 0, loads: 0, stores: 0 });
            continue;
        }
        if let Some(c) = out.last_mut() {
            c.lines += 1;
            c.loads += l.matches("rf_ld").count();
            c.stores += l.matches("rf_st").count();
        }
    }
    Ok(out)
}

pub fn load_function(c_dir: &Path, unit_stem: &str, fn_name: &str) -> Result<Vec<CInsn>> {
    let p = c_dir.join(format!("{unit_stem}.c"));
    let src = std::fs::read_to_string(&p).with_context(|| p.display().to_string())?;
    parse_function(&src, fn_name)
}

/// Pick the guest instruction a host offset most likely belongs to. The host code of a lifted
/// function is roughly proportional to the C lines emitted, so scale the offset by the function's
/// host size, then prefer instructions that touch memory the way the fault did (access 0 = read,
/// 1 = write). An estimate, not a proof: the loader log carries no guest rip.
pub fn estimate(insns: &[CInsn], off: u64, host_size: u64, access: Option<u64>) -> Option<usize> {
    let total: usize = insns.iter().map(|i| i.lines.max(1)).sum();
    if total == 0 || host_size == 0 {
        return None;
    }
    let target = (off.min(host_size - 1) as f64 / host_size as f64) * total as f64;
    let mut cum = 0usize;
    let mut mids = Vec::with_capacity(insns.len());
    for i in insns {
        let l = i.lines.max(1);
        mids.push(cum as f64 + l as f64 / 2.0);
        cum += l;
    }
    let want = |i: &CInsn| match access {
        Some(0) => i.loads > 0,
        Some(1) => i.stores > 0,
        _ => i.loads + i.stores > 0,
    };
    let best = |pred: &dyn Fn(&CInsn) -> bool| {
        insns
            .iter()
            .enumerate()
            .filter(|(_, i)| pred(i))
            .min_by(|a, b| (mids[a.0] - target).abs().partial_cmp(&(mids[b.0] - target).abs()).unwrap())
            .map(|x| x.0)
    };
    best(&want).or_else(|| best(&|_| true))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "#include x\nvoid f_100(GuestRegsX64 *r, GuestMem *m) {\n/* L_100 */\n  {\n    /* 100: push rbp */\n    a;\n    rf_st64(m, t2, t0);\n    /* 101: mov rax, [rbx+8] */\n    b;\n    uint64_t v = rf_ld64(m, x);\n    c;\n    /* 105: ret */\n    d;\n  }\n}\nvoid f_200(GuestRegsX64 *r, GuestMem *m) {\n}\n";

    #[test]
    fn parses_markers_and_counts() {
        let v = parse_function(SRC, "f_100").unwrap();
        assert_eq!(v.iter().map(|i| i.addr).collect::<Vec<_>>(), vec![0x100, 0x101, 0x105]);
        assert_eq!((v[0].stores, v[1].loads), (1, 1));
        assert_eq!(v[1].lines, 3);
        assert!(parse_function(SRC, "f_999").is_err());
    }

    #[test]
    fn estimate_prefers_matching_access() {
        let v = parse_function(SRC, "f_100").unwrap();
        assert_eq!(estimate(&v, 90, 100, Some(0)), Some(1));
        assert_eq!(estimate(&v, 90, 100, Some(1)), Some(0));
    }
}

/// Find which `unit_*.c` defines `fn_name` by scanning every unit (8 threads). Used when the link
/// map's unit does not define it, i.e. the C was regenerated after the DLL was linked.
pub fn find_unit(c_dir: &Path, fn_name: &str) -> Option<String> {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(c_dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "c") && p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("unit_")))
        .collect();
    files.sort();
    let needle = format!("\nvoid {fn_name}(");
    let found = std::sync::Mutex::new(None::<String>);
    let n = 8usize;
    std::thread::scope(|s| {
        for t in 0..n {
            let files = &files;
            let found = &found;
            let needle = &needle;
            s.spawn(move || {
                for p in files.iter().skip(t).step_by(n) {
                    if found.lock().unwrap().is_some() {
                        return;
                    }
                    let Ok(b) = std::fs::read(p) else { continue };
                    let hit = match std::str::from_utf8(&b) {
                        Ok(s) => s.contains(needle.as_str()),
                        Err(_) => String::from_utf8_lossy(&b).contains(needle.as_str()),
                    };
                    if hit {
                        *found.lock().unwrap() = p.file_stem().map(|s| s.to_string_lossy().into_owned());
                        return;
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}
