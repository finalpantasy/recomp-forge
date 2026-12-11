//! Directory mode: group files by magic or header similarity.
use crate::magic::SigTable;
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Serialize, Clone, Debug)]
pub struct Group {
    pub key: String,
    pub magic: Option<String>,
    pub count: usize,
    pub total_bytes: u64,
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub extensions: BTreeMap<String, usize>,
    pub examples: Vec<String>,
    pub entropy_bytes: BTreeMap<String, u64>,
    #[serde(skip)]
    header: [u8; 32],
}

#[derive(Serialize, Default, Clone, Debug)]
pub struct ExtStat {
    pub files: usize,
    pub bytes: u64,
}

#[derive(Serialize, Debug)]
pub struct DirReport {
    pub root: String,
    pub files: usize,
    pub bytes: u64,
    pub seconds: f64,
    pub mb_per_s: f64,
    pub entropy_buckets: BTreeMap<String, u64>,
    pub by_extension: BTreeMap<String, ExtStat>,
    /// All groups by total bytes; magic: groups are recognized, hdr: groups are not.
    pub groups: Vec<Group>,
    /// Unrecognized groups ranked by total bytes, examples[0] is the sample file.
    pub unrecognized: Vec<Group>,
}

fn similar(a: &[u8; 32], b: &[u8; 32]) -> bool {
    if a[..4] == b[..4] && a[..4] != [0; 4] {
        return true;
    }
    let m = (0..32).filter(|&i| a[i] == b[i] && a[i] != 0).count();
    m >= 6
}

fn walk(p: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(p) {
        let mut es: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        es.sort();
        for e in es {
            if e.is_dir() {
                walk(&e, out);
            } else if e.is_file() {
                out.push(e);
            }
        }
    }
}

struct FileInfo {
    path: std::path::PathBuf,
    size: u64,
    header: [u8; 32],
    magic: Option<String>,
    ext: String,
    /// bytes per entropy class: constant, structured, dense, high
    ent: [u64; 4],
}

const CLASSES: [&str; 4] = ["constant", "structured", "dense", "high"];
const WINDOW: usize = 4096;

fn class_index(h: f32) -> usize {
    CLASSES
        .iter()
        .position(|c| *c == crate::entropy::classify(h))
        .unwrap_or(0)
}

fn inspect(f: &Path, sigs: &SigTable) -> FileInfo {
    let ext = f
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mut info = FileInfo {
        path: f.to_path_buf(),
        size: 0,
        header: [0; 32],
        magic: None,
        ext,
        ent: [0; 4],
    };
    let Ok(fh) = std::fs::File::open(f) else {
        return info;
    };
    let size = fh.metadata().map(|m| m.len()).unwrap_or(0);
    info.size = size;
    if size == 0 {
        return info;
    }
    // SAFETY: read-only map; a file truncated underneath us is outside this tool's contract.
    let Ok(map) = (unsafe { memmap2::Mmap::map(&fh) }) else {
        return info;
    };
    let d: &[u8] = &map;
    let n = d.len().min(32);
    info.header[..n].copy_from_slice(&d[..n]);
    info.magic = sigs
        .detect_at_start(&d[..d.len().min(1 << 16)])
        .first()
        .map(|m| m.name.clone());
    for w in d.chunks(WINDOW) {
        info.ent[class_index(crate::entropy::shannon(w))] += w.len() as u64;
    }
    info
}

pub fn scan(root: &Path, sigs: &SigTable) -> Result<DirReport> {
    let t0 = std::time::Instant::now();
    let mut files = Vec::new();
    walk(root, &mut files);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let nthreads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(16);
    let mut infos: Vec<FileInfo> = Vec::with_capacity(files.len());
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..nthreads)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(f) = files.get(i) else { break };
                        out.push((i, inspect(f, sigs)));
                    }
                    out
                })
            })
            .collect();
        let mut all: Vec<(usize, FileInfo)> = hs
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect();
        all.sort_by_key(|(i, _)| *i);
        infos.extend(all.into_iter().map(|(_, f)| f));
    });

    let mut groups: Vec<Group> = Vec::new();
    let mut by_ext: BTreeMap<String, ExtStat> = BTreeMap::new();
    let mut buckets = [0u64; 4];
    let mut total = 0u64;
    for fi in &infos {
        let (size, h) = (fi.size, fi.header);
        total += size;
        for k in 0..4 {
            buckets[k] += fi.ent[k];
        }
        let e = by_ext.entry(fi.ext.clone()).or_default();
        e.files += 1;
        e.bytes += size;
        let (key, magic) = if size == 0 {
            ("empty".to_string(), None)
        } else if let Some(m) = &fi.magic {
            (format!("magic:{m}"), Some(m.clone()))
        } else {
            (String::new(), None)
        };
        let idx = if key.is_empty() {
            groups.iter().position(|g| {
                g.magic.is_none() && g.key.starts_with("hdr:") && similar(&g.header, &h)
            })
        } else {
            groups.iter().position(|g| g.key == key)
        };
        let gi = idx.unwrap_or_else(|| {
            let key = if key.is_empty() {
                format!(
                    "hdr:{}",
                    h[..4]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                )
            } else {
                key
            };
            groups.push(Group {
                key,
                magic,
                count: 0,
                total_bytes: 0,
                min_bytes: u64::MAX,
                max_bytes: 0,
                extensions: BTreeMap::new(),
                examples: Vec::new(),
                entropy_bytes: BTreeMap::new(),
                header: h,
            });
            groups.len() - 1
        });
        let g = &mut groups[gi];
        g.count += 1;
        g.total_bytes += size;
        g.min_bytes = g.min_bytes.min(size);
        g.max_bytes = g.max_bytes.max(size);
        *g.extensions.entry(fi.ext.clone()).or_insert(0) += 1;
        for k in 0..4 {
            *g.entropy_bytes.entry(CLASSES[k].to_string()).or_insert(0) += fi.ent[k];
        }
        if g.examples.len() < 3 {
            g.examples.push(
                fi.path
                    .strip_prefix(root)
                    .unwrap_or(&fi.path)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    groups.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then(b.count.cmp(&a.count))
    });
    let unrecognized: Vec<Group> = groups
        .iter()
        .filter(|g| g.magic.is_none() && g.key.starts_with("hdr:"))
        .cloned()
        .collect();
    let secs = t0.elapsed().as_secs_f64();
    Ok(DirReport {
        root: root.to_string_lossy().into_owned(),
        files: infos.len(),
        bytes: total,
        seconds: secs,
        mb_per_s: total as f64 / 1e6 / secs.max(1e-9),
        entropy_buckets: CLASSES
            .iter()
            .zip(buckets)
            .map(|(c, b)| (c.to_string(), b))
            .collect(),
        by_extension: by_ext,
        groups,
        unrecognized,
    })
}
