//! Directory mode: group files by magic or header similarity.
use crate::magic::SigTable;
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Read;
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
    #[serde(skip)]
    header: [u8; 32],
}

#[derive(Serialize, Debug)]
pub struct DirReport {
    pub root: String,
    pub files: usize,
    pub groups: Vec<Group>,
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

pub fn scan(root: &Path, sigs: &SigTable) -> Result<DirReport> {
    let mut files = Vec::new();
    walk(root, &mut files);
    let mut groups: Vec<Group> = Vec::new();
    for f in &files {
        let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        let mut h = [0u8; 32];
        let mut buf = Vec::new();
        if let Ok(fh) = std::fs::File::open(f) {
            let _ = fh.take(64).read_to_end(&mut buf);
        }
        for (i, b) in buf.iter().take(32).enumerate() {
            h[i] = *b;
        }
        let hits = sigs.detect_at_start(&buf);
        let (key, magic) = if size == 0 {
            ("empty".to_string(), None)
        } else if let Some(m) = hits.first() {
            (format!("magic:{}", m.name), Some(m.name.clone()))
        } else {
            (String::new(), None)
        };
        let idx = if key.is_empty() {
            groups.iter().position(|g| g.magic.is_none() && g.key.starts_with("hdr:") && similar(&g.header, &h))
        } else {
            groups.iter().position(|g| g.key == key)
        };
        let gi = idx.unwrap_or_else(|| {
            let key = if key.is_empty() {
                format!("hdr:{}", h[..4].iter().map(|b| format!("{b:02x}")).collect::<String>())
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
                header: h,
            });
            groups.len() - 1
        });
        let g = &mut groups[gi];
        g.count += 1;
        g.total_bytes += size;
        g.min_bytes = g.min_bytes.min(size);
        g.max_bytes = g.max_bytes.max(size);
        let ext = f.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        *g.extensions.entry(ext).or_insert(0) += 1;
        if g.examples.len() < 3 {
            g.examples.push(f.strip_prefix(root).unwrap_or(f).to_string_lossy().replace('\\', "/"));
        }
    }
    groups.sort_by(|a, b| b.count.cmp(&a.count).then(b.total_bytes.cmp(&a.total_bytes)));
    Ok(DirReport { root: root.to_string_lossy().into_owned(), files: files.len(), groups })
}
