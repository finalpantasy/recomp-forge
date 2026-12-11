//! Content-hashed parallel C build driver. A unit's object is cached under
//! `hash(compiler id, flags, headers, source bytes)`, so an unchanged unit is never recompiled,
//! whatever its file name or mtime.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct Opts {
    pub out_dir: PathBuf,
    pub cc: PathBuf,
    pub jobs: usize,
    pub opt: String,
    pub link: Option<PathBuf>,
    pub cflags: Vec<String>,
    pub ldflags: Vec<String>,
    pub lld: bool,
    pub extra_src: Vec<PathBuf>,
    pub includes: Vec<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub relift_cmd: Option<String>,
    /// Units whose source is at least `big_bytes` long are compiled with `-<big_opt>` instead of `-<opt>`.
    pub big_opt: Option<String>,
    pub big_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UnitTiming {
    pub name: String,
    pub hash: String,
    pub bytes: u64,
    pub cached: bool,
    pub ms: u64,
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Timings {
    pub wall_ms: u64,
    /// Sum of per-unit compile times (cpu-seconds of compiler work, wall per process).
    pub cpu_ms: u64,
    pub compile_wall_ms: u64,
    pub link_ms: u64,
    pub relift_ms: u64,
    pub relift_changed: usize,
    pub hits: usize,
    pub built: usize,
    pub failed: usize,
    pub jobs: usize,
    pub units: Vec<UnitTiming>,
}

pub const DEFAULT_LDFLAGS: &[&str] = &["-shared", "-Wl,--exclude-all-symbols"];

/// The compile flags that go into every unit's cache key.
pub fn compile_flags(o: &Opts) -> Vec<String> {
    compile_flags_for(o, o.opt.as_str())
}

pub fn compile_flags_for(o: &Opts, opt: &str) -> Vec<String> {
    let mut v = vec!["-c".into(), format!("-{opt}"), "-w".into()];
    v.extend(o.cflags.iter().cloned());
    v
}

pub fn hex(h: &blake3::Hash) -> String {
    h.to_hex().to_string()
}

/// Hash of everything but the source file that decides the object: compiler identity (path, size,
/// mtime), flags and every `.h` beside the sources and in the include dirs.
pub fn env_hash(o: &Opts, headers_dirs: &[PathBuf]) -> Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    let md = std::fs::metadata(&o.cc).with_context(|| format!("compiler {}", o.cc.display()))?;
    h.update(o.cc.to_string_lossy().as_bytes());
    h.update(&md.len().to_le_bytes());
    if let Ok(t) = md.modified() {
        if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
            h.update(&d.as_secs().to_le_bytes());
        }
    }
    for f in compile_flags_for(o, "") {
        h.update(f.as_bytes());
        h.update(&[0]);
    }
    let mut hs: Vec<PathBuf> = Vec::new();
    for d in headers_dirs {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "h") {
                    hs.push(p);
                }
            }
        }
    }
    hs.sort();
    hs.dedup();
    for p in hs {
        h.update(p.file_name().unwrap().to_string_lossy().as_bytes());
        h.update(&std::fs::read(&p)?);
    }
    Ok(h.finalize())
}

pub fn unit_hash(env: &blake3::Hash, src: &[u8]) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(env.as_bytes());
    h.update(src);
    h.finalize()
}

/// Longest first: by recorded time when known, else by file size. Stable on ties (name order).
pub fn order_longest_first(items: &mut [(String, u64, Option<u64>)]) {
    items.sort_by(|a, b| {
        let ka = a.2.map(|m| m * 1_000_000).unwrap_or(a.1);
        let kb = b.2.map(|m| m * 1_000_000).unwrap_or(b.1);
        kb.cmp(&ka).then(a.0.cmp(&b.0))
    });
}

/// Copies every file of `new` that differs from (or is missing in) `old`; returns the count.
pub fn sync_changed(new: &Path, old: &Path) -> Result<usize> {
    std::fs::create_dir_all(old)?;
    let mut n = 0;
    for e in std::fs::read_dir(new)? {
        let e = e?;
        if !e.file_type()?.is_file() {
            continue;
        }
        let dst = old.join(e.file_name());
        let a = std::fs::read(e.path())?;
        if std::fs::read(&dst).map(|b| b == a).unwrap_or(false) {
            continue;
        }
        std::fs::write(&dst, a)?;
        n += 1;
    }
    Ok(n)
}

fn is_source(p: &Path) -> bool {
    p.extension().is_some_and(|x| x == "c")
}

pub fn run(o: &Opts) -> Result<Timings> {
    let t0 = Instant::now();
    let mut t = Timings { jobs: o.jobs, ..Default::default() };
    if let Some(cmd) = &o.relift_cmd {
        let r0 = Instant::now();
        let tmp = o.out_dir.with_file_name(format!(
            "{}.relift",
            o.out_dir.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;
        let line = cmd.replace("{out}", &tmp.to_string_lossy());
        let mut parts = line.split_whitespace();
        let exe = parts.next().context("empty --lift-cmd")?;
        let st = Command::new(exe).args(parts).status().with_context(|| format!("run {exe}"))?;
        if !st.success() {
            bail!("lifter failed: {st}");
        }
        t.relift_changed = sync_changed(&tmp, &o.out_dir)?;
        let _ = std::fs::remove_dir_all(&tmp);
        t.relift_ms = r0.elapsed().as_millis() as u64;
    }
    let cache = o.cache_dir.clone().unwrap_or_else(|| o.out_dir.join(".rbcache"));
    std::fs::create_dir_all(&cache)?;
    let mut srcs: Vec<PathBuf> = std::fs::read_dir(&o.out_dir)
        .with_context(|| format!("reading {}", o.out_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_source(p))
        .collect();
    srcs.extend(o.extra_src.iter().cloned());
    srcs.sort();
    if srcs.is_empty() {
        bail!("no .c files in {}", o.out_dir.display());
    }
    let mut hdr_dirs = vec![o.out_dir.clone()];
    hdr_dirs.extend(o.includes.iter().cloned());
    for e in &o.extra_src {
        if let Some(d) = e.parent() {
            hdr_dirs.push(d.to_path_buf());
        }
    }
    let env = env_hash(o, &hdr_dirs)?;

    // Previous per-unit times (by source name) for scheduling.
    let times_path = cache.join("times.json");
    let prev: BTreeMap<String, u64> = std::fs::read(&times_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    struct Job {
        name: String,
        src: PathBuf,
        hash: String,
        obj: PathBuf,
        bytes: u64,
        opt: String,
    }
    let mut jobs: Vec<Job> = Vec::new();
    for p in &srcs {
        let bytes = std::fs::read(p)?;
        let opt = match &o.big_opt {
            Some(b) if bytes.len() as u64 >= o.big_bytes => b.clone(),
            _ => o.opt.clone(),
        };
        let mut keyed = opt.clone().into_bytes();
        keyed.push(0);
        keyed.extend_from_slice(&bytes);
        let hash = hex(&unit_hash(&env, &keyed));
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        jobs.push(Job { obj: cache.join(format!("{hash}.o")), name, src: p.clone(), hash, bytes: bytes.len() as u64, opt });
    }
    let mut results: Vec<UnitTiming> = Vec::new();
    let mut todo: Vec<(String, u64, Option<u64>)> = Vec::new();
    for j in &jobs {
        if j.obj.exists() {
            results.push(UnitTiming { name: j.name.clone(), hash: j.hash.clone(), bytes: j.bytes, cached: true, ms: 0, ok: true });
        } else {
            todo.push((j.name.clone(), j.bytes, prev.get(&j.name).copied()));
        }
    }
    order_longest_first(&mut todo);
    eprintln!("{} cached, {} to compile; first: {:?}", results.len(), todo.len(), todo.iter().take(3).map(|x| x.0.as_str()).collect::<Vec<_>>());
    let by_name: BTreeMap<&str, &Job> = jobs.iter().map(|j| (j.name.as_str(), j)).collect();
    let next = AtomicUsize::new(0);
    let out = Mutex::new(Vec::<UnitTiming>::new());
    let c0 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..o.jobs.max(1).min(todo.len().max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(item) = todo.get(i) else { break };
                let j = by_name[item.0.as_str()];
                let tmp = j.obj.with_extension(format!("o.tmp{i}"));
                let s0 = Instant::now();
                let mut cmd = Command::new(&o.cc);
                cmd.args(compile_flags_for(o, &j.opt)).arg("-I").arg(&o.out_dir);
                for d in &o.includes {
                    cmd.arg("-I").arg(d);
                }
                if let Some(d) = j.src.parent() {
                    cmd.arg("-I").arg(d);
                }
                let res = cmd.arg(&j.src).arg("-o").arg(&tmp).output();
                let ms = s0.elapsed().as_millis() as u64;
                let ok = match res {
                    Ok(r) if r.status.success() => std::fs::rename(&tmp, &j.obj).is_ok(),
                    Ok(r) => {
                        eprintln!("FAIL {}:\n{}", j.name, String::from_utf8_lossy(&r.stderr).lines().take(20).collect::<Vec<_>>().join("\n"));
                        false
                    }
                    Err(e) => {
                        eprintln!("FAIL {}: {e}", j.name);
                        false
                    }
                };
                let _ = std::fs::remove_file(&tmp);
                if ms > 20_000 {
                    eprintln!("slow unit {} {} ms ({} bytes)", j.name, ms, j.bytes);
                }
                out.lock().unwrap().push(UnitTiming { name: j.name.clone(), hash: j.hash.clone(), bytes: j.bytes, cached: false, ms, ok });
            });
        }
    });
    t.compile_wall_ms = c0.elapsed().as_millis() as u64;
    results.extend(out.into_inner().unwrap());
    results.sort_by(|a, b| a.name.cmp(&b.name));
    t.hits = results.iter().filter(|r| r.cached).count();
    t.built = results.iter().filter(|r| !r.cached && r.ok).count();
    t.failed = results.iter().filter(|r| !r.ok).count();
    t.cpu_ms = results.iter().map(|r| r.ms).sum();
    let mut newprev = prev;
    for r in &results {
        if !r.cached {
            newprev.insert(r.name.clone(), r.ms);
        }
    }
    std::fs::write(&times_path, serde_json::to_vec(&newprev)?)?;

    if let (Some(dll), 0) = (&o.link, t.failed) {
        let l0 = Instant::now();
        let mut cmd = Command::new(&o.cc);
        if o.ldflags.is_empty() {
            cmd.args(DEFAULT_LDFLAGS);
        } else {
            cmd.args(&o.ldflags);
        }
        if o.lld {
            cmd.arg("-fuse-ld=lld");
        }
        cmd.arg("-o").arg(dll);
        // Hundreds of object paths overflow the Windows command line: pass them in a response file.
        let mut rsp = String::new();
        for r in &results {
            rsp.push_str(&format!("\"{}\"\n", cache.join(format!("{}.o", r.hash)).to_string_lossy().replace('\\', "/")));
        }
        let rsp_path = cache.join("link.rsp");
        std::fs::write(&rsp_path, rsp)?;
        cmd.arg(format!("@{}", rsp_path.display()));
        let r = cmd.output().context("link")?;
        if !r.status.success() {
            bail!("link failed:\n{}", String::from_utf8_lossy(&r.stderr).lines().take(30).collect::<Vec<_>>().join("\n"));
        }
        t.link_ms = l0.elapsed().as_millis() as u64;
    }
    t.units = results;
    t.wall_ms = t0.elapsed().as_millis() as u64;
    Ok(t)
}
