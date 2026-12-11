use serde::Serialize;
use std::collections::BTreeMap;

/// One library (import) call as seen by either side.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Call {
    /// OS or host thread id as logged; None when the log does not say (legacy boot log lines).
    pub tid: Option<u64>,
    /// Position in the file (call order across all threads).
    pub seq: u64,
    /// Call index within its thread as logged (JSONL `i`), else the position in the file.
    pub idx: u64,
    pub sym: String,
    pub args: [Option<u64>; 6],
    /// String arguments by argument index (paths, env names, formats).
    pub strs: BTreeMap<u8, String>,
    pub ret: Option<u64>,
    pub ret_str: Option<String>,
}

impl Call {
    pub fn new(sym: &str) -> Self {
        Call { sym: sym.to_string(), ..Default::default() }
    }

    /// `sym(a0, a1, "str") -> ret`, only the values this side has.
    pub fn render(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let last = self.args.iter().rposition(|a| a.is_some());
        if let Some(l) = last {
            for (i, a) in self.args.iter().enumerate().take(l + 1) {
                match (self.strs.get(&(i as u8)), a) {
                    (Some(s), _) => parts.push(format!("{s:?}")),
                    (None, Some(v)) => parts.push(format!("{v:#x}")),
                    (None, None) => parts.push("?".into()),
                }
            }
        }
        for (i, s) in &self.strs {
            if last.map_or(true, |l| (*i as usize) > l) {
                parts.push(format!("#{i}={s:?}"));
            }
        }
        let mut out = format!("{}({})", self.sym, parts.join(", "));
        match (self.ret, &self.ret_str) {
            (Some(r), Some(s)) => out += &format!(" -> {r:#x} {s:?}"),
            (Some(r), None) => out += &format!(" -> {r:#x}"),
            _ => {}
        }
        out
    }
}

/// A parsed log.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub calls: Vec<Call>,
    /// Every call has a thread id (so per-thread alignment is possible).
    pub attributed: bool,
    /// Human notes from parsing (format, calls dropped before main, ...).
    pub notes: Vec<String>,
}

impl Log {
    /// Thread ids in order of first appearance.
    pub fn threads(&self) -> Vec<u64> {
        let mut v = Vec::new();
        for c in &self.calls {
            if let Some(t) = c.tid {
                if !v.contains(&t) {
                    v.push(t);
                }
            }
        }
        v
    }
    pub fn thread_calls(&self, tid: u64) -> Vec<&Call> {
        self.calls.iter().filter(|c| c.tid == Some(tid)).collect()
    }
}
