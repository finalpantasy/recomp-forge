//! REA -> Program. REA's `function` command reports basic blocks (`start`, `end`, `successors`)
//! and the disassembly of the function. Successor lists carry no edge kinds, so kinds are
//! recovered from the last instruction of each block (the text of REA's `assembly` lines).
//!
//! Known limits: REA lists jump-table successors sorted by address and without duplicates, so
//! table order and repeated cases are lost; the table address and the no-return flag are not
//! reported. `recomp-cfg` should check the result.

use anyhow::{anyhow, bail, Context, Result};
use object::read::Object;
use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function, JumpTable, Program};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// One analyzed procedure from `rea list-procedures` that has code in the image.
#[derive(Debug, Clone)]
pub struct Procedure {
    pub entry: Addr,
    pub name: Option<String>,
}

pub fn parse_addr(s: &str) -> Option<Addr> {
    let s = s.trim().trim_end_matches(',');
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(h, 16).ok().map(Addr)
}

/// Read the procedure list out of `rea list-procedures --json` output (or a reduced copy with
/// the same `normalized_result` or `procedures` array).
pub fn parse_procedures(v: &Value) -> Result<Vec<Procedure>> {
    let arr = v
        .get("normalized_result")
        .or_else(|| v.get("procedures"))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("no normalized_result array in list-procedures output"))?;
    let mut out = Vec::new();
    for p in arr {
        if p.pointer("/procedure/external").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(entry) = p.get("address").and_then(Value::as_str).and_then(parse_addr) else { continue };
        let name = p.get("value").and_then(Value::as_str).filter(|n| !n.starts_with("FUN_")).map(str::to_string);
        out.push(Procedure { entry, name });
    }
    out.sort_by_key(|p| p.entry);
    Ok(out)
}

/// Find the object that holds `basic_blocks` anywhere inside a function evidence document.
fn find_blocks(v: &Value) -> Option<&Value> {
    match v {
        Value::Object(m) => {
            if m.contains_key("basic_blocks") {
                return Some(v);
            }
            m.values().find_map(find_blocks)
        }
        Value::Array(a) => a.iter().find_map(find_blocks),
        _ => None,
    }
}

struct Insn {
    addr: Addr,
    mnemonic: String,
    operand: String,
}

fn parse_asm(lines: &[Value]) -> Vec<Insn> {
    let mut v: Vec<Insn> = lines
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|l| {
            let (a, rest) = l.split_once(':')?;
            let addr = parse_addr(a)?;
            let rest = rest.trim();
            let (m, o) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            Some(Insn { addr, mnemonic: m.to_ascii_lowercase(), operand: o.trim().to_string() })
        })
        .collect();
    v.sort_by_key(|i| i.addr);
    v
}

fn edge(kind: EdgeKind, target: Option<Addr>) -> Edge {
    Edge { kind, target }
}

/// Convert one function's evidence (`rea function ... --evidence_output` content, or a reduced
/// object with `basic_blocks` and `assembly`) into a [`Function`]. `entries` is the set of all
/// function entries, used to tell tail calls from plain jumps.
pub fn convert_function(entry: Addr, name: Option<String>, evidence: &Value, entries: &BTreeSet<Addr>) -> Result<Function> {
    let obj = find_blocks(evidence).ok_or_else(|| anyhow!("no basic_blocks in evidence for {entry}"))?;
    let bbs = obj["basic_blocks"].as_array().ok_or_else(|| anyhow!("basic_blocks is not an array"))?;
    let asm = parse_asm(obj.get("assembly").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]));
    let ranges: Vec<(Addr, Addr)> = bbs
        .iter()
        .filter_map(|b| Some((parse_addr(b["start"].as_str()?)?, parse_addr(b["end"].as_str()?)?)))
        .collect();
    let in_fn = |a: Addr| a != entry && ranges.iter().any(|(s, e)| a >= *s && a < *e);
    let mut f = Function { entry, name, blocks: vec![], jump_tables: vec![], no_return: false };
    for b in bbs {
        let (Some(start), Some(end)) = (b["start"].as_str().and_then(parse_addr), b["end"].as_str().and_then(parse_addr)) else {
            bail!("bad block in function {entry}");
        };
        let succ: Vec<Addr> = b["successors"].as_array().map(|a| a.iter().filter_map(Value::as_str).filter_map(parse_addr).collect()).unwrap_or_default();
        let insns: Vec<&Insn> = asm.iter().filter(|i| i.addr >= start && i.addr < end).collect();
        let mut edges = Vec::new();
        for (idx, i) in insns.iter().enumerate() {
            let is_last = idx + 1 == insns.len();
            let tgt = parse_addr(&i.operand);
            match i.mnemonic.as_str() {
                "call" => {
                    edges.push(match tgt {
                        Some(t) => edge(EdgeKind::Call, Some(t)),
                        None => edge(EdgeKind::IndirectCall, None),
                    });
                    if is_last && !succ.is_empty() {
                        edges.push(edge(EdgeKind::Fallthrough, Some(end)));
                    }
                }
                _ if !is_last => {}
                "ret" | "retn" | "retf" | "iret" | "iretq" => edges.push(edge(EdgeKind::Return, None)),
                "jmp" => match tgt {
                    Some(t) => {
                        let tail = !in_fn(t) && entries.contains(&t);
                        edges.push(edge(if tail { EdgeKind::TailCall } else { EdgeKind::Jump }, Some(t)));
                    }
                    None if succ.len() > 1 || (succ.len() == 1 && succ[0] != end) => {
                        for t in &succ {
                            edges.push(edge(EdgeKind::JumpTable, Some(*t)));
                        }
                        f.jump_tables.push(JumpTable { jump: i.addr, table: None, targets: succ.clone() });
                    }
                    None => edges.push(edge(EdgeKind::IndirectJump, None)),
                },
                m if m.starts_with('j') || m.starts_with("loop") => {
                    if let Some(t) = tgt {
                        edges.push(edge(EdgeKind::CondTaken, Some(t)));
                        edges.push(edge(EdgeKind::CondFallthrough, Some(end)));
                    }
                }
                _ => {
                    if succ.contains(&end) {
                        edges.push(edge(EdgeKind::Fallthrough, Some(end)));
                    }
                }
            }
        }
        if insns.is_empty() {
            for t in &succ {
                edges.push(edge(EdgeKind::Fallthrough, Some(*t)));
            }
        }
        f.blocks.push(Block { start, end, edges });
    }
    f.blocks.sort_by_key(|b| b.start);
    Ok(f)
}

/// Build a Program from already-fetched REA data.
pub fn convert(arch: Arch, image_base: Addr, procedures: &[Procedure], evidence: &[(Addr, Value)]) -> Result<Program> {
    let entries: BTreeSet<Addr> = procedures.iter().map(|p| p.entry).collect();
    let mut p = Program::new(arch, image_base, "rea-import (recomp-export)");
    for (entry, ev) in evidence {
        let name = procedures.iter().find(|x| x.entry == *entry).and_then(|x| x.name.clone());
        p.functions.push(convert_function(*entry, name, ev, &entries)?);
    }
    p.sort();
    Ok(p)
}

/// Architecture and image base of the binary, read with the `object` crate.
pub fn binary_info(path: &Path) -> Result<(Arch, Addr)> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let f = object::File::parse(&*data).context("parsing binary")?;
    let arch = match f.architecture() {
        object::Architecture::X86_64 => Arch::X86_64,
        object::Architecture::I386 => Arch::X86,
        object::Architecture::Aarch64 => Arch::Aarch64,
        a => bail!("unsupported architecture {a:?}"),
    };
    Ok((arch, Addr(f.relative_address_base())))
}

fn run_rea(rea: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new(rea).args(args).output().with_context(|| format!("running {rea}"))?;
    if !out.status.success() {
        bail!("{rea} {} failed: {}", args.first().unwrap_or(&""), String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or(""));
    }
    Ok(out.stdout)
}

/// Run REA on `binary`: one `list-procedures` call, then one `function` call per procedure
/// (about 15 s each with the Ghidra provider; `jobs` run in parallel).
pub fn import(rea: &str, binary: &Path, jobs: usize) -> Result<Program> {
    let (arch, base) = binary_info(binary)?;
    let bin = binary.to_str().ok_or_else(|| anyhow!("binary path is not UTF-8"))?;
    let procs_json: Value = serde_json::from_slice(&run_rea(rea, &["list-procedures", bin, "--json"])?).context("list-procedures output is not JSON")?;
    let procs = parse_procedures(&procs_json)?;
    let tmp = std::env::temp_dir().join(format!("recomp-export-rea-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(Vec::<(Addr, Value)>::new());
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(p) = procs.get(i) else { break };
                let out = tmp.join(format!("{:x}.json", p.entry.get()));
                let addr = format!("{:#x}", p.entry.get());
                let r = run_rea(rea, &["function", bin, &addr, "--json", "--evidence_output", out.to_str().unwrap()])
                    .and_then(|_| Ok(serde_json::from_slice::<Value>(&std::fs::read(&out)?)?));
                match r {
                    Ok(v) => results.lock().unwrap().push((p.entry, v)),
                    Err(e) => eprintln!("warning: function {addr}: {e:#}"),
                }
            });
        }
    });
    let _ = std::fs::remove_dir_all(&tmp);
    convert(arch, base, &procs, &results.into_inner().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reduced REA output for the tiny test binary (see tests/fixtures/tiny.c).
    pub fn fixture() -> Program {
        let v: Value = serde_json::from_str(include_str!("../tests/fixtures/tiny_rea.json")).unwrap();
        let procs = parse_procedures(&v).unwrap();
        let ev: Vec<(Addr, Value)> = v["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (parse_addr(f["procedure"]["address"].as_str().unwrap()).unwrap(), f.clone()))
            .collect();
        convert(Arch::X86_64, Addr(0x140000000), &procs, &ev).unwrap()
    }

    #[test]
    fn converts_tiny_binary() {
        let p = fixture();
        assert_eq!(p.functions.len(), 15);
        let sw = p.function(Addr(0x140001020)).unwrap();
        assert_eq!(sw.name.as_deref(), Some("sw"));
        assert_eq!(sw.jump_tables.len(), 1);
        assert_eq!(sw.jump_tables[0].jump, Addr(0x140001039));
        assert_eq!(sw.jump_tables[0].targets.len(), 7);
        assert!(sw.block_at(Addr(0x140001020)).unwrap().edges.iter().any(|e| e.kind == EdgeKind::CondTaken));
        let main = p.function(Addr(0x140001100)).unwrap();
        let kinds: Vec<EdgeKind> = main.blocks[0].edges.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![EdgeKind::Call, EdgeKind::Call, EdgeKind::Return]);
        assert_eq!(Program::from_json(&p.to_json()).unwrap(), p);
    }

    #[test]
    fn agrees_with_ghidra_on_the_switch() {
        let rea = fixture();
        let gh = Program::from_json(include_str!("../tests/fixtures/tiny_ghidra.json")).unwrap();
        let d = crate::diff::diff(&gh, &rea);
        // Same jump table cases (REA sorts them), no missing cases either way.
        assert_eq!(d.summary.missing_cases, 0, "{}", d.human());
        assert!(d.only_in_a.iter().all(|a| gh.function(*a).is_some()));
    }
}
