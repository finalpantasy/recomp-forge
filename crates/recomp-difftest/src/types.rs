use serde::{Deserialize, Serialize};

/// One function chosen for testing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sel {
    pub entry: u64,
    /// Basic blocks as (start, end).
    pub blocks: Vec<(u64, u64)>,
    /// 0: no calls. 1, 2: calls only functions of a lower level.
    pub level: u8,
    pub ninsn: usize,
    /// Distinct mnemonics (lowercase) in the function.
    pub mnemonics: Vec<String>,
}

impl Sel {
    pub fn start(&self) -> u64 {
        self.blocks.iter().map(|b| b.0).min().unwrap_or(self.entry)
    }
    pub fn end(&self) -> u64 {
        self.blocks.iter().map(|b| b.1).max().unwrap_or(self.entry)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Selection {
    pub tested: Vec<Sel>,
    /// Callees that are lifted into the DLL but not tested on their own.
    pub lift_only: Vec<u64>,
    /// Counts of why candidate functions were left out.
    pub excluded: Vec<(String, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Clean,
    /// Registers or memory differ.
    Mismatch,
    /// The lifted function hit an unhandled instruction or an indirect dispatch.
    Unhandled,
    /// The lifted function crashed the worker (wild access in the DLL).
    CandidateCrash,
    /// The lifted function did not finish in time.
    CandidateHang,
    /// No input ran to the end in the original code.
    Untestable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Diff {
    /// "rax", "xmm1", "mem[0x...]", "rip" ...
    pub loc: String,
    /// 1: return value, callee-saved state, memory. 2: other registers the ABI lets a callee clobber.
    pub tier: u8,
    pub expect: String,
    pub got: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Suspect {
    pub addr: u64,
    pub mnemonic: String,
    pub text: String,
    /// What was attributed: "last writer of rax" and so on.
    pub why: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuncResult {
    pub entry: u64,
    pub level: u8,
    pub ninsn: usize,
    pub status: Status,
    pub runs: u32,
    pub skipped_fault: u32,
    pub skipped_limit: u32,
    /// Inputs with a tier-1 difference / with only tier-2 differences.
    pub bad_t1: u32,
    pub bad_t2: u32,
    pub diffs: Vec<Diff>,
    pub suspect: Option<Suspect>,
    /// Seed and input index that reproduce the first mismatch.
    pub repro: Option<(u64, u32)>,
    pub note: String,
}

impl FuncResult {
    pub fn new(s: &Sel) -> Self {
        FuncResult {
            entry: s.entry,
            level: s.level,
            ninsn: s.ninsn,
            status: Status::Clean,
            runs: 0,
            skipped_fault: 0,
            skipped_limit: 0,
            bad_t1: 0,
            bad_t2: 0,
            diffs: vec![],
            suspect: None,
            repro: None,
            note: String::new(),
        }
    }
    pub fn tier(&self) -> u8 {
        if self.bad_t1 > 0 {
            1
        } else if self.bad_t2 > 0 {
            2
        } else {
            0
        }
    }
}
