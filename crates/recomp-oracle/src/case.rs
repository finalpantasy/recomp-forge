//! Case description (TOML) and the resolved, validated `Case`.

use crate::abi::{GuestRegs, GuestRegsA64, GuestRegsX64};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_CODE_BASE: u64 = 0x10000;
pub const DEFAULT_DATA: (u64, u64) = (0x20_0000, 0x1_0000);
pub const DEFAULT_STACK: (u64, u64) = (0x21_0000, 0x1_0000);
/// Return address pushed (x86-64) or placed in lr (AArch64).
pub const SENTINEL: u64 = 0x22_0000;
pub const SENTINEL_SIZE: u64 = 0x1000;
/// Largest host buffer the candidate memory window may use.
pub const MAX_SPAN: u64 = 256 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    Aarch64,
    #[serde(rename = "x86_64")]
    X86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Abi {
    Aapcs64,
    Sysv64,
    Win64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CodeSpec {
    /// Hex bytes of the function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    /// Image path (ELF/PE via `object`, otherwise a flat file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Function address in the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<u64>,
    /// Flat image load address (flat files only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base: Option<u64>,
    /// Bytes to copy from the function address (image case), default 4096.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u64>,
    /// Where the code is mapped, default 0x10000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegionSpec {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    #[serde(default = "default_perms")]
    pub perms: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<u8>,
}
fn default_perms() -> String {
    "rw".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ArgSpecRaw {
    Int {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<i64>,
    },
    Buf {
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        addr: Option<u64>,
        /// Fixed contents (hex); random when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<String>,
        /// `f32` or `f64`: random contents are floats of that width, specials included (NaN,
        /// infinities, denormals, negative zero).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        floats: Option<String>,
    },
    /// AArch64 only: passed in v0-v7 (AAPCS64), low 32 (`double = false`) or 64 bits.
    /// `min < max` mixes values from that range with specials; `bits` fixes the value.
    Float {
        #[serde(default)]
        min: f64,
        #[serde(default)]
        max: f64,
        #[serde(default)]
        double: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bits: Option<u64>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompareSpec {
    /// Number of return registers compared (x0.. / rax, rdx).
    #[serde(default = "one")]
    pub ret: usize,
    #[serde(default = "yes")]
    pub callee_saved: bool,
    #[serde(default)]
    pub flags: bool,
    /// Final pc / rip must equal the sentinel.
    #[serde(default = "yes")]
    pub pc: bool,
    /// Number of vector registers compared, all 128 bits: v0.. (aarch64) or xmm0.. (x86-64).
    #[serde(default)]
    pub vret: usize,
    /// Names of memory regions to compare.
    #[serde(default)]
    pub regions: Vec<String>,
}
fn one() -> usize {
    1
}
fn yes() -> bool {
    true
}
impl Default for CompareSpec {
    fn default() -> Self {
        CompareSpec { ret: 1, callee_saved: true, flags: false, pc: true, vret: 0, regions: vec![] }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub arch: Arch,
    pub abi: Abi,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    pub code: CodeSpec,
    #[serde(default, rename = "region", skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<RegionSpec>,
    #[serde(default, rename = "arg")]
    pub args: Vec<ArgSpecRaw>,
    #[serde(default)]
    pub compare: CompareSpec,
}

#[derive(Clone, Debug)]
pub struct Region {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub fill: u8,
}
impl Region {
    pub fn end(&self) -> u64 {
        self.addr + self.size
    }
}

#[derive(Clone, Debug)]
pub enum ArgSpec {
    Int { min: i64, max: i64 },
    /// `floats`: 0 (bytes), 4 (f32) or 8 (f64) for random contents.
    Buf { size: u64, addr: u64, data: Option<Vec<u8>>, floats: u8 },
    Float { double: bool, min: f64, max: f64, bits: Option<u64> },
}

/// One concrete argument value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgVal {
    Int(i64),
    Buf(Vec<u8>),
    /// Bit pattern (low 32 bits for single precision).
    Float(u64),
}
pub type Input = Vec<ArgVal>;

#[derive(Clone, Debug)]
pub struct Case {
    pub file: CaseFile,
    pub arch: Arch,
    pub abi: Abi,
    pub code: Vec<u8>,
    pub code_base: u64,
    pub regions: Vec<Region>,
    pub args: Vec<ArgSpec>,
    pub compare: CompareSpec,
    pub instruction_limit: u64,
    pub timeout_us: u64,
    /// Lowest guest address of the shared memory window.
    pub span_base: u64,
    pub span_size: u64,
    pub stack_top: u64,
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    let s = s.strip_prefix("0x").unwrap_or(&s);
    if s.len() % 2 != 0 {
        bail!("odd hex length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow::anyhow!("bad hex: {e}")))
        .collect()
}
pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load_image_bytes(c: &CodeSpec, base_dir: &Path) -> Result<Vec<u8>> {
    let path = c.image.as_ref().unwrap();
    let p = if Path::new(path).is_absolute() { path.into() } else { base_dir.join(path) };
    let data = std::fs::read(&p).with_context(|| format!("reading image {}", p.display()))?;
    let func = c.function.context("code.image needs code.function")?;
    let len = c.len.unwrap_or(4096) as usize;
    if let Ok(obj) = object::File::parse(&*data) {
        use object::{Object, ObjectSection};
        for s in obj.sections() {
            if func >= s.address() && func < s.address() + s.size() {
                let d = s.data()?;
                let off = (func - s.address()) as usize;
                if off >= d.len() {
                    bail!("function address is in a section without file data");
                }
                return Ok(d[off..(off + len).min(d.len())].to_vec());
            }
        }
        bail!("function address {func:#x} is in no section of the image");
    }
    let base = c.image_base.unwrap_or(0);
    if func < base || (func - base) as usize >= data.len() {
        bail!("function address outside the flat image");
    }
    let off = (func - base) as usize;
    Ok(data[off..(off + len).min(data.len())].to_vec())
}

impl Case {
    pub fn from_toml(text: &str, base_dir: &Path) -> Result<Case> {
        let file: CaseFile = toml::from_str(text).context("parsing case TOML")?;
        Case::from_file(file, base_dir)
    }

    pub fn from_path(path: &Path) -> Result<Case> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Case::from_toml(&text, path.parent().unwrap_or(Path::new(".")))
    }

    pub fn from_file(file: CaseFile, base_dir: &Path) -> Result<Case> {
        match (file.arch, file.abi) {
            (Arch::Aarch64, Abi::Aapcs64) | (Arch::X86_64, Abi::Sysv64) | (Arch::X86_64, Abi::Win64) => {}
            (a, b) => bail!("ABI {b:?} does not go with arch {a:?}"),
        }
        let code = match (&file.code.bytes, &file.code.image) {
            (Some(h), None) => hex_decode(h)?,
            (None, Some(_)) => load_image_bytes(&file.code, base_dir)?,
            _ => bail!("code needs exactly one of `bytes` or `image`"),
        };
        if code.is_empty() {
            bail!("empty code");
        }
        let code_base = file.code.base.unwrap_or(DEFAULT_CODE_BASE);
        let page = |n: u64| (n + 0xfff) & !0xfff;
        let mut regions = vec![Region {
            name: "code".into(),
            addr: code_base,
            size: page(code.len() as u64),
            read: true,
            write: false,
            exec: true,
            fill: 0,
        }];
        for r in &file.regions {
            if r.name == "code" {
                bail!("region name `code` is reserved");
            }
            regions.push(Region {
                name: r.name.clone(),
                addr: r.addr,
                size: r.size,
                read: r.perms.contains('r'),
                write: r.perms.contains('w'),
                exec: r.perms.contains('x'),
                fill: r.fill.unwrap_or(0),
            });
        }
        for (name, (addr, size)) in [("data", DEFAULT_DATA), ("stack", DEFAULT_STACK)] {
            if !regions.iter().any(|r| r.name == name) {
                regions.push(Region { name: name.into(), addr, size, read: true, write: true, exec: false, fill: 0 });
            }
        }
        regions.push(Region {
            name: "sentinel".into(),
            addr: SENTINEL,
            size: SENTINEL_SIZE,
            read: true,
            write: false,
            exec: true,
            fill: 0,
        });
        for r in &regions {
            if r.addr % 0x1000 != 0 || r.size % 0x1000 != 0 || r.size == 0 {
                bail!("region {} must be 4 KiB aligned and non-empty", r.name);
            }
        }
        for (i, a) in regions.iter().enumerate() {
            for b in &regions[i + 1..] {
                if a.addr < b.end() && b.addr < a.end() {
                    bail!("regions {} and {} overlap", a.name, b.name);
                }
            }
        }
        let span_base = regions.iter().map(|r| r.addr).min().unwrap();
        let span_end = regions.iter().map(|r| r.end()).max().unwrap();
        if span_end - span_base > MAX_SPAN {
            bail!("regions span {} bytes; keep them within {} MiB", span_end - span_base, MAX_SPAN >> 20);
        }
        let stack = regions.iter().find(|r| r.name == "stack").unwrap();
        let stack_top = stack.end();

        // Arguments; buffers get fixed guest addresses at load time.
        let mut cursors: Vec<(String, u64)> = vec![];
        let mut args = vec![];
        let mut int_args = 0;
        let mut float_args = 0;
        for a in &file.args {
            match a {
                ArgSpecRaw::Int { min, max, value } => {
                    let (lo, hi) = match (value, min, max) {
                        (Some(v), None, None) => (*v, *v),
                        (None, lo, hi) => (lo.unwrap_or(i64::MIN), hi.unwrap_or(i64::MAX)),
                        _ => bail!("int arg: give `value` or `min`/`max`"),
                    };
                    if lo > hi {
                        bail!("int arg: min > max");
                    }
                    args.push(ArgSpec::Int { min: lo, max: hi });
                    int_args += 1;
                }
                ArgSpecRaw::Buf { size, region, addr, data, floats } => {
                    let floats = match floats.as_deref() {
                        None => 0,
                        Some("f32") => 4,
                        Some("f64") => 8,
                        Some(x) => bail!("buf arg: floats = {x:?}; use \"f32\" or \"f64\""),
                    };
                    let data = data.as_deref().map(hex_decode).transpose()?;
                    if let Some(d) = &data {
                        if d.len() as u64 != *size {
                            bail!("buf arg: data length {} != size {}", d.len(), size);
                        }
                    }
                    let addr = match addr {
                        Some(a) => *a,
                        None => {
                            let rname = region.clone().unwrap_or_else(|| "data".into());
                            let reg = regions
                                .iter()
                                .find(|r| r.name == rname)
                                .with_context(|| format!("buf arg: no region {rname}"))?;
                            let cur = match cursors.iter_mut().find(|c| c.0 == rname) {
                                Some(c) => c,
                                None => {
                                    cursors.push((rname.clone(), reg.addr));
                                    cursors.last_mut().unwrap()
                                }
                            };
                            let a = (cur.1 + 15) & !15;
                            cur.1 = a + size;
                            if cur.1 > reg.end() {
                                bail!("buf args do not fit in region {rname}");
                            }
                            a
                        }
                    };
                    if !regions.iter().any(|r| addr >= r.addr && addr + size <= r.end()) {
                        bail!("buf arg at {addr:#x} is outside every region");
                    }
                    args.push(ArgSpec::Buf { size: *size, addr, data, floats });
                    int_args += 1;
                }
                ArgSpecRaw::Float { min, max, double, bits } => {
                                        float_args += 1;
                    args.push(ArgSpec::Float { double: *double, min: *min, max: *max, bits: *bits });
                }
            }
        }
        let max_int = match file.abi {
            Abi::Aapcs64 => 8,
            Abi::Sysv64 => 6,
            Abi::Win64 => 4,
        };
        let max_float = if file.abi == Abi::Win64 { 4 } else { 8 };
        if float_args > max_float {
            bail!("{float_args} float args; {:?} passes {max_float} in vector registers (stack args unsupported)", file.abi);
        }
        if file.abi == Abi::Win64 && int_args + float_args > 4 {
            bail!("{} args; Win64 passes 4 by position (stack args unsupported)", int_args + float_args);
        }
        if int_args > max_int {
            bail!("{int_args} integer args; {:?} passes {max_int} in registers (stack args unsupported)", file.abi);
        }
        for r in &file.compare.regions {
            if !regions.iter().any(|x| &x.name == r) {
                bail!("compare.regions names unknown region {r}");
            }
        }
        Ok(Case {
            arch: file.arch,
            abi: file.abi,
            code,
            code_base,
            regions,
            args,
            compare: file.compare.clone(),
            instruction_limit: file.instruction_limit.unwrap_or(1_000_000),
            timeout_us: file.timeout_ms.unwrap_or(0) * 1000, // 0 = no wall-clock timeout; the instruction limit bounds the run
            span_base,
            span_size: span_end - span_base,
            stack_top,
            file,
        })
    }

    pub fn entry(&self) -> u64 {
        self.code_base
    }

    pub fn region(&self, name: &str) -> &Region {
        self.regions.iter().find(|r| r.name == name).unwrap()
    }

    /// Initial memory window contents for an input.
    pub fn build_image(&self, input: &Input) -> Vec<u8> {
        let mut img = vec![0u8; self.span_size as usize];
        for r in &self.regions {
            let o = (r.addr - self.span_base) as usize;
            img[o..o + r.size as usize].fill(r.fill);
        }
        let o = (self.code_base - self.span_base) as usize;
        img[o..o + self.code.len()].copy_from_slice(&self.code);
        for (spec, val) in self.args.iter().zip(input) {
            if let (ArgSpec::Buf { addr, .. }, ArgVal::Buf(b)) = (spec, val) {
                let o = (*addr - self.span_base) as usize;
                img[o..o + b.len()].copy_from_slice(b);
            }
        }
        img
    }

    /// Initial registers for an input: arguments per ABI, sentinel return.
    /// For x86-64 the sentinel is also written into `img` at the stack slot.
    pub fn build_regs(&self, input: &Input, img: &mut [u8]) -> GuestRegs {
        let mut vals: Vec<u64> = vec![];
        let mut fvals: Vec<(u64, bool)> = vec![];
        for (s, v) in self.args.iter().zip(input) {
            match (s, v) {
                (ArgSpec::Float { double, .. }, ArgVal::Float(b)) => fvals.push((*b, *double)),
                (_, ArgVal::Int(i)) => vals.push(*i as u64),
                (ArgSpec::Buf { addr, .. }, ArgVal::Buf(_)) => vals.push(*addr),
                _ => vals.push(0),
            }
        }
        match self.arch {
            Arch::Aarch64 => {
                let mut r = GuestRegsA64::default();
                for (i, v) in vals.iter().enumerate() {
                    r.x[i] = *v;
                }
                for (i, (b, d)) in fvals.iter().enumerate() {
                    let n = if *d { 8 } else { 4 };
                    r.v[i][..n].copy_from_slice(&b.to_le_bytes()[..n]);
                }
                r.x[30] = SENTINEL;
                r.sp = self.stack_top;
                r.pc = self.entry();
                GuestRegs::A64(r)
            }
            Arch::X86_64 => {
                let mut r = GuestRegsX64::default();
                let order: &[usize] = match self.abi {
                    Abi::Sysv64 => &[7, 6, 2, 1, 8, 9], // rdi rsi rdx rcx r8 r9 as struct indices
                    _ => &[1, 2, 8, 9],                  // rcx rdx r8 r9
                };
                let mut arr = [0u64; 18];
                if self.abi == Abi::Win64 {
                    // Win64: one slot per position (rcx/xmm0, rdx/xmm1, r8/xmm2, r9/xmm3).
                    for (pos, (s, v)) in self.args.iter().zip(input).enumerate() {
                        match (s, v) {
                            (ArgSpec::Float { double, .. }, ArgVal::Float(b)) => {
                                let n = if *double { 8 } else { 4 };
                                r.xmm[pos][..n].copy_from_slice(&b.to_le_bytes()[..n]);
                            }
                            (_, ArgVal::Int(i)) => arr[order[pos]] = *i as u64,
                            (ArgSpec::Buf { addr, .. }, ArgVal::Buf(_)) => arr[order[pos]] = *addr,
                            _ => {}
                        }
                    }
                } else {
                    for (i, v) in vals.iter().enumerate() {
                        arr[order[i]] = *v;
                    }
                    for (i, (b, d)) in fvals.iter().enumerate() {
                        let n = if *d { 8 } else { 4 };
                        r.xmm[i][..n].copy_from_slice(&b.to_le_bytes()[..n]);
                    }
                }
                let shadow = if self.abi == Abi::Win64 { 32 } else { 0 };
                let rsp = self.stack_top - 8 - shadow;
                let o = (rsp - self.span_base) as usize;
                img[o..o + 8].copy_from_slice(&SENTINEL.to_le_bytes());
                arr[4] = rsp;
                arr[16] = self.entry();
                r.rax = arr[0];
                r.rcx = arr[1];
                r.rdx = arr[2];
                r.rbx = arr[3];
                r.rsp = arr[4];
                r.rbp = arr[5];
                r.rsi = arr[6];
                r.rdi = arr[7];
                r.r8 = arr[8];
                r.r9 = arr[9];
                r.rip = arr[16];
                GuestRegs::X64(r)
            }
        }
    }

    /// The case as TOML with the args replaced by one concrete input.
    pub fn to_toml_with_input(&self, input: &Input) -> Result<String> {
        let mut f = self.file.clone();
        f.code = CodeSpec { bytes: Some(hex_encode(&self.code)), base: f.code.base, ..Default::default() };
        f.args = self
            .args
            .iter()
            .zip(input)
            .map(|(s, v)| match (s, v) {
                (_, ArgVal::Int(i)) => ArgSpecRaw::Int { min: None, max: None, value: Some(*i) },
                (ArgSpec::Buf { size, addr, .. }, ArgVal::Buf(b)) => ArgSpecRaw::Buf {
                    size: *size,
                    region: None,
                    addr: Some(*addr),
                    data: Some(hex_encode(b)),
                    floats: None,
                },
                (ArgSpec::Float { double, .. }, ArgVal::Float(b)) => {
                    ArgSpecRaw::Float { min: 0.0, max: 0.0, double: *double, bits: Some(*b) }
                }
                _ => unreachable!(),
            })
            .collect();
        Ok(toml::to_string(&f)?)
    }
}
