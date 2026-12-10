//! The `.rdb` file format (version 1). Little-endian throughout.
//!
//! ```text
//! header (400 bytes): magic "RECOMPDB", u32 version, u32 arch (0 x86, 1 x86-64, 2 aarch64),
//!                     u64 image base, u64 entry, u32 pointer size, u32 reserved,
//!                     then N_TABLES directory entries of (u64 offset, u64 count, u64 stride)
//! tables: 8-byte aligned. A record table is `count` records of `stride` u64 words, sorted by
//!         its first word (then the following words). The blob table is raw bytes (stride 0).
//! ```
//! Nothing is parsed on open: queries binary-search the mapped file.

use anyhow::{bail, Result};
use std::ops::Range;

pub const MAGIC: &[u8; 8] = b"RECOMPDB";
pub const VERSION: u32 = 1;
pub const HEADER: usize = 400;

/// Table ids.
pub mod t {
    /// [entry, end, name_off, name_len]
    pub const FUNCS: usize = 0;
    /// [target, site, caller, kind]   sorted by target
    pub const CALLS_T: usize = 1;
    /// [caller, site, target, kind]   sorted by caller
    pub const CALLS_C: usize = 2;
    /// [target, site, fn, kind | size << 8]   sorted by target
    pub const XREF_T: usize = 3;
    /// [fn, site, target, kind | size << 8]   sorted by fn
    pub const XREF_F: usize = 4;
    /// [addr, kind | nchars << 8, text_off]
    pub const STRINGS: usize = 5;
    /// [value, site, fn]
    pub const CONSTS: usize = 6;
    /// [disp ^ 1<<63, site, fn, base | size << 16 | write << 24]
    pub const FIELDS: usize = 7;
    /// [addr, count, first_entry_index, 0]
    pub const VTABLES: usize = 8;
    /// [function entry]
    pub const VT_ENTRIES: usize = 9;
    /// [iat addr, name_off, name_len]
    pub const IMPORTS: usize = 10;
    /// [thunk fn, iat addr]
    pub const THUNKS: usize = 11;
    /// [addr, size | kind << 56, name_off, name_len]
    pub const SYMS: usize = 12;
    /// [index into SYMS] sorted by name
    pub const SYMNAME: usize = 13;
    /// raw bytes: names and string text
    pub const BLOB: usize = 14;
    pub const N: usize = 15;
    pub const NAMES: [&str; N] = [
        "functions", "calls_by_target", "calls_by_caller", "xrefs_by_target", "xrefs_by_fn", "strings", "constants",
        "field_uses", "vtables", "vtable_entries", "imports", "import_thunks", "symbols", "symbol_names", "blob",
    ];
}

pub fn bias(disp: i64) -> u64 {
    (disp as u64) ^ (1 << 63)
}
pub fn unbias(w: u64) -> i64 {
    (w ^ (1 << 63)) as i64
}

#[derive(Default)]
pub struct Writer {
    tabs: Vec<(Vec<u8>, u64, u64)>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { tabs: (0..t::N).map(|_| (Vec::new(), 1, 0)).collect() }
    }
    pub fn set<const N: usize>(&mut self, id: usize, rows: &[[u64; N]]) {
        let mut b = Vec::with_capacity(rows.len() * N * 8);
        for r in rows {
            for w in r {
                b.extend_from_slice(&w.to_le_bytes());
            }
        }
        self.tabs[id] = (b, N as u64, rows.len() as u64);
    }
    pub fn set_blob(&mut self, id: usize, b: Vec<u8>) {
        let n = b.len() as u64;
        self.tabs[id] = (b, 0, n);
    }
    pub fn finish(self, arch: u32, base: u64, entry: u64, ptr: u32) -> Vec<u8> {
        let mut out = vec![0u8; HEADER];
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&arch.to_le_bytes());
        out[16..24].copy_from_slice(&base.to_le_bytes());
        out[24..32].copy_from_slice(&entry.to_le_bytes());
        out[32..36].copy_from_slice(&ptr.to_le_bytes());
        for (i, (b, stride, count)) in self.tabs.into_iter().enumerate() {
            while out.len() % 8 != 0 {
                out.push(0);
            }
            let d = 40 + i * 24;
            let off = out.len() as u64;
            out[d..d + 8].copy_from_slice(&off.to_le_bytes());
            out[d + 8..d + 16].copy_from_slice(&count.to_le_bytes());
            out[d + 16..d + 24].copy_from_slice(&stride.to_le_bytes());
            out.extend_from_slice(&b);
        }
        out
    }
}

pub enum Data {
    Map(memmap2::Mmap),
    Vec(Vec<u8>),
}
impl std::ops::Deref for Data {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Data::Map(m) => m,
            Data::Vec(v) => v,
        }
    }
}

/// One record table, borrowed from the file.
#[derive(Clone, Copy)]
pub struct Tab<'a> {
    pub d: &'a [u8],
    pub stride: usize,
    pub n: usize,
}

impl<'a> Tab<'a> {
    pub fn w(&self, i: usize, j: usize) -> u64 {
        let o = (i * self.stride + j) * 8;
        u64::from_le_bytes(self.d[o..o + 8].try_into().unwrap())
    }
    pub fn len(&self) -> usize {
        self.n
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
    /// First index whose first word is >= key.
    pub fn lower(&self, key: u64) -> usize {
        let (mut lo, mut hi) = (0, self.n);
        while lo < hi {
            let m = (lo + hi) / 2;
            if self.w(m, 0) < key {
                lo = m + 1
            } else {
                hi = m
            }
        }
        lo
    }
    /// Records whose first word is in `lo..=hi`.
    pub fn range(&self, lo: u64, hi: u64) -> Range<usize> {
        let a = self.lower(lo);
        let b = if hi == u64::MAX { self.n } else { self.lower(hi + 1) };
        a..b.max(a)
    }
    pub fn eq(&self, key: u64) -> Range<usize> {
        self.range(key, key)
    }
}

pub struct Db {
    data: Data,
    pub arch: u32,
    pub base: u64,
    pub entry: u64,
    pub ptr: u32,
    dir: [(usize, usize, usize); t::N],
}

impl Db {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Db> {
        let f = std::fs::File::open(path.as_ref())?;
        // SAFETY: read-only map of a file the tool itself wrote; not modified while mapped.
        let m = unsafe { memmap2::Mmap::map(&f)? };
        Db::from_data(Data::Map(m))
    }
    pub fn from_bytes(v: Vec<u8>) -> Result<Db> {
        Db::from_data(Data::Vec(v))
    }
    fn from_data(data: Data) -> Result<Db> {
        let d: &[u8] = &data;
        if d.len() < HEADER || &d[..8] != MAGIC {
            bail!("not a recomp-db file");
        }
        let u32_at = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        if u32_at(8) != VERSION {
            bail!("rdb version {} not supported (expected {VERSION})", u32_at(8));
        }
        let mut dir = [(0, 0, 0); t::N];
        for (i, e) in dir.iter_mut().enumerate() {
            let o = 40 + i * 24;
            let (off, count, stride) = (u64_at(o) as usize, u64_at(o + 8) as usize, u64_at(o + 16) as usize);
            let bytes = if stride == 0 { count } else { count * stride * 8 };
            if off + bytes > d.len() {
                bail!("table {i} runs past the end of the file");
            }
            *e = (off, count, stride);
        }
        let (arch, base, entry, ptr) = (u32_at(12), u64_at(16), u64_at(24), u32_at(32));
        Ok(Db { data, arch, base, entry, ptr, dir })
    }
    pub fn tab(&self, id: usize) -> Tab<'_> {
        let (off, n, stride) = self.dir[id];
        let bytes = if stride == 0 { n } else { n * stride * 8 };
        Tab { d: &self.data[off..off + bytes], stride, n }
    }
    pub fn blob(&self, off: u64, len: u64) -> &str {
        let b = self.tab(t::BLOB).d;
        std::str::from_utf8(&b[off as usize..(off + len) as usize]).unwrap_or("?")
    }
    pub fn file_len(&self) -> usize {
        self.data.len()
    }
}
