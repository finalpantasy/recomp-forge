//! Magic-number table: built-in signatures plus user TOML extensions.
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct Signature {
    pub name: String,
    pub magic: Vec<u8>,
    /// Offset of the magic from the start of the container.
    pub offset: usize,
    /// May be reported as an embedded candidate at aligned offsets.
    pub embedded: bool,
    pub note: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct MagicHit {
    pub name: String,
    pub offset: u64,
    pub len: usize,
    pub note: String,
}

#[derive(Deserialize)]
struct TomlFile {
    #[serde(default)]
    sig: Vec<TomlSig>,
}
#[derive(Deserialize)]
struct TomlSig {
    name: String,
    hex: Option<String>,
    ascii: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "yes")]
    embedded: bool,
    #[serde(default)]
    note: String,
}
fn yes() -> bool {
    true
}

pub struct SigTable {
    pub sigs: Vec<Signature>,
}

// (name, magic, offset, embedded, note)
type Row = (&'static str, &'static [u8], usize, bool, &'static str);
const BUILTIN: &[Row] = &[
    (
        "zlib",
        &[0x78, 0x01],
        0,
        true,
        "deflate stream, no/low compression",
    ),
    ("zlib", &[0x78, 0x5E], 0, true, "deflate stream, fast"),
    ("zlib", &[0x78, 0x9C], 0, true, "deflate stream, default"),
    ("zlib", &[0x78, 0xDA], 0, true, "deflate stream, best"),
    ("gzip", &[0x1F, 0x8B, 0x08], 0, true, ""),
    (
        "zstd",
        &[0x28, 0xB5, 0x2F, 0xFD],
        0,
        true,
        "Zstandard frame",
    ),
    ("lz4-frame", &[0x04, 0x22, 0x4D, 0x18], 0, true, "LZ4 frame"),
    (
        "Yaz0",
        b"Yaz0",
        0,
        true,
        "big-endian u32 decompressed size follows",
    ),
    (
        "Yay0",
        b"Yay0",
        0,
        true,
        "big-endian sizes and offsets follow",
    ),
    ("SARC", b"SARC", 0, true, "Nintendo archive"),
    ("BNTX", b"BNTX", 0, true, "Switch texture container"),
    ("BFRES", b"FRES", 0, true, "Switch resource container"),
    ("BARS", b"BARS", 0, true, "Nintendo audio resource"),
    ("MSBT", b"MsgStdBn", 0, true, "message text"),
    ("NARC", b"NARC", 0, true, "Nintendo DS archive"),
    ("RIFF", b"RIFF", 0, true, "RIFF container (WAV, AVI, WebP)"),
    ("OGG", b"OggS", 0, true, "Ogg page"),
    ("Opus", b"OpusHead", 0, true, "Opus stream header"),
    ("DDS", b"DDS ", 0, true, "DirectDraw Surface"),
    (
        "PNG",
        &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        0,
        true,
        "",
    ),
    (
        "KTX",
        &[
            0xAB, 0x4B, 0x54, 0x58, 0x20, 0x31, 0x31, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A,
        ],
        0,
        true,
        "KTX 1.1",
    ),
    (
        "KTX2",
        &[
            0xAB, 0x4B, 0x54, 0x58, 0x20, 0x32, 0x30, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A,
        ],
        0,
        true,
        "KTX 2.0",
    ),
    (
        "ASTC",
        &[0x13, 0xAB, 0xA1, 0x5C],
        0,
        true,
        "ASTC file header",
    ),
    ("PCK", b"GDPC", 0, true, "Godot pack"),
    ("PAK", b"PACK", 0, true, "Quake-style pack"),
    (
        "ZIP",
        &[0x50, 0x4B, 0x03, 0x04],
        0,
        true,
        "also PK-based paks",
    ),
    ("7z", &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 0, true, ""),
    ("JPEG", &[0xFF, 0xD8, 0xFF], 0, true, ""),
    (
        "ar",
        b"!<arch>\n",
        0,
        true,
        "Unix ar archive (.a, .lib, .rlib)",
    ),
    (
        "MSF",
        b"Microsoft C/C++ MSF 7.00\r\n",
        0,
        true,
        "PDB (MSF 7.00)",
    ),
    ("ELF", &[0x7F, 0x45, 0x4C, 0x46], 0, true, ""),
    (
        "PE",
        b"MZ",
        0,
        false,
        "DOS header, validated through e_lfanew",
    ),
    ("NSO", b"NSO0", 0, true, "Switch executable"),
    ("NRO", b"NRO0", 0x10, false, "Switch homebrew module"),
    ("PFS0", b"PFS0", 0, true, "Switch partition filesystem"),
    ("Bink", b"BIKb", 0, true, "Bink video 1"),
    ("Bink", b"BIKd", 0, true, "Bink video 1"),
    ("Bink", b"BIKf", 0, true, "Bink video 1"),
    ("Bink", b"BIKg", 0, true, "Bink video 1"),
    ("Bink", b"BIKh", 0, true, "Bink video 1"),
    ("Bink", b"BIKi", 0, true, "Bink video 1"),
    ("Bink2", b"KB2", 0, true, "Bink 2"),
];

fn validate(name: &str, d: &[u8], pos: usize) -> bool {
    match name {
        "zlib" => {
            d.len() > pos + 2
                && d[pos] & 0x0F == 8
                && ((d[pos] as u32) * 256 + d[pos + 1] as u32) % 31 == 0
                && d[pos + 1] & 0x20 == 0
                && d[pos + 2] & 6 != 6
        }
        "gzip" => d.len() > pos + 3 && d[pos + 3] & 0xE0 == 0,
        "PE" => {
            if d.len() < 0x40 {
                return false;
            }
            let e = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
            d.len() >= e + 4 && &d[e..e + 4] == b"PE\0\0"
        }
        _ => true,
    }
}

/// Nintendo LZ77 family: type byte, then 24-bit LE decompressed size.
fn lz77_header(d: &[u8]) -> Option<MagicHit> {
    if d.len() < 8 {
        return None;
    }
    let (kind, note) = match d[0] {
        0x10 => ("LZ10", "Nintendo LZ77"),
        0x11 => ("LZ11", "Nintendo LZ77 extended"),
        0x24 => ("LZ-0x24", "Nintendo huffman 4-bit"),
        0x28 => ("LZ-0x28", "Nintendo huffman 8-bit"),
        0x30 => ("LZ-0x30", "Nintendo RLE"),
        _ => return None,
    };
    let size = u32::from_le_bytes([d[1], d[2], d[3], 0]) as u64;
    let l = d.len() as u64;
    if size == 0 || size < l / 2 || size > l * 64 + 64 {
        return None;
    }
    Some(MagicHit {
        name: kind.into(),
        offset: 0,
        len: 4,
        note: format!("weak: {note}, size field {size}"),
    })
}

impl SigTable {
    pub fn builtin() -> Self {
        let sigs = BUILTIN
            .iter()
            .map(|&(n, m, o, e, note)| Signature {
                name: n.into(),
                magic: m.to_vec(),
                offset: o,
                embedded: e,
                note: note.into(),
            })
            .collect();
        SigTable { sigs }
    }

    /// Add signatures from TOML text: `[[sig]] name = "X" hex = "AA BB" | ascii = "ABCD" offset = 0 embedded = true`.
    pub fn with_toml(mut self, text: &str) -> Result<Self> {
        let f: TomlFile = toml::from_str(text)?;
        for s in f.sig {
            let magic = match (&s.hex, &s.ascii) {
                (Some(h), _) => {
                    let clean: String = h
                        .chars()
                        .filter(|c| !c.is_whitespace() && *c != '_')
                        .collect();
                    if clean.len() % 2 != 0 || clean.is_empty() {
                        return Err(anyhow!("bad hex in signature {}", s.name));
                    }
                    (0..clean.len() / 2)
                        .map(|i| u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16))
                        .collect::<Result<Vec<u8>, _>>()?
                }
                (None, Some(a)) => a.as_bytes().to_vec(),
                _ => return Err(anyhow!("signature {} needs hex or ascii", s.name)),
            };
            self.sigs.push(Signature {
                name: s.name,
                magic,
                offset: s.offset,
                embedded: s.embedded && s.offset == 0,
                note: s.note,
            });
        }
        Ok(self)
    }

    pub fn detect_at_start(&self, d: &[u8]) -> Vec<MagicHit> {
        let mut out = Vec::new();
        for s in &self.sigs {
            let end = s.offset + s.magic.len();
            if d.len() >= end && d[s.offset..end] == s.magic[..] && validate(&s.name, d, 0) {
                out.push(MagicHit {
                    name: s.name.clone(),
                    offset: 0,
                    len: s.magic.len(),
                    note: s.note.clone(),
                });
            }
        }
        if out.is_empty() {
            out.extend(lz77_header(d));
        }
        out
    }

    /// Embedded candidates at `align`-aligned offsets in `[start, end)`, excluding offset 0.
    pub fn scan(
        &self,
        d: &[u8],
        start: usize,
        end: usize,
        align: usize,
        limit: usize,
    ) -> Vec<MagicHit> {
        let align = align.max(1);
        let end = end.min(d.len());
        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); 256];
        for (i, s) in self.sigs.iter().enumerate() {
            let usable = s.embedded && s.offset == 0 && !s.magic.is_empty();
            let strong = s.magic.len() >= 4 || matches!(s.name.as_str(), "zlib" | "gzip" | "JPEG");
            if usable && strong {
                buckets[s.magic[0] as usize].push(i);
            }
        }
        let mut out = Vec::new();
        let mut pos = start.div_ceil(align) * align;
        if pos == 0 {
            pos = align;
        }
        while pos < end {
            let b = &buckets[d[pos] as usize];
            if !b.is_empty() {
                for &i in b {
                    let s = &self.sigs[i];
                    if pos + s.magic.len() <= end
                        && d[pos..pos + s.magic.len()] == s.magic[..]
                        && validate(&s.name, d, pos)
                    {
                        out.push(MagicHit {
                            name: s.name.clone(),
                            offset: pos as u64,
                            len: s.magic.len(),
                            note: s.note.clone(),
                        });
                        break;
                    }
                }
                if out.len() >= limit {
                    break;
                }
            }
            pos += align;
        }
        out
    }
}
