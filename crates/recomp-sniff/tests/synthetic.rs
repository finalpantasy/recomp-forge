use recomp_sniff::{entropy, magic::SigTable, sniff, Options};
use std::io::Write;

const POOL: usize = 0x100;
const REC: usize = 0x1000;
const ROWS: usize = 256;
const PNG_AT: usize = 0x5010;
const RAND_AT: usize = 0x6000;
const ZLIB_AT: usize = 0xA000;
const TABLE_AT: usize = 0x40;

struct Fixture {
    data: Vec<u8>,
    zlib_len: usize,
}

fn xorshift(x: &mut u64) -> u8 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x >> 24) as u8
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn build() -> Fixture {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut d = vec![0u8; 0x6000];
    d[..4].copy_from_slice(b"TSTF");
    for (i, v) in [
        1u32,
        TABLE_AT as u32,
        16,
        POOL as u32,
        REC as u32,
        ROWS as u32,
        64,
    ]
    .iter()
    .enumerate()
    {
        put32(&mut d, 4 + i * 4, *v);
    }
    // String pool and the offset table (relative to the pool start).
    let mut str_abs = Vec::new();
    let mut at = POOL;
    for i in 0..16 {
        put32(&mut d, TABLE_AT + i * 4, (at - POOL) as u32);
        str_abs.push(at);
        let s = format!("mesh_{i:03}\0");
        d[at..at + s.len()].copy_from_slice(s.as_bytes());
        at += s.len();
    }
    // 64-byte records.
    for i in 0..ROWS {
        let o = REC + i * 64;
        put32(&mut d, o, 1000 + i as u32); // counter
        put32(&mut d, o + 4, (i % 5) as u32); // enum
        d[o + 8..o + 12].copy_from_slice(&(1.5f32 + (i % 16) as f32 * 0.5).to_le_bytes());
        d[o + 12..o + 16].copy_from_slice(&(-3.0f32 + (i % 7) as f32 * 0.5).to_le_bytes());
        d[o + 16..o + 20].copy_from_slice(&(100.0f32 + (i % 3) as f32).to_le_bytes());
        put32(&mut d, o + 20, str_abs[i % 16] as u32); // string offset
        put32(&mut d, o + 24, (REC + ((i * 101) % 256) * 64 + 8) as u32); // file offset
        put32(&mut d, o + 28, 0xDEAD0001); // constant
        d[o + 32..o + 36].copy_from_slice(&(1.0f32 + (i % 4) as f32 * 0.125).to_le_bytes());
        put32(&mut d, o + 36, (i % 3 + 1) as u32); // enum
        put32(&mut d, o + 40, (i * 4 + 7) as u32); // counter, step 4
                                                   // 44..64 padding
    }
    // Embedded PNG header (signature + IHDR).
    let png: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    d[PNG_AT..PNG_AT + 8].copy_from_slice(&png);
    d[PNG_AT + 11] = 13;
    d[PNG_AT + 12..PNG_AT + 16].copy_from_slice(b"IHDR");
    // Random block.
    d.resize(RAND_AT + 0x4000, 0);
    for b in &mut d[RAND_AT..RAND_AT + 0x4000] {
        *b = xorshift(&mut x);
    }
    // zlib chunk of compressible data.
    let src: Vec<u8> = (0..60000).map(|_| xorshift(&mut x) & 0x0F).collect();
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&src).unwrap();
    let z = enc.finish().unwrap();
    assert_eq!(d.len(), ZLIB_AT);
    d.extend_from_slice(&z);
    let zlib_len = z.len();
    d.resize(d.len().div_ceil(4096) * 4096, 0);
    Fixture { data: d, zlib_len }
}

fn user_sigs() -> SigTable {
    SigTable::builtin()
        .with_toml("[[sig]]\nname = \"TESTFMT\"\nascii = \"TSTF\"\nnote = \"synthetic\"\n")
        .unwrap()
}

#[test]
fn magic_embedded_and_user_sig() {
    let f = build();
    let r = sniff(&f.data, "synthetic", &Options::default(), &user_sigs());
    assert_eq!(r.magic.len(), 1);
    assert_eq!(r.magic[0].name, "TESTFMT");
    assert!(
        r.embedded
            .iter()
            .any(|m| m.name == "PNG" && m.offset == PNG_AT as u64),
        "{:?}",
        r.embedded
    );
    assert!(
        r.embedded
            .iter()
            .any(|m| m.name == "zlib" && m.offset == ZLIB_AT as u64),
        "{:?}",
        r.embedded
    );
}

#[test]
fn builtin_magics_at_start() {
    let t = SigTable::builtin();
    let cases: &[(&[u8], &str)] = &[
        (b"Yaz0\0\0\x10\0........", "Yaz0"),
        (b"SARC\x14\0\xfe\xff.......", "SARC"),
        (b"PFS0\0\0\0\0........", "PFS0"),
        (&[0x28, 0xB5, 0x2F, 0xFD, 0, 0, 0, 0], "zstd"),
        (&[0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0], "gzip"),
        (&[0x78, 0x9C, 0x01, 0, 0, 0, 0, 0], "zlib"),
        (b"RIFF\x24\0\0\0WAVEfmt ", "RIFF"),
    ];
    for (bytes, name) in cases {
        let hits = t.detect_at_start(bytes);
        assert!(hits.iter().any(|h| h.name == *name), "{name}: {hits:?}");
    }
    assert!(t.detect_at_start(&[0u8; 64]).is_empty());
}

#[test]
fn entropy_regions() {
    let f = build();
    let e = entropy::compute(&f.data, 0, f.data.len(), 4096);
    let class_at = |off: usize| entropy::classify(e.values[off / 4096]);
    assert_ne!(class_at(0), "high", "header");
    for w in 1..5 {
        assert_ne!(class_at(w * 4096), "high", "records window {w}");
    }
    for w in 6..10 {
        assert_eq!(class_at(w * 4096), "high", "random window {w}");
    }
    let zend = (ZLIB_AT + f.zlib_len) / 4096 * 4096;
    for off in (ZLIB_AT..zend).step_by(4096) {
        assert_eq!(class_at(off), "high", "zlib window at {off:#x}");
    }
    let run = e
        .runs
        .iter()
        .find(|r| r.class == "high" && r.start == RAND_AT as u64)
        .expect("high run");
    assert!(run.end >= zend as u64);
}

#[test]
fn offset_table_base() {
    let f = build();
    let r = sniff(&f.data, "synthetic", &Options::default(), &user_sigs());
    let t = r
        .tables
        .iter()
        .find(|t| t.offset == TABLE_AT as u64)
        .unwrap_or_else(|| panic!("{:#?}", r.tables));
    assert_eq!((t.width, t.endian, t.count), (4, "le", 16));
    assert_eq!(t.base, "after_table_string_pool");
    assert_eq!(t.base_value, POOL as i64);
    assert!(t.target_strings_frac > 0.9);
    assert!(t.target_desc.starts_with("strings"));
    assert!(r
        .strings
        .iter()
        .any(|s| s.offset == POOL as u64 && s.text.starts_with("mesh_000")));
}

#[test]
fn stride_and_columns_explicit_region() {
    let f = build();
    let o = Options {
        region: Some((REC as u64, (REC + ROWS * 64) as u64)),
        ..Options::default()
    };
    let r = sniff(&f.data, "synthetic", &o, &user_sigs());
    let st = r.structure.expect("structure");
    assert_eq!(st.stride, 64);
    assert_eq!(st.rows, ROWS);
    let kinds: Vec<(usize, &str)> = st
        .columns
        .iter()
        .map(|c| (c.offset, c.kind.as_str()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (0, "counter"),
            (4, "enum"),
            (8, "float32"),
            (12, "float32"),
            (16, "float32"),
            (20, "string_offset"),
            (24, "offset"),
            (28, "constant"),
            (32, "float32"),
            (36, "enum"),
            (40, "counter"),
            (44, "padding"),
        ],
        "{:#?}",
        st.columns
    );
    assert_eq!(st.columns.last().unwrap().size, 20);
    assert!(st.rust.contains("#[repr(C)]") && st.rust.contains("pub pad_2c: [u8; 20]"));
}

#[test]
fn stride_given_and_auto() {
    let f = build();
    let o = Options {
        region: Some((REC as u64, (REC + ROWS * 64) as u64)),
        stride: Some(64),
        ..Options::default()
    };
    let st = sniff(&f.data, "s", &o, &user_sigs()).structure.unwrap();
    assert_eq!(st.stride, 64);
    let auto = sniff(&f.data, "s", &Options::default(), &user_sigs())
        .structure
        .expect("auto structure");
    assert_eq!(auto.stride, 64);
    assert!(auto.auto_region);
    assert!(
        auto.region_start >= (REC - 64) as u64 && auto.region_start <= (REC + 64) as u64,
        "{}",
        auto.region_start
    );
}

#[test]
fn directory_grouping() {
    let dir = std::env::temp_dir().join(format!("recomp-sniff-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..3u8 {
        std::fs::write(
            dir.join(format!("a{i}.bin")),
            [b"SARC".as_slice(), &[i; 40]].concat(),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("b{i}.dat")),
            [b"XYZW".as_slice(), &[i; 40]].concat(),
        )
        .unwrap();
    }
    std::fs::write(
        dir.join("p.png"),
        [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0],
    )
    .unwrap();
    let rep = recomp_sniff::dir::scan(&dir, &SigTable::builtin()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(rep.files, 7);
    let sarc = rep.groups.iter().find(|g| g.key == "magic:SARC").unwrap();
    assert_eq!(sarc.count, 3);
    let hdr = rep
        .groups
        .iter()
        .find(|g| g.key.starts_with("hdr:"))
        .unwrap();
    assert_eq!(hdr.count, 3);
    assert!(rep.groups.iter().any(|g| g.key == "magic:PNG"));
}
