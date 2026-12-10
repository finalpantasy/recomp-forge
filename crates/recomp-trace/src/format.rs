//! The `.rft` trace format: header, chunked varint/delta event stream, footer index.
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Seek, SeekFrom, Write};

pub const MAGIC: [u8; 4] = *b"RFT1";
pub const FOOTER_MAGIC: [u8; 4] = *b"RFTX";
pub const VERSION: u16 = 1;
pub const ARCH_X86: u8 = 0;
pub const ARCH_X86_64: u8 = 1;
pub const ARCH_AARCH64: u8 = 2;

/// Event kind numbers (also the tag byte and the bit index in kind masks).
pub mod kind {
    pub const BLOCK: u8 = 0;
    pub const CALL: u8 = 1;
    pub const RET: u8 = 2;
    pub const WRITE: u8 = 3;
    pub const REGS: u8 = 4;
    pub const MARKER: u8 = 5;
    pub const THREAD: u8 = 6;
    pub const ALL: u32 = 0x7f;
}
pub const MARKER_FRAME: u32 = 0;
pub const MARKER_INPUT: u32 = 1;
/// Coverage traces: microseconds since the recording started; applies to the events after it.
pub const MARKER_TIME: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Event {
    Block(u64),
    Call(u64),
    Ret,
    Write { addr: u64, size: u8, value: u64 },
    Regs(Vec<(u32, u64)>),
    Marker { kind: u32, value: u64 },
    Thread(u32),
}

impl Event {
    pub fn kind(&self) -> u8 {
        match self {
            Event::Block(_) => kind::BLOCK,
            Event::Call(_) => kind::CALL,
            Event::Ret => kind::RET,
            Event::Write { .. } => kind::WRITE,
            Event::Regs(_) => kind::REGS,
            Event::Marker { .. } => kind::MARKER,
            Event::Thread(_) => kind::THREAD,
        }
    }
    pub fn name(&self) -> &'static str {
        ["block", "call", "ret", "write", "regs", "marker", "thread"][self.kind() as usize]
    }
    /// The code or data address the event refers to, if any.
    pub fn addr(&self) -> Option<u64> {
        match self {
            Event::Block(a) | Event::Call(a) => Some(*a),
            Event::Write { addr, .. } => Some(*addr),
            _ => None,
        }
    }
    /// Subtract `off` from every address (maps a trace taken at a different load base).
    pub fn map_addr(self, off: i64) -> Event {
        let o = off as u64;
        match self {
            Event::Block(a) => Event::Block(a.wrapping_sub(o)),
            Event::Call(a) => Event::Call(a.wrapping_sub(o)),
            Event::Write { addr, size, value } => Event::Write { addr: addr.wrapping_sub(o), size, value },
            e => e,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Header {
    pub version: u16,
    pub arch: u8,
    pub flags: u8,
    pub image_base: u64,
    pub producer: String,
}

impl Header {
    pub fn new(arch: u8, image_base: u64, producer: &str) -> Header {
        Header { version: VERSION, arch, flags: 0, image_base, producer: producer.to_string() }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct IndexEntry {
    pub offset: u64,
    pub first_event: u64,
    /// Last frame marker value seen before this chunk (0 if none).
    pub start_frame: u64,
}

const CHUNK_HDR: usize = 13; // comp u8, count u32, raw_len u32, stored_len u32
const TRAILER: usize = 28; // index_off u64, chunks u64, total u64, magic

#[derive(Default)]
struct Delta {
    block: u64,
    write: u64,
}

#[inline]
fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}
#[inline]
fn zz(d: i64) -> u64 {
    ((d << 1) ^ (d >> 63)) as u64
}
#[inline]
fn unzz(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn encode(buf: &mut Vec<u8>, st: &mut Delta, ev: &Event) {
    match ev {
        Event::Block(a) => {
            buf.push(kind::BLOCK);
            put_varint(buf, zz(a.wrapping_sub(st.block) as i64));
            st.block = *a;
        }
        Event::Call(t) => {
            buf.push(kind::CALL);
            put_varint(buf, zz(t.wrapping_sub(st.block) as i64));
            st.block = *t;
        }
        Event::Ret => buf.push(kind::RET),
        Event::Write { addr, size, value } => {
            buf.push(kind::WRITE);
            put_varint(buf, zz(addr.wrapping_sub(st.write) as i64));
            st.write = *addr;
            buf.push(*size);
            put_varint(buf, *value);
        }
        Event::Regs(r) => {
            buf.push(kind::REGS);
            put_varint(buf, r.len() as u64);
            for (id, v) in r {
                put_varint(buf, *id as u64);
                put_varint(buf, *v);
            }
        }
        Event::Marker { kind: k, value } => {
            buf.push(kind::MARKER);
            put_varint(buf, *k as u64);
            put_varint(buf, *value);
        }
        Event::Thread(t) => {
            buf.push(kind::THREAD);
            put_varint(buf, *t as u64);
        }
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}
impl Cur<'_> {
    #[inline]
    fn byte(&mut self) -> io::Result<u8> {
        let v = *self.b.get(self.p).ok_or_else(|| bad("truncated chunk"))?;
        self.p += 1;
        Ok(v)
    }
    #[inline]
    fn varint(&mut self) -> io::Result<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return Err(bad("varint too long"));
            }
        }
    }
}

fn decode(c: &mut Cur, st: &mut Delta) -> io::Result<Event> {
    Ok(match c.byte()? {
        kind::BLOCK => {
            let a = st.block.wrapping_add(unzz(c.varint()?) as u64);
            st.block = a;
            Event::Block(a)
        }
        kind::CALL => {
            let a = st.block.wrapping_add(unzz(c.varint()?) as u64);
            st.block = a;
            Event::Call(a)
        }
        kind::RET => Event::Ret,
        kind::WRITE => {
            let a = st.write.wrapping_add(unzz(c.varint()?) as u64);
            st.write = a;
            let size = c.byte()?;
            Event::Write { addr: a, size, value: c.varint()? }
        }
        kind::REGS => {
            let n = c.varint()? as usize;
            let mut v = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let id = c.varint()? as u32;
                v.push((id, c.varint()?));
            }
            Event::Regs(v)
        }
        kind::MARKER => {
            let k = c.varint()? as u32;
            Event::Marker { kind: k, value: c.varint()? }
        }
        kind::THREAD => Event::Thread(c.varint()? as u32),
        _ => return Err(bad("unknown event tag")),
    })
}

#[cfg(feature = "zstd")]
fn compress(raw: &[u8]) -> io::Result<Vec<u8>> {
    zstd::bulk::compress(raw, 3)
}
#[cfg(not(feature = "zstd"))]
fn compress(_raw: &[u8]) -> io::Result<Vec<u8>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "built without the zstd feature"))
}
#[cfg(feature = "zstd")]
fn decompress(src: &[u8], raw_len: usize) -> io::Result<Vec<u8>> {
    zstd::bulk::decompress(src, raw_len)
}
#[cfg(not(feature = "zstd"))]
fn decompress(_src: &[u8], _raw_len: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "trace is zstd-compressed; build with the zstd feature"))
}

pub struct TraceWriter<W: Write> {
    w: W,
    buf: Vec<u8>,
    st: Delta,
    count: u32,
    offset: u64,
    index: Vec<IndexEntry>,
    total: u64,
    frame: u64,
    cstart_event: u64,
    cstart_frame: u64,
    compress: bool,
    chunk_bytes: usize,
    chunk_events: u32,
}

impl<W: Write> TraceWriter<W> {
    pub fn new(mut w: W, mut header: Header, compress_chunks: bool) -> io::Result<Self> {
        if compress_chunks && !cfg!(feature = "zstd") {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "built without the zstd feature"));
        }
        header.flags = compress_chunks as u8;
        let mut h = Vec::new();
        h.extend_from_slice(&MAGIC);
        h.extend_from_slice(&header.version.to_le_bytes());
        h.push(header.arch);
        h.push(header.flags);
        h.extend_from_slice(&header.image_base.to_le_bytes());
        h.extend_from_slice(&(header.producer.len() as u16).to_le_bytes());
        h.extend_from_slice(header.producer.as_bytes());
        w.write_all(&h)?;
        Ok(TraceWriter {
            w,
            buf: Vec::with_capacity(1 << 18),
            st: Delta::default(),
            count: 0,
            offset: h.len() as u64,
            index: Vec::new(),
            total: 0,
            frame: 0,
            cstart_event: 0,
            cstart_frame: 0,
            compress: compress_chunks,
            chunk_bytes: 1 << 18,
            chunk_events: 1 << 16,
        })
    }
    /// Close a chunk after this many events (default 65536); small values make seek tests cheap.
    pub fn set_chunk_events(&mut self, n: u32) {
        self.chunk_events = n.max(1);
    }
    pub fn events_written(&self) -> u64 {
        self.total
    }
    #[inline]
    pub fn write_event(&mut self, ev: &Event) -> io::Result<()> {
        encode(&mut self.buf, &mut self.st, ev);
        if let Event::Marker { kind: MARKER_FRAME, value } = ev {
            self.frame = *value;
        }
        self.count += 1;
        self.total += 1;
        if self.buf.len() >= self.chunk_bytes || self.count >= self.chunk_events {
            self.flush_chunk()?;
        }
        Ok(())
    }
    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.count == 0 {
            return Ok(());
        }
        let packed;
        let (comp, data): (u8, &[u8]) = if self.compress {
            packed = compress(&self.buf)?;
            (1, &packed)
        } else {
            (0, &self.buf)
        };
        let mut h = [0u8; CHUNK_HDR];
        h[0] = comp;
        h[1..5].copy_from_slice(&self.count.to_le_bytes());
        h[5..9].copy_from_slice(&(self.buf.len() as u32).to_le_bytes());
        h[9..13].copy_from_slice(&(data.len() as u32).to_le_bytes());
        self.w.write_all(&h)?;
        self.w.write_all(data)?;
        self.index.push(IndexEntry {
            offset: self.offset,
            first_event: self.cstart_event,
            start_frame: self.cstart_frame,
        });
        self.offset += (CHUNK_HDR + data.len()) as u64;
        self.cstart_event = self.total;
        self.cstart_frame = self.frame;
        self.buf.clear();
        self.st = Delta::default();
        self.count = 0;
        Ok(())
    }
    /// Flush the last chunk, write the index and trailer. Returns the sink and the event count.
    pub fn finish(mut self) -> io::Result<(W, u64)> {
        self.flush_chunk()?;
        let mut f = Vec::with_capacity(self.index.len() * 24 + TRAILER);
        for e in &self.index {
            f.extend_from_slice(&e.offset.to_le_bytes());
            f.extend_from_slice(&e.first_event.to_le_bytes());
            f.extend_from_slice(&e.start_frame.to_le_bytes());
        }
        f.extend_from_slice(&self.offset.to_le_bytes());
        f.extend_from_slice(&(self.index.len() as u64).to_le_bytes());
        f.extend_from_slice(&self.total.to_le_bytes());
        f.extend_from_slice(&FOOTER_MAGIC);
        self.w.write_all(&f)?;
        self.w.flush()?;
        Ok((self.w, self.total))
    }
}

pub struct TraceReader<R: Read + Seek> {
    r: R,
    pub header: Header,
    data_start: u64,
    index: Option<Vec<IndexEntry>>,
    /// Total events from the footer (None when the file has no footer).
    pub total: Option<u64>,
    data_end: u64,
    next_off: u64,
    buf: Vec<u8>,
    pos_in_buf: usize,
    remaining: u32,
    st: Delta,
    pos: u64,
    failed: bool,
}

impl<R: Read + Seek> TraceReader<R> {
    pub fn open(mut r: R) -> io::Result<Self> {
        r.seek(SeekFrom::Start(0))?;
        let mut h = [0u8; 18];
        r.read_exact(&mut h)?;
        if h[0..4] != MAGIC {
            return Err(bad("not an rft trace (bad magic)"));
        }
        let version = u16::from_le_bytes([h[4], h[5]]);
        if version != VERSION {
            return Err(bad("unsupported trace version"));
        }
        let plen = u16::from_le_bytes([h[16], h[17]]) as usize;
        let mut p = vec![0u8; plen];
        r.read_exact(&mut p)?;
        let header = Header {
            version,
            arch: h[6],
            flags: h[7],
            image_base: u64::from_le_bytes(h[8..16].try_into().unwrap()),
            producer: String::from_utf8_lossy(&p).into_owned(),
        };
        let data_start = (18 + plen) as u64;
        let len = r.seek(SeekFrom::End(0))?;
        let (mut index, mut total, mut data_end) = (None, None, u64::MAX);
        if len >= data_start + TRAILER as u64 {
            r.seek(SeekFrom::Start(len - TRAILER as u64))?;
            let mut t = [0u8; TRAILER];
            r.read_exact(&mut t)?;
            if t[24..28] == FOOTER_MAGIC {
                let io_ = u64::from_le_bytes(t[0..8].try_into().unwrap());
                let n = u64::from_le_bytes(t[8..16].try_into().unwrap());
                let tot = u64::from_le_bytes(t[16..24].try_into().unwrap());
                if io_ >= data_start && io_ + n * 24 + TRAILER as u64 == len {
                    r.seek(SeekFrom::Start(io_))?;
                    let mut raw = vec![0u8; (n * 24) as usize];
                    r.read_exact(&mut raw)?;
                    index = Some(
                        raw.chunks_exact(24)
                            .map(|c| IndexEntry {
                                offset: u64::from_le_bytes(c[0..8].try_into().unwrap()),
                                first_event: u64::from_le_bytes(c[8..16].try_into().unwrap()),
                                start_frame: u64::from_le_bytes(c[16..24].try_into().unwrap()),
                            })
                            .collect(),
                    );
                    total = Some(tot);
                    data_end = io_;
                }
            }
        }
        Ok(TraceReader {
            r,
            header,
            data_start,
            index,
            total,
            data_end,
            next_off: data_start,
            buf: Vec::new(),
            pos_in_buf: 0,
            remaining: 0,
            st: Delta::default(),
            pos: 0,
            failed: false,
        })
    }

    pub fn has_index(&self) -> bool {
        self.index.is_some()
    }
    pub fn chunk_count(&self) -> Option<usize> {
        self.index.as_ref().map(|i| i.len())
    }
    /// Index of the next event `next_event` will return.
    pub fn position(&self) -> u64 {
        self.pos
    }

    fn load_at(&mut self, off: u64) -> io::Result<bool> {
        if off >= self.data_end {
            return Ok(false);
        }
        self.r.seek(SeekFrom::Start(off))?;
        let mut h = [0u8; CHUNK_HDR];
        match self.r.read_exact(&mut h) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
        let count = u32::from_le_bytes(h[1..5].try_into().unwrap());
        let raw_len = u32::from_le_bytes(h[5..9].try_into().unwrap()) as usize;
        let stored = u32::from_le_bytes(h[9..13].try_into().unwrap()) as usize;
        let mut data = vec![0u8; stored];
        match self.r.read_exact(&mut data) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false), // truncated tail
            Err(e) => return Err(e),
        }
        self.buf = if h[0] == 0 { data } else { decompress(&data, raw_len)? };
        self.pos_in_buf = 0;
        self.remaining = count;
        self.st = Delta::default();
        self.next_off = off + (CHUNK_HDR + stored) as u64;
        Ok(true)
    }

    #[inline]
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        if self.remaining == 0 {
            let off = self.next_off;
            if !self.load_at(off)? {
                return Ok(None);
            }
        }
        let mut c = Cur { b: &self.buf, p: self.pos_in_buf };
        let ev = decode(&mut c, &mut self.st)?;
        self.pos_in_buf = c.p;
        self.remaining -= 1;
        self.pos += 1;
        Ok(Some(ev))
    }

    fn rewind(&mut self) {
        self.next_off = self.data_start;
        self.remaining = 0;
        self.pos = 0;
    }

    /// Position so the next event returned is event number `n` (0-based).
    pub fn seek_event(&mut self, n: u64) -> io::Result<()> {
        self.failed = false;
        if let Some(idx) = &self.index {
            let ci = idx.partition_point(|e| e.first_event <= n).saturating_sub(1);
            if let Some(e) = idx.get(ci).copied() {
                self.remaining = 0;
                if self.load_at(e.offset)? {
                    self.pos = e.first_event;
                } else {
                    return Ok(());
                }
            }
        } else {
            self.rewind();
        }
        while self.pos < n {
            if self.next_event()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    /// Position at the frame marker with value >= `frame`; the next event is that marker.
    /// Returns false when the trace has no such marker.
    pub fn seek_frame(&mut self, frame: u64) -> io::Result<bool> {
        self.failed = false;
        if let Some(idx) = &self.index {
            let ci = idx.partition_point(|e| e.start_frame < frame).saturating_sub(1);
            if let Some(e) = idx.get(ci).copied() {
                self.remaining = 0;
                if self.load_at(e.offset)? {
                    self.pos = e.first_event;
                }
            }
        } else {
            self.rewind();
        }
        loop {
            if self.remaining == 0 {
                let off = self.next_off;
                if !self.load_at(off)? {
                    return Ok(false);
                }
            }
            let (off, rem, pib, st_b, st_w, pos) =
                (self.next_off, self.remaining, self.pos_in_buf, self.st.block, self.st.write, self.pos);
            match self.next_event()? {
                None => return Ok(false),
                Some(Event::Marker { kind: MARKER_FRAME, value }) if value >= frame => {
                    // step back one event: reload state captured before the read
                    let _ = off;
                    self.remaining = rem;
                    self.pos_in_buf = pib;
                    self.st = Delta { block: st_b, write: st_w };
                    self.pos = pos;
                    return Ok(true);
                }
                Some(_) => {}
            }
        }
    }
}

impl<R: Read + Seek> Iterator for TraceReader<R> {
    type Item = io::Result<Event>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.next_event() {
            Ok(Some(e)) => Some(Ok(e)),
            Ok(None) => None,
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}
