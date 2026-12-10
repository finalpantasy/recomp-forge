use recomp_trace::diff::{diff, DiffOptions, DiffReport};
use recomp_trace::format::*;
use recomp_trace::gen::{Gen, GEN_BASE};
use recomp_trace::import::*;
use recomp_trace::recorder::*;
use std::io::Cursor;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn to_bytes(ev: &[Event], chunk: u32) -> Vec<u8> {
    let mut w = TraceWriter::new(Vec::new(), Header::new(ARCH_X86_64, GEN_BASE, "test"), false).unwrap();
    w.set_chunk_events(chunk);
    for e in ev {
        w.write_event(e).unwrap();
    }
    w.finish().unwrap().0
}

fn reader(b: Vec<u8>) -> TraceReader<Cursor<Vec<u8>>> {
    TraceReader::open(Cursor::new(b)).unwrap()
}

fn read_all(b: Vec<u8>) -> Vec<Event> {
    reader(b).map(|e| e.unwrap()).collect()
}

fn run(a: &[Event], b: &[Event], o: &DiffOptions) -> DiffReport {
    diff(reader(to_bytes(a, 4096)), reader(to_bytes(b, 3000)), o).unwrap()
}

fn gen(n: usize) -> Vec<Event> {
    Gen::new(42, 3000).take(n).collect()
}

fn first_block(ev: &[Event], from: usize, pred: impl Fn(u64) -> bool) -> usize {
    (from..ev.len()).find(|&i| matches!(ev[i], Event::Block(a) if pred(a))).unwrap()
}

#[test]
fn roundtrip_with_extremes() {
    let mut ev = gen(10_000);
    ev.extend([
        Event::Block(u64::MAX),
        Event::Block(0),
        Event::Call(1),
        Event::Write { addr: u64::MAX, size: 8, value: u64::MAX },
        Event::Write { addr: 0, size: 1, value: 0 },
        Event::Regs(vec![(0, 1), (31, u64::MAX)]),
        Event::Regs(vec![]),
        Event::Marker { kind: 9, value: u64::MAX },
        Event::Thread(7),
        Event::Ret,
    ]);
    let b = to_bytes(&ev, 777);
    let r = reader(b.clone());
    assert!(r.has_index());
    assert_eq!(r.total, Some(ev.len() as u64));
    assert_eq!(r.header.arch, ARCH_X86_64);
    assert_eq!(r.header.producer, "test");
    assert_eq!(read_all(b), ev);
}

#[test]
fn seek_event_and_frame() {
    let ev = gen(200_000);
    let b = to_bytes(&ev, 1000);
    let mut r = reader(b.clone());
    for &n in &[0usize, 1, 999, 1000, 123_456, 199_999] {
        r.seek_event(n as u64).unwrap();
        assert_eq!(r.position(), n as u64);
        assert_eq!(r.next_event().unwrap().unwrap(), ev[n]);
    }
    for f in [1u64, 2, 50, 700] {
        assert!(r.seek_frame(f).unwrap());
        let pos = r.position() as usize;
        assert_eq!(ev[pos], Event::Marker { kind: MARKER_FRAME, value: f });
        assert_eq!(r.next_event().unwrap().unwrap(), ev[pos]);
        assert_eq!(r.next_event().unwrap().unwrap(), ev[pos + 1]);
    }
    assert!(!r.seek_frame(10_000_000).unwrap());
    // a truncated file (no footer) still reads sequentially
    let cut = b[..b.len() / 2].to_vec();
    let r2 = reader(cut);
    assert!(!r2.has_index());
    let got: Vec<Event> = r2.map(|e| e.unwrap()).collect();
    assert!(got.len() > 1000 && got[..] == ev[..got.len()]);
}

#[test]
fn identical_traces_match() {
    let ev = gen(50_000);
    let r = run(&ev, &ev, &DiffOptions::default());
    assert!(r.divergences.is_empty());
    assert_eq!(r.compared, ev.len() as u64);
}

#[test]
fn finds_injected_divergence_with_context_and_stack() {
    let a = gen(200_000);
    let k = first_block(&a, 50_000, |_| true);
    let mut b = a.clone();
    if let Event::Block(x) = b[k] {
        b[k] = Event::Block(x + 4);
    }
    let r = run(&a, &b, &DiffOptions::default());
    assert_eq!(r.divergences.len(), 1);
    let d = &r.divergences[0];
    assert_eq!((d.index_a, d.index_b, d.compared), (k as u64, k as u64, k as u64));
    assert_eq!(d.common, a[k - 20..k].to_vec());
    assert_eq!(d.next_a, a[k..k + 10].to_vec());
    assert_eq!(d.next_b, b[k..k + 10].to_vec());
    let mut stack = Vec::new();
    let mut frame = 0;
    let mut last = 0;
    for e in &a[..k] {
        match e {
            Event::Block(x) => last = *x,
            Event::Call(t) => stack.push((last, *t)),
            Event::Ret => {
                stack.pop();
            }
            Event::Marker { kind: MARKER_FRAME, value } => frame = *value,
            _ => {}
        }
    }
    assert!(!stack.is_empty());
    let got: Vec<(u64, u64)> = d.call_stack.iter().map(|f| (f.call_site, f.target)).collect();
    assert_eq!(got, stack);
    assert_eq!(d.frame, frame);
}

#[test]
fn divergence_at_end_of_shorter_trace() {
    let a = gen(10_000);
    let r = run(&a, &a[..9_000], &DiffOptions::default());
    let d = &r.divergences[0];
    assert_eq!((d.index_a, d.index_b), (9_000, 9_000));
    assert!(d.next_b.is_empty() && d.next_a.len() == 10);
}

#[test]
fn offset_mapping() {
    let a = gen(100_000);
    let b: Vec<Event> = a.iter().cloned().map(|e| e.map_addr(-0x1000_0000)).collect();
    let opt = DiffOptions { offset_b: 0x1000_0000, ..Default::default() };
    assert!(run(&a, &b, &opt).divergences.is_empty());
    assert!(!run(&a, &b, &DiffOptions::default()).divergences.is_empty());
    let k = first_block(&a, 30_000, |_| true);
    let mut b2 = b.clone();
    if let Event::Block(x) = b2[k] {
        b2[k] = Event::Block(x + 4);
    }
    assert_eq!(run(&a, &b2, &opt).divergences[0].index_a, k as u64);
}

#[test]
fn ignore_ranges_skip_nondeterministic_code() {
    let a = gen(200_000);
    let (lo, hi) = (GEN_BASE, GEN_BASE + 0x600);
    let k1 = first_block(&a, 1000, |x| x >= lo && x < hi);
    let k2 = first_block(&a, k1 + 100, |x| x >= hi);
    let mut b = a.clone();
    b[k1] = Event::Block(lo + 2);
    if let Event::Block(x) = b[k2] {
        b[k2] = Event::Block(x + 4);
    }
    assert_eq!(run(&a, &b, &DiffOptions::default()).divergences[0].index_a, k1 as u64);
    let opt = DiffOptions { ignore_ranges: vec![(lo, hi)], ..Default::default() };
    let r = run(&a, &b, &opt);
    assert_eq!(r.divergences.len(), 1);
    assert_eq!(r.divergences[0].index_a, k2 as u64);
}

#[test]
fn blocks_only_and_ignore_kinds() {
    let a = gen(100_000);
    let k = (5000..a.len()).find(|&i| matches!(a[i], Event::Write { .. })).unwrap();
    let mut b = a.clone();
    if let Event::Write { value, .. } = &mut b[k] {
        *value += 1;
    }
    assert_eq!(run(&a, &b, &DiffOptions::default()).divergences[0].index_a, k as u64);
    assert!(run(&a, &b, &DiffOptions { blocks_only: true, ..Default::default() }).divergences.is_empty());
    let o = DiffOptions { ignore_kinds: 1 << kind::WRITE, ..Default::default() };
    assert!(run(&a, &b, &o).divergences.is_empty());
}

#[test]
fn resync_lists_later_divergences() {
    let a = gen(200_000);
    let k1 = first_block(&a, 1000, |_| true);
    let k2 = (k1 + 500..a.len()).find(|&i| matches!(a[i], Event::Block(_)) && a[i] != a[i + 1]).unwrap();
    let k3 = (k2 + 500..a.len()).find(|&i| matches!(a[i], Event::Block(_))).unwrap();
    let mut b = a.clone();
    if let Event::Block(x) = b[k1] {
        b[k1] = Event::Block(x + 4);
    }
    if let Event::Block(x) = b[k3] {
        b[k3] = Event::Block(x + 8);
    }
    b.remove(k2); // an event B never executed
    let opt = DiffOptions { resync: true, ..Default::default() };
    let r = run(&a, &b, &opt);
    assert!(!r.unresolved);
    let idx: Vec<u64> = r.divergences.iter().map(|d| d.index_a).collect();
    assert_eq!(idx, vec![k1 as u64, k2 as u64, k3 as u64]);
    assert_eq!(r.divergences[0].resync_skip, Some((1, 1)));
    assert_eq!(r.divergences[1].resync_skip, Some((1, 0)));
    // without resync only the first is reported
    assert_eq!(run(&a, &b, &DiffOptions::default()).divergences.len(), 1);
}

#[test]
fn recorder_roundtrip_and_filters() {
    let p = tmp("rec1.rft");
    let rec = Recorder::start(&p, RecorderConfig { buf_events: 7, ..Default::default() }).unwrap();
    let mut l = rec.local();
    let want = vec![
        Event::Marker { kind: MARKER_FRAME, value: 1 },
        Event::Block(0x1000),
        Event::Call(0x2000),
        Event::Block(0x2000),
        Event::Write { addr: 0x9000, size: 4, value: 0xdead },
        Event::Ret,
        Event::Marker { kind: MARKER_INPUT, value: 3 },
    ];
    l.marker(MARKER_FRAME, 1);
    l.block(0x1000);
    l.call(0x2000);
    l.block(0x2000);
    l.write(0x9000, 4, 0xdead);
    l.ret();
    l.marker(MARKER_INPUT, 3);
    drop(l);
    assert_eq!(rec.finish().unwrap(), want.len() as u64);
    assert_eq!(TraceReader::open(std::fs::File::open(&p).unwrap()).unwrap().map(|e| e.unwrap()).collect::<Vec<_>>(), want);

    // address ranges + kind mask
    let cfg = RecorderConfig { ranges: vec![(0x1000, 0x2000)], kinds: kind::ALL & !(1 << kind::RET), ..Default::default() };
    let rec = Recorder::start(&p, cfg).unwrap();
    let mut l = rec.local();
    l.block(0x1500);
    l.block(0x3000);
    l.ret();
    l.write(0x1800, 1, 5);
    l.write(0x5000, 1, 5);
    l.marker(2, 9);
    drop(l);
    rec.finish().unwrap();
    let got: Vec<Event> = TraceReader::open(std::fs::File::open(&p).unwrap()).unwrap().map(|e| e.unwrap()).collect();
    assert_eq!(got, vec![Event::Block(0x1500), Event::Write { addr: 0x1800, size: 1, value: 5 }, Event::Marker { kind: 2, value: 9 }]);

    // sampling: every 2nd frame
    let rec = Recorder::start(&p, RecorderConfig { sample_every: 2, ..Default::default() }).unwrap();
    let mut l = rec.local();
    for f in 0..6u64 {
        l.marker(MARKER_FRAME, f);
        l.block(100 + f);
    }
    drop(l);
    rec.finish().unwrap();
    let blocks: Vec<u64> = TraceReader::open(std::fs::File::open(&p).unwrap())
        .unwrap()
        .filter_map(|e| if let Event::Block(a) = e.unwrap() { Some(a) } else { None })
        .collect();
    assert_eq!(blocks, vec![100, 102, 104]);
    std::fs::remove_file(&p).ok();
}

#[test]
fn recorder_threads_keep_per_thread_order() {
    let p = tmp("rec2.rft");
    let rec = Recorder::start(&p, RecorderConfig { buf_events: 100, ..Default::default() }).unwrap();
    let hs: Vec<_> = (0..3)
        .map(|_| {
            let mut l = rec.local();
            std::thread::spawn(move || {
                let t = l.tid() as u64;
                for i in 0..10_000u64 {
                    l.block((t << 32) | i);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(rec.finish().unwrap() as usize >= 30_000, true);
    let mut cur = 0u32;
    let mut per: Vec<Vec<u64>> = vec![vec![]; 3];
    for e in TraceReader::open(std::fs::File::open(&p).unwrap()).unwrap() {
        match e.unwrap() {
            Event::Thread(t) => cur = t,
            Event::Block(a) => {
                assert_eq!((a >> 32) as u32, cur, "block attributed to the wrong thread");
                per[cur as usize].push(a & 0xffff_ffff);
            }
            _ => {}
        }
    }
    for v in per {
        assert_eq!(v, (0..10_000).collect::<Vec<u64>>());
    }
    std::fs::remove_file(&p).ok();
}

#[test]
fn c_abi_session() {
    let p = tmp("rec3.rft");
    let cp = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    rf_trace_block(1); // before init: ignored
    rf_trace_add_range(0x100, 0x200);
    unsafe { assert_eq!(rf_trace_init(cp.as_ptr(), ARCH_AARCH64, 0x1000), 0) };
    rf_trace_block(0x150);
    rf_trace_block(0x999);
    rf_trace_call(0x180);
    rf_trace_ret();
    rf_trace_write(0x110, 8, 77);
    rf_trace_marker(MARKER_FRAME as u32, 3);
    assert_eq!(rf_trace_finish(), 5);
    let r = TraceReader::open(std::fs::File::open(&p).unwrap()).unwrap();
    assert_eq!((r.header.arch, r.header.image_base), (ARCH_AARCH64, 0x1000));
    let got: Vec<Event> = r.map(|e| e.unwrap()).collect();
    assert_eq!(got.len(), 5);
    assert_eq!(got[0], Event::Block(0x150));
    std::fs::remove_file(&p).ok();
}

fn import_all(imp: &Importer, text: &str) -> Vec<Event> {
    let mut w = TraceWriter::new(Vec::new(), Header::new(ARCH_X86, 0, "t"), false).unwrap();
    let st = imp.import(text.as_bytes(), &mut w).unwrap();
    assert_eq!(st.skipped, 0, "{:?}", st.first_error);
    read_all(w.finish().unwrap().0)
}

#[test]
fn text_importers_roundtrip() {
    let mut ev = gen(5000);
    ev.push(Event::Thread(3));
    ev.push(Event::Marker { kind: MARKER_INPUT, value: 12 });
    let csv: String = ev.iter().filter_map(format_csv).map(|l| l + "\n").collect();
    assert_eq!(import_all(&Importer::from_preset(Preset::Csv), &csv), ev);
    ev.push(Event::Regs(vec![(1, 5), (16, u64::MAX)]));
    let jl: String = ev.iter().map(|e| format_jsonl(e) + "\n").collect();
    assert_eq!(import_all(&Importer::from_preset(Preset::Jsonl), &jl), ev);
    let blocks: Vec<Event> = ev.iter().filter(|e| matches!(e, Event::Block(_))).cloned().collect();
    let hex: String = blocks.iter().map(|e| format!("{:x}\n", e.addr().unwrap())).collect();
    assert_eq!(import_all(&Importer::from_preset(Preset::Hex), &hex), blocks);
    let hex0x: String = blocks.iter().map(|e| format!("0x{:X}\n\n", e.addr().unwrap())).collect();
    assert_eq!(import_all(&Importer::from_preset(Preset::Hex), &hex0x), blocks);
}

#[test]
fn custom_pattern_skips_noise() {
    let imp = Importer::from_pattern(r"hook pc=0x(?P<addr>[0-9a-f]+) ", Some("block")).unwrap();
    let text = "boot ok\nhook pc=0x401000 sp=1\nnoise\nhook pc=0x401010 sp=2\n";
    let mut w = TraceWriter::new(Vec::new(), Header::new(ARCH_X86, 0, "t"), false).unwrap();
    let st = imp.import(text.as_bytes(), &mut w).unwrap();
    assert_eq!((st.imported, st.skipped), (2, 2));
    assert_eq!(read_all(w.finish().unwrap().0), vec![Event::Block(0x401000), Event::Block(0x401010)]);
    let imp = Importer::from_pattern(r"(?P<event>\w+) (?P<addr>[0-9a-f]+) (?P<value>\d+) (?P<size>\d)", None).unwrap();
    assert_eq!(imp.parse_line("write 1000 255 2").unwrap(), Some(Event::Write { addr: 0x1000, size: 2, value: 255 }));
}
