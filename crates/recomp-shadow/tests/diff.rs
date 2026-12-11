use recomp_shadow::align::{diff, Kind, Opts};
use recomp_shadow::model::Log;
use recomp_shadow::parse::{parse_any, parse_boot_log, parse_jsonl};

/// JSONL as the audit library writes it: (tid, symbol, string arg 0, return).
fn jsonl(calls: &[(u64, &str, Option<&str>, Option<u64>)]) -> String {
    let mut idx = std::collections::HashMap::new();
    let mut out = String::new();
    for (n, (t, s, st, r)) in calls.iter().enumerate() {
        let i = *idx.entry(*t).and_modify(|x| *x += 1).or_insert(0u64);
        let strs = st.map(|s| format!(",\"str\":{{\"0\":{s:?}}}")).unwrap_or_default();
        out += &format!("{{\"n\":{n},\"t\":{t},\"i\":{i},\"s\":\"{s}\",\"a\":[\"0x1000\",\"0x0\",\"0x0\",\"0x0\",\"0x0\",\"0x0\"]{strs}}}\n");
        if let Some(r) = r {
            out += &format!("{{\"t\":{t},\"x\":{i},\"r\":\"{r:#x}\"}}\n");
        }
    }
    out
}

fn c<'a>(t: u64, s: &'a str) -> (u64, &'a str, Option<&'a str>, Option<u64>) {
    (t, s, None, None)
}

fn run(o: &str, r: &str, opts: &Opts) -> recomp_shadow::align::Report {
    diff(&parse_jsonl(o).unwrap(), &parse_jsonl(r).unwrap(), opts)
}

#[test]
fn identical_logs_have_no_divergence() {
    let l = jsonl(&[c(1, "malloc"), c(1, "memcpy"), c(1, "free"), c(1, "open")]);
    let rep = run(&l, &l, &Opts::default());
    assert_eq!(rep.threads.len(), 1);
    assert!(rep.threads[0].divergences.is_empty());
    assert_eq!(rep.threads[0].matched, 4);
}

#[test]
fn timing_noise_and_pids_do_not_diverge() {
    let o = jsonl(&[c(10, "malloc"), c(10, "gettimeofday"), c(10, "clock_gettime"), c(10, "free"), c(10, "getpid"), c(10, "open")]);
    let r = jsonl(&[c(77, "malloc"), c(77, "free"), c(77, "open")]);
    let rep = run(&o, &r, &Opts::default());
    assert!(rep.threads[0].divergences.is_empty(), "{:?}", rep.threads[0].divergences);
}

#[test]
fn loop_lengths_may_differ() {
    let mut o = vec![c(1, "malloc")];
    o.extend((0..300).map(|_| c(1, "poll")));
    o.push(c(1, "free"));
    let mut r = vec![c(1, "malloc")];
    r.extend((0..40).map(|_| c(1, "poll")));
    r.push(c(1, "free"));
    let rep = run(&jsonl(&o), &jsonl(&r), &Opts::default());
    assert!(rep.threads[0].divergences.is_empty());
    assert_eq!(rep.threads[0].loop_run_mismatches, 1);
}

#[test]
fn different_symbol_is_reported_with_both_sides() {
    let o = jsonl(&[c(1, "malloc"), c(1, "memcpy"), c(1, "strlen"), c(1, "free"), c(1, "open"), c(1, "close")]);
    let r = jsonl(&[c(1, "malloc"), c(1, "memcpy"), c(1, "strnlen"), c(1, "free"), c(1, "open"), c(1, "close")]);
    let rep = run(&o, &r, &Opts::default());
    let d = &rep.threads[0].divergences;
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].kind, Kind::Symbol);
    assert_eq!(d[0].orig[0].sym, "strlen");
    assert_eq!(d[0].recomp[0].sym, "strnlen");
    assert_eq!(d[0].context, vec!["malloc", "memcpy"]);
}

#[test]
fn skipped_and_extra_calls_resync() {
    let o = jsonl(&[c(1, "a"), c(1, "b"), c(1, "c"), c(1, "d"), c(1, "e"), c(1, "f"), c(1, "g"), c(1, "h"), c(1, "i"), c(1, "j")]);
    // recompiled skips c,d and later adds x
    let r = jsonl(&[c(1, "a"), c(1, "b"), c(1, "e"), c(1, "f"), c(1, "g"), c(1, "x"), c(1, "h"), c(1, "i"), c(1, "j")]);
    let rep = run(&o, &r, &Opts::default());
    let d = &rep.threads[0].divergences;
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(d[0].kind, Kind::OrigOnly);
    assert_eq!(d[0].orig.iter().map(|c| c.sym.as_str()).collect::<Vec<_>>(), ["c", "d"]);
    assert_eq!(d[1].kind, Kind::RecompOnly);
    assert_eq!(d[1].recomp[0].sym, "x");
}

#[test]
fn string_arg_and_return_differences() {
    let o = jsonl(&[
        (1, "getenv", Some("HOME"), Some(0x7f00_0000_5000)),
        (1, "open", Some("/game/base.scs"), Some(3)),
        (1, "close", None, Some(0)),
        (1, "read", None, Some(0)),
    ]);
    let r = jsonl(&[
        (1, "getenv", Some("HOME"), Some(0x7f00_0000_9000)),
        (1, "open", Some("/game/base.scs"), Some(3)),
        (1, "close", None, Some(u64::MAX)),
        (1, "read", None, Some(0)),
    ]);
    let rep = run(&o, &r, &Opts::default());
    let d = &rep.threads[0].divergences;
    assert_eq!(d.len(), 1, "pointers differ but are not compared: {d:?}");
    assert_eq!(d[0].kind, Kind::Ret);
    assert_eq!(d[0].orig[0].sym, "close");
    assert_eq!(d[0].recomp[0].ret, Some(u64::MAX));

    let r2 = jsonl(&[(1, "getenv", Some("HOME"), None), (1, "open", Some("/game/other.scs"), Some(3)), (1, "close", None, None), (1, "read", None, None)]);
    let rep = run(&o, &r2, &Opts::default());
    assert_eq!(rep.threads[0].divergences[0].kind, Kind::Str);
}

#[test]
fn path_prefix_map_aligns_roots() {
    let o = jsonl(&[(1, "open", Some("/mnt/oracle/game/base.scs"), None), (1, "close", None, None), (1, "read", None, None), (1, "write", None, None)]);
    let r = jsonl(&[(1, "open", Some("/game/base.scs"), None), (1, "close", None, None), (1, "read", None, None), (1, "write", None, None)]);
    assert_eq!(run(&o, &r, &Opts::default()).threads[0].divergences[0].kind, Kind::Str);
    let opts = Opts { map_orig: vec![("/mnt/oracle/game".into(), "/game".into())], ..Default::default() };
    assert!(run(&o, &r, &opts).threads[0].divergences.is_empty());
}

#[test]
fn anchor_skips_original_init_phase() {
    let init: Vec<_> = (0..20).map(|i| c(1, ["ia", "ib", "ic", "id"][i % 4])).collect();
    let main = ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9"];
    let mut o = init.clone();
    o.extend(main.iter().map(|s| c(1, s)));
    let r: Vec<_> = main.iter().map(|s| c(1, s)).collect();
    let rep = run(&jsonl(&o), &jsonl(&r), &Opts::default());
    assert_eq!(rep.threads[0].anchor_skip, 20);
    assert!(rep.threads[0].divergences.is_empty());
}

#[test]
fn recompiled_log_ending_early_is_reported() {
    let o = jsonl(&[c(1, "a"), c(1, "b"), c(1, "c"), c(1, "d")]);
    let r = jsonl(&[c(1, "a"), c(1, "b")]);
    let rep = run(&o, &r, &Opts::default());
    assert_eq!(rep.threads[0].divergences[0].kind, Kind::RecompEnded);
    assert_eq!(rep.threads[0].divergences[0].orig[0].sym, "c");
}

#[test]
fn threads_pair_by_first_appearance_and_interleaving_is_free() {
    let o = jsonl(&[c(1, "m1"), c(1, "pthread_create"), c(2, "w1"), c(1, "m2"), c(2, "w2"), c(2, "w3"), c(1, "m3")]);
    // different tids, different interleaving, thread 2 diverges at w3
    let r = jsonl(&[c(9, "m1"), c(9, "pthread_create"), c(9, "m2"), c(9, "m3"), c(8, "w1"), c(8, "w2"), c(8, "wX")]);
    let rep = run(&o, &r, &Opts::default());
    assert_eq!(rep.threads.len(), 2);
    assert!(rep.threads[0].divergences.is_empty());
    // thread ordinal 1 in the recompiled log is tid 8 only if it appears second: it does (after tid 9).
    let d = &rep.threads[1].divergences;
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].orig[0].sym, "w3");
    assert_eq!(d[0].recomp[0].sym, "wX");
}

#[test]
fn legacy_boot_log_is_parsed() {
    let log = "image 0x400000..0x4693078\nrt: init\nsecure_getenv ignored line\narg: secure_getenv(\"GLIBCXX_TUNABLES\") fs=0x4e95100\ninit done, calling main\n\
call: SteamAPI_RestartAppIfNecessary\ncall: malloc\ncall: open\narg: open(\"/dev/urandom\") fs=0x4e95100\ncall: syscall 131\ncall: syscall\ntid: syscall a0=0x83 a1=0x1da9240 ret=0x0 fs=0x4e95100 host=ThreadId(3)\ncall: pthread_create\ntid: pthread_create a0=0x11e50e08 a1=0x4e94bf8 ret=0x0 fs=0x4e95100 host=ThreadId(3)\n";
    let l = parse_boot_log(log).unwrap();
    assert_eq!(l.calls.len(), 6);
    assert_eq!(l.calls[2].strs.get(&0).map(String::as_str), Some("/dev/urandom"));
    assert_eq!(l.calls[3].sym, "syscall_insn");
    assert_eq!(l.calls[3].args[0], Some(131));
    assert_eq!(l.calls[4].sym, "syscall");
    assert_eq!(l.calls[4].args[0], Some(0x83));
    assert_eq!(l.calls[4].tid, Some(3));
    assert!(!l.attributed);
    assert!(l.notes.iter().any(|n| n.contains("1 init-phase")));
    assert!(matches!(parse_any(log), Ok(Log { .. })));
}

#[test]
fn boot_log_against_original_reports_first_divergence() {
    let orig = jsonl(&[
        c(5, "__libc_start_main"),
        c(5, "SteamAPI_RestartAppIfNecessary"),
        c(5, "malloc"),
        (5, "open", Some("/dev/urandom"), Some(3)),
        c(5, "read"),
        c(5, "close"),
        c(5, "snprintf"),
        c(5, "strlen"),
        c(5, "malloc"),
        c(5, "free"),
        c(5, "pthread_create"),
        c(6, "w"),
        c(5, "later"),
    ]);
    let boot = "init done, calling main\ncall: SteamAPI_RestartAppIfNecessary\ncall: malloc\ncall: open\narg: open(\"/dev/urandom\") fs=0x1\ncall: read\ncall: close\ncall: snprintf\ncall: strcspn\ncall: malloc\ncall: free\ncall: pthread_create\n";
    let rep = diff(&parse_jsonl(&orig).unwrap(), &parse_boot_log(boot).unwrap(), &Opts::default());
    let d = &rep.threads[0].divergences;
    assert_eq!(d[0].kind, Kind::Symbol);
    assert_eq!(d[0].orig[0].sym, "strlen");
    assert_eq!(d[0].recomp[0].sym, "strcspn");
    assert_eq!(rep.threads[0].anchor_skip, 1);
}

#[test]
fn raw_syscall_instruction_lines_are_noise_and_short_loops_meet_long_ones() {
    let orig = jsonl(&[c(5, "a"), c(5, "calloc"), c(5, "memcpy"), c(5, "memcpy"), c(5, "memcpy"), c(5, "readlink"), c(5, "b"), c(5, "c")]);
    let mut boot = String::from("init done, calling main\ncall: a\ncall: syscall 131\ncall: calloc\n");
    for _ in 0..30 {
        boot += "call: memcpy\n";
    }
    boot += "call: readlink\ncall: b\ncall: c\n";
    let rep = diff(&parse_jsonl(&orig).unwrap(), &parse_boot_log(&boot).unwrap(), &Opts::default());
    assert!(rep.threads[0].divergences.is_empty(), "{:?}", rep.threads[0].divergences);
    assert_eq!(rep.threads[0].matched, 6);
}

#[test]
fn null_versus_non_null_pointer_return_is_a_divergence() {
    let o = jsonl(&[c(1, "a"), (1, "fopen", Some("/sys/x"), Some(0)), c(1, "b"), c(1, "c"), c(1, "d")]);
    let r = jsonl(&[c(1, "a"), (1, "fopen", Some("/sys/x"), Some(0x7f00_1234_0000)), c(1, "b"), c(1, "c"), c(1, "d")]);
    let rep = run(&o, &r, &Opts::default());
    let d = &rep.threads[0].divergences;
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].kind, Kind::Ret);
    assert!(d[0].note.contains("original returns NULL"));
}
