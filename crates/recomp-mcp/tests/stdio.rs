//! Spawns the real binary, does the MCP handshake over stdio and drives the tools against a
//! generated ELF (built here byte by byte; no downloaded or game data).

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const TEXT: u64 = 0x40_1000;
const RODATA: u64 = 0x40_2000;
const STR: &str = "hello_fixture_string";

/// Two functions: `fn_alpha` loads a string, calls `fn_beta`, returns a constant; `fn_beta` returns 0.
fn fixture_elf() -> Vec<u8> {
    let mut code = vec![0xccu8; 0x24];
    // lea rdi, [rip + str]
    code[0..3].copy_from_slice(&[0x48, 0x8d, 0x3d]);
    code[3..7].copy_from_slice(&((RODATA as i64 - (TEXT as i64 + 7)) as i32).to_le_bytes());
    // call fn_beta (at TEXT+0x20)
    code[7] = 0xe8;
    code[8..12].copy_from_slice(&((0x20i64 - 0x0c) as i32).to_le_bytes());
    // mov eax, 0x12345678 ; ret
    code[12..17].copy_from_slice(&[0xb8, 0x78, 0x56, 0x34, 0x12]);
    code[17] = 0xc3;
    // fn_beta: xor eax, eax ; ret
    code[0x20..0x23].copy_from_slice(&[0x31, 0xc0, 0xc3]);

    let mut rodata = STR.as_bytes().to_vec();
    rodata.push(0);
    rodata.resize(0x20, 0);

    let strtab = b"\0fn_alpha\0fn_beta\0".to_vec();
    let sym = |name: u32, value: u64, size: u64| {
        let mut s = Vec::new();
        s.extend(name.to_le_bytes());
        s.extend([0x12, 0]); // GLOBAL FUNC
        s.extend(1u16.to_le_bytes()); // section 1 (.text)
        s.extend(value.to_le_bytes());
        s.extend(size.to_le_bytes());
        s
    };
    let mut symtab = vec![0u8; 24];
    symtab.extend(sym(1, TEXT, 0x20));
    symtab.extend(sym(10, TEXT + 0x20, 4));
    let shstr = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let (n_text, n_ro, n_sym, n_str, n_shs) = (1u32, 7, 15, 23, 31);

    let mut out = vec![0u8; 0x40];
    let place = |out: &mut Vec<u8>, d: &[u8]| {
        while out.len() % 16 != 0 {
            out.push(0);
        }
        let off = out.len() as u64;
        out.extend(d);
        off
    };
    let o_text = place(&mut out, &code);
    let o_ro = place(&mut out, &rodata);
    let o_sym = place(&mut out, &symtab);
    let o_str = place(&mut out, &strtab);
    let o_shs = place(&mut out, &shstr);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u64;
    let sh = |out: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: u64, size: u64, link: u32, info: u32, align: u64, ent: u64| {
        out.extend(name.to_le_bytes());
        out.extend(ty.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(addr.to_le_bytes());
        out.extend(off.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(link.to_le_bytes());
        out.extend(info.to_le_bytes());
        out.extend(align.to_le_bytes());
        out.extend(ent.to_le_bytes());
    };
    sh(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    sh(&mut out, n_text, 1, 0x6, TEXT, o_text, code.len() as u64, 0, 0, 16, 0);
    sh(&mut out, n_ro, 1, 0x2, RODATA, o_ro, rodata.len() as u64, 0, 0, 16, 0);
    sh(&mut out, n_sym, 2, 0, 0, o_sym, symtab.len() as u64, 4, 1, 8, 24);
    sh(&mut out, n_str, 3, 0, 0, o_str, strtab.len() as u64, 0, 0, 1, 0);
    sh(&mut out, n_shs, 3, 0, 0, o_shs, shstr.len() as u64, 0, 0, 1, 0);

    let mut h = Vec::new();
    h.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    h.extend([0u8; 8]);
    h.extend(2u16.to_le_bytes()); // ET_EXEC
    h.extend(0x3eu16.to_le_bytes()); // x86-64
    h.extend(1u32.to_le_bytes());
    h.extend(TEXT.to_le_bytes()); // entry
    h.extend(0u64.to_le_bytes()); // phoff
    h.extend(shoff.to_le_bytes());
    h.extend(0u32.to_le_bytes());
    h.extend(64u16.to_le_bytes()); // ehsize
    h.extend(0u16.to_le_bytes()); // phentsize
    h.extend(0u16.to_le_bytes()); // phnum
    h.extend(64u16.to_le_bytes()); // shentsize
    h.extend(6u16.to_le_bytes()); // shnum
    h.extend(5u16.to_le_bytes()); // shstrndx
    assert_eq!(h.len(), 64);
    out[..64].copy_from_slice(&h);
    out
}

struct Client {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
    next: u64,
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Client {
    fn spawn() -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_recomp-mcp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn recomp-mcp");
        let stdin = child.stdin.take().unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Client { child, stdin, rx, next: 0 }
    }

    fn send(&mut self, v: &Value) {
        writeln!(self.stdin, "{v}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self.rx.recv_timeout(Duration::from_secs(60)).expect("server reply within 60 s");
            let v: Value = serde_json::from_str(&line).expect("server wrote non-JSON on stdout");
            if v["id"] == json!(id) {
                assert!(v.get("error").is_none(), "{method} failed: {v}");
                return v["result"].clone();
            }
        }
    }

    /// Call a tool; returns (is_error, parsed JSON or the error text).
    fn tool(&mut self, name: &str, args: Value) -> (bool, Value) {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}));
        let text = r["content"][0]["text"].as_str().expect("text content").to_string();
        let is_err = r["isError"].as_bool().unwrap_or(false);
        let v = if is_err { Value::String(text) } else { serde_json::from_str(&text).expect("tool result is JSON") };
        (is_err, v)
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        let args_dbg = args.to_string();
        let (e, v) = self.tool(name, args);
        assert!(!e, "{name} returned an error: {v}");
        if std::env::var_os("RECOMP_MCP_PRINT").is_some() {
            println!("CALL {name} {args_dbg}\nRESP {v}");
        }
        v
    }
}

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("recomp-mcp-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn handshake_list_and_query_tools() {
    let dir = temp_dir();
    let elf = dir.join("fixture.elf");
    std::fs::write(&elf, fixture_elf()).unwrap();

    let mut c = Client::spawn();
    let init = c.request(
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
    );
    assert!(init["capabilities"]["tools"].is_object(), "server must advertise tools: {init}");
    assert!(init["instructions"].as_str().unwrap().contains("open_binary"));
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    // tools/list
    let list = c.request("tools/list", json!({}));
    let names: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for want in [
        "open_binary", "cfg_build", "function_info", "xrefs", "search_strings", "find_constant", "disassemble",
        "lift_function", "rtti_classes", "coverage",
    ] {
        assert!(names.contains(&want), "missing tool {want}: {names:?}");
    }
    let fi = list["tools"].as_array().unwrap().iter().find(|t| t["name"] == "function_info").unwrap();
    assert_eq!(fi["inputSchema"]["required"], json!(["handle", "addr_or_name"]));
    assert_eq!(fi["annotations"]["readOnlyHint"], json!(true));

    // open_binary
    let open = c.ok("open_binary", json!({"path": elf.to_str().unwrap()}));
    assert_eq!(open["arch"], "x86_64");
    assert_eq!(open["format"], "elf");
    let h = open["handle"].as_str().unwrap().to_string();
    let again = c.ok("open_binary", json!({"path": elf.to_str().unwrap()}));
    assert_eq!(again["handle"], json!(h));
    assert_eq!(again["cached"], json!(true));

    // function_info (runs discovery on first use)
    let f = c.ok("function_info", json!({"handle": h, "addr_or_name": "fn_alpha"}));
    assert_eq!(f["entry"], "0x401000");
    assert_eq!(f["name"], "fn_alpha");
    assert_eq!(f["callee_count"], 1, "{f}");
    assert_eq!(f["callees"][0]["name"], "fn_beta");
    assert_eq!(f["strings"][0]["text"], STR);
    assert!(f["constants"].as_array().unwrap().iter().any(|k| k["value"] == "0x12345678"), "{f}");
    let by_addr = c.ok("function_info", json!({"handle": h, "addr_or_name": "0x401005"}));
    assert_eq!(by_addr["entry"], "0x401000");
    assert_eq!(by_addr["queried"], "0x401005");

    // disassemble
    let d = c.ok("disassemble", json!({"handle": h, "addr": "fn_alpha", "count": 4}));
    let ins = d["instructions"].as_array().unwrap();
    assert_eq!(ins.len(), 4);
    assert!(ins[0]["text"].as_str().unwrap().starts_with("lea rdi"), "{d}");
    assert_eq!(ins[1]["text"], "call 0000000000401020h");
    assert_eq!(ins[1]["ref_name"], "fn_beta");
    assert!(ins[2]["text"].as_str().unwrap().contains("12345678h"));

    // xrefs, strings, constants
    let x = c.ok("xrefs", json!({"handle": h, "addr": "fn_beta"}));
    assert_eq!(x["total"], 1);
    assert_eq!(x["items"][0]["caller_name"], "fn_alpha");
    let s = c.ok("search_strings", json!({"handle": h, "pattern": "FIXTURE"}));
    assert_eq!(s["total"], 1, "{s}");
    assert_eq!(s["items"][0]["xrefs"][0]["fn_name"], "fn_alpha");
    let raw = c.ok("search_strings", json!({"handle": h, "pattern": "fixture", "raw": true}));
    assert_eq!(raw["items"][0]["addr"], "0x402000");
    let k = c.ok("find_constant", json!({"handle": h, "value": "0x12345678"}));
    assert_eq!(k["items"][0]["fn_name"], "fn_alpha");

    // lift, coverage, rtti
    let l = c.ok("lift_function", json!({"handle": h, "addr": "fn_alpha"}));
    assert!(l["c"].as_str().unwrap().contains("void "), "{l}");
    assert_eq!(l["unhandled"], 0);
    let cov = c.ok("coverage", json!({"handle": h}));
    assert!(cov["instructions"].as_u64().unwrap() >= 6);
    assert_eq!(cov["unhandled"], 0);
    let r = c.ok("rtti_classes", json!({"handle": h}));
    assert_eq!(r["all_classes"], 0);

    // cfg_build writes program.json only when asked, and open_binary can load it
    let prog = dir.join("program.json");
    let b = c.ok("cfg_build", json!({"handle": h, "out": prog.to_str().unwrap()}));
    assert_eq!(b["functions"], 2);
    assert!(prog.exists());
    let o2 = c.ok("open_binary", json!({"path": elf.to_str().unwrap(), "program": prog.to_str().unwrap()}));
    assert_eq!(o2["functions"], 2);
    assert_eq!(o2["analysis"], "program.json");

    // errors come back as tool errors the agent can read
    let (e, msg) = c.tool("function_info", json!({"handle": "nope", "addr_or_name": "0x1"}));
    assert!(e && msg.as_str().unwrap().contains("unknown handle"), "{msg}");
    let (e, msg) = c.tool("xrefs", json!({"handle": h, "addr": "no_such_symbol"}));
    assert!(e, "{msg}");

    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn paging_caps_and_next_offset() {
    let dir = temp_dir().join("paging");
    std::fs::create_dir_all(&dir).unwrap();
    let elf = dir.join("fixture.elf");
    std::fs::write(&elf, fixture_elf()).unwrap();
    let mut c = Client::spawn();
    c.request("initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}));
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let h = c.ok("open_binary", json!({"path": elf.to_str().unwrap()}))["handle"].as_str().unwrap().to_string();
    // The "." pattern matches every string; limit 1 must page.
    let all = c.ok("search_strings", json!({"handle": h, "pattern": ".", "raw": true, "limit": 1}));
    assert_eq!(all["returned"], 1);
    if all["total"].as_u64().unwrap() > 1 {
        assert_eq!(all["next_offset"], 1);
        let p2 = c.ok("search_strings", json!({"handle": h, "pattern": ".", "raw": true, "limit": 1, "offset": 1}));
        assert_ne!(all["items"][0]["addr"], p2["items"][0]["addr"]);
    }
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

/// Manual latency run on a real binary: `RECOMP_MCP_SMOKE_ELF=<path> cargo test --release -p recomp-mcp
/// --test stdio -- --ignored --nocapture`. Prints timings and a tools/list excerpt only.
#[test]
#[ignore]
fn smoke_real_binary_latency() {
    use std::time::Instant;
    let Ok(path) = std::env::var("RECOMP_MCP_SMOKE_ELF") else { return };
    let mut c = Client::spawn();
    c.request("initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}));
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let t = Instant::now();
    let list = c.request("tools/list", json!({}));
    println!("tools/list {:?}, {} bytes", t.elapsed(), list.to_string().len());
    println!("tools/list excerpt: {}", serde_json::to_string(&list["tools"][3]).unwrap());
    let t = Instant::now();
    let open = c.ok("open_binary", json!({"path": path}));
    println!("open_binary {:?}: {}", t.elapsed(), open);
    let h = open["handle"].as_str().unwrap().to_string();
    let t = Instant::now();
    let b = c.ok("cfg_build", json!({"handle": h}));
    println!("cfg_build {:?}: {}", t.elapsed(), b);
    let entry = open["entry"].as_str().unwrap().to_string();
    for (name, args) in [
        ("function_info", json!({"handle": h, "addr_or_name": entry})),
        ("function_info", json!({"handle": h, "addr_or_name": entry})),
        ("xrefs", json!({"handle": h, "addr": entry})),
        ("disassemble", json!({"handle": h, "addr": entry, "count": 20})),
        ("search_strings", json!({"handle": h, "pattern": "error"})),
        ("find_constant", json!({"handle": h, "value": "0x12345678"})),
        ("lift_function", json!({"handle": h, "addr": entry})),
        ("rtti_classes", json!({"handle": h, "limit": 5})),
        ("coverage", json!({"handle": h, "limit": 5})),
    ] {
        let t = Instant::now();
        let (e, v) = c.tool(name, args);
        let s = v.to_string();
        println!("{name} {:?} err={e} bytes={} head={}", t.elapsed(), s.len(), &s[..s.len().min(200)]);
    }
}

#[test]
fn names_tools() {
    let dir = temp_dir().join("names");
    std::fs::create_dir_all(&dir).unwrap();
    let elf = dir.join("fixture.elf");
    std::fs::write(&elf, fixture_elf()).unwrap();
    let names = dir.join("names.json");
    let nf = json!({"schema": 1, "tool": "recomp-names test", "arch": "x86_64",
        "stats": {"functions": 2, "unnamed_functions": 2, "named": 2, "share_of_unnamed": 1.0, "by_rule": {"log": {"candidates": 1, "named": 1}}, "loggers": [], "seconds_scan": 0.0, "seconds_rules": 0.0},
        "names": [
            {"addr": "0x401000", "name": "Widget::update", "ident": "Widget_update", "confidence": 0.8, "rule": "log", "evidence": "generated"},
            {"addr": "0x401020", "name": "wrap_free", "ident": "wrap_free", "confidence": 0.5, "rule": "import-wrapper", "evidence": "generated"}]});
    std::fs::write(&names, nf.to_string()).unwrap();

    let mut c = Client::spawn();
    c.request("initialize", json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}));
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let list = c.request("tools/list", json!({}));
    let tn: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for want in ["load_names", "find_function", "names_stats"] {
        assert!(tn.contains(&want), "missing {want}");
    }
    let (e, msg) = {
        let open = c.ok("open_binary", json!({"path": elf.to_str().unwrap()}));
        let h = open["handle"].as_str().unwrap().to_string();
        c.tool("find_function", json!({"handle": h, "name_pattern": "x"}))
    };
    assert!(e && msg.as_str().unwrap().contains("load_names"), "{msg}");
    let open = c.ok("open_binary", json!({"path": elf.to_str().unwrap()}));
    let h = open["handle"].as_str().unwrap().to_string();
    let l = c.ok("load_names", json!({"handle": h, "path": names.to_str().unwrap()}));
    assert_eq!(l["names"], 2);
    let f = c.ok("find_function", json!({"handle": h, "name_pattern": "^widget::"}));
    assert_eq!(f["total"], 1);
    assert_eq!(f["items"][0]["addr"], "0x401000");
    assert_eq!(f["items"][0]["rule"], "log");
    let none = c.ok("find_function", json!({"handle": h, "name_pattern": "wrap", "min_confidence": 0.9}));
    assert_eq!(none["total"], 0);
    let s = c.ok("names_stats", json!({"handle": h}));
    assert_eq!(s["named"], 2);
    assert_eq!(s["confidence_bands"]["0.8+"], 1);
    let fi = c.ok("function_info", json!({"handle": h, "addr_or_name": "0x401000"}));
    assert_eq!(fi["generated"]["name"], "Widget::update");
    assert_eq!(fi["generated"]["confidence"], 0.8);
    // names path on open_binary
    let o2 = c.ok("open_binary", json!({"path": elf.to_str().unwrap(), "names": names.to_str().unwrap()}));
    assert_eq!(o2["cached"], json!(true));
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}
