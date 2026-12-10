//! Generated fixtures: a C program with descriptor arrays and a registration function is compiled
//! with clang for PE (mingw) and ELF (linux), then scanned. Skips with a note when clang is absent.

use recomp_tables::{load, scan, Options};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const SRC: &str = r#"
typedef unsigned int u32; typedef unsigned short u16;
typedef struct { const char *name; u32 offset; u16 type; u16 size; } Desc;
#define OFS(S, m) __builtin_offsetof(S, m)
#define SZ(S, m) ((u16)sizeof(((S *)0)->m))
#define F(S, m, t) { #m, OFS(S, m), t, SZ(S, m) }
struct Truck { int id; float speed; double mass; char tag[12]; unsigned short gear; void *next; };
struct Wheel { float radius; float width; int count; unsigned char flags; double grip; };
struct Cam { int fov; int mode; float near_z; float far_z; short extra; };
const Desc truck_desc[] = { F(struct Truck, id, 1), F(struct Truck, speed, 2), F(struct Truck, mass, 3),
  F(struct Truck, tag, 4), F(struct Truck, gear, 5), F(struct Truck, next, 6) };
Desc wheel_desc[] = { F(struct Wheel, grip, 3), F(struct Wheel, radius, 2), F(struct Wheel, flags, 7),
  F(struct Wheel, count, 1), F(struct Wheel, width, 2) };
const Desc cam_desc[] = { F(struct Cam, fov, 1), F(struct Cam, mode, 1),
  F(struct Cam, near_z, 2), F(struct Cam, far_z, 2), F(struct Cam, extra, 9) };
struct Cls { const char *cname; const Desc *fields; u32 n; };
const struct Cls classes[] = { {"Truck", truck_desc, 6}, {"Wheel", wheel_desc, 5}, {"Cam", cam_desc, 5} };

/* control section: must produce no table */
const u32 ctl_ints[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
const char *ctl_names[] = { "ctl_alpha", "ctl_beta", "ctl_gamma", "ctl_delta", "ctl_eps" };
struct S3 { const char *a, *b, *c; };
const struct S3 ctl_strs[] = { {"ctl_s1", "ctl_s2", "ctl_s3"}, {"ctl_s4", "ctl_s5", "ctl_s6"}, {"ctl_s7", "ctl_s8", "ctl_s9"} };

volatile unsigned long sink_a, sink_b;
__attribute__((noinline)) void reg(void *o, const char *n, unsigned off) { sink_a = (unsigned long)n; sink_b = off + (unsigned long)o; }
void register_all(void *o) {
  reg(o, "reg_id", OFS(struct Truck, id));
  reg(o, "reg_speed", OFS(struct Truck, speed));
  reg(o, "reg_mass", OFS(struct Truck, mass));
  reg(o, "reg_tag", OFS(struct Truck, tag));
  reg(o, "reg_gear", OFS(struct Truck, gear));
  reg(o, "reg_next", OFS(struct Truck, next));
}
void _start(void) { register_all(0); for (;;) {} }
"#;

fn clang_dir() -> Option<PathBuf> {
    let from_env = std::env::var_os("RECOMP_CLANG_DIR").map(PathBuf::from);
    let from_path = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p).find(|d| d.join("clang.exe").exists() || d.join("clang").exists())
    });
    from_env.or(from_path)
}

fn build(dir: &Path, target: &str, out: &Path) -> bool {
    let exe = if dir.join("clang.exe").exists() { dir.join("clang.exe") } else { dir.join("clang") };
    let src = out.with_extension("c");
    std::fs::write(&src, SRC).unwrap();
    let mut c = Command::new(exe);
    c.arg(format!("--target={target}")).args(["-O1", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", "-Wl,-e,_start"]);
    if target.contains("linux") {
        c.args(["-static", "-no-pie"]);
    } else {
        c.arg("-Wl,--subsystem,console");
    }
    c.arg("-o").arg(out).arg(&src);
    let o = c.output().expect("run clang");
    if !o.status.success() {
        eprintln!("note: clang could not build for {target}, skipping:\n{}", String::from_utf8_lossy(&o.stderr));
        return false;
    }
    true
}

fn expect() -> Vec<(&'static str, Vec<(&'static str, u64, u64, u64)>)> {
    // (name, offset, type, size) per table, offsets from a 64-bit layout
    vec![
        ("truck", vec![("id", 0, 1, 4), ("speed", 4, 2, 4), ("mass", 8, 3, 8), ("tag", 16, 4, 12), ("gear", 28, 5, 2), ("next", 32, 6, 8)]),
        ("wheel", vec![("grip", 16, 3, 8), ("radius", 0, 2, 4), ("flags", 12, 7, 1), ("count", 8, 1, 4), ("width", 4, 2, 4)]),
        ("cam", vec![("fov", 0, 1, 4), ("mode", 4, 1, 4), ("near_z", 8, 2, 4), ("far_z", 12, 2, 4), ("extra", 16, 9, 2)]),
    ]
}

fn check(target: &str) {
    let Some(dir) = clang_dir() else {
        eprintln!("note: clang not found (set RECOMP_CLANG_DIR), skipping {target}");
        return;
    };
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let ext = if target.contains("mingw") { "exe" } else { "elf" };
    let out = out_dir.join(format!("fixture_{}.{ext}", target.split('-').nth(2).unwrap()));
    if !build(&dir, target, &out) {
        return;
    }
    let img = load(&out).unwrap();
    let rep = scan(&img, &Options::default());
    eprintln!("{target}: {}", rep.summary());
    for (_, rows) in expect() {
        let t = rep
            .tables
            .iter()
            .find(|t| t.entries.len() == rows.len() && t.entries[0].name == rows[0].0)
            .unwrap_or_else(|| panic!("{target}: no table starting with {}\n{}", rows[0].0, recomp_tables::layout(&rep)));
        for (e, (n, o, ty, sz)) in t.entries.iter().zip(&rows) {
            assert_eq!((e.name.as_str(), e.offset, e.type_id, e.size), (*n, Some(*o), Some(*ty), Some(*sz)), "{target} table {}", t.addr);
        }
    }
    // exactly the three descriptor tables plus the class registry; nothing from the control section
    assert_eq!(rep.tables.len(), 4, "{target}: {:#?}", rep.tables.iter().map(|t| (&t.shape, t.rows)).collect::<Vec<_>>());
    for t in &rep.tables {
        assert!(t.entries.iter().all(|e| !e.name.starts_with("ctl_")), "{target}: control strings in a table");
    }
    let reg = rep.tables.iter().find(|t| t.entries.iter().any(|e| e.name == "Truck")).expect("class registry");
    assert_eq!(reg.rows, 3);
    // the three descriptor tables share one shape
    let truck = rep.tables.iter().find(|t| t.entries[0].name == "id").unwrap();
    assert_eq!(rep.tables.iter().filter(|t| t.shape == truck.shape).count(), 3, "{}", truck.shape);
    // code registration form
    assert_eq!(rep.code_tables.len(), 1, "{target}");
    let got: BTreeSet<(String, u64)> = rep.code_tables[0].entries.iter().map(|e| (e.name.clone(), e.offset)).collect();
    let want: BTreeSet<(String, u64)> =
        [("reg_id", 0), ("reg_speed", 4), ("reg_mass", 8), ("reg_tag", 16), ("reg_gear", 28), ("reg_next", 32)].iter().map(|(n, o)| (n.to_string(), *o)).collect();
    assert_eq!(got, want, "{target} {:#?}", rep.code_tables);
    let lay = recomp_tables::layout(&rep);
    assert!(lay.contains("far_z @ 0xc : t2"), "{lay}");
}

#[test]
fn pe_mingw() {
    check("x86_64-w64-mingw32");
}

#[test]
fn elf_linux() {
    check("x86_64-linux-gnu");
}
