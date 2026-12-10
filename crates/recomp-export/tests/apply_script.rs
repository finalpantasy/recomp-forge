//! Syntax check for the Ghidra Java scripts: javac against Ghidra's jars when a JDK and Ghidra are
//! found (env `GHIDRA_HOME` and `JAVA_HOME`); otherwise the test prints a skip note and passes.

use std::path::{Path, PathBuf};
use std::process::Command;

fn jars(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                jars(&p, out);
            } else if p.extension().is_some_and(|x| x == "jar") {
                out.push(p);
            }
        }
    }
}

#[test]
fn scripts_compile_against_ghidra() {
    let (Ok(gh), Ok(jh)) = (std::env::var("GHIDRA_HOME"), std::env::var("JAVA_HOME")) else {
        eprintln!("SKIP: set GHIDRA_HOME and JAVA_HOME to compile the Ghidra scripts");
        return;
    };
    let javac = Path::new(&jh).join("bin").join(if cfg!(windows) { "javac.exe" } else { "javac" });
    if !javac.exists() {
        eprintln!("SKIP: no javac at {}", javac.display());
        return;
    }
    let mut cp = Vec::new();
    jars(&Path::new(&gh).join("Ghidra"), &mut cp);
    let sep = if cfg!(windows) { ";" } else { ":" };
    let cp = cp.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(sep);
    let out = std::env::temp_dir().join(format!("recomp-export-javac-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("ghidra");
    for f in ["ExportRecompForge.java", "ApplyRecompForge.java"] {
        let r = Command::new(&javac).arg("-nowarn").arg("-cp").arg(&cp).arg("-d").arg(&out).arg(dir.join(f)).output().unwrap();
        assert!(r.status.success(), "{f}: {}", String::from_utf8_lossy(&r.stderr));
    }
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn apply_script_is_bundled_and_never_python() {
    let s = recomp_export::GHIDRA_APPLY_SCRIPT;
    assert!(s.contains("class ApplyRecompForge"));
    assert!(s.contains("USER_DEFINED"));
    assert!(s.contains("--force"));
}
