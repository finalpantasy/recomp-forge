use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use recomp_core::{Addr, Image, Program};
use recomp_sigs::{apply_to_program, gen_file_bytes, match_image, Db, GenOptions, GenStats};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "recomp-sigs", version, about = "Function signatures from your own SDK/CRT libraries, matched in a game binary")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build a signature database from .obj/.o/.lib/.a files.
    Gen {
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        /// Skip patterns with fewer fixed bytes than this.
        #[arg(long, default_value_t = 16)]
        min_fixed: usize,
        /// Drop signatures whose pattern is shared by differently named functions.
        #[arg(long)]
        drop_collisions: bool,
        /// Also write the JSON export here.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Merge several databases.
    Merge {
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        drop_collisions: bool,
    },
    /// Find signatures in a binary.
    Match {
        binary: PathBuf,
        #[arg(long, required = true)]
        db: Vec<PathBuf>,
        /// Program JSON: only its function entries are tested.
        #[arg(long)]
        program: Option<PathBuf>,
        /// Write names into the program (needs --program) and save it here.
        #[arg(long)]
        apply: Option<PathBuf>,
        #[arg(long, default_value_t = 0.5)]
        min_confidence: f32,
        /// With --apply: replace names that already exist.
        #[arg(long)]
        overwrite: bool,
        /// Write the match JSON here instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Print a database.
    Dump {
        db: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Gen { inputs, output, min_fixed, drop_collisions, json } => {
            let opts = GenOptions { min_fixed, ..Default::default() };
            let (mut db, mut st) = (Db::new(), GenStats::default());
            for p in &inputs {
                let data = std::fs::read(p).with_context(|| p.display().to_string())?;
                if let Err(e) = gen_file_bytes(&data, &opts, &mut db, &mut st) {
                    eprintln!("skip {}: {e:#}", p.display());
                    st.unparsed += 1;
                }
            }
            let groups = db.dedupe();
            let dropped = if drop_collisions { db.drop_collisions() } else { 0 };
            db.save(&output)?;
            if let Some(j) = json {
                std::fs::write(j, db.to_json())?;
            }
            eprintln!(
                "{} objects, {} functions: kept {} (db {}), skipped {} short + {} low-entropy, {} unparsed members, {} collision groups ({} dropped)",
                st.objects, st.functions, st.kept, db.sigs.len(), st.skipped_short, st.skipped_low_entropy, st.unparsed, groups, dropped
            );
        }
        Cmd::Merge { inputs, output, drop_collisions } => {
            let dbs = inputs.iter().map(Db::load).collect::<Result<Vec<_>>>()?;
            let mut m = Db::merge(dbs);
            let dropped = if drop_collisions { m.drop_collisions() } else { 0 };
            m.save(&output)?;
            eprintln!("merged: {} signatures ({} collisions dropped)", m.sigs.len(), dropped);
        }
        Cmd::Match { binary, db, program, apply, min_confidence, overwrite, output } => {
            let db = Db::merge(db.iter().map(Db::load).collect::<Result<Vec<_>>>()?);
            let img = Image::load(&binary)?;
            let mut prog = program.as_ref().map(Program::load).transpose()?;
            let starts: Option<Vec<Addr>> = prog.as_ref().map(|p| p.functions.iter().map(|f| f.entry).collect());
            let rep = match_image(&db, &img, starts.as_deref());
            if let Some(out) = apply {
                let p = prog.as_mut().context("--apply needs --program")?;
                let n = apply_to_program(p, &rep, min_confidence, overwrite);
                p.save(&out)?;
                eprintln!("named {n} functions -> {}", out.display());
            }
            let json = serde_json::to_string_pretty(&rep)?;
            match output {
                Some(o) => std::fs::write(o, json)?,
                None => println!("{json}"),
            }
            eprintln!(
                "{} matches from {} signatures, {} positions in {:.1} ms ({} overlap-rejected)",
                rep.matches.len(), rep.stats.signatures, rep.stats.positions_scanned, rep.stats.millis, rep.stats.overlap_rejected
            );
        }
        Cmd::Dump { db, json } => {
            let d = Db::load(db)?;
            if json {
                println!("{}", d.to_json());
            } else {
                for s in &d.sigs {
                    let al = if s.aliases.is_empty() { String::new() } else { format!(" (also {})", s.aliases.join(", ")) };
                    println!("{:?} {} len={} fixed={} refs={}{}", s.arch, s.name, s.len(), s.fixed_bytes(), s.refs.len(), al);
                }
                eprintln!("{} signatures", d.sigs.len());
            }
        }
    }
    Ok(())
}
