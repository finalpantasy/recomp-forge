//! recomp-hle: generate HLE stub skeletons for the imports of a recompiled game.
pub mod codegen;
pub mod imports;
pub mod ipc;
pub mod sigs;

/// Source of the emitted `hle_rt.rs` prelude.
pub const HLE_RT: &str = include_str!("hle_rt.tpl");

use anyhow::Result;
use sigs::Sigs;

/// Starter signatures merged under the optional user file.
pub fn load_sigs(user: Option<&std::path::Path>) -> Result<Sigs> {
    let mut s = Sigs::starter();
    if let Some(p) = user {
        s.merge(Sigs::parse(&std::fs::read_to_string(p)?)?);
    }
    Ok(s)
}
pub mod lint;
pub mod sigdb;
