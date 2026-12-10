//! Service catalog for Switch IPC.
//!
//! ```toml
//! [service."example:srv"]            # service name as registered with the service manager
//! [[service."example:srv".command]]
//! id = 0
//! name = "GetValue"
//! in_raw = 4                         # bytes of raw request data (default 0)
//! out_raw = 8                        # bytes of raw response data (default 0)
//! buffers = ["in", "out"]            # each "in" or "out", optional ":note" suffix
//! in_handles = 0                     # copied/moved handles in the request
//! out_handles = 0
//! ```
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Command {
    pub id: u32,
    pub name: String,
    #[serde(default)]
    pub in_raw: u32,
    #[serde(default)]
    pub out_raw: u32,
    #[serde(default)]
    pub buffers: Vec<String>,
    #[serde(default)]
    pub in_handles: u32,
    #[serde(default)]
    pub out_handles: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Service {
    #[serde(default)]
    pub command: Vec<Command>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Catalog {
    #[serde(default)]
    pub service: BTreeMap<String, Service>,
}

impl Catalog {
    pub fn parse(text: &str) -> Result<Catalog> {
        let mut c: Catalog = toml::from_str(text).context("service catalog")?;
        for (sname, s) in &mut c.service {
            s.command.sort_by_key(|c| c.id);
            for w in s.command.windows(2) {
                if w[0].id == w[1].id {
                    bail!("service {sname}: duplicate command id {}", w[0].id);
                }
            }
            for cmd in &s.command {
                for b in &cmd.buffers {
                    let d = b.split(':').next().unwrap_or("");
                    if d != "in" && d != "out" {
                        bail!("service {sname} command {}: buffer must start with in or out: {b}", cmd.name);
                    }
                }
            }
        }
        Ok(c)
    }
}
