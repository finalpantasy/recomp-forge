//! recomp-mcp: stdio MCP server over the recomp-forge libraries.
//! Run it from an MCP client (`claude mcp add recomp-forge -- recomp-mcp`); it reads JSON-RPC
//! on stdin and writes on stdout, so nothing else may print to stdout.

use rmcp::{ServiceExt, transport::stdio};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("recomp-mcp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let server = recomp_mcp::server::Forge::default().serve(stdio()).await?;
    server.waiting().await?;
    Ok(())
}
