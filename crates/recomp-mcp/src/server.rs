//! rmcp glue: tool list, schemas and dispatch onto [`crate::tools::Registry`].

use crate::tools::{Args, Registry};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult, PaginatedRequestParams,
        ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
    ErrorData as McpError, RoleServer, ServerHandler,
};
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone, Default)]
pub struct Forge {
    reg: Arc<Registry>,
}

const INSTRUCTIONS: &str = "recomp-forge: query a game binary (ELF or PE, x86-64 / AArch64). Call open_binary first and pass the \
returned handle to every other tool. Addresses are 0x-prefixed hex strings or numbers; a function name works where an \
address is expected. Lists are paged: pass next_offset back as offset. Function discovery runs on the first query unless \
open_binary was given a program.json.";

fn schema(props: Value, required: &[&str]) -> Arc<serde_json::Map<String, Value>> {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), props);
    m.insert("required".into(), json!(required));
    Arc::new(m)
}

fn tool(name: &'static str, desc: &'static str, props: Value, required: &[&str]) -> Tool {
    let mut ann = ToolAnnotations::default();
    ann.read_only_hint = Some(name != "cfg_build");
    Tool::new(name, desc, schema(props, required)).with_annotations(ann)
}

/// The tools this server offers.
pub fn tools() -> Vec<Tool> {
    let handle = json!({"type": "string", "description": "Handle from open_binary"});
    let addr = json!({"type": ["string", "integer"], "description": "Address (0x hex string or number) or a function/symbol name"});
    let off = json!({"type": "integer", "description": "Rows to skip (use next_offset from the last page)"});
    let lim = json!({"type": "integer", "description": "Rows per page (default 50, max 500)"});
    vec![
        tool(
            "open_binary",
            "Load an ELF or PE file (read-only) and return a handle, arch and counts. Optional program.json from recomp-cfg or an exporter replaces discovery. Reopening the same path returns the cached handle.",
            json!({"path": {"type": "string"}, "program": {"type": "string", "description": "Path to program.json (optional)"}, "names": {"type": "string", "description": "Path to names.json from recomp-names (optional)"}}),
            &["path"],
        ),
        tool(
            "close_binary",
            "Drop a handle and free its index.",
            json!({"handle": handle}),
            &["handle"],
        ),
        tool(
            "cfg_build",
            "Run function discovery and rebuild the index. Returns function, block, jump-table and unresolved-jump counts. Writes program.json only when `out` is given.",
            json!({"handle": handle, "out": {"type": "string", "description": "Where to write program.json (optional)"}}),
            &["handle"],
        ),
        tool(
            "function_info",
            "One function: bounds, blocks, callers, callees, referenced strings and constants, imports called. Lists are capped by `limit` (default 25); counts are exact.",
            json!({"handle": handle, "addr_or_name": addr, "limit": lim}),
            &["handle", "addr_or_name"],
        ),
        tool(
            "xrefs",
            "References to an address (direction `to`, default: calls and data refs with the referencing function) or from the function containing it (`from`). Paged.",
            json!({"handle": handle, "addr": addr, "direction": {"type": "string", "enum": ["to", "from"]}, "offset": off, "limit": lim}),
            &["handle", "addr"],
        ),
        tool(
            "search_strings",
            "Regex search over strings; each hit lists the functions that reference it. `raw: true` instead scans data sections for unreferenced strings (ASCII, UTF-16, UTF-8, Shift-JIS). Case-insensitive unless case_sensitive.",
            json!({"handle": handle, "pattern": {"type": "string", "description": "Regex"}, "raw": {"type": "boolean"}, "case_sensitive": {"type": "boolean"}, "offset": off, "limit": lim}),
            &["handle", "pattern"],
        ),
        tool(
            "find_constant",
            "Functions and sites that use an immediate or constant value (sign-extended forms included).",
            json!({"handle": handle, "value": {"type": ["string", "integer"], "description": "Number or 0x hex string"}, "offset": off, "limit": lim}),
            &["handle", "value"],
        ),
        tool(
            "disassemble",
            "Disassemble `count` instructions (default 20, max 500) from an address, with branch and RIP-relative targets named.",
            json!({"handle": handle, "addr": addr, "count": {"type": "integer"}}),
            &["handle", "addr"],
        ),
        tool(
            "lift_function",
            "The C source the lifter emits for the function containing the address, plus unhandled instruction addresses. Paged by lines (offset, limit; default 400).",
            json!({"handle": handle, "addr": addr, "optimize": {"type": "boolean", "description": "Run IR passes (default true)"}, "offset": off, "limit": {"type": "integer"}}),
            &["handle", "addr"],
        ),
        tool(
            "rtti_classes",
            "C++ classes from MSVC or Itanium RTTI: kind, bases, vtables and slot counts. `filter` is a case-insensitive substring of the class name; `slots: true` adds slot addresses. Paged.",
            json!({"handle": handle, "filter": {"type": "string"}, "slots": {"type": "boolean"}, "offset": off, "limit": lim}),
            &["handle"],
        ),
        tool(
            "coverage",
            "Instruction mnemonics the lifter does not handle, with counts and first address. Whole program (can take seconds on large binaries) or one function via `addr`.",
            json!({"handle": handle, "addr": addr, "offset": off, "limit": lim}),
            &["handle"],
        ),
        tool(
            "load_names",
            "Load a names.json from recomp-names for this handle. function_info then returns a generated block (name, rule, confidence, evidence) and uses it as the name of unnamed functions.",
            json!({"handle": handle, "path": {"type": "string"}}),
            &["handle", "path"],
        ),
        tool(
            "find_function",
            "Name to address: case-insensitive regex over the generated names, with rule, confidence and evidence. Optional min_confidence and rule filters. Needs load_names. Paged.",
            json!({"handle": handle, "name_pattern": {"type": "string", "description": "Regex"}, "min_confidence": {"type": "number"}, "rule": {"type": "string"}, "offset": off, "limit": lim}),
            &["handle", "name_pattern"],
        ),
        tool(
            "names_stats",
            "Counts of generated names per rule and confidence band, the loggers found and the share of unnamed functions named.",
            json!({"handle": handle}),
            &["handle"],
        ),
    ]
}

impl ServerHandler for Forge {
    #[allow(deprecated)]
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.to_string();
        let args: Args = request.arguments.unwrap_or_default();
        let reg = self.reg.clone();
        let res = tokio::task::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reg.call(&name, &args)))
                .unwrap_or_else(|_| Err("internal panic while running the tool".to_string()))
        })
        .await
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(match res {
            Ok(v) => CallToolResult::success(vec![ContentBlock::text(v.to_string())]),
            Err(e) => CallToolResult::error(vec![ContentBlock::text(e)]),
        }
        .into())
    }
}
