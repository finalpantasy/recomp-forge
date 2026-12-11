# recomp-mcp: drive recomp-forge from an AI agent

`recomp-mcp` is a stdio [Model Context Protocol](https://modelcontextprotocol.io) server. An agent
opens a binary once, then asks for functions, cross-references, strings, constants,
disassembly, lifted C, RTTI classes and lifter coverage as JSON, with no shell output to parse.

It links the recomp-forge crates as libraries (`recomp-core`, `recomp-cfg`, `recomp-db`,
`recomp-rtti`, `recomp-lift`, `recomp-coverage`, `recomp-sniff`). No Unicorn, no libclang.

```sh
cargo build --release -p recomp-mcp
claude mcp add recomp-forge -- target/release/recomp-mcp
```

Generic client config:

```json
{ "mcpServers": { "recomp-forge": { "command": "recomp-mcp", "args": [] } } }
```

The agent skill that goes with it is in `skills/recomp-forge/SKILL.md`.

## Behavior

- Inputs are read-only. The only write is `cfg_build` with an explicit `out` path.
- `open_binary` returns a `handle`; every other tool takes it. Reopening the same path (and
  program) returns the same handle with `"cached": true`. The cross-reference index lives in
  memory for the life of the server.
- Without a program.json, function discovery runs on the first query that needs it (or
  when you call `cfg_build`). On a 160k-function ELF that is about 6 s once.
- Addresses are `0x` hex strings or JSON numbers. Where a tool takes an address it also takes a
  function or symbol name. A bare decimal string is decimal; bare hex needs the `0x`.
- Lists are paged: `offset` and `limit` (default 50, max 500), plus a byte budget per page
  (about 40 KB). A result with `next_offset` has more rows; pass it back as `offset`.
- Errors are tool errors (`isError: true`) with a text message.

## Tools

Each example below is a real request and response from the integration test, which builds a
two-function ELF from bytes (`crates/recomp-mcp/tests/stdio.rs`). Responses are compact JSON
in the tool result's text content; they are shown here in the order the test runs them.

### open_binary

Load an ELF or PE file. Optional `program` (a program.json) replaces discovery. Optional `names` (a names.json from `recomp-names`) is loaded as by `load_names`.

```json
{"path": "fixture.elf"}
```
```json
{"handle":"b1","arch":"x86_64","format":"elf","base":"0x0","entry":"0x401000","sections":2,"exec_sections":1,"symbols":2,"open_ms":0,"analysis":"none yet: run cfg_build, or call any query tool and discovery runs on first use","path":"fixture.elf"}
```

### function_info

Bounds, blocks, callers, callees, strings, constants and imports for one function.
`addr_or_name` may be any address inside the function. Lists are capped by `limit` (default 25);
the `*_count` fields are exact.

```json
{"handle": "b1", "addr_or_name": "fn_alpha"}
```
```json
{"entry":"0x401000","name":"fn_alpha","start":"0x401000","end":"0x401012","size":18,"no_return":false,"jump_tables":0,"block_count":2,"blocks":[{"start":"0x401000","end":"0x40100c","edges":[["Call","0x401020"],["Fallthrough","0x40100c"]]},{"start":"0x40100c","end":"0x401012","edges":[["Return"]]}],"caller_count":0,"callers":[],"callee_count":1,"callees":[{"kind":"call","name":"fn_beta","target":"0x401020"}],"string_count":1,"strings":[{"addr":"0x402000","site":"0x401000","text":"hello_fixture_string"}],"constant_count":1,"constants":[{"site":"0x40100c","value":"0x12345678"}],"import_count":0,"imports":[],"named_data_refs":0}
```

### xrefs

References to an address (`direction: "to"`, the default) or from the function containing it
(`"from"`). Paged.

```json
{"handle": "b1", "addr": "fn_beta"}
```
```json
{"addr":"0x401020","name":"fn_beta","direction":"to","total":1,"offset":0,"returned":1,"items":[{"caller":"0x401000","caller_name":"fn_alpha","kind":"call","site":"0x401007","type":"call"}]}
```

### search_strings

Regex over strings (case-insensitive unless `case_sensitive`). Each hit lists the functions
that reference it. `raw: true` scans data sections instead (ASCII, UTF-16, UTF-8, Shift-JIS),
which finds strings nothing references.

```json
{"handle": "b1", "pattern": "FIXTURE"}
```
```json
{"mode":"referenced","total":1,"offset":0,"returned":1,"items":[{"addr":"0x402000","enc":"ascii","text":"hello_fixture_string","xrefs":[{"fn":"0x401000","fn_name":"fn_alpha","site":"0x401000"}]}]}
```

### find_constant

Sites that use a constant (sign-extended and truncated forms are matched too).

```json
{"handle": "b1", "value": "0x12345678"}
```
```json
{"value":"0x12345678","total":1,"offset":0,"returned":1,"items":[{"fn":"0x401000","fn_name":"fn_alpha","site":"0x40100c","value":"0x12345678"}]}
```

### disassemble

`count` instructions (default 20, max 500) from an address. Branch and RIP-relative targets
come back as `ref` and, when named, `ref_name`. x86, x86-64 and AArch64.

```json
{"handle": "b1", "addr": "fn_alpha", "count": 4}
```
```json
{"addr":"0x401000","name":"fn_alpha","arch":"x86_64","count":4,"instructions":[{"addr":"0x401000","bytes":"488d3df90f0000","ref":"0x402000","text":"lea rdi, [402000h]"},{"addr":"0x401007","bytes":"e814000000","ref":"0x401020","ref_name":"fn_beta","text":"call 0000000000401020h"},{"addr":"0x40100c","bytes":"b878563412","text":"mov eax, 12345678h"},{"addr":"0x401011","bytes":"c3","text":"ret"}]}
```

### lift_function

The C the lifter emits for the function containing the address, with `unhandled` and
`unhandled_at` for instructions it could not lift. Paged by lines (`offset`, `limit`, default
400). `optimize: false` skips the IR passes.

```json
{"handle": "b1", "addr": "fn_alpha"}
```
```json
{"entry":"0x401000","name":"fn_alpha","optimized":true,"instructions":4,"unhandled":0,"unhandled_at":[],"total_lines":29,"offset":0,"returned_lines":29,"c":"/* Generated by recomp-lift. Do not edit. */\n#include \"recomp_rt.h\"\n\nvoid f_401000(GuestRegsX64 *r, GuestMem *m);\n\n/* guest function 0x401000 */\nvoid f_401000(GuestRegsX64 *r, GuestMem *m) {\n  ...\n}\n"}
```

(The `c` text is shortened here; the real result has the whole function.)

### rtti_classes

C++ classes from MSVC or Itanium RTTI. `filter` is a case-insensitive substring of the class
name; `slots: true` adds vtable slot addresses. Paged. A binary with no RTTI returns an empty
list and a `note`.

```json
{"handle": "b1"}
```
```json
{"all_classes":0,"total":0,"offset":0,"returned":0,"items":[],"note":"no Itanium class type_info objects found"}
```

### coverage

Instruction mnemonics the lifter does not handle, with counts, the number of functions and the
first address. Whole program (a few seconds on 160k functions) or one function with `addr`.

```json
{"handle": "b1"}
```
```json
{"arch":"x86_64","functions_scanned":2,"instructions":6,"unhandled":0,"ms":0,"total":0,"offset":0,"returned":0,"items":[]}
```

### load_names

Load a `names.json` written by `recomp-names` for a handle (or pass `names` to `open_binary`).
`function_info` then adds a `generated` block (name, rule, confidence, evidence, alternatives)
and uses the generated name when the function has no name of its own.

```json
{"handle": "b1", "path": "names.json"}
```
```json
{"path":"names.json","names":2,"tool":"recomp-names 0.1.0"}
```

### find_function

Name to address. Case-insensitive regex over the generated names; optional `min_confidence`
and `rule` filters; paged like the other lists. Fails with a message naming `load_names` when
no names are loaded.

```json
{"handle": "b1", "name_pattern": "^Widget::", "min_confidence": 0.6}
```
```json
{"total":1,"offset":0,"returned":1,"items":[{"addr":"0x401000","name":"Widget::update","rule":"log","confidence":0.8,"evidence":"..."}]}
```

### names_stats

Named count, share of unnamed functions named, counts per rule, the loggers `recomp-names`
found, and counts per confidence band (`0.8+`, `0.6-0.8`, `0.4-0.6`, `below 0.4`).

```json
{"handle": "b1"}
```

### cfg_build

Run function discovery again and rebuild the index. Writes program.json only when `out` is
given.

```json
{"handle": "b1", "out": "program.json"}
```
```json
{"functions":2,"blocks":3,"jump_tables":0,"unresolved_indirect":0,"tail_calls":0,"no_return":0,"rounds":1,"analysis_ms":0,"index_ms":0,"total_ms":0,"wrote":"program.json"}
```

### close_binary

Drop a handle and free its memory.

```json
{"handle": "b1"}
```
```json
{"closed": true}
```

## Tests

`cargo test --release -p recomp-mcp` spawns the binary, performs the MCP handshake over stdio,
lists the tools and calls each one against the generated ELF. A manual latency run on a real
binary is an ignored test: set `RECOMP_MCP_SMOKE_ELF=<path>` and run it with `-- --ignored --nocapture`.
