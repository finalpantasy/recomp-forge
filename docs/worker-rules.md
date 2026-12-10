# Rules for every recomp-forge worker

1. **Your crate only.** Edit files under `crates/<your-crate>/` (and the extra paths your brief
   names). Never edit `crates/recomp-core`, the root `Cargo.toml`, `README.md` or another
   crate. If you need a change in `recomp-core`, write it under "Core requests" in your report
   and work around it locally (a local type or a helper in your crate).
2. **Rust only.** No Python, not even one-off scripts. Use `rg`, `fd`, `jq` or a Rust test for
   counting. A Ghidra script is Java (only the exporter worker writes one).
3. **Clean room.** This repo will be public. Do not read or copy from any proprietary
   translator or game repo on this machine (anything under `A:/dev/lr-xrc*`, `A:/dev/ffx-xrc`,
   `A:/dev/ff13-translator`, `F:/`). Write from public specifications (Arm ARM, Intel SDM,
   SwitchBrew-documented container layouts, PE/ELF specs) and your own knowledge. No game
   bytes, no SDK bytes, no keys in the repo.
4. **No DRM / anti-tamper removal, no key extraction, no piracy features.** Loading a keys file
   the user supplies is allowed only in `recomp-nx`.
5. **Fixtures are generated.** Tests build their own inputs (hand-assembled bytes, generated
   ELF/PE/containers). Nothing downloaded.
6. **Identity.** No personal names, emails or `C:\Users\...` paths in any file. Git commits use
   the repo-local identity already configured (`finalpantasy`); do not change git config.
7. **Builds take a turn.** Run every cargo build/test as
   `turn run --cpu 4 -- cargo <cmd> -p <your-crate>` with
   `CARGO_TARGET_DIR=A:/dev/recomp-forge-targets/<your-crate>` (no sccache: it failed here).
   Run it in the foreground with a 600000 ms tool timeout. If the tool call times out while
   `turn` is still waiting, run the same command again (it keeps its place for 10 minutes).
   Never `turn stop/release/set/enforce`. Prefer `cargo check` and `cargo test` (debug) while
   iterating; run `cargo test --release -p <crate>` once at the end.
8. **Processes.** Kill only processes you started, by PID (`taskkill /PID <pid> /T /F`).
   Never kill by name. Nothing over 10 minutes.
9. **Git.** Commit small steps on your branch in your worktree. Never commit `Cargo.lock`
   (it is ignored). Never push, never merge, never touch other branches or worktrees.
10. **Stop rule.** Stop after about 40 tool calls or when DONE WHEN holds, whichever is first,
    and report. Reporting a partial result honestly beats running on.
11. **Dependencies.** Add crates.io deps in your own crate's `Cargo.toml` (use
    `x.workspace = true` for the ones in the root `[workspace.dependencies]`: serde, serde_json,
    anyhow, thiserror, clap, object, iced-x86, rand, recomp-core). Pure-Rust deps preferred;
    a C dependency (Unicorn) only where the brief says so.
12. **CLI shape.** One binary per crate named like the crate (`recomp-cfg`), clap derive,
    `--json` or `-o file` for machine output, human summary on stderr, exit code 0 on success.

## Report format (your final message, nothing else)

```
STATUS: DONE | BLOCKED
CRATE: crates/<name>   BRANCH: <branch>   HEAD: <short hash>
TESTS: <the exact `test result:` summary line(s) from cargo test --release>
WORKS: <3-6 bullets>
MISSING: <what is not done or not verified>
CORE REQUESTS: <changes wanted in recomp-core, or none>
ASKS: <questions only the owner can answer, or none>
```

## The build queue is long

`turn` often has 20+ jobs waiting, so each build can wait 10 minutes or more. Batch your work:
write a whole module and its tests, then build once. Use `cargo check` sparingly. Do not
start a second `turn run` while one of yours is waiting.
