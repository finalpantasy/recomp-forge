# recomp-oracle

Differential oracle: runs a lifted function and a reference side by side on generated cases and
reports the first divergence. The reference is an interpreter in this crate, or Unicorn running
the original machine code (feature `unicorn`).

## License note

The crate source is MIT/Apache-2.0. The `unicorn` feature (on by default) links Unicorn Engine, which is
GPL-2.0. A binary built with that feature therefore falls under GPL-2.0 when distributed;
a build with `--no-default-features` does not link Unicorn and stays MIT/Apache-2.0. See `NOTICE`.

Windows build notes for the Unicorn feature are in `BUILDING.md`.

## Tests that need clang

`tests/dll.rs` (feature `unicorn`) looks for `x86_64-w64-mingw32-clang` in `RECOMP_CLANG_DIR`, then
on PATH, and prints a note and skips when it is missing.
