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

## Native-hardware reference (Windows x86-64 hosts)

`--ref native` (and `recomp-oracle compare-refs <case>` for native vs Unicorn) runs the case's original
x86-64 code directly on the host CPU through a `global_asm!` trampoline (`src/native.rs`). Regions are
mapped with `VirtualAlloc` at their own guest addresses, so the case is never relocated; a case whose
addresses are taken in the process is refused. Faults (access violation, #DE, int3) come back as skipped
inputs. Hardware rules apply (SSE NaN operand selection, rcp/rsqrt approximations of the host CPU,
undefined flags as the host leaves them). No instruction limit: corpus code only, never game code.
