# Building with Unicorn on Windows (MSVC host)

`unicorn-engine-sys` needs cmake + ninja on PATH, and bindgen needs a libclang.dll
(set `LIBCLANG_PATH`, with its dependent DLLs next to the build script or on PATH).
Unicorn's cmake creates a symlink (`unicorn.o`), which fails without the symlink privilege
(`A required privilege is not held by the client`). Work around it with a local copy of the
crate whose `cmake/bundle_static.cmake` uses `-E copy` instead of `-E create_symlink`, and
`cargo --config patch.toml ...` with `[patch.crates-io] unicorn-engine-sys = { path = ... }`.
Or enable Windows Developer Mode.
