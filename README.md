# peload-rs

> 🦀 A small, backend-agnostic PE loader written in Rust.

`peload-rs` is a library for manually mapping PE images (DLL or EXE) from memory.

The crate does not depend on a specific operating system or runtime. Instead, you provide a backend implementing the `LoaderBackend` trait, which is responsible for operations such as reading and writing memory, allocating memory, reading files, executing code, changing page protections, and resolving system libraries.

Because of this design, the loader is fully compatible with `no_std` and can be integrated into many different environments.

## ✨ Features

* 🦀 Written in Rust
* 🚫 Fully `no_std` compatible
* 📦 Manual PE mapping from raw bytes
* 🔌 Backend abstraction through `LoaderBackend`
* 📚 Import resolution
* 🔁 Forwarded export resolution
* 🧩 Configurable section protections
* 🧵 Optional TLS callback execution
* ⚙️ Optional x64 unwind registration
* 📄 Optional PE header omission
* 🔍 Export lookup by name

## Backend

The loader itself does not perform any system calls.

Instead, the user provides a backend implementing `LoaderBackend`. The backend is responsible for:

* 📖 Reading memory
* ✍️ Writing memory
* 💾 Allocating and freeing memory
* 📂 Reading files
* 🔎 Resolving system library paths
* ▶️ Executing functions in the target environment

This allows the same loader to be reused in different contexts without changing the mapping logic.

Some operations are intentionally **not** part of `LoaderBackend`.

Features such as unwind registration, module enumeration, import reuse, or custom memory protection callbacks are configured through `LdrOption` using user-provided callbacks (`&dyn Fn(...)`). This keeps the backend focused on the minimal set of primitives required to interact with the target environment while allowing the loader to remain flexible.

## `process` feature

The optional `process` feature provides a backend implementation based on the [`winproc-rs`](https://github.com/0xryka/winproc-rs) crate.

It demonstrates how `LoaderBackend` can be implemented to manually map a PE image into another Windows process.

The implementation is mainly intended as a reference for writing custom backends.

## Example

```rust
use peload_rs::{Ldr, LdrOption};

// Implement LoaderBackend for your own environment.
let backend = MyBackend::new();

let image = backend.read_file("example.dll")?;

let mut loader = Ldr::new_from_static_bytes(
    backend,
    image,
    Some("C:\\example.dll".into()),
    Some("example.dll".into()),
    &LdrOption::default(),
)?;

// Optional.
loader.execute_dllmain(1, 0)?;
```

## Why another PE loader?

The goal of this crate is simply to separate the PE loading logic from the execution environment.

Instead of depending on Windows APIs directly, every interaction with the target environment goes through the `LoaderBackend` trait. More advanced or platform-specific behaviors are exposed through callbacks in `LdrOption`, allowing the core loader to remain generic and reusable.

## License

Licensed under the MIT License.
