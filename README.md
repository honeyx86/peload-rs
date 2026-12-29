# peload-rs

**A lightweight, backend-agnostic PE loader written in Rust.**

`peload-rs` is a Rust library for manually mapping Portable Executable (PE) images, including DLLs and EXEs, directly from memory.

Designed with portability and flexibility in mind, the crate separates PE loading logic from the underlying execution environment. All platform-specific operations are delegated to a user-provided `LoaderBackend` implementation.

This architecture keeps the core loader independent of operating systems and runtime environments, making it suitable for `no_std` environments and custom execution backends.

## Usage

Add the following dependency to your `Cargo.toml`:

```toml
peload-rs = { git = "https://github.com/honeyx86/peload-rs.git", tag = "0.3.0" }
```
Replace 0.2.0 with the desired release tag.

## Features

- **`no_std` compatible** — designed for environments without the Rust standard library.
- **Backend agnostic** — platform-specific operations are abstracted through `LoaderBackend`.
- **Manual PE mapping** — load DLL and EXE images from raw bytes.
- **Import resolution** — resolve imported functions and dependencies.
- **Forwarded exports** — support forwarded export resolution.
- **Section protections** — configurable memory protections for PE sections.
- **TLS callbacks** — optional execution of TLS callbacks.
- **x64 unwind support** — optional runtime function table registration.
- **Header omission** — optionally remove PE headers after mapping.
- **Export lookup** — retrieve exported functions by name.

## Architecture

`peload-rs` is built around a separation of responsibilities between the loader and its execution backend.

The loader handles PE parsing, image mapping, relocations, imports, and other loading-related operations. The backend provides the primitives required to interact with the target environment.

### LoaderBackend

The `LoaderBackend` trait defines the interface between the loader and its execution environment.

Implementations are responsible for providing the following operations:

| Responsibility | Description |
|---|---|
| Memory reading | Read data from the target environment. |
| Memory writing | Write data to the target environment. |
| Memory allocation | Allocate memory for mapped images. |
| Memory deallocation | Release allocated memory. |
| File access | Read PE images from files. |
| Library resolution | Resolve system library paths. |
| Function execution | Execute functions in the target environment. |

The loader itself does not perform operating-system-specific system calls. All required interactions are delegated to the backend.

### Loader options

Some advanced operations are intentionally kept outside `LoaderBackend`.

Features such as unwind registration, module enumeration, import reuse, and custom memory protection handling are configured through `LdrOption`.

These features use user-provided callbacks (`&dyn Fn(...)`), allowing platform-specific behavior to be customized without expanding the backend interface.

This keeps `LoaderBackend` focused on essential operations while preserving extensibility.

## Optional features

### `process`

The optional `process` feature provides a Windows process backend built on top of [`winproc-rs`](https://github.com/0xryka/winproc-rs).

It demonstrates how `LoaderBackend` can be implemented to map PE images into another Windows process.

This implementation is primarily intended as a reference for developing custom backends.

## Usage

The following example demonstrates the basic loading workflow:

```rust
use peload_rs::{Ldr, LdrOption};

// Initialize your custom backend.
let backend = MyBackend::new();

// Read the PE image.
let image = backend.read_file("example.dll")?;

// Create the loader and map the image.
let mut loader = Ldr::new_from_pe_bytes(
    backend,
    image,
    Some("C:\\example.dll".into()),
    Some("example.dll".into()),
    &LdrOption::default(),
)?;

// Optionally execute the DLL entry point.
loader.execute_dllmain(1, 0)?;
