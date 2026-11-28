# awc — Assembly Web Compiler

Pure-Rust (`#![forbid(unsafe_code)]`) byte-level WebAssembly & WebGPU WGSL compiler and inspector.

- **Byte-level Wasm binary core (`awc_core`)**: `zerocopy` header parsing, strict ULEB128 section decoding, custom/debug section stripping, custom section injection, and raw `.wasm` assembly.
- **Multi-language Wasm32 builds (`awc build`)**: Rust (`.rs`), C (`.c`), C++ (`.cpp`), and Zig (`.zig`) compiled directly to `wasm32` and stripped at the byte level.
- **WebGPU WGSL (`awc wgsl`)**: validated and reflected via `naga 30.0.2`.

```bash
awc build examples/add.rs -o dist/rs.wasm
awc build examples/add.c -o dist/c.wasm
awc build examples/add.zig -o dist/zig.wasm
awc emit-raw dist/raw.wasm
awc wgsl examples/compute.wgsl
```
