//! `awc` — Assembly Web Compiler CLI (`#![forbid(unsafe_code)]`).
//!
//! Compiles Rust (`.rs`), C (`.c`), C++ (`.cpp`), and Zig (`.zig`) directly to `wasm32`,
//! strips debug/custom bloat at the byte level via `awc_core`, validates WebGPU WGSL via `naga 30.0.2`,
//! and emits compact JSON diagnostics.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use awc_core::{
    assemble_add_i32_wasm,
    binfmt::sniff_binary,
    disasm::{assemble_unoptimized_sample_wasm, disassemble_wasm, optimize_and_reassemble_wasm},
    ingest::{convert_to_markdown, ingest_directory},
    inject_custom_section, inspect_wasm, strip_custom_sections, validate_wgsl,
};

fn which_version(bin: &str, flag: &str) -> Option<String> {
    Command::new(bin)
        .arg(flag)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            s.lines().next().map(str::to_owned)
        })
}

fn compile_source(src: &Path, out: &Path, strip: bool) -> Result<(), String> {
    let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("");
    let raw_out = if strip {
        out.with_extension("raw.wasm")
    } else {
        out.to_path_buf()
    };

    let status = match ext {
        "rs" => Command::new("rustc")
            .args([
                "--target",
                "wasm32-unknown-unknown",
                "--crate-type",
                "cdylib",
                "-C",
                "opt-level=z",
                "-C",
                "lto=thin",
                "-o",
            ])
            .arg(&raw_out)
            .arg(src)
            .status()
            .map_err(|e| format!("failed to spawn rustc: {e}"))?,
        "c" => Command::new("clang")
            .args([
                "--target=wasm32",
                "-O3",
                "-nostdlib",
                "-Wl,--no-entry",
                "-Wl,--export-all",
                "-o",
            ])
            .arg(&raw_out)
            .arg(src)
            .status()
            .map_err(|e| format!("failed to spawn clang: {e}"))?,
        "cpp" | "cc" => Command::new("clang++")
            .args([
                "--target=wasm32",
                "-O3",
                "-nostdlib",
                "-fno-exceptions",
                "-fno-rtti",
                "-Wl,--no-entry",
                "-Wl,--export-all",
                "-o",
            ])
            .arg(&raw_out)
            .arg(src)
            .status()
            .map_err(|e| format!("failed to spawn clang++: {e}"))?,
        "zig" => Command::new("zig")
            .args([
                "build-exe",
                "-target",
                "wasm32-freestanding",
                "-OReleaseSmall",
                "-fno-entry",
                "--export=add",
            ])
            .arg(format!("-femit-bin={}", raw_out.display()))
            .arg(src)
            .status()
            .map_err(|e| format!("failed to spawn zig: {e}"))?,
        other => {
            return Err(format!(
                "unsupported source extension `.{other}` (expected .rs, .c, .cpp, .zig)"
            ));
        }
    };

    if !status.success() {
        return Err(format!("compiler exited with status {status}"));
    }

    let raw_bytes = fs::read(&raw_out).map_err(|e| format!("read {}: {e}", raw_out.display()))?;
    let final_bytes = if strip {
        let stripped = strip_custom_sections(&raw_bytes).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&raw_out);
        fs::write(out, &stripped).map_err(|e| format!("write {}: {e}", out.display()))?;
        stripped
    } else {
        raw_bytes.clone()
    };

    let info = inspect_wasm(&final_bytes).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": true,
            "source": src.display().to_string(),
            "output": out.display().to_string(),
            "rawBytes": raw_bytes.len(),
            "finalBytes": final_bytes.len(),
            "savedBytes": raw_bytes.len().saturating_sub(final_bytes.len()),
            "exports": info.exports,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("doctor") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "binary": "awc",
                    "version": env!("CARGO_PKG_VERSION"),
                    "toolchains": {
                        "rustc": which_version("rustc", "--version"),
                        "clang": which_version("clang", "--version"),
                        "wasm_ld": which_version("wasm-ld", "--version"),
                        "zig": which_version("zig", "version"),
                        "nasm": which_version("nasm", "-v"),
                        "wasm_tools": which_version("wasm-tools", "--version"),
                        "wasm_opt": which_version("wasm-opt", "--version"),
                        "bun": which_version("bun", "--version"),
                    }
                }))
                .unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Some("asm") => {
            let (Some(src), Some(out)) = (args.get(1), args.get(2)) else {
                eprintln!(
                    "usage: awc asm <src.asm> <out> [elf64|win64|macho64|bin|...] [-I dir]..."
                );
                return ExitCode::from(2);
            };
            let fmt = args.get(3).map_or("elf64", String::as_str);
            let mut cmd = Command::new("nasm");
            cmd.args(["-f", fmt, "-Ox", "-o", out, src]);
            let mut it = args.iter().skip(4);
            while let Some(a) = it.next() {
                if a == "-I" {
                    if let Some(d) = it.next() {
                        cmd.arg(format!("-I{d}/"));
                    }
                } else {
                    cmd.arg(a);
                }
            }
            match cmd.status() {
                Ok(st) if st.success() => {
                    let size = fs::metadata(out).map_or(0, |m| m.len());
                    println!(
                        "{}",
                        serde_json::json!({"ok": true, "format": fmt, "output": out, "bytes": size})
                    );
                    ExitCode::SUCCESS
                }
                Ok(st) => {
                    eprintln!("awc asm: nasm exited with {st}");
                    ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("awc asm: cannot spawn nasm: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("wat") => {
            let (Some(src), Some(out)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: awc wat <in.wat> <out.wasm>");
                return ExitCode::from(2);
            };
            match Command::new("wasm-tools")
                .args(["parse", src, "-o", out])
                .status()
            {
                Ok(st) if st.success() => {
                    let size = fs::metadata(out).map_or(0, |m| m.len());
                    println!(
                        "{}",
                        serde_json::json!({"ok": true, "output": out, "bytes": size})
                    );
                    ExitCode::SUCCESS
                }
                _ => {
                    eprintln!("awc wat: wasm-tools parse failed");
                    ExitCode::FAILURE
                }
            }
        }
        Some("inspect") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: awc inspect <file.wasm>");
                return ExitCode::from(2);
            };
            let Ok(bytes) = fs::read(path) else {
                eprintln!("awc inspect: cannot read `{path}`");
                return ExitCode::FAILURE;
            };
            match inspect_wasm(&bytes) {
                Ok(info) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&info).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc inspect error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("strip") => {
            let (Some(inp), Some(out)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: awc strip <in.wasm> <out.wasm>");
                return ExitCode::from(2);
            };
            let Ok(bytes) = fs::read(inp) else {
                eprintln!("awc strip: cannot read `{inp}`");
                return ExitCode::FAILURE;
            };
            match strip_custom_sections(&bytes) {
                Ok(stripped) => {
                    if let Err(e) = fs::write(out, &stripped) {
                        eprintln!("awc strip: write `{out}` failed: {e}");
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "before": bytes.len(),
                            "after": stripped.len(),
                            "saved": bytes.len().saturating_sub(stripped.len())
                        })
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc strip error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("inject") => {
            let (Some(inp), Some(name), Some(payload_file), Some(out)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            else {
                eprintln!("usage: awc inject <in.wasm> <section_name> <payload_file> <out.wasm>");
                return ExitCode::from(2);
            };
            let (Ok(wasm), Ok(payload)) = (fs::read(inp), fs::read(payload_file)) else {
                eprintln!("awc inject: failed to read input files");
                return ExitCode::FAILURE;
            };
            match inject_custom_section(&wasm, name, &payload) {
                Ok(next) => {
                    if let Err(e) = fs::write(out, &next) {
                        eprintln!("awc inject: write `{out}` failed: {e}");
                        return ExitCode::FAILURE;
                    }
                    println!("{}", serde_json::json!({ "ok": true, "bytes": next.len() }));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc inject error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("emit-raw") => {
            let Some(out) = args.get(1) else {
                eprintln!("usage: awc emit-raw <out.wasm>");
                return ExitCode::from(2);
            };
            let wasm = assemble_add_i32_wasm();
            if let Err(e) = fs::write(out, &wasm) {
                eprintln!("awc emit-raw: write `{out}` failed: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "{}",
                serde_json::json!({ "ok": true, "bytes": wasm.len(), "output": out })
            );
            ExitCode::SUCCESS
        }
        Some("wgsl") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: awc wgsl <file.wgsl>");
                return ExitCode::from(2);
            };
            let Ok(src) = fs::read_to_string(path) else {
                eprintln!("awc wgsl: cannot read `{path}`");
                return ExitCode::FAILURE;
            };
            match validate_wgsl(&src) {
                Ok(info) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&info).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc wgsl error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("build") => {
            let Some(src) = args.get(1) else {
                eprintln!("usage: awc build <file.rs|file.c|file.cpp|file.zig> -o <out.wasm>");
                return ExitCode::from(2);
            };
            let out = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| PathBuf::from(&w[1]))
                .unwrap_or_else(|| Path::new(src).with_extension("wasm"));
            match compile_source(Path::new(src), &out, true) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("awc build error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("convert") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: awc convert <file_or_dir> [-o out.md]");
                return ExitCode::from(2);
            };
            let target = Path::new(path);
            let out_path = args
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| PathBuf::from(&w[1]));
            let (summary_json, markdown) = if target.is_dir() {
                match ingest_directory(target, 512) {
                    Ok(digest) => {
                        let md = digest.markdown.clone();
                        (
                            serde_json::json!({ "ok": true, "mode": "dir", "files": digest.files, "totalBytes": digest.total_bytes, "byKind": digest.by_kind }),
                            md,
                        )
                    }
                    Err(e) => {
                        eprintln!("awc convert dir error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                let Ok(bytes) = fs::read(target) else {
                    eprintln!("awc convert: cannot read `{path}`");
                    return ExitCode::FAILURE;
                };
                let (cls, md) = convert_to_markdown(&bytes, Some(target));
                (
                    serde_json::json!({ "ok": true, "mode": "file", "classification": cls, "markdownBytes": md.len() }),
                    md,
                )
            };
            if let Some(out) = out_path {
                if let Err(e) = fs::write(&out, &markdown) {
                    eprintln!("awc convert: write `{}` failed: {e}", out.display());
                    return ExitCode::FAILURE;
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary_json).unwrap_or_default()
                );
            } else {
                print!("{markdown}");
            }
            ExitCode::SUCCESS
        }
        Some("sniff") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: awc sniff <binary_file>");
                return ExitCode::from(2);
            };
            let Ok(bytes) = fs::read(path) else {
                eprintln!("awc sniff: cannot read `{path}`");
                return ExitCode::FAILURE;
            };
            let info = sniff_binary(&bytes);
            println!(
                "{}",
                serde_json::to_string_pretty(&info).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Some("disasm") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: awc disasm <file.wasm>");
                return ExitCode::from(2);
            };
            let Ok(bytes) = fs::read(path) else {
                eprintln!("awc disasm: cannot read `{path}`");
                return ExitCode::FAILURE;
            };
            match disassemble_wasm(&bytes) {
                Ok(funcs) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&funcs).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc disasm error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("opt") => {
            let (Some(inp), Some(out)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: awc opt <in.wasm> <out.wasm>");
                return ExitCode::from(2);
            };
            let Ok(bytes) = fs::read(inp) else {
                eprintln!("awc opt: cannot read `{inp}`");
                return ExitCode::FAILURE;
            };
            match optimize_and_reassemble_wasm(&bytes) {
                Ok((opt_bytes, report)) => {
                    if let Err(e) = fs::write(out, &opt_bytes) {
                        eprintln!("awc opt: write `{out}` failed: {e}");
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("awc opt error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("emit-unopt") => {
            let Some(out) = args.get(1) else {
                eprintln!("usage: awc emit-unopt <out.wasm>");
                return ExitCode::from(2);
            };
            let wasm = assemble_unoptimized_sample_wasm();
            if let Err(e) = fs::write(out, &wasm) {
                eprintln!("awc emit-unopt: write `{out}` failed: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "{}",
                serde_json::json!({ "ok": true, "bytes": wasm.len(), "output": out })
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: awc <doctor|build|inspect|disasm|opt|strip|inject|emit-raw|emit-unopt|wgsl>"
            );
            ExitCode::from(2)
        }
    }
}
