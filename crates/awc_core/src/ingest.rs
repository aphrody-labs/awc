//! Unified `magika` (byte-level content sniffing) + `markitdown` (HTML/CSV/JSON/Binary -> clean Markdown)
//! + `gitingest` (repository digest) engine in pure Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::binfmt::sniff_binary;
use crate::disasm::disassemble_wasm;

#[derive(Debug, Clone, Serialize)]
pub struct ContentClassification {
    pub kind: &'static str,
    pub mime: &'static str,
    pub is_binary: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoDigest {
    pub root: String,
    pub files: usize,
    pub total_bytes: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub markdown: String,
}

/// Magika-style byte-first content classifier covering binaries, media, archives, and source/doc formats.
pub fn classify_bytes(bytes: &[u8], path_hint: Option<&Path>) -> ContentClassification {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ContentClassification {
            kind: "png",
            mime: "image/png",
            is_binary: true,
            detail: "PNG image".to_owned(),
        };
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return ContentClassification {
            kind: "jpeg",
            mime: "image/jpeg",
            is_binary: true,
            detail: "JPEG image".to_owned(),
        };
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return ContentClassification {
            kind: "webp",
            mime: "image/webp",
            is_binary: true,
            detail: "WebP image".to_owned(),
        };
    }
    if bytes.starts_with(b"%PDF-") {
        return ContentClassification {
            kind: "pdf",
            mime: "application/pdf",
            is_binary: true,
            detail: "PDF document".to_owned(),
        };
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return ContentClassification {
            kind: "sqlite",
            mime: "application/vnd.sqlite3",
            is_binary: true,
            detail: "SQLite 3 database".to_owned(),
        };
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return ContentClassification {
            kind: "zip",
            mime: "application/zip",
            is_binary: true,
            detail: "ZIP/DOCX/JAR/EPUB container".to_owned(),
        };
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return ContentClassification {
            kind: "gzip",
            mime: "application/gzip",
            is_binary: true,
            detail: "GZIP archive".to_owned(),
        };
    }

    let bin = sniff_binary(bytes);
    if bin.format != "raw-bin" {
        return ContentClassification {
            kind: bin.format,
            mime: if bin.format == "wasm" {
                "application/wasm"
            } else {
                "application/octet-stream"
            },
            is_binary: true,
            detail: format!(
                "{} ({}, {}-bit, {})",
                bin.detail, bin.arch, bin.bits, bin.web_strategy
            ),
        };
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        let ext = path_hint
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let trimmed = text.trim_start();
        let (kind, mime) = match ext.as_str() {
            "rs" => ("rust", "text/x-rust"),
            "c" | "h" => ("c", "text/x-c"),
            "cpp" | "cc" | "hpp" => ("cpp", "text/x-c++"),
            "zig" => ("zig", "text/x-zig"),
            "ts" | "tsx" => ("typescript", "text/typescript"),
            "js" | "mjs" => ("javascript", "text/javascript"),
            "py" => ("python", "text/x-python"),
            "lean" => ("lean", "text/x-lean"),
            "wgsl" => ("wgsl", "text/wgsl"),
            "md" | "mdx" => ("markdown", "text/markdown"),
            "html" | "htm" => ("html", "text/html"),
            "json" | "jsonl" => ("json", "application/json"),
            "toml" => ("toml", "application/toml"),
            "csv" => ("csv", "text/csv"),
            "xml" => ("xml", "application/xml"),
            _ if trimmed.starts_with("<!DOCTYPE html") || trimmed.starts_with("<html") => {
                ("html", "text/html")
            }
            _ if trimmed.starts_with('{') || trimmed.starts_with('[') => {
                ("json", "application/json")
            }
            _ => ("text", "text/plain"),
        };
        return ContentClassification {
            kind,
            mime,
            is_binary: false,
            detail: format!("UTF-8 {kind} ({} bytes)", bytes.len()),
        };
    }

    ContentClassification {
        kind: "raw-bin",
        mime: "application/octet-stream",
        is_binary: true,
        detail: format!("Opaque binary ({} bytes)", bytes.len()),
    }
}

/// Convert raw HTML to clean LLM-ready Markdown (strips `<script>`/`<style>`, preserves headings/links/text).
pub fn html_to_markdown(html: &str) -> String {
    let mut cleaned = String::with_capacity(html.len());
    let lower = html.to_ascii_lowercase();
    let mut i = 0;
    while i < html.len() {
        if lower[i..].starts_with("<script")
            && let Some(end) = lower[i..].find("</script>")
        {
            i += end + 9;
            continue;
        }
        if lower[i..].starts_with("<style")
            && let Some(end) = lower[i..].find("</style>")
        {
            i += end + 8;
            continue;
        }
        if let Some(ch) = html[i..].chars().next() {
            cleaned.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    let mut out = String::with_capacity(cleaned.len());
    let mut chars = cleaned.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '<' {
            let mut tag = String::new();
            for tc in chars.by_ref() {
                if tc == '>' {
                    break;
                }
                tag.push(tc);
            }
            let t = tag.trim().to_ascii_lowercase();
            let name = t.split_whitespace().next().unwrap_or("");
            match name {
                "h1" => out.push_str("\n# "),
                "h2" => out.push_str("\n## "),
                "h3" => out.push_str("\n### "),
                "li" => out.push_str("\n- "),
                "p" | "div" | "br" | "tr" | "/h1" | "/h2" | "/h3" | "/p" => out.push('\n'),
                "code" | "/code" => out.push('`'),
                _ => {}
            }
        } else {
            out.push(c);
        }
    }
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Convert CSV text into a clean GitHub-Flavored Markdown table.
pub fn csv_to_markdown(csv: &str) -> String {
    let rows: Vec<Vec<&str>> = csv
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split(',').map(str::trim).collect())
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows[0].len();
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(&rows[0].join(" | "));
    out.push_str(" |\n|");
    for _ in 0..cols {
        out.push_str("---|");
    }
    out.push('\n');
    for r in rows.iter().skip(1) {
        out.push_str("| ");
        out.push_str(&r.join(" | "));
        out.push_str(" |\n");
    }
    out
}

/// Universal converter: binary, HTML, CSV, JSON, or source code -> clean AI-ready Markdown.
pub fn convert_to_markdown(
    bytes: &[u8],
    path_hint: Option<&Path>,
) -> (ContentClassification, String) {
    let cls = classify_bytes(bytes, path_hint);
    let label = path_hint
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("input");

    let md = match cls.kind {
        "html" => html_to_markdown(std::str::from_utf8(bytes).unwrap_or("")),
        "csv" => csv_to_markdown(std::str::from_utf8(bytes).unwrap_or("")),
        "markdown" => std::str::from_utf8(bytes).unwrap_or("").to_owned(),
        "json" => {
            let raw = std::str::from_utf8(bytes).unwrap_or("");
            let pretty = serde_json::from_str::<serde_json::Value>(raw)
                .ok()
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .unwrap_or_else(|| raw.to_owned());
            format!("# {label}\n\n```json\n{pretty}\n```\n")
        }
        "wasm" => {
            let mut s = format!(
                "# {label} (WebAssembly)\n\n- **Size**: {} bytes\n- **Detail**: {}\n",
                bytes.len(),
                cls.detail
            );
            if let Ok(funcs) = disassemble_wasm(bytes) {
                s.push_str(&format!("- **Functions**: {}\n\n```wat\n", funcs.len()));
                for f in funcs.iter().take(16) {
                    s.push_str(&f.wat);
                    s.push('\n');
                }
                s.push_str("```\n");
            }
            s
        }
        _ if cls.is_binary => {
            format!(
                "# {label} ({})\n\n- **MIME**: `{}`\n- **Size**: {} bytes\n- **Analysis**: {}\n",
                cls.kind,
                cls.mime,
                bytes.len(),
                cls.detail
            )
        }
        lang => {
            let body = std::str::from_utf8(bytes).unwrap_or("");
            format!("# {label}\n\n```{lang}\n{body}\n```\n")
        }
    };

    (cls, md)
}

/// Gitingest-style directory walker producing a compact structured Markdown + stats digest.
pub fn ingest_directory(root: &Path, max_files: usize) -> Result<RepoDigest, std::io::Error> {
    let mut stack = vec![root.to_path_buf()];
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut files = 0usize;
    let mut total_bytes = 0usize;
    let mut md = format!("# Repository Digest: `{}`\n\n", root.display());

    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                ".git" | "target" | "node_modules" | "dist" | ".cache"
            ) {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() && files < max_files {
                let bytes = fs::read(&p)?;
                let cls = classify_bytes(&bytes, Some(&p));
                *by_kind.entry(cls.kind.to_owned()).or_insert(0) += 1;
                files += 1;
                total_bytes += bytes.len();
                let rel = p.strip_prefix(root).unwrap_or(&p).display();
                md.push_str(&format!("- `{rel}` ({}, {} B)\n", cls.kind, bytes.len()));
            }
        }
    }

    Ok(RepoDigest {
        root: root.display().to_string(),
        files,
        total_bytes,
        by_kind,
        markdown: md,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assemble_add_i32_wasm;

    #[test]
    fn converts_html_csv_and_wasm_to_clean_markdown() {
        let (c1, m1) = convert_to_markdown(
            b"<html><head><style>x{}</style></head><body><h1>Hello</h1><p>World</p></body></html>",
            Some(Path::new("index.html")),
        );
        assert_eq!(c1.kind, "html");
        assert!(m1.contains("# Hello") && m1.contains("World") && !m1.contains("x{}"));

        let (c2, m2) = convert_to_markdown(
            b"lang,bytes\nrust,62\nzig,73\n",
            Some(Path::new("stats.csv")),
        );
        assert_eq!(c2.kind, "csv");
        assert!(m2.contains("| lang | bytes |") && m2.contains("| rust | 62 |"));

        let wasm = assemble_add_i32_wasm();
        let (c3, m3) = convert_to_markdown(&wasm, Some(Path::new("add.wasm")));
        assert_eq!(c3.kind, "wasm");
        assert!(m3.contains("i32.add"));
    }
}
