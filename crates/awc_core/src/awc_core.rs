//! `awc_core` — Assembly Web Compiler byte-level Wasm & WebGPU WGSL core (`#![forbid(unsafe_code)]`).
//!
//! Zero external Wasm parser wrappers: parses WebAssembly binary format (`00 61 73 6d`) directly
//! at the byte level using `zerocopy` header inspection + strict ULEB128 decoding, strips custom/debug
//! sections, injects custom sections, assembles raw Wasm modules, and validates WGSL via `naga 30.0.2`.

#![forbid(unsafe_code)]

pub mod binfmt;
pub mod disasm;
pub mod ingest;

use serde::Serialize;
use thiserror::Error;
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];
pub const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

#[derive(Debug, Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct WasmHeader {
    pub magic: [u8; 4],
    pub version: [u8; 4],
}

#[derive(Debug, Error)]
pub enum AwcError {
    #[error("truncated wasm binary at byte {0}")]
    Truncated(usize),
    #[error("invalid wasm magic: expected 00 61 73 6d")]
    InvalidMagic,
    #[error("unsupported wasm version: {0:?}")]
    UnsupportedVersion([u8; 4]),
    #[error("malformed ULEB128 at byte {0}")]
    BadLeb128(usize),
    #[error("section {id} extends beyond EOF ({end} > {total})")]
    SectionOutOfBounds { id: u8, end: usize, total: usize },
    #[error("WGSL parse error: {0}")]
    WgslParse(String),
    #[error("WGSL validation error: {0}")]
    WgslValidate(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmSectionInfo {
    pub id: u8,
    pub kind: &'static str,
    pub offset: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub total_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmExportInfo {
    pub name: String,
    pub kind: &'static str,
    pub index: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmInspection {
    pub total_bytes: usize,
    pub version: u32,
    pub sections: Vec<WasmSectionInfo>,
    pub exports: Vec<WasmExportInfo>,
    pub custom_section_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct WgslInfo {
    pub entry_points: Vec<(String, String)>,
    pub globals: usize,
    pub functions: usize,
}

pub fn section_kind_name(id: u8) -> &'static str {
    match id {
        0 => "Custom",
        1 => "Type",
        2 => "Import",
        3 => "Function",
        4 => "Table",
        5 => "Memory",
        6 => "Global",
        7 => "Export",
        8 => "Start",
        9 => "Element",
        10 => "Code",
        11 => "Data",
        12 => "DataCount",
        13 => "Tag",
        _ => "Unknown",
    }
}

pub fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Result<u32, AwcError> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    let start = *pos;
    loop {
        let &byte = bytes.get(*pos).ok_or(AwcError::Truncated(*pos))?;
        *pos += 1;
        let low = u32::from(byte & 0x7f);
        if shift >= 32 || (shift == 28 && low > 0x0f) {
            return Err(AwcError::BadLeb128(start));
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

pub fn encode_uleb128(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn parse_exports(payload: &[u8]) -> Result<Vec<WasmExportInfo>, AwcError> {
    let mut pos = 0usize;
    let count = read_uleb128(payload, &mut pos)? as usize;
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let name_len = read_uleb128(payload, &mut pos)? as usize;
        let name_end = pos.checked_add(name_len).ok_or(AwcError::Truncated(pos))?;
        let name_bytes = payload.get(pos..name_end).ok_or(AwcError::Truncated(pos))?;
        pos = name_end;
        let name = std::str::from_utf8(name_bytes)
            .unwrap_or("<non-utf8>")
            .to_owned();
        let &kind_byte = payload.get(pos).ok_or(AwcError::Truncated(pos))?;
        pos += 1;
        let kind = match kind_byte {
            0x00 => "func",
            0x01 => "table",
            0x02 => "memory",
            0x03 => "global",
            0x04 => "tag",
            _ => "unknown",
        };
        let index = read_uleb128(payload, &mut pos)?;
        out.push(WasmExportInfo { name, kind, index });
    }
    Ok(out)
}

/// Inspect a raw WebAssembly binary at the byte level.
pub fn inspect_wasm(bytes: &[u8]) -> Result<WasmInspection, AwcError> {
    let (hdr, _) = WasmHeader::read_from_prefix(bytes).map_err(|_| AwcError::Truncated(0))?;
    if hdr.magic != WASM_MAGIC {
        return Err(AwcError::InvalidMagic);
    }
    if hdr.version != WASM_VERSION_1 {
        return Err(AwcError::UnsupportedVersion(hdr.version));
    }

    let mut pos = 8usize;
    let mut sections = Vec::new();
    let mut exports = Vec::new();
    let mut custom_section_bytes = 0usize;

    while pos < bytes.len() {
        let sec_offset = pos;
        let id = bytes[pos];
        pos += 1;
        let payload_len = read_uleb128(bytes, &mut pos)? as usize;
        let payload_offset = pos;
        let end = payload_offset
            .checked_add(payload_len)
            .ok_or(AwcError::SectionOutOfBounds {
                id,
                end: usize::MAX,
                total: bytes.len(),
            })?;
        if end > bytes.len() {
            return Err(AwcError::SectionOutOfBounds {
                id,
                end,
                total: bytes.len(),
            });
        }
        let payload = &bytes[payload_offset..end];
        let mut custom_name = None;
        if id == 0 {
            custom_section_bytes += end - sec_offset;
            let mut npos = 0usize;
            if let Ok(nlen) = read_uleb128(payload, &mut npos)
                && let Some(nbytes) = payload.get(npos..npos + nlen as usize)
                && let Ok(s) = std::str::from_utf8(nbytes)
            {
                custom_name = Some(s.to_owned());
            }
        } else if id == 7 {
            exports = parse_exports(payload)?;
        }
        sections.push(WasmSectionInfo {
            id,
            kind: section_kind_name(id),
            offset: sec_offset,
            payload_offset,
            payload_len,
            total_bytes: end - sec_offset,
            custom_name,
        });
        pos = end;
    }

    Ok(WasmInspection {
        total_bytes: bytes.len(),
        version: u32::from_le_bytes(hdr.version),
        sections,
        exports,
        custom_section_bytes,
    })
}

/// Strip all custom sections (`id == 0`, e.g. `name`, `producers`, `.debug_*`) at the byte level.
pub fn strip_custom_sections(bytes: &[u8]) -> Result<Vec<u8>, AwcError> {
    let info = inspect_wasm(bytes)?;
    let mut out = Vec::with_capacity(bytes.len().saturating_sub(info.custom_section_bytes));
    out.extend_from_slice(&bytes[..8]);
    for sec in &info.sections {
        if sec.id != 0 {
            out.extend_from_slice(&bytes[sec.offset..sec.offset + sec.total_bytes]);
        }
    }
    Ok(out)
}

/// Append a custom section (e.g. embedded WGSL or AWC build metadata) using exact ULEB128 framing.
pub fn inject_custom_section(bytes: &[u8], name: &str, data: &[u8]) -> Result<Vec<u8>, AwcError> {
    let _ = inspect_wasm(bytes)?;
    let mut payload = Vec::with_capacity(name.len() + data.len() + 8);
    encode_uleb128(u32::try_from(name.len()).unwrap_or(u32::MAX), &mut payload);
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(data);

    let mut out = Vec::with_capacity(bytes.len() + payload.len() + 8);
    out.extend_from_slice(bytes);
    out.push(0x00);
    encode_uleb128(u32::try_from(payload.len()).unwrap_or(u32::MAX), &mut out);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Assemble a minimal valid executable `.wasm` exporting `add(i32, i32) -> i32` directly in raw bytes.
pub fn assemble_add_i32_wasm() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, // magic
        0x01, 0x00, 0x00, 0x00, // version 1
        // Type section (id=1): 1 func (i32, i32) -> i32
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
        // Function section (id=3): 1 func of type 0
        0x03, 0x02, 0x01, 0x00,
        // Export section (id=7): "add" -> func 0
        0x07, 0x07, 0x01, 0x03, b'a', b'd', b'd', 0x00, 0x00,
        // Code section (id=10): local.get 0; local.get 1; i32.add; end
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
    ]
}

/// Validate and reflect a WebGPU WGSL shader via real `naga 30.0.2`.
pub fn validate_wgsl(src: &str) -> Result<WgslInfo, AwcError> {
    let module = naga::front::wgsl::parse_str(src)
        .map_err(|e| AwcError::WgslParse(e.emit_to_string(src)))?;
    let mut validator = naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::all(),
    );
    validator
        .validate(&module)
        .map_err(|e| AwcError::WgslValidate(e.emit_to_string(src)))?;

    let entry_points = module
        .entry_points
        .iter()
        .map(|ep| (format!("{:?}", ep.stage), ep.name.clone()))
        .collect();
    Ok(WgslInfo {
        entry_points,
        globals: module.global_variables.len(),
        functions: module.functions.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_assembled_wasm_roundtrips_inspect_inject_and_strip() {
        let raw = assemble_add_i32_wasm();
        let info = inspect_wasm(&raw).expect("inspect raw wasm");
        assert_eq!(info.version, 1);
        assert_eq!(info.exports.len(), 1);
        assert_eq!(info.exports[0].name, "add");
        assert_eq!(info.exports[0].kind, "func");

        let with_custom = inject_custom_section(&raw, "awc.meta", b"v1").expect("inject");
        let info2 = inspect_wasm(&with_custom).expect("inspect injected");
        assert!(info2.custom_section_bytes > 0);
        assert_eq!(
            info2.sections.last().and_then(|s| s.custom_name.as_deref()),
            Some("awc.meta")
        );

        let stripped = strip_custom_sections(&with_custom).expect("strip");
        assert_eq!(stripped, raw);
    }

    #[test]
    fn validates_wgsl_with_naga_30_and_rejects_glsl() {
        let wgsl = "@compute @workgroup_size(64) fn main() {}";
        let info = validate_wgsl(wgsl).expect("valid wgsl");
        assert_eq!(info.entry_points.len(), 1);
        assert!(validate_wgsl("void main() { gl_FragColor = vec4(1.0); }").is_err());
    }
}
