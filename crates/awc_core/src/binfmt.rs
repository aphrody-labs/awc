//! Zero-copy multi-format binary sniffer & header parser (`#![forbid(unsafe_code)]`, `zerocopy`).
//!
//! Parses ELF (Linux `.so`/bin), PE/COFF (Windows `.exe`/`.dll`), Mach-O, WebAssembly,
//! CRIWARE (`CPK `, `AFS\0`, `@UTF`), PlayStation `PS-X EXE`, NES `iNES`, and GBA ROM headers
//! at the byte level without copying or unsafe transmutes.

#![forbid(unsafe_code)]

use serde::Serialize;
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

#[derive(Debug, Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct ElfIdent {
    magic: [u8; 4],
    class: u8,
    endian: u8,
    version: u8,
    osabi: u8,
    pad: [u8; 8],
    e_type: [u8; 2],
    e_machine: [u8; 2],
}

#[derive(Debug, Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct PeCoffHeader {
    sig: [u8; 4],
    machine: [u8; 2],
    num_sections: [u8; 2],
}

#[derive(Debug, Clone, Serialize)]
pub struct BinarySniff {
    pub format: &'static str,
    pub arch: &'static str,
    pub bits: u8,
    pub endian: &'static str,
    pub total_bytes: usize,
    pub web_strategy: &'static str,
    pub detail: String,
}

fn elf_machine(m: u16) -> &'static str {
    match m {
        0x03 => "x86",
        0x08 => "mips",
        0x28 => "arm32",
        0x3e => "x86_64",
        0xb7 => "aarch64",
        0xf3 => "riscv",
        _ => "unknown",
    }
}

fn pe_machine(m: u16) -> &'static str {
    match m {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c4 => "arm32",
        0xaa64 => "aarch64",
        _ => "unknown",
    }
}

/// Sniff and parse any legacy or modern binary header at the byte level (zero-copy).
pub fn sniff_binary(bytes: &[u8]) -> BinarySniff {
    let total_bytes = bytes.len();

    // 1. WebAssembly
    if bytes.starts_with(b"\x00asm") {
        return BinarySniff {
            format: "wasm",
            arch: "wasm32",
            bits: 32,
            endian: "little",
            total_bytes,
            web_strategy: "native-browser-webassembly",
            detail: "WebAssembly binary module (use `awc inspect` / `awc disasm` / `awc opt`)"
                .to_owned(),
        };
    }

    // 2. ELF (Linux executable / .so)
    if bytes.starts_with(b"\x7fELF")
        && let Ok((hdr, _)) = ElfIdent::read_from_prefix(bytes)
    {
        let little = hdr.endian != 2;
        let machine_id = if little {
            u16::from_le_bytes(hdr.e_machine)
        } else {
            u16::from_be_bytes(hdr.e_machine)
        };
        let e_type = if little {
            u16::from_le_bytes(hdr.e_type)
        } else {
            u16::from_be_bytes(hdr.e_type)
        };
        let kind = match e_type {
            1 => "relocatable",
            2 => "executable",
            3 => "shared-object/pie",
            4 => "core",
            _ => "other",
        };
        return BinarySniff {
            format: "elf",
            arch: elf_machine(machine_id),
            bits: if hdr.class == 2 { 64 } else { 32 },
            endian: if little { "little" } else { "big" },
            total_bytes,
            web_strategy: "static-recompile-to-wasm-or-linux-wasm-jspi",
            detail: format!("ELF {kind} (machine=0x{machine_id:04x})"),
        };
    }

    // 3. PE / EXE / DLL (Windows)
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if let Some(pe_slice) = bytes.get(pe_off..)
            && let Ok((coff, _)) = PeCoffHeader::read_from_prefix(pe_slice)
            && &coff.sig == b"PE\0\0"
        {
            let m = u16::from_le_bytes(coff.machine);
            let secs = u16::from_le_bytes(coff.num_sections);
            let arch = pe_machine(m);
            let bits = if matches!(arch, "x86_64" | "aarch64") {
                64
            } else {
                32
            };
            return BinarySniff {
                format: "pe",
                arch,
                bits,
                endian: "little",
                total_bytes,
                web_strategy: "static-recompile-pe-to-wasm-plus-win32-wasi-shim",
                detail: format!(
                    "PE/COFF (pe_off=0x{pe_off:x}, sections={secs}, machine=0x{m:04x})"
                ),
            };
        }
    }

    // 4. Mach-O (macOS / iOS)
    if bytes.len() >= 4 {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        ) {
            let bits = if magic == [0xfe, 0xed, 0xfa, 0xcf] || magic == [0xcf, 0xfa, 0xed, 0xfe] {
                64
            } else {
                32
            };
            return BinarySniff {
                format: "macho",
                arch: "macho",
                bits,
                endian: if magic[0] == 0xcf || magic[0] == 0xce {
                    "little"
                } else {
                    "big"
                },
                total_bytes,
                web_strategy: "static-recompile-to-wasm",
                detail: format!("Mach-O binary (magic={magic:02x?})"),
            };
        }
    }

    // 5. CRIWARE archives & tables (CPK / AFS / @UTF)
    if bytes.starts_with(b"CPK ") || bytes.starts_with(b"AFS\0") || bytes.starts_with(b"@UTF") {
        let tag = std::str::from_utf8(&bytes[..4]).unwrap_or("cri");
        return BinarySniff {
            format: "criware",
            arch: "archive",
            bits: 32,
            endian: "big",
            total_bytes,
            web_strategy: "zero-copy-opfs-virtual-fs-in-wasm",
            detail: format!("CRIWARE container (`{tag}`)"),
        };
    }

    // 6. PlayStation 1 PS-X EXE (MIPS R3000A)
    if bytes.starts_with(b"PS-X EXE") {
        return BinarySniff {
            format: "ps-exe",
            arch: "mips-r3000a",
            bits: 32,
            endian: "little",
            total_bytes,
            web_strategy: "static-recompile-mips-r3000a-to-wasm-plus-webgpu",
            detail: "PlayStation 1 executable (MIPS R3000A)".to_owned(),
        };
    }

    // 7. NES iNES ROM (6502)
    if bytes.starts_with(b"NES\x1a") && bytes.len() >= 16 {
        let prg_kb = usize::from(bytes[4]) * 16;
        let chr_kb = usize::from(bytes[5]) * 8;
        return BinarySniff {
            format: "ines",
            arch: "6502",
            bits: 8,
            endian: "little",
            total_bytes,
            web_strategy: "static-recompile-6502-to-wasm-plus-webgpu-ppu",
            detail: format!("NES iNES ROM (PRG={prg_kb}KB, CHR={chr_kb}KB)"),
        };
    }

    // 8. GBA ROM (ARMv4T Nintendo logo byte check at 0x04..0x08)
    if bytes.len() >= 192 && bytes[4..8] == [0x24, 0xff, 0xae, 0x51] {
        return BinarySniff {
            format: "gba-rom",
            arch: "armv4t",
            bits: 32,
            endian: "little",
            total_bytes,
            web_strategy: "static-recompile-armv4t-to-wasm-plus-webgpu",
            detail: "Game Boy Advance ROM (ARMv4T ARM/Thumb)".to_owned(),
        };
    }

    BinarySniff {
        format: "raw-bin",
        arch: "unknown",
        bits: 0,
        endian: "unknown",
        total_bytes,
        web_strategy: "ghidra-rizin-capstone-triage-then-aot-wasm",
        detail: "Raw firmware/BIOS/blob image".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_elf_pe_criware_psexe_ines_and_wasm() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // x86_64
        let s = sniff_binary(&elf);
        assert_eq!(s.format, "elf");
        assert_eq!(s.arch, "x86_64");
        assert_eq!(s.bits, 64);

        let mut pe = vec![0u8; 128];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x46..0x48].copy_from_slice(&4u16.to_le_bytes());
        let p = sniff_binary(&pe);
        assert_eq!(p.format, "pe");
        assert_eq!(p.arch, "x86_64");

        assert_eq!(sniff_binary(b"CPK \x00\x00\x00\x00").format, "criware");
        assert_eq!(sniff_binary(b"PS-X EXE\x00\x00").format, "ps-exe");
        assert_eq!(
            sniff_binary(b"NES\x1a\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").format,
            "ines"
        );
        assert_eq!(sniff_binary(b"\x00asm\x01\x00\x00\x00").format, "wasm");
    }
}
