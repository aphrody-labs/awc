//! Byte-level WebAssembly instruction disassembler, peephole/constant-folding optimizer,
//! and ULEB128 reassembler (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use serde::Serialize;

use crate::{AwcError, encode_uleb128, inspect_wasm, read_uleb128};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum WasmOp {
    Unreachable,
    Nop,
    Block(u8),
    Loop(u8),
    If(u8),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    Return,
    Call(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    I32Load {
        align: u32,
        offset: u32,
    },
    I32Store {
        align: u32,
        offset: u32,
    },
    I32Const(i32),
    I64Const(i64),
    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32GtS,
    I32Add,
    I32Sub,
    I32Mul,
    I32DivS,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    /// Preserves any opcode outside the core integer/control subset verbatim for lossless roundtrip.
    RawByte(u8),
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedFunc {
    pub index: usize,
    pub locals: Vec<(u32, u8)>,
    pub ops: Vec<WasmOp>,
    pub wat: String,
    pub lossless: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OptimizeReport {
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub saved_bytes: usize,
    pub funcs_optimized: usize,
    pub ops_before: usize,
    pub ops_after: usize,
}

fn read_sleb128_i32(bytes: &[u8], pos: &mut usize) -> Result<i32, AwcError> {
    let mut result: i32 = 0;
    let mut shift: u32 = 0;
    let start = *pos;
    loop {
        let &byte = bytes.get(*pos).ok_or(AwcError::Truncated(*pos))?;
        *pos += 1;
        result |= i32::from(byte & 0x7f).wrapping_shl(shift);
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Ok(result);
        }
        if shift >= 35 {
            return Err(AwcError::BadLeb128(start));
        }
    }
}

fn read_sleb128_i64(bytes: &[u8], pos: &mut usize) -> Result<i64, AwcError> {
    let mut result: i64 = 0;
    let mut shift: u32 = 0;
    let start = *pos;
    loop {
        let &byte = bytes.get(*pos).ok_or(AwcError::Truncated(*pos))?;
        *pos += 1;
        result |= i64::from(byte & 0x7f).wrapping_shl(shift);
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Ok(result);
        }
        if shift >= 70 {
            return Err(AwcError::BadLeb128(start));
        }
    }
}

fn encode_sleb128_i32(mut value: i32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn encode_sleb128_i64(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn format_op(op: &WasmOp) -> String {
    match op {
        WasmOp::Unreachable => "unreachable".to_owned(),
        WasmOp::Nop => "nop".to_owned(),
        WasmOp::Block(bt) => format!("block (0x{bt:02x})"),
        WasmOp::Loop(bt) => format!("loop (0x{bt:02x})"),
        WasmOp::If(bt) => format!("if (0x{bt:02x})"),
        WasmOp::Else => "else".to_owned(),
        WasmOp::End => "end".to_owned(),
        WasmOp::Br(l) => format!("br {l}"),
        WasmOp::BrIf(l) => format!("br_if {l}"),
        WasmOp::Return => "return".to_owned(),
        WasmOp::Call(f) => format!("call {f}"),
        WasmOp::Drop => "drop".to_owned(),
        WasmOp::Select => "select".to_owned(),
        WasmOp::LocalGet(i) => format!("local.get {i}"),
        WasmOp::LocalSet(i) => format!("local.set {i}"),
        WasmOp::LocalTee(i) => format!("local.tee {i}"),
        WasmOp::GlobalGet(i) => format!("global.get {i}"),
        WasmOp::GlobalSet(i) => format!("global.set {i}"),
        WasmOp::I32Load { align, offset } => format!("i32.load align={align} offset={offset}"),
        WasmOp::I32Store { align, offset } => format!("i32.store align={align} offset={offset}"),
        WasmOp::I32Const(v) => format!("i32.const {v}"),
        WasmOp::I64Const(v) => format!("i64.const {v}"),
        WasmOp::I32Eqz => "i32.eqz".to_owned(),
        WasmOp::I32Eq => "i32.eq".to_owned(),
        WasmOp::I32Ne => "i32.ne".to_owned(),
        WasmOp::I32LtS => "i32.lt_s".to_owned(),
        WasmOp::I32GtS => "i32.gt_s".to_owned(),
        WasmOp::I32Add => "i32.add".to_owned(),
        WasmOp::I32Sub => "i32.sub".to_owned(),
        WasmOp::I32Mul => "i32.mul".to_owned(),
        WasmOp::I32DivS => "i32.div_s".to_owned(),
        WasmOp::I32And => "i32.and".to_owned(),
        WasmOp::I32Or => "i32.or".to_owned(),
        WasmOp::I32Xor => "i32.xor".to_owned(),
        WasmOp::I32Shl => "i32.shl".to_owned(),
        WasmOp::I32ShrS => "i32.shr_s".to_owned(),
        WasmOp::I32ShrU => "i32.shr_u".to_owned(),
        WasmOp::RawByte(b) => format!("raw.0x{b:02x}"),
    }
}

fn decode_func_body(index: usize, body: &[u8]) -> Result<DecodedFunc, AwcError> {
    let mut pos = 0usize;
    let local_decl_count = read_uleb128(body, &mut pos)? as usize;
    let mut locals = Vec::with_capacity(local_decl_count.min(64));
    for _ in 0..local_decl_count {
        let n = read_uleb128(body, &mut pos)?;
        let &ty = body.get(pos).ok_or(AwcError::Truncated(pos))?;
        pos += 1;
        locals.push((n, ty));
    }

    let mut ops = Vec::new();
    let mut lossless = true;
    while pos < body.len() {
        let op = body[pos];
        pos += 1;
        let parsed = match op {
            0x00 => WasmOp::Unreachable,
            0x01 => WasmOp::Nop,
            0x02 => {
                let &bt = body.get(pos).ok_or(AwcError::Truncated(pos))?;
                pos += 1;
                WasmOp::Block(bt)
            }
            0x03 => {
                let &bt = body.get(pos).ok_or(AwcError::Truncated(pos))?;
                pos += 1;
                WasmOp::Loop(bt)
            }
            0x04 => {
                let &bt = body.get(pos).ok_or(AwcError::Truncated(pos))?;
                pos += 1;
                WasmOp::If(bt)
            }
            0x05 => WasmOp::Else,
            0x0b => WasmOp::End,
            0x0c => WasmOp::Br(read_uleb128(body, &mut pos)?),
            0x0d => WasmOp::BrIf(read_uleb128(body, &mut pos)?),
            0x0f => WasmOp::Return,
            0x10 => WasmOp::Call(read_uleb128(body, &mut pos)?),
            0x1a => WasmOp::Drop,
            0x1b => WasmOp::Select,
            0x20 => WasmOp::LocalGet(read_uleb128(body, &mut pos)?),
            0x21 => WasmOp::LocalSet(read_uleb128(body, &mut pos)?),
            0x22 => WasmOp::LocalTee(read_uleb128(body, &mut pos)?),
            0x23 => WasmOp::GlobalGet(read_uleb128(body, &mut pos)?),
            0x24 => WasmOp::GlobalSet(read_uleb128(body, &mut pos)?),
            0x28 => WasmOp::I32Load {
                align: read_uleb128(body, &mut pos)?,
                offset: read_uleb128(body, &mut pos)?,
            },
            0x36 => WasmOp::I32Store {
                align: read_uleb128(body, &mut pos)?,
                offset: read_uleb128(body, &mut pos)?,
            },
            0x41 => WasmOp::I32Const(read_sleb128_i32(body, &mut pos)?),
            0x42 => WasmOp::I64Const(read_sleb128_i64(body, &mut pos)?),
            0x45 => WasmOp::I32Eqz,
            0x46 => WasmOp::I32Eq,
            0x47 => WasmOp::I32Ne,
            0x48 => WasmOp::I32LtS,
            0x4a => WasmOp::I32GtS,
            0x6a => WasmOp::I32Add,
            0x6b => WasmOp::I32Sub,
            0x6c => WasmOp::I32Mul,
            0x6d => WasmOp::I32DivS,
            0x71 => WasmOp::I32And,
            0x72 => WasmOp::I32Or,
            0x73 => WasmOp::I32Xor,
            0x74 => WasmOp::I32Shl,
            0x75 => WasmOp::I32ShrS,
            0x76 => WasmOp::I32ShrU,
            other => {
                lossless = false;
                WasmOp::RawByte(other)
            }
        };
        ops.push(parsed);
    }

    let wat_body = ops
        .iter()
        .map(|o| format!("  {}", format_op(o)))
        .collect::<Vec<_>>()
        .join("\n");
    let wat = format!("(func $f{index}\n{wat_body}\n)");

    Ok(DecodedFunc {
        index,
        locals,
        ops,
        wat,
        lossless,
    })
}

fn encode_func_body(locals: &[(u32, u8)], ops: &[WasmOp]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uleb128(u32::try_from(locals.len()).unwrap_or(u32::MAX), &mut out);
    for &(n, ty) in locals {
        encode_uleb128(n, &mut out);
        out.push(ty);
    }
    for op in ops {
        match *op {
            WasmOp::Unreachable => out.push(0x00),
            WasmOp::Nop => out.push(0x01),
            WasmOp::Block(bt) => {
                out.push(0x02);
                out.push(bt);
            }
            WasmOp::Loop(bt) => {
                out.push(0x03);
                out.push(bt);
            }
            WasmOp::If(bt) => {
                out.push(0x04);
                out.push(bt);
            }
            WasmOp::Else => out.push(0x05),
            WasmOp::End => out.push(0x0b),
            WasmOp::Br(l) => {
                out.push(0x0c);
                encode_uleb128(l, &mut out);
            }
            WasmOp::BrIf(l) => {
                out.push(0x0d);
                encode_uleb128(l, &mut out);
            }
            WasmOp::Return => out.push(0x0f),
            WasmOp::Call(f) => {
                out.push(0x10);
                encode_uleb128(f, &mut out);
            }
            WasmOp::Drop => out.push(0x1a),
            WasmOp::Select => out.push(0x1b),
            WasmOp::LocalGet(i) => {
                out.push(0x20);
                encode_uleb128(i, &mut out);
            }
            WasmOp::LocalSet(i) => {
                out.push(0x21);
                encode_uleb128(i, &mut out);
            }
            WasmOp::LocalTee(i) => {
                out.push(0x22);
                encode_uleb128(i, &mut out);
            }
            WasmOp::GlobalGet(i) => {
                out.push(0x23);
                encode_uleb128(i, &mut out);
            }
            WasmOp::GlobalSet(i) => {
                out.push(0x24);
                encode_uleb128(i, &mut out);
            }
            WasmOp::I32Load { align, offset } => {
                out.push(0x28);
                encode_uleb128(align, &mut out);
                encode_uleb128(offset, &mut out);
            }
            WasmOp::I32Store { align, offset } => {
                out.push(0x36);
                encode_uleb128(align, &mut out);
                encode_uleb128(offset, &mut out);
            }
            WasmOp::I32Const(v) => {
                out.push(0x41);
                encode_sleb128_i32(v, &mut out);
            }
            WasmOp::I64Const(v) => {
                out.push(0x42);
                encode_sleb128_i64(v, &mut out);
            }
            WasmOp::I32Eqz => out.push(0x45),
            WasmOp::I32Eq => out.push(0x46),
            WasmOp::I32Ne => out.push(0x47),
            WasmOp::I32LtS => out.push(0x48),
            WasmOp::I32GtS => out.push(0x4a),
            WasmOp::I32Add => out.push(0x6a),
            WasmOp::I32Sub => out.push(0x6b),
            WasmOp::I32Mul => out.push(0x6c),
            WasmOp::I32DivS => out.push(0x6d),
            WasmOp::I32And => out.push(0x71),
            WasmOp::I32Or => out.push(0x72),
            WasmOp::I32Xor => out.push(0x73),
            WasmOp::I32Shl => out.push(0x74),
            WasmOp::I32ShrS => out.push(0x75),
            WasmOp::I32ShrU => out.push(0x76),
            WasmOp::RawByte(b) => out.push(b),
        }
    }
    out
}

/// Peephole & constant-folding optimizer over decoded Wasm instructions (iterates to fixed point).
pub fn peephole_optimize(ops: &[WasmOp]) -> Vec<WasmOp> {
    let mut cur: Vec<WasmOp> = ops
        .iter()
        .filter(|o| !matches!(o, WasmOp::Nop))
        .cloned()
        .collect();
    loop {
        let mut next: Vec<WasmOp> = Vec::with_capacity(cur.len());
        let mut changed = false;
        let mut i = 0;
        while i < cur.len() {
            // Constant folding: [i32.const a, i32.const b, binop] -> [i32.const folded]
            if i + 2 < cur.len()
                && let (WasmOp::I32Const(a), WasmOp::I32Const(b)) = (&cur[i], &cur[i + 1])
            {
                let folded = match cur[i + 2] {
                    WasmOp::I32Add => Some(a.wrapping_add(*b)),
                    WasmOp::I32Sub => Some(a.wrapping_sub(*b)),
                    WasmOp::I32Mul => Some(a.wrapping_mul(*b)),
                    WasmOp::I32And => Some(a & b),
                    WasmOp::I32Or => Some(a | b),
                    WasmOp::I32Xor => Some(a ^ b),
                    _ => None,
                };
                if let Some(val) = folded {
                    next.push(WasmOp::I32Const(val));
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            // Algebraic identities: [i32.const 0, i32.add|sub|or|xor] -> drop both; [i32.const 1, i32.mul] -> drop both
            if i + 1 < cur.len() {
                match (&cur[i], &cur[i + 1]) {
                    (
                        WasmOp::I32Const(0),
                        WasmOp::I32Add | WasmOp::I32Sub | WasmOp::I32Or | WasmOp::I32Xor,
                    )
                    | (WasmOp::I32Const(1), WasmOp::I32Mul)
                    | (WasmOp::I32Const(_), WasmOp::Drop) => {
                        i += 2;
                        changed = true;
                        continue;
                    }
                    _ => {}
                }
            }
            next.push(cur[i].clone());
            i += 1;
        }
        cur = next;
        if !changed {
            break;
        }
    }
    cur
}

/// Disassemble all functions in the `Code` section (`id=10`) of a `.wasm` binary.
pub fn disassemble_wasm(bytes: &[u8]) -> Result<Vec<DecodedFunc>, AwcError> {
    let info = inspect_wasm(bytes)?;
    let Some(code_sec) = info.sections.iter().find(|s| s.id == 10) else {
        return Ok(Vec::new());
    };
    let payload = &bytes[code_sec.payload_offset..code_sec.payload_offset + code_sec.payload_len];
    let mut pos = 0usize;
    let count = read_uleb128(payload, &mut pos)? as usize;
    let mut funcs = Vec::with_capacity(count);
    for idx in 0..count {
        let body_len = read_uleb128(payload, &mut pos)? as usize;
        let end = pos + body_len;
        let body = payload.get(pos..end).ok_or(AwcError::Truncated(pos))?;
        pos = end;
        funcs.push(decode_func_body(idx, body)?);
    }
    Ok(funcs)
}

/// Full byte-level pipeline: strip custom sections + disassemble `Code` + peephole/const-fold + reassemble `.wasm`.
pub fn optimize_and_reassemble_wasm(bytes: &[u8]) -> Result<(Vec<u8>, OptimizeReport), AwcError> {
    let info = inspect_wasm(bytes)?;
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..8]);

    let mut ops_before = 0usize;
    let mut ops_after = 0usize;
    let mut funcs_optimized = 0usize;

    for sec in &info.sections {
        if sec.id == 0 {
            continue;
        }
        if sec.id != 10 {
            out.extend_from_slice(&bytes[sec.offset..sec.offset + sec.total_bytes]);
            continue;
        }

        let payload = &bytes[sec.payload_offset..sec.payload_offset + sec.payload_len];
        let mut pos = 0usize;
        let count = read_uleb128(payload, &mut pos)? as usize;

        let mut new_code_payload = Vec::with_capacity(payload.len());
        encode_uleb128(
            u32::try_from(count).unwrap_or(u32::MAX),
            &mut new_code_payload,
        );

        for idx in 0..count {
            let body_len = read_uleb128(payload, &mut pos)? as usize;
            let end = pos + body_len;
            let raw_body = payload.get(pos..end).ok_or(AwcError::Truncated(pos))?;
            pos = end;

            let decoded = decode_func_body(idx, raw_body)?;
            ops_before += decoded.ops.len();
            if decoded.lossless {
                let opt_ops = peephole_optimize(&decoded.ops);
                ops_after += opt_ops.len();
                let new_body = encode_func_body(&decoded.locals, &opt_ops);
                if new_body.len() < raw_body.len() {
                    funcs_optimized += 1;
                    encode_uleb128(
                        u32::try_from(new_body.len()).unwrap_or(u32::MAX),
                        &mut new_code_payload,
                    );
                    new_code_payload.extend_from_slice(&new_body);
                } else {
                    encode_uleb128(
                        u32::try_from(raw_body.len()).unwrap_or(u32::MAX),
                        &mut new_code_payload,
                    );
                    new_code_payload.extend_from_slice(raw_body);
                }
            } else {
                ops_after += decoded.ops.len();
                encode_uleb128(
                    u32::try_from(raw_body.len()).unwrap_or(u32::MAX),
                    &mut new_code_payload,
                );
                new_code_payload.extend_from_slice(raw_body);
            }
        }

        out.push(10);
        encode_uleb128(
            u32::try_from(new_code_payload.len()).unwrap_or(u32::MAX),
            &mut out,
        );
        out.extend_from_slice(&new_code_payload);
    }

    let report = OptimizeReport {
        bytes_before: bytes.len(),
        bytes_after: out.len(),
        saved_bytes: bytes.len().saturating_sub(out.len()),
        funcs_optimized,
        ops_before,
        ops_after,
    };
    Ok((out, report))
}

/// Assemble an intentionally unoptimized Wasm module (`nop` + `10 + 32 + 0 + arg0`) to prove `awc opt` live.
pub fn assemble_unoptimized_sample_wasm() -> Vec<u8> {
    let ops = vec![
        WasmOp::Nop,
        WasmOp::LocalGet(0),
        WasmOp::I32Const(10),
        WasmOp::I32Const(32),
        WasmOp::I32Add,
        WasmOp::I32Const(0),
        WasmOp::I32Add,
        WasmOp::I32Add,
        WasmOp::I32Const(1),
        WasmOp::I32Mul,
        WasmOp::End,
    ];
    let body = encode_func_body(&[], &ops);
    let mut code_sec = Vec::new();
    code_sec.push(0x01); // 1 func
    encode_uleb128(u32::try_from(body.len()).unwrap_or(u32::MAX), &mut code_sec);
    code_sec.extend_from_slice(&body);

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // Type: (i32) -> i32
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f, // Function: 1 func of type 0
        0x03, 0x02, 0x01, 0x00, // Export: "plus42" -> func 0
        0x07, 0x0a, 0x01, 0x06, b'p', b'l', b'u', b's', b'4', b'2', 0x00, 0x00,
    ];
    wasm.push(0x0a);
    encode_uleb128(u32::try_from(code_sec.len()).unwrap_or(u32::MAX), &mut wasm);
    wasm.extend_from_slice(&code_sec);
    wasm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_folds_and_reassembles_wasm_to_smaller_valid_binary() {
        let raw = assemble_unoptimized_sample_wasm();
        let funcs_before = disassemble_wasm(&raw).expect("disasm before");
        assert_eq!(funcs_before.len(), 1);
        assert_eq!(funcs_before[0].ops.len(), 11);

        let (opt, rep) = optimize_and_reassemble_wasm(&raw).expect("optimize");
        assert!(rep.bytes_after < rep.bytes_before);
        assert!(rep.ops_after < rep.ops_before);
        assert_eq!(rep.funcs_optimized, 1);

        let funcs_after = disassemble_wasm(&opt).expect("disasm after");
        assert_eq!(
            funcs_after[0].ops,
            vec![
                WasmOp::LocalGet(0),
                WasmOp::I32Const(42),
                WasmOp::I32Add,
                WasmOp::End
            ]
        );
    }
}
