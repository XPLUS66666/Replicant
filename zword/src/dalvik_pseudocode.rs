//! Register-slot pseudocode for a bounded subset of standard Dalvik instructions.
//!
//! Intrinsics retain Dalvik arithmetic semantics. A wide operand reads or writes
//! two consecutive slots, low word first, and all inputs are read before writes.

use crate::dalvik_flow::{self, ControlFlow};
use crate::dex::{
    DalvikReferences, DexCodeItem, DexDefinedMethod, DexInstruction, DexPayload, DexTargetKind,
    REFERENCE_BUDGET,
};
use crate::{dalvik_calls, dalvik_exceptions, dalvik_float, dalvik_refs};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

const MAX_DIAGNOSTICS: usize = 32;
const MAX_ROW_BYTES: usize = 256;
const MAX_ARRAY_DATA_BYTES_BYTE: usize = 1536;
const MAX_ARRAY_DATA_BYTES_WIDE: usize = 2048;
const MAX_SWITCH_CASES: usize = 96;
const ARRAY_DATA_BUDGET: &str = "array payload exceeds the bounded pseudocode representation";
const ARRAY_TARGET_UNDECODED: &str = "array payload target is beyond the decoded prefix";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DalvikPseudocodeLine {
    pub unit_offset: usize,
    pub file_offset: usize,
    pub code_units: usize,
    pub opcode_unit: u16,
    pub mnemonic: String,
    pub bytes_hex: String,
    pub text: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_region: Option<Box<dalvik_exceptions::DalvikExceptionRegion>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub handler_reachable: bool,
}

pub(crate) struct DalvikPseudocode {
    pub status: &'static str,
    pub diagnostics: Vec<String>,
    pub lines: Vec<DalvikPseudocodeLine>,
}

pub(crate) fn render(
    code: &[u8],
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    rows: &[DexInstruction],
    fully_decoded: bool,
    references: Option<&DalvikReferences<'_>>,
    extended_source: Option<&[u8]>,
    array_payloads: bool,
) -> DalvikPseudocode {
    let flow = dalvik_flow::analyze(code, rows, fully_decoded);
    let mut calls = references.map(|view| {
        dalvik_calls::analyze(
            code,
            item,
            rows,
            &flow.transfers,
            view,
            extended_source.is_some(),
        )
    });
    let mut exceptions = extended_source.zip(references).map(|(source, view)| {
        dalvik_exceptions::analyze(source, item, rows, &flow.transfers, fully_decoded, view)
    });
    let mut failed = flow.failed;
    let mut partial = flow.partial || !fully_decoded;
    let mut diagnostics = flow.diagnostics;
    if let Some(exceptions) = &mut exceptions {
        failed |= exceptions.failed;
        partial |= exceptions.partial;
        diagnostics.append(&mut exceptions.diagnostics);
    }
    diagnostics.truncate(MAX_DIAGNOSTICS);
    let mut note = |message: String| {
        if diagnostics.len() < MAX_DIAGNOSTICS {
            diagnostics.push(message);
        }
    };
    if item.instruction_code_units.checked_mul(2) != Some(code.len()) {
        failed = true;
        note("The selected bytes disagree with the code item size.".into());
    }
    if item.ins_size > item.registers_size {
        failed = true;
        note("Incoming slots exceed the register frame size.".into());
    }
    if item.tries_size != 0 && exceptions.is_none() {
        partial = true;
        note(
            "Exception regions and handler reachability are outside the pseudocode profile.".into(),
        );
    }
    // The shorty is a bounded preview. Only a complete shorty can give the
    // exact incoming slot count, including the instance receiver.
    let shorty = &method.method.shorty;
    if !shorty.truncated && !shorty.lossy {
        let params = shorty.value.as_bytes().get(1..).unwrap_or_default();
        if params.len() == method.method.parameter_count {
            let receiver = usize::from(method.access_flags & 0x8 == 0);
            let incoming = receiver
                + params
                    .iter()
                    .map(|param| if matches!(param, b'J' | b'D') { 2 } else { 1 })
                    .sum::<usize>();
            if incoming != usize::from(item.ins_size) {
                failed = true;
                note("Encoded incoming slots disagree with the method shorty.".into());
            }
        }
    }
    let mut lines = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let raw = row
            .unit_offset
            .checked_mul(2)
            .filter(|offset| {
                item.instruction_bytes_offset.checked_add(*offset) == Some(row.file_offset)
            })
            .zip(row.code_units.checked_mul(2))
            .and_then(|(offset, length)| code.get(offset..offset.checked_add(length)?));
        let transfer = flow.transfers.get(index).unwrap_or(&ControlFlow::Unknown);
        let text = match raw {
            Some(raw) if raw.get(..2) == Some(row.opcode_unit.to_le_bytes().as_slice()) => {
                let decoded = (|| {
                    if let Some(text) = calls.as_mut().and_then(|calls| calls.take_text(index)) {
                        return text.map(Some);
                    }
                    if let Some(exceptions) = &exceptions {
                        if row.opcode_unit as u8 == 0x0d {
                            let target = row.opcode_unit >> 8;
                            check_register(item, target, false)?;
                            return match exceptions.handler_entries.get(index) {
                                Some(true) => Ok(Some(format!("v{target} = caught_exception();"))),
                                _ if exceptions.partial => Ok(None),
                                _ => Err("move-exception is outside a declared handler entry"),
                            };
                        }
                        if let Some(text) = dalvik_float::instruction_text(raw, item, row)? {
                            return Ok(Some(text));
                        }
                    }
                    if let Some(view) = references
                        && let Some(text) =
                            dalvik_refs::instruction_text(raw, item, method, row, view)?
                    {
                        return Ok(Some(text));
                    }
                    instruction_text(
                        code,
                        rows,
                        raw,
                        item,
                        method,
                        row,
                        transfer,
                        fully_decoded,
                        array_payloads,
                    )
                })();
                match decoded {
                    Ok(Some(text)) => text,
                    Ok(None) => {
                        partial = true;
                        note(format!(
                            "L{}: {} is outside the pseudocode profile.",
                            row.unit_offset, row.mnemonic
                        ));
                        format!("opaque {};", row.mnemonic)
                    }
                    Err(
                        reason @ (REFERENCE_BUDGET
                        | dalvik_calls::FILLED_ARRAY_RUNTIME_UNSUPPORTED
                        | ARRAY_DATA_BUDGET
                        | ARRAY_TARGET_UNDECODED),
                    ) => {
                        partial = true;
                        note(format!("L{}: {reason}.", row.unit_offset));
                        format!("opaque {};", row.mnemonic)
                    }
                    Err(reason) => {
                        failed = true;
                        note(format!("L{}: {reason}", row.unit_offset));
                        format!("invalid {};", row.mnemonic)
                    }
                }
            }
            _ => {
                failed = true;
                note(format!(
                    "L{}: row is inconsistent with the selected code bytes.",
                    row.unit_offset
                ));
                format!("invalid {};", row.mnemonic)
            }
        };
        let raw = raw.unwrap_or_default();
        let row_byte_budget = match (array_payloads, row.payload.as_ref()) {
            (true, Some(DexPayload::ArrayData { element_width, .. })) => {
                array_data_budget(usize::from(*element_width)) + 8
            }
            _ => MAX_ROW_BYTES,
        };
        let mut bytes_hex = String::with_capacity(raw.len().min(row_byte_budget) * 2);
        for byte in raw.iter().take(row_byte_budget) {
            let _ = write!(bytes_hex, "{byte:02x}");
        }
        if raw.len() > row_byte_budget {
            partial = true;
            note(format!(
                "L{}: payload bytes are a bounded preview.",
                row.unit_offset
            ));
        }
        if matches!(transfer, ControlFlow::Switch { cases, .. } if cases.len() > MAX_SWITCH_CASES) {
            partial = true;
            note(format!(
                "L{}: switch text is a bounded case preview.",
                row.unit_offset
            ));
        }
        lines.push(DalvikPseudocodeLine {
            unit_offset: row.unit_offset,
            file_offset: row.file_offset,
            code_units: row.code_units,
            opcode_unit: row.opcode_unit,
            mnemonic: row.mnemonic.to_string(),
            bytes_hex,
            text,
            reachable: flow.reachable.get(index).copied().unwrap_or(false),
            exception_region: exceptions
                .as_mut()
                .and_then(|analysis| analysis.regions.get_mut(index)?.take())
                .map(Box::new),
            handler_reachable: exceptions
                .as_ref()
                .and_then(|analysis| analysis.handler_reachable.get(index))
                .copied()
                .unwrap_or(false),
        });
    }
    DalvikPseudocode {
        status: if failed {
            "failed"
        } else if partial {
            "partial"
        } else {
            "complete"
        },
        diagnostics,
        lines,
    }
}

fn instruction_text(
    code: &[u8],
    rows: &[DexInstruction],
    raw: &[u8],
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    row: &DexInstruction,
    transfer: &ControlFlow,
    fully_decoded: bool,
    array_payloads: bool,
) -> Result<Option<String>, &'static str> {
    if row.payload.is_some() {
        return Ok(Some(format!(
            "data {} ({} code units);",
            row.mnemonic, row.code_units
        )));
    }
    // The structural decoder provides fixed-width executable records.
    let mut words = [0; 5];
    for (word, pair) in words.iter_mut().zip(raw.chunks_exact(2)) {
        *word = u16::from_le_bytes([pair[0], pair[1]]);
    }
    let [op, second, third, fourth, fifth] = words;
    let opcode = op as u8;
    let aa = op >> 8;
    let a = aa & 15;
    let b = aa >> 4;
    let bb = second & 255;
    let cc = second >> 8;
    let register = |index: u16, wide: bool| {
        check_register(item, index, wide)?;
        Ok::<String, &'static str>(if wide {
            format!("wide(v{index})")
        } else {
            format!("v{index}")
        })
    };
    let mnemonic = || {
        row.mnemonic
            .split('/')
            .next()
            .unwrap_or_default()
            .replace('-', "_")
    };
    let text = match opcode {
        0x00 => "nop;".into(),
        0x01..=0x06 => {
            let (dest, src) = match opcode {
                0x01 | 0x04 => (a, b),
                0x02 | 0x05 => (aa, second),
                _ => (second, third),
            };
            let wide = opcode >= 0x04;
            format!("{} = {};", register(dest, wide)?, register(src, wide)?)
        }
        0x0e..=0x11 => {
            let descriptor = method.method.return_descriptor.value.as_bytes().first();
            let compatible = matches!(
                (opcode, descriptor),
                (0x0e, Some(b'V'))
                    | (0x0f, Some(b'Z' | b'B' | b'S' | b'C' | b'I' | b'F'))
                    | (0x10, Some(b'J' | b'D'))
                    | (0x11, Some(b'L' | b'['))
            );
            if !compatible {
                return Err("Return opcode disagrees with the encoded return descriptor.");
            }
            match opcode {
                0x0e => "return;".into(),
                0x11 => {
                    check_register(item, aa, false)?;
                    return Ok(None);
                }
                _ => format!("return {};", register(aa, opcode == 0x10)?),
            }
        }
        0x12..=0x19 => {
            let immediate32 = i32::from(second) | ((i32::from(third)) << 16);
            let (dest, bits, immediate) = match opcode {
                0x12 => (a, 32, i64::from((b as i8) << 4 >> 4)),
                0x13 => (aa, 32, i64::from(second as i16)),
                0x14 => (aa, 32, i64::from(immediate32)),
                0x15 => (aa, 32, i64::from(i32::from(second) << 16)),
                0x16 => (aa, 64, i64::from(second as i16)),
                0x17 => (aa, 64, i64::from(immediate32)),
                0x18 => (
                    aa,
                    64,
                    i64::from(immediate32 as u32)
                        | (i64::from(fourth) << 32)
                        | (i64::from(fifth) << 48),
                ),
                _ => (aa, 64, i64::from(second) << 48),
            };
            format!(
                "{} = const{bits}({immediate});",
                register(dest, bits == 64)?
            )
        }
        0x26 if array_payloads => {
            return fill_array_data_text(code, rows, item, row, fully_decoded);
        }
        0x28..=0x2a => match transfer {
            ControlFlow::Branch {
                target,
                fallthrough: None,
            } => format!("goto L{target};"),
            _ => return Ok(None),
        },
        0x2b..=0x2c => {
            let reg = register(aa, false)?;
            let ControlFlow::Switch { cases, default } = transfer else {
                return Ok(None);
            };
            let mut text = format!("switch ({reg}) {{");
            for (key, target) in cases.iter().take(MAX_SWITCH_CASES) {
                let _ = write!(text, " case {key}: goto L{target};");
            }
            if cases.len() > MAX_SWITCH_CASES {
                text.push_str(" /* additional cases omitted */");
            }
            let _ = write!(text, " default: goto L{default}; }}");
            text
        }
        0x31 => format!(
            "{} = cmp_long({}, {});",
            register(aa, false)?,
            register(bb, true)?,
            register(cc, true)?,
        ),
        0x32..=0x3d => {
            let (lhs, rhs) = if opcode < 0x38 {
                (register(a, false)?, register(b, false)?)
            } else {
                (register(aa, false)?, "0".into())
            };
            let ControlFlow::Branch {
                target,
                fallthrough: Some(next),
            } = transfer
            else {
                return Ok(None);
            };
            let comparison = ["==", "!=", "<", ">=", ">", "<="][usize::from((opcode - 0x32) % 6)];
            format!("if ({lhs} {comparison} {rhs}) goto L{target}; else goto L{next};")
        }
        0x7b..=0x7e | 0x81 | 0x84 | 0x8d..=0x8f => {
            let dest_wide = matches!(opcode, 0x7d | 0x7e | 0x81);
            let src_wide = matches!(opcode, 0x7d | 0x7e | 0x84);
            format!(
                "{} = {}({});",
                register(a, dest_wide)?,
                mnemonic(),
                register(b, src_wide)?
            )
        }
        0x90..=0xa5 | 0xb0..=0xc5 => {
            let (dest, lhs, rhs) = if opcode >= 0xb0 {
                (a, a, b)
            } else {
                (aa, bb, cc)
            };
            let operation = if opcode >= 0xb0 {
                opcode - 0x20
            } else {
                opcode
            };
            let wide = operation >= 0x9b;
            format!(
                "{} = {}({}, {});",
                register(dest, wide)?,
                mnemonic(),
                register(lhs, wide)?,
                register(rhs, wide && operation < 0xa3)?,
            )
        }
        0xd0..=0xe2 => {
            let (dest, src, literal) = if opcode < 0xd8 {
                (a, b, second as i16)
            } else {
                (aa, bb, i16::from(cc as i8))
            };
            format!(
                "{} = {}({}, {literal});",
                register(dest, false)?,
                mnemonic(),
                register(src, false)?,
            )
        }
        _ => {
            check_opaque_registers(item, row, words)?;
            return Ok(None);
        }
    };
    Ok(Some(text))
}

fn fill_array_data_text(
    code: &[u8],
    rows: &[DexInstruction],
    item: &DexCodeItem,
    row: &DexInstruction,
    fully_decoded: bool,
) -> Result<Option<String>, &'static str> {
    let array = row.opcode_unit >> 8;
    check_register(item, array, false)?;
    let target = row
        .target
        .as_ref()
        .filter(|target| matches!(target.kind, DexTargetKind::ArrayDataPayload))
        .ok_or("fill-array-data has no array payload target")?;
    let index = match rows.binary_search_by_key(&target.unit_offset, |row| row.unit_offset) {
        Ok(index) => index,
        Err(_) if !fully_decoded => return Err(ARRAY_TARGET_UNDECODED),
        Err(_) => return Err("fill-array-data target is not a decoded payload boundary"),
    };
    let payload = &rows[index];
    let Some(DexPayload::ArrayData {
        element_width,
        size,
    }) = payload.payload.as_ref()
    else {
        return Err("fill-array-data target is not an array payload");
    };
    let width = usize::from(*element_width);
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Err("invalid fill-array-data element width");
    }
    let data_bytes = usize::try_from(*size)
        .ok()
        .and_then(|size| size.checked_mul(width))
        .ok_or("fill-array-data payload length overflows")?;
    if data_bytes > array_data_budget(width) {
        return Err(ARRAY_DATA_BUDGET);
    }
    let payload_start = target
        .unit_offset
        .checked_mul(2)
        .ok_or("fill-array-data payload offset overflows")?;
    if item.instruction_bytes_offset.checked_add(payload_start) != Some(payload.file_offset)
        || target.file_offset != payload.file_offset
        || payload.opcode_unit != 0x0300
    {
        return Err("fill-array-data payload disagrees with decoded bytes");
    }
    let data_start = payload_start
        .checked_add(8)
        .ok_or("fill-array-data payload offset overflows")?;
    let data = code
        .get(
            data_start
                ..data_start
                    .checked_add(data_bytes)
                    .ok_or("fill-array-data payload length overflows")?,
        )
        .ok_or("fill-array-data payload bytes are truncated")?;
    let mut text = format!(
        "fill_array_data(v{array}, L{}, element_width={width}, raw_bits=[",
        target.unit_offset
    );
    for (index, element) in data.chunks_exact(width).enumerate() {
        if index != 0 {
            text.push_str(", ");
        }
        text.push_str("0x");
        for byte in element.iter().rev() {
            let _ = write!(text, "{byte:02x}");
        }
    }
    text.push_str("]);");
    Ok(Some(text))
}

fn array_data_budget(width: usize) -> usize {
    if width == 1 {
        MAX_ARRAY_DATA_BYTES_BYTE
    } else {
        MAX_ARRAY_DATA_BYTES_WIDE
    }
}

fn check_register(item: &DexCodeItem, index: u16, wide: bool) -> Result<(), &'static str> {
    if u32::from(index) + u32::from(wide) >= u32::from(item.registers_size) {
        return Err(if wide {
            "Wide register pair exceeds the register frame."
        } else {
            "Register operand exceeds the register frame."
        });
    }
    Ok(())
}

fn check_opaque_registers(
    item: &DexCodeItem,
    row: &DexInstruction,
    [op, second, third, ..]: [u16; 5],
) -> Result<(), &'static str> {
    let opcode = op as u8;
    let aa = op >> 8;
    let a = aa & 15;
    let b = aa >> 4;
    let first_wide = matches!(
        opcode,
        0x0b | 0x45 | 0x4c | 0x53 | 0x5a | 0x61 | 0x68
            | 0x80 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
            | 0xab..=0xaf | 0xcb..=0xcf
    );
    let second_wide = matches!(
        opcode,
        0x2f | 0x30 | 0x80 | 0x85 | 0x86 | 0x8a..=0x8c | 0xab..=0xaf | 0xcb..=0xcf
    );
    let check = |index, wide| check_register(item, index, wide);
    match row.format.as_ref() {
        "11x" | "21c" | "31c" | "31t" => check(aa, first_wide)?,
        "12x" | "22c" => {
            check(a, first_wide)?;
            check(b, second_wide)?;
        }
        "22x" => {
            check(aa, first_wide)?;
            check(second, second_wide)?;
        }
        "32x" => {
            check(second, first_wide)?;
            check(third, second_wide)?;
        }
        "23x" => {
            check(aa, first_wide)?;
            check(second & 255, second_wide)?;
            check(second >> 8, second_wide)?;
        }
        "35c" | "45cc" => {
            let registers = [
                third & 15,
                (third >> 4) & 15,
                (third >> 8) & 15,
                third >> 12,
                a,
            ];
            for &index in registers.iter().take(usize::from(b)) {
                check(index, false)?;
            }
        }
        "3rc" | "4rcc" if aa != 0 => {
            if u32::from(third) + u32::from(aa) > u32::from(item.registers_size) {
                return Err("Register range exceeds the register frame.");
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::{method_instructions, tests::fixture};

    fn sample(units: &[u16], registers: u16, result: &str, tries: u16) -> DalvikPseudocode {
        let mut bytes = fixture();
        bytes[228..230].copy_from_slice(&registers.to_le_bytes());
        bytes[234..236].copy_from_slice(&tries.to_le_bytes());
        bytes[240..244].copy_from_slice(&(units.len() as u32).to_le_bytes());
        let code: Vec<_> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        bytes[244..244 + code.len()].copy_from_slice(&code);
        let decoded = method_instructions(&bytes, 0, 0, 0, 64);
        assert!(decoded.issue.is_none(), "{:?}", decoded.issue);
        let mut method = decoded.method.unwrap();
        method.method.return_descriptor.value = result.into();
        let item = decoded.code_item.unwrap();
        let rows = decoded.instructions.unwrap();
        assert!(rows.next_unit_start.is_none());
        render(&code, &item, &method, &rows.items, true, None, None, true)
    }

    #[test]
    fn preserves_signed_constants_wide_operands_and_literal_order() {
        let result = sample(
            &[
                0xf012, 0x0119, 0x8000, 0x01a5, 0x0001, 0x00d9, 0xfe00, 0x0110,
            ],
            3,
            "J",
            0,
        );
        assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
        let text: Vec<_> = result.lines.iter().map(|line| line.text.as_str()).collect();
        assert_eq!(
            text,
            [
                "v0 = const32(-1);",
                "wide(v1) = const64(-9223372036854775808);",
                "wide(v1) = ushr_long(wide(v1), v0);",
                "v0 = rsub_int(v0, -2);",
                "return wide(v1);",
            ]
        );
        assert_eq!(result.lines[1].bytes_hex, "19010080");
        assert_eq!(result.lines[1].file_offset, 246);
    }

    #[test]
    fn renders_validated_switch_edges_and_marks_payload_as_data() {
        let result = sample(
            &[0x002b, 4, 0, 0x000e, 0x0100, 1, 0xffff, 0xffff, 3, 0],
            1,
            "V",
            0,
        );
        assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
        assert_eq!(
            result.lines[0].text,
            "switch (v0) { case -1: goto L3; default: goto L3; }"
        );
        assert!(result.lines[1].reachable);
        assert!(!result.lines[2].reachable);
        assert_eq!(result.lines[2].bytes_hex, "00010100ffffffff03000000");
    }

    #[test]
    fn fills_array_from_original_byte_payload_without_guessing_element_type() {
        let result = sample(
            &[0x0026, 4, 0, 0x000e, 0x0300, 1, 3, 0, 0xff01, 0x0080],
            1,
            "V",
            0,
        );
        assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
        assert_eq!(
            result.lines[0].text,
            "fill_array_data(v0, L4, element_width=1, raw_bits=[0x01, 0xff, 0x80]);"
        );
        assert_eq!(result.lines[0].bytes_hex, "260004000000");
        assert_eq!(result.lines[2].bytes_hex, "000301000300000001ff8000");
        assert!(!result.lines[2].reachable);
    }

    #[test]
    fn wide_array_payload_preserves_raw_bits_and_byte_order() {
        let result = sample(
            &[
                0x0026, 4, 0, 0x000e, 0x0300, 8, 2, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000,
                0x0000, 0x0000, 0x8000,
            ],
            1,
            "V",
            0,
        );
        assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
        assert_eq!(
            result.lines[0].text,
            "fill_array_data(v0, L4, element_width=8, raw_bits=[0xffffffffffffffff, 0x8000000000000000]);"
        );
    }

    #[test]
    fn array_target_beyond_decoded_prefix_keeps_partial_status() {
        let units = [0x0026_u16, 4, 0, 0x000e, 0x0300, 1, 3, 0, 0xff01, 0x0080];
        let mut bytes = fixture();
        bytes[228..230].copy_from_slice(&1_u16.to_le_bytes());
        bytes[240..244].copy_from_slice(&(units.len() as u32).to_le_bytes());
        let code: Vec<_> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        bytes[244..244 + code.len()].copy_from_slice(&code);
        let decoded = method_instructions(&bytes, 0, 0, 0, 1);
        assert!(decoded.issue.is_none(), "{:?}", decoded.issue);
        let item = decoded.code_item.unwrap();
        let method = decoded.method.unwrap();
        let rows = decoded.instructions.unwrap();
        assert!(rows.next_unit_start.is_some());
        let result = render(&code, &item, &method, &rows.items, false, None, None, true);
        assert_eq!(result.status, "partial");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|note| note.contains(ARRAY_TARGET_UNDECODED))
        );
    }

    #[test]
    fn array_payload_above_inline_budget_has_partial_reason() {
        use crate::dex::{DexTarget, DexTargetKind};
        use std::borrow::Cow;

        let decoded = method_instructions(&fixture(), 0, 0, 0, 64);
        let mut item = decoded.code_item.unwrap();
        item.registers_size = 1;
        let instruction = DexInstruction {
            unit_offset: 0,
            file_offset: item.instruction_bytes_offset,
            code_units: 3,
            opcode_unit: 0x0026,
            mnemonic: Cow::Borrowed("fill-array-data"),
            format: Cow::Borrowed("31t"),
            target: Some(DexTarget {
                kind: DexTargetKind::ArrayDataPayload,
                relative_code_units: 4,
                unit_offset: 4,
                file_offset: item.instruction_bytes_offset + 8,
            }),
            index: None,
            prototype_index: None,
            payload: None,
        };
        let payload = DexInstruction {
            unit_offset: 4,
            file_offset: item.instruction_bytes_offset + 8,
            code_units: 129,
            opcode_unit: 0x0300,
            mnemonic: Cow::Borrowed("fill-array-data-payload"),
            format: Cow::Borrowed("payload"),
            target: None,
            index: None,
            prototype_index: None,
            payload: Some(DexPayload::ArrayData {
                element_width: 1,
                size: 1537,
            }),
        };
        assert_eq!(
            fill_array_data_text(
                &[],
                &[instruction.clone(), payload],
                &item,
                &instruction,
                true
            ),
            Err(ARRAY_DATA_BUDGET)
        );
    }

    #[test]
    fn distinguishes_invalid_slots_from_opaque_instructions() {
        let result = sample(&[0x0116, 0, 0x000e], 2, "V", 0);
        assert_eq!(result.status, "failed");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|note| note.contains("Wide register pair"))
        );

        let result = sample(&[0x001a, 0, 0x000e], 1, "V", 0);
        assert_eq!(result.status, "partial");
        assert_eq!(result.lines[0].text, "opaque const-string;");

        let result = sample(&[0x011a, 0, 0x000e], 1, "V", 0);
        assert_eq!(result.status, "failed");

        let result = sample(&[0x000e], 0, "J", 0);
        assert_eq!(result.status, "failed");
    }
}
