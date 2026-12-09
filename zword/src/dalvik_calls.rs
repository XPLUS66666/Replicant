//! Symbolic calls and filled arrays against encoded method and type IDs.
//! Register types, target resolution, and exception edges are outside this analysis.

use crate::dalvik_flow::ControlFlow;
use crate::dex::{
    DalvikReferences, DalvikValueKind, DexCodeItem, DexInstruction, DexName, REFERENCE_BUDGET,
};
use std::{collections::HashSet, fmt::Write};

pub(crate) const FILLED_ARRAY_RUNTIME_UNSUPPORTED: &str =
    "ART does not support filled-new-array for this primitive element type";

pub(crate) struct CallAnalysis {
    rows: Vec<Option<Result<String, &'static str>>>,
}

impl CallAnalysis {
    pub(crate) fn take_text(&mut self, index: usize) -> Option<Result<String, &'static str>> {
        self.rows.get_mut(index)?.take()
    }
}

pub(crate) fn analyze(
    code: &[u8],
    item: &DexCodeItem,
    rows: &[DexInstruction],
    flow: &[ControlFlow],
    references: &DalvikReferences<'_>,
    filled_arrays: bool,
) -> CallAnalysis {
    let mut targets = HashSet::new();
    for transfer in flow {
        match transfer {
            ControlFlow::Branch { target, .. } => {
                targets.insert(*target);
            }
            ControlFlow::Switch { cases, .. } => {
                targets.extend(cases.iter().map(|(_, target)| *target));
            }
            _ => {}
        }
    }

    let mut output = Vec::with_capacity(rows.len());
    let mut previous_kind = None;
    for (index, row) in rows.iter().enumerate() {
        let producer_kind = previous_kind.take();
        let text = opcode(row).and_then(|op| {
            let array = filled_arrays && matches!(op, 0x24 | 0x25);
            let dispatch = dispatch(op);
            if array || dispatch.is_some() {
                let next = rows.get(index + 1).filter(|next| falls_into(row, next));
                let producer = if let Some(dispatch) = dispatch {
                    let captures = next.and_then(opcode).and_then(move_kind).is_some();
                    invocation(code, item, row, dispatch, captures, references)
                } else {
                    let captures = matches!(flow.get(index), Some(ControlFlow::Fallthrough))
                        && next.is_some_and(|next| {
                            opcode(next) == Some(0x0c)
                                && next.opcode_unit >> 8 < item.registers_size
                                && !targets.contains(&next.unit_offset)
                        });
                    filled_array(code, item, row, op == 0x25, captures, references)
                        .map(|text| (text, DalvikValueKind::Object))
                };
                previous_kind = Some(
                    producer
                        .as_ref()
                        .map(|(_, kind)| *kind)
                        .map_err(|reason| *reason),
                );
                Some(producer.map(|(text, _)| text))
            } else if let Some(kind) = move_kind(op) {
                let previous = index.checked_sub(1).and_then(|index| {
                    rows.get(index)
                        .zip(flow.get(index))
                        .filter(|(previous, transfer)| {
                            falls_into(previous, row)
                                && matches!(transfer, ControlFlow::Fallthrough)
                        })
                        .map(|(previous, _)| previous)
                });
                move_result(
                    item,
                    row,
                    kind,
                    previous,
                    producer_kind,
                    targets.contains(&row.unit_offset),
                    filled_arrays,
                )
                .transpose()
            } else {
                None
            }
        });
        output.push(text);
    }
    CallAnalysis { rows: output }
}

fn opcode(row: &DexInstruction) -> Option<u8> {
    row.payload.is_none().then_some(row.opcode_unit as u8)
}

fn falls_into(left: &DexInstruction, right: &DexInstruction) -> bool {
    left.unit_offset.checked_add(left.code_units) == Some(right.unit_offset)
}

#[derive(Clone, Copy)]
struct Dispatch {
    kind: &'static str,
    receiver: bool,
    range: bool,
}

fn dispatch(opcode: u8) -> Option<Dispatch> {
    let (ordinal, range) = match opcode {
        0x6e..=0x72 => (opcode - 0x6e, false),
        0x74..=0x78 => (opcode - 0x74, true),
        _ => return None,
    };
    Some(Dispatch {
        kind: ["virtual", "super", "direct", "static", "interface"][usize::from(ordinal)],
        receiver: ordinal != 3,
        range,
    })
}

fn move_kind(opcode: u8) -> Option<DalvikValueKind> {
    match opcode {
        0x0a => Some(DalvikValueKind::Scalar),
        0x0b => Some(DalvikValueKind::Wide),
        0x0c => Some(DalvikValueKind::Object),
        _ => None,
    }
}

fn invocation(
    code: &[u8],
    item: &DexCodeItem,
    row: &DexInstruction,
    dispatch: Dispatch,
    captures: bool,
    references: &DalvikReferences<'_>,
) -> Result<(String, DalvikValueKind), &'static str> {
    let offset = row
        .unit_offset
        .checked_mul(2)
        .ok_or("invoke offset overflows")?;
    let end = offset.checked_add(6).ok_or("invoke extent overflows")?;
    let raw = code.get(offset..end).ok_or("invoke operands are missing")?;
    if row.code_units != 3 || raw[..2] != row.opcode_unit.to_le_bytes() {
        return Err("invoke row disagrees with the selected code bytes");
    }
    let method_index = u32::from(u16::from_le_bytes([raw[2], raw[3]]));
    let registers = invoke_registers(
        raw[1],
        u16::from_le_bytes([raw[4], raw[5]]),
        item,
        dispatch.range,
    )?;
    let operand_offset = row
        .file_offset
        .checked_add(2)
        .ok_or("invoke operand offset overflows")?;
    let method = references.method(method_index, operand_offset)?;
    if method.name.value == "<clinit>" {
        return Err("class initializer cannot be invoked explicitly");
    }
    if method.name.value == "<init>"
        && (dispatch.kind != "direct" || !matches!(method.return_kind, DalvikValueKind::Void))
    {
        return Err("constructor requires invoke-direct and a void return");
    }
    let arguments = render_arguments(&registers, dispatch.receiver, &method.parameter_kinds)?;
    let mut text = String::new();
    if captures && !matches!(method.return_kind, DalvikValueKind::Void) {
        let _ = write!(text, "result_L{} = ", row.unit_offset);
    }
    let _ = write!(text, "invoke-{} method@{method_index}", dispatch.kind);
    write_name(&mut text, "owner", &method.class_descriptor);
    write_name(&mut text, "name", &method.name);
    let _ = write!(text, " ({arguments});");
    Ok((text, method.return_kind))
}

fn invoke_registers(
    packed: u8,
    word: u16,
    item: &DexCodeItem,
    range: bool,
) -> Result<Vec<u16>, &'static str> {
    let count = if range { packed } else { packed >> 4 };
    if u16::from(count) > item.outs_size {
        return Err("invoke argument slots exceed the outgoing frame size");
    }
    operand_registers(packed, word, item.registers_size, range).map_err(|error| match error {
        RegisterError::Range => "invoke register range exceeds the register frame",
        RegisterError::Count => "invoke uses more than five slots in the non-range format",
        RegisterError::Register => "invoke register exceeds the register frame",
    })
}

#[derive(Debug)]
enum RegisterError {
    Range,
    Count,
    Register,
}

fn operand_registers(
    packed: u8,
    word: u16,
    registers_size: u16,
    range: bool,
) -> Result<Vec<u16>, RegisterError> {
    let count = if range { packed } else { packed >> 4 };
    if range {
        let end = u32::from(word) + u32::from(count);
        if end > u32::from(registers_size) {
            return Err(RegisterError::Range);
        }
        return Ok((word..end as u16).collect());
    }
    let encoded = [
        word & 0x0f,
        (word >> 4) & 0x0f,
        (word >> 8) & 0x0f,
        (word >> 12) & 0x0f,
        u16::from(packed & 0x0f),
    ];
    let registers = encoded
        .get(..usize::from(count))
        .ok_or(RegisterError::Count)?;
    if registers.iter().any(|&register| register >= registers_size) {
        return Err(RegisterError::Register);
    }
    Ok(registers.to_vec())
}

fn filled_array(
    code: &[u8],
    item: &DexCodeItem,
    row: &DexInstruction,
    range: bool,
    captures: bool,
    references: &DalvikReferences<'_>,
) -> Result<String, &'static str> {
    let offset = row
        .unit_offset
        .checked_mul(2)
        .ok_or("filled-new-array offset overflows")?;
    let end = offset
        .checked_add(6)
        .ok_or("filled-new-array extent overflows")?;
    let raw = code
        .get(offset..end)
        .ok_or("filled-new-array operands are missing")?;
    if row.code_units != 3 || raw[..2] != row.opcode_unit.to_le_bytes() {
        return Err("filled-new-array row disagrees with the selected code bytes");
    }
    let type_index = u32::from(u16::from_le_bytes([raw[2], raw[3]]));
    let registers = operand_registers(
        raw[1],
        u16::from_le_bytes([raw[4], raw[5]]),
        item.registers_size,
        range,
    )
    .map_err(|error| match error {
        RegisterError::Range => "filled-new-array register range exceeds the register frame",
        RegisterError::Count => {
            "filled-new-array uses more than five slots in the non-range format"
        }
        RegisterError::Register => "filled-new-array register exceeds the register frame",
    })?;
    let operand_offset = row
        .file_offset
        .checked_add(2)
        .ok_or("filled-new-array operand offset overflows")?;
    let descriptor = references.type_descriptor(type_index, operand_offset)?;
    render_filled_array(row, range, captures, type_index, &descriptor, &registers)
}

fn render_filled_array(
    row: &DexInstruction,
    range: bool,
    captures: bool,
    type_index: u32,
    descriptor: &DexName,
    registers: &[u16],
) -> Result<String, &'static str> {
    // The reference reader validates the full descriptor even when it returns a preview.
    let slot = match descriptor.value.as_bytes() {
        [b'[', b'I'] => "scalar",
        [b'[', b'[' | b'L', ..] => "ref",
        [b'[', b'J' | b'D'] => return Err("filled-new-array cannot use wide elements"),
        [b'[', b'Z' | b'B' | b'S' | b'C' | b'F'] => return Err(FILLED_ARRAY_RUNTIME_UNSUPPORTED),
        _ => return Err("filled-new-array type must be an array descriptor"),
    };
    let mut text = String::new();
    if captures {
        let _ = write!(text, "result_L{} = ", row.unit_offset);
    }
    let suffix = if range { "/range" } else { "" };
    let _ = write!(text, "filled-new-array{suffix} type@{type_index}");
    write_name(&mut text, "descriptor", descriptor);
    text.push_str(" (");
    for (index, register) in registers.iter().enumerate() {
        if index != 0 {
            text.push_str(", ");
        }
        let _ = write!(text, "{slot}(v{register})");
    }
    text.push_str(");");
    Ok(text)
}

fn render_arguments(
    registers: &[u16],
    receiver: bool,
    parameters: &[DalvikValueKind],
) -> Result<String, &'static str> {
    let mut arguments = String::new();
    let mut slots = registers.iter().copied();
    if receiver {
        let receiver = slots.next().ok_or("invoke is missing its receiver")?;
        let _ = write!(arguments, "receiver=ref(v{receiver})");
    }
    for kind in parameters {
        if !arguments.is_empty() {
            arguments.push_str(", ");
        }
        let register = slots
            .next()
            .ok_or("invoke has fewer slots than its signature")?;
        match kind {
            DalvikValueKind::Scalar => {
                let _ = write!(arguments, "scalar(v{register})");
            }
            DalvikValueKind::Object => {
                let _ = write!(arguments, "ref(v{register})");
            }
            DalvikValueKind::Wide => {
                let high = slots.next().ok_or("invoke is missing a wide high slot")?;
                if register.checked_add(1) != Some(high) {
                    return Err("invoke wide argument is not an adjacent low/high register pair");
                }
                let _ = write!(arguments, "wide_le(v{register}, v{high})");
            }
            DalvikValueKind::Void => return Err("invoke signature contains a void parameter"),
        }
    }
    if slots.next().is_some() {
        return Err("invoke has more slots than its signature");
    }
    Ok(arguments)
}

fn write_name(text: &mut String, label: &str, name: &DexName) {
    // An escaped value can grow sixfold. Limit each preview so all 255
    // register slots still fit in the persisted row even after JSON encoding.
    const MAX_QUOTED_BYTES: usize = 896;
    const MAX_PREVIEW_BYTES: usize = 128;
    let value = serde_json::Value::String(name.value.clone()).to_string();
    let truncated = value.len() > MAX_QUOTED_BYTES;
    let value = if truncated {
        let boundary = name.value.floor_char_boundary(MAX_PREVIEW_BYTES);
        serde_json::Value::String(name.value[..boundary].to_owned()).to_string()
    } else {
        value
    };
    if truncated || name.truncated || name.lossy {
        let _ = write!(
            text,
            " {label}_preview=string@{}:{value}",
            name.string_index
        );
    } else {
        let _ = write!(text, " {label}={value}");
    }
}

fn move_result(
    item: &DexCodeItem,
    row: &DexInstruction,
    kind: DalvikValueKind,
    previous: Option<&DexInstruction>,
    previous_kind: Option<Result<DalvikValueKind, &'static str>>,
    targeted: bool,
    filled_arrays: bool,
) -> Result<Option<String>, &'static str> {
    if targeted {
        return Err("move-result is the target of a branch or switch case");
    }
    let register = row.opcode_unit >> 8;
    let width = if matches!(kind, DalvikValueKind::Wide) {
        2
    } else {
        1
    };
    if register + width > item.registers_size {
        return Err("move-result destination exceeds the register frame");
    }
    let previous =
        previous.ok_or("move-result has no immediately preceding fallthrough producer")?;
    let producer = opcode(previous).ok_or("move-result does not follow a result producer")?;
    let array = matches!(producer, 0x24 | 0x25);
    if array {
        if kind != DalvikValueKind::Object {
            return Err("filled-new-array requires move-result-object");
        }
        if !filled_arrays {
            return Ok(None);
        }
    }
    if matches!(producer, 0xfa..=0xfd) {
        return Ok(None);
    }
    if !array && dispatch(producer).is_none() {
        return Err("move-result does not follow a result producer");
    }
    let previous_kind = match previous_kind {
        Some(Ok(kind)) => kind,
        Some(Err(reason @ (REFERENCE_BUDGET | FILLED_ARRAY_RUNTIME_UNSUPPORTED))) => {
            return Err(reason);
        }
        _ if array => return Err("move-result follows an invalid filled-new-array"),
        _ => return Err("move-result follows an invalid invoke"),
    };
    let destination = match (kind, previous_kind) {
        (DalvikValueKind::Scalar, DalvikValueKind::Scalar) => format!("v{register}"),
        (DalvikValueKind::Object, DalvikValueKind::Object) => format!("ref(v{register})"),
        (DalvikValueKind::Wide, DalvikValueKind::Wide) => {
            format!("wide_le(v{register}, v{})", register + 1)
        }
        _ => return Err("move-result kind disagrees with the invoked method return"),
    };
    Ok(Some(format!(
        "{destination} = result_L{};",
        previous.unit_offset
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_item(registers_size: u16, outs_size: u16) -> DexCodeItem {
        DexCodeItem {
            offset: 0,
            registers_size,
            ins_size: 0,
            outs_size,
            tries_size: 0,
            debug_info_offset: 0,
            instruction_bytes_offset: 0,
            instruction_code_units: 0,
        }
    }

    fn row(unit_offset: usize, opcode_unit: u16, code_units: usize) -> DexInstruction {
        DexInstruction {
            unit_offset,
            file_offset: unit_offset * 2,
            code_units,
            opcode_unit,
            mnemonic: "".into(),
            format: "".into(),
            target: None,
            index: None,
            prototype_index: None,
            payload: None,
        }
    }

    #[test]
    fn non_range_preserves_encoded_slot_order_and_wide_pairs() {
        let item = code_item(16, 5);
        let slots = invoke_registers(0x5f, 0x9832, &item, false).unwrap();
        assert_eq!(slots, [2, 3, 8, 9, 15]);
        let parameters = [
            DalvikValueKind::Scalar,
            DalvikValueKind::Wide,
            DalvikValueKind::Object,
        ];
        assert_eq!(
            render_arguments(&slots, true, &parameters).unwrap(),
            "receiver=ref(v2), scalar(v3), wide_le(v8, v9), ref(v15)"
        );
        assert!(render_arguments(&[2, 3, 8, 10, 15], true, &parameters).is_err());
        assert!(render_arguments(&slots[..4], true, &parameters).is_err());
        assert!(render_arguments(&slots, false, &parameters).is_err());
    }

    #[test]
    fn range_checks_register_and_outgoing_frames() {
        let item = code_item(u16::MAX, 3);
        assert_eq!(
            invoke_registers(3, 65532, &item, true).unwrap(),
            [65532, 65533, 65534]
        );
        assert!(invoke_registers(3, 65533, &item, true).is_err());
        assert!(invoke_registers(4, 0, &item, true).is_err());
        assert!(invoke_registers(6 << 4, 0, &code_item(16, 6), false).is_err());
        assert!(invoke_registers(1 << 4, 4, &code_item(4, 1), false).is_err());
        assert!(invoke_registers(0, 65535, &item, true).unwrap().is_empty());
        assert!(invoke_registers(0, 5, &code_item(4, 0), true).is_err());
    }

    #[test]
    fn move_result_checks_target_producer_kind_and_destination() {
        use DalvikValueKind::{Object, Scalar, Void, Wide};

        let item = code_item(3, 1);
        let invoke = row(3, 0x71, 3);
        let move_wide = row(6, 0x10b, 1);
        let consume = |expected, found, targeted| {
            move_result(
                &item,
                &move_wide,
                expected,
                Some(&invoke),
                found,
                targeted,
                false,
            )
        };
        assert_eq!(
            consume(Wide, Some(Ok(Wide)), false).unwrap().as_deref(),
            Some("wide_le(v1, v2) = result_L3;")
        );
        assert!(consume(Wide, Some(Ok(Wide)), true).is_err());
        assert!(consume(Wide, Some(Ok(Void)), false).is_err());
        assert!(consume(Wide, Some(Ok(Scalar)), false).is_err());
        assert_eq!(
            consume(Wide, Some(Err(REFERENCE_BUDGET)), false),
            Err(REFERENCE_BUDGET)
        );
        assert!(consume(Wide, None, false).is_err());
        let out_of_bounds = row(6, 0x20b, 1);
        assert!(
            move_result(
                &item,
                &out_of_bounds,
                Wide,
                Some(&invoke),
                Some(Ok(Wide)),
                false,
                false,
            )
            .is_err()
        );
        assert!(move_result(&item, &move_wide, Wide, None, None, false, false).is_err());

        let array = row(3, 0x24, 3);
        assert!(move_result(&item, &move_wide, Wide, Some(&array), None, false, false).is_err());
        let move_object = row(6, 0x10c, 1);
        assert_eq!(
            move_result(
                &item,
                &move_object,
                Object,
                Some(&array),
                None,
                false,
                false
            ),
            Ok(None)
        );
        let dynamic = row(3, 0xfc, 3);
        assert_eq!(
            move_result(&item, &move_wide, Wide, Some(&dynamic), None, false, false),
            Ok(None)
        );
    }

    fn array_reference_fixture(descriptor: &str) -> Vec<u8> {
        let mut bytes = vec![0; 144];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        for (offset, value) in [
            (32, 144u32),
            (36, 112),
            (40, 0x1234_5678),
            (52, 120),
            (56, 1),
            (60, 112),
            (64, 1),
            (68, 116),
            (104, 24),
            (108, 120),
            (112, 124),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[124] = descriptor.len() as u8;
        bytes[125..125 + descriptor.len()].copy_from_slice(descriptor.as_bytes());
        bytes
    }

    #[test]
    fn filled_array_checks_formats_and_links_only_valid_result_capture() {
        let item = code_item(16, 0);
        let narrow = [0x24, 0x5f, 0, 0, 0x32, 0x98];
        let range = [0x25, 0x03, 0, 0, 13, 0];
        let run = |args: [u8; 6], moved, descriptor, targeted, enabled| {
            let fixture = array_reference_fixture(descriptor);
            let references = DalvikReferences::parse(&fixture).unwrap();
            let rows = [
                row(0, u16::from_le_bytes([args[0], args[1]]), 3),
                row(3, moved, 1),
            ];
            let transfer = if targeted {
                ControlFlow::Branch {
                    target: 3,
                    fallthrough: None,
                }
            } else {
                ControlFlow::Terminal
            };
            analyze(
                &args,
                &item,
                &rows,
                &[ControlFlow::Fallthrough, transfer],
                &references,
                enabled,
            )
            .rows
        };
        let scalar = run(narrow, 0x10c, "[I", false, true);
        assert_eq!(
            scalar[0].as_ref().unwrap().as_deref(),
            Ok(
                "result_L0 = filled-new-array type@0 descriptor=\"[I\" (scalar(v2), scalar(v3), scalar(v8), scalar(v9), scalar(v15));"
            )
        );
        assert_eq!(
            scalar[1].as_ref().unwrap().as_deref(),
            Ok("ref(v1) = result_L0;")
        );
        let refs = run(range, 0x10c, "[[J", false, true);
        assert_eq!(
            refs[0].as_ref().unwrap().as_deref(),
            Ok(
                "result_L0 = filled-new-array/range type@0 descriptor=\"[[J\" (ref(v13), ref(v14), ref(v15));"
            )
        );
        assert_eq!(refs[1], scalar[1]);
        assert_eq!(run(narrow, 0x10c, "[I", false, false), [None, None]);
        for (moved, targeted) in [(0x10a, false), (0x100c, false), (0x10c, true)] {
            let invalid = run(narrow, moved, "[I", targeted, true);
            assert!(
                invalid[0]
                    .as_ref()
                    .unwrap()
                    .as_deref()
                    .unwrap()
                    .starts_with("filled-new-array")
            );
            assert!(invalid[1].as_ref().unwrap().is_err());
        }
        for descriptor in ["[J", "[D", "I", "[V"] {
            let invalid = run(narrow, 0x10c, descriptor, false, true);
            assert!(invalid.iter().all(|text| text.as_ref().unwrap().is_err()));
        }
        assert_eq!(
            run(narrow, 0x10c, "[B", false, true),
            [
                Some(Err(FILLED_ARRAY_RUNTIME_UNSUPPORTED)),
                Some(Err(FILLED_ARRAY_RUNTIME_UNSUPPORTED))
            ]
        );
        assert!(
            run([0x25, 4, 0, 0, 13, 0], 0x10c, "[I", false, true)[0]
                .as_ref()
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn escaped_large_names_and_entire_maximum_range_fit_in_persisted_row() {
        let name = DexName {
            string_index: 2,
            string_id_offset: 0,
            string_data_offset: 0,
            utf16_size: 256,
            value: "\u{0001}".repeat(256),
            truncated: false,
            lossy: false,
        };
        let mut rendered = String::new();
        write_name(&mut rendered, "owner", &name);
        write_name(&mut rendered, "name", &name);
        let slots = (65280..65535).collect::<Vec<_>>();
        let parameters = vec![DalvikValueKind::Scalar; 255];
        rendered.push_str(&render_arguments(&slots, false, &parameters).unwrap());
        assert!(rendered.starts_with(" owner_preview=string@2:\"\\u0001"));
        assert!(rendered.ends_with("scalar(v65534)"));
        assert!(serde_json::to_vec(&rendered).unwrap().len() < 7500);
    }
}
