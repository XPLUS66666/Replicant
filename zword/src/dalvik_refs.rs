//! Symbolic Dalvik reference and heap operations.
//!
//! Pool indices identify entries in the selected DEX. Quoted names are display
//! annotations. Intrinsics retain Dalvik runtime checks and may throw.

use crate::dex::{DalvikReferences, DexCodeItem, DexDefinedMethod, DexInstruction, DexName};

pub(crate) fn instruction_text(
    raw: &[u8],
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    row: &DexInstruction,
    references: &DalvikReferences<'_>,
) -> Result<Option<String>, &'static str> {
    let opcode = row.opcode_unit as u8;
    let units = match opcode {
        0x07 | 0x11 | 0x1d..=0x1e | 0x21 | 0x27 => 1,
        0x08 | 0x1a | 0x1c | 0x1f..=0x20 | 0x22..=0x23 | 0x44..=0x6d => 2,
        0x09 | 0x1b => 3,
        _ => return Ok(None),
    };
    if raw.len() != units * 2 {
        return Err("Reference instruction has an invalid encoded width.");
    }
    let aa = u16::from(raw[1]);
    let a = aa & 15;
    let b = aa >> 4;
    let second = if units >= 2 {
        u16::from_le_bytes([raw[2], raw[3]])
    } else {
        0
    };
    let third = if units == 3 {
        u16::from_le_bytes([raw[4], raw[5]])
    } else {
        0
    };
    let operand_offset = row.file_offset + 2;
    let reg = |slot| register(item, slot, false);
    let ty = |allowed: &[u8]| {
        let descriptor = references.type_descriptor(u32::from(second), operand_offset)?;
        if !allowed.contains(&descriptor_kind(&descriptor)) {
            return Err("Type opcode disagrees with the encoded descriptor.");
        }
        Ok(format!("type@{second}({})", quote(&descriptor)))
    };
    let text = match opcode {
        0x07..=0x09 => {
            let (dest, source) = match opcode {
                0x07 => (a, b),
                0x08 => (aa, second),
                _ => (second, third),
            };
            format!("{} = move_object({});", reg(dest)?, reg(source)?)
        }
        0x11 => {
            if !b"L[".contains(&descriptor_kind(&method.method.return_descriptor)) {
                return Err("Return opcode disagrees with the encoded return descriptor.");
            }
            format!("return_object({});", reg(aa)?)
        }
        0x1a..=0x1b => {
            let index = u32::from(second) | (u32::from(third) << 16);
            let string = references.string(index, operand_offset)?;
            format!(
                "{} = const_string(string@{index}({}));",
                reg(aa)?,
                quote(&string)
            )
        }
        0x1c => format!("{} = const_class({});", reg(aa)?, ty(b"VZBSCIFJDL[")?),
        0x1d => format!("monitor_enter({});", reg(aa)?),
        // The intrinsic includes the post-instruction PC for exceptional exit.
        0x1e => format!("monitor_exit({});", reg(aa)?),
        0x1f => format!("check_cast({}, {});", reg(aa)?, ty(b"L[")?),
        0x20 => format!("{} = instance_of({}, {});", reg(a)?, reg(b)?, ty(b"L[")?),
        0x21 => format!("{} = array_length({});", reg(a)?, reg(b)?),
        0x22 => format!("{} = new_uninitialized_instance({});", reg(aa)?, ty(b"L")?),
        0x23 => format!("{} = new_array({}, {});", reg(a)?, ty(b"[")?, reg(b)?),
        0x27 => format!("throw {};", reg(aa)?),
        0x44..=0x51 => {
            let variant = (opcode - 0x44) % 7;
            let value = register(item, aa, variant == 1)?;
            let array = reg(second & 255)?;
            let index = reg(second >> 8)?;
            let operation = row.mnemonic.replace('-', "_");
            if opcode < 0x4b {
                format!("{value} = {operation}({array}, {index});")
            } else {
                format!("{operation}({array}, {index}, {value});")
            }
        }
        0x52..=0x6d => {
            let variant = ((opcode - 0x52) % 7) as usize;
            let field = references.field(u32::from(second), operand_offset)?;
            if descriptor_kind(&field.class_descriptor) != b'L'
                || !FIELD_TYPES[variant].contains(&descriptor_kind(&field.descriptor))
            {
                return Err("Field opcode disagrees with the encoded field descriptors.");
            }
            let symbol = format!(
                "field@{second}({}, {}, {})",
                quote(&field.class_descriptor),
                quote(&field.name),
                quote(&field.descriptor)
            );
            let (value, target) = if opcode < 0x60 {
                (
                    register(item, a, variant == 1)?,
                    format!("{}, {symbol}", reg(b)?),
                )
            } else {
                (register(item, aa, variant == 1)?, symbol)
            };
            let operation = row.mnemonic.replace('-', "_");
            if matches!(opcode, 0x52..=0x58 | 0x60..=0x66) {
                format!("{value} = {operation}({target});")
            } else {
                format!("{operation}({target}, {value});")
            }
        }
        _ => unreachable!("reference opcode was selected above"),
    };
    Ok(Some(text))
}

// The same seven value categories repeat in each field instruction family.
const FIELD_TYPES: [&[u8]; 7] = [b"IF", b"JD", b"L[", b"Z", b"B", b"C", b"S"];

fn register(item: &DexCodeItem, slot: u16, wide: bool) -> Result<String, &'static str> {
    if u32::from(slot) + u32::from(wide) >= u32::from(item.registers_size) {
        return Err("Register operand exceeds the encoded register frame.");
    }
    Ok(if wide {
        format!("wide(v{slot})")
    } else {
        format!("v{slot}")
    })
}

// Zero denotes an invalid category. A truncated class name can still
// establish its category from the descriptor prefix.
fn descriptor_kind(name: &DexName) -> u8 {
    let bytes = name.value.as_bytes();
    let rank = bytes.iter().take_while(|&&byte| byte == b'[').count();
    if rank > 255 {
        return 0;
    }
    let component = &bytes[rank..];
    match component {
        [kind @ (b'Z' | b'B' | b'S' | b'C' | b'I' | b'F' | b'J' | b'D')] if !name.truncated => {
            if rank == 0 {
                *kind
            } else {
                b'['
            }
        }
        [b'V'] if rank == 0 && !name.truncated => b'V',
        [b'L', tail @ ..] if name.truncated || (tail.len() >= 2 && tail.last() == Some(&b';')) => {
            if rank == 0 {
                b'L'
            } else {
                b'['
            }
        }
        _ => 0,
    }
}

fn quote(name: &DexName) -> String {
    let quoted = serde_json::Value::String(name.value.clone()).to_string();
    if name.truncated || name.lossy {
        format!(
            "preview({quoted}, utf16_size={}, truncated={}, lossy={})",
            name.utf16_size, name.truncated, name.lossy
        )
    } else {
        quoted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::{method_instructions, tests::fixture};

    fn sample(
        units: &[u16],
        registers: u16,
        return_descriptor: &str,
    ) -> Result<Option<String>, &'static str> {
        let mut bytes = fixture();
        bytes[228..230].copy_from_slice(&registers.to_le_bytes());
        bytes[240..244].copy_from_slice(&(units.len() as u32).to_le_bytes());
        let raw: Vec<_> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        bytes[244..244 + raw.len()].copy_from_slice(&raw);
        let decoded = method_instructions(&bytes, 0, 0, 0, 4);
        assert!(decoded.issue.is_none(), "{:?}", decoded.issue);
        let item = decoded.code_item.unwrap();
        let mut method = decoded.method.unwrap();
        method.method.return_descriptor.value = return_descriptor.into();
        let rows = decoded.instructions.unwrap().items;

        // Reuse the pool fixture, replacing method IDs with LWidget;.a:J.
        bytes[80..84].copy_from_slice(&1u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&148u32.to_le_bytes());
        bytes[88..96].fill(0);
        bytes[148..156].copy_from_slice(&[0, 0, 1, 0, 2, 0, 0, 0]);
        bytes[207] = b'J';
        bytes[213] = b'\n';
        let references = DalvikReferences::parse(&bytes).unwrap();
        instruction_text(&raw, &item, &method, &rows[0], &references)
    }

    #[test]
    fn formats_exact_pool_references_and_escapes_display_strings() {
        assert_eq!(
            sample(&[0x011b, 3, 0], 2, "V").unwrap().unwrap(),
            r#"v1 = const_string(string@3("\n"));"#
        );
        assert!(sample(&[0x011b, 3, 1], 2, "V").is_err());
        assert_eq!(
            sample(&[0x0122, 0], 2, "V").unwrap().unwrap(),
            r#"v1 = new_uninitialized_instance(type@0("LWidget;"));"#
        );
        assert!(sample(&[0x0122, 1], 2, "V").is_err());
        assert_eq!(
            sample(&[0x1153, 0], 3, "V").unwrap().unwrap(),
            r#"wide(v1) = iget_wide(v1, field@0("LWidget;", "a", "J"));"#
        );
        assert!(sample(&[0x1153, 0], 2, "V").is_err());
        assert!(sample(&[0x1154, 0], 3, "V").is_err());
    }

    #[test]
    fn checks_widths_and_keeps_heap_opcode_variants() {
        assert_eq!(
            sample(&[0x0009, 512, 257], 513, "V").unwrap().unwrap(),
            "v512 = move_object(v257);"
        );
        assert_eq!(
            sample(&[0x0111], 2, "[I").unwrap().unwrap(),
            "return_object(v1);"
        );
        assert!(sample(&[0x0111], 2, "I").is_err());
        assert_eq!(
            sample(&[0x0348, 0x0504], 6, "V").unwrap().unwrap(),
            "v3 = aget_byte(v4, v5);"
        );
        assert_eq!(
            sample(&[0x034c, 0x0504], 6, "V").unwrap().unwrap(),
            "aput_wide(v4, v5, wide(v3));"
        );
        assert!(sample(&[0x054c, 0x0304], 6, "V").is_err());
    }

    #[test]
    fn identifies_inexact_display_annotations() {
        let name = DexName {
            string_index: 0,
            string_id_offset: 0,
            string_data_offset: 0,
            utf16_size: 300,
            value: "x\0\u{fffd}".into(),
            truncated: true,
            lossy: true,
        };
        assert_eq!(
            quote(&name),
            r#"preview("x\u0000�", utf16_size=300, truncated=true, lossy=true)"#
        );
    }
}
