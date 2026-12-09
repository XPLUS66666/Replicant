//! Symbolic Dalvik numeric operations. The opcode supplies the interpretation of each
//! raw 32-bit register slot or adjacent low-word-first pair. Constants and moves
//! can therefore carry signed zeros or NaN payload bits without assigning a type.
//!
//! Float arithmetic rounds to binary32 per operation and double arithmetic to
//! binary64, using round-to-nearest ties-to-even. Floating negation reverses the
//! sign, including for zero. Floating `rem` is Java's truncating-quotient remainder,
//! distinct from IEEE 754 remainder, which uses a nearest-integer quotient.
//! `cmpl` yields -1 for unordered inputs and `cmpg` yields +1. Ordered comparisons
//! treat the two signed zeros as equal. Arithmetic and conversions leave NaN
//! payload selection unspecified where Dalvik does.
//!
//! Floating-to-integral conversions truncate toward zero, clamp to the signed
//! destination bounds, and map NaN to zero. Integral-to-floating conversions and
//! double-to-float round to the destination format. Float-to-double is exact for
//! finite values. Integral narrowing keeps the destination's low bits and extends
//! them to the slot width, with zero extension for `char` and sign extension for
//! `byte` and `short`. Long-to-int takes the low 32 bits.
//!
//! https://source.android.com/docs/core/runtime/dalvik-bytecode

use crate::dex::{DexCodeItem, DexInstruction};

pub(crate) fn instruction_text(
    raw: &[u8],
    item: &DexCodeItem,
    row: &DexInstruction,
) -> Result<Option<String>, &'static str> {
    if row.payload.is_some() {
        return Ok(None);
    }
    let opcode = row.opcode_unit as u8;
    let units = match opcode {
        0x2d..=0x30 | 0xa6..=0xaf => 2,
        0x7f..=0x8f | 0xc6..=0xcf => 1,
        _ => return Ok(None),
    };
    if row.code_units != units || raw.len() != units * 2 {
        return Err("Numeric opcode has an invalid instruction width.");
    }
    if raw[..2] != row.opcode_unit.to_le_bytes() {
        return Err("Numeric opcode disagrees with the encoded instruction bytes.");
    }

    let mnemonic = row
        .mnemonic
        .split('/')
        .next()
        .unwrap_or_default()
        .replace('-', "_");
    let register = |index, wide| register_text(item, index, wide);
    let operands = raw[1];
    let a = operands & 0xf;
    let b = operands >> 4;
    let text = match opcode {
        0x7f..=0x8f => {
            let wide_destination = matches!(opcode, 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b);
            let wide_source = matches!(opcode, 0x80 | 0x84..=0x86 | 0x8a..=0x8c);
            format!(
                "{} = {mnemonic}({});",
                register(a, wide_destination)?,
                register(b, wide_source)?
            )
        }
        0xc6..=0xcf => {
            let wide = opcode >= 0xcb;
            let destination = register(a, wide)?;
            let rhs = register(b, wide)?;
            format!("{destination} = {mnemonic}({destination}, {rhs});")
        }
        _ => {
            let wide_source = matches!(opcode, 0x2f | 0x30 | 0xab..=0xaf);
            let wide_destination = opcode >= 0xab;
            format!(
                "{} = {mnemonic}({}, {});",
                register(operands, wide_destination)?,
                register(raw[2], wide_source)?,
                register(raw[3], wide_source)?,
            )
        }
    };
    Ok(Some(text))
}

fn register_text(item: &DexCodeItem, index: u8, wide: bool) -> Result<String, &'static str> {
    if u16::from(index) + u16::from(wide) >= item.registers_size {
        return Err(if wide {
            "Wide register pair exceeds the register frame."
        } else {
            "Register operand exceeds the register frame."
        });
    }
    Ok(if wide {
        format!("wide(v{index})")
    } else {
        format!("v{index}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(
        raw: &[u8],
        mnemonic: &'static str,
        registers_size: u16,
    ) -> Result<Option<String>, &'static str> {
        let code_units = raw.len() / 2;
        let item = DexCodeItem {
            offset: 0,
            registers_size,
            ins_size: 0,
            outs_size: 0,
            tries_size: 0,
            debug_info_offset: 0,
            instruction_bytes_offset: 0,
            instruction_code_units: code_units,
        };
        let row = DexInstruction {
            unit_offset: 0,
            file_offset: 0,
            code_units,
            opcode_unit: u16::from_le_bytes([raw[0], raw[1]]),
            mnemonic: mnemonic.into(),
            format: if code_units == 1 { "12x" } else { "23x" }.into(),
            target: None,
            index: None,
            prototype_index: None,
            payload: None,
        };
        instruction_text(raw, &item, &row)
    }

    #[test]
    fn distinguishes_comparison_bias_and_numeric_slot_widths() {
        for (raw, mnemonic, expected) in [
            (
                &[0x2d, 0, 1, 3][..],
                "cmpl-float",
                "v0 = cmpl_float(v1, v3);",
            ),
            (&[0x2e, 0, 1, 3], "cmpg-float", "v0 = cmpg_float(v1, v3);"),
            (
                &[0x2f, 0, 1, 3],
                "cmpl-double",
                "v0 = cmpl_double(wide(v1), wide(v3));",
            ),
            (
                &[0x30, 0, 1, 3],
                "cmpg-double",
                "v0 = cmpg_double(wide(v1), wide(v3));",
            ),
            (&[0xa6, 0, 1, 3], "add-float", "v0 = add_float(v1, v3);"),
            (
                &[0xcf, 0x31],
                "rem-double/2addr",
                "wide(v1) = rem_double(wide(v1), wide(v3));",
            ),
            (&[0x7f, 0x31], "neg-float", "v1 = neg_float(v3);"),
            (
                &[0x83, 0x31],
                "int-to-double",
                "wide(v1) = int_to_double(v3);",
            ),
            (
                &[0x8a, 0x31],
                "double-to-int",
                "v1 = double_to_int(wide(v3));",
            ),
            (&[0x8e, 0x31], "int-to-char", "v1 = int_to_char(v3);"),
        ] {
            assert_eq!(render(raw, mnemonic, 5).unwrap().as_deref(), Some(expected));
        }
    }

    #[test]
    fn rejects_truncated_or_oversized_encoding_and_register_pairs() {
        assert!(render(&[0xaf, 0], "rem-double", 3).is_err());
        assert!(render(&[0xc6, 0, 0], "add-float/2addr", 3).is_err());
        assert!(render(&[0x83, 0x02], "int-to-double", 3).is_err());
        assert!(render(&[0x30, 0, 1, 2], "cmpg-double", 3).is_err());
        assert!(render(&[0xa6, 3, 0, 2], "add-float", 3).is_err());
        assert_eq!(render(&[0x31, 0, 1, 2], "cmp-long", 4), Ok(None));
    }
}
