//! Carry arithmetic and legacy scalar shifts for 32-bit x86.

use iced_x86::Mnemonic;

use super::super::x86_core::carry_arithmetic;
use super::{
    BinaryOp, Effect, FlagRule, Location, Operands, Value, arithmetic_effects32, location_bits,
    read,
};

pub(super) fn lift(operands: Operands<'_>) -> Option<Vec<Effect>> {
    match operands.instruction.mnemonic() {
        Mnemonic::Adc => lift_with_carry(operands, BinaryOp::Add, FlagRule::X86AddCarry),
        Mnemonic::Sbb => lift_with_carry(operands, BinaryOp::Subtract, FlagRule::X86SubtractBorrow),
        Mnemonic::Shl | Mnemonic::Sal => lift_shift(operands, BinaryOp::X86ShiftLeft),
        Mnemonic::Shr => lift_shift(operands, BinaryOp::X86ShiftRight),
        Mnemonic::Sar => lift_shift(operands, BinaryOp::X86ShiftArithmeticRight),
        _ => None,
    }
}

fn lift_with_carry(operands: Operands<'_>, op: BinaryOp, rule: FlagRule) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let right = operands.value(1, location_bits(&destination))?;
    Some(carry_arithmetic(destination, right, op, rule))
}

fn lift_shift(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let count = operands.value(1, 8)?;
    let constant_count = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    let is_memory = matches!(destination, Location::Memory { .. });
    // The IR cannot express a memory write conditional on the masked count.
    if is_memory && constant_count.is_none_or(|count| count == 0) {
        return None;
    }
    if constant_count == Some(0) {
        return Some(vec![Effect::Nop]);
    }
    let value = read(destination.clone());
    Some(arithmetic_effects32(
        destination,
        op,
        value,
        count,
        Some(FlagRule::X86Shift),
    ))
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::super::super::SelectCondition;
    use super::super::binary;
    use super::*;

    fn effects(bytes: &[u8]) -> Option<Vec<Effect>> {
        lift(Operands {
            instruction: &Decoder::new(32, bytes, DecoderOptions::NONE).decode(),
            model_segments: false,
        })
    }

    #[test]
    fn carry_uses_original_operands_and_matching_widths() {
        for (bytes, op, rule, bits, immediate) in [
            (
                &[0x80, 0xd4, 0xff][..],
                BinaryOp::Add,
                FlagRule::X86AddCarry,
                8,
                0xff,
            ),
            (
                &[0x66, 0x83, 0xd8, 0xff][..],
                BinaryOp::Subtract,
                FlagRule::X86SubtractBorrow,
                16,
                0xffff,
            ),
        ] {
            let effects = effects(bytes).unwrap();
            let [
                Effect::Write {
                    value:
                        Value::Binary {
                            op: result_op,
                            left: result,
                            right: carry,
                            bits: result_bits,
                        },
                    ..
                },
                Effect::Flags {
                    op: actual_op,
                    rule: actual_rule,
                    left,
                    right,
                    bits: flag_bits,
                },
            ] = effects.as_slice()
            else {
                panic!("unexpected effects: {effects:?}");
            };
            assert_eq!((*actual_op, *actual_rule, *flag_bits), (op, rule, bits));
            assert_eq!((*result_op, *result_bits), (op, bits));
            assert_eq!(
                *result.as_ref(),
                binary(op, left.clone(), right.clone(), bits)
            );
            assert_eq!(
                *right,
                Value::Constant {
                    value: immediate,
                    bits,
                }
            );
            assert!(matches!(
                carry.as_ref(),
                Value::Select {
                    condition: SelectCondition::X86 { code },
                    when_true,
                    when_false,
                    bits: carry_bits,
                } if code == "b" && *carry_bits == bits
                    && **when_true == (Value::Constant { value: 1, bits })
                    && **when_false == (Value::Constant { value: 0, bits })
            ));
        }
    }

    #[test]
    fn legacy_shifts_use_five_count_bits_and_track_old_flags() {
        let zero_count = effects(&[0xc0, 0xe0, 32]).unwrap();
        assert_eq!(zero_count, vec![Effect::Nop]);
        assert!(effects(&[0xc0, 0x20, 32]).is_none()); // shl byte ptr [eax], 32
        assert!(effects(&[0xd3, 0x20]).is_none()); // shl [eax], cl
        for (bytes, expected_op, expected_bits) in [
            (&[0xd1, 0xe0][..], BinaryOp::X86ShiftLeft, 32),
            (&[0xc0, 0xe8, 8][..], BinaryOp::X86ShiftRight, 8),
            (
                &[0x66, 0xd3, 0xf9][..],
                BinaryOp::X86ShiftArithmeticRight,
                16,
            ),
            (&[0xd1, 0x28][..], BinaryOp::X86ShiftRight, 32),
        ] {
            let effects = effects(bytes).unwrap();
            assert!(matches!(
                effects.as_slice(),
                [
                    Effect::Write { value: Value::Binary { op: value_op, .. }, .. },
                    Effect::Flags { op, rule: FlagRule::X86Shift, bits, .. },
                ] if *value_op == expected_op && *op == expected_op && *bits == expected_bits
            ));
        }
    }
}
