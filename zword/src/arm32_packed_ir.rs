//! Parallel byte and halfword operations on the core register bank.

use super::{
    ArmMode, Effect, Lifted, Location, PackedBinaryOp, RegisterSlice, SelectCondition, Value,
    conditional_write, read, read_location,
};

pub(super) fn lift(mode: ArmMode, bytes: &[u8]) -> Option<Lifted> {
    let &[a, b, c, d] = bytes else {
        return None;
    };
    let (opcode, rd, rn, rm, condition) = match mode {
        ArmMode::Arm => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let opcode = match word & 0x0ff0_0ff0 {
                0x0660_0f90 => (false, 8),
                0x0660_0ff0 => (true, 8),
                0x0660_0f10 => (false, 16),
                0x0660_0f70 => (true, 16),
                _ => return None,
            };
            (
                opcode,
                (word >> 12) & 15,
                (word >> 16) & 15,
                word & 15,
                (word >> 28) as u8,
            )
        }
        ArmMode::Thumb => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            let second = u32::from(u16::from_le_bytes([c, d]));
            let opcode = match (first & 0xfff0, second & 0xf0f0) {
                (0xfa80, 0xf050) => (false, 8),
                (0xfac0, 0xf050) => (true, 8),
                (0xfa90, 0xf050) => (false, 16),
                (0xfad0, 0xf050) => (true, 16),
                _ => return None,
            };
            (opcode, (second >> 8) & 15, first & 15, second & 15, 14)
        }
    };
    if condition > 14
        || [rd, rn, rm]
            .into_iter()
            .any(|register| matches!(register, 13 | 15))
    {
        return None;
    }
    let (subtract, lane_bits) = opcode;
    let op = if subtract {
        PackedBinaryOp::UnsignedSaturatingSubtract
    } else {
        PackedBinaryOp::UnsignedSaturatingAdd
    };
    conditional_write(
        rd,
        Value::PackedBinary {
            op,
            left: Box::new(read(rn)),
            right: Box::new(read(rm)),
            bits: 32,
            lane_bits,
        },
        condition,
    )
}

pub(super) fn lift_parallel(
    mode: ArmMode,
    bytes: &[u8],
    thumb_condition: Option<u8>,
) -> Option<Lifted> {
    let &[a, b, c, d] = bytes else {
        return None;
    };
    let (add, rd, rn, rm, condition) = match mode {
        ArmMode::Arm => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let add = match word & 0x0ff0_0ff0 {
                0x0650_0f90 => true,
                0x0680_0fb0 => false,
                _ => return None,
            };
            (
                add,
                (word >> 12) & 15,
                (word >> 16) & 15,
                word & 15,
                (word >> 28) as u8,
            )
        }
        ArmMode::Thumb => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            let second = u32::from(u16::from_le_bytes([c, d]));
            let add = match (first & 0xfff0, second & 0xf0f0) {
                (0xfa80, 0xf040) => true,
                (0xfaa0, 0xf080) => false,
                _ => return None,
            };
            (
                add,
                (second >> 8) & 15,
                first & 15,
                second & 15,
                thumb_condition.unwrap_or(14),
            )
        }
    };
    if condition > 14
        || [rd, rn, rm]
            .into_iter()
            .any(|register| register == 15 || (mode == ArmMode::Thumb && register == 13))
    {
        return None;
    }

    let left = Box::new(read(rn));
    let right = Box::new(read(rm));
    let ge = Location::Register {
        slice: RegisterSlice {
            root: "arm_ge".into(),
            low_bit: 0,
            bits: 32,
        },
    };
    if !add {
        return conditional_write(
            rd,
            Value::Arm32Select8 {
                left,
                right,
                ge: Box::new(read_location(ge)),
            },
            condition,
        );
    }

    let (status, mut effects) = conditional_write(
        rd,
        Value::PackedBinary {
            op: PackedBinaryOp::Add,
            left: left.clone(),
            right: right.clone(),
            bits: 32,
            lane_bits: 8,
        },
        condition,
    )?;
    let carry = Value::Arm32Add8Ge { left, right };
    let value = if condition == 14 {
        carry
    } else {
        Value::Select {
            condition: SelectCondition::Arm32 { code: condition },
            when_true: Box::new(carry),
            when_false: Box::new(read_location(ge.clone())),
            bits: 32,
        }
    };
    effects.push(Effect::Write {
        destination: ge,
        value,
        zero_extend_upper: false,
    });
    Some((status, effects))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::LiftStatus;

    #[test]
    fn thumb_packed_subtract_uses_unsigned_byte_lanes() {
        let (status, effects) = lift(ArmMode::Thumb, &[0xc7, 0xfa, 0x52, 0xf4]).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::PackedBinary {
                op: PackedBinaryOp::UnsignedSaturatingSubtract,
                bits: 32, lane_bits: 8, left, right,
            }, ..
        }] if **left == read(7) && **right == read(2)));
        // UADD8 also updates GE, and this decoder is for saturating operations.
        assert!(lift(ArmMode::Thumb, &[0x82, 0xfa, 0x4c, 0xf2]).is_none());
    }

    #[test]
    fn a32_condition_is_applied_to_the_full_packed_result() {
        let (status, effects) = lift(ArmMode::Arm, &[0xf2, 0x4f, 0x67, 0x16]).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Select {
                condition: SelectCondition::Arm32 { code: 1 }, when_false, ..
            }, ..
        }] if **when_false == read(4)));
    }

    #[test]
    fn parallel_add_guards_both_writes_with_the_same_condition() {
        let ge = Location::Register {
            slice: RegisterSlice {
                root: "arm_ge".into(),
                low_bit: 0,
                bits: 32,
            },
        };
        let arm = lift_parallel(ArmMode::Arm, &[0x9c, 0x2f, 0x52, 0x16], None).unwrap();
        let thumb = lift_parallel(ArmMode::Thumb, &[0x82, 0xfa, 0x4c, 0xf2], Some(1)).unwrap();
        assert_eq!(arm, thumb);
        assert_eq!(arm.0, LiftStatus::Exact);
        assert!(matches!(arm.1.as_slice(), [
            Effect::Write {
                value: Value::Select {
                    condition: SelectCondition::Arm32 { code: 1 },
                    when_true: sum, when_false: old_rd, bits: 32,
                }, ..
            },
            Effect::Write {
                destination,
                value: Value::Select {
                    condition: SelectCondition::Arm32 { code: 1 },
                    when_true: carry, when_false: old_ge, bits: 32,
                },
                zero_extend_upper: false,
            },
        ] if *destination == ge && **old_rd == read(2)
            && **old_ge == read_location(ge)
            && matches!(&**sum, Value::PackedBinary {
                op: PackedBinaryOp::Add, bits: 32, lane_bits: 8, left, right,
            } if **left == read(2) && **right == read(12))
            && matches!(&**carry, Value::Arm32Add8Ge { left, right }
                if **left == read(2) && **right == read(12))));
    }

    #[test]
    fn parallel_select_reads_ge_and_writes_only_its_destination() {
        let arm = lift_parallel(ArmMode::Arm, &[0xb2, 0x4f, 0x87, 0xe6], None).unwrap();
        let thumb = lift_parallel(ArmMode::Thumb, &[0xa7, 0xfa, 0x82, 0xf4], None).unwrap();
        assert_eq!(arm, thumb);
        assert_eq!(arm.0, LiftStatus::Exact);
        assert!(matches!(arm.1.as_slice(), [Effect::Write {
            value: Value::Arm32Select8 { left, right, ge }, ..
        }] if **left == read(7) && **right == read(2)
            && matches!(&**ge, Value::Read { location }
                if matches!(&**location, Location::Register { slice }
                    if slice.root == "arm_ge" && slice.low_bit == 0 && slice.bits == 32))));

        let predicated_arm = lift_parallel(ArmMode::Arm, &[0xb2, 0x4f, 0x87, 0x16], None).unwrap();
        let predicated_thumb =
            lift_parallel(ArmMode::Thumb, &[0xa7, 0xfa, 0x82, 0xf4], Some(1)).unwrap();
        assert_eq!(predicated_arm, predicated_thumb);
        assert!(matches!(predicated_arm.1.as_slice(), [Effect::Write {
            value: Value::Select {
                condition: SelectCondition::Arm32 { code: 1 },
                when_true, when_false, bits: 32,
            }, ..
        }] if matches!(&**when_true, Value::Arm32Select8 { .. })
            && **when_false == read(4)));
    }
}
