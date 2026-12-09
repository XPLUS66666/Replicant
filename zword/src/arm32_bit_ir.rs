//! Bit operations on validated A32 and Thumb registers.

use super::{ArmMode, Lifted, Location, Value, conditional_write, read, read_location, register};

#[derive(Clone, Copy)]
enum Operation {
    CountLeadingZeros,
    ReverseWord,
    ReverseHalfwords,
    ReverseSignedHalfword,
}

pub(super) fn lift(mode: ArmMode, bytes: &[u8]) -> Option<Lifted> {
    use Operation::*;
    let (operation, rd, rm, condition) = match (mode, bytes) {
        (ArmMode::Arm, &[a, b, c, d]) => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let operation = match word & 0x0fff_0ff0 {
                0x016f_0f10 => CountLeadingZeros,
                0x06bf_0f30 => ReverseWord,
                0x06bf_0fb0 => ReverseHalfwords,
                0x06ff_0fb0 => ReverseSignedHalfword,
                _ => return None,
            };
            (
                operation,
                (word >> 12) & 0xf,
                word & 0xf,
                (word >> 28) as u8,
            )
        }
        (ArmMode::Thumb, &[a, b]) => {
            let word = u32::from(u16::from_le_bytes([a, b]));
            let operation = match word & 0xffc0 {
                0xba00 => ReverseWord,
                0xba40 => ReverseHalfwords,
                0xbac0 => ReverseSignedHalfword,
                _ => return None,
            };
            (operation, word & 7, (word >> 3) & 7, 14)
        }
        (ArmMode::Thumb, &[a, b, c, d]) => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            let second = u32::from(u16::from_le_bytes([c, d]));
            let rm = first & 0xf;
            if rm != second & 0xf {
                return None;
            }
            let operation = match (first & 0xfff0, second & 0xf0f0) {
                (0xfab0, 0xf080) => CountLeadingZeros,
                (0xfa90, 0xf080) => ReverseWord,
                (0xfa90, 0xf090) => ReverseHalfwords,
                (0xfa90, 0xf0b0) => ReverseSignedHalfword,
                _ => return None,
            };
            (operation, (second >> 8) & 0xf, rm, 14)
        }
        _ => return None,
    };
    if condition > 14 || matches!(rd, 13 | 15) || matches!(rm, 13 | 15) {
        return None;
    }
    let value = match operation {
        CountLeadingZeros => Value::CountLeadingZeros {
            value: Box::new(read(rm)),
            bits: 32,
        },
        ReverseWord | ReverseHalfwords => Value::ByteSwap {
            value: Box::new(read(rm)),
            bits: 32,
            lane_bits: if matches!(operation, ReverseWord) {
                32
            } else {
                16
            },
        },
        ReverseSignedHalfword => {
            let mut slice = register(rm);
            slice.bits = 16;
            Value::Extend {
                value: Box::new(Value::ByteSwap {
                    value: Box::new(read_location(Location::Register { slice })),
                    bits: 16,
                    lane_bits: 16,
                }),
                bits: 32,
                signed: true,
            }
        }
    };
    conditional_write(rd, value, condition)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Effect, LiftStatus};

    #[test]
    fn lead_zero_count_reads_one_word() {
        for (mode, bytes) in [
            (ArmMode::Thumb, [0xb2, 0xfa, 0x82, 0xf2]),
            (ArmMode::Arm, [0x12, 0x2f, 0x6f, 0xe1]),
        ] {
            let (status, effects) = lift(mode, &bytes).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert!(matches!(effects.as_slice(), [Effect::Write {
                value: Value::CountLeadingZeros { value, bits: 32 }, ..
            }] if **value == read(2)));
        }
        assert!(lift(ArmMode::Thumb, &[0xb2, 0xfa, 0x83, 0xf2]).is_none());
    }

    #[test]
    fn signed_halfword_reverse_extends_after_swapping() {
        let (_, effects) = lift(ArmMode::Thumb, &[0xcc, 0xba]).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Extend { value, bits: 32, signed: true }, ..
        }] if matches!(value.as_ref(), Value::ByteSwap { bits: 16, lane_bits: 16, .. })));
    }
}
