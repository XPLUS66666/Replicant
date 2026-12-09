use iced_x86::{Code, Instruction};

use super::{
    Effect, LiftStatus, Value, location_bits, operand_location, operand_value, unsupported,
    zero_extends,
};

pub(super) fn lift(instruction: &Instruction) -> (LiftStatus, Vec<Effect>) {
    let source_operand = match instruction.code() {
        Code::Bswap_r16 => return unsupported("16-bit BSWAP has an undefined result"),
        Code::Bswap_r32 | Code::Bswap_r64 => 0,
        Code::Movbe_r16_m16
        | Code::Movbe_r32_m32
        | Code::Movbe_r64_m64
        | Code::Movbe_m16_r16
        | Code::Movbe_m32_r32
        | Code::Movbe_m64_r64 => 1,
        _ => return unsupported("byte-order instruction encoding is not modeled"),
    };
    let Some(destination) = operand_location(instruction, 0) else {
        return unsupported("byte-order destination is not modeled");
    };
    let bits = location_bits(&destination);
    let Some(value) = operand_value(instruction, source_operand, bits) else {
        return unsupported("byte-order source is not modeled");
    };
    (
        LiftStatus::Exact,
        vec![Effect::Write {
            zero_extend_upper: zero_extends(&destination),
            destination,
            value: Value::ByteSwap {
                value: Box::new(value),
                bits,
                lane_bits: bits,
            },
        }],
    )
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::*;
    use crate::ir::Location;

    #[test]
    fn scalar_byte_order_preserves_flags_and_operand_widths() {
        // Memory cases use [rax] and rcx so both operands can be checked.
        let cases: &[(&[u8], u16, Option<bool>, &str)] = &[
            (&[0x41, 0x0f, 0xc9], 32, None, "r9"),
            (&[0x49, 0x0f, 0xc9], 64, None, "r9"),
            (&[0x66, 0x0f, 0x38, 0xf0, 0x08], 16, Some(false), "rcx"),
            (&[0x0f, 0x38, 0xf0, 0x08], 32, Some(false), "rcx"),
            (&[0x48, 0x0f, 0x38, 0xf0, 0x08], 64, Some(false), "rcx"),
            (&[0x66, 0x0f, 0x38, 0xf1, 0x08], 16, Some(true), "rcx"),
            (&[0x0f, 0x38, 0xf1, 0x08], 32, Some(true), "rcx"),
            (&[0x48, 0x0f, 0x38, 0xf1, 0x08], 64, Some(true), "rcx"),
        ];
        for &(bytes, bits, store, root) in cases {
            let instruction = Decoder::new(64, bytes, DecoderOptions::NONE).decode();
            let (status, effects) = lift(&instruction);
            assert_eq!(status, LiftStatus::Exact, "{bytes:02x?}");
            let [
                Effect::Write {
                    destination,
                    value:
                        Value::ByteSwap {
                            value,
                            bits: width,
                            lane_bits,
                        },
                    zero_extend_upper,
                },
            ] = effects.as_slice()
            else {
                panic!("expected one byte-swap write, got {effects:?}");
            };
            assert_eq!((*width, *lane_bits), (bits, bits));
            assert_eq!(*zero_extend_upper, store != Some(true) && bits == 32);
            let Value::Read { location } = value.as_ref() else {
                panic!("expected a read, got {value:?}");
            };
            let (register, memory) = if store == Some(true) {
                (location.as_ref(), destination)
            } else {
                (destination, location.as_ref())
            };
            assert!(matches!(register, Location::Register { slice }
                if slice.root == root && slice.low_bit == 0 && u16::from(slice.bits) == bits));
            if store.is_some() {
                assert!(matches!(memory, Location::Memory { address, bits: width }
                    if *width == bits && address.base.as_ref().is_some_and(|base| base.root == "rax")));
            } else {
                assert_eq!(destination, location.as_ref());
            }
        }
    }

    #[test]
    fn bswap_r16_remains_explicitly_undefined() {
        let instruction = Decoder::new(64, &[0x66, 0x0f, 0xc8], DecoderOptions::NONE).decode();
        assert_eq!(instruction.code(), Code::Bswap_r16);
        let (status, effects) = lift(&instruction);
        assert_eq!(status, LiftStatus::Opaque);
        assert!(
            matches!(effects.as_slice(), [Effect::Opaque { reason }] if reason.contains("undefined"))
        );
    }
}
