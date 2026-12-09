use crate::ir::{
    Aarch64AesOp, BinaryOp, Effect, LiftStatus, Location, PackedBinaryOp, RegisterSlice, Value,
};

const VECTOR_BITS: u8 = 128;

pub(super) fn decode_aes(word: u32) -> Option<Aarch64AesOp> {
    // FEAT_AES, fixed .16B arrangement. Only Rn and Rd vary.
    Some(match word & 0xffff_fc00 {
        0x4e28_4800 => Aarch64AesOp::EncryptRound,
        0x4e28_5800 => Aarch64AesOp::DecryptRound,
        0x4e28_6800 => Aarch64AesOp::MixColumns,
        0x4e28_7800 => Aarch64AesOp::InverseMixColumns,
        _ => return None,
    })
}

pub(super) fn lift_aes(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let op = decode_aes(word)?;
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let slice = |number| RegisterSlice {
        root: format!("v{number}").into(),
        low_bit: 0,
        bits: VECTOR_BITS,
    };
    let value = Value::Aarch64Aes {
        op,
        state: slice(if op.keyed() { rd } else { rn }),
        round_key: op.keyed().then(|| Box::new(slice(rn))),
    };
    Some(write_vector(rd, VECTOR_BITS, value))
}

pub(crate) fn lift_logic(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let bits = if word & (1 << 30) == 0 {
        64
    } else {
        VECTOR_BITS
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let destination = || read_vector(rd, bits);
    let left = || read_vector(rn, bits);
    let right = || read_vector(rm, bits);

    // Q, Rm, Rn, and Rd are the only variable fields for three-register
    // operations. The unary NOT encoding additionally fixes Rm to zero.
    let value = match word & 0xbfe0_fc00 {
        0x0e20_1c00 => binary(BinaryOp::And, left(), right(), bits),
        0x0e60_1c00 => binary(BinaryOp::And, left(), complement(right(), bits), bits),
        // MOV (vector) is the ORR encoding with equal sources.
        0x0ea0_1c00 if rn == rm => left(),
        0x0ea0_1c00 => binary(BinaryOp::Or, left(), right(), bits),
        0x0ee0_1c00 => binary(BinaryOp::Or, left(), complement(right(), bits), bits),
        0x2e20_1c00 => binary(BinaryOp::Xor, left(), right(), bits),
        0x2e60_1c00 => select_bits(destination(), left(), right(), bits),
        0x2ea0_1c00 => select_bits(right(), left(), destination(), bits),
        0x2ee0_1c00 => select_bits(right(), destination(), left(), bits),
        0x2e20_5800 if rm == 0 => complement(left(), bits),
        _ => return None,
    };

    Some(write_vector(rd, bits, value))
}

pub(crate) fn lift_integer_arithmetic(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    // Q, size, Rm, Rn, and Rd vary in the three-register vector encodings.
    let op = match word & 0xbf20_fc00 {
        0x0e20_8400 => PackedBinaryOp::Add,
        0x2e20_8400 => PackedBinaryOp::Subtract,
        0x0e20_9c00 => PackedBinaryOp::Multiply,
        _ => return None,
    };
    let (bits, lane_bits) = packed_integer_widths(word, op)?;
    Some(lift_packed_integer(word, op, bits, lane_bits))
}

pub(crate) fn is_integer_compare_add_or_umov(word: u32) -> bool {
    decode_integer_compare_add(word).is_some() || decode_umov(word).is_some()
}

/// AdvSIMD register CMEQ and integer ADDP. Scalar, immediate and
/// widening forms have different encodings and are not lifted here.
pub(super) fn lift_integer_compare_add(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let (op, bits, lane_bits) = decode_integer_compare_add(word)?;
    Some(lift_packed_integer(word, op, bits, lane_bits))
}

fn decode_integer_compare_add(word: u32) -> Option<(PackedBinaryOp, u8, u16)> {
    let op = match word & 0xbf20_fc00 {
        0x2e20_8c00 => PackedBinaryOp::CompareEqual,
        0x0e20_bc00 => PackedBinaryOp::AddPairs,
        _ => return None,
    };
    let (bits, lane_bits) = packed_integer_widths(word, op)?;
    Some((op, bits, lane_bits))
}

fn packed_integer_widths(word: u32, op: PackedBinaryOp) -> Option<(u8, u16)> {
    let bits = 64 << ((word >> 30) & 1);
    let lane_bits = 8 << ((word >> 22) & 3);
    // The 1D vector arrangement is reserved. MUL also reserves 2D.
    if lane_bits == 64 && (bits == 64 || matches!(op, PackedBinaryOp::Multiply)) {
        return None;
    }
    Some((bits, lane_bits))
}

fn lift_packed_integer(
    word: u32,
    op: PackedBinaryOp,
    bits: u8,
    lane_bits: u16,
) -> (LiftStatus, Vec<Effect>) {
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let value = Value::PackedBinary {
        op,
        left: Box::new(read_vector(rn, bits)),
        right: Box::new(read_vector(rm, bits)),
        bits: bits.into(),
        lane_bits,
    };
    write_vector(rd, bits, value)
}

/// UMOV (including the MOV alias) from one AdvSIMD element to a GPR.
/// The successful-execution domain, like other vector moves, omits traps.
pub(super) fn lift_umov(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let (width, lane_bits, index) = decode_umov(word)?;
    let mut value = read_lane((word >> 5) & 31, index, lane_bits);
    if lane_bits < width {
        value = Value::Extend {
            value: Box::new(value),
            bits: width.into(),
            signed: false,
        };
    }
    Some(super::exact_write(word & 31, width, false, value))
}

fn decode_umov(word: u32) -> Option<(u8, u8, u8)> {
    // Only Q, imm5, Rn and Rd vary. Neighboring SMOV and INS fix a
    // different imm4 encoding.
    if word & 0xbfe0_fc00 != 0x0e00_3c00 {
        return None;
    }
    let imm5 = (word >> 16) & 31;
    let size = imm5.trailing_zeros();
    let x_register = word & (1 << 30) != 0;
    if size > 3 || x_register != (size == 3) {
        return None;
    }
    let lane_bits = 8 << size;
    let index = (imm5 >> (size + 1)) as u8;
    let width = if x_register { 64 } else { 32 };
    Some((width, lane_bits, index))
}

pub(crate) fn lift_lane_arithmetic(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let vector_bits = 64 << ((word >> 30) & 1);
    match word & 0xffe0_fc00 {
        0x5ee0_8400 | 0x7ee0_8400 => {
            let op = if word & (1 << 29) == 0 {
                BinaryOp::Add
            } else {
                BinaryOp::Subtract
            };
            let value = binary(op, read_vector(rn, 64), read_vector(rm, 64), 64);
            return Some(write_vector(rd, 64, value));
        }
        _ => {}
    }

    // AdvSIMD copy group. Only INS (element) uses the full four-bit index field.
    let copy = word & 0xbfe0_fc00;
    let insert_element = word & 0xffe0_8400 == 0x6e00_0400;
    if insert_element
        || matches!(copy, 0x0e00_0400 | 0x0e00_0c00)
        || matches!(word & 0xffe0_fc00, 0x5e00_0400 | 0x4e00_1c00)
    {
        let size = rm.trailing_zeros();
        if size > 3 {
            return None;
        }
        let lane_bits = 8 << size;
        let index = (rm >> (size + 1)) as u8;
        if insert_element || word & 0xffe0_fc00 == 0x4e00_1c00 {
            let value = if insert_element {
                // The low size bits of imm4 are architecturally ignored.
                let source_index = (((word >> 11) & 15) >> size) as u8;
                read_lane(rn, source_index, lane_bits)
            } else {
                read_gpr_lane(rn, lane_bits)
            };
            return Some((
                LiftStatus::Exact,
                vec![Effect::Write {
                    destination: vector_lane(rd, index, lane_bits),
                    value,
                    zero_extend_upper: false,
                }],
            ));
        }
        if word & (1 << 28) != 0 {
            return Some(write_vector(rd, lane_bits, read_lane(rn, index, lane_bits)));
        }
        if vector_bits == 64 && lane_bits == 64 {
            return None;
        }
        let value = if copy == 0x0e00_0c00 {
            read_gpr_lane(rn, lane_bits)
        } else {
            read_lane(rn, index, lane_bits)
        };
        return Some(write_vector(
            rd,
            vector_bits,
            repeat_lane(value, vector_bits, lane_bits),
        ));
    }

    let shift = word & 0xbf80_fc00;
    if shift == 0x0f00_5400 || word & 0xffc0_fc00 == 0x5f40_5400 {
        let immediate = ((word >> 16) & 127) as u8;
        let lane_bits = if immediate < 8 {
            return None;
        } else {
            1 << immediate.ilog2()
        };
        let bits = if shift == 0x0f00_5400 {
            if lane_bits == 64 && vector_bits == 64 {
                return None;
            }
            vector_bits
        } else {
            64
        };
        let value = Value::PackedShiftLeft {
            value: Box::new(read_vector(rn, bits)),
            bits: bits.into(),
            lane_bits: lane_bits.into(),
            amount: immediate - lane_bits,
        };
        return Some(write_vector(rd, bits, value));
    }

    if word & 0x9ff8_0c00 == 0x0f00_0400 {
        let value = modified_immediate(word, vector_bits)?;
        return Some(write_vector(rd, vector_bits, value));
    }
    None
}

fn modified_immediate(word: u32, bits: u8) -> Option<Value> {
    // Arm AdvSIMDExpandImm, restricted to the integer MOVI and MVNI encodings.
    let op = word & (1 << 29) != 0;
    let cmode = (word >> 12) & 15;
    let imm8 = u64::from(((word >> 11) & 0xe0) | ((word >> 5) & 31));
    let (mut value, lane_bits) = match cmode {
        0 | 2 | 4 | 6 => (imm8 << (cmode * 4), 32),
        8 | 10 => (imm8 << ((cmode - 8) * 4), 16),
        12 | 13 => {
            let shift = (cmode - 11) * 8;
            ((imm8 << shift) | ((1 << shift) - 1), 32)
        }
        14 if !op => (imm8, 8),
        14 => {
            let mut value = 0;
            for byte in 0..8 {
                value |= (((imm8 >> byte) & 1) * 255) << (byte * 8);
            }
            (value, 64)
        }
        _ => return None,
    };
    if op && cmode != 14 {
        value ^= (1 << lane_bits) - 1;
    }
    let value = Value::Constant {
        value,
        bits: lane_bits.into(),
    };
    Some(if bits == lane_bits {
        value
    } else {
        repeat_lane(value, bits, lane_bits)
    })
}

fn repeat_lane(value: Value, bits: u8, lane_bits: u8) -> Value {
    Value::RepeatLane {
        value: Box::new(value),
        bits: bits.into(),
        lane_bits: lane_bits.into(),
    }
}

fn read_gpr_lane(number: u32, bits: u8) -> Value {
    if number == 31 {
        return Value::Constant {
            value: 0,
            bits: bits.into(),
        };
    }
    Value::Read {
        location: Box::new(Location::Register {
            slice: RegisterSlice {
                root: format!("x{number}").into(),
                low_bit: 0,
                bits,
            },
        }),
    }
}

fn write_vector(rd: u32, bits: u8, value: Value) -> (LiftStatus, Vec<Effect>) {
    // A V-register write zero-extends a narrow result to the full register.
    let value = if bits == VECTOR_BITS {
        value
    } else {
        Value::Extend {
            value: Box::new(value),
            bits: VECTOR_BITS.into(),
            signed: false,
        }
    };
    (
        LiftStatus::Exact,
        vec![Effect::Write {
            destination: vector(rd, VECTOR_BITS),
            value,
            zero_extend_upper: false,
        }],
    )
}

fn vector(number: u32, bits: u8) -> Location {
    vector_lane(number, 0, bits)
}

fn vector_lane(number: u32, index: u8, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: format!("v{number}").into(),
            low_bit: index * bits,
            bits,
        },
    }
}

fn read_vector(number: u32, bits: u8) -> Value {
    read_lane(number, 0, bits)
}

fn read_lane(number: u32, index: u8, bits: u8) -> Value {
    Value::Read {
        location: Box::new(vector_lane(number, index, bits)),
    }
}

fn binary(op: BinaryOp, left: Value, right: Value, bits: u8) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits: bits.into(),
    }
}

fn select_bits(mask: Value, when_set: Value, when_clear: Value, bits: u8) -> Value {
    // Select each bit independently. All operands read the prior register state.
    let difference = binary(BinaryOp::Xor, when_set, when_clear.clone(), bits);
    binary(
        BinaryOp::Xor,
        when_clear,
        binary(BinaryOp::And, difference, mask, bits),
        bits,
    )
}

fn complement(value: Value, bits: u8) -> Value {
    let ones = Value::Constant {
        value: u64::MAX,
        bits: 64,
    };
    let ones = if bits == VECTOR_BITS {
        Value::Extend {
            value: Box::new(ones),
            bits: VECTOR_BITS.into(),
            signed: true,
        }
    } else {
        ones
    };
    binary(BinaryOp::Xor, value, ones, bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_logic_has_full_destination_and_width_limited_sources() {
        // LLVM MC words for and, bic, orr, orn, and eor, respectively.
        for (word, rd, rn, rm, bits, op, inverted) in [
            (0x0e22_1c20, 0, 1, 2, 64, BinaryOp::And, false),
            (0x4e65_1c83, 3, 4, 5, 128, BinaryOp::And, true),
            (0x0ea8_1ce6, 6, 7, 8, 64, BinaryOp::Or, false),
            (0x4efd_1fdf, 31, 30, 29, 128, BinaryOp::Or, true),
            (0x6e2b_1d49, 9, 10, 11, 128, BinaryOp::Xor, false),
        ] {
            let right = read_vector(rm, bits);
            let right = if inverted {
                complement(right, bits)
            } else {
                right
            };
            assert_write(
                word,
                rd,
                bits,
                binary(op, read_vector(rn, bits), right, bits),
            );
        }
    }

    #[test]
    fn aliases_and_neighboring_encodings() {
        assert_write(0x0eb0_1e10, 16, 64, read_vector(16, 64));
        assert_write(0x4eb0_1e10, 16, 128, read_vector(16, 128));
        assert_write(0x2e20_59ac, 12, 64, complement(read_vector(13, 64), 64));
        assert_write(0x6e20_59ee, 14, 128, complement(read_vector(15, 128), 128));
        for word in [0x6e60_5820, 0x4f00_1420] {
            assert!(lift_logic(word).is_none(), "{word:08x}");
        }
    }

    #[test]
    fn bit_select_and_insert_read_overlapping_operands() {
        // BSL v0.16b, v0.16b, v2.16b: both the mask and first source use old v0.
        assert_write(
            0x6e62_1c00,
            0,
            128,
            select_bits(
                read_vector(0, 128),
                read_vector(0, 128),
                read_vector(2, 128),
                128,
            ),
        );
        // BIT v3.8b, v4.8b, v3.8b: both mask and fallback use old v3.
        assert_write(
            0x2ea3_1c83,
            3,
            64,
            select_bits(
                read_vector(3, 64),
                read_vector(4, 64),
                read_vector(3, 64),
                64,
            ),
        );
        // BIF v5.16b, v6.16b, v7.16b: set mask bits keep the old value.
        assert_write(
            0x6ee7_1cc5,
            5,
            128,
            select_bits(
                read_vector(7, 128),
                read_vector(5, 128),
                read_vector(6, 128),
                128,
            ),
        );
    }

    #[test]
    fn integer_arithmetic_lifts_each_allocated_arrangement() {
        // LLVM MC encodings with v31 as both destination and first source.
        for (bits, lane_bits, add, sub, mul) in [
            (64, 8, 0x0e29_87ff, 0x2e29_87ff, Some(0x0e29_9fff)),
            (128, 8, 0x4e29_87ff, 0x6e29_87ff, Some(0x4e29_9fff)),
            (64, 16, 0x0e69_87ff, 0x2e69_87ff, Some(0x0e69_9fff)),
            (128, 16, 0x4e69_87ff, 0x6e69_87ff, Some(0x4e69_9fff)),
            (64, 32, 0x0ea9_87ff, 0x2ea9_87ff, Some(0x0ea9_9fff)),
            (128, 32, 0x4ea9_87ff, 0x6ea9_87ff, Some(0x4ea9_9fff)),
            (128, 64, 0x4ee9_87ff, 0x6ee9_87ff, None),
        ] {
            let operations = [(add, PackedBinaryOp::Add), (sub, PackedBinaryOp::Subtract)];
            let multiply = mul.map(|word| (word, PackedBinaryOp::Multiply));
            for (word, op) in operations.into_iter().chain(multiply) {
                assert_vector_write(
                    lift_integer_arithmetic(word).unwrap(),
                    31,
                    bits,
                    Value::PackedBinary {
                        op,
                        left: Box::new(read_vector(31, bits)),
                        right: Box::new(read_vector(9, bits)),
                        bits: bits.into(),
                        lane_bits,
                    },
                );
            }
        }
    }

    #[test]
    fn integer_arithmetic_rejects_reserved_and_neighboring_encodings() {
        for word in [
            0x0ee9_87ff, // Reserved ADD 1D.
            0x2ee9_87ff, // Reserved SUB 1D.
            0x0ee9_9fff, // Reserved MUL 1D.
            0x4ee9_9fff, // Reserved MUL 2D.
            0x5ee9_87ff, // Scalar ADD.
            0x7ee9_87ff, // Scalar SUB.
            0x0e29_bfff, // ADDP.
            0x2e29_9fff, // PMUL.
            0x0f59_83ff, // Indexed MUL.
            0x0e29_0fff, // SQADD.
            0x0e29_d7ff, // FADD.
        ] {
            assert!(lift_integer_arithmetic(word).is_none(), "{word:08x}");
        }
    }

    #[test]
    fn lane_arithmetic_copies_and_duplicates_llvm_mc_encodings() {
        let zero_byte = Value::Constant { value: 0, bits: 8 };
        for (word, rd, bits, value) in [
            (
                0x4e08_0d43, // DUP v3.2d, x10.
                3,
                128,
                repeat_lane(read_gpr_lane(10, 64), 128, 64),
            ),
            (
                0x0e01_0fe7, // DUP v7.8b, wzr.
                7,
                64,
                repeat_lane(zero_byte, 64, 8),
            ),
            (
                0x0e1e_045f, // DUP v31.4h, v2.h[7].
                31,
                64,
                repeat_lane(read_lane(2, 7, 16), 64, 16),
            ),
            (0x5e0c_0400, 0, 32, read_lane(0, 1, 32)), // MOV s0, v0.s[1].
        ] {
            assert_vector_write(lift_lane_arithmetic(word).unwrap(), rd, bits, value);
        }
        for (word, destination, value) in [
            // MOV v1.d[1], v4.d[1]. Arm ignores imm4's low three bits.
            (0x6e18_4481, vector_lane(1, 1, 64), read_lane(4, 1, 64)),
            (0x6e18_7c81, vector_lane(1, 1, 64), read_lane(4, 1, 64)),
            (
                0x4e1e_1fe2, // MOV v2.h[7], wzr.
                vector_lane(2, 7, 16),
                Value::Constant { value: 0, bits: 16 },
            ),
        ] {
            assert_eq!(
                lift_lane_arithmetic(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Write {
                        destination,
                        value,
                        zero_extend_upper: false,
                    }],
                ))
            );
        }
    }

    #[test]
    fn integer_compare_and_pair_add_read_exact_lanes() {
        for (word, op, rd, rn, rm, bits, lane_bits) in [
            (0x6e20_8c23, PackedBinaryOp::CompareEqual, 3, 1, 0, 128, 8),
            (0x2e67_8cc5, PackedBinaryOp::CompareEqual, 5, 6, 7, 64, 16),
            (0x6ea7_8cc5, PackedBinaryOp::CompareEqual, 5, 6, 7, 128, 32),
            (0x6ee7_8cc5, PackedBinaryOp::CompareEqual, 5, 6, 7, 128, 64),
            (0x4e24_bc66, PackedBinaryOp::AddPairs, 6, 3, 4, 128, 8),
            (0x0e69_bfff, PackedBinaryOp::AddPairs, 31, 31, 9, 64, 16),
            (0x0ea9_bfff, PackedBinaryOp::AddPairs, 31, 31, 9, 64, 32),
            (0x4ee6_bcc6, PackedBinaryOp::AddPairs, 6, 6, 6, 128, 64),
        ] {
            assert_vector_write(
                lift_integer_compare_add(word).unwrap(),
                rd,
                bits,
                Value::PackedBinary {
                    op,
                    left: Box::new(read_vector(rn, bits)),
                    right: Box::new(read_vector(rm, bits)),
                    bits: bits.into(),
                    lane_bits,
                },
            );
        }
    }

    #[test]
    fn integer_compare_and_pair_add_reject_other_encodings() {
        for word in [
            0x2ee7_8cc5, // Reserved CMEQ 1D.
            0x0ee9_bfff, // Reserved ADDP 1D.
            0x4e20_9823, // CMEQ against immediate zero.
            0x5ef1_b8c6, // Scalar ADDP.
            0x6e23_d441, // FADDP.
            0x4e20_2841, // SADDLP: signed widening pairwise addition.
            0x6e20_2841, // UADDLP: unsigned widening pairwise addition.
            0x4e24_8466, // ADD.
            0x4e08_3cc6, // UMOV.
            0x4e01_0c40, // DUP.
        ] {
            assert_eq!(lift_integer_compare_add(word), None, "{word:08x}");
        }
    }

    #[test]
    fn umov_extracts_the_selected_unsigned_lane_and_clears_the_w_high_half() {
        for (word, rd, rn, low_bit, lane_bits, width) in [
            (0x0e1f_3c00, "x0", "v0", 120, 8, 32),   // UMOV W0,V0.B[15].
            (0x0e1e_3fc9, "x9", "v30", 112, 16, 32), // UMOV W9,V30.H[7].
            (0x0e14_3c66, "x6", "v3", 64, 32, 32),   // MOV W6,V3.S[2].
            (0x4e08_3cc6, "x6", "v6", 0, 64, 64),    // MOV X6,V6.D[0] in gofmt.
            (0x4e18_3ffe, "x30", "v31", 64, 64, 64), // MOV X30,V31.D[1].
        ] {
            let value = Value::Read {
                location: Box::new(Location::Register {
                    slice: RegisterSlice {
                        root: rn.into(),
                        low_bit,
                        bits: lane_bits,
                    },
                }),
            };
            let value = if lane_bits < width {
                Value::Extend {
                    value: Box::new(value),
                    bits: width.into(),
                    signed: false,
                }
            } else {
                value
            };
            assert_eq!(
                lift_umov(word),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Write {
                        destination: Location::Register {
                            slice: RegisterSlice {
                                root: rd.into(),
                                low_bit: 0,
                                bits: width,
                            },
                        },
                        value,
                        zero_extend_upper: width == 32,
                    }],
                )),
                "{word:08x}",
            );
        }
        for word in [0x0e1f_3c1f, 0x4e18_3fff] {
            assert_eq!(
                lift_umov(word),
                Some((LiftStatus::Exact, vec![Effect::Nop]))
            );
        }
    }

    #[test]
    fn umov_rejects_reserved_sizes_and_neighboring_encodings() {
        for word in [
            0x0e00_3cc6, // No size in imm5.
            0x0e10_3cc6, // Reserved 128-bit lane.
            0x0e08_3cc6, // D lane to a W destination is reserved.
            0x4e01_3cc6, // B lane to an X destination is reserved.
            0x4e02_3cc6, // H lane to an X destination is reserved.
            0x4e04_3cc6, // S lane to an X destination is reserved.
            0x4e0c_2cc6, // SMOV X6,V6.S[1].
            0x4e01_0c40, // DUP V0.16B,W2.
            0x4e01_1d24, // MOV V4.B[0],W9 (INS).
            0x6e08_3cc6, // Different U bit.
        ] {
            assert_eq!(lift_umov(word), None, "{word:08x}");
        }
    }

    #[test]
    fn lane_arithmetic_lifts_allocated_scalar_and_vector_arithmetic() {
        for (word, rd, rn, rm, op) in [
            (0x5ee2_8420, 0, 1, 2, BinaryOp::Add),
            (0x7ee3_845f, 31, 2, 3, BinaryOp::Subtract),
        ] {
            assert_vector_write(
                lift_lane_arithmetic(word).unwrap(),
                rd,
                64,
                binary(op, read_vector(rn, 64), read_vector(rm, 64), 64),
            );
        }
        for (word, rd, rn, bits, lane_bits, amount) in [
            (0x4f7f_5463, 3, 3, 128, 64, 63),
            (0x5f40_57e7, 7, 31, 64, 64, 0),
            (0x0f0f_550b, 11, 8, 64, 8, 7),
        ] {
            assert_vector_write(
                lift_lane_arithmetic(word).unwrap(),
                rd,
                bits,
                Value::PackedShiftLeft {
                    value: Box::new(read_vector(rn, bits)),
                    bits: bits.into(),
                    lane_bits,
                    amount,
                },
            );
        }
    }

    #[test]
    fn lane_arithmetic_expands_integer_modified_immediates() {
        for (word, rd, bits, lane_bits, value) in [
            (0x4f04_6402, 2, 128, 32, 0x8000_0000),
            (0x6f04_6401, 1, 128, 32, 0x7fff_ffff),
            (0x2f03_a7f2, 18, 64, 16, 0x80ff),
            (0x0f00_d645, 5, 64, 32, 0x12_ffff),
            (0x2f04_e427, 7, 64, 64, 0xff00_0000_0000_00ff),
            (0x6f04_e421, 1, 128, 64, 0xff00_0000_0000_00ff),
        ] {
            let value = Value::Constant {
                value,
                bits: lane_bits.into(),
            };
            let expected = if bits == lane_bits {
                value
            } else {
                repeat_lane(value, bits, lane_bits)
            };
            assert_vector_write(lift_lane_arithmetic(word).unwrap(), rd, bits, expected);
        }
    }

    #[test]
    fn lane_arithmetic_rejects_reserved_and_neighboring_encodings() {
        for word in [
            0x5ea2_8420, // Reserved scalar ADD size.
            0x5e00_0400, // DUP without an element size.
            0x4e10_0d43, // Reserved DUP general element size.
            0x0e08_0d43, // Reserved DUP 1D.
            0x0e18_0481, // Reserved DUP vector 1D.
            0x2e18_4481, // Copy with INS (element) opcode and Q clear.
            0x6e10_4481, // INS without an element size.
            0x0f7f_5463, // Reserved SHL 1D.
            0x5f3f_57e7, // Reserved scalar SHL element size.
            0x4f04_5402, // ORR immediate.
            0x4f04_f402, // FMOV immediate.
            0x4f04_6c02, // Different o2 field.
        ] {
            assert!(lift_lane_arithmetic(word).is_none(), "{word:08x}");
        }
    }

    fn assert_write(word: u32, rd: u32, bits: u8, value: Value) {
        assert_vector_write(lift_logic(word).unwrap(), rd, bits, value);
    }

    fn assert_vector_write(
        (status, effects): (LiftStatus, Vec<Effect>),
        rd: u32,
        bits: u8,
        value: Value,
    ) {
        assert_eq!(status, LiftStatus::Exact);
        let value = if bits < 128 {
            Value::Extend {
                value: Box::new(value),
                bits: 128,
                signed: false,
            }
        } else {
            value
        };
        assert_eq!(
            effects,
            [Effect::Write {
                destination: vector(rd, 128),
                value,
                zero_extend_upper: false,
            }]
        );
    }
}
