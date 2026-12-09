//! Single- and double-precision vector encodings from Arm DDI 0602.
//! https://developer.arm.com/documentation/ddi0602/latest/

use super::{Aarch64VectorFloatOp, Effect, LiftStatus, RegisterSlice};

const VECTOR_BITS: u8 = 128;

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64VectorFloatOp::*;

    let upper = word & (1 << 30) != 0;
    let bits = if upper { VECTOR_BITS } else { 64 };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    // FCVTN and FCVTN2 use Q to select the destination half. The mask fixes
    // sz=1 for f64-to-f32 narrowing. Both forms read the full source vector.
    if word & 0xbfff_fc00 == 0x0e61_6800 {
        return Some(vector_float(
            NarrowConvert { upper },
            bits,
            32,
            vec![vector(rn, VECTOR_BITS)],
            rd,
        ));
    }

    // Three-register encodings vary Q, sz, Rm, Rn, and Rd. Two-register
    // encodings fix bits 20:16 as part of their opcode.
    let op = match word & 0xbfa0_fc00 {
        0x0e20_d400 => Add,
        0x2e20_dc00 => Multiply,
        0x0e20_cc00 => FusedMultiplyAdd,
        _ => match word & 0xbfbf_fc00 {
            0x2ea0_f800 => Negate,
            0x0e21_a800 => ConvertToSignedNearestEven,
            _ => return None,
        },
    };

    let lane_bits = 32 << ((word >> 22) & 1);
    // sz:Q == 10 is undefined in these vector encodings.
    if lane_bits == bits {
        return None;
    }

    let source = vector(rn, bits);
    let operands = match op {
        Add | Multiply => vec![source, vector(rm, bits)],
        FusedMultiplyAdd => vec![vector(rd, bits), source, vector(rm, bits)],
        _ => vec![source],
    };
    Some(vector_float(op, bits, lane_bits, operands, rd))
}

fn vector_float(
    op: Aarch64VectorFloatOp,
    bits: u8,
    lane_bits: u8,
    operands: Vec<RegisterSlice>,
    rd: u32,
) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![Effect::Aarch64VectorFloat {
            op,
            bits: bits.into(),
            lane_bits: lane_bits.into(),
            operands,
            destination: vector(rd, VECTOR_BITS),
        }],
    )
}

fn vector(register: u32, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("v{register}").into(),
        low_bit: 0,
        bits,
    }
}

#[cfg(test)]
mod tests {
    use super::Aarch64VectorFloatOp::*;
    use super::*;

    #[test]
    fn same_width_operations_lift_each_arrangement_and_read_old_accumulator() {
        // LLVM MC encodings, including registers that alias their destination.
        for (word, op, bits, lane_bits, rd, sources) in [
            (0x0e3d_d7df, Add, 64, 32, 31, &[30, 29][..]),
            (0x4e22_d402, Add, 128, 32, 2, &[0, 2][..]),
            (0x4e62_d402, Add, 128, 64, 2, &[0, 2][..]),
            (0x2e3f_dfbe, Multiply, 64, 32, 30, &[29, 31][..]),
            (0x6e25_dc20, Multiply, 128, 32, 0, &[1, 5][..]),
            (0x6e66_dc00, Multiply, 128, 64, 0, &[0, 6][..]),
            (0x0e3e_cffd, FusedMultiplyAdd, 64, 32, 29, &[29, 31, 30][..]),
            (0x4e22_cc05, FusedMultiplyAdd, 128, 32, 5, &[5, 0, 2][..]),
            (0x4e63_cc06, FusedMultiplyAdd, 128, 64, 6, &[6, 0, 3][..]),
            (0x2ea0_f800, Negate, 64, 32, 0, &[0][..]),
            (0x6ea0_fbdf, Negate, 128, 32, 31, &[30][..]),
            (0x6ee0_f863, Negate, 128, 64, 3, &[3][..]),
            (
                0x0e21_abfe,
                ConvertToSignedNearestEven,
                64,
                32,
                30,
                &[31][..],
            ),
            (
                0x4e21_abfe,
                ConvertToSignedNearestEven,
                128,
                32,
                30,
                &[31][..],
            ),
            (
                0x4e61_a883,
                ConvertToSignedNearestEven,
                128,
                64,
                3,
                &[4][..],
            ),
        ] {
            assert_effect(
                word,
                op,
                bits,
                lane_bits,
                rd,
                sources
                    .iter()
                    .map(|&register| vector(register, bits))
                    .collect(),
            );
        }
    }

    #[test]
    fn narrowing_reads_full_width_and_distinguishes_destination_halves() {
        // Both forms work with Vd == Vn.
        assert_effect(
            0x0e61_6800,
            NarrowConvert { upper: false },
            64,
            32,
            0,
            vec![vector(0, 128)],
        );
        assert_effect(
            0x4e61_6bff,
            NarrowConvert { upper: true },
            128,
            32,
            31,
            vec![vector(31, 128)],
        );
    }

    #[test]
    fn rejects_undefined_arrangements_and_nearby_encodings() {
        for word in [
            0x0e62_d402, // FADD with sz:Q = 10.
            0x2e66_dc00, // FMUL with sz:Q = 10.
            0x0e63_cc06, // FMLA with sz:Q = 10.
            0x2ee0_f863, // FNEG with sz:Q = 10.
            0x0e61_a883, // FCVTNS with sz:Q = 10.
            0x0e21_681f, // FCVTN f32 to f16.
            0x4e21_681f, // FCVTN2 f32 to f16.
            0x5e61_a8c5, // FCVTNS scalar.
            0x6e21_abfe, // FCVTNU.
            0x4e21_cbfe, // FCVTAS.
            0x4efe_cffd, // FMLS.
            0x4e7f_dfbe, // FMULX.
            0x4efd_d7df, // FSUB.
            0x6e7d_d7df, // FADDP.
            0x4ee0_fbdf, // FABS.
            0x4f82_1005, // FMLA by element.
            0x4f85_9020, // FMUL by element.
            0x0e5d_17df, // FADD FP16.
            0x2e5f_1fbe, // FMUL FP16.
            0x0e5e_0ffd, // FMLA FP16.
            0x2ef8_fbdf, // FNEG FP16.
            0x0e79_abfe, // FCVTNS FP16.
        ] {
            assert!(lift(word).is_none(), "{word:08x}");
        }
    }

    fn assert_effect(
        word: u32,
        op: Aarch64VectorFloatOp,
        bits: u8,
        lane_bits: u8,
        rd: u32,
        operands: Vec<RegisterSlice>,
    ) {
        let (status, effects) = lift(word).unwrap_or_else(|| panic!("missing lift for {word:08x}"));
        assert_eq!(status, LiftStatus::Exact);
        let [
            Effect::Aarch64VectorFloat {
                op: actual_op,
                bits: actual_bits,
                lane_bits: actual_lane_bits,
                operands: actual_operands,
                destination,
            },
        ] = effects.as_slice()
        else {
            panic!("expected exactly one vector floating-point effect for {word:08x}");
        };
        assert_eq!(*actual_op, op, "{word:08x}");
        assert_eq!(*actual_bits, u16::from(bits), "{word:08x}");
        assert_eq!(*actual_lane_bits, u16::from(lane_bits), "{word:08x}");
        assert_eq!(actual_operands, &operands, "{word:08x}");
        assert_eq!(destination.root, format!("v{rd}"), "{word:08x}");
        assert_eq!((destination.low_bit, destination.bits), (0, 128));
    }
}
