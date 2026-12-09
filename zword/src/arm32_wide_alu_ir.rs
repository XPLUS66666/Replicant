//! Thumb integer operations with explicitly decoded operands.

use super::{
    ArmMode, BinaryOp, Effect, FlagRule, Lifted, Value, binary, constant, immediate_shift, nop,
    read, thumb_expand_immediate, write,
};

pub(super) fn lift(mode: ArmMode, bytes: &[u8], address: u64) -> Option<Lifted> {
    lift_thumb(mode, bytes, address, false)
}

pub(super) fn lift_in_it(mode: ArmMode, bytes: &[u8], address: u64) -> Option<Lifted> {
    lift_thumb(mode, bytes, address, true)
}

fn lift_thumb(mode: ArmMode, bytes: &[u8], address: u64, in_it: bool) -> Option<Lifted> {
    if mode != ArmMode::Thumb || address & 1 != 0 || address > u64::from(u32::MAX) {
        return None;
    }
    match *bytes {
        [a, b] => narrow(u32::from(u16::from_le_bytes([a, b])), address, in_it),
        [a, b, c, d] => wide(u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])),
        _ => None,
    }
}

fn general_register(register: u32) -> bool {
    !matches!(register, 13 | 15)
}

fn narrow(word: u32, address: u64, in_it: bool) -> Option<Lifted> {
    let rd = word & 7;
    let rm = (word >> 3) & 7;
    match word {
        0x4478..=0x447f | 0x44f8..=0x44ff => {
            let rd = rd | ((word >> 4) & 8);
            if !general_register(rd) {
                return None;
            }
            // ADD (register) T2 reads the Thumb PC without word alignment.
            let pc = (address as u32).wrapping_add(4);
            write(rd, binary(BinaryOp::Add, read(rd), constant(pc), 32), false)
        }
        0xb2c0..=0xb2ff => write(
            rd,
            binary(BinaryOp::And, read(rm), constant(255), 32),
            false,
        ),
        0x4040..=0x407f | 0x4300..=0x433f => {
            let op = if word & 0x0100 == 0 {
                BinaryOp::Xor
            } else {
                BinaryOp::Or
            };
            let left = read(rd);
            let right = read(rm);
            let value = binary(op, left.clone(), right.clone(), 32);
            let (status, mut effects) = write(rd, value, false)?;
            if !in_it {
                effects.push(Effect::Flags {
                    op,
                    rule: FlagRule::Arm32LogicKeepCv,
                    left,
                    right,
                    bits: 32,
                });
            }
            Some((status, effects))
        }
        _ => None,
    }
}

fn wide(first: u16, second: u16) -> Option<Lifted> {
    if (first, second) == (0xf3af, 0x8000) {
        return nop();
    }
    let rn = u32::from(first & 0xf);
    let rd = u32::from((second >> 8) & 0xf);
    let rm = u32::from(second & 0xf);

    if first & 0xff90 == 0xfa00 && second & 0xf0f0 == 0xf000 {
        if ![rd, rn, rm].into_iter().all(general_register) {
            return None;
        }
        let op = match (first >> 5) & 3 {
            0 => BinaryOp::ShiftLeft,
            1 => BinaryOp::ShiftRight,
            2 => BinaryOp::ShiftArithmeticRight,
            _ => BinaryOp::RotateRight,
        };
        let count = binary(BinaryOp::And, read(rm), constant(255), 32);
        return write(rd, binary(op, read(rn), count, 32), false);
    }

    if second & 0x8000 != 0 {
        return None;
    }
    let imm12 =
        (u32::from(first & 0x0400) << 1) | u32::from(((second & 0x7000) >> 4) | (second & 0xff));
    if first & 0xfbf0 == 0xf2c0 && general_register(rd) {
        let high = constant(((rn << 12) | imm12) << 16);
        let low = binary(BinaryOp::And, read(rd), constant(0xffff), 32);
        return write(rd, binary(BinaryOp::Or, low, high, 32), false);
    }

    if first & 0x10 != 0 {
        return None;
    }
    let kind = u32::from((second >> 4) & 3);
    let shift = u32::from(((second >> 10) & 0x1c) | ((second >> 6) & 3));
    let family = first & 0xfa00;
    let right = match family {
        0xea00 if general_register(rm) => {
            if (kind, shift) == (1, 0) {
                // The decoded LSR #32 always yields zero.
                constant(0)
            } else {
                immediate_shift(rm, kind, shift)?.0
            }
        }
        0xf000 => thumb_expand_immediate(imm12)?.0,
        _ => return None,
    };
    let opcode = (first >> 5) & 0xf;
    // ADD/SUB with SP as the base use dedicated aliases. A shifted
    // register can write SP only for LSL #0..3.
    if matches!(opcode, 8 | 13)
        && rn != 15
        && (general_register(rd)
            || (rn == 13 && rd == 13 && (family == 0xf000 || (kind == 0 && shift <= 3))))
    {
        let op = if opcode == 8 {
            BinaryOp::Add
        } else {
            BinaryOp::Subtract
        };
        return write(rd, binary(op, read(rn), right, 32), false);
    }

    if !general_register(rd) {
        return None;
    }
    if rn == 15 {
        // ORR/ORN with all ones in Rn encode MOV/MVN, including the
        // immediate-shift aliases in the shifted-register family.
        return match opcode {
            2 => write(rd, right, false),
            3 => write(rd, bitwise_not(right), false),
            _ => None,
        };
    }
    if !general_register(rn) {
        return None;
    }
    let left = read(rn);
    let value = match opcode {
        0 => binary(BinaryOp::And, left, right, 32),
        1 => binary(BinaryOp::And, left, bitwise_not(right), 32),
        2 => binary(BinaryOp::Or, left, right, 32),
        3 => binary(BinaryOp::Or, left, bitwise_not(right), 32),
        4 => binary(BinaryOp::Xor, left, right, 32),
        14 => binary(BinaryOp::Subtract, right, left, 32),
        _ => return None,
    };
    write(rd, value, false)
}

fn bitwise_not(value: Value) -> Value {
    binary(BinaryOp::Xor, value, constant(u32::MAX), 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{LiftStatus, Location};

    fn assert_write(bytes: &[u8], address: u64, rd: u32, value: Value) {
        assert_eq!(
            crate::arm32::decode(ArmMode::Thumb, bytes, address).flow(),
            Some(iced_x86::FlowControl::Next)
        );
        let (status, effects) = lift(ArmMode::Thumb, bytes, address).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(
            effects,
            [Effect::Write {
                destination: Location::Register {
                    slice: super::super::register(rd),
                },
                value,
                zero_extend_upper: false,
            }],
        );
    }

    #[test]
    fn thumb2_compiler_alu_preserves_operand_order_and_width() {
        // Encodings from llvm-mc -triple=thumbv7-none-eabi -show-encoding.
        for (bytes, rd, value) in [
            (
                [0x0d, 0xf1, 0xff, 0x04], // ADD.W r4, sp, #255
                4,
                binary(BinaryOp::Add, read(13), constant(255), 32),
            ),
            (
                [0xad, 0xf1, 0xff, 0x0d], // SUB.W sp, sp, #255
                13,
                binary(BinaryOp::Subtract, read(13), constant(255), 32),
            ),
            (
                [0x4f, 0xf0, 0xab, 0x34], // MOV.W r4, #0xabababab
                4,
                constant(0xabab_abab),
            ),
            (
                [0x4f, 0xea, 0x11, 0x00], // LSR.W r0, r1, #32
                0,
                constant(0),
            ),
            (
                [0x4f, 0xea, 0x21, 0x00], // ASR.W r0, r1, #32
                0,
                binary(BinaryOp::ShiftArithmeticRight, read(1), constant(31), 32),
            ),
            (
                [0x44, 0xea, 0x13, 0x24], // ORR.W r4, r4, r3, LSR #8
                4,
                binary(
                    BinaryOp::Or,
                    read(4),
                    binary(BinaryOp::ShiftRight, read(3), constant(8), 32),
                    32,
                ),
            ),
            (
                [0xc5, 0xeb, 0xc6, 0x14], // RSB.W r4, r5, r6, LSL #7
                4,
                binary(
                    BinaryOp::Subtract,
                    binary(BinaryOp::ShiftLeft, read(6), constant(7), 32),
                    read(5),
                    32,
                ),
            ),
            (
                [0xca, 0xf6, 0xcd, 0x34], // MOVT r4, #0xabcd
                4,
                binary(
                    BinaryOp::Or,
                    binary(BinaryOp::And, read(4), constant(0xffff), 32),
                    constant(0xabcd_0000),
                    32,
                ),
            ),
            (
                [0x21, 0xfa, 0x02, 0xf0], // LSR.W r0, r1, r2
                0,
                binary(
                    BinaryOp::ShiftRight,
                    read(1),
                    binary(BinaryOp::And, read(2), constant(255), 32),
                    32,
                ),
            ),
        ] {
            assert_write(&bytes, 0x2000, rd, value);
        }
    }

    #[test]
    fn thumb2_does_not_lift_other_hint_flag_or_pc_encodings() {
        let (status, effects) = lift(ArmMode::Thumb, &[0xaf, 0xf3, 0x00, 0x80], 0x2000).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(effects, [Effect::Nop]);
        for bytes in [
            [0xaf, 0xf3, 0x01, 0x80], // YIELD.W
            [0x4f, 0xea, 0x31, 0x00], // RRX
            [0x5f, 0xea, 0x11, 0x00], // LSRS.W
            [0xaf, 0xf1, 0xff, 0x0d], // PC base in modified-immediate arithmetic
            [0xad, 0xf1, 0xff, 0x0f], // SUB.W to PC
            [0x4f, 0xf0, 0x00, 0x34], // Unpredictable zero replication
        ] {
            assert!(lift(ArmMode::Thumb, &bytes, 0x2000).is_none());
        }
    }

    #[test]
    fn thumb16_pc_is_halfword_aligned_and_implicit_flags_depend_on_it() {
        assert_write(
            &[0xf8, 0x44],
            0x2002,
            8,
            binary(BinaryOp::Add, read(8), constant(0x2006), 32),
        );
        assert_write(
            &[0xe2, 0xb2],
            0x2002,
            2,
            binary(BinaryOp::And, read(4), constant(255), 32),
        );
        for (bytes, op) in [([0x62, 0x40], BinaryOp::Xor), ([0x22, 0x43], BinaryOp::Or)] {
            let (_, effects) = lift(ArmMode::Thumb, &bytes, 0x2000).unwrap();
            assert!(matches!(
                &effects[..],
                [
                    Effect::Write { value, .. },
                    Effect::Flags { op: flag_op, rule: FlagRule::Arm32LogicKeepCv, .. }
                ] if *value == binary(op, read(2), read(4), 32) && *flag_op == op
            ));
            let (_, predicated_effects) = lift_in_it(ArmMode::Thumb, &bytes, 0x2000).unwrap();
            assert_eq!(predicated_effects, effects[..1]);
        }
    }
}
