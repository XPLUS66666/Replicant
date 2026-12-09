//! 64-bit PPU condition-register state and architectural branch side effects.
//!
//! PowerPC User Instruction Set Architecture, Version 2.02, §§2.4.1,
//! 2.4.3–2.4.4, 3.3.7, and 3.3.13.

use super::{
    BinaryOp, ControlTarget, Effect, LiftStatus, Location, Value, Word, binary, branch_register,
    constant, ctr, gpr, invert, lr, read, register_slice, write,
};
use crate::cell_ppu::valid_branch_option;

pub(super) fn lift(word: Word, address: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    if word.primary() == 16 || (word.primary() == 19 && matches!(word.xo(), 16 | 528)) {
        return branch_state(word, address);
    }
    let effect = match word.primary() {
        10 | 11 if word.0 & (1 << 22) == 0 => comparison(word),
        19 if !word.lk() => condition_logic(word)?,
        31 if !word.lk() => match word.xo() {
            0 | 32 if word.0 & (1 << 22) == 0 => comparison(word),
            19 | 144 => condition_move(word)?,
            _ => return None,
        },
        _ => return None,
    };
    Some((LiftStatus::Exact, vec![effect]))
}

fn cr_slice(low_bit: u8, bits: u8) -> Location {
    register_slice("ppu_cr".to_owned(), low_bit, bits)
}

fn cr_field(field: u32) -> Location {
    cr_slice(28 - 4 * field as u8, 4)
}

fn cr_bit(bit: u32) -> Location {
    cr_slice(31 - bit as u8, 1)
}

fn condition_logic(word: Word) -> Option<Effect> {
    use BinaryOp::{And, Or, Xor};
    if word.xo() == 0 && word.0 & 0x0063_f801 == 0 {
        return Some(write(
            cr_field(word.bf()),
            read(cr_field((word.0 >> 18) & 7)),
        ));
    }
    let a = read(cr_bit(word.ra()));
    let b = read(cr_bit(word.rb()));
    let not = |value| binary(Xor, value, constant(1));
    let value = match word.xo() {
        33 => not(binary(Or, a, b)),
        129 => binary(And, a, not(b)),
        193 => binary(Xor, a, b),
        225 => not(binary(And, a, b)),
        257 => binary(And, a, b),
        289 => not(binary(Xor, a, b)),
        417 => binary(Or, a, not(b)),
        449 => binary(Or, a, b),
        _ => return None,
    };
    Some(write(cr_bit(word.rt()), value))
}

fn condition_move(word: Word) -> Option<Effect> {
    use BinaryOp::{And, Or};
    let fields = (word.0 >> 12) & 255;
    let single_field = word.0 & (1 << 20) != 0;
    if word.0 & (1 << 11) != 0 {
        return None;
    }
    if word.xo() == 19 {
        // The other fields of MFOCRF can be undefined. Only model MFCR.
        return (!single_field && fields == 0)
            .then(|| write(gpr(word.rt(), 64), extend(read(cr_slice(0, 32)), false)));
    }
    if single_field && fields.count_ones() != 1 {
        return None;
    }
    let source = |bits| read(gpr(word.rt(), bits));
    let mask = (0..8).fold(0_u32, |mask, bit| {
        mask | (if fields & (1 << bit) != 0 {
            15 << (4 * bit)
        } else {
            0
        })
    });
    Some(match mask {
        0 => Effect::Nop,
        u32::MAX => write(cr_slice(0, 32), source(32)),
        _ => {
            let kept = binary(And, read(cr_slice(0, 32)), constant((!mask).into()));
            let replaced = binary(And, source(32), constant(mask.into()));
            write(cr_slice(0, 32), binary(Or, kept, replaced))
        }
    })
}

fn extend(value: Value, signed: bool) -> Value {
    Value::Extend {
        value: Box::new(value),
        bits: 64,
        signed,
    }
}

fn comparison(word: Word) -> Effect {
    use BinaryOp::{And, Or, ShiftLeft, ShiftRight, Subtract, Xor};
    let signed = word.primary() == 11 || (word.primary() == 31 && word.xo() == 0);
    let operand = |register| {
        if word.l() {
            read(gpr(register, 64))
        } else {
            extend(read(gpr(register, 32)), signed)
        }
    };
    let a = operand(word.ra());
    let b = match word.primary() {
        10 => constant(word.unsigned().into()),
        11 => constant(i64::from(word.signed()) as u64),
        _ => operand(word.rb()),
    };
    let top = |value| binary(ShiftRight, value, constant(63));
    let difference = binary(Xor, a.clone(), b.clone());
    // CLZ returns 64 only for zero. Its bit 6 gives EQ without a second comparison.
    let eq = binary(
        ShiftRight,
        Value::CountLeadingZeros {
            value: Box::new(difference.clone()),
            bits: 64,
        },
        constant(6),
    );
    let lt = if b == constant(0) {
        if signed { top(a) } else { constant(0) }
    } else if !word.l() {
        // A difference of two extended 32-bit operands fits in signed 64 bits.
        top(binary(Subtract, a, b))
    } else {
        // The unsigned borrow is bit 63 of (~a & b) | (~(a ^ b) & (a - b)).
        // For signed ordering, flip that bit of both operands before subtracting.
        let (a, b) = if signed {
            (
                binary(Xor, a, constant(1 << 63)),
                binary(Xor, b, constant(1 << 63)),
            )
        } else {
            (a, b)
        };
        let carried = binary(And, invert(a.clone()), b.clone());
        let subtracted = binary(And, invert(difference), binary(Subtract, a, b));
        top(binary(Or, carried, subtracted))
    };
    let gt = binary(Xor, binary(Or, lt.clone(), eq.clone()), constant(1));
    let position = |value, shift| binary(ShiftLeft, value, constant(shift));
    // PowerPC numbers XER bits from the MSB. XER[32] is bit 31 of this value.
    let so = read(register_slice("ppu_xer".to_owned(), 31, 1));
    let result = binary(
        Or,
        binary(Or, position(lt, 3), position(gt, 2)),
        binary(Or, position(eq, 1), so),
    );
    write(cr_field(word.bf()), result)
}

fn branch_state(word: Word, address: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    let bo = word.rt();
    let indirect = word.primary() == 19;
    if !valid_branch_option(bo)
        || (indirect && (word.rb() > 3 || (word.xo() == 528 && bo & 4 == 0)))
    {
        return None;
    }
    if bo == 20 {
        if !indirect || matches!(word.0, 0x4e80_0020 | 0x4e80_0420 | 0x4e80_0421) {
            return None; // Existing direct and canonical indirect transfers are unchanged.
        }
        let source = if word.xo() == 16 { lr() } else { ctr() };
        let target = ControlTarget::Indirect {
            value: branch_register(source),
        };
        return Some(if word.lk() {
            // All operands are read in the pre-instruction state, including
            // LR as target of BCLRL before the architectural link write.
            (
                LiftStatus::Partial,
                vec![
                    write(lr(), constant(address.wrapping_add(4))),
                    Effect::Call { target },
                ],
            )
        } else {
            (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target,
                    condition: None,
                }],
            )
        });
    }
    let mut effects = Vec::with_capacity(3);
    if bo & 4 == 0 {
        effects.push(write(
            ctr(),
            binary(BinaryOp::Subtract, read(ctr()), constant(1)),
        ));
    }
    if word.lk() {
        effects.push(write(lr(), constant(address.wrapping_add(4))));
    }
    if effects.is_empty() {
        return None; // No modeled side effect beyond the undecided transfer.
    }
    effects.push(Effect::Opaque {
        reason: "PPU conditional transfer and branch outcome are unresolved".to_owned(),
    });
    Some((LiftStatus::Partial, effects))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    fn eval(value: &Value, register: &impl Fn(&str) -> u64) -> u64 {
        match value {
            Value::Constant { value, .. } => *value,
            Value::Read { location } => {
                let Location::Register { slice } = location.as_ref() else {
                    panic!("unexpected memory input");
                };
                (register(&slice.root) >> slice.low_bit) & (u64::MAX >> (64 - slice.bits))
            }
            Value::Extend {
                value,
                bits: 64,
                signed,
            } => {
                let value = eval(value, register) as u32;
                if *signed {
                    value as i32 as i64 as u64
                } else {
                    u64::from(value)
                }
            }
            Value::CountLeadingZeros { value, bits: 64 } => {
                u64::from(eval(value, register).leading_zeros())
            }
            Value::Binary {
                op,
                left,
                right,
                bits: 64,
            } => {
                let a = eval(left, register);
                let b = eval(right, register);
                match op {
                    BinaryOp::Subtract => a.wrapping_sub(b),
                    BinaryOp::And => a & b,
                    BinaryOp::Or => a | b,
                    BinaryOp::Xor => a ^ b,
                    BinaryOp::ShiftLeft => a << b,
                    BinaryOp::ShiftRight => a >> b,
                    _ => panic!("unexpected comparison operator {op:?}"),
                }
            }
            other => panic!("unexpected comparison expression {other:?}"),
        }
    }

    fn check_word(word: Word, pairs: &[(u64, u64)]) {
        let (status, effects) = lift(word, 0).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination, value, ..
            },
        ] = effects.as_slice()
        else {
            panic!("expected a single CR-field write");
        };
        assert_eq!(*destination, cr_field(word.bf()));
        for &(left, right) in pairs {
            let signed = word.primary() == 11 || (word.primary() == 31 && word.xo() == 0);
            let right = match word.primary() {
                10 => word.unsigned() as u64,
                11 => word.signed() as i64 as u64,
                _ => right,
            };
            let result = match (word.l(), signed) {
                (false, false) => (left as u32).cmp(&(right as u32)),
                (false, true) => (left as i32).cmp(&(right as i32)),
                (true, true) => (left as i64).cmp(&(right as i64)),
                (true, false) => left.cmp(&right),
            };
            let expected = match result {
                Ordering::Less => 8,
                Ordering::Greater => 4,
                Ordering::Equal => 2,
            };
            let a = format!("ppu_r{}", word.ra());
            let b = format!("ppu_r{}", word.rb());
            for so in [0, 1] {
                assert_eq!(
                    eval(value, &|root| {
                        if root == a {
                            left
                        } else if root == b {
                            right
                        } else if root == "ppu_xer" {
                            so << 31
                        } else {
                            panic!("unexpected register {root}")
                        }
                    }),
                    expected | so,
                    "opcode {:08x} at operands {left:#x}, {right:#x}",
                    word.0
                );
            }
        }
    }

    #[test]
    fn compare_covers_both_widths_signs_equal_operands_and_xer_summary_overflow() {
        let corners = [
            0,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            1 << 63,
            (1 << 63) - 1,
            u64::MAX,
        ];
        let mut pairs: Vec<_> = corners
            .iter()
            .flat_map(|&a| corners.map(|b| (a, b)))
            .collect();
        let mut state = 0x0123_4567_89ab_cdef_u64;
        let mut random = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state ^ state.rotate_left(17)
        };
        pairs.extend((0..2048).map(|_| (random(), random())));
        for width in [0, 1 << 21] {
            for xo in [0, 32] {
                check_word(
                    Word((31 << 26) | (7 << 23) | width | (9 << 16) | (4 << 11) | (xo << 1)),
                    &pairs,
                );
            }
            for primary in [10, 11] {
                for immediate in [0, 1, 0x7fff, 0x8000, 0xffff] {
                    check_word(
                        Word((primary << 26) | (7 << 23) | width | immediate),
                        &pairs[..81],
                    );
                }
            }
        }
        assert!(lift(Word(0x2fc0_0000), 0).is_none()); // Reserved D-form bit.
        assert!(lift(Word(0x7f80_2001), 0).is_none()); // Reserved X-form low bit.
    }

    #[test]
    fn masked_cr_moves_preserve_unselected_fields() {
        let (status, effects) = lift(Word(0x7cf2_0120), 0).unwrap(); // mtocrf 0x20,r7
        assert_eq!(status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination, value, ..
            },
        ] = effects.as_slice()
        else {
            panic!("expected one masked CR write");
        };
        assert_eq!(*destination, cr_slice(0, 32));
        assert_eq!(
            eval(value, &|root| if root == "ppu_cr" {
                0x1234_5678
            } else {
                0xdead_beef
            }),
            0x12a4_5678
        );
        assert_eq!(
            lift(Word(0x7c00_0026), 0).unwrap().1,
            [write(gpr(0, 64), extend(read(cr_slice(0, 32)), false))]
        );
        assert!(lift(Word(0x7c12_0026), 0).is_none()); // MFOCRF undefined remainder.
        assert!(lift(Word(0x7cf3_0120), 0).is_none()); // Invalid single-field FXM.
    }

    #[test]
    fn branch_count_wraps_and_link_write_is_independent_of_condition() {
        let address = 0x1000;
        for bo in [0, 2, 8, 10, 16, 18, 24, 25, 26, 27] {
            for count in [0, 1, 2, 1 << 32, 1 << 63, u64::MAX] {
                let word = Word((16 << 26) | (bo << 21) | (29 << 16) | 9);
                let (status, effects) = lift(word, address).unwrap();
                assert_eq!(status, LiftStatus::Partial);
                let [
                    Effect::Write {
                        destination, value, ..
                    },
                    link,
                    Effect::Opaque { .. },
                ] = effects.as_slice()
                else {
                    panic!("expected CTR/LR writes and unresolved transfer");
                };
                assert_eq!(*destination, ctr());
                assert_eq!(
                    eval(value, &|root| {
                        assert_eq!(root, "ppu_ctr");
                        count
                    }),
                    count.wrapping_sub(1)
                );
                assert_eq!(*link, write(lr(), constant(address + 4)));
            }
        }
        assert_eq!(
            lift(Word(0x4e80_0021), address).unwrap().1,
            [
                write(lr(), constant(address + 4)),
                Effect::Call {
                    target: ControlTarget::Indirect {
                        value: branch_register(lr())
                    }
                }
            ]
        ); // The indirect target reads the old LR while the write defines the new link.
        assert_eq!(
            lift(Word(0x4d82_0421), address).unwrap().1[..1],
            [write(lr(), constant(address + 4))]
        );
        assert!(lift(Word(0x4e00_0421), address).is_none()); // BCCTR cannot decrement CTR.
    }
}
