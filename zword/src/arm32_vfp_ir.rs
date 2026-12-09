//! Successful VFP stack transfers for the little-endian ARM32 profile.

use super::{
    BinaryOp, Decoded, Effect, LiftStatus, Lifted, Location, RegisterSlice, binary, constant,
    memory, read, read_location, register,
};
use crate::thumb_it::ThumbItSlot;

const SP: u32 = 13;
const AL: u8 = 14;

pub(super) fn lift(decoded: &Decoded, slot: Option<ThumbItSlot>) -> Option<Lifted> {
    let transfer = decoded.vfp_stack()?;
    if transfer
        .condition
        .or(slot.map(|slot| slot.condition))
        .unwrap_or(AL)
        != AL
    {
        // A value select would still evaluate a load if NZCV fails the predicate.
        return Some((
            LiftStatus::Partial,
            vec![Effect::Opaque {
                reason: "NZCV-predicated ARM32 VFP stack transfer is unsupported".to_owned(),
            }],
        ));
    }

    let words_per_register = if transfer.double { 2 } else { 1 };
    let first = transfer.first * words_per_register;
    let words = transfer.count * words_per_register;
    let bytes = u32::from(words) * 4;
    let mut effects = if transfer.load {
        pop(first, words)
    } else {
        let Location::Memory { address, .. } = memory(SP, -i64::from(bytes)) else {
            unreachable!("memory helper produces a memory location");
        };
        vec![Effect::StoreWords32 {
            address,
            values: (first..first + words)
                .map(|word| {
                    read_location(Location::Register {
                        slice: vfp_word(word),
                    })
                })
                .collect(),
        }]
    };

    // Keep every transfer address relative to the incoming 32-bit SP.
    effects.push(Effect::Write {
        destination: Location::Register {
            slice: register(SP),
        },
        value: binary(
            if transfer.load {
                BinaryOp::Add
            } else {
                BinaryOp::Subtract
            },
            read(SP),
            constant(bytes),
            32,
        ),
        zero_extend_upper: false,
    });
    Some((LiftStatus::Exact, effects))
}

fn pop(first: u8, words: u8) -> Vec<Effect> {
    let mut effects = Vec::with_capacity(usize::from(words) + 1);
    let end = first + words;
    let mut word = first;
    while word < end {
        let displacement = i64::from(word - first) * 4;
        let mut slice = vfp_word(word);
        let low = read_location(memory(SP, displacement));
        let value = if word.is_multiple_of(2) && word + 1 < end {
            // Model two word accesses so the second address wraps independently.
            // Both halves define one SSA register root on instruction exit.
            let high = read_location(memory(SP, displacement + 4));
            slice.bits = 64;
            word += 2;
            binary(
                BinaryOp::Or,
                low,
                binary(BinaryOp::ShiftLeft, high, constant(32), 64),
                64,
            )
        } else {
            word += 1;
            low
        };
        effects.push(Effect::Write {
            destination: Location::Register { slice },
            value,
            zero_extend_upper: false,
        });
    }
    effects
}

fn vfp_word(word: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_d{}", word / 2).into(),
        low_bit: (word % 2) * 32,
        bits: 32,
    }
}

#[cfg(test)]
mod tests {
    use super::super::Value;
    use super::*;
    use crate::arm32::{ArmMode, decode};

    #[test]
    fn double_push_uses_original_sp_and_ascending_register_order() {
        // VPUSH {d8-d9}, A32 and Thumb encodings of the same instruction.
        for (mode, bytes) in [
            (ArmMode::Arm, [0x04, 0x8b, 0x2d, 0xed]),
            (ArmMode::Thumb, [0x2d, 0xed, 0x04, 0x8b]),
        ] {
            let decoded = decode(mode, &bytes, 0x1000);
            let (status, effects) = lift(&decoded, None).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let [Effect::StoreWords32 { address, values }, writeback] = effects.as_slice() else {
                panic!("unexpected VPUSH effects: {effects:?}");
            };
            assert_eq!(address.base, Some(register(SP)));
            assert_eq!(address.address_bits, 32);
            assert_eq!(address.displacement, -16);
            let slices = values
                .iter()
                .map(|value| {
                    let Value::Read { location } = value else {
                        panic!("unexpected store value")
                    };
                    let Location::Register { slice } = location.as_ref() else {
                        panic!("expected register word")
                    };
                    (slice.root.as_str(), slice.low_bit, slice.bits)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                slices,
                [
                    ("arm_d8", 0, 32),
                    ("arm_d8", 32, 32),
                    ("arm_d9", 0, 32),
                    ("arm_d9", 32, 32)
                ]
            );
            assert_eq!(
                *writeback,
                Effect::Write {
                    destination: Location::Register {
                        slice: register(SP)
                    },
                    value: binary(BinaryOp::Subtract, read(SP), constant(16), 32),
                    zero_extend_upper: false,
                }
            );
        }
    }

    #[test]
    fn single_pop_combines_full_registers_between_two_partial_registers() {
        let decoded = decode(ArmMode::Thumb, &[0xfd, 0xec, 0x04, 0x8a], 0x1000); // VPOP {s17-s20}
        let (status, effects) = lift(&decoded, None).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(effects.len(), 4);
        assert_eq!(
            effects[0],
            Effect::Write {
                destination: Location::Register {
                    slice: vfp_word(17)
                },
                value: read_location(memory(SP, 0)),
                zero_extend_upper: false,
            }
        );
        assert_eq!(
            effects[1],
            Effect::Write {
                destination: Location::Register {
                    slice: RegisterSlice {
                        root: "arm_d9".into(),
                        low_bit: 0,
                        bits: 64
                    }
                },
                value: binary(
                    BinaryOp::Or,
                    read_location(memory(SP, 4)),
                    binary(
                        BinaryOp::ShiftLeft,
                        read_location(memory(SP, 8)),
                        constant(32),
                        64
                    ),
                    64
                ),
                zero_extend_upper: false,
            }
        );
        assert_eq!(
            effects[2],
            Effect::Write {
                destination: Location::Register {
                    slice: vfp_word(20)
                },
                value: read_location(memory(SP, 12)),
                zero_extend_upper: false,
            }
        );
    }

    #[test]
    fn single_pop_preserves_unwritten_halves_of_aliased_registers() {
        let decoded = decode(ArmMode::Thumb, &[0xfd, 0xec, 0x02, 0x8a], 0x1000); // VPOP {s17-s18}
        let (status, effects) = lift(&decoded, None).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(
            effects,
            [
                Effect::Write {
                    destination: Location::Register {
                        slice: RegisterSlice {
                            root: "arm_d8".into(),
                            low_bit: 32,
                            bits: 32
                        },
                    },
                    value: read_location(memory(SP, 0)),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register {
                        slice: RegisterSlice {
                            root: "arm_d9".into(),
                            low_bit: 0,
                            bits: 32
                        },
                    },
                    value: read_location(memory(SP, 4)),
                    zero_extend_upper: false,
                },
                Effect::Write {
                    destination: Location::Register {
                        slice: register(SP)
                    },
                    value: binary(BinaryOp::Add, read(SP), constant(8), 32),
                    zero_extend_upper: false,
                },
            ]
        );
    }

    #[test]
    fn predicated_stack_transfers_never_emit_unconditional_memory_effects() {
        let arm = decode(ArmMode::Arm, &[0x04, 0x8b, 0x2d, 0x1d], 0x1000); // VPUSHNE {d8-d9}
        let thumb = decode(ArmMode::Thumb, &[0xbd, 0xec, 0x04, 0x8b], 0x1000); // VPOP {d8-d9}
        let slot = ThumbItSlot {
            condition: 1,
            origin: 0xffe,
            last: true,
        };
        for (decoded, slot) in [(&arm, None), (&thumb, Some(slot))] {
            assert!(matches!(
                lift(decoded, slot),
                Some((LiftStatus::Partial, effects)) if matches!(effects.as_slice(), [Effect::Opaque { .. }])
            ));
        }
        assert!(matches!(
            lift(
                &thumb,
                Some(ThumbItSlot {
                    condition: AL,
                    ..slot
                })
            ),
            Some((LiftStatus::Exact, _))
        ));
    }
}
