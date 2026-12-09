//! Successful stack transfers and Armv7 interworking returns for verified encodings.

use iced_x86::FlowControl;

use super::{
    ArmMode, BinaryOp, Decoded, Effect, LiftStatus, Location, arm32, binary, constant, memory,
    read, read_location, register, unsupported,
};

enum StackOp {
    Push(u16),
    Pop(u16),
    LoadReturn(u32),
    BranchExchangeReturn,
    InvalidList,
}

const SP: u32 = 13;
const LR: u32 = 14;
const PC: u32 = 15;

pub(super) fn lift(
    mode: ArmMode,
    bytes: &[u8],
    decoded: &Decoded,
) -> Option<(LiftStatus, Vec<Effect>)> {
    let operation = match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => {
            decode_a32(u32::from_le_bytes([b0, b1, b2, b3]), bytes)
        }
        (ArmMode::Thumb, &[lo, hi]) => decode_t16(u16::from_le_bytes([lo, hi])),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            decode_t32(u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]))
        }
        _ => None,
    }?;
    let effects = match (operation, decoded.flow()) {
        (StackOp::InvalidList, _) => {
            return Some(unsupported("ARM32 stack register list is unsupported"));
        }
        (StackOp::Push(list), Some(FlowControl::Next)) => push(list),
        (StackOp::Pop(list), Some(FlowControl::Return)) if list & (1 << PC) != 0 => pop(list),
        (StackOp::Pop(list), Some(FlowControl::Next)) if list & (1 << PC) == 0 => pop(list),
        (StackOp::LoadReturn(offset), Some(FlowControl::Return)) => vec![
            stack_writeback(BinaryOp::Add, offset),
            Effect::Arm32Return {
                target: read_location(memory(SP, 0)),
            },
        ],
        (StackOp::BranchExchangeReturn, Some(FlowControl::Return)) => {
            vec![Effect::Arm32Return { target: read(LR) }]
        }
        _ => return None,
    };
    Some((LiftStatus::Exact, effects))
}

fn decode_a32(word: u32, bytes: &[u8]) -> Option<StackOp> {
    if let Some(offset) = arm32::a32_stack_return_adjustment(bytes) {
        return Some(StackOp::LoadReturn(offset));
    }
    if word == 0xe12f_ff1e {
        return Some(StackOp::BranchExchangeReturn);
    }
    let list = word as u16;
    match word & 0xffff_0000 {
        0xe92d_0000 => return Some(multiple(list, (1 << SP) | (1 << PC), 1, StackOp::Push)),
        0xe8bd_0000 => return Some(multiple(list, 1 << SP, 1, StackOp::Pop)),
        _ => {}
    }
    let rt = (word >> 12) & 0xf;
    match word & 0xffff_0fff {
        0xe52d_0004 if rt != SP && rt != PC => Some(StackOp::Push(1 << rt)),
        0xe49d_0004 if rt != SP && rt != PC => Some(StackOp::Pop(1 << rt)),
        _ => None,
    }
}

fn decode_t16(halfword: u16) -> Option<StackOp> {
    let low = halfword & 0xff;
    let high = halfword & 0x100 != 0;
    match halfword & 0xfe00 {
        0xb400 => Some(multiple(low | (u16::from(high) << LR), 0, 1, StackOp::Push)),
        0xbc00 => Some(multiple(low | (u16::from(high) << PC), 0, 1, StackOp::Pop)),
        _ if halfword == 0x4770 => Some(StackOp::BranchExchangeReturn),
        _ => None,
    }
}

fn decode_t32(first: u16, second: u16) -> Option<StackOp> {
    let rt = u32::from(second >> 12);
    match first {
        0xe92d => Some(multiple(second, (1 << SP) | (1 << PC), 2, StackOp::Push)),
        0xe8bd if second & ((1 << LR) | (1 << PC)) == (1 << LR) | (1 << PC) => {
            Some(StackOp::InvalidList)
        }
        0xe8bd => Some(multiple(second, 1 << SP, 2, StackOp::Pop)),
        0xf84d if second & 0xfff == 0x0d04 && rt != SP && rt != PC => Some(StackOp::Push(1 << rt)),
        // The current graph classifies Thumb LDR-to-PC as an indirect branch.
        0xf85d if second & 0xfff == 0x0b04 && rt != SP && rt != PC => Some(StackOp::Pop(1 << rt)),
        _ => None,
    }
}

fn multiple(list: u16, forbidden: u16, minimum: u32, op: fn(u16) -> StackOp) -> StackOp {
    if list & forbidden != 0 || list.count_ones() < minimum {
        StackOp::InvalidList
    } else {
        op(list)
    }
}

fn push(list: u16) -> Vec<Effect> {
    let bytes = list.count_ones() * 4;
    let Location::Memory { address, .. } = memory(SP, -i64::from(bytes)) else {
        unreachable!("memory helper produces a memory location");
    };
    vec![
        Effect::StoreWords32 {
            address,
            values: (0..PC)
                .filter(|reg| list & (1 << reg) != 0)
                .map(read)
                .collect(),
        },
        stack_writeback(BinaryOp::Subtract, bytes),
    ]
}

fn pop(list: u16) -> Vec<Effect> {
    let mut effects = Vec::with_capacity(list.count_ones() as usize + 1);
    let mut offset = 0;
    for reg in (0..PC).filter(|reg| list & (1 << reg) != 0) {
        effects.push(Effect::Write {
            destination: Location::Register {
                slice: register(reg),
            },
            value: read_location(memory(SP, offset)),
            zero_extend_upper: false,
        });
        offset += 4;
    }
    effects.push(stack_writeback(BinaryOp::Add, list.count_ones() * 4));
    if list & (1 << PC) != 0 {
        effects.push(Effect::Arm32Return {
            target: read_location(memory(SP, offset)),
        });
    }
    effects
}

fn stack_writeback(op: BinaryOp, bytes: u32) -> Effect {
    Effect::Write {
        destination: Location::Register {
            slice: register(SP),
        },
        value: binary(op, read(SP), constant(bytes), 32),
        zero_extend_upper: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lift_bytes(mode: ArmMode, bytes: &[u8]) -> Option<(LiftStatus, Vec<Effect>)> {
        let decoded = arm32::decode(mode, bytes, 0xffff_fffc);
        lift(mode, bytes, &decoded)
    }

    #[test]
    fn push_stores_in_register_order_below_original_sp() {
        for (mode, bytes) in [
            (ArmMode::Arm, &0xe92d_4090u32.to_le_bytes()[..]),
            (ArmMode::Thumb, &[0x90, 0xb5][..]),
            (ArmMode::Thumb, &[0x2d, 0xe9, 0x90, 0x40][..]),
        ] {
            let (status, effects) = lift_bytes(mode, bytes).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let [Effect::StoreWords32 { address, values }, writeback] = effects.as_slice() else {
                panic!("unexpected PUSH effects: {effects:?}");
            };
            assert_eq!(address.base, Some(register(SP)));
            assert_eq!(address.displacement, -12);
            assert_eq!(address.address_bits, 32);
            assert_eq!(*values, [read(4), read(7), read(LR)]);
            assert_eq!(*writeback, stack_writeback(BinaryOp::Subtract, 12));
        }
    }

    #[test]
    fn pop_restores_original_slots_and_returns_via_raw_pc() {
        for (mode, bytes) in [
            (ArmMode::Arm, &0xe8bd_8090u32.to_le_bytes()[..]),
            (ArmMode::Thumb, &[0x90, 0xbd][..]),
            (ArmMode::Thumb, &[0xbd, 0xe8, 0x90, 0x80][..]),
        ] {
            let (status, effects) = lift_bytes(mode, bytes).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert_eq!(
                effects,
                [
                    Effect::Write {
                        destination: Location::Register { slice: register(4) },
                        value: read_location(memory(SP, 0)),
                        zero_extend_upper: false,
                    },
                    Effect::Write {
                        destination: Location::Register { slice: register(7) },
                        value: read_location(memory(SP, 4)),
                        zero_extend_upper: false,
                    },
                    stack_writeback(BinaryOp::Add, 12),
                    Effect::Arm32Return {
                        target: read_location(memory(SP, 8))
                    },
                ],
            );
        }
    }

    #[test]
    fn single_register_aliases_preserve_stack_adjustment_without_a_return() {
        for (mode, push_bytes, pop_bytes) in [
            (
                ArmMode::Arm,
                &[0x04, 0x40, 0x2d, 0xe5][..],
                &[0x04, 0x40, 0x9d, 0xe4][..],
            ),
            (ArmMode::Thumb, &[0x10, 0xb4][..], &[0x10, 0xbc][..]),
            (
                ArmMode::Thumb,
                &[0x4d, 0xf8, 0x04, 0x4d][..],
                &[0x5d, 0xf8, 0x04, 0x4b][..],
            ),
        ] {
            assert_eq!(
                lift_bytes(mode, push_bytes),
                Some((LiftStatus::Exact, push(1 << 4)))
            );
            assert_eq!(
                lift_bytes(mode, pop_bytes),
                Some((
                    LiftStatus::Exact,
                    vec![
                        Effect::Write {
                            destination: Location::Register { slice: register(4) },
                            value: read_location(memory(SP, 0)),
                            zero_extend_upper: false,
                        },
                        stack_writeback(BinaryOp::Add, 4),
                    ]
                ))
            );
        }
    }

    #[test]
    fn return_effect_preserves_raw_target_and_postindex_uses_original_sp() {
        for (mode, bytes) in [
            (ArmMode::Arm, &0xe12f_ff1eu32.to_le_bytes()[..]),
            (ArmMode::Thumb, &[0x70, 0x47][..]),
        ] {
            assert_eq!(
                lift_bytes(mode, bytes),
                Some((
                    LiftStatus::Exact,
                    vec![Effect::Arm32Return { target: read(LR) }]
                ))
            );
        }
        for offset in [4, 56, 4095] {
            let word = 0xe49d_f000u32 | offset;
            assert_eq!(
                lift_bytes(ArmMode::Arm, &word.to_le_bytes()),
                Some((
                    LiftStatus::Exact,
                    vec![
                        stack_writeback(BinaryOp::Add, offset),
                        Effect::Arm32Return {
                            target: read_location(memory(SP, 0))
                        },
                    ]
                ))
            );
        }
        assert!(lift_bytes(ArmMode::Thumb, &[0x5d, 0xf8, 0x04, 0xfb]).is_none());
    }

    #[test]
    fn unpredictable_register_lists_cannot_fall_back_to_a_partial_return() {
        for (mode, bytes) in [
            (ArmMode::Arm, &0xe92d_2010u32.to_le_bytes()[..]),
            (ArmMode::Arm, &0xe8bd_a010u32.to_le_bytes()[..]),
            (ArmMode::Thumb, &[0x00, 0xb4][..]),
            (ArmMode::Thumb, &[0x00, 0xbc][..]),
            (ArmMode::Thumb, &[0xbd, 0xe8, 0x00, 0x80][..]),
            (ArmMode::Thumb, &[0xbd, 0xe8, 0x10, 0xc0][..]),
        ] {
            let (status, effects) = lift_bytes(mode, bytes).unwrap();
            assert_eq!(status, LiftStatus::Opaque);
            assert!(matches!(effects.as_slice(), [Effect::Opaque { .. }]));
        }
    }
}
