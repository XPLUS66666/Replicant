//! Successful Thumb-2 scalar and dual-register transfers.

use super::{
    ArmMode, BinaryOp, Effect, EffectiveAddress, LiftStatus, Lifted, Location, binary, constant,
    read, read_location, register,
    transfers::{address, transfer},
};

const SP: u32 = 13;
const PC: u32 = 15;

pub(super) fn lift(mode: ArmMode, bytes: &[u8], pc: u64) -> Option<Lifted> {
    let (ArmMode::Thumb, &[b0, b1, b2, b3]) = (mode, bytes) else {
        return None;
    };
    let first = u32::from(u16::from_le_bytes([b0, b1]));
    let second = u32::from(u16::from_le_bytes([b2, b3]));
    if first & 0xfe40 == 0xe840 {
        dual(first, second, pc)
    } else {
        scalar(first, second, pc)
    }
}

fn scalar(first: u32, second: u32, pc: u64) -> Option<Lifted> {
    // Bit 7 selects the unsigned imm12 form, except that literal loads use it as U.
    let (bits, signed) = match first & 0xff60 {
        0xf800 => (8, false),
        0xf820 => (16, false),
        0xf840 => (32, false),
        0xf900 if first & 0x10 != 0 => (8, true),
        0xf920 if first & 0x10 != 0 => (16, true),
        _ => return None,
    };
    let load = first & 0x10 != 0;
    let rn = first & 0xf;
    let rt = second >> 12;
    let imm12 = second & 0xfff;
    if rt == PC || (bits != 32 && rt == SP) {
        return None;
    }
    if rn == PC {
        return if load {
            let displacement = signed_offset(imm12, first & 0x80 != 0);
            transfer(load, rt, bits, signed, literal_address(pc, displacement))
        } else {
            None
        };
    }
    if first & 0x80 != 0 {
        return transfer(
            load,
            rt,
            bits,
            signed,
            address(Some(rn), None, i64::from(imm12), None),
        );
    }
    if imm12 & 0xfc0 == 0 {
        let rm = imm12 & 0xf;
        if matches!(rm, SP | PC) {
            return None;
        }
        let mut effective = address(Some(rn), Some(rm), 0, None);
        effective.scale = 1 << ((imm12 >> 4) & 3);
        return transfer(load, rt, bits, signed, effective);
    }

    // The remaining ordinary imm8 forms have 1:P:U:W in bits 11:8.
    // 110 omits writeback and uses unprivileged access (LDRT, STRT, etc.).
    let puw = imm12 >> 8;
    if !matches!(puw, 0x9 | 0xb | 0xc | 0xd | 0xf) {
        return None;
    }
    let writeback = puw & 1 != 0;
    if writeback && rn == rt {
        return None;
    }
    let offset = signed_offset(imm12 & 0xff, puw & 2 != 0);
    let access_offset = if puw & 4 != 0 { offset } else { 0 };
    let (status, mut effects) = transfer(
        load,
        rt,
        bits,
        signed,
        address(Some(rn), None, i64::from(access_offset), None),
    )?;
    if writeback {
        effects.push(base_update(rn, offset));
    }
    Some((status, effects))
}

fn dual(first: u32, second: u32, pc: u64) -> Option<Lifted> {
    let pre_index = first & 0x100 != 0;
    let writeback = first & 0x20 != 0;
    let load = first & 0x10 != 0;
    let rn = first & 0xf;
    let rt = second >> 12;
    let rt2 = (second >> 8) & 0xf;
    if !(pre_index || writeback)
        || matches!(rt, SP | PC)
        || matches!(rt2, SP | PC)
        || (load && rt == rt2)
        || (writeback && (rn == rt || rn == rt2))
    {
        return None;
    }

    let offset = signed_offset((second & 0xff) * 4, first & 0x80 != 0);
    let effective = if rn == PC {
        if !load || writeback {
            return None;
        }
        literal_address(pc, offset)
    } else {
        let access_offset = if pre_index { offset } else { 0 };
        address(Some(rn), None, i64::from(access_offset), None)
    };
    let mut effects = if load {
        let mut second_address = effective.clone();
        if let Some(absolute) = second_address.absolute {
            second_address.absolute = Some(u64::from((absolute as u32).wrapping_add(4)));
        } else {
            second_address.displacement += 4;
        }
        vec![load_word(rt, effective), load_word(rt2, second_address)]
    } else {
        vec![Effect::StorePair {
            address: effective,
            element_bits: 32,
            first: read(rt),
            second: Box::new(read(rt2)),
        }]
    };
    if writeback {
        effects.push(base_update(rn, offset));
    }
    Some((LiftStatus::Exact, effects))
}

fn load_word(rt: u32, address: EffectiveAddress) -> Effect {
    Effect::Write {
        destination: Location::Register {
            slice: register(rt),
        },
        value: read_location(Location::Memory { address, bits: 32 }),
        zero_extend_upper: false,
    }
}

fn base_update(rn: u32, offset: i32) -> Effect {
    let op = if offset < 0 {
        BinaryOp::Subtract
    } else {
        BinaryOp::Add
    };
    Effect::Write {
        destination: Location::Register {
            slice: register(rn),
        },
        value: binary(op, read(rn), constant(offset.unsigned_abs()), 32),
        zero_extend_upper: false,
    }
}

fn signed_offset(magnitude: u32, add: bool) -> i32 {
    if add {
        magnitude as i32
    } else {
        -(magnitude as i32)
    }
}

fn literal_address(pc: u64, offset: i32) -> EffectiveAddress {
    let base = (pc as u32).wrapping_add(4) & !3;
    address(
        None,
        None,
        0,
        Some(u64::from(base.wrapping_add_signed(offset))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Value;

    // Positive examples assembled with LLVM MC targeting thumbv7a-unknown-linux-gnueabihf.
    fn thumb(first: u16, second: u16, pc: u64) -> Option<Lifted> {
        let [b0, b1] = first.to_le_bytes();
        let [b2, b3] = second.to_le_bytes();
        lift(ArmMode::Thumb, &[b0, b1, b2, b3], pc)
    }

    fn verify_load(
        effect: &Effect,
        reg: u32,
        expected_address: EffectiveAddress,
        bits: u16,
        signed: bool,
    ) {
        let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = effect
        else {
            panic!("expected register write, got {effect:?}");
        };
        assert_eq!(*slice, register(reg));
        let value = if bits == 32 {
            value
        } else {
            let Value::Extend {
                value,
                bits: 32,
                signed: actual,
            } = value
            else {
                panic!("expected narrow load to extend to 32 bits");
            };
            assert_eq!(*actual, signed);
            value.as_ref()
        };
        assert!(
            matches!(value, Value::Read { location } if location.as_ref()
            == &Location::Memory { address: expected_address, bits })
        );
    }

    #[test]
    fn thumb_wide_scalar_offsets_preserve_width_and_extension() {
        // LDRSB.W r7, [r5, r6, LSL #2].
        let (status, effects) = thumb(0xf915, 0x7026, 0).unwrap();
        assert_eq!(status, LiftStatus::Exact);
        let mut shifted = address(Some(5), Some(6), 0, None);
        shifted.scale = 4;
        verify_load(&effects[0], 7, shifted, 8, true);
        // LDRB.W r2, [r8, #257].
        let (_, effects) = thumb(0xf898, 0x2101, 0).unwrap();
        verify_load(&effects[0], 2, address(Some(8), None, 257, None), 8, false);
        // LDR r5, [r4, #-8].
        let (_, effects) = thumb(0xf854, 0x5c08, 0).unwrap();
        assert_eq!(effects.len(), 1);
        verify_load(&effects[0], 5, address(Some(4), None, -8, None), 32, false);
        // STRH.W r11, [sp, #260].
        let (_, effects) = thumb(0xf8ad, 0xb104, 0).unwrap();
        assert!(matches!(effects.as_slice(), [Effect::Write {
            destination: Location::Memory { bits: 16, address: effective }, value: Value::Read { location }, ..
        }] if *effective == address(Some(SP), None, 260, None)
            && matches!(location.as_ref(), Location::Register { slice }
                if slice.root == "arm_r11" && slice.low_bit == 0 && slice.bits == 16)));
    }

    #[test]
    fn thumb_wide_pre_and_post_index_use_the_input_base() {
        // STRB r2, [r0], #1.
        let (_, effects) = thumb(0xf800, 0x2b01, 0).unwrap();
        assert!(matches!(&effects[0], Effect::Write {
            destination: Location::Memory { address: effective, bits: 8 }, ..
        } if *effective == address(Some(0), None, 0, None)));
        assert_eq!(effects[1], base_update(0, 1));
        // LDR r3, [sp, #-16]!
        let (_, effects) = thumb(0xf85d, 0x3d10, 0).unwrap();
        verify_load(
            &effects[0],
            3,
            address(Some(SP), None, -16, None),
            32,
            false,
        );
        assert_eq!(effects[1], base_update(SP, -16));
    }

    #[test]
    fn thumb_dual_transfers_use_consecutive_words() {
        // LDRD r2, r3, [r2, #16].
        let (_, effects) = thumb(0xe9d2, 0x2304, 0).unwrap();
        assert_eq!(effects.len(), 2);
        verify_load(&effects[0], 2, address(Some(2), None, 16, None), 32, false);
        verify_load(&effects[1], 3, address(Some(2), None, 20, None), 32, false);
        // LDRD r4, r7, [sp], #12.
        let (_, effects) = thumb(0xe8fd, 0x4703, 0).unwrap();
        verify_load(&effects[0], 4, address(Some(SP), None, 0, None), 32, false);
        verify_load(&effects[1], 7, address(Some(SP), None, 4, None), 32, false);
        assert_eq!(effects[2], base_update(SP, 12));
        // STRD r4, r4, [sp, #-8]!
        let (_, effects) = thumb(0xe96d, 0x4402, 0).unwrap();
        assert!(
            matches!(&effects[0], Effect::StorePair { address: effective, element_bits: 32, first, second }
            if *effective == address(Some(SP), None, -8, None) && *first == read(4) && **second == read(4))
        );
        assert_eq!(effects[1], base_update(SP, -8));
    }

    #[test]
    fn thumb_literals_align_and_wrap_the_pc_base() {
        // LDRD r3, r4, [pc, #-4] uses Align(pc + 4, 4) == 0 at this address.
        let (_, effects) = thumb(0xe95f, 0x3401, 0xffff_fffe).unwrap();
        verify_load(
            &effects[0],
            3,
            address(None, None, 0, Some(0xffff_fffc)),
            32,
            false,
        );
        verify_load(&effects[1], 4, address(None, None, 0, Some(0)), 32, false);
        // LDRB.W r3, [pc, #-4].
        let (_, effects) = thumb(0xf81f, 0x3004, 0x202).unwrap();
        verify_load(
            &effects[0],
            3,
            address(None, None, 0, Some(0x200)),
            8,
            false,
        );
    }

    #[test]
    fn thumb_wide_memory_rejects_conflicting_and_related_encodings() {
        for (first, second) in [
            (0xf854, 0x3e04), // LDRT
            (0xf894, 0xf004), // PLD
            (0xf8d4, 0xf004), // LDR to PC
            (0xf854, 0x4d08), // LDR with writeback to the destination
            (0xf844, 0x4b08), // STR with writeback to the source
            (0xf854, 0x300d), // register offset uses SP on Armv7
            (0xf894, 0xd001), // LDRB targets SP on Armv7
            (0xf854, 0x3080), // reserved bits in register form
            (0xf854, 0x3a04), // imm8 with P=W=0
            (0xe8fc, 0x4c03), // LDRD with writeback to the second destination
            (0xe9d2, 0x3304), // LDRD with duplicate destinations
            (0xe9d2, 0x3d04), // LDRD targets SP on Armv7
            (0xe96f, 0x4402), // STRD with PC base
            (0xe852, 0x3f00), // LDREX in the related P=W=0 space
        ] {
            assert!(
                thumb(first, second, 0).is_none(),
                "{first:04x} {second:04x}"
            );
        }
    }
}
