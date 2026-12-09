//! A64 integer instructions first lifted by IR schema 47, where earlier
//! schemas leave them opaque: LDAPUR/STLUR and their sign-extending forms,
//! register-offset loads with every extend (LDRSB/LDRSH included), LDNP and
//! STNP, PC-relative literal loads, the prefetches, CRC32 and GMI. Encodings
//! follow DDI 0602. Acquire, release and non-temporal hints are ordering and
//! cache hints that the single-thread IR does not represent; the transfers
//! are those of the plain forms.

use super::{
    BinaryOp, Effect, LiftStatus, Location, Value, binary, constant, literal_load, load_register,
    memory_address, pair_memory, read, register_offset_load,
};
use crate::ir::Aarch64IntrinsicOp;

pub(super) fn lift(word: u32, pc: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    if is_prefetch(word) {
        // PRFM and PRFUM never fault and change no architectural state.
        return Some((LiftStatus::Exact, vec![Effect::Nop]));
    }
    if word & 0x3f20_0c00 == 0x1900_0000 {
        return ordered_unscaled(word);
    }
    if word & 0x3fe0_0c00 == 0x3860_0800 || word & 0x3fa0_0c00 == 0x38a0_0800 {
        return register_offset(word);
    }
    if word & 0x7fc0_0000 == 0x2800_0000 || word & 0x7fc0_0000 == 0x2840_0000 {
        // LDNP/STNP (general registers): bit 26 clear, mode 00. The
        // transfer is that of LDP/STP with a signed offset (mode 10).
        let as_offset = word | (1 << 24);
        let lifted = pair_memory(as_offset, (word >> 5) & 31, word & 31);
        return (lifted.0 == LiftStatus::Exact).then_some(lifted);
    }
    if word & 0x3f00_0000 == 0x1800_0000 && word >> 30 != 3 {
        let lifted = literal_load(word, pc);
        return (lifted.0 == LiftStatus::Exact).then_some(lifted);
    }
    if word & 0x7fe0_e000 == 0x1ac0_4000 {
        return crc32(word);
    }
    if word & 0xffe0_fc00 == 0x9ac0_1400 {
        return gmi(word);
    }
    None
}

fn is_prefetch(word: u32) -> bool {
    word & 0xffc0_0000 == 0xf980_0000 // PRFM (immediate)
        || word & 0xffe0_0c00 == 0xf880_0000 // PRFUM
        || word & 0xffe0_0c00 == 0xf8a0_0800 && matches!((word >> 13) & 7, 2 | 3 | 6 | 7) // PRFM (register)
        || word & 0xff00_0000 == 0xd800_0000 // PRFM (literal)
}

/// LDAPUR, LDAPURS and STLUR (`size 011001 opc 0 imm9 00 Rn Rt`).
fn ordered_unscaled(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let size = word >> 30;
    let bits = 8u8 << size;
    let opc = (word >> 22) & 3;
    let base = (word >> 5) & 31;
    let rt = word & 31;
    let offset = super::signed_field((word >> 12) & 0x1ff, 9);
    let address = memory_address(base, offset);
    let effect = match opc {
        0 => Effect::Write {
            destination: Location::Memory {
                address,
                bits: bits.into(),
            },
            value: read(rt, bits, false),
            zero_extend_upper: false,
        },
        1 => load_register(address, bits, rt, bits.max(32), false),
        2 if size < 3 => load_register(address, bits, rt, 64, true),
        3 if size < 2 => load_register(address, bits, rt, 32, true),
        _ => return None,
    };
    Some((LiftStatus::Exact, vec![effect]))
}

/// LDR{B,H,SB,SH,SW} and LDR W/X with a register offset and any allowed
/// extend (UXTW, LSL, SXTW, SXTX).
fn register_offset(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let size = word >> 30;
    let opc = (word >> 22) & 3;
    let memory_bits = 8u8 << size;
    let (target_bits, signed) = match (size, opc) {
        (_, 1) => (memory_bits.max(32), false),
        (0 | 1, 2) | (2, 2) => (64, true),
        (0 | 1, 3) => (32, true),
        _ => return None,
    };
    let lifted = register_offset_load(word, memory_bits, target_bits, signed, true);
    (lifted.0 == LiftStatus::Exact).then_some(lifted)
}

/// CRC32{B,H,W,X} and CRC32C{B,H,W,X}.
fn crc32(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let size = (word >> 10) & 3;
    let wide = word >> 31 == 1;
    if wide != (size == 3) {
        return None;
    }
    let data_bits = 8u8 << size;
    let op = Aarch64IntrinsicOp::Crc32 {
        castagnoli: word & (1 << 12) != 0,
        data_bits,
    };
    let (rd, rn, rm) = (word & 31, (word >> 5) & 31, (word >> 16) & 31);
    // The data operand is the low `data_bits` of Wm or Xm.
    let value = Value::Aarch64Intrinsic {
        op,
        operands: vec![
            read(rn, 32, false),
            read(rm, if wide { 64 } else { 32 }, false),
        ],
    };
    Some((
        LiftStatus::Exact,
        vec![super::write(rd, 32, false, value).unwrap_or(Effect::Nop)],
    ))
}

/// GMI Xd, Xn|SP, Xm: Xm with the bit of the allocation tag in Xn<59:56>
/// set (FEAT_MTE).
fn gmi(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let (rd, rn, rm) = (word & 31, (word >> 5) & 31, (word >> 16) & 31);
    let tag = binary(
        BinaryOp::And,
        binary(
            BinaryOp::ShiftRight,
            read(rn, 64, true),
            constant(56, 64),
            64,
        ),
        constant(15, 64),
        64,
    );
    let bit = binary(BinaryOp::ShiftLeft, constant(1, 64), tag, 64);
    let value = binary(BinaryOp::Or, read(rm, 64, false), bit, 64);
    Some((
        LiftStatus::Exact,
        vec![super::write(rd, 64, false, value).unwrap_or(Effect::Nop)],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lifted(word: u32) -> Vec<Effect> {
        let (status, effects) = lift(word, 0x1000).expect("lifted");
        assert_eq!(status, LiftStatus::Exact);
        effects
    }

    #[test]
    fn gaps_are_lifted_with_their_plain_transfers() {
        // ldapur x8, [x19, #0xf0]
        let effects = lifted(0xd94f_0268);
        let Effect::Write {
            destination: Location::Register { slice },
            value: Value::Read { location },
            ..
        } = &effects[0]
        else {
            panic!("{effects:?}");
        };
        assert_eq!(&*slice.root, "x8");
        assert!(matches!(
            location.as_ref(),
            Location::Memory { bits: 64, .. }
        ));
        // stlur w8, [x0, #0x8]; stlurb w8, [x0, #2]
        for word in [0x9900_8008_u32, 0x1900_2008] {
            assert!(matches!(
                lifted(word)[0],
                Effect::Write {
                    destination: Location::Memory { .. },
                    ..
                }
            ));
        }
        // ldrsb x4, [x2, x3]; ldrsb x11, [x8, w2, uxtw]; ldrsh x12, [x4, x7]
        for word in [0x38a3_6844_u32, 0x38a2_490b, 0x78a7_688c] {
            assert!(matches!(lifted(word)[0], Effect::Write { .. }), "{word:#x}");
        }
        // ldnp x8, x9, [x1]; stnp x8, x9, [x3]
        assert_eq!(lifted(0xa840_2428).len(), 2);
        assert!(matches!(lifted(0xa800_2468)[0], Effect::StorePair { .. }));
        // prfm pldl1keep, [x0]
        assert_eq!(lifted(0xf980_0000), [Effect::Nop]);
        // ldr w27, literal
        assert!(matches!(lifted(0x1800_065b)[0], Effect::Write { .. }));
        // crc32cx w9, w9, x8; crc32b w9, w9, w10
        for word in [0x9ac8_5d29_u32, 0x1aca_4129] {
            assert!(matches!(
                &lifted(word)[0],
                Effect::Write {
                    value: Value::Aarch64Intrinsic { .. },
                    ..
                }
            ));
        }
        // gmi x2, x19, x8
        assert!(matches!(lifted(0x9ac8_1662)[0], Effect::Write { .. }));
        // An unallocated CRC32 size/sf pair, and an ordinary ADD, are not here.
        assert!(lift(0x1ac8_4d29, 0).is_none());
        assert!(lift(0x8b02_0020, 0).is_none());
    }
}
