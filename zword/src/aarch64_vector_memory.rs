//! Single-register A64 SIMD and FP memory transfers.
//! Effects describe successful transfers and their precise address writeback.

use super::{
    Effect, EffectiveAddress, LiftStatus, Location, RegisterSlice, Value, literal_address,
    memory_address, memory_writeback, register_offset_address, signed_field, unsupported,
};

pub(super) fn lift(word: u32, pc: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    if word & 0x3f00_0000 == 0x1c00_0000 {
        return Some(literal_load(word, pc));
    }
    if word & 0x3e00_0000 == 0x2c00_0000 || word & 0xbe00_0000 == 0x0c00_0000 {
        return Some(unsupported(
            "AArch64 vector pair or structure transfer is not modeled",
        ));
    }
    let unsigned = word & 0x3f00_0000 == 0x3d00_0000;
    let signed = word & 0x3f20_0000 == 0x3c00_0000;
    let register_offset = word & 0x3f20_0c00 == 0x3c20_0800;
    if !unsigned && !signed && !register_offset {
        return None;
    }

    let size = word >> 30;
    let opcode = (word >> 22) & 3;
    let scale = match (opcode >> 1, size) {
        (0, size) => size,
        (1, 0) => 4,
        _ => return Some(unsupported("reserved AArch64 vector memory width")),
    };
    let bits = 8 << scale;
    let load = opcode & 1 != 0;
    let target = word & 31;
    let base = (word >> 5) & 31;
    if unsigned {
        let offset = i64::from((word >> 10) & 0xfff) << scale;
        return Some((
            LiftStatus::Exact,
            vec![transfer(load, target, bits, memory_address(base, offset))],
        ));
    }
    if register_offset {
        let address = match register_offset_address(word, bits, true) {
            Ok(address) => address,
            Err(reason) => return Some(unsupported(reason)),
        };
        return Some((
            LiftStatus::Exact,
            vec![transfer(load, target, bits, address)],
        ));
    }

    let offset = signed_field((word >> 12) & 0x1ff, 9);
    let mode = (word >> 10) & 3;
    let displacement = match mode {
        0 | 3 => offset, // Unscaled or pre-index.
        1 => 0,          // Post-index accesses the old base.
        _ => {
            return Some(unsupported(
                "unmodeled AArch64 vector immediate addressing mode",
            ));
        }
    };
    let mut effects = vec![transfer(
        load,
        target,
        bits,
        memory_address(base, displacement),
    )];
    if mode != 0 {
        // The vector target and general-purpose base cannot alias.
        effects.push(memory_writeback(base, offset));
    }
    Some((LiftStatus::Exact, effects))
}

fn literal_load(word: u32, pc: u64) -> (LiftStatus, Vec<Effect>) {
    let bits = match word >> 30 {
        0 => 32,
        1 => 64,
        2 => 128,
        _ => return unsupported("reserved AArch64 vector literal load width"),
    };
    let address = literal_address(word, pc);
    (
        LiftStatus::Exact,
        vec![transfer(true, word & 31, bits, address)],
    )
}

pub(super) fn transfer(load: bool, target: u32, bits: u8, address: EffectiveAddress) -> Effect {
    let vector = Location::Register {
        slice: RegisterSlice {
            root: format!("v{target}").into(),
            low_bit: 0,
            bits: if load { 128 } else { bits },
        },
    };
    let memory = Location::Memory {
        address,
        bits: bits.into(),
    };
    let (destination, source) = if load {
        (vector, memory)
    } else {
        (memory, vector)
    };
    let mut value = Value::Read {
        location: Box::new(source),
    };
    if load && bits != 128 {
        value = Value::Extend {
            value: Box::new(value),
            bits: 128,
            signed: false,
        };
    }
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locations(effect: &Effect, bits: u16, load: bool) -> (&RegisterSlice, &EffectiveAddress) {
        let Effect::Write {
            destination,
            value,
            zero_extend_upper: false,
        } = effect
        else {
            panic!("expected a vector or memory write: {effect:?}");
        };
        let value = if load && bits < 128 {
            let Value::Extend {
                value,
                bits: 128,
                signed: false,
            } = value
            else {
                panic!("narrow load must clear the upper vector lanes: {effect:?}");
            };
            value.as_ref()
        } else {
            value
        };
        let Value::Read { location } = value else {
            panic!("expected a read: {effect:?}")
        };
        let (register, memory) = if load {
            (destination, location.as_ref())
        } else {
            (location.as_ref(), destination)
        };
        let Location::Register { slice } = register else {
            panic!("expected a vector register")
        };
        let Location::Memory {
            address,
            bits: memory_bits,
        } = memory
        else {
            panic!("expected memory")
        };
        assert_eq!(*memory_bits, bits);
        assert_eq!(slice.bits, if load { 128 } else { bits as u8 });
        assert_eq!(slice.low_bit, 0);
        (slice, address)
    }

    #[test]
    fn vector_immediate_transfers_respect_width_and_use_old_base() {
        // clang --target=aarch64-none-elf, decoded independently by LLVM.
        for (word, target, bits, load, base, displacement, writeback) in [
            (0x3dc0_0820, "v0", 128, true, "x1", 32, None),
            (0x3d80_07e1, "v1", 128, false, "sp", 16, None),
            (0xfd40_0462, "v2", 64, true, "x3", 8, None),
            (0xfd00_0883, "v3", 64, false, "x4", 16, None),
            (0xbd40_04a4, "v4", 32, true, "x5", 4, None),
            (0xbd00_08c5, "v5", 32, false, "x6", 8, None),
            (0x7d40_04e6, "v6", 16, true, "x7", 2, None),
            (0x7d00_0907, "v7", 16, false, "x8", 4, None),
            (0x3d40_0528, "v8", 8, true, "x9", 1, None),
            (0x3d00_0949, "v9", 8, false, "x10", 2, None),
            (0x3cdf_016a, "v10", 128, true, "x11", -16, None),
            (0xfc1f_818b, "v11", 64, false, "x12", -8, None),
            (0x3cde_0d8c, "v12", 128, true, "x12", -32, Some(-32)),
            (0xbc00_47ed, "v13", 32, false, "sp", 0, Some(4)),
        ] {
            let (status, effects) = lift(word, 0).unwrap();
            assert_eq!(status, LiftStatus::Exact, "{word:08x}");
            let (slice, address) = locations(&effects[0], bits, load);
            assert_eq!(
                (slice.root.as_str(), address.displacement),
                (target, displacement)
            );
            assert_eq!(address.base.as_ref().unwrap().root, base);
            if let Some(offset) = writeback {
                assert!(matches!(&effects[1], Effect::Write {
                    destination: Location::Register { slice },
                    value: Value::Address { address, bits: 64 },
                    zero_extend_upper: false,
                } if slice.root == base && address.base.as_ref().unwrap().root == base
                    && address.displacement == offset));
            }
            assert_eq!(effects.len(), 1 + usize::from(writeback.is_some()));
        }
    }

    #[test]
    fn vector_literal_and_register_offsets_preserve_exact_addressing() {
        for (pc, word, bits) in [
            (0x10048, 0x1cff_fdd1, 32),
            (0x1004c, 0x5cff_fdb2, 64),
            (0x10050, 0x9cff_fd93, 128),
        ] {
            let (status, effects) = lift(word, pc).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let (_, address) = locations(&effects[0], bits, true);
            assert_eq!(address.absolute, Some(0x10000));
        }
        for (word, bits, load, index, scale, signed) in [
            (0x3cf0_59ee, 128, true, Some(("x16", 32)), 16, false),
            (0xfc31_fa0f, 64, false, Some(("x17", 64)), 8, false),
            (0xbc72_da30, 32, true, Some(("x18", 32)), 4, true),
            (0x3cff_681f, 128, true, None, 1, false),
        ] {
            let (status, effects) = lift(word, 0).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let (_, address) = locations(&effects[0], bits, load);
            assert_eq!(
                address
                    .index
                    .as_ref()
                    .map(|slice| (slice.root.as_str(), slice.bits)),
                index
            );
            assert_eq!(address.scale, scale);
            assert_eq!(address.index_signed, signed);
            if signed {
                let w18 = 0xffff_fffe_u32;
                let index = if address.index_signed {
                    i64::from(w18 as i32)
                } else {
                    i64::from(w18)
                };
                let effective = 0x1000_u64.wrapping_add_signed(index * i64::from(address.scale));
                assert_eq!(effective, 0xff8);
            }
        }
        for word in [
            0x3cf0_19ee,
            0xad40_0400,
            0x4c40_7000,
            0xdc00_0000,
            0x7dc0_0000,
        ] {
            assert_eq!(lift(word, 0).unwrap().0, LiftStatus::Opaque, "{word:08x}");
        }
        assert!(lift(0xf940_0000, 0).is_none()); // Integer LDR is dispatched separately.
    }
}
