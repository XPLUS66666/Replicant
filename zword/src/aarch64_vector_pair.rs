//! Successful two-register A64 SIMD and FP memory transfers.

use super::{
    Effect, LiftStatus, Location, RegisterSlice, Value, aarch64_vector_memory::transfer,
    memory_address, memory_writeback, signed_field, unsupported,
};

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if word & 0x3e00_0000 != 0x2c00_0000 {
        return None;
    }

    let bits = match word >> 30 {
        0 => 32,
        1 => 64,
        2 => 128,
        _ => return Some(unsupported("reserved AArch64 vector pair width")),
    };
    let load = word & (1 << 22) != 0;
    let first = word & 31;
    let second = (word >> 10) & 31;
    if load && first == second {
        return Some(unsupported(
            "constrained unpredictable AArch64 vector pair load destination overlap",
        ));
    }

    let base = (word >> 5) & 31;
    let mode = (word >> 23) & 3;
    let stride = i64::from(bits / 8);
    let offset = signed_field((word >> 15) & 0x7f, 7) * stride;
    // Non-temporal and signed-offset forms leave the base unchanged.
    let displacement = if mode == 1 { 0 } else { offset };
    let address = memory_address(base, displacement);
    let mut effects = if load {
        vec![
            transfer(true, first, bits, address),
            transfer(
                true,
                second,
                bits,
                memory_address(base, displacement + stride),
            ),
        ]
    } else {
        vec![Effect::StorePair {
            address,
            element_bits: bits.into(),
            first: read_vector(first, bits),
            second: Box::new(read_vector(second, bits)),
        }]
    };
    if matches!(mode, 1 | 3) {
        // A vector transfer register cannot alias its general-purpose base.
        effects.push(memory_writeback(base, offset));
    }

    Some((LiftStatus::Exact, effects))
}

fn read_vector(number: u32, bits: u8) -> Value {
    Value::Read {
        location: Box::new(Location::Register {
            slice: RegisterSlice {
                root: format!("v{number}").into(),
                low_bit: 0,
                bits,
            },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_use_scaled_offsets_and_zero_extend_narrow_v_registers() {
        // LLVM MC fixtures: pre-index S with the same register number as its
        // base, post-index D through SP, signed-offset Q, and non-temporal Q.
        for (word, bits, first, second, base, offset, writeback) in [
            (0x2de0_7c00, 32, 0, 31, "x0", -256, Some(-256)),
            (0x6cdf_fffe, 64, 30, 31, "sp", 0, Some(504)),
            (0xad60_00ff, 128, 31, 0, "x7", -1024, None),
            (0xac5f_8821, 128, 1, 2, "x1", 1008, None),
        ] {
            let (status, effects) = lift(word).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert_eq!(effects.len(), 2 + usize::from(writeback.is_some()));
            for (effect, register, offset) in [
                (&effects[0], first, offset),
                (&effects[1], second, offset + i64::from(bits / 8)),
            ] {
                let Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                } = effect
                else {
                    panic!("expected full-width register write");
                };
                assert_eq!(slice.root, format!("v{register}"));
                assert_eq!((slice.low_bit, slice.bits), (0, 128));
                let value = if bits < 128 {
                    let Value::Extend {
                        value,
                        bits: 128,
                        signed: false,
                    } = value
                    else {
                        panic!("expected narrow load to clear the rest of the vector");
                    };
                    value.as_ref()
                } else {
                    value
                };
                let Value::Read { location } = value else {
                    panic!("expected pair memory read");
                };
                let Location::Memory {
                    address,
                    bits: actual,
                } = location.as_ref()
                else {
                    panic!("expected pair memory source");
                };
                assert_eq!(*actual, bits);
                assert_eq!(address.displacement, offset);
                assert_eq!(address.base.as_ref().unwrap().root, base);
            }
            if let Some(offset) = writeback {
                assert_writeback(&effects[2], base, offset);
            }
        }
    }

    #[test]
    fn stores_allow_duplicate_vector_sources_and_preserve_transfer_order() {
        for (word, bits, first, second, base, offset, writeback) in [
            (0x2da0_7fff, 32, 31, 31, "sp", -256, Some(-256)),
            (0x6ca0_1063, 64, 3, 4, "x3", 0, Some(-512)),
            (0xac1f_ffdf, 128, 31, 31, "x30", 1008, None),
        ] {
            let (status, effects) = lift(word).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert_eq!(effects.len(), 1 + usize::from(writeback.is_some()));
            let Effect::StorePair {
                address,
                element_bits,
                first: actual_first,
                second: actual_second,
            } = &effects[0]
            else {
                panic!("expected pair store");
            };
            assert_eq!(*element_bits, u16::from(bits));
            assert_eq!(actual_first, &read_vector(first, bits));
            assert_eq!(actual_second.as_ref(), &read_vector(second, bits));
            assert_eq!(address.displacement, offset);
            assert_eq!(address.base.as_ref().unwrap().root, base);
            if let Some(offset) = writeback {
                assert_writeback(&effects[1], base, offset);
            }
        }
    }

    #[test]
    fn rejects_reserved_width_and_overlapping_loads_without_matching_gpr_pairs() {
        for word in [0xede0_7c00, 0x2de0_0000, 0xac5f_8421] {
            assert_eq!(lift(word).unwrap().0, LiftStatus::Opaque, "{word:08x}");
        }
        assert!(lift(0xa940_0440).is_none());
    }

    fn assert_writeback(effect: &Effect, base: &str, offset: i64) {
        let Effect::Write {
            destination: Location::Register { slice },
            value: Value::Address { address, bits: 64 },
            zero_extend_upper: false,
        } = effect
        else {
            panic!("expected pair base writeback");
        };
        assert_eq!(slice.root, base);
        assert_eq!(address.displacement, offset);
        assert_eq!(address.base.as_ref().unwrap(), slice);
    }
}
