//! A64 LD1 and ST1 transfers of one to four whole vector arrangements.
//! Lane order is explicit. Effects describe successful memory operations.

use super::{
    Effect, LiftStatus, Location, RegisterSlice, Value, memory_address, memory_writeback, register,
    write,
};

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    // Q and L vary in both classes. The no-offset class has a fixed zero
    // Rm field; the post-index class uses Rm=31 for its immediate form.
    let post_index = match word {
        _ if word & 0xbfbf_0000 == 0x0c00_0000 => false,
        _ if word & 0xbfa0_0000 == 0x0c80_0000 => true,
        _ => return None,
    };
    let count = match (word >> 12) & 15 {
        0b0111 => 1,
        0b1010 => 2,
        0b0110 => 3,
        0b0010 => 4,
        // Interleaved structures and single-lane or replicate forms
        // are separate operations.
        _ => return None,
    };

    let register_bits = 64_u16 << ((word >> 30) & 1);
    let lane_bits = 8_u16 << ((word >> 10) & 3);
    let bytes_per_register = i64::from(register_bits / 8);
    let base = (word >> 5) & 31;
    let first = word & 31;
    let load = word & (1 << 22) != 0;
    let vectors = (0..count).map(|index| (index, (first + index) % 32));
    let mut effects = Vec::with_capacity(if load { count as usize + 1 } else { 2 });
    if load {
        for (index, vector) in vectors {
            let address = memory_address(base, i64::from(index) * bytes_per_register);
            let mut value = Value::ReadMemoryLanes {
                address,
                bits: register_bits,
                lane_bits,
            };
            if register_bits == 64 {
                value = Value::Extend {
                    value: Box::new(value),
                    bits: 128,
                    signed: false,
                };
            }
            effects.push(Effect::Write {
                destination: vector_location(vector, 128),
                value,
                zero_extend_upper: false,
            });
        }
    } else {
        effects.push(Effect::StoreMemoryLanes {
            address: memory_address(base, 0),
            register_bits,
            lane_bits,
            values: vectors
                .map(|(_, vector)| Value::Read {
                    location: Box::new(vector_location(vector, register_bits as u8)),
                })
                .collect(),
        });
    }
    if post_index {
        let offset = (word >> 16) & 31;
        if offset == 31 {
            effects.push(memory_writeback(
                base,
                i64::from(count) * bytes_per_register,
            ));
        } else {
            let Some(Location::Register { slice }) = register(offset, 64, false) else {
                unreachable!("register post-index excludes Rm=31");
            };
            let mut address = memory_address(base, 0);
            address.index = Some(slice);
            effects.push(
                write(base, 64, true, Value::Address { address, bits: 64 })
                    .expect("memory base is writable"),
            );
        }
    }
    Some((LiftStatus::Exact, effects))
}

fn vector_location(vector: u32, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: format!("v{vector}").into(),
            low_bit: 0,
            bits,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_vector_ld1_preserves_lane_order_and_clears_upper_halves() {
        // These words were assembled by clang and checked with LLVM objdump.
        for (word, roots, bits, lane_bits, base) in [
            (0x4c40_7020, &["v0"][..], 128, 8, "x1"),
            (0x4cdf_a8c4, &["v4", "v5"], 128, 32, "x6"),
            (0x0cdf_63ff, &["v31", "v0", "v1"], 64, 8, "sp"),
            (0x4ccf_2dca, &["v10", "v11", "v12", "v13"], 128, 64, "x14"),
        ] {
            let (status, effects) = lift(word).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            assert_eq!(
                effects.len(),
                roots.len() + usize::from(word & (1 << 23) != 0)
            );
            for (index, root) in roots.iter().enumerate() {
                let Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                } = &effects[index]
                else {
                    panic!("expected full vector destination");
                };
                assert_eq!(
                    (slice.root.as_str(), slice.low_bit, slice.bits),
                    (*root, 0, 128)
                );
                let value = if bits == 64 {
                    let Value::Extend {
                        value,
                        bits: 128,
                        signed: false,
                    } = value
                    else {
                        panic!("64-bit load must clear the upper half");
                    };
                    value.as_ref()
                } else {
                    value
                };
                assert!(
                    matches!(value, Value::ReadMemoryLanes { address, bits: width, lane_bits: lane }
                    if *width == bits && *lane == lane_bits
                        && address.base.as_ref().unwrap().root == base && address.index.is_none()
                        && address.displacement == index as i64 * i64::from(bits / 8))
                );
            }
        }
    }

    #[test]
    fn whole_vector_st1_commits_one_memory_state_and_uses_pre_state_writeback() {
        for (word, roots, bits, lane_bits, base) in [
            (0x4c00_77e2, &["v2"][..], 128, 16, "sp"),
            (0x0c9f_ad27, &["v7", "v8"], 64, 64, "x9"),
            (0x0c85_28be, &["v30", "v31", "v0", "v1"], 64, 32, "x5"),
            (0x4c9f_6270, &["v16", "v17", "v18"], 128, 8, "x19"),
        ] {
            let (status, effects) = lift(word).unwrap();
            assert_eq!(status, LiftStatus::Exact);
            let Effect::StoreMemoryLanes {
                address,
                register_bits,
                lane_bits: lane,
                values,
            } = &effects[0]
            else {
                panic!("expected one combined memory effect");
            };
            assert_eq!((*register_bits, *lane), (bits, lane_bits));
            assert_eq!(address.base.as_ref().unwrap().root, base);
            assert_eq!(address.displacement, 0);
            assert!(address.index.is_none());
            assert_eq!(values.len(), roots.len());
            for (value, root) in values.iter().zip(roots) {
                assert!(matches!(value, Value::Read { location } if matches!(
                    location.as_ref(), Location::Register { slice }
                    if slice.root == *root && slice.low_bit == 0 && u16::from(slice.bits) == bits
                )));
            }
            if word & (1 << 23) == 0 {
                assert_eq!(effects.len(), 1);
                continue;
            }
            assert_eq!(effects.len(), 2);
            let Effect::Write {
                destination: Location::Register { slice },
                value: Value::Address { address, bits: 64 },
                zero_extend_upper: false,
            } = &effects[1]
            else {
                panic!("expected post-index base update");
            };
            assert_eq!(slice.root, base);
            assert_eq!(address.base.as_ref().unwrap().root, base);
            if base == "x5" {
                assert_eq!(address.index.as_ref().unwrap().root, "x5");
                assert_eq!(address.displacement, 0);
            } else {
                assert!(address.index.is_none());
                assert_eq!(
                    address.displacement,
                    roots.len() as i64 * i64::from(bits / 8)
                );
            }
        }
    }

    #[test]
    fn interleaved_single_lane_replicate_and_reserved_forms_are_excluded() {
        for word in [
            0x0d40_5814,
            0x4d40_c415,
            0x4c40_8016,
            0x4c00_4818,
            0x4c41_7020,
        ] {
            assert!(lift(word).is_none(), "{word:08x}");
        }
    }
}
