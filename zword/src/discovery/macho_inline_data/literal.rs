//! Fixed-size AArch64 vector reads from a statically materialized address.

pub(super) const MAX_WINDOW_WORDS: usize = 12;
const OFFSET_SCALE: u64 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LiteralRead {
    pub address: u64,
    pub bytes: u8,
    pub load_offset: u8,
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    i64::from(((value << shift) as i32) >> shift)
}

fn materialize(word: u32, pc: u64) -> Option<(u64, u32)> {
    if word & 0x1f00_0000 != 0x1000_0000 || word & 31 == 31 {
        return None;
    }
    let imm = ((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3);
    let offset = sign_extend(imm, 21);
    let address = if word >> 31 == 0 {
        pc.checked_add_signed(offset)?
    } else {
        (pc & !0xfff).checked_add_signed(offset * 4096)?
    };
    Some((address, word & 31))
}

struct VectorRead {
    base: u32,
    offset: u64,
    bytes: u8,
}

fn vector_read(word: u32) -> Option<VectorRead> {
    let base = (word >> 5) & 31;
    if word & 0xffc0_0000 == 0x3dc0_0000 {
        return Some(VectorRead {
            base,
            offset: u64::from((word >> 10) & 0xfff) * 16,
            bytes: 16,
        });
    }
    // LD1 (multiple structures), base register or immediate post-index.
    // The post-index form accesses the old base before updating it.
    if word & 0xbfff_0000 != 0x0c40_0000 && word & 0xbfff_0000 != 0x0cdf_0000 {
        return None;
    }
    let registers = match (word >> 12) & 15 {
        0b0111 => 1,
        0b1010 => 2,
        0b0110 => 3,
        0b0010 => 4,
        _ => return None,
    };
    let vector_bytes = if word & (1 << 30) == 0 { 8 } else { 16 };
    Some(VectorRead {
        base,
        offset: 0,
        bytes: registers * vector_bytes,
    })
}

fn leaves_base_unchanged(word: u32, base: u32) -> bool {
    // ADD/SUB immediate, including the flag-setting forms.
    if word & 0x1f80_0000 == 0x1100_0000 {
        return word & 31 != base;
    }
    matches!(
        word & 0xffc0_0000,
        0xb900_0000 | 0xfd40_0000 // STR W or LDR D, without writeback
    ) || matches!(
        word & 0xbff8_fc00,
        0x0f00_e400 | 0x2f00_e400 // MOVI byte or doubleword vector
    ) || word & 0xbfff_fc00 == 0x2e20_0800 // REV32 byte vector
        || word == 0xd503_201f // NOP
}

fn witness(address: u64, bytes: u8, load_offset: u8) -> Option<LiteralRead> {
    address.checked_add(u64::from(bytes))?;
    Some(LiteralRead {
        address,
        bytes,
        load_offset,
    })
}

pub(super) fn literal_read(words: &[u32], pc: u64) -> Option<LiteralRead> {
    if !pc.is_multiple_of(OFFSET_SCALE) {
        return None;
    }
    let (&first, rest) = words.split_first()?;
    if first & 0xff00_0000 == 0x9c00_0000 {
        // LDR Qt, PC +/- imm19*4.
        let offset = sign_extend((first >> 5) & 0x7ffff, 19) * 4;
        return witness(pc.checked_add_signed(offset)?, 16, 0);
    }
    let (mut address, mut base) = materialize(first, pc)?;
    let skip = match rest {
        [test, 0xd65f_03c0, ..] if test & 0x7eff_ffe0 == 0x3400_0040 => 2,
        _ => 0,
    };
    // A CBZ/CBNZ +8 immediately after materialization can skip one RET.
    // Only the taken arm reaches the following instructions in this case.
    for (index, &word) in rest
        .iter()
        .take(MAX_WINDOW_WORDS - 1)
        .enumerate()
        .skip(skip)
    {
        if let Some(read) = vector_read(word) {
            if read.base == base {
                let at = address.checked_add(read.offset)?;
                return witness(at, read.bytes, ((index + 1) * 4) as u8);
            }
        } else if word & 0xff80_0000 == 0x9100_0000 && (word >> 5) & 31 == base {
            let destination = word & 31;
            if destination == 31 {
                return None;
            }
            let mut offset = u64::from((word >> 10) & 0xfff);
            if word & (1 << 22) != 0 {
                offset <<= 12;
            }
            address = address.checked_add(offset)?;
            base = destination;
        } else if !leaves_base_unchanged(word, base) {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{LiteralRead, literal_read};

    #[test]
    fn reads_all_vectors_in_ld1_and_reports_the_consumer() {
        assert_eq!(
            literal_read(&[0x9000_0007, 0x9136_00e7, 0x4c40_68f0], 0x119db4),
            Some(LiteralRead {
                address: 0x119d80,
                bytes: 48,
                load_offset: 8,
            })
        );
        assert_eq!(
            literal_read(
                &[0x9000_0007, 0x910d_00e7, 0xd102_03ff, 0x4c40_28f0],
                0x11a384
            ),
            Some(LiteralRead {
                address: 0x11a340,
                bytes: 64,
                load_offset: 12,
            })
        );
    }

    #[test]
    fn reads_post_index_at_the_old_base() {
        assert_eq!(
            literal_read(
                &[
                    0x9000_0003,
                    0xb500_0041,
                    0xd65f_03c0,
                    0x9100_8063,
                    0x4cdf_2840,
                    0x4cdf_2875
                ],
                0x12c064
            ),
            Some(LiteralRead {
                address: 0x12c020,
                bytes: 64,
                load_offset: 20,
            })
        );
    }

    #[test]
    fn verifies_the_skip_and_rejects_clobbers() {
        let mut sequence = [
            0x9000_0003,
            0xb500_0041,
            0xd65f_03c0,
            0x910c_0063,
            0x4cdf_2840,
            0x6e20_0800,
            0x3dc0_0075,
        ];
        assert!(literal_read(&sequence, 0x127404).is_some());
        sequence[1] = 0xb500_0061;
        assert!(literal_read(&sequence, 0x127404).is_none());
        sequence[1] = 0xb500_0041;
        sequence[5] = 0xaa00_03e3; // MOV X3, X0 clobbers the base.
        assert!(literal_read(&sequence, 0x127404).is_none());
        sequence[5] = 0x6e20_0800;
        sequence[6] ^= 1 << 22; // STR Q has the same address, but it is not a read.
        assert!(literal_read(&sequence, 0x127404).is_none());
    }

    #[test]
    fn handles_literal_signed_offset_and_rejects_overflow() {
        assert_eq!(
            literal_read(&[0x9cff_ffa0], 0x1000), // LDR Q0, PC-12
            Some(LiteralRead {
                address: 0xff4,
                bytes: 16,
                load_offset: 0,
            })
        );
        assert!(literal_read(&[0x9cff_ffa0], 0).is_none());
        assert!(literal_read(&[0x9c00_0000], u64::MAX - 3).is_none());
    }
}
