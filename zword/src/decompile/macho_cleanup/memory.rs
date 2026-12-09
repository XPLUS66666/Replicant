//! Immediate-offset scalar integer loads and stores used by cleanup traces.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction {
    Load { signed: bool, register_bits: u8 },
    Store,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Access {
    pub width_bytes: u8,
    /// The base field names SP at encoding 31.
    pub base: usize,
    /// The transfer field names the zero register at encoding 31.
    pub transfer: usize,
    /// Effective address displacement from the original base.
    pub offset: i64,
    /// Base update displacement from the original base, if written back.
    pub writeback: Option<i64>,
    pub direction: Direction,
}

pub(super) fn decode(word: u32) -> Option<Access> {
    let width_bytes: u8 = 1 << (word >> 30);
    let (offset, writeback) = if word & 0x3f00_0000 == 0x3900_0000 {
        // imm12 is unsigned and scaled by the size of the memory access.
        let immediate = i64::from((word >> 10) & 0xfff);
        (immediate * i64::from(width_bytes), None)
    } else if word & 0x3f20_0000 == 0x3800_0000 {
        // Bits 20:12 form a signed byte displacement. Bit 21 is clear,
        // excluding register-offset, atomic, and authenticated forms.
        let displacement = i64::from(((word << 11) as i32) >> 23);
        match (word >> 10) & 3 {
            0 => (displacement, None),
            1 => (0, Some(displacement)),
            3 => (displacement, Some(displacement)),
            _ => return None, // Unprivileged transfer.
        }
    } else {
        return None;
    };

    let direction = match (word >> 22) & 3 {
        0 => Direction::Store,
        1 => Direction::Load {
            signed: false,
            register_bits: (width_bytes * 8).max(32),
        },
        2 if width_bytes < 8 => Direction::Load {
            signed: true,
            register_bits: 64,
        },
        3 if width_bytes < 4 => Direction::Load {
            signed: true,
            register_bits: 32,
        },
        _ => return None, // Prefetch or unallocated.
    };
    let base = ((word >> 5) & 31) as usize;
    let transfer = (word & 31) as usize;
    if writeback.is_some() && base == transfer && base != 31 {
        // A writeback overlap with a general register is constrained
        // unpredictable for both loads and stores.
        return None;
    }
    Some(Access {
        width_bytes,
        base,
        transfer,
        offset,
        writeback,
        direction,
    })
}

#[cfg(test)]
mod tests {
    use super::{Access, Direction, decode};

    #[test]
    fn llvm_scalar_offsets_scale_and_sign_extend() {
        let x = Direction::Load {
            signed: false,
            register_bits: 64,
        };
        let w = Direction::Load {
            signed: false,
            register_bits: 32,
        };
        let signed_x = Direction::Load {
            signed: true,
            register_bits: 64,
        };
        let signed_w = Direction::Load {
            signed: true,
            register_bits: 32,
        };
        // llvm-mc -triple=aarch64 -show-encoding.
        for (word, width_bytes, base, transfer, offset, direction) in [
            (0xf97f_fc20, 8, 1, 0, 32_760, x),        // LDR X0, [X1, #32760]
            (0xb940_07e9, 4, 31, 9, 4, w),            // LDR W9, [SP, #4]
            (0x79df_fe89, 2, 20, 9, 4094, signed_w),  // LDRSH W9, [X20, #4094]
            (0x39bf_ff34, 1, 25, 20, 4095, signed_x), // LDRSB X20, [X25, #4095]
            (0x39c0_4689, 1, 20, 9, 17, signed_w),    // LDRSB W9, [X20, #17]
            (0x38df_33aa, 1, 29, 10, -13, signed_w),  // LDURSB W10, [X29, #-13]
            (0xf850_03e2, 8, 31, 2, -256, x),         // LDUR X2, [SP, #-256]
            (0xb88f_f0c5, 4, 6, 5, 255, signed_x),    // LDURSW X5, [X6, #255]
            (0x7800_90ed, 2, 7, 13, 9, Direction::Store), // STURH W13, [X7, #9]
        ] {
            assert_eq!(
                decode(word),
                Some(Access {
                    width_bytes,
                    base,
                    transfer,
                    offset,
                    writeback: None,
                    direction,
                }),
                "{word:#010x}"
            );
        }
    }

    #[test]
    fn llvm_pre_and_post_index_distinguish_sp_and_zero() {
        let pre = decode(0xf840_8fff).unwrap(); // LDR XZR, [SP, #8]!
        assert_eq!(pre.base, 31);
        assert_eq!(pre.transfer, 31);
        assert_eq!((pre.offset, pre.writeback), (8, Some(8)));

        let post = decode(0x3880_1420).unwrap(); // LDRSB X0, [X1], #1
        assert_eq!((post.offset, post.writeback), (0, Some(1)));

        let store_pre = decode(0xb81f_cfff).unwrap(); // STR WZR, [SP, #-4]!
        assert_eq!(store_pre.direction, Direction::Store);
        assert_eq!((store_pre.offset, store_pre.writeback), (-4, Some(-4)));

        let store_post = decode(0x3800_153f).unwrap(); // STRB WZR, [X9], #1
        assert_eq!(store_post.direction, Direction::Store);
        assert_eq!((store_post.offset, store_post.writeback), (0, Some(1)));
    }

    #[test]
    fn rejects_other_forms_and_unpredictable_writeback() {
        for word in [
            0x38c1_0841, // LDTRSB W1, [X2, #16]
            0x38e2_6820, // LDRSB W0, [X1, X2]
            0x5800_0020, // LDR X0, [PC, #4]
            0x3dc0_0441, // LDR Q1, [X2, #16]
            0xfc40_4020, // LDUR D0, [X1, #4]
            0xf980_1420, // PRFM PLDL1KEEP, [X1, #40]
            0xf890_0040, // PRFUM PLDL1KEEP, [X2, #-256]
            0xf820_1c20, // LDRAA X0, [X1, #8]!
            0xf822_0083, // LDADD X2, X3, [X4]
            0xb9c0_0020, // Unallocated signed word load to W.
            0xf9c0_0020, // Unallocated signed doubleword load to W.
            0xf840_8c21, // LDR X1, [X1, #8]! aliases the writeback base.
            0xb800_4400, // STR W0, [X0], #4 aliases the writeback base.
        ] {
            assert_eq!(decode(word), None, "{word:#010x}");
        }
    }
}
