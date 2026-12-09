//! Register-tested direct AArch64 branches used by cleanup traces.

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Condition {
    Zero { register_bits: u8, nonzero: bool },
    Bit { bit: u8, set: bool },
}

impl Condition {
    pub(super) fn evaluate(self, value: u64) -> bool {
        match self {
            Self::Zero {
                register_bits,
                nonzero,
            } => {
                let is_nonzero = if register_bits == 32 {
                    value as u32 != 0
                } else {
                    value != 0
                };
                is_nonzero == nonzero
            }
            Self::Bit { bit, set } => (value & (1u64 << bit) != 0) == set,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Branch {
    /// Register 31 names ZR.
    pub register: usize,
    /// Signed byte displacement from this instruction's address.
    pub displacement: i64,
    pub condition: Condition,
}

pub(super) fn decode(word: u32) -> Option<Branch> {
    let inverted = word & (1 << 24) != 0;
    let (displacement, condition) = match word & 0x7e00_0000 {
        0x3400_0000 => {
            // Sign-extend the 19-bit immediate at bits 23:5.
            let immediate = ((word << 8) as i32) >> 13;
            let register_bits = if word & (1 << 31) != 0 { 64 } else { 32 };
            (
                i64::from(immediate) * 4,
                Condition::Zero {
                    register_bits,
                    nonzero: inverted,
                },
            )
        }
        0x3600_0000 => {
            // Sign-extend the 14-bit immediate at bits 18:5.
            let immediate = ((word << 13) as i32) >> 18;
            let bit = (((word >> 31) << 5) | ((word >> 19) & 31)) as u8;
            (
                i64::from(immediate) * 4,
                Condition::Bit { bit, set: inverted },
            )
        }
        _ => return None,
    };
    Some(Branch {
        register: (word & 31) as usize,
        displacement,
        condition,
    })
}

#[cfg(test)]
mod tests {
    use super::{Branch, Condition, decode};

    #[test]
    fn llvm_compare_and_branch_encodings() {
        // Words from llvm-mc -triple=aarch64 -show-encoding.
        for (word, register, displacement, register_bits, nonzero) in [
            (0x3400_0068, 8, 12, 32, false),          // CBZ W8, #12
            (0xb5ff_fff8, 24, -4, 64, true),          // CBNZ X24, #-4
            (0x357f_ffe0, 0, 1_048_572, 32, true),    // CBNZ W0, #1048572
            (0xb480_001f, 31, -1_048_576, 64, false), // CBZ XZR, #-1048576
        ] {
            assert_eq!(
                decode(word),
                Some(Branch {
                    register,
                    displacement,
                    condition: Condition::Zero {
                        register_bits,
                        nonzero
                    },
                }),
                "{word:#010x}"
            );
        }
    }

    #[test]
    fn llvm_test_bit_and_branch_encodings() {
        for (word, register, displacement, bit, set) in [
            (0x3638_00a8, 8, 20, 7, false),       // TBZ W8, #7, #20
            (0xb7ff_ffe9, 9, -4, 63, true),       // TBNZ X9, #63, #-4
            (0xb603_ffe2, 2, 32_764, 32, false),  // TBZ X2, #32, #32764
            (0x37fc_001f, 31, -32_768, 31, true), // TBNZ WZR, #31, #-32768
        ] {
            assert_eq!(
                decode(word),
                Some(Branch {
                    register,
                    displacement,
                    condition: Condition::Bit { bit, set },
                }),
                "{word:#010x}"
            );
        }
    }

    #[test]
    fn compare_width_and_bit_index_control_direction() {
        let is_zero_w = decode(0x3400_0068).unwrap().condition;
        let is_nonzero_x = decode(0xb5ff_fff8).unwrap().condition;
        assert!(is_zero_w.evaluate(1 << 32));
        assert!(!is_zero_w.evaluate(1 << 31));
        assert!(is_nonzero_x.evaluate(1 << 32));
        assert!(!is_nonzero_x.evaluate(0));

        let bit_seven_clear = decode(0x3638_00a8).unwrap().condition;
        let bit_sixty_three_set = decode(0xb7ff_ffe9).unwrap().condition;
        assert!(bit_seven_clear.evaluate(1 << 63));
        assert!(!bit_seven_clear.evaluate(1 << 7));
        assert!(bit_sixty_three_set.evaluate(1 << 63));
        assert!(!bit_sixty_three_set.evaluate(1 << 31));

        assert!(decode(0xb480_001f).unwrap().condition.evaluate(0)); // CBZ XZR
        assert!(!decode(0x37fc_001f).unwrap().condition.evaluate(0)); // TBNZ WZR
    }

    #[test]
    fn rejects_other_control_flow_and_memory_instructions() {
        for word in [
            0x1400_0001, // B
            0x9400_0001, // BL
            0x5400_0020, // B.EQ
            0xd61f_0000, // BR X0
            0xd65f_03c0, // RET
            0xf940_1fe0, // LDR X0, [SP, #56]
        ] {
            assert_eq!(decode(word), None, "{word:#010x}");
        }
    }
}
