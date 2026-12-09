//! Static Cell SPU instruction decoding for a 256 KiB local store.
//!
//! See IBM, *SPU Instruction Set Architecture*, v1.2, January 2007,
//! instruction diagrams and Appendix A. Register numbers follow the decoded
//! fields, and addresses are SPU local-store offsets.

use iced_x86::FlowControl;

use crate::cell_decode::Decoded;

mod ir;
mod opcodes;

pub(crate) use ir::lift_record;

const LOCAL_WORD_MASK: u64 = 0x3fffc;
const LOCAL_QUAD_MASK: u64 = 0x3fff0;

#[derive(Clone, Copy)]
enum Operands {
    NoOperands,
    Rt,
    RaFalseRt,
    RtRa,
    RtRaRb,
    RaRbFalseRt,
    RtRaRbRc,
    Signed7,
    Unsigned7,
    Signed10,
    RaSigned10FalseRt,
    Signed16,
    Unsigned16,
    Unsigned18,
    ScaleFromFloat,
    ScaleToFloat,
    Displacement7,
    QuadDisplacement,
    QuadAbsolute,
    QuadRelative,
    BranchAbsolute,
    BranchRelative,
    BranchLinkAbsolute,
    BranchLinkRelative,
    BranchConditional,
    BranchRegister,
    BranchLinkRegister,
    BranchConditionalRegister,
    BranchEventLinkRegister,
    InterruptReturn,
    HintAbsolute,
    HintRelative,
    HintRegister,
    ReadChannel,
    WriteChannel,
    ReadSpecial,
    WriteSpecial,
    Stop,
    StopDependencies,
    Sync,
}

#[derive(Clone, Copy)]
struct Opcode {
    name: &'static str,
    operands: Operands,
    reserved: u32,
}

fn sign_extend(value: u32, bits: u32) -> i32 {
    let shift = u32::BITS - bits;
    ((value << shift) as i32) >> shift
}

#[derive(Clone, Copy)]
struct Fields(u32);

impl Fields {
    fn rt(self) -> u32 {
        self.0 & 127
    }

    fn ra(self) -> u32 {
        (self.0 >> 7) & 127
    }

    fn rb(self) -> u32 {
        (self.0 >> 14) & 127
    }

    fn rc4_rt(self) -> u32 {
        (self.0 >> 21) & 127
    }

    fn immediate(self, width: u32, low_bit: u32) -> u32 {
        (self.0 >> low_bit) & ((1 << width) - 1)
    }

    fn relative(self, address: u64) -> u64 {
        let displacement = i64::from(sign_extend(self.immediate(16, 7), 16)) * 4;
        address.wrapping_add_signed(displacement) & LOCAL_WORD_MASK
    }

    fn hint_address(self, address: u64, high_bit: u32) -> u64 {
        let offset = (self.immediate(2, high_bit) << 7) | self.rt();
        address.wrapping_add_signed(i64::from(sign_extend(offset, 9)) * 4) & LOCAL_WORD_MASK
    }
}

fn decode_word(address: u64, word: u32) -> Option<Decoded> {
    use FlowControl::{Call, ConditionalBranch, Exception, IndirectBranch, IndirectCall, Next};
    use FlowControl::{Interrupt, UnconditionalBranch};
    use Operands::*;

    let Opcode {
        mut name,
        operands,
        reserved,
    } = opcodes::OPCODES[(word >> 21) as usize]?;
    if word & reserved != 0 {
        return None;
    }
    let fields = Fields(word);
    let (rt, ra, rb) = (fields.rt(), fields.ra(), fields.rb());
    let i10 = || sign_extend(fields.immediate(10, 14), 10);
    let i16 = || fields.immediate(16, 7);
    let i7 = || sign_extend(rb, 7);
    let mut flow = Next;
    let mut target = None;
    let operands = match operands {
        NoOperands => String::new(),
        Rt => format!("${rt}"),
        RaFalseRt => format!("${ra}"),
        RtRa => format!("${rt},${ra}"),
        RtRaRb => format!("${rt},${ra},${rb}"),
        RaRbFalseRt => {
            // The fallthrough is possible. Fault delivery to the PPU is
            // unresolved, so the graph gets no concrete taken target.
            flow = ConditionalBranch;
            format!("${ra},${rb}")
        }
        RtRaRbRc => format!("${},${ra},${rb},${rt}", fields.rc4_rt()),
        Signed7 => format!("${rt},${ra},{}", i7()),
        Unsigned7 => format!("${rt},${ra},{rb}"),
        Signed10 => format!("${rt},${ra},{}", i10()),
        RaSigned10FalseRt => {
            flow = ConditionalBranch;
            format!("${ra},{}", i10())
        }
        Signed16 => format!("${rt},{}", sign_extend(i16(), 16)),
        Unsigned16 => format!("${rt},{}", i16()),
        Unsigned18 => format!("${rt},{}", fields.immediate(18, 7)),
        ScaleFromFloat | ScaleToFloat => {
            let base = if matches!(operands, ScaleFromFloat) {
                173
            } else {
                155
            };
            format!("${rt},${ra},{}", base - fields.immediate(8, 14) as i32)
        }
        Displacement7 => format!("${rt},{}(${ra})", i7()),
        QuadDisplacement => format!("${rt},{}(${ra})", i10() * 16),
        QuadAbsolute | QuadRelative => {
            let origin = if matches!(operands, QuadRelative) {
                address
            } else {
                0
            };
            let local_address = fields.relative(origin) & LOCAL_QUAD_MASK;
            format!("${rt},0x{local_address:x}")
        }
        BranchAbsolute | BranchRelative | BranchLinkAbsolute | BranchLinkRelative
        | BranchConditional => {
            let base = if matches!(operands, BranchAbsolute | BranchLinkAbsolute) {
                0
            } else {
                address
            };
            let destination = fields.relative(base);
            target = Some(destination);
            if matches!(operands, BranchConditional) {
                flow = ConditionalBranch;
                format!("${rt},0x{destination:x}")
            } else if matches!(operands, BranchLinkAbsolute | BranchLinkRelative) {
                // A self-loop or a branch to the following word still writes
                // the link, but does not justify a separate callable function.
                flow = if destination == address || destination == (address + 4) & LOCAL_WORD_MASK {
                    UnconditionalBranch
                } else {
                    Call
                };
                format!("${rt},0x{destination:x}")
            } else {
                flow = UnconditionalBranch;
                format!("0x{destination:x}")
            }
        }
        BranchRegister
        | BranchLinkRegister
        | BranchConditionalRegister
        | BranchEventLinkRegister
        | InterruptReturn => {
            let state = match fields.immediate(2, 18) {
                0 => "",
                1 => " [enable_interrupts]",
                2 => " [disable_interrupts]",
                _ => return Option::None,
            };
            match operands {
                BranchRegister | InterruptReturn => {
                    flow = IndirectBranch;
                    format!("${ra}{state}")
                }
                BranchLinkRegister => {
                    flow = IndirectCall;
                    format!("${rt},${ra}{state}")
                }
                _ => {
                    flow = ConditionalBranch;
                    format!("${rt},${ra}{state}")
                }
            }
        }
        HintAbsolute | HintRelative => {
            let origin = if matches!(operands, HintRelative) {
                address
            } else {
                0
            };
            let branch = fields.hint_address(address, 23);
            let prediction = fields.relative(origin);
            format!("0x{branch:x},0x{prediction:x}")
        }
        HintRegister => {
            let branch = fields.hint_address(address, 14);
            if word & (1 << 20) != 0 {
                if address != branch {
                    return Option::None;
                }
                name = "hbrp";
                String::new()
            } else {
                format!("0x{branch:x},${ra}")
            }
        }
        ReadChannel => format!("${rt},$ch{ra}"),
        WriteChannel => format!("$ch{ra},${rt}"),
        ReadSpecial => format!("${rt},$sp{ra}"),
        WriteSpecial => format!("$sp{ra},${rt}"),
        Stop => {
            flow = Interrupt;
            format!("0x{:x}", fields.immediate(14, 0))
        }
        StopDependencies => {
            flow = Exception;
            format!("${rt},${ra},${rb}")
        }
        Sync => {
            if word & (1 << 20) != 0 {
                name = "syncc";
            }
            String::new()
        }
    };
    let text = if operands.is_empty() {
        name.to_owned()
    } else {
        format!("{name} {operands}")
    };
    Some(Decoded { text, flow, target })
}

pub(crate) fn decode(address: u64, bytes: &[u8]) -> (Option<Decoded>, usize) {
    let Some(word) = bytes.first_chunk::<4>() else {
        return (None, bytes.len());
    };
    let decoded = (address & LOCAL_WORD_MASK == address)
        .then(|| decode_word(address, u32::from_be_bytes(*word)))
        .flatten();
    (decoded, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_link_wraps_in_local_storage_and_never_invents_indirect_target() {
        let decoded = decode_word(0, 0x337f_ff80).unwrap();
        assert_eq!(decoded.flow, FlowControl::Call);
        assert_eq!(decoded.target, Some(0x3fffc));
        let looped = decode_word(0x100, 0x3300_0000).unwrap();
        assert_eq!(looped.flow, FlowControl::UnconditionalBranch);
        assert_eq!(looped.target, Some(0x100));
        let indirect = decode_word(0x100, 0x3500_0000).unwrap();
        assert_eq!(indirect.flow, FlowControl::IndirectBranch);
        assert_eq!(indirect.target, None);
        assert!(decode_word(0x100, 0x350c_0000).is_none());
        assert!(decode_word(0x100, 0x3200_0001).is_none());
    }

    #[test]
    fn immediate_load_preserves_all_four_original_register_lanes() {
        use crate::analysis::InstructionRecord;
        use crate::ir::{Effect, LiftStatus, Location, Value};

        let record = InstructionRecord {
            address: 0xd0,
            size: 4,
            bytes: "43ffe808".to_owned(),
            text: "ila $8,262096".to_owned(),
            flow: "next".to_owned(),
            successors: vec![0xd4],
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        };
        let lifted = lift_record(&record, true);
        assert_eq!(lifted.status, LiftStatus::Exact);
        assert_eq!(lifted.effects.len(), 4);
        for (lane, effect) in lifted.effects.iter().enumerate() {
            assert!(matches!(
                effect,
                Effect::Write {
                    destination: Location::Register { slice },
                    value: Value::Constant { value: 262_096, bits: 32 },
                    zero_extend_upper: false,
                } if slice.root == format!("spu_r8_w{lane}") && slice.low_bit == 0 && slice.bits == 32
            ));
        }
    }
}
