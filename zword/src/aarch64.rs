use iced_x86::FlowControl;
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{DecodeError, InstDecoder, Instruction, Opcode, Operand};

pub(crate) const INSTRUCTION_BYTES: usize = 4;

pub(crate) fn is_aarch64(architecture: &str) -> bool {
    matches!(architecture, "aarch64" | "aarch64_ilp32")
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Instruction, DecodeError> {
    // A64 instruction fetches are always little-endian. An ELF data byte
    // order flag does not change the order of these instruction bytes.
    InstDecoder::default().decode(&mut U8Reader::new(bytes))
}

pub(crate) fn flow(instruction: &Instruction) -> Option<FlowControl> {
    Some(match instruction.opcode {
        Opcode::B | Opcode::Bcc(14..=15) | Opcode::BCcc(14..=15) => {
            FlowControl::UnconditionalBranch
        }
        Opcode::BL => FlowControl::Call,
        Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ => FlowControl::ConditionalBranch,
        Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => {
            FlowControl::IndirectBranch
        }
        Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => {
            FlowControl::IndirectCall
        }
        Opcode::RET
        | Opcode::RETAA
        | Opcode::RETAB
        | Opcode::RETAASPPC
        | Opcode::RETABSPPC
        | Opcode::RETAASPPCR
        | Opcode::RETABSPPCR => FlowControl::Return,
        // Exception return may transfer to a different instruction stream.
        Opcode::ERET | Opcode::ERETAA | Opcode::ERETAB | Opcode::DRPS => {
            FlowControl::IndirectBranch
        }
        Opcode::UDF
        | Opcode::SVC
        | Opcode::HVC
        | Opcode::SMC
        | Opcode::BRK
        | Opcode::HLT
        | Opcode::DCPS1
        | Opcode::DCPS2
        | Opcode::DCPS3 => FlowControl::Exception,
        Opcode::Invalid => return None,
        _ => FlowControl::Next,
    })
}

pub(crate) fn direct_target(address: u64, instruction: &Instruction) -> Option<u64> {
    instruction.operands.iter().find_map(|operand| {
        if let Operand::PCOffset(offset) = operand {
            Some(address.wrapping_add_signed(*offset))
        } else {
            None
        }
    })
}

/// A canonical frame record, optionally preceded by landing-pad and PAC hints.
/// This is speculative entry evidence, independent of the decoder.
pub(crate) fn frame_sequence(bytes: &[u8]) -> Option<usize> {
    fn word(bytes: &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    let mut frame = 0;
    if matches!(word(bytes)?, 0xd503245f | 0xd50324df) {
        frame += INSTRUCTION_BYTES;
    }
    if matches!(word(&bytes[frame..])?, 0xd503233f | 0xd503237f) {
        frame += INSTRUCTION_BYTES;
    }
    let save = word(&bytes[frame..])?;
    let setup = word(&bytes[frame + INSTRUCTION_BYTES..])?;
    // STP x29, x30, [sp, #-offset]!; MOV x29, sp
    (save & 0xffe0_7fff == 0xa9a0_7bfd && setup == 0x9100_03fd).then_some(frame)
}
