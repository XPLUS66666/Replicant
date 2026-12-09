use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    InstructionInfoOptions, Mnemonic, OpAccess, OpKind, Register,
};

use crate::{analysis::InstructionRecord, ir::decode_hex_into};

use super::{DataUse, ReferenceKind};

pub(super) struct Detector {
    instruction_info: InstructionInfoFactory,
}

impl Default for Detector {
    fn default() -> Self {
        Self {
            instruction_info: InstructionInfoFactory::new(),
        }
    }
}

impl Detector {
    pub(super) fn find(&mut self, record: &InstructionRecord) -> Option<DataUse> {
        // RIP addressing needs at least an opcode, a ModRM byte, and a disp32.
        let size = record.size as usize;
        let mut bytes = [0; 15];
        if !(6..=bytes.len()).contains(&size)
            || record.bytes.len() != 2 * size
            || decode_hex_into(&record.bytes, &mut bytes) != Some(size)
        {
            return None;
        }

        let mut decoder =
            Decoder::with_ip(64, &bytes[..size], record.address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.len() != size {
            return None;
        }
        let kind = self.kind(&instruction)?;

        let offsets = decoder.get_constant_offsets(&instruction);
        let displacement_size = offsets.displacement_size();
        if displacement_size != 4 {
            return None;
        }
        let offset = offsets.displacement_offset();
        let displacement = i32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?);
        let next_ip = record.address.checked_add(u64::from(record.size))?;
        let target = next_ip.checked_add_signed(i64::from(displacement))?;
        Some(DataUse {
            target,
            kind,
            bytes,
            setup: None,
        })
    }
}

impl Detector {
    /// How a fallthrough instruction uses its RIP-relative memory operand,
    /// if it has one that names a fixed data address.
    pub(super) fn kind(&mut self, instruction: &Instruction) -> Option<ReferenceKind> {
        if instruction.is_invalid()
            || instruction.flow_control() != FlowControl::Next
            || instruction.memory_base() != Register::RIP
            || matches!(instruction.segment_prefix(), Register::FS | Register::GS)
            || instruction.has_op_mask()
        {
            return None;
        }
        let memory_operand = instruction
            .op_kinds()
            .position(|kind| kind == OpKind::Memory)? as u32;
        Some(match instruction.mnemonic() {
            Mnemonic::Lea => ReferenceKind::DataAddress,
            // Cache management can name a cache line without accessing the operand as data.
            Mnemonic::Clflush | Mnemonic::Clflushopt | Mnemonic::Clwb => return None,
            // A register bit index can select a different memory location from the encoded base.
            Mnemonic::Bt | Mnemonic::Btc | Mnemonic::Btr | Mnemonic::Bts
                if instruction.op1_kind() == OpKind::Register =>
            {
                return None;
            }
            _ => {
                let options = InstructionInfoOptions::NO_MEMORY_USAGE
                    | InstructionInfoOptions::NO_REGISTER_USAGE;
                let info = self.instruction_info.info_options(instruction, options);
                match info.op_access(memory_operand) {
                    OpAccess::Read => ReferenceKind::DataRead,
                    OpAccess::Write => ReferenceKind::DataWrite,
                    OpAccess::ReadWrite => ReferenceKind::DataReadWrite,
                    _ => return None,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instruction(address: u64, bytes: &str) -> InstructionRecord {
        InstructionRecord {
            address,
            size: (bytes.len() / 2) as u32,
            bytes: bytes.into(),
            text: "mov rax, [rip+1234h]".into(),
            flow: "next".into(),
            successors: Vec::new(),
            jump_table: None,
            go_call: None,
            thumb_it: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    #[test]
    fn classifies_rip_operands_from_bytes_and_uses_end_of_instruction() {
        let mut detector = Detector::default();
        for (bytes, kind, target) in [
            ("488d0510000000", ReferenceKind::DataAddress, 0x1017),
            ("488b05f0ffffff", ReferenceKind::DataRead, 0x0ff7),
            ("c7051000000078563412", ReferenceKind::DataWrite, 0x101a),
            ("83051000000001", ReferenceKind::DataReadWrite, 0x1017),
        ] {
            let found = detector.find(&instruction(0x1000, bytes)).unwrap();
            assert_eq!(found.kind, kind, "{bytes}");
            assert_eq!(found.target, target, "{bytes}");
            let evidence = found.bytes[..bytes.len() / 2]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(evidence, bytes);
            assert!(found.setup.is_none());
        }
    }

    #[test]
    fn excludes_unresolved_and_non_access_operands() {
        let mut detector = Detector::default();
        for bytes in [
            "4881c078563412",       // add rax, imm32
            "488b05100000",         // truncated displacement
            "488b051000000090",     // mov followed by nop
            "488b80f0ffffff",       // mov rax, [rax+disp32]
            "67488b0510000000",     // mov rax, [eip+disp32]
            "64488b0510000000",     // mov rax, fs:[rip+disp32]
            "65488b0510000000",     // mov rax, gs:[rip+disp32]
            "ff1510000000",         // indirect call
            "0f1f0510000000",       // nop [rip+disp32]
            "0f180510000000",       // prefetchnta [rip+disp32]
            "0fae3d10000000",       // clflush [rip+disp32]
            "480fab0d10000000",     // bts [rip+disp32], rcx
            "62f17e496f0510000000", // masked vmovdqu32 zmm0{k1}, [rip+disp32]
        ] {
            assert!(
                detector.find(&instruction(0x1000, bytes)).is_none(),
                "{bytes}"
            );
        }

        let mut wrong_size = instruction(0x1000, "488b0510000000");
        wrong_size.size = 6;
        assert!(detector.find(&wrong_size).is_none());
        for (address, bytes) in [
            (0, "488b05f0ffffff"),
            (u64::MAX - 7, "488b0510000000"),
            (u64::MAX, "488b0500000000"),
        ] {
            assert!(detector.find(&instruction(address, bytes)).is_none());
        }
    }
}
