//! Xtensa ELF images (little-endian, as Espressif's ESP8266 and ESP32
//! build them): architecture `xtensa` for code of the windowed ABI and
//! `xtensa_call0` for the call0 ABI.
//!
//! Which ABI an image uses is not in its ELF header (both write
//! `EF_XTENSA_XT_INSN | EF_XTENSA_XT_LIT`): zword infers it from the entry
//! point's first instruction, `entry` for the windowed ABI. That choice is
//! an inference; an image without an entry point is taken as windowed.
//!
//! The decoder (`decode.rs`) is a pure function of the instruction bytes
//! (2 or 3 bytes, the Code Density option's narrow forms included). This
//! module maps decoder flow to the analysis' control-flow kinds and keeps a
//! compact copy of each decode for the analysis' instruction stream.
//! Zero-overhead loops (`loop`, `loopnez`, `loopgtz`) have an implicit
//! back edge from the loop end that the graph cannot show: their flow is
//! unknown, so a function that uses one is `partial` there.

use iced_x86::FlowControl;

#[path = "xtensa/decode.rs"]
pub(crate) mod decode;

pub(crate) use decode::{Flow, Insn, Op};

pub(crate) const WINDOWED_ARCHITECTURE: &str = "xtensa";
pub(crate) const CALL0_ARCHITECTURE: &str = "xtensa_call0";
/// ELF `e_machine` value.
pub(crate) const EM_XTENSA: u16 = 94;

/// The architecture names, for matching.
pub(crate) fn is_xtensa(architecture: &str) -> bool {
    matches!(architecture, WINDOWED_ARCHITECTURE | CALL0_ARCHITECTURE)
}

/// Recognize a little-endian 32-bit Xtensa ELF header (at least 20 bytes).
pub(crate) fn is_xtensa_elf_header(header: &[u8]) -> bool {
    header.len() >= 20
        && header.starts_with(b"\x7fELF")
        && header[4] == 1
        && header[5] == 1
        && u16::from_le_bytes([header[18], header[19]]) == EM_XTENSA
}

/// The architecture of an image whose entry point starts with `bytes`:
/// windowed when it is `entry`.
pub(crate) fn architecture_for_entry(bytes: Option<&[u8]>) -> &'static str {
    match bytes.and_then(|bytes| decode::decode(bytes, 0)) {
        Some(instruction) if instruction.mnemonic != "entry" => CALL0_ARCHITECTURE,
        _ => WINDOWED_ARCHITECTURE,
    }
}

pub(crate) fn flow_control(flow: Flow) -> Option<FlowControl> {
    Some(match flow {
        Flow::Next | Flow::Syscall => FlowControl::Next,
        Flow::Branch => FlowControl::UnconditionalBranch,
        Flow::Conditional => FlowControl::ConditionalBranch,
        Flow::Call => FlowControl::Call,
        Flow::IndirectCall => FlowControl::IndirectCall,
        Flow::IndirectBranch => FlowControl::IndirectBranch,
        Flow::Return => FlowControl::Return,
        Flow::Trap => FlowControl::Exception,
        // The loop end's implicit back edge is not representable.
        Flow::Loop => return None,
    })
}

/// A compact copy of one decode for the analysis' instruction stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Compact {
    pub instruction: Option<Insn>,
    /// Bytes consumed: the instruction's length, 1 for an undecodable
    /// position (Xtensa code is byte-aligned), or what is left.
    pub len: u8,
    pub complete: bool,
}

impl Compact {
    pub(crate) fn decode(address: u64, bytes: &[u8]) -> Self {
        let instruction = decode::decode(bytes, address);
        let len = instruction
            .map_or(1, |i| i.len)
            .min(bytes.len().clamp(1, 255) as u8);
        Self {
            instruction,
            len,
            complete: bytes.len() >= 3 || instruction.is_some(),
        }
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.instruction.and_then(|i| flow_control(i.flow))
    }

    pub(crate) fn target(&self) -> Option<u64> {
        self.instruction
            .filter(|i| i.flow != Flow::Loop)
            .and_then(|i| i.target)
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        (self.instruction.is_none() && self.complete)
            || self.instruction.is_some_and(|i| i.flow == Flow::Loop)
    }

    pub(crate) fn next_ip(&self, address: u64) -> u64 {
        address.wrapping_add(u64::from(self.len)) & 0xffff_ffff
    }

    pub(crate) fn text(&self) -> String {
        match self.instruction {
            Some(instruction) => instruction.to_string(),
            None if self.complete => "unrecognized xtensa bytes".to_owned(),
            None => "truncated xtensa bytes".to_owned(),
        }
    }
}

/// The instruction of a record's hex bytes (file order) at `address`.
pub(crate) fn record_instruction(address: u64, hex: &str) -> Option<Insn> {
    let mut raw = [0_u8; 3];
    let len = crate::ir::decode_hex_into(hex, &mut raw)?;
    let instruction = decode::decode(&raw[..len], address)?;
    (usize::from(instruction.len) == len).then_some(instruction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_the_abi_from_the_entry_instruction() {
        // entry a1, 32
        assert_eq!(
            architecture_for_entry(Some(&[0x36, 0x41, 0x00])),
            WINDOWED_ARCHITECTURE
        );
        // addi a1, a1, -16
        assert_eq!(
            architecture_for_entry(Some(&[0x12, 0xc1, 0xf0])),
            CALL0_ARCHITECTURE
        );
        assert_eq!(architecture_for_entry(None), WINDOWED_ARCHITECTURE);
    }

    #[test]
    fn loops_have_unknown_flow() {
        // retw.n, then a loop instruction is unknown flow.
        let retw = Compact::decode(0x1000, &[0x1d, 0xf0]);
        assert_eq!(retw.flow(), Some(FlowControl::Return));
        assert_eq!(retw.len, 2);
        let junk = Compact::decode(0x1000, &[0xff, 0xff, 0xff]);
        assert!(junk.unknown_flow());
        assert_eq!(junk.len, 1);
    }
}
