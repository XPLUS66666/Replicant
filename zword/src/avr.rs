//! AVR (8-bit Atmel/Microchip) ELF images: architecture `avr`.
//!
//! Addresses: code addresses are byte addresses in program memory, as the
//! ELF's `.text` VMAs are (the hardware counts 16-bit words; `rjmp .+2`
//! lands 2 bytes on). Data memory is a separate address space: the IR and
//! the pseudocode use the raw 16-bit data-space address the instructions
//! hold (`lds r24, 0x0100` reads data address 0x100), and the reference
//! index and the one-call tools map it to the ELF's data VMA
//! `0x800000 + address` (avr-gcc's linker convention), so a data reference
//! resolves to the `.data`/`.bss` symbol at that VMA.
//!
//! The decoder (`decode.rs`) is a pure function of the instruction words.
//! This module maps decoder flow to the analysis' control-flow kinds,
//! resolves skips (`cpse`, `sbrc`, `sbrs`, `sbic`, `sbis`) to conditional
//! branches over the next instruction, and keeps a compact copy of each
//! decode for the analysis' instruction stream.

use iced_x86::FlowControl;

#[path = "avr/decode.rs"]
pub(crate) mod decode;

pub(crate) use decode::{Flow, Insn, Mode, Op, Ptr};

pub(crate) const ARCHITECTURE: &str = "avr";
/// ELF `e_machine` value.
pub(crate) const EM_AVR: u16 = 83;
/// The VMA at which avr-gcc's linker maps data address 0.
pub(crate) const DATA_VMA: u64 = 0x80_0000;
/// One past the highest program-memory byte address (22-bit word PC).
pub(crate) const PROGRAM_END: u64 = 0x80_0000;

/// Recognize an AVR ELF header (at least 20 bytes): 32-bit little-endian,
/// machine 83.
pub(crate) fn is_avr_elf_header(header: &[u8]) -> bool {
    header.len() >= 20
        && header.starts_with(b"\x7fELF")
        && header[4] == 1
        && header[5] == 1
        && u16::from_le_bytes([header[18], header[19]]) == EM_AVR
}

pub(crate) fn flow_control(flow: Flow) -> FlowControl {
    match flow {
        Flow::Next => FlowControl::Next,
        Flow::Branch => FlowControl::UnconditionalBranch,
        Flow::Conditional | Flow::Skip => FlowControl::ConditionalBranch,
        Flow::Call => FlowControl::Call,
        Flow::IndirectBranch => FlowControl::IndirectBranch,
        Flow::IndirectCall => FlowControl::IndirectCall,
        Flow::Return => FlowControl::Return,
        Flow::Trap => FlowControl::Exception,
    }
}

/// Decode the instruction at `address`, with a skip's target resolved:
/// the address after the instruction that follows it (2 or 4 bytes long).
/// `None` for an undecodable word, a missing second word, or a skip whose
/// following word is missing.
pub(crate) fn decode(address: u64, bytes: &[u8]) -> Option<Insn> {
    if !address.is_multiple_of(2) {
        return None;
    }
    let mut instruction = decode::decode(bytes, address)?;
    if instruction.flow == Flow::Skip {
        let len = usize::from(instruction.len);
        let next = u16::from_le_bytes([*bytes.get(len)?, *bytes.get(len + 1)?]);
        let skipped = u64::from(decode::length(next));
        instruction.target = Some(address.wrapping_add(2 + skipped) & (PROGRAM_END - 1));
    }
    Some(instruction)
}

/// A compact copy of one decode for the analysis' instruction stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Compact {
    pub instruction: Option<Insn>,
    /// Bytes consumed: the instruction's length, 2 for an undecodable
    /// word, or what is left when fewer bytes remain.
    pub len: u8,
    /// The bytes held a whole word.
    pub complete: bool,
}

impl Compact {
    pub(crate) fn decode(address: u64, bytes: &[u8]) -> Self {
        let instruction = decode(address, bytes);
        let len = instruction
            .map_or(2, |i| i.len)
            .min(bytes.len().clamp(1, 255) as u8);
        Self {
            instruction,
            len,
            complete: bytes.len() >= 2,
        }
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.instruction.map(|i| flow_control(i.flow))
    }

    pub(crate) fn target(&self) -> Option<u64> {
        self.instruction.and_then(|i| i.target)
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        self.instruction.is_none() && self.complete
    }

    pub(crate) fn next_ip(&self, address: u64) -> u64 {
        address.wrapping_add(u64::from(self.len))
    }

    pub(crate) fn text(&self) -> String {
        match self.instruction {
            Some(instruction) => instruction.to_string(),
            None if self.complete => "unrecognized avr word".to_owned(),
            None => "truncated avr word".to_owned(),
        }
    }
}

/// The instruction of a record's hex bytes (file order) at `address`.
pub(crate) fn record_instruction(address: u64, hex: &str) -> Option<Insn> {
    let mut raw = [0_u8; 4];
    let len = crate::ir::decode_hex_into(hex, &mut raw)?;
    let instruction = decode::decode(&raw[..len], address)?;
    (usize::from(instruction.len) == len).then_some(instruction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_branch_over_the_next_instruction() {
        // cpse r24, r22; jmp 0x100 (4 bytes); ret
        let bytes = [0x86, 0x13, 0x0c, 0x94, 0x80, 0x00, 0x08, 0x95];
        let skip = decode(0x40, &bytes).unwrap();
        assert_eq!(skip.target, Some(0x46));
        // A skip over a 2-byte instruction.
        let skip = decode(0x40, &[0x86, 0x13, 0x08, 0x95]).unwrap();
        assert_eq!(skip.target, Some(0x44));
        // The following word is missing.
        assert!(decode(0x40, &[0x86, 0x13]).is_none());
        let compact = Compact::decode(0x40, &bytes[2..]);
        assert_eq!(compact.len, 4);
        assert_eq!(compact.flow(), Some(FlowControl::UnconditionalBranch));
        assert_eq!(compact.target(), Some(0x100));
        assert!(Compact::decode(0x41, &bytes).instruction.is_none());
    }

    #[test]
    fn recognizes_headers() {
        let mut header = [0_u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 1;
        header[5] = 1;
        header[18] = 83;
        assert!(is_avr_elf_header(&header));
        header[5] = 2;
        assert!(!is_avr_elf_header(&header));
    }
}
