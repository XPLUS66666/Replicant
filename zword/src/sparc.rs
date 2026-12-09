//! SPARC ELF images: 32-bit (`sparc`, SPARC V8 and V8+ code) and 64-bit
//! (`sparcv9`, SPARC V9), both big-endian.
//!
//! The decoder (`decode.rs`) is a pure function of the instruction word.
//! This module reads words in big-endian order, maps decoder flow to the
//! analysis' control-flow kinds and keeps a compact copy of each decode for
//! the analysis' instruction stream. 32-bit images are decoded as V8+ (the
//! V9 instruction set with 32-bit addresses), a superset of V8 that agrees
//! with `llvm-objdump` on every V8 word.

use iced_x86::FlowControl;

#[path = "sparc/decode.rs"]
pub(crate) mod decode;

pub(crate) use decode::{Delay, Flow, Insn};

pub(crate) const SPARC32_ARCHITECTURE: &str = "sparc";
pub(crate) const SPARC64_ARCHITECTURE: &str = "sparcv9";
/// ELF `e_machine` values.
pub(crate) const EM_SPARC: u16 = 2;
pub(crate) const EM_SPARC32PLUS: u16 = 18;
pub(crate) const EM_SPARCV9: u16 = 43;
/// The V9 ABI's stack bias: `%sp` and `%fp` point 2047 bytes below the
/// frame they address.
pub(crate) const V9_STACK_BIAS: i64 = 2047;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Variant {
    /// 32-bit, SPARC V8 ABI (V8 or V8+ code).
    Sparc32,
    /// 64-bit, SPARC V9 ABI.
    Sparc64,
}

impl Variant {
    pub(crate) fn for_architecture(architecture: &str) -> Option<Self> {
        match architecture {
            SPARC32_ARCHITECTURE => Some(Self::Sparc32),
            SPARC64_ARCHITECTURE => Some(Self::Sparc64),
            _ => None,
        }
    }

    /// The variant of a supported ELF header: machine, class (1 = 32-bit,
    /// 2 = 64-bit) and data encoding (2 = big-endian).
    pub(crate) fn for_elf(machine: u16, class: u8, endian: u8) -> Option<Self> {
        match (machine, class, endian) {
            (EM_SPARC | EM_SPARC32PLUS, 1, 2) => Some(Self::Sparc32),
            (EM_SPARCV9, 2, 2) => Some(Self::Sparc64),
            _ => None,
        }
    }

    /// Recognize a SPARC ELF header (at least 20 bytes).
    pub(crate) fn for_elf_header(header: &[u8]) -> Option<Self> {
        if header.len() < 20 || !header.starts_with(b"\x7fELF") || header[5] != 2 {
            return None;
        }
        Self::for_elf(
            u16::from_be_bytes([header[18], header[19]]),
            header[4],
            header[5],
        )
    }

    pub(crate) const fn architecture(self) -> &'static str {
        match self {
            Self::Sparc32 => SPARC32_ARCHITECTURE,
            Self::Sparc64 => SPARC64_ARCHITECTURE,
        }
    }

    pub(crate) const fn address_space_end(self) -> u64 {
        match self {
            Self::Sparc32 => 1 << 32,
            Self::Sparc64 => u64::MAX,
        }
    }

    pub(crate) fn wrap(self, address: u64) -> u64 {
        match self {
            Self::Sparc32 => address & 0xffff_ffff,
            Self::Sparc64 => address,
        }
    }
}

/// Decode the word at `address` (`bytes` in file order; big-endian).
pub(crate) fn decode(variant: Variant, address: u64, bytes: &[u8]) -> Option<Insn> {
    let word = u32::from_be_bytes(*bytes.first_chunk::<4>()?);
    decode_word(variant, address, word)
}

pub(crate) fn decode_word(variant: Variant, address: u64, word: u32) -> Option<Insn> {
    if !address.is_multiple_of(4) {
        return None;
    }
    match variant {
        Variant::Sparc32 => decode::decode_v8plus(word, address),
        Variant::Sparc64 => decode::decode(word, address, true),
    }
}

pub(crate) fn flow_control(flow: Flow) -> FlowControl {
    match flow {
        Flow::Next => FlowControl::Next,
        Flow::Branch => FlowControl::UnconditionalBranch,
        Flow::Conditional => FlowControl::ConditionalBranch,
        Flow::Call => FlowControl::Call,
        Flow::IndirectBranch => FlowControl::IndirectBranch,
        Flow::IndirectCall => FlowControl::IndirectCall,
        Flow::Return => FlowControl::Return,
        Flow::Trap => FlowControl::Exception,
        // A conditional trap continues when its condition fails, and the
        // kernel returns from a system call to the next instruction.
        Flow::ConditionalTrap | Flow::Syscall => FlowControl::Next,
    }
}

/// A compact copy of one decode for the analysis' instruction stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Compact {
    pub address: u64,
    pub word: u32,
    /// 4, or the remaining length when fewer than 4 bytes are left.
    pub len: u8,
    pub variant: Variant,
    /// The bytes held a whole word.
    pub complete: bool,
    pub decoded: bool,
    flow: FlowControl,
    pub delay: Delay,
    pub target: Option<u64>,
}

impl Compact {
    pub(crate) fn decode(variant: Variant, address: u64, bytes: &[u8]) -> Self {
        let word = bytes
            .first_chunk::<4>()
            .map_or(0, |raw| u32::from_be_bytes(*raw));
        let decoded = decode(variant, address, bytes);
        Self {
            address,
            word,
            len: bytes.len().clamp(1, 4) as u8,
            variant,
            complete: bytes.len() >= 4,
            decoded: decoded.is_some(),
            flow: decoded.map_or(FlowControl::Next, |i| flow_control(i.flow)),
            delay: decoded.map_or(Delay::None, |i| i.delay),
            target: decoded.and_then(|i| i.target),
        }
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.decoded.then_some(self.flow)
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        !self.decoded && self.complete
    }

    pub(crate) fn next_ip(&self, address: u64) -> u64 {
        self.variant.wrap(address.wrapping_add(u64::from(self.len)))
    }

    /// The next word executes on at least one path (a delay slot).
    pub(crate) fn has_delay_slot(&self) -> bool {
        self.decoded && matches!(self.delay, Delay::Always | Delay::IfTaken)
    }

    pub(crate) fn instruction(&self) -> Option<Insn> {
        if !self.decoded {
            return None;
        }
        decode_word(self.variant, self.address, self.word)
    }

    pub(crate) fn text(&self) -> String {
        match self.instruction() {
            Some(instruction) => instruction.to_string(),
            None if self.complete => format!("unrecognized {} word", self.variant.architecture()),
            None => format!("truncated {} word", self.variant.architecture()),
        }
    }
}

/// The word of a record's hex bytes (file order).
pub(crate) fn record_word(hex: &str) -> Option<u32> {
    let mut raw = [0_u8; 4];
    (crate::ir::decode_hex_into(hex, &mut raw)? == 4).then(|| u32::from_be_bytes(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_big_endian_words_and_reports_delay_slots() {
        // call 0x1010 at 0x1000; retl; add %o0, 3, %o0.
        let call = 0x4000_0004_u32.to_be_bytes();
        let compact = Compact::decode(Variant::Sparc32, 0x1000, &call);
        assert_eq!(compact.flow(), Some(FlowControl::Call));
        assert_eq!(compact.target, Some(0x1010));
        assert!(compact.has_delay_slot());
        assert_eq!(compact.text(), "call 0x1010");
        let retl = Compact::decode(Variant::Sparc64, 0x1000, &0x81c3_e008_u32.to_be_bytes());
        assert_eq!(retl.flow(), Some(FlowControl::Return));
        // ba,a: no slot executes.
        let ba_a = Compact::decode(Variant::Sparc32, 0x1000, &0x3080_0004_u32.to_be_bytes());
        assert_eq!(ba_a.flow(), Some(FlowControl::UnconditionalBranch));
        assert!(!ba_a.has_delay_slot());
        let truncated = Compact::decode(Variant::Sparc32, 0x1000, &[0x81, 0xc3]);
        assert!(!truncated.unknown_flow());
        assert_eq!(truncated.text(), "truncated sparc word");
        assert!(decode(Variant::Sparc32, 0x1002, &call).is_none());
    }

    #[test]
    fn recognizes_headers() {
        let mut header = [0_u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 1;
        header[5] = 2;
        header[19] = 2;
        assert_eq!(Variant::for_elf_header(&header), Some(Variant::Sparc32));
        header[19] = 18;
        assert_eq!(Variant::for_elf_header(&header), Some(Variant::Sparc32));
        header[19] = 43;
        assert_eq!(Variant::for_elf_header(&header), None);
        header[4] = 2;
        assert_eq!(Variant::for_elf_header(&header), Some(Variant::Sparc64));
        header[5] = 1;
        assert_eq!(Variant::for_elf_header(&header), None);
    }
}
