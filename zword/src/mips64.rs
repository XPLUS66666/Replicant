//! MIPS32 and MIPS64 ELF images (ISA levels MIPS I-V and releases 1-2) in
//! either byte order, under the O32, N32 and N64 ABIs.
//!
//! The decoder (`mips64/decode.rs`) is a pure function of one instruction
//! word. This module recognizes the images, names their architectures, reads
//! words in the image's byte order and maps decoder flow to the analysis'
//! control-flow kinds. Little-endian MIPS-I executables keep the PlayStation
//! profile (`mipsel`, `crate::mips`) and R5900 images keep theirs.

use iced_x86::FlowControl;

#[path = "mips64/decode.rs"]
pub(crate) mod decode;

pub(crate) use decode::{Flow, Insn, Names, Op};

pub(crate) const EM_MIPS: u16 = 8;
pub(crate) const MIPS32_ARCHITECTURE: &str = "mips32";
pub(crate) const MIPS32LE_ARCHITECTURE: &str = "mips32le";
pub(crate) const MIPSN32_ARCHITECTURE: &str = "mipsn32";
pub(crate) const MIPSN32LE_ARCHITECTURE: &str = "mipsn32le";
pub(crate) const MIPS64_ARCHITECTURE: &str = "mips64";
pub(crate) const MIPS64LE_ARCHITECTURE: &str = "mips64le";

/// `e_flags` fields (binutils `include/elf/mips.h`).
const EF_MIPS_ABI2: u32 = 0x0000_0020;
const EF_MIPS_ABI: u32 = 0x0000_f000;
const E_MIPS_ABI_O32: u32 = 0x0000_1000;
const EF_MIPS_ARCH_ASE_M16: u32 = 0x0400_0000;
const EF_MIPS_ARCH_ASE_MICROMIPS: u32 = 0x0200_0000;
/// EF_MIPS_ARCH values up to MIPS64r2 (8); 9 and 10 are the R6 levels.
const LAST_SUPPORTED_ARCH: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Abi {
    O32,
    N32,
    N64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Variant {
    pub(crate) abi: Abi,
    pub(crate) big_endian: bool,
}

impl Variant {
    pub(crate) const ALL: [Self; 6] = [
        Self::new(Abi::O32, true),
        Self::new(Abi::O32, false),
        Self::new(Abi::N32, true),
        Self::new(Abi::N32, false),
        Self::new(Abi::N64, true),
        Self::new(Abi::N64, false),
    ];

    pub(crate) const fn new(abi: Abi, big_endian: bool) -> Self {
        Self { abi, big_endian }
    }

    pub(crate) const fn architecture(self) -> &'static str {
        match (self.abi, self.big_endian) {
            (Abi::O32, true) => MIPS32_ARCHITECTURE,
            (Abi::O32, false) => MIPS32LE_ARCHITECTURE,
            (Abi::N32, true) => MIPSN32_ARCHITECTURE,
            (Abi::N32, false) => MIPSN32LE_ARCHITECTURE,
            (Abi::N64, true) => MIPS64_ARCHITECTURE,
            (Abi::N64, false) => MIPS64LE_ARCHITECTURE,
        }
    }

    pub(crate) fn for_architecture(architecture: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|variant| variant.architecture() == architecture)
    }

    /// A supported linked image from its ELF identification and header
    /// fields: class (1 = ELF32, 2 = ELF64), data encoding (1 = little,
    /// 2 = big), `e_type`, `e_machine` and `e_flags`. Little-endian MIPS-I
    /// `ET_EXEC` images (the PlayStation profile) and R5900 images are not
    /// this family; the caller excludes R5900 headers.
    pub(crate) fn for_elf(
        class: u8,
        data: u8,
        file_type: u16,
        machine: u16,
        flags: u32,
    ) -> Option<Self> {
        if machine != EM_MIPS || !matches!(file_type, 2 | 3) || !matches!(data, 1 | 2) {
            return None;
        }
        let big_endian = data == 2;
        if crate::psx::supports_mips_i_elf(class == 2, !big_endian, file_type, flags) {
            return None;
        }
        if flags >> 28 > LAST_SUPPORTED_ARCH
            || flags & (EF_MIPS_ARCH_ASE_M16 | EF_MIPS_ARCH_ASE_MICROMIPS) != 0
        {
            return None;
        }
        let abi_field = flags & EF_MIPS_ABI;
        let abi2 = flags & EF_MIPS_ABI2 != 0;
        let abi = match (class, abi_field, abi2) {
            (1, 0 | E_MIPS_ABI_O32, false) => Abi::O32,
            (1, 0, true) => Abi::N32,
            (2, 0, false) => Abi::N64,
            _ => return None,
        };
        Some(Self::new(abi, big_endian))
    }

    /// Recognize a supported MIPS ELF header (at least 52 bytes; 64 for
    /// ELF64). R5900 headers are excluded.
    pub(crate) fn for_elf_header(header: &[u8]) -> Option<Self> {
        if header.len() < 52 || !header.starts_with(b"\x7fELF") {
            return None;
        }
        let (class, data) = (header[4], header[5]);
        let u16_at = |at: usize| {
            let bytes = [header[at], header[at + 1]];
            if data == 1 {
                u16::from_le_bytes(bytes)
            } else {
                u16::from_be_bytes(bytes)
            }
        };
        let flags_at = if class == 2 { 48 } else { 36 };
        let bytes: [u8; 4] = header.get(flags_at..flags_at + 4)?.try_into().ok()?;
        let flags = if data == 1 {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        };
        if crate::mips::is_r5900_elf_header(header) {
            return None;
        }
        Self::for_elf(class, data, u16_at(16), u16_at(18), flags)
    }

    pub(crate) fn for_elf_file(path: &std::path::Path) -> Option<Self> {
        use std::io::Read;
        let mut header = [0_u8; 64];
        let mut file = std::fs::File::open(path).ok()?;
        let mut filled = 0;
        while filled < header.len() {
            match file.read(&mut header[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(_) => return None,
            }
        }
        Self::for_elf_header(&header[..filled])
    }

    /// 64-bit addresses (N64); O32 and N32 addresses are 32-bit.
    pub(crate) const fn wide(self) -> bool {
        matches!(self.abi, Abi::N64)
    }

    /// The width of a general register as the ABI uses it.
    pub(crate) const fn gpr_bits(self) -> u8 {
        match self.abi {
            Abi::O32 => 32,
            _ => 64,
        }
    }

    pub(crate) const fn address_space_end(self) -> u64 {
        if self.wide() { u64::MAX } else { 1 << 32 }
    }

    pub(crate) const fn wrap(self, address: u64) -> u64 {
        if self.wide() {
            address
        } else {
            address & 0xffff_ffff
        }
    }

    pub(crate) fn advance(self, address: u64, bytes: u64) -> u64 {
        self.wrap(address.wrapping_add(bytes))
    }

    pub(crate) const fn names(self) -> Names {
        match self.abi {
            Abi::O32 => Names::O32,
            _ => Names::N64,
        }
    }

    pub(crate) fn word(self, bytes: [u8; 4]) -> u32 {
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }
}

/// Decode the instruction at `address` (four bytes in the image's order).
pub(crate) fn decode(variant: Variant, address: u64, bytes: &[u8]) -> Option<Insn> {
    if !address.is_multiple_of(4) {
        return None;
    }
    let word = variant.word(*bytes.first_chunk::<4>()?);
    decode::decode(word, address, variant.wide())
}

/// The analysis' control-flow kind of a decoded instruction.
pub(crate) fn flow_control(insn: &Insn) -> FlowControl {
    match insn.flow {
        Flow::Next | Flow::Syscall => FlowControl::Next,
        Flow::Jump => FlowControl::UnconditionalBranch,
        Flow::Call => FlowControl::Call,
        Flow::Branch | Flow::CallBranch => FlowControl::ConditionalBranch,
        Flow::JumpRegister => FlowControl::IndirectBranch,
        Flow::Return => FlowControl::Return,
        Flow::CallRegister => FlowControl::IndirectCall,
        Flow::Trap => FlowControl::Exception,
    }
}

/// The traversal's view of a decoded instruction (`crate::mips::Decoded`):
/// flow, target, delay-slot control and register masks. Conditional
/// branches carry a placeholder condition: only their link matters there.
pub(crate) fn traversal_view(variant: Variant, insn: &Insn) -> crate::mips::Decoded {
    use crate::mips::{BranchCondition, Control, Decoded, Operation};
    let register = |index: usize| match insn.ops[index] {
        Op::Gpr(register) => register,
        _ => 0,
    };
    let control = insn.delay.then(|| match insn.flow {
        Flow::Branch | Flow::CallBranch => Control::Conditional {
            condition: BranchCondition::NotEqual(0, 0),
            link: insn.link,
        },
        Flow::JumpRegister | Flow::Return => Control::Indirect {
            register: register(
                insn.ops
                    .iter()
                    .rposition(|op| matches!(op, Op::Gpr(_)))
                    .unwrap_or(0),
            ),
            link: None,
        },
        Flow::CallRegister => Control::Indirect {
            register: register(1),
            link: insn.link,
        },
        _ => Control::Direct { link: insn.link },
    });
    Decoded {
        flow: flow_control(insn),
        target: insn.target,
        text: insn.text(variant.names()),
        control,
        reads: insn.reads,
        writes: insn.writes,
        delayed_write: None,
        operation: Operation::Transfer,
    }
}

/// A conditional call (`bltzal`/`bgezal` and their likely forms on a
/// register): the analysis names its target as a call.
pub(crate) fn is_conditional_call(insn: &Insn) -> bool {
    insn.flow == Flow::CallBranch && insn.target.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(class: u8, data: u8, file_type: u16, flags: u32) -> Vec<u8> {
        let mut header = vec![0_u8; 64];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = class;
        header[5] = data;
        header[6] = 1;
        let put16 = |header: &mut Vec<u8>, at: usize, value: u16| {
            let bytes = if data == 1 {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            };
            header[at..at + 2].copy_from_slice(&bytes);
        };
        put16(&mut header, 16, file_type);
        put16(&mut header, 18, EM_MIPS);
        let at = if class == 2 { 48 } else { 36 };
        let bytes = if data == 1 {
            flags.to_le_bytes()
        } else {
            flags.to_be_bytes()
        };
        header[at..at + 4].copy_from_slice(&bytes);
        header
    }

    #[test]
    fn recognizes_abis_and_keeps_other_mips_profiles_apart() {
        let o32 = 0x7000_1007; // mips32r2, O32, noreorder|pic|cpic
        assert_eq!(
            Variant::for_elf_header(&header(1, 2, 2, o32)),
            Some(Variant::new(Abi::O32, true))
        );
        assert_eq!(
            Variant::for_elf_header(&header(1, 1, 3, o32)),
            Some(Variant::new(Abi::O32, false))
        );
        // N32: ABI2 with an unset ABI field.
        assert_eq!(
            Variant::for_elf_header(&header(1, 2, 2, 0x808b_0027)),
            Some(Variant::new(Abi::N32, true))
        );
        assert_eq!(
            Variant::for_elf_header(&header(2, 1, 2, 0x8000_0007)),
            Some(Variant::new(Abi::N64, false))
        );
        // The PlayStation profile: little-endian MIPS-I ET_EXEC.
        assert_eq!(Variant::for_elf_header(&header(1, 1, 2, 0x1000)), None);
        // ... but a big-endian MIPS-I executable is this family.
        assert!(Variant::for_elf_header(&header(1, 2, 2, 0x1000)).is_some());
        for rejected in [
            header(1, 2, 1, o32),         // ET_REL
            header(1, 2, 2, 0x9000_1000), // MIPS32r6
            header(1, 2, 2, 0x7400_1000), // MIPS16
            header(1, 2, 2, 0x7200_1000), // microMIPS
            header(1, 2, 2, 0x7000_3000), // EABI32
            header(2, 2, 2, 0x8000_2000), // O64
            header(2, 2, 2, 0x8000_0020), // ABI2 in ELF64
            header(1, 2, 2, 0x7000_1020), // O32 and ABI2
        ] {
            assert_eq!(Variant::for_elf_header(&rejected), None);
        }
        assert_eq!(Variant::for_elf_header(&header(1, 2, 2, o32)[..51]), None);
        for variant in Variant::ALL {
            assert_eq!(
                Variant::for_architecture(variant.architecture()),
                Some(variant)
            );
        }
        assert_eq!(Variant::for_architecture("mips"), None);
        assert_eq!(Variant::for_architecture("mipsel"), None);
    }

    #[test]
    fn reads_words_in_the_image_byte_order_and_wraps_32_bit_targets() {
        let be = Variant::new(Abi::O32, true);
        let le = Variant::new(Abi::O32, false);
        // jr $ra
        let ret = decode(be, 0x400000, &0x03e0_0008_u32.to_be_bytes()).unwrap();
        assert_eq!(ret.flow, Flow::Return);
        assert!(
            decode(le, 0x400000, &0x03e0_0008_u32.to_be_bytes())
                .is_none_or(|i| i.flow != Flow::Return)
        );
        assert!(decode(be, 0x400002, &0x03e0_0008_u32.to_be_bytes()).is_none());
        assert!(decode(be, 0x400000, &[0x03, 0xe0, 0]).is_none());
        assert_eq!(be.advance(0xffff_fffc, 4), 0);
        let n64 = Variant::new(Abi::N64, true);
        assert_eq!(n64.advance(0xffff_fffc, 4), 0x1_0000_0000);
    }
}
