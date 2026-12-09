use std::fmt;

pub(crate) const MAGIC: &[u8; 8] = b"PS-X EXE";
pub(crate) const HEADER_SIZE: usize = 0x800;
pub(crate) const FORMAT: &str = "ps-x-exe";
pub(crate) const ARCHITECTURE: &str = "mipsel";

const MAIN_RAM_BYTES: u64 = 0x20_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseError {
    Malformed(&'static str),
    Unsupported(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed PS-X EXE: {reason}"),
            Self::Unsupported(reason) => write!(f, "unsupported PS-X EXE: {reason}"),
        }
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub entry: u64,
    pub load_address: u64,
    pub payload_size: u64,
}

/// Decode only the BIOS' contiguous file-backed load. The format has no
/// instruction map, and other header fields do not establish a code/data split.
pub(crate) fn parse(header: &[u8], file_size: u64) -> Result<Header, ParseError> {
    use ParseError::{Malformed, Unsupported};

    if !header.starts_with(MAGIC) {
        return Err(Malformed("missing executable magic"));
    }
    if header.len() < HEADER_SIZE || file_size < HEADER_SIZE as u64 {
        return Err(Malformed("truncated 2048-byte header"));
    }
    let word = |at| u64::from(u32::from_le_bytes(header[at..at + 4].try_into().unwrap()));
    let entry = word(0x10);
    let load_address = word(0x18);
    let payload_size = word(0x1c);
    if payload_size == 0 {
        return Err(Malformed("empty declared load payload"));
    }
    if payload_size > file_size - HEADER_SIZE as u64 {
        return Err(Malformed("declared load payload extends beyond the file"));
    }
    if !entry.is_multiple_of(4) || !load_address.is_multiple_of(4) {
        return Err(Malformed("entry and load address must be word aligned"));
    }
    let load_end = load_address + payload_size;
    if load_end > 1_u64 << 32 {
        return Err(Malformed("declared load wraps the 32-bit address space"));
    }
    if !payload_size.is_multiple_of(HEADER_SIZE as u64) {
        return Err(Unsupported(
            "declared load is not a whole number of 2048-byte sectors",
        ));
    }
    // Use the address from the header without normalizing RAM mirrors or
    // synthesizing alias mappings. Admit the first main-RAM window of KUSEG,
    // KSEG0 and KSEG1, including an exclusive end exactly at its boundary.
    if ![0, 0x8000_0000, 0xa000_0000]
        .into_iter()
        .any(|base| load_address >= base && load_end <= base + MAIN_RAM_BYTES)
    {
        return Err(Unsupported(
            "declared load is outside a single standard 2 MiB main RAM window",
        ));
    }
    if entry < load_address || entry + 4 > load_end {
        return Err(Unsupported(
            "entry instruction does not lie inside the declared load at its original virtual address",
        ));
    }
    Ok(Header {
        entry,
        load_address,
        payload_size,
    })
}

/// Identify an ordinary MIPS-I ELF32 executable whose declared register width,
/// ABI and instruction encoding the MIPS-I backend can use. ELF flags are
/// declarations. Decoding still checks each reachable instruction.
pub(crate) fn supports_mips_i_elf(
    is_64: bool,
    little_endian: bool,
    file_type: u16,
    flags: u32,
) -> bool {
    const ET_EXEC: u16 = 2;
    const O32: u32 = 0x0000_1000;
    const NON_ISA_FLAGS: u32 = 0x1 | 0x2 | 0x4; // NOREORDER, PIC, CPIC.
    // Earlier O32 tools used an unset ABI field. Exclude every known ABI
    // or encoding extension, including ABI2, when applying that default.
    !is_64 && little_endian && file_type == ET_EXEC && matches!(flags & !NON_ISA_FLAGS, 0 | O32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(entry: u32, address: u32, size: u32) -> [u8; HEADER_SIZE] {
        let mut header = [0; HEADER_SIZE];
        header[..8].copy_from_slice(MAGIC);
        for (offset, value) in [(0x10, entry), (0x18, address), (0x1c, size)] {
            header[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        header
    }

    #[test]
    fn psx_header_keeps_addresses_and_checks_file_backing() {
        let header = fixture(0x8001_0004, 0x8001_0000, 0x800);
        assert_eq!(
            parse(&header, 0x1040).unwrap(),
            Header {
                entry: 0x8001_0004,
                load_address: 0x8001_0000,
                payload_size: 0x800
            }
        );
        assert!(matches!(
            parse(&header[..8], 8),
            Err(ParseError::Malformed(_))
        ));
        assert!(matches!(
            parse(&header, 0xfff),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn psx_unsupported_loads_are_distinct_from_malformed_headers() {
        for header in [
            fixture(0x8001_0000, 0x8001_0000, 0x100),
            fixture(0xa001_0000, 0x8001_0000, 0x800),
            fixture(0x8020_0000, 0x8020_0000, 0x800),
            fixture(0x801f_fc00, 0x801f_fc00, 0x800),
        ] {
            assert!(matches!(
                parse(&header, 0x1000),
                Err(ParseError::Unsupported(_))
            ));
        }
        for header in [
            fixture(0x8001_0000, 0x8001_0000, 0),
            fixture(0x8001_0001, 0x8001_0000, 0x800),
            fixture(0x8001_0004, 0x8001_0002, 0x800),
            fixture(0xffff_fffc, 0xffff_fffc, 0x800),
        ] {
            assert!(matches!(
                parse(&header, 0x1000),
                Err(ParseError::Malformed(_))
            ));
        }
        let edge = fixture(0xa01f_fffc, 0xa01f_f800, 0x800);
        assert!(parse(&edge, 0x1000).is_ok());
    }

    #[test]
    fn only_mips_i_o32_little_endian_executables_select_the_backend() {
        for low_flags in 0..=7 {
            assert!(supports_mips_i_elf(false, true, 2, low_flags));
            assert!(supports_mips_i_elf(false, true, 2, 0x1000 | low_flags));
        }
        for flags in [
            0x20,
            0x1020,
            0x2000,
            0x0081_1000,
            0x0092_1000,
            0x0200_1000,
            0x1000_1000,
        ] {
            assert!(!supports_mips_i_elf(false, true, 2, flags));
        }
        assert!(!supports_mips_i_elf(true, true, 2, 0x1000));
        assert!(!supports_mips_i_elf(false, false, 2, 0x1000));
        assert!(!supports_mips_i_elf(false, true, 1, 0x1000));
    }
}
