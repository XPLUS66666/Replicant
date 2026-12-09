//! Static reader for the original Xbox executable image format.
//!
//! Header and section layouts follow the XboxDev nxdk `tools/cxbe/Xbe.h`
//! and XboxDev xbedump `xbestructure.h` definitions.

use std::fmt::{self, Write};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[path = "xbe/exports.rs"]
mod exports;
pub use exports::{XbeExport, XbeExportName, XbeExportStatus, XbeExportTable, parse_exports};

pub const MAGIC: &[u8; 4] = b"XBEH";
pub const FORMAT: &str = "xbe";
pub const ARCHITECTURE: &str = "i386";

const FIXED_HEADER_SIZE: usize = 0x178;
const SECTION_HEADER_SIZE: usize = 56;
const MAX_SECTIONS: u32 = 1024;
const MAX_NAME_BYTES: usize = 128;
const MAX_KERNEL_THUNKS: usize = 4096;
const VA_LIMIT: u64 = 1 << 32;
const ENTRY_OFFSET: usize = 0x128;
const KERNEL_THUNK_OFFSET: usize = 0x158;
const WRITABLE: u32 = 1;
const EXECUTABLE: u32 = 4;
const ORDINAL_FLAG: u32 = 1 << 31;

#[derive(Debug)]
pub enum ParseError {
    Malformed(String),
    Unsupported(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(formatter, "malformed XBE: {reason}"),
            Self::Unsupported(reason) => write!(formatter, "unsupported XBE: {reason}"),
        }
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryEncoding {
    Retail,
    Debug,
}

impl EntryEncoding {
    // Original Xbox retail and debug header encodings as documented in the
    // XboxDev nxdk and xbedump format definitions.
    fn entry_mask(self) -> u32 {
        match self {
            Self::Retail => 0xa8fc_57ab,
            Self::Debug => 0x9485_9d4b,
        }
    }

    fn thunk_mask(self) -> u32 {
        match self {
            Self::Retail => 0x5b6d_40b6,
            Self::Debug => 0xefb1_f152,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct XbeInfo {
    pub base_address: u64,
    pub header_size: u64,
    pub image_size: u64,
    pub section_table_file_offset: u64,
    pub entry_encoded: u32,
    pub entry: u64,
    pub entry_file_offset: u64,
    pub entry_encoding: EntryEncoding,
    pub non_kernel_import_directory: u32,
    pub sections: Vec<XbeSection>,
    pub kernel_thunks: KernelThunkTable,
}

#[derive(Clone, Debug, Serialize)]
pub struct XbeSection {
    pub name: String,
    pub name_raw: Vec<u8>,
    pub name_file_offset: u64,
    pub address: u64,
    pub memory_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub zero_fill_size: u64,
    pub flags: u32,
    pub writable: bool,
    pub executable: bool,
    pub header_offset: u64,
    pub digest_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelThunkStatus {
    Absent,
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Clone, Debug, Serialize)]
pub struct KernelThunkTable {
    pub encoded: u32,
    pub encoded_file_offset: u64,
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub entries: Vec<XbeKernelImport>,
    pub terminator_file_offset: Option<u64>,
    pub status: KernelThunkStatus,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XbeKernelImport {
    pub address: u64,
    pub file_offset: u64,
    pub raw: u32,
    pub ordinal: u32,
}

/// Absolute DS memory operand of an unprefixed i386 near call or jump.
/// These encodings have a 32-bit displacement and no base or index.
pub(crate) fn transfer_slot(bytes: &[u8]) -> Option<u64> {
    let displacement = match bytes {
        [0xff, 0x15 | 0x25, displacement @ ..] if displacement.len() == 4 => displacement,
        [0xff, 0x14 | 0x24, sib, displacement @ ..]
            if sib & 0x3f == 0x25 && displacement.len() == 4 =>
        {
            displacement
        }
        _ => return None,
    };
    Some(u64::from(u32::from_le_bytes(displacement.try_into().ok()?)))
}

pub fn parse(reader: &mut (impl Read + Seek), file_len: u64) -> Result<XbeInfo> {
    if file_len < FIXED_HEADER_SIZE as u64 {
        return Err(malformed("truncated fixed header"));
    }
    let mut header = [0; FIXED_HEADER_SIZE];
    read_at(reader, 0, &mut header)?;
    if !header.starts_with(MAGIC) {
        return Err(malformed("invalid magic"));
    }

    let base_address = u64::from(word(&header, 0x104));
    let header_size = u64::from(word(&header, 0x108));
    let image_size = u64::from(word(&header, 0x10c));
    let fixed_header_size = u64::from(word(&header, 0x110));
    let section_count = word(&header, 0x11c);
    let section_table_address = u64::from(word(&header, 0x120));
    let image_end = base_address + image_size;
    let header_end = base_address + header_size;
    if fixed_header_size < FIXED_HEADER_SIZE as u64
        || fixed_header_size > header_size
        || header_size > file_len
        || header_end > image_end
        || image_end > VA_LIMIT
    {
        return Err(malformed("invalid header or image extent"));
    }
    if section_count == 0 {
        return Err(malformed("empty section table"));
    }
    let section_table_file_offset = section_table_address
        .checked_sub(base_address)
        .filter(|offset| *offset >= fixed_header_size)
        .ok_or_else(|| malformed("section table starts outside the header data"))?;
    let section_table_size = u64::from(section_count) * SECTION_HEADER_SIZE as u64;
    if section_table_file_offset + section_table_size > header_size {
        return Err(malformed(
            "section table extends beyond the declared headers",
        ));
    }
    if section_count > MAX_SECTIONS {
        return Err(unsupported("section count exceeds the inspection limit"));
    }

    let mut records = vec![0; section_table_size as usize];
    read_at(reader, section_table_file_offset, &mut records)?;
    let mut sections = Vec::with_capacity(section_count as usize);
    for (index, record) in records.chunks_exact(SECTION_HEADER_SIZE).enumerate() {
        let flags = word(record, 0);
        let address = u64::from(word(record, 4));
        let memory_size = u64::from(word(record, 8));
        let file_offset = u64::from(word(record, 12));
        let file_size = u64::from(word(record, 16));
        if address < header_end || address + memory_size > image_end {
            return Err(malformed(format!(
                "section {index} has an invalid virtual extent"
            )));
        }
        if file_size > 0 && (file_offset < header_size || file_offset + file_size > file_len) {
            return Err(malformed(format!(
                "section {index} has an invalid file extent"
            )));
        }
        if file_size > memory_size {
            return Err(unsupported(format!(
                "section {index} raw bytes exceed its declared virtual size"
            )));
        }

        let name_address = u64::from(word(record, 20));
        let name_file_offset = name_address
            .checked_sub(base_address)
            .filter(|offset| *offset >= fixed_header_size && *offset < header_size)
            .ok_or_else(|| malformed(format!("section {index} name lies outside the headers")))?;
        let name_raw = read_section_name(reader, name_file_offset, header_size)?;
        let mut digest_hex = String::with_capacity(40);
        for byte in &record[36..56] {
            let _ = write!(digest_hex, "{byte:02x}");
        }
        sections.push(XbeSection {
            name: String::from_utf8_lossy(&name_raw).into_owned(),
            name_raw,
            name_file_offset,
            address,
            memory_size,
            file_offset,
            file_size,
            zero_fill_size: memory_size - file_size,
            flags,
            writable: flags & WRITABLE != 0,
            executable: flags & EXECUTABLE != 0,
            header_offset: section_table_file_offset + (index * SECTION_HEADER_SIZE) as u64,
            digest_hex,
        });
    }
    check_disjoint(
        sections
            .iter()
            .map(|section| section.address..section.address + section.memory_size),
        "virtual",
    )?;
    check_disjoint(
        sections
            .iter()
            .map(|section| section.file_offset..section.file_offset + section.file_size),
        "file",
    )?;

    let entry_encoded = word(&header, ENTRY_OFFSET);
    let resolve = |encoding: EntryEncoding| {
        let address = u64::from(entry_encoded ^ encoding.entry_mask());
        let (file_offset, _) = backed_address(
            sections.iter().filter(|section| section.executable),
            address,
        )?;
        Some((address, file_offset, encoding))
    };
    let (entry, entry_file_offset, entry_encoding) = match (
        resolve(EntryEncoding::Retail),
        resolve(EntryEncoding::Debug),
    ) {
        (Some(entry), None) | (None, Some(entry)) => entry,
        (None, None) => {
            return Err(unsupported(
                "entry does not resolve to backed executable bytes",
            ));
        }
        (Some(_), Some(_)) => return Err(unsupported("ambiguous retail and debug entries")),
    };

    let kernel_thunks = read_kernel_thunks(
        reader,
        word(&header, KERNEL_THUNK_OFFSET),
        entry_encoding,
        base_address..header_end,
        &sections,
    );
    Ok(XbeInfo {
        base_address,
        header_size,
        image_size,
        section_table_file_offset,
        entry_encoded,
        entry,
        entry_file_offset,
        entry_encoding,
        non_kernel_import_directory: word(&header, 0x15c),
        sections,
        kernel_thunks,
    })
}

fn read_section_name(
    reader: &mut (impl Read + Seek),
    offset: u64,
    header_size: u64,
) -> Result<Vec<u8>> {
    let mut bytes = [0; MAX_NAME_BYTES + 1];
    let limit = (header_size - offset).min(bytes.len() as u64) as usize;
    read_at(reader, offset, &mut bytes[..limit])?;
    match bytes[..limit].iter().position(|&byte| byte == 0) {
        Some(end) => Ok(bytes[..end].to_vec()),
        None if limit == bytes.len() => {
            Err(unsupported("section name exceeds the inspection limit"))
        }
        None => Err(malformed(
            "section name is not terminated within the headers",
        )),
    }
}

fn check_disjoint(ranges: impl Iterator<Item = Range<u64>>, space: &str) -> Result<()> {
    let mut ranges: Vec<_> = ranges.filter(|range| !range.is_empty()).collect();
    ranges.sort_unstable_by_key(|range| range.start);
    if ranges.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return Err(malformed(format!("overlapping section {space} extents")));
    }
    Ok(())
}

fn backed_address<'a>(
    sections: impl Iterator<Item = &'a XbeSection>,
    address: u64,
) -> Option<(u64, u64)> {
    for section in sections {
        if let Some(delta) = address
            .checked_sub(section.address)
            .filter(|delta| *delta < section.file_size)
        {
            return Some((section.file_offset + delta, section.file_size - delta));
        }
    }
    None
}

fn read_kernel_thunks(
    reader: &mut (impl Read + Seek),
    encoded: u32,
    encoding: EntryEncoding,
    header: Range<u64>,
    sections: &[XbeSection],
) -> KernelThunkTable {
    let address = u64::from(encoded ^ encoding.thunk_mask());
    let mut table = KernelThunkTable {
        encoded,
        encoded_file_offset: KERNEL_THUNK_OFFSET as u64,
        address: None,
        file_offset: None,
        entries: Vec::new(),
        terminator_file_offset: None,
        status: KernelThunkStatus::Absent,
        reason: None,
    };
    if encoded == 0 || address == 0 {
        return table;
    }
    table.address = Some(address);
    let backed = if header.contains(&address) {
        Some((address - header.start, header.end - address))
    } else {
        backed_address(sections.iter(), address)
    };
    let Some((file_offset, available)) = backed else {
        table.status = KernelThunkStatus::Unsupported;
        table.reason = Some("kernel thunk address is outside mapped file-backed bytes");
        return table;
    };
    table.file_offset = Some(file_offset);
    let available_words = available / 4;
    let word_count = available_words.min(MAX_KERNEL_THUNKS as u64 + 1) as usize;
    let mut bytes = vec![0; word_count * 4];
    if read_at(reader, file_offset, &mut bytes).is_err() {
        table.status = KernelThunkStatus::Failed;
        table.reason = Some("could not read the kernel thunk table");
        return table;
    }
    for (index, slot) in bytes.chunks_exact(4).enumerate() {
        let delta = (index * 4) as u64;
        let raw = word(slot, 0);
        if raw == 0 {
            table.status = KernelThunkStatus::Complete;
            table.terminator_file_offset = Some(file_offset + delta);
            return table;
        }
        if index == MAX_KERNEL_THUNKS {
            table.status = KernelThunkStatus::Partial;
            table.reason = Some("kernel thunk table exceeds the inspection limit");
            return table;
        }
        let ordinal = raw & !ORDINAL_FLAG;
        if raw & ORDINAL_FLAG == 0 || ordinal == 0 {
            table.status = KernelThunkStatus::Unsupported;
            table.reason = Some("kernel thunk table contains a non-ordinal slot");
            return table;
        }
        table.entries.push(XbeKernelImport {
            address: address + delta,
            file_offset: file_offset + delta,
            raw,
            ordinal,
        });
    }

    table.status = KernelThunkStatus::Failed;
    table.reason = Some("kernel thunk table has no terminator in its backed extent");
    table
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, bytes: &mut [u8]) -> Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    match reader.read_exact(bytes) {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            Err(malformed("truncated file data"))
        }
        result => result.map_err(Into::into),
    }
}

fn malformed(reason: impl Into<String>) -> anyhow::Error {
    ParseError::Malformed(reason.into()).into()
}

fn unsupported(reason: impl Into<String>) -> anyhow::Error {
    ParseError::Unsupported(reason.into()).into()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const BASE: u32 = 0x10000;
    const HEADER_LEN: u32 = 0x240;
    const TABLE: usize = 0x180;
    const TEXT_RECORD: usize = TABLE + SECTION_HEADER_SIZE;
    const TEXT_ADDR: u32 = 0x11000;
    const TEXT_OFFSET: usize = 0x280;
    const DATA_ADDR: u32 = 0x13000;
    const DATA_OFFSET: usize = 0x300;

    fn set_word(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture(encoding: EntryEncoding) -> Vec<u8> {
        let mut bytes = vec![0; 0x340];
        bytes[..4].copy_from_slice(MAGIC);
        for (offset, value) in [
            (0x104, BASE),
            (0x108, HEADER_LEN),
            (0x10c, 0x4000),
            (0x110, FIXED_HEADER_SIZE as u32),
            (0x11c, 2),
            (0x120, BASE + TABLE as u32),
            (ENTRY_OFFSET, (TEXT_ADDR + 5) ^ encoding.entry_mask()),
            (KERNEL_THUNK_OFFSET, (DATA_ADDR + 4) ^ encoding.thunk_mask()),
            (0x15c, 0x13020),
        ] {
            set_word(&mut bytes, offset, value);
        }

        // Deliberately list the data section before text in the section table.
        for (record, values) in [
            (
                TABLE,
                [3, DATA_ADDR, 0x60, DATA_OFFSET as u32, 0x30, BASE + 0x200],
            ),
            (
                TEXT_RECORD,
                [6, TEXT_ADDR, 0x40, TEXT_OFFSET as u32, 0x20, BASE + 0x210],
            ),
        ] {
            for (index, value) in values.into_iter().enumerate() {
                set_word(&mut bytes, record + index * 4, value);
            }
        }
        bytes[0x200..0x206].copy_from_slice(b".data\0");
        bytes[0x210..0x216].copy_from_slice(b".text\0");
        bytes[TEXT_RECORD + 36] = 0xab;
        bytes[TEXT_OFFSET + 5] = 0x50;
        set_word(&mut bytes, DATA_OFFSET + 4, 0x8000_0034);
        set_word(&mut bytes, DATA_OFFSET + 8, 0x8000_0111);
        bytes
    }

    fn parse_bytes(bytes: &[u8]) -> Result<XbeInfo> {
        parse(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    fn export_fixture() -> Vec<u8> {
        let mut bytes = fixture(EntryEncoding::Retail);
        bytes.resize(0x480, 0);
        bytes[0x200..0x209].copy_from_slice(b".edataxb\0");
        bytes[DATA_OFFSET..].fill(0);
        set_word(&mut bytes, KERNEL_THUNK_OFFSET, 0);
        set_word(&mut bytes, TABLE + 8, 0x200);
        set_word(&mut bytes, TABLE + 16, 0x180);
        let rva = DATA_ADDR - BASE;
        for (offset, value) in [
            (12, rva + 0x40),
            (16, 17),
            (20, 4),
            (24, 2),
            (28, rva + 0x50),
            (32, rva + 0x70),
            (36, rva + 0x78),
            (0x54, TEXT_ADDR - BASE + 5),
            (0x58, 0x30),
            (0x5c, TEXT_ADDR - BASE + 9),
            (0x70, rva + 0x90),
            (0x74, rva + 0xa0),
        ] {
            set_word(&mut bytes, DATA_OFFSET + offset, value);
        }
        bytes[DATA_OFFSET + 0x78..DATA_OFFSET + 0x7c].copy_from_slice(&[1, 0, 1, 0]);
        bytes[DATA_OFFSET + 0x40..DATA_OFFSET + 0x4c].copy_from_slice(b"fixture.xbe\0");
        bytes[DATA_OFFSET + 0x90..DATA_OFFSET + 0x97].copy_from_slice(b"Native\0");
        bytes[DATA_OFFSET + 0xa0..DATA_OFFSET + 0xa6].copy_from_slice(b"Alias\0");
        bytes
    }

    fn read_exports(bytes: &[u8]) -> XbeExportTable {
        let header = parse_bytes(bytes).unwrap();
        parse_exports(&mut Cursor::new(bytes), &header).unwrap()
    }

    #[test]
    fn nxdk_export_entries_keep_exact_named_and_ordinal_only_positions() {
        let table = read_exports(&export_fixture());
        assert_eq!(table.status, XbeExportStatus::Complete);
        assert_eq!(table.address_slot_count, Some(4));
        assert_eq!(table.name_pointer_count, Some(2));
        assert_eq!(table.directory_file_offset, Some(DATA_OFFSET as u64));
        assert_eq!(table.image_name.as_deref(), Some("fixture.xbe"));
        assert_eq!(
            table.image_name_file_offset,
            Some((DATA_OFFSET + 0x40) as u64)
        );
        assert_eq!((table.hole_slots, table.data_slots), (1, 1));
        assert_eq!(table.entries.len(), 2);
        let first = &table.entries[0];
        assert_eq!(
            (first.address, first.target_rva, first.ordinal),
            (0x11005, 0x1005, 18)
        );
        assert_eq!(first.address_file_offset, (DATA_OFFSET + 0x54) as u64);
        assert_eq!(first.target_file_offset, (TEXT_OFFSET + 5) as u64);
        assert_eq!(
            first.names[0],
            XbeExportName {
                name: "Native".into(),
                file_offset: (DATA_OFFSET + 0x90) as u64,
                pointer_file_offset: (DATA_OFFSET + 0x70) as u64,
                ordinal_file_offset: (DATA_OFFSET + 0x78) as u64,
            }
        );
        assert_eq!(first.names[1].name, "Alias");
        assert_eq!(table.entries[1].ordinal, 20);
        assert!(table.entries[1].names.is_empty());
    }

    #[test]
    fn nxdk_exports_exclude_forwarders_and_executable_zero_fill() {
        let mut bytes = export_fixture();
        set_word(&mut bytes, DATA_OFFSET + 0x58, DATA_ADDR - BASE + 0xe0);
        bytes[DATA_OFFSET + 0xe0..DATA_OFFSET + 0xe8].copy_from_slice(b"lib.fun\0");
        set_word(&mut bytes, DATA_OFFSET + 0x5c, TEXT_ADDR - BASE + 0x3f);
        let table = read_exports(&bytes);
        assert_eq!(table.status, XbeExportStatus::Partial);
        assert!(!table.truncated);
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.entries[0].address, 0x11005);
        assert_eq!(table.forwarder_slots, 1);
        assert_eq!(table.unbacked_executable_slots, 1);
    }

    #[test]
    fn nxdk_export_layout_refuses_malformed_arrays_and_targets() {
        for (offset, value) in [
            (16, u32::MAX),
            (28, DATA_ADDR - BASE + 0x17c),
            (32, DATA_ADDR - BASE + 0x54),
            (0x54, u32::MAX),
            (0x54, 0),
            (0x74, DATA_ADDR - BASE + 0x90),
            (0x78, 4),
        ] {
            let mut bytes = export_fixture();
            set_word(&mut bytes, DATA_OFFSET + offset, value);
            let table = read_exports(&bytes);
            assert_eq!(table.status, XbeExportStatus::Failed, "{offset:#x}");
            assert!(!table.truncated);
            assert!(table.entries.is_empty());
            assert!(table.reason.is_some());
        }
    }

    #[test]
    fn nxdk_exports_distinguish_absent_unsupported_and_capped() {
        let absent = read_exports(&fixture(EntryEncoding::Retail));
        assert_eq!(absent, XbeExportTable::default());
        let mut bytes = export_fixture();
        set_word(&mut bytes, DATA_OFFSET, 1);
        let unsupported = read_exports(&bytes);
        assert_eq!(unsupported.status, XbeExportStatus::Unsupported);
        assert!(!unsupported.truncated);
        set_word(&mut bytes, DATA_OFFSET, 0);
        set_word(&mut bytes, DATA_OFFSET + 20, 4097);
        let capped = read_exports(&bytes);
        assert_eq!(capped.status, XbeExportStatus::Partial);
        assert!(capped.truncated);
        assert_eq!(capped.address_slot_count, Some(4097));
        assert!(capped.entries.is_empty());
    }

    #[test]
    fn kernel_transfer_operand_requires_an_unprefixed_absolute_dword_slot() {
        for code in [
            &[0xff, 0x15, 0xe4, 0x40, 0x1f, 0][..],
            &[0xff, 0x25, 0xe4, 0x40, 0x1f, 0],
            &[0xff, 0x14, 0xe5, 0xe4, 0x40, 0x1f, 0],
            &[0xff, 0x24, 0x25, 0xe4, 0x40, 0x1f, 0],
        ] {
            assert_eq!(transfer_slot(code), Some(0x1f40e4), "{code:02x?}");
        }
        for code in [
            &[0xff, 0x15, 0xe4, 0x40, 0x1f][..],
            &[0xff, 0x15, 0xe4, 0x40, 0x1f, 0, 0x90],
            &[0xff, 0x1d, 0xe4, 0x40, 0x1f, 0],
            &[0xff, 0x14, 0x05, 0xe4, 0x40, 0x1f, 0],
            &[0xff, 0x14, 0x23],
            &[0xff, 0xd0],
            &[0x64, 0xff, 0x15, 0xe4, 0x40, 0x1f, 0],
            &[0x66, 0xff, 0x15, 0xe4, 0x40, 0x1f, 0],
            &[0x67, 0xff, 0x16, 0xe4, 0x40],
        ] {
            assert_eq!(transfer_slot(code), None, "{code:02x?}");
        }
    }

    fn parse_error(bytes: &[u8]) -> ParseError {
        parse_bytes(bytes)
            .unwrap_err()
            .downcast::<ParseError>()
            .unwrap()
    }

    #[test]
    fn resolves_retail_and_debug_entries_and_kernel_ordinals() {
        for encoding in [EntryEncoding::Retail, EntryEncoding::Debug] {
            let bytes = fixture(encoding);
            let info = parse_bytes(&bytes).unwrap();
            assert_eq!(info.base_address, u64::from(BASE));
            assert_eq!(info.header_size, u64::from(HEADER_LEN));
            assert_eq!(info.section_table_file_offset, TABLE as u64);
            assert_eq!(info.non_kernel_import_directory, 0x13020);
            assert_eq!(info.entry_encoding, encoding);
            assert_eq!(info.entry_encoded, (TEXT_ADDR + 5) ^ encoding.entry_mask());
            assert_eq!(info.entry, u64::from(TEXT_ADDR + 5));
            assert_eq!(info.entry_file_offset, (TEXT_OFFSET + 5) as u64);
            assert_eq!(bytes[info.entry_file_offset as usize], 0x50);

            let [data, text] = info.sections.as_slice() else {
                panic!("expected two sections");
            };
            assert_eq!(data.name, ".data");
            assert!(data.writable);
            assert!(!data.executable);
            assert_eq!(data.zero_fill_size, 0x30);
            assert_eq!(text.name_raw, b".text");
            assert_eq!(text.name_file_offset, 0x210);
            assert_eq!(text.header_offset, TEXT_RECORD as u64);
            assert!(text.executable);
            assert!(!text.writable);
            assert_eq!(text.file_size, 0x20);
            assert_eq!(text.memory_size, 0x40);
            assert_eq!(text.zero_fill_size, 0x20);
            assert_eq!(text.digest_hex, format!("ab{}", "00".repeat(19)));

            let table = info.kernel_thunks;
            assert_eq!(table.status, KernelThunkStatus::Complete);
            assert_eq!(table.encoded, (DATA_ADDR + 4) ^ encoding.thunk_mask());
            assert_eq!(table.address, Some(u64::from(DATA_ADDR + 4)));
            assert_eq!(table.encoded_file_offset, KERNEL_THUNK_OFFSET as u64);
            assert_eq!(table.file_offset, Some((DATA_OFFSET + 4) as u64));
            assert_eq!(
                table.terminator_file_offset,
                Some((DATA_OFFSET + 12) as u64)
            );
            assert_eq!(
                table.entries,
                [
                    XbeKernelImport {
                        address: u64::from(DATA_ADDR + 4),
                        file_offset: (DATA_OFFSET + 4) as u64,
                        raw: 0x8000_0034,
                        ordinal: 0x34,
                    },
                    XbeKernelImport {
                        address: u64::from(DATA_ADDR + 8),
                        file_offset: (DATA_OFFSET + 8) as u64,
                        raw: 0x8000_0111,
                        ordinal: 0x111,
                    }
                ]
            );
        }
    }

    #[test]
    fn rejects_truncated_headers_and_out_of_bounds_section_data() {
        let encoding = EntryEncoding::Retail;
        let bytes = fixture(encoding);
        assert!(matches!(
            parse_error(&bytes[..100]),
            ParseError::Malformed(_)
        ));
        assert!(matches!(
            parse_error(&bytes[..0x220]),
            ParseError::Malformed(_)
        ));
        assert!(matches!(
            parse_error(&bytes[..0x32f]),
            ParseError::Malformed(_)
        ));
        let mut bytes = bytes;
        set_word(&mut bytes, 0x120, BASE + 0x23f);
        assert!(
            matches!(parse_error(&bytes), ParseError::Malformed(reason) if reason.contains("section table"))
        );
    }

    #[test]
    fn rejects_overlapping_file_and_virtual_extents() {
        for (field, value, reason) in [
            (TABLE + 4, TEXT_ADDR + 8, "overlapping section virtual"),
            (
                TABLE + 12,
                (TEXT_OFFSET + 8) as u32,
                "overlapping section file",
            ),
            (TABLE + 4, BASE + 0x100, "invalid virtual extent"),
            (TABLE + 12, HEADER_LEN - 1, "invalid file extent"),
        ] {
            let mut bytes = fixture(EntryEncoding::Retail);
            set_word(&mut bytes, field, value);
            assert!(
                matches!(parse_error(&bytes), ParseError::Malformed(message) if message.contains(reason))
            );
        }
    }

    #[test]
    fn accepts_adjacent_ranges_and_a_zero_fill_only_section() {
        let mut bytes = fixture(EntryEncoding::Retail);
        set_word(&mut bytes, TABLE + 4, TEXT_ADDR + 0x40);
        set_word(&mut bytes, TABLE + 12, u32::MAX);
        set_word(&mut bytes, TABLE + 16, 0);
        let info = parse_bytes(&bytes).unwrap();
        assert_eq!(info.sections[0].zero_fill_size, 0x60);
        assert_eq!(info.sections[0].file_size, 0);
    }

    #[test]
    fn distinguishes_unsupported_raw_size_and_section_name_limit() {
        let mut bytes = fixture(EntryEncoding::Retail);
        set_word(&mut bytes, TABLE + 8, 0x20);
        assert!(
            matches!(parse_error(&bytes), ParseError::Unsupported(reason) if reason.contains("raw bytes"))
        );

        let mut bytes = fixture(EntryEncoding::Retail);
        bytes[0x227..HEADER_LEN as usize].fill(b'x');
        set_word(&mut bytes, TABLE + 20, BASE + 0x227);
        assert!(
            matches!(parse_error(&bytes), ParseError::Malformed(reason) if reason.contains("not terminated"))
        );

        let mut bytes = fixture(EntryEncoding::Retail);
        set_word(&mut bytes, 0x108, TEXT_OFFSET as u32);
        set_word(&mut bytes, TABLE + 20, BASE + 0x1f0);
        bytes[0x1f0..TEXT_OFFSET].fill(b'x');
        assert!(
            matches!(parse_error(&bytes), ParseError::Unsupported(reason) if reason.contains("name exceeds"))
        );
    }

    #[test]
    fn refuses_unbacked_non_executable_and_ambiguous_entries() {
        let encoding = EntryEncoding::Retail;
        for address in [TEXT_ADDR + 0x20, DATA_ADDR + 8, BASE, 0x50000] {
            let mut bytes = fixture(encoding);
            set_word(&mut bytes, ENTRY_OFFSET, address ^ encoding.entry_mask());
            assert!(
                matches!(parse_error(&bytes), ParseError::Unsupported(reason) if reason.contains("backed executable"))
            );
        }
        let mut bytes = fixture(encoding);
        let other_entry =
            (TEXT_ADDR + 5) ^ encoding.entry_mask() ^ EntryEncoding::Debug.entry_mask();
        set_word(&mut bytes, TABLE, EXECUTABLE);
        set_word(&mut bytes, TABLE + 4, other_entry - 5);
        set_word(&mut bytes, 0x10c, other_entry - BASE + 0x1000);
        assert!(
            matches!(parse_error(&bytes), ParseError::Unsupported(reason) if reason.contains("ambiguous"))
        );
    }

    #[test]
    fn reports_partial_or_unavailable_thunks_without_losing_the_native_image() {
        let encoding = EntryEncoding::Retail;
        let mut bytes = fixture(encoding);
        set_word(&mut bytes, KERNEL_THUNK_OFFSET, 0);
        assert_eq!(
            parse_bytes(&bytes).unwrap().kernel_thunks.status,
            KernelThunkStatus::Absent
        );

        let mut bytes = fixture(encoding);
        set_word(
            &mut bytes,
            KERNEL_THUNK_OFFSET,
            (DATA_ADDR + 0x30) ^ encoding.thunk_mask(),
        );
        let table = parse_bytes(&bytes).unwrap().kernel_thunks;
        assert_eq!(table.status, KernelThunkStatus::Unsupported);
        assert_eq!(table.address, Some(u64::from(DATA_ADDR + 0x30)));
        assert!(table.file_offset.is_none());

        let mut bytes = fixture(encoding);
        set_word(&mut bytes, TABLE + 16, 12);
        let table = parse_bytes(&bytes).unwrap().kernel_thunks;
        assert_eq!(table.status, KernelThunkStatus::Failed);
        assert_eq!(table.entries.len(), 2);
        assert!(table.terminator_file_offset.is_none());

        let mut bytes = fixture(encoding);
        set_word(&mut bytes, DATA_OFFSET + 8, 0x1234);
        let table = parse_bytes(&bytes).unwrap().kernel_thunks;
        assert_eq!(table.status, KernelThunkStatus::Unsupported);
        assert_eq!(table.entries.len(), 1);
    }

    #[test]
    fn kernel_scan_stops_at_its_limit_and_still_accepts_a_boundary_terminator() {
        let encoding = EntryEncoding::Retail;
        let first_slot = DATA_OFFSET + 4;
        let end_slot = first_slot + MAX_KERNEL_THUNKS * 4;
        let mut bytes = fixture(encoding);
        bytes.resize(end_slot + 4, 0);
        set_word(&mut bytes, TABLE + 8, (end_slot + 4 - DATA_OFFSET) as u32);
        set_word(&mut bytes, TABLE + 16, (end_slot + 4 - DATA_OFFSET) as u32);
        set_word(&mut bytes, 0x10c, 0x10000);
        for offset in (first_slot..end_slot).step_by(4) {
            set_word(&mut bytes, offset, 0x8000_0123);
        }
        let complete = parse_bytes(&bytes).unwrap().kernel_thunks;
        assert_eq!(complete.status, KernelThunkStatus::Complete);
        assert_eq!(complete.entries.len(), MAX_KERNEL_THUNKS);
        assert_eq!(complete.terminator_file_offset, Some(end_slot as u64));
        set_word(&mut bytes, end_slot, 0x8000_0124);
        let limited = parse_bytes(&bytes).unwrap().kernel_thunks;
        assert_eq!(limited.status, KernelThunkStatus::Partial);
        assert_eq!(limited.entries.len(), MAX_KERNEL_THUNKS);
        assert!(limited.terminator_file_offset.is_none());
    }
}
