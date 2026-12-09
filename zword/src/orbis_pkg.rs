//! Bounded catalog of the visible PlayStation 4 CNT package header and entry table.
//!
//! The header and table coordinates follow the published LibOrbisPkg binary
//! template. Encrypted entries and the separately declared PFS image are opaque.

use std::io::{self, Read, Seek, SeekFrom};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"\x7fCNT";
const HEADER_BYTES: usize = 0x438;
const RECORD_BYTES: usize = 0x20;
const MAX_TABLE_ENTRIES: usize = u16::MAX as usize;
const MAX_PAGE_SIZE: usize = 1_000;
const MAX_NAME_TABLE_BYTES: u64 = 1024 * 1024;
const MAX_NAME_BYTES: usize = 255;
const ENTRY_TABLE_ID: u32 = 0x100;
const ENTRY_NAMES_ID: u32 = 0x200;
const ENCRYPTED_FLAG: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrbisPkgStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrbisPkgEntryStatus {
    Visible,
    Encrypted,
    Unsupported,
    Empty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OrbisPkgExtent {
    pub offset: u64,
    pub size: u64,
}

impl OrbisPkgExtent {
    fn end(self) -> Option<u64> {
        self.offset.checked_add(self.size)
    }

    fn within(self, bound: Self) -> bool {
        self.offset >= bound.offset && self.end().zip(bound.end()).is_some_and(|(a, b)| a <= b)
    }

    fn overlaps(self, other: Self) -> bool {
        self.size != 0
            && other.size != 0
            && self
                .end()
                .zip(other.end())
                .is_some_and(|(a, b)| other.offset < a && self.offset < b)
    }
}

#[derive(Debug, Serialize)]
pub struct OrbisPkgHeader {
    pub flags: u32,
    pub entry_count: u32,
    pub sc_entry_count: u16,
    pub repeated_entry_count: u16,
    pub entry_table: OrbisPkgExtent,
    pub main_entry_data_size: u32,
    pub body: OrbisPkgExtent,
    pub content_id_bytes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
    pub drm_type: u32,
    pub content_type: u32,
    pub content_flags: u32,
    pub pfs_image_count: u32,
    pub pfs_flags: u64,
    pub pfs_image: OrbisPkgExtent,
    pub mount_image: OrbisPkgExtent,
    pub declared_package_size: u64,
}

#[derive(Debug, Serialize)]
pub struct OrbisPkgName {
    /// Absolute offset in the input, within the unique clear name table.
    pub offset: u64,
    pub value: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct OrbisPkgMagicWitness {
    pub kind: &'static str,
    pub offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct OrbisPkgEntry {
    pub index: usize,
    pub table_offset: u64,
    pub id: u32,
    pub name_table_offset: u32,
    pub flags1: u32,
    pub flags2: u32,
    pub offset: u64,
    pub size: u64,
    pub reserved: [u8; 8],
    pub encrypted: bool,
    pub payload_status: OrbisPkgEntryStatus,
    pub materializable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<OrbisPkgName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_magic: Option<OrbisPkgMagicWitness>,
}

#[derive(Debug, Serialize)]
pub struct OrbisPkgInfo {
    pub status: OrbisPkgStatus,
    pub coverage: &'static str,
    /// Describes the inner filesystem, independently of the outer table.
    pub payload_status: OrbisPkgStatus,
    pub observed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<OrbisPkgHeader>,
    pub total_entries: Option<usize>,
    pub offset: usize,
    pub entries: Vec<OrbisPkgEntry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl OrbisPkgInfo {
    fn issue(mut self, status: OrbisPkgStatus, message: impl Into<String>) -> Self {
        self.status = status;
        self.coverage = "observed outer header";
        self.error = Some(message.into());
        self
    }
}

#[derive(Clone, Copy)]
struct Row {
    id: u32,
    name_offset: u32,
    flags1: u32,
    flags2: u32,
    extent: OrbisPkgExtent,
    reserved: [u8; 8],
}

impl Row {
    fn read(record: &[u8]) -> Self {
        Self {
            id: be32(record, 0),
            name_offset: be32(record, 4),
            flags1: be32(record, 8),
            flags2: be32(record, 12),
            extent: OrbisPkgExtent {
                offset: u64::from(be32(record, 16)),
                size: u64::from(be32(record, 20)),
            },
            reserved: record[24..32].try_into().expect("CNT reserved field"),
        }
    }

    fn encrypted(self) -> bool {
        self.flags1 & ENCRYPTED_FLAG != 0
    }
}

/// Validate all recorded extents and return a bounded page of outer entries.
/// No member payload is read except the bounded name table and the public
/// metadata prefixes for the returned page.
pub fn inspect(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<OrbisPkgInfo> {
    ensure!(
        limit <= MAX_PAGE_SIZE,
        "Orbis PKG page limit exceeds {MAX_PAGE_SIZE}"
    );
    let mut info = OrbisPkgInfo {
        status: OrbisPkgStatus::Complete,
        coverage: "visible outer header and entry table",
        payload_status: OrbisPkgStatus::Unsupported,
        observed_bytes: file_len,
        header: None,
        total_entries: None,
        offset,
        entries: Vec::new(),
        has_more: false,
        next_offset: None,
        error: None,
    };
    let mut prefix = [0_u8; HEADER_BYTES];
    if file_len < HEADER_BYTES as u64 || !read_at(reader, 0, &mut prefix)? {
        return Ok(info.issue(OrbisPkgStatus::Failed, "truncated CNT outer header"));
    }
    if !prefix.starts_with(MAGIC) {
        return Ok(info.issue(OrbisPkgStatus::Failed, "invalid CNT magic"));
    }

    let entry_count = be32(&prefix, 0x10);
    let content_id_bytes = prefix[0x40..0x70].to_vec();
    let content_id = content_id_bytes
        .split(|&byte| byte == 0)
        .next()
        .filter(|text| !text.is_empty() && text.iter().all(u8::is_ascii_graphic))
        .and_then(|text| std::str::from_utf8(text).ok())
        .map(str::to_owned);
    let header = OrbisPkgHeader {
        flags: be32(&prefix, 4),
        entry_count,
        sc_entry_count: be16(&prefix, 0x14),
        repeated_entry_count: be16(&prefix, 0x16),
        entry_table: OrbisPkgExtent {
            offset: u64::from(be32(&prefix, 0x18)),
            size: u64::from(entry_count) * RECORD_BYTES as u64,
        },
        main_entry_data_size: be32(&prefix, 0x1c),
        body: extent(&prefix, 0x20),
        content_id_bytes,
        content_id,
        drm_type: be32(&prefix, 0x70),
        content_type: be32(&prefix, 0x74),
        content_flags: be32(&prefix, 0x78),
        pfs_image_count: be32(&prefix, 0x404),
        pfs_flags: be64(&prefix, 0x408),
        pfs_image: extent(&prefix, 0x410),
        mount_image: extent(&prefix, 0x420),
        declared_package_size: be64(&prefix, 0x430),
    };
    let source = OrbisPkgExtent {
        offset: 0,
        size: file_len,
    };
    let table = header.entry_table;
    let body = header.body;
    let pfs_image = header.pfs_image;
    let total = entry_count as usize;
    let layout_error = if header.declared_package_size != file_len {
        Some("declared CNT package size differs from the source length")
    } else if !body.within(source)
        || !header.pfs_image.within(source)
        || !header.mount_image.within(source)
    {
        Some("CNT body or declared image exceeds the source range")
    } else if total != 0
        && (body.offset < HEADER_BYTES as u64 || !table.within(body) || table.overlaps(pfs_image))
    {
        Some("CNT body or entry table conflicts with its declared ranges")
    } else {
        None
    };
    let repeated_count = u32::from(header.repeated_entry_count);
    let sc_entry_count = u32::from(header.sc_entry_count);
    info.total_entries = Some(total);
    info.header = Some(header);
    if let Some(error) = layout_error {
        return Ok(info.issue(OrbisPkgStatus::Failed, error));
    }
    if total > MAX_TABLE_ENTRIES {
        return Ok(info.issue(
            OrbisPkgStatus::Unsupported,
            "CNT entry count exceeds the catalog bound",
        ));
    }
    if repeated_count != entry_count || sc_entry_count > entry_count {
        return Ok(info.issue(OrbisPkgStatus::Failed, "inconsistent CNT entry counts"));
    }
    if total == 0 {
        return Ok(info);
    }

    let mut table_data = vec![0; table.size as usize];
    if !read_at(reader, table.offset, &mut table_data)? {
        return Ok(info.issue(OrbisPkgStatus::Failed, "truncated CNT entry table"));
    }
    let rows: Vec<_> = table_data
        .chunks_exact(RECORD_BYTES)
        .map(Row::read)
        .collect();
    let mut extents = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        if row.extent.size == 0 {
            if row.extent.offset > file_len {
                return Ok(info.issue(
                    OrbisPkgStatus::Failed,
                    format!("empty CNT entry {index} starts outside the source"),
                ));
            }
            continue;
        }
        if !row.extent.within(body) {
            return Ok(info.issue(
                OrbisPkgStatus::Failed,
                format!("CNT entry {index} exceeds the body range"),
            ));
        }
        let end = row.extent.offset + row.extent.size;
        if row.extent.overlaps(table)
            && !(row.id == ENTRY_TABLE_ID && row.extent == table && !row.encrypted())
        {
            return Ok(info.issue(
                OrbisPkgStatus::Failed,
                format!("CNT entry {index} overlaps its table"),
            ));
        }
        extents.push((row.extent.offset, end, index));
    }
    extents.sort_unstable();
    for pair in extents.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Ok(info.issue(
                OrbisPkgStatus::Failed,
                format!("CNT entries {} and {} overlap", pair[0].2, pair[1].2),
            ));
        }
    }

    let mut names = None;
    if rows.iter().any(|row| row.name_offset != 0) {
        let mut candidates = rows.iter().filter(|row| row.id == ENTRY_NAMES_ID);
        if let (Some(row), None) = (candidates.next(), candidates.next())
            && !row.encrypted()
            && !row.extent.overlaps(pfs_image)
            && (1..=MAX_NAME_TABLE_BYTES).contains(&row.extent.size)
        {
            let mut bytes = vec![0; row.extent.size as usize];
            if !read_at(reader, row.extent.offset, &mut bytes)? {
                return Ok(info.issue(OrbisPkgStatus::Failed, "truncated CNT name table"));
            }
            names = Some((row.extent.offset, bytes));
        }
        if names.is_none()
            || rows.iter().any(|row| {
                row.name_offset != 0 && name_bytes(names.as_ref(), row.name_offset).is_none()
            })
        {
            info.status = OrbisPkgStatus::Partial;
            info.error =
                Some("one or more CNT names are unavailable or exceed catalog bounds".to_owned());
        }
    }
    let page_end = offset.saturating_add(limit).min(total);
    for index in offset..page_end {
        let row = rows[index];
        let name =
            name_bytes(names.as_ref(), row.name_offset).map(|(address, bytes)| OrbisPkgName {
                offset: address,
                value: String::from_utf8_lossy(bytes).into_owned(),
                bytes: bytes.to_vec(),
            });
        let observed_magic = if row.extent.overlaps(pfs_image) {
            None
        } else {
            observe_public_metadata(reader, row, name.as_ref())?
        };
        let payload_status = if row.encrypted() {
            OrbisPkgEntryStatus::Encrypted
        } else if row.extent.size == 0 {
            OrbisPkgEntryStatus::Empty
        } else if observed_magic.is_some() {
            OrbisPkgEntryStatus::Visible
        } else {
            OrbisPkgEntryStatus::Unsupported
        };
        info.entries.push(OrbisPkgEntry {
            index,
            table_offset: table.offset + (index * RECORD_BYTES) as u64,
            id: row.id,
            name_table_offset: row.name_offset,
            flags1: row.flags1,
            flags2: row.flags2,
            offset: row.extent.offset,
            size: row.extent.size,
            reserved: row.reserved,
            encrypted: row.encrypted(),
            payload_status,
            materializable: observed_magic.is_some(),
            name,
            observed_magic,
        });
    }
    info.has_more = page_end < total;
    info.next_offset = (info.has_more && limit != 0).then_some(page_end);
    Ok(info)
}

fn name_bytes(table: Option<&(u64, Vec<u8>)>, relative: u32) -> Option<(u64, &[u8])> {
    if relative == 0 {
        return None;
    }
    let (base, bytes) = table?;
    let tail = bytes.get(relative as usize..)?;
    let end = tail
        .iter()
        .take(MAX_NAME_BYTES + 1)
        .position(|&byte| byte == 0)?;
    (end != 0).then_some((*base + u64::from(relative), &tail[..end]))
}

fn observe_public_metadata(
    reader: &mut (impl Read + Seek),
    row: Row,
    name: Option<&OrbisPkgName>,
) -> Result<Option<OrbisPkgMagicWitness>> {
    if row.encrypted() {
        return Ok(None);
    }
    let Some(name) = name else { return Ok(None) };
    let (kind, expected): (&str, &[u8]) = match (row.id, name.bytes.as_slice()) {
        (0x1000, b"param.sfo") => ("psf", b"\0PSF"),
        (0x1200, b"icon0.png") | (0x1006, b"pic1.png") => ("png", b"\x89PNG\r\n\x1a\n"),
        _ => return Ok(None),
    };
    if row.extent.size < expected.len() as u64 {
        return Ok(None);
    }
    let mut prefix = [0_u8; 8];
    let prefix = &mut prefix[..expected.len()];
    if !read_at(reader, row.extent.offset, prefix)? || prefix != expected {
        return Ok(None);
    }
    Ok(Some(OrbisPkgMagicWitness {
        kind,
        offset: row.extent.offset,
        bytes: prefix.to_vec(),
    }))
}

fn extent(bytes: &[u8], at: usize) -> OrbisPkgExtent {
    OrbisPkgExtent {
        offset: be64(bytes, at),
        size: be64(bytes, at + 8),
    }
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(bytes[at..at + 2].try_into().expect("CNT u16 field"))
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("CNT u32 field"))
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().expect("CNT u64 field"))
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, bytes: &mut [u8]) -> Result<bool> {
    reader
        .seek(SeekFrom::Start(offset))
        .context("seeking to CNT metadata")?;
    match reader.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error).context("reading CNT metadata"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const TABLE: usize = 0x1200;

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn write_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    fn sample() -> Vec<u8> {
        let mut bytes = vec![0; 0x2000];
        bytes[..4].copy_from_slice(MAGIC);
        write_u32(&mut bytes, 0x10, 3);
        bytes[0x16..0x18].copy_from_slice(&3_u16.to_be_bytes());
        write_u32(&mut bytes, 0x18, TABLE as u32);
        write_u64(&mut bytes, 0x20, 0x1100);
        write_u64(&mut bytes, 0x28, 0x600);
        write_u64(&mut bytes, 0x430, 0x2000);
        let mut row = |index, id, name_offset, offset, size| {
            let at = TABLE + index * RECORD_BYTES;
            write_u32(&mut bytes, at, id);
            write_u32(&mut bytes, at + 4, name_offset);
            write_u32(&mut bytes, at + 16, offset);
            write_u32(&mut bytes, at + 20, size);
        };
        row(0, ENTRY_TABLE_ID, 0, TABLE as u32, 0x60);
        row(1, ENTRY_NAMES_ID, 0, 0x1300, 11);
        row(2, 0x1000, 1, 0x1400, 4);
        bytes[0x1300..0x130b].copy_from_slice(b"\0param.sfo\0");
        bytes[0x1400..0x1404].copy_from_slice(b"\0PSF");
        bytes
    }

    fn page(bytes: &[u8], offset: usize, limit: usize) -> OrbisPkgInfo {
        inspect(&mut Cursor::new(bytes), bytes.len() as u64, offset, limit).unwrap()
    }

    #[test]
    fn pages_visible_rows_with_original_coordinates() {
        let bytes = sample();
        let first = page(&bytes, 0, 2);
        assert_eq!(first.status, OrbisPkgStatus::Complete);
        assert_eq!(first.payload_status, OrbisPkgStatus::Unsupported);
        assert_eq!(first.next_offset, Some(2));
        assert!(first.entries.iter().all(|row| !row.materializable));
        let last = page(&bytes, 2, 2);
        assert_eq!(last.next_offset, None);
        let row = &last.entries[0];
        assert_eq!(row.table_offset, 0x1240);
        assert_eq!(row.name.as_ref().unwrap().offset, 0x1301);
        assert_eq!(row.name.as_ref().unwrap().bytes, b"param.sfo");
        assert_eq!(row.observed_magic.as_ref().unwrap().bytes, b"\0PSF");
        assert!(row.materializable);
    }

    #[test]
    fn encrypted_named_rows_do_not_supply_payload_bytes() {
        let mut bytes = sample();
        write_u32(&mut bytes, TABLE + 2 * RECORD_BYTES + 8, ENCRYPTED_FLAG);
        let info = page(&bytes, 2, 1);
        assert_eq!(info.status, OrbisPkgStatus::Complete);
        let row = &info.entries[0];
        assert_eq!(row.payload_status, OrbisPkgEntryStatus::Encrypted);
        assert!(!row.materializable);
        assert!(row.observed_magic.is_none());
    }

    #[test]
    fn unlabeled_rows_stay_visible_as_table_metadata() {
        let mut bytes = sample();
        write_u32(&mut bytes, TABLE + RECORD_BYTES + 8, ENCRYPTED_FLAG);
        let info = page(&bytes, 2, 1);
        assert_eq!(info.status, OrbisPkgStatus::Partial);
        let row = &info.entries[0];
        assert_eq!(row.name_table_offset, 1);
        assert!(row.name.is_none());
        assert!(!row.materializable);
    }

    #[test]
    fn public_metadata_alias_inside_the_image_stays_opaque() {
        let mut bytes = sample();
        write_u32(&mut bytes, 0x404, 1);
        write_u64(&mut bytes, 0x410, 0x1400);
        write_u64(&mut bytes, 0x418, 4);
        let info = page(&bytes, 2, 1);
        assert_eq!(info.status, OrbisPkgStatus::Complete);
        assert_eq!(
            info.entries[0].payload_status,
            OrbisPkgEntryStatus::Unsupported
        );
        assert!(!info.entries[0].materializable);
    }

    #[test]
    fn overlapping_out_of_page_entry_and_truncation_fail() {
        let mut bytes = sample();
        write_u32(&mut bytes, TABLE + 2 * RECORD_BYTES + 16, 0x1302);
        let overlap = page(&bytes, 0, 1);
        assert_eq!(overlap.status, OrbisPkgStatus::Failed);
        assert!(overlap.entries.is_empty());
        let truncated = page(&sample()[..10], 0, 1);
        assert_eq!(truncated.status, OrbisPkgStatus::Failed);
    }
}
