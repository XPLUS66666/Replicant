//! Bounded reader for the clear PlayStation PSF metadata format.
//!
//! Layout and value types follow RPCS3 PSF.h/PSF.cpp (3bfac607760d) and
//! LibOrbisPkg SFO/ParamSfo.cs (643477263b26). Format 0x0004 is retained as
//! bytes because these readers differ on its text semantics.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};

use anyhow::{Result, ensure};
use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"\0PSF";
const VERSION: u32 = 0x101;
const HEADER_BYTES: usize = 0x14;
const ROW_BYTES: usize = 0x10;
const MAX_ROWS: usize = 4_096;
const MAX_PAGE_SIZE: usize = 1_000;
const MAX_KEY_BYTES: usize = 256;
const MAX_VALUE_PREVIEW: usize = 256;
const MAX_UTF8_BYTES: usize = 1_024;
const FORMAT_BYTES: u16 = 0x0004;
const FORMAT_UTF8: u16 = 0x0204;
const FORMAT_U32: u16 = 0x0404;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayStationSfoStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PlayStationSfoExtent {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct PlayStationSfoHeader {
    pub extent: PlayStationSfoExtent,
    pub bytes: [u8; HEADER_BYTES],
    pub version: u32,
    pub index_table: PlayStationSfoExtent,
    pub key_table: PlayStationSfoExtent,
    /// The observed file remainder from the declared data table offset.
    pub data_table: PlayStationSfoExtent,
    pub entry_count: u32,
}

#[derive(Debug, Serialize)]
pub struct PlayStationSfoKey {
    pub offset: u64,
    /// Length including the original NUL, when found within the preview.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<usize>,
    pub bytes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayStationSfoValueKind {
    Bytes,
    Utf8,
    U32,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct PlayStationSfoValue {
    pub kind: PlayStationSfoValueKind,
    pub offset: u64,
    pub length: u32,
    pub max_length: u32,
    pub bytes: Vec<u8>,
    pub bytes_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integer: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminator_offset: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayStationSfoIssue {
    KeyOutsideTable,
    TruncatedKey,
    KeyPreviewLimit,
    MissingKeyTerminator,
    EmptyKey,
    InvalidKeyUtf8,
    DuplicateKey,
    LengthExceedsCapacity,
    TruncatedValue,
    TruncatedCapacity,
    OverlappingValueCapacity,
    UnknownFormat,
    InvalidIntegerSize,
    Utf8PreviewLimit,
    MissingValueTerminator,
    NonzeroBytesAfterTerminator,
    InvalidValueUtf8,
}

impl PlayStationSfoIssue {
    fn status(self) -> PlayStationSfoStatus {
        use PlayStationSfoStatus as Status;

        match self {
            Self::KeyOutsideTable
            | Self::MissingKeyTerminator
            | Self::EmptyKey
            | Self::DuplicateKey
            | Self::LengthExceedsCapacity
            | Self::OverlappingValueCapacity => Status::Failed,
            Self::UnknownFormat => Status::Unsupported,
            _ => Status::Partial,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PlayStationSfoEntry {
    pub index: usize,
    pub row_offset: u64,
    pub row_bytes: [u8; ROW_BYTES],
    pub key_relative_offset: u16,
    pub value_relative_offset: u32,
    pub format: u16,
    pub key: PlayStationSfoKey,
    pub value: PlayStationSfoValue,
    pub status: PlayStationSfoStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<PlayStationSfoIssue>,
}

impl PlayStationSfoEntry {
    fn issue(&mut self, issue: PlayStationSfoIssue) {
        use PlayStationSfoStatus as Status;

        self.status = match (self.status, issue.status()) {
            (Status::Failed, _) | (_, Status::Failed) => Status::Failed,
            (Status::Partial, _) | (_, Status::Partial) => Status::Partial,
            (_, status) => status,
        };
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PlayStationSfoInfo {
    pub status: PlayStationSfoStatus,
    pub coverage: &'static str,
    pub observed_bytes: u64,
    pub bytes_read: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<PlayStationSfoHeader>,
    pub total_entries: Option<usize>,
    /// Count of complete raw index rows observed, including rows with issues.
    pub verified_entries: usize,
    /// Structural issues across all readable rows and value-content issues in the requested page.
    pub entries_with_issues: usize,
    pub offset: usize,
    pub entries: Vec<PlayStationSfoEntry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Check the index and key table, then return the requested bounded value
/// previews. Text contents and encoding on other pages are outside this call.
pub fn inspect(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<PlayStationSfoInfo> {
    use PlayStationSfoStatus as Status;

    ensure!(
        limit <= MAX_PAGE_SIZE,
        "PlayStation SFO page limit exceeds {MAX_PAGE_SIZE}"
    );
    let mut info = PlayStationSfoInfo {
        status: Status::Failed,
        coverage: "no validated PSF header",
        observed_bytes: file_len,
        bytes_read: 0,
        header: None,
        total_entries: None,
        verified_entries: 0,
        entries_with_issues: 0,
        offset,
        entries: Vec::new(),
        has_more: false,
        next_offset: None,
        error: None,
    };
    let mut header_bytes = [0; HEADER_BYTES];
    if file_len >= HEADER_BYTES as u64 {
        info.bytes_read = read_at(reader, 0, &mut header_bytes)?;
    }
    if info.bytes_read != HEADER_BYTES {
        info.error = Some("truncated PSF header".to_owned());
        return Ok(info);
    }
    if !header_bytes.starts_with(MAGIC) {
        info.error = Some("invalid PSF magic".to_owned());
        return Ok(info);
    }

    let version = le32(&header_bytes, 4);
    let keys_offset = u64::from(le32(&header_bytes, 8));
    let data_offset = u64::from(le32(&header_bytes, 12));
    let entry_count = le32(&header_bytes, 16);
    let total = entry_count as usize;
    let index_table = PlayStationSfoExtent {
        offset: HEADER_BYTES as u64,
        size: u64::from(entry_count) * ROW_BYTES as u64,
    };
    let key_table = PlayStationSfoExtent {
        offset: keys_offset,
        size: data_offset.saturating_sub(keys_offset),
    };
    info.header = Some(PlayStationSfoHeader {
        extent: PlayStationSfoExtent {
            offset: 0,
            size: HEADER_BYTES as u64,
        },
        bytes: header_bytes,
        version,
        index_table,
        key_table,
        data_table: PlayStationSfoExtent {
            offset: data_offset,
            size: file_len.saturating_sub(data_offset),
        },
        entry_count,
    });
    info.total_entries = Some(total);
    info.coverage = "visible PSF header";
    if version != VERSION {
        info.status = Status::Unsupported;
        info.error = Some(format!("unsupported PSF version {version:#010x}"));
        return Ok(info);
    }
    if index_table.offset + index_table.size > keys_offset || keys_offset > data_offset {
        info.error =
            Some("PSF index, key and data table ranges overlap or are out of order".to_owned());
        return Ok(info);
    }
    if total > MAX_ROWS {
        info.status = Status::Unsupported;
        info.error = Some(format!(
            "PSF index count exceeds the catalog bound {MAX_ROWS}"
        ));
        return Ok(info);
    }

    let indices = read_region(reader, index_table, file_len, MAX_ROWS * ROW_BYTES)?;
    let addressable_key_bytes = u16::MAX as usize + MAX_KEY_BYTES;
    let keys = read_region(reader, key_table, file_len, addressable_key_bytes)?;
    info.bytes_read += indices.len() + keys.len();
    info.verified_entries = indices.len() / ROW_BYTES;
    let page_end = offset.saturating_add(limit).min(info.verified_entries);
    let page = offset..page_end;
    let mut names = HashMap::new();
    let mut rows: Vec<PlayStationSfoEntry> = Vec::with_capacity(info.verified_entries);
    for (index, row) in indices.chunks_exact(ROW_BYTES).enumerate() {
        let mut entry = parse_row(index, row, key_table.offset, data_offset, file_len);
        if let Some(key) = observe_key(&mut entry, key_table.size, &keys, page.contains(&index))
            && let Some(previous) = names.insert(key, index)
        {
            rows[previous].issue(PlayStationSfoIssue::DuplicateKey);
            entry.issue(PlayStationSfoIssue::DuplicateKey);
        }
        rows.push(entry);
    }
    check_value_overlap(&mut rows);

    let mut returned = Vec::with_capacity(page_end.saturating_sub(offset));
    for mut row in rows {
        let in_page = page.contains(&row.index);
        if in_page {
            info.bytes_read += observe_value(reader, file_len, &mut row)?;
        }
        if row.status != Status::Complete {
            info.entries_with_issues += 1;
        }
        if in_page {
            returned.push(row);
        }
    }
    info.entries = returned;
    info.has_more = page_end < info.verified_entries;
    info.next_offset = (limit != 0 && info.has_more).then_some(page_end);
    info.coverage = "PSF header, readable index and key bounds, and requested-page value contents";
    info.status = Status::Complete;
    if info.verified_entries != total {
        info.error = Some("truncated PSF index table".to_owned());
    } else if data_offset > file_len {
        info.error = Some("PSF key table or data table start is truncated".to_owned());
    } else if info.entries_with_issues != 0 {
        info.error = Some(format!(
            "{} PSF entries have issues",
            info.entries_with_issues
        ));
    }
    if info.error.is_some() {
        info.status = Status::Partial;
    }
    Ok(info)
}

fn parse_row(
    index: usize,
    row: &[u8],
    keys_offset: u64,
    data_offset: u64,
    file_len: u64,
) -> PlayStationSfoEntry {
    use PlayStationSfoIssue as Issue;
    use PlayStationSfoValueKind as Kind;

    let key_relative_offset = le16(row, 0);
    let format = le16(row, 2);
    let length = le32(row, 4);
    let max_length = le32(row, 8);
    let value_relative_offset = le32(row, 12);
    // Each offset and size comes from at most one u32 field.
    let value_offset = data_offset + u64::from(value_relative_offset);
    let kind = match format {
        FORMAT_BYTES => Kind::Bytes,
        FORMAT_UTF8 => Kind::Utf8,
        FORMAT_U32 => Kind::U32,
        _ => Kind::Unknown,
    };
    let mut entry = PlayStationSfoEntry {
        index,
        row_offset: (HEADER_BYTES + index * ROW_BYTES) as u64,
        row_bytes: row.try_into().expect("PSF index row"),
        key_relative_offset,
        value_relative_offset,
        format,
        key: PlayStationSfoKey {
            offset: keys_offset + u64::from(key_relative_offset),
            length: None,
            bytes: Vec::new(),
            text: None,
        },
        value: PlayStationSfoValue {
            kind,
            offset: value_offset,
            length,
            max_length,
            bytes: Vec::new(),
            bytes_complete: false,
            integer: None,
            text: None,
            terminated: None,
            terminator_offset: None,
        },
        status: PlayStationSfoStatus::Complete,
        issues: Vec::new(),
    };
    if length > max_length {
        entry.issue(Issue::LengthExceedsCapacity);
    }
    if value_offset + u64::from(length) > file_len {
        entry.issue(Issue::TruncatedValue);
    } else if value_offset + u64::from(max_length) > file_len {
        entry.issue(Issue::TruncatedCapacity);
    }
    if kind == Kind::Unknown {
        entry.issue(Issue::UnknownFormat);
    } else if kind == Kind::U32 && (length != 4 || max_length != 4) {
        entry.issue(Issue::InvalidIntegerSize);
    }
    entry
}

fn observe_key<'a>(
    row: &mut PlayStationSfoEntry,
    table_size: u64,
    keys: &'a [u8],
    in_page: bool,
) -> Option<&'a [u8]> {
    use PlayStationSfoIssue as Issue;

    let start = usize::from(row.key_relative_offset);
    if start as u64 >= table_size {
        row.issue(Issue::KeyOutsideTable);
        return None;
    }
    let key = keys.get(start..).unwrap_or(&[]);
    let preview = &key[..key.len().min(MAX_KEY_BYTES)];
    if let Some(end) = preview.iter().position(|byte| *byte == 0) {
        row.key.length = Some(end + 1);
        if in_page {
            row.key.bytes.extend_from_slice(&preview[..=end]);
        }
        let name = &preview[..end];
        if name.is_empty() {
            row.issue(Issue::EmptyKey);
        } else if let Ok(text) = std::str::from_utf8(name) {
            if in_page {
                row.key.text = Some(text.to_owned());
            }
        } else {
            row.issue(Issue::InvalidKeyUtf8);
        }
        return Some(name);
    }
    if in_page {
        row.key.bytes.extend_from_slice(preview);
    }
    let declared_remaining = table_size - start as u64;
    let issue = if preview.len() as u64 == declared_remaining {
        Issue::MissingKeyTerminator
    } else if preview.len() == MAX_KEY_BYTES {
        Issue::KeyPreviewLimit
    } else {
        Issue::TruncatedKey
    };
    row.issue(issue);
    None
}

fn check_value_overlap(rows: &mut [PlayStationSfoEntry]) {
    let mut extents: Vec<_> = rows
        .iter()
        .filter(|row| row.value.max_length != 0)
        .map(|row| {
            let start = row.value.offset;
            (start, start + u64::from(row.value.max_length), row.index)
        })
        .collect();
    extents.sort_unstable();
    let mut previous_end = 0;
    let mut previous_index = 0;
    for (start, end, index) in extents {
        if start < previous_end {
            rows[previous_index].issue(PlayStationSfoIssue::OverlappingValueCapacity);
            rows[index].issue(PlayStationSfoIssue::OverlappingValueCapacity);
        }
        if end > previous_end {
            previous_end = end;
            previous_index = index;
        }
    }
}

fn observe_value(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    row: &mut PlayStationSfoEntry,
) -> io::Result<usize> {
    use PlayStationSfoIssue as Issue;
    use PlayStationSfoValueKind as Kind;

    let extent = PlayStationSfoExtent {
        offset: row.value.offset,
        size: u64::from(row.value.length.min(row.value.max_length)),
    };
    let read_limit = if row.value.kind == Kind::Utf8 && row.status != PlayStationSfoStatus::Failed {
        MAX_UTF8_BYTES
    } else {
        MAX_VALUE_PREVIEW
    };
    let mut bytes = read_region(reader, extent, file_len, read_limit)?;
    let bytes_read = bytes.len();
    let physically_available = extent.size.min(file_len.saturating_sub(extent.offset));
    if bytes_read as u64 != physically_available.min(read_limit as u64) {
        row.issue(Issue::TruncatedValue);
    }
    let complete = bytes_read as u32 == row.value.length && extent.offset <= file_len;
    if row.status != PlayStationSfoStatus::Failed {
        match row.value.kind {
            Kind::U32 if complete && !row.issues.contains(&Issue::InvalidIntegerSize) => {
                row.value.integer = Some(le32(&bytes, 0));
            }
            Kind::Utf8 if complete => decode_text(row, &bytes),
            Kind::Utf8 if physically_available > MAX_UTF8_BYTES as u64 => {
                row.issue(Issue::Utf8PreviewLimit);
            }
            _ => {}
        }
    }
    bytes.truncate(MAX_VALUE_PREVIEW);
    row.value.bytes_complete = complete && bytes.len() == bytes_read;
    row.value.bytes = bytes;
    Ok(bytes_read)
}

fn decode_text(row: &mut PlayStationSfoEntry, bytes: &[u8]) {
    use PlayStationSfoIssue as Issue;

    let terminator = bytes.iter().position(|byte| *byte == 0);
    row.value.terminated = Some(terminator.is_some());
    row.value.terminator_offset = terminator.map(|index| row.value.offset + index as u64);
    let text = if let Some(end) = terminator {
        if bytes[end + 1..].iter().any(|byte| *byte != 0) {
            row.issue(Issue::NonzeroBytesAfterTerminator);
            return;
        }
        &bytes[..end]
    } else {
        row.issue(Issue::MissingValueTerminator);
        bytes
    };
    if let Ok(value) = std::str::from_utf8(text) {
        row.value.text = Some(value.to_owned());
    } else {
        row.issue(Issue::InvalidValueUtf8);
    }
}

fn read_region(
    reader: &mut (impl Read + Seek),
    extent: PlayStationSfoExtent,
    file_len: u64,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let length = extent
        .size
        .min(file_len.saturating_sub(extent.offset))
        .min(limit as u64);
    let mut bytes = vec![0; length as usize];
    if !bytes.is_empty() {
        let read = read_at(reader, extent.offset, &mut bytes)?;
        bytes.truncate(read);
    }
    Ok(bytes)
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut read = 0;
    while read < bytes.len() {
        match reader.read(&mut bytes[read..]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(read)
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("PSF u16"))
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("PSF u32"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use PlayStationSfoIssue as Issue;
    use PlayStationSfoStatus as Status;
    use PlayStationSfoValueKind as Kind;

    const KEYS: usize = 0x44;
    const DATA: usize = 0x54;
    const FIRST: usize = 0x14;
    const SECOND: usize = 0x24;
    const THIRD: usize = 0x34;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; DATA + 20];
        bytes[..4].copy_from_slice(MAGIC);
        put32(&mut bytes, 4, VERSION);
        put32(&mut bytes, 8, KEYS as u32);
        put32(&mut bytes, 12, DATA as u32);
        put32(&mut bytes, 16, 3);
        for (row, key, format, len, max, data) in [
            (FIRST, 0, FORMAT_U32, 4, 4, 0),
            (SECOND, 5, FORMAT_UTF8, 4, 8, 4),
            (THIRD, 10, FORMAT_BYTES, 5, 8, 12),
        ] {
            put16(&mut bytes, row, key);
            put16(&mut bytes, row + 2, format);
            put32(&mut bytes, row + 4, len);
            put32(&mut bytes, row + 8, max);
            put32(&mut bytes, row + 12, data);
        }
        bytes[KEYS..KEYS + 15].copy_from_slice(b"KIND\0NAME\0RAND\0");
        put32(&mut bytes, DATA, 0xa000bcde);
        bytes[DATA + 4..DATA + 8].copy_from_slice(b"A\xc3\xa9\0");
        bytes[DATA + 12..DATA + 17].copy_from_slice(&[0, 1, 0xff, 0x80, 3]);
        bytes
    }

    fn page(bytes: &[u8], offset: usize, limit: usize) -> PlayStationSfoInfo {
        inspect(&mut Cursor::new(bytes), bytes.len() as u64, offset, limit).unwrap()
    }

    #[test]
    fn observed_header_rows_and_primitive_values_match_original_bytes() {
        let bytes = fixture();
        let result = page(&bytes, 0, 1);
        assert_eq!(result.status, Status::Complete);
        let header = result.header.unwrap();
        assert_eq!(header.version, 0x101);
        assert_eq!(header.bytes, bytes[..0x14]);
        assert_eq!(
            (header.index_table.offset, header.index_table.size),
            (0x14, 0x30)
        );
        assert_eq!(
            (header.key_table.offset, header.key_table.size),
            (0x44, 0x10)
        );
        assert_eq!(
            (header.data_table.offset, header.data_table.size),
            (0x54, 20)
        );
        assert_eq!(
            (result.total_entries, result.verified_entries),
            (Some(3), 3)
        );
        assert_eq!(result.bytes_read, DATA + 4);
        assert_eq!(result.next_offset, Some(1));
        let integer = &result.entries[0];
        assert_eq!(integer.row_offset, FIRST as u64);
        assert_eq!(integer.row_bytes, bytes[FIRST..SECOND]);
        assert_eq!(integer.value.offset, DATA as u64);
        assert_eq!(integer.value.integer, Some(0xa000bcde));
        assert_eq!(integer.value.bytes, [0xde, 0xbc, 0, 0xa0]);
        assert_eq!(integer.key.offset, KEYS as u64);
        assert_eq!(integer.key.length, Some(5));
        assert_eq!(integer.key.bytes, b"KIND\0");

        let result = page(&bytes, 1, 100);
        let text = &result.entries[0];
        assert_eq!(text.status, Status::Complete);
        assert_eq!(text.key.text.as_deref(), Some("NAME"));
        assert_eq!(text.value.kind, Kind::Utf8);
        assert_eq!(text.value.text.as_deref(), Some("Aé"));
        assert_eq!(text.value.terminated, Some(true));
        assert_eq!(text.value.terminator_offset, Some(DATA as u64 + 7));
        let array = &result.entries[1];
        assert_eq!(array.value.kind, Kind::Bytes);
        assert_eq!(array.value.text, None);
        assert_eq!(array.value.bytes, [0, 1, 0xff, 0x80, 3]);
        assert_eq!(result.next_offset, None);
        assert!(!result.has_more);
    }

    #[test]
    fn paging_and_unknown_formats_preserve_independent_structure() {
        let mut bytes = fixture();
        put16(&mut bytes, THIRD + 2, 0x7777);
        let first = page(&bytes, 0, 1);
        assert_eq!(first.status, Status::Partial);
        assert_eq!(first.entries_with_issues, 1);
        assert_eq!(first.next_offset, Some(1));
        assert_eq!(first.entries[0].status, Status::Complete);
        let last = page(&bytes, 2, 1);
        assert_eq!(last.entries[0].status, Status::Unsupported);
        assert_eq!(last.entries[0].issues, [Issue::UnknownFormat]);
        assert_eq!(last.entries[0].value.bytes, [0, 1, 0xff, 0x80, 3]);
        assert_eq!(last.entries[0].value.kind, Kind::Unknown);

        let blank = page(&bytes, 0, 0);
        assert_eq!(blank.bytes_read, DATA);
        assert_eq!(blank.next_offset, None);
        assert!(blank.has_more);
        assert!(blank.entries.is_empty());
        assert!(!page(&bytes, usize::MAX, 1).has_more);
        assert!(
            inspect(
                &mut Cursor::new(&bytes),
                bytes.len() as u64,
                0,
                MAX_PAGE_SIZE + 1
            )
            .is_err()
        );
    }

    #[test]
    fn utf8_cutoff_is_separate_from_raw_preview_and_nul_is_observed() {
        let mut bytes = fixture();
        put16(&mut bytes, THIRD + 2, FORMAT_UTF8);
        put32(&mut bytes, THIRD + 4, 401);
        put32(&mut bytes, THIRD + 8, 512);
        bytes.resize(DATA + 12 + 512, 0);
        bytes[DATA + 12..DATA + 413].fill(b'A');
        let result = page(&bytes, 2, 1);
        let row = &result.entries[0];
        assert_eq!(row.status, Status::Partial);
        assert_eq!(row.issues, [Issue::MissingValueTerminator]);
        assert_eq!(row.value.text.as_deref(), Some("A".repeat(401).as_str()));
        assert_eq!(row.value.bytes, [b'A'; MAX_VALUE_PREVIEW]);
        assert!(!row.value.bytes_complete);
        assert_eq!(row.value.terminated, Some(false));
        assert_eq!(row.value.terminator_offset, None);
        assert_eq!(page(&bytes, 0, 2).status, Status::Complete);

        bytes[DATA + 412] = 0;
        let result = page(&bytes, 2, 1);
        assert_eq!(result.status, Status::Complete);
        assert_eq!(result.entries[0].value.text.as_ref().unwrap().len(), 400);
        assert_eq!(
            result.entries[0].value.terminator_offset,
            Some(DATA as u64 + 412)
        );

        put32(&mut bytes, THIRD + 4, 1_025);
        put32(&mut bytes, THIRD + 8, 1_025);
        bytes.resize(DATA + 12 + 1_025, b'A');
        let result = page(&bytes, 2, 1);
        assert_eq!(result.entries[0].issues, [Issue::Utf8PreviewLimit]);
        assert_eq!(result.entries[0].value.terminated, None);
    }

    #[test]
    fn invalid_text_and_overlapping_row_claims_remain_explicit() {
        let mut bytes = fixture();
        bytes[DATA + 5] = 0;
        assert_eq!(
            page(&bytes, 1, 1).entries[0].issues,
            [Issue::NonzeroBytesAfterTerminator]
        );
        bytes[DATA + 5] = 0xff;
        let result = page(&bytes, 1, 1);
        assert_eq!(result.entries[0].issues, [Issue::InvalidValueUtf8]);
        assert_eq!(result.entries[0].value.bytes, [b'A', 0xff, 0xa9, 0]);

        put16(&mut bytes, SECOND, 0);
        put32(&mut bytes, SECOND + 12, 2);
        let result = page(&bytes, 0, 2);
        assert_eq!(result.status, Status::Partial);
        for row in result.entries {
            assert_eq!(row.status, Status::Failed);
            assert!(row.issues.contains(&Issue::DuplicateKey));
            assert!(row.issues.contains(&Issue::OverlappingValueCapacity));
            assert!(!row.value.bytes.is_empty());
            assert_eq!(row.value.integer, None);
        }
    }

    #[test]
    fn rejects_invalid_layout_and_handles_truncated_data_at_exact_offsets() {
        let mut bytes = fixture();
        assert_eq!(page(MAGIC, 0, 100).status, Status::Failed);
        let partial = page(&bytes[..SECOND + 5], 0, 100);
        assert_eq!(partial.status, Status::Partial);
        assert_eq!(partial.verified_entries, 1);
        assert_eq!(partial.entries[0].row_offset, FIRST as u64);

        let partial = page(&bytes[..DATA + 16], 0, 100);
        assert_eq!(partial.verified_entries, 3);
        assert_eq!(partial.status, Status::Partial);
        assert_eq!(partial.entries[2].issues, [Issue::TruncatedValue]);
        assert_eq!(partial.entries[2].value.bytes, [0, 1, 0xff, 0x80]);

        put32(&mut bytes, 12, KEYS as u32 - 1);
        assert_eq!(page(&bytes, 0, 100).status, Status::Failed);
        put32(&mut bytes, 4, 0x999);
        assert_eq!(page(&bytes, 0, 100).status, Status::Unsupported);

        put32(&mut bytes, 4, VERSION);
        let keys = (HEADER_BYTES + (MAX_ROWS + 1) * ROW_BYTES) as u32;
        put32(&mut bytes, 8, keys);
        put32(&mut bytes, 12, keys + 4);
        put32(&mut bytes, 16, MAX_ROWS as u32 + 1);
        assert_eq!(page(&bytes, 0, 100).status, Status::Unsupported);
    }
}
