//! Clear outer header fields and metadata packet directory of a Sony PS3 PKG.
//!
//! RPCS3's `Crypto/unpkg.h` and `unpkg.cpp` describe the shared header and
//! big-endian metadata packets. PSL1GHT's `tools/sfo_pkg/pkg.c` shows that the
//! declared metadata range can include bytes after the last packet.

use std::io::{self, Read, Seek, SeekFrom};

use anyhow::{Result, ensure};
use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"\x7fPKG";
const HEADER_FIELDS_BYTES: usize = 0x60;
const MIN_METADATA_OFFSET: u64 = 0xc0;
const PACKET_HEADER_BYTES: u64 = 8;
const ENCRYPTED_FILE_ROW_BYTES: u64 = 0x20;
const MAX_PACKETS: usize = 4_096;
const MAX_PAGE_SIZE: usize = 1_000;
const MAX_VALUE_PREVIEW: usize = 32;
const PLATFORM_PS3: u16 = 0x0001;
const PLATFORM_PSP_VITA: u16 = 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayStationPkgStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PlayStationPkgExtent {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct PlayStationPkgHeader {
    pub release_type: u16,
    pub platform: u16,
    pub metadata: PlayStationPkgExtent,
    pub metadata_count: u32,
    pub declared_file_count: u32,
    pub declared_package_size: u64,
    pub encrypted_data: PlayStationPkgExtent,
    pub content_id_bytes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PlayStationPkgEntry {
    pub index: usize,
    pub packet_offset: u64,
    pub id: u32,
    pub value: PlayStationPkgExtent,
    pub value_prefix: Vec<u8>,
    pub value_prefix_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_big_endian: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayStationPkgPacketIssueKind {
    HeaderOutsideMetadata,
    ValueOutsideMetadata,
    TruncatedHeader,
    TruncatedValue,
}

#[derive(Debug, Serialize)]
pub struct PlayStationPkgPacketIssue {
    pub kind: PlayStationPkgPacketIssueKind,
    pub index: usize,
    pub packet_offset: u64,
    pub available_end: u64,
    pub required_end: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct PlayStationPkgInfo {
    /// Status of the visible header fields and metadata packet directory.
    pub status: PlayStationPkgStatus,
    pub coverage: &'static str,
    /// The encrypted file directory and data are opaque.
    pub payload_status: PlayStationPkgStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_reason: Option<&'static str>,
    pub observed_bytes: u64,
    /// Bytes read by this parser, including any partial read before EOF.
    pub bytes_read: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<PlayStationPkgHeader>,
    pub total_entries: Option<usize>,
    pub verified_entries: usize,
    /// End of the last declared packet, exclusive, when the directory is complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_directory_end: Option<u64>,
    pub offset: usize,
    pub entries: Vec<PlayStationPkgEntry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_issue: Option<PlayStationPkgPacketIssue>,
}

impl PlayStationPkgInfo {
    fn issue(&mut self, status: PlayStationPkgStatus, message: impl Into<String>) {
        self.status = status;
        self.error = Some(message.into());
    }

    fn packet_issue(&mut self, issue: PlayStationPkgPacketIssue) {
        use PlayStationPkgPacketIssueKind as Kind;
        use PlayStationPkgStatus as Status;

        let (status, explanation) = match issue.kind {
            Kind::HeaderOutsideMetadata => (Status::Failed, "header exceeds the metadata range"),
            Kind::ValueOutsideMetadata => (Status::Failed, "value exceeds the metadata range"),
            Kind::TruncatedHeader => (Status::Partial, "header is truncated"),
            Kind::TruncatedValue => (Status::Partial, "value is truncated"),
        };
        self.issue(
            status,
            format!("PS3 PKG metadata packet {} {explanation}", issue.index),
        );
        self.packet_issue = Some(issue);
    }
}

/// Validate the declared directory and return a bounded page of metadata packets.
/// The payload, opaque header extension and trailing metadata bytes are skipped.
pub fn inspect(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<PlayStationPkgInfo> {
    use PlayStationPkgStatus as Status;

    ensure!(
        limit <= MAX_PAGE_SIZE,
        "PlayStation PKG page limit exceeds {MAX_PAGE_SIZE}"
    );
    let mut info = PlayStationPkgInfo {
        status: Status::Complete,
        coverage: "no validated PlayStation PKG header fields",
        payload_status: Status::Unsupported,
        payload_reason: None,
        observed_bytes: file_len,
        bytes_read: 0,
        header: None,
        total_entries: None,
        verified_entries: 0,
        metadata_directory_end: None,
        offset,
        entries: Vec::new(),
        has_more: false,
        next_offset: None,
        error: None,
        packet_issue: None,
    };
    let mut prefix = [0; HEADER_FIELDS_BYTES];
    if file_len >= HEADER_FIELDS_BYTES as u64 {
        info.bytes_read = read_at(reader, 0, &mut prefix)?;
    }
    if info.bytes_read != HEADER_FIELDS_BYTES {
        info.issue(Status::Failed, "truncated PlayStation PKG header fields");
        return Ok(info);
    }
    if !prefix.starts_with(MAGIC) {
        info.issue(Status::Failed, "invalid PlayStation PKG magic");
        return Ok(info);
    }

    let platform = be16(&prefix, 6);
    let release_type = be16(&prefix, 4);
    let metadata = PlayStationPkgExtent {
        offset: u64::from(be32(&prefix, 8)),
        size: u64::from(be32(&prefix, 0x10)),
    };
    let metadata_count = be32(&prefix, 0x0c);
    let total = metadata_count as usize;
    let package_size = be64(&prefix, 0x18);
    let encrypted_data = PlayStationPkgExtent {
        offset: be64(&prefix, 0x20),
        size: be64(&prefix, 0x28),
    };
    let file_count = be32(&prefix, 0x14);
    let content_id_bytes = &prefix[0x30..0x60];
    let content_id = content_id_bytes
        .split(|&byte| byte == 0)
        .next()
        .filter(|text| !text.is_empty() && text.iter().all(u8::is_ascii_graphic))
        .and_then(|text| std::str::from_utf8(text).ok())
        .map(str::to_owned);
    info.coverage = "visible shared outer header fields";
    info.header = Some(PlayStationPkgHeader {
        release_type,
        platform,
        metadata,
        metadata_count,
        declared_file_count: file_count,
        declared_package_size: package_size,
        encrypted_data,
        content_id_bytes: content_id_bytes.to_vec(),
        content_id,
    });

    if platform != PLATFORM_PS3 {
        let message = if platform == PLATFORM_PSP_VITA {
            "PSP/Vita platform packages are unsupported".to_owned()
        } else {
            format!("unknown PlayStation PKG platform {platform:#06x}")
        };
        info.issue(Status::Unsupported, message);
        return Ok(info);
    }
    info.coverage = "visible PS3 outer header fields";
    info.payload_reason = Some("PS3 PKG file directory and data are encrypted");
    info.total_entries = Some(total);
    if !matches!(release_type, 0x0000 | 0x8000) {
        info.issue(
            Status::Unsupported,
            format!("unknown PS3 PKG release type {release_type:#06x}"),
        );
        return Ok(info);
    }

    // Both coordinates originate in u32 fields, so the end fits in u64.
    let metadata_end = metadata.offset + metadata.size;
    let malformed = if metadata.offset < MIN_METADATA_OFFSET {
        Some("PS3 PKG metadata overlaps the fixed outer header")
    } else if metadata_end > encrypted_data.offset {
        Some("PS3 PKG metadata overlaps the declared encrypted data")
    } else if encrypted_data
        .offset
        .checked_add(encrypted_data.size)
        .is_none_or(|end| end > package_size)
    {
        Some("PS3 PKG encrypted data exceeds the declared package range")
    } else if u64::from(metadata_count) * PACKET_HEADER_BYTES > metadata.size {
        Some("PS3 PKG metadata count cannot fit in the declared metadata range")
    } else if file_count > i32::MAX as u32
        || u64::from(file_count) > encrypted_data.size / ENCRYPTED_FILE_ROW_BYTES
    {
        Some("PS3 PKG file count cannot fit in the declared encrypted data")
    } else {
        None
    };
    if let Some(error) = malformed {
        info.issue(Status::Failed, error);
        return Ok(info);
    }
    if total > MAX_PACKETS {
        info.issue(
            Status::Unsupported,
            format!("PS3 PKG metadata count exceeds the catalog bound {MAX_PACKETS}"),
        );
        return Ok(info);
    }

    read_directory(reader, &mut info, metadata, file_len, total, limit)?;
    if info.status == Status::Complete {
        if package_size > file_len {
            info.issue(
                Status::Partial,
                "declared PS3 PKG size exceeds the source length",
            );
        } else if package_size < file_len {
            info.issue(
                Status::Partial,
                "source extends beyond the declared PS3 PKG size",
            );
        }
    }
    Ok(info)
}

fn read_directory(
    reader: &mut (impl Read + Seek),
    info: &mut PlayStationPkgInfo,
    metadata: PlayStationPkgExtent,
    file_len: u64,
    total: usize,
    limit: usize,
) -> Result<()> {
    use PlayStationPkgPacketIssueKind as Kind;

    let metadata_end = metadata.offset + metadata.size;
    let mut packet_offset = metadata.offset;
    let page_end = info.offset.saturating_add(limit).min(total);
    let mut header = [0; PACKET_HEADER_BYTES as usize];
    let mut preview = [0; MAX_VALUE_PREVIEW];
    for index in 0..total {
        let value_offset = packet_offset + PACKET_HEADER_BYTES;
        let mut issue = PlayStationPkgPacketIssue {
            kind: Kind::HeaderOutsideMetadata,
            index,
            packet_offset,
            available_end: metadata_end,
            required_end: value_offset,
            id: None,
        };
        if value_offset > metadata_end {
            info.packet_issue(issue);
            break;
        }
        let bytes_read = if value_offset <= file_len {
            read_at(reader, packet_offset, &mut header)?
        } else {
            0
        };
        info.bytes_read += bytes_read;
        if bytes_read != header.len() {
            issue.kind = Kind::TruncatedHeader;
            issue.available_end = if value_offset > file_len {
                file_len
            } else {
                packet_offset + bytes_read as u64
            };
            info.packet_issue(issue);
            break;
        }
        let id = be32(&header, 0);
        let size = u64::from(be32(&header, 4));
        let value_end = value_offset + size;
        issue.required_end = value_end;
        issue.id = Some(id);
        if value_end > metadata_end {
            issue.kind = Kind::ValueOutsideMetadata;
            info.packet_issue(issue);
            break;
        }
        if value_end > file_len {
            issue.kind = Kind::TruncatedValue;
            issue.available_end = file_len;
            info.packet_issue(issue);
            break;
        }
        if (info.offset..page_end).contains(&index) {
            let preview_size = size.min(MAX_VALUE_PREVIEW as u64) as usize;
            let value_prefix = &mut preview[..preview_size];
            let bytes_read = if value_prefix.is_empty() {
                0
            } else {
                read_at(reader, value_offset, value_prefix)?
            };
            info.bytes_read += bytes_read;
            if bytes_read != preview_size {
                issue.kind = Kind::TruncatedValue;
                issue.available_end = value_offset + bytes_read as u64;
                info.packet_issue(issue);
                break;
            }
            let (name, value_big_endian) = packet_value(id, value_prefix);
            info.entries.push(PlayStationPkgEntry {
                index,
                packet_offset,
                id,
                value: PlayStationPkgExtent {
                    offset: value_offset,
                    size,
                },
                value_prefix: value_prefix.to_vec(),
                value_prefix_complete: size == preview_size as u64,
                name,
                value_big_endian,
            });
        }
        info.verified_entries += 1;
        packet_offset = value_end;
    }
    info.has_more = page_end < info.verified_entries;
    info.next_offset = (limit != 0 && info.has_more).then_some(page_end);
    if info.verified_entries == total && packet_offset <= file_len {
        info.coverage = "visible PS3 outer header fields and metadata packet directory";
        info.metadata_directory_end = Some(packet_offset);
    } else if info.verified_entries > 0 {
        info.coverage = "visible PS3 outer header fields and verified metadata packets";
    }
    Ok(())
}

fn packet_value(id: u32, preview: &[u8]) -> (Option<&'static str>, Option<u64>) {
    let name = match id {
        1 => "drm_type",
        2 => "content_type",
        3 => "package_type",
        4 => "reported_size",
        5 => "package_revision",
        6 => "title_id",
        8 => "software_revision",
        _ => return (None, None),
    };
    let value = match (id, preview.len()) {
        (1..=3, 4) => Some(u64::from(be32(preview, 0))),
        (4, 8) => Some(be64(preview, 0)),
        _ => None,
    };
    (Some(name), value)
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes_read = 0;
    while bytes_read < buffer.len() {
        match reader.read(&mut buffer[bytes_read..]) {
            Ok(0) => break,
            Ok(read) => bytes_read += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(bytes_read)
}

fn be16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().expect("u16 field"))
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("u32 field"))
}

fn be64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("u64 field"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use PlayStationPkgPacketIssueKind as Issue;
    use PlayStationPkgStatus as Status;

    fn fixture() -> Vec<u8> {
        let mut pkg = vec![0; 0x180];
        pkg[..4].copy_from_slice(MAGIC);
        pkg[4..6].copy_from_slice(&0x8000_u16.to_be_bytes());
        pkg[6..8].copy_from_slice(&PLATFORM_PS3.to_be_bytes());
        put32(&mut pkg, 8, 0xc0);
        put32(&mut pkg, 0x0c, 3);
        put32(&mut pkg, 0x10, 0xa0);
        put32(&mut pkg, 0x14, 1);
        put64(&mut pkg, 0x18, 0x180);
        put64(&mut pkg, 0x20, 0x160);
        put64(&mut pkg, 0x28, 0x20);
        pkg[0x30..0x3b].copy_from_slice(b"TEST0000123");
        put32(&mut pkg, 0xc0, 2);
        put32(&mut pkg, 0xc4, 4);
        put32(&mut pkg, 0xc8, 5);
        put32(&mut pkg, 0xcc, 4);
        put32(&mut pkg, 0xd0, 8);
        put64(&mut pkg, 0xd4, 0x123456789);
        put32(&mut pkg, 0xdc, 0x99);
        put32(&mut pkg, 0xe0, 48);
        pkg[0xe4..0x114].fill(0x7f);
        pkg[0x114..0x160].fill(0xa5);
        pkg[0x160..].fill(0xff);
        pkg
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    fn page(pkg: &[u8], offset: usize, limit: usize) -> PlayStationPkgInfo {
        inspect(&mut Cursor::new(pkg), pkg.len() as u64, offset, limit).unwrap()
    }

    #[test]
    fn clear_metadata_pages_preserve_coordinates_and_bound_the_preview() {
        let pkg = fixture();
        let first = page(&pkg, 0, 1);
        assert_eq!(first.status, Status::Complete);
        assert_eq!(first.payload_status, Status::Unsupported);
        assert_eq!(
            first.header.unwrap().content_id.as_deref(),
            Some("TEST0000123")
        );
        assert_eq!(first.total_entries, Some(3));
        assert_eq!(first.verified_entries, 3);
        assert_eq!(first.metadata_directory_end, Some(0x114));
        assert_eq!(first.bytes_read, HEADER_FIELDS_BYTES + 3 * 8 + 4);
        assert!(first.has_more);
        assert_eq!(first.next_offset, Some(1));
        let row = &first.entries[0];
        assert_eq!((row.index, row.packet_offset, row.id), (0, 0xc0, 2));
        assert_eq!((row.value.offset, row.value.size), (0xc8, 4));
        assert_eq!(row.value_prefix, [0, 0, 0, 5]);
        assert_eq!(row.name, Some("content_type"));
        assert_eq!(row.value_big_endian, Some(5));
        assert!(row.value_prefix_complete);

        let remainder = page(&pkg, 1, 2);
        assert_eq!(remainder.status, Status::Complete);
        assert_eq!(
            remainder.bytes_read,
            HEADER_FIELDS_BYTES + 3 * 8 + 8 + MAX_VALUE_PREVIEW
        );
        assert_eq!(remainder.entries[0].value_big_endian, Some(0x123456789));
        let last = &remainder.entries[1];
        assert_eq!((last.index, last.packet_offset, last.id), (2, 0xdc, 0x99));
        assert_eq!((last.value.offset, last.value.size), (0xe4, 48));
        assert_eq!(last.value_prefix, [0x7f; MAX_VALUE_PREVIEW]);
        assert!(!last.value_prefix_complete);
        assert_eq!(last.name, None);
        assert!(!remainder.has_more);
        assert_eq!(remainder.next_offset, None);

        let empty = page(&pkg, 0, 0);
        assert!(empty.entries.is_empty());
        assert!(empty.has_more);
        assert_eq!(empty.next_offset, None);
        let past_end = page(&pkg, usize::MAX, 1);
        assert!(past_end.entries.is_empty());
        assert!(!past_end.has_more);
        assert!(
            inspect(
                &mut Cursor::new(&pkg),
                pkg.len() as u64,
                0,
                MAX_PAGE_SIZE + 1
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_platforms_and_release_types_stop_at_the_header() {
        let mut pkg = fixture();
        for platform in [PLATFORM_PSP_VITA, 0xf001] {
            pkg[6..8].copy_from_slice(&platform.to_be_bytes());
            let result = page(&pkg, 0, 100);
            assert_eq!(result.status, Status::Unsupported);
            assert_eq!(result.header.unwrap().platform, platform);
            assert_eq!(result.bytes_read, HEADER_FIELDS_BYTES);
            assert_eq!(result.total_entries, None);
            assert_eq!(result.payload_reason, None);
        }
        pkg[6..8].copy_from_slice(&PLATFORM_PS3.to_be_bytes());
        pkg[4..6].copy_from_slice(&0x0001_u16.to_be_bytes());
        assert_eq!(page(&pkg, 0, 100).status, Status::Unsupported);
        assert_eq!(page(MAGIC, 0, 100).status, Status::Failed);
    }

    #[test]
    fn malformed_layout_stops_before_reading_metadata() {
        for (offset, value) in [(8, 0x70), (0xc, u32::MAX), (0x10, 0xa1), (0x14, 2)] {
            let mut pkg = fixture();
            put32(&mut pkg, offset, value);
            let result = page(&pkg, 0, 100);
            assert_eq!(result.status, Status::Failed);
            assert!(result.entries.is_empty());
            assert_eq!(result.bytes_read, HEADER_FIELDS_BYTES);
        }
        let mut pkg = fixture();
        put64(&mut pkg, 0x20, u64::MAX);
        assert_eq!(page(&pkg, 0, 100).status, Status::Failed);
    }

    #[test]
    fn possible_but_oversized_directory_stops_at_the_catalog_bound() {
        let mut pkg = fixture();
        let count = MAX_PACKETS + 1;
        let size = count as u64 * PACKET_HEADER_BYTES;
        put32(&mut pkg, 0xc, count as u32);
        put32(&mut pkg, 0x10, size as u32);
        put64(&mut pkg, 0x18, 0xc0 + size + 0x20);
        put64(&mut pkg, 0x20, 0xc0 + size);
        let result = page(&pkg, 0, 100);
        assert_eq!(result.status, Status::Unsupported);
        assert_eq!(result.total_entries, Some(count));
        assert_eq!(result.bytes_read, HEADER_FIELDS_BYTES);
    }

    #[test]
    fn packet_boundary_issues_distinguish_declared_ranges_from_physical_truncation() {
        let pkg = fixture();
        for (file_end, kind, required_end, id) in [
            (0xcf, Issue::TruncatedHeader, 0xd4, None),
            (0xd8, Issue::TruncatedValue, 0xdc, Some(4)),
        ] {
            let result = page(&pkg[..file_end], 0, 100);
            assert_eq!(result.status, Status::Partial);
            assert_eq!(result.entries.len(), 1);
            assert_eq!(result.verified_entries, 1);
            assert_eq!(result.metadata_directory_end, None);
            let issue = result.packet_issue.unwrap();
            assert_eq!(issue.kind, kind);
            assert_eq!(issue.index, 1);
            assert_eq!(issue.packet_offset, 0xcc);
            assert_eq!(issue.available_end, file_end as u64);
            assert_eq!(issue.required_end, required_end);
            assert_eq!(issue.id, id);
        }

        let mut oversized_value = pkg.clone();
        put32(&mut oversized_value, 0xd0, u32::MAX);
        let result = page(&oversized_value, 0, 100);
        assert_eq!(result.status, Status::Failed);
        assert_eq!(result.verified_entries, 1);
        let issue = result.packet_issue.unwrap();
        assert_eq!(issue.kind, Issue::ValueOutsideMetadata);
        assert_eq!(issue.packet_offset, 0xcc);
        assert_eq!(issue.available_end, 0x160);
        assert_eq!(issue.required_end, 0xd4 + u64::from(u32::MAX));

        let mut no_room_for_header = pkg;
        put32(&mut no_room_for_header, 0x10, 0x1f);
        let result = page(&no_room_for_header, 0, 100);
        assert_eq!(result.status, Status::Failed);
        assert_eq!(result.verified_entries, 2);
        assert_eq!(
            result.packet_issue.unwrap().kind,
            Issue::HeaderOutsideMetadata
        );
    }

    #[test]
    fn complete_metadata_survives_a_truncated_payload_and_actual_short_reads_are_counted() {
        let pkg = fixture();
        let result = page(&pkg[..0x170], 0, 100);
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.verified_entries, 3);
        assert_eq!(result.metadata_directory_end, Some(0x114));
        assert!(result.packet_issue.is_none());

        let result = inspect(&mut Cursor::new(&pkg[..0xd8]), pkg.len() as u64, 0, 100).unwrap();
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.bytes_read, HEADER_FIELDS_BYTES + 2 * 8 + 2 * 4);
        let issue = result.packet_issue.unwrap();
        assert_eq!(issue.kind, Issue::TruncatedValue);
        assert_eq!(issue.available_end, 0xd8);
    }
}
