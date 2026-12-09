//! Apple Archive (`AA01`) and its predecessor YAA (`YAA1`) entry listing.
//!
//! Each entry is a little-endian header: magic, a u16 total header size,
//! then fields. A field is a three-letter key and a one-letter subtype:
//!
//! | subtype | value                                        |
//! |---------|----------------------------------------------|
//! | `*`     | none (flag)                                  |
//! | `1 2 4 8` | unsigned integer of that many bytes        |
//! | `A B C` | blob whose u16/u32/u64 size follows; the blob bytes follow the header, in field order |
//! | `P`     | u16 length then a path string                |
//! | `T`     | u64 seconds + u32 nanoseconds                |
//! | `S`     | u64 seconds                                  |
//! | `F`     | digest whose size depends on the key (`CKS` 4, `SH1` 20, `SH2` 32, `SH3` 48, `SH5` 64) |
//!
//! Entries are read sequentially from any `Read`, so a pbzx-compressed
//! archive is listed while it is decoded, one chunk at a time.

use std::io::{self, Read, Write};

use serde::Serialize;

pub const MAX_ENTRY_PAGE: usize = 1024;
pub const DEFAULT_EXTRACT_SCAN_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_EXTRACT_SCAN_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_HEADER: usize = 64 * 1024;
const MAX_FIELDS: usize = 512;
const MAX_STRING: usize = 4096;

pub fn is_apple_archive(prefix: &[u8]) -> bool {
    prefix.starts_with(b"AA01") || prefix.starts_with(b"YAA1")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveEntry {
    pub index: usize,
    /// Offset of the entry header in the (decoded) archive stream.
    pub header_offset: u64,
    pub magic: String,
    /// `TYP` value: `F` file, `D` directory, `L` symlink, `M` metadata, and others.
    pub entry_type: Option<char>,
    pub path: Option<String>,
    pub link: Option<String>,
    pub mode: Option<u64>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    pub flags: Option<u64>,
    /// `YOP` operation code of update archives, when present.
    pub operation: Option<char>,
    pub data_size: Option<u64>,
    pub data_offset: Option<u64>,
    pub blob_bytes: u64,
    pub keys: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ArchivePage {
    pub status: ArchiveStatus,
    pub offset: usize,
    pub entries: Vec<ArchiveEntry>,
    /// Entries seen before stopping. Equals the archive's entry count when complete.
    pub entries_scanned: usize,
    pub next_offset: Option<usize>,
    pub bytes_scanned: u64,
    pub reason: Option<String>,
}

struct Counting<R> {
    inner: R,
    position: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.position += count as u64;
        Ok(count)
    }
}

enum Next {
    Entry(ArchiveEntry),
    End,
}

fn read_entry(
    reader: &mut Counting<impl Read>,
    index: usize,
) -> Result<Next, (ArchiveStatus, String)> {
    let header_offset = reader.position;
    let mut fixed = [0u8; 6];
    let mut got = 0;
    while got < fixed.len() {
        match reader.read(&mut fixed[got..]) {
            Ok(0) if got == 0 => return Ok(Next::End),
            Ok(0) => return Err((ArchiveStatus::Failed, "truncated entry header".into())),
            Ok(count) => got += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err((ArchiveStatus::Failed, error.to_string())),
        }
    }
    if !is_apple_archive(&fixed) {
        return Err((
            ArchiveStatus::Failed,
            "entry lacks the AA01/YAA1 magic".into(),
        ));
    }
    let size = usize::from(u16::from_le_bytes([fixed[4], fixed[5]]));
    if !(6..=MAX_HEADER).contains(&size) {
        return Err((ArchiveStatus::Failed, "entry header size is invalid".into()));
    }
    let mut header = vec![0; size - 6];
    reader
        .read_exact(&mut header)
        .map_err(|_| (ArchiveStatus::Failed, "truncated entry header".to_string()))?;
    let mut entry = ArchiveEntry {
        index,
        header_offset,
        magic: String::from_utf8_lossy(&fixed[..4]).into_owned(),
        entry_type: None,
        path: None,
        link: None,
        mode: None,
        uid: None,
        gid: None,
        flags: None,
        operation: None,
        data_size: None,
        data_offset: None,
        blob_bytes: 0,
        keys: Vec::new(),
    };
    let mut pos = 0;
    let bad = |reason: &str| (ArchiveStatus::Failed, reason.to_string());
    fn take<'h>(
        header: &'h [u8],
        pos: &mut usize,
        count: usize,
    ) -> Result<&'h [u8], (ArchiveStatus, String)> {
        let bytes = header.get(*pos..*pos + count).ok_or_else(|| {
            (
                ArchiveStatus::Failed,
                "field runs past its header".to_string(),
            )
        })?;
        *pos += count;
        Ok(bytes)
    }
    let uint = |bytes: &[u8]| {
        let mut value = 0u64;
        for (shift, byte) in bytes.iter().enumerate() {
            value |= u64::from(*byte) << (8 * shift);
        }
        value
    };
    let mut blobs: Vec<(String, u64)> = Vec::new();
    while pos < header.len() {
        if entry.keys.len() >= MAX_FIELDS {
            return Err(bad("too many fields in entry header"));
        }
        let field = take(&header, &mut pos, 4)?;
        let key = String::from_utf8_lossy(&field[..3]).into_owned();
        let subtype = field[3];
        entry.keys.push(format!("{key}{}", subtype as char));
        match subtype {
            b'*' => {}
            b'1' | b'2' | b'4' | b'8' => {
                let value = uint(take(&header, &mut pos, usize::from(subtype - b'0'))?);
                match key.as_str() {
                    "TYP" => entry.entry_type = char::from_u32(value as u32),
                    "YOP" => entry.operation = char::from_u32(value as u32),
                    "MOD" => entry.mode = Some(value),
                    "UID" => entry.uid = Some(value),
                    "GID" => entry.gid = Some(value),
                    "FLG" => entry.flags = Some(value),
                    _ => {}
                }
            }
            b'A' | b'B' | b'C' => {
                let width = match subtype {
                    b'A' => 2,
                    b'B' => 4,
                    _ => 8,
                };
                let value = uint(take(&header, &mut pos, width)?);
                blobs.push((key.clone(), value));
            }
            b'P' => {
                let length = uint(take(&header, &mut pos, 2)?) as usize;
                if length > MAX_STRING {
                    return Err(bad("path field exceeds 4096 bytes"));
                }
                let text = String::from_utf8_lossy(take(&header, &mut pos, length)?).into_owned();
                match key.as_str() {
                    "PAT" => entry.path = Some(text),
                    "LNK" => entry.link = Some(text),
                    _ => {}
                }
            }
            b'T' => {
                take(&header, &mut pos, 12)?;
            }
            b'S' => {
                take(&header, &mut pos, 8)?;
            }
            b'F' => {
                let size = match key.as_str() {
                    "CKS" => 4,
                    "SH1" => 20,
                    "SH2" => 32,
                    "SH3" => 48,
                    "SH5" => 64,
                    _ => {
                        return Err((
                            ArchiveStatus::Unsupported,
                            format!("digest field {key}F has no known size"),
                        ));
                    }
                };
                take(&header, &mut pos, size)?;
            }
            other => {
                return Err((
                    ArchiveStatus::Unsupported,
                    format!(
                        "field subtype {:?} of key {key} is not supported",
                        other as char
                    ),
                ));
            }
        }
    }
    let mut blob_offset = reader.position;
    for (key, size) in &blobs {
        if key == "DAT" {
            entry.data_size = Some(*size);
            entry.data_offset = Some(blob_offset);
        }
        blob_offset = blob_offset.saturating_add(*size);
        entry.blob_bytes = entry.blob_bytes.saturating_add(*size);
    }
    Ok(Next::Entry(entry))
}

fn skip(reader: &mut impl Read, mut count: u64) -> io::Result<()> {
    let mut buffer = [0u8; 64 * 1024];
    while count > 0 {
        let want = count.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..want])?;
        count -= want as u64;
    }
    Ok(())
}

/// List a page of entries. Scanning stops after `max_scan_bytes` of archive stream.
pub fn list(reader: impl Read, offset: usize, limit: usize, max_scan_bytes: u64) -> ArchivePage {
    let mut page = ArchivePage {
        status: ArchiveStatus::Failed,
        offset,
        entries: Vec::new(),
        entries_scanned: 0,
        next_offset: None,
        bytes_scanned: 0,
        reason: None,
    };
    if !(1..=MAX_ENTRY_PAGE).contains(&limit) {
        page.reason = Some(format!("entry page limit must be 1..={MAX_ENTRY_PAGE}"));
        return page;
    }
    let mut reader = Counting {
        inner: reader.take(max_scan_bytes),
        position: 0,
    };
    let mut index = 0;
    loop {
        if reader.position >= max_scan_bytes {
            page.status = ArchiveStatus::Partial;
            page.reason = Some(format!("scan stopped after {max_scan_bytes} bytes"));
            break;
        }
        match read_entry(&mut reader, index) {
            Ok(Next::End) => {
                page.status = ArchiveStatus::Complete;
                break;
            }
            Ok(Next::Entry(entry)) => {
                let blobs = entry.blob_bytes;
                if index >= offset {
                    if page.entries.len() == limit {
                        page.next_offset = Some(index);
                        page.status = ArchiveStatus::Complete;
                        break;
                    }
                    page.entries.push(entry);
                }
                index += 1;
                if let Err(error) = skip(&mut reader, blobs) {
                    page.status = if reader.position >= max_scan_bytes {
                        ArchiveStatus::Partial
                    } else if page.entries.is_empty() {
                        ArchiveStatus::Failed
                    } else {
                        ArchiveStatus::Partial
                    };
                    page.reason = Some(if reader.position >= max_scan_bytes {
                        format!("scan stopped after {max_scan_bytes} bytes")
                    } else {
                        format!("entry data is truncated: {error}")
                    });
                    break;
                }
            }
            Err((status, reason)) => {
                let budget_cut_header =
                    reader.position >= max_scan_bytes && reason == "truncated entry header";
                page.status = if budget_cut_header {
                    ArchiveStatus::Partial
                } else if page.entries.is_empty() && status == ArchiveStatus::Failed {
                    ArchiveStatus::Failed
                } else if status == ArchiveStatus::Unsupported {
                    ArchiveStatus::Unsupported
                } else {
                    ArchiveStatus::Partial
                };
                page.reason = Some(if budget_cut_header {
                    format!("scan stopped after {max_scan_bytes} bytes")
                } else {
                    format!("entry {index}: {reason}")
                });
                break;
            }
        }
    }
    page.entries_scanned = index;
    page.bytes_scanned = reader.position;
    page
}

#[derive(Debug, Serialize)]
pub struct ExtractedEntry {
    pub status: ArchiveStatus,
    pub entry: Option<ArchiveEntry>,
    pub bytes_written: u64,
    pub bytes_scanned: u64,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<String>,
}

fn scan_exhausted(mut result: ExtractedEntry, scanned: u64, limit: u64) -> ExtractedEntry {
    result.status = ArchiveStatus::Partial;
    result.bytes_scanned = scanned;
    result.reason = Some(format!(
        "archive entry traversal would exceed max_scan_bytes={limit}"
    ));
    result.retry = Some(if limit < MAX_EXTRACT_SCAN_BYTES {
        format!(
            "Retry archive_entry with a larger max_scan_bytes, at most {MAX_EXTRACT_SCAN_BYTES}"
        )
    } else {
        "The supported scan limit was reached; narrow the source archive before retrying".into()
    });
    result
}

/// Copy the `DAT` blob of entry `index` into `output`.
pub fn extract(
    reader: impl Read,
    index: usize,
    max_bytes: u64,
    max_scan_bytes: u64,
    output: &mut dyn Write,
) -> ExtractedEntry {
    let mut result = ExtractedEntry {
        status: ArchiveStatus::Failed,
        entry: None,
        bytes_written: 0,
        bytes_scanned: 0,
        reason: None,
        retry: None,
    };
    if !(1..=MAX_EXTRACT_SCAN_BYTES).contains(&max_scan_bytes) {
        result.reason = Some(format!(
            "max_scan_bytes must be between 1 and {MAX_EXTRACT_SCAN_BYTES}"
        ));
        return result;
    }
    let mut reader = Counting {
        inner: reader.take(max_scan_bytes),
        position: 0,
    };
    for current in 0..=index {
        if reader.position >= max_scan_bytes {
            return scan_exhausted(result, reader.position, max_scan_bytes);
        }
        let entry = match read_entry(&mut reader, current) {
            Ok(Next::Entry(entry)) => entry,
            Ok(Next::End) => {
                result.reason = Some("entry index is past the end of the archive".into());
                result.bytes_scanned = reader.position;
                return result;
            }
            Err((status, reason)) => {
                if reader.position >= max_scan_bytes && reason == "truncated entry header" {
                    return scan_exhausted(result, reader.position, max_scan_bytes);
                }
                result.status = status;
                result.reason = Some(reason);
                result.bytes_scanned = reader.position;
                return result;
            }
        };
        if current < index {
            if entry.blob_bytes > max_scan_bytes.saturating_sub(reader.position) {
                return scan_exhausted(result, reader.position, max_scan_bytes);
            }
            if let Err(error) = skip(&mut reader, entry.blob_bytes) {
                if reader.position >= max_scan_bytes {
                    return scan_exhausted(result, reader.position, max_scan_bytes);
                }
                result.reason = Some(format!("entry data is truncated: {error}"));
                result.bytes_scanned = reader.position;
                return result;
            }
            continue;
        }
        let (Some(size), Some(data_offset)) = (entry.data_size, entry.data_offset) else {
            result.status = ArchiveStatus::Unsupported;
            result.reason = Some("entry has no DAT blob".into());
            result.entry = Some(entry);
            result.bytes_scanned = reader.position;
            return result;
        };
        if size > max_bytes {
            result.status = ArchiveStatus::Partial;
            result.reason = Some("entry data exceeds the extraction byte limit".into());
            result.entry = Some(entry);
            result.bytes_scanned = reader.position;
            return result;
        }
        let Some(before) = data_offset.checked_sub(reader.position) else {
            result.reason = Some("entry data offset precedes its header".into());
            result.entry = Some(entry);
            result.bytes_scanned = reader.position;
            return result;
        };
        if before
            .checked_add(size)
            .is_none_or(|needed| needed > max_scan_bytes.saturating_sub(reader.position))
        {
            result.entry = Some(entry);
            return scan_exhausted(result, reader.position, max_scan_bytes);
        }
        let copied = skip(&mut reader, before)
            .and_then(|()| io::copy(&mut (&mut reader).take(size), output));
        match copied {
            Ok(count) if count == size => {
                result.status = ArchiveStatus::Complete;
                result.bytes_written = count;
            }
            Ok(count) => {
                result.status = ArchiveStatus::Partial;
                result.bytes_written = count;
                result.reason = Some("entry data is truncated".into());
            }
            Err(error) => result.reason = Some(error.to_string()),
        }
        result.entry = Some(entry);
        result.bytes_scanned = reader.position;
        return result;
    }
    result
}

#[cfg(test)]
pub(crate) mod fixtures {
    /// Build one entry with the documented field encodings.
    pub fn entry(magic: &[u8; 4], kind: u8, path: &str, data: &[u8], extra_hash: bool) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.extend(b"TYP1");
        fields.push(kind);
        fields.extend(b"PATP");
        fields.extend((path.len() as u16).to_le_bytes());
        fields.extend(path.as_bytes());
        fields.extend(b"MOD2");
        fields.extend(0o644u16.to_le_bytes());
        fields.extend(b"MTMT");
        fields.extend([0; 12]);
        if extra_hash {
            fields.extend(b"SH2F");
            fields.extend([0xab; 32]);
        }
        fields.extend(b"XATA");
        fields.extend(3u16.to_le_bytes());
        if kind == b'F' {
            fields.extend(b"DATB");
            fields.extend((data.len() as u32).to_le_bytes());
        }
        let mut header = magic.to_vec();
        header.extend(((fields.len() + 6) as u16).to_le_bytes());
        header.extend(fields);
        header.extend(b"xyz");
        if kind == b'F' {
            header.extend(data);
        }
        header
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::entry;
    use super::*;

    #[test]
    fn lists_and_extracts_entries_by_field_layout() {
        let mut archive = entry(b"AA01", b'D', "usr", b"", false);
        archive.extend(entry(
            b"AA01",
            b'F',
            "usr/lib/dyld",
            b"\xcf\xfa\xed\xfedyld",
            true,
        ));
        archive.extend(entry(b"YAA1", b'F', "System/a", b"hello", false));
        let page = list(&archive[..], 0, 2, 1 << 20);
        assert_eq!(page.status, ArchiveStatus::Complete);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.next_offset, Some(2));
        assert_eq!(page.entries[0].entry_type, Some('D'));
        assert_eq!(page.entries[1].path.as_deref(), Some("usr/lib/dyld"));
        assert_eq!(page.entries[1].data_size, Some(8));
        assert_eq!(page.entries[1].mode, Some(0o644));
        let rest = list(&archive[..], 2, 10, 1 << 20);
        assert_eq!(rest.entries[0].magic, "YAA1");
        assert_eq!(rest.next_offset, None);
        assert_eq!(rest.entries_scanned, 3);

        let mut out = Vec::new();
        let extracted = extract(&archive[..], 1, 64, 1 << 20, &mut out);
        assert_eq!(extracted.status, ArchiveStatus::Complete);
        assert_eq!(out, b"\xcf\xfa\xed\xfedyld");
        let mut out = Vec::new();
        assert_eq!(
            extract(&archive[..], 2, 64, 1 << 20, &mut out).status,
            ArchiveStatus::Complete
        );
        assert_eq!(out, b"hello");
        assert_eq!(
            extract(&archive[..], 0, 64, 1 << 20, &mut Vec::new()).status,
            ArchiveStatus::Unsupported
        );
    }

    #[test]
    fn extraction_scan_budget_bounds_preceding_and_target_data() {
        let first = entry(b"AA01", b'F', "large", &[0x31; 128], false);
        let second = entry(b"AA01", b'F', "target", b"done", false);
        let first_header = u64::from(u16::from_le_bytes([first[4], first[5]]));
        let second_header = u64::from(u16::from_le_bytes([second[4], second[5]]));
        let first_entry_size = first.len() as u64;
        let mut archive = first;
        archive.extend(second);

        let mut reader = io::Cursor::new(&archive);
        let mut output = Vec::new();
        let limited = extract(&mut reader, 0, 128, first_header - 1, &mut output);
        assert_eq!(limited.status, ArchiveStatus::Partial);
        assert_eq!(limited.bytes_scanned, first_header - 1);
        assert_eq!(reader.position(), first_header - 1);
        assert!(output.is_empty());

        let mut reader = io::Cursor::new(&archive);
        let limited = extract(&mut reader, 1, 4, first_header + 127, &mut output);
        assert_eq!(limited.status, ArchiveStatus::Partial);
        assert_eq!(limited.bytes_scanned, first_header);
        assert_eq!(reader.position(), first_header);
        assert_eq!(limited.bytes_written, 0);
        assert!(limited.retry.as_deref().unwrap().contains("max_scan_bytes"));
        assert!(output.is_empty());

        let target_header_end = first_entry_size + second_header;
        let mut reader = io::Cursor::new(&archive);
        let limited = extract(&mut reader, 1, 4, target_header_end + 6, &mut output);
        assert_eq!(limited.status, ArchiveStatus::Partial);
        assert_eq!(limited.bytes_scanned, target_header_end);
        assert_eq!(reader.position(), target_header_end);
        assert!(output.is_empty());

        let mut reader = io::Cursor::new(&archive);
        let complete = extract(&mut reader, 1, 4, target_header_end + 7, &mut output);
        assert_eq!(complete.status, ArchiveStatus::Complete);
        assert_eq!(complete.bytes_scanned, target_header_end + 7);
        assert_eq!(complete.bytes_written, 4);
        assert_eq!(output, b"done");
        assert_eq!(complete.retry, None);
    }

    #[test]
    fn hostile_archives_stop_with_explicit_states() {
        let good = entry(b"AA01", b'F', "a", b"abc", false);
        assert_eq!(
            list(&good[..good.len() - 1], 0, 4, 1 << 20).status,
            ArchiveStatus::Partial
        );
        let mut bad_size = good.clone();
        bad_size[4] = 3;
        bad_size[5] = 0;
        assert_eq!(
            list(&bad_size[..], 0, 4, 1 << 20).status,
            ArchiveStatus::Failed
        );
        let mut unknown = good.clone();
        unknown[9] = b'Z';
        assert_eq!(
            list(&unknown[..], 0, 4, 1 << 20).status,
            ArchiveStatus::Unsupported
        );
        assert_eq!(
            list(&b"junk"[..], 0, 4, 1 << 20).status,
            ArchiveStatus::Failed
        );
    }

    #[test]
    fn scan_budget_limits_header_and_blob_reads() {
        let archive = entry(b"AA01", b'F', "a", &[0x5a; 128], false);
        let header_size = u64::from(u16::from_le_bytes([archive[4], archive[5]]));
        let budget = header_size + 4;
        let mut reader = io::Cursor::new(archive);
        let page = list(&mut reader, 0, 4, budget);
        assert_eq!(page.status, ArchiveStatus::Partial);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries_scanned, 1);
        assert_eq!(page.entries[0].data_size, Some(128));
        assert_eq!(page.bytes_scanned, budget);
        assert_eq!(reader.position(), budget);
        assert_eq!(page.next_offset, None);
        let expected_reason = format!("scan stopped after {budget} bytes");
        assert_eq!(page.reason.as_deref(), Some(expected_reason.as_str()));

        let mut reader = io::Cursor::new(entry(b"AA01", b'F', "a", b"", false));
        let page = list(&mut reader, 0, 1, 3);
        assert_eq!(page.status, ArchiveStatus::Partial);
        assert_eq!(page.bytes_scanned, 3);
        assert_eq!(reader.position(), 3);

        let mut reader = io::Cursor::new(entry(b"AA01", b'F', "a", b"", false));
        let header_size = u64::from(u16::from_le_bytes([
            reader.get_ref()[4],
            reader.get_ref()[5],
        ]));
        let page = list(&mut reader, 0, 1, header_size - 1);
        assert_eq!(page.status, ArchiveStatus::Partial);
        assert_eq!(page.bytes_scanned, header_size - 1);
        assert_eq!(reader.position(), header_size - 1);

        let mut bad_magic = entry(b"AA01", b'F', "a", b"", false);
        bad_magic[0] = b'X';
        let page = list(&bad_magic[..], 0, 1, 6);
        assert_eq!(page.status, ArchiveStatus::Failed);
        assert_eq!(page.bytes_scanned, 6);
        assert!(page.reason.as_deref().unwrap().contains("magic"));
    }
}
