use std::io::{self, Read, Seek, SeekFrom};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"SLB2";
const BLOCK_SIZE: u64 = 512;
const HEADER_SIZE: usize = 0x20;
const ENTRY_SIZE: usize = 0x30;
const MAX_TABLE_ENTRIES: usize = 65_536;
const MAX_PAGE_SIZE: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Slb2Status {
    Complete,
    Unsupported,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct Slb2Entry {
    pub index: usize,
    pub table_offset: u64,
    pub start_block: u32,
    pub offset: u64,
    pub size: u64,
    pub name: String,
    pub name_bytes: [u8; 32],
}

#[derive(Debug, Serialize)]
pub struct Slb2Info {
    pub status: Slb2Status,
    pub coverage: &'static str,
    pub payload_status: Slb2Status,
    pub version: Option<u32>,
    pub flags: Option<u32>,
    pub declared_blocks: Option<u32>,
    pub observed_blocks: u64,
    pub observed_bytes: u64,
    pub total_entries: Option<usize>,
    pub offset: usize,
    pub entries: Vec<Slb2Entry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Slb2Info {
    fn failed(mut self, message: impl Into<String>) -> Self {
        self.status = Slb2Status::Failed;
        self.coverage = "outer inventory failed";
        self.error = Some(message.into());
        self
    }

    fn unsupported(mut self, message: impl Into<String>) -> Self {
        self.status = Slb2Status::Unsupported;
        self.coverage = "recognized outer magic";
        self.error = Some(message.into());
        self
    }
}

pub fn inspect(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    offset: usize,
    limit: usize,
) -> Result<Slb2Info> {
    ensure!(
        limit <= MAX_PAGE_SIZE,
        "SLB2 page limit exceeds {MAX_PAGE_SIZE}"
    );
    let mut info = Slb2Info {
        status: Slb2Status::Complete,
        coverage: "outer header and member table only",
        payload_status: Slb2Status::Unsupported,
        version: None,
        flags: None,
        declared_blocks: None,
        observed_blocks: file_len / BLOCK_SIZE,
        observed_bytes: file_len,
        total_entries: None,
        offset,
        entries: Vec::new(),
        has_more: false,
        next_offset: None,
        error: None,
    };
    reader
        .seek(SeekFrom::Start(0))
        .context("seeking to SLB2 header")?;

    let mut header = [0_u8; HEADER_SIZE];
    if file_len < 8 || !read_field(reader, &mut header[..8])? {
        return Ok(info.failed("truncated SLB2 magic or version"));
    }
    if &header[..4] != MAGIC {
        return Ok(info.failed("invalid SLB2 magic"));
    }
    let version = le_u32(&header[4..8]);
    info.version = Some(version);
    if version != 3 {
        return Ok(info.unsupported(format!("SLB2 version {version} is unsupported")));
    }
    if file_len < HEADER_SIZE as u64 || !read_field(reader, &mut header[8..])? {
        return Ok(info.failed("truncated SLB2 v3 header"));
    }

    let total_entries = le_u32(&header[12..16]) as usize;
    let declared_blocks = le_u32(&header[16..20]);
    info.flags = Some(le_u32(&header[8..12]));
    info.declared_blocks = Some(declared_blocks);
    info.total_entries = Some(total_entries);
    let declared_bytes = u64::from(declared_blocks) * BLOCK_SIZE;
    if declared_bytes != file_len {
        return Ok(info.failed(format!(
            "SLB2 header declares {declared_bytes} bytes, source length is {file_len}"
        )));
    }
    let table_bytes = total_entries as u64 * ENTRY_SIZE as u64;
    let table_end = HEADER_SIZE as u64 + table_bytes;
    if table_end > file_len {
        return Ok(info.failed("SLB2 member table exceeds source length"));
    }
    if total_entries > MAX_TABLE_ENTRIES {
        return Ok(info.unsupported(format!(
            "SLB2 member count exceeds the supported limit of {MAX_TABLE_ENTRIES}"
        )));
    }

    let mut table = vec![0; table_bytes as usize];
    if !read_field(reader, &mut table)? {
        return Ok(info.failed("truncated SLB2 member table"));
    }
    let page_end = offset.saturating_add(limit).min(total_entries);
    let mut entries = Vec::with_capacity(page_end.saturating_sub(offset));
    let mut ranges = Vec::with_capacity(total_entries);
    for (index, record) in table.chunks_exact(ENTRY_SIZE).enumerate() {
        let start_block = le_u32(&record[..4]);
        let member_offset = u64::from(start_block) * BLOCK_SIZE;
        let size = u64::from(le_u32(&record[4..8]));
        let end = member_offset + size;
        if member_offset < table_end || end > file_len {
            return Ok(info.failed(format!(
                "SLB2 member {index} range [{member_offset}, {end}) overlaps the table or exceeds the source"
            )));
        }
        let name_bytes: [u8; 32] = record[16..].try_into().expect("SLB2 name field");
        let name_end = name_bytes.iter().position(|&byte| byte == 0).unwrap_or(32);
        if name_end == 0 {
            return Ok(info.failed(format!("SLB2 member {index} has an empty name")));
        }
        if size != 0 {
            ranges.push((member_offset, end, index));
        }
        if (offset..page_end).contains(&index) {
            entries.push(Slb2Entry {
                index,
                table_offset: (HEADER_SIZE + index * ENTRY_SIZE) as u64,
                start_block,
                offset: member_offset,
                size,
                name: String::from_utf8_lossy(&name_bytes[..name_end]).into_owned(),
                name_bytes,
            });
        }
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        let (_, first_end, first_index) = pair[0];
        let (second_start, _, second_index) = pair[1];
        if first_end > second_start {
            return Ok(info.failed(format!(
                "SLB2 member {first_index} overlaps member {second_index}"
            )));
        }
    }
    info.entries = entries;
    info.has_more = page_end < total_entries;
    info.next_offset = (info.has_more && limit != 0).then_some(page_end);
    Ok(info)
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("SLB2 u32 field"))
}

fn read_field(reader: &mut impl Read, bytes: &mut [u8]) -> Result<bool> {
    match reader.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error).context("reading SLB2 metadata"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 0xc00];
        bytes[..4].copy_from_slice(MAGIC);
        put_u32(&mut bytes, 4, 3);
        put_u32(&mut bytes, 8, 0x1010000);
        put_u32(&mut bytes, 12, 2);
        put_u32(&mut bytes, 16, 6);
        put_u32(&mut bytes, 0x20, 2);
        put_u32(&mut bytes, 0x24, 0x580);
        bytes[0x30..0x3e].copy_from_slice(b"PS5UPDATE1.PUP");
        put_u32(&mut bytes, 0x50, 5);
        put_u32(&mut bytes, 0x54, 0x101);
        bytes[0x60..0x6e].copy_from_slice(b"PS5UPDATE2.PUP");
        bytes
    }

    #[test]
    fn inventory_reads_and_pages_only_the_outer_table() {
        let bytes = fixture();
        let prefix = &bytes[..0x80];
        let first = inspect(&mut Cursor::new(prefix), bytes.len() as u64, 0, 1).unwrap();
        assert_eq!(first.status, Slb2Status::Complete);
        assert_eq!(first.payload_status, Slb2Status::Unsupported);
        assert_eq!(first.flags, Some(0x1010000));
        assert_eq!(first.declared_blocks, Some(6));
        assert_eq!(first.observed_blocks, 6);
        assert_eq!(first.total_entries, Some(2));
        assert_eq!(first.next_offset, Some(1));
        assert_eq!(first.entries[0].name, "PS5UPDATE1.PUP");
        assert_eq!(first.entries[0].offset, 0x400);

        let second = inspect(&mut Cursor::new(prefix), bytes.len() as u64, 1, 1).unwrap();
        assert!(!second.has_more);
        assert_eq!(second.entries[0].table_offset, 0x50);
        assert_eq!(second.entries[0].offset, 0xa00);
        assert_eq!(second.entries[0].size, 0x101);
        assert_eq!(&second.entries[0].name_bytes[..14], b"PS5UPDATE2.PUP");
    }

    #[test]
    fn validation_checks_truncated_and_off_page_records() {
        let mut bytes = fixture();
        let len = bytes.len() as u64;
        let truncated = inspect(&mut Cursor::new(&bytes[..0x40]), len, 0, 1).unwrap();
        assert_eq!(truncated.status, Slb2Status::Failed);
        assert_eq!(
            truncated.error.as_deref(),
            Some("truncated SLB2 member table")
        );

        put_u32(&mut bytes, 0x50, 4);
        let overlap = inspect(&mut Cursor::new(&bytes), len, 0, 1).unwrap();
        assert_eq!(overlap.status, Slb2Status::Failed);
        assert_eq!(
            overlap.error.as_deref(),
            Some("SLB2 member 0 overlaps member 1")
        );
        assert!(overlap.entries.is_empty());
    }

    #[test]
    fn other_versions_do_not_use_the_v3_layout() {
        let bytes = b"SLB2\x04\x00\x00\x00";
        let result = inspect(&mut Cursor::new(bytes), bytes.len() as u64, 0, 5).unwrap();
        assert_eq!(result.status, Slb2Status::Unsupported);
        assert_eq!(result.version, Some(4));
        assert_eq!(result.total_entries, None);
        assert!(result.entries.is_empty());
    }
}
