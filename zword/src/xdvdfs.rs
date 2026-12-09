//! XDVDFS directory records and file extents in original Xbox disc images.
//!
//! The volume positions and directory layout follow the XboxDev extract-xiso
//! reader at https://github.com/XboxDev/extract-xiso/blob/master/extract-xiso.c.

use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    io::{self, Read, Seek, SeekFrom, Write},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

const SECTOR_BYTES: usize = 2048;
const VOLUME_DESCRIPTOR: u64 = 32 * SECTOR_BYTES as u64;
const MAGIC: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";
const VOLUME_OFFSETS: [u64; 4] = [0, 0x0fd90000, 0x02080000, 0x18300000];
const RECORD_HEADER_BYTES: usize = 14;
const DIRECTORY_FLAG: u8 = 0x10;
const MAX_DIRECTORY_PREFIX: usize = (u16::MAX as usize + 1) * 4;
const MAX_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_BYTES: usize = 4096;
const MAX_PAGE_SIZE: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    pub volume_offset: u64,
}

impl Layout {
    pub fn sector_size(self) -> u64 {
        SECTOR_BYTES as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscEntry {
    pub index: usize,
    pub path: String,
    pub record_offset: u64,
    pub record_size: u16,
    pub extent_lba: u32,
    pub data_file_offset: u64,
    pub size: u64,
    pub is_directory: bool,
    pub file_identifier: Vec<u8>,
    pub flags: u8,
    pub status: DiscStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscVolume {
    pub descriptor_offset: u64,
    pub root_directory_lba: u32,
    pub root_directory_size: u64,
    pub root_directory_file_offset: u64,
    pub creation_filetime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscPage {
    pub layout: Layout,
    pub status: DiscStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub observed_bytes: u64,
    pub volume: Option<DiscVolume>,
    pub scan_finished: bool,
    pub total_entries: usize,
    pub offset: usize,
    pub entries: Vec<DiscEntry>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, bytes: &mut [u8]) -> io::Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(bytes)
}

pub(crate) enum DescriptorMatch {
    BothMarkers(Layout),
    LeadingMarker(Layout),
}

pub(crate) fn recognize(
    reader: &mut (impl Read + Seek),
    file_len: u64,
) -> io::Result<Option<DescriptorMatch>> {
    let mut first_marker = None;
    let mut signature = [0; MAGIC.len()];
    for volume_offset in VOLUME_OFFSETS {
        let descriptor_offset = volume_offset + VOLUME_DESCRIPTOR;
        if descriptor_offset + MAGIC.len() as u64 > file_len {
            continue;
        }
        read_at(reader, descriptor_offset, &mut signature)?;
        if &signature != MAGIC {
            continue;
        }
        let layout = Layout { volume_offset };
        first_marker.get_or_insert(layout);
        let descriptor_end = descriptor_offset + SECTOR_BYTES as u64;
        if descriptor_end <= file_len {
            read_at(reader, descriptor_end - MAGIC.len() as u64, &mut signature)?;
            if &signature == MAGIC {
                return Ok(Some(DescriptorMatch::BothMarkers(layout)));
            }
        }
    }
    Ok(first_marker.map(DescriptorMatch::LeadingMarker))
}

pub fn detect(reader: &mut (impl Read + Seek), file_len: u64) -> io::Result<Option<Layout>> {
    Ok(recognize(reader, file_len)?.map(|found| match found {
        DescriptorMatch::BothMarkers(layout) | DescriptorMatch::LeadingMarker(layout) => layout,
    }))
}

fn checked_extent(layout: Layout, lba: u32, size: u64, file_len: u64) -> io::Result<u64> {
    let start = layout
        .volume_offset
        .checked_add(u64::from(lba) * layout.sector_size())
        .ok_or_else(|| invalid("XDVDFS extent offset overflows"))?;
    if start > file_len || size > file_len - start {
        return Err(invalid(format!(
            "XDVDFS extent at LBA {lba} with {size} bytes exceeds the image"
        )));
    }
    Ok(start)
}

fn read_volume(
    reader: &mut (impl Read + Seek),
    layout: Layout,
    file_len: u64,
    observed_bytes: &mut u64,
) -> io::Result<DiscVolume> {
    if !VOLUME_OFFSETS.contains(&layout.volume_offset) {
        return Err(unsupported("unsupported XDVDFS volume start"));
    }
    let descriptor_offset = layout.volume_offset + VOLUME_DESCRIPTOR;
    if descriptor_offset + SECTOR_BYTES as u64 > file_len {
        return Err(invalid("XDVDFS volume descriptor is truncated"));
    }
    let mut bytes = [0; SECTOR_BYTES];
    read_at(reader, descriptor_offset, &mut bytes)?;
    *observed_bytes += SECTOR_BYTES as u64;
    if !bytes.starts_with(MAGIC) || !bytes.ends_with(MAGIC) {
        return Err(invalid("XDVDFS volume descriptor markers do not match"));
    }
    let root_directory_lba = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let root_directory_size = u64::from(u32::from_le_bytes(bytes[24..28].try_into().unwrap()));
    let creation_filetime = u64::from_le_bytes(bytes[28..36].try_into().unwrap());
    let root_directory_file_offset =
        checked_extent(layout, root_directory_lba, root_directory_size, file_len)?;
    Ok(DiscVolume {
        descriptor_offset,
        root_directory_lba,
        root_directory_size,
        root_directory_file_offset,
        creation_filetime,
    })
}

struct Record<'a> {
    left: Option<usize>,
    right: Option<usize>,
    offset: usize,
    end: usize,
    lba: u32,
    size: u64,
    flags: u8,
    name: &'a [u8],
}

fn read_record(table: &[u8], offset: usize) -> io::Result<Record<'_>> {
    let name_offset = offset + RECORD_HEADER_BYTES;
    let header = table.get(offset..name_offset).ok_or_else(|| {
        invalid(format!(
            "XDVDFS record header at table offset {offset} is truncated"
        ))
    })?;
    let link = |bytes: &[u8]| -> io::Result<Option<usize>> {
        match u16::from_le_bytes(bytes.try_into().unwrap()) {
            0 => Ok(None),
            u16::MAX => Err(invalid(format!(
                "XDVDFS record at table offset {offset} uses a padding marker as a child"
            ))),
            value => Ok(Some(usize::from(value) * 4)),
        }
    };
    let end = name_offset + usize::from(header[13]);
    let name = table
        .get(name_offset..end)
        .ok_or_else(|| invalid(format!("XDVDFS name at table offset {offset} is truncated")))?;
    if (end - 1) / SECTOR_BYTES != offset / SECTOR_BYTES {
        return Err(invalid(format!(
            "XDVDFS record at table offset {offset} crosses a sector boundary"
        )));
    }
    if name.is_empty()
        || matches!(name, b"." | b"..")
        || name.iter().any(|byte| matches!(byte, 0 | b'/' | b'\\'))
    {
        return Err(invalid(format!(
            "XDVDFS record at table offset {offset} has an invalid path component"
        )));
    }
    Ok(Record {
        left: link(&header[..2])?,
        right: link(&header[2..4])?,
        offset,
        end,
        lba: u32::from_le_bytes(header[4..8].try_into().unwrap()),
        size: u64::from(u32::from_le_bytes(header[8..12].try_into().unwrap())),
        flags: header[12],
        name,
    })
}

fn record_path(parent: &str, name: &[u8]) -> io::Result<String> {
    let mut path = String::from(parent);
    path.push('/');
    for &byte in name {
        match byte {
            b' '..=b'~' if byte != b'%' => path.push(char::from(byte)),
            _ => write!(path, "%{byte:02X}").unwrap(),
        }
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(unsupported("XDVDFS path exceeds the path byte limit"));
    }
    Ok(path)
}

// Directory nodes and allocated data use independent offset spaces.
fn overlaps<K: Copy + Ord, T: Copy>(
    spans: &BTreeMap<K, (K, T)>,
    start: K,
    end: K,
) -> Option<(K, K, T)> {
    if let Some((&previous_start, &(previous_end, value))) = spans.range(..=start).next_back()
        && previous_end > start
    {
        return Some((previous_start, previous_end, value));
    }
    if let Some((&next_start, &(next_end, value))) = spans.range(start..).next()
        && next_start < end
    {
        return Some((next_start, next_end, value));
    }
    None
}

struct Scanner<'a, R> {
    reader: &'a mut R,
    file_len: u64,
    page: DiscPage,
    limit: usize,
    directory_bytes: u64,
    extents: BTreeMap<u64, (u64, bool)>,
}

impl<R: Read + Seek> Scanner<'_, R> {
    fn register_extent(&mut self, start: u64, size: u64, is_directory: bool) -> io::Result<()> {
        if size == 0 {
            return Ok(());
        }
        let end = start + size;
        if let Some((other_start, other_end, other_is_directory)) =
            overlaps(&self.extents, start, end)
        {
            if start == other_start && end == other_end && !is_directory && !other_is_directory {
                return Ok(());
            }
            return Err(invalid(format!(
                "XDVDFS image extents overlap at byte offsets {start} and {other_start}"
            )));
        }
        self.extents.insert(start, (end, is_directory));
        Ok(())
    }

    fn scan(&mut self) -> io::Result<()> {
        let volume = read_volume(
            self.reader,
            self.page.layout,
            self.file_len,
            &mut self.page.observed_bytes,
        )?;
        let root_offset = volume.root_directory_file_offset;
        let root_size = volume.root_directory_size;
        let descriptor_offset = volume.descriptor_offset;
        self.page.volume = Some(volume);
        self.register_extent(descriptor_offset, SECTOR_BYTES as u64, true)?;
        self.register_extent(root_offset, root_size, true)?;
        self.scan_directory(root_offset, root_size, "", 0)
    }

    fn scan_directory(
        &mut self,
        table_offset: u64,
        table_size: u64,
        parent: &str,
        depth: usize,
    ) -> io::Result<()> {
        if table_size == 0 {
            return Ok(());
        }
        if depth >= MAX_DEPTH {
            return Err(unsupported("XDVDFS directory depth exceeds the scan limit"));
        }
        self.directory_bytes += table_size;
        if self.directory_bytes > MAX_DIRECTORY_BYTES {
            return Err(unsupported("XDVDFS directory bytes exceed the scan limit"));
        }
        let mut table = vec![0; table_size.min(MAX_DIRECTORY_PREFIX as u64) as usize];
        read_at(self.reader, table_offset, &mut table)?;
        self.page.observed_bytes += table.len() as u64;
        if table.iter().all(|&byte| byte == 0xff) {
            return Ok(());
        }

        let mut next = Some(0);
        let mut parents = Vec::new();
        let mut spans = BTreeMap::new();
        let mut names = HashSet::new();
        loop {
            while let Some(offset) = next.take() {
                let record = read_record(&table, offset)?;
                if overlaps(&spans, record.offset, record.end).is_some() {
                    return Err(invalid(format!(
                        "XDVDFS directory links repeat or overlap a record at table offset {offset}"
                    )));
                }
                spans.insert(record.offset, (record.end, ()));
                next = record.left;
                parents.push(record);
            }
            let Some(record) = parents.pop() else { break };
            if !names.insert(record.name.to_ascii_lowercase()) {
                return Err(invalid(format!(
                    "duplicate XDVDFS name in directory at image byte {table_offset}"
                )));
            }
            let is_directory = record.flags & DIRECTORY_FLAG != 0;
            let path = record_path(parent, record.name)?;
            let data_offset =
                checked_extent(self.page.layout, record.lba, record.size, self.file_len)?;
            self.register_extent(data_offset, record.size, is_directory)?;
            let index = self.page.total_entries;
            if index >= MAX_ENTRIES {
                return Err(unsupported("XDVDFS entry count exceeds the scan limit"));
            }
            self.page.total_entries += 1;
            if index >= self.page.offset && self.page.entries.len() < self.limit {
                self.page.entries.push(DiscEntry {
                    index,
                    path: path.clone(),
                    record_offset: table_offset + record.offset as u64,
                    record_size: (record.end - record.offset) as u16,
                    extent_lba: record.lba,
                    data_file_offset: data_offset,
                    size: record.size,
                    is_directory,
                    file_identifier: record.name.to_vec(),
                    flags: record.flags,
                    status: DiscStatus::Complete,
                    reason: None,
                });
            }
            if is_directory {
                self.scan_directory(data_offset, record.size, &path, depth + 1)?;
            }
            next = record.right;
        }
        Ok(())
    }
}

fn scan_page(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    layout: Layout,
    offset: usize,
    limit: usize,
) -> (DiscPage, Option<io::Error>) {
    let limit = limit.min(MAX_PAGE_SIZE);
    let mut scanner = Scanner {
        reader,
        file_len,
        limit,
        directory_bytes: 0,
        extents: BTreeMap::new(),
        page: DiscPage {
            layout,
            status: DiscStatus::Complete,
            reason: None,
            observed_bytes: 0,
            volume: None,
            scan_finished: false,
            total_entries: 0,
            offset,
            entries: Vec::new(),
            has_more: false,
            next_offset: None,
        },
    };
    let error = scanner.scan().err();
    let mut page = scanner.page;
    if let Some(error) = &error {
        page.status = match (page.total_entries, error.kind()) {
            (0, io::ErrorKind::Unsupported) => DiscStatus::Unsupported,
            (0, _) => DiscStatus::Failed,
            _ => DiscStatus::Partial,
        };
        page.reason = Some(error.to_string());
    } else {
        page.scan_finished = true;
    }
    let end = offset.saturating_add(page.entries.len());
    page.has_more = end < page.total_entries;
    page.next_offset = (page.has_more && !page.entries.is_empty()).then_some(end);
    (page, error)
}

pub fn inspect(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    layout: Layout,
    offset: usize,
    limit: usize,
) -> Result<DiscPage> {
    Ok(scan_page(reader, file_len, layout, offset, limit).0)
}

pub fn locate(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    layout: Layout,
    index: usize,
) -> Result<DiscEntry> {
    let (page, error) = scan_page(reader, file_len, layout, index, 1);
    if let Some(error) = error {
        return Err(error).context("validating XDVDFS directory tree");
    }
    page.entries
        .into_iter()
        .next()
        .with_context(|| format!("XDVDFS directory entry {index} does not exist"))
}

pub fn copy_entry(
    reader: &mut (impl Read + Seek),
    file_len: u64,
    layout: Layout,
    entry: &DiscEntry,
    out: &mut impl Write,
) -> Result<u64> {
    ensure!(!entry.is_directory, "XDVDFS entry is a directory");
    ensure!(
        entry.status == DiscStatus::Complete,
        "XDVDFS entry is not eligible for copying"
    );
    let start = checked_extent(layout, entry.extent_lba, entry.size, file_len)?;
    ensure!(
        start == entry.data_file_offset,
        "XDVDFS entry offset changed"
    );
    reader.seek(SeekFrom::Start(start))?;
    let copied = io::copy(&mut reader.take(entry.size), out)?;
    ensure!(
        copied == entry.size,
        "XDVDFS entry was truncated while copying"
    );
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const ROOT_LBA: u32 = 33;
    const ROOT_OFFSET: usize = ROOT_LBA as usize * SECTOR_BYTES;

    fn fixture(root_size: u32, sectors: usize) -> Vec<u8> {
        let mut image = vec![0; sectors * SECTOR_BYTES];
        let descriptor = &mut image[VOLUME_DESCRIPTOR as usize..ROOT_OFFSET];
        descriptor[..MAGIC.len()].copy_from_slice(MAGIC);
        descriptor[20..24].copy_from_slice(&ROOT_LBA.to_le_bytes());
        descriptor[24..28].copy_from_slice(&root_size.to_le_bytes());
        descriptor[28..36].copy_from_slice(&12_345u64.to_le_bytes());
        descriptor[SECTOR_BYTES - MAGIC.len()..].copy_from_slice(MAGIC);
        image
    }

    fn put_record(
        table: &mut [u8],
        offset: usize,
        children: [u16; 2],
        extent: (u32, u32),
        flags: u8,
        name: &[u8],
    ) {
        let bytes = &mut table[offset..offset + RECORD_HEADER_BYTES + name.len()];
        bytes[..2].copy_from_slice(&children[0].to_le_bytes());
        bytes[2..4].copy_from_slice(&children[1].to_le_bytes());
        bytes[4..8].copy_from_slice(&extent.0.to_le_bytes());
        bytes[8..12].copy_from_slice(&extent.1.to_le_bytes());
        bytes[12] = flags;
        bytes[13] = name.len() as u8;
        bytes[14..].copy_from_slice(name);
    }

    fn page(image: &[u8], offset: usize, limit: usize) -> DiscPage {
        let mut reader = Cursor::new(image);
        let length = image.len() as u64;
        let layout = detect(&mut reader, length).unwrap().unwrap();
        inspect(&mut reader, length, layout, offset, limit).unwrap()
    }

    #[test]
    fn pages_the_tree_then_copies_the_selected_file() {
        let mut image = fixture(72, 39);
        let table = &mut image[ROOT_OFFSET..ROOT_OFFSET + 72];
        put_record(table, 0, [6, 12], (36, 3), 0x20, b"middle");
        put_record(table, 24, [0, 0], (34, 36), DIRECTORY_FLAG, b"dir");
        put_record(table, 48, [0, 0], (37, 4), 0x21, b"z");
        let nested_offset = 34 * SECTOR_BYTES;
        put_record(
            &mut image[nested_offset..nested_offset + 36],
            0,
            [0, 0],
            (35, 2),
            0x20,
            b"raw%\xE9",
        );
        image[37 * SECTOR_BYTES..37 * SECTOR_BYTES + 4].copy_from_slice(b"data");
        let first = page(&image, 0, 2);
        assert_eq!(first.status, DiscStatus::Complete);
        assert!(first.scan_finished);
        assert_eq!(first.total_entries, 4);
        assert_eq!(first.next_offset, Some(2));
        assert_eq!(first.observed_bytes, SECTOR_BYTES as u64 + 72 + 36);
        assert_eq!(first.volume.unwrap().creation_filetime, 12_345);
        assert_eq!(first.entries[0].path, "/dir");
        assert!(first.entries[0].is_directory);
        assert_eq!(first.entries[1].path, "/dir/raw%25%E9");
        assert_eq!(first.entries[1].file_identifier, b"raw%\xE9");
        assert_eq!(first.entries[1].record_offset, nested_offset as u64);

        let second = page(&image, 2, 2);
        assert!(!second.has_more);
        assert_eq!(second.entries[0].path, "/middle");
        assert_eq!(second.entries[1].path, "/z");
        assert_eq!(second.entries[1].record_offset, (ROOT_OFFSET + 48) as u64);
        assert_eq!(second.entries[1].record_size, 15);
        assert_eq!(second.entries[1].flags, 0x21);

        let mut reader = Cursor::new(&image);
        let length = image.len() as u64;
        let entry = locate(&mut reader, length, second.layout, 3).unwrap();
        let mut data = Vec::new();
        assert_eq!(
            copy_entry(&mut reader, length, second.layout, &entry, &mut data).unwrap(),
            4
        );
        assert_eq!(data, b"data");
        assert!(
            copy_entry(
                &mut reader,
                length,
                first.layout,
                &first.entries[0],
                &mut data
            )
            .is_err()
        );

        let counts = page(&image, 0, 0);
        assert_eq!(counts.total_entries, 4);
        assert!(counts.entries.is_empty());
        assert!(counts.has_more);
        assert_eq!(counts.next_offset, None);
    }

    #[test]
    fn rejects_truncated_descriptor_and_unanchored_signatures() {
        let image = fixture(0, 34);
        let truncated = &image[..ROOT_OFFSET - 1];
        let page = page(truncated, 0, 1);
        assert_eq!(page.status, DiscStatus::Failed);
        assert!(!page.scan_finished);
        assert!(page.reason.unwrap().contains("truncated"));

        let mut image = image;
        image[VOLUME_DESCRIPTOR as usize..VOLUME_DESCRIPTOR as usize + MAGIC.len()].fill(0);
        image[ROOT_OFFSET..ROOT_OFFSET + MAGIC.len()].copy_from_slice(MAGIC);
        assert_eq!(
            detect(&mut Cursor::new(&image), image.len() as u64).unwrap(),
            None
        );
    }

    #[test]
    fn reports_explicit_partial_coverage_for_a_link_cycle() {
        let mut image = fixture(60, 38);
        let table = &mut image[ROOT_OFFSET..ROOT_OFFSET + 60];
        put_record(table, 0, [0, 5], (34, 1), 0x20, b"a");
        put_record(table, 20, [0, 10], (35, 1), 0x20, b"b");
        put_record(table, 40, [5, 0], (36, 1), 0x20, b"c");
        let page = page(&image, 0, 10);
        assert_eq!(page.status, DiscStatus::Partial);
        assert!(!page.scan_finished);
        assert_eq!(page.total_entries, 2);
        assert!(page.reason.unwrap().contains("repeat or overlap"));
        assert!(locate(&mut Cursor::new(&image), image.len() as u64, page.layout, 0).is_err());
    }

    #[test]
    fn rejects_path_components_and_out_of_image_extents() {
        for (name, lba, expected) in [
            (&b"../x"[..], 34, "invalid path component"),
            (&b"file"[..], 34, "exceeds the image"),
            (&b"file"[..], ROOT_LBA, "extents overlap"),
        ] {
            let mut image = fixture(20, 34);
            put_record(&mut image[ROOT_OFFSET..], 0, [0, 0], (lba, 1), 0x20, name);
            let page = page(&image, 0, 1);
            assert_eq!(page.status, DiscStatus::Failed);
            assert!(page.reason.unwrap().contains(expected));
        }
    }

    #[test]
    fn allows_root_padding_and_rejects_records_that_cross_sectors() {
        let mut image = fixture(SECTOR_BYTES as u32, 36);
        image[ROOT_OFFSET..ROOT_OFFSET + SECTOR_BYTES].fill(0xff);
        let empty = page(&image, 0, 1);
        assert_eq!(empty.status, DiscStatus::Complete);
        assert_eq!(empty.total_entries, 0);

        let mut image = fixture(SECTOR_BYTES as u32 + 32, 38);
        let table = &mut image[ROOT_OFFSET..ROOT_OFFSET + SECTOR_BYTES + 32];
        let crossing = SECTOR_BYTES - 12;
        put_record(table, 0, [0, (crossing / 4) as u16], (35, 1), 0x20, b"a");
        put_record(table, crossing, [0, 0], (36, 1), 0x20, b"b");
        let partial = page(&image, 0, 10);
        assert_eq!(partial.status, DiscStatus::Partial);
        assert_eq!(partial.total_entries, 1);
        assert!(
            partial
                .reason
                .unwrap()
                .contains("crosses a sector boundary")
        );
    }
}
