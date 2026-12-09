//! Bounded, read-only HFS Plus and HFSX catalog and data fork inspection.
//! On-disk offsets follow Apple's HFS Plus Volume Format (TN1150).

use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::{Deserialize, Serialize};

const HEADER_OFFSET: u64 = 1024;
const HEADER_SIZE: usize = 512;
const CATALOG_FORK_OFFSET: usize = 272;
const NODE_DESCRIPTOR_SIZE: usize = 14;
const FORK_SIZE: usize = 80;
const MAX_DEPTH: u16 = 32;
const MAX_PAGE_NODES: usize = 32;
const MAX_PAGE_RECORDS: u32 = 1024;
const MAX_LOCATOR_NODES: usize = 1024;
const MAX_MAP_NODES: usize = 32;
pub const MAX_PAGE_ENTRIES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HfsStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HfsKind {
    HfsPlus,
    Hfsx,
    HfsWrapperOrStandard,
}

#[derive(Debug, Clone, Serialize)]
pub struct HfsVolume {
    pub kind: HfsKind,
    pub status: HfsStatus,
    pub reason: Option<&'static str>,
    pub offset: u64,
    pub length: u64,
    pub geometry: Option<HfsGeometry>,
    #[serde(skip)]
    catalog: Option<Fork>,
    #[serde(skip)]
    special_forks: Vec<Fork>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HfsGeometry {
    pub version: u16,
    pub attributes: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub catalog_logical_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HfsCursor {
    pub node: u32,
    pub record: u16,
    pub scanned_records: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HfsEntryKind {
    Folder,
    File,
}

#[derive(Debug, Serialize)]
pub struct HfsEntry {
    pub locator: HfsCursor,
    pub name: String,
    pub name_utf16: Vec<u16>,
    pub parent_id: u32,
    pub catalog_id: u32,
    pub kind: HfsEntryKind,
    pub data_logical_size: Option<u64>,
    pub data_fork_status: Option<HfsStatus>,
    pub data_fork_reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HfsPage {
    pub status: HfsStatus,
    pub entries: Vec<HfsEntry>,
    pub next_cursor: Option<HfsCursor>,
    pub catalog_leaf_records: u32,
}

#[derive(Debug, Clone)]
struct Fork {
    logical_size: u64,
    total_blocks: u32,
    extents: [(u32, u32); 8],
}

impl Fork {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            logical_size: be64(bytes, 0),
            total_blocks: be32(bytes, 12),
            extents: std::array::from_fn(|index| {
                let offset = 16 + index * 8;
                (be32(bytes, offset), be32(bytes, offset + 4))
            }),
        }
    }

    fn ranges(&self, geometry: &HfsGeometry) -> io::Result<Vec<(u64, u64)>> {
        let block_size = u64::from(geometry.block_size);
        if self.total_blocks > geometry.total_blocks
            || self.logical_size > u64::from(self.total_blocks) * block_size
        {
            return Err(invalid("HFS fork size exceeds its allocation"));
        }

        let mut ranges = Vec::new();
        let mut blocks = 0u32;
        let mut unused = false;
        for (start, count) in self.extents {
            if count == 0 {
                if start != 0 {
                    return Err(invalid("HFS unused extent has a nonzero start block"));
                }
                unused = true;
                continue;
            }
            let end = start
                .checked_add(count)
                .filter(|end| *end <= geometry.total_blocks)
                .ok_or_else(|| invalid("HFS extent falls outside the volume"))?;
            let offset = u64::from(start) * block_size;
            let extent_end = u64::from(end) * block_size;
            let reserved_end_blocks = 1024_u64.div_ceil(block_size);
            if unused
                || offset < HEADER_OFFSET + HEADER_SIZE as u64
                || u64::from(end)
                    > u64::from(geometry.total_blocks).saturating_sub(reserved_end_blocks)
                || ranges.iter().any(|&(other_start, other_length)| {
                    other_start < extent_end && offset < other_start + other_length
                })
            {
                return Err(invalid(
                    "HFS fork has invalid or overlapping inline extents",
                ));
            }
            ranges.push((offset, extent_end - offset));
            blocks = blocks
                .checked_add(count)
                .ok_or_else(|| invalid("HFS extent block count overflow"))?;
        }
        if blocks > self.total_blocks {
            return Err(invalid("HFS inline extents exceed the fork allocation"));
        }
        if blocks < self.total_blocks {
            if unused {
                return Err(invalid("HFS fork allocation is missing inline extents"));
            }
            return Err(unsupported("HFS fork requires extent overflow records"));
        }
        Ok(ranges)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn bad_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn reject_metadata_overlap(
    ranges: &[(u64, u64)],
    geometry: &HfsGeometry,
    metadata: &[Fork],
) -> io::Result<()> {
    let block_size = u64::from(geometry.block_size);
    for fork in metadata {
        for (start, count) in fork.extents.into_iter().filter(|&(_, count)| count != 0) {
            let end = start
                .checked_add(count)
                .filter(|&end| end <= geometry.total_blocks)
                .ok_or_else(|| invalid("HFS metadata extent falls outside the volume"))?;
            if ranges.iter().any(|&(offset, len)| {
                offset < u64::from(end) * block_size && u64::from(start) * block_size < offset + len
            }) {
                return Err(invalid("HFS fork overlaps filesystem metadata"));
            }
        }
    }
    Ok(())
}

fn be16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn be64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// Inspect only the primary header at the given byte range and restore the stream position.
pub fn probe(
    region: &mut (impl Read + Seek),
    offset: u64,
    length: u64,
) -> io::Result<Option<HfsVolume>> {
    let position = region.stream_position()?;
    let result = probe_header(region, offset, length);
    region.seek(SeekFrom::Start(position))?;
    result
}

fn probe_header(
    region: &mut (impl Read + Seek),
    offset: u64,
    length: u64,
) -> io::Result<Option<HfsVolume>> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| bad_input("HFS region overflow"))?;
    if end > region.seek(SeekFrom::End(0))? {
        return Err(bad_input("HFS region extends beyond the input"));
    }
    if length < HEADER_OFFSET + 2 {
        return Ok(None);
    }
    region.seek(SeekFrom::Start(offset + HEADER_OFFSET))?;
    let mut header = [0; HEADER_SIZE];
    region.read_exact(&mut header[..2])?;
    let kind = match &header[..2] {
        b"H+" => HfsKind::HfsPlus,
        b"HX" => HfsKind::Hfsx,
        b"BD" => HfsKind::HfsWrapperOrStandard,
        _ => return Ok(None),
    };
    let mut volume = HfsVolume {
        kind,
        status: HfsStatus::Complete,
        reason: None,
        offset,
        length,
        geometry: None,
        catalog: None,
        special_forks: Vec::new(),
    };
    if kind == HfsKind::HfsWrapperOrStandard {
        volume.status = HfsStatus::Unsupported;
        volume.reason = Some("HFS Standard and HFS-wrapped HFS Plus are unsupported");
        return Ok(Some(volume));
    }
    if length < HEADER_OFFSET + HEADER_SIZE as u64 {
        volume.status = HfsStatus::Failed;
        volume.reason = Some("truncated HFS volume header");
        return Ok(Some(volume));
    }
    region.read_exact(&mut header[2..])?;
    let catalog = Fork::from_bytes(&header[CATALOG_FORK_OFFSET..]);
    let special_forks: Vec<_> = [112, 192, 352, 432]
        .into_iter()
        .map(|offset| Fork::from_bytes(&header[offset..]))
        .collect();
    let geometry = HfsGeometry {
        version: be16(&header, 2),
        attributes: be32(&header, 4),
        block_size: be32(&header, 40),
        total_blocks: be32(&header, 44),
        free_blocks: be32(&header, 48),
        file_count: be32(&header, 32),
        folder_count: be32(&header, 36),
        catalog_logical_size: catalog.logical_size,
    };

    if !matches!(
        (kind, geometry.version),
        (HfsKind::HfsPlus, 4) | (HfsKind::Hfsx, 5)
    ) {
        volume.status = HfsStatus::Unsupported;
        volume.reason = Some("unsupported HFS volume version");
    } else if geometry.block_size < 512
        || !geometry.block_size.is_power_of_two()
        || geometry.free_blocks > geometry.total_blocks
        || !(HEADER_OFFSET + HEADER_SIZE as u64..=length)
            .contains(&(u64::from(geometry.block_size) * u64::from(geometry.total_blocks)))
    {
        volume.status = HfsStatus::Failed;
        volume.reason = Some("HFS allocation geometry falls outside the input region");
    } else if geometry.attributes & (1 << 13) != 0 && geometry.attributes & (1 << 8) == 0 {
        volume.status = HfsStatus::Unsupported;
        volume.reason = Some("HFS volume requires journal replay");
    } else if let Err(error) = catalog
        .ranges(&geometry)
        .and_then(|ranges| reject_metadata_overlap(&ranges, &geometry, &special_forks))
    {
        if error.kind() == io::ErrorKind::Unsupported {
            volume.status = HfsStatus::Unsupported;
            volume.reason = Some("HFS catalog fork requires extent overflow records");
        } else {
            volume.status = HfsStatus::Failed;
            volume.reason = Some("invalid HFS catalog fork allocation");
        }
    }
    volume.geometry = Some(geometry);
    volume.catalog = Some(catalog);
    volume.special_forks = special_forks;
    Ok(Some(volume))
}

struct Catalog {
    volume: HfsVolume,
    ranges: Vec<(u64, u64)>,
    node_size: usize,
    nodes: u32,
    root: u32,
    depth: u16,
    records: u32,
    first_leaf: u32,
    last_leaf: u32,
    allocation_map: Vec<u8>,
}

fn read_fork(
    reader: &mut (impl Read + Seek),
    volume: &HfsVolume,
    ranges: &[(u64, u64)],
    mut offset: u64,
    mut buffer: &mut [u8],
) -> io::Result<()> {
    for &(start, length) in ranges {
        if offset >= length {
            offset -= length;
            continue;
        }
        let read_len = (length - offset).min(buffer.len() as u64) as usize;
        let (part, rest) = buffer.split_at_mut(read_len);
        reader.seek(SeekFrom::Start(volume.offset + start + offset))?;
        reader.read_exact(part)?;
        buffer = rest;
        if buffer.is_empty() {
            return Ok(());
        }
        offset = 0;
    }
    Err(invalid("HFS read exceeds fork allocation"))
}

impl Catalog {
    fn open(reader: &mut (impl Read + Seek), volume: &HfsVolume) -> io::Result<Self> {
        let volume = probe_header(reader, volume.offset, volume.length)?
            .ok_or_else(|| invalid("HFS volume signature changed"))?;
        let reason = volume
            .reason
            .unwrap_or("HFS volume has no readable catalog");
        match volume.status {
            HfsStatus::Complete => {}
            HfsStatus::Unsupported => return Err(unsupported(reason)),
            _ => return Err(invalid(reason)),
        }
        let fork = volume.catalog.as_ref().unwrap();
        let geometry = volume.geometry.as_ref().unwrap();
        let ranges = fork.ranges(geometry)?;
        let mut prefix = [0; NODE_DESCRIPTOR_SIZE + 106];
        if fork.logical_size < prefix.len() as u64 {
            return Err(invalid("truncated HFS catalog header"));
        }
        read_fork(reader, &volume, &ranges, 0, &mut prefix)?;
        let header = &prefix[NODE_DESCRIPTOR_SIZE..];
        let node_size = usize::from(be16(header, 18));
        let nodes = be32(header, 22);
        let depth = be16(header, 0);
        let root = be32(header, 2);
        let records = be32(header, 6);
        let first_leaf = be32(header, 10);
        let last_leaf = be32(header, 14);
        if prefix[8] != 1
            || prefix[9] != 0
            || be16(&prefix, 10) != 3
            || !node_size.is_power_of_two()
            || !(4096..=32768).contains(&node_size)
            || nodes == 0
            || u64::from(nodes) * node_size as u64 != fork.logical_size
            || be32(header, 26) >= nodes
            || root >= nodes
            || first_leaf >= nodes
            || last_leaf >= nodes
            || u64::from(records) > u64::from(nodes) * (node_size as u64 / 24)
            || !matches!(
                (depth, root, records, first_leaf, last_leaf),
                (0, 0, 0, 0, 0) | (1.., 1.., 1.., 1.., 1..)
            )
        {
            return Err(invalid("invalid HFS catalog B-tree header"));
        }
        if depth > MAX_DEPTH
            || header[36] != 0
            || be32(header, 38) & 6 != 6
            || (volume.kind == HfsKind::Hfsx && !matches!(header[37], 0xbc | 0xcf))
        {
            return Err(unsupported("unsupported HFS catalog B-tree layout"));
        }
        let mut catalog = Self {
            volume,
            ranges,
            node_size,
            nodes,
            root,
            depth,
            records,
            first_leaf,
            last_leaf,
            allocation_map: Vec::new(),
        };
        let header_node = catalog.node(reader, 0)?;
        if header_node.count() != 3
            || header_node.offsets != [14, 120, 248, node_size - 8]
            || header_node.previous != 0
        {
            return Err(invalid("invalid HFS catalog header record boundaries"));
        }
        catalog
            .allocation_map
            .extend_from_slice(header_node.record(2)?);
        let map_bytes = u64::from(nodes).div_ceil(8);
        let mut next = header_node.next;
        let mut map_nodes = Vec::new();
        while next != 0 {
            if map_nodes.contains(&next) || catalog.allocation_map.len() as u64 >= map_bytes {
                return Err(invalid("invalid HFS catalog allocation map links"));
            }
            if map_nodes.len() == MAX_MAP_NODES {
                return Err(unsupported(
                    "HFS catalog allocation map exceeds the scan limit",
                ));
            }
            let map = catalog.node(reader, next)?;
            if map.kind != 2
                || map.height != 0
                || map.previous != 0
                || map.count() != 1
                || map.record(0)?.len() != node_size - 20
            {
                return Err(invalid("invalid HFS catalog allocation map node"));
            }
            map_nodes.push(next);
            catalog.allocation_map.extend_from_slice(map.record(0)?);
            next = map.next;
        }
        if (catalog.allocation_map.len() as u64) < map_bytes {
            return Err(invalid("truncated HFS catalog allocation map"));
        }
        for id in std::iter::once(0).chain(map_nodes) {
            catalog.require_allocated(id)?;
        }
        Ok(catalog)
    }

    fn require_allocated(&self, id: u32) -> io::Result<()> {
        if id >= self.nodes || self.allocation_map[id as usize / 8] & (0x80 >> (id % 8)) == 0 {
            return Err(invalid("HFS catalog node is outside the allocated B-tree"));
        }
        Ok(())
    }

    fn node(&self, reader: &mut (impl Read + Seek), id: u32) -> io::Result<Node> {
        if id >= self.nodes {
            return Err(invalid("HFS catalog node falls outside the B-tree"));
        }
        let mut bytes = vec![0; self.node_size];
        read_fork(
            reader,
            &self.volume,
            &self.ranges,
            u64::from(id) * self.node_size as u64,
            &mut bytes,
        )?;
        let count = usize::from(be16(&bytes, 10));
        let table_start = bytes
            .len()
            .checked_sub((count + 1) * 2)
            .filter(|start| *start >= NODE_DESCRIPTOR_SIZE)
            .ok_or_else(|| invalid("HFS catalog node record table exceeds the node"))?;
        let offsets = (0..=count)
            .map(|index| usize::from(be16(&bytes, bytes.len() - (index + 1) * 2)))
            .collect::<Vec<_>>();
        if offsets[0] != NODE_DESCRIPTOR_SIZE
            || offsets[count] > table_start
            || offsets.windows(2).any(|pair| pair[0] >= pair[1])
            || offsets.iter().any(|offset| offset % 2 != 0)
        {
            return Err(invalid("invalid HFS catalog node record offsets"));
        }
        Ok(Node {
            next: be32(&bytes, 0),
            previous: be32(&bytes, 4),
            kind: bytes[8],
            height: bytes[9],
            bytes,
            offsets,
        })
    }

    fn validate_root(&self, reader: &mut (impl Read + Seek)) -> io::Result<()> {
        let mut node_id = self.root;
        for height in (2..=self.depth).rev() {
            self.require_allocated(node_id)?;
            let node = self.node(reader, node_id)?;
            if node.kind != 0 || u16::from(node.height) != height || node.count() == 0 {
                return Err(invalid("invalid HFS catalog index node"));
            }
            let mut first_child = None;
            for index in 0..node.count() {
                let key = parse_key(node.record(index)?)?;
                if key.data.len() != 4 {
                    return Err(invalid("invalid HFS catalog index record"));
                }
                let child = be32(key.data, 0);
                if child == 0 || child == node_id || child >= self.nodes {
                    return Err(invalid("invalid HFS catalog child pointer"));
                }
                first_child.get_or_insert(child);
            }
            node_id = first_child.unwrap();
        }
        if node_id != self.first_leaf {
            return Err(invalid("HFS catalog index disagrees with first leaf"));
        }
        Ok(())
    }

    fn leaf(&self, reader: &mut (impl Read + Seek), id: u32) -> io::Result<Node> {
        self.require_allocated(id)?;
        let node = self.node(reader, id)?;
        if id == 0
            || node.kind != 255
            || node.height != 1
            || node.count() == 0
            || node.previous == id
            || node.next == id
            || node.previous >= self.nodes
            || node.next >= self.nodes
            || (node.previous == 0) != (id == self.first_leaf)
            || (node.next == 0) != (id == self.last_leaf)
        {
            return Err(invalid("invalid HFS catalog leaf links or node type"));
        }
        Ok(node)
    }

    fn validate_position(&self, cursor: HfsCursor, node: &Node) -> io::Result<()> {
        if cursor.record >= node.count()
            || cursor.scanned_records >= self.records
            || cursor.scanned_records < u32::from(cursor.record)
        {
            return Err(bad_input("invalid HFS catalog position"));
        }
        let preceding = cursor.scanned_records - u32::from(cursor.record);
        if (cursor.node == self.first_leaf) != (preceding == 0)
            || (cursor.node == self.last_leaf
                && self.records - preceding != u32::from(node.count()))
        {
            return Err(bad_input("invalid HFS catalog position"));
        }
        Ok(())
    }

    fn locate(&self, reader: &mut (impl Read + Seek), cursor: HfsCursor) -> io::Result<Node> {
        if cursor.scanned_records >= self.records || cursor.node == 0 || cursor.node >= self.nodes {
            return Err(bad_input("invalid HFS catalog position"));
        }
        let mut pending = vec![(self.root, self.depth)];
        let mut visited = std::collections::HashSet::new();
        let mut scanned = 0u32;
        let mut expected_leaf = self.first_leaf;
        let mut previous_leaf = 0;
        while let Some((id, height)) = pending.pop() {
            if visited.len() == MAX_LOCATOR_NODES {
                return Err(unsupported(
                    "HFS catalog locator exceeds the B-tree scan limit",
                ));
            }
            if !visited.insert(id) {
                return Err(invalid("HFS catalog B-tree repeats a node"));
            }
            if height == 1 {
                let node = self.leaf(reader, id)?;
                if id != expected_leaf || node.previous != previous_leaf {
                    return Err(invalid("HFS catalog index and leaf links disagree"));
                }
                if id == cursor.node {
                    self.validate_position(cursor, &node)?;
                    if scanned.checked_add(u32::from(cursor.record)) != Some(cursor.scanned_records)
                    {
                        return Err(bad_input("invalid HFS catalog record ordinal"));
                    }
                    return Ok(node);
                }
                scanned = scanned
                    .checked_add(u32::from(node.count()))
                    .filter(|&count| count < self.records)
                    .ok_or_else(|| invalid("HFS catalog leaf record count exhausted"))?;
                if scanned > cursor.scanned_records {
                    return Err(bad_input("invalid HFS catalog record ordinal"));
                }
                expected_leaf = node.next;
                previous_leaf = id;
                continue;
            }
            self.require_allocated(id)?;
            let node = self.node(reader, id)?;
            if node.kind != 0 || u16::from(node.height) != height || node.count() == 0 {
                return Err(invalid("invalid HFS catalog index node"));
            }
            for index in (0..node.count()).rev() {
                let key = parse_key(node.record(index)?)?;
                if key.data.len() != 4 {
                    return Err(invalid("invalid HFS catalog index record"));
                }
                let child = be32(key.data, 0);
                if child == 0 || child == id || child >= self.nodes {
                    return Err(invalid("invalid HFS catalog child pointer"));
                }
                pending.push((child, height - 1));
            }
        }
        Err(bad_input("HFS locator is absent from the catalog B-tree"))
    }
}

struct Node {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
    previous: u32,
    next: u32,
    kind: u8,
    height: u8,
}

impl Node {
    fn count(&self) -> u16 {
        (self.offsets.len() - 1) as u16
    }

    fn record(&self, index: u16) -> io::Result<&[u8]> {
        let index = usize::from(index);
        self.offsets
            .get(index..index + 2)
            .map(|pair| &self.bytes[pair[0]..pair[1]])
            .ok_or_else(|| bad_input("HFS catalog record index is outside its node"))
    }
}

struct Key<'a> {
    parent_id: u32,
    name: &'a [u8],
    data: &'a [u8],
}

fn parse_key(bytes: &[u8]) -> io::Result<Key<'_>> {
    if bytes.len() < 8 {
        return Err(invalid("truncated HFS catalog key"));
    }
    let key_len = usize::from(be16(bytes, 0));
    let name_len = usize::from(be16(bytes, 6));
    if name_len > 255 || key_len != 6 + name_len * 2 || bytes.len() < 2 + key_len {
        return Err(invalid("invalid HFS catalog name length"));
    }
    Ok(Key {
        parent_id: be32(bytes, 2),
        name: &bytes[8..2 + key_len],
        data: &bytes[2 + key_len..],
    })
}

enum CatalogRecord {
    Folder {
        id: u32,
    },
    File {
        id: u32,
        fork: Fork,
        unsupported: Option<&'static str>,
    },
    Thread,
}

fn parse_record(key: &Key<'_>) -> io::Result<CatalogRecord> {
    let data = key.data;
    if data.len() < 2 {
        return Err(invalid("truncated HFS catalog record"));
    }
    match be16(data, 0) {
        1 if data.len() == 88 && !key.name.is_empty() => {
            Ok(CatalogRecord::Folder { id: be32(data, 8) })
        }
        2 if data.len() == 88 + 2 * FORK_SIZE && !key.name.is_empty() => {
            let file_type = be16(data, 42) & 0xf000;
            let unsupported = if data[41] & 0x20 != 0 {
                Some("compressed HFS data forks are unsupported")
            } else if be16(data, 2) & 0x20 != 0
                || &data[48..56] == b"hlnkhfs+"
                || &data[48..56] == b"fdrpMACS"
            {
                Some("HFS hard links are unsupported")
            } else if !matches!(file_type, 0 | 0x8000) {
                Some("HFS symlinks and special files are unsupported")
            } else {
                None
            };
            Ok(CatalogRecord::File {
                id: be32(data, 8),
                fork: Fork::from_bytes(&data[88..]),
                unsupported,
            })
        }
        3 | 4 if data.len() >= 10 && key.name.is_empty() => {
            let name_len = usize::from(be16(data, 8));
            if name_len > 255 || data.len() < 10 + 2 * name_len {
                return Err(invalid("invalid HFS catalog thread name length"));
            }
            Ok(CatalogRecord::Thread)
        }
        1..=4 => Err(invalid("invalid HFS catalog record layout")),
        _ => Err(unsupported("unsupported HFS catalog record type")),
    }
}

fn data_ranges(
    fork: &Fork,
    volume: &HfsVolume,
    unsupported_reason: Option<&'static str>,
) -> io::Result<Vec<(u64, u64)>> {
    if let Some(reason) = unsupported_reason {
        return Err(unsupported(reason));
    }
    let geometry = volume.geometry.as_ref().unwrap();
    let ranges = fork.ranges(geometry)?;
    reject_metadata_overlap(&ranges, geometry, &volume.special_forks)?;
    reject_metadata_overlap(
        &ranges,
        geometry,
        std::slice::from_ref(volume.catalog.as_ref().unwrap()),
    )?;
    Ok(ranges)
}

impl HfsEntry {
    fn from_record(
        key: &Key<'_>,
        locator: HfsCursor,
        volume: &HfsVolume,
    ) -> io::Result<Option<Self>> {
        let (catalog_id, kind, data_logical_size, data_fork_status, data_fork_reason) =
            match parse_record(key)? {
                CatalogRecord::Thread => return Ok(None),
                CatalogRecord::Folder { id } => (id, HfsEntryKind::Folder, None, None, None),
                CatalogRecord::File {
                    id,
                    fork,
                    unsupported,
                } => {
                    let (status, reason) = match data_ranges(&fork, volume, unsupported) {
                        Ok(_) => (HfsStatus::Complete, None),
                        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                            (HfsStatus::Unsupported, Some(error.to_string()))
                        }
                        Err(error) => (HfsStatus::Failed, Some(error.to_string())),
                    };
                    (
                        id,
                        HfsEntryKind::File,
                        Some(fork.logical_size),
                        Some(status),
                        reason,
                    )
                }
            };
        let name_utf16: Vec<u16> = key.name.chunks_exact(2).map(|part| be16(part, 0)).collect();
        Ok(Some(Self {
            locator,
            name: String::from_utf16_lossy(&name_utf16),
            name_utf16,
            parent_id: key.parent_id,
            catalog_id,
            kind,
            data_logical_size,
            data_fork_status,
            data_fork_reason,
        }))
    }
}

/// Read at most one page of observed catalog records. The cursor is specific to this volume.
pub fn inventory(
    reader: &mut (impl Read + Seek),
    volume: &HfsVolume,
    cursor: Option<HfsCursor>,
    limit: usize,
) -> io::Result<HfsPage> {
    if !(1..=MAX_PAGE_ENTRIES).contains(&limit) {
        return Err(bad_input("HFS page limit must be between 1 and 128"));
    }
    let tree = Catalog::open(reader, volume)?;
    let mut page = HfsPage {
        status: HfsStatus::Complete,
        entries: Vec::with_capacity(limit),
        next_cursor: None,
        catalog_leaf_records: tree.records,
    };
    let mut cursor = match cursor {
        Some(cursor) => {
            tree.locate(reader, cursor)?;
            cursor
        }
        None if tree.records == 0 => return Ok(page),
        None => {
            tree.validate_root(reader)?;
            HfsCursor {
                node: tree.first_leaf,
                record: 0,
                scanned_records: 0,
            }
        }
    };
    let initial_records = cursor.scanned_records;
    let mut previous = None;
    for _ in 0..MAX_PAGE_NODES {
        let node = tree.leaf(reader, cursor.node)?;
        if let Some(previous) = previous {
            if node.previous != previous {
                return Err(invalid("HFS catalog leaf backlinks disagree"));
            }
        } else if node.previous != 0 && tree.leaf(reader, node.previous)?.next != cursor.node {
            return Err(invalid("HFS catalog leaf backlinks disagree"));
        }
        tree.validate_position(cursor, &node)?;
        while cursor.record < node.count() {
            if page.entries.len() == limit
                || cursor.scanned_records - initial_records == MAX_PAGE_RECORDS
            {
                page.status = HfsStatus::Partial;
                page.next_cursor = Some(cursor);
                return Ok(page);
            }
            if cursor.scanned_records >= tree.records {
                return Err(invalid("HFS leaf record count exceeds the B-tree header"));
            }
            let key = parse_key(node.record(cursor.record)?)?;
            if let Some(entry) = HfsEntry::from_record(&key, cursor, &tree.volume)? {
                page.entries.push(entry);
            }
            cursor.record += 1;
            cursor.scanned_records += 1;
        }
        if node.next == 0 {
            if cursor.scanned_records != tree.records {
                return Err(invalid(
                    "HFS leaf record count disagrees with the B-tree header",
                ));
            }
            return Ok(page);
        }
        if cursor.scanned_records >= tree.records {
            return Err(invalid(
                "HFS leaf record count exhausted before the last leaf",
            ));
        }
        previous = Some(cursor.node);
        cursor.node = node.next;
        cursor.record = 0;
    }
    page.status = HfsStatus::Partial;
    page.next_cursor = Some(cursor);
    Ok(page)
}

/// Copy the selected ordinary data fork without reading any other file contents.
pub fn copy_data_fork(
    reader: &mut (impl Read + Seek),
    volume: &HfsVolume,
    locator: HfsCursor,
    output: &mut impl Write,
    max_bytes: u64,
) -> io::Result<u64> {
    let tree = Catalog::open(reader, volume)?;
    let node = tree.locate(reader, locator)?;
    if node.previous != 0 && tree.leaf(reader, node.previous)?.next != locator.node
        || node.next != 0 && tree.leaf(reader, node.next)?.previous != locator.node
    {
        return Err(invalid("HFS catalog leaf backlinks disagree"));
    }
    let key = parse_key(node.record(locator.record)?)?;
    let CatalogRecord::File {
        fork, unsupported, ..
    } = parse_record(&key)?
    else {
        return Err(bad_input("HFS catalog locator does not name a file"));
    };
    let ranges = data_ranges(&fork, &tree.volume, unsupported)?;
    if fork.logical_size > max_bytes {
        return Err(bad_input("HFS data fork exceeds the output byte limit"));
    }
    let mut remaining = fork.logical_size;
    let mut buffer = [0; 32 * 1024];
    for (start, length) in ranges {
        if remaining == 0 {
            break;
        }
        reader.seek(SeekFrom::Start(tree.volume.offset + start))?;
        let mut extent_remaining = remaining.min(length);
        remaining -= extent_remaining;
        while extent_remaining != 0 {
            let count = extent_remaining.min(buffer.len() as u64) as usize;
            reader.read_exact(&mut buffer[..count])?;
            output.write_all(&buffer[..count])?;
            extent_remaining -= count as u64;
        }
    }
    Ok(fork.logical_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const BLOCK: usize = 4096;
    const VOLUME_OFFSET: usize = 512;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    }

    fn keyed(parent: u32, name: &[u16], data: &[u8]) -> Vec<u8> {
        let key_len = 6 + name.len() * 2;
        let mut record = vec![0; 2 + key_len];
        put16(&mut record, 0, key_len as u16);
        put32(&mut record, 2, parent);
        put16(&mut record, 6, name.len() as u16);
        for (index, unit) in name.iter().copied().enumerate() {
            put16(&mut record, 8 + 2 * index, unit);
        }
        record.extend_from_slice(data);
        record
    }

    fn node(kind: u8, height: u8, prev: u32, next: u32, records: &[&[u8]]) -> Vec<u8> {
        let mut node = vec![0; BLOCK];
        put32(&mut node, 0, next);
        put32(&mut node, 4, prev);
        node[8] = kind;
        node[9] = height;
        put16(&mut node, 10, records.len() as u16);
        let mut written = NODE_DESCRIPTOR_SIZE;
        for (index, record) in records.iter().enumerate() {
            put16(&mut node, BLOCK - (index + 1) * 2, written as u16);
            node[written..written + record.len()].copy_from_slice(record);
            written += record.len();
        }
        put16(&mut node, BLOCK - (records.len() + 1) * 2, written as u16);
        node
    }

    fn fixture() -> Cursor<Vec<u8>> {
        let mut input = vec![0; VOLUME_OFFSET + BLOCK * 9];
        let volume = &mut input[VOLUME_OFFSET..];
        let header = &mut volume[1024..1536];
        header[..2].copy_from_slice(b"HX");
        put16(header, 2, 5);
        put32(header, 4, 1 << 8);
        put32(header, 32, 1);
        put32(header, 40, BLOCK as u32);
        put32(header, 44, 9);
        let catalog = &mut header[CATALOG_FORK_OFFSET..];
        put64(catalog, 0, (BLOCK * 4) as u64);
        put32(catalog, 12, 4);
        put32(catalog, 16, 1);
        put32(catalog, 20, 4);

        let mut tree_header = [0; 106];
        put16(&mut tree_header, 0, 2);
        put32(&mut tree_header, 2, 1);
        put32(&mut tree_header, 6, 3);
        put32(&mut tree_header, 10, 2);
        put32(&mut tree_header, 14, 3);
        put16(&mut tree_header, 18, BLOCK as u16);
        put16(&mut tree_header, 20, 516);
        put32(&mut tree_header, 22, 4);
        tree_header[37] = 0xbc;
        put32(&mut tree_header, 38, 6);
        let mut map = [0; BLOCK - 256];
        map[0] = 0xf0;
        let node0 = node(1, 0, 0, 0, &[&tree_header, &[0; 128], &map]);
        let node1 = node(
            0,
            2,
            0,
            0,
            &[
                &keyed(1, &[65], &2u32.to_be_bytes()),
                &keyed(2, &[], &3u32.to_be_bytes()),
            ],
        );

        let mut folder = [0; 88];
        put16(&mut folder, 0, 1);
        put32(&mut folder, 8, 2);
        let node2 = node(255, 1, 0, 3, &[&keyed(1, &[65], &folder)]);

        let mut thread = [0; 12];
        put16(&mut thread, 0, 3);
        put32(&mut thread, 4, 1);
        put16(&mut thread, 8, 1);
        put16(&mut thread, 10, 65);
        let mut file = [0; 248];
        put16(&mut file, 0, 2);
        put32(&mut file, 8, 16);
        put16(&mut file, 42, 0x81a4);
        put64(&mut file, 88, BLOCK as u64 + 2);
        put32(&mut file, 100, 2);
        put32(&mut file, 104, 7);
        put32(&mut file, 108, 1);
        put32(&mut file, 112, 5);
        put32(&mut file, 116, 1);
        let node3 = node(
            255,
            1,
            2,
            0,
            &[&keyed(2, &[], &thread), &keyed(2, &[0xd800, 0x301], &file)],
        );
        for (index, node) in [node0, node1, node2, node3].iter().enumerate() {
            let start = BLOCK * (index + 1);
            volume[start..start + BLOCK].copy_from_slice(node);
        }
        volume[BLOCK * 7..BLOCK * 8].fill(0x5a);
        volume[BLOCK * 5..BLOCK * 5 + 2].copy_from_slice(b"OK");
        Cursor::new(input)
    }

    fn read_fixture_volume(input: &mut Cursor<Vec<u8>>) -> HfsVolume {
        probe(input, VOLUME_OFFSET as u64, (BLOCK * 9) as u64)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn pages_index_and_leaf_records_and_copies_fragmented_data() {
        let mut input = fixture();
        input.set_position(42);
        let volume = read_fixture_volume(&mut input);
        assert_eq!(input.position(), 42);
        assert_eq!(volume.kind, HfsKind::Hfsx);
        assert_eq!(volume.status, HfsStatus::Complete);

        let first = inventory(&mut input, &volume, None, 1).unwrap();
        assert_eq!(first.status, HfsStatus::Partial);
        assert_eq!(first.entries[0].catalog_id, 2);
        let second = inventory(&mut input, &volume, first.next_cursor, 1).unwrap();
        assert_eq!(second.status, HfsStatus::Complete);
        assert!(second.next_cursor.is_none());
        assert_eq!(second.catalog_leaf_records, 3);
        let file = &second.entries[0];
        assert_eq!(file.name_utf16, [0xd800, 0x301]);
        assert_eq!((file.parent_id, file.catalog_id), (2, 16));

        let mut output = Vec::new();
        assert_eq!(
            copy_data_fork(&mut input, &volume, file.locator, &mut output, BLOCK as u64)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(output.is_empty());
        assert_eq!(
            copy_data_fork(
                &mut input,
                &volume,
                file.locator,
                &mut output,
                BLOCK as u64 + 2
            )
            .unwrap(),
            BLOCK as u64 + 2
        );
        assert!(output[..BLOCK].iter().all(|byte| *byte == 0x5a));
        assert_eq!(&output[BLOCK..], b"OK");
    }

    #[test]
    fn rejects_catalog_leaf_loop_and_truncated_header() {
        let mut input = fixture();
        let volume = read_fixture_volume(&mut input);
        put32(input.get_mut(), VOLUME_OFFSET + BLOCK * 3, 2);
        assert_eq!(
            inventory(&mut input, &volume, None, 2).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            probe(&mut input, VOLUME_OFFSET as u64, 1026)
                .unwrap()
                .unwrap()
                .status,
            HfsStatus::Failed
        );
        input.get_mut()[VOLUME_OFFSET + 1024..VOLUME_OFFSET + 1026].copy_from_slice(b"BD");
        assert_eq!(
            read_fixture_volume(&mut input).status,
            HfsStatus::Unsupported
        );
    }

    #[test]
    fn distinguishes_unsupported_forks_from_malformed_extent_lists() {
        let mut input = fixture();
        let volume = read_fixture_volume(&mut input);
        let file_record = VOLUME_OFFSET + BLOCK * 4 + 14 + 20 + 12;
        let flags = file_record + 41;
        input.get_mut()[flags] = 0x20;
        let page = inventory(&mut input, &volume, None, 2).unwrap();
        let file = &page.entries[1];
        assert_eq!(file.data_fork_status, Some(HfsStatus::Unsupported));
        let mut output = Vec::new();
        assert_eq!(
            copy_data_fork(&mut input, &volume, file.locator, &mut output, u64::MAX)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(output.is_empty());
        input.get_mut()[flags] = 0;
        put32(input.get_mut(), file_record + 112, 7);
        let page = inventory(&mut input, &volume, None, 2).unwrap();
        assert_eq!(page.entries[1].data_fork_status, Some(HfsStatus::Failed));
    }

    #[test]
    fn rejects_unallocated_and_unreachable_leaf_locators() {
        let mut input = fixture();
        let volume = read_fixture_volume(&mut input);
        let page = inventory(&mut input, &volume, None, 2).unwrap();
        let locator = page.entries[1].locator;
        let mut output = Vec::new();
        input.get_mut()[VOLUME_OFFSET + BLOCK + 248] = 0xe0;
        assert_eq!(
            copy_data_fork(&mut input, &volume, locator, &mut output, u64::MAX)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        input.get_mut()[VOLUME_OFFSET + BLOCK + 248] = 0xf0;
        // The leaf chain still reaches node 3, but the index no longer does.
        put32(input.get_mut(), VOLUME_OFFSET + 2 * BLOCK + 36, 2);
        assert_eq!(
            copy_data_fork(&mut input, &volume, locator, &mut output, u64::MAX)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(output.is_empty());
    }

    #[test]
    fn rejects_data_forks_that_claim_reserved_or_metadata_blocks() {
        let mut input = fixture();
        let volume = read_fixture_volume(&mut input);
        let locator = inventory(&mut input, &volume, None, 2).unwrap().entries[1].locator;
        let file_extent_start = VOLUME_OFFSET + BLOCK * 4 + 14 + 20 + 12 + 104;
        let mut output = Vec::new();
        for block in [0, 1, 8] {
            put32(input.get_mut(), file_extent_start, block);
            assert_eq!(
                copy_data_fork(&mut input, &volume, locator, &mut output, u64::MAX)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        put32(input.get_mut(), file_extent_start, 7);
        let startup_extent = VOLUME_OFFSET + HEADER_OFFSET as usize + 432 + 16;
        put32(input.get_mut(), startup_extent, 7);
        put32(input.get_mut(), startup_extent + 4, 1);
        assert_eq!(
            copy_data_fork(&mut input, &volume, locator, &mut output, u64::MAX)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(output.is_empty());
    }
}
