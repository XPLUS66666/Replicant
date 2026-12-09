use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PAGE_ROWS: usize = 64;
pub const MAX_PAGE_BYTES: usize = 32 * 1024;
pub const MAX_ROWS: usize = 1_048_576;
const MAX_CHUNKS: usize = 65_536;
const MAX_STRINGS: usize = 262_144;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_STRING_BYTES: usize = 2 * MAX_INPUT_BYTES;
const MAX_CONFIG_BYTES: usize = 1024;
const MAX_TYPE_ENTRIES: usize = 1 << 16;

const STRING_POOL: u16 = 0x0001;
const TABLE: u16 = 0x0002;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const TYPE_SPEC: u16 = 0x0202;
const NO_ENTRY: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatus {
    Complete,
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSummary {
    pub status: ResourceStatus,
    pub input_size: usize,
    pub package_count: usize,
    pub string_pool_count: usize,
    pub string_count: usize,
    pub style_span_count: usize,
    pub type_spec_count: usize,
    pub config_count: usize,
    pub entry_count: usize,
    pub simple_count: usize,
    pub compact_count: usize,
    pub bag_count: usize,
    pub bag_item_count: usize,
    pub unknown_chunk_count: usize,
    pub unsupported_config_count: usize,
    pub unknown_entry_flags_count: usize,
    pub unknown_value_count: usize,
    pub extended_value_count: usize,
    pub unresolved_pool_count: usize,
    pub unresolved_type_spec_count: usize,
    pub truncated_string_count: usize,
    pub provisional_package_count: usize,
    /// Styles whose span lists were cut off by the per-pool span budget.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub truncated_style_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AndroidResources {
    pub summary: ResourceSummary,
    pub rows: Vec<ResourceRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolRole {
    GlobalValues,
    TypeNames,
    KeyNames,
    TypeAndKeyNames,
    Unassigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexEncoding {
    Dense32,
    Dense16,
    Sparse,
    Unsupported,
}

impl IndexEncoding {
    fn from_flags(flags: u8) -> Self {
        match flags {
            0 => Self::Dense32,
            1 | 3 => Self::Sparse,
            2 => Self::Dense16,
            _ => Self::Unsupported,
        }
    }

    fn slot_size(self) -> usize {
        match self {
            Self::Dense16 => 2,
            Self::Dense32 | Self::Sparse => 4,
            Self::Unsupported => 0,
        }
    }

    fn entry(self, bytes: &[u8], slot: usize, at: usize) -> Result<Option<(u16, usize)>> {
        let entry = match self {
            Self::Dense32 => {
                let offset = dword(bytes, at)?;
                (offset != NO_ENTRY).then_some((slot as u16, offset as usize))
            }
            Self::Dense16 => {
                let offset = word(bytes, at)?;
                (offset != u16::MAX).then_some((slot as u16, usize::from(offset) * 4))
            }
            Self::Sparse => Some((word(bytes, at)?, usize::from(word(bytes, at + 2)?) * 4)),
            Self::Unsupported => None,
        };
        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceValue {
    pub offset: usize,
    pub size: usize,
    pub value_size: Option<u16>,
    pub value_reserved: Option<u8>,
    pub value_type: u8,
    pub value_data: u32,
    pub string_pool_offset: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry_kind", rename_all = "snake_case")]
pub enum EntryContents {
    Simple { value: ResourceValue },
    Compact { value: ResourceValue },
    Bag { parent_id: u32, item_count: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceEntry {
    pub package_id: u8,
    pub package_offset: usize,
    pub type_id: u8,
    pub effective_type_id: u8,
    pub config_offset: usize,
    pub resource_id: u32,
    pub entry_id: u16,
    pub key_index: u32,
    pub key_pool_offset: Option<usize>,
    pub index_offset: usize,
    pub header_size: usize,
    pub wire_flags: u16,
    pub spec_flags: Option<u32>,
    #[serde(flatten)]
    pub contents: EntryContents,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRow {
    pub offset: usize,
    pub size: usize,
    #[serde(flatten)]
    pub record: ResourceRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResourceRecord {
    Table {
        header_size: usize,
        declared_package_count: usize,
    },
    Package {
        package_id: u8,
        name: String,
        header_size: usize,
        type_id_offset: u8,
        type_pool_offset: Option<usize>,
        key_pool_offset: Option<usize>,
        last_public_type: u32,
        last_public_key: u32,
    },
    StringPool {
        role: PoolRole,
        package_offset: Option<usize>,
        header_size: usize,
        string_count: usize,
        style_count: usize,
        utf8: bool,
        wire_flags: u32,
    },
    String {
        pool_offset: usize,
        index: u32,
        index_offset: usize,
        utf16_units: usize,
        wire_utf16_units: usize,
        wire_utf8_bytes: Option<usize>,
        text: Option<Arc<str>>,
    },
    StyleSpan {
        pool_offset: usize,
        string_index: u32,
        style_index_offset: usize,
        ordinal: usize,
        name_index: u32,
        first_char: u32,
        last_char: u32,
    },
    TypeSpec {
        package_id: u8,
        package_offset: usize,
        type_id: u8,
        effective_type_id: u8,
        declared_config_count: u16,
        entry_count: usize,
        flags_offset: usize,
        flags_size: usize,
    },
    TypeConfiguration {
        package_id: u8,
        package_offset: usize,
        type_id: u8,
        effective_type_id: u8,
        type_name_index: u32,
        type_pool_offset: Option<usize>,
        wire_flags: u8,
        index_encoding: IndexEncoding,
        index_slots: usize,
        index_offset: usize,
        entries_offset: usize,
        config_wire: String,
    },
    Entry {
        #[serde(flatten)]
        entry: ResourceEntry,
    },
    BagItem {
        config_offset: usize,
        resource_id: u32,
        entry_offset: usize,
        ordinal: usize,
        name_id: u32,
        value: ResourceValue,
    },
    Unknown {
        chunk_type: u16,
        header_size: usize,
        package_offset: Option<usize>,
    },
}

#[derive(Clone, Copy)]
struct Chunk<'a> {
    bytes: &'a [u8],
    offset: usize,
    kind: u16,
    header_size: usize,
}

impl<'a> Chunk<'a> {
    fn read(remaining: &'a [u8], offset: usize) -> Result<Self> {
        let kind = word(remaining, 0)?;
        let header_size = usize::from(word(remaining, 2)?);
        let size = dword(remaining, 4)? as usize;
        ensure!(
            (8..=size).contains(&header_size)
                && size <= remaining.len()
                && header_size.is_multiple_of(4)
                && size.is_multiple_of(4),
            "invalid Android resource chunk bounds at {offset:#x}"
        );
        Ok(Self {
            bytes: &remaining[..size],
            offset,
            kind,
            header_size,
        })
    }

    fn children(self, budget: &mut usize) -> Result<Vec<Chunk<'a>>> {
        let mut children = Vec::new();
        let mut at = self.header_size;
        while at < self.bytes.len() {
            ensure!(
                *budget > 0,
                "Android resource chunk count exceeds its budget"
            );
            *budget -= 1;
            let child = Self::read(&self.bytes[at..], self.offset + at)?;
            at += child.bytes.len();
            children.push(child);
        }
        Ok(children)
    }

    fn row(self, record: ResourceRecord) -> ResourceRow {
        ResourceRow {
            offset: self.offset,
            size: self.bytes.len(),
            record,
        }
    }
}

#[derive(Clone, Copy)]
struct PoolInfo {
    offset: usize,
    count: usize,
}

#[derive(Clone, Copy)]
struct PoolLayout {
    info: PoolInfo,
    style_count: usize,
    wire_flags: u32,
    strings_start: usize,
    strings_end: usize,
}

impl PoolLayout {
    fn read(chunk: Chunk<'_>) -> Result<Self> {
        ensure!(
            chunk.header_size >= 28,
            "short Android resource string-pool header"
        );
        let count = dword(chunk.bytes, 8)? as usize;
        let style_count = dword(chunk.bytes, 12)? as usize;
        let wire_flags = dword(chunk.bytes, 16)?;
        let raw_strings_start = dword(chunk.bytes, 20)? as usize;
        let styles_start = dword(chunk.bytes, 24)? as usize;
        ensure!(
            count <= MAX_STRINGS && style_count <= count,
            "Android resource pool count exceeds its budget"
        );
        let offsets_end = chunk.header_size + 4 * (count + style_count);
        let strings_start = if count == 0 && raw_strings_start == 0 {
            offsets_end
        } else {
            raw_strings_start
        };
        let strings_end = if style_count == 0 {
            ensure!(
                styles_start == 0,
                "Android resource pool has unexpected styles offset"
            );
            chunk.bytes.len()
        } else {
            ensure!(
                styles_start != 0 && styles_start.is_multiple_of(4),
                "invalid Android resource style pool offset"
            );
            styles_start
        };
        ensure!(
            offsets_end <= strings_start
                && strings_start <= strings_end
                && strings_end <= chunk.bytes.len(),
            "invalid Android resource string or style pool bounds"
        );
        ensure!(
            style_count == 0 || chunk.bytes[strings_end..].ends_with(&[0xff; 12]),
            "Android resource style pool lacks its span terminator"
        );
        ensure!(
            wire_flags & 0x100 != 0 || strings_start.is_multiple_of(2),
            "unaligned Android resource UTF-16 pool"
        );
        Ok(Self {
            info: PoolInfo {
                offset: chunk.offset,
                count,
            },
            style_count,
            wire_flags,
            strings_start,
            strings_end,
        })
    }

    fn utf8(self) -> bool {
        self.wire_flags & 0x100 != 0
    }
}

#[derive(Clone)]
struct DecodedString {
    size: usize,
    units: usize,
    wire_units: usize,
    wire_utf8_bytes: Option<usize>,
    text: Option<Arc<str>>,
}

fn decode_string(tail: &[u8], utf8: bool, budget: &mut usize) -> Result<DecodedString> {
    let width = if utf8 { 1 } else { 2 };
    let (wire_units, after_units) = string_length(tail, width)?;
    let (wire_size, data) = if utf8 {
        string_length(after_units, 1)?
    } else {
        (
            wire_units
                .checked_mul(2)
                .context("resource UTF-16 length overflow")?,
            after_units,
        )
    };
    let size = if utf8 {
        (wire_size..data.len())
            .step_by(0x8000)
            .find(|&size| data[size] == 0)
            .context("Android resource UTF-8 string lacks a matching terminator")?
    } else {
        wire_size
    };
    ensure!(
        size <= *budget,
        "Android resource strings exceed their byte budget"
    );
    let end = size
        .checked_add(width)
        .context("resource string extent overflow")?;
    ensure!(
        data.get(size..end)
            .is_some_and(|end| end.iter().all(|&byte| byte == 0)),
        "Android resource string exceeds its bounds or lacks a terminator"
    );
    *budget -= size;
    let (units, text) = if utf8 {
        let text = std::str::from_utf8(&data[..size]).context("invalid resource UTF-8")?;
        let units = text.encode_utf16().count();
        ensure!(
            units & 0x7fff == wire_units,
            "resource UTF-8 length mismatch"
        );
        (
            units,
            (text.len() <= MAX_TEXT_BYTES).then(|| Arc::from(text)),
        )
    } else {
        let mut text = String::new();
        let mut bounded = true;
        let units = data[..size]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for character in char::decode_utf16(units) {
            let character = character.context("invalid resource UTF-16")?;
            bounded &= text.len() + character.len_utf8() <= MAX_TEXT_BYTES;
            if bounded {
                text.push(character);
            }
        }
        (wire_units, bounded.then(|| Arc::from(text)))
    };
    Ok(DecodedString {
        size: tail.len() - data.len() + end,
        units,
        wire_units,
        wire_utf8_bytes: utf8.then_some(wire_size),
        text,
    })
}

struct Parser {
    table: AndroidResources,
    chunks_left: usize,
    strings_left: usize,
    string_bytes_left: usize,
    global_pool: Option<PoolInfo>,
}

impl Parser {
    fn new(input_size: usize) -> Self {
        Self {
            table: AndroidResources {
                rows: Vec::new(),
                summary: ResourceSummary {
                    status: ResourceStatus::Complete,
                    input_size,
                    package_count: 0,
                    string_pool_count: 0,
                    string_count: 0,
                    style_span_count: 0,
                    type_spec_count: 0,
                    config_count: 0,
                    entry_count: 0,
                    simple_count: 0,
                    compact_count: 0,
                    bag_count: 0,
                    bag_item_count: 0,
                    unknown_chunk_count: 0,
                    unsupported_config_count: 0,
                    unknown_entry_flags_count: 0,
                    unknown_value_count: 0,
                    extended_value_count: 0,
                    unresolved_pool_count: 0,
                    unresolved_type_spec_count: 0,
                    truncated_string_count: 0,
                    provisional_package_count: 0,
                    truncated_style_count: 0,
                },
            },
            chunks_left: MAX_CHUNKS,
            strings_left: MAX_STRINGS,
            string_bytes_left: MAX_STRING_BYTES,
            global_pool: None,
        }
    }

    fn add(&mut self, row: ResourceRow) -> Result<()> {
        ensure!(
            self.table.rows.len() < MAX_ROWS,
            "Android resource row count exceeds its budget"
        );
        self.table.rows.push(row);
        Ok(())
    }

    fn partial(&mut self) -> &mut ResourceSummary {
        self.table.summary.status = ResourceStatus::Partial;
        &mut self.table.summary
    }

    fn unknown(&mut self, chunk: Chunk<'_>, package_offset: Option<usize>) -> Result<()> {
        self.partial().unknown_chunk_count += 1;
        self.add(chunk.row(ResourceRecord::Unknown {
            chunk_type: chunk.kind,
            header_size: chunk.header_size,
            package_offset,
        }))
    }

    fn pool(
        &mut self,
        chunk: Chunk<'_>,
        role: PoolRole,
        package_offset: Option<usize>,
    ) -> Result<()> {
        let layout = PoolLayout::read(chunk)?;
        let count = layout.info.count;
        ensure!(
            count <= self.strings_left,
            "Android resource table string count exceeds its budget"
        );
        self.strings_left -= count;
        self.table.summary.string_pool_count += 1;
        self.table.summary.string_count += count;
        if role == PoolRole::Unassigned {
            self.partial().unresolved_pool_count += 1;
        }
        self.add(chunk.row(ResourceRecord::StringPool {
            role,
            package_offset,
            header_size: chunk.header_size,
            string_count: count,
            style_count: layout.style_count,
            utf8: layout.utf8(),
            wire_flags: layout.wire_flags,
        }))?;

        let data = &chunk.bytes[layout.strings_start..layout.strings_end];
        let mut by_offset = HashMap::<u32, DecodedString>::new();
        let mut styled_units = Vec::with_capacity(layout.style_count);
        for index in 0..count {
            let index_at = chunk.header_size + 4 * index;
            let offset = dword(chunk.bytes, index_at)?;
            ensure!(
                layout.utf8() || offset.is_multiple_of(2),
                "unaligned Android resource UTF-16 string"
            );
            let entry = match by_offset.get(&offset) {
                Some(known) => known.clone(),
                None => {
                    let tail = data
                        .get(offset as usize..)
                        .context("Android resource string offset exceeds its pool")?;
                    let entry = decode_string(tail, layout.utf8(), &mut self.string_bytes_left)?;
                    by_offset.insert(offset, entry.clone());
                    entry
                }
            };
            if index < layout.style_count {
                styled_units.push(entry.units);
            }
            if entry.text.is_none() {
                self.partial().truncated_string_count += 1;
            }
            self.add(ResourceRow {
                offset: chunk.offset + layout.strings_start + offset as usize,
                size: entry.size,
                record: ResourceRecord::String {
                    pool_offset: chunk.offset,
                    index: index as u32,
                    index_offset: chunk.offset + index_at,
                    utf16_units: entry.units,
                    wire_utf16_units: entry.wire_units,
                    wire_utf8_bytes: entry.wire_utf8_bytes,
                    text: entry.text,
                },
            })?;
        }

        // Style offsets may alias one span list, so rows are not bounded by the
        // bytes. Unaliased lists need 12 bytes per span; a quarter-byte budget
        // over the style area allows three times that for shared suffixes.
        let mut spans_left = (chunk.bytes.len() - layout.strings_end) / 4;
        let mut exhausted = false;
        for (string_index, units) in styled_units.into_iter().enumerate() {
            let index_at = chunk.header_size + 4 * (count + string_index);
            let offset = dword(chunk.bytes, index_at)?;
            if offset == NO_ENTRY {
                continue;
            }
            if exhausted {
                self.partial().truncated_style_count += 1;
                continue;
            }
            let mut at = layout
                .strings_end
                .checked_add(offset as usize)
                .context("resource style offset overflow")?;
            ensure!(at.is_multiple_of(4), "unaligned resource style span");
            for ordinal in 0.. {
                let name_index = dword(chunk.bytes, at)?;
                if name_index == NO_ENTRY {
                    break;
                }
                if spans_left == 0 {
                    exhausted = true;
                    self.partial().truncated_style_count += 1;
                    break;
                }
                spans_left -= 1;
                let first_char = dword(chunk.bytes, at + 4)?;
                let last_char = dword(chunk.bytes, at + 8)?;
                ensure!(
                    (name_index as usize) < count
                        && first_char <= last_char
                        && (last_char as usize) < units,
                    "invalid Android resource style span"
                );
                self.add(ResourceRow {
                    offset: chunk.offset + at,
                    size: 12,
                    record: ResourceRecord::StyleSpan {
                        pool_offset: chunk.offset,
                        string_index: string_index as u32,
                        style_index_offset: chunk.offset + index_at,
                        ordinal,
                        name_index,
                        first_char,
                        last_char,
                    },
                })?;
                self.table.summary.style_span_count += 1;
                at += 12;
            }
        }
        Ok(())
    }

    fn package(&mut self, chunk: Chunk<'_>) -> Result<()> {
        ensure!(
            chunk.header_size >= 284,
            "short Android resource package header"
        );
        let package_id = u8::try_from(dword(chunk.bytes, 8)?)
            .context("Android resource package ID exceeds 8 bits")?;
        if package_id == 0 {
            self.partial().provisional_package_count += 1;
        }
        let name = package_name(chunk.bytes)?;
        let type_id_offset = if chunk.header_size >= 288 {
            u8::try_from(dword(chunk.bytes, 284)?)
                .context("Android resource type ID offset exceeds 8 bits")?
        } else {
            0
        };
        let children = chunk.children(&mut self.chunks_left)?;
        let type_pool = package_pool(chunk.offset, &children, dword(chunk.bytes, 268)?)?;
        let key_pool = package_pool(chunk.offset, &children, dword(chunk.bytes, 276)?)?;
        if type_pool.is_none() || key_pool.is_none() {
            self.partial().unresolved_pool_count +=
                usize::from(type_pool.is_none()) + usize::from(key_pool.is_none());
        }
        let package = PackageScope {
            id: package_id,
            offset: chunk.offset,
            type_id_offset,
            type_pool,
            key_pool,
        };
        self.table.summary.package_count += 1;
        self.add(chunk.row(ResourceRecord::Package {
            package_id,
            name,
            header_size: chunk.header_size,
            type_id_offset,
            type_pool_offset: type_pool.map(|pool| pool.offset),
            key_pool_offset: key_pool.map(|pool| pool.offset),
            last_public_type: dword(chunk.bytes, 272)?,
            last_public_key: dword(chunk.bytes, 280)?,
        }))?;

        let mut specs = [None; 256];
        for &child in children.iter().filter(|child| child.kind == TYPE_SPEC) {
            let spec = TypeSpec::read(child)?;
            ensure!(
                specs[usize::from(spec.id)].replace(spec).is_none(),
                "duplicate Android resource type specification"
            );
        }
        for child in children {
            let result = match child.kind {
                STRING_POOL => {
                    let type_names = type_pool.is_some_and(|pool| pool.offset == child.offset);
                    let key_names = key_pool.is_some_and(|pool| pool.offset == child.offset);
                    let role = match (type_names, key_names) {
                        (true, true) => PoolRole::TypeAndKeyNames,
                        (true, false) => PoolRole::TypeNames,
                        (false, true) => PoolRole::KeyNames,
                        (false, false) => PoolRole::Unassigned,
                    };
                    self.pool(child, role, Some(chunk.offset))
                }
                TYPE_SPEC => {
                    let spec =
                        specs[usize::from(child.bytes[8])].expect("checked resource type spec");
                    self.table.summary.type_spec_count += 1;
                    self.add(child.row(ResourceRecord::TypeSpec {
                        package_id,
                        package_offset: chunk.offset,
                        type_id: spec.id,
                        effective_type_id: package.effective_type(spec.id)?,
                        declared_config_count: spec.declared_config_count,
                        entry_count: spec.flags.len() / 4,
                        flags_offset: child.offset + child.header_size,
                        flags_size: spec.flags.len(),
                    }))
                }
                TYPE => self.configuration(child, package, &specs),
                _ => self.unknown(child, Some(chunk.offset)),
            };
            result.with_context(|| {
                format!(
                    "reading Android resource package child at {:#x}",
                    child.offset
                )
            })?;
        }
        Ok(())
    }

    fn configuration(
        &mut self,
        chunk: Chunk<'_>,
        package: PackageScope,
        specs: &[Option<TypeSpec<'_>>; 256],
    ) -> Result<()> {
        ensure!(
            chunk.header_size >= 24,
            "short Android resource configuration header"
        );
        let type_id = chunk.bytes[8];
        let effective_type_id = package.effective_type(type_id)?;
        let wire_flags = chunk.bytes[9];
        let encoding = IndexEncoding::from_flags(wire_flags);
        let slots = dword(chunk.bytes, 12)? as usize;
        let entries_start = dword(chunk.bytes, 16)? as usize;
        let config_size = dword(chunk.bytes, 20)? as usize;
        ensure!(
            word(chunk.bytes, 10)? == 0 && slots <= MAX_TYPE_ENTRIES,
            "invalid Android resource configuration fields"
        );
        ensure!(
            (4..=MAX_CONFIG_BYTES).contains(&config_size) && 20 + config_size <= chunk.header_size,
            "invalid Android resource configuration extent"
        );
        let index_end = chunk.header_size + slots * encoding.slot_size();
        ensure!(
            index_end <= entries_start
                && entries_start <= chunk.bytes.len()
                && entries_start.is_multiple_of(4),
            "Android resource configuration index exceeds its bounds"
        );
        self.table.summary.config_count += 1;
        self.add(chunk.row(ResourceRecord::TypeConfiguration {
            package_id: package.id,
            package_offset: package.offset,
            type_id,
            effective_type_id,
            type_name_index: u32::from(type_id) - 1,
            type_pool_offset: package.type_pool.map(|pool| pool.offset),
            wire_flags,
            index_encoding: encoding,
            index_slots: slots,
            index_offset: chunk.offset + chunk.header_size,
            entries_offset: chunk.offset + entries_start,
            config_wire: hex(&chunk.bytes[20..20 + config_size]),
        }))?;
        if encoding == IndexEncoding::Unsupported {
            self.partial().unsupported_config_count += 1;
            return Ok(());
        }

        let spec = specs[usize::from(type_id)];
        if let Some(spec) = spec {
            ensure!(
                slots <= spec.flags.len() / 4,
                "Android resource configuration exceeds its type spec"
            );
        } else {
            self.partial().unresolved_type_spec_count += 1;
        }
        let scope = ConfigurationScope {
            chunk,
            package,
            type_id,
            effective_type_id,
            spec,
        };
        let mut previous_id = None;
        let mut spans = BTreeMap::<usize, usize>::new();
        for slot in 0..slots {
            let index_at = chunk.header_size + slot * encoding.slot_size();
            let Some((entry_id, relative_offset)) = encoding.entry(chunk.bytes, slot, index_at)?
            else {
                continue;
            };
            ensure!(
                previous_id.is_none_or(|previous| previous < entry_id),
                "Android resource sparse index IDs are not strictly ordered"
            );
            previous_id = Some(entry_id);
            let at = entries_start
                .checked_add(relative_offset)
                .context("Android resource entry offset overflow")?;
            ensure!(at.is_multiple_of(4), "unaligned Android resource entry");
            let (entry, size) = self
                .read_entry(scope, entry_id, index_at, at)
                .with_context(|| {
                    format!(
                        "reading Android resource entry at {:#x}",
                        chunk.offset.saturating_add(at)
                    )
                })?;
            check_entry_span(&mut spans, at, size)?;
            let entry_offset = chunk.offset + at;
            let resource_id = entry.resource_id;
            let header_size = entry.header_size;
            let item_count = match &entry.contents {
                EntryContents::Bag { item_count, .. } => *item_count,
                _ => 0,
            };
            self.add(ResourceRow {
                offset: entry_offset,
                size,
                record: ResourceRecord::Entry { entry },
            })?;
            for ordinal in 0..item_count {
                let map = at + header_size + ordinal * 12;
                let name_id = dword(chunk.bytes, map)?;
                let value = self.full_value(chunk, map + 4)?;
                ensure!(value.size == 8, "invalid Android resource bag value size");
                self.add(ResourceRow {
                    offset: chunk.offset + map,
                    size: 12,
                    record: ResourceRecord::BagItem {
                        config_offset: chunk.offset,
                        resource_id,
                        entry_offset,
                        ordinal,
                        name_id,
                        value,
                    },
                })?;
                self.table.summary.bag_item_count += 1;
            }
        }
        Ok(())
    }

    fn read_entry(
        &mut self,
        scope: ConfigurationScope<'_>,
        entry_id: u16,
        index_at: usize,
        at: usize,
    ) -> Result<(ResourceEntry, usize)> {
        let chunk = scope.chunk;
        let bytes = chunk
            .bytes
            .get(at..)
            .context("Android resource entry offset exceeds its configuration")?;
        let size_or_key = word(bytes, 0)?;
        let wire_flags = word(bytes, 2)?;
        let compact = wire_flags & 8 != 0;
        let bag = wire_flags & 1 != 0;
        ensure!(
            !(bag && compact),
            "Android resource entry is both compact and a bag"
        );
        let unknown_flags = if compact {
            wire_flags & 0x00f0
        } else {
            wire_flags & 0xfff0
        };
        if unknown_flags != 0 {
            self.partial().unknown_entry_flags_count += 1;
        }
        let header_size = if compact { 8 } else { usize::from(size_or_key) };
        ensure!(
            ((if bag { 16 } else { 8 })..=bytes.len()).contains(&header_size)
                && header_size.is_multiple_of(4),
            "invalid Android resource entry header size"
        );
        let key_index = if compact {
            u32::from(size_or_key)
        } else {
            dword(bytes, 4)?
        };
        let key_pool_offset = pool_index(scope.package.key_pool, key_index)?;
        let spec_flags = scope
            .spec
            .map(|spec| dword(spec.flags, 4 * usize::from(entry_id)))
            .transpose()
            .context("Android resource entry ID exceeds its type spec")?;
        let (size, contents) = if compact {
            let value_type = (wire_flags >> 8) as u8;
            let value_data = dword(bytes, 4)?;
            let value = ResourceValue {
                offset: chunk.offset + at + 3,
                size: 5,
                value_size: None,
                value_reserved: None,
                value_type,
                value_data,
                string_pool_offset: self.value_pool(value_type, value_data)?,
            };
            self.table.summary.compact_count += 1;
            (8, EntryContents::Compact { value })
        } else if bag {
            let parent_id = dword(bytes, 8)?;
            let item_count = dword(bytes, 12)? as usize;
            ensure!(
                item_count <= (bytes.len() - header_size) / 12,
                "Android resource bag items exceed their bounds"
            );
            ensure!(
                item_count < MAX_ROWS - self.table.rows.len(),
                "Android resource bag exceeds the row budget"
            );
            self.table.summary.bag_count += 1;
            (
                header_size + item_count * 12,
                EntryContents::Bag {
                    parent_id,
                    item_count,
                },
            )
        } else {
            let value = self.full_value(chunk, at + header_size)?;
            let size = header_size + value.size;
            self.table.summary.simple_count += 1;
            (size, EntryContents::Simple { value })
        };
        self.table.summary.entry_count += 1;
        let resource_id = u32::from(scope.package.id) << 24
            | u32::from(scope.effective_type_id) << 16
            | u32::from(entry_id);
        Ok((
            ResourceEntry {
                package_id: scope.package.id,
                package_offset: scope.package.offset,
                type_id: scope.type_id,
                effective_type_id: scope.effective_type_id,
                config_offset: chunk.offset,
                resource_id,
                entry_id,
                key_index,
                key_pool_offset,
                index_offset: chunk.offset + index_at,
                header_size,
                wire_flags,
                spec_flags,
                contents,
            },
            size,
        ))
    }

    fn full_value(&mut self, chunk: Chunk<'_>, at: usize) -> Result<ResourceValue> {
        let bytes = chunk
            .bytes
            .get(at..)
            .context("Android resource value exceeds its chunk")?;
        let value_size = word(bytes, 0)?;
        let size = usize::from(value_size);
        ensure!(
            (8..=bytes.len()).contains(&size) && bytes[2] == 0,
            "invalid Android resource value header"
        );
        if size != 8 {
            self.partial().extended_value_count += 1;
        }
        let value_type = bytes[3];
        let value_data = dword(bytes, 4)?;
        Ok(ResourceValue {
            offset: chunk.offset + at,
            size,
            value_size: Some(value_size),
            value_reserved: Some(bytes[2]),
            value_type,
            value_data,
            string_pool_offset: self.value_pool(value_type, value_data)?,
        })
    }

    fn value_pool(&mut self, value_type: u8, value_data: u32) -> Result<Option<usize>> {
        if !matches!(value_type, 0..=8 | 0x10..=0x12 | 0x1c..=0x1f) {
            self.partial().unknown_value_count += 1;
        }
        if value_type != 3 {
            return Ok(None);
        }
        let offset = pool_index(self.global_pool, value_data)?;
        if offset.is_none() {
            self.partial().unresolved_pool_count += 1;
        }
        Ok(offset)
    }
}

#[derive(Clone, Copy)]
struct ConfigurationScope<'a> {
    chunk: Chunk<'a>,
    package: PackageScope,
    type_id: u8,
    effective_type_id: u8,
    spec: Option<TypeSpec<'a>>,
}

fn check_entry_span(spans: &mut BTreeMap<usize, usize>, at: usize, size: usize) -> Result<()> {
    let end = at + size;
    if let Some((&prior, &prior_end)) = spans.range(..=at).next_back() {
        if prior == at {
            ensure!(
                end == prior_end,
                "conflicting shared Android resource entry extents"
            );
            return Ok(());
        }
        ensure!(
            prior_end <= at,
            "overlapping Android resource entry extents"
        );
    }
    if let Some((&next, _)) = spans.range(at..).next() {
        ensure!(end <= next, "overlapping Android resource entry extents");
    }
    spans.insert(at, end);
    Ok(())
}

fn package_name(bytes: &[u8]) -> Result<String> {
    let data = bytes
        .get(12..268)
        .context("short Android resource package name")?;
    let mut terminated = false;
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let mut name = String::new();
    let chars = char::decode_utf16(units.take_while(|&unit| {
        terminated = unit == 0;
        !terminated
    }));
    for character in chars {
        name.push(character.context("invalid Android resource package name")?);
    }
    ensure!(terminated, "unterminated Android resource package name");
    Ok(name)
}

fn package_pool(parent: usize, children: &[Chunk<'_>], relative: u32) -> Result<Option<PoolInfo>> {
    if relative == 0 {
        return Ok(None);
    }
    let absolute = parent
        .checked_add(relative as usize)
        .context("Android resource pool offset overflow")?;
    let chunk = children
        .iter()
        .copied()
        .find(|child| child.offset == absolute && child.kind == STRING_POOL)
        .context("Android package name pool is outside its declared children")?;
    Ok(Some(PoolLayout::read(chunk)?.info))
}

#[derive(Clone, Copy)]
struct PackageScope {
    id: u8,
    offset: usize,
    type_id_offset: u8,
    type_pool: Option<PoolInfo>,
    key_pool: Option<PoolInfo>,
}

impl PackageScope {
    fn effective_type(self, raw: u8) -> Result<u8> {
        ensure!(raw != 0, "zero Android resource type ID");
        pool_index(self.type_pool, u32::from(raw) - 1)?;
        raw.checked_add(self.type_id_offset)
            .context("Android effective resource type ID exceeds 8 bits")
    }
}

#[derive(Clone, Copy)]
struct TypeSpec<'a> {
    id: u8,
    declared_config_count: u16,
    flags: &'a [u8],
}

impl<'a> TypeSpec<'a> {
    fn read(chunk: Chunk<'a>) -> Result<Self> {
        ensure!(
            chunk.header_size >= 16,
            "short Android resource type spec header"
        );
        let id = chunk.bytes[8];
        let declared_config_count = word(chunk.bytes, 10)?;
        let count = dword(chunk.bytes, 12)? as usize;
        ensure!(
            id != 0 && chunk.bytes[9] == 0 && count <= MAX_TYPE_ENTRIES,
            "invalid Android resource type spec fields"
        );
        let flags = chunk
            .bytes
            .get(chunk.header_size..chunk.header_size + count * 4)
            .context("Android resource type spec flags exceed their chunk")?;
        Ok(Self {
            id,
            declared_config_count,
            flags,
        })
    }
}

fn pool_index(pool: Option<PoolInfo>, index: u32) -> Result<Option<usize>> {
    if let Some(pool) = pool {
        ensure!(
            (index as usize) < pool.count,
            "Android resource string index exceeds its pool"
        );
        Ok(Some(pool.offset))
    } else {
        Ok(None)
    }
}

pub fn parse(bytes: &[u8]) -> Result<AndroidResources> {
    ensure!(
        bytes.len() <= MAX_INPUT_BYTES,
        "Android resource table exceeds its input byte budget"
    );
    let table = Chunk::read(bytes, 0)?;
    ensure!(
        table.kind == TABLE && table.header_size >= 12 && table.bytes.len() == bytes.len(),
        "invalid Android resource table envelope"
    );
    let declared_package_count = dword(bytes, 8)? as usize;
    let mut parser = Parser::new(bytes.len());
    let children = table.children(&mut parser.chunks_left)?;
    let package_count = children
        .iter()
        .filter(|child| child.kind == PACKAGE)
        .count();
    ensure!(
        declared_package_count == package_count,
        "Android resource table package count disagrees with its children"
    );
    for &pool in children.iter().filter(|child| child.kind == STRING_POOL) {
        ensure!(
            parser
                .global_pool
                .replace(PoolLayout::read(pool)?.info)
                .is_none(),
            "duplicate Android resource table global string pool"
        );
    }
    parser.add(table.row(ResourceRecord::Table {
        header_size: table.header_size,
        declared_package_count,
    }))?;
    for child in children {
        let result = match child.kind {
            STRING_POOL => parser.pool(child, PoolRole::GlobalValues, None),
            PACKAGE => parser.package(child),
            _ => parser.unknown(child, None),
        };
        result.with_context(|| {
            format!(
                "reading Android resource table child at {:#x}",
                child.offset
            )
        })?;
    }
    Ok(parser.table)
}

fn string_length(bytes: &[u8], width: usize) -> Result<(usize, &[u8])> {
    let first = match width {
        1 => usize::from(*bytes.first().context("short Android UTF-8 string length")?),
        _ => usize::from(word(bytes, 0)?),
    };
    let marker = 1 << (width * 8 - 1);
    if first & marker == 0 {
        return Ok((first, &bytes[width..]));
    }
    let second = match width {
        1 => usize::from(
            *bytes
                .get(1)
                .context("short Android extended UTF-8 string length")?,
        ),
        _ => usize::from(word(bytes, 2)?),
    };
    Ok((
        ((first & (marker - 1)) << (width * 8)) | second,
        &bytes[2 * width..],
    ))
}

fn word(bytes: &[u8], at: usize) -> Result<u16> {
    let value = bytes
        .get(at..)
        .and_then(|tail| tail.first_chunk())
        .context("truncated Android resource u16 field")?;
    Ok(u16::from_le_bytes(*value))
}

fn dword(bytes: &[u8], at: usize) -> Result<u32> {
    let value = bytes
        .get(at..)
        .and_then(|tail| tail.first_chunk())
        .context("truncated Android resource u32 field")?;
    Ok(u32::from_le_bytes(*value))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("writing to string");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(bytes: &mut Vec<u8>, values: &[u32]) {
        bytes.extend(values.iter().flat_map(|value| value.to_le_bytes()));
    }

    fn chunk(kind: u16, header: &[u8], body: &[u8]) -> Vec<u8> {
        assert!(header.len().is_multiple_of(4));
        let size = (8 + header.len() + body.len()).next_multiple_of(4);
        let mut bytes = Vec::with_capacity(size);
        bytes.extend(kind.to_le_bytes());
        bytes.extend(((8 + header.len()) as u16).to_le_bytes());
        bytes.extend((size as u32).to_le_bytes());
        bytes.extend(header);
        bytes.extend(body);
        bytes.resize(size, 0);
        bytes
    }

    fn pool(text: &str) -> Vec<u8> {
        let mut header = Vec::new();
        words(&mut header, &[1, 0, 0x100, 32, 0]);
        let mut body = vec![
            0,
            0,
            0,
            0,
            text.encode_utf16().count() as u8,
            text.len() as u8,
        ];
        body.extend(text.as_bytes());
        body.push(0);
        chunk(STRING_POOL, &header, &body)
    }

    fn typed(value_type: u8, data: u32) -> Vec<u8> {
        let mut value = vec![8, 0, 0, value_type];
        value.extend(data.to_le_bytes());
        value
    }

    fn configuration(flags: u8, slots: usize, indexes: &[u8], values: &[u8]) -> Vec<u8> {
        let mut header = vec![1, flags, 0, 0];
        words(
            &mut header,
            &[
                slots as u32,
                24 + indexes.len().next_multiple_of(4) as u32,
                4,
            ],
        );
        let mut body = indexes.to_vec();
        body.resize(indexes.len().next_multiple_of(4), 0);
        body.extend(values);
        chunk(TYPE, &header, &body)
    }

    fn fixture(configs: &[Vec<u8>]) -> Vec<u8> {
        let global = pool("🌟");
        let type_pool = pool("string");
        let mut package_body = type_pool.clone();
        package_body.extend(pool("name"));
        let mut spec_header = vec![1, 0];
        spec_header.extend((configs.len() as u16).to_le_bytes());
        words(&mut spec_header, &[6]);
        let mut flags = Vec::new();
        words(&mut flags, &[0, 0x4000_0000, 0, 0, 0, 0x6000_0000]);
        package_body.extend(chunk(TYPE_SPEC, &spec_header, &flags));
        for config in configs {
            package_body.extend(config);
        }
        let mut package_header = 0x7fu32.to_le_bytes().to_vec();
        package_header.extend("example.app".encode_utf16().flat_map(u16::to_le_bytes));
        package_header.resize(260, 0);
        words(
            &mut package_header,
            &[288, 1, 288 + type_pool.len() as u32, 1, 2],
        );
        let mut body = global;
        body.extend(chunk(PACKAGE, &package_header, &package_body));
        chunk(TABLE, &1u32.to_le_bytes(), &body)
    }

    #[test]
    fn indexed_entries_preserve_origins_and_resource_ids() -> Result<()> {
        let mut dense = vec![8, 0, 0, 0, 0, 0, 0, 0];
        dense.extend(typed(3, 0));
        let mut bag = vec![16, 0, 1, 0, 0, 0, 0, 0];
        words(&mut bag, &[0x0101_0000, 1, 0x0101_0003]);
        bag.extend(typed(0x10, 0x8000_0000));
        dense.extend(bag);
        let compact = [0, 0, 8, 3, 0, 0, 0, 0];
        let bytes = fixture(&[
            configuration(0, 3, &[255, 255, 255, 255, 0, 0, 0, 0, 16, 0, 0, 0], &dense),
            configuration(2, 3, &[255, 255, 0, 0, 255, 255], &compact),
            configuration(3, 1, &[5, 0, 0, 0], &compact),
        ]);
        let table = parse(&bytes)?;
        assert_eq!(table.summary.status, ResourceStatus::Complete);
        assert_eq!(table.summary.config_count, 3);
        assert_eq!(table.summary.entry_count, 4);
        assert_eq!(table.summary.compact_count, 2);
        assert_eq!(table.summary.bag_item_count, 1);
        assert!(table.rows.iter().any(|row| matches!(
            &row.record,
            ResourceRecord::TypeConfiguration {
                index_encoding: IndexEncoding::Sparse,
                wire_flags: 3,
                ..
            }
        )));
        let ids: Vec<_> = table
            .rows
            .iter()
            .filter_map(|row| match &row.record {
                ResourceRecord::Entry { entry } => Some(entry.resource_id),
                _ => None,
            })
            .collect();
        assert_eq!(ids, [0x7f03_0001, 0x7f03_0002, 0x7f03_0001, 0x7f03_0005]);
        let last = table.rows.last().unwrap();
        let ResourceRecord::Entry { entry } = &last.record else {
            anyhow::bail!("expected compact entry");
        };
        let EntryContents::Compact { value } = &entry.contents else {
            anyhow::bail!("expected compact value");
        };
        assert_eq!(value.offset, last.offset + 3);
        assert_eq!(
            &bytes[value.offset..value.offset + value.size],
            [3, 0, 0, 0, 0]
        );
        assert_eq!(entry.spec_flags, Some(0x6000_0000));
        assert_eq!(value.string_pool_offset, Some(12));
        let saved: AndroidResources = serde_json::from_slice(&serde_json::to_vec(&table)?)?;
        assert_eq!(saved.summary, table.summary);
        assert_eq!(saved.rows, table.rows);
        Ok(())
    }

    #[test]
    fn unsupported_index_flags_preserve_scope_and_malformed_sparse_order_fails() -> Result<()> {
        let unknown = fixture(&[configuration(4, 1, &[0; 4], &[0; 8])]);
        let table = parse(&unknown)?;
        assert_eq!(table.summary.status, ResourceStatus::Partial);
        assert_eq!(table.summary.unsupported_config_count, 1);
        assert_eq!(table.summary.entry_count, 0);
        assert!(matches!(
            table.rows.last().unwrap().record,
            ResourceRecord::TypeConfiguration {
                index_encoding: IndexEncoding::Unsupported,
                wire_flags: 4,
                ..
            }
        ));

        let compact = [0, 0, 8, 3, 0, 0, 0, 0];
        let reversed = fixture(&[configuration(1, 2, &[4, 0, 0, 0, 1, 0, 0, 0], &compact)]);
        let error = parse(&reversed).unwrap_err();
        assert!(format!("{error:#}").contains("not strictly ordered"));
        Ok(())
    }

    /// A global pool of `styles` styled copies of one string; `shared` makes
    /// every style offset name the same `spans`-entry list.
    fn styled_table(styles: usize, spans: usize, shared: bool) -> Vec<u8> {
        let lists = if shared { 1 } else { styles };
        let strings_start = 28 + 8 * styles;
        let styles_start = strings_start + 8;
        let mut header = Vec::new();
        words(
            &mut header,
            &[
                styles as u32,
                styles as u32,
                0x100,
                strings_start as u32,
                styles_start as u32,
            ],
        );
        let mut body = Vec::new();
        words(&mut body, &vec![0; styles]);
        let list_size = 12 * spans as u32 + 4;
        let offsets: Vec<u32> = (0..styles as u32)
            .map(|index| if shared { 0 } else { index * list_size })
            .collect();
        words(&mut body, &offsets);
        body.extend([3, 3, b'a', b'b', b'c', 0, 0, 0]);
        for _ in 0..lists {
            for _ in 0..spans {
                words(&mut body, &[0, 0, 2]);
            }
            words(&mut body, &[NO_ENTRY]);
        }
        words(&mut body, &[NO_ENTRY; 3]);
        let pool = chunk(STRING_POOL, &header, &body);
        chunk(TABLE, &0u32.to_le_bytes(), &pool)
    }

    #[test]
    fn aliased_style_span_lists_stop_at_the_pool_span_budget() -> Result<()> {
        let table = parse(&styled_table(4, 8, false))?;
        assert_eq!(table.summary.status, ResourceStatus::Complete);
        assert_eq!(table.summary.style_span_count, 32);
        let json = serde_json::to_string(&table.summary)?;
        assert!(!json.contains("truncated_style_count"));

        let table = parse(&styled_table(64, 32, true))?;
        // 32 spans + terminator + 12-byte pool terminator: 400 bytes back
        // at most 100 rows, instead of 64 * 32 = 2048.
        assert_eq!(table.summary.status, ResourceStatus::Partial);
        assert_eq!(table.summary.style_span_count, 100);
        assert_eq!(table.summary.truncated_style_count, 61);
        Ok(())
    }

    #[test]
    fn legacy_utf8_length_wrap_preserves_the_bounded_wire_extent() -> Result<()> {
        let mut bytes = vec![1, 1];
        bytes.extend(std::iter::repeat_n(b'x', 0x8001));
        bytes.push(0);
        let mut budget = bytes.len();
        let string = decode_string(&bytes, true, &mut budget)?;
        assert_eq!(string.size, bytes.len());
        assert_eq!(string.units, 0x8001);
        assert_eq!(string.wire_units, 1);
        assert_eq!(string.wire_utf8_bytes, Some(1));
        assert!(string.text.is_none());
        bytes[0] = 2;
        let mut budget = bytes.len();
        assert!(decode_string(&bytes, true, &mut budget).is_err());
        Ok(())
    }
}
