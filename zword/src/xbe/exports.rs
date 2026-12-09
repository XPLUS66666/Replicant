//! NXDK's `.edataxb` section contains an IMAGE_EXPORT_DIRECTORY whose
//! pointers are relative to the default XBE image base.
//!
//! https://github.com/XboxDev/nxdk/blob/fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e/lib/winapi/libloaderapi.c
//! https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-edata-section-image-only

use std::collections::BTreeSet;
use std::io::{Read, Seek};
use std::ops::Range;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{XbeInfo, XbeSection, read_at, word};

const SECTION_NAME: &[u8] = b".edataxb";
const NXDK_IMAGE_BASE: u64 = 0x10000;
const DIRECTORY_SIZE: usize = 40;
const MAX_SECTION_SIZE: u64 = 4 * 1024 * 1024;
const MAX_SLOTS: u32 = 4096;
const MAX_NAMES: u32 = 4096;
const MAX_NAME_BYTES: usize = 255;
const MAX_NAMES_PER_SLOT: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XbeExportStatus {
    #[default]
    Absent,
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XbeExportTable {
    pub status: XbeExportStatus,
    pub reason: Option<String>,
    /// A resource ceiling prevented some or all rows from being returned.
    pub truncated: bool,
    pub directory_file_offset: Option<u64>,
    pub address_slot_count: Option<u32>,
    pub name_pointer_count: Option<u32>,
    pub ordinal_base: Option<u32>,
    pub image_name: Option<String>,
    pub image_name_file_offset: Option<u64>,
    pub hole_slots: usize,
    pub data_slots: usize,
    pub forwarder_slots: usize,
    pub unbacked_executable_slots: usize,
    pub omitted_names: usize,
    /// Exact export slots with file-backed executable targets.
    pub entries: Vec<XbeExport>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XbeExport {
    pub address: u64,
    pub target_rva: u32,
    pub ordinal: u32,
    pub address_file_offset: u64,
    pub target_file_offset: u64,
    pub names: Vec<XbeExportName>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XbeExportName {
    pub name: String,
    pub file_offset: u64,
    pub pointer_file_offset: u64,
    pub ordinal_file_offset: u64,
}

/// Inspect the export directory from the same file used to parse `header`.
/// Malformed layouts and unsupported variants carry an explicit result state.
/// I/O failures from a previously verified file extent propagate to the caller.
pub fn parse_exports(reader: &mut (impl Read + Seek), header: &XbeInfo) -> Result<XbeExportTable> {
    let mut table = XbeExportTable::default();
    // NXDK matches the first eight name bytes. Require an unambiguous exact
    // section so a prefix lookalike cannot stand in for a second directory.
    let mut candidates = header
        .sections
        .iter()
        .filter(|section| section.name_raw.starts_with(SECTION_NAME));
    let Some(section) = candidates.next() else {
        return Ok(table);
    };
    table.directory_file_offset = Some(section.file_offset);
    let result = if candidates.next().is_some() {
        Err(Issue::Malformed("ambiguous .edataxb section"))
    } else if section.name_raw != SECTION_NAME
        || section.executable
        || header.base_address != NXDK_IMAGE_BASE
    {
        Err(Issue::Unsupported("unrecognized .edataxb layout"))
    } else if section.file_size < DIRECTORY_SIZE as u64 {
        Err(Issue::Malformed("truncated export directory"))
    } else if section.file_size > MAX_SECTION_SIZE {
        Err(Issue::Capped("export section exceeds the inspection limit"))
    } else {
        let mut bytes = vec![0; section.file_size as usize];
        read_at(reader, section.file_offset, &mut bytes)?;
        Directory {
            bytes: &bytes,
            section,
        }
        .parse(header, &mut table)
    };

    table.truncated = matches!(result, Err(Issue::Capped(_))) || table.omitted_names != 0;
    let (status, reason) = match result {
        Err(Issue::Malformed(reason)) => (XbeExportStatus::Failed, Some(reason)),
        Err(Issue::Unsupported(reason)) => (XbeExportStatus::Unsupported, Some(reason)),
        Err(Issue::Capped(reason)) => (XbeExportStatus::Partial, Some(reason)),
        Ok(()) if table.omitted_names != 0 => (
            XbeExportStatus::Partial,
            Some("export aliases exceed the per-slot inspection limit"),
        ),
        Ok(()) if table.forwarder_slots != 0 || table.unbacked_executable_slots != 0 => (
            XbeExportStatus::Partial,
            Some("forwarded or unbacked executable exports have no local file-backed entry"),
        ),
        Ok(()) => (XbeExportStatus::Complete, None),
    };
    table.status = status;
    table.reason = reason.map(str::to_owned);
    Ok(table)
}

enum Issue {
    Malformed(&'static str),
    Unsupported(&'static str),
    Capped(&'static str),
}

type Checked<T> = std::result::Result<T, Issue>;

struct Directory<'a> {
    bytes: &'a [u8],
    section: &'a XbeSection,
}

impl<'a> Directory<'a> {
    fn parse(&self, header: &XbeInfo, table: &mut XbeExportTable) -> Checked<()> {
        let flags = word(self.bytes, 0);
        let image_name = word(self.bytes, 12);
        let ordinal_base = word(self.bytes, 16);
        let slot_count = word(self.bytes, 20);
        let name_count = word(self.bytes, 24);
        table.ordinal_base = Some(ordinal_base);
        table.address_slot_count = Some(slot_count);
        table.name_pointer_count = Some(name_count);
        if flags != 0 {
            return Err(Issue::Unsupported("nonzero reserved export flags"));
        }
        if slot_count > MAX_SLOTS || name_count > MAX_NAMES {
            return Err(Issue::Capped("export table exceeds the inspection limit"));
        }
        if ordinal_base
            .checked_add(slot_count.saturating_sub(1))
            .is_none()
        {
            return Err(Issue::Malformed("export ordinal range overflows"));
        }

        let address_table = self.span(word(self.bytes, 28), slot_count as usize * 4)?;
        let name_table = self.span(word(self.bytes, 32), name_count as usize * 4)?;
        let ordinal_table = self.span(word(self.bytes, 36), name_count as usize * 2)?;
        let structural = [
            0..DIRECTORY_SIZE,
            address_table.clone(),
            name_table.clone(),
            ordinal_table.clone(),
        ];
        if structural.iter().enumerate().any(|(index, range)| {
            structural[..index]
                .iter()
                .any(|other| overlaps(range, other))
        }) {
            return Err(Issue::Malformed("overlapping export tables"));
        }

        if image_name != 0 {
            let (name, location) = self.name(image_name, &structural)?;
            table.image_name = Some(name.to_owned());
            table.image_name_file_offset = Some(self.file_offset(location));
        }

        let mut names = vec![Vec::new(); slot_count as usize];
        let mut known_names = BTreeSet::new();
        for index in 0..name_count as usize {
            let pointer = name_table.start + index * 4;
            let ordinal = ordinal_table.start + index * 2;
            let slot = u16::from_le_bytes([self.bytes[ordinal], self.bytes[ordinal + 1]]) as usize;
            let Some(aliases) = names.get_mut(slot) else {
                return Err(Issue::Malformed(
                    "export name ordinal is outside the address table",
                ));
            };
            let (name, offset) = self.name(word(self.bytes, pointer), &structural)?;
            if !known_names.insert(name) {
                return Err(Issue::Malformed("duplicate public export name"));
            }
            if aliases.len() == MAX_NAMES_PER_SLOT {
                table.omitted_names += 1;
            } else {
                aliases.push(XbeExportName {
                    name: name.to_owned(),
                    file_offset: self.file_offset(offset),
                    pointer_file_offset: self.file_offset(pointer),
                    ordinal_file_offset: self.file_offset(ordinal),
                });
            }
        }

        let mut entries = Vec::new();
        for (slot, names) in names.into_iter().enumerate() {
            let pointer = address_table.start + slot * 4;
            let target_rva = word(self.bytes, pointer);
            if target_rva == 0 {
                if !names.is_empty() {
                    return Err(Issue::Malformed(
                        "public name points to a vacant export slot",
                    ));
                }
                table.hole_slots += 1;
                continue;
            }
            let address = self.address(target_rva)?;
            if self.section.address <= address
                && address - self.section.address < self.section.memory_size
            {
                // A PE-format RVA inside the export region can describe a
                // forwarder, never a local executable entry. NXDK's loader
                // does not resolve such references.
                let (name, _) = self.name(target_rva, &structural)?;
                if !name
                    .split_once('.')
                    .is_some_and(|(module, name)| !module.is_empty() && !name.is_empty())
                {
                    return Err(Issue::Malformed("invalid export forwarder string"));
                }
                table.forwarder_slots += 1;
            } else if address - NXDK_IMAGE_BASE < header.header_size {
                table.data_slots += 1;
            } else {
                let (section, delta) = header
                    .sections
                    .iter()
                    .find_map(|section| {
                        let delta = address.checked_sub(section.address)?;
                        (delta < section.memory_size).then_some((section, delta))
                    })
                    .ok_or(Issue::Malformed(
                        "export address is outside the XBE image layout",
                    ))?;
                if !section.executable {
                    table.data_slots += 1;
                } else if delta >= section.file_size {
                    table.unbacked_executable_slots += 1;
                } else {
                    entries.push(XbeExport {
                        address,
                        target_rva,
                        ordinal: ordinal_base + slot as u32,
                        address_file_offset: self.file_offset(pointer),
                        target_file_offset: section.file_offset + delta,
                        names,
                    });
                }
            }
        }
        table.entries = entries;
        Ok(())
    }

    fn address(&self, rva: u32) -> Checked<u64> {
        let address = NXDK_IMAGE_BASE + u64::from(rva);
        (address < super::VA_LIMIT)
            .then_some(address)
            .ok_or(Issue::Malformed(
                "export RVA overflows the XBE address space",
            ))
    }

    fn span(&self, rva: u32, len: usize) -> Checked<Range<usize>> {
        if len == 0 {
            return Ok(0..0);
        }
        let address = self.address(rva)?;
        let start = address
            .checked_sub(self.section.address)
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or(Issue::Malformed(
                "export data is outside the file-backed .edataxb section",
            ))?;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(Issue::Malformed(
                "export data is outside the file-backed .edataxb section",
            ))?;
        Ok(start..end)
    }

    fn name(&self, rva: u32, structural: &[Range<usize>]) -> Checked<(&'a str, usize)> {
        let start = self.span(rva, 1)?.start;
        let available = self.bytes.len() - start;
        let len = available.min(MAX_NAME_BYTES + 1);
        let prefix = &self.bytes[start..start + len];
        let Some(end) = prefix.iter().position(|&byte| byte == 0) else {
            return Err(if available > MAX_NAME_BYTES {
                Issue::Capped("export name exceeds the inspection limit")
            } else {
                Issue::Malformed("unterminated export name")
            });
        };
        if end == 0
            || structural
                .iter()
                .any(|table| overlaps(&(start..start + end + 1), table))
        {
            return Err(Issue::Malformed("invalid export string placement"));
        }
        let bytes = &prefix[..end];
        if bytes.iter().any(|byte| !(b' '..=b'~').contains(byte)) {
            return Err(Issue::Unsupported("non-printable ASCII export name"));
        }
        let name =
            std::str::from_utf8(bytes).map_err(|_| Issue::Unsupported("invalid export name"))?;
        Ok((name, start))
    }

    fn file_offset(&self, local: usize) -> u64 {
        self.section.file_offset + local as u64
    }
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}
