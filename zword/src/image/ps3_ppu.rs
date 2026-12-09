use std::{
    io::{Read, Seek, SeekFrom},
    ops::Range,
};

use anyhow::{Result, ensure};
use object::{Object, ObjectSection, SectionFlags, elf};
use serde::Serialize;

use super::{
    BoundedObjectRead, ImageInfo, elf_executable_sections, input::ImageInput, mapped_file_offset,
};

const DESCRIPTOR_BYTES: u64 = 8;
const MAX_SECTIONS: usize = 16_384;
const MAX_DESCRIPTORS: u64 = 65_536;

#[derive(Serialize)]
pub struct PpuElfPage {
    pub native_status: &'static str,
    pub descriptor_status: &'static str,
    pub code_scope: &'static str,
    pub header_entry_file_offset: u64,
    pub entry_descriptor_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_descriptor: Option<PpuDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opd: Option<PpuOpd>,
    pub offset: usize,
    pub descriptors: Vec<PpuDescriptor>,
    pub next_offset: Option<usize>,
}

#[derive(Serialize)]
pub struct PpuOpd {
    pub address: u64,
    pub file_offset: u64,
    pub size: u64,
    pub descriptor_count: usize,
}

#[derive(Clone, Serialize)]
pub struct PpuDescriptor {
    pub address: u64,
    pub file_offset: u64,
    pub bytes: [u8; DESCRIPTOR_BYTES as usize],
    pub code_address: u32,
    /// The original TOC register value. Its bias can place the pointer outside
    /// the backing LOAD even when the instructions' TOC-relative data is mapped.
    pub toc: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_file_offset: Option<u64>,
}

struct Sections {
    opd: Option<PpuOpd>,
    code: Vec<Range<u64>>,
}

fn sections(file: &ImageInput, info: &ImageInfo) -> Result<Sections> {
    let cache = object::read::ReadCache::new(file.try_clone()?);
    let bounded = BoundedObjectRead::new(&cache, None);
    let object = object::File::parse(&bounded)?;
    let code = elf_executable_sections(&object, &info.segments, MAX_SECTIONS, None)?
        .into_values()
        .filter(|(start, end)| start.is_multiple_of(4) && end.is_multiple_of(4))
        .map(|(start, end)| start..end)
        .collect();
    let mut opd = None;
    for section in object.sections() {
        if section.name_bytes()? != b".opd" {
            continue;
        }
        ensure!(opd.is_none(), "multiple PPU descriptor sections");
        let address = section.address();
        let size = section.size();
        let SectionFlags::Elf { sh_flags, sh_type } = section.flags() else {
            continue;
        };
        let file_offset = data_offset(info, address, size);
        ensure!(
            sh_type == elf::SHT_PROGBITS
                && sh_flags & elf::SHF_ALLOC == elf::SHF_ALLOC
                && sh_flags & elf::SHF_EXECINSTR != elf::SHF_EXECINSTR
                && address.is_multiple_of(DESCRIPTOR_BYTES)
                && size.is_multiple_of(DESCRIPTOR_BYTES)
                && (DESCRIPTOR_BYTES..=MAX_DESCRIPTORS * DESCRIPTOR_BYTES).contains(&size)
                && file_offset.is_some_and(|at| section.file_range() == Some((at, size))),
            "PPU descriptor section is outside the supported file-backed layout"
        );
        opd = file_offset.map(|file_offset| PpuOpd {
            address,
            file_offset,
            size,
            descriptor_count: (size / DESCRIPTOR_BYTES) as usize,
        });
    }
    Ok(Sections { opd, code })
}

fn data_offset(info: &ImageInfo, address: u64, size: u64) -> Option<u64> {
    let offset = mapped_file_offset(&info.segments, address, size, false)?;
    info.segments
        .iter()
        .any(|load| {
            load.readable
                && !load.executable
                && super::segment_file_offset(load, address, size) == Some(offset)
        })
        .then_some(offset)
}

fn read_descriptor(
    file: &mut ImageInput,
    info: &ImageInfo,
    code: Option<&[Range<u64>]>,
    address: u64,
    file_offset: u64,
) -> Result<PpuDescriptor> {
    let mut bytes = [0; DESCRIPTOR_BYTES as usize];
    file.seek(SeekFrom::Start(file_offset))?;
    file.read_exact(&mut bytes)?;
    let code_address = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    let toc = u32::from_be_bytes(bytes[4..].try_into().unwrap());
    let code_va = u64::from(code_address);
    let code_file_offset = if code_va != 0
        && code_va.is_multiple_of(4)
        && code.is_none_or(|ranges| {
            ranges
                .iter()
                .any(|range| code_va >= range.start && code_va + 4 <= range.end)
        }) {
        mapped_file_offset(&info.segments, code_va, 4, true)
    } else {
        None
    };
    Ok(PpuDescriptor {
        address,
        file_offset,
        bytes,
        code_address,
        toc,
        code_file_offset,
    })
}

fn read_entry(
    file: &mut ImageInput,
    info: &ImageInfo,
    opd: Option<&PpuOpd>,
    code: Option<&[Range<u64>]>,
) -> Result<Option<PpuDescriptor>> {
    info.entry
        .filter(|entry| {
            *entry <= u64::from(u32::MAX)
                && entry.is_multiple_of(DESCRIPTOR_BYTES)
                && opd.is_none_or(|opd| {
                    *entry >= opd.address && *entry + DESCRIPTOR_BYTES <= opd.address + opd.size
                })
        })
        .and_then(|entry| data_offset(info, entry, DESCRIPTOR_BYTES).map(|at| (entry, at)))
        .map(|(entry, at)| read_descriptor(file, info, code, entry, at))
        .transpose()
}

pub(super) fn native_layout(
    file: &mut ImageInput,
    info: &ImageInfo,
) -> Result<(Vec<Range<u64>>, Option<PpuDescriptor>)> {
    let metadata = sections(file, info)?;
    let entry = read_entry(file, info, metadata.opd.as_ref(), Some(&metadata.code))?
        .filter(|entry| entry.code_file_offset.is_some());
    Ok((metadata.code, entry))
}

pub(super) fn inspect(
    file: &mut ImageInput,
    info: &ImageInfo,
    native_supported: bool,
    offset: usize,
    limit: usize,
) -> Result<PpuElfPage> {
    let (descriptor_status, metadata) = match sections(file, info) {
        Ok(sections) if sections.opd.is_some() => ("available", Some(sections)),
        Ok(sections) => ("section_absent", Some(sections)),
        Err(_) => ("unsupported_layout", None),
    };
    let code = match &metadata {
        Some(sections) if !sections.code.is_empty() || sections.opd.is_some() => {
            Some(sections.code.as_slice())
        }
        Some(_) => None,
        None => Some([].as_slice()),
    };
    let opd = metadata.as_ref().and_then(|sections| sections.opd.as_ref());
    let entry_descriptor = read_entry(file, info, opd, code)?;
    let mut descriptors = Vec::new();
    let mut next_offset = None;
    if let Some(opd) = opd {
        let end = offset.saturating_add(limit).min(opd.descriptor_count);
        for index in offset..end {
            let delta = index as u64 * DESCRIPTOR_BYTES;
            descriptors.push(read_descriptor(
                file,
                info,
                code,
                opd.address + delta,
                opd.file_offset + delta,
            )?);
        }
        next_offset = (limit > 0 && end < opd.descriptor_count).then_some(end);
    }
    Ok(PpuElfPage {
        native_status: if native_supported {
            "available"
        } else {
            "unsupported"
        },
        descriptor_status,
        code_scope: if metadata.is_none() {
            "unavailable"
        } else if code.is_some() {
            "executable_sections"
        } else {
            "executable_loads"
        },
        header_entry_file_offset: 24,
        entry_descriptor_status: match &entry_descriptor {
            Some(row) if row.code_file_offset.is_some() => "mapped",
            Some(_) => "unmapped_code",
            None => "unmapped_descriptor",
        },
        entry_descriptor,
        opd: metadata.and_then(|sections| sections.opd),
        offset,
        descriptors,
        next_offset,
    })
}
