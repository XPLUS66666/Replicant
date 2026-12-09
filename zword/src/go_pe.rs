//! Recover Go runtime metadata from linked Windows PE32 and PE32+ images.

use std::ops::Range;

use anyhow::{Context, Result, anyhow, ensure};
use object::{
    FileKind, LittleEndian, pe,
    read::{
        ReadCache, ReadRef,
        pe::{ImageNtHeaders, ImageOptionalHeader},
    },
};

use crate::{
    go_moduledata, go_pclntab,
    image::{GoImageFunctions, Segment, input::ImageInput},
};

const BUILD_INFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const MAX_BUILD_INFO_PROBE: u64 = 64 * 1024;
const MAX_MODULE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TABLE_BYTES_READ: u64 = 32 * 1024 * 1024;
const MAX_MODULE_CANDIDATES: usize = 16;
const MODULE_PREFIX_WORDS: usize = 24;
const PC_HEADER_PREFIX_BYTES: usize = 8;
const PC_HEADER_WORDS: usize = 8;

struct Section {
    name: [u8; 8],
    vm: Range<u64>,
    raw: Range<u64>,
    backed: u64,
    flags: pe::SectionFlags,
}

impl Section {
    fn backed_vm(&self) -> Range<u64> {
        self.vm.start..self.vm.start + self.backed
    }

    fn file_offset(&self, address: u64, size: u64) -> Option<u64> {
        let delta = address.checked_sub(self.vm.start)?;
        (delta.checked_add(size)? <= self.backed).then(|| self.raw.start + delta)
    }

    fn is_in(&self, segments: &[Segment]) -> bool {
        segments.iter().any(|segment| {
            segment.address == self.vm.start
                && segment.file_offset == self.raw.start
                && segment.file_size.min(segment.memory_size) >= self.backed
                && segment.readable == self.flags.contains(pe::IMAGE_SCN_MEM_READ)
                && segment.writable == self.flags.contains(pe::IMAGE_SCN_MEM_WRITE)
                && segment.executable == self.flags.contains(pe::IMAGE_SCN_MEM_EXECUTE)
        })
    }
}

pub(crate) fn parse(
    file: ImageInput,
    segments: &[Segment],
    limit: usize,
) -> Result<Option<GoImageFunctions>> {
    let length = file.len()?;
    let cache = ReadCache::new(file);
    match FileKind::parse(&cache).ok() {
        Some(FileKind::Pe32) => {
            parse_image::<pe::ImageNtHeaders32>(&cache, length, segments, limit)
        }
        Some(FileKind::Pe64) => {
            parse_image::<pe::ImageNtHeaders64>(&cache, length, segments, limit)
        }
        _ => Ok(None),
    }
}

fn parse_image<'data, Headers: ImageNtHeaders>(
    data: impl ReadRef<'data>,
    length: u64,
    segments: &[Segment],
    limit: usize,
) -> Result<Option<GoImageFunctions>> {
    let dos = pe::ImageDosHeader::parse(data)?;
    let mut offset = u64::from(dos.nt_headers_offset());
    let (headers, _) = Headers::parse(data, &mut offset)?;
    let endian = LittleEndian;
    let file_header = headers.file_header();
    let optional_header = headers.optional_header();
    let (pointer_size, quantum) = match (headers.is_type_64(), file_header.machine.get(endian)) {
        (false, pe::IMAGE_FILE_MACHINE_I386) => (4, 1),
        (true, pe::IMAGE_FILE_MACHINE_AMD64) => (8, 1),
        (true, pe::IMAGE_FILE_MACHINE_ARM64) => (8, 4),
        _ => return Ok(None),
    };
    let coff = file_header.characteristics.get(endian);
    if !coff.contains(pe::IMAGE_FILE_EXECUTABLE_IMAGE) {
        return Ok(None);
    }
    let num_sections = u64::from(file_header.number_of_sections.get(endian));
    let header_size = u64::from(optional_header.size_of_headers());
    ensure!(
        num_sections <= 96 && offset + num_sections * 40 <= header_size && header_size <= length,
        "invalid PE section header extent"
    );
    let image_base = optional_header.image_base();
    let image_size = u64::from(optional_header.size_of_image());
    let sections = headers.sections(data, offset)?;
    let mut mapped = Vec::with_capacity(sections.len());
    for section in sections.iter() {
        let rva = u64::from(section.virtual_address.get(endian));
        let virtual_size = u64::from(section.virtual_size.get(endian));
        let raw_start = u64::from(section.pointer_to_raw_data.get(endian));
        let raw_size = u64::from(section.size_of_raw_data.get(endian));
        let mapped_size = virtual_size.max(raw_size);
        if mapped_size == 0 {
            continue;
        }
        ensure!(
            rva >= header_size
                && rva + mapped_size <= image_size
                && (raw_size == 0 || raw_start >= header_size && raw_start + raw_size <= length),
            "invalid PE section bounds"
        );
        let vm_start = image_base
            .checked_add(rva)
            .context("PE section address overflow")?;
        let vm_end = vm_start
            .checked_add(mapped_size)
            .context("PE section address overflow")?;
        mapped.push(Section {
            name: section.name,
            vm: vm_start..vm_end,
            raw: raw_start..raw_start + raw_size,
            backed: virtual_size.min(raw_size),
            flags: section.characteristics.get(endian),
        });
    }
    mapped.sort_unstable_by_key(|section| section.vm.start);
    ensure!(
        mapped
            .windows(2)
            .all(|pair| pair[0].vm.end <= pair[1].vm.start),
        "overlapping PE virtual sections"
    );
    let mut raw: Vec<_> = mapped
        .iter()
        .filter(|section| !section.raw.is_empty())
        .collect();
    raw.sort_unstable_by_key(|section| section.raw.start);
    ensure!(
        raw.windows(2)
            .all(|pair| pair[0].raw.end <= pair[1].raw.start),
        "overlapping PE file sections"
    );

    let named = |name| {
        let mut sections = mapped.iter().filter(|section| section.name == name);
        let section = sections.next()?;
        (section.backed != 0 && sections.next().is_none() && section.is_in(segments))
            .then_some(section)
    };
    let Some((text, readonly, module)) = named(*b".text\0\0\0")
        .zip(named(*b".rdata\0\0"))
        .zip(named(*b".data\0\0\0"))
        .map(|((text, readonly), module)| (text, readonly, module))
    else {
        return Ok(None);
    };
    let read = pe::IMAGE_SCN_MEM_READ;
    let write = pe::IMAGE_SCN_MEM_WRITE;
    let execute = pe::IMAGE_SCN_MEM_EXECUTE;
    let initialized = pe::IMAGE_SCN_CNT_INITIALIZED_DATA;
    if !text.flags.contains(read | execute)
        || text.flags.contains(write)
        || !readonly.flags.contains(read | initialized)
        || readonly.flags.0 & (write | execute).0 != 0
        || !module.flags.contains(read | write | initialized)
        || module.flags.contains(execute)
    {
        return Ok(None);
    }
    let probe = bytes(
        data,
        module.raw.start,
        module.backed.min(MAX_BUILD_INFO_PROBE),
    )?;
    // This marker avoids scanning arbitrary writable data in non-Go PEs. It
    // never supplies an address or establishes that any runtime table is valid.
    let mut markers = probe
        .windows(BUILD_INFO_MAGIC.len())
        .step_by(16)
        .enumerate()
        .filter(|(_, bytes)| *bytes == BUILD_INFO_MAGIC);
    let Some((marker, _)) = markers.next() else {
        return Ok(None);
    };
    let stack_abi_version = if pointer_size == 4
        && module.raw.start.is_multiple_of(16)
        && module.vm.start.is_multiple_of(16)
        && markers.next().is_none()
    {
        go_pclntab::i386_stack_abi_version(&probe[marker * 16..]).map(str::to_owned)
    } else {
        None
    };
    ensure!(
        module.backed <= MAX_MODULE_BYTES,
        "Go PE module search exceeds its data limit"
    );
    let contents = bytes(data, module.raw.start, module.backed)?;
    let mut functions =
        find_index(data, contents, readonly, text, pointer_size, quantum, limit)?
            .context("Go PE build info found without a verified module and function table")?;
    functions.stack_abi_version = stack_abi_version;
    Ok(Some(functions))
}

fn find_index<'data>(
    data: impl ReadRef<'data>,
    contents: &[u8],
    readonly: &Section,
    executable: &Section,
    pointer_size: usize,
    quantum: u8,
    limit: usize,
) -> Result<Option<GoImageFunctions>> {
    let code = executable.backed_vm();
    let mut found = None;
    let mut candidates = 0;
    let mut table_bytes = 0;
    for module in contents
        .windows(MODULE_PREFIX_WORDS * pointer_size)
        .step_by(pointer_size)
    {
        let Some((address, offset, size)) = candidate(module, readonly, &code, pointer_size) else {
            continue;
        };
        candidates += 1;
        ensure!(
            candidates <= MAX_MODULE_CANDIDATES,
            "Go PE module candidate limit reached"
        );
        let header = bytes(data, offset, pc_header_bytes(pointer_size))?;
        if !matches!(&header[..PC_HEADER_PREFIX_BYTES], [0xf0 | 0xf1, 0xff, 0xff, 0xff, 0, 0, q, size] if *q == quantum && usize::from(*size) == pointer_size)
        {
            continue;
        }
        table_bytes += size;
        ensure!(
            table_bytes <= MAX_TABLE_BYTES_READ,
            "Go PE table search exceeds its read limit"
        );
        let table = bytes(data, offset, size)?;
        let Some(text) = go_moduledata::find_text(module, address, table, code.clone())? else {
            continue;
        };
        let recorded_base = word(&header[PC_HEADER_PREFIX_BYTES..], 2, pointer_size);
        if recorded_base != 0 && recorded_base != text.start {
            continue;
        }
        let Ok(table) = go_pclntab::parse(table, text.clone(), limit) else {
            continue;
        };
        ensure!(found.is_none(), "ambiguous Go PE module and function table");
        let build_id_range = table.entries.first().and_then(|entry| {
            let size = entry.end.checked_sub(entry.address)?;
            if entry.name.as_deref() != Some("go:buildid")
                || entry.address != text.start
                || size > 4096
            {
                return None;
            }
            let offset = executable.file_offset(entry.address, size)?;
            let raw = bytes(data, offset, size).ok()?;
            crate::image::go_build_id_bytes(raw).then_some(entry.address..entry.end)
        });
        found = Some(GoImageFunctions {
            table_file_offset: offset,
            table,
            build_id_range,
            stack_abi_version: None,
            recovery_non_code: Ok(Vec::new()),
        });
    }
    Ok(found)
}

fn candidate(
    module: &[u8],
    readonly: &Section,
    code: &Range<u64>,
    pointer_size: usize,
) -> Option<(u64, u64, u64)> {
    let module_word = |index| word(module, index, pointer_size);
    let table = module_word(0);
    let pcln = module_word(13);
    let count = module_word(17);
    if table % pointer_size as u64 != 0
        || pcln % 4 != 0
        || count < 2
        || module_word(16) != pcln
        || module_word(18) != count
        || module_word(14) != module_word(15)
        || module_word(22) < code.start
        || module_word(23) > code.end
        || module_word(22) >= module_word(23)
    {
        return None;
    }
    let pcln_delta = pcln.checked_sub(table)?;
    let pcln_size = module_word(14);
    let size = pcln_delta.checked_add(pcln_size)?;
    if pcln_delta < pc_header_bytes(pointer_size)
        || count.checked_mul(8)?.checked_sub(4)? > pcln_size
        || size > go_pclntab::MAX_TABLE_BYTES as u64
    {
        return None;
    }
    Some((table, readonly.file_offset(table, size)?, size))
}

fn bytes<'data>(data: impl ReadRef<'data>, offset: u64, size: u64) -> Result<&'data [u8]> {
    data.read_bytes_at(offset, size)
        .map_err(|_| anyhow!("reading bounded Go PE metadata"))
}

fn pc_header_bytes(pointer_size: usize) -> u64 {
    (PC_HEADER_PREFIX_BYTES + PC_HEADER_WORDS * pointer_size) as u64
}

fn word(data: &[u8], index: usize, pointer_size: usize) -> u64 {
    let start = index * pointer_size;
    let mut bytes = [0; 8];
    bytes[..pointer_size].copy_from_slice(&data[start..start + pointer_size]);
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_word(bytes: &mut [u8], index: usize, pointer_size: usize, value: u64) {
        let start = index * pointer_size;
        bytes[start..start + pointer_size].copy_from_slice(&value.to_le_bytes()[..pointer_size]);
    }

    #[test]
    fn verifies_unique_linked_table_and_requires_matching_nonzero_text_anchor() -> Result<()> {
        for pointer_size in [4, 8] {
            verify_table(pointer_size)?;
        }
        Ok(())
    }

    fn verify_table(pointer_size: usize) -> Result<()> {
        let readonly = Section {
            name: *b".rdata\0\0",
            vm: 0x4000..0x4200,
            raw: 0x20..0x220,
            backed: 0x200,
            flags: pe::IMAGE_SCN_MEM_READ,
        };
        let code = Section {
            name: *b".text\0\0\0",
            vm: 0x1000..0x2000,
            raw: 0x1000..0x2000,
            backed: 0x1000,
            flags: pe::IMAGE_SCN_MEM_READ | pe::IMAGE_SCN_MEM_EXECUTE,
        };
        let mut file = [0_u8; 0x220];
        let table = &mut file[0x20..];
        table[..8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0, 0, 1, pointer_size as u8]);
        let name_offset = pc_header_bytes(pointer_size);
        put_word(&mut table[8..], 0, pointer_size, 1);
        let offsets = [name_offset, 80, 88, 88, 96];
        for (index, offset) in offsets.into_iter().enumerate() {
            put_word(&mut table[8..], 3 + index, pointer_size, offset);
        }
        let name_start = name_offset as usize;
        table[name_start..name_start + 4].copy_from_slice(b"foo\0");
        table[100..104].copy_from_slice(&16_u32.to_le_bytes());
        table[104..108].copy_from_slice(&32_u32.to_le_bytes());

        let mut contents = vec![0_u8; (1 + MODULE_PREFIX_WORDS) * pointer_size];
        let module = &mut contents[pointer_size..];
        put_word(module, 0, pointer_size, 0x4000);
        for (i, offset) in offsets.into_iter().enumerate() {
            let len = [8, 2, 0, 8, 60][i];
            put_word(module, 1 + i * 3, pointer_size, 0x4000 + offset);
            put_word(module, 2 + i * 3, pointer_size, len);
            put_word(module, 3 + i * 3, pointer_size, len);
        }
        for (index, value) in [
            (16, 0x4060),
            (17, 2),
            (18, 2),
            (20, 0x1020),
            (21, 0x1040),
            (22, 0x1020),
            (23, 0x1040),
        ] {
            put_word(module, index, pointer_size, value);
        }
        let index = |file: &[u8], module: &[u8]| {
            find_index(file, module, &readonly, &code, pointer_size, 1, 1)
        };
        let parsed = index(&file, &contents)?.context("missing index")?;
        assert_eq!(parsed.table_file_offset, 0x20);
        assert_eq!(parsed.table.entries[0].address, 0x1020);
        assert_eq!(parsed.table.entries[0].end, 0x1040);
        assert_eq!(parsed.table.entries[0].name.as_deref(), Some("foo"));
        let duplicate = [&contents[..], &contents[..]].concat();
        assert!(index(&file, &duplicate).is_err());
        file[0x27] = if pointer_size == 4 { 8 } else { 4 };
        assert!(index(&file, &contents)?.is_none());
        file[0x27] = pointer_size as u8;
        put_word(&mut file[0x28..], 2, pointer_size, 0x1000);
        assert!(index(&file, &contents)?.is_none());
        put_word(&mut file[0x28..], 2, pointer_size, 0x1020);
        assert!(index(&file, &contents)?.is_some());
        put_word(&mut contents[pointer_size..], 1, pointer_size, 0x4010);
        assert!(index(&file, &contents)?.is_none());
        Ok(())
    }
}
