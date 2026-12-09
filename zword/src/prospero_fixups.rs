//! The sectionless Prospero ELF layout with standard AMD64 RELA fixups.
//! This models loader write locations for a static read of original bytes.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const HEADER_SIZE: usize = 64;
const PROGRAM_SIZE: usize = 56;
const DYNAMIC_SIZE: usize = 16;
const SYMBOL_SIZE: u64 = 24;
const RELA_SIZE: u64 = 24;
const PAGE_SIZE: u64 = 0x4000;
const MAX_RELATIVE_TABLE_BYTES: usize = 512 * 4;
const MAX_PROGRAMS: usize = 128;
const MAX_DYNAMIC_ENTRIES: usize = 4096;
const MAX_STRINGS: u64 = 4 * 1024 * 1024;
const MAX_SYMBOLS: u64 = 128 * 1024;
const MAX_RELOCATIONS: u64 = 128 * 1024;
const R: u32 = 4;
const W: u32 = 2;
const X: u32 = 1;

const PT_NULL: u32 = 0;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_NOTE: u32 = 4;
const PT_TLS: u32 = 7;
const PT_SCE_MODULE_PARAM: u32 = 0x6100_0002;
const PT_SCE_COMMENT: u32 = 0x6fff_ff00;
const PT_SCE_VERSION: u32 = 0x6fff_ff01;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_INIT: u64 = 12;
const DT_FINI: u64 = 13;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_INIT_ARRAY: u64 = 25;
const DT_FINI_ARRAY: u64 = 26;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_FINI_ARRAYSZ: u64 = 28;
const DT_PREINIT_ARRAY: u64 = 32;
const DT_PREINIT_ARRAYSZ: u64 = 33;
const DT_RELACOUNT: u64 = 0x6fff_fff9;
const DT_SCE_EXPORT_LIB_ATTR: u64 = 0x6100_0017;
const DT_SCE_IMPORT_LIB_ATTR: u64 = 0x6100_0019;
const DT_SCE_HASHSZ: u64 = 0x6100_003d;
const DT_SCE_SYMTABSZ: u64 = 0x6100_003f;
const DT_SCE_ORIGINAL_FILENAME: u64 = 0x6100_0041;
const DT_SCE_MODULE_INFO: u64 = 0x6100_0043;
const DT_SCE_NEEDED_MODULE: u64 = 0x6100_0045;
const DT_SCE_EXPORT_LIB: u64 = 0x6100_0047;
const DT_SCE_IMPORT_LIB: u64 = 0x6100_0049;

const R_X86_64_64: u32 = 1;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;

pub(crate) struct ProsperoFixups {
    loads: Vec<Segment>,
    writes: Vec<Range<u64>>,
}

struct Segment {
    kind: u32,
    flags: u32,
    file: Range<u64>,
    memory: Range<u64>,
    page_range: Range<u64>,
    align: u64,
}

impl Segment {
    fn from_program(bytes: &[u8], file_len: u64) -> Option<Self> {
        let kind = u32_at(bytes, 0)?;
        let flags = u32_at(bytes, 4)?;
        let offset = u64_at(bytes, 8)?;
        let address = u64_at(bytes, 16)?;
        let file_size = u64_at(bytes, 32)?;
        let size = u64_at(bytes, 40)?;
        let align = u64_at(bytes, 48)?;
        let file = offset..offset.checked_add(file_size)?;
        let memory = address..address.checked_add(size)?;
        // A tail note can be absent from a sectionless capture. Its entirely
        // file-only range cannot supply a mapping, permissions, or fixup bytes.
        let absent_tail_note = kind == PT_NOTE
            && flags == 0
            && address == 0
            && size == 0
            && offset == file_len
            && file_size <= 4096;
        if (file.end > file_len && !absent_tail_note)
            || flags & !(R | W | X) != 0
            || (align > 1 && (!align.is_power_of_two() || offset % align != address % align))
        {
            return None;
        }
        let page_range =
            address / PAGE_SIZE * PAGE_SIZE..memory.end.checked_next_multiple_of(PAGE_SIZE)?;
        Some(Self {
            kind,
            flags,
            file,
            memory,
            page_range,
            align,
        })
    }

    fn file_offset(&self, range: &Range<u64>) -> Option<u64> {
        let offset = self
            .file
            .start
            .checked_add(range.start.checked_sub(self.memory.start)?)?;
        (range.end <= self.memory.end
            && offset.checked_add(range.end - range.start)? <= self.file.end)
            .then_some(offset)
    }
}

impl ProsperoFixups {
    #[cfg(test)]
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        Self::parse_with(data.len() as u64, |offset, len| {
            let offset = usize::try_from(offset).ok()?;
            Some(data.get(offset..offset.checked_add(len)?)?.to_vec())
        })
    }

    pub(crate) fn parse_with(
        file_len: u64,
        mut read: impl FnMut(u64, usize) -> Option<Vec<u8>>,
    ) -> Option<Self> {
        let header = read(0, HEADER_SIZE)?;
        if !header.starts_with(b"ELF	")
            || u16_at(&header, 16)? != 0xfe18
            || u16_at(&header, 18)? != 62
            || u32_at(&header, 20)? != 1
            || u64_at(&header, 40)? != 0
            || u32_at(&header, 48)? != 0
            || usize::from(u16_at(&header, 52)?) != HEADER_SIZE
            || usize::from(u16_at(&header, 54)?) != PROGRAM_SIZE
            || header.get(58..64)? != [0; 6]
        {
            return None;
        }
        let program_offset = u64_at(&header, 32)?;
        let count = usize::from(u16_at(&header, 56)?);
        let program_len = count * PROGRAM_SIZE;
        let headers_end = program_offset.checked_add(program_len as u64)?;
        if !(1..=MAX_PROGRAMS).contains(&count)
            || program_offset < HEADER_SIZE as u64
            || !program_offset.is_multiple_of(8)
            || headers_end > file_len
        {
            return None;
        }
        let programs = read(program_offset, program_len)?;
        if programs.len() != program_len {
            return None;
        }
        let mut image = Self {
            loads: Vec::new(),
            writes: Vec::new(),
        };
        let mut other = Vec::new();
        for program in programs.chunks_exact(PROGRAM_SIZE) {
            let segment = Segment::from_program(program, file_len)?;
            if segment.kind == PT_LOAD {
                if segment.align != PAGE_SIZE
                    || segment.memory.is_empty()
                    || segment.file.end - segment.file.start
                        > segment.memory.end - segment.memory.start
                    || segment.flags & (W | X) == W | X
                    || image.loads.iter().any(|load| {
                        overlaps(&segment.memory, &load.memory)
                            || overlaps(&segment.file, &load.file)
                    })
                {
                    return None;
                }
                image.loads.push(segment);
            } else {
                other.push(segment);
            }
        }
        let mut dynamic = None;
        for segment in &other {
            match segment.kind {
                PT_DYNAMIC if dynamic.is_none() && segment.flags == R | W => {
                    image.check_mapped_segment(segment)?;
                    dynamic = Some(segment);
                }
                PT_GNU_EH_FRAME if segment.flags == R => {
                    image.check_mapped_segment(segment)?;
                }
                PT_GNU_RELRO | PT_SCE_MODULE_PARAM if segment.flags == R => {
                    let load = image.check_mapped_segment(segment)?;
                    if load.flags != R | W {
                        return None;
                    }
                }
                PT_NOTE if !segment.memory.is_empty() => {
                    image.check_mapped_segment(segment)?;
                }
                PT_NOTE | PT_SCE_COMMENT
                    if segment.flags == 0
                        && segment.memory.start == 0
                        && segment.memory.is_empty() =>
                {
                    if image
                        .loads
                        .iter()
                        .any(|load| overlaps(&segment.file, &load.file))
                    {
                        return None;
                    }
                }
                PT_TLS | PT_NULL | PT_SCE_VERSION
                    if segment.memory.is_empty() && segment.file.is_empty() => {}
                _ => return None,
            }
        }
        let entry = u64_at(&header, 24)?;
        if entry != 0 {
            image.executable(entry)?;
        }
        let dynamic = dynamic?;
        let size = usize::try_from(dynamic.file.end - dynamic.file.start).ok()?;
        if size < DYNAMIC_SIZE
            || size > MAX_DYNAMIC_ENTRIES * DYNAMIC_SIZE
            || !size.is_multiple_of(DYNAMIC_SIZE)
            || size as u64 != dynamic.memory.end - dynamic.memory.start
        {
            return None;
        }
        let bytes = read(dynamic.file.start, size)?;
        if bytes.len() != size {
            return None;
        }
        let entries = Dynamic::parse(&bytes)?;
        let mut metadata = vec![dynamic.memory.clone()];
        image.writes = image.dynamic_writes(&entries, &mut metadata, &mut read)?;
        if image.writes.iter().any(|write| {
            metadata.iter().any(|source| overlaps(write, source))
                || image
                    .file_offset(write)
                    .is_none_or(|offset| offset < headers_end)
        }) {
            return None;
        }
        Some(image)
    }

    pub(crate) fn table_file_offset(&self, address: u64, len: usize) -> Option<u64> {
        if !address.is_multiple_of(4)
            || !(4..=MAX_RELATIVE_TABLE_BYTES).contains(&len)
            || !len.is_multiple_of(4)
        {
            return None;
        }
        let bytes = address..address.checked_add(len as u64)?;
        let mapped_page =
            address / PAGE_SIZE * PAGE_SIZE..bytes.end.checked_next_multiple_of(PAGE_SIZE)?;
        let load = self.load(&bytes)?;
        let first_write = self
            .writes
            .partition_point(|write| write.end <= bytes.start);
        if load.flags != R
            || self.loads.iter().any(|other| {
                !std::ptr::eq(load, other) && overlaps(&other.page_range, &mapped_page)
            })
            || self
                .writes
                .get(first_write)
                .is_some_and(|write| overlaps(&bytes, write))
        {
            return None;
        }
        load.file_offset(&bytes)
    }

    fn load(&self, bytes: &Range<u64>) -> Option<&Segment> {
        self.loads
            .iter()
            .find(|load| bytes.start >= load.memory.start && bytes.end <= load.memory.end)
    }

    fn file_offset(&self, bytes: &Range<u64>) -> Option<u64> {
        self.load(bytes)?.file_offset(bytes)
    }

    fn check_mapped_segment(&self, segment: &Segment) -> Option<&Segment> {
        let file_in_memory = segment.memory.start
            ..segment
                .memory
                .start
                .checked_add(segment.file.end - segment.file.start)?;
        let load = self.load(&segment.memory)?;
        (file_in_memory.end <= segment.memory.end
            && load.file_offset(&file_in_memory)? == segment.file.start)
            .then_some(load)
    }

    fn executable(&self, address: u64) -> Option<()> {
        let bytes = address..address.checked_add(1)?;
        let load = self.load(&bytes)?;
        if load.flags & X == 0 {
            return None;
        }
        load.file_offset(&bytes)?;
        Some(())
    }

    fn writable(&self, destination: u64, size: u64) -> Option<Range<u64>> {
        let bytes = destination..destination.checked_add(size)?;
        let load = self.load(&bytes)?;
        if !destination.is_multiple_of(8) || load.flags != R | W {
            return None;
        }
        load.file_offset(&bytes)?;
        Some(bytes)
    }

    fn read_metadata(
        &self,
        address: u64,
        size: u64,
        metadata: &mut Vec<Range<u64>>,
        read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        let range = address..address.checked_add(size)?;
        if range.is_empty() || metadata.iter().any(|source| overlaps(source, &range)) {
            return None;
        }
        let size = usize::try_from(size).ok()?;
        let bytes = read(self.file_offset(&range)?, size)?;
        if bytes.len() != size {
            return None;
        }
        metadata.push(range);
        Some(bytes)
    }

    fn dynamic_writes(
        &self,
        tags: &Dynamic,
        metadata: &mut Vec<Range<u64>>,
        read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    ) -> Option<Vec<Range<u64>>> {
        for (array, size) in [
            (DT_INIT_ARRAY, DT_INIT_ARRAYSZ),
            (DT_FINI_ARRAY, DT_FINI_ARRAYSZ),
            (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        ] {
            if tags.get(size).unwrap_or(0) != 0
                || tags.get(array).is_some() != tags.get(size).is_some()
            {
                return None;
            }
        }
        for tag in [DT_INIT, DT_FINI] {
            if let Some(address) = tags.get(tag).filter(|address| *address != 0) {
                self.executable(address)?;
            }
        }
        let strings_len = tags.get(DT_STRSZ)?;
        if !(1..=MAX_STRINGS).contains(&strings_len) {
            return None;
        }
        let strings = self.read_metadata(tags.get(DT_STRTAB)?, strings_len, metadata, read)?;
        if strings.first() != Some(&0)
            || strings.last() != Some(&0)
            || tags.names.iter().any(|offset| {
                usize::try_from(*offset)
                    .ok()
                    .and_then(|offset| strings.get(offset))
                    .is_none_or(|byte| *byte == 0)
            })
        {
            return None;
        }
        let symbol_size = tags.get(DT_SCE_SYMTABSZ)?;
        let symbol_count = symbol_size / SYMBOL_SIZE;
        if tags.get(DT_SYMENT)? != SYMBOL_SIZE
            || !symbol_size.is_multiple_of(SYMBOL_SIZE)
            || !(1..=MAX_SYMBOLS).contains(&symbol_count)
        {
            return None;
        }
        let symbols = self.read_metadata(tags.get(DT_SYMTAB)?, symbol_size, metadata, read)?;
        if symbols[..SYMBOL_SIZE as usize]
            .iter()
            .any(|byte| *byte != 0)
        {
            return None;
        }
        for symbol in symbols.chunks_exact(SYMBOL_SIZE as usize) {
            // Resolver functions may do more than apply the modeled slot write.
            if u64::from(u32_at(symbol, 0)?) >= strings_len || symbol[4] & 15 == 10 {
                return None;
            }
        }
        let hash_len = tags.get(DT_SCE_HASHSZ)?;
        if !(8..=8 + 8 * MAX_SYMBOLS).contains(&hash_len) {
            return None;
        }
        let hash = self.read_metadata(tags.get(DT_HASH)?, hash_len, metadata, read)?;
        let buckets = u64::from(u32_at(&hash, 0)?);
        let chains = u64::from(u32_at(&hash, 4)?);
        if !(1..=MAX_SYMBOLS).contains(&buckets)
            || chains != symbol_count
            || hash_len != 8 + 4 * (buckets + chains)
            || hash[8..].chunks_exact(4).any(|word| {
                let index = u32::from_le_bytes(word.try_into().expect("four bytes"));
                u64::from(index) >= chains
            })
        {
            return None;
        }
        let (rela, rela_size) = (tags.get(DT_RELA)?, tags.get(DT_RELASZ)?);
        let (plt, plt_size) = (tags.get(DT_JMPREL)?, tags.get(DT_PLTRELSZ)?);
        let relative_count = tags.get(DT_RELACOUNT).unwrap_or(0);
        if tags.get(DT_RELAENT)? != RELA_SIZE
            || tags.get(DT_PLTREL)? != DT_RELA
            || [rela_size, plt_size]
                .into_iter()
                .any(|size| !size.is_multiple_of(RELA_SIZE) || size / RELA_SIZE > MAX_RELOCATIONS)
            || relative_count > rela_size / RELA_SIZE
        {
            return None;
        }
        let got = tags.get(DT_PLTGOT)?;
        let got_range = self.writable(got, 24)?;
        let original = read(self.file_offset(&got_range)?, 24)?;
        let first_original = u64_at(&original, 0)?;
        if (first_original != 0 && first_original != metadata[0].start)
            || u64_at(&original, 8)? != 0
            || u64_at(&original, 16)? != 0
        {
            return None;
        }
        let mut writes = vec![got_range];
        for (table, size, jump_slots) in [(rela, rela_size, false), (plt, plt_size, true)] {
            if size == 0 {
                continue;
            }
            let records = self.read_metadata(table, size, metadata, read)?;
            for (index, record) in records.chunks_exact(RELA_SIZE as usize).enumerate() {
                let destination = u64_at(record, 0)?;
                let kind = u32_at(record, 8)?;
                let symbol = u64::from(u32_at(record, 12)?);
                let valid = match (jump_slots, kind) {
                    (true, R_X86_64_JUMP_SLOT) => {
                        symbol > 0
                            && symbol < symbol_count
                            && destination == got.checked_add(24 + 8 * index as u64)?
                    }
                    (false, R_X86_64_RELATIVE) => symbol == 0,
                    (false, R_X86_64_64 | R_X86_64_GLOB_DAT) => {
                        symbol > 0 && symbol < symbol_count && index as u64 >= relative_count
                    }
                    _ => false,
                };
                if !valid {
                    return None;
                }
                writes.push(self.writable(destination, 8)?);
            }
        }
        writes.sort_unstable_by_key(|write| write.start);
        if writes.windows(2).any(|pair| overlaps(&pair[0], &pair[1])) {
            return None;
        }
        Some(writes)
    }
}

struct Dynamic {
    singletons: BTreeMap<u64, u64>,
    names: Vec<u64>,
}

impl Dynamic {
    fn parse(data: &[u8]) -> Option<Self> {
        let mut this = Self {
            singletons: BTreeMap::new(),
            names: Vec::new(),
        };
        let mut packed_keys = BTreeSet::new();
        let mut ended = false;
        for bytes in data.chunks_exact(DYNAMIC_SIZE) {
            let tag = u64_at(bytes, 0)?;
            let value = u64_at(bytes, 8)?;
            if tag == 0 {
                if value != 0 {
                    return None;
                }
                ended = true;
                continue;
            }
            if ended {
                return None;
            }
            match tag {
                DT_PLTRELSZ
                | DT_PLTGOT
                | DT_HASH
                | DT_STRTAB
                | DT_SYMTAB
                | DT_RELA
                | DT_RELASZ
                | DT_RELAENT
                | DT_STRSZ
                | DT_SYMENT
                | DT_INIT
                | DT_FINI
                | DT_PLTREL
                | DT_JMPREL
                | DT_INIT_ARRAY
                | DT_FINI_ARRAY
                | DT_INIT_ARRAYSZ
                | DT_FINI_ARRAYSZ
                | DT_PREINIT_ARRAY
                | DT_PREINIT_ARRAYSZ
                | DT_RELACOUNT
                | DT_SCE_HASHSZ
                | DT_SCE_SYMTABSZ
                | DT_SCE_ORIGINAL_FILENAME
                | DT_SCE_MODULE_INFO => {
                    if this.singletons.insert(tag, value).is_some() {
                        return None;
                    }
                }
                DT_NEEDED
                | DT_SCE_NEEDED_MODULE
                | DT_SCE_IMPORT_LIB
                | DT_SCE_EXPORT_LIB
                | DT_SCE_IMPORT_LIB_ATTR
                | DT_SCE_EXPORT_LIB_ATTR => {
                    let identity = if tag == DT_NEEDED { value } else { value >> 48 };
                    if !packed_keys.insert((tag, identity)) {
                        return None;
                    }
                    match tag {
                        DT_NEEDED => this.names.push(value),
                        DT_SCE_NEEDED_MODULE | DT_SCE_IMPORT_LIB | DT_SCE_EXPORT_LIB => {
                            this.names.push(value & 0xffff_ffff);
                        }
                        _ => {}
                    }
                }
                // Alternate relocation tables, text relocations and unsupported loader
                // metadata can change the completeness of the write model.
                _ => return None,
            }
        }
        if !ended {
            return None;
        }
        if let Some(filename) = this.get(DT_SCE_ORIGINAL_FILENAME) {
            this.names.push(filename);
        }
        if let Some(module) = this.get(DT_SCE_MODULE_INFO) {
            this.names.push(module & 0xffff_ffff);
        }
        Some(this)
    }

    fn get(&self, tag: u64) -> Option<u64> {
        self.singletons.get(&tag).copied()
    }
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: usize = 0x4000;
    const CONST: usize = 0x8000;
    const TABLE: usize = CONST + 0x34;
    const DATA: usize = 0xc000;
    const GOT: usize = DATA + 0x20;
    const STRINGS: usize = 0x1_0000;
    const SYMBOLS: usize = 0x1_0040;
    const HASH: usize = 0x1_0080;
    const RELA: usize = 0x1_00a0;
    const PLT: usize = 0x1_00e0;
    const DYNAMIC: usize = 0x1_0180;
    const EOF: usize = 0x1_0400;
    const NAMES: &[u8] = b"\0symbol\0needed.prx\0";

    fn word(bytes: &mut [u8], offset: usize, v: u32) {
        bytes[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn quad(bytes: &mut [u8], offset: usize, v: u64) {
        bytes[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn short(bytes: &mut [u8], offset: usize, v: u16) {
        bytes[offset..offset + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn program(data: &mut [u8], row: usize, kind: u32, flags: u32, values: [usize; 5]) {
        let at = HEADER_SIZE + row * PROGRAM_SIZE;
        word(data, at, kind);
        word(data, at + 4, flags);
        let [offset, va, file_size, mem_size, align] = values;
        for (slot, value) in [offset, va, va, file_size, mem_size, align]
            .into_iter()
            .enumerate()
        {
            quad(data, at + 8 + 8 * slot, value as u64);
        }
    }

    fn relocation(bytes: &mut [u8], at: usize, address: usize, kind: u32, symbol: u32) {
        quad(bytes, at, address as u64);
        word(bytes, at + 8, kind);
        word(bytes, at + 12, symbol);
    }

    fn fixture() -> Vec<u8> {
        let mut file = vec![0; EOF];
        file[..9].copy_from_slice(b"\x7fELF\x02\x01\x01\x09\x02");
        short(&mut file, 16, 0xfe18);
        short(&mut file, 18, 62);
        word(&mut file, 20, 1);
        quad(&mut file, 32, HEADER_SIZE as u64);
        short(&mut file, 52, HEADER_SIZE as u16);
        short(&mut file, 54, PROGRAM_SIZE as u16);
        short(&mut file, 56, 6);
        let page = PAGE_SIZE as usize;
        program(&mut file, 0, PT_LOAD, X, [TEXT, TEXT, 0x200, 0x200, page]);
        program(&mut file, 1, PT_LOAD, R, [CONST, CONST, 0x100, 0x180, page]);
        program(
            &mut file,
            2,
            PT_LOAD,
            R | W,
            [DATA, DATA, 0x100, 0x100, page],
        );
        program(
            &mut file,
            3,
            PT_LOAD,
            0,
            [STRINGS, STRINGS, 0x400, 0x400, page],
        );
        program(&mut file, 5, PT_NOTE, 0, [EOF, 0, 0x30, 0, 4]);
        for i in 0..4 {
            let target = TEXT + 0x20 + i * 0x10;
            file[target] = 0xc3;
            let displacement = (target as i32 - TABLE as i32) as u32;
            word(&mut file, TABLE + 4 * i, displacement);
        }
        file[STRINGS..STRINGS + NAMES.len()].copy_from_slice(NAMES);
        word(&mut file, SYMBOLS + SYMBOL_SIZE as usize, 1);
        file[SYMBOLS + SYMBOL_SIZE as usize + 4] = 0x12;
        for (i, v) in [1, 2, 1, 0, 0].into_iter().enumerate() {
            word(&mut file, HASH + 4 * i, v);
        }
        quad(&mut file, GOT, DYNAMIC as u64);
        relocation(&mut file, RELA, DATA, R_X86_64_RELATIVE, 0);
        relocation(&mut file, RELA + 24, DATA + 8, R_X86_64_GLOB_DAT, 1);
        relocation(&mut file, PLT, GOT + 24, R_X86_64_JUMP_SLOT, 1);
        let tags = [
            (DT_NEEDED, 8),
            (DT_SCE_ORIGINAL_FILENAME, 8),
            (DT_SCE_MODULE_INFO, 1),
            (DT_SCE_NEEDED_MODULE, 8),
            (DT_SCE_IMPORT_LIB, 8),
            (DT_SCE_EXPORT_LIB, 1),
            (DT_SCE_IMPORT_LIB_ATTR, 0),
            (DT_SCE_EXPORT_LIB_ATTR, 0),
            (DT_RELA, RELA as u64),
            (DT_RELASZ, 2 * RELA_SIZE),
            (DT_RELAENT, RELA_SIZE),
            (DT_RELACOUNT, 1),
            (DT_SYMTAB, SYMBOLS as u64),
            (DT_SYMENT, SYMBOL_SIZE),
            (DT_SCE_SYMTABSZ, 2 * SYMBOL_SIZE),
            (DT_STRTAB, STRINGS as u64),
            (DT_STRSZ, NAMES.len() as u64),
            (DT_HASH, HASH as u64),
            (DT_SCE_HASHSZ, 20),
            (DT_PLTGOT, GOT as u64),
            (DT_PLTREL, DT_RELA),
            (DT_JMPREL, PLT as u64),
            (DT_PLTRELSZ, RELA_SIZE),
            (DT_INIT_ARRAY, 0),
            (DT_INIT_ARRAYSZ, 0),
            (0, 0),
            (0, 0),
        ];
        let size = tags.len() * DYNAMIC_SIZE;
        program(
            &mut file,
            4,
            PT_DYNAMIC,
            R | W,
            [DYNAMIC, DYNAMIC, size, size, 8],
        );
        for (slot, (tag, value)) in tags.into_iter().enumerate() {
            let offset = DYNAMIC + slot * DYNAMIC_SIZE;
            quad(&mut file, offset, tag);
            quad(&mut file, offset + 8, value);
        }
        file
    }

    fn tag_offset(file: &[u8], tag: u64) -> usize {
        (DYNAMIC..EOF)
            .step_by(DYNAMIC_SIZE)
            .find(|&at| u64_at(file, at) == Some(tag))
            .unwrap()
    }

    #[test]
    fn admits_original_file_backed_readonly_table() {
        let file = fixture();
        let image = ProsperoFixups::parse(&file).unwrap();
        assert_eq!(
            image.writes,
            [
                DATA as u64..DATA as u64 + 8,
                DATA as u64 + 8..DATA as u64 + 16,
                GOT as u64..GOT as u64 + 24,
                GOT as u64 + 24..GOT as u64 + 32,
            ]
        );
        assert_eq!(
            image.table_file_offset(TABLE as u64, 16),
            Some(TABLE as u64)
        );
        assert_eq!(image.table_file_offset(CONST as u64 + 0xfc, 8), None);
        assert_eq!(image.table_file_offset(CONST as u64 + 0x100, 4), None);
        assert_eq!(image.table_file_offset(CONST as u64 + 0x180, 4), None);
        assert_eq!(image.table_file_offset(TABLE as u64 + 1, 16), None);
        assert_eq!(image.table_file_offset(TABLE as u64, 513), None);
        assert_eq!(
            image.table_file_offset(TABLE as u64, MAX_RELATIVE_TABLE_BYTES + 4),
            None
        );
        assert_eq!(image.table_file_offset(TEXT as u64 + 0x20, 4), None);
        assert_eq!(image.table_file_offset(GOT as u64, 4), None);
    }

    #[test]
    fn rejects_shared_table_pages_and_overlapping_loads() {
        let page = PAGE_SIZE as usize;
        for flags in [R, R | W] {
            let mut file = fixture();
            let same_page = CONST + 0x180;
            program(
                &mut file,
                5,
                PT_LOAD,
                flags,
                [same_page, same_page, 0x10, 0x10, page],
            );
            assert_eq!(
                ProsperoFixups::parse(&file)
                    .unwrap()
                    .table_file_offset(TABLE as u64, 16),
                None,
            );
        }
        let mut file = fixture();
        program(&mut file, 5, PT_LOAD, R, [CONST, CONST, 0x10, 0x10, page]);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        program(&mut file, 5, PT_LOAD, R, [0, 0, 0x10, 0x4001, page]);
        assert!(ProsperoFixups::parse(&file).is_none());
    }

    #[test]
    fn rejects_unmodeled_layouts_and_partial_tail_notes() {
        let mut file = fixture();
        short(&mut file, 16, 3);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        file[8] = 1;
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        quad(&mut file, 40, 64);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        program(&mut file, 5, PT_NOTE, 0, [EOF - 4, 0, 0x30, 0, 4]);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        program(&mut file, 5, PT_TLS, R, [TEXT, TEXT, 8, 8, 8]);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        let section = HEADER_SIZE + 4 * PROGRAM_SIZE;
        quad(&mut file, section + 8, DYNAMIC as u64 + 8);
        assert!(ProsperoFixups::parse(&file).is_none());
    }

    #[test]
    fn rejects_unknown_ambiguous_and_incomplete_dynamic_routes() {
        for tag in [22, 30, 36, 0x6100_002f, 0x7000_005a, DT_RELA] {
            let mut file = fixture();
            let at = tag_offset(&file, DT_INIT_ARRAY);
            quad(&mut file, at, tag);
            assert!(ProsperoFixups::parse(&file).is_none(), "{tag:x}");
        }
        let mut file = fixture();
        let at = tag_offset(&file, 0);
        quad(&mut file, at + 8, 1);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        let at = tag_offset(&file, 0);
        quad(&mut file, at + DYNAMIC_SIZE, DT_INIT);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        let at = tag_offset(&file, DT_INIT_ARRAYSZ);
        quad(&mut file, at + 8, 8);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        let at = tag_offset(&file, DT_RELACOUNT);
        quad(&mut file, at + 8, 2);
        assert!(ProsperoFixups::parse(&file).is_none());
    }

    #[test]
    fn rejects_fixup_writes_into_tables_sources_and_unknown_destinations() {
        for destination in [TABLE - 4, DATA + 0x100, GOT + 8, usize::MAX] {
            let mut file = fixture();
            quad(&mut file, RELA, destination as u64);
            assert!(ProsperoFixups::parse(&file).is_none(), "{destination:x}");
        }
        let mut file = fixture();
        word(&mut file, RELA + 8, 37);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        quad(&mut file, PLT, GOT as u64 + 32);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        word(&mut file, PLT + 12, 2);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        let at = tag_offset(&file, DT_PLTGOT);
        quad(&mut file, at + 8, CONST as u64);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        word(&mut file, HEADER_SIZE + 3 * PROGRAM_SIZE + 4, R | W);
        quad(&mut file, RELA, RELA as u64);
        assert!(ProsperoFixups::parse(&file).is_none());
    }

    #[test]
    fn rejects_out_of_bounds_metadata_and_resolver_symbols() {
        let mut file = fixture();
        let at = tag_offset(&file, DT_SCE_NEEDED_MODULE);
        quad(&mut file, at + 8, (1 << 48) | EOF as u64);
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        file[STRINGS + NAMES.len() - 1] = 1;
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        file[SYMBOLS + SYMBOL_SIZE as usize + 4] = 0x1a;
        assert!(ProsperoFixups::parse(&file).is_none());
        let mut file = fixture();
        word(&mut file, HASH + 8, 2);
        assert!(ProsperoFixups::parse(&file).is_none());
    }
}
