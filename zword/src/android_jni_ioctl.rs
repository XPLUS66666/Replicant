//! Static proof for a narrow Android Bionic TIOCSWINSZ call shape. The matching
//! functions are straight-line and allocate an initialized eight-byte winsize.

use crate::android_jni::NativeCandidate;
use crate::decompile::SourceSpan;
use iced_x86::{Code, Decoder, DecoderOptions};
use object::elf;
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader};
use object::{LittleEndian, ReadRef};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

const TIOCSWINSZ: u64 = 0x5414;
const ELF_ROW_LIMIT: u16 = 4096;
const MAX_TABLE_BYTES: u64 = 4 * 1024 * 1024;
const ENDIAN: LittleEndian = LittleEndian;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidIoctlEvidence {
    pub call: SourceSpan,
    pub call_file_offset: u64,
    pub request_definition: SourceSpan,
    pub request_definition_file_offset: u64,
    pub request: u64,
    pub argument_pointer_definition: SourceSpan,
    pub argument_stores: [SourceSpan; 4],
    pub stack_offset_from_entry: i64,
    pub plt: SourceSpan,
    pub plt_file_offset: u64,
    pub got_address: u64,
    pub got_file_offset: u64,
    pub relocation_file_offset: u64,
    pub relocation_bytes: Vec<u8>,
    pub import_symbol_file_offset: u64,
    pub import_name: String,
    pub library: String,
    pub symbol_version: String,
    pub android_note_file_offset: u64,
    pub android_api: u32,
}

type Shdr = elf::SectionHeader64<LittleEndian>;
type Phdr = elf::ProgramHeader64<LittleEndian>;

struct Metadata<'a> {
    image: &'a [u8],
    sections: &'a [Shdr],
    segments: &'a [Phdr],
    section_names: &'a [u8],
}

struct Section<'a> {
    index: usize,
    header: &'a Shdr,
    bytes: &'a [u8],
}

struct NativeCall {
    request: SourceSpan,
    pointer: SourceSpan,
    stores: [SourceSpan; 4],
    stack_offset: i64,
    call: SourceSpan,
    target: u64,
}

struct ImportProof {
    got: u64,
    got_offset: u64,
    relocation_offset: u64,
    relocation: Vec<u8>,
    symbol_offset: u64,
}

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn exact_name(table: &[u8], offset: usize, name: &[u8]) -> bool {
    table
        .get(offset..)
        .and_then(|rest| rest.strip_prefix(name))
        .is_some_and(|suffix| suffix.first() == Some(&0))
}

fn span(va: u64, bytes: &[u8]) -> SourceSpan {
    let mut raw = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(raw, "{byte:02x}");
    }
    SourceSpan {
        address: va,
        size: bytes.len() as u32,
        bytes: raw,
    }
}

impl<'a> Metadata<'a> {
    fn new(image: &'a [u8], machine: elf::Machine) -> Option<Self> {
        if image.len() > 64 * 1024 * 1024 || !image.starts_with(b"\x7fELF\x02\x01") {
            return None;
        }
        let header = elf::FileHeader64::<LittleEndian>::parse(image).ok()?;
        if header.e_machine(ENDIAN) != machine
            || header.e_type(ENDIAN) != elf::ET_DYN
            || !(1..=ELF_ROW_LIMIT).contains(&header.e_shnum(ENDIAN))
            || !(1..=1024).contains(&header.e_phnum(ENDIAN))
        {
            return None;
        }
        let sections = header.section_headers(ENDIAN, image).ok()?;
        let segments = header.program_headers(ENDIAN, image).ok()?;
        let names_index = header.section_strings_index(ENDIAN, image).ok()?.0;
        let names = sections.get(names_index)?;
        if names.sh_type(ENDIAN) != elf::SHT_STRTAB || names.sh_size(ENDIAN) > 64 * 1024 {
            return None;
        }
        let section_names = image
            .read_bytes_at(names.sh_offset(ENDIAN), names.sh_size(ENDIAN))
            .ok()?;
        Some(Self {
            image,
            sections,
            segments,
            section_names,
        })
    }

    fn file_offset(&self, va: u64, size: u64, flags: elf::ProgramFlags) -> Option<u64> {
        let end = va.checked_add(size)?;
        let mut matched = self.segments.iter().filter(|segment| {
            segment.p_type(ENDIAN) == elf::PT_LOAD
                && va >= segment.p_vaddr(ENDIAN)
                && segment
                    .p_vaddr(ENDIAN)
                    .checked_add(segment.p_memsz(ENDIAN))
                    .is_some_and(|limit| end <= limit)
        });
        let segment = matched.next()?;
        if matched.next().is_some() || !segment.p_flags(ENDIAN).contains(flags) {
            return None;
        }
        let delta = va - segment.p_vaddr(ENDIAN);
        if delta.checked_add(size)? > segment.p_filesz(ENDIAN) {
            return None;
        }
        let offset = segment.p_offset(ENDIAN).checked_add(delta)?;
        self.image.read_bytes_at(offset, size).ok()?;
        Some(offset)
    }

    fn section(&self, name: &[u8], kind: elf::SectionType) -> Option<Section<'a>> {
        let mut hits = self.sections.iter().enumerate().filter(|(_, section)| {
            exact_name(self.section_names, section.sh_name(ENDIAN) as usize, name)
        });
        let (index, header) = hits.next()?;
        if hits.next().is_some()
            || header.sh_type(ENDIAN) != kind
            || !header.sh_flags(ENDIAN).contains(elf::SHF_ALLOC)
            || header.sh_flags(ENDIAN).contains(elf::SHF_COMPRESSED)
        {
            return None;
        }
        let size = header.sh_size(ENDIAN);
        let file = header.sh_offset(ENDIAN);
        let va = header.sh_addr(ENDIAN);
        if size == 0 || size > MAX_TABLE_BYTES || self.file_offset(va, size, elf::PF_R)? != file {
            return None;
        }
        Some(Section {
            index,
            header,
            bytes: self.image.read_bytes_at(file, size).ok()?,
        })
    }
}

impl Section<'_> {
    fn va(&self) -> u64 {
        self.header.sh_addr(ENDIAN)
    }

    fn offset(&self) -> u64 {
        self.header.sh_offset(ENDIAN)
    }

    fn is_linked_to(&self, other: &Self) -> bool {
        self.header.sh_link(ENDIAN) as usize == other.index
    }
}

fn x86_call(body: &[u8], entry: u64) -> Option<NativeCall> {
    // A single stack slot holds the four narrow fields. Multiplication
    // temporaries remain in argument registers even though they are stored.
    const PREFIX: &[u8] = &[
        0x50, // push rax
        0x89, 0xd7, // mov edi,edx
        0x48, 0x89, 0xe2, // mov rdx,rsp
        0x66, 0x89, 0x0a, // mov [rdx],cx
        0x66, 0x44, 0x89, 0x42, 0x02, // mov [rdx+2],r8w
        0x45, 0x0f, 0xaf, 0xc8, // imul r9d,r8d
        0x66, 0x44, 0x89, 0x4a, 0x04, // mov [rdx+4],r9w
        0x0f, 0xaf, 0x4c, 0x24, 0x10, // imul ecx,[rsp+16]
        0x66, 0x89, 0x4a, 0x06, // mov [rdx+6],cx
    ];
    let rest = body.strip_prefix(PREFIX)?;
    let [0xbe, request @ .., 0x31, 0xc0, 0xe8, _, _, _, _, 0x58, 0xc3] = rest else {
        return None;
    };
    if u32::from_le_bytes(request.try_into().ok()?) != TIOCSWINSZ as u32 {
        return None;
    }
    let call_offset = PREFIX.len() + 7;
    let pc = entry.checked_add(call_offset as u64)?;
    let instruction = Decoder::with_ip(
        64,
        body.get(call_offset..call_offset + 5)?,
        pc,
        DecoderOptions::NONE,
    )
    .decode();
    if instruction.code() != Code::Call_rel32_64 {
        return None;
    }
    let target = instruction.near_branch_target();
    let get =
        |offset: usize, size: usize| span(entry + offset as u64, &body[offset..offset + size]);
    Some(NativeCall {
        request: get(PREFIX.len(), 5),
        pointer: get(3, 3),
        stores: [get(6, 3), get(9, 5), get(18, 5), get(28, 4)],
        stack_offset: -8,
        call: get(call_offset, 5),
        target,
    })
}

fn arm64_call(body: &[u8], entry: u64) -> Option<NativeCall> {
    if body.len() != 64 {
        return None;
    }
    let words: [u32; 16] = core::array::from_fn(|i| le32(body, 4 * i).unwrap_or_default());
    if words[..4] != [0xd10083ff, 0xa9017bfd, 0x910043fd, 0x2a0203e0]
        || words[6] != 0x910023e2
        || words[7] != (0x5280_0001 | ((TIOCSWINSZ as u32) << 5))
        || words[13..] != [0xa9417bfd, 0x910083ff, 0xd65f03c0]
    {
        return None;
    }
    let mut products = [0; 2];
    for (i, (word, lhs, rhs)) in [(words[4], 5, 4), (words[5], 6, 3)].into_iter().enumerate() {
        let dest = word & 31;
        if word & 0xffe0fc00 != 0x1b007c00
            || ((word >> 5) & 31, (word >> 16) & 31) != (lhs, rhs)
            || !(8..=15).contains(&dest)
        {
            return None;
        }
        products[i] = dest;
    }
    if products[0] == products[1] {
        return None;
    }
    for (i, (word, reg)) in words[8..12]
        .iter()
        .zip([3, 4, products[0], products[1]])
        .enumerate()
    {
        let offset = (word >> 10) & 0xfff;
        if word & 0xffc003e0 != 0x790003e0 || word & 31 != reg || offset != 4 + i as u32 {
            return None;
        }
    }
    let pc = entry.checked_add(48)?;
    let word = words[12];
    if word & 0xfc000000 != 0x94000000 {
        return None;
    }
    let displacement = i64::from(((word << 6) as i32) >> 4);
    let target = pc.checked_add_signed(displacement)?;
    let get = |i: usize| span(entry + 4 * i as u64, &body[4 * i..4 * i + 4]);
    Some(NativeCall {
        request: get(7),
        pointer: get(6),
        stores: core::array::from_fn(|i| get(8 + i)),
        stack_offset: -24,
        call: get(12),
        target,
    })
}

fn plt_slot(plt: &[u8], target: u64, arm: bool) -> Option<(u64, Option<u32>)> {
    if arm {
        let page = le32(plt, 0)?;
        let load = le32(plt, 4)?;
        let add = le32(plt, 8)?;
        if page & 0x9f00001f != 0x90000010
            || load & 0xffc003ff != 0xf9400211
            || add & 0xffc003ff != 0x91000210
            || le32(plt, 12)? != 0xd61f0220
        {
            return None;
        }
        let offset = ((load >> 10) & 0xfff) * 8;
        if (add >> 10) & 0xfff != offset {
            return None;
        }
        let imm21 = ((page >> 5) & 0x7ffff) << 2 | ((page >> 29) & 3);
        let page_delta = i64::from(((imm21 << 11) as i32) >> 11) * 4096;
        let got = (target & !4095)
            .checked_add_signed(page_delta)?
            .checked_add(u64::from(offset))?;
        return Some((got, None));
    }
    if !plt.starts_with(b"\xff\x25") || plt.get(6) != Some(&0x68) || plt.get(11) != Some(&0xe9) {
        return None;
    }
    let got = target
        .checked_add(6)?
        .checked_add_signed(i64::from(le32(plt, 2)? as i32))?;
    Some((got, Some(le32(plt, 7)?)))
}

fn requested_version(
    strings: &[u8],
    requirements: &[u8],
    file_count: usize,
    version_index: u16,
) -> Option<()> {
    if !(1..=64).contains(&file_count) {
        return None;
    }
    let mut file = 0usize;
    let mut matches = 0;
    for i in 0..file_count {
        let count = usize::from(le16(requirements, file.checked_add(2)?)?);
        let name = le32(requirements, file.checked_add(4)?)? as usize;
        let aux = le32(requirements, file.checked_add(8)?)? as usize;
        let next_file = le32(requirements, file.checked_add(12)?)? as usize;
        if le16(requirements, file)? != 1
            || !(1..=64).contains(&count)
            || aux < 16
            || (i + 1 == file_count) != (next_file == 0)
            || (next_file != 0 && next_file < 16)
        {
            return None;
        }
        let mut at = file.checked_add(aux)?;
        let end = if next_file == 0 {
            requirements.len()
        } else {
            file.checked_add(next_file)?
        };
        for j in 0..count {
            let row = requirements.get(at..at.checked_add(16)?)?;
            if at.checked_add(16)? > end {
                return None;
            }
            if le16(row, 6)? == version_index {
                if le16(row, 4)? != 0
                    || !exact_name(strings, name, b"libc.so")
                    || !exact_name(strings, le32(row, 8)? as usize, b"LIBC")
                {
                    return None;
                }
                matches += 1;
            }
            let next = le32(row, 12)? as usize;
            if (j + 1 == count) != (next == 0) || (next != 0 && next < 16) {
                return None;
            }
            at = at.checked_add(next)?;
        }
        file = file.checked_add(next_file)?;
    }
    (matches == 1).then_some(())
}

fn dynamic_value(data: &[u8], tag: elf::DynamicTag) -> Option<u64> {
    let mut values = data
        .chunks_exact(16)
        .filter(|row| le64(row, 0) == Some(tag.0 as u64))
        .filter_map(|row| le64(row, 8));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn import_proof(
    elf: &Metadata<'_>,
    got: u64,
    lazy_index: Option<u32>,
    arm: bool,
) -> Option<ImportProof> {
    let got_section = elf.section(b".got.plt", elf::SHT_PROGBITS)?;
    let got_offset = elf.file_offset(got, 8, elf::PF_R | elf::PF_W)?;
    let got_delta = got.checked_sub(got_section.va())?;
    if got_delta.checked_add(8)? > got_section.header.sh_size(ENDIAN)
        || got_offset != got_section.offset().checked_add(got_delta)?
        || !got_section.header.sh_flags(ENDIAN).contains(elf::SHF_WRITE)
    {
        return None;
    }
    let dynamic = elf.section(b".dynamic", elf::SHT_DYNAMIC)?;
    let relocations = elf.section(b".rela.plt", elf::SHT_RELA)?;
    let symbols = elf.section(b".dynsym", elf::SHT_DYNSYM)?;
    let strings = elf.section(b".dynstr", elf::SHT_STRTAB)?;
    let versions = elf.section(b".gnu.version", elf::SHT_GNU_VERSYM)?;
    let requirements = elf.section(b".gnu.version_r", elf::SHT_GNU_VERNEED)?;
    if !relocations.is_linked_to(&symbols)
        || !symbols.is_linked_to(&strings)
        || !dynamic.is_linked_to(&strings)
        || !versions.is_linked_to(&symbols)
        || !requirements.is_linked_to(&strings)
        || relocations.header.sh_entsize(ENDIAN) != 24
        || symbols.header.sh_entsize(ENDIAN) != 24
        || !relocations.bytes.len().is_multiple_of(24)
        || !symbols.bytes.len().is_multiple_of(24)
        || versions.bytes.len() != symbols.bytes.len() / 24 * 2
        || !dynamic.bytes.len().is_multiple_of(16)
    {
        return None;
    }

    let mut dyn_load = elf
        .segments
        .iter()
        .filter(|entry| entry.p_type(ENDIAN) == elf::PT_DYNAMIC);
    let seg = dyn_load.next()?;
    if dyn_load.next().is_some()
        || (
            seg.p_vaddr(ENDIAN),
            seg.p_offset(ENDIAN),
            seg.p_filesz(ENDIAN),
        ) != (dynamic.va(), dynamic.offset(), dynamic.bytes.len() as u64)
    {
        return None;
    }
    let terminal = dynamic
        .bytes
        .chunks_exact(16)
        .position(|row| le64(row, 0) == Some(0))?;
    let tags = &dynamic.bytes[..terminal * 16];
    let required = [
        (elf::DT_JMPREL, relocations.va()),
        (elf::DT_PLTRELSZ, relocations.bytes.len() as u64),
        (elf::DT_PLTREL, elf::DT_RELA.0 as u64),
        (elf::DT_SYMTAB, symbols.va()),
        (elf::DT_SYMENT, 24),
        (elf::DT_STRTAB, strings.va()),
        (elf::DT_STRSZ, strings.bytes.len() as u64),
        (elf::DT_VERSYM, versions.va()),
        (elf::DT_VERNEED, requirements.va()),
    ];
    for (tag, value) in required {
        if dynamic_value(tags, tag) != Some(value) {
            return None;
        }
    }
    let needed = tags.chunks_exact(16).filter(|row| {
        le64(row, 0) == Some(elf::DT_NEEDED.0 as u64)
            && le64(row, 8)
                .and_then(|n| usize::try_from(n).ok())
                .is_some_and(|name| exact_name(strings.bytes, name, b"libc.so"))
    });
    if needed.count() != 1 {
        return None;
    }

    let mut matching = relocations
        .bytes
        .chunks_exact(24)
        .enumerate()
        .filter(|(_, row)| le64(row, 0) == Some(got));
    let (row_index, relocation) = matching.next()?;
    if matching.next().is_some()
        || lazy_index.is_some_and(|index| index as usize != row_index)
        || le64(relocation, 16)? != 0
    {
        return None;
    }
    let info = le64(relocation, 8)?;
    let kind = if arm {
        elf::R_AARCH64_JUMP_SLOT.0
    } else {
        elf::R_X86_64_JUMP_SLOT.0
    };
    if info as u32 != kind {
        return None;
    }
    let symbol_index = (info >> 32) as usize;
    let index_offset = symbol_index.checked_mul(24)?;
    let symbol = symbols
        .bytes
        .get(index_offset..index_offset.checked_add(24)?)?;
    let str_index = le32(symbol, 0)? as usize;
    if !exact_name(strings.bytes, str_index, b"ioctl")
        || symbol[4] != (elf::STB_GLOBAL.0 << 4 | elf::STT_FUNC.0)
        || symbol[5] != 0
        || le16(symbol, 6)? != 0
        || le64(symbol, 8)? != 0
        || le64(symbol, 16)? != 0
    {
        return None;
    }
    let version = le16(versions.bytes, symbol_index.checked_mul(2)?)?;
    if !(2..0x8000).contains(&version) {
        return None;
    }
    let count = usize::try_from(dynamic_value(tags, elf::DT_VERNEEDNUM)?).ok()?;
    requested_version(strings.bytes, requirements.bytes, count, version)?;
    Some(ImportProof {
        got,
        got_offset,
        relocation_offset: relocations.offset().checked_add(row_index as u64 * 24)?,
        relocation: relocation.to_vec(),
        symbol_offset: symbols.offset().checked_add(index_offset as u64)?,
    })
}

/// Establish the selected static request-specific argument evidence. Mapped
/// Android metadata and original libc import identity remain explicit.
pub fn prove(elf: &[u8], candidate: &NativeCandidate) -> Option<AndroidIoctlEvidence> {
    let (arm, machine) = match candidate.abi.as_str() {
        "arm64-v8a" => (true, elf::EM_AARCH64),
        "x86_64" => (false, elf::EM_X86_64),
        _ => return None,
    };
    let entry = u64::from_str_radix(candidate.address.strip_prefix("0x")?, 16).ok()?;
    if candidate.size != if arm { 64 } else { 46 }
        || (arm && !entry.is_multiple_of(4))
        || candidate.entry_bytes.is_empty()
        || candidate.entry_bytes.len() > 16
    {
        return None;
    }
    let file = Metadata::new(elf, machine)?;
    let offset = file.file_offset(entry, candidate.size, elf::PF_R | elf::PF_X)?;
    if offset != candidate.code_file_offset {
        return None;
    }
    let body = elf.read_bytes_at(offset, candidate.size).ok()?;
    if !body.starts_with(&candidate.entry_bytes) {
        return None;
    }
    let native = if arm {
        arm64_call(body, entry)?
    } else {
        x86_call(body, entry)?
    };
    let notes = file.section(b".note.android.ident", elf::SHT_NOTE)?;
    let [
        8,
        0,
        0,
        0,
        132,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        b'A',
        b'n',
        b'd',
        b'r',
        b'o',
        b'i',
        b'd',
        0,
        ..,
    ] = notes.bytes
    else {
        return None;
    };
    let sdk = le32(notes.bytes, 20)?;
    if notes.bytes.len() != 152 || sdk < 21 {
        return None;
    }
    let plt = file.section(b".plt", elf::SHT_PROGBITS)?;
    if !plt.header.sh_flags(ENDIAN).contains(elf::SHF_EXECINSTR) {
        return None;
    }
    let delta = native.target.checked_sub(plt.va())?;
    let at = usize::try_from(delta).ok()?;
    let plt_body = plt.bytes.get(at..at.checked_add(16)?)?;
    let plt_file = file.file_offset(native.target, 16, elf::PF_R | elf::PF_X)?;
    if plt_file != plt.offset().checked_add(delta)? {
        return None;
    }
    let (slot, lazy_index) = plt_slot(plt_body, native.target, arm)?;
    let link = import_proof(&file, slot, lazy_index, arm)?;
    Some(AndroidIoctlEvidence {
        call_file_offset: offset.checked_add(native.call.address.checked_sub(entry)?)?,
        call: native.call,
        request_definition_file_offset: offset
            .checked_add(native.request.address.checked_sub(entry)?)?,
        request_definition: native.request,
        request: TIOCSWINSZ,
        argument_pointer_definition: native.pointer,
        argument_stores: native.stores,
        stack_offset_from_entry: native.stack_offset,
        plt: span(native.target, plt_body),
        plt_file_offset: plt_file,
        got_address: link.got,
        got_file_offset: link.got_offset,
        relocation_file_offset: link.relocation_offset,
        relocation_bytes: link.relocation,
        import_symbol_file_offset: link.symbol_offset,
        import_name: "ioctl".into(),
        library: "libc.so".into(),
        symbol_version: "LIBC".into(),
        android_note_file_offset: notes.offset(),
        android_api: sdk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocated_x86_stack_pattern_requires_request_and_pointer() {
        let mut bytes = [
            0x50, 0x89, 0xd7, 0x48, 0x89, 0xe2, 0x66, 0x89, 0x0a, 0x66, 0x44, 0x89, 0x42, 0x02,
            0x45, 0x0f, 0xaf, 0xc8, 0x66, 0x44, 0x89, 0x4a, 0x04, 0x0f, 0xaf, 0x4c, 0x24, 0x10,
            0x66, 0x89, 0x4a, 0x06, 0xbe, 0x14, 0x54, 0, 0, 0x31, 0xc0, 0xe8, 0x0b, 0, 0, 0, 0x58,
            0xc3,
        ];
        let proof = x86_call(&bytes, 0x4000).unwrap();
        assert_eq!(proof.target, 0x4037);
        assert_eq!(proof.request.address, 0x4020);
        assert_eq!(proof.stack_offset, -8);
        bytes[33] = 0x13;
        assert!(x86_call(&bytes, 0x4000).is_none());
        bytes[33] = 0x14;
        bytes[5] = 0xc2;
        assert!(x86_call(&bytes, 0x4000).is_none());
    }

    #[test]
    fn relocated_arm_stack_pattern_checks_distinct_product_temporaries() {
        let words: [u32; 16] = [
            0xd10083ff, 0xa9017bfd, 0x910043fd, 0x2a0203e0, 0x1b047caa, 0x1b037ccb, 0x910023e2,
            0x528a8281, 0x790013e3, 0x790017e4, 0x79001bea, 0x79001feb, 0x94000010, 0xa9417bfd,
            0x910083ff, 0xd65f03c0,
        ];
        let mut bytes: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let proof = arm64_call(&bytes, 0x4000).unwrap();
        assert_eq!(proof.target, 0x4070);
        assert_eq!(proof.request.address, 0x401c);
        assert_eq!(proof.stack_offset, -24);
        bytes[20] = 0xca;
        assert!(arm64_call(&bytes, 0x4000).is_none());
    }
}
