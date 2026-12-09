//! Builds small 64-bit little-endian Mach-O images with loader fixups for
//! the fixup tests. Every byte is placed by hand from the layouts of
//! `<mach-o/loader.h>` and `<mach-o/fixup-chains.h>`; nothing here calls
//! zword.
//!
//! Layout (offsets from the image base, which is also the `__TEXT`
//! address; file offsets equal these offsets):
//!
//! | segment        | range           | sections                                  |
//! |----------------|-----------------|-------------------------------------------|
//! | `__TEXT`       | 0x0000..0x4000  | `__text` 0x1000..0x2000 (instructions), `__const` 0x2000..0x2100, optional `__chain_starts` 0x3000.. |
//! | `__DATA_CONST` | 0x4000..0xc000  | `__const` 0x4000..0xc000 (two 16 KiB pages) |
//! | `__LINKEDIT`   | 0xc000..        | fixup metadata                            |
#![allow(dead_code)]

pub const TEXT: u64 = 0x0000;
pub const CODE: u64 = 0x1000;
pub const TEXT_CONST: u64 = 0x2000;
pub const CHAIN_STARTS: u64 = 0x3000;
pub const DATA: u64 = 0x4000;
pub const DATA_SIZE: u64 = 0x8000;
pub const LINKEDIT: u64 = 0xc000;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// arm64e with the versioned pointer authentication ABI, version 0: the
/// subtype `file` reports as "arm64e (caps: PAC00)".
pub const ARM64E_PAC00: u32 = 0x8000_0002;
pub const LIBRARIES: [&str; 2] = [
    "/usr/lib/libA.dylib",
    "/System/Library/Frameworks/B.framework/B",
];

/// How the image declares its fixups.
pub enum Fixups {
    None,
    Chained(Vec<u8>),
    /// rebase, bind, weak bind, lazy bind opcode streams.
    DyldInfo([Vec<u8>; 4]),
    /// A `dyld_chained_starts_offsets` table in `__TEXT,__chain_starts`.
    Firmware(Vec<u8>),
}

/// A slot value written into the image: `(offset from base, bytes)`.
pub struct Slot {
    pub offset: u64,
    pub bytes: Vec<u8>,
}

pub fn slot64(offset: u64, raw: u64) -> Slot {
    Slot {
        offset,
        bytes: raw.to_le_bytes().to_vec(),
    }
}

pub fn slot32(offset: u64, raw: u32) -> Slot {
    Slot {
        offset,
        bytes: raw.to_le_bytes().to_vec(),
    }
}

fn put32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn name16(bytes: &mut Vec<u8>, name: &str) {
    let mut field = [0_u8; 16];
    field[..name.len()].copy_from_slice(name.as_bytes());
    bytes.extend_from_slice(&field);
}

struct Section {
    name: &'static str,
    offset: u64,
    size: u64,
    flags: u32,
}

#[allow(clippy::too_many_arguments)]
fn segment(
    commands: &mut Vec<u8>,
    name: &str,
    base: u64,
    offset: u64,
    size: u64,
    file_size: u64,
    protection: u32,
    sections: &[Section],
) {
    put32(commands, 0x19); // LC_SEGMENT_64
    put32(commands, 72 + 80 * sections.len() as u32);
    name16(commands, name);
    put64(commands, base + offset); // vmaddr
    put64(commands, size); // vmsize
    put64(commands, offset); // fileoff
    put64(commands, file_size); // filesize
    put32(commands, protection); // maxprot
    put32(commands, protection); // initprot
    put32(commands, sections.len() as u32);
    put32(commands, 0); // flags
    for section in sections {
        name16(commands, section.name);
        name16(commands, name);
        put64(commands, base + section.offset);
        put64(commands, section.size);
        put32(commands, section.offset as u32);
        put32(commands, 2); // align
        put32(commands, 0); // reloff
        put32(commands, 0); // nreloc
        put32(commands, section.flags);
        put32(commands, 0);
        put32(commands, 0);
        put32(commands, 0);
    }
}

/// A complete image. `slots` are written over the zeroed segments.
pub fn image(
    cpu_type: u32,
    cpu_subtype: u32,
    base: u64,
    fixups: Fixups,
    slots: &[Slot],
) -> Vec<u8> {
    let linkedit: Vec<u8> = match &fixups {
        Fixups::None | Fixups::Firmware(_) => vec![0; 16],
        Fixups::Chained(blob) => blob.clone(),
        Fixups::DyldInfo(streams) => streams.concat(),
    };
    let linkedit_size = (linkedit.len() as u64).next_multiple_of(8).max(8);
    let mut commands = Vec::new();
    let mut ncmds = 0;
    let mut text_sections = vec![
        Section {
            name: "__text",
            offset: CODE,
            size: 0x1000,
            flags: 0x8000_0400, // S_REGULAR, pure and some instructions
        },
        Section {
            name: "__const",
            offset: TEXT_CONST,
            size: 0x100,
            flags: 0,
        },
    ];
    if let Fixups::Firmware(table) = &fixups {
        text_sections.push(Section {
            name: "__chain_starts",
            offset: CHAIN_STARTS,
            size: table.len() as u64,
            flags: 0,
        });
    }
    segment(
        &mut commands,
        "__TEXT",
        base,
        TEXT,
        0x4000,
        0x4000,
        5,
        &text_sections,
    );
    ncmds += 1;
    segment(
        &mut commands,
        "__DATA_CONST",
        base,
        DATA,
        DATA_SIZE,
        DATA_SIZE,
        3,
        &[Section {
            name: "__const",
            offset: DATA,
            size: DATA_SIZE,
            flags: 0,
        }],
    );
    ncmds += 1;
    segment(
        &mut commands,
        "__LINKEDIT",
        base,
        LINKEDIT,
        linkedit_size.next_multiple_of(0x4000),
        linkedit_size,
        1,
        &[],
    );
    ncmds += 1;
    for library in LIBRARIES {
        let size = (24 + library.len() as u32 + 1).next_multiple_of(8);
        put32(&mut commands, 0xc); // LC_LOAD_DYLIB
        put32(&mut commands, size);
        put32(&mut commands, 24); // name offset
        put32(&mut commands, 2); // timestamp
        put32(&mut commands, 0x1_0000);
        put32(&mut commands, 0x1_0000);
        let start = commands.len();
        commands.extend_from_slice(library.as_bytes());
        commands.resize(start + size as usize - 24, 0);
        ncmds += 1;
    }
    match &fixups {
        Fixups::Chained(blob) => {
            put32(&mut commands, 0x8000_0034); // LC_DYLD_CHAINED_FIXUPS
            put32(&mut commands, 16);
            put32(&mut commands, LINKEDIT as u32);
            put32(&mut commands, blob.len() as u32);
            ncmds += 1;
        }
        Fixups::DyldInfo(streams) => {
            put32(&mut commands, 0x8000_0022); // LC_DYLD_INFO_ONLY
            put32(&mut commands, 48);
            let mut at = LINKEDIT as u32;
            for stream in streams {
                let size = stream.len() as u32;
                put32(&mut commands, if size == 0 { 0 } else { at });
                put32(&mut commands, size);
                at += size;
            }
            put32(&mut commands, 0); // export
            put32(&mut commands, 0);
            ncmds += 1;
        }
        _ => {}
    }
    let mut bytes = Vec::new();
    put32(&mut bytes, 0xfeed_facf);
    put32(&mut bytes, cpu_type);
    put32(&mut bytes, cpu_subtype);
    put32(&mut bytes, 6); // MH_DYLIB
    put32(&mut bytes, ncmds);
    put32(&mut bytes, commands.len() as u32);
    put32(&mut bytes, 0x0010_0085); // NOUNDEFS DYLDLINK TWOLEVEL NO_REEXPORTED_DYLIBS
    put32(&mut bytes, 0);
    bytes.extend_from_slice(&commands);
    assert!(bytes.len() < CODE as usize, "load commands overlap __text");
    bytes.resize((LINKEDIT + linkedit_size) as usize, 0);
    bytes[LINKEDIT as usize..LINKEDIT as usize + linkedit.len()].copy_from_slice(&linkedit);
    if let Fixups::Firmware(table) = &fixups {
        bytes[CHAIN_STARTS as usize..CHAIN_STARTS as usize + table.len()].copy_from_slice(table);
    }
    // `ret` over the code, so it decodes.
    for at in (CODE..CODE + 0x1000).step_by(4) {
        bytes[at as usize..at as usize + 4].copy_from_slice(&0xd65f_03c0_u32.to_le_bytes());
    }
    for slot in slots {
        let at = slot.offset as usize;
        bytes[at..at + slot.bytes.len()].copy_from_slice(&slot.bytes);
    }
    bytes
}

/// One `dyld_chained_starts_in_segment`.
pub struct SegmentStarts {
    pub page_size: u16,
    pub pointer_format: u16,
    /// From the image base.
    pub segment_offset: u64,
    pub max_valid_pointer: u32,
    pub page_count: u16,
    /// `page_start[]`, followed by any multi-start overflow entries.
    pub page_starts: Vec<u16>,
}

/// One import row in a given `imports_format`.
pub enum Import {
    /// lib_ordinal (8 bits), weak, name offset.
    Plain(u8, bool, u32),
    Addend(u8, bool, u32, i32),
    /// lib_ordinal (16 bits), weak, name offset, addend.
    Addend64(u16, bool, u32, u64),
}

/// A `LC_DYLD_CHAINED_FIXUPS` payload: the header, the starts for each of
/// the three segments (`None` = `seg_info_offset` 0), imports and names.
pub fn chained(
    segments: &[Option<SegmentStarts>],
    imports_format: u32,
    imports: &[Import],
    symbols_format: u32,
    symbols: &[u8],
) -> Vec<u8> {
    // starts_in_image right after the 28-byte header, at 32.
    let starts_offset = 32_u32;
    let mut starts = Vec::new();
    put32(&mut starts, segments.len() as u32);
    let mut records = Vec::new();
    let mut offsets = Vec::new();
    let table_size = 4 + 4 * segments.len();
    for segment in segments {
        let Some(segment) = segment else {
            offsets.push(0);
            continue;
        };
        let at = table_size + records.len();
        offsets.push(at as u32);
        let size = 22 + 2 * segment.page_starts.len() as u32;
        put32(&mut records, size);
        records.extend_from_slice(&segment.page_size.to_le_bytes());
        records.extend_from_slice(&segment.pointer_format.to_le_bytes());
        put64(&mut records, segment.segment_offset);
        put32(&mut records, segment.max_valid_pointer);
        records.extend_from_slice(&segment.page_count.to_le_bytes());
        for start in &segment.page_starts {
            records.extend_from_slice(&start.to_le_bytes());
        }
        while records.len() % 4 != 0 {
            records.push(0);
        }
    }
    for offset in offsets {
        put32(&mut starts, offset);
    }
    starts.extend_from_slice(&records);
    let mut blob = vec![0_u8; starts_offset as usize];
    blob.extend_from_slice(&starts);
    while blob.len() % 8 != 0 {
        blob.push(0);
    }
    let imports_offset = blob.len() as u32;
    for import in imports {
        match *import {
            Import::Plain(ordinal, weak, name) => put32(
                &mut blob,
                u32::from(ordinal) | u32::from(weak) << 8 | name << 9,
            ),
            Import::Addend(ordinal, weak, name, addend) => {
                put32(
                    &mut blob,
                    u32::from(ordinal) | u32::from(weak) << 8 | name << 9,
                );
                blob.extend_from_slice(&addend.to_le_bytes());
            }
            Import::Addend64(ordinal, weak, name, addend) => {
                put64(
                    &mut blob,
                    u64::from(ordinal) | u64::from(weak) << 16 | u64::from(name) << 32,
                );
                put64(&mut blob, addend);
            }
        }
    }
    let symbols_offset = blob.len() as u32;
    blob.extend_from_slice(symbols);
    let header = [
        0, // fixups_version
        starts_offset,
        imports_offset,
        symbols_offset,
        imports.len() as u32,
        imports_format,
        symbols_format,
    ];
    for (index, value) in header.iter().enumerate() {
        blob[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    blob
}
