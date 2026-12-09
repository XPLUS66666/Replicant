//! Structure annotation of seeds: where the length, count, offset and RVA
//! fields are, where the record tables are, and which ranges hold metadata
//! rather than code. Tolerant readers: a seed that does not parse simply
//! gets fewer annotations.

use crate::mutate::{Field, Region, Seed, Table};

const MAX_FIELDS: usize = 6_000;

struct View<'a> {
    bytes: &'a [u8],
    big: bool,
}

impl View<'_> {
    fn u16(&self, at: usize) -> Option<u64> {
        let b = self.bytes.get(at..at + 2)?;
        Some(if self.big {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        } as u64)
    }
    fn u32(&self, at: usize) -> Option<u64> {
        let b: [u8; 4] = self.bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        } as u64)
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let b: [u8; 8] = self.bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }
}

struct Notes<'a> {
    seed: &'a mut Seed,
    big: bool,
}

impl Notes<'_> {
    fn field(&mut self, offset: usize, width: usize) {
        if self.seed.fields.len() < MAX_FIELDS
            && offset.saturating_add(width) <= self.seed.bytes.len()
        {
            self.seed.fields.push(Field {
                offset,
                width,
                big_endian: self.big,
            });
        }
    }
    fn words(&mut self, start: usize, len: usize, width: usize) {
        let mut at = start;
        while at + width <= start.saturating_add(len) {
            self.field(at, width);
            at += width;
        }
    }
    fn layout(&mut self, start: usize, widths: &[usize]) {
        let mut at = start;
        for &width in widths {
            self.field(at, width);
            at += width;
        }
    }
    fn cut(&mut self, at: usize) {
        if at <= self.seed.bytes.len() && self.seed.cuts.len() < 512 {
            self.seed.cuts.push(at);
        }
    }
    fn table(&mut self, offset: usize, entry: usize, count: usize) {
        if entry != 0 && count != 0 && offset < self.seed.bytes.len() {
            let fit = (self.seed.bytes.len() - offset) / entry;
            self.seed.tables.push(Table {
                offset,
                entry,
                count: count.min(fit),
            });
            self.cut(offset);
            self.cut(offset + entry);
        }
    }
    fn region(&mut self, offset: usize, len: usize, unit: usize) {
        let total = self.seed.bytes.len();
        if len != 0 && offset < total {
            self.seed.regions.push(Region {
                offset,
                len: len.min(total - offset),
                unit,
                big_endian: self.big,
            });
            self.cut(offset);
        }
    }
}

fn elf(seed: &mut Seed) -> Option<()> {
    let bytes = seed.bytes.clone();
    let wide = *bytes.get(4)? == 2;
    let big = *bytes.get(5)? == 2;
    let v = View { bytes: &bytes, big };
    let mut n = Notes { seed, big };
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx);
    if wide {
        n.layout(16, &[2, 2, 4, 8, 8, 8, 4, 2, 2, 2, 2, 2, 2]);
        phoff = v.u64(32)? as usize;
        shoff = v.u64(40)? as usize;
        phentsize = v.u16(54)? as usize;
        phnum = v.u16(56)? as usize;
        shentsize = v.u16(58)? as usize;
        shnum = v.u16(60)? as usize;
        shstrndx = v.u16(62)? as usize;
        n.cut(64);
    } else {
        n.layout(16, &[2, 2, 4, 4, 4, 4, 4, 2, 2, 2, 2, 2, 2]);
        phoff = v.u32(28)? as usize;
        shoff = v.u32(32)? as usize;
        phentsize = v.u16(42)? as usize;
        phnum = v.u16(44)? as usize;
        shentsize = v.u16(46)? as usize;
        shnum = v.u16(48)? as usize;
        shstrndx = v.u16(50)? as usize;
        n.cut(52);
    }
    let word = if wide { 8 } else { 4 };
    n.table(phoff, phentsize, phnum);
    for index in 0..phnum.min(64) {
        let at = phoff + index * phentsize;
        if wide {
            n.layout(at, &[4, 4, 8, 8, 8, 8, 8, 8]);
        } else {
            n.layout(at, &[4, 4, 4, 4, 4, 4, 4, 4]);
        }
        // PT_DYNAMIC, PT_NOTE, PT_GNU_EH_FRAME: metadata even without
        // section headers.
        let kind = v.u32(at)?;
        let (offset, size) = if wide {
            (v.u64(at + 8)? as usize, v.u64(at + 32)? as usize)
        } else {
            (v.u32(at + 4)? as usize, v.u32(at + 16)? as usize)
        };
        match kind {
            2 => n.region(offset, size, word),
            4 | 0x6474_e550 => n.region(offset, size, 4),
            _ => {}
        }
    }
    n.table(shoff, shentsize, shnum);
    let name_table = {
        let at = shoff + shstrndx * shentsize;
        if wide {
            v.u64(at + 24).unwrap_or(0) as usize
        } else {
            v.u32(at + 16).unwrap_or(0) as usize
        }
    };
    for index in 0..shnum.min(200) {
        let at = shoff + index * shentsize;
        if wide {
            n.layout(at, &[4, 4, 8, 8, 8, 8, 4, 4, 8, 8]);
        } else {
            n.layout(at, &[4, 4, 4, 4, 4, 4, 4, 4, 4, 4]);
        }
        let Some(kind) = v.u32(at + 4) else { continue };
        let (offset, size, entsize, flags) = if wide {
            (
                v.u64(at + 24).unwrap_or(0) as usize,
                v.u64(at + 32).unwrap_or(0) as usize,
                v.u64(at + 56).unwrap_or(0) as usize,
                v.u64(at + 8).unwrap_or(0),
            )
        } else {
            (
                v.u32(at + 16).unwrap_or(0) as usize,
                v.u32(at + 20).unwrap_or(0) as usize,
                v.u32(at + 36).unwrap_or(0) as usize,
                v.u32(at + 8).unwrap_or(0),
            )
        };
        let name_at = name_table + v.u32(at).unwrap_or(0) as usize;
        let name: Vec<u8> = bytes
            .get(name_at..)
            .unwrap_or(&[])
            .iter()
            .take(32)
            .take_while(|&&b| b != 0)
            .copied()
            .collect();
        let name = String::from_utf8_lossy(&name).into_owned();
        match kind {
            // SYMTAB, DYNSYM, RELA, REL, DYNAMIC, HASH, GNU_HASH, versions,
            // init/fini arrays, group, symtab_shndx.
            2 | 11 | 4 | 9 | 6 | 5 | 0x6fff_fff6 | 0x6fff_fffd | 0x6fff_fffe | 0x6fff_ffff | 14
            | 15 | 17 | 18 => {
                n.region(
                    offset,
                    size,
                    if kind == 5 || kind == 0x6fff_fff6 {
                        4
                    } else {
                        word
                    },
                );
                if entsize != 0 {
                    n.table(offset, entsize, size / entsize);
                }
            }
            // NOTE
            7 => n.region(offset, size, 4),
            // PROGBITS and friends: metadata by name; code is left to the
            // blind mutations.
            _ => {
                let executable = flags & 4 != 0;
                if kind == 8 {
                    continue;
                }
                if name.starts_with(".debug")
                    || name.starts_with(".zdebug")
                    || name.starts_with(".eh_frame")
                    || name == ".gcc_except_table"
                    || name == ".gopclntab"
                    || name == ".go.buildinfo"
                    || name == ".gnu_debuglink"
                    || name == ".gnu_debugdata"
                    || name == ".comment"
                    || name == ".ARM.exidx"
                    || name == ".ARM.extab"
                {
                    n.region(offset, size, 1);
                    // Unit headers: lengths, versions, abbreviation offsets.
                    n.words(offset, size.min(48), 4);
                } else if name.starts_with(".got")
                    || name.starts_with(".data.rel.ro")
                    || name == ".init_array"
                    || name == ".fini_array"
                    || name == ".ctors"
                    || name == ".dtors"
                    || name == ".opd"
                    || name == ".toc"
                {
                    n.region(offset, size, word);
                } else if name == ".plt" || name == ".plt.got" || name == ".plt.sec" {
                    n.region(offset, size, 1);
                } else if !executable && name == ".rodata" {
                    n.region(offset, size.min(4096), 4);
                }
            }
        }
    }
    Some(())
}

fn pe(seed: &mut Seed) -> Option<()> {
    let bytes = seed.bytes.clone();
    let v = View {
        bytes: &bytes,
        big: false,
    };
    let mut n = Notes { seed, big: false };
    n.field(0x3c, 4);
    let pe = v.u32(0x3c)? as usize;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    n.cut(pe);
    let coff = pe + 4;
    n.layout(coff, &[2, 2, 4, 4, 4, 2, 2]);
    let sections = v.u16(coff + 2)? as usize;
    let optional_size = v.u16(coff + 16)? as usize;
    let optional = coff + 20;
    n.cut(optional);
    let magic = v.u16(optional)?;
    let plus = magic == 0x20b;
    n.field(optional, 2);
    n.words(optional + 4, 24, 4);
    if plus {
        n.field(optional + 24, 8);
        n.words(optional + 32, 40, 4);
        n.words(optional + 72, 32, 8);
        n.words(optional + 104, 8, 4);
    } else {
        n.words(optional + 28, 68, 4);
    }
    let directories = optional + if plus { 112 } else { 96 };
    n.words(directories, 16 * 8, 4);
    n.table(directories, 8, 16);
    let table = optional + optional_size;
    n.table(table, 40, sections);
    n.cut(table + 40 * sections);
    let mut map = Vec::new();
    for index in 0..sections.min(96) {
        let at = table + index * 40;
        n.layout(at + 8, &[4, 4, 4, 4, 4, 4, 2, 2, 4]);
        let virtual_size = v.u32(at + 8)? as usize;
        let rva = v.u32(at + 12)? as usize;
        let raw_size = v.u32(at + 16)? as usize;
        let raw = v.u32(at + 20)? as usize;
        map.push((rva, virtual_size.max(raw_size), raw, raw_size));
        let name = &bytes[at..at + 8];
        if name.starts_with(b".pdata") || name.starts_with(b".xdata") || name.starts_with(b".reloc")
        {
            n.region(raw, raw_size, 4);
        } else if name.starts_with(b".rdata")
            || name.starts_with(b".idata")
            || name.starts_with(b".edata")
            || name.starts_with(b".rsrc")
            || name.starts_with(b".tls")
            || name.starts_with(b".didat")
            || name.starts_with(b".00cfg")
            || name.starts_with(b".gfids")
        {
            n.region(raw, raw_size.min(64 * 1024), 4);
        } else if name.starts_with(b".debug") || name.starts_with(b"/") {
            n.region(raw, raw_size, 1);
        }
    }
    let to_file = |rva: usize| {
        map.iter()
            .find(|(start, size, _, raw_size)| rva >= *start && rva - start < *size.min(raw_size))
            .map(|(start, _, raw, _)| raw + (rva - start))
    };
    for index in 0..16 {
        let rva = v.u32(directories + index * 8)? as usize;
        let size = v.u32(directories + index * 8 + 4)? as usize;
        if rva == 0 || size == 0 {
            continue;
        }
        // The certificate table's "RVA" is a file offset.
        let at = if index == 4 { Some(rva) } else { to_file(rva) };
        if let Some(at) = at {
            n.region(at, size.min(256 * 1024), 4);
            n.words(at, size.min(96), 4);
            // The CLR header leads to the metadata root.
            if index == 14 {
                let metadata = v.u32(at + 8)? as usize;
                let metadata_size = v.u32(at + 12)? as usize;
                if let Some(root) = to_file(metadata) {
                    n.region(root, metadata_size.min(64 * 1024), 1);
                    n.words(root, metadata_size.min(256), 4);
                }
            }
        }
    }
    Some(())
}

fn coff_object(seed: &mut Seed) -> Option<()> {
    let bytes = seed.bytes.clone();
    let v = View {
        bytes: &bytes,
        big: false,
    };
    let mut n = Notes { seed, big: false };
    n.layout(0, &[2, 2, 4, 4, 4, 2, 2]);
    let sections = v.u16(2)? as usize;
    let symbols = v.u32(8)? as usize;
    let count = v.u32(12)? as usize;
    let optional = v.u16(16)? as usize;
    let table = 20 + optional;
    n.table(table, 40, sections);
    for index in 0..sections.min(96) {
        let at = table + index * 40;
        n.layout(at + 8, &[4, 4, 4, 4, 4, 4, 2, 2, 4]);
        let relocations = v.u32(at + 24)? as usize;
        let relocation_count = v.u16(at + 32)? as usize;
        n.table(relocations, 10, relocation_count);
        n.region(relocations, relocation_count * 10, 2);
    }
    n.table(symbols, 18, count);
    n.region(symbols, count.saturating_mul(18), 2);
    n.field(symbols + count.saturating_mul(18), 4);
    Some(())
}

fn macho_thin(seed: &mut Seed, base: usize) -> Option<()> {
    let bytes = seed.bytes.clone();
    let magic = bytes.get(base..base + 4)?;
    let (big, wide) = match magic {
        [0xcf, 0xfa, 0xed, 0xfe] => (false, true),
        [0xce, 0xfa, 0xed, 0xfe] => (false, false),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, true),
        [0xfe, 0xed, 0xfa, 0xce] => (true, false),
        _ => return None,
    };
    let v = View { bytes: &bytes, big };
    let mut n = Notes { seed, big };
    n.words(base + 4, 24, 4);
    let ncmds = v.u32(base + 16)? as usize;
    let header = if wide { 32 } else { 28 };
    let mut at = base + header;
    n.cut(at);
    let blob = |n: &mut Notes, offset: u64, size: u64, unit: usize| {
        n.region(base + offset as usize, size as usize, unit);
    };
    for _ in 0..ncmds.min(512) {
        let cmd = v.u32(at)? & 0x7fff_ffff;
        let size = v.u32(at + 4)? as usize;
        if size < 8 {
            break;
        }
        n.cut(at);
        n.field(at, 4);
        n.field(at + 4, 4);
        match cmd {
            // LC_SEGMENT_64 / LC_SEGMENT
            0x19 | 0x1 => {
                let wide_segment = cmd == 0x19;
                let (fields, section, count_at): (&[usize], usize, usize) = if wide_segment {
                    (&[8, 8, 8, 8, 4, 4, 4, 4], 80, at + 64)
                } else {
                    (&[4, 4, 4, 4, 4, 4, 4, 4], 68, at + 48)
                };
                n.layout(at + 24, fields);
                let count = v.u32(count_at)? as usize;
                let table = at + if wide_segment { 72 } else { 56 };
                n.table(table, section, count);
                for index in 0..count.min(128) {
                    let s = table + index * section;
                    let name = bytes.get(s..s + 16)?;
                    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(16)];
                    let (offset, length) = if wide_segment {
                        n.layout(s + 32, &[8, 8, 4, 4, 4, 4, 4, 4, 4]);
                        (v.u32(s + 48)?, v.u64(s + 40)?)
                    } else {
                        n.layout(s + 32, &[4, 4, 4, 4, 4, 4, 4, 4, 4]);
                        (v.u32(s + 40)?, v.u32(s + 36)?)
                    };
                    let unit = match name {
                        b"__unwind_info" | b"__compact_unwind" => 4,
                        b"__eh_frame" | b"__gcc_except_tab" | b"__stubs" | b"__stub_helper"
                        | b"__auth_stubs" | b"__objc_stubs" | b"__objc_methlist" => 1,
                        b"__text" | b"__cstring" | b"__objc_methname" | b"__objc_classname"
                        | b"__objc_methtype" | b"__swift5_reflstr" | b"__ustring" => continue,
                        name if name.starts_with(b"__swift5") => 4,
                        name if name.starts_with(b"__debug") || name.starts_with(b"__apple") => 1,
                        name if name.starts_with(b"__objc")
                            || name.starts_with(b"__got")
                            || name.starts_with(b"__auth")
                            || name.starts_with(b"__la_")
                            || name.starts_with(b"__nl_")
                            || name.starts_with(b"__mod_")
                            || name.starts_with(b"__thread")
                            || name == b"__const"
                            || name == b"__data"
                            || name == b"__cfstring" =>
                        {
                            if wide {
                                8
                            } else {
                                4
                            }
                        }
                        _ => continue,
                    };
                    blob(&mut n, offset, length.min(256 * 1024), unit);
                    if unit == 8 {
                        // The same pointers, as the 32-bit halves a relative
                        // or chained encoding reads.
                        blob(&mut n, offset, length.min(64 * 1024), 4);
                    }
                }
            }
            // LC_SYMTAB
            0x2 => {
                n.words(at + 8, 16, 4);
                let nlist = if wide { 16 } else { 12 };
                let symoff = v.u32(at + 8)?;
                let nsyms = v.u32(at + 12)?;
                n.table(base + symoff as usize, nlist, nsyms as usize);
                blob(&mut n, symoff, nsyms * nlist as u64, 4);
            }
            // LC_DYSYMTAB
            0xb => {
                n.words(at + 8, 72, 4);
                let indirect = v.u32(at + 56)?;
                let count = v.u32(at + 60)?;
                blob(&mut n, indirect, count * 4, 4);
            }
            // LC_DYLD_INFO(_ONLY): rebase, bind, weak, lazy, export.
            0x22 => {
                n.words(at + 8, 40, 4);
                for pair in 0..5 {
                    let offset = v.u32(at + 8 + pair * 8)?;
                    let length = v.u32(at + 12 + pair * 8)?;
                    blob(&mut n, offset, length, 1);
                }
            }
            // linkedit_data_command: code signature, function starts, data
            // in code, chained fixups, exports trie, and the rest.
            0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x2e | 0x33 | 0x34 | 0x35 => {
                n.words(at + 8, 8, 4);
                let offset = v.u32(at + 8)?;
                let length = v.u32(at + 12)?;
                let unit = if cmd == 0x34 || cmd == 0x1d { 4 } else { 1 };
                blob(&mut n, offset, length.min(256 * 1024), unit);
                if cmd == 0x34 {
                    blob(&mut n, offset, length.min(256 * 1024), 2);
                    n.words(base + offset as usize, 28, 4);
                }
            }
            _ => n.words(at + 8, size.saturating_sub(8).min(96), 4),
        }
        at += size;
    }
    n.cut(at);
    Some(())
}

fn fat(seed: &mut Seed) -> Option<()> {
    let bytes = seed.bytes.clone();
    let v = View {
        bytes: &bytes,
        big: true,
    };
    let wide = bytes.get(..4)? == [0xca, 0xfe, 0xba, 0xbf];
    let count = v.u32(4)? as usize;
    if count > 64 {
        return None;
    }
    let entry = if wide { 32 } else { 20 };
    {
        let mut n = Notes { seed, big: true };
        n.field(4, 4);
        n.table(8, entry, count);
        for index in 0..count {
            let at = 8 + index * entry;
            if wide {
                n.layout(at, &[4, 4, 8, 8, 4, 4]);
            } else {
                n.layout(at, &[4, 4, 4, 4, 4]);
            }
        }
        n.cut(8 + count * entry);
    }
    for index in 0..count {
        let at = 8 + index * entry;
        let offset = if wide { v.u64(at + 8)? } else { v.u32(at + 8)? } as usize;
        let _ = macho_thin(seed, offset);
    }
    Some(())
}

/// ZIP records are found by signature, so nested and damaged archives are
/// annotated too.
fn zip(seed: &mut Seed) {
    let bytes = seed.bytes.clone();
    let mut n = Notes { seed, big: false };
    let mut at = 0;
    let mut found = 0;
    while at + 4 <= bytes.len() && found < 400 {
        if bytes[at] == b'P' && bytes[at + 1] == b'K' {
            match (bytes[at + 2], bytes[at + 3]) {
                (3, 4) => {
                    n.layout(at + 4, &[2, 2, 2, 2, 2, 4, 4, 4, 2, 2]);
                    n.cut(at);
                    n.cut(at + 30);
                    found += 1;
                }
                (1, 2) => {
                    n.layout(at + 4, &[2, 2, 2, 2, 2, 2, 4, 4, 4, 2, 2, 2, 2, 2, 4, 4]);
                    n.cut(at);
                    found += 1;
                }
                (5, 6) => {
                    n.layout(at + 4, &[2, 2, 2, 2, 4, 4, 2]);
                    n.cut(at);
                    found += 1;
                }
                (6, 6) => {
                    n.layout(at + 4, &[8, 2, 2, 4, 4, 8, 8, 8, 8]);
                    found += 1;
                }
                (6, 7) => {
                    n.layout(at + 4, &[4, 8, 4]);
                    found += 1;
                }
                _ => {}
            }
        }
        at += 1;
    }
}

/// MSF 7.00 (PDB): the superblock, the directory, and the blocks of the
/// first streams (PDB info, TPI, DBI, IPI and the next few).
fn pdb(seed: &mut Seed) -> Option<()> {
    let bytes = seed.bytes.clone();
    let v = View {
        bytes: &bytes,
        big: false,
    };
    let mut n = Notes { seed, big: false };
    n.words(32, 24, 4);
    let block = v.u32(32)? as usize;
    let directory_bytes = v.u32(44)? as usize;
    let map_block = v.u32(52)? as usize;
    if !(512..=65_536).contains(&block) {
        return None;
    }
    n.cut(56);
    let directory_blocks = directory_bytes.div_ceil(block);
    n.region(map_block * block, directory_blocks * 4, 4);
    let mut directory = Vec::new();
    for index in 0..directory_blocks.min(64) {
        let number = v.u32(map_block * block + index * 4)? as usize;
        n.region(number * block, block, 4);
        directory.extend_from_slice(bytes.get(number * block..number * block + block)?);
    }
    directory.truncate(directory_bytes);
    let d = View {
        bytes: &directory,
        big: false,
    };
    let streams = d.u32(0)? as usize;
    let mut cursor = 4 + streams * 4;
    for stream in 0..streams.min(48) {
        let size = d.u32(4 + stream * 4)? as usize;
        if size == 0xffff_ffff {
            continue;
        }
        for index in 0..size.div_ceil(block) {
            let number = d.u32(cursor)? as usize;
            cursor += 4;
            if stream <= 12 && index < 24 {
                n.region(number * block, block.min(size - index * block), 1);
                n.region(number * block, block.min(size - index * block), 4);
                n.region(number * block, block.min(size - index * block), 2);
                if index == 0 {
                    n.words(number * block, 64.min(size), 4);
                }
            }
        }
    }
    Some(())
}

/// Add structure annotations by sniffing the seed's magic.
pub fn annotate(seed: &mut Seed) {
    if seed.text {
        return;
    }
    let head: Vec<u8> = seed.bytes.iter().take(8).copied().collect();
    let len = seed.bytes.len();
    match head.as_slice() {
        [0x7f, b'E', b'L', b'F', ..] => {
            let _ = elf(seed);
        }
        [b'M', b'Z', ..] => {
            let _ = pe(seed);
        }
        [0xcf | 0xce, 0xfa, 0xed, 0xfe, ..] | [0xfe, 0xed, 0xfa, 0xcf | 0xce, ..] => {
            let _ = macho_thin(seed, 0);
        }
        [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..] => {
            let _ = fat(seed);
        }
        [b'P', b'K', ..] => zip(seed),
        [b'M', b'i', b'c', b'r', b'o', b's', b'o', b'f'] => {
            let _ = pdb(seed);
        }
        [0x64, 0x86, ..] | [0x64, 0xaa, ..] | [0x4c, 0x01, ..] => {
            let _ = coff_object(seed);
        }
        _ => {}
    }
    // Truncation at every power-of-two boundary up to the header page as
    // well: cheap, and it catches readers that assume a full header.
    for cut in [
        1, 2, 4, 8, 16, 20, 24, 28, 32, 52, 56, 64, 96, 128, 256, 512, 1024, 4096,
    ] {
        if cut < len && seed.cuts.len() < 600 {
            seed.cuts.push(cut);
        }
    }
    seed.cuts.sort_unstable();
    seed.cuts.dedup();
}
