//! COFF object files (`.obj` from MSVC and Clang, `.o` from MinGW GCC) laid
//! out as a linked PE32+ image.
//!
//! Like [`crate::elf_rel`], the object's sections get synthetic addresses
//! and its relocations are applied (IMAGE_REL_AMD64_* and IMAGE_REL_ARM64_*
//! types, with the addend stored at the site as the PE/COFF specification
//! defines), and the result is written as a PE32+ DLL with no entry point:
//!
//! - sections are merged by kind into `.text`, `.rdata`, `.pdata`, `.data`
//!   and `.bss`, each object section at its declared alignment; the order
//!   of the object's section table is kept;
//! - every function symbol of a code section is listed in a synthesized
//!   export directory, so its name reaches the PE name readers;
//! - each undefined symbol gets an import address table slot (one import
//!   descriptor, library `object-externals`) and a stub that jumps through
//!   it (`.stubs`); `__imp_X` references resolve to the slot of `X`, and
//!   `__ImageBase` to the image base;
//! - `.pdata` keeps the runtime function table, sorted by begin address, as
//!   the exception directory;
//! - a trailer records the layout report ([`crate::elf_rel::LayoutReport`]).
//!
//! Section bytes and relocation records are read from the object; addresses,
//! the export, import and stub bytes, and linked values at relocation sites
//! are produced here. Unsupported relocations are left unapplied and counted.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};

use crate::elf_rel::{
    ExternSymbol, LAYOUT_VERSION, LaidOutSection, LayoutReport, MAX_OBJECT_BYTES, ObjectLayout,
    append_trailer,
};

pub const IMAGE_BASE: u64 = 0x1000_0000;
const SECTION_ALIGNMENT: u64 = 0x1000;
const FILE_ALIGNMENT: u64 = 0x200;
const MAX_SECTIONS: usize = 1 << 20;
const MAX_SYMBOLS: usize = 4 << 20;
const MAX_RELOCATIONS: usize = 32 << 20;
const MAX_EXAMPLES: usize = 16;
const MACHINE_AMD64: u16 = 0x8664;
const MACHINE_ARM64: u16 = 0xaa64;
const BIGOBJ_CLASS: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];
pub const EXTERNALS_LIBRARY: &str = "object-externals";

const SCN_CNT_CODE: u32 = 0x20;
const SCN_CNT_UNINITIALIZED: u32 = 0x80;
const SCN_LNK_INFO: u32 = 0x200;
const SCN_LNK_REMOVE: u32 = 0x800;
const SCN_NRELOC_OVFL: u32 = 0x0100_0000;
const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// What a COFF header is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoffKind {
    /// An ordinary or `/bigobj` object of this machine.
    Object { machine: u16, big: bool },
    /// A short import object of an import library (`IMPORT_OBJECT_HEADER`).
    Import { machine: u16 },
}

pub fn machine_name(machine: u16) -> String {
    match machine {
        MACHINE_AMD64 => "x86_64".to_owned(),
        MACHINE_ARM64 => "aarch64".to_owned(),
        0x14c => "i386".to_owned(),
        0x1c0 | 0x1c2 | 0x1c4 => "arm".to_owned(),
        0xa641 => "arm64ec".to_owned(),
        0xa64e => "arm64x".to_owned(),
        other => format!("machine_{other:#x}"),
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

const KNOWN_MACHINES: [u16; 7] = [
    MACHINE_AMD64,
    MACHINE_ARM64,
    0x14c,
    0x1c0,
    0x1c4,
    0xa641,
    0xa64e,
];

/// Recognize a COFF object or import object from its first bytes (at least
/// 56) and its length. Plausibility checks keep other data out: a known
/// machine, no optional header, and section and symbol tables inside the
/// file.
pub fn probe(head: &[u8], length: u64) -> Option<CoffKind> {
    let machine = read_u16(head, 0)?;
    if machine == 0 && read_u16(head, 2)? == 0xffff {
        let version = read_u16(head, 4)?;
        let machine = read_u16(head, 6)?;
        if !KNOWN_MACHINES.contains(&machine) {
            return None;
        }
        if version == 0 {
            // IMPORT_OBJECT_HEADER: SizeOfData at 12.
            let size = u64::from(read_u32(head, 12)?);
            return (20 + size == length).then_some(CoffKind::Import { machine });
        }
        if version >= 2 && head.get(12..28)? == BIGOBJ_CLASS {
            let sections = u64::from(read_u32(head, 44)?);
            let symbols_at = u64::from(read_u32(head, 48)?);
            let symbols = u64::from(read_u32(head, 52)?);
            let ok = 56 + sections * 40 <= length
                && (symbols_at == 0 || symbols_at + symbols * 20 <= length);
            return ok.then_some(CoffKind::Object { machine, big: true });
        }
        return None;
    }
    if !KNOWN_MACHINES.contains(&machine) {
        return None;
    }
    let sections = u64::from(read_u16(head, 2)?);
    let symbols_at = u64::from(read_u32(head, 8)?);
    let symbols = u64::from(read_u32(head, 12)?);
    let optional = read_u16(head, 16)?;
    let characteristics = read_u16(head, 18)?;
    // IMAGE_FILE_EXECUTABLE_IMAGE and IMAGE_FILE_DLL are image flags.
    if optional != 0 || characteristics & 0x2002 != 0 || sections == 0 {
        return None;
    }
    if 20 + sections * 40 > length || (symbols_at != 0 && symbols_at + symbols * 18 > length) {
        return None;
    }
    if symbols_at == 0 && symbols != 0 {
        return None;
    }
    // The first section header's raw data must lie inside the file.
    let raw_size = u64::from(read_u32(head, 20 + 16).unwrap_or(0));
    let raw_at = u64::from(read_u32(head, 20 + 20).unwrap_or(0));
    if head.len() >= 60 && raw_size != 0 && raw_at + raw_size > length {
        return None;
    }
    Some(CoffKind::Object {
        machine,
        big: false,
    })
}

/// Why a COFF object is not laid out, or `None` for one that is.
pub fn unsupported_reason(kind: CoffKind) -> Option<String> {
    match kind {
        CoffKind::Object { machine, .. } if matches!(machine, MACHINE_AMD64 | MACHINE_ARM64) => {
            None
        }
        CoffKind::Object { machine, .. } => Some(format!(
            "COFF object for {}: zword lays out and relocates AMD64 and ARM64 COFF objects only, \
             so this object's sections have no addresses and its code is not analyzed",
            machine_name(machine)
        )),
        CoffKind::Import { machine } => Some(format!(
            "short import object ({}) of an import library: it holds no code, only the name of \
             one function a DLL exports. Inspect the import library with inspect_artifact to \
             list its imports",
            machine_name(machine)
        )),
    }
}

struct Section {
    name: String,
    virtual_size: u32,
    raw_size: u32,
    raw_at: u32,
    relocations_at: u32,
    relocation_count: u32,
    characteristics: u32,
}

impl Section {
    fn align(&self) -> u64 {
        match (self.characteristics >> 20) & 0xf {
            0 => 16,
            n => 1 << (n - 1),
        }
    }
    fn size(&self) -> u64 {
        if self.characteristics & SCN_CNT_UNINITIALIZED != 0 {
            u64::from(self.raw_size.max(self.virtual_size))
        } else {
            u64::from(self.raw_size)
        }
    }
    fn uninitialized(&self) -> bool {
        self.characteristics & SCN_CNT_UNINITIALIZED != 0
    }
    /// Holds code: a code or execute flag on a section that has bytes. An
    /// uninitialized section holds none, so it is never code, its symbols
    /// are not function names and it goes to `.bss`.
    fn executable(&self) -> bool {
        !self.uninitialized() && self.characteristics & (SCN_CNT_CODE | SCN_MEM_EXECUTE) != 0
    }
}

struct Symbol {
    name: String,
    value: u32,
    section: i32,
    kind: u16,
    class: u8,
    /// For a weak external: the index of its default symbol.
    weak_default: Option<u32>,
}

/// The merged output sections, in address order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Group {
    Text,
    Stubs,
    Rdata,
    Pdata,
    Edata,
    Idata,
    Data,
    Bss,
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Self::Text => ".text",
            Self::Stubs => ".stubs",
            Self::Rdata => ".rdata",
            Self::Pdata => ".pdata",
            Self::Edata => ".edata",
            Self::Idata => ".idata",
            Self::Data => ".data",
            Self::Bss => ".bss",
        }
    }
    fn characteristics(self) -> u32 {
        const READ: u32 = 0x4000_0000;
        const INIT: u32 = 0x40;
        match self {
            Self::Text | Self::Stubs => SCN_CNT_CODE | SCN_MEM_EXECUTE | READ,
            Self::Rdata | Self::Pdata | Self::Edata | Self::Idata => INIT | READ,
            Self::Data => INIT | READ | SCN_MEM_WRITE,
            Self::Bss => SCN_CNT_UNINITIALIZED | READ | SCN_MEM_WRITE,
        }
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    let align = align.clamp(1, 0x2000);
    value.div_ceil(align) * align
}

/// Lay out an AMD64 or ARM64 COFF object as a PE32+ image.
///
/// A branch whose relocation cannot be applied is pointed at a synthesized
/// trap function ([`crate::elf_rel::UNRESOLVED_MARKER`]) instead of keeping
/// a stored displacement that reads as a branch to a real address. The
/// marker is placed only when such a branch exists: the layout is made once
/// without it and, when one is found, again with it.
pub fn layout(bytes: &[u8], source_sha256: &str) -> Result<ObjectLayout> {
    let (layout, unresolved) = layout_with(bytes, source_sha256, false)?;
    if !unresolved {
        return Ok(layout);
    }
    Ok(layout_with(bytes, source_sha256, true)?.0)
}

fn layout_with(
    bytes: &[u8],
    source_sha256: &str,
    reserve_marker: bool,
) -> Result<(ObjectLayout, bool)> {
    ensure!(
        bytes.len() as u64 <= MAX_OBJECT_BYTES,
        "object exceeds the {} MiB layout limit",
        MAX_OBJECT_BYTES >> 20
    );
    let kind = probe(bytes, bytes.len() as u64).context("not a COFF object")?;
    if let Some(reason) = unsupported_reason(kind) {
        anyhow::bail!(reason);
    }
    let CoffKind::Object { machine, big } = kind else {
        unreachable!("import objects are refused above");
    };
    let x86 = machine == MACHINE_AMD64;
    let (section_count, symbols_at, symbol_count, sections_at, symbol_size) = if big {
        (
            read_u32(bytes, 44).context("header")? as usize,
            read_u32(bytes, 48).context("header")? as usize,
            read_u32(bytes, 52).context("header")? as usize,
            56usize,
            20usize,
        )
    } else {
        (
            usize::from(read_u16(bytes, 2).context("header")?),
            read_u32(bytes, 8).context("header")? as usize,
            read_u32(bytes, 12).context("header")? as usize,
            20usize,
            18usize,
        )
    };
    ensure!(section_count <= MAX_SECTIONS, "too many sections");
    ensure!(symbol_count <= MAX_SYMBOLS, "too many symbols");
    let strings_at = symbols_at
        .checked_add(symbol_count * symbol_size)
        .context("symbol table overflow")?;
    let strings: &[u8] = if symbols_at != 0 && strings_at + 4 <= bytes.len() {
        let size = read_u32(bytes, strings_at).unwrap_or(0) as usize;
        bytes
            .get(strings_at..strings_at.saturating_add(size).min(bytes.len()))
            .unwrap_or_default()
    } else {
        &[]
    };
    let long_name = |offset: usize| -> String {
        let Some(rest) = strings.get(offset..) else {
            return String::new();
        };
        let rest = &rest[..rest.len().min(4096)];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(&rest[..end]).into_owned()
    };
    let short_name = |raw: &[u8]| -> String {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    };

    // Section and symbol names are copied; every row may name the same
    // 4 KiB string (see `elf_rel::name_budget`).
    let name_budget = crate::elf_rel::name_budget(bytes.len());
    let mut name_bytes = 0u64;
    let too_many_names = || {
        format!(
            "section and symbol names add up to more than {name_budget} bytes (twice the \
             object plus 16 MiB): rows share long names, so the object is not laid out"
        )
    };
    // The table must be in the file before a vector is sized by its count.
    ensure!(
        section_count
            .checked_mul(40)
            .and_then(|size| size.checked_add(sections_at))
            .is_some_and(|end| end <= bytes.len()),
        "section table of {section_count} rows lies past the end"
    );
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = sections_at + index * 40;
        let raw = bytes
            .get(at..at + 40)
            .with_context(|| format!("section header {index} lies past the end"))?;
        let name_raw = &raw[..8];
        let name = if name_raw[0] == b'/' {
            let digits = short_name(&name_raw[1..]);
            digits
                .parse::<usize>()
                .map(long_name)
                .unwrap_or_else(|_| short_name(name_raw))
        } else {
            short_name(name_raw)
        };
        name_bytes += name.len() as u64;
        ensure!(name_bytes <= name_budget, too_many_names());
        let mut section = Section {
            name,
            virtual_size: read_u32(raw, 8).unwrap_or(0),
            raw_size: read_u32(raw, 16).unwrap_or(0),
            raw_at: read_u32(raw, 20).unwrap_or(0),
            relocations_at: read_u32(raw, 24).unwrap_or(0),
            relocation_count: u32::from(read_u16(raw, 32).unwrap_or(0)),
            characteristics: read_u32(raw, 36).unwrap_or(0),
        };
        if !section.uninitialized() && section.raw_size != 0 {
            let end = u64::from(section.raw_at) + u64::from(section.raw_size);
            ensure!(
                end <= bytes.len() as u64,
                "section {} extends past the object",
                section.name
            );
        }
        if section.characteristics & SCN_NRELOC_OVFL != 0 && section.relocation_count == 0xffff {
            // The real count is in the first relocation's VirtualAddress
            // and includes that placeholder row.
            section.relocation_count = read_u32(bytes, section.relocations_at as usize)
                .context("relocation count overflow row")?;
        }
        sections.push(section);
    }

    // The symbol rows must be in the file before a vector is sized by their
    // declared count.
    ensure!(
        symbol_count == 0 || strings_at <= bytes.len(),
        "symbol table of {symbol_count} rows lies past the end"
    );
    let budget = crate::elf_rel::layout_budget(bytes.len());
    let mut symbols: Vec<Option<Symbol>> = Vec::with_capacity(symbol_count);
    let mut index = 0usize;
    while index < symbol_count {
        let at = symbols_at + index * symbol_size;
        let raw = bytes
            .get(at..at + symbol_size)
            .with_context(|| format!("symbol {index} lies past the end"))?;
        let name = if raw[..4] == [0, 0, 0, 0] {
            long_name(read_u32(raw, 4).unwrap_or(0) as usize)
        } else {
            short_name(&raw[..8])
        };
        name_bytes += name.len() as u64;
        ensure!(name_bytes <= name_budget, too_many_names());
        let value = read_u32(raw, 8).unwrap_or(0);
        let (section, kind, class, aux) = if big {
            (
                read_u32(raw, 12).unwrap_or(0) as i32,
                read_u16(raw, 16).unwrap_or(0),
                raw[18],
                raw[19],
            )
        } else {
            (
                i32::from(read_u16(raw, 12).unwrap_or(0) as i16),
                read_u16(raw, 14).unwrap_or(0),
                raw[16],
                raw[17],
            )
        };
        let weak_default = (class == 105 && aux != 0)
            .then(|| read_u32(bytes, at + symbol_size))
            .flatten();
        symbols.push(Some(Symbol {
            name,
            value,
            section,
            kind,
            class,
            weak_default,
        }));
        for _ in 0..aux {
            symbols.push(None);
        }
        index += 1 + usize::from(aux);
    }
    symbols.truncate(symbol_count);

    let mut report = LayoutReport {
        format: "coff_object".to_owned(),
        architecture: machine_name(machine),
        layout_version: LAYOUT_VERSION,
        source_sha256: source_sha256.to_owned(),
        ..LayoutReport::default()
    };

    // Which object sections are laid out, and in which output section.
    let group_of = |section: &Section| -> Option<Group> {
        let c = section.characteristics;
        if c & (SCN_LNK_REMOVE | SCN_LNK_INFO) != 0
            || section.name.starts_with(".debug")
            || (c & SCN_MEM_DISCARDABLE != 0 && !section.executable())
            || section.size() == 0
        {
            return None;
        }
        // Uninitialized first, whatever else the flags say: such a section
        // has a declared size and no bytes, and only `.bss` is laid out as
        // address space without contents. Tested after the code flag, a
        // 60-byte object declaring 3.5 GiB of uninitialized code had that
        // many filler bytes written into `.text`.
        Some(if section.uninitialized() {
            Group::Bss
        } else if section.executable() {
            Group::Text
        } else if section.name == ".pdata" || section.name.starts_with(".pdata$") {
            Group::Pdata
        } else if c & SCN_MEM_WRITE != 0 {
            Group::Data
        } else {
            Group::Rdata
        })
    };
    // (group, offset within the group) of each laid-out object section.
    let mut placed: HashMap<usize, (Group, u64)> = HashMap::new();
    let mut group_sizes: BTreeMap<Group, u64> = BTreeMap::new();
    for (index, section) in sections.iter().enumerate() {
        let Some(group) = group_of(section) else {
            continue;
        };
        let size = group_sizes.entry(group).or_insert(0);
        let start = align_up(*size, section.align());
        placed.insert(index, (group, start));
        *size = start + section.size();
    }

    // Common symbols get space at the end of .bss.
    let mut common: HashMap<usize, u64> = HashMap::new();
    for (index, symbol) in symbols.iter().enumerate() {
        let Some(symbol) = symbol else { continue };
        if symbol.section == 0 && symbol.value != 0 && symbol.class == 2 {
            let size = group_sizes.entry(Group::Bss).or_insert(0);
            let start = align_up(*size, 16);
            common.insert(index, start);
            *size = start + u64::from(symbol.value);
        }
    }

    // Undefined symbols: an import slot each; `__imp_X` names the slot of X.
    let undefined =
        |symbol: &Symbol| symbol.section == 0 && symbol.value == 0 && symbol.name != "__ImageBase";
    let resolved_weak = |index: usize| -> usize {
        match symbols.get(index).and_then(Option::as_ref) {
            Some(symbol) if symbol.class == 105 => symbol
                .weak_default
                .map(|target| target as usize)
                .filter(|&target| {
                    symbols
                        .get(target)
                        .and_then(Option::as_ref)
                        .is_some_and(|target| target.section > 0)
                })
                .unwrap_or(index),
            _ => index,
        }
    };
    let mut extern_names: Vec<String> = Vec::new();
    let mut extern_ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut referenced: Vec<bool> = vec![false; symbols.len()];
    // Symbols a branch names: AMD64 REL32 at the rel32 of a call or jmp,
    // ARM64 BRANCH26.
    let mut branched: Vec<bool> = vec![false; symbols.len()];
    let relocation_rows = |section: &Section| -> Result<(usize, usize)> {
        let overflow =
            section.characteristics & SCN_NRELOC_OVFL != 0 && section.relocation_count > 0xffff;
        let skip = usize::from(overflow);
        let count = (section.relocation_count as usize).saturating_sub(skip);
        let start = section.relocations_at as usize + skip * 10;
        ensure!(
            start
                .checked_add(count * 10)
                .is_some_and(|end| end <= bytes.len()),
            "relocations of section {} lie past the end",
            section.name
        );
        Ok((start, count))
    };
    let mut total = 0usize;
    for (index, section) in sections.iter().enumerate() {
        if section.relocation_count == 0 {
            continue;
        }
        let (start, count) = relocation_rows(section)?;
        if !placed.contains_key(&index) {
            report.relocations_skipped += count as u64;
            continue;
        }
        total += count;
        ensure!(total <= MAX_RELOCATIONS, "too many relocations");
        for row in 0..count {
            let site = read_u32(bytes, start + row * 10).unwrap_or(u32::MAX) as usize;
            let symbol = read_u32(bytes, start + row * 10 + 4).unwrap_or(u32::MAX) as usize;
            let kind = read_u16(bytes, start + row * 10 + 8).unwrap_or(0);
            let symbol = resolved_weak(symbol);
            if let Some(flag) = referenced.get_mut(symbol) {
                *flag = true;
            }
            let branch = if x86 {
                kind == 4
                    && section.executable()
                    && !section.uninitialized()
                    && site
                        .checked_sub(1)
                        .filter(|&at| (at as u64) < section.size())
                        .and_then(|at| bytes.get(section.raw_at as usize + at))
                        .is_some_and(|&opcode| matches!(opcode, 0xe8 | 0xe9))
            } else {
                kind == 3
            };
            if branch && let Some(flag) = branched.get_mut(symbol) {
                *flag = true;
            }
        }
    }
    let import_name = |name: &str| name.strip_prefix("__imp_").unwrap_or(name).to_owned();
    let mut extern_code: Vec<bool> = Vec::new();
    for (index, symbol) in symbols.iter().enumerate() {
        let Some(symbol) = symbol else { continue };
        if !referenced[index] || !undefined(symbol) {
            continue;
        }
        let name = import_name(&symbol.name);
        if name.is_empty() {
            continue;
        }
        if !extern_ids.contains_key(&name) {
            extern_ids.insert(name.clone(), extern_names.len());
            extern_names.push(name);
            extern_code.push(false);
        }
        let id = extern_ids[&import_name(&symbol.name)];
        extern_code[id] |= branched[index];
    }

    // Exported names: function symbols of laid-out code sections.
    let mut exports: BTreeMap<String, usize> = BTreeMap::new();
    for (index, symbol) in symbols.iter().enumerate() {
        let Some(symbol) = symbol else { continue };
        if symbol.section <= 0 || symbol.name.is_empty() {
            continue;
        }
        let section_index = (symbol.section - 1) as usize;
        let Some(section) = sections.get(section_index) else {
            continue;
        };
        if !section.executable() || !placed.contains_key(&section_index) {
            continue;
        }
        let function = symbol.kind >> 4 == 2 || symbol.class == 2;
        // Section symbols (static, value 0, named like the section) are not functions.
        if !function || (symbol.class == 3 && symbol.name == section.name) {
            continue;
        }
        exports.entry(symbol.name.clone()).or_insert(index);
    }
    // The PE readers name x86-64 import stubs by their `jmp [slot]`; an ARM64
    // stub is named by an export row instead. Value: usize::MAX - extern id.
    if !x86 {
        for (id, name) in extern_names.iter().enumerate() {
            exports.entry(name.clone()).or_insert(usize::MAX - id);
        }
    }
    // The unresolved-branch marker, after the stubs, named by an export row.
    let marker_sentinel = usize::MAX - extern_names.len();
    if reserve_marker {
        exports.insert(
            crate::elf_rel::UNRESOLVED_MARKER.to_owned(),
            marker_sentinel,
        );
    }

    // Synthesized section sizes.
    let stub_bytes: u64 = if x86 { 8 } else { 16 };
    let marker_offset = stub_bytes * extern_names.len() as u64;
    if !extern_names.is_empty() || reserve_marker {
        let marker = if reserve_marker {
            crate::elf_rel::MARKER_BYTES as u64
        } else {
            0
        };
        group_sizes.insert(Group::Stubs, marker_offset + marker);
    }
    // .idata: descriptors (2 x 20), ILT and IAT ((n+1) x 8 each), the
    // library name, hint/name rows.
    let mut idata_layout = None;
    if !extern_names.is_empty() {
        let n = extern_names.len() as u64;
        let descriptors = 0u64;
        let ilt = 40u64;
        let iat = ilt + 8 * (n + 1);
        let library = iat + 8 * (n + 1);
        let mut hints = Vec::with_capacity(extern_names.len());
        let mut cursor = align_up(library + EXTERNALS_LIBRARY.len() as u64 + 1, 2);
        for name in &extern_names {
            hints.push(cursor);
            cursor = align_up(cursor + 2 + name.len() as u64 + 1, 2);
        }
        group_sizes.insert(Group::Idata, cursor);
        idata_layout = Some((descriptors, ilt, iat, library, hints));
    }
    let mut edata_layout = None;
    if !exports.is_empty() {
        let n = exports.len() as u64;
        let functions = 40u64;
        let names = functions + 4 * n;
        let ordinals = names + 4 * n;
        let dll_name = ordinals + 2 * n;
        let mut cursor = dll_name + EXTERNALS_LIBRARY.len() as u64 + 1;
        let mut name_offsets = Vec::with_capacity(exports.len());
        for name in exports.keys() {
            name_offsets.push(cursor);
            cursor += name.len() as u64 + 1;
        }
        group_sizes.insert(Group::Edata, cursor);
        edata_layout = Some((functions, names, ordinals, dll_name, name_offsets));
    }

    // RVAs of the output sections.
    let mut group_rva: BTreeMap<Group, u64> = BTreeMap::new();
    let mut rva = SECTION_ALIGNMENT;
    for (&group, &size) in &group_sizes {
        if size == 0 {
            continue;
        }
        // A guard page keeps the stubs from continuing the code section.
        if group == Group::Stubs {
            rva += SECTION_ALIGNMENT;
        }
        group_rva.insert(group, rva);
        rva = align_up(rva + size, SECTION_ALIGNMENT);
        ensure!(
            rva < 0xf000_0000,
            "laid-out image exceeds the 32-bit RVA space"
        );
    }
    let size_of_image = rva;
    let section_rva = |index: usize| -> Option<u64> {
        let (group, offset) = placed.get(&index)?;
        Some(group_rva.get(group)? + offset)
    };
    let stub_rva = |id: usize| group_rva[&Group::Stubs] + stub_bytes * id as u64;
    let marker_rva = reserve_marker.then(|| group_rva[&Group::Stubs] + marker_offset);
    let mut unresolved_pending = false;
    let mut unresolved_branches = 0u64;
    let slot_rva = |id: usize| {
        let (_, _, iat, _, _) = idata_layout.as_ref().expect("externs have an IAT");
        group_rva[&Group::Idata] + iat + 8 * id as u64
    };
    for (index, section) in sections.iter().enumerate() {
        if let Some(rva) = section_rva(index) {
            report.sections.push(LaidOutSection {
                name: section.name.clone(),
                object_index: index as u32 + 1,
                address: IMAGE_BASE + rva,
                size: section.size(),
                object_file_offset: (!section.uninitialized()).then_some(u64::from(section.raw_at)),
                executable: section.executable(),
                writable: section.characteristics & SCN_MEM_WRITE != 0,
            });
        }
    }

    // Symbol RVAs.
    let symbol_rva = |index: usize| -> Option<u64> {
        let index = resolved_weak(index);
        let symbol = symbols.get(index)?.as_ref()?;
        if symbol.name == "__ImageBase" && symbol.section == 0 {
            return Some(0);
        }
        match symbol.section {
            section if section > 0 => {
                Some(section_rva((section - 1) as usize)? + u64::from(symbol.value))
            }
            0 if symbol.value != 0 => Some(group_rva.get(&Group::Bss)? + common.get(&index)?),
            0 => {
                let id = *extern_ids.get(&import_name(&symbol.name))?;
                Some(if symbol.name.starts_with("__imp_") {
                    slot_rva(id)
                } else {
                    stub_rva(id)
                })
            }
            // IMAGE_SYM_ABSOLUTE values are not addresses of this image.
            _ => None,
        }
    };
    let pe_section_index =
        |rva: u64| -> u16 { group_rva.iter().filter(|(_, start)| **start <= rva).count() as u16 };
    let pe_section_start = |rva: u64| -> u64 {
        group_rva
            .values()
            .copied()
            .filter(|&start| start <= rva)
            .max()
            .unwrap_or(0)
    };

    // Group contents, relocated. Everything but `.bss` is written out, and
    // section headers that share one raw range (or pad every section to its
    // alignment) multiply the object, so the total is checked against the
    // object first (see `elf_rel::layout_budget`).
    let materialised: u64 = group_sizes
        .iter()
        .filter(|(group, _)| **group != Group::Bss)
        .map(|(_, size)| *size)
        .sum();
    ensure!(
        materialised <= budget,
        "the object's sections lay out to {materialised} bytes of image from a {}-byte \
         object, over the layout limit of {budget} bytes (four times the object plus 64 MiB): \
         alignment padding or sections sharing one byte range multiply the output, so the \
         object is not laid out",
        bytes.len()
    );
    let mut contents: BTreeMap<Group, Vec<u8>> = BTreeMap::new();
    for (&group, &size) in &group_sizes {
        if group == Group::Bss || size == 0 {
            continue;
        }
        let fill = if matches!(group, Group::Text) {
            0xcc
        } else {
            0
        };
        contents.insert(group, vec![fill; size as usize]);
    }
    let mut applied = 0u64;
    for (index, section) in sections.iter().enumerate() {
        let Some(&(group, offset)) = placed.get(&index) else {
            continue;
        };
        if section.uninitialized() {
            if section.relocation_count != 0 {
                report.relocations_unapplied += u64::from(section.relocation_count);
            }
            continue;
        }
        let data = &bytes[section.raw_at as usize..(section.raw_at + section.raw_size) as usize];
        let out = contents.get_mut(&group).expect("initialized group");
        let at = offset as usize;
        out[at..at + data.len()].copy_from_slice(data);
        if section.relocation_count == 0 {
            continue;
        }
        let base_rva = section_rva(index).expect("placed");
        let (start, count) = relocation_rows(section)?;
        for row in 0..count {
            let raw = start + row * 10;
            let site = read_u32(bytes, raw).unwrap_or(u32::MAX) as u64;
            let symbol = read_u32(bytes, raw + 4).unwrap_or(u32::MAX) as usize;
            let kind = read_u16(bytes, raw + 8).unwrap_or(0);
            if kind == 0 {
                continue;
            }
            let failure: Option<String> = 'apply: {
                let width = if x86 {
                    amd64_width(kind)
                } else {
                    arm64_width(kind)
                };
                let Some(width) = width else {
                    break 'apply Some("unsupported type".to_owned());
                };
                if site + width > section.size() {
                    break 'apply Some("outside its section".to_owned());
                }
                let Some(target) = symbol_rva(symbol) else {
                    let name = symbols
                        .get(symbol)
                        .and_then(Option::as_ref)
                        .map_or("?", |symbol| symbol.name.as_str());
                    break 'apply Some(format!("symbol {name} has no laid-out address"));
                };
                let place = base_rva + site;
                let field = &mut out[at + site as usize..at + (site + width) as usize];
                let context = CoffContext {
                    s: target,
                    p: place,
                    section_index: pe_section_index(target),
                    section_start: pe_section_start(target),
                };
                let result = if x86 {
                    apply_amd64(kind, &context, field)
                } else {
                    apply_arm64(kind, &context, field)
                };
                match result {
                    Ok(()) => {
                        applied += 1;
                        None
                    }
                    Err(why) => Some(why),
                }
            };
            let Some(why) = failure else { continue };
            report.relocations_unapplied += 1;
            if report.unapplied_examples.len() < MAX_EXAMPLES {
                report.unapplied_examples.push(format!(
                    "type {kind:#x} at {}+0x{site:x}: {why}",
                    section.name
                ));
            }
            // A branch that keeps its stored displacement would read as a
            // branch to a real address: point it at the marker.
            if !section.executable() {
                continue;
            }
            let Some(field) = crate::elf_rel::branch_field(&out[at..at + data.len()], site, x86)
            else {
                continue;
            };
            match marker_rva {
                Some(marker) => {
                    let start = at + site as usize;
                    if field.point(&mut out[start..start + 4], base_rva + site, marker) {
                        unresolved_branches += 1;
                    } else if field.trap(out, start) {
                        // Out of the marker's reach: a trap where it stands.
                        report.unresolved_branches_trapped += 1;
                    }
                }
                None => unresolved_pending = true,
            }
        }
    }
    report.relocations_applied = applied;

    // The runtime function table, sorted by begin address.
    let mut pdata_rva_size = None;
    if let (Some(pdata), Some(&rva)) = (
        contents.get_mut(&Group::Pdata),
        group_rva.get(&Group::Pdata),
    ) {
        let entry = if x86 { 12 } else { 8 };
        let mut rows: Vec<Vec<u8>> = pdata
            .chunks_exact(entry)
            .map(<[u8]>::to_vec)
            .filter(|row| row.iter().any(|&b| b != 0))
            .collect();
        rows.sort_by_key(|row| u32::from_le_bytes(row[..4].try_into().unwrap_or([0; 4])));
        let used = rows.len() * entry;
        pdata.fill(0);
        for (index, row) in rows.iter().enumerate() {
            pdata[index * entry..index * entry + entry].copy_from_slice(row);
        }
        pdata_rva_size = Some((rva, used as u64));
    }

    // Stubs.
    if let Some(stubs) = contents.get_mut(&Group::Stubs) {
        for id in 0..extern_names.len() {
            let here = stub_rva(id);
            let slot = slot_rva(id);
            let at = (stub_bytes * id as u64) as usize;
            if x86 {
                let displacement = (slot as i64 - (here + 6) as i64) as i32;
                stubs[at..at + 2].copy_from_slice(&[0xff, 0x25]);
                stubs[at + 2..at + 6].copy_from_slice(&displacement.to_le_bytes());
                stubs[at + 6..at + 8].copy_from_slice(&[0xcc, 0xcc]);
            } else {
                let pages = ((slot & !0xfff) as i64 - (here & !0xfff) as i64) >> 12;
                let adrp = 0x9000_0010u32
                    | (((pages as u32) & 3) << 29)
                    | ((((pages >> 2) as u32) & 0x7ffff) << 5);
                let load = 0xf940_0211u32 | ((((slot & 0xff8) >> 3) as u32) << 10);
                for (word_index, word) in [adrp, load, 0xd61f_0220, 0xd503_201f].iter().enumerate()
                {
                    let offset = at + word_index * 4;
                    stubs[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
                }
            }
            report.externs.push(ExternSymbol {
                name: extern_names[id].clone(),
                kind: if extern_code[id] { "code" } else { "data" }.to_owned(),
                stub: IMAGE_BASE + here,
                slot: IMAGE_BASE + slot,
            });
        }
    }

    if let (Some(marker), Some(stubs)) = (marker_rva, contents.get_mut(&Group::Stubs)) {
        let at = (marker - group_rva[&Group::Stubs]) as usize;
        let bytes = crate::elf_rel::marker_bytes(x86);
        stubs[at..at + bytes.len()].copy_from_slice(&bytes);
    }

    // Import directory.
    let mut import_directory = None;
    let mut iat_directory = None;
    if let (Some((descriptors, ilt, iat, library, hints)), Some(idata)) =
        (&idata_layout, contents.get_mut(&Group::Idata))
    {
        let base = group_rva[&Group::Idata];
        let put32 = |data: &mut Vec<u8>, at: u64, value: u64| {
            data[at as usize..at as usize + 4].copy_from_slice(&(value as u32).to_le_bytes());
        };
        put32(idata, *descriptors, base + ilt);
        put32(idata, descriptors + 12, base + library);
        put32(idata, descriptors + 16, base + iat);
        for (id, name) in extern_names.iter().enumerate() {
            let hint = hints[id];
            for table in [*ilt, *iat] {
                let at = (table + 8 * id as u64) as usize;
                idata[at..at + 8].copy_from_slice(&(base + hint).to_le_bytes());
            }
            let at = (hint + 2) as usize;
            idata[at..at + name.len()].copy_from_slice(name.as_bytes());
        }
        let at = *library as usize;
        idata[at..at + EXTERNALS_LIBRARY.len()].copy_from_slice(EXTERNALS_LIBRARY.as_bytes());
        import_directory = Some((base + descriptors, 40u64));
        iat_directory = Some((base + iat, 8 * (extern_names.len() as u64 + 1)));
    }

    // Export directory.
    let mut export_directory = None;
    if let (Some((functions, names, ordinals, dll_name, name_offsets)), Some(edata)) =
        (&edata_layout, contents.get_mut(&Group::Edata))
    {
        let base = group_rva[&Group::Edata];
        let n = exports.len() as u32;
        let put32 = |data: &mut Vec<u8>, at: u64, value: u32| {
            data[at as usize..at as usize + 4].copy_from_slice(&value.to_le_bytes());
        };
        put32(edata, 12, (base + dll_name) as u32);
        put32(edata, 16, 1);
        put32(edata, 20, n);
        put32(edata, 24, n);
        put32(edata, 28, (base + functions) as u32);
        put32(edata, 32, (base + names) as u32);
        put32(edata, 36, (base + ordinals) as u32);
        for (ordinal, (name, &symbol)) in exports.iter().enumerate() {
            let rva = if reserve_marker && symbol == marker_sentinel {
                marker_rva.unwrap_or(0)
            } else if symbol > usize::MAX - extern_names.len() {
                stub_rva(usize::MAX - symbol)
            } else {
                symbol_rva(symbol).unwrap_or(0)
            } as u32;
            put32(edata, functions + 4 * ordinal as u64, rva);
            put32(
                edata,
                names + 4 * ordinal as u64,
                (base + name_offsets[ordinal]) as u32,
            );
            let at = (ordinals + 2 * ordinal as u64) as usize;
            edata[at..at + 2].copy_from_slice(&(ordinal as u16).to_le_bytes());
            let at = name_offsets[ordinal] as usize;
            edata[at..at + name.len()].copy_from_slice(name.as_bytes());
        }
        let at = *dll_name as usize;
        edata[at..at + EXTERNALS_LIBRARY.len()].copy_from_slice(EXTERNALS_LIBRARY.as_bytes());
        export_directory = Some((base, edata.len() as u64));
    }

    // PE headers.
    let groups: Vec<(Group, u64, u64)> = group_sizes
        .iter()
        .filter(|(_, size)| **size != 0)
        .map(|(&group, &size)| (group, group_rva[&group], size))
        .collect();
    let headers_size = align_up(
        0x40 + 4 + 20 + 240 + 40 * groups.len() as u64,
        FILE_ALIGNMENT,
    );
    let mut out = vec![0u8; headers_size as usize];
    out[0..2].copy_from_slice(b"MZ");
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    out[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    out[coff + 2..coff + 4].copy_from_slice(&(groups.len() as u16).to_le_bytes());
    out[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    out[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let optional = coff + 20;
    let put16 = |out: &mut Vec<u8>, at: usize, value: u16| {
        out[at..at + 2].copy_from_slice(&value.to_le_bytes())
    };
    let put32 = |out: &mut Vec<u8>, at: usize, value: u32| {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    let put64 = |out: &mut Vec<u8>, at: usize, value: u64| {
        out[at..at + 8].copy_from_slice(&value.to_le_bytes())
    };
    put16(&mut out, optional, 0x20b);
    let code_size: u64 = groups
        .iter()
        .filter(|(group, _, _)| matches!(group, Group::Text | Group::Stubs))
        .map(|(_, _, size)| align_up(*size, FILE_ALIGNMENT))
        .sum();
    put32(&mut out, optional + 4, code_size as u32);
    put32(
        &mut out,
        optional + 20,
        groups.first().map_or(0, |(_, rva, _)| *rva) as u32,
    );
    put64(&mut out, optional + 24, IMAGE_BASE);
    put32(&mut out, optional + 32, SECTION_ALIGNMENT as u32);
    put32(&mut out, optional + 36, FILE_ALIGNMENT as u32);
    put16(&mut out, optional + 40, 6);
    put16(&mut out, optional + 48, 6);
    put32(&mut out, optional + 56, size_of_image as u32);
    put32(&mut out, optional + 60, headers_size as u32);
    put16(&mut out, optional + 68, 3);
    put64(&mut out, optional + 72, 0x10_0000);
    put64(&mut out, optional + 80, 0x1000);
    put64(&mut out, optional + 88, 0x10_0000);
    put64(&mut out, optional + 96, 0x1000);
    put32(&mut out, optional + 108, 16);
    let directory = |out: &mut Vec<u8>, index: usize, value: Option<(u64, u64)>| {
        if let Some((rva, size)) = value {
            let at = optional + 112 + index * 8;
            out[at..at + 4].copy_from_slice(&(rva as u32).to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&(size as u32).to_le_bytes());
        }
    };
    directory(&mut out, 0, export_directory);
    directory(&mut out, 1, import_directory);
    directory(&mut out, 3, pdata_rva_size);
    directory(&mut out, 12, iat_directory);
    let table = optional + 240;
    let mut raw_at = headers_size;
    let mut raw_placements = Vec::new();
    for (index, &(group, rva, size)) in groups.iter().enumerate() {
        let at = table + index * 40;
        out[at..at + group.name().len()].copy_from_slice(group.name().as_bytes());
        put32(&mut out, at + 8, size as u32);
        put32(&mut out, at + 12, rva as u32);
        if group != Group::Bss {
            let raw_size = align_up(size, FILE_ALIGNMENT);
            put32(&mut out, at + 16, raw_size as u32);
            put32(&mut out, at + 20, raw_at as u32);
            raw_placements.push((group, raw_at));
            raw_at += raw_size;
        }
        put32(&mut out, at + 36, group.characteristics());
    }
    for (group, at) in raw_placements {
        let data = &contents[&group];
        out.resize(at as usize, 0);
        out.extend_from_slice(data);
        out.resize(align_up(out.len() as u64, FILE_ALIGNMENT) as usize, 0);
    }

    report.warnings.insert(
        0,
        format!(
            "{} COFF object laid out by zword as a PE32+ image (layout v{LAYOUT_VERSION}): {} \
             object sections were merged into .text, .rdata, .pdata, .data and .bss at \
             synthetic addresses from image base 0x{IMAGE_BASE:x}; {} relocations were applied, \
             so bytes at relocation sites are linked values, not the stored bytes; file offsets \
             refer to this derived image, not the object",
            report.architecture,
            report.sections.len(),
            report.relocations_applied
        ),
    );
    if !exports.is_empty() {
        report.warnings.push(format!(
            "{} function symbols{} are listed in an export directory zword synthesized, so \
             the PE readers name them; they are not exports of any DLL",
            exports.len(),
            if x86 { "" } else { " and import stubs" }
        ));
    }
    if !extern_names.is_empty() {
        report.warnings.push(format!(
            "{} undefined symbols are reached through import slots of the synthesized library \
             '{EXTERNALS_LIBRARY}' and stubs (.stubs) that zword synthesized; those bytes are \
             not in the object. {} of them are only read as data: a direct reference to one \
             resolves to its stub's address, which holds no data",
            extern_names.len(),
            extern_code.iter().filter(|&&code| !code).count()
        ));
    }
    if report.relocations_unapplied != 0 {
        report.warnings.push(format!(
            "{} relocations were not applied (unsupported type, no symbol address, value out \
             of range or site outside its section); their sites keep the object's bytes. \
             First: {}",
            report.relocations_unapplied,
            report.unapplied_examples.join("; ")
        ));
    }
    if let Some(marker) = marker_rva {
        report.unresolved_branches = unresolved_branches;
        report.warnings.push(crate::elf_rel::unresolved_warning(
            unresolved_branches,
            IMAGE_BASE + marker,
        ));
    }
    if report.unresolved_branches_trapped != 0 {
        report.warnings.push(crate::elf_rel::trapped_warning(
            report.unresolved_branches_trapped,
        ));
    }
    let report_json = crate::elf_rel::bounded_report_json(&report)?;
    Ok((
        ObjectLayout {
            bytes: append_trailer(out, &report_json),
            report,
        },
        unresolved_pending,
    ))
}

/// S (target RVA), P (site RVA) and the target's output section.
struct CoffContext {
    s: u64,
    p: u64,
    section_index: u16,
    section_start: u64,
}

fn amd64_width(kind: u16) -> Option<u64> {
    Some(match kind {
        1 => 8,
        2..=9 | 0xb => 4,
        0xa => 2,
        _ => return None,
    })
}

fn add_le(field: &mut [u8], value: i64) -> Result<(), String> {
    let mut raw = [0u8; 8];
    raw[..field.len()].copy_from_slice(field);
    let current = u64::from_le_bytes(raw);
    let sum = current.wrapping_add(value as u64);
    let bits = field.len() * 8;
    if bits == 32 {
        // A 32-bit field holds a signed or unsigned value; the sum must fit.
        let signed = (sum as u32) as i32 as i64;
        let wide = (current as u32 as i32 as i64).wrapping_add(value);
        let unsigned_wide = (current as u32 as u64).wrapping_add(value as u64);
        if signed != wide && unsigned_wide >> 32 != 0 {
            return Err(format!("value 0x{unsigned_wide:x} does not fit 32 bits"));
        }
    }
    field.copy_from_slice(&sum.to_le_bytes()[..field.len()]);
    Ok(())
}

/// IMAGE_REL_AMD64_* (PE/COFF specification, "x64 Processors"): the stored
/// bytes are the addend.
fn apply_amd64(kind: u16, c: &CoffContext, field: &mut [u8]) -> Result<(), String> {
    match kind {
        1 => add_le(field, (IMAGE_BASE + c.s) as i64),
        2 => add_le(field, (IMAGE_BASE + c.s) as i64),
        3 => add_le(field, c.s as i64),
        4..=9 => add_le(field, c.s as i64 - (c.p as i64 + 4 + i64::from(kind - 4))),
        0xa => add_le(field, i64::from(c.section_index)),
        0xb => add_le(field, (c.s - c.section_start) as i64),
        _ => Err("unsupported type".to_owned()),
    }
}

fn arm64_width(kind: u16) -> Option<u64> {
    Some(match kind {
        0xe => 8,
        1..=0xb | 0xf | 0x10 | 0x11 => 4,
        0xd => 2,
        _ => return None,
    })
}

fn word(field: &[u8]) -> u32 {
    u32::from_le_bytes([field[0], field[1], field[2], field[3]])
}

/// IMAGE_REL_ARM64_* with the addend in the instruction, as the MSVC and
/// LLVM linkers read it.
fn apply_arm64(kind: u16, c: &CoffContext, field: &mut [u8]) -> Result<(), String> {
    let set = |field: &mut [u8], value: u32| field.copy_from_slice(&value.to_le_bytes());
    match kind {
        1 => add_le(field, (IMAGE_BASE + c.s) as i64),
        2 => add_le(field, c.s as i64),
        0xe => add_le(field, (IMAGE_BASE + c.s) as i64),
        0x11 => add_le(field, c.s as i64 - (c.p as i64 + 4)),
        0xd => add_le(field, i64::from(c.section_index)),
        8 => add_le(field, (c.s - c.section_start) as i64),
        // BRANCH26, BRANCH19, BRANCH14: S - P, ORed into the immediate.
        3 | 0xf | 0x10 => {
            let value = c.s as i64 - c.p as i64;
            let (bits, shift_in, mask) = match kind {
                3 => (28, 0, 0x03ff_ffffu32),
                0xf => (21, 5, 0x00ff_ffe0),
                _ => (16, 5, 0x0007_ffe0),
            };
            if value % 4 != 0 || !(-(1i64 << (bits - 1))..(1i64 << (bits - 1))).contains(&value) {
                return Err(format!("branch displacement 0x{value:x} is out of range"));
            }
            let current = word(field);
            let immediate = (((value >> 2) as u32) << shift_in) & mask;
            set(field, (current & !mask) | immediate);
            Ok(())
        }
        // PAGEBASE_REL21 (ADRP) and REL21 (ADR): the addend is the encoded
        // immediate.
        4 | 5 => {
            let current = word(field);
            let encoded = ((current >> 29) & 3) | ((current >> 3) & 0x1f_fffc);
            let addend = ((encoded as i64) << 43) >> 43;
            let target = (c.s as i64).wrapping_add(addend);
            let value = if kind == 4 {
                (target >> 12) - (c.p as i64 >> 12)
            } else {
                target - c.p as i64
            };
            if !(-(1i64 << 20)..(1i64 << 20)).contains(&value) {
                return Err(format!("value 0x{value:x} is out of range"));
            }
            let value = value as u32;
            set(
                field,
                (current & 0x9f00_001f) | ((value & 3) << 29) | ((value & 0x1f_fffc) << 3),
            );
            Ok(())
        }
        // PAGEOFFSET_12A (ADD) and SECREL_LOW12A
        6 | 9 => {
            let current = word(field);
            let base = if kind == 6 {
                c.s
            } else {
                c.s - c.section_start
            };
            let value = (base + u64::from((current >> 10) & 0xfff)) & 0xfff;
            set(field, (current & !(0xfff << 10)) | ((value as u32) << 10));
            Ok(())
        }
        // SECREL_HIGH12A: bits [23:12] of the section offset, added to the
        // stored immediate (as PAGEOFFSET_12A adds to its addend).
        0xa => {
            let current = word(field);
            let high = (c.s - c.section_start) >> 12;
            if high > 0xfff {
                return Err(format!("section offset 0x{high:x}000 exceeds 24 bits"));
            }
            let value = (high + u64::from((current >> 10) & 0xfff)) & 0xfff;
            set(field, (current & !(0xfff << 10)) | ((value as u32) << 10));
            Ok(())
        }
        // PAGEOFFSET_12L (LDR/STR) and SECREL_LOW12L: scaled by access size.
        7 | 0xb => {
            let current = word(field);
            let mut size = current >> 30;
            if current & 0x0480_0000 == 0x0480_0000 {
                size += 4;
            }
            let base = if kind == 7 {
                c.s
            } else {
                c.s - c.section_start
            };
            let offset = base & 0xfff;
            if offset & ((1 << size) - 1) != 0 {
                return Err("misaligned load/store offset".to_owned());
            }
            let immediate = ((u64::from((current >> 10) & 0xfff)) + (offset >> size)) & 0xfff;
            set(
                field,
                (current & !(0xfff << 10)) | ((immediate as u32) << 10),
            );
            Ok(())
        }
        _ => Err("unsupported type".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IMAGE_REL_ARM64_SECREL_HIGH12A: bits [23:12] of the target's offset
    /// in its section, added to the stored ADD immediate (PE/COFF
    /// specification, ARM64 relocations; LLVM lld applySecRelHigh12A).
    #[test]
    fn arm64_secrel_high12a_is_applied_with_its_addend() {
        assert_eq!(arm64_width(0xa), Some(4));
        // add x0, x0, #1, lsl #12 = 0x91400400 (imm12 = 1, sh = 1).
        let mut field = 0x9140_0400u32.to_le_bytes();
        let context = CoffContext {
            s: 0x5000 + 0x12_3456,
            p: 0x1000,
            section_index: 2,
            section_start: 0x5000,
        };
        apply_arm64(0xa, &context, &mut field).unwrap();
        // 0x123456 >> 12 = 0x123; plus the stored 1: 0x124.
        assert_eq!(u32::from_le_bytes(field), 0x9140_0000 | (0x124 << 10));
        // An offset of 16 MiB or more does not fit.
        let far = CoffContext {
            s: 0x5000 + 0x100_0000,
            ..context
        };
        assert!(apply_arm64(0xa, &far, &mut 0x9140_0000u32.to_le_bytes()).is_err());
    }
}
