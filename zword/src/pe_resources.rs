//! PE resources: the resource directory tree and decoders for the common
//! resource types, read from hostile input with explicit bounds.
//!
//! Everything reported here is observed: directory entries, data entries,
//! the bytes they point at and the fields decoded from those bytes. The only
//! inferred claim is the MUI linkage in [`resolve_resource_text`], which
//! follows the Windows loader's rule (a base image's resource types listed in
//! its MUI configuration live in a same-named `.mui` file under a language
//! folder) and labels the link as inferred while the text stays observed.
//!
//! Bounds: the tree is at most three levels (type, name, language); a
//! directory may be visited once (a reference back up the tree or to a
//! directory already visited is refused); entry counts are capped by the
//! bytes that can hold them and by [`Limits::max_entries`]; the total work
//! (directory entries read) is capped by [`Limits::max_work`]. Only the
//! file-backed bytes of the section holding the resource directory are held
//! in memory (at most [`Limits::max_section_bytes`]); data entries outside
//! it are read on demand, each at most [`Limits::max_resource_bytes`].

use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

pub mod decode;
pub mod report;
#[cfg(test)]
pub(crate) mod tests;

pub use decode::{DecodeOptions, Decoded, decode};

pub const RT_CURSOR: u32 = 1;
pub const RT_BITMAP: u32 = 2;
pub const RT_ICON: u32 = 3;
pub const RT_MENU: u32 = 4;
pub const RT_DIALOG: u32 = 5;
pub const RT_STRING: u32 = 6;
pub const RT_FONTDIR: u32 = 7;
pub const RT_FONT: u32 = 8;
pub const RT_ACCELERATOR: u32 = 9;
pub const RT_RCDATA: u32 = 10;
pub const RT_MESSAGETABLE: u32 = 11;
pub const RT_GROUP_CURSOR: u32 = 12;
pub const RT_GROUP_ICON: u32 = 14;
pub const RT_VERSION: u32 = 16;
pub const RT_DLGINCLUDE: u32 = 17;
pub const RT_PLUGPLAY: u32 = 19;
pub const RT_VXD: u32 = 20;
pub const RT_ANICURSOR: u32 = 21;
pub const RT_ANIICON: u32 = 22;
pub const RT_HTML: u32 = 23;
pub const RT_MANIFEST: u32 = 24;

/// The three levels of a resource tree: type, name, language.
pub const MAX_DEPTH: usize = 3;
const MAX_SECTIONS: usize = 96;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Caps on what one read of a resource tree may cost.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Limits {
    /// File-backed bytes of the resource section held in memory.
    pub max_section_bytes: u64,
    /// Leaf (data) entries recorded.
    pub max_entries: usize,
    /// Directory entries read, across all levels.
    pub max_work: u64,
    /// UTF-16 code units of one directory string name.
    pub max_name_units: usize,
    /// Bytes of one resource read for decoding or hashing.
    pub max_resource_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_section_bytes: 256 << 20,
            max_entries: 65_536,
            max_work: 262_144,
            max_name_units: 512,
            max_resource_bytes: 16 << 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Complete,
    Partial,
    /// The image has no resource directory.
    NotPresent,
    Unsupported,
    Failed,
}

/// A directory key: a 16-bit ID or a UTF-16 string name (observed).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(untagged)]
pub enum ResKey {
    Id(u32),
    Name(String),
}

impl ResKey {
    pub fn id(&self) -> Option<u32> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Name(_) => None,
        }
    }

    /// Parse a CLI key: a number (decimal or 0x hex), a well-known type name
    /// (`string`, `RT_STRING`) when `types` is set, or a string name.
    pub fn parse(text: &str, types: bool) -> Self {
        let trimmed = text.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            && let Ok(value) = u32::from_str_radix(hex, 16)
        {
            return Self::Id(value);
        }
        if let Ok(value) = trimmed.parse::<u32>() {
            return Self::Id(value);
        }
        if types {
            let bare = trimmed
                .strip_prefix("RT_")
                .or_else(|| trimmed.strip_prefix("rt_"))
                .unwrap_or(trimmed);
            for id in 1..=24 {
                if let Some(name) = type_name(id)
                    && name[3..].eq_ignore_ascii_case(bare)
                {
                    return Self::Id(id);
                }
            }
        }
        Self::Name(trimmed.to_owned())
    }
}

impl std::fmt::Display for ResKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Id(id) => write!(formatter, "#{id}"),
            Self::Name(name) => write!(formatter, "{name:?}"),
        }
    }
}

/// The predefined name of a numeric resource type.
pub fn type_name(id: u32) -> Option<&'static str> {
    Some(match id {
        RT_CURSOR => "RT_CURSOR",
        RT_BITMAP => "RT_BITMAP",
        RT_ICON => "RT_ICON",
        RT_MENU => "RT_MENU",
        RT_DIALOG => "RT_DIALOG",
        RT_STRING => "RT_STRING",
        RT_FONTDIR => "RT_FONTDIR",
        RT_FONT => "RT_FONT",
        RT_ACCELERATOR => "RT_ACCELERATOR",
        RT_RCDATA => "RT_RCDATA",
        RT_MESSAGETABLE => "RT_MESSAGETABLE",
        RT_GROUP_CURSOR => "RT_GROUP_CURSOR",
        RT_GROUP_ICON => "RT_GROUP_ICON",
        RT_VERSION => "RT_VERSION",
        RT_DLGINCLUDE => "RT_DLGINCLUDE",
        RT_PLUGPLAY => "RT_PLUGPLAY",
        RT_VXD => "RT_VXD",
        RT_ANICURSOR => "RT_ANICURSOR",
        RT_ANIICON => "RT_ANIICON",
        RT_HTML => "RT_HTML",
        RT_MANIFEST => "RT_MANIFEST",
        _ => return None,
    })
}

/// Whether an image has code for the native analyses to work on, from its
/// headers alone (observed: section flags, entry point, CLI header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodePresence {
    HasCode,
    /// No executable section, no entry point, no CLI header, and a resource
    /// directory: a resource-only image such as a `.mui` file.
    ResourceOnly,
    /// No executable section, no entry point, no CLI header, no resources.
    NoCode,
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    /// Raw size as declared; `file_backed` is what the file holds.
    pub raw_size: u32,
    pub file_backed: u32,
    pub characteristics: u32,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct DirectoryRange {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeSummary {
    pub pe32_plus: bool,
    pub machine: u16,
    pub characteristics: u16,
    pub dll: bool,
    pub entry_rva: u32,
    pub image_base: u64,
    pub file_size: u64,
    pub sections: Vec<Section>,
    pub resource_directory: Option<DirectoryRange>,
    pub cli_header: bool,
    pub code: CodePresence,
}

impl PeSummary {
    /// File offset and file-backed bytes available at an RVA.
    pub fn map(&self, rva: u32) -> Option<(u64, u64)> {
        for section in &self.sections {
            let start = u64::from(section.rva);
            let span = u64::from(section.virtual_size.max(section.raw_size));
            let rva = u64::from(rva);
            if rva >= start && rva < start + span {
                let delta = rva - start;
                if delta < u64::from(section.file_backed) {
                    return Some((
                        u64::from(section.raw_offset) + delta,
                        u64::from(section.file_backed) - delta,
                    ));
                }
                return None;
            }
        }
        None
    }
}

/// Where a data entry's bytes are, as validated against the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DataState {
    /// Every byte lies in file-backed section data.
    Mapped,
    /// The RVA lies in no section's file-backed bytes.
    OutOfRange,
    /// The RVA is mapped but the size runs past the file-backed bytes.
    Truncated,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceEntry {
    pub index: usize,
    #[serde(rename = "type")]
    pub type_key: ResKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<&'static str>,
    pub name: ResKey,
    pub language: ResKey,
    /// Offset of the IMAGE_RESOURCE_DATA_ENTRY from the resource directory.
    pub data_entry_offset: u32,
    pub data_rva: u32,
    pub size: u32,
    pub codepage: u32,
    pub file_offset: Option<u64>,
    pub data: DataState,
}

impl ResourceEntry {
    pub fn language_id(&self) -> Option<u16> {
        self.language.id().and_then(|id| u16::try_from(id).ok())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceTree {
    pub state: State,
    pub diagnostics: Vec<String>,
    pub image: Option<PeSummary>,
    pub entries: Vec<ResourceEntry>,
    /// Directory entries read.
    pub work: u64,
    pub limits: Limits,
}

impl ResourceTree {
    fn note(&mut self, partial: bool, message: impl Into<String>) {
        if partial && self.state == State::Complete {
            self.state = State::Partial;
        }
        if self.diagnostics.len() < 64 {
            self.diagnostics.push(message.into());
        }
    }

    /// Entry counts per resource type, in type order.
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for entry in &self.entries {
            let key = match (&entry.type_key, entry.type_name) {
                (_, Some(name)) => name.to_owned(),
                (ResKey::Id(id), None) => format!("#{id}"),
                (ResKey::Name(name), None) => name.clone(),
            };
            *counts.entry(key).or_insert(0) += 1;
        }
        counts
    }
}

/// Random access to the bytes of a PE file.
pub trait ReadAt {
    fn size(&self) -> u64;
    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::io::Result<()>;
}

impl ReadAt for File {
    fn size(&self) -> u64 {
        self.metadata().map(|meta| meta.len()).unwrap_or(0)
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::io::Result<()> {
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(buffer)
    }
}

/// An in-memory PE file.
pub struct Bytes<'a>(pub &'a [u8]);

impl ReadAt for Bytes<'_> {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::io::Result<()> {
        let start = usize::try_from(offset).ok();
        match start.and_then(|start| self.0.get(start..start.checked_add(buffer.len())?)) {
            Some(bytes) => {
                buffer.copy_from_slice(bytes);
                Ok(())
            }
            None => Err(std::io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

/// A parsed resource tree with access to the resource bytes.
pub struct ResourceReader<R: ReadAt> {
    source: R,
    /// File-backed bytes from the resource directory RVA to the end of its
    /// section (capped), and the file offset they start at.
    section: Vec<u8>,
    section_offset: u64,
    pub tree: ResourceTree,
}

impl ResourceReader<File> {
    /// Open a file. I/O errors are errors; anything about the file's
    /// contents is a state of the returned tree.
    pub fn open(path: &Path, limits: Limits) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::from_source(file, limits)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Why a file is not a PE image, or the observed header fields of one.
enum Headers {
    NotPe(String),
    Malformed(String),
    Pe(PeSummary, Vec<String>),
}

fn read_headers<R: ReadAt>(source: &mut R) -> std::io::Result<Headers> {
    let size = source.size();
    let head_len = size.min(MAX_HEADER_BYTES as u64) as usize;
    let mut head = vec![0; head_len];
    source.read_exact_at(0, &mut head)?;
    if head.get(..2) != Some(b"MZ") {
        return Ok(Headers::NotPe("no MZ header: not a PE image".into()));
    }
    let Some(pe) = u32_at(&head, 0x3c).map(|value| value as usize) else {
        return Ok(Headers::NotPe("truncated DOS header".into()));
    };
    if head.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
        return Ok(Headers::NotPe(format!(
            "no PE signature at e_lfanew 0x{pe:x} (within the first {} bytes): not a PE image",
            head.len()
        )));
    }
    let malformed = |message: &str| Ok(Headers::Malformed(message.to_owned()));
    let (Some(machine), Some(count), Some(optional_size), Some(characteristics)) = (
        u16_at(&head, pe + 4),
        u16_at(&head, pe + 6),
        u16_at(&head, pe + 20),
        u16_at(&head, pe + 22),
    ) else {
        return malformed("truncated COFF header");
    };
    let optional = pe + 24;
    let optional_size = usize::from(optional_size);
    let Some(magic) = u16_at(&head, optional) else {
        return malformed("truncated optional header");
    };
    let (pe32_plus, count_at, directories) = match magic {
        0x10b => (false, 92, 96),
        0x20b => (true, 108, 112),
        _ => {
            return Ok(Headers::NotPe(format!(
                "optional header magic 0x{magic:x} is neither PE32 nor PE32+"
            )));
        }
    };
    if optional_size < directories || optional + optional_size > head.len() {
        return malformed("truncated optional header");
    }
    let Some(entry_rva) = u32_at(&head, optional + 16) else {
        return malformed("truncated optional header");
    };
    let image_base = if pe32_plus {
        u64_at(&head, optional + 24)
    } else {
        u32_at(&head, optional + 28).map(u64::from)
    }
    .unwrap_or(0);
    let header_size = u32_at(&head, optional + 60).unwrap_or(0);
    let directory_count = u32_at(&head, optional + count_at).unwrap_or(0) as usize;
    let directory_count = directory_count.min((optional_size - directories) / 8);
    let directory = |index: usize| {
        (index < directory_count).then(|| {
            let at = optional + directories + index * 8;
            DirectoryRange {
                rva: u32_at(&head, at).unwrap_or(0),
                size: u32_at(&head, at + 4).unwrap_or(0),
            }
        })
    };
    let resource_directory = directory(2).filter(|dir| dir.rva != 0 || dir.size != 0);
    let cli_header = directory(14).is_some_and(|dir| dir.rva != 0 && dir.size != 0);
    let count = usize::from(count);
    if count > MAX_SECTIONS {
        return malformed("section count exceeds the Windows limit of 96");
    }
    let table = optional + optional_size;
    if table + count * 40 > head.len() {
        return malformed("section table runs past the headers read");
    }
    let mut notes = Vec::new();
    let mut sections = Vec::with_capacity(count + 1);
    // The headers map at RVA 0.
    let header_backed = u64::from(header_size).min(size) as u32;
    sections.push(Section {
        name: "(headers)".into(),
        rva: 0,
        virtual_size: header_size,
        raw_offset: 0,
        raw_size: header_size,
        file_backed: header_backed,
        characteristics: 0,
        executable: false,
    });
    for index in 0..count {
        let at = table + index * 40;
        let raw_name = &head[at..at + 8];
        let name_len = raw_name.iter().position(|&byte| byte == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();
        let virtual_size = u32_at(&head, at + 8).unwrap_or(0);
        let rva = u32_at(&head, at + 12).unwrap_or(0);
        let raw_size = u32_at(&head, at + 16).unwrap_or(0);
        let raw_offset = u32_at(&head, at + 20).unwrap_or(0);
        let flags = u32_at(&head, at + 36).unwrap_or(0);
        if u64::from(rva) + u64::from(virtual_size.max(raw_size)) > 1 << 32 {
            notes.push(format!(
                "section {name:?} wraps the 32-bit RVA space; ignored"
            ));
            continue;
        }
        let available = size.saturating_sub(u64::from(raw_offset));
        let file_backed = u64::from(raw_size).min(available) as u32;
        if file_backed < raw_size {
            notes.push(format!(
                "section {name:?} raw data (0x{raw_size:x} bytes at 0x{raw_offset:x}) runs past the \
                 end of the file; 0x{file_backed:x} bytes are file-backed"
            ));
        }
        let executable = flags & (0x20 | 0x2000_0000) != 0 && file_backed > 0;
        sections.push(Section {
            name,
            rva,
            virtual_size,
            raw_offset,
            raw_size,
            file_backed,
            characteristics: flags,
            executable,
        });
    }
    // Later sections win nothing: keep the first mapping of an RVA by
    // sorting stably on RVA (overlaps are reported, not resolved).
    sections.sort_by_key(|section| section.rva);
    for pair in sections.windows(2) {
        let end = u64::from(pair[0].rva) + u64::from(pair[0].virtual_size.max(pair[0].raw_size));
        if end > u64::from(pair[1].rva) && pair[0].rva != 0 {
            notes.push(format!(
                "sections {:?} and {:?} overlap in RVA space",
                pair[0].name, pair[1].name
            ));
        }
    }
    let executable = sections.iter().any(|section| section.executable);
    let code = if executable || entry_rva != 0 || cli_header {
        CodePresence::HasCode
    } else if resource_directory.is_some() {
        CodePresence::ResourceOnly
    } else {
        CodePresence::NoCode
    };
    Ok(Headers::Pe(
        PeSummary {
            pe32_plus,
            machine,
            characteristics,
            dll: characteristics & 0x2000 != 0,
            entry_rva,
            image_base,
            file_size: size,
            sections,
            resource_directory,
            cli_header,
            code,
        },
        notes,
    ))
}

/// Whether a file is a resource-only PE image (no code to analyse), from its
/// headers alone. `None` when it is not a PE image or cannot be read.
pub fn code_presence(path: &Path) -> Option<CodePresence> {
    let mut file = File::open(path).ok()?;
    match read_headers(&mut file).ok()? {
        Headers::Pe(summary, _) => Some(summary.code),
        _ => None,
    }
}

/// The explicit state the native analyses report for a resource-only image.
pub const RESOURCE_ONLY_MESSAGE: &str = "resource-only PE image (such as a .mui file): it has no \
     executable section, no entry point and no CLI header, so there is no code to analyse. Read \
     its resources with CLI resources <file> (strings, message tables, dialogs, menus, version \
     info and the MUI configuration)";

struct Walk {
    visited: HashSet<u32>,
    budget_hit: bool,
}

impl<R: ReadAt> ResourceReader<R> {
    pub fn from_source(mut source: R, limits: Limits) -> Result<Self> {
        let mut tree = ResourceTree {
            state: State::Complete,
            diagnostics: Vec::new(),
            image: None,
            entries: Vec::new(),
            work: 0,
            limits,
        };
        let reader = |tree: ResourceTree, source: R| Self {
            source,
            section: Vec::new(),
            section_offset: 0,
            tree,
        };
        let summary = match read_headers(&mut source).context("reading PE headers")? {
            Headers::NotPe(reason) => {
                tree.state = State::Unsupported;
                tree.diagnostics.push(reason);
                return Ok(reader(tree, source));
            }
            Headers::Malformed(reason) => {
                tree.state = State::Failed;
                tree.diagnostics
                    .push(format!("malformed PE headers: {reason}"));
                return Ok(reader(tree, source));
            }
            Headers::Pe(summary, notes) => {
                tree.diagnostics.extend(notes);
                summary
            }
        };
        let directory = summary.resource_directory;
        tree.image = Some(summary);
        let Some(directory) = directory else {
            tree.state = State::NotPresent;
            tree.diagnostics
                .push("the image has no resource directory (data directory 2)".into());
            return Ok(reader(tree, source));
        };
        let image = tree.image.as_ref().unwrap();
        let Some((offset, available)) = image.map(directory.rva) else {
            tree.state = State::Failed;
            tree.diagnostics.push(format!(
                "resource directory RVA 0x{:x} lies in no section's file-backed bytes",
                directory.rva
            ));
            return Ok(reader(tree, source));
        };
        let mut length = available;
        if u64::from(directory.size) > available {
            tree.note(
                true,
                format!(
                    "resource directory size 0x{:x} exceeds the 0x{available:x} file-backed bytes \
                     of its section: truncated",
                    directory.size
                ),
            );
        }
        if length > limits.max_section_bytes {
            tree.note(
                true,
                format!(
                    "resource section bytes capped at {} of 0x{length:x}",
                    limits.max_section_bytes
                ),
            );
            length = limits.max_section_bytes;
        }
        let mut section = vec![0; length as usize];
        source
            .read_exact_at(offset, &mut section)
            .context("reading the resource section")?;
        let mut this = Self {
            source,
            section,
            section_offset: offset,
            tree,
        };
        this.walk();
        Ok(this)
    }

    fn walk(&mut self) {
        self.walk_tree();
        self.overlaps();
    }

    fn walk_tree(&mut self) {
        let mut walk = Walk {
            visited: HashSet::new(),
            budget_hit: false,
        };
        walk.visited.insert(0);
        let Some(types) = self.directory(0, 0, &mut walk) else {
            if self.tree.entries.is_empty() && self.tree.state != State::Partial {
                self.tree.state = State::Failed;
            }
            return;
        };
        for (type_key, type_target) in types {
            let Some(names) = self.child(type_target, 1, &[0], &mut walk) else {
                continue;
            };
            for (name_key, name_target) in names {
                let ancestors = [0, type_target & 0x7fff_ffff];
                let Some(languages) = self.child(name_target, 2, &ancestors, &mut walk) else {
                    continue;
                };
                for (language, target) in languages {
                    if target & 0x8000_0000 != 0 {
                        self.tree.note(
                            true,
                            format!(
                                "entry {type_key}/{name_key}/{language} points to a fourth directory \
                                 level at 0x{:x}: the format has three; refused",
                                target & 0x7fff_ffff
                            ),
                        );
                        continue;
                    }
                    if self.tree.entries.len() >= self.tree.limits.max_entries {
                        self.tree.note(
                            true,
                            format!(
                                "entry cap {} reached; further entries are not listed",
                                self.tree.limits.max_entries
                            ),
                        );
                        return;
                    }
                    self.data_entry(type_key.clone(), name_key.clone(), language, target);
                }
                if walk.budget_hit {
                    return;
                }
            }
        }
    }

    /// The subdirectory an entry at `level` points to.
    fn child(
        &mut self,
        target: u32,
        level: usize,
        ancestors: &[u32],
        walk: &mut Walk,
    ) -> Option<Vec<(ResKey, u32)>> {
        if walk.budget_hit {
            return None;
        }
        if target & 0x8000_0000 == 0 {
            self.tree.note(
                true,
                format!(
                    "data entry at 0x{target:x} on directory level {level}: the format puts data \
                     only on level {MAX_DEPTH}; skipped"
                ),
            );
            return None;
        }
        let offset = target & 0x7fff_ffff;
        if ancestors.contains(&offset) {
            self.tree.note(
                true,
                format!("directory at 0x{offset:x} points back up the tree (a cycle); refused"),
            );
            return None;
        }
        if !walk.visited.insert(offset) {
            self.tree.note(
                true,
                format!(
                    "directory at 0x{offset:x} is referenced more than once; the second reference \
                     is refused"
                ),
            );
            return None;
        }
        self.directory(offset, level, walk)
    }

    fn directory(
        &mut self,
        offset: u32,
        level: usize,
        walk: &mut Walk,
    ) -> Option<Vec<(ResKey, u32)>> {
        let at = offset as usize;
        let len = self.section.len();
        if at.checked_add(16).is_none_or(|end| end > len) {
            self.tree.note(
                true,
                format!(
                    "level {level} directory at 0x{offset:x} lies outside the resource section"
                ),
            );
            return None;
        }
        let named = usize::from(u16_at(&self.section, at + 12).unwrap_or(0));
        let ids = usize::from(u16_at(&self.section, at + 14).unwrap_or(0));
        let room = (len - at - 16) / 8;
        let mut count = named + ids;
        if count > room {
            self.tree.note(
                true,
                format!(
                    "level {level} directory at 0x{offset:x} declares {count} entries but the \
                     section holds room for {room}; truncated"
                ),
            );
            count = room;
        }
        let remaining = self.tree.limits.max_work.saturating_sub(self.tree.work);
        if count as u64 > remaining {
            self.tree.note(
                true,
                format!(
                    "work budget of {} directory entries reached",
                    self.tree.limits.max_work
                ),
            );
            walk.budget_hit = true;
            count = remaining as usize;
        }
        self.tree.work += count as u64;
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let entry = at + 16 + index * 8;
            let key = u32_at(&self.section, entry).unwrap_or(0);
            let target = u32_at(&self.section, entry + 4).unwrap_or(0);
            let key = if key & 0x8000_0000 != 0 {
                match self.name(key & 0x7fff_ffff) {
                    Some(name) => ResKey::Name(name),
                    None => continue,
                }
            } else {
                ResKey::Id(key)
            };
            entries.push((key, target));
        }
        Some(entries)
    }

    fn name(&mut self, offset: u32) -> Option<String> {
        let at = offset as usize;
        let Some(units) = u16_at(&self.section, at) else {
            self.tree.note(
                true,
                format!("directory string at 0x{offset:x} lies outside the resource section"),
            );
            return None;
        };
        let units = usize::from(units);
        let wanted = units.min(self.tree.limits.max_name_units);
        let Some(raw) = self.section.get(at + 2..at + 2 + wanted * 2) else {
            self.tree.note(
                true,
                format!("directory string at 0x{offset:x} runs past the resource section"),
            );
            return None;
        };
        let text = utf16(raw);
        if wanted < units {
            self.tree.note(
                true,
                format!("directory string at 0x{offset:x} of {units} units cut to {wanted}"),
            );
        }
        Some(text)
    }

    fn data_entry(&mut self, type_key: ResKey, name: ResKey, language: ResKey, offset: u32) {
        let at = offset as usize;
        let fields = (
            u32_at(&self.section, at),
            u32_at(&self.section, at + 4),
            u32_at(&self.section, at + 8),
        );
        let (Some(rva), Some(size), Some(codepage)) = fields else {
            self.tree.note(
                true,
                format!(
                    "data entry {type_key}/{name}/{language} at 0x{offset:x} lies outside the \
                     resource section"
                ),
            );
            return;
        };
        let image = self.tree.image.as_ref().unwrap();
        let (file_offset, data) = match image.map(rva) {
            None => (None, DataState::OutOfRange),
            Some((file_offset, available)) if u64::from(size) > available => {
                (Some(file_offset), DataState::Truncated)
            }
            Some((file_offset, _)) => (Some(file_offset), DataState::Mapped),
        };
        if data != DataState::Mapped {
            self.tree.note(
                true,
                format!(
                    "data of {type_key}/{name}/{language} (RVA 0x{rva:x}, 0x{size:x} bytes) is \
                     {}",
                    match data {
                        DataState::OutOfRange => "outside every section's file-backed bytes",
                        _ => "only partly file-backed",
                    }
                ),
            );
        }
        let type_name = type_key.id().and_then(type_name);
        self.tree.entries.push(ResourceEntry {
            index: self.tree.entries.len(),
            type_key,
            type_name,
            name,
            language,
            data_entry_offset: offset,
            data_rva: rva,
            size,
            codepage,
            file_offset,
            data,
        });
    }

    /// Report data entries whose bytes overlap another's (observed; legal for
    /// the loader, but unusual and a sign of crafted input).
    fn overlaps(&mut self) {
        let mut ranges: Vec<(u64, u64)> = self
            .tree
            .entries
            .iter()
            .filter_map(|entry| {
                let start = entry.file_offset?;
                (entry.size > 0).then(|| (start, start + u64::from(entry.size)))
            })
            .collect();
        ranges.sort_unstable();
        let mut overlapping = 0;
        let mut end = 0;
        for (index, (start, stop)) in ranges.iter().enumerate() {
            if index > 0 && *start < end {
                overlapping += 1;
            }
            end = end.max(*stop);
        }
        if overlapping > 0 {
            self.tree.note(
                false,
                format!("{overlapping} data entries overlap the bytes of another entry"),
            );
        }
    }

    /// The bytes of one entry, or why they cannot be read.
    pub fn data(&mut self, entry: &ResourceEntry) -> Result<Vec<u8>, String> {
        let Some(offset) = entry.file_offset else {
            return Err("the data RVA lies outside every section's file-backed bytes".into());
        };
        if entry.data != DataState::Mapped {
            return Err("the data is only partly file-backed".into());
        }
        if u64::from(entry.size) > self.tree.limits.max_resource_bytes {
            return Err(format!(
                "0x{:x} bytes exceed the {}-byte read limit",
                entry.size, self.tree.limits.max_resource_bytes
            ));
        }
        let size = entry.size as usize;
        if let Some(start) = offset.checked_sub(self.section_offset)
            && let Some(bytes) = usize::try_from(start)
                .ok()
                .and_then(|start| self.section.get(start..start.checked_add(size)?))
        {
            return Ok(bytes.to_vec());
        }
        let mut bytes = vec![0; size];
        self.source
            .read_exact_at(offset, &mut bytes)
            .map_err(|error| format!("reading the data: {error}"))?;
        Ok(bytes)
    }

    /// Decode one entry.
    pub fn decode(&mut self, entry: &ResourceEntry, options: &DecodeOptions) -> Decoded {
        match self.data(entry) {
            Ok(bytes) => decode(entry, &bytes, options),
            Err(reason) => Decoded::Unreadable { reason },
        }
    }

    /// The MUI configuration resource (type "MUI", the first entry), decoded.
    pub fn mui_config(&mut self) -> Option<(ResourceEntry, Result<decode::MuiConfig, String>)> {
        let entry = self
            .tree
            .entries
            .iter()
            .find(|entry| entry.type_key == ResKey::Name("MUI".into()))?
            .clone();
        let decoded = match self.data(&entry) {
            Ok(bytes) => decode::mui(&bytes),
            Err(reason) => Err(reason),
        };
        Some((entry, decoded))
    }
}

pub(crate) fn utf16(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

// ---------------------------------------------------------------------------
// MUI linkage

/// Which text table to resolve an ID in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextTable {
    /// RT_STRING: `LoadString` IDs.
    String,
    /// RT_MESSAGETABLE: `FormatMessage(FORMAT_MESSAGE_FROM_HMODULE)` IDs.
    Message,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveState {
    Found,
    NotFound,
    /// The text exists only in a `.mui` whose checksum does not match the
    /// base image's: the loader would not use it.
    ChecksumMismatch,
}

/// The MUI configuration checksums of one file (observed).
#[derive(Debug, Clone, Serialize)]
pub struct MuiCheck {
    pub path: String,
    /// `None` when the file has no readable MUI resource.
    pub file_type: Option<u32>,
    pub checksum: Option<String>,
    pub service_checksum: Option<String>,
    pub language: Option<String>,
    /// Against the base image: `Some(true)` when both checksums are present
    /// and equal. The loader accepts a `.mui` whose checksum or service
    /// checksum matches; both comparisons are reported.
    pub checksum_matches: Option<bool>,
    pub service_checksum_matches: Option<bool>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TextSource {
    pub path: String,
    #[serde(rename = "type")]
    pub type_key: ResKey,
    pub name: ResKey,
    pub language: ResKey,
    pub data_rva: u32,
    pub file_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TextResolution {
    pub state: ResolveState,
    pub table: TextTable,
    pub id: u32,
    /// Observed text (from the file named in `source`).
    pub text: Option<String>,
    pub source: Option<TextSource>,
    /// How the source was chosen: "observed in the base image" or "inferred
    /// MUI linkage: ..." (the text itself is observed either way).
    pub linkage: Option<String>,
    pub base: MuiCheck,
    pub candidates: Vec<MuiCheck>,
    pub diagnostics: Vec<String>,
}

const MUI_DIRECTORY_SCAN_LIMIT: usize = 4096;
const MUI_LANGUAGE_DIRECTORY_LIMIT: usize = 256;

fn is_mui_language_folder(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        name.len() <= 16
            && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

/// Same-named `.mui` files under language folders beside `base`: either the
/// one folder `language` names (such as `en-US`) or every subfolder that has
/// one (at most 256 folders are listed).
pub fn mui_candidates(base: &Path, language: Option<&str>) -> Vec<PathBuf> {
    let (Some(directory), Some(name)) = (base.parent(), base.file_name()) else {
        return Vec::new();
    };
    let mut file = name.to_os_string();
    file.push(".mui");
    if let Some(language) = language {
        let path = directory.join(language).join(&file);
        return if path.is_file() {
            vec![path]
        } else {
            Vec::new()
        };
    }
    let Ok(read) = std::fs::read_dir(if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    }) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = read
        .filter_map(|entry| entry.ok())
        .take(MUI_DIRECTORY_SCAN_LIMIT)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter(|entry| is_mui_language_folder(&entry.file_name()))
        .take(MUI_LANGUAGE_DIRECTORY_LIMIT)
        .map(|entry| entry.path().join(&file))
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found
}

/// Enumerate language folders through an admitted parent directory handle.
/// The returned candidate names still require admission before opening.
pub fn anchored_mui_candidates(
    anchor: &crate::store::ImportRootAnchor,
    base: &Path,
    store: &Path,
) -> Result<Vec<PathBuf>> {
    let (Some(directory), Some(name)) = (base.parent(), base.file_name()) else {
        return Ok(Vec::new());
    };
    let (directory, names) = crate::source_index::admitted_subdirectory_names(
        anchor,
        directory,
        store,
        MUI_DIRECTORY_SCAN_LIMIT,
        MUI_LANGUAGE_DIRECTORY_LIMIT,
        is_mui_language_folder,
    )?;
    let mut file = name.to_os_string();
    file.push(".mui");
    let mut paths: Vec<_> = names
        .into_iter()
        .map(|name| directory.join(name).join(&file))
        .collect();
    paths.sort();
    Ok(paths)
}

fn mui_check(path: &Path, reader: &mut ResourceReader<File>) -> MuiCheck {
    let mut check = MuiCheck {
        path: path.display().to_string(),
        file_type: None,
        checksum: None,
        service_checksum: None,
        language: None,
        checksum_matches: None,
        service_checksum_matches: None,
        diagnostic: None,
    };
    match reader.mui_config() {
        None => check.diagnostic = Some("no MUI configuration resource".into()),
        Some((_, Err(reason))) => check.diagnostic = Some(format!("MUI resource: {reason}")),
        Some((_, Ok(config))) => {
            check.file_type = Some(config.file_type);
            check.checksum = Some(config.checksum);
            check.service_checksum = Some(config.service_checksum);
            check.language = config.language.or(config.ultimate_fallback_language);
        }
    }
    check
}

/// Look `id` up in one file's string or message tables.
fn find_text(
    reader: &mut ResourceReader<File>,
    table: TextTable,
    id: u32,
    language: Option<u16>,
) -> Option<(ResourceEntry, String)> {
    let options = DecodeOptions {
        max_items: usize::MAX,
        ..DecodeOptions::default()
    };
    let candidates: Vec<ResourceEntry> = reader
        .tree
        .entries
        .iter()
        .filter(|entry| match table {
            TextTable::String => {
                entry.type_key == ResKey::Id(RT_STRING) && entry.name == ResKey::Id(id / 16 + 1)
            }
            TextTable::Message => entry.type_key == ResKey::Id(RT_MESSAGETABLE),
        })
        .filter(|entry| language.is_none_or(|language| entry.language_id() == Some(language)))
        .cloned()
        .collect();
    for entry in candidates {
        match (table, reader.decode(&entry, &options)) {
            (TextTable::String, Decoded::StringTable(strings)) => {
                if let Some(item) = strings.strings.into_iter().find(|item| item.id == id) {
                    return Some((entry, item.text));
                }
            }
            (TextTable::Message, Decoded::MessageTable(messages)) => {
                if let Some(item) = messages.messages.into_iter().find(|item| item.id == id) {
                    return Some((entry, item.text));
                }
            }
            _ => {}
        }
    }
    None
}

fn source(path: &Path, entry: &ResourceEntry) -> TextSource {
    TextSource {
        path: path.display().to_string(),
        type_key: entry.type_key.clone(),
        name: entry.name.clone(),
        language: entry.language.clone(),
        data_rva: entry.data_rva,
        file_offset: entry.file_offset,
    }
}

enum MuiCandidate {
    Path(PathBuf),
    Opened(PathBuf, File),
}

impl MuiCandidate {
    fn path(&self) -> &Path {
        match self {
            Self::Path(path) | Self::Opened(path, _) => path,
        }
    }

    fn into_reader(self, limits: Limits) -> Result<(PathBuf, ResourceReader<File>)> {
        match self {
            Self::Path(path) => {
                let reader = ResourceReader::open(&path, limits)?;
                Ok((path, reader))
            }
            Self::Opened(path, file) => {
                let reader = ResourceReader::from_source(file, limits)
                    .with_context(|| format!("reading {}", path.display()))?;
                Ok((path, reader))
            }
        }
    }
}

/// Resolve string ID `id` across a base image and its `.mui` candidates.
pub fn resolve_resource_string(
    base: &Path,
    mui_candidates: &[PathBuf],
    id: u32,
    language: Option<u16>,
) -> Result<TextResolution> {
    resolve_resource_text(base, mui_candidates, TextTable::String, id, language)
}

/// Resolve a string or message ID the way the MUI loader would: from a
/// `.mui` candidate whose MUI checksum matches the base image's, else from
/// the base image itself. A candidate whose checksum does not match is
/// searched too, but text found only there is reported with the
/// `checksum_mismatch` state. I/O errors are errors; malformed files are
/// diagnostics.
pub fn resolve_resource_text(
    base: &Path,
    mui_candidates: &[PathBuf],
    table: TextTable,
    id: u32,
    language: Option<u16>,
) -> Result<TextResolution> {
    let mut base_reader = ResourceReader::open(base, Limits::default())?;
    resolve_resource_text_from_reader(
        base,
        &mut base_reader,
        mui_candidates.iter().cloned().map(MuiCandidate::Path),
        table,
        id,
        language,
    )
}

fn resolve_resource_text_from_reader(
    base: &Path,
    base_reader: &mut ResourceReader<File>,
    mui_candidates: impl IntoIterator<Item = MuiCandidate>,
    table: TextTable,
    id: u32,
    language: Option<u16>,
) -> Result<TextResolution> {
    let limits = Limits::default();
    let base_check = mui_check(base, base_reader);
    let mut resolution = TextResolution {
        state: ResolveState::NotFound,
        table,
        id,
        text: None,
        source: None,
        linkage: None,
        base: base_check,
        candidates: Vec::new(),
        diagnostics: Vec::new(),
    };
    if base_reader.tree.state != State::Complete {
        resolution.diagnostics.push(format!(
            "base {}: {:?}: {}",
            base.display(),
            base_reader.tree.state,
            base_reader.tree.diagnostics.join("; ")
        ));
    }
    let mut mismatched = None;
    for candidate in mui_candidates.into_iter().take(64) {
        let (path, mut reader) = candidate.into_reader(limits)?;
        let mut check = mui_check(&path, &mut reader);
        let compare = |left: &Option<String>, right: &Option<String>| match (left, right) {
            (Some(left), Some(right)) => Some(left == right),
            _ => None,
        };
        check.checksum_matches = compare(&resolution.base.checksum, &check.checksum);
        check.service_checksum_matches =
            compare(&resolution.base.service_checksum, &check.service_checksum);
        if reader.tree.state != State::Complete {
            resolution.diagnostics.push(format!(
                "candidate {}: {:?}: {}",
                path.display(),
                reader.tree.state,
                reader.tree.diagnostics.join("; ")
            ));
        }
        let linked =
            check.checksum_matches == Some(true) || check.service_checksum_matches == Some(true);
        if resolution.text.is_none()
            && let Some((entry, text)) = find_text(&mut reader, table, id, language)
        {
            if linked {
                resolution.state = ResolveState::Found;
                resolution.text = Some(text);
                resolution.source = Some(source(&path, &entry));
                resolution.linkage = Some(format!(
                    "inferred MUI linkage: {} is a language resource file of {} (MUI checksum \
                     {} matches)",
                    path.display(),
                    base.display(),
                    if check.checksum_matches == Some(true) {
                        "checksum"
                    } else {
                        "service checksum"
                    }
                ));
            } else if mismatched.is_none() {
                mismatched = Some((path, entry, text));
            }
        }
        resolution.candidates.push(check);
    }
    if resolution.text.is_some() {
        return Ok(resolution);
    }
    if let Some((entry, text)) = find_text(base_reader, table, id, language) {
        resolution.state = ResolveState::Found;
        resolution.text = Some(text);
        resolution.source = Some(source(base, &entry));
        resolution.linkage = Some("observed in the base image".into());
        return Ok(resolution);
    }
    if let Some((path, entry, text)) = mismatched {
        resolution.state = ResolveState::ChecksumMismatch;
        resolution.text = Some(text);
        resolution.source = Some(source(&path, &entry));
        resolution.linkage = Some(
            "not linked: the text is in a .mui whose MUI checksums do not match the base image's"
                .into(),
        );
    }
    Ok(resolution)
}
