//! Apple kernelcaches: MH_FILESET kernel collections (iOS 15+, macOS 11+
//! Boot/System/Aux KCs), prelinked kernelcaches with `__PRELINK_INFO`
//! (merged iOS 12-14 and older split layouts), and plain kernels.
//!
//! The reader never copies the file. Metadata comes from bounded positional
//! reads through a small page cache. Every name, pointer and image carries
//! where it came from: load commands, fileset entries, the prelink plist,
//! fixup chains (observed), or a structural scan (inferred).

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::kernel_fixups::{self, ChainedStarts};
use crate::thread_starts::{self, AuthInfo, ThreadStarts};
use crate::xnu_plist::{self, PlistValue};

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_EXECUTE: u32 = 2;
pub const MH_KEXT_BUNDLE: u32 = 0xb;
pub const MH_FILESET: u32 = 0xc;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_UUID: u32 = 0x1b;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_SOURCE_VERSION: u32 = 0x2a;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const VM_PROT_EXECUTE: u32 = 4;

const MAX_COMMAND_BYTES: u32 = 16 * 1024 * 1024;
const MAX_COMMANDS: u32 = 65_536;
const MAX_SECTIONS: u32 = 4096;
const MAX_IMAGES: usize = 16_384;
/// Load-command bytes read for all embedded images of one collection. Each
/// image may declare up to `MAX_COMMAND_BYTES`, and thousands of fileset or
/// prelink entries may name one header, so the per-image bound alone lets a
/// small file retain `MAX_IMAGES` x 16 MiB of parsed segments. Collections
/// use a few KiB per image (a few MiB in total for a macOS kernel
/// collection of several hundred images); 32 MiB is the per-image bound
/// twice over. Images past the budget are listed as failed with the reason
/// and the collection is partial.
pub const MAX_TOTAL_IMAGE_COMMAND_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FIXUP_SLOTS: usize = 64 * 1024 * 1024;
const MAX_FIXUP_BLOB: u32 = 64 * 1024 * 1024;
const MAX_SYMBOL_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STRING_TABLE_BYTES: u32 = 64 * 1024 * 1024;
const MAX_FUNCTION_STARTS_BYTES: u32 = 16 * 1024 * 1024;
/// Bytes kept of one symbol name (the longest mangled kernel names are a
/// few hundred bytes).
const MAX_SYMBOL_NAME_BYTES: usize = 4096;
const PAGE: u64 = 16 * 1024;
const CACHE_PAGES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// `MH_FILESET` kernel collection with `LC_FILESET_ENTRY` members.
    Fileset,
    /// Kernel Mach-O carrying `__PRELINK_INFO` and embedded kexts.
    Prelinked,
    /// A kernel Mach-O without embedded kexts.
    Standalone,
}

/// Where a datum came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Read from load commands or fileset entries.
    LoadCommand,
    /// Read from the `_PrelinkInfoDictionary` plist.
    PrelinkInfo,
    /// Found by scanning for an embedded Mach-O header (inferred).
    HeaderScan,
    /// The top-level kernel of a prelinked cache, named by convention.
    Convention,
}

// ---------------------------------------------------------------------------
// Positional reads with a bounded page cache.

pub struct Source {
    file: Mutex<File>,
    pub size: u64,
    cache: Mutex<PageCache>,
}

#[derive(Default)]
struct PageCache {
    pages: HashMap<u64, (Arc<Vec<u8>>, u64)>,
    tick: u64,
}

impl Source {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let size = file.metadata()?.len();
        Ok(Self {
            file: Mutex::new(file),
            size,
            cache: Mutex::new(PageCache::default()),
        })
    }

    fn page(&self, index: u64) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self.cache.lock().expect("page cache poisoned");
            cache.tick += 1;
            let tick = cache.tick;
            if let Some((page, used)) = cache.pages.get_mut(&index) {
                *used = tick;
                return Ok(page.clone());
            }
        }
        let start = index * PAGE;
        let length = PAGE.min(self.size.saturating_sub(start)) as usize;
        let mut bytes = vec![0; length];
        {
            let mut file = self.file.lock().expect("file lock poisoned");
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut bytes)?;
        }
        let page = Arc::new(bytes);
        let mut cache = self.cache.lock().expect("page cache poisoned");
        if cache.pages.len() >= CACHE_PAGES {
            let oldest = cache
                .pages
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                cache.pages.remove(&oldest);
            }
        }
        let tick = cache.tick;
        cache.pages.insert(index, (page.clone(), tick));
        Ok(page)
    }

    /// Read exactly `buffer.len()` bytes at `offset`.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buffer.len() as u64)
            .context("read range overflow")?;
        ensure!(
            end <= self.size,
            "read 0x{offset:x}..0x{end:x} is beyond the file"
        );
        if buffer.len() as u64 > 4 * PAGE {
            let mut file = self.file.lock().expect("file lock poisoned");
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(buffer)?;
            return Ok(());
        }
        let mut done = 0usize;
        while done < buffer.len() {
            let at = offset + done as u64;
            let page = self.page(at / PAGE)?;
            let within = (at % PAGE) as usize;
            let take = (page.len() - within).min(buffer.len() - done);
            buffer[done..done + take].copy_from_slice(&page[within..within + take]);
            done += take;
        }
        Ok(())
    }

    pub fn read_vec(&self, offset: u64, length: u64, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            length <= limit,
            "read of {length} bytes exceeds the {limit}-byte bound"
        );
        // Before the buffer exists: a declared length the file cannot back
        // must not cost an allocation of that length.
        ensure!(
            offset
                .checked_add(length)
                .is_some_and(|end| end <= self.size),
            "read of {length} bytes at 0x{offset:x} is beyond the file"
        );
        let mut bytes = vec![0; usize::try_from(length)?];
        self.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    pub fn u32_at(&self, offset: u64) -> Result<u32> {
        let mut bytes = [0; 4];
        self.read_at(offset, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn u64_at(&self, offset: u64) -> Result<u64> {
        let mut bytes = [0; 8];
        self.read_at(offset, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

// ---------------------------------------------------------------------------
// Mach-O load commands.

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    /// File offset as declared by the load command.
    pub file_offset: u64,
    pub file_size: u64,
    pub max_protection: u32,
    pub initial_protection: u32,
    pub flags: u32,
    pub sections: Vec<Section>,
}

impl Segment {
    pub fn executable(&self) -> bool {
        self.initial_protection & VM_PROT_EXECUTE != 0 || self.name.contains("TEXT_EXEC")
    }

    pub fn contains(&self, address: u64) -> bool {
        address >= self.vmaddr && address - self.vmaddr < self.vmsize
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MachO {
    pub file_offset: u64,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip)]
    pub symtab: Option<(u32, u32, u32, u32)>,
    #[serde(skip)]
    pub chained_fixups: Option<(u32, u32)>,
    #[serde(skip)]
    pub function_starts: Option<(u32, u32)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_platform: Option<u32>,
    #[serde(skip)]
    pub fileset_entries: Vec<(String, u64, u64)>,
}

impl MachO {
    /// The address of the Mach-O header: the segment mapping file offset 0
    /// of this image, else the lowest segment address.
    pub fn header_address(&self) -> Option<u64> {
        self.segments
            .iter()
            .find(|segment| segment.name == "__TEXT")
            .or_else(|| self.segments.iter().min_by_key(|segment| segment.vmaddr))
            .map(|segment| segment.vmaddr)
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&Section> {
        self.segments
            .iter()
            .flat_map(|candidate| &candidate.sections)
            .find(|section| section.segment == segment && section.name == name)
    }

    pub fn segment(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|segment| segment.name == name)
    }

    pub fn architecture(&self) -> &'static str {
        match self.cpu_type {
            CPU_TYPE_ARM64 if self.cpu_subtype & 0xff == 2 => "arm64e",
            CPU_TYPE_ARM64 => "arm64",
            CPU_TYPE_X86_64 => "x86_64",
            _ => "unknown",
        }
    }
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Parse a little-endian 64-bit Mach-O header and its load commands.
pub fn parse_macho(source: &Source, file_offset: u64) -> Result<MachO> {
    let mut header = [0; 32];
    source.read_at(file_offset, &mut header)?;
    ensure!(
        le32(&header, 0) == MH_MAGIC_64,
        "no 64-bit little-endian Mach-O header at 0x{file_offset:x}"
    );
    let command_count = le32(&header, 16);
    let command_bytes = le32(&header, 20);
    ensure!(
        command_count <= MAX_COMMANDS && command_bytes <= MAX_COMMAND_BYTES,
        "Mach-O at 0x{file_offset:x} declares {command_count} commands in {command_bytes} bytes"
    );
    let commands = source.read_vec(
        file_offset + 32,
        u64::from(command_bytes),
        u64::from(MAX_COMMAND_BYTES),
    )?;
    let mut image = MachO {
        file_offset,
        cpu_type: le32(&header, 4),
        cpu_subtype: le32(&header, 8),
        file_type: le32(&header, 12),
        flags: le32(&header, 24),
        ..MachO::default()
    };
    let mut at = 0usize;
    for _ in 0..command_count {
        ensure!(at + 8 <= commands.len(), "load commands are truncated");
        let command = le32(&commands, at);
        let size = le32(&commands, at + 4) as usize;
        ensure!(
            size >= 8 && size % 4 == 0 && at + size <= commands.len(),
            "load command at 0x{:x} has invalid size {size}",
            file_offset + 32 + at as u64
        );
        let body = &commands[at..at + size];
        match command {
            LC_SEGMENT_64 => {
                ensure!(size >= 72, "short LC_SEGMENT_64");
                let section_count = le32(body, 64);
                ensure!(
                    section_count <= MAX_SECTIONS && 72 + section_count as usize * 80 <= size,
                    "LC_SEGMENT_64 sections exceed the command"
                );
                let name = fixed_name(&body[8..24]);
                let sections = (0..section_count as usize)
                    .map(|index| {
                        let section = &body[72 + index * 80..72 + (index + 1) * 80];
                        Section {
                            name: fixed_name(&section[..16]),
                            segment: fixed_name(&section[16..32]),
                            address: le64(section, 32),
                            size: le64(section, 40),
                            file_offset: le32(section, 48),
                            flags: le32(section, 64),
                        }
                    })
                    .collect();
                image.segments.push(Segment {
                    name,
                    vmaddr: le64(body, 24),
                    vmsize: le64(body, 32),
                    file_offset: le64(body, 40),
                    file_size: le64(body, 48),
                    max_protection: le32(body, 56),
                    initial_protection: le32(body, 60),
                    flags: le32(body, 68),
                    sections,
                });
            }
            LC_SYMTAB if size >= 24 => {
                image.symtab = Some((
                    le32(body, 8),
                    le32(body, 12),
                    le32(body, 16),
                    le32(body, 20),
                ));
            }
            LC_UUID if size >= 24 => {
                image.uuid = Some(body[8..24].iter().map(|b| format!("{b:02x}")).collect());
            }
            LC_FUNCTION_STARTS if size >= 16 => {
                image.function_starts = Some((le32(body, 8), le32(body, 12)));
            }
            LC_DYLD_CHAINED_FIXUPS if size >= 16 => {
                image.chained_fixups = Some((le32(body, 8), le32(body, 12)));
            }
            LC_SOURCE_VERSION if size >= 16 => {
                let version = le64(body, 8);
                image.source_version = Some(format!(
                    "{}.{}.{}.{}.{}",
                    version >> 40,
                    (version >> 30) & 0x3ff,
                    (version >> 20) & 0x3ff,
                    (version >> 10) & 0x3ff,
                    version & 0x3ff
                ));
            }
            LC_BUILD_VERSION if size >= 24 => image.build_platform = Some(le32(body, 8)),
            LC_UNIXTHREAD if size >= 16 => {
                let flavor = le32(body, 8);
                // ARM_THREAD_STATE64 (6): pc after x0-x28, fp, lr, sp.
                // x86_THREAD_STATE64 (4): rip after 16 general registers.
                let pc_at = match flavor {
                    6 => Some(16 + 32 * 8),
                    4 => Some(16 + 16 * 8),
                    _ => None,
                };
                if let Some(pc_at) = pc_at.filter(|pc_at| pc_at + 8 <= size) {
                    image.entry = Some(le64(body, pc_at));
                }
            }
            LC_FILESET_ENTRY if size >= 32 => {
                let name_offset = le32(body, 24) as usize;
                ensure!(
                    name_offset < size,
                    "fileset entry name is outside its command"
                );
                image.fileset_entries.push((
                    fixed_name(&body[name_offset..]),
                    le64(body, 8),
                    le64(body, 16),
                ));
            }
            _ => {}
        }
        at += size;
    }
    Ok(image)
}

// ---------------------------------------------------------------------------
// The kernelcache.

#[derive(Debug, Clone, Serialize)]
pub struct KextSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    /// The collection file offset the address maps to, when mapped.
    pub mapped_file_offset: Option<u64>,
    pub declared_file_offset: u64,
    pub file_size: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KextImage {
    pub index: usize,
    pub bundle_id: String,
    pub kernel: bool,
    pub evidence: Evidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Address of the image's Mach-O header.
    pub load_address: Option<u64>,
    pub header_file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fileset_ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prelink_executable_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kmod_info: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub segments: Vec<KextSegment>,
    pub status: Status,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub macho: Option<MachO>,
}

impl KextImage {
    pub fn executable_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.segments
            .iter()
            .filter(|segment| segment.executable && segment.vmsize != 0)
            // Header fields: an end past 2^64 is clamped, as in `build_ranges`.
            .map(|segment| {
                (
                    segment.vmaddr,
                    segment.vmaddr.saturating_add(segment.vmsize),
                )
            })
    }

    pub fn contains(&self, address: u64) -> bool {
        self.segments
            .iter()
            .any(|segment| address >= segment.vmaddr && address - segment.vmaddr < segment.vmsize)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum FixupSummary {
    None,
    Chained {
        pointer_formats: Vec<String>,
        slot_count: usize,
        auth_count: usize,
        external_count: usize,
        chains_cut: usize,
        unsupported_formats: Vec<u16>,
        warnings: Vec<String>,
    },
    Threaded {
        stride: u64,
        chain_count: usize,
        slot_count: usize,
        auth_count: usize,
        chains_cut: usize,
        warnings: Vec<String>,
    },
}

/// Decoded fixup locations. Slots are stored as 32-bit offsets from `base`
/// (4 bytes per slot) so a kernel collection with a million pointers keeps
/// its table in 4 MiB.
enum Fixups {
    None,
    Chained {
        base: u64,
        slots: Vec<u32>,
        /// Sorted `(first slot offset, pointer format)`: each run of slots
        /// up to the next entry uses the format.
        formats: Vec<(u32, u16)>,
    },
    Threaded {
        base: u64,
        stride: u64,
        slots: Vec<u32>,
    },
}

fn slot_offset(base: u64, address: u64) -> Option<u32> {
    u32::try_from(address.checked_sub(base)?).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerProvenance {
    /// A slot on a chained-fixup chain, decoded by its pointer format.
    ChainedFixup,
    /// A slot on a `__thread_starts` chain.
    ThreadedRebase,
    /// The image declares no fixups; the stored value is the unslid target.
    UnfixedRaw,
    /// The image has fixup metadata but this slot is on no chain: the value
    /// is plain data, not a pointer the loader adjusts.
    NotAFixup,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct PointerRead {
    pub address: u64,
    pub raw: u64,
    pub target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthInfo>,
    /// Another collection level and offset (Aux KC to Boot KC pointers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<(u8, u64)>,
    pub provenance: PointerProvenance,
}

/// A decoded IM4P wrapper, when the input was one.
#[derive(Debug, Clone, Serialize)]
pub struct Img4Origin {
    pub parent_binary_id: String,
    pub origin_id: Option<String>,
    pub decoded: serde_json::Value,
}

pub struct Kernelcache {
    pub path: PathBuf,
    pub source: Source,
    pub layout: Layout,
    pub top: MachO,
    pub images: Vec<KextImage>,
    pub status: Status,
    pub warnings: Vec<String>,
    pub fixup_summary: FixupSummary,
    fixups: Fixups,
    /// Top-level segments sorted by address, for address-to-file mapping.
    mapping: Vec<(u64, u64, u64, u64)>,
    /// Merged executable address ranges of the collection and its images.
    exec_ranges: Vec<(u64, u64)>,
    /// Image segments sorted by start: `(start, end, image index)`.
    image_ranges: Vec<(u64, u64, usize)>,
    /// Load-command bytes of embedded images read so far
    /// (`MAX_TOTAL_IMAGE_COMMAND_BYTES`).
    image_command_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct KernelcacheSummary {
    pub status: Status,
    pub layout: Layout,
    pub architecture: &'static str,
    pub file_type: u32,
    pub file_size: u64,
    pub base_address: Option<u64>,
    pub kernel_entry: Option<u64>,
    pub image_count: usize,
    pub kext_count: usize,
    pub top_segments: Vec<serde_json::Value>,
    pub fixups: FixupSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Kernelcache {
    pub fn open(path: &Path) -> Result<Self> {
        let source = Source::open(path)?;
        ensure!(
            source.size >= 32,
            "file is too small for a Mach-O kernelcache"
        );
        let top = parse_macho(&source, 0).context("reading the kernelcache Mach-O header")?;
        ensure!(
            matches!(top.cpu_type, CPU_TYPE_ARM64 | CPU_TYPE_X86_64),
            "kernelcache CPU type 0x{:x} is unsupported",
            top.cpu_type
        );
        let mut mapping: Vec<_> = top
            .segments
            .iter()
            .filter(|segment| segment.file_size != 0 && segment.vmsize != 0)
            .map(|segment| {
                (
                    segment.vmaddr,
                    // Only what the file holds is mapped: a declared size
                    // past the end would make every address "file-backed",
                    // and a scan over the segment would run for its
                    // declared 2^62 bytes instead of the file's.
                    segment
                        .vmsize
                        .min(segment.file_size)
                        .min(source.size.saturating_sub(segment.file_offset)),
                    segment.file_offset,
                    segment.file_size,
                )
            })
            .filter(|&(_, length, ..)| length != 0)
            .collect();
        mapping.sort_unstable();
        let mut cache = Self {
            path: path.to_path_buf(),
            source,
            layout: Layout::Standalone,
            top,
            images: Vec::new(),
            status: Status::Complete,
            warnings: Vec::new(),
            fixup_summary: FixupSummary::None,
            fixups: Fixups::None,
            mapping,
            exec_ranges: Vec::new(),
            image_ranges: Vec::new(),
            image_command_bytes: 0,
        };
        match cache.top.file_type {
            MH_FILESET => {
                cache.layout = Layout::Fileset;
                cache.load_fileset();
            }
            MH_EXECUTE => cache.load_prelinked(),
            other => bail!("Mach-O file type 0x{other:x} is not a kernel or kernel collection"),
        }
        cache.build_ranges();
        cache.load_fixups();
        if cache
            .images
            .iter()
            .any(|image| image.status != Status::Complete)
            && cache.status == Status::Complete
        {
            cache.status = Status::Partial;
        }
        Ok(cache)
    }

    pub fn architecture(&self) -> &'static str {
        self.top.architecture()
    }

    pub fn is_arm64(&self) -> bool {
        self.top.cpu_type == CPU_TYPE_ARM64
    }

    pub fn base_address(&self) -> Option<u64> {
        self.top.header_address()
    }

    pub fn summary(&self) -> KernelcacheSummary {
        KernelcacheSummary {
            status: self.status,
            layout: self.layout,
            architecture: self.architecture(),
            file_type: self.top.file_type,
            file_size: self.source.size,
            base_address: self.base_address(),
            kernel_entry: self.kernel().and_then(|kernel| {
                kernel
                    .macho
                    .as_ref()
                    .and_then(|macho| macho.entry)
                    .or(self.top.entry)
            }),
            image_count: self.images.len(),
            kext_count: self.images.iter().filter(|image| !image.kernel).count(),
            top_segments: self
                .top
                .segments
                .iter()
                .map(|segment| {
                    serde_json::json!({
                        "name": segment.name,
                        "vmaddr": segment.vmaddr,
                        "vmsize": segment.vmsize,
                        "file_offset": segment.file_offset,
                        "file_size": segment.file_size,
                        "initial_protection": segment.initial_protection,
                    })
                })
                .collect(),
            fixups: self.fixup_summary.clone(),
            warnings: self.warnings.clone(),
        }
    }

    pub fn kernel(&self) -> Option<&KextImage> {
        self.images.iter().find(|image| image.kernel)
    }

    pub fn image_by_bundle(&self, bundle_id: &str) -> Option<&KextImage> {
        self.images
            .iter()
            .find(|image| image.bundle_id == bundle_id)
            .or_else(|| {
                self.images
                    .iter()
                    .find(|image| image.bundle_id.eq_ignore_ascii_case(bundle_id))
            })
    }

    /// The image that owns an address: the smallest containing segment
    /// among all images, so a kext wins over a kernel segment enclosing it.
    pub fn image_for(&self, address: u64) -> Option<&KextImage> {
        let end = self
            .image_ranges
            .partition_point(|&(start, ..)| start <= address);
        let mut best: Option<(usize, u64)> = None;
        // Segments of different images do not nest deeply: a short look
        // back finds every candidate that can contain the address.
        for &(start, stop, image) in self.image_ranges[..end].iter().rev().take(64) {
            if address < stop && best.is_none_or(|(_, size)| stop - start < size) {
                best = Some((image, stop - start));
            }
        }
        best.map(|(image, _)| &self.images[image])
    }

    fn build_ranges(&mut self) {
        let mut exec: Vec<(u64, u64)> = self
            .top
            .segments
            .iter()
            .filter(|segment| segment.executable() && segment.vmsize != 0)
            .map(|segment| {
                (
                    segment.vmaddr,
                    segment.vmaddr.saturating_add(segment.vmsize),
                )
            })
            .collect();
        let mut ranges = Vec::new();
        for image in &self.images {
            exec.extend(image.executable_ranges());
            for segment in &image.segments {
                if segment.vmsize != 0 && segment.name != "__LINKEDIT" {
                    ranges.push((
                        segment.vmaddr,
                        segment.vmaddr.saturating_add(segment.vmsize),
                        image.index,
                    ));
                }
            }
        }
        exec.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(exec.len());
        for (start, end) in exec {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        ranges.sort_unstable();
        self.exec_ranges = merged;
        self.image_ranges = ranges;
    }

    /// Merged executable ranges, sorted.
    pub fn executable_ranges(&self) -> &[(u64, u64)] {
        &self.exec_ranges
    }

    /// Map a virtual address to a collection file offset.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        let index = self
            .mapping
            .partition_point(|&(start, ..)| start <= address)
            .checked_sub(1)?;
        let (start, length, offset, _) = self.mapping[index];
        (address - start < length).then(|| offset + (address - start))
    }

    pub fn is_executable(&self, address: u64) -> bool {
        let index = self
            .exec_ranges
            .partition_point(|&(start, _)| start <= address);
        index
            .checked_sub(1)
            .is_some_and(|index| address < self.exec_ranges[index].1)
    }

    pub fn read_va(&self, address: u64, buffer: &mut [u8]) -> Result<()> {
        let offset = self
            .file_offset(address)
            .with_context(|| format!("0x{address:x} is not file-backed"))?;
        let end = address
            .checked_add(buffer.len() as u64)
            .context("address overflow")?;
        // The whole range must stay inside one mapping.
        let last = self
            .file_offset(end - 1)
            .context("read crosses the end of a mapping")?;
        ensure!(
            last == offset + buffer.len() as u64 - 1,
            "read crosses a mapping gap"
        );
        self.source.read_at(offset, buffer)
    }

    pub fn u64_va(&self, address: u64) -> Option<u64> {
        let mut bytes = [0; 8];
        self.read_va(address, &mut bytes).ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    pub fn u32_va(&self, address: u64) -> Option<u32> {
        let mut bytes = [0; 4];
        self.read_va(address, &mut bytes).ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// Read a NUL-terminated string of at most `max` bytes.
    pub fn c_string(&self, address: u64, max: usize) -> Option<String> {
        let mut bytes = vec![0; max.min(4096)];
        let mut length = bytes.len();
        while length > 0 && self.read_va(address, &mut bytes[..length]).is_err() {
            length /= 2;
        }
        let bytes = &bytes[..length];
        let end = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
    }

    pub fn has_fixups(&self) -> bool {
        !matches!(self.fixups, Fixups::None)
    }

    /// Statically resolve the pointer stored at `address` (slide 0).
    pub fn read_pointer(&self, address: u64) -> Option<PointerRead> {
        let raw = self.u64_va(address)?;
        let read = match &self.fixups {
            Fixups::None => PointerRead {
                address,
                raw,
                target: Some(raw),
                auth: None,
                external: None,
                provenance: PointerProvenance::UnfixedRaw,
            },
            Fixups::Chained {
                base,
                slots,
                formats,
            } => match slot_offset(*base, address)
                .map(|offset| (offset, slots.binary_search(&offset)))
            {
                Some((offset, Ok(_))) => {
                    let format = formats
                        .partition_point(|&(first, _)| first <= offset)
                        .checked_sub(1)
                        .map(|index| formats[index].1)?;
                    let decoded = kernel_fixups::decode(format, raw, *base)?;
                    PointerRead {
                        address,
                        raw,
                        target: decoded.target,
                        auth: decoded.auth,
                        external: decoded.external,
                        provenance: PointerProvenance::ChainedFixup,
                    }
                }
                _ => not_a_fixup(address, raw),
            },
            Fixups::Threaded {
                base,
                stride,
                slots,
            } => match slot_offset(*base, address).map(|offset| slots.binary_search(&offset)) {
                Some(Ok(_)) => {
                    let decoded = thread_starts::decode_slot(raw, *base, *stride)?;
                    PointerRead {
                        address,
                        raw,
                        target: Some(decoded.target),
                        auth: decoded.auth,
                        external: None,
                        provenance: PointerProvenance::ThreadedRebase,
                    }
                }
                _ => not_a_fixup(address, raw),
            },
        };
        Some(read)
    }

    /// The pointer target at `address` when the slot is a fixup (or the image
    /// has no fixups at all).
    pub fn pointer_target(&self, address: u64) -> Option<u64> {
        let read = self.read_pointer(address)?;
        match read.provenance {
            PointerProvenance::NotAFixup => None,
            _ => read.target,
        }
    }

    /// The pointer at `address` when it targets executable memory.
    pub fn code_pointer(&self, address: u64) -> Option<u64> {
        self.pointer_target(address)
            .filter(|&target| self.is_executable(target))
    }

    /// Number of decoded fixup slots, when chains were decoded.
    pub fn fixup_slot_count(&self) -> Option<usize> {
        match &self.fixups {
            Fixups::None => None,
            Fixups::Chained { slots, .. } | Fixups::Threaded { slots, .. } => Some(slots.len()),
        }
    }

    /// True when `address` is a decoded fixup slot.
    pub fn is_fixup_slot(&self, address: u64) -> bool {
        match &self.fixups {
            Fixups::None => false,
            Fixups::Chained { base, slots, .. } | Fixups::Threaded { base, slots, .. } => {
                slot_offset(*base, address)
                    .is_some_and(|offset| slots.binary_search(&offset).is_ok())
            }
        }
    }

    /// Visit the slots worth testing as pointer-table candidates, in address
    /// order: fixup slots when chains exist, else every 8-byte aligned word
    /// of non-executable, file-backed segments (at most `limit` words).
    pub fn for_each_candidate_slot(&self, limit: usize, mut visit: impl FnMut(u64)) {
        match &self.fixups {
            Fixups::Chained { base, slots, .. } | Fixups::Threaded { base, slots, .. } => {
                for &offset in slots.iter().take(limit) {
                    visit(base + u64::from(offset));
                }
            }
            Fixups::None => {
                let mut count = 0usize;
                for segment in &self.top.segments {
                    if segment.executable()
                        || segment.file_size == 0
                        || segment.name == "__LINKEDIT"
                    {
                        continue;
                    }
                    // Only what the file holds is read (as in `mapping`), and
                    // a segment whose end does not fit in 64 bits is not
                    // file-backed: `read_va` would refuse every slot of it.
                    let length = segment
                        .vmsize
                        .min(segment.file_size)
                        .min(self.source.size.saturating_sub(segment.file_offset));
                    let (Some(end), Some(first)) = (
                        segment.vmaddr.checked_add(length),
                        segment.vmaddr.checked_next_multiple_of(8),
                    ) else {
                        continue;
                    };
                    let mut address = first;
                    while address.checked_add(8).is_some_and(|stop| stop <= end) && count < limit {
                        visit(address);
                        count += 1;
                        address += 8;
                    }
                }
            }
        }
    }

    // -- loading ----------------------------------------------------------

    fn kext_segments(&self, macho: &MachO) -> Vec<KextSegment> {
        macho
            .segments
            .iter()
            .map(|segment| KextSegment {
                name: segment.name.clone(),
                vmaddr: segment.vmaddr,
                vmsize: segment.vmsize,
                mapped_file_offset: (segment.vmsize != 0)
                    .then(|| self.file_offset(segment.vmaddr))
                    .flatten(),
                declared_file_offset: segment.file_offset,
                file_size: segment.file_size,
                executable: segment.executable(),
            })
            .collect()
    }

    /// Parse the embedded image at `file_offset`, charging its declared
    /// load-command bytes to the collection's budget first.
    fn parse_image(&mut self, file_offset: u64) -> Result<MachO> {
        let declared = file_offset
            .checked_add(20)
            .context("image header offset overflow")
            .and_then(|at| self.source.u32_at(at))?;
        let total = self.image_command_bytes + u64::from(declared.min(MAX_COMMAND_BYTES));
        if total > MAX_TOTAL_IMAGE_COMMAND_BYTES {
            if self.status == Status::Complete {
                self.status = Status::Partial;
            }
            let warning = format!(
                "embedded images declare more than {} MiB of load commands in total; the \
                 images past that are not read",
                MAX_TOTAL_IMAGE_COMMAND_BYTES >> 20
            );
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
            bail!(
                "not read: the collection's {} MiB budget for image load commands is used up",
                MAX_TOTAL_IMAGE_COMMAND_BYTES >> 20
            );
        }
        // Charged whether or not the commands parse: they are read either way.
        self.image_command_bytes = total;
        parse_macho(&self.source, file_offset)
    }

    fn load_fileset(&mut self) {
        let entries = self.top.fileset_entries.clone();
        if entries.len() > MAX_IMAGES {
            self.warnings.push(format!(
                "fileset declares {} entries; only {MAX_IMAGES} are read",
                entries.len()
            ));
            self.status = Status::Partial;
        }
        let prelink = self.prelink_dictionary();
        for (ordinal, (id, vmaddr, file_offset)) in entries.into_iter().take(MAX_IMAGES).enumerate()
        {
            let mut image = KextImage {
                index: self.images.len(),
                kernel: id == "com.apple.kernel",
                bundle_id: id,
                evidence: Evidence::LoadCommand,
                version: None,
                load_address: Some(vmaddr),
                header_file_offset: Some(file_offset),
                fileset_ordinal: Some(ordinal),
                prelink_executable_size: None,
                kmod_info: None,
                uuid: None,
                segments: Vec::new(),
                status: Status::Complete,
                warnings: Vec::new(),
                macho: None,
            };
            match self.parse_image(file_offset) {
                Ok(macho) => {
                    image.segments = self.kext_segments(&macho);
                    image.uuid = macho.uuid.clone();
                    if let Some(version) = &macho.source_version {
                        image.version = Some(version.clone());
                    }
                    image.macho = Some(macho);
                }
                Err(error) => {
                    image.status = Status::Failed;
                    image.warnings.push(format!("{error:#}"));
                }
            }
            if let Some(info) = prelink
                .as_ref()
                .and_then(|list| list.get(image.bundle_id.as_str()))
            {
                if let Some(version) = info.get("CFBundleVersion").and_then(PlistValue::as_str) {
                    image.version = Some(version.to_owned());
                }
                image.kmod_info = info.get("_PrelinkKmodInfo").and_then(PlistValue::as_u64);
            }
            self.images.push(image);
        }
    }

    /// The `_PrelinkInfoDictionary` entries keyed by bundle identifier.
    fn prelink_dictionary(&mut self) -> Option<HashMap<String, PlistValue>> {
        let section = self
            .top
            .section("__PRELINK_INFO", "__info")
            .cloned()
            .or_else(|| {
                self.top.segment("__PRELINK_INFO").map(|segment| Section {
                    segment: segment.name.clone(),
                    name: "__info".into(),
                    address: segment.vmaddr,
                    size: segment.file_size,
                    file_offset: segment.file_offset as u32,
                    flags: 0,
                })
            })?;
        let bytes = match self.read_section_bytes(&section, xnu_plist::MAX_PLIST_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info is unreadable: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        let root = match xnu_plist::parse(&bytes) {
            Ok(root) => root,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info plist failed to parse: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        let list = root.get("_PrelinkInfoDictionary")?.as_array()?;
        let mut map = HashMap::new();
        for entry in list {
            if let Some(id) = entry.get("CFBundleIdentifier").and_then(PlistValue::as_str) {
                map.entry(id.to_owned()).or_insert_with(|| entry.clone());
            }
        }
        Some(map)
    }

    fn read_section_bytes(&self, section: &Section, limit: u64) -> Result<Vec<u8>> {
        let offset = self
            .file_offset(section.address)
            .unwrap_or(u64::from(section.file_offset));
        let size = section.size.min(self.source.size.saturating_sub(offset));
        self.source.read_vec(offset, size, limit)
    }

    fn load_prelinked(&mut self) {
        let kernel_macho = self.top.clone();
        let kernel_segments: Vec<_> = self
            .kext_segments(&kernel_macho)
            .into_iter()
            .filter(|segment| {
                !segment.name.starts_with("__PRELINK") && !segment.name.starts_with("__PLK")
            })
            .collect();
        self.images.push(KextImage {
            index: 0,
            bundle_id: "com.apple.kernel".into(),
            kernel: true,
            evidence: Evidence::Convention,
            version: kernel_macho.source_version.clone(),
            load_address: kernel_macho.header_address(),
            header_file_offset: Some(0),
            fileset_ordinal: None,
            prelink_executable_size: None,
            kmod_info: None,
            uuid: kernel_macho.uuid.clone(),
            segments: kernel_segments,
            status: Status::Complete,
            warnings: Vec::new(),
            macho: Some(kernel_macho),
        });
        let has_prelink = self.top.segment("__PRELINK_INFO").is_some()
            || self.top.segment("__PRELINK_TEXT").is_some();
        if !has_prelink {
            return;
        }
        self.layout = Layout::Prelinked;
        let Some(dictionary) = self.prelink_list() else {
            self.scan_prelink_headers();
            return;
        };
        for entry in dictionary.into_iter().take(MAX_IMAGES) {
            let Some(bundle_id) = entry
                .get("CFBundleIdentifier")
                .and_then(PlistValue::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let load = entry
                .get("_PrelinkExecutableLoadAddr")
                .and_then(PlistValue::as_u64)
                .filter(|&address| address != i64::MAX as u64);
            let source_address = entry
                .get("_PrelinkExecutableSourceAddr")
                .and_then(PlistValue::as_u64)
                .filter(|&address| address != i64::MAX as u64);
            let Some(header_address) = source_address.or(load) else {
                // Codeless kexts carry only a plist.
                continue;
            };
            let mut image = KextImage {
                index: self.images.len(),
                bundle_id,
                kernel: false,
                evidence: Evidence::PrelinkInfo,
                version: entry
                    .get("CFBundleVersion")
                    .and_then(PlistValue::as_str)
                    .map(str::to_owned),
                load_address: load.or(source_address),
                header_file_offset: self.file_offset(header_address),
                fileset_ordinal: None,
                prelink_executable_size: entry
                    .get("_PrelinkExecutableSize")
                    .and_then(PlistValue::as_u64),
                kmod_info: entry.get("_PrelinkKmodInfo").and_then(PlistValue::as_u64),
                uuid: None,
                segments: Vec::new(),
                status: Status::Complete,
                warnings: Vec::new(),
                macho: None,
            };
            match image.header_file_offset {
                None => {
                    image.status = Status::Failed;
                    image.warnings.push(format!(
                        "header address 0x{header_address:x} is not file-backed"
                    ));
                }
                Some(offset) => match self.parse_image(offset) {
                    Ok(macho) => {
                        image.segments = self.kext_segments(&macho);
                        image.uuid = macho.uuid.clone();
                        // A split (pre-iOS 12) cache stores the kext at its
                        // source address but runs it at its load address.
                        if let (Some(load), Some(source)) = (load, source_address)
                            && load != source
                        {
                            image.warnings.push(format!(
                                "kext loads at 0x{load:x} but is stored at 0x{source:x}"
                            ));
                        }
                        image.macho = Some(macho);
                    }
                    Err(error) => {
                        image.status = Status::Failed;
                        image.warnings.push(format!("{error:#}"));
                    }
                },
            }
            self.images.push(image);
        }
    }

    fn prelink_list(&mut self) -> Option<Vec<PlistValue>> {
        let section = self.top.section("__PRELINK_INFO", "__info").cloned()?;
        let bytes = match self.read_section_bytes(&section, xnu_plist::MAX_PLIST_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info is unreadable: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        match xnu_plist::parse(&bytes) {
            Ok(root) => root
                .get("_PrelinkInfoDictionary")
                .and_then(PlistValue::as_array)
                .map(<[PlistValue]>::to_vec)
                .or_else(|| {
                    self.warnings
                        .push("prelink plist has no _PrelinkInfoDictionary array".into());
                    self.status = Status::Partial;
                    None
                }),
            Err(error) => {
                self.warnings
                    .push(format!("prelink info plist failed to parse: {error:#}"));
                self.status = Status::Partial;
                None
            }
        }
    }

    /// Without a usable plist, find kext headers in `__PRELINK_TEXT` at 4 KiB
    /// alignment. Names are unknown and the result is inferred.
    fn scan_prelink_headers(&mut self) {
        let Some(segment) = self.top.segment("__PRELINK_TEXT").cloned() else {
            return;
        };
        self.status = Status::Partial;
        self.warnings.push(
            "kexts were located by scanning __PRELINK_TEXT for Mach-O headers; bundle \
             identifiers are unknown"
                .into(),
        );
        let mut address = segment.vmaddr;
        let end = segment
            .vmaddr
            .saturating_add(segment.vmsize.min(segment.file_size));
        // One step per 4 KiB of the file at most: the mapping is clamped to
        // the file, a read error ends the scan, and the step count is
        // bounded besides, so declared sizes cannot set the running time.
        let mut steps = self.source.size / 0x1000 + 1;
        while address.checked_add(32).is_some_and(|stop| stop <= end)
            && self.images.len() < MAX_IMAGES
            && steps != 0
        {
            steps -= 1;
            let Some(offset) = self.file_offset(address) else {
                break;
            };
            let (Ok(magic), Ok(file_type)) = (
                self.source.u32_at(offset),
                self.source.u32_at(offset.saturating_add(12)),
            ) else {
                break;
            };
            if magic == MH_MAGIC_64
                && file_type == MH_KEXT_BUNDLE
                && let Ok(macho) = self.parse_image(offset)
            {
                self.images.push(KextImage {
                    index: self.images.len(),
                    bundle_id: format!("kext@0x{address:x}"),
                    kernel: false,
                    evidence: Evidence::HeaderScan,
                    version: macho.source_version.clone(),
                    load_address: Some(address),
                    header_file_offset: Some(offset),
                    fileset_ordinal: None,
                    prelink_executable_size: None,
                    kmod_info: None,
                    uuid: macho.uuid.clone(),
                    segments: self.kext_segments(&macho),
                    status: Status::Partial,
                    warnings: vec!["identified by header scan".into()],
                    macho: Some(macho),
                });
            }
            let Some(next) = address.checked_add(0x1000) else {
                break;
            };
            address = next;
        }
    }

    fn load_fixups(&mut self) {
        if let Some((offset, size)) = self.top.chained_fixups {
            match self.load_chained(offset, size) {
                Ok(()) => return,
                Err(error) => {
                    self.warnings
                        .push(format!("chained fixups are unreadable: {error:#}"));
                    self.status = Status::Partial;
                    return;
                }
            }
        }
        if let Some(section) = self.top.section("__TEXT", "__thread_starts").cloned() {
            match self.load_threaded(&section) {
                Ok(()) => {}
                Err(error) => {
                    self.warnings
                        .push(format!("threaded rebases are unreadable: {error:#}"));
                    self.status = Status::Partial;
                }
            }
        }
    }

    fn load_chained(&mut self, offset: u32, size: u32) -> Result<()> {
        ensure!(size <= MAX_FIXUP_BLOB, "chained fixups blob is too large");
        let blob = self.source.read_vec(
            u64::from(offset),
            u64::from(size),
            u64::from(MAX_FIXUP_BLOB),
        )?;
        let starts: ChainedStarts = kernel_fixups::parse(&blob)?;
        let base = self
            .base_address()
            .context("kernel collection has no base segment")?;
        let walk = kernel_fixups::walk(&starts, base, MAX_FIXUP_SLOTS, |address| {
            self.u64_va(address)
        })?;
        let mut formats: Vec<String> = starts
            .segments
            .iter()
            .map(|segment| kernel_fixups::format_name(segment.pointer_format).to_owned())
            .collect();
        formats.sort();
        formats.dedup();
        if !walk.unsupported_formats.is_empty() {
            self.status = Status::Partial;
            self.warnings.push(format!(
                "chained pointer formats {:?} are not decoded",
                walk.unsupported_formats
            ));
        }
        if walk.chains_cut != 0 {
            self.status = Status::Partial;
        }
        self.fixup_summary = FixupSummary::Chained {
            pointer_formats: formats,
            slot_count: walk.slot_count,
            auth_count: walk.auth_count,
            external_count: walk.external_count,
            chains_cut: walk.chains_cut,
            unsupported_formats: walk.unsupported_formats.clone(),
            warnings: walk.warnings.clone(),
        };
        self.fixups = Fixups::Chained {
            base,
            slots: walk.locations,
            formats: walk.formats,
        };
        Ok(())
    }

    fn load_threaded(&mut self, section: &Section) -> Result<()> {
        let bytes = self.read_section_bytes(section, 64 * 1024 * 1024)?;
        let starts: ThreadStarts = thread_starts::parse_starts(&bytes)?;
        let header_address = self
            .base_address()
            .context("kernel has no __TEXT segment")?;
        let walk = thread_starts::walk(&starts, header_address, |address| self.u64_va(address));
        if walk.chains_cut != 0 {
            self.status = Status::Partial;
        }
        self.fixup_summary = FixupSummary::Threaded {
            stride: starts.stride,
            chain_count: starts.starts.len(),
            slot_count: walk.slot_count,
            auth_count: walk.auth_count,
            chains_cut: walk.chains_cut,
            warnings: walk.warnings.clone(),
        };
        self.fixups = Fixups::Threaded {
            base: header_address,
            stride: starts.stride,
            slots: walk.locations,
        };
        Ok(())
    }

    // -- symbols ----------------------------------------------------------

    /// Defined symbols of one image's `LC_SYMTAB`, bounded.
    pub fn image_symbols(&self, image: &KextImage) -> Result<Vec<(u64, String)>> {
        let Some(macho) = &image.macho else {
            return Ok(Vec::new());
        };
        let Some((symoff, nsyms, stroff, strsize)) = macho.symtab else {
            return Ok(Vec::new());
        };
        let table_bytes = u64::from(nsyms) * 16;
        ensure!(
            table_bytes <= MAX_SYMBOL_TABLE_BYTES && strsize <= MAX_STRING_TABLE_BYTES,
            "symbol table of {} is larger than the read bound",
            image.bundle_id
        );
        let table = self
            .source
            .read_vec(u64::from(symoff), table_bytes, MAX_SYMBOL_TABLE_BYTES)?;
        let strings = self.source.read_vec(
            u64::from(stroff),
            u64::from(strsize),
            u64::from(MAX_STRING_TABLE_BYTES),
        )?;
        let mut symbols = Vec::new();
        for entry in table.chunks_exact(16) {
            let name_offset = le32(entry, 0) as usize;
            let kind = entry[4];
            let value = le64(entry, 8);
            // Skip debugging entries and anything not defined in a section.
            if kind & 0xe0 != 0 || kind & 0x0e != 0x0e || value == 0 {
                continue;
            }
            let Some(rest) = strings.get(name_offset..) else {
                continue;
            };
            // A name is read from a bounded window: without one, a string
            // table with no terminator gave every row a name as long as the
            // rest of the table (up to 64 MiB a row).
            let rest = &rest[..rest.len().min(MAX_SYMBOL_NAME_BYTES)];
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            if end == 0 {
                continue;
            }
            symbols.push((value, String::from_utf8_lossy(&rest[..end]).into_owned()));
        }
        Ok(symbols)
    }

    /// Function starts of one image from `LC_FUNCTION_STARTS`.
    pub fn function_starts(&self, image: &KextImage) -> Result<Vec<u64>> {
        let Some(macho) = &image.macho else {
            return Ok(Vec::new());
        };
        let Some((offset, size)) = macho.function_starts else {
            return Ok(Vec::new());
        };
        let bytes = self.source.read_vec(
            u64::from(offset),
            u64::from(size),
            u64::from(MAX_FUNCTION_STARTS_BYTES),
        )?;
        let address = macho
            .segment("__TEXT")
            .map(|segment| segment.vmaddr)
            .or(image.load_address)
            .unwrap_or(0);
        function_start_addresses(&bytes, address)
    }
}

/// Addresses from an `LC_FUNCTION_STARTS` table: ULEB128 deltas from
/// `address`, ended by a zero delta or the end of the table.
///
/// A delta that does not fit 64 bits, or one the table ends in the middle
/// of, is an error: the old reader dropped the high bits of the first and
/// used the bytes it had of the second, so a damaged table gave wrong
/// addresses with nothing to show for it.
fn function_start_addresses(bytes: &[u8], mut address: u64) -> Result<Vec<u64>> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let first = at;
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let Some(&byte) = bytes.get(at) else {
                bail!("function starts end inside the delta at offset 0x{first:x}");
            };
            at += 1;
            let bits = u64::from(byte & 0x7f);
            ensure!(
                shift < 64 && (bits << shift) >> shift == bits,
                "function starts delta at offset 0x{first:x} does not fit 64 bits"
            );
            value |= bits << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if value == 0 {
            break;
        }
        address = address.wrapping_add(value);
        starts.push(address);
    }
    Ok(starts)
}

fn not_a_fixup(address: u64, raw: u64) -> PointerRead {
    PointerRead {
        address,
        raw,
        target: None,
        auth: None,
        external: None,
        provenance: PointerProvenance::NotAFixup,
    }
}

/// True when `path` is a kernel collection (`MH_FILESET`) or a kernel
/// executable: an `MH_EXECUTE` image with a `__PRELINK_TEXT`,
/// `__PRELINK_INFO` or `__KLD` segment. Ordinary executables are not.
pub fn is_kernel_image(path: &Path) -> bool {
    let Ok(source) = Source::open(path) else {
        return false;
    };
    let Ok(true) = probe(path) else {
        return false;
    };
    let Ok(macho) = parse_macho(&source, 0) else {
        return false;
    };
    macho.file_type == MH_FILESET
        || macho.segments.iter().any(|segment| {
            matches!(
                segment.name.as_str(),
                "__PRELINK_TEXT" | "__PRELINK_INFO" | "__KLD"
            )
        })
}

/// True when the first bytes look like a kernelcache this module reads.
pub fn probe(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0; 32];
    if file.read_exact(&mut header).is_err() {
        return Ok(false);
    }
    Ok(le32(&header, 0) == MH_MAGIC_64
        && matches!(le32(&header, 4), CPU_TYPE_ARM64 | CPU_TYPE_X86_64)
        && matches!(le32(&header, 12), MH_FILESET | MH_EXECUTE))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Second review 2-L12: the function-starts reader dropped the bits of a
    /// delta past 64 and used a delta the table ended inside of.
    #[test]
    fn function_start_deltas_are_whole_or_refused() {
        // 0x10, then 0x80 0x01 (128), then the zero terminator.
        assert_eq!(
            function_start_addresses(&[0x10, 0x80, 0x01, 0x00, 0x55], 0x1000).unwrap(),
            [0x1010, 0x1090]
        );
        // The table may end without a terminator, on a delta boundary.
        assert_eq!(function_start_addresses(&[0x10], 0).unwrap(), [0x10]);
        // The largest delta: nine 0x7f groups and the 64th bit.
        let mut max = vec![0xff; 9];
        max.push(0x01);
        assert_eq!(function_start_addresses(&max, 1).unwrap(), [0]);
        // Bits past the 64th, or an eleventh group, do not fit.
        let mut wide = vec![0xff; 9];
        wide.push(0x02);
        assert!(function_start_addresses(&wide, 0).is_err());
        let mut long = vec![0x80; 10];
        long.push(0x01);
        assert!(function_start_addresses(&long, 0).is_err());
        // A delta the table ends inside of.
        let error = function_start_addresses(&[0x10, 0x80], 0).unwrap_err();
        assert!(error.to_string().contains("end inside"), "{error}");
    }

    fn open_bytes(name: &str, bytes: &[u8]) -> Result<Kernelcache> {
        let path = std::env::temp_dir().join(format!(
            "zword-kernelcache-{name}-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, bytes).unwrap();
        let cache = Kernelcache::open(&path);
        let _ = std::fs::remove_file(&path);
        cache
    }

    /// The candidate slots of a cache without fixups, counted with no limit.
    fn candidate_slots(cache: &Kernelcache) -> usize {
        let mut count = 0;
        cache.for_each_candidate_slot(usize::MAX, |_| count += 1);
        count
    }

    fn kernelcache_with_segment(
        name: &str,
        vmaddr: u64,
        vmsize: u64,
        file_size: u64,
        executable: bool,
    ) -> Vec<u8> {
        let mut bytes = vec![0; 128];
        bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&72_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[36..40].copy_from_slice(&72_u32.to_le_bytes());
        bytes[40..40 + name.len()].copy_from_slice(name.as_bytes());
        bytes[56..64].copy_from_slice(&vmaddr.to_le_bytes());
        bytes[64..72].copy_from_slice(&vmsize.to_le_bytes());
        bytes[80..88].copy_from_slice(&file_size.to_le_bytes());
        if executable {
            bytes[92..96].copy_from_slice(&VM_PROT_EXECUTE.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn an_image_segment_ending_past_u64_is_clamped() {
        let start = u64::MAX - 7;
        let input = kernelcache_with_segment("__TEXT", start, 32, 128, true);
        let cache = open_bytes("overflowing-executable", &input).unwrap();
        assert_eq!(cache.images.len(), 1);
        assert_eq!(
            cache.images[0].executable_ranges().collect::<Vec<_>>(),
            [(start, u64::MAX)]
        );
        assert_eq!(cache.executable_ranges(), &[(start, u64::MAX)]);
    }

    #[test]
    fn the_candidate_slot_scan_is_bounded_by_the_file() {
        let huge_declaration =
            kernelcache_with_segment("__DATA", 0x1000, u64::MAX, u64::MAX, false);
        let cache = open_bytes("oversized-declaration", &huge_declaration).unwrap();
        assert!(!cache.has_fixups());
        assert_eq!(candidate_slots(&cache), huge_declaration.len() / 8);

        let overflowing_address = kernelcache_with_segment("__DATA", u64::MAX - 7, 32, 128, false);
        let cache = open_bytes("overflowing-data", &overflowing_address).unwrap();
        assert!(!cache.has_fixups());
        assert_eq!(candidate_slots(&cache), 0);
    }
}
