//! Secure Enclave firmware (decrypted `sep-firmware.*.im4p` payloads and
//! SEPROM dumps): markers, the legion2 boot header, the application table,
//! embedded Mach-O images (kernel, sepOS root, apps, shared libraries), and
//! direct calls from apps into a shared library.
//!
//! Embedded Mach-O images are found by their headers and validated through
//! their own load commands: their offsets, segments, UUIDs and entry points
//! are observed. The legion2 application table is decoded with a field
//! layout reconstructed from public reverse-engineering notes; it is
//! accepted only when every record passes bounds and alignment checks, and
//! it is otherwise reported as `unrecognized` rather than guessed.

use object::{
    Object, ObjectSegment, ObjectSymbol, macho,
    read::macho::{LoadCommandVariant, MachHeader, MachOFile32, MachOFile64},
};
use serde::Serialize;

use crate::im4m_der::hex;

const LEGION_MARKER: &[u8] = b"Built by legion2";
const SEPROM_MARKER: &[u8] = b"AppleSEPROM";
const MARKER_WINDOW: usize = 64 * 1024;
const MAX_CHILDREN: usize = 256;
const MAX_APPS: u32 = 64;
const MAX_CROSS_CALLS_PER_APP: usize = 512;
pub const MAX_PAGE: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct Marker {
    pub text: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChildSegment {
    pub name: String,
    pub address: u64,
    /// Offset in the SEP image.
    pub file_offset: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SepChild {
    pub index: usize,
    pub name: Option<String>,
    /// `app_table`, `lc_id_dylib`, or `none`.
    pub name_basis: &'static str,
    /// `macho` or `raw`.
    pub format: &'static str,
    /// `app`, `shared_library`, `kernel_or_root`, or `unknown`.
    pub role: &'static str,
    pub architecture: Option<&'static str>,
    pub file_offset: u64,
    pub size: u64,
    pub vm_address: Option<u64>,
    pub entry: Option<u64>,
    pub uuid: Option<String>,
    pub segments: Vec<ChildSegment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppRecord {
    pub index: usize,
    pub name: String,
    pub text_offset: u64,
    pub text_size: u64,
    pub data_offset: u64,
    pub data_size: u64,
    pub vm_base: u64,
    pub entry: u64,
    pub uuid: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AppTable {
    Decoded {
        header_offset: u64,
        layout_basis: &'static str,
        init_name: String,
        apps: Vec<AppRecord>,
    },
    Unrecognized {
        reason: String,
    },
    Absent,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrossCall {
    pub from_child: usize,
    pub site: u64,
    pub target: u64,
    pub library_child: usize,
    /// The library's own symbol at the target, when its symbol table has one.
    pub symbol: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SepInspection {
    pub status: &'static str,
    /// `sep_firmware`, `seprom`, or `unknown`.
    pub kind: &'static str,
    pub size: u64,
    pub markers: Vec<Marker>,
    pub legion: Option<LegionHeader>,
    pub app_table: AppTable,
    pub children: Vec<SepChild>,
    pub children_truncated: bool,
    pub cross_image_calls: Vec<CrossCall>,
    pub cross_image_calls_truncated: bool,
    pub unsupported: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LegionHeader {
    pub marker_offset: u64,
    pub subversion: u32,
    pub header_offset: u32,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn looks_like_sep_firmware(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(MARKER_WINDOW)];
    find(window, LEGION_MARKER).is_some() || find(window, SEPROM_MARKER).is_some()
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn padded_name(bytes: &[u8]) -> Option<String> {
    let text: Vec<u8> = bytes
        .iter()
        .copied()
        .take_while(|&byte| byte != 0)
        .collect();
    let trimmed = String::from_utf8(text).ok()?;
    let trimmed = trimmed.trim_end().to_owned();
    (!trimmed.is_empty()
        && trimmed.len() <= 16
        && trimmed.bytes().all(|byte| byte.is_ascii_graphic())
        && bytes[trimmed.len()..]
            .iter()
            .all(|&byte| byte == 0 || byte == b' '))
    .then_some(trimmed)
}

/// Reconstructed legion2 header layout (64-bit sepOS):
/// `+0x70` init name[16], `+0x80` init UUID, `+0x9c` app count,
/// `+0xa0` app records of 0x78 bytes: text offset/size, data offset/size,
/// VM base, entry (u64 each), 0x20 bytes of unknown fields, name[16],
/// UUID[16], source version (u64).
const HEADER_INIT_NAME: usize = 0x70;
const HEADER_INIT_UUID: usize = 0x80;
const HEADER_APP_COUNT: usize = 0x9c;
const HEADER_APPS: usize = 0xa0;
const APP_RECORD: usize = 0x78;

fn app_table(bytes: &[u8], legion: &LegionHeader) -> AppTable {
    let header = legion.header_offset as usize;
    let fail = |reason: String| AppTable::Unrecognized { reason };
    let Some(init) = bytes
        .get(header + HEADER_INIT_NAME..header + HEADER_INIT_NAME + 16)
        .and_then(padded_name)
    else {
        return fail(format!(
            "no printable init name at header offset 0x{:x}",
            header + HEADER_INIT_NAME
        ));
    };
    if bytes
        .get(header + HEADER_INIT_UUID..header + HEADER_INIT_UUID + 16)
        .is_none()
    {
        return fail("header is truncated".to_owned());
    }
    let Some(count) = u32_at(bytes, header + HEADER_APP_COUNT) else {
        return fail("app count is truncated".to_owned());
    };
    if !(1..=MAX_APPS).contains(&count) {
        return fail(format!("app count {count} is outside 1..={MAX_APPS}"));
    }
    let length = bytes.len() as u64;
    let mut apps = Vec::new();
    for index in 0..count as usize {
        let record = header + HEADER_APPS + index * APP_RECORD;
        let Some(raw) = bytes.get(record..record + APP_RECORD) else {
            return fail(format!("app record {index} is truncated"));
        };
        let field = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
        let (text_offset, text_size, data_offset, data_size, vm_base, entry) = (
            field(0),
            field(8),
            field(0x10),
            field(0x18),
            field(0x20),
            field(0x28),
        );
        let Some(name) = padded_name(&raw[0x50..0x60]) else {
            return fail(format!("app record {index} has no printable name"));
        };
        let within = |offset: u64, size: u64| {
            offset % 0x1000 == 0 && offset.checked_add(size).is_some_and(|end| end <= length)
        };
        if text_size == 0 || !within(text_offset, text_size) || !within(data_offset, data_size) {
            return fail(format!(
                "app record {index} ({name}) has out-of-range text or data"
            ));
        }
        let span = text_size.saturating_add(data_size);
        if entry != 0 && !(vm_base..vm_base.saturating_add(span)).contains(&entry) {
            return fail(format!(
                "app record {index} ({name}) entry lies outside its image"
            ));
        }
        apps.push(AppRecord {
            index,
            name,
            text_offset,
            text_size,
            data_offset,
            data_size,
            vm_base,
            entry,
            uuid: hex(&raw[0x60..0x70]),
        });
    }
    AppTable::Decoded {
        header_offset: header as u64,
        layout_basis: "reconstructed legion2 layout (validated by bounds, alignment, names and \
                       entry checks; field order not confirmed against a decrypted Apple image \
                       in this build)",
        init_name: init,
        apps,
    }
}

struct MachoChild {
    child: SepChild,
    filetype: macho::FileType,
    symbols: Vec<(u64, String)>,
    end: u64,
}

fn parse_macho(bytes: &[u8], offset: usize) -> Option<MachoChild> {
    let data = &bytes[offset..];
    let magic = u32_at(data, 0)?;
    let (architecture, filetype, uuid, entry, segments, name, symbols) = match magic {
        macho::MH_MAGIC_64 => {
            let file = MachOFile64::<object::Endianness, _>::parse(data).ok()?;
            let header = file.macho_header();
            let endian = file.endian();
            let architecture = match header.cputype(endian) {
                macho::CPU_TYPE_ARM64 => "aarch64",
                macho::CPU_TYPE_ARM => "arm",
                _ => return None,
            };
            let mut name = None;
            let mut commands = file.macho_load_commands().ok()?;
            while let Ok(Some(command)) = commands.next() {
                if let Ok(LoadCommandVariant::IdDylib(dylib)) = command.variant() {
                    name = command
                        .string(endian, dylib.dylib.name)
                        .ok()
                        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
                }
            }
            (
                architecture,
                header.filetype(endian),
                file.mach_uuid().ok().flatten(),
                file.entry(),
                collect_segments(&file, offset),
                name,
                collect_symbols(&file),
            )
        }
        macho::MH_MAGIC => {
            let file = MachOFile32::<object::Endianness, _>::parse(data).ok()?;
            let header = file.macho_header();
            let endian = file.endian();
            if header.cputype(endian) != macho::CPU_TYPE_ARM {
                return None;
            }
            (
                "arm",
                header.filetype(endian),
                file.mach_uuid().ok().flatten(),
                file.entry(),
                collect_segments(&file, offset),
                None,
                collect_symbols(&file),
            )
        }
        _ => return None,
    };
    let segments = segments?;
    // A segment whose file range does not fit in 64 bits is not an image.
    let mut end = offset as u64 + 32;
    for segment in &segments {
        end = end.max(segment.file_offset.checked_add(segment.file_size)?);
    }
    let role = match filetype {
        macho::MH_EXECUTE => "app",
        macho::MH_DYLIB => "shared_library",
        _ => "unknown",
    };
    let vm_address = segments
        .iter()
        .filter(|segment| segment.memory_size != 0)
        .map(|segment| segment.address)
        .min();
    Some(MachoChild {
        child: SepChild {
            index: 0,
            name_basis: if name.is_some() {
                "lc_id_dylib"
            } else {
                "none"
            },
            name,
            format: "macho",
            role,
            architecture: Some(architecture),
            file_offset: offset as u64,
            size: end - offset as u64,
            vm_address,
            entry: (entry != 0).then_some(entry),
            uuid: uuid.map(|uuid| hex(&uuid)),
            segments,
        },
        filetype,
        symbols,
        end,
    })
}

fn collect_segments<'data, Mach, R>(
    file: &object::read::macho::MachOFile<'data, Mach, R>,
    base_offset: usize,
) -> Option<Vec<ChildSegment>>
where
    Mach: MachHeader,
    R: object::ReadRef<'data>,
{
    let mut segments = Vec::new();
    for segment in file.segments() {
        let (file_offset, file_size) = segment.file_range();
        let name = segment.name().ok().flatten().unwrap_or("").to_owned();
        let flags = segment.flags();
        let (executable, writable) = match flags {
            object::SegmentFlags::MachO { initprot, .. } => (
                initprot.0 & macho::VM_PROT_EXECUTE.0 != 0,
                initprot.0 & macho::VM_PROT_WRITE.0 != 0,
            ),
            _ => (false, false),
        };
        segments.push(ChildSegment {
            name,
            address: segment.address(),
            file_offset: (base_offset as u64).checked_add(file_offset)?,
            file_size,
            memory_size: segment.size(),
            executable,
            writable,
        });
    }
    Some(segments)
}

fn collect_symbols<'data, Mach, R>(
    file: &object::read::macho::MachOFile<'data, Mach, R>,
) -> Vec<(u64, String)>
where
    Mach: MachHeader,
    R: object::ReadRef<'data>,
{
    let mut symbols: Vec<(u64, String)> = file
        .symbols()
        .take(100_000)
        .filter(|symbol| symbol.is_definition())
        .filter_map(|symbol| Some((symbol.address(), symbol.name().ok()?.to_owned())))
        .collect();
    symbols.sort();
    symbols
}

/// Inspect a decrypted SEP firmware image or SEPROM dump.
pub fn inspect(bytes: &[u8]) -> SepInspection {
    let window = &bytes[..bytes.len().min(MARKER_WINDOW)];
    let mut markers = Vec::new();
    let legion = find(window, LEGION_MARKER).map(|offset| {
        markers.push(Marker {
            text: "Built by legion2".to_owned(),
            offset: offset as u64,
        });
        LegionHeader {
            marker_offset: offset as u64,
            subversion: offset
                .checked_sub(8)
                .and_then(|at| u32_at(bytes, at))
                .unwrap_or(0),
            header_offset: offset
                .checked_sub(4)
                .and_then(|at| u32_at(bytes, at))
                .unwrap_or(0),
        }
    });
    if let Some(offset) = find(window, SEPROM_MARKER) {
        markers.push(Marker {
            text: "AppleSEPROM".to_owned(),
            offset: offset as u64,
        });
    }
    let kind = if legion.is_some() {
        "sep_firmware"
    } else if !markers.is_empty() {
        "seprom"
    } else {
        "unknown"
    };
    let app_table = match &legion {
        Some(legion) => app_table(bytes, legion),
        None => AppTable::Absent,
    };

    // Embedded Mach-O images at page boundaries.
    let mut found: Vec<MachoChild> = Vec::new();
    let mut truncated = false;
    let mut offset = 0_usize;
    while offset + 32 <= bytes.len() {
        if found.last().is_some_and(|last| (offset as u64) < last.end) {
            offset = (found.last().unwrap().end as usize).next_multiple_of(0x1000);
            continue;
        }
        if matches!(
            u32_at(bytes, offset),
            Some(macho::MH_MAGIC_64 | macho::MH_MAGIC)
        ) && let Some(child) = parse_macho(bytes, offset)
            && child.end <= bytes.len() as u64
        {
            if found.len() == MAX_CHILDREN {
                truncated = true;
                break;
            }
            found.push(child);
        }
        offset += 0x1000;
    }
    // Names from the app table, matched by text offset.
    if let AppTable::Decoded { apps, .. } = &app_table {
        for child in &mut found {
            if let Some(app) = apps
                .iter()
                .find(|app| app.text_offset == child.child.file_offset)
            {
                child.child.name = Some(app.name.clone());
                child.child.name_basis = "app_table";
            }
        }
    }
    let mut children: Vec<SepChild> = Vec::new();
    // A leading region before the first embedded image holds the boot code
    // and kernel in both layouts.
    let first = found
        .first()
        .map_or(bytes.len() as u64, |child| child.child.file_offset);
    if first > 0 && kind != "unknown" {
        children.push(SepChild {
            index: 0,
            name: None,
            name_basis: "none",
            format: "raw",
            role: "kernel_or_root",
            architecture: None,
            file_offset: 0,
            size: first,
            vm_address: None,
            entry: None,
            uuid: None,
            segments: Vec::new(),
        });
    }
    // Apps of the table that are not Mach-O images are raw children.
    if let AppTable::Decoded { apps, .. } = &app_table {
        for app in apps {
            if found
                .iter()
                .any(|child| child.child.file_offset == app.text_offset)
            {
                continue;
            }
            let mut segments = vec![ChildSegment {
                name: "__TEXT".to_owned(),
                address: app.vm_base,
                file_offset: app.text_offset,
                file_size: app.text_size,
                memory_size: app.text_size,
                executable: true,
                writable: false,
            }];
            if app.data_size != 0 {
                segments.push(ChildSegment {
                    name: "__DATA".to_owned(),
                    address: app.vm_base + app.text_size,
                    file_offset: app.data_offset,
                    file_size: app.data_size,
                    memory_size: app.data_size,
                    executable: false,
                    writable: true,
                });
            }
            children.push(SepChild {
                index: 0,
                name: Some(app.name.clone()),
                name_basis: "app_table",
                format: "raw",
                role: "app",
                architecture: None,
                file_offset: app.text_offset,
                size: app.text_size,
                vm_address: Some(app.vm_base),
                entry: (app.entry != 0).then_some(app.entry),
                uuid: Some(app.uuid.clone()),
                segments,
            });
        }
    }
    let macho_start = children.len();
    children.extend(found.iter().map(|child| child.child.clone()));
    for (index, child) in children.iter_mut().enumerate() {
        child.index = index;
    }
    let (cross_image_calls, cross_truncated) = cross_calls(bytes, &found, macho_start);
    let mut unsupported = vec!["l4_syscall_and_ipc_tables"];
    if kind == "unknown" {
        unsupported.push("unrecognized_sep_layout");
    }
    SepInspection {
        status: if kind == "unknown" || matches!(app_table, AppTable::Unrecognized { .. }) {
            "partial"
        } else {
            "complete"
        },
        kind,
        size: bytes.len() as u64,
        markers,
        legion,
        app_table,
        children,
        children_truncated: truncated,
        cross_image_calls,
        cross_image_calls_truncated: cross_truncated,
        unsupported,
    }
}

/// Direct AArch64 BL/B calls from each Mach-O app into a shared library.
fn cross_calls(bytes: &[u8], found: &[MachoChild], first_index: usize) -> (Vec<CrossCall>, bool) {
    let mut calls = Vec::new();
    let mut truncated = false;
    let libraries: Vec<(usize, &MachoChild)> = found
        .iter()
        .enumerate()
        .filter(|(_, child)| child.filetype == macho::MH_DYLIB)
        .collect();
    if libraries.is_empty() {
        return (calls, false);
    }
    let inside = |child: &MachoChild, address: u64| {
        child.child.segments.iter().any(|segment| {
            segment.memory_size != 0
                && (segment.address..segment.address.saturating_add(segment.memory_size))
                    .contains(&address)
        })
    };
    for (index, app) in found.iter().enumerate() {
        if app.filetype != macho::MH_EXECUTE || app.child.architecture != Some("aarch64") {
            continue;
        }
        let mut count = 0;
        for segment in app
            .child
            .segments
            .iter()
            .filter(|segment| segment.executable)
        {
            let start = segment.file_offset as usize;
            let end = (segment.file_offset + segment.file_size).min(bytes.len() as u64) as usize;
            let Some(code) = bytes.get(start..end) else {
                continue;
            };
            for (position, chunk) in code.chunks_exact(4).enumerate() {
                let insn = u32::from_le_bytes(chunk.try_into().unwrap());
                if insn & 0x7c00_0000 != 0x1400_0000 {
                    continue;
                }
                let site = segment.address + position as u64 * 4;
                let displacement = (((insn & 0x03ff_ffff) << 6) as i32 >> 6) as i64 * 4;
                let Ok(target) = u64::try_from(site as i64 + displacement) else {
                    continue;
                };
                if inside(app, target) {
                    continue;
                }
                let Some((library_index, library)) = libraries
                    .iter()
                    .find(|(_, library)| inside(library, target))
                else {
                    continue;
                };
                if count == MAX_CROSS_CALLS_PER_APP {
                    truncated = true;
                    break;
                }
                count += 1;
                let symbol = library
                    .symbols
                    .binary_search_by_key(&target, |(address, _)| *address)
                    .ok()
                    .map(|position| library.symbols[position].1.clone());
                calls.push(CrossCall {
                    from_child: first_index + index,
                    site,
                    target,
                    library_child: first_index + library_index,
                    symbol,
                });
            }
        }
    }
    (calls, truncated)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal thin arm64 Mach-O: one executable `__TEXT` segment with
    /// `code`, an optional LC_ID_DYLIB name and an LC_UUID.
    pub(crate) fn macho(
        filetype: macho::FileType,
        vmaddr: u64,
        code: &[u8],
        name: Option<&str>,
        uuid: u8,
    ) -> Vec<u8> {
        let mut commands = Vec::new();
        let mut count = 0;
        // LC_SEGMENT_64 with no sections: 72 bytes.
        let text_offset = 0x1000_u64;
        let mut segment = Vec::new();
        segment.extend(0x19_u32.to_le_bytes());
        segment.extend(72_u32.to_le_bytes());
        let mut segname = [0_u8; 16];
        segname[..6].copy_from_slice(b"__TEXT");
        segment.extend(segname);
        segment.extend(vmaddr.to_le_bytes());
        segment.extend((code.len() as u64).next_multiple_of(0x1000).to_le_bytes());
        segment.extend(text_offset.to_le_bytes());
        segment.extend((code.len() as u64).to_le_bytes());
        segment.extend(5_u32.to_le_bytes()); // maxprot r-x
        segment.extend(5_u32.to_le_bytes()); // initprot r-x
        segment.extend(0_u32.to_le_bytes());
        segment.extend(0_u32.to_le_bytes());
        commands.extend(segment);
        count += 1;
        let mut uuid_command = 0x1b_u32.to_le_bytes().to_vec();
        uuid_command.extend(24_u32.to_le_bytes());
        uuid_command.extend([uuid; 16]);
        commands.extend(uuid_command);
        count += 1;
        if let Some(name) = name {
            let mut path = name.as_bytes().to_vec();
            path.push(0);
            let size = (24 + path.len()).next_multiple_of(8);
            let mut command = 0xd_u32.to_le_bytes().to_vec();
            command.extend((size as u32).to_le_bytes());
            command.extend(24_u32.to_le_bytes());
            command.extend([0; 12]);
            command.extend(path);
            command.resize(size, 0);
            commands.extend(command);
            count += 1;
        }
        let mut image = Vec::new();
        image.extend(macho::MH_MAGIC_64.to_le_bytes());
        image.extend(macho::CPU_TYPE_ARM64.0.to_le_bytes());
        image.extend(0_u32.to_le_bytes());
        image.extend(filetype.0.to_le_bytes());
        image.extend((count as u32).to_le_bytes());
        image.extend((commands.len() as u32).to_le_bytes());
        image.extend(0_u32.to_le_bytes());
        image.extend(0_u32.to_le_bytes());
        image.extend(commands);
        image.resize(text_offset as usize, 0);
        image.extend_from_slice(code);
        image.resize(image.len().next_multiple_of(0x1000), 0);
        image
    }

    /// A legion2 SEP image: boot region, header with two apps, a Mach-O
    /// shared library and a Mach-O app calling into it.
    pub(crate) fn sample() -> Vec<u8> {
        let mut image = vec![0_u8; 0x4000];
        image[..4].copy_from_slice(&0x1400_0100_u32.to_le_bytes());
        let marker = 0x408;
        image[marker - 8..marker - 4].copy_from_slice(&4_u32.to_le_bytes());
        image[marker - 4..marker].copy_from_slice(&0x1000_u32.to_le_bytes());
        image[marker..marker + 16].copy_from_slice(LEGION_MARKER);
        let library_offset = 0x4000_u64;
        let library_vm = 0x1_0010_0000_u64; // within BL range of the app
        let ret = 0xd65f_03c0_u32.to_le_bytes();
        let library = macho(
            macho::MH_DYLIB,
            library_vm,
            &ret.repeat(4),
            Some("/usr/lib/libSEP.dylib"),
            0x11,
        );
        let app_offset = library_offset + library.len() as u64;
        let app_vm = 0x1_0000_0000_u64;
        // __TEXT maps file offset 0x1000 at the segment address: BL from app_vm + 4 to library_vm + 8.
        let site = app_vm + 4;
        let target = library_vm + 8;
        let bl = 0x9400_0000 | ((((target as i64 - site as i64) / 4) as u32) & 0x03ff_ffff);
        let mut code = ret.to_vec();
        code.extend(bl.to_le_bytes());
        code.extend(ret);
        let app = macho(macho::MH_EXECUTE, app_vm, &code, None, 0x22);
        // Header at 0x1000: init name, two app records (one Mach-O, one raw).
        let header = 0x1000;
        image[header + HEADER_INIT_NAME..header + HEADER_INIT_NAME + 16]
            .copy_from_slice(b"SEPOS           ");
        image[header + HEADER_APP_COUNT..header + HEADER_APP_COUNT + 4]
            .copy_from_slice(&2_u32.to_le_bytes());
        let mut record = |index: usize, fields: [u64; 6], name: &[u8; 16], uuid: u8| {
            let at = header + HEADER_APPS + index * APP_RECORD;
            for (slot, value) in fields.iter().enumerate() {
                image[at + slot * 8..at + slot * 8 + 8].copy_from_slice(&value.to_le_bytes());
            }
            image[at + 0x50..at + 0x60].copy_from_slice(name);
            image[at + 0x60..at + 0x70].copy_from_slice(&[uuid; 16]);
        };
        record(
            0,
            [app_offset, app.len() as u64, app_offset, 0, app_vm, 0],
            b"sks             ",
            0x33,
        );
        record(
            1,
            [0x2000, 0x1000, 0x3000, 0x1000, 0x5000_0000, 0x5000_0010],
            b"sbio\0\0\0\0\0\0\0\0\0\0\0\0",
            0x44,
        );
        image.extend(library);
        image.extend(app);
        image
    }

    #[test]
    fn a_segment_file_range_past_u64_is_not_an_image() {
        let ret = 0xd65f_03c0_u32.to_le_bytes();
        let mut image = macho(macho::MH_EXECUTE, 0x1_0000_0000, &ret, None, 0x22);
        assert!(parse_macho(&image, 0).is_some());
        // LC_SEGMENT_64 follows the 32-byte header: fileoff at 72, filesize at 80.
        image[72..80].copy_from_slice(&(u64::MAX - 0xfff).to_le_bytes());
        image[80..88].copy_from_slice(&0x2000_u64.to_le_bytes());
        assert!(parse_macho(&image, 0).is_none());
        let mut firmware = sample();
        let at = firmware.len();
        firmware.extend(image);
        assert!(parse_macho(&firmware, at).is_none());
        let report = inspect(&firmware);
        assert_eq!(report.kind, "sep_firmware");
        assert!(
            report
                .children
                .iter()
                .all(|child| child.file_offset != at as u64)
        );
    }

    #[test]
    fn splits_sep_firmware_into_kernel_apps_and_libraries() {
        let image = sample();
        assert!(looks_like_sep_firmware(&image));
        let report = inspect(&image);
        assert_eq!(report.kind, "sep_firmware");
        let legion = report.legion.as_ref().unwrap();
        assert_eq!((legion.subversion, legion.header_offset), (4, 0x1000));
        let AppTable::Decoded {
            apps, init_name, ..
        } = &report.app_table
        else {
            panic!("app table not decoded: {:?}", report.app_table);
        };
        assert_eq!(init_name, "SEPOS");
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[1].name, "sbio");
        let summary: Vec<_> = report
            .children
            .iter()
            .map(|child| {
                (
                    child.role,
                    child.format,
                    child.name.clone(),
                    child.file_offset,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("kernel_or_root", "raw", None, 0),
                ("app", "raw", Some("sbio".to_owned()), 0x2000),
                (
                    "shared_library",
                    "macho",
                    Some("/usr/lib/libSEP.dylib".to_owned()),
                    0x4000
                ),
                ("app", "macho", Some("sks".to_owned()), 0x6000),
            ]
        );
        assert_eq!(
            report.children[3].uuid.as_deref(),
            Some("22".repeat(16).as_str())
        );
        assert_eq!(report.children[3].segments[0].address, 0x1_0000_0000);
        assert_eq!(report.children[3].segments[0].file_offset, 0x7000);
        assert_eq!(report.cross_image_calls.len(), 1);
        let call = &report.cross_image_calls[0];
        assert_eq!((call.from_child, call.library_child), (3, 2));
        assert_eq!(call.target, 0x1_0010_0008);

        // A corrupted app count is reported, not guessed.
        let mut broken = image.clone();
        broken[0x1000 + HEADER_APP_COUNT..0x1000 + HEADER_APP_COUNT + 4]
            .copy_from_slice(&9999_u32.to_le_bytes());
        let report = inspect(&broken);
        assert!(matches!(report.app_table, AppTable::Unrecognized { .. }));
        assert_eq!(report.status, "partial");
        assert_eq!(report.children.len(), 3);
    }
}
