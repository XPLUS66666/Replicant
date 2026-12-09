//! Component discovery inside IPSW and OTA archives.
//!
//! One bounded call answers "what is in this firmware archive and how do I
//! open each piece?": every ZIP member is classified by its path and by the
//! first bytes of its decompressed stream (Mach-O, dyld cache, IM4P with its
//! four-character type, AEA, pbzx, Apple Archive, UDIF disk image, xz, ...),
//! paired with the metadata files that describe it (`.root_hash`,
//! `.trustcache`, `.mtree`, `.integrity_catalog`), and given the sequence of
//! zword tools that opens it.
//!
//! Roles come from observed sources only: `Restore.plist`
//! (`SystemRestoreImageFileSystems`, `DeviceMap`, `SupportedProductTypes`)
//! and member paths. Per-identity roles from `BuildManifest.plist` (for
//! example `Cryptex1,SystemOS`) are supplied by the BuildManifest mapping
//! when available through [`components_with_roles`].

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, bail};
use quick_xml::{Reader, events::Event};
use serde::Serialize;
use zip::{read::Config as ZipConfig, unstable::read::ZipIterable};

use crate::{aea, apple_archive, dmg, pbzx, pbzx_xz};

pub const MAX_COMPONENT_PAGE: usize = 512;
const PEEK_BYTES: usize = 64;
const MAX_PLIST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct ComponentPage {
    pub status: &'static str,
    pub archive_path: String,
    pub total_members: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub devices: Vec<DeviceEntry>,
    pub product_version: Option<String>,
    pub product_build: Option<String>,
    pub components: Vec<Component>,
    /// Counts of every member kind across the whole archive (not just this page).
    pub kind_counts: std::collections::BTreeMap<String, usize>,
    pub role_basis: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceEntry {
    pub product_types: Vec<String>,
    pub board_config: Option<String>,
    pub chip_id: Option<u64>,
    pub board_id: Option<u64>,
    pub platform: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Component {
    pub index: usize,
    pub member_path: String,
    pub declared_size: u64,
    pub compressed_size: u64,
    /// Classification, e.g. `disk_image`, `encrypted_disk_image`, `coprocessor_firmware`.
    pub kind: &'static str,
    /// Wrapper observed in the first decompressed bytes, e.g. `im4p`, `aea`, `macho`.
    pub wrapper: Option<&'static str>,
    pub im4p_type: Option<String>,
    pub encrypted: Option<bool>,
    pub roles: Vec<String>,
    /// Board configurations whose BuildManifest identities use this member.
    pub boards: Vec<String>,
    /// Metadata members that describe this component (seal hashes, trust caches).
    pub related: Vec<String>,
    /// zword tool calls that open this component, in order.
    pub open_with: Vec<&'static str>,
    pub note: Option<&'static str>,
}

struct Member {
    path: String,
    is_dir: bool,
    size: u64,
    compressed_size: u64,
    header_start: u64,
    compression: zip::CompressionMethod,
}

/// Page components of a firmware ZIP (IPSW or OTA). Roles come from the
/// BuildManifest identities (component names such as `Cryptex1,SystemOS`,
/// with the boards that use them) when the package has a manifest.
pub fn components(path: &Path, offset: usize, limit: usize, peek: bool) -> Result<ComponentPage> {
    let (roles, boards) = manifest_roles(path);
    let mut page = components_with_roles(path, offset, limit, peek, &roles)?;
    for component in &mut page.components {
        if let Some(list) = boards.get(&component.member_path) {
            component.boards = list.clone();
        }
    }
    Ok(page)
}

/// Member path -> manifest component names, and member path -> board configs.
fn manifest_roles(path: &Path) -> (HashMap<String, Vec<String>>, HashMap<String, Vec<String>>) {
    use crate::build_manifest::{self, FirmwareTree, IdentityFilter};
    let mut roles: HashMap<String, Vec<String>> = HashMap::new();
    let mut boards: HashMap<String, Vec<String>> = HashMap::new();
    let Ok(tree) = FirmwareTree::open(path) else {
        return (roles, boards);
    };
    let Ok(report) = build_manifest::components(
        &tree,
        &IdentityFilter::default(),
        false,
        0,
        0,
        build_manifest::MAX_PAGE,
    ) else {
        return (roles, boards);
    };
    for identity in &report.identities {
        for component in &identity.components {
            let Some(member) = &component.path else {
                continue;
            };
            let names = roles.entry(member.clone()).or_default();
            if !names.contains(&component.name) {
                names.push(component.name.clone());
            }
            if let Some(board) = &identity.board_config {
                let list = boards.entry(member.clone()).or_default();
                if !list.contains(board) {
                    list.push(board.clone());
                }
            }
        }
    }
    (roles, boards)
}

/// As [`components`], with additional roles keyed by member path (for example
/// BuildManifest identity names).
pub fn components_with_roles(
    path: &Path,
    offset: usize,
    limit: usize,
    peek: bool,
    extra_roles: &HashMap<String, Vec<String>>,
) -> Result<ComponentPage> {
    if !(1..=MAX_COMPONENT_PAGE).contains(&limit) {
        bail!("component page limit must be 1..={MAX_COMPONENT_PAGE}");
    }
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let file_len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut zip =
        ZipIterable::try_new(file, ZipConfig::default()).context("parsing ZIP directory")?;
    let total_members = zip.len();
    // The member count is declared by the end-of-central-directory record;
    // reserve no more entries than the file could hold (each central
    // directory header is at least 46 bytes). The vector still grows to
    // every member actually listed.
    let mut members =
        Vec::with_capacity(total_members.min(usize::try_from(file_len / 46).unwrap_or(usize::MAX)));
    for member in zip.files()? {
        let member = member?;
        members.push(Member {
            path: member.name()?.into_owned(),
            is_dir: member.is_dir(),
            size: member.size(),
            compressed_size: member.compressed_size(),
            header_start: member.header_start(),
            compression: member.compression(),
        });
    }
    let mut page = ComponentPage {
        status: "complete",
        archive_path: path.display().to_string(),
        total_members,
        offset,
        next_offset: None,
        devices: Vec::new(),
        product_version: None,
        product_build: None,
        components: Vec::new(),
        kind_counts: Default::default(),
        role_basis: if extra_roles.is_empty() {
            "restore_plist_and_member_paths"
        } else {
            "build_manifest_restore_plist_and_member_paths"
        },
    };
    let mut roles: HashMap<String, Vec<String>> = extra_roles.clone();
    if let Some(index) = members
        .iter()
        .position(|member| member.path == "Restore.plist")
    {
        let bytes = read_member(path, index, MAX_PLIST_BYTES)?;
        let restore = parse_restore_plist(&bytes);
        page.devices = restore.devices;
        page.product_version = restore.product_version;
        page.product_build = restore.product_build;
        for name in restore.system_filesystems {
            roles
                .entry(name)
                .or_default()
                .push("system_restore_filesystem".into());
        }
    }
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for member in &members {
        *counts
            .entry(classify(&member.path, member.is_dir, None).0)
            .or_default() += 1;
    }
    page.kind_counts = counts
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let end = offset.saturating_add(limit).min(total_members);
    page.next_offset = (end < total_members).then_some(end);
    if offset >= end {
        return Ok(page);
    }
    // Search only firmware paths for companion prefixes, but report
    // matching entries in their original ZIP directory order.
    let mut firmware_paths: Vec<_> = members
        .iter()
        .enumerate()
        .filter_map(|(index, member)| {
            member
                .path
                .strip_prefix("Firmware/")
                .map(|path| (path, index))
        })
        .collect();
    firmware_paths.sort_unstable();
    let mut peek_file = if peek { File::open(path).ok() } else { None };
    for (index, member) in (offset..end).zip(&members[offset..end]) {
        let name = &member.path;
        let head = if !member.is_dir && member.size > 0 {
            peek_file
                .as_mut()
                .and_then(|file| peek_member(file, member))
        } else {
            None
        };
        let (kind, wrapper, im4p_type) = classify(name, member.is_dir, head.as_deref());
        let prefix = format!("{name}.");
        let first = firmware_paths.partition_point(|&(path, _)| path < prefix.as_str());
        let mut related_indices: Vec<_> = firmware_paths[first..]
            .iter()
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|&(_, index)| index)
            .collect();
        related_indices.sort_unstable();
        let related = related_indices
            .into_iter()
            .map(|index| members[index].path.clone())
            .collect();
        let encrypted = match wrapper {
            Some("aea") => Some(true),
            Some("im4p" | "macho" | "dyld_cache" | "pbzx" | "apple_archive" | "xz") => None,
            _ => None,
        };
        let mut member_roles = roles.get(name).cloned().unwrap_or_default();
        if let Some(base) = metadata_base(name) {
            member_roles.push(format!("metadata_for:{base}"));
        }
        page.components.push(Component {
            index,
            member_path: name.clone(),
            declared_size: member.size,
            compressed_size: member.compressed_size,
            kind,
            wrapper,
            im4p_type,
            encrypted,
            roles: member_roles,
            boards: Vec::new(),
            related,
            open_with: open_with(kind, wrapper),
            note: note(kind, wrapper),
        });
    }
    Ok(page)
}

/// Read the first decompressed bytes of a member straight from its local
/// header. The zip crate's member reader drains the whole member on drop,
/// which would inflate multi-gigabyte disk images just to peek at a magic.
fn peek_member(file: &mut File, member: &Member) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(member.header_start)).ok()?;
    let mut local = [0u8; 30];
    file.read_exact(&mut local).ok()?;
    if &local[..4] != b"PK\x03\x04" {
        return None;
    }
    let name = u64::from(u16::from_le_bytes([local[26], local[27]]));
    let extra = u64::from(u16::from_le_bytes([local[28], local[29]]));
    let data_start = member.header_start.checked_add(30 + name + extra)?;
    file.seek(SeekFrom::Start(data_start)).ok()?;
    let stored = file.take(member.compressed_size);
    let mut head = Vec::with_capacity(PEEK_BYTES);
    let result = match member.compression {
        zip::CompressionMethod::Stored => stored.take(PEEK_BYTES as u64).read_to_end(&mut head),
        zip::CompressionMethod::Deflated => flate2::read::DeflateDecoder::new(stored)
            .take(PEEK_BYTES as u64)
            .read_to_end(&mut head),
        _ => return None,
    };
    result.ok().map(|_| head)
}
fn metadata_base(name: &str) -> Option<String> {
    let rest = name.strip_prefix("Firmware/")?;
    for suffix in [".root_hash", ".trustcache", ".mtree", ".integrity_catalog"] {
        if let Some(base) = rest.strip_suffix(suffix)
            && (base.ends_with(".dmg") || base.ends_with(".dmg.aea"))
        {
            return Some(base.to_string());
        }
    }
    None
}

fn read_member(path: &Path, index: usize, limit: u64) -> Result<Vec<u8>> {
    let mut zip = ZipIterable::try_new(File::open(path)?, ZipConfig::default())?;
    let member = zip
        .files()?
        .nth(index)
        .context("member index out of range")??;
    if member.size() > limit {
        bail!("member exceeds the {limit}-byte read limit");
    }
    let mut handle = File::open(path)?;
    let mut reader = member.with_reader(&mut handle, Default::default())?;
    let mut bytes = Vec::new();
    (&mut reader).take(limit + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Peek-based wrapper identification of a member's first bytes.
pub fn identify_head(head: &[u8]) -> (Option<&'static str>, Option<String>) {
    if aea::is_aea(head) {
        return (Some("aea"), None);
    }
    if pbzx::is_pbzx(head) {
        return (Some("pbzx"), None);
    }
    if apple_archive::is_apple_archive(head) {
        return (Some("apple_archive"), None);
    }
    if pbzx_xz::is_xz(head) {
        return (Some("xz"), None);
    }
    if head.starts_with(b"dyld_v1") {
        return (Some("dyld_cache"), None);
    }
    if matches!(
        head.get(..4),
        Some(b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xca\xfe\xba\xbe")
    ) {
        return (Some("macho"), None);
    }
    if head.starts_with(b"bvx2") || head.starts_with(b"bvx1") || head.starts_with(b"bvxn") {
        return (Some("lzfse"), None);
    }
    if head.starts_with(b"PK\x03\x04") {
        return (Some("zip"), None);
    }
    if head.get(32..36) == Some(b"NXSB") {
        return (Some("apfs"), None);
    }
    if head.get(0x20..0x28) == Some(b"rkosftab") {
        return (Some("ftab"), None);
    }
    if let Some(tag) = im4p_type(head) {
        return (Some("im4p"), Some(tag));
    }
    (None, None)
}

/// The four-character type of an IM4P: `SEQUENCE { IA5String "IM4P", IA5String type, ... }`.
fn im4p_type(head: &[u8]) -> Option<String> {
    if head.first() != Some(&0x30) {
        return None;
    }
    let mut pos = 1;
    let first = *head.get(pos)?;
    pos += 1;
    if first & 0x80 != 0 {
        pos += usize::from(first & 0x7f);
    }
    if head.get(pos..pos + 6)? != b"\x16\x04IM4P" {
        return None;
    }
    pos += 6;
    if head.get(pos..pos + 2)? != b"\x16\x04" {
        return None;
    }
    let tag = head.get(pos + 2..pos + 6)?;
    tag.iter()
        .all(|b| b.is_ascii_graphic())
        .then(|| String::from_utf8_lossy(tag).into_owned())
}

/// Component kinds owned by other modules (boot chain, SEP, device tree, trust caches).
fn boot_chain_type(tag: &str) -> bool {
    matches!(
        tag,
        "ibot"
            | "ibec"
            | "ibss"
            | "illb"
            | "ibdt"
            | "sepi"
            | "rsep"
            | "dtre"
            | "rdtr"
            | "trst"
            | "rtsc"
            | "krnl"
            | "rkrn"
            | "logo"
            | "recm"
            | "rdsk"
            | "ftap"
            | "ftsp"
            | "isys"
            | "csys"
            | "trxm"
            | "sptm"
            | "stg1"
    ) || tag.starts_with("sep")
}

fn classify(
    name: &str,
    is_dir: bool,
    head: Option<&[u8]>,
) -> (&'static str, Option<&'static str>, Option<String>) {
    if is_dir {
        return ("directory", None, None);
    }
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let (wrapper, tag) = head.map(identify_head).unwrap_or((None, None));
    let kind = if lower.ends_with(".dmg.aea")
        || (lower.ends_with(".aea") && wrapper != Some("apple_archive"))
    {
        "encrypted_disk_image"
    } else if metadata_base(name).is_some() {
        "volume_metadata"
    } else if lower.ends_with(".dmg") {
        "disk_image"
    } else if file == "buildmanifest.plist" {
        "build_manifest"
    } else if file == "restore.plist" {
        "restore_manifest"
    } else if file.ends_with(".plist") {
        "property_list"
    } else if file.contains("kernelcache") {
        "kernelcache"
    } else if file.starts_with("dyld_shared_cache") || wrapper == Some("dyld_cache") {
        "dyld_shared_cache"
    } else if lower.contains("payloadv2/") || wrapper == Some("pbzx") {
        "ota_payload"
    } else if wrapper == Some("apple_archive") || file.ends_with(".aar") || file.ends_with(".yaa") {
        "apple_archive"
    } else if file.ends_with(".bbfw") {
        "baseband_firmware"
    } else if file.ends_with(".sefw") {
        "secure_element_firmware"
    } else if file == "ftab.bin" || wrapper == Some("ftab") {
        "firmware_table"
    } else if let Some(tag) = &tag {
        if boot_chain_type(tag) {
            "boot_chain_component"
        } else {
            "coprocessor_firmware"
        }
    } else if file.ends_with(".im4p") {
        if file.starts_with("ibot")
            || file.starts_with("iboot")
            || file.starts_with("llb")
            || file.starts_with("ibec")
            || file.starts_with("ibss")
            || file.starts_with("sep")
            || file.starts_with("devicetree")
            || file.starts_with("txm")
            || file.starts_with("sptm")
        {
            "boot_chain_component"
        } else {
            "coprocessor_firmware"
        }
    } else if wrapper == Some("macho") {
        "macho"
    } else if lower.starts_with("firmware/") {
        "firmware_blob"
    } else {
        "other"
    };
    (kind, wrapper, tag)
}

fn open_with(kind: &str, wrapper: Option<&str>) -> Vec<&'static str> {
    match (kind, wrapper) {
        ("encrypted_disk_image", _) => vec![
            "apple_platform(operation=aea_inspect, member=<path>)",
            "apple_platform(operation=aea_dmg_volume|aea_decrypt, member=<path>, aea_key|aea_private_key)",
            "apple_platform(operation=volumes)",
        ],
        ("disk_image", Some("apfs")) => vec![
            "materialize_member",
            "apple_platform(operation=volumes)",
            "apple_platform(operation=list|stat|read)",
        ],
        ("disk_image", Some("im4p")) => vec![
            "materialize_member",
            "materialize_img4_payload",
            "apple_platform(operation=volumes)",
            "apple_platform(operation=list|stat|read)",
        ],
        ("disk_image", _) => vec![
            "materialize_member",
            "materialize_dmg_volume",
            "apple_platform(operation=volumes)",
            "apple_platform(operation=list|stat|read)",
        ],
        ("kernelcache", _) => vec![
            "materialize_member",
            "decode_img4_payload",
            "inspect_artifact",
        ],
        ("coprocessor_firmware", _) | ("firmware_table", _) => vec![
            "materialize_member",
            "apple_platform(operation=firmware)",
            "decode_img4_payload",
            "find_functions",
            "decompile",
        ],
        ("boot_chain_component", _) => {
            vec![
                "materialize_member",
                "decode_img4_payload",
                "inspect_artifact",
            ]
        }
        ("ota_payload", _) | ("apple_archive", _) => vec![
            "materialize_member",
            "apple_platform(operation=identify)",
            "apple_platform(operation=archive_entry|decode_pbzx)",
        ],
        ("dyld_shared_cache", _) => vec!["materialize_member", "inspect_artifact"],
        ("macho", _) => vec![
            "materialize_member",
            "find_functions",
            "decompile",
            "xrefs",
            "callers",
            "start_sweep",
        ],
        ("directory", _) => Vec::new(),
        _ => vec!["materialize_member", "inspect_artifact"],
    }
}
fn note(kind: &str, wrapper: Option<&str>) -> Option<&'static str> {
    match (kind, wrapper) {
        ("encrypted_disk_image", _) => Some(
            "AEA-encrypted: profile 1 decrypts with a user-supplied key (aea_key, or aea_private_key for the fcs-response key wrap); zword never fetches keys",
        ),
        ("volume_metadata", _) => Some("seal or trust metadata for the named disk image"),
        ("boot_chain_component", _) => Some(
            "boot chain, SEP, device tree and trust caches are handled by the iBoot/SEP modules",
        ),
        _ => None,
    }
}

#[derive(Default)]
struct RestoreInfo {
    devices: Vec<DeviceEntry>,
    product_version: Option<String>,
    product_build: Option<String>,
    system_filesystems: Vec<String>,
}

/// Minimal XML property-list walk for the few keys of `Restore.plist` used here.
fn parse_restore_plist(bytes: &[u8]) -> RestoreInfo {
    parse_restore_plist_counted(bytes).0
}

/// As [`parse_restore_plist`], with the most bytes the event buffer held,
/// counted as source bytes (it holds one event at a time: it is cleared
/// before every read).
fn parse_restore_plist_counted(bytes: &[u8]) -> (RestoreInfo, usize) {
    let mut peak_buffer = 0;
    let mut info = RestoreInfo::default();
    let mut reader = Reader::from_reader(bytes);
    let mut path: Vec<String> = Vec::new();
    let mut last_key: Option<String> = None;
    let mut text_tag: Option<String> = None;
    let mut product_types = Vec::new();
    let mut buffer = Vec::new();
    let mut steps = 0;
    loop {
        steps += 1;
        if steps > 200_000 || path.len() > 32 {
            break;
        }
        // Cleared on every path, including the `continue`s below.
        buffer.clear();
        let carried = buffer.len();
        let start = reader.buffer_position();
        let event = reader.read_event_into(&mut buffer);
        // What the buffer holds now: anything carried plus this event.
        peak_buffer = peak_buffer.max(carried + (reader.buffer_position() - start) as usize);
        match event {
            Ok(Event::Start(start)) => {
                let tag = String::from_utf8_lossy(start.name().as_ref()).into_owned();
                match tag.as_str() {
                    "dict" | "array" => {
                        path.push(last_key.take().unwrap_or_default());
                        if tag == "dict"
                            && path.last().map(String::as_str) == Some("")
                            && path.iter().any(|p| p == "DeviceMap")
                        {
                            info.devices.push(DeviceEntry {
                                product_types: Vec::new(),
                                board_config: None,
                                chip_id: None,
                                board_id: None,
                                platform: None,
                            });
                        }
                    }
                    _ => text_tag = Some(tag),
                }
            }
            Ok(Event::End(end)) => {
                let tag = String::from_utf8_lossy(end.name().as_ref()).into_owned();
                if tag == "dict" || tag == "array" {
                    path.pop();
                }
                text_tag = None;
            }
            Ok(Event::Text(text)) => {
                let Some(tag) = &text_tag else { continue };
                let value = String::from_utf8_lossy(text.as_ref()).trim().to_string();
                if tag == "key" {
                    let parent = path.last().map(String::as_str).unwrap_or("");
                    if parent == "SystemRestoreImageFileSystems" {
                        info.system_filesystems.push(value.clone());
                    }
                    last_key = Some(value);
                    continue;
                }
                let key = last_key.take().unwrap_or_default();
                let parent = path.last().map(String::as_str).unwrap_or("");
                let in_device = path.iter().any(|p| p == "DeviceMap");
                match (key.as_str(), tag.as_str()) {
                    ("ProductVersion", "string") if path.len() == 1 => {
                        info.product_version = Some(value)
                    }
                    ("ProductBuildVersion", "string") if path.len() == 1 => {
                        info.product_build = Some(value)
                    }
                    ("", "string") if parent == "SupportedProductTypes" => {
                        product_types.push(value)
                    }
                    ("BoardConfig", "string") if in_device => {
                        if let Some(device) = info.devices.last_mut() {
                            device.board_config = Some(value);
                        }
                    }
                    ("Platform", "string") if in_device => {
                        if let Some(device) = info.devices.last_mut() {
                            device.platform = Some(value);
                        }
                    }
                    ("CPID", "integer") if in_device => {
                        if let Some(device) = info.devices.last_mut() {
                            device.chip_id = value.parse().ok();
                        }
                    }
                    ("BDID", "integer") if in_device => {
                        if let Some(device) = info.devices.last_mut() {
                            device.board_id = value.parse().ok();
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    for device in &mut info.devices {
        device.product_types = product_types.clone();
    }
    if info.devices.is_empty() && !product_types.is_empty() {
        info.devices.push(DeviceEntry {
            product_types,
            board_config: None,
            chip_id: None,
            board_id: None,
            platform: None,
        });
    }
    (info, peak_buffer)
}

/// Identify an Apple platform container at `path` (already a standalone file).
#[derive(Debug, Serialize)]
pub struct Identified {
    pub format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aea: Option<aea::AeaReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pbzx: Option<pbzx::PbzxReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apple_archive: Option<apple_archive::ArchivePage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<crate::rtkit::FirmwareReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmg_volumes: Option<Vec<DmgVolumeHint>>,
}

#[derive(Debug, Serialize)]
pub struct DmgVolumeHint {
    pub index: usize,
    pub first_sector: u64,
    pub sector_count: u64,
}

pub fn identify(path: &Path, offset: usize, limit: usize) -> Result<Identified> {
    let mut file = File::open(path)?;
    let mut head = [0u8; 64];
    let read = file.read(&mut head)?;
    let head = &head[..read];
    let mut result = Identified {
        format: "unknown",
        aea: None,
        pbzx: None,
        apple_archive: None,
        firmware: None,
        dmg_volumes: None,
    };
    let limit = limit.clamp(1, apple_archive::MAX_ENTRY_PAGE);
    if aea::is_aea(head) {
        result.format = "aea";
        result.aea = Some(aea::inspect(&mut file)?);
    } else if pbzx::is_pbzx(head) {
        result.format = "pbzx";
        result.pbzx = Some(pbzx::inspect(&mut file, 0, 16)?);
        let reader = PbzxReader::open(File::open(path)?)?;
        let mut peek = [0u8; 4];
        let mut probe = PbzxReader::open(File::open(path)?)?;
        if probe.read_exact(&mut peek).is_ok() && apple_archive::is_apple_archive(&peek) {
            result.apple_archive = Some(apple_archive::list(reader, offset, limit, 64 << 30));
        }
    } else if apple_archive::is_apple_archive(head) {
        result.format = "apple_archive";
        file.seek(SeekFrom::Start(0))?;
        result.apple_archive = Some(apple_archive::list(
            std::io::BufReader::new(file),
            offset,
            limit,
            64 << 30,
        ));
    } else if dmg::probe(&mut file)? {
        result.format = "udif_disk_image";
        let inspection = dmg::inspect(&mut file)?;
        result.dmg_volumes = Some(
            inspection
                .block_maps
                .entries
                .iter()
                .map(|map| DmgVolumeHint {
                    index: map.index,
                    first_sector: map.first_sector,
                    sector_count: map.sector_count,
                })
                .collect(),
        );
    } else {
        let report = crate::rtkit::inspect_path(path)?;
        result.format = "firmware";
        result.firmware = Some(report);
    }
    Ok(result)
}

/// Sequential reader over a pbzx stream that decodes one chunk at a time.
pub struct PbzxReader {
    file: File,
    chunk: Vec<u8>,
    position: usize,
    next_header: u64,
    end: u64,
    stored: Vec<u8>,
}

impl PbzxReader {
    pub fn open(mut file: File) -> Result<Self> {
        use std::io::{Seek, SeekFrom};
        let end = file.seek(SeekFrom::End(0))?;
        file.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; 12];
        file.read_exact(&mut header)?;
        if !pbzx::is_pbzx(&header) {
            bail!("missing pbzx magic");
        }
        Ok(Self {
            file,
            chunk: Vec::new(),
            position: 0,
            next_header: 12,
            end,
            stored: Vec::new(),
        })
    }

    fn fill(&mut self) -> std::io::Result<bool> {
        use std::io::{Error, ErrorKind, Seek, SeekFrom};
        if self.next_header >= self.end {
            return Ok(false);
        }
        self.file.seek(SeekFrom::Start(self.next_header))?;
        let mut header = [0u8; 16];
        self.file.read_exact(&mut header)?;
        let plain = u64::from_be_bytes(header[..8].try_into().unwrap());
        let stored = u64::from_be_bytes(header[8..].try_into().unwrap());
        if plain > pbzx::MAX_CHUNK_BYTES || stored > pbzx::MAX_CHUNK_BYTES || stored == 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "pbzx chunk exceeds 64 MiB",
            ));
        }
        self.stored.resize(stored as usize, 0);
        self.file.read_exact(&mut self.stored)?;
        self.chunk.clear();
        if pbzx_xz::is_xz(&self.stored) {
            pbzx_xz::decode(&self.stored, &mut self.chunk, plain as usize)
                .map_err(|error| Error::new(ErrorKind::InvalidData, error.to_string()))?;
        } else if stored == plain {
            self.chunk.extend_from_slice(&self.stored);
        } else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "pbzx chunk is neither xz nor raw",
            ));
        }
        if self.chunk.len() as u64 != plain {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "pbzx chunk size mismatch",
            ));
        }
        self.position = 0;
        self.next_header += 16 + stored;
        Ok(true)
    }
}

impl Read for PbzxReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.position >= self.chunk.len() {
            if !self.fill()? {
                return Ok(0);
            }
        }
        let count = buffer.len().min(self.chunk.len() - self.position);
        buffer[..count].copy_from_slice(&self.chunk[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_plain_apple_archive_from_start_and_rejects_truncated_entry() -> Result<()> {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apple_platform/payload.aar");
        let identified = identify(&path, 0, 10)?;
        assert_eq!(identified.format, "apple_archive");
        let page = identified.apple_archive.unwrap();
        assert_eq!(page.status, apple_archive::ArchiveStatus::Complete);
        assert_eq!(page.entries_scanned, 5);
        assert_eq!(page.entries.len(), 5);
        assert_eq!(page.entries[0].header_offset, 0);
        assert_eq!(page.entries[0].path.as_deref(), Some("usr"));
        assert_eq!(page.entries[4].path.as_deref(), Some("etc/motd"));
        let page = identify(&path, 2, 2)?.apple_archive.unwrap();
        assert_eq!(page.status, apple_archive::ArchiveStatus::Complete);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].path.as_deref(), Some("usr/lib/dyld"));
        assert_eq!(
            page.entries[1].path.as_deref(),
            Some("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e")
        );
        assert_eq!(page.next_offset, Some(4));

        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let truncated = std::env::temp_dir().join(format!(
            "zword-truncated-apple-archive-{}-{nonce}.aar",
            std::process::id()
        ));
        let result = (|| -> Result<()> {
            File::create(&truncated)?.write_all(b"AA01\x08\x00X")?;
            let identified = identify(&truncated, 0, 10)?;
            assert_eq!(identified.format, "apple_archive");
            let page = identified.apple_archive.unwrap();
            assert_eq!(page.status, apple_archive::ArchiveStatus::Failed);
            assert_eq!(page.entries_scanned, 0);
            assert_eq!(page.bytes_scanned, 7);
            assert!(
                page.reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("truncated entry header")
            );
            Ok(())
        })();
        let _ = std::fs::remove_file(&truncated);
        result
    }

    #[test]
    fn component_pages_keep_zip_order_and_peek_stored_and_deflated_members() -> Result<()> {
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};
        use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zword-component-test-{}-{nonce}.ipsw",
            std::process::id()
        ));
        let result = (|| -> Result<()> {
            let mut writer = ZipWriter::new(File::create(&path)?);
            for (name, method, bytes) in [
                (
                    "Firmware/base.dmg.zeta",
                    CompressionMethod::Stored,
                    &b"metadata"[..],
                ),
                ("base.dmg", CompressionMethod::Deflated, &b"AEA1"[..]),
                (
                    "kernel.bin",
                    CompressionMethod::Stored,
                    &b"\xcf\xfa\xed\xfe"[..],
                ),
                (
                    "Firmware/base.dmg.alpha.nested",
                    CompressionMethod::Deflated,
                    &b"metadata"[..],
                ),
                (
                    "Firmware/base.dmg.alpha",
                    CompressionMethod::Stored,
                    &b"metadata"[..],
                ),
                (
                    "Firmware/base.dmgx.unrelated",
                    CompressionMethod::Stored,
                    &b"metadata"[..],
                ),
            ] {
                writer.start_file(
                    name,
                    SimpleFileOptions::default().compression_method(method),
                )?;
                writer.write_all(bytes)?;
            }
            writer.finish()?;

            let page = components(&path, 1, 2, true)?;
            assert_eq!(page.total_members, 6);
            assert_eq!(page.next_offset, Some(3));
            assert_eq!(page.components.len(), 2);
            let disk = &page.components[0];
            assert_eq!((disk.index, disk.member_path.as_str()), (1, "base.dmg"));
            assert_eq!(disk.wrapper, Some("aea"));
            assert_eq!(disk.encrypted, Some(true));
            assert_eq!(
                disk.related,
                [
                    "Firmware/base.dmg.zeta",
                    "Firmware/base.dmg.alpha.nested",
                    "Firmware/base.dmg.alpha",
                ],
            );
            let kernel = &page.components[1];
            assert_eq!(
                (kernel.index, kernel.member_path.as_str()),
                (2, "kernel.bin")
            );
            assert_eq!(kernel.wrapper, Some("macho"));
            assert!(kernel.related.is_empty());

            let unpeeked = components(&path, 1, 2, false)?;
            assert_eq!(unpeeked.kind_counts, page.kind_counts);
            assert!(unpeeked.components.iter().all(|row| row.wrapper.is_none()));
            assert_eq!(unpeeked.components[0].related, disk.related);
            assert!(components(&path, 6, 2, true)?.components.is_empty());
            Ok(())
        })();
        let _ = std::fs::remove_file(&path);
        result
    }

    #[test]
    fn classifies_ipsw_members_by_path_and_peeked_bytes() {
        let im4p = b"\x30\x83\x01\x00\x00\x16\x04IM4P\x16\x04aopf\x16\x01x";
        let (kind, wrapper, tag) = classify("Firmware/AOP/aopfw.im4p", false, Some(im4p));
        assert_eq!(
            (kind, wrapper, tag.as_deref()),
            ("coprocessor_firmware", Some("im4p"), Some("aopf"))
        );
        let ibot = b"\x30\x83\x01\x00\x00\x16\x04IM4P\x16\x04ibot\x16\x01x";
        assert_eq!(
            classify("Firmware/all_flash/iBoot.im4p", false, Some(ibot)).0,
            "boot_chain_component"
        );
        assert_eq!(
            classify("141-1.dmg.aea", false, Some(b"AEA1\x01\0\0\0")).0,
            "encrypted_disk_image"
        );
        assert_eq!(
            classify("Firmware/141-1.dmg.root_hash", false, None).0,
            "volume_metadata"
        );
        assert_eq!(
            metadata_base("Firmware/141-1.dmg.aea.trustcache").as_deref(),
            Some("141-1.dmg.aea")
        );
        assert_eq!(
            classify("AssetData/payloadv2/payload.042", false, Some(b"pbzx\0")).0,
            "ota_payload"
        );
        assert_eq!(
            classify("x/dyld_shared_cache_arm64e", false, None).0,
            "dyld_shared_cache"
        );
    }

    #[test]
    fn restore_plist_yields_devices_and_system_filesystems() {
        let xml = br#"<?xml version="1.0"?><plist version="1.0"><dict>
<key>DeviceMap</key><array><dict><key>BDID</key><integer>12</integer><key>BoardConfig</key><string>v53ap</string><key>CPID</key><integer>33104</integer><key>Platform</key><string>t8150</string></dict></array>
<key>ProductBuildVersion</key><string>24B156</string><key>ProductVersion</key><string>27.2.1</string>
<key>SupportedProductTypes</key><array><string>iPhone18,1</string></array>
<key>SystemRestoreImageFileSystems</key><dict><key>a.dmg.aea</key><string>APFS</string><key>b.dmg.aea</key><string>APFS</string></dict>
</dict></plist>"#;
        let info = parse_restore_plist(xml);
        assert_eq!(info.devices.len(), 1);
        assert_eq!(info.devices[0].board_config.as_deref(), Some("v53ap"));
        assert_eq!(info.devices[0].chip_id, Some(33104));
        assert_eq!(info.devices[0].board_id, Some(12));
        assert_eq!(info.devices[0].product_types, ["iPhone18,1"]);
        assert_eq!(info.product_build.as_deref(), Some("24B156"));
        assert_eq!(info.system_filesystems, ["a.dmg.aea", "b.dmg.aea"]);
    }

    /// TP-L2: the `continue` paths (key text, text outside a value tag)
    /// left their event in the buffer, so the next event was appended to it.
    /// The buffer now holds exactly one event.
    #[test]
    fn restore_plist_buffer_holds_one_event_on_continue_paths() {
        let long = "A".repeat(4096);
        let mut xml = String::from("<plist><dict>");
        for _ in 0..16 {
            xml.push_str(&format!("<key>{long}</key><string>x</string>{long}"));
        }
        xml.push_str("</dict></plist>");
        let (_, peak) = parse_restore_plist_counted(xml.as_bytes());
        assert_eq!(peak, long.len(), "event buffer kept a skipped text event");
    }
}
