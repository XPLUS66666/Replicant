//! Bounded inventory of an IPSW's outer ZIP directory.
//!
//! Names are classified as candidates only. This module does not mount disk
//! images, decode IMG4 payloads, or inspect encrypted firmware components.

use std::{fs::File, path::Path};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use zip::{read::Config as ZipConfig, unstable::read::ZipIterable};

const MAX_PAGE_SIZE: usize = 1_000;
const MAX_MEMBER_PATH_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Directory,
    BuildManifest,
    RestoreManifest,
    DiskImage,
    Kernelcache,
    DyldSharedCache,
    Img4Payload,
    FirmwarePayload,
    PropertyList,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierFormat {
    Directory,
    Dmg,
    Aea,
    Img4,
    Im4p,
    Plist,
    Other,
}

#[derive(Debug, Serialize)]
pub struct IpswMember {
    pub index: usize,
    pub archive_path: String,
    pub member_path: String,
    pub declared_size: u64,
    pub declared_compressed_size: u64,
    pub component: ComponentKind,
    pub carrier: CarrierFormat,
}

#[derive(Debug, Serialize)]
pub struct IpswInventory {
    pub archive_path: String,
    pub archive_size: u64,
    pub total_entries: usize,
    pub offset: usize,
    pub returned: usize,
    pub has_more: bool,
    pub classification_basis: &'static str,
    pub nested_content_inspected: bool,
    pub entries: Vec<IpswMember>,
}

/// Return a page of outer IPSW ZIP members. Member bytes are never decompressed.
pub fn inventory(path: &Path, offset: usize, limit: usize) -> Result<IpswInventory> {
    if limit > MAX_PAGE_SIZE {
        bail!("IPSW page limit exceeds {MAX_PAGE_SIZE}");
    }
    let original = path
        .canonicalize()
        .with_context(|| format!("opening {}", path.display()))?;
    let archive_size = original.metadata()?.len();
    let file = File::open(&original)?;
    let mut zip =
        ZipIterable::try_new(file, ZipConfig::default()).context("parsing IPSW ZIP directory")?;
    let total_entries = zip.len();
    let end = offset.saturating_add(limit).min(total_entries);
    let mut entries = Vec::with_capacity(end.saturating_sub(offset));
    let archive_path = original.display().to_string();
    for (index, member) in zip
        .files()?
        .enumerate()
        .skip(offset)
        .take(end.saturating_sub(offset))
    {
        let member = member?;
        let member_path = member.name()?.into_owned();
        if member_path.len() > MAX_MEMBER_PATH_BYTES {
            bail!("IPSW member {index} path exceeds {MAX_MEMBER_PATH_BYTES} bytes");
        }
        let carrier = carrier_format(&member_path, member.is_dir());
        entries.push(IpswMember {
            index,
            archive_path: archive_path.clone(),
            component: classify(&member_path, member.is_dir()),
            carrier,
            member_path,
            declared_size: member.size(),
            declared_compressed_size: member.compressed_size(),
        });
    }
    Ok(IpswInventory {
        archive_path,
        archive_size,
        total_entries,
        offset,
        returned: entries.len(),
        has_more: end < total_entries,
        classification_basis: "outer_zip_member_path",
        nested_content_inspected: false,
        entries,
    })
}

pub fn classify(path: &str, is_directory: bool) -> ComponentKind {
    if is_directory {
        return ComponentKind::Directory;
    }
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name == "buildmanifest.plist" {
        ComponentKind::BuildManifest
    } else if name == "restore.plist" {
        ComponentKind::RestoreManifest
    } else if name.contains("kernelcache") {
        ComponentKind::Kernelcache
    } else if name.starts_with("dyld_shared_cache") {
        ComponentKind::DyldSharedCache
    } else if name.ends_with(".dmg") || name.ends_with(".dmg.aea") {
        ComponentKind::DiskImage
    } else if name.ends_with(".img4") || name.ends_with(".im4p") {
        ComponentKind::Img4Payload
    } else if lower.starts_with("firmware/") {
        ComponentKind::FirmwarePayload
    } else if name.ends_with(".plist") {
        ComponentKind::PropertyList
    } else {
        ComponentKind::Other
    }
}

pub fn carrier_format(path: &str, is_directory: bool) -> CarrierFormat {
    if is_directory {
        return CarrierFormat::Directory;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".dmg.aea") {
        CarrierFormat::Aea
    } else if lower.ends_with(".dmg") {
        CarrierFormat::Dmg
    } else if lower.ends_with(".img4") {
        CarrierFormat::Img4
    } else if lower.ends_with(".im4p") {
        CarrierFormat::Im4p
    } else if lower.ends_with(".plist") {
        CarrierFormat::Plist
    } else {
        CarrierFormat::Other
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Write,
        time::{SystemTime, UNIX_EPOCH},
    };

    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;

    #[test]
    fn pages_outer_members_and_preserves_component_paths() -> Result<()> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zword-ipsw-test-{}-{nonce}.ipsw",
            std::process::id()
        ));
        let result = (|| -> Result<()> {
            let file = File::create(&path)?;
            let mut writer = ZipWriter::new(file);
            let options = SimpleFileOptions::default();
            for name in [
                "BuildManifest.plist",
                "Firmware/kernelcache.release.im4p",
                "038-12345-001.dmg",
                "141-12228-174.dmg.aea",
            ] {
                writer.start_file(name, options)?;
                writer.write_all(b"sample")?;
            }
            writer.finish()?;

            let first = inventory(&path, 0, 2)?;
            assert_eq!(first.total_entries, 4);
            assert_eq!(first.returned, 2);
            assert!(first.has_more);
            assert_eq!(first.entries[0].component, ComponentKind::BuildManifest);
            assert_eq!(first.entries[1].component, ComponentKind::Kernelcache);
            assert_eq!(first.entries[1].carrier, CarrierFormat::Im4p);
            assert_eq!(
                first.entries[1].member_path,
                "Firmware/kernelcache.release.im4p"
            );

            let second = inventory(&path, 2, 2)?;
            assert_eq!(second.returned, 2);
            assert!(!second.has_more);
            assert_eq!(second.entries[0].component, ComponentKind::DiskImage);
            assert_eq!(second.entries[0].carrier, CarrierFormat::Dmg);
            assert_eq!(second.entries[1].component, ComponentKind::DiskImage);
            assert_eq!(second.entries[1].carrier, CarrierFormat::Aea);
            Ok(())
        })();
        let _ = fs::remove_file(&path);
        result
    }
}
