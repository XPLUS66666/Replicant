use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::artifact::{FatSlice, read_macho_slice};
use crate::image::{Image, ImageInfo};
use crate::{native_view, store};

const MAGIC: &[u8; 8] = b"ZWMSV001";
const VIEW_BYTES: usize = 80;
pub const MAX_SLICE_PAGE_BYTES: usize = 65_536;

/// A stable identity for one architecture slice of a verified universal binary.
#[derive(Debug, Serialize)]
pub struct MachoSliceView {
    pub parent_binary_id: String,
    pub index: usize,
}

#[derive(Serialize)]
pub struct MachoSliceSelection {
    pub view: MachoSliceView,
    pub slice: FatSlice,
    pub image: ImageInfo,
}

#[derive(Serialize)]
pub struct MachoSliceBytes {
    pub offset: u64,
    pub file_offset: u64,
    pub slice_size: u64,
    pub next_offset: Option<u64>,
    pub data_base64: String,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub fn read(path: &Path) -> Result<Option<MachoSliceView>> {
    let mut file = File::open(path)?;
    if native_view::read_prefix(&mut file)?.is_some_and(|prefix| has_magic(&prefix)) {
        return read_body(&mut file).map(Some);
    }
    Ok(None)
}

pub(crate) fn read_body(file: &mut File) -> Result<MachoSliceView> {
    ensure!(
        file.metadata()?.len() == VIEW_BYTES as u64,
        "invalid Mach-O slice view size"
    );
    let mut encoded = [0; VIEW_BYTES - MAGIC.len()];
    file.read_exact(&mut encoded)?;
    let parent_binary_id = std::str::from_utf8(&encoded[..64])?;
    store::validate_binary_id(parent_binary_id)?;
    ensure!(
        !parent_binary_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase()),
        "noncanonical Mach-O slice view digest"
    );
    let index = u64::from_le_bytes(encoded[64..].try_into().unwrap());
    Ok(MachoSliceView {
        parent_binary_id: parent_binary_id.to_owned(),
        index: usize::try_from(index).context("Mach-O slice index exceeds platform range")?,
    })
}

/// Publish a descriptor after validating the selected image in a verified parent.
pub fn select(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    index: usize,
) -> Result<(store::Snapshot, MachoSliceSelection)> {
    store::validate_binary_id(parent_binary_id)?;
    let (image, slice) = Image::open_macho_slice(parent, index)?;
    let view = MachoSliceView {
        parent_binary_id: parent_binary_id.to_ascii_lowercase(),
        index,
    };
    let mut encoded = [0; VIEW_BYTES];
    encoded[..8].copy_from_slice(MAGIC);
    encoded[8..72].copy_from_slice(view.parent_binary_id.as_bytes());
    encoded[72..].copy_from_slice(&u64::try_from(index)?.to_le_bytes());
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((
        snapshot,
        MachoSliceSelection {
            view,
            slice,
            image: image.info,
        },
    ))
}

/// Read an original slice-relative byte range from a verified parent snapshot.
pub fn read_bytes(
    parent: &Path,
    index: usize,
    offset: u64,
    limit: usize,
) -> Result<MachoSliceBytes> {
    ensure!(
        (1..=MAX_SLICE_PAGE_BYTES).contains(&limit),
        "Mach-O slice byte limit must be 1..={MAX_SLICE_PAGE_BYTES}"
    );
    let mut file = File::open(parent)?;
    let slice = read_macho_slice(&mut file, index)?;
    ensure!(
        offset <= slice.size,
        "Mach-O slice byte offset out of range"
    );
    let file_offset = slice.offset + offset;
    let length = (slice.size - offset).min(limit as u64);
    let mut bytes = vec![0; length as usize];
    file.seek(SeekFrom::Start(file_offset))?;
    file.read_exact(&mut bytes)?;
    let end = offset + length;
    Ok(MachoSliceBytes {
        offset,
        file_offset,
        slice_size: slice.size,
        next_offset: (end < slice.size).then_some(end),
        data_base64: STANDARD.encode(bytes),
    })
}
