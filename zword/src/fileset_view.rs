use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::{image::Image, native_view, store};

pub use crate::native_view::ImageSource;

const MAGIC: &[u8; 8] = b"ZWFSV001";
const VIEW_BYTES: usize = 80;

/// A stable identity for one embedded image, retaining its original collection.
#[derive(Debug, Serialize)]
pub struct FilesetView {
    pub parent_binary_id: String,
    pub ordinal: usize,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub fn read(path: &Path) -> Result<Option<FilesetView>> {
    let mut file = File::open(path)?;
    if native_view::read_prefix(&mut file)?.is_some_and(|prefix| has_magic(&prefix)) {
        return read_body(&mut file).map(Some);
    }
    Ok(None)
}

pub(crate) fn read_body(file: &mut File) -> Result<FilesetView> {
    ensure!(
        file.metadata()?.len() == VIEW_BYTES as u64,
        "invalid fileset view size"
    );
    let mut encoded = [0; VIEW_BYTES - MAGIC.len()];
    file.read_exact(&mut encoded)?;
    let parent_binary_id = std::str::from_utf8(&encoded[..64])?;
    store::validate_binary_id(parent_binary_id)?;
    ensure!(
        parent_binary_id
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase()),
        "noncanonical fileset view digest"
    );
    let ordinal = u64::from_le_bytes(encoded[64..].try_into().unwrap());
    Ok(FilesetView {
        parent_binary_id: parent_binary_id.to_owned(),
        ordinal: usize::try_from(ordinal).context("fileset ordinal exceeds platform range")?,
    })
}

/// Publish the view descriptor after validating the image in a verified parent.
pub fn select(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    ordinal: usize,
) -> Result<(store::Snapshot, FilesetView)> {
    store::validate_binary_id(parent_binary_id)?;
    Image::open_fileset_image(parent, ordinal)?;
    let view = FilesetView {
        parent_binary_id: parent_binary_id.to_ascii_lowercase(),
        ordinal,
    };
    let mut encoded = [0; VIEW_BYTES];
    encoded[..8].copy_from_slice(MAGIC);
    encoded[8..72].copy_from_slice(view.parent_binary_id.as_bytes());
    encoded[72..].copy_from_slice(&u64::try_from(ordinal)?.to_le_bytes());
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((snapshot, view))
}
