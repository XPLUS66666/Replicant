use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Result, ensure};
use serde::Serialize;

pub(super) const DEFAULT_SCAN_BYTES: u64 = 1024 * 1024;
pub(super) const DEFAULT_SCAN_LIMIT: usize = 32;
const MAX_SCAN_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SCAN_LIMIT: usize = 64;
const MAX_SIGNATURE_CHECKS: usize = 1024;

#[derive(Debug, Serialize)]
pub struct MediaScanPage<T> {
    pub status: &'static str,
    pub source_bytes: u64,
    pub offset: u64,
    pub scanned_until: u64,
    pub next_offset: Option<u64>,
    /// Each candidate has a validated header and extent. Its membership in
    /// the parent is inferred by scanning rather than from a directory.
    pub candidates: Vec<T>,
}

/// Scan candidate starts in a bounded region. A validated record may end
/// beyond the region, and its declared extent is skipped in subsequent pages.
pub(super) fn scan<T>(
    path: &Path,
    offset: u64,
    scan_bytes: u64,
    limit: usize,
    format: &str,
    signature: fn(&[u8]) -> bool,
    mut probe: impl FnMut(&mut File, u64, u64) -> Result<Option<(u64, T)>>,
) -> Result<MediaScanPage<T>> {
    ensure!(
        (1..=MAX_SCAN_BYTES).contains(&scan_bytes),
        "{format} scan_bytes must be between 1 and {MAX_SCAN_BYTES}"
    );
    ensure!(
        (1..=MAX_SCAN_LIMIT).contains(&limit),
        "{format} page limit must be between 1 and {MAX_SCAN_LIMIT}"
    );
    let mut file = File::open(path)?;
    let source_bytes = file.metadata()?.len();
    ensure!(
        offset <= source_bytes,
        "{format} scan offset exceeds the source size"
    );
    let candidate_end = source_bytes.saturating_sub(3);
    let window_end = offset.saturating_add(scan_bytes).min(candidate_end);
    let mut cursor = offset;
    let mut candidates = Vec::new();
    if cursor < window_end {
        // Include three lookahead bytes for a four-byte signature whose
        // first byte is the last start in the window.
        let read_end = window_end + 3;
        let mut window = vec![0; (read_end - offset) as usize];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut window)?;
        let mut signature_checks = 0;
        while cursor < window_end {
            let start = cursor;
            let index = (cursor - offset) as usize;
            cursor += 1;
            if !signature(&window[index..index + 4]) {
                continue;
            }
            signature_checks += 1;
            if let Some((end, candidate)) = probe(&mut file, start, source_bytes)? {
                ensure!(
                    start < end && end <= source_bytes,
                    "{format} record returned an invalid extent"
                );
                cursor = end;
                candidates.push(candidate);
            }
            if candidates.len() == limit || signature_checks == MAX_SIGNATURE_CHECKS {
                break;
            }
        }
    }
    let next_offset = (cursor < candidate_end).then_some(cursor);
    Ok(MediaScanPage {
        status: if next_offset.is_some() {
            "partial"
        } else {
            "complete"
        },
        source_bytes,
        offset,
        scanned_until: cursor,
        next_offset,
        candidates,
    })
}
