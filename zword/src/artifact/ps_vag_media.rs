use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use serde::Serialize;

use crate::ps_vag::{self, VagDecodeReport, VagError, VagInfo};

use super::{MAX_MATERIALIZED_BYTES, embedded_media, persist_generated};

pub const DEFAULT_VAG_SCAN_BYTES: u64 = embedded_media::DEFAULT_SCAN_BYTES;
pub const DEFAULT_VAG_SCAN_LIMIT: usize = embedded_media::DEFAULT_SCAN_LIMIT;
pub const DEFAULT_VAG_WAV_BYTES: u64 = 64 * 1024 * 1024;
pub type VagScanPage = embedded_media::MediaScanPage<VagInfo>;

pub fn scan_ps_vag(path: &Path, offset: u64, scan_bytes: u64, limit: usize) -> Result<VagScanPage> {
    embedded_media::scan(
        path,
        offset,
        scan_bytes,
        limit,
        "VAG",
        ps_vag::signature,
        |file, start, end| match ps_vag::inspect(file, start, end) {
            Ok(info) => Ok(Some((info.end_offset, info))),
            Err(VagError::Io(error)) => Err(error.into()),
            Err(_) => Ok(None),
        },
    )
}

#[derive(Debug, Serialize)]
pub struct MaterializedVag {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub media_type: &'static str,
    pub observed: VagInfo,
    pub decoded: VagDecodeReport,
}

/// Save one validated VAG record as a digest-addressed native-rate PCM WAV.
pub fn decode_ps_vag(
    path: &Path,
    offset: u64,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedVag> {
    ensure!(
        (1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes),
        "materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes"
    );
    let file = File::open(path)?;
    let source_bytes = file.metadata()?.len();
    let mut source = BufReader::new(file);
    let observed = ps_vag::inspect(&mut source, offset, source_bytes)?;
    let expected_size = observed.wav_bytes();
    if expected_size > max_bytes {
        return Err(VagError::OutputLimit.into());
    }
    let (path, size, sha256, decoded) = persist_generated(output_dir, expected_size, |output| {
        let mut wav = BufWriter::new(&mut *output);
        let decoded = ps_vag::decode_wav(&mut source, &observed, &mut wav, expected_size)?;
        wav.flush()?;
        drop(wav);
        ensure!(
            output.size == expected_size,
            "VAG WAV differs from its planned length"
        );
        Ok(decoded)
    })?;
    Ok(MaterializedVag {
        path,
        size,
        sha256,
        media_type: "audio/wav",
        observed,
        decoded,
    })
}
