//! pbzx: Apple's chunked xz container used for OTA payloads and some
//! installer payloads.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! "pbzx" | u64 chunk_size
//! repeated: u64 uncompressed_length | u64 stored_length | stored bytes
//! ```
//!
//! A chunk whose stored bytes begin with the xz magic is one xz stream;
//! a chunk whose stored length equals its uncompressed length is raw.
//! Each chunk is decoded independently, so memory is bounded by one chunk.

use std::io::{self, Read, Seek, SeekFrom, Write};

use anyhow::Result;
use serde::Serialize;

use crate::pbzx_xz;

pub const MAGIC: &[u8; 4] = b"pbzx";
/// Chunks larger than this are refused (Apple writes 16 MiB chunks).
pub const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CHUNK_PAGE: usize = 1024;
const MAX_CHUNKS: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PbzxStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PbzxChunk {
    pub index: usize,
    pub header_offset: u64,
    pub data_offset: u64,
    pub uncompressed_length: u64,
    pub stored_length: u64,
    /// `xz` or `raw`, from the stored bytes and lengths.
    pub encoding: &'static str,
    pub uncompressed_offset: u64,
}

#[derive(Debug, Serialize)]
pub struct PbzxReport {
    pub status: PbzxStatus,
    pub source_bytes: u64,
    pub chunk_size: Option<u64>,
    pub chunk_count: usize,
    pub uncompressed_bytes: u64,
    pub chunks: Vec<PbzxChunk>,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub reason: Option<String>,
}

pub fn is_pbzx(prefix: &[u8]) -> bool {
    prefix.starts_with(MAGIC)
}

fn read_be64(source: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0; 8];
    source.read_exact(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

/// Walk the chunk table without decompressing, returning a page of chunks.
pub fn inspect(source: &mut (impl Read + Seek), offset: usize, limit: usize) -> Result<PbzxReport> {
    let source_bytes = source.seek(SeekFrom::End(0))?;
    let mut report = PbzxReport {
        status: PbzxStatus::Failed,
        source_bytes,
        chunk_size: None,
        chunk_count: 0,
        uncompressed_bytes: 0,
        chunks: Vec::new(),
        offset,
        next_offset: None,
        reason: None,
    };
    if limit > MAX_CHUNK_PAGE {
        report.reason = Some(format!("chunk page limit exceeds {MAX_CHUNK_PAGE}"));
        return Ok(report);
    }
    let all = match chunks(source, source_bytes) {
        Ok((chunk_size, all)) => {
            report.chunk_size = Some(chunk_size);
            report.status = PbzxStatus::Complete;
            all
        }
        Err(Walk::Invalid(reason, chunk_size, partial)) => {
            report.chunk_size = chunk_size;
            report.status = if partial.is_empty() {
                PbzxStatus::Failed
            } else {
                PbzxStatus::Partial
            };
            report.reason = Some(reason);
            partial
        }
        Err(Walk::Io(error)) => return Err(error.into()),
    };
    report.chunk_count = all.len();
    report.uncompressed_bytes = all.iter().map(|c| c.uncompressed_length).sum();
    let end = offset.saturating_add(limit).min(all.len());
    if offset < all.len() {
        report.chunks = all[offset..end].to_vec();
    }
    report.next_offset = (end < all.len()).then_some(end);
    Ok(report)
}

enum Walk {
    Invalid(String, Option<u64>, Vec<PbzxChunk>),
    Io(io::Error),
}

impl From<io::Error> for Walk {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn chunks(
    source: &mut (impl Read + Seek),
    source_bytes: u64,
) -> std::result::Result<(u64, Vec<PbzxChunk>), Walk> {
    source.seek(SeekFrom::Start(0))?;
    let mut magic = [0; 4];
    if source_bytes < 12 {
        return Err(Walk::Invalid(
            "input is shorter than the pbzx header".into(),
            None,
            Vec::new(),
        ));
    }
    source.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(Walk::Invalid("missing pbzx magic".into(), None, Vec::new()));
    }
    let chunk_size = read_be64(source)?;
    let mut position = 12u64;
    let mut found = Vec::new();
    let mut uncompressed_offset = 0u64;
    while position < source_bytes {
        let fail = |reason: &str, found: Vec<PbzxChunk>| {
            Err(Walk::Invalid(reason.into(), Some(chunk_size), found))
        };
        if found.len() >= MAX_CHUNKS {
            return fail("chunk count limit exceeded", found);
        }
        if source_bytes - position < 16 {
            return fail("truncated chunk header", found);
        }
        source.seek(SeekFrom::Start(position))?;
        let uncompressed_length = read_be64(source)?;
        let stored_length = read_be64(source)?;
        let data_offset = position + 16;
        if uncompressed_length > MAX_CHUNK_BYTES || stored_length > MAX_CHUNK_BYTES {
            return fail("chunk exceeds the 64 MiB limit", found);
        }
        if stored_length == 0 || data_offset + stored_length > source_bytes {
            return fail("chunk data extends past the end of the input", found);
        }
        let mut prefix = [0; 6];
        let take = stored_length.min(6) as usize;
        source.read_exact(&mut prefix[..take])?;
        let encoding = if pbzx_xz::is_xz(&prefix[..take]) {
            "xz"
        } else if stored_length == uncompressed_length {
            "raw"
        } else {
            return fail("chunk is neither an xz stream nor raw data", found);
        };
        found.push(PbzxChunk {
            index: found.len(),
            header_offset: position,
            data_offset,
            uncompressed_length,
            stored_length,
            encoding,
            uncompressed_offset,
        });
        uncompressed_offset += uncompressed_length;
        position = data_offset + stored_length;
    }
    Ok((chunk_size, found))
}

#[derive(Debug, Serialize)]
pub struct PbzxDecoded {
    pub status: PbzxStatus,
    pub chunks_decoded: usize,
    pub bytes_written: u64,
    pub reason: Option<String>,
}

/// Decode chunks into `output`, stopping before exceeding `max_bytes`.
pub fn decode(
    source: &mut (impl Read + Seek),
    max_bytes: u64,
    output: &mut dyn Write,
) -> Result<PbzxDecoded> {
    let source_bytes = source.seek(SeekFrom::End(0))?;
    let mut result = PbzxDecoded {
        status: PbzxStatus::Failed,
        chunks_decoded: 0,
        bytes_written: 0,
        reason: None,
    };
    let all = match chunks(source, source_bytes) {
        Ok((_, all)) => all,
        Err(Walk::Invalid(reason, ..)) => {
            result.reason = Some(reason);
            return Ok(result);
        }
        Err(Walk::Io(error)) => return Err(error.into()),
    };
    let total: u64 = all.iter().map(|c| c.uncompressed_length).sum();
    if total > max_bytes {
        result.status = PbzxStatus::Partial;
        result.reason = Some(format!(
            "decoded payload of {total} bytes exceeds the {max_bytes}-byte limit"
        ));
        return Ok(result);
    }
    let mut stored = Vec::new();
    let mut plain = Vec::new();
    for chunk in &all {
        stored.resize(chunk.stored_length as usize, 0);
        source.seek(SeekFrom::Start(chunk.data_offset))?;
        source.read_exact(&mut stored)?;
        plain.clear();
        if chunk.encoding == "raw" {
            output.write_all(&stored)?;
        } else {
            match pbzx_xz::decode(&stored, &mut plain, chunk.uncompressed_length as usize) {
                Ok(decoded)
                    if decoded.consumed == stored.len()
                        && plain.len() as u64 == chunk.uncompressed_length => {}
                Ok(_) => {
                    result.reason = Some(format!(
                        "chunk {} decoded size or extent disagrees with its header",
                        chunk.index
                    ));
                    return Ok(result);
                }
                Err(pbzx_xz::XzError::Unsupported(reason)) => {
                    result.status = PbzxStatus::Unsupported;
                    result.reason = Some(format!("chunk {}: {reason}", chunk.index));
                    return Ok(result);
                }
                Err(error) => {
                    result.reason = Some(format!("chunk {}: {error}", chunk.index));
                    return Ok(result);
                }
            }
            output.write_all(&plain)?;
        }
        result.chunks_decoded += 1;
        result.bytes_written += chunk.uncompressed_length;
    }
    result.status = PbzxStatus::Complete;
    Ok(result)
}
