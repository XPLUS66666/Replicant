//! AppleFSCompression (`com.apple.decmpfs`) transparent file compression.
//!
//! A compressed file stores a 16-byte little-endian header in the
//! `com.apple.decmpfs` extended attribute: magic `fpmc`, a compression type,
//! and the uncompressed size. Odd types keep the payload inline after the
//! header; even types keep it in the `com.apple.ResourceFork` attribute.
//!
//! | type | storage        | algorithm                         | decoded here |
//! |------|----------------|-----------------------------------|--------------|
//! | 1    | inline         | none                              | yes          |
//! | 3    | inline         | zlib (raw if `byte0 & 0x0f == 0x0f`) | yes       |
//! | 4    | resource fork  | zlib, 64 KiB chunks, classic resource map | yes  |
//! | 7    | inline         | LZVN (raw if `byte0 == 0x06`)     | yes          |
//! | 8    | resource fork  | LZVN, 64 KiB chunks, offset table | yes          |
//! | 11   | inline         | LZFSE                             | yes          |
//! | 12   | resource fork  | LZFSE, 64 KiB chunks, offset table| yes          |
//! | 9    | inline         | none: one marker byte (observed `0xcc`) then the bytes | yes, when the length is exactly size + 1 |
//! | 13   | inline         | LZBITMAP                          | yes          |
//! | 14   | resource fork  | LZBITMAP, 64 KiB chunks, offset table | yes      |
//!
//! Other types (including 10) are reported as unsupported with the
//! observed type number. Output is produced chunk by chunk, so memory stays
//! bounded by one 64 KiB chunk plus its compressed form. Inline zlib and LZFSE
//! payloads stream into the output; inline LZVN is decoded in memory up to a
//! 64 MiB cap. Nothing is reserved from the declared size alone.

use std::io::{self, Read, Write};

use flate2::read::ZlibDecoder;
use serde::Serialize;

use crate::lzvn;

pub const DECMPFS_XATTR: &str = "com.apple.decmpfs";
pub const RESOURCE_FORK_XATTR: &str = "com.apple.ResourceFork";
pub const HEADER_BYTES: usize = 16;
pub const CHUNK_BYTES: u64 = 64 * 1024;
const MAGIC: &[u8; 4] = b"fpmc";
/// A chunk's compressed form may not exceed this many bytes.
const MAX_STORED_CHUNK: u64 = 2 * CHUNK_BYTES + 4096;
/// Largest LZVN unit decoded in memory (inline payloads; fork chunks are 64 KiB).
const MAX_LZVN_UNIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecmpfsAlgorithm {
    Uncompressed,
    Zlib,
    Lzvn,
    Lzfse,
    Lzbitmap,
    /// Type 9 as observed in iOS 27 cryptexes: one marker byte, then the
    /// file's bytes verbatim (accepted only when the length matches).
    StoredWithMarker,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecmpfsStorage {
    Inline,
    ResourceFork,
    Unknown,
}

/// Observed header fields of a `com.apple.decmpfs` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DecmpfsHeader {
    pub compression_type: u32,
    pub uncompressed_size: u64,
    pub algorithm: DecmpfsAlgorithm,
    pub storage: DecmpfsStorage,
}

/// Why decoding did not produce the whole file.
#[derive(Debug)]
pub enum DecmpfsError {
    /// The attribute or fork contradicts the format.
    Invalid(String),
    /// The format is recognized but this build cannot decode it.
    Unsupported(String),
    /// The caller's byte limit is smaller than the declared size.
    Limit(u64),
    Io(io::Error),
}

impl std::fmt::Display for DecmpfsError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(out, "invalid decmpfs data: {reason}"),
            Self::Unsupported(reason) => write!(out, "unsupported decmpfs data: {reason}"),
            Self::Limit(size) => write!(
                out,
                "decmpfs uncompressed size {size} exceeds the extraction byte limit"
            ),
            Self::Io(error) => write!(out, "{error}"),
        }
    }
}

impl std::error::Error for DecmpfsError {}

impl From<io::Error> for DecmpfsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn invalid(reason: impl Into<String>) -> DecmpfsError {
    DecmpfsError::Invalid(reason.into())
}

/// Random-access view of a resource fork, which in APFS lives in an
/// extended attribute either inline or in its own data stream.
pub trait ForkSource {
    fn fork_len(&self) -> u64;
    fn read_fork(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()>;
}

impl ForkSource for &[u8] {
    fn fork_len(&self) -> u64 {
        self.len() as u64
    }

    fn read_fork(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let bytes = start
            .checked_add(buffer.len())
            .and_then(|end| self.get(start..end))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buffer.copy_from_slice(bytes);
        Ok(())
    }
}

pub fn parse_header(attribute: &[u8]) -> Result<DecmpfsHeader, DecmpfsError> {
    if attribute.len() < HEADER_BYTES {
        return Err(invalid("attribute is shorter than the 16-byte header"));
    }
    if &attribute[..4] != MAGIC {
        return Err(invalid("attribute does not start with the fpmc magic"));
    }
    let compression_type = u32::from_le_bytes(attribute[4..8].try_into().unwrap());
    let uncompressed_size = u64::from_le_bytes(attribute[8..16].try_into().unwrap());
    let (algorithm, storage) = match compression_type {
        1 => (DecmpfsAlgorithm::Uncompressed, DecmpfsStorage::Inline),
        3 => (DecmpfsAlgorithm::Zlib, DecmpfsStorage::Inline),
        4 => (DecmpfsAlgorithm::Zlib, DecmpfsStorage::ResourceFork),
        7 => (DecmpfsAlgorithm::Lzvn, DecmpfsStorage::Inline),
        8 => (DecmpfsAlgorithm::Lzvn, DecmpfsStorage::ResourceFork),
        11 => (DecmpfsAlgorithm::Lzfse, DecmpfsStorage::Inline),
        12 => (DecmpfsAlgorithm::Lzfse, DecmpfsStorage::ResourceFork),
        9 => (DecmpfsAlgorithm::StoredWithMarker, DecmpfsStorage::Inline),
        13 => (DecmpfsAlgorithm::Lzbitmap, DecmpfsStorage::Inline),
        14 => (DecmpfsAlgorithm::Lzbitmap, DecmpfsStorage::ResourceFork),
        _ => (DecmpfsAlgorithm::Unknown, DecmpfsStorage::Unknown),
    };
    Ok(DecmpfsHeader {
        compression_type,
        uncompressed_size,
        algorithm,
        storage,
    })
}

/// Decode a file whose header was parsed from `attribute`. `fork` must be
/// supplied for resource-fork types. Returns the number of bytes written,
/// which always equals the declared uncompressed size on success.
pub fn decode(
    header: &DecmpfsHeader,
    attribute: &[u8],
    fork: Option<&mut dyn ForkSource>,
    max_bytes: u64,
    output: &mut dyn Write,
) -> Result<u64, DecmpfsError> {
    let size = header.uncompressed_size;
    if size > max_bytes {
        return Err(DecmpfsError::Limit(size));
    }
    match (header.algorithm, header.storage) {
        (DecmpfsAlgorithm::Unknown, _) | (_, DecmpfsStorage::Unknown) => {
            Err(DecmpfsError::Unsupported(format!(
                "decmpfs compression type {} is not a supported layout",
                header.compression_type
            )))
        }
        (algorithm, DecmpfsStorage::Inline) => {
            // The declared size is attacker-controlled and may be far larger than
            // the payload can produce: stream into the output instead of
            // reserving the declared size up front.
            let payload = &attribute[HEADER_BYTES..];
            decode_chunk_into(algorithm, payload, size, output, &mut None)?;
            Ok(size)
        }
        (algorithm, DecmpfsStorage::ResourceFork) => {
            let fork = fork.ok_or_else(|| invalid("resource fork attribute is missing"))?;
            let chunks = if algorithm == DecmpfsAlgorithm::Zlib {
                zlib_fork_chunks(fork, size)?
            } else {
                table_fork_chunks(fork, size)?
            };
            let mut written = 0u64;
            let mut stored = Vec::new();
            // One LZFSE decoder for the whole fork, not one per chunk.
            let mut lzfse = None;
            for (index, (offset, length)) in chunks.iter().copied().enumerate() {
                let expected = (size - index as u64 * CHUNK_BYTES).min(CHUNK_BYTES);
                stored.resize(to_usize(length)?, 0);
                fork.read_fork(offset, &mut stored)?;
                decode_chunk_into(algorithm, &stored, expected, output, &mut lzfse).map_err(
                    |error| match error {
                        DecmpfsError::Invalid(reason) => {
                            invalid(format!("chunk {index}: {reason}"))
                        }
                        other => other,
                    },
                )?;
                written += expected;
            }
            Ok(written)
        }
    }
}

/// A new LZFSE ring decoder: about 0.8 MB of zeroed rings and buffers, so a
/// stream of chunks or segments makes one and reuses it. Each `decode` call
/// starts with empty history, so a match cannot reach a previous unit.
pub(crate) fn new_lzfse_decoder() -> lzfse_rust::LzfseRingDecoder {
    #[cfg(test)]
    LZFSE_DECODERS_MADE.with(|made| made.set(made.get() + 1));
    lzfse_rust::LzfseRingDecoder::default()
}

#[cfg(test)]
thread_local! {
    /// LZFSE decoders made on this thread (tests count them).
    pub(crate) static LZFSE_DECODERS_MADE: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

fn to_usize(value: u64) -> Result<usize, DecmpfsError> {
    usize::try_from(value).map_err(|_| invalid("size does not fit in memory"))
}

/// Decode one stored unit into exactly `expected` bytes written to `output`.
///
/// Memory never depends on the declared size alone: zlib and LZFSE stream
/// straight into `output`, and LZVN (whose matches reach back across the whole
/// unit) grows its buffer only as real output is produced. On error, bytes
/// already written must be discarded by the caller.
fn decode_chunk_into(
    algorithm: DecmpfsAlgorithm,
    stored: &[u8],
    expected: u64,
    output: &mut dyn Write,
    lzfse: &mut Option<lzfse_rust::LzfseRingDecoder>,
) -> Result<(), DecmpfsError> {
    let mismatch = |got: u64| {
        invalid(format!(
            "decoded {got} bytes where {expected} were declared"
        ))
    };
    let write_exact = |bytes: &[u8], output: &mut dyn Write| {
        if bytes.len() as u64 != expected {
            return Err(mismatch(bytes.len() as u64));
        }
        output.write_all(bytes)?;
        Ok(())
    };
    match algorithm {
        DecmpfsAlgorithm::Uncompressed => write_exact(stored, output),
        DecmpfsAlgorithm::StoredWithMarker => {
            if stored.len() as u64 != expected.saturating_add(1) {
                return Err(DecmpfsError::Unsupported(format!(
                    "decmpfs type 9 payload of {} bytes is not a marker byte plus {expected} bytes",
                    stored.len()
                )));
            }
            write_exact(&stored[1..], output)
        }
        DecmpfsAlgorithm::Zlib => {
            if stored.first().is_some_and(|byte| byte & 0x0f == 0x0f) {
                return write_exact(&stored[1..], output);
            }
            let mut decoder = ZlibDecoder::new(stored);
            let mut buffer = vec![0u8; CHUNK_BYTES as usize];
            let mut produced = 0u64;
            loop {
                let count = match decoder.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(invalid(format!("zlib stream: {error}"))),
                };
                produced += count as u64;
                if produced > expected {
                    return Err(mismatch(produced));
                }
                output.write_all(&buffer[..count])?;
            }
            if produced != expected {
                return Err(mismatch(produced));
            }
            Ok(())
        }
        DecmpfsAlgorithm::Lzvn => {
            if stored.first() == Some(&0x06) {
                return write_exact(&stored[1..], output);
            }
            // LZVN matches reach back across the whole unit, so it is decoded in
            // memory. Resource-fork chunks are at most 64 KiB; an inline payload
            // (which must fit in an attribute) is capped so a hostile size or
            // match run cannot grow the buffer without bound.
            if expected > MAX_LZVN_UNIT {
                return Err(DecmpfsError::Unsupported(format!(
                    "LZVN unit declares {expected} bytes; in-memory LZVN decoding is limited to {MAX_LZVN_UNIT} bytes"
                )));
            }
            let expected = to_usize(expected)?;
            let mut bytes = Vec::with_capacity(expected.min(CHUNK_BYTES as usize));
            lzvn::decode(stored, &mut bytes, Some(expected), expected)
                .map_err(|error| invalid(error.to_string()))?;
            if bytes.len() != expected {
                return Err(mismatch(bytes.len() as u64));
            }
            output.write_all(&bytes)?;
            Ok(())
        }
        DecmpfsAlgorithm::Lzfse => {
            if !stored.starts_with(b"bvx") {
                // A chunk that did not compress is stored after a one-byte marker.
                if stored.len() as u64 == expected.saturating_add(1) {
                    return write_exact(&stored[1..], output);
                }
                return Err(invalid("LZFSE chunk lacks a bvx block magic"));
            }
            let mut bounded = BoundedWriter {
                inner: output,
                written: 0,
                limit: expected,
                output_error: None,
            };
            let decoded = lzfse
                .get_or_insert_with(new_lzfse_decoder)
                .decode(&mut &stored[..], &mut bounded);
            if let Some(error) = bounded.output_error.take() {
                return Err(DecmpfsError::Io(error));
            }
            decoded.map_err(|error| invalid(format!("LZFSE stream: {error}")))?;
            if bounded.written != expected {
                return Err(mismatch(bounded.written));
            }
            Ok(())
        }
        DecmpfsAlgorithm::Lzbitmap => {
            if !crate::lzbitmap::is_lzbitmap(stored) {
                // A chunk that did not compress is stored after a one-byte marker.
                if stored.len() as u64 == expected.saturating_add(1) {
                    return write_exact(&stored[1..], output);
                }
                return Err(invalid(format!(
                    "LZBITMAP chunk lacks the ZBM magic (first byte {:#04x}, {} bytes for {expected})",
                    stored.first().copied().unwrap_or(0),
                    stored.len()
                )));
            }
            if expected > MAX_LZVN_UNIT {
                return Err(DecmpfsError::Unsupported(format!(
                    "LZBITMAP unit declares {expected} bytes; in-memory decoding is limited to {MAX_LZVN_UNIT} bytes"
                )));
            }
            let expected = to_usize(expected)?;
            let mut bytes = Vec::with_capacity(expected.min(CHUNK_BYTES as usize));
            crate::lzbitmap::decode(stored, &mut bytes, expected)
                .map_err(|error| invalid(error.to_string()))?;
            if bytes.len() != expected {
                return Err(mismatch(bytes.len() as u64));
            }
            output.write_all(&bytes)?;
            Ok(())
        }
        DecmpfsAlgorithm::Unknown => Err(DecmpfsError::Unsupported(
            "decmpfs algorithm is not decodable".into(),
        )),
    }
}

/// Forwards to `inner` and refuses to pass `limit` bytes. Errors of `inner`
/// are kept so they surface as I/O errors rather than as corrupt input.
struct BoundedWriter<'a> {
    inner: &'a mut dyn Write,
    written: u64,
    limit: u64,
    output_error: Option<io::Error>,
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.written + bytes.len() as u64 > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decoded chunk exceeds its declared size",
            ));
        }
        if let Err(error) = self.inner.write_all(bytes) {
            let kind = error.kind();
            self.output_error = Some(error);
            return Err(io::Error::new(kind, "output write failed"));
        }
        self.written += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn chunk_count(size: u64) -> Result<u64, DecmpfsError> {
    let count = size.div_ceil(CHUNK_BYTES);
    if count > u64::from(u32::MAX / 8) {
        return Err(invalid("chunk count exceeds the format's table capacity"));
    }
    Ok(count)
}

/// Chunk vectors reserve at most this many entries up front (4 GiB of
/// 64 KiB chunks); larger tables grow as their entries are actually read.
const MAX_RESERVED_CHUNKS: u64 = 1 << 16;

/// Up-front capacity for a `count`-entry chunk table: no more entries than
/// the fork's bytes could hold at `entry_bytes` each, and no more than
/// [`MAX_RESERVED_CHUNKS`], since a fork length may be declared (an APFS
/// extent reader) rather than backed by bytes already in memory.
fn chunk_capacity(count: u64, fork_len: u64, entry_bytes: u64) -> usize {
    count.min(fork_len / entry_bytes).min(MAX_RESERVED_CHUNKS) as usize
}

fn read_u32(fork: &mut dyn ForkSource, offset: u64, big_endian: bool) -> io::Result<u32> {
    let mut bytes = [0; 4];
    fork.read_fork(offset, &mut bytes)?;
    Ok(if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}

fn check_range(fork: &dyn ForkSource, offset: u64, length: u64) -> Result<(), DecmpfsError> {
    if length == 0 || length > MAX_STORED_CHUNK {
        return Err(invalid("chunk length is zero or implausibly large"));
    }
    if offset
        .checked_add(length)
        .is_none_or(|end| end > fork.fork_len())
    {
        return Err(invalid("chunk extends past the end of the resource fork"));
    }
    Ok(())
}

/// LZVN, LZFSE, and LZBITMAP forks begin with `count + 1` little-endian
/// offsets; chunk `i` spans `offsets[i]..offsets[i + 1]`.
fn table_fork_chunks(
    fork: &mut dyn ForkSource,
    size: u64,
) -> Result<Vec<(u64, u64)>, DecmpfsError> {
    let count = chunk_count(size)?;
    let table_bytes = (count + 1) * 4;
    if table_bytes > fork.fork_len() {
        return Err(invalid("resource fork is shorter than its chunk table"));
    }
    let mut previous = u64::from(read_u32(fork, 0, false)?);
    if previous != table_bytes {
        return Err(invalid(format!(
            "first chunk offset {previous} does not follow the {table_bytes}-byte table"
        )));
    }
    let mut chunks = Vec::with_capacity(chunk_capacity(count, fork.fork_len(), 4));
    for index in 1..=count {
        let next = u64::from(read_u32(fork, index * 4, false)?);
        let length = next
            .checked_sub(previous)
            .ok_or_else(|| invalid("chunk offsets are not ascending"))?;
        check_range(fork, previous, length)?;
        chunks.push((previous, length));
        previous = next;
    }
    Ok(chunks)
}

/// zlib forks use a classic resource map: a big-endian header naming the
/// data area, whose first resource holds a little-endian block table with
/// offsets relative to the start of that resource's data.
fn zlib_fork_chunks(fork: &mut dyn ForkSource, size: u64) -> Result<Vec<(u64, u64)>, DecmpfsError> {
    let count = chunk_count(size)?;
    if fork.fork_len() < 16 {
        return Err(invalid("resource fork header is truncated"));
    }
    let data_offset = u64::from(read_u32(fork, 0, true)?);
    let data_length = u64::from(read_u32(fork, 8, true)?);
    if data_offset
        .checked_add(data_length)
        .is_none_or(|end| end > fork.fork_len())
        || data_length < 8
    {
        return Err(invalid("resource data area exceeds the fork"));
    }
    let resource_length = u64::from(read_u32(fork, data_offset, true)?);
    let base = data_offset + 4;
    if resource_length + 4 > data_length {
        return Err(invalid("compressed resource exceeds the data area"));
    }
    let declared = u64::from(read_u32(fork, base, false)?);
    if declared != count {
        return Err(invalid(format!(
            "resource declares {declared} blocks where the size needs {count}"
        )));
    }
    if 4 + count * 8 > resource_length {
        return Err(invalid("block table exceeds the compressed resource"));
    }
    let mut chunks = Vec::with_capacity(chunk_capacity(count, fork.fork_len(), 8));
    for index in 0..count {
        let entry = base + 4 + index * 8;
        let offset = u64::from(read_u32(fork, entry, false)?);
        let length = u64::from(read_u32(fork, entry + 4, false)?);
        if offset < 4 + count * 8 || offset + length > resource_length {
            return Err(invalid("block lies outside the compressed resource"));
        }
        check_range(fork, base + offset, length)?;
        chunks.push((base + offset, length));
    }
    Ok(chunks)
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Encoders for the documented layouts, used by tests to build attributes.
    use super::*;

    pub fn header(compression_type: u32, size: u64) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(compression_type.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        bytes
    }

    pub fn zlib(bytes: &[u8]) -> Vec<u8> {
        let mut writer = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        writer.write_all(bytes).unwrap();
        writer.finish().unwrap()
    }

    /// Raw LZVN payload produced by the independent `lzfse_rust` encoder
    /// (inputs of 20 bytes to 4 KiB become one `bvxn` block).
    pub fn lzvn(bytes: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        lzfse_rust::encode_bytes(bytes, &mut encoded).unwrap();
        assert_eq!(&encoded[..4], b"bvxn", "input must be LZVN-sized");
        let length = u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize;
        encoded[12..12 + length].to_vec()
    }

    pub fn lzfse(bytes: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        lzfse_rust::encode_bytes(bytes, &mut encoded).unwrap();
        encoded
    }

    pub fn table_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut offset = (chunks.len() as u32 + 1) * 4;
        let mut fork = Vec::new();
        fork.extend(offset.to_le_bytes());
        for chunk in chunks {
            offset += chunk.len() as u32;
            fork.extend(offset.to_le_bytes());
        }
        for chunk in chunks {
            fork.extend(chunk);
        }
        fork
    }

    pub fn zlib_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut resource = Vec::new();
        resource.extend((chunks.len() as u32).to_le_bytes());
        let mut offset = 4 + 8 * chunks.len() as u32;
        for chunk in chunks {
            resource.extend(offset.to_le_bytes());
            resource.extend((chunk.len() as u32).to_le_bytes());
            offset += chunk.len() as u32;
        }
        for chunk in chunks {
            resource.extend(chunk);
        }
        let data_offset = 0x100u32;
        let data_length = resource.len() as u32 + 4;
        let map_offset = data_offset + data_length;
        let mut fork = Vec::new();
        fork.extend(data_offset.to_be_bytes());
        fork.extend(map_offset.to_be_bytes());
        fork.extend(data_length.to_be_bytes());
        fork.extend(50u32.to_be_bytes());
        fork.resize(0x100, 0);
        fork.extend((resource.len() as u32).to_be_bytes());
        fork.extend(resource);
        fork.resize(fork.len() + 50, 0);
        fork
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn sample(len: usize, seed: u32) -> Vec<u8> {
        let words: [&[u8]; 5] = [
            b"dyld ",
            b"kernelcache ",
            b"RTKit ",
            b"APFS ",
            b"\x00\x01\x02",
        ];
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            out.extend(words[(state >> 16) as usize % words.len()]);
        }
        out.truncate(len);
        out
    }

    fn run(attribute: &[u8], fork: Option<&[u8]>) -> Result<Vec<u8>, DecmpfsError> {
        let header = parse_header(attribute)?;
        let mut out = Vec::new();
        let mut fork_view = fork;
        let fork_ref = fork_view.as_mut().map(|view| view as &mut dyn ForkSource);
        decode(&header, attribute, fork_ref, 1 << 24, &mut out)?;
        Ok(out)
    }

    #[test]
    fn inline_forms_decode_every_supported_algorithm() {
        let data = sample(3_000, 1);
        for (kind, payload) in [
            (1u32, data.clone()),
            (3, zlib(&data)),
            (3, [&[0xff][..], &data].concat()),
            (7, lzvn(&data)),
            (7, [&[0x06][..], &data].concat()),
            (11, lzfse(&data)),
        ] {
            let mut attribute = header(kind, data.len() as u64);
            attribute.extend(payload);
            assert_eq!(run(&attribute, None).unwrap(), data, "type {kind}");
        }
    }

    #[test]
    fn resource_fork_forms_decode_multiple_chunks() {
        // 64 KiB + 3,000 bytes: two chunks, the second short.
        let data = sample(CHUNK_BYTES as usize + 3_000, 7);
        let (first, second) = data.split_at(CHUNK_BYTES as usize);
        let lzfse_chunks = vec![lzfse(first), lzfse(second)];
        // LZVN chunks: the 64 KiB chunk stored raw (marker 0x06), the tail encoded.
        let lzvn_chunks = vec![[&[0x06][..], first].concat(), lzvn(second)];
        let zlib_chunks = vec![zlib(first), [&[0xff][..], second].concat()];
        for (kind, fork) in [
            (12u32, table_fork(&lzfse_chunks)),
            (8, table_fork(&lzvn_chunks)),
            (4, zlib_fork(&zlib_chunks)),
        ] {
            let attribute = header(kind, data.len() as u64);
            assert_eq!(run(&attribute, Some(&fork)).unwrap(), data, "type {kind}");
        }
    }

    /// TP-L3: one LZFSE decoder (about 0.8 MB zeroed) per fork, not one per
    /// 64 KiB chunk.
    #[test]
    fn lzfse_fork_makes_one_decoder_for_all_chunks() {
        let data = sample(3 * CHUNK_BYTES as usize + 500, 11);
        let chunks: Vec<_> = data.chunks(CHUNK_BYTES as usize).map(lzfse).collect();
        assert_eq!(chunks.len(), 4);
        let attribute = header(12, data.len() as u64);
        let before = LZFSE_DECODERS_MADE.with(std::cell::Cell::get);
        assert_eq!(run(&attribute, Some(&table_fork(&chunks))).unwrap(), data);
        let made = LZFSE_DECODERS_MADE.with(std::cell::Cell::get) - before;
        assert_eq!(made, 1, "decoders made for a 4-chunk fork");
    }

    #[test]
    fn hostile_declared_sizes_do_not_reserve_memory() {
        // Review regression: a 16-byte header declaring 2^46 bytes over a tiny
        // payload used to reserve the declared size up front (an allocation
        // failure aborts the process). With an unbounded caller limit the
        // decode must now fail on the size mismatch instead.
        let tiny = sample(100, 5);
        for (kind, payload) in [
            (1u32, tiny.clone()),
            (3, zlib(&tiny)),
            (3, [&[0xff][..], &tiny].concat()),
            (11, lzfse(&tiny)),
        ] {
            let mut attribute = header(kind, 1 << 46);
            attribute.extend(payload);
            let parsed = parse_header(&attribute).unwrap();
            let mut sink = Vec::new();
            let result = decode(&parsed, &attribute, None, u64::MAX, &mut sink);
            assert!(
                matches!(result, Err(DecmpfsError::Invalid(_))),
                "type {kind}: {result:?}"
            );
            assert!(sink.len() <= tiny.len(), "type {kind}");
        }
        let mut attribute = header(7, 1 << 46);
        attribute.extend(lzvn(&tiny));
        let parsed = parse_header(&attribute).unwrap();
        assert!(matches!(
            decode(&parsed, &attribute, None, u64::MAX, &mut Vec::new()),
            Err(DecmpfsError::Unsupported(_))
        ));
        // A zlib bomb that inflates past its declared size stops at the size.
        let zeros = vec![0u8; 1 << 20];
        let mut attribute = header(3, 4096);
        attribute.extend(zlib(&zeros));
        let parsed = parse_header(&attribute).unwrap();
        let mut sink = Vec::new();
        assert!(matches!(
            decode(&parsed, &attribute, None, u64::MAX, &mut sink),
            Err(DecmpfsError::Invalid(_))
        ));
        assert!(sink.len() as u64 <= 4096 + CHUNK_BYTES);
    }

    #[test]
    fn rejects_inconsistent_or_unsupported_inputs() {
        let data = sample(100, 3);
        let mut wrong_size = header(3, 99);
        wrong_size.extend(zlib(&data));
        assert!(matches!(
            run(&wrong_size, None),
            Err(DecmpfsError::Invalid(_))
        ));
        // LZBITMAP is decoded now: a zero fork is invalid, not unsupported.
        assert!(matches!(
            run(&header(14, 10), Some(&[0u8; 8][..])),
            Err(DecmpfsError::Invalid(_))
        ));
        // Inline LZBITMAP (type 13): a stored ZBM chunk and the end chunk.
        let mut inline = header(13, 3);
        inline.extend(b"ZBM\x09\x09\x00\x00\x03\x00\x00abc\x06\x00\x00\x00\x00\x00");
        let mut out = Vec::new();
        let header13 = parse_header(&inline).unwrap();
        assert_eq!(
            decode(&header13, &inline, None, 1 << 20, &mut out).unwrap(),
            3
        );
        assert_eq!(out, b"abc");
        assert!(matches!(
            run(&header(10, 10), None),
            Err(DecmpfsError::Unsupported(_))
        ));
        // Type 9: a marker byte and the bytes, only when the length matches.
        assert!(matches!(
            run(&header(9, 10), None),
            Err(DecmpfsError::Unsupported(_))
        ));
        let mut stored = header(9, 3);
        stored.extend(b"\xccxyz");
        let mut out = Vec::new();
        let header9 = parse_header(&stored).unwrap();
        assert_eq!(
            decode(&header9, &stored, None, 1 << 20, &mut out).unwrap(),
            3
        );
        assert_eq!(out, b"xyz");
        assert!(matches!(
            run(&header(8, 10), None),
            Err(DecmpfsError::Invalid(_))
        ));
        // Offsets that run past the fork or descend.
        let mut fork = table_fork(&[lzvn(&sample(200, 4))]);
        fork[4] = 0xff;
        assert!(matches!(
            run(&header(8, 200), Some(&fork)),
            Err(DecmpfsError::Invalid(_))
        ));
        let mut big = header(1, 1 << 40);
        big.extend([0; 4]);
        let parsed = parse_header(&big).unwrap();
        let mut sink = Vec::new();
        assert!(matches!(
            decode(&parsed, &big, None, 1 << 20, &mut sink),
            Err(DecmpfsError::Limit(_))
        ));
        assert!(matches!(
            parse_header(b"cmpf\x03\0\0\0\0\0\0\0\0\0\0\0"),
            Err(DecmpfsError::Invalid(_))
        ));
    }

    /// P1-L5: a fork that declares a huge length but backs only its first
    /// table word must not reserve a vector sized by the declared count.
    #[test]
    fn declared_chunk_count_does_not_size_the_reservation() {
        struct DeclaredFork(u32);
        impl ForkSource for DeclaredFork {
            fn fork_len(&self) -> u64 {
                1 << 40
            }
            fn read_fork(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
                if offset != 0 || buffer.len() != 4 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                buffer.copy_from_slice(&self.0.to_le_bytes());
                Ok(())
            }
        }
        let count = u64::from(u32::MAX / 8);
        let size = count * CHUNK_BYTES;
        let table = ((count + 1) * 4) as u32;
        assert!(super::table_fork_chunks(&mut DeclaredFork(table), size).is_err());
        assert_eq!(chunk_capacity(count, 1 << 40, 4), 1 << 16);
        assert_eq!(chunk_capacity(3, 12, 4), 3);
        assert_eq!(chunk_capacity(100, 16, 8), 2);
    }
}
