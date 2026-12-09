//! A persistent, versioned per-binary search index of the linear decode, so
//! instruction and constant searches of a large image read candidates
//! instead of decoding every instruction.
//!
//! One build decodes the executable ranges exactly as the linear source
//! does ([`LinearStream`], same ranges, same function starts) and records:
//!
//! - the stream table: for every decoded instruction (an *item*, numbered
//!   by its ordinal), its length and whether it follows the previous item
//!   directly, with the address of every item that does not and of every
//!   64th item, so any item's address is found without decoding;
//! - instruction keys: each item under its mnemonic (x86) or opcode and
//!   alias names (AArch64), with the kind or register of its first operand
//!   ([`insn::keys`]);
//! - constant keys: each item under every (width, value) it holds or
//!   builds as an immediate, an address, an `adrp` pair or a `movz`/`movk`
//!   chain, hashed into one of 65,536 buckets.
//!
//! A search picks the most selective pattern instruction (or the constant's
//! buckets), reads those candidates' ordinals, and runs the unchanged
//! matcher ([`super::scan::SequenceSource`], [`super::scan::ConstSource`])
//! over just the items around each candidate. Keys are a superset of what
//! can match and every candidate is matched exactly, so the hits, their
//! order, totals and cursors equal the linear scan's.
//!
//! Files live in the binary's object directory under `search-index-v1/<fp>`,
//! where `fp` names the version, binary, architecture, code ranges and
//! function index (the decode restarts at function starts). A build runs in
//! slices within a call's budget: each slice publishes a segment file and a
//! progress record (temporary file and rename), so a crash or a spent budget
//! loses at most the slice in flight. The last slice merges the segments
//! into `index.zsi`. Every table chunk, posting block and directory chunk
//! carries its SHA-256 in the file's manifest and is verified when read; a
//! damaged file is reported and the scan answers instead.

use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, File},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    rc::Rc,
    time::Instant,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    insn::{self, Arch, MnemonicId, Op},
    scan::{InsnStream, Item, LinearState, LinearStream, Pos, ScanRange, Work},
};
use crate::nav_format::Source;

/// 2: constant keys also hold the 32-bit value a 64-bit immediate or
/// `movz`/`movn`/`movk` value sign-extends (dogfood 4, Q9).
pub const INDEX_VERSION: u32 = 2;
const DIRECTORY: &str = "search-index-v1";
const FINAL_NAME: &str = "index.zsi";
const PROGRESS_NAME: &str = "progress.json";
const MAGIC: &[u8; 8] = b"ZWSRCH01";
/// Items of one table chunk.
const CHUNK_ITEMS: u64 = 65_536;
/// Items between two recorded addresses.
const CHECKPOINT: u64 = 64;
/// Items of one build segment (a multiple of `CHUNK_ITEMS`).
const SEGMENT_ITEMS: u64 = 128 * CHUNK_ITEMS;
const CONST_BUCKETS: u64 = 1 << 16;
const CONST_CLASS: u64 = 3 << 56;
/// Ordinals are 32-bit.
const MAX_ITEMS: u64 = u32::MAX as u64 - 1;
const BLOCK_BYTES: usize = 64 * 1024;
const DIRECTORY_CHUNK_ENTRIES: usize = 4096;
const ENTRY_BYTES: usize = 32;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LIST_BYTES: u64 = 512 * 1024 * 1024;
/// Code bytes up to which a search builds the index itself (`auto`) and
/// scans instead when its budget ends first.
pub const AUTO_BUILD_BYTES: u64 = 16 * 1024 * 1024;
/// Code bytes up to which `auto` builds a larger index across calls: each
/// call builds within its budget and answers `preparing` until the index is
/// done (a 314 MB DLL: about 10 s of building, then answers in under 1 s,
/// where one scan of it needs many calls). Larger code is scanned unless
/// `index: build` is asked for.
pub const AUTO_RESUMABLE_BYTES: u64 = 1024 * 1024 * 1024;
/// Candidates a search reads from the index at most; past it the scan answers.
pub const MAX_CANDIDATES: u64 = 32 * 1024 * 1024;
/// Instructions an AArch64 constant check looks back (the matcher's lookback).
const A64_LOOKBACK: u64 = 3;
const NONCONTIGUOUS: u8 = 0x10;

/// What a search does with the index.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IndexUse {
    /// Use a built index; build one in the call when the code is small.
    #[default]
    Auto,
    /// Build the index within the call's budget (resumable), then use it.
    Build,
    /// Scan.
    Off,
}

impl std::str::FromStr for IndexUse {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "auto" => Ok(Self::Auto),
            "build" => Ok(Self::Build),
            "off" => Ok(Self::Off),
            _ => bail!("index must be auto, build or off"),
        }
    }
}

/// The identity of an index: what its decode depends on.
pub fn fingerprint(
    binary_id: &str,
    arch: Arch,
    ranges: &[ScanRange],
    function_index_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "zword-search-index-v{INDEX_VERSION}\0{binary_id}\0{}\0",
        arch.name()
    ));
    for range in ranges {
        hasher.update(format!(
            "{}\0{:?}\0{}\0{}\0",
            range.name, range.address, range.file_offset, range.size
        ));
    }
    hasher.update(function_index_id.as_bytes());
    hasher.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The index directory of a fingerprint, or `None` when the binary has no
/// object directory and `create` is false.
pub fn directory(root: &Path, binary_id: &str, fingerprint: &str, create: bool) -> Option<PathBuf> {
    crate::store::object_directory(root, binary_id, create)
        .ok()
        .map(|directory| directory.join(DIRECTORY).join(fingerprint))
}

// ---------------------------------------------------------------- varints

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn get_varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0_u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        // The tenth byte holds bit 63 only: anything more would be dropped
        // by the shift and decode as another value.
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn sha_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// ---------------------------------------------------------------- manifest

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChunkEntry {
    /// Global ordinal of the chunk's first item.
    first: u64,
    items: u64,
    first_range: u32,
    first_address: u64,
    offset: u64,
    len: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlockEntry {
    offset: u64,
    len: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectoryChunk {
    first_key: u64,
    entries: u64,
    offset: u64,
    len: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    fingerprint: String,
    arch: String,
    first: u64,
    items: u64,
    /// `(ordinal, range)` where the range changes, ascending.
    range_starts: Vec<(u64, u32)>,
    chunks: Vec<ChunkEntry>,
    blocks: Vec<BlockEntry>,
    directory: Vec<DirectoryChunk>,
    /// Posting data starts here (offsets of directory rows are relative).
    data_offset: u64,
    data_len: u64,
}

/// One key's postings: `count` ordinals from `first` to `last`; `len`
/// bytes of varint deltas after `first` at `offset` in the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub key: u64,
    pub count: u32,
    first: u32,
    last: u32,
    offset: u64,
    len: u32,
}

impl Row {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.first.to_le_bytes());
        out.extend_from_slice(&self.last.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Self {
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        Self {
            key: u64_at(0),
            count: u32_at(8),
            first: u32_at(12),
            last: u32_at(16),
            offset: u64_at(20),
            len: u32_at(28),
        }
    }
}

// ---------------------------------------------------------------- chunks

/// One parsed table chunk.
struct Chunk {
    first: u64,
    bytes: Vec<u8>,
    checkpoints: Vec<u64>,
    /// `(offset in chunk, address)` of non-contiguous items, ascending.
    exceptions: Vec<(u32, u64)>,
}

impl Chunk {
    fn parse(first: u64, data: &[u8]) -> Result<Self> {
        let mut at = 0;
        let mut take = |count: usize| -> Result<&[u8]> {
            let end = at + count;
            ensure!(end <= data.len(), "search index chunk is truncated");
            let slice = &data[at..end];
            at = end;
            Ok(slice)
        };
        let count = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        ensure!(
            count as u64 <= CHUNK_ITEMS,
            "search index chunk is too large"
        );
        let bytes = take(count)?.to_vec();
        let checks = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        ensure!(
            checks == count.div_ceil(CHECKPOINT as usize),
            "search index chunk has a wrong checkpoint count"
        );
        let mut checkpoints = Vec::with_capacity(checks);
        for _ in 0..checks {
            checkpoints.push(u64::from_le_bytes(take(8)?.try_into().unwrap()));
        }
        let exceptions_count = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        ensure!(
            exceptions_count <= count,
            "search index chunk has too many exceptions"
        );
        let mut exceptions = Vec::with_capacity(exceptions_count);
        for _ in 0..exceptions_count {
            let offset = u32::from_le_bytes(take(4)?.try_into().unwrap());
            let address = u64::from_le_bytes(take(8)?.try_into().unwrap());
            ensure!(
                (offset as usize) < count
                    && exceptions.last().is_none_or(|(last, _)| *last < offset),
                "search index chunk exceptions are out of order"
            );
            exceptions.push((offset, address));
        }
        ensure!(
            bytes
                .iter()
                .all(|byte| (1..=15).contains(&(byte & 0x0f)) && byte & !0x1f == 0),
            "search index chunk has a malformed item"
        );
        Ok(Self {
            first,
            bytes,
            checkpoints,
            exceptions,
        })
    }

    fn exception(&self, offset: usize) -> Option<u64> {
        self.exceptions
            .binary_search_by_key(&(offset as u32), |(at, _)| *at)
            .ok()
            .map(|at| self.exceptions[at].1)
    }

    /// Address, length and contiguity of the item at `offset`.
    fn item(&self, offset: usize) -> Option<(u64, u8, bool)> {
        let byte = *self.bytes.get(offset)?;
        let group = offset / CHECKPOINT as usize * CHECKPOINT as usize;
        let mut address = *self.checkpoints.get(offset / CHECKPOINT as usize)?;
        for at in group + 1..=offset {
            address = if self.bytes[at] & NONCONTIGUOUS != 0 {
                self.exception(at)?
            } else {
                address.wrapping_add(u64::from(self.bytes[at - 1] & 0x0f))
            };
        }
        Some((address, byte & 0x0f, byte & NONCONTIGUOUS == 0))
    }
}

// ---------------------------------------------------------------- reader

/// A built index, opened for queries.
pub struct Index {
    file: RefCell<File>,
    manifest: Manifest,
    chunks: RefCell<Vec<(usize, Rc<Chunk>)>>,
    pub id: String,
    pub bytes: u64,
}

fn read_at(file: &mut File, offset: u64, len: u64, bound: u64) -> Result<Vec<u8>> {
    ensure!(
        len <= bound,
        "search index section is larger than its bound"
    );
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0; len as usize];
    file.read_exact(&mut buffer)
        .context("search index section is truncated")?;
    Ok(buffer)
}

impl Index {
    /// Open and check a file's manifest. Sections are verified when read.
    pub fn open(path: &Path, fingerprint: &str) -> Result<Self> {
        Self::open_file(File::open(path)?, fingerprint)
    }

    fn open_at(root: &Path, path: &Path, fingerprint: &str) -> Result<Self> {
        let file = File::open(path)?;
        #[cfg(windows)]
        crate::store::trust::admit_local_cached_file(root, path, &file)
            .context("search index could not be privately admitted; scanning original bytes")?;
        #[cfg(not(windows))]
        let _ = root;
        Self::open_file(file, fingerprint)
    }

    fn open_file(mut file: File, fingerprint: &str) -> Result<Self> {
        let size = file.metadata()?.len();
        ensure!(size >= 32, "search index is truncated");
        let tail = read_at(&mut file, size - 16, 16, 16)?;
        ensure!(&tail[8..] == MAGIC, "search index has another magic");
        let manifest_len = u64::from_le_bytes(tail[..8].try_into().unwrap());
        ensure!(
            manifest_len <= MAX_MANIFEST_BYTES && manifest_len + 24 <= size,
            "search index manifest is out of bounds"
        );
        let text = read_at(
            &mut file,
            size - 16 - manifest_len,
            manifest_len,
            MAX_MANIFEST_BYTES,
        )?;
        let manifest: Manifest = serde_json::from_slice(&text).context("search index manifest")?;
        ensure!(
            manifest.version == INDEX_VERSION && manifest.fingerprint == fingerprint,
            "search index belongs to another version, binary or function index"
        );
        let limit = size - 16 - manifest_len;
        let inside =
            |offset: u64, len: u64| offset.checked_add(len).is_some_and(|end| end <= limit);
        ensure!(
            manifest.chunks.iter().enumerate().all(|(index, chunk)| {
                inside(chunk.offset, chunk.len)
                    && chunk.first == manifest.first + index as u64 * CHUNK_ITEMS
                    && chunk.items <= CHUNK_ITEMS
            }) && manifest
                .blocks
                .iter()
                .all(|block| inside(block.offset, block.len))
                && manifest
                    .directory
                    .iter()
                    .all(|chunk| inside(chunk.offset, chunk.len))
                && inside(manifest.data_offset, manifest.data_len)
                && manifest.chunks.iter().map(|chunk| chunk.items).sum::<u64>() == manifest.items,
            "search index manifest is inconsistent"
        );
        // The posting blocks are what the writer lays down: back to back
        // from the start of the data to its end, none empty. `postings`
        // relies on that order to find and slice the blocks of a row; out
        // of order they once made it slice a block backwards and panic.
        let mut expected = manifest.data_offset;
        for block in &manifest.blocks {
            ensure!(
                block.offset == expected && block.len > 0,
                "search index posting blocks are not in order"
            );
            expected += block.len;
        }
        ensure!(
            expected == manifest.data_offset + manifest.data_len,
            "search index posting blocks do not cover the posting data"
        );
        Ok(Self {
            id: sha_hex(&text)[..16].to_owned(),
            bytes: size,
            file: RefCell::new(file),
            manifest,
            chunks: RefCell::new(Vec::new()),
        })
    }

    pub fn items(&self) -> u64 {
        self.manifest.items
    }

    fn chunk(&self, index: usize) -> Result<Rc<Chunk>> {
        if let Some((_, chunk)) = self.chunks.borrow().iter().find(|(at, _)| *at == index) {
            return Ok(chunk.clone());
        }
        let entry = self
            .manifest
            .chunks
            .get(index)
            .context("search index chunk is missing")?;
        let data = read_at(
            &mut self.file.borrow_mut(),
            entry.offset,
            entry.len,
            MAX_CHUNK_BYTES,
        )?;
        ensure!(
            sha_hex(&data) == entry.sha256,
            "search index chunk does not match its digest"
        );
        let chunk = Rc::new(Chunk::parse(entry.first, &data)?);
        ensure!(
            chunk.bytes.len() as u64 == entry.items,
            "search index chunk has a wrong item count"
        );
        let mut cache = self.chunks.borrow_mut();
        if cache.len() >= 4 {
            cache.remove(0);
        }
        cache.push((index, chunk.clone()));
        Ok(chunk)
    }

    /// Range, address, length and contiguity of an item.
    fn locate(&self, ordinal: u64) -> Result<(u32, u64, u8, bool)> {
        let relative = ordinal
            .checked_sub(self.manifest.first)
            .context("ordinal is before the index")?;
        let chunk = self.chunk((relative / CHUNK_ITEMS) as usize)?;
        let (address, len, contiguous) = chunk
            .item((ordinal - chunk.first) as usize)
            .context("search index item is out of range")?;
        Ok((self.range_of(ordinal), address, len, contiguous))
    }

    fn range_of(&self, ordinal: u64) -> u32 {
        let starts = &self.manifest.range_starts;
        let at = starts.partition_point(|(first, _)| *first <= ordinal);
        if at == 0 { 0 } else { starts[at - 1].1 }
    }

    /// The first ordinal of the range an ordinal is in.
    fn range_first(&self, ordinal: u64) -> u64 {
        let starts = &self.manifest.range_starts;
        let at = starts.partition_point(|(first, _)| *first <= ordinal);
        if at == 0 { 0 } else { starts[at - 1].0 }
    }

    /// The first ordinal whose `(range, address)` is at or after the given.
    fn ordinal_at(&self, range: u64, address: u64) -> Result<u64> {
        let key = (range, address);
        let chunks = &self.manifest.chunks;
        let after = chunks
            .partition_point(|chunk| (u64::from(chunk.first_range), chunk.first_address) <= key);
        if after == 0 {
            return Ok(self.manifest.first);
        }
        let index = after - 1;
        let chunk = self.chunk(index)?;
        let mut low = 0usize;
        let mut high = chunk.bytes.len();
        // Binary search over the chunk's items (monotonic in range, address).
        while low < high {
            let middle = (low + high) / 2;
            let (item_address, _, _) = chunk.item(middle).context("search index item")?;
            let ordinal = chunk.first + middle as u64;
            if (u64::from(self.range_of(ordinal)), item_address) < key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(chunk.first + low as u64)
    }

    fn directory_chunk(&self, index: usize) -> Result<Vec<Row>> {
        let entry = &self.manifest.directory[index];
        let data = read_at(
            &mut self.file.borrow_mut(),
            entry.offset,
            entry.len,
            MAX_CHUNK_BYTES,
        )?;
        ensure!(
            sha_hex(&data) == entry.sha256
                && data.len() as u64 == entry.entries * ENTRY_BYTES as u64,
            "search index directory chunk does not match its digest"
        );
        let rows: Vec<Row> = data.chunks_exact(ENTRY_BYTES).map(Row::decode).collect();
        ensure!(
            rows.windows(2).all(|pair| pair[0].key < pair[1].key)
                && rows.iter().all(|row| {
                    row.count >= 1
                        && row.first <= row.last
                        && row.offset + u64::from(row.len) <= self.manifest.data_len
                }),
            "search index directory chunk is malformed"
        );
        Ok(rows)
    }

    /// Directory rows with keys in `low..=high`.
    pub fn rows(&self, low: u64, high: u64) -> Result<Vec<Row>> {
        let directory = &self.manifest.directory;
        let start = directory
            .partition_point(|chunk| chunk.first_key <= low)
            .saturating_sub(1);
        let mut out = Vec::new();
        for index in start..directory.len() {
            if directory[index].first_key > high {
                break;
            }
            out.extend(
                self.directory_chunk(index)?
                    .into_iter()
                    .filter(|row| row.key >= low && row.key <= high),
            );
        }
        Ok(out)
    }

    /// The ordinals of a row.
    pub fn postings(&self, row: &Row, out: &mut Vec<u32>) -> Result<()> {
        let start = row.offset;
        // A row comes from a stored directory chunk: its range is checked
        // against the data before it is added to any offset.
        let end = start
            .checked_add(u64::from(row.len))
            .filter(|end| *end <= self.manifest.data_len)
            .context("search index row lies outside the posting data")?;
        let blocks = &self.manifest.blocks;
        let data_offset = self.manifest.data_offset;
        let mut bytes = Vec::with_capacity(row.len as usize);
        if row.len > 0 {
            let first =
                blocks.partition_point(|block| block.offset + block.len <= data_offset + start);
            for block in &blocks[first.min(blocks.len())..] {
                if block.offset >= data_offset + end {
                    break;
                }
                let data = read_at(
                    &mut self.file.borrow_mut(),
                    block.offset,
                    block.len,
                    MAX_LIST_BYTES,
                )?;
                ensure!(
                    sha_hex(&data) == block.sha256,
                    "search index posting block does not match its digest"
                );
                let low = (data_offset + start).max(block.offset) - block.offset;
                let high = (data_offset + end).min(block.offset + block.len) - block.offset;
                bytes.extend_from_slice(
                    data.get(low as usize..high as usize)
                        .context("search index posting block does not hold its row")?,
                );
            }
        }
        ensure!(
            bytes.len() == row.len as usize,
            "search index postings are truncated"
        );
        let mut at = 0;
        let mut ordinal = u64::from(row.first);
        out.push(row.first);
        for _ in 1..row.count {
            let delta = get_varint(&bytes, &mut at).context("search index postings")?;
            ordinal = ordinal
                .checked_add(delta)
                .context("search index postings")?;
            ensure!(
                delta > 0 && ordinal <= u64::from(row.last),
                "search index postings are out of order"
            );
            out.push(ordinal as u32);
        }
        ensure!(
            ordinal == u64::from(row.last) && at == bytes.len(),
            "search index postings do not match their row"
        );
        Ok(())
    }
}

// ---------------------------------------------------------------- queries

/// Candidate spans (half-open ordinal ranges) of a pattern, or why the
/// index cannot narrow it.
pub struct Plan {
    pub spans: Vec<(u64, u64)>,
    pub candidates: u64,
    /// The pattern instruction whose keys were read (instructions only).
    pub chosen: Option<usize>,
}

/// Spans around candidates. A sequence of `length` instructions whose
/// instruction `before` is the candidate spans `[c - before, c - before +
/// length)` and cannot start before the candidate's range (the first item
/// of a range follows nothing). A constant check spans the candidate and
/// the `before` items its lookback reads, within the range.
fn spans_of(
    index: &Index,
    candidates: &[u32],
    before: u64,
    length: u64,
    sequence: bool,
) -> Vec<(u64, u64)> {
    let mut spans: Vec<(u64, u64)> = Vec::new();
    let limit = index.manifest.first + index.manifest.items;
    for &candidate in candidates {
        let candidate = u64::from(candidate);
        let first = index.range_first(candidate);
        let (start, end) = if sequence {
            if candidate < first + before {
                continue;
            }
            let start = candidate - before;
            (start, (start + length).min(limit))
        } else {
            (candidate.saturating_sub(before).max(first), candidate + 1)
        };
        match spans.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => spans.push((start, end)),
        }
    }
    spans
}

fn union(index: &Index, rows: &[Row]) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    for row in rows {
        index.postings(row, &mut out)?;
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Plan an instruction pattern: `Ok(None)` when no instruction of it has
/// keys (every one is `*`) or the candidates are too many.
pub fn plan_pattern(index: &Index, pattern: &insn::Pattern) -> Result<Option<Plan>> {
    let mut best: Option<(u64, usize, Vec<Row>)> = None;
    for at in 0..pattern.len() {
        let Some(ranges) = insn::keys::ranges(pattern, at) else {
            continue;
        };
        let mut rows = Vec::new();
        for (low, high) in ranges {
            rows.extend(index.rows(low, high)?);
        }
        let count: u64 = rows.iter().map(|row| u64::from(row.count)).sum();
        if best.as_ref().is_none_or(|(known, _, _)| count < *known) {
            best = Some((count, at, rows));
        }
    }
    let Some((count, at, rows)) = best else {
        return Ok(None);
    };
    if count > MAX_CANDIDATES {
        return Ok(None);
    }
    let candidates = union(index, &rows)?;
    Ok(Some(Plan {
        spans: spans_of(index, &candidates, at as u64, pattern.len() as u64, true),
        candidates: candidates.len() as u64,
        chosen: Some(at),
    }))
}

const WIDTHS: [u8; 4] = [8, 16, 32, 64];

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1_u64 << width) - 1
    }
}

fn bucket(width: u8, value: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.to_le_bytes().into_iter().chain([width]) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    CONST_CLASS | (hash % CONST_BUCKETS)
}

/// Plan the code part of a constant search for `values`.
pub fn plan_values(index: &Index, values: &[i128], arch: Arch) -> Result<Option<Plan>> {
    let mut keys = Vec::new();
    for &wanted in values {
        for width in WIDTHS {
            let value = (wanted as u64) & mask(width);
            if insn::equal_at_width(wanted, value, width) {
                keys.push(bucket(width, value));
            }
        }
    }
    keys.sort_unstable();
    keys.dedup();
    let mut rows = Vec::new();
    for key in keys {
        rows.extend(index.rows(key, key)?);
    }
    let count: u64 = rows.iter().map(|row| u64::from(row.count)).sum();
    if count > MAX_CANDIDATES {
        return Ok(None);
    }
    let candidates = union(index, &rows)?;
    let before = if arch == Arch::A64 { A64_LOOKBACK } else { 0 };
    Ok(Some(Plan {
        spans: spans_of(index, &candidates, before, before + 1, false),
        candidates: candidates.len() as u64,
        chosen: None,
    }))
}

/// The items of an index's candidate spans, decoded from the image, as
/// the linear stream would yield them.
pub struct IndexedStream<'a> {
    index: &'a Index,
    reader: &'a RefCell<Source>,
    ranges: &'a [ScanRange],
    arch: Arch,
    phase: u32,
    spans: Vec<(u64, u64)>,
    span: usize,
    next: u64,
    fresh: bool,
    buffer: Vec<u8>,
    buffer_offset: u64,
    scratch: String,
}

impl<'a> IndexedStream<'a> {
    pub fn new(
        index: &'a Index,
        reader: &'a RefCell<Source>,
        ranges: &'a [ScanRange],
        arch: Arch,
        phase: u32,
        spans: Vec<(u64, u64)>,
    ) -> Self {
        let next = spans.first().map_or(0, |span| span.0);
        Self {
            index,
            reader,
            ranges,
            arch,
            phase,
            spans,
            span: 0,
            next,
            fresh: true,
            buffer: Vec::new(),
            buffer_offset: 0,
            scratch: String::new(),
        }
    }

    fn bytes(&mut self, range: &ScanRange, address: u64) -> Result<&[u8]> {
        let start = range.address.unwrap_or(0);
        let inside = address.wrapping_sub(start);
        let offset = range.file_offset + inside;
        let available = range.size.saturating_sub(inside);
        let want = (self.arch.max_len() as u64).min(available);
        let loaded = offset >= self.buffer_offset
            && offset + want <= self.buffer_offset + self.buffer.len() as u64;
        if !loaded {
            let length = available.min(BLOCK_BYTES as u64) as usize;
            self.buffer.resize(length, 0);
            let got = self
                .reader
                .borrow_mut()
                .read_into(offset, &mut self.buffer)?;
            self.buffer.truncate(got);
            self.buffer_offset = offset;
        }
        let from = (offset - self.buffer_offset) as usize;
        let to = (from + want as usize).min(self.buffer.len());
        Ok(&self.buffer[from.min(to)..to])
    }

    fn item(&mut self, work: &mut Work) -> Result<Item> {
        let ordinal = self.next;
        let (range_index, address, len, contiguous) = self.index.locate(ordinal)?;
        let range = self
            .ranges
            .get(range_index as usize)
            .context("search index names a range the image does not have")?;
        let arch = self.arch;
        let mut window = [0_u8; 15];
        let length = {
            let bytes = self.bytes(range, address)?;
            window[..bytes.len()].copy_from_slice(bytes);
            bytes.len()
        };
        let window = &window[..length];
        work.instructions_decoded += 1;
        let decoded = match arch {
            Arch::X86_64 => insn::decode_x86(64, window, address),
            Arch::X86_32 => insn::decode_x86(32, window, address),
            Arch::A64 => insn::decode_a64(window, address, &mut self.scratch),
        };
        let insn = decoded
            .filter(|insn| insn.len == len)
            .context("the search index does not match the image: rebuild it (index build)")?;
        let item = Item {
            pos: Pos {
                phase: self.phase,
                major: u64::from(range_index),
                minor: address,
            },
            next: Pos {
                phase: self.phase,
                major: u64::from(range_index),
                minor: insn.end(),
            },
            insn,
            contiguous: contiguous && !self.fresh,
            graph: None,
        };
        self.fresh = false;
        self.next += 1;
        Ok(item)
    }
}

impl InsnStream for IndexedStream<'_> {
    fn seek(&mut self, pos: Pos, back: usize) {
        let ordinal = self
            .index
            .ordinal_at(pos.major, pos.minor)
            .unwrap_or(u64::MAX);
        let back = if self.arch == Arch::A64 {
            back as u64
        } else {
            0
        };
        self.span = self.spans.partition_point(|span| span.1 <= ordinal);
        if let Some(span) = self.spans.get(self.span) {
            self.next = ordinal.saturating_sub(back).max(span.0);
        }
        self.fresh = true;
    }

    fn position(&self) -> Pos {
        let Some(span) = self.spans.get(self.span) else {
            return Pos {
                phase: self.phase,
                major: self.ranges.len() as u64,
                minor: 0,
            };
        };
        let ordinal = self.next.max(span.0);
        match self.index.locate(ordinal) {
            Ok((range, address, _, _)) => Pos {
                phase: self.phase,
                major: u64::from(range),
                minor: address,
            },
            Err(_) => Pos {
                phase: self.phase,
                major: self.ranges.len() as u64,
                minor: 0,
            },
        }
    }

    fn next_insn(&mut self, work: &mut Work) -> Result<Option<Item>> {
        loop {
            let Some(&(start, end)) = self.spans.get(self.span) else {
                return Ok(None);
            };
            if self.next < start {
                self.next = start;
                self.fresh = true;
            }
            if self.next >= end {
                self.span += 1;
                self.fresh = true;
                continue;
            }
            if work.spent() {
                return Ok(None);
            }
            return self.item(work).map(Some);
        }
    }
}

// ---------------------------------------------------------------- build

/// The constant keys' view of the preceding items (what the matcher's
/// lookback reads): an AArch64 `adrp` just before, and a `movz`/`movn`
/// chain.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct ConstState {
    /// The page register number and page of an `adrp` right before.
    adrp: Option<(u8, u64)>,
    /// Register, 64-bit, value, instructions of a `movz`/`movn` chain.
    chain: Option<(u8, bool, u64, u8)>,
}

/// A value the matcher compares with [`insn::value_equals`]: under its own
/// width and, for a 64-bit value, the 32-bit value it sign-extends.
fn push_built(out: &mut Vec<(u8, u64)>, width: u8, value: u64) {
    out.push((width, value));
    if width == 64
        && let Some(low) = insn::sign_extended_low32(value)
    {
        out.push((32, low));
    }
}

fn x_number(register: insn::Reg) -> Option<u8> {
    match register {
        insn::Reg::A64(insn::A64Reg::X(n) | insn::A64Reg::W(n)) => Some(n),
        _ => None,
    }
}

impl ConstState {
    /// Every (width, value) the constant matcher can find at this item,
    /// and more: the keys are a superset.
    fn keys(&mut self, item: &Item, out: &mut Vec<(u8, u64)>) {
        use yaxpeax_arm::armv8::a64::Opcode;
        if !item.contiguous {
            *self = Self::default();
        }
        let insn = &item.insn;
        let ops = insn.ops();
        let mut adrp = None;
        if let MnemonicId::A64(opcode) = insn.mnemonic {
            let word =
                u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
            let wide = word >> 31 == 1;
            let width: u8 = if wide { 64 } else { 32 };
            let value_mask = if wide { u64::MAX } else { 0xffff_ffff };
            let rd = (word & 31) as u8;
            let shift = ((word >> 21) & 3) * 16;
            let part = u64::from((word >> 5) & 0xffff) << shift;
            match word & 0x7f80_0000 {
                0x5280_0000 => self.chain = Some((rd, wide, part & value_mask, 1)),
                0x1280_0000 => {
                    let value = !part & value_mask;
                    self.chain = Some((rd, wide, value, 1));
                    push_built(out, width, value);
                }
                0x7280_0000 => match self.chain.as_mut() {
                    Some((chained, chain_wide, value, count))
                        if *chained == rd
                            && *chain_wide == wide
                            && item.contiguous
                            && *count < 4 =>
                    {
                        *value = ((*value & !(0xffff_u64 << shift)) | part) & value_mask;
                        *count += 1;
                        push_built(out, width, *value);
                    }
                    _ => self.chain = None,
                },
                _ => self.chain = None,
            }
            if let Some((page_register, page)) = self.adrp
                && item.contiguous
            {
                if opcode == Opcode::ADD {
                    if let (Some(Op::Reg(source)), Some(Op::Imm { value, .. })) =
                        (ops.get(1), ops.get(2))
                        && x_number(*source) == Some(page_register)
                    {
                        out.push((64, page.wrapping_add(*value)));
                    }
                } else {
                    for op in ops {
                        if let Op::Mem {
                            base: Some(base),
                            index: None,
                            displacement,
                            ..
                        } = op
                            && x_number(*base) == Some(page_register)
                        {
                            out.push((64, page.wrapping_add_signed(*displacement)));
                        }
                    }
                }
            }
            if opcode == Opcode::ADRP
                && let (Some(Op::Reg(register)), Some(Op::Address(page))) =
                    (ops.first(), ops.get(1))
                && let Some(number) = x_number(*register)
            {
                // The matcher compares X and W register numbers (same_x).
                adrp = Some((number, *page));
            }
        }
        self.adrp = adrp;
        for op in ops {
            if let Op::Imm {
                value,
                width,
                encoded,
            } = *op
            {
                push_built(out, width, value & mask(width));
                if let Some((value, width)) = encoded {
                    out.push((width, value & mask(width)));
                }
            }
        }
        if let Some(address) = insn.static_address() {
            out.push((64, address));
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Progress {
    version: u32,
    fingerprint: String,
    segments: Vec<String>,
    next: u64,
    state: LinearState,
    consts: ConstState,
    last_range: Option<u32>,
}

/// Postings of one key while a segment is built.
#[derive(Default)]
struct Building {
    first: u32,
    last: u32,
    count: u32,
    bytes: Vec<u8>,
}

/// One segment in memory: items `first..first + bytes.len()`.
struct Segment {
    first: u64,
    bytes: Vec<u8>,
    checkpoints: Vec<u64>,
    exceptions: Vec<(u64, u64)>,
    range_starts: Vec<(u64, u32)>,
    postings: HashMap<u64, Building>,
    first_range: Vec<(u32, u64)>,
}

impl Segment {
    fn new(first: u64) -> Self {
        Self {
            first,
            bytes: Vec::new(),
            checkpoints: Vec::new(),
            exceptions: Vec::new(),
            range_starts: Vec::new(),
            postings: HashMap::new(),
            first_range: Vec::new(),
        }
    }

    fn post(&mut self, key: u64, ordinal: u32) {
        let entry = self.postings.entry(key).or_default();
        if entry.count == 0 {
            entry.first = ordinal;
        } else if entry.last == ordinal {
            return;
        } else {
            put_varint(&mut entry.bytes, u64::from(ordinal - entry.last));
        }
        entry.last = ordinal;
        entry.count += 1;
    }
}

/// Create a temporary file of the index, for the user only. A leftover of
/// an earlier process with the same ID is replaced.
fn create_private(path: &Path) -> Result<File> {
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::verify_confidential_directory(
        path.parent().context("search index file has no parent")?,
    )?;
    let _ = fs::remove_file(path);
    #[cfg(windows)]
    {
        crate::windows_path_trust::windows_profile::create_private_generated_file(path)
    }
    #[cfg(not(windows))]
    {
        Ok(crate::store::private_file_options().open(path)?)
    }
}

#[cfg(windows)]
fn prepare_private_index_directory(dir: &Path) -> Result<()> {
    crate::windows_path_trust::windows_profile::preflight_confidential_directory(dir)?;
    crate::store::private_directory_builder(true).create(dir)?;
    crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(dir)
}

/// Writes posting data in verified blocks and directory rows.
struct DataWriter {
    data: Vec<u8>,
    rows: Vec<Row>,
}

/// Write a file: table chunks, posting data, directory, manifest.
fn write_file(
    path: &Path,
    manifest: &mut Manifest,
    chunks: &[Vec<u8>],
    data: &DataWriter,
) -> Result<()> {
    let parent = path.parent().context("search index path has no parent")?;
    #[cfg(windows)]
    prepare_private_index_directory(parent)?;
    #[cfg(not(windows))]
    crate::store::private_directory_builder(true).create(parent)?;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let temporary = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("index"),
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let mut out = BufWriter::new(create_private(&temporary)?);
        let mut at = 0_u64;
        out.write_all(MAGIC)?;
        at += MAGIC.len() as u64;
        for (entry, bytes) in manifest.chunks.iter_mut().zip(chunks) {
            entry.offset = at;
            entry.len = bytes.len() as u64;
            entry.sha256 = sha_hex(bytes);
            out.write_all(bytes)?;
            at += bytes.len() as u64;
        }
        manifest.data_offset = at;
        manifest.data_len = data.data.len() as u64;
        manifest.blocks.clear();
        // Blocks end at row boundaries once they reach BLOCK_BYTES.
        let mut ends: Vec<usize> = Vec::new();
        let mut block_start = 0usize;
        for row in &data.rows {
            let end = (row.offset + u64::from(row.len)) as usize;
            if end - block_start >= BLOCK_BYTES {
                ends.push(end);
                block_start = end;
            }
        }
        ends.push(data.data.len());
        let mut start = 0usize;
        for end in ends {
            if end > start {
                manifest.blocks.push(BlockEntry {
                    offset: at + start as u64,
                    len: (end - start) as u64,
                    sha256: sha_hex(&data.data[start..end]),
                });
                start = end;
            }
        }
        out.write_all(&data.data)?;
        at += data.data.len() as u64;
        manifest.directory.clear();
        for rows in data.rows.chunks(DIRECTORY_CHUNK_ENTRIES) {
            let mut bytes = Vec::with_capacity(rows.len() * ENTRY_BYTES);
            for row in rows {
                row.encode(&mut bytes);
            }
            manifest.directory.push(DirectoryChunk {
                first_key: rows[0].key,
                entries: rows.len() as u64,
                offset: at,
                len: bytes.len() as u64,
                sha256: sha_hex(&bytes),
            });
            out.write_all(&bytes)?;
            at += bytes.len() as u64;
        }
        let text = serde_json::to_vec(manifest)?;
        out.write_all(&text)?;
        out.write_all(&(text.len() as u64).to_le_bytes())?;
        out.write_all(MAGIC)?;
        out.flush()?;
        drop(out);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.with_context(|| format!("publishing {}", path.display()))
}

fn chunk_bytes(bytes: &[u8], checkpoints: &[u64], exceptions: &[(u32, u64)]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(12 + bytes.len() + checkpoints.len() * 8 + exceptions.len() * 12);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out.extend_from_slice(&(checkpoints.len() as u32).to_le_bytes());
    for checkpoint in checkpoints {
        out.extend_from_slice(&checkpoint.to_le_bytes());
    }
    out.extend_from_slice(&(exceptions.len() as u32).to_le_bytes());
    for (offset, address) in exceptions {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&address.to_le_bytes());
    }
    out
}

/// Publish one segment file.
fn write_segment(path: &Path, fingerprint: &str, arch: Arch, segment: Segment) -> Result<()> {
    let items = segment.bytes.len() as u64;
    let mut chunks = Vec::new();
    let mut entries = Vec::new();
    let mut exception_at = 0usize;
    for (index, start) in (0..items).step_by(CHUNK_ITEMS as usize).enumerate() {
        let end = (start + CHUNK_ITEMS).min(items);
        let checkpoints =
            &segment.checkpoints[(start / CHECKPOINT) as usize..end.div_ceil(CHECKPOINT) as usize];
        let mut exceptions = Vec::new();
        while let Some(&(offset, address)) = segment.exceptions.get(exception_at) {
            if offset >= end {
                break;
            }
            exceptions.push(((offset - start) as u32, address));
            exception_at += 1;
        }
        chunks.push(chunk_bytes(
            &segment.bytes[start as usize..end as usize],
            checkpoints,
            &exceptions,
        ));
        let (first_range, first_address) = segment.first_range[index];
        entries.push(ChunkEntry {
            first: segment.first + start,
            items: end - start,
            first_range,
            first_address,
            offset: 0,
            len: 0,
            sha256: String::new(),
        });
    }
    let mut keys: Vec<u64> = segment.postings.keys().copied().collect();
    keys.sort_unstable();
    let mut data = DataWriter {
        data: Vec::new(),
        rows: Vec::with_capacity(keys.len()),
    };
    for key in keys {
        let building = &segment.postings[&key];
        data.rows.push(Row {
            key,
            count: building.count,
            first: building.first,
            last: building.last,
            offset: data.data.len() as u64,
            len: building.bytes.len() as u32,
        });
        data.data.extend_from_slice(&building.bytes);
    }
    let mut manifest = Manifest {
        version: INDEX_VERSION,
        fingerprint: fingerprint.to_owned(),
        arch: arch.name().to_owned(),
        first: segment.first,
        items,
        range_starts: segment.range_starts,
        chunks: entries,
        blocks: Vec::new(),
        directory: Vec::new(),
        data_offset: 0,
        data_len: 0,
    };
    write_file(path, &mut manifest, &chunks, &data)
}

/// Merge segment files (in ordinal order) into one index file.
fn merge(root: &Path, path: &Path, fingerprint: &str, segments: &[PathBuf]) -> Result<()> {
    let opened: Vec<Index> = segments
        .iter()
        .map(|segment| Index::open_at(root, segment, fingerprint))
        .collect::<Result<_>>()?;
    let mut expected = 0;
    for index in &opened {
        ensure!(
            index.manifest.first == expected,
            "search index segments do not follow each other"
        );
        expected += index.manifest.items;
        // Every posting block is verified before its bytes are copied.
        for block in &index.manifest.blocks {
            let data = read_at(
                &mut index.file.borrow_mut(),
                block.offset,
                block.len,
                MAX_LIST_BYTES,
            )?;
            ensure!(
                sha_hex(&data) == block.sha256,
                "search index segment block does not match its digest"
            );
        }
    }
    let mut chunks = Vec::new();
    let mut entries = Vec::new();
    let mut range_starts: Vec<(u64, u32)> = Vec::new();
    for index in &opened {
        for (at, entry) in index.manifest.chunks.iter().enumerate() {
            let data = read_at(
                &mut index.file.borrow_mut(),
                entry.offset,
                entry.len,
                MAX_CHUNK_BYTES,
            )?;
            ensure!(
                sha_hex(&data) == entry.sha256,
                "search index segment chunk does not match its digest"
            );
            let _ = at;
            chunks.push(data);
            entries.push(entry.clone());
        }
        for start in &index.manifest.range_starts {
            if range_starts.last().is_none_or(|last| last.1 != start.1) {
                range_starts.push(*start);
            }
        }
    }
    // Every key's rows, by key then segment.
    let mut all: Vec<(u64, usize, Row)> = Vec::new();
    for (segment, index) in opened.iter().enumerate() {
        for chunk in 0..index.manifest.directory.len() {
            for row in index.directory_chunk(chunk)? {
                all.push((row.key, segment, row));
            }
        }
    }
    all.sort_unstable_by_key(|(key, segment, _)| (*key, *segment));
    let mut data = DataWriter {
        data: Vec::new(),
        rows: Vec::new(),
    };
    let mut at = 0;
    while at < all.len() {
        let key = all[at].0;
        let offset = data.data.len() as u64;
        let mut merged: Option<Row> = None;
        while at < all.len() && all[at].0 == key {
            let (_, segment, row) = all[at];
            let index = &opened[segment];
            let mut bytes = Vec::new();
            if row.len > 0 {
                let start = index.manifest.data_offset + row.offset;
                bytes = read_at(
                    &mut index.file.borrow_mut(),
                    start,
                    u64::from(row.len),
                    MAX_LIST_BYTES,
                )?;
            }
            match merged.as_mut() {
                None => {
                    data.data.extend_from_slice(&bytes);
                    merged = Some(Row { offset, ..row });
                }
                Some(known) => {
                    ensure!(row.first > known.last, "search index segments overlap");
                    put_varint(&mut data.data, u64::from(row.first - known.last));
                    data.data.extend_from_slice(&bytes);
                    known.count = known.count.checked_add(row.count).context("postings")?;
                    known.last = row.last;
                }
            }
            at += 1;
        }
        let mut row = merged.expect("one row at least");
        row.len = u32::try_from(data.data.len() as u64 - offset).context("posting list size")?;
        data.rows.push(row);
    }
    let mut manifest = Manifest {
        version: INDEX_VERSION,
        fingerprint: fingerprint.to_owned(),
        arch: opened
            .first()
            .map(|index| index.manifest.arch.clone())
            .unwrap_or_default(),
        first: 0,
        items: expected,
        range_starts,
        chunks: entries,
        blocks: Vec::new(),
        directory: Vec::new(),
        data_offset: 0,
        data_len: 0,
    };
    write_file(path, &mut manifest, &chunks, &data)
}

/// How a build call ended.
pub enum Built {
    Ready(Index),
    /// The budget ended first; this fraction of the code is indexed.
    Progress(f64),
}

/// Open the published index of this fingerprint, if any.
pub fn open_ready(root: &Path, dir: &Path, fingerprint: &str) -> Result<Option<Index>> {
    let path = dir.join(FINAL_NAME);
    if !path.exists() {
        return Ok(None);
    }
    Index::open_at(root, &path, fingerprint).map(Some)
}

/// Build (or resume building) the index until it is published or the
/// deadline passes. Each finished slice is published as a segment.
#[allow(clippy::too_many_arguments)]
pub fn build(
    root: &Path,
    dir: &Path,
    fingerprint: &str,
    reader: &RefCell<Source>,
    ranges: &[ScanRange],
    starts: &[u64],
    arch: Arch,
    deadline: Option<Instant>,
) -> Result<Built> {
    let damaged = match open_ready(root, dir, fingerprint) {
        Ok(Some(index)) => return Ok(Built::Ready(index)),
        Ok(None) => false,
        Err(_) => true,
    };
    #[cfg(windows)]
    prepare_private_index_directory(dir)?;
    if damaged {
        let _ = fs::remove_file(dir.join(FINAL_NAME));
    }
    #[cfg(not(windows))]
    crate::store::private_directory_builder(true).create(dir)?;
    let saved = load_progress(dir, fingerprint);
    let mut stream = LinearStream::new(reader, ranges, starts, arch, 0);
    let mut progress = match saved {
        Some(progress) => {
            stream.restore(progress.state);
            progress
        }
        None => Progress {
            version: INDEX_VERSION,
            fingerprint: fingerprint.to_owned(),
            segments: Vec::new(),
            next: 0,
            state: stream.state(),
            consts: ConstState::default(),
            last_range: None,
        },
    };
    let total_bytes: u64 = ranges.iter().map(|range| range.size).sum();
    let done_bytes = |state: &LinearState| -> u64 {
        let before: u64 = ranges
            .iter()
            .take(state.range)
            .map(|range| range.size)
            .sum();
        let inside = ranges.get(state.range).map_or(0, |range| {
            state
                .address
                .saturating_sub(range.address.unwrap_or(0))
                .min(range.size)
        });
        before + inside
    };
    let mut segment = Segment::new(progress.next);
    let mut consts = progress.consts;
    let mut last_range = progress.last_range;
    let mut keys = Vec::new();
    let mut values = Vec::new();
    let mut work = Work::new(None);
    loop {
        let ordinal = progress.next + segment.bytes.len() as u64;
        if ordinal % CHUNK_ITEMS == 0 {
            // A fresh work counter per chunk: the build is bounded by its
            // own item bound and the deadline, not the per-search bounds.
            work = Work::new(None);
            let full = segment.bytes.len() as u64 >= SEGMENT_ITEMS;
            let late = deadline.is_some_and(|deadline| Instant::now() >= deadline);
            if !segment.bytes.is_empty() && (full || late) {
                flush(
                    dir,
                    fingerprint,
                    arch,
                    &mut progress,
                    segment,
                    &stream,
                    consts,
                    last_range,
                )?;
                segment = Segment::new(progress.next);
                if late {
                    let fraction = if total_bytes == 0 {
                        1.0
                    } else {
                        done_bytes(&progress.state) as f64 / total_bytes as f64
                    };
                    return Ok(Built::Progress(fraction.min(0.99)));
                }
            }
            ensure!(
                ordinal < MAX_ITEMS,
                "the code has more instructions than a search index holds"
            );
        }
        let Some(item) = stream.next_insn(&mut work)? else {
            break;
        };
        let ordinal32 = ordinal as u32;
        let offset = ordinal - segment.first;
        let range = item.pos.major as u32;
        if offset % CHUNK_ITEMS == 0 {
            segment.first_range.push((range, item.insn.address));
        }
        if last_range != Some(range) {
            segment.range_starts.push((ordinal, range));
            last_range = Some(range);
        }
        if offset % CHECKPOINT == 0 {
            segment.checkpoints.push(item.insn.address);
        }
        let mut byte = item.insn.len & 0x0f;
        if !item.contiguous {
            byte |= NONCONTIGUOUS;
            segment.exceptions.push((offset, item.insn.address));
        }
        segment.bytes.push(byte);
        keys.clear();
        insn::keys::of(&item.insn, &mut keys);
        for key in &keys {
            segment.post(*key, ordinal32);
        }
        values.clear();
        consts.keys(&item, &mut values);
        let mut buckets: Vec<u64> = values
            .iter()
            .map(|(width, value)| bucket(*width, value & mask(*width)))
            .collect();
        buckets.sort_unstable();
        buckets.dedup();
        for key in buckets {
            segment.post(key, ordinal32);
        }
    }
    if !segment.bytes.is_empty() {
        flush(
            dir,
            fingerprint,
            arch,
            &mut progress,
            segment,
            &stream,
            consts,
            last_range,
        )?;
    }
    let paths: Vec<PathBuf> = progress
        .segments
        .iter()
        .map(|name| dir.join(name))
        .collect();
    let final_path = dir.join(FINAL_NAME);
    // Another builder (a concurrent client) may have published first.
    if let Some(index) = open_ready(root, dir, fingerprint)? {
        return Ok(Built::Ready(index));
    }
    if paths.is_empty() {
        // No instruction at all: an empty index.
        let mut manifest = Manifest {
            version: INDEX_VERSION,
            fingerprint: fingerprint.to_owned(),
            arch: arch.name().to_owned(),
            first: 0,
            items: 0,
            range_starts: Vec::new(),
            chunks: Vec::new(),
            blocks: Vec::new(),
            directory: Vec::new(),
            data_offset: 0,
            data_len: 0,
        };
        write_file(
            &final_path,
            &mut manifest,
            &[],
            &DataWriter {
                data: Vec::new(),
                rows: Vec::new(),
            },
        )?;
    } else {
        merge(root, &final_path, fingerprint, &paths)?;
    }
    let _ = fs::remove_file(dir.join(PROGRESS_NAME));
    for path in &paths {
        let _ = fs::remove_file(path);
    }
    remove_stale_siblings(dir);
    let index = open_ready(root, dir, fingerprint)?
        .context("search index disappeared after it was published")?;
    Ok(Built::Ready(index))
}

/// A segment name exactly as [`publish_segment`] writes it:
/// `segment-<ten decimal digits>.zss`. Nothing else in a progress record is
/// ever joined to a path, so a record cannot name a file in another
/// directory, an absolute path, a drive, a network share or a stream.
fn segment_file_name(name: &str) -> bool {
    name.strip_prefix("segment-")
        .and_then(|rest| rest.strip_suffix(".zss"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

const PROGRESS_MAC_DOMAIN: &str = "zword.search-index.progress.v1";
const MAX_PROGRESS_BYTES: u64 = 16 * 1024 * 1024;

/// The progress record as stored: one line of JSON, then one line with its
/// MAC under the installation key (empty when this installation has none).
fn encode_progress(progress: &Progress) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(progress)?;
    let tag = crate::store::trust::mac(
        PROGRESS_MAC_DOMAIN,
        &[progress.fingerprint.as_bytes(), &bytes],
    );
    bytes.push(b'\n');
    if let Some(tag) = tag {
        bytes.extend_from_slice(crate::store::trust::hex(&tag).as_bytes());
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// The saved state of an unfinished build, if it can be resumed.
///
/// The record decides where a build resumes and which segments are merged,
/// so a forged one could publish an index that covers part of the code as
/// if it were complete. It is therefore accepted only with a MAC of this
/// installation; any other record (one that came with a store, one an
/// earlier release wrote) is ignored and the build starts again. Without
/// an installation key (no per-user state directory, see `store::trust`)
/// there is nothing to check a MAC against and the record is accepted on
/// its form alone: that is the one case in which a store's author can
/// still shorten an index.
fn load_progress(dir: &Path, fingerprint: &str) -> Option<Progress> {
    let path = dir.join(PROGRESS_NAME);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_PROGRESS_BYTES {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    let body = bytes.strip_suffix(b"\n")?;
    let split = body.iter().rposition(|byte| *byte == b'\n')?;
    let (json, tag) = (&body[..split], &body[split + 1..]);
    if crate::store::trust::key_unavailable().is_none() {
        let tag = crate::store::trust::unhex(std::str::from_utf8(tag).ok()?)?;
        if !crate::store::trust::mac_matches(
            PROGRESS_MAC_DOMAIN,
            &[fingerprint.as_bytes(), json],
            &tag,
        ) {
            return None;
        }
    }
    let progress: Progress = serde_json::from_slice(json).ok()?;
    let regular = |name: &String| {
        fs::symlink_metadata(dir.join(name))
            .is_ok_and(|metadata| metadata.is_file() && !crate::store::is_redirect(&metadata))
    };
    (progress.version == INDEX_VERSION
        && progress.fingerprint == fingerprint
        && progress.segments.iter().all(|name| segment_file_name(name))
        && progress.segments.iter().all(regular))
    .then_some(progress)
}

/// True for a file name only an index build writes in its directory.
fn index_file_name(name: &str) -> bool {
    name == FINAL_NAME
        || name == PROGRESS_NAME
        || (name.starts_with("segment-") && name.ends_with(".zss"))
}

/// Remove the indexes of an earlier function index or layout of the same
/// binary: they are never read again. Nothing is removed recursively, and
/// nothing an index build did not write: only when `dir` sits in a
/// directory named `search-index-v1`, only sibling directories named like
/// a fingerprint (32 hexadecimal digits), only the files in them that an
/// index build writes, and then the sibling itself if that left it empty
/// (`remove_dir` fails on anything else in it, which is then kept).
fn remove_stale_siblings(dir: &Path) {
    let (Some(parent), Some(own)) = (dir.parent(), dir.file_name()) else {
        return;
    };
    if parent.file_name().is_none_or(|name| name != DIRECTORY) {
        return;
    }
    #[cfg(windows)]
    if crate::windows_path_trust::windows_profile::verify_confidential_directory(parent).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let fingerprint_like = name
            .to_str()
            .is_some_and(|name| name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()));
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if name == own || !fingerprint_like || !kind.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        for file in files.flatten() {
            let ours = file.file_name().to_str().is_some_and(index_file_name);
            if ours && file.file_type().is_ok_and(|kind| kind.is_file()) {
                let _ = fs::remove_file(file.path());
            }
        }
        let _ = fs::remove_dir(entry.path());
    }
}

#[allow(clippy::too_many_arguments)]
fn flush(
    dir: &Path,
    fingerprint: &str,
    arch: Arch,
    progress: &mut Progress,
    segment: Segment,
    stream: &LinearStream<'_>,
    consts: ConstState,
    last_range: Option<u32>,
) -> Result<()> {
    let items = segment.bytes.len() as u64;
    let name = format!("segment-{:010}.zss", segment.first);
    write_segment(&dir.join(&name), fingerprint, arch, segment)?;
    progress.segments.retain(|known| *known != name);
    progress.segments.push(name);
    progress.next += items;
    progress.state = stream.state();
    progress.consts = consts;
    progress.last_range = last_range;
    let path = dir.join(PROGRESS_NAME);
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let temporary = dir.join(format!(
        ".{PROGRESS_NAME}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    create_private(&temporary)?.write_all(&encode_progress(progress)?)?;
    fs::rename(&temporary, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{
        insn::Pattern,
        scan::{self, CodeValues, ConstSource, HitKind, HitSource, Phases, SequenceSource},
    };
    use super::*;

    /// Security review P2-L12: a ten-byte varint whose last byte carries
    /// more than bit 63 decoded as a truncated value instead of failing.
    #[test]
    fn a_varint_wider_than_64_bits_is_refused_not_truncated() {
        for value in [0, 1, 127, 128, u64::from(u32::MAX), u64::MAX - 1, u64::MAX] {
            let mut bytes = Vec::new();
            put_varint(&mut bytes, value);
            let mut at = 0;
            assert_eq!(get_varint(&bytes, &mut at), Some(value));
            assert_eq!(at, bytes.len());
        }
        let mut overlong = vec![0xff; 9];
        overlong.push(0x7f);
        assert_eq!(get_varint(&overlong, &mut 0), None);
        let mut eleven = vec![0x80; 10];
        eleven.push(0);
        assert_eq!(get_varint(&eleven, &mut 0), None);
    }

    /// A unique scratch root `%TEMP%/zword-test-search-index-<name>-<pid>-<n>`
    /// this test creates (and alone removes), with the work under
    /// `<root>/work`, so a cleanup that looks at siblings of a work
    /// directory only ever sees the test's own directories.
    struct Scratch {
        root: PathBuf,
        work: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            #[cfg(windows)]
            let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
            #[cfg(not(windows))]
            let base = std::env::temp_dir();
            let root = base.join(format!(
                "zword-test-search-index-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            // create_dir (not create_dir_all) fails if the root exists: the
            // test never adopts a directory it did not create.
            fs::create_dir(&root).expect("a fresh scratch root");
            #[cfg(windows)]
            crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
                &root,
            )
            .expect("private scratch root");
            #[cfg(windows)]
            crate::store::trust::prepare_store_root(&root).expect("local scratch store root");
            let work = root.join("work");
            fs::create_dir(&work).unwrap();
            #[cfg(windows)]
            crate::windows_path_trust::windows_profile::verify_confidential_directory(&work)
                .expect("private scratch work directory");
            Self { root, work }
        }

        fn index_dir(&self, fingerprint: &str) -> PathBuf {
            self.work.join(DIRECTORY).join(fingerprint)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn stale_index_cleanup_removes_only_what_an_index_wrote() {
        let scratch = Scratch::new("cleanup");
        let hex = |digit: char| std::iter::repeat_n(digit, 32).collect::<String>();
        let parent = scratch.work.join(DIRECTORY);
        let own = parent.join(hex('a'));
        fs::create_dir_all(&own).unwrap();
        let make = |dir: &Path, files: &[&str]| {
            fs::create_dir_all(dir).unwrap();
            for file in files {
                fs::write(dir.join(file), b"x").unwrap();
            }
        };
        // Inside search-index-v1: a stale index (removed), a fingerprint-named
        // directory with a foreign file (only the index files go), a
        // fingerprint-named directory holding a subdirectory, and other names.
        let stale = parent.join(hex('b'));
        make(
            &stale,
            &[FINAL_NAME, PROGRESS_NAME, "segment-0000000000.zss"],
        );
        let mixed = parent.join(hex('c'));
        make(&mixed, &[FINAL_NAME, "keep.txt"]);
        let nested = parent.join(hex('d'));
        make(&nested.join("inner"), &[FINAL_NAME]);
        let named = parent.join("notes");
        make(&named, &[FINAL_NAME]);
        fs::write(parent.join(hex('e')), b"a file").unwrap();
        // Outside a search-index-v1 parent: nothing is touched.
        let outside_own = scratch.work.join("elsewhere").join(hex('a'));
        fs::create_dir_all(&outside_own).unwrap();
        let outside = scratch.work.join("elsewhere").join(hex('f'));
        make(&outside, &[FINAL_NAME]);
        let top = scratch.work.join(hex('9'));
        make(&top, &[FINAL_NAME]);

        remove_stale_siblings(&own);
        remove_stale_siblings(&outside_own);
        remove_stale_siblings(&scratch.work);

        assert!(own.is_dir());
        assert!(!stale.exists());
        assert!(mixed.join("keep.txt").is_file() && !mixed.join(FINAL_NAME).exists());
        assert!(nested.join("inner").join(FINAL_NAME).is_file());
        assert!(named.join(FINAL_NAME).is_file());
        assert!(parent.join(hex('e')).is_file());
        assert!(outside.join(FINAL_NAME).is_file());
        assert!(top.join(FINAL_NAME).is_file());
        assert!(scratch.root.is_dir());
    }

    /// A deterministic mix of common encodings and noise.
    fn code(seed: u64, words: usize, a64: bool) -> Vec<u8> {
        let mut state = seed;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut out = Vec::new();
        while out.len() < words * 4 {
            let pick = next();
            if a64 {
                let rd = (pick >> 8) as u32 & 3;
                let word: u32 = match pick % 9 {
                    0 => 0xd280_0000 | (((pick >> 16) as u32 & 0xffff) << 5) | rd,
                    1 => 0xf2a0_0000 | (((pick >> 16) as u32 & 0xffff) << 5) | rd,
                    2 => 0x9000_0000 | rd | (((pick >> 20) as u32 & 0x7ffff) << 5),
                    3 => 0x9100_0000 | rd | (rd << 5) | (((pick >> 24) as u32 & 0xfff) << 10),
                    4 => 0xd65f_03c0,
                    5 => 0xf940_0000 | rd | (rd << 5),
                    6 => 0x5280_0000 | (((pick >> 16) as u32 & 0x3) << 5) | rd,
                    _ => (pick >> 32) as u32,
                };
                out.extend_from_slice(&word.to_le_bytes());
            } else {
                let snippets: [&[u8]; 8] = [
                    &[0x48, 0x83, 0xec, 0x28],
                    &[0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00],
                    &[0xb8, 0x20, 0x83, 0xb8, 0xed],
                    &[0xe8, 0x00, 0x01, 0x00, 0x00],
                    &[0xc3],
                    &[0x48, 0x89, 0x5c, 0x24, 0x08],
                    &[0x6a, 0x05],
                    &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],
                ];
                if pick % 5 == 0 {
                    out.push((pick >> 40) as u8);
                } else {
                    out.extend_from_slice(snippets[(pick >> 3) as usize % snippets.len()]);
                }
            }
        }
        out
    }

    fn ranges(sizes: &[u64]) -> Vec<ScanRange> {
        let mut offset = 0;
        sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                let range = ScanRange {
                    name: format!(".text{index}"),
                    segment: None,
                    file_offset: offset,
                    size: *size,
                    address: Some(0x40_0000 + offset * 2),
                };
                offset += size;
                range
            })
            .collect()
    }

    /// Every hit (position, first instruction) and the totals, paging by
    /// `limit` through cursors.
    fn all<'a>(
        make: &mut dyn FnMut() -> Box<dyn HitSource + 'a>,
        limit: usize,
    ) -> Vec<(scan::Pos, u64)> {
        let mut found = Vec::new();
        let mut cursor = None;
        loop {
            let mut source = Phases::new(vec![make()]);
            let mut work = Work::new(None);
            let page = scan::page(&mut source, cursor, limit, &mut work).unwrap();
            let total = page.total.unwrap();
            for hit in &page.hits {
                let first = match &hit.kind {
                    HitKind::Code { insns, value, .. } => {
                        insns.first().map_or(0, |insn| insn.address) ^ ((*value as u64) << 60)
                    }
                    HitKind::Bytes { .. } => 0,
                };
                found.push((hit.pos, first));
            }
            assert!(found.len() as u64 <= total);
            match page.next {
                Some(next) => cursor = Some(next),
                None => {
                    assert_eq!(found.len() as u64, total);
                    return found;
                }
            }
        }
    }

    fn check(
        arch: Arch,
        bytes: Vec<u8>,
        sizes: &[u64],
        starts: &[u64],
        patterns: &[&str],
        values: &[i128],
    ) {
        let scratch = Scratch::new(arch.name());
        let reader = RefCell::new(Source::from_bytes(bytes));
        let ranges = ranges(sizes);
        let fingerprint = fingerprint("test", arch, &ranges, "");
        let dir = scratch.index_dir(&fingerprint);
        // A deadline in the past publishes one chunk per call: the build
        // resumes from its progress record until it merges the segments.
        let mut calls = 0;
        let index = loop {
            calls += 1;
            assert!(calls < 100);
            match build(
                &scratch.root,
                &dir,
                &fingerprint,
                &reader,
                &ranges,
                starts,
                arch,
                Some(Instant::now()),
            )
            .unwrap()
            {
                Built::Ready(index) => break index,
                Built::Progress(fraction) => assert!((0.0..1.0).contains(&fraction)),
            }
        };
        assert!(calls > 2, "the build was resumed ({calls} calls)");
        assert!(index.items() > 3 * CHUNK_ITEMS / 2);
        for text in patterns {
            let pattern = Pattern::parse(text, arch).unwrap();
            let plan = plan_pattern(&index, &pattern).unwrap().expect("selective");
            for limit in [3, 256] {
                let scanned = all(
                    &mut || {
                        Box::new(SequenceSource::new(
                            LinearStream::new(&reader, &ranges, starts, arch, 0),
                            pattern.clone(),
                        ))
                    },
                    limit,
                );
                let indexed = all(
                    &mut || {
                        Box::new(SequenceSource::new(
                            IndexedStream::new(
                                &index,
                                &reader,
                                &ranges,
                                arch,
                                0,
                                plan.spans.clone(),
                            ),
                            pattern.clone(),
                        ))
                    },
                    limit,
                );
                assert!(!scanned.is_empty(), "{text}");
                assert_eq!(scanned, indexed, "{text}");
            }
        }
        for value in values {
            let values = CodeValues {
                values: vec![*value],
                displacements: false,
            };
            let plan = plan_values(&index, &[*value], arch)
                .unwrap()
                .expect("selective");
            let scanned = all(
                &mut || {
                    Box::new(ConstSource::new(
                        LinearStream::new(&reader, &ranges, starts, arch, 0),
                        values.clone(),
                    ))
                },
                5,
            );
            let indexed = all(
                &mut || {
                    Box::new(ConstSource::new(
                        IndexedStream::new(&index, &reader, &ranges, arch, 0, plan.spans.clone()),
                        values.clone(),
                    ))
                },
                5,
            );
            assert!(!scanned.is_empty(), "{value:#x}");
            assert_eq!(scanned, indexed, "{value:#x}");
        }
        // A damaged file is refused, not read.
        let path = dir.join(FINAL_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let middle = bytes.len() / 3;
        bytes[middle] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        let damaged = Index::open(&path, &fingerprint).and_then(|index| {
            for chunk in 0..index.manifest.chunks.len() {
                index.chunk(chunk)?;
            }
            for block in 0..index.manifest.directory.len() {
                for row in index.directory_chunk(block)? {
                    index.postings(&row, &mut Vec::new())?;
                }
            }
            Ok(())
        });
        assert!(damaged.is_err());
        for cut in [0, 10, bytes.len() / 2] {
            fs::write(&path, &bytes[..cut]).unwrap();
            assert!(Index::open(&path, &fingerprint).is_err());
        }
    }

    /// A small x86 build in its own scratch directory.
    struct Fixture {
        scratch: Scratch,
        dir: PathBuf,
        fingerprint: String,
        reader: RefCell<Source>,
        ranges: Vec<ScanRange>,
        starts: Vec<u64>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let bytes = code(7, 160_000, false);
            let size = bytes.len() as u64;
            let ranges = ranges(&[size / 3, size - size / 3]);
            let fingerprint = fingerprint("test", Arch::X86_64, &ranges, "");
            let scratch = Scratch::new(name);
            Self {
                dir: scratch.index_dir(&fingerprint),
                scratch,
                fingerprint,
                reader: RefCell::new(Source::from_bytes(bytes)),
                ranges,
                starts: (0..200).map(|n| 0x40_0000 + n * 1777).collect(),
            }
        }

        fn step(&self, deadline: Option<Instant>) -> Result<Built> {
            build(
                &self.scratch.root,
                &self.dir,
                &self.fingerprint,
                &self.reader,
                &self.ranges,
                &self.starts,
                Arch::X86_64,
                deadline,
            )
        }

        /// One bounded call: a segment and a progress record, no index yet.
        fn start(&self) {
            assert!(matches!(
                self.step(Some(Instant::now())).unwrap(),
                Built::Progress(_)
            ));
        }

        fn finish(&self) -> Index {
            for _ in 0..100 {
                if let Built::Ready(index) = self.step(None).unwrap() {
                    return index;
                }
            }
            panic!("the build did not finish");
        }
    }

    #[cfg(windows)]
    fn grant_world_read(path: &Path) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(windows)]
    fn grant_world_read_file(path: &Path) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:(R)")
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_nonempty_index_directory_refuses_new_postings() -> Result<()> {
        let fixture = Fixture::new("public-nonempty");
        fs::create_dir_all(&fixture.dir)?;
        fs::write(fixture.dir.join("existing"), b"existing")?;
        grant_world_read(&fixture.dir)?;
        assert!(fixture.step(None).is_err());
        assert_eq!(fs::read_dir(&fixture.dir)?.count(), 1);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_empty_index_directory_is_private_before_postings() -> Result<()> {
        let fixture = Fixture::new("public-empty");
        fs::create_dir_all(&fixture.dir)?;
        grant_world_read(&fixture.dir)?;
        drop(fixture.finish());
        crate::windows_path_trust::windows_profile::verify_confidential_directory(&fixture.dir)?;
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(
            fixture.dir.join(FINAL_NAME),
        )?)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_ready_index_is_not_trusted_for_search() -> Result<()> {
        let fixture = Fixture::new("public-ready");
        drop(fixture.finish());
        grant_world_read(&fixture.dir)?;
        let error = open_ready(&fixture.scratch.root, &fixture.dir, &fixture.fingerprint)
            .err()
            .context("public ready index was admitted")?;
        ensure!(
            error
                .chain()
                .any(|cause| cause.is::<crate::store::trust::UnsafeLocalCache>()),
            "unexpected public-index error: {error:#}"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn received_public_ready_index_keeps_its_received_origin() -> Result<()> {
        let fixture = Fixture::new("received-public-ready");
        let items = fixture.finish().items();
        grant_world_read(&fixture.dir)?;
        grant_world_read_file(&fixture.dir.join(FINAL_NAME))?;
        crate::store::trust::register_store(
            &fixture.scratch.root,
            crate::store::trust::Origin::Received,
        )?;
        assert_eq!(
            crate::store::trust::origin(&fixture.scratch.root),
            crate::store::trust::Origin::Received
        );
        assert_eq!(
            open_ready(&fixture.scratch.root, &fixture.dir, &fixture.fingerprint)?
                .context("received index disappeared")?
                .items(),
            items
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_saved_segment_is_refused_before_merge() -> Result<()> {
        let fixture = Fixture::new("public-segment");
        fixture.start();
        let progress = load_progress(&fixture.dir, &fixture.fingerprint)
            .context("first index segment was not saved")?;
        let segment = fixture.dir.join(&progress.segments[0]);
        grant_world_read_file(&segment)?;
        assert!(fixture.step(None).is_err());
        Ok(())
    }

    /// Security review M4: posting blocks listed out of order made
    /// `postings` slice a block from a start past its end and panic.
    #[test]
    fn posting_blocks_out_of_order_are_refused_not_sliced() {
        let fixture = Fixture::new("unsorted-blocks");
        drop(fixture.finish());
        let path = fixture.dir.join(FINAL_NAME);
        let bytes = fs::read(&path).unwrap();
        let tail = bytes.len() - 16;
        let manifest_len = u64::from_le_bytes(bytes[tail..tail + 8].try_into().unwrap()) as usize;
        let manifest_at = tail - manifest_len;
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&bytes[manifest_at..tail]).unwrap();
        let blocks = manifest["blocks"].as_array_mut().unwrap();
        assert!(!blocks.is_empty());
        // A block that lies before the posting data, listed after the real
        // ones, with the true digest of the byte it names.
        blocks.push(serde_json::json!({
            "offset": 0,
            "len": 1,
            "sha256": sha_hex(&bytes[..1]),
        }));
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let mut crafted = bytes[..manifest_at].to_vec();
        crafted.extend_from_slice(&manifest);
        crafted.extend_from_slice(&(manifest.len() as u64).to_le_bytes());
        crafted.extend_from_slice(MAGIC);
        fs::write(&path, crafted).unwrap();
        let read = Index::open(&path, &fixture.fingerprint).and_then(|index| {
            for chunk in 0..index.manifest.directory.len() {
                for row in index.directory_chunk(chunk)? {
                    index.postings(&row, &mut Vec::new())?;
                }
            }
            Ok(())
        });
        let refusal = read.expect_err("a crafted block list must be an error");
        assert!(
            refusal.to_string().contains("posting blocks"),
            "{refusal:#}"
        );
    }

    /// Security review M3: segment names from `progress.json` were joined
    /// to the index directory unchecked, so a record could name any path.
    #[test]
    fn a_progress_record_cannot_name_files_outside_the_index_directory() {
        assert!(segment_file_name("segment-0000000000.zss"));
        assert!(segment_file_name("segment-0000196608.zss"));
        for name in [
            "",
            "../segment-0000000000.zss",
            "segment-0000000000.zss/..",
            "x/segment-0000000000.zss",
            "/etc/passwd",
            "\\\\host\\share\\segment-0000000000.zss",
            "C:segment-0000000000.zss",
            "C:\\segment-0000000000.zss",
            "segment-0000000000.zss:stream",
            "segment-000000000a.zss",
            "segment-00000000000.zss",
            "segment-000000000.zss",
            "segment-0000000000.ZSS",
            "segment-0000000000.zss ",
            "segment-0000000000.zss.",
        ] {
            assert!(!segment_file_name(name), "{name:?}");
        }

        let fixture = Fixture::new("progress-names");
        fixture.start();
        let mut forged = load_progress(&fixture.dir, &fixture.fingerprint).expect("resumable");
        // A file outside the index directory that exists, as the earlier
        // check (`dir.join(name).is_file()`) required.
        fs::write(fixture.scratch.root.join("outside.zss"), b"not an index").unwrap();
        forged.segments[0] = "../../../outside.zss".to_owned();
        assert!(fixture.dir.join(&forged.segments[0]).is_file());
        // The MAC is valid here: the name alone is what refuses it.
        fs::write(
            fixture.dir.join(PROGRESS_NAME),
            encode_progress(&forged).unwrap(),
        )
        .unwrap();
        assert!(load_progress(&fixture.dir, &fixture.fingerprint).is_none());
        // The build starts again and completes; it never opens that file.
        let complete = Fixture::new("progress-names-clean").finish().items();
        assert_eq!(fixture.finish().items(), complete);
        assert_eq!(
            fs::read(fixture.scratch.root.join("outside.zss")).unwrap(),
            b"not an index"
        );
    }

    /// A progress record decides where the scan resumes. One that came with
    /// the store must not shorten the index that is then published.
    #[test]
    fn a_progress_record_this_installation_did_not_write_is_not_resumed() {
        let fixture = Fixture::new("progress-mac");
        fixture.start();
        let path = fixture.dir.join(PROGRESS_NAME);
        let stored = fs::read(&path).unwrap();
        assert!(load_progress(&fixture.dir, &fixture.fingerprint).is_some());
        let json = &stored[..stored.iter().position(|byte| *byte == b'\n').unwrap()];
        let made_up = "00".repeat(32);
        // The record of an earlier release (JSON alone), one with no MAC,
        // and one with a MAC of the right shape.
        for forged in [
            json.to_vec(),
            [json, &b"\n\n"[..]].concat(),
            [json, &b"\n"[..], made_up.as_bytes(), &b"\n"[..]].concat(),
        ] {
            fs::write(&path, forged).unwrap();
            assert!(load_progress(&fixture.dir, &fixture.fingerprint).is_none());
        }
        // A genuine MAC over other content: the scan claimed further along.
        let mut record: Progress = serde_json::from_slice(json).unwrap();
        record.next += CHUNK_ITEMS;
        let changed = serde_json::to_vec(&record).unwrap();
        fs::write(&path, [&changed[..], &stored[json.len()..]].concat()).unwrap();
        assert!(load_progress(&fixture.dir, &fixture.fingerprint).is_none());
        // The build starts again and covers all of the code.
        let complete = Fixture::new("progress-mac-clean").finish().items();
        assert_eq!(fixture.finish().items(), complete);
    }

    #[test]
    fn x86_index_answers_equal_the_linear_scan() {
        let bytes = code(7, 160_000, false);
        let size = bytes.len() as u64;
        let ranges = ranges(&[size / 3, size - size / 3]);
        let starts: Vec<u64> = (0..200).map(|n| 0x40_0000 + n * 1777).collect();
        let _ = ranges;
        check(
            Arch::X86_64,
            bytes,
            &[size / 3, size - size / 3],
            &starts,
            &[
                "sub rsp, imm; mov r64, mem",
                "mov rax, mem",
                "call _",
                "* ; ret",
                "push 5; mov r64, imm",
            ],
            &[0x28, 0xedb88320, -306674912, 0x0807060504030201, 5],
        );
    }

    #[test]
    fn a64_index_answers_equal_the_linear_scan() {
        let bytes = code(11, 200_000, true);
        let size = bytes.len() as u64;
        check(
            Arch::A64,
            bytes,
            &[size / 2, size - size / 2],
            &[0x40_0010],
            &[
                "movz x0, imm; movk x0",
                "adrp x1; add x1",
                "ret",
                "mov|movz w",
            ],
            &[0x10, 0x20],
        );
    }

    #[test]
    fn varints_round_trip_and_reject_truncation() {
        let mut bytes = Vec::new();
        for value in [0, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            put_varint(&mut bytes, value);
        }
        let mut at = 0;
        for value in [0, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(get_varint(&bytes, &mut at), Some(value));
        }
        assert_eq!(get_varint(&[0x80, 0x80], &mut 0), None);
    }

    #[test]
    fn chunks_locate_every_item_and_reject_malformed_bytes() {
        // Items of lengths 1..=3 from 0x1000, one restart at item 70.
        let mut bytes = Vec::new();
        let mut addresses = Vec::new();
        let mut address = 0x1000_u64;
        let mut exceptions = Vec::new();
        for at in 0..200_u32 {
            let len = (at % 3 + 1) as u8;
            let mut byte = len;
            if at == 70 {
                address += 5;
                byte |= NONCONTIGUOUS;
                exceptions.push((at, address));
            }
            addresses.push(address);
            bytes.push(byte);
            address += u64::from(len);
        }
        let checkpoints: Vec<u64> = (0..200).step_by(64).map(|at| addresses[at]).collect();
        let data = chunk_bytes(&bytes, &checkpoints, &exceptions);
        let chunk = Chunk::parse(0, &data).unwrap();
        for (at, expected) in addresses.iter().enumerate() {
            let (found, len, contiguous) = chunk.item(at).unwrap();
            assert_eq!(found, *expected, "item {at}");
            assert_eq!(len, (at % 3 + 1) as u8);
            assert_eq!(contiguous, at != 70);
        }
        for cut in [0, 3, data.len() - 1] {
            assert!(Chunk::parse(0, &data[..cut]).is_err());
        }
        let mut bad = data.clone();
        bad[4] = 0; // a zero length
        assert!(Chunk::parse(0, &bad).is_err());
    }
}
