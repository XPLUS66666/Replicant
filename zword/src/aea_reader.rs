//! Verified, streaming, random-access decryption of AEA profile 1 archives.
//!
//! Layout (all integers little-endian), as observed on Apple's cryptex
//! archives and matching the published descriptions of the format:
//!
//! ```text
//! prologue        "AEA1" | u32 profile (low 24 bits) + scrypt strength (high 8)
//!                 | u32 auth-data size | auth data (u32 length | key NUL value)*
//! key salt        32 bytes                 HKDF salt of the main key
//! root MAC        32 bytes                 HMAC of the encrypted root header
//! root header     48 bytes, encrypted      sizes, segment geometry, codecs
//! cluster 0 MAC   32 bytes                 HMAC of cluster 0's header
//! cluster*        encrypted segment headers (u32 raw size, u32 stored size,
//!                 checksum) | next-cluster MAC | one MAC per segment
//!                 | the cluster's encrypted segments
//! padding         random fill up to the container size in the root header
//! ```
//!
//! Keys (HKDF-SHA256 throughout, empty salt unless stated):
//!
//! * main key `MK = HKDF(ikm = archive key, salt = key salt, info = "AEA_AMK" || u32 profile word)`
//! * root header `HKDF(MK, "AEA_RHEK")` -> MAC key | AES key | IV (80 bytes)
//! * cluster `CK_i = HKDF(MK, "AEA_CK" || u32 i)`, header keys `HKDF(CK_i, "AEA_CHEK")`
//! * segment keys `HKDF(CK_i, "AEA_SK" || u32 j)` (j is the index in its cluster)
//!
//! MACs are `HMAC-SHA256(key, salt || data || u64 len(salt))` with salts:
//! root header = cluster-0 MAC || auth data; cluster header = next-cluster MAC
//! || segment MACs; segment = empty. The cluster MACs therefore form a chain
//! from the root header to the last cluster: walking it authenticates every
//! segment header and segment MAC before any segment is read.
//!
//! Plaintext is released only from a segment whose MAC verified, and (for
//! checksum mode 2) whose decoded bytes hash to the SHA-256 in its
//! authenticated header. The padding after the last cluster is random fill
//! that the format does not authenticate; its length is fixed by the
//! authenticated container size.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::aea_crypto::{self, KeyMaterial};
use crate::secret::{self as secret_bytes, Secret};

const MAX_AUTH_DATA: u32 = 1024 * 1024;
/// Largest segment accepted (Apple's default is 1 MiB).
pub const MAX_SEGMENT_BYTES: u32 = 64 * 1024 * 1024;
/// Largest number of segments per cluster (Apple's default is 256).
pub const MAX_SEGMENTS_PER_CLUSTER: u32 = 4096;
/// Decoded segments kept for random access (16 MiB at Apple's 1 MiB segments).
pub const SEGMENT_CACHE: usize = 16;
/// Byte budget of that cache: archives with larger segments keep fewer, so
/// a (keyed) hostile archive with 64 MiB segments holds one, not 1 GiB.
pub const SEGMENT_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Most clusters indexed for one archive (40 bytes of index each).
pub const MAX_CLUSTERS: usize = 1 << 18;

/// Why an archive could not be decrypted.
#[derive(Debug)]
pub enum AeaError {
    /// A MAC did not verify: wrong key or altered bytes. Nothing was released.
    Authentication(String),
    /// The archive contradicts the format.
    Invalid(String),
    /// Recognized but not decodable by this build (profile, codec, ...).
    Unsupported(String),
    Io(io::Error),
}

impl AeaError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "unsupported",
            _ => "failed",
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Authentication(_) => "authentication_failed",
            Self::Invalid(_) => "invalid",
            Self::Unsupported(_) => "unsupported",
            Self::Io(_) => "io",
        }
    }
}

impl std::fmt::Display for AeaError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authentication(reason) => write!(out, "AEA authentication failed: {reason}"),
            Self::Invalid(reason) => write!(out, "invalid AEA archive: {reason}"),
            Self::Unsupported(reason) => write!(out, "unsupported AEA archive: {reason}"),
            Self::Io(error) => write!(out, "{error}"),
        }
    }
}

impl std::error::Error for AeaError {}

impl From<io::Error> for AeaError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn invalid(reason: impl Into<String>) -> AeaError {
    AeaError::Invalid(reason.into())
}

/// Read+Seek over a byte range of another reader, such as a stored ZIP member.
pub struct ByteWindow<R> {
    inner: R,
    start: u64,
    len: u64,
    pos: u64,
}

impl<R: Seek> ByteWindow<R> {
    pub fn new(mut inner: R, start: u64, len: u64) -> io::Result<Self> {
        inner.seek(SeekFrom::Start(start))?;
        Ok(Self {
            inner,
            start,
            len,
            pos: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<R: Read + Seek> Read for ByteWindow<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let take = (buffer.len() as u64).min(left) as usize;
        if take == 0 {
            return Ok(0);
        }
        let read = self.inner.read(&mut buffer[..take])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl<R: Read + Seek> Seek for ByteWindow<R> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let next = match target {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        self.inner.seek(SeekFrom::Start(self.start + next))?;
        self.pos = next;
        Ok(next)
    }
}

/// Where the archive bytes came from.
#[derive(Debug, Clone, Serialize)]
pub struct AeaSourceInfo {
    /// The snapshot's binary ID for a store object, else the file name: never
    /// an absolute host path (replies and errors repeat it).
    pub path: String,
    /// IPSW/ZIP member name when read in place from an archive.
    pub member: Option<String>,
    /// Byte offset of the archive inside `path` (0 for a plain file).
    pub offset: u64,
    pub size: u64,
}

/// How a source path is reported: the binary ID of a store snapshot
/// (`objects/xx/<id>/input*.bin`), otherwise only the file name.
fn shown_source(path: &Path) -> String {
    let name = |component: Option<&std::ffi::OsStr>| {
        component.map(|name| name.to_string_lossy().into_owned())
    };
    let object = path
        .parent()
        .and_then(|directory| name(directory.file_name()))
        .filter(|id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let is_input = name(path.file_name())
        .is_some_and(|file| file.starts_with("input") && file.ends_with(".bin"));
    match object {
        Some(id) if is_input => id,
        _ => name(path.file_name()).unwrap_or_else(|| "input".to_owned()),
    }
}

/// Open `path` itself, or the stored (uncompressed) ZIP member `member` in
/// place, without copying it out.
pub fn open_source(path: &Path, member: Option<&str>) -> Result<(ByteWindow<File>, AeaSourceInfo)> {
    let shown = shown_source(path);
    let file = File::open(path).with_context(|| format!("opening AEA source {shown}"))?;
    let Some(member) = member else {
        let size = file.metadata()?.len();
        return Ok((
            ByteWindow::new(file, 0, size)?,
            AeaSourceInfo {
                path: shown,
                member: None,
                offset: 0,
                size,
            },
        ));
    };
    let (offset, size) = {
        let mut archive = zip::ZipArchive::new(&file).context("reading the ZIP directory")?;
        let entry = archive
            .by_name(member)
            .with_context(|| format!("ZIP member {member:?} not found"))?;
        anyhow::ensure!(
            entry.compression() == zip::CompressionMethod::Stored,
            "ZIP member {member:?} is compressed ({}); only stored members are read in place",
            entry.compression()
        );
        anyhow::ensure!(
            entry.size() == entry.compressed_size(),
            "stored ZIP member sizes disagree"
        );
        let start = entry
            .data_start()
            .context("ZIP member has no verified data offset")?;
        (start, entry.size())
    };
    let file_len = file.metadata()?.len();
    anyhow::ensure!(
        offset.checked_add(size).is_some_and(|end| end <= file_len),
        "ZIP member extends beyond the archive"
    );
    Ok((
        ByteWindow::new(file, offset, size)?,
        AeaSourceInfo {
            path: shown,
            member: Some(member.to_owned()),
            offset,
            size,
        },
    ))
}

/// The observed (unencrypted) header fields.
#[derive(Debug, Clone)]
pub struct AeaHeader {
    pub prologue: [u8; 12],
    pub profile: u32,
    pub scrypt_strength: u8,
    pub auth_data: Vec<u8>,
    pub entries: Vec<(String, Vec<u8>)>,
    pub key_salt: [u8; 32],
    pub root_header_mac: [u8; 32],
    pub encrypted_root_header: [u8; 48],
    pub first_cluster_mac: [u8; 32],
    /// Offset of the first cluster header.
    pub header_end: u64,
}

impl AeaHeader {
    pub fn entry(&self, key: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_slice())
    }
}

/// Parse auth-data records (`u32 length | key NUL value`).
pub fn parse_auth_data(auth: &[u8]) -> Result<Vec<(String, Vec<u8>)>, AeaError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < auth.len() {
        if entries.len() >= 64 {
            return Err(invalid("more than 64 authentication-data entries"));
        }
        let length = auth
            .get(pos..pos + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
            .ok_or_else(|| invalid("truncated authentication-data entry"))?;
        let record = (length >= 4)
            .then(|| auth.get(pos + 4..pos.checked_add(length)?))
            .flatten()
            .ok_or_else(|| invalid("authentication-data entry exceeds its area"))?;
        let split = record.iter().position(|b| *b == 0).unwrap_or(record.len());
        let value = record.get(split + 1..).unwrap_or(&[]);
        entries.push((
            String::from_utf8_lossy(&record[..split]).into_owned(),
            value.to_vec(),
        ));
        pos += length;
    }
    Ok(entries)
}

pub fn read_header(source: &mut (impl Read + Seek)) -> Result<AeaHeader, AeaError> {
    source.seek(SeekFrom::Start(0))?;
    let mut prologue = [0u8; 12];
    read_exact(source, &mut prologue, "prologue")?;
    if &prologue[..4] != crate::aea::MAGIC {
        return Err(invalid("missing AEA1 magic"));
    }
    let word = u32::from_le_bytes(prologue[4..8].try_into().unwrap());
    let size = u32::from_le_bytes(prologue[8..12].try_into().unwrap());
    if size > MAX_AUTH_DATA {
        return Err(invalid("authentication data exceeds 1 MiB"));
    }
    let mut auth_data = vec![0u8; size as usize];
    read_exact(source, &mut auth_data, "authentication data")?;
    let entries = parse_auth_data(&auth_data)?;
    let mut fixed = [0u8; 144];
    read_exact(
        source,
        &mut fixed,
        "key salt, root header and first cluster MAC",
    )?;
    Ok(AeaHeader {
        prologue,
        profile: word & 0x00ff_ffff,
        scrypt_strength: (word >> 24) as u8,
        auth_data,
        entries,
        key_salt: fixed[0..32].try_into().unwrap(),
        root_header_mac: fixed[32..64].try_into().unwrap(),
        encrypted_root_header: fixed[64..112].try_into().unwrap(),
        first_cluster_mac: fixed[112..144].try_into().unwrap(),
        header_end: 12 + u64::from(size) + 144,
    })
}

fn read_exact(source: &mut impl Read, buffer: &mut [u8], what: &str) -> Result<(), AeaError> {
    source.read_exact(buffer).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            invalid(format!("archive ends inside the {what}"))
        } else {
            AeaError::Io(error)
        }
    })
}

/// The decrypted, authenticated root header.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RootHeader {
    pub original_size: u64,
    pub container_size: u64,
    pub segment_size: u32,
    pub segments_per_cluster: u32,
    /// Apple Archive compression character (`-` none, `e` LZFSE, `f` LZVN, `b` LZBITMAP, ...).
    pub compression: char,
    /// 0 none, 1 Murmur64, 2 SHA-256 of each decoded segment.
    pub checksum: u8,
}

impl RootHeader {
    pub fn compression_name(&self) -> &'static str {
        match self.compression {
            '-' => "none",
            'e' => "lzfse",
            'f' => "lzvn",
            'b' => "lzbitmap",
            '4' => "lz4",
            'x' => "lzma",
            'z' => "zlib",
            _ => "unknown",
        }
    }

    fn checksum_bytes(&self) -> usize {
        match self.checksum {
            0 => 0,
            1 => 8,
            _ => 32,
        }
    }

    fn segment_header_bytes(&self) -> usize {
        8 + self.checksum_bytes()
    }

    fn cluster_header_bytes(&self) -> usize {
        self.segments_per_cluster as usize * (self.segment_header_bytes() + 32) + 32
    }
}

/// Where a key came from, as reported (never the key itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySourceKind {
    SymmetricKey,
    FcsResponseHpke,
}

/// A user-supplied way to obtain the 32-byte archive key. A symmetric key
/// is cleared on drop (p256::SecretKey clears itself), and Debug never
/// shows key bytes.
pub enum AeaKeySource {
    Symmetric([u8; 32]),
    PrivateKey(p256::SecretKey),
}

impl Drop for AeaKeySource {
    fn drop(&mut self) {
        if let Self::Symmetric(key) = self {
            secret_bytes::wipe(key);
        }
    }
}

impl std::fmt::Debug for AeaKeySource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "AeaKeySource::{:?}([redacted])", self.kind())
    }
}

impl AeaKeySource {
    pub fn kind(&self) -> KeySourceKind {
        match self {
            Self::Symmetric(_) => KeySourceKind::SymmetricKey,
            Self::PrivateKey(_) => KeySourceKind::FcsResponseHpke,
        }
    }

    /// From CLI/MCP arguments: `aea_key` (hex/base64 text or a key file) or
    /// `aea_private_key` (a PEM file).
    pub fn from_arguments(
        aea_key: Option<&str>,
        private_key: Option<&Path>,
    ) -> Result<Option<Self>> {
        match (aea_key, private_key) {
            (Some(_), Some(_)) => {
                anyhow::bail!("give either an AEA key or a private key, not both")
            }
            (Some(key), None) => Ok(Some(Self::Symmetric(aea_crypto::load_symmetric_key(key)?))),
            (None, Some(path)) => Ok(Some(Self::PrivateKey(aea_crypto::load_p256_private_key(
                path,
            )?))),
            (None, None) => Ok(None),
        }
    }

    /// Resolve the archive key for `header`.
    pub fn archive_key(&self, header: &AeaHeader) -> Result<Secret<32>, AeaError> {
        match self {
            Self::Symmetric(key) => Ok(Secret::new(*key)),
            Self::PrivateKey(secret) => {
                let value = header.entry("com.apple.wkms.fcs-response").ok_or_else(|| {
                    AeaError::Unsupported(
                        "a private key was given but the archive has no com.apple.wkms.fcs-response".into(),
                    )
                })?;
                let response = aea_crypto::parse_fcs_response(value)
                    .map_err(|error| invalid(format!("{error:#}")))?;
                aea_crypto::unwrap_fcs_key(&response, secret)
                    .map(Secret::new)
                    .map_err(|error| AeaError::Authentication(format!("{error:#}")))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ClusterEntry {
    header_offset: u64,
    /// The MAC this cluster's header must have (from the verified chain).
    expected_mac: [u8; 32],
    plain_start: u64,
    plain_len: u64,
    segments: u32,
}

#[derive(Clone, Copy)]
struct SegmentEntry {
    raw_size: u32,
    stored_size: u32,
    data_offset: u64,
    plain_offset: u64,
    checksum: [u8; 32],
    mac: [u8; 32],
}

struct LoadedCluster {
    index: usize,
    /// Cleared on drop.
    key: Secret<32>,
    segments: Vec<SegmentEntry>,
}

/// Counters of what was verified, for reports.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct AeaVerification {
    pub root_header_mac: bool,
    pub cluster_header_macs: u64,
    pub segment_macs: u64,
    pub segment_checksums: u64,
    pub segments_decompressed: u64,
}

/// An opened, authenticated AEA profile 1 archive with a cluster index.
pub struct AeaArchive<R> {
    source: R,
    pub header: AeaHeader,
    pub root: RootHeader,
    pub key_source: KeySourceKind,
    /// Cleared on drop.
    main_key: Secret<32>,
    clusters: Vec<ClusterEntry>,
    data_end: u64,
    source_len: u64,
    loaded: Option<LoadedCluster>,
    /// Recently decoded segments, most recent last: (cluster, segment, bytes).
    segment_cache: Vec<(usize, usize, Vec<u8>)>,
    stored: Vec<u8>,
    /// One LZFSE decoder for every segment of the archive (TP-L3).
    lzfse: Option<lzfse_rust::LzfseRingDecoder>,
    pub verified: AeaVerification,
}

/// Profile word as it appears in the prologue (profile | strength << 24).
fn profile_word(header: &AeaHeader) -> [u8; 4] {
    header.prologue[4..8].try_into().unwrap()
}

impl<R> AeaArchive<R> {
    pub fn original_size(&self) -> u64 {
        self.root.original_size
    }

    pub fn cluster_count(&self) -> usize {
        self.clusters.len()
    }

    /// Decoded segments the random-access cache may hold for this archive.
    pub fn segment_cache_capacity(&self) -> usize {
        (SEGMENT_CACHE_BYTES / self.root.segment_size.max(1) as usize).clamp(1, SEGMENT_CACHE)
    }

    pub fn segment_count(&self) -> u64 {
        self.clusters.iter().map(|c| u64::from(c.segments)).sum()
    }

    /// Bytes of unauthenticated random fill after the last cluster.
    pub fn padding_bytes(&self) -> u64 {
        self.source_len - self.data_end
    }
}

impl<R: Read + Seek> AeaArchive<R> {
    /// Authenticate the root header and walk the cluster-MAC chain.
    pub fn open(mut source: R, key: &AeaKeySource) -> Result<Self, AeaError> {
        let source_len = source.seek(SeekFrom::End(0))?;
        let header = read_header(&mut source)?;
        match header.profile {
            1 => {}
            0 | 2..=5 => {
                return Err(AeaError::Unsupported(format!(
                    "AEA profile {} is identified but only profile 1 (symmetric key, no signature) is decrypted",
                    header.profile
                )));
            }
            other => {
                return Err(AeaError::Unsupported(format!(
                    "unknown AEA profile {other}"
                )));
            }
        }
        let archive_key = key.archive_key(&header)?;
        let main_key = Secret::new(aea_crypto::hkdf_sha256(
            archive_key.expose(),
            &header.key_salt,
            &[b"AEA_AMK", &profile_word(&header)],
        ));
        drop(archive_key);
        let root_keys = KeyMaterial(aea_crypto::hkdf_sha256(
            main_key.expose(),
            b"",
            &[b"AEA_RHEK"],
        ));
        if !aea_crypto::aea_hmac_matches(
            root_keys.mac_key(),
            &header.encrypted_root_header,
            &[&header.first_cluster_mac, &header.auth_data],
            &header.root_header_mac,
        ) {
            return Err(AeaError::Authentication(
                "root header MAC does not verify: wrong key or altered header".into(),
            ));
        }
        let mut plain = header.encrypted_root_header;
        root_keys.apply_ctr(&mut plain);
        let root = RootHeader {
            original_size: u64::from_le_bytes(plain[0..8].try_into().unwrap()),
            container_size: u64::from_le_bytes(plain[8..16].try_into().unwrap()),
            segment_size: u32::from_le_bytes(plain[16..20].try_into().unwrap()),
            segments_per_cluster: u32::from_le_bytes(plain[20..24].try_into().unwrap()),
            compression: char::from(plain[24]),
            checksum: plain[25],
        };
        if root.segment_size == 0 || root.segment_size > MAX_SEGMENT_BYTES {
            return Err(invalid(format!(
                "segment size {} is out of range",
                root.segment_size
            )));
        }
        if root.segments_per_cluster == 0 || root.segments_per_cluster > MAX_SEGMENTS_PER_CLUSTER {
            return Err(invalid(format!(
                "{} segments per cluster is out of range",
                root.segments_per_cluster
            )));
        }
        if root.checksum > 2 {
            return Err(AeaError::Unsupported(format!(
                "segment checksum mode {} is unknown",
                root.checksum
            )));
        }
        if root.container_size != source_len {
            return Err(invalid(format!(
                "authenticated container size {} differs from the {} bytes present",
                root.container_size, source_len
            )));
        }
        let mut archive = Self {
            source,
            header,
            root,
            key_source: key.kind(),
            main_key,
            clusters: Vec::new(),
            data_end: 0,
            source_len,
            loaded: None,
            segment_cache: Vec::new(),
            stored: Vec::new(),
            lzfse: None,
            verified: AeaVerification {
                root_header_mac: true,
                ..AeaVerification::default()
            },
        };
        archive.index_clusters()?;
        Ok(archive)
    }

    fn cluster_key(&self, index: usize) -> Secret<32> {
        Secret::new(aea_crypto::hkdf_sha256(
            self.main_key.expose(),
            b"",
            &[b"AEA_CK", &(index as u32).to_le_bytes()],
        ))
    }

    /// Read, authenticate and decrypt cluster `index`'s header at `offset`.
    fn read_cluster_header(
        &mut self,
        index: usize,
        offset: u64,
        expected_mac: &[u8; 32],
        plain_start: u64,
    ) -> Result<(LoadedCluster, [u8; 32], u64), AeaError> {
        let root = self.root;
        let header_bytes = root.cluster_header_bytes();
        if offset.saturating_add(header_bytes as u64) > self.source_len {
            return Err(invalid(format!(
                "cluster {index} header extends beyond the archive"
            )));
        }
        let mut block = vec![0u8; header_bytes];
        self.source.seek(SeekFrom::Start(offset))?;
        read_exact(&mut self.source, &mut block, "cluster header")?;
        let spc = root.segments_per_cluster as usize;
        let shb = root.segment_header_bytes();
        let (encrypted, macs) = block.split_at_mut(spc * shb);
        let key = self.cluster_key(index);
        let header_keys = KeyMaterial(aea_crypto::hkdf_sha256(key.expose(), b"", &[b"AEA_CHEK"]));
        if !aea_crypto::aea_hmac_matches(header_keys.mac_key(), encrypted, &[macs], expected_mac) {
            return Err(AeaError::Authentication(format!(
                "cluster {index} header MAC does not verify: wrong key or altered cluster header"
            )));
        }
        header_keys.apply_ctr(encrypted);
        let next_mac: [u8; 32] = macs[..32].try_into().unwrap();
        let mut segments = Vec::new();
        let mut data_offset = offset + header_bytes as u64;
        let mut plain_offset = plain_start;
        for (j, record) in encrypted.chunks_exact(shb).enumerate() {
            let raw_size = u32::from_le_bytes(record[0..4].try_into().unwrap());
            let stored_size = u32::from_le_bytes(record[4..8].try_into().unwrap());
            if raw_size == 0 {
                if record.iter().any(|b| *b != 0) {
                    return Err(invalid(format!(
                        "cluster {index} segment {j} is empty but its header is not zero"
                    )));
                }
                break;
            }
            if raw_size > root.segment_size || stored_size == 0 || stored_size > raw_size {
                return Err(invalid(format!(
                    "cluster {index} segment {j} sizes {raw_size}/{stored_size} are out of range"
                )));
            }
            let mut checksum = [0u8; 32];
            checksum[..shb - 8].copy_from_slice(&record[8..]);
            segments.push(SegmentEntry {
                raw_size,
                stored_size,
                data_offset,
                plain_offset,
                checksum,
                mac: macs[32 + 32 * j..64 + 32 * j].try_into().unwrap(),
            });
            data_offset += u64::from(stored_size);
            plain_offset += u64::from(raw_size);
        }
        if segments.is_empty() {
            return Err(invalid(format!("cluster {index} has no segments")));
        }
        if data_offset > self.source_len {
            return Err(invalid(format!(
                "cluster {index} segments extend beyond the archive"
            )));
        }
        Ok((
            LoadedCluster {
                index,
                key,
                segments,
            },
            next_mac,
            data_offset,
        ))
    }

    fn index_clusters(&mut self) -> Result<(), AeaError> {
        let mut offset = self.header.header_end;
        let mut expected = self.header.first_cluster_mac;
        let mut plain = 0u64;
        while plain < self.root.original_size {
            let index = self.clusters.len();
            if index >= MAX_CLUSTERS {
                return Err(invalid(format!("more than {MAX_CLUSTERS} clusters")));
            }
            let (loaded, next, end) = self.read_cluster_header(index, offset, &expected, plain)?;
            self.verified.cluster_header_macs += 1;
            let plain_len: u64 = loaded.segments.iter().map(|s| u64::from(s.raw_size)).sum();
            let full = loaded.segments.len() == self.root.segments_per_cluster as usize;
            self.clusters.push(ClusterEntry {
                header_offset: offset,
                expected_mac: expected,
                plain_start: plain,
                plain_len,
                segments: loaded.segments.len() as u32,
            });
            plain += plain_len;
            offset = end;
            expected = next;
            self.loaded = Some(loaded);
            if !full && plain < self.root.original_size {
                return Err(invalid(format!(
                    "cluster {index} is not full but the archive continues"
                )));
            }
        }
        if plain != self.root.original_size {
            return Err(invalid(format!(
                "segments hold {plain} bytes but the root header declares {}",
                self.root.original_size
            )));
        }
        self.data_end = offset;
        Ok(())
    }

    fn load_cluster(&mut self, index: usize) -> Result<(), AeaError> {
        if self.loaded.as_ref().is_some_and(|c| c.index == index) {
            return Ok(());
        }
        let entry = self.clusters[index].clone();
        let (loaded, _, _) = self.read_cluster_header(
            index,
            entry.header_offset,
            &entry.expected_mac,
            entry.plain_start,
        )?;
        self.verified.cluster_header_macs += 1;
        self.loaded = Some(loaded);
        Ok(())
    }

    /// Decode segment `segment` of cluster `cluster` into `out` (cleared),
    /// verifying its MAC and checksum first.
    fn decode_segment(
        &mut self,
        cluster: usize,
        segment: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), AeaError> {
        self.load_cluster(cluster)?;
        let loaded = self.loaded.as_ref().unwrap();
        let entry = loaded.segments[segment];
        let keys = KeyMaterial(aea_crypto::hkdf_sha256(
            loaded.key.expose(),
            b"",
            &[b"AEA_SK", &(segment as u32).to_le_bytes()],
        ));
        let stored = &mut self.stored;
        stored.resize(entry.stored_size as usize, 0);
        self.source.seek(SeekFrom::Start(entry.data_offset))?;
        read_exact(&mut self.source, stored, "segment")?;
        if !aea_crypto::aea_hmac_matches(keys.mac_key(), stored, &[], &entry.mac) {
            return Err(AeaError::Authentication(format!(
                "cluster {cluster} segment {segment} MAC does not verify: altered segment"
            )));
        }
        self.verified.segment_macs += 1;
        keys.apply_ctr(stored);
        out.clear();
        let raw = entry.raw_size as usize;
        if entry.stored_size == entry.raw_size {
            out.extend_from_slice(stored);
        } else {
            decompress(self.root.compression, stored, raw, out, &mut self.lzfse).map_err(
                |error| match error {
                    AeaError::Invalid(reason) => {
                        invalid(format!("cluster {cluster} segment {segment}: {reason}"))
                    }
                    other => other,
                },
            )?;
            self.verified.segments_decompressed += 1;
        }
        if out.len() != raw {
            return Err(invalid(format!(
                "cluster {cluster} segment {segment} decoded to {} bytes, header says {raw}",
                out.len()
            )));
        }
        if self.root.checksum == 2 {
            let digest: [u8; 32] = Sha256::digest(&out[..]).into();
            if digest != entry.checksum {
                return Err(AeaError::Authentication(format!(
                    "cluster {cluster} segment {segment} SHA-256 does not match its header"
                )));
            }
            self.verified.segment_checksums += 1;
        }
        Ok(())
    }

    /// Stream the whole verified plaintext into `output`. On error, bytes
    /// already written belong to verified segments only, but the caller must
    /// discard the partial output.
    pub fn decrypt_to(&mut self, output: &mut dyn Write) -> Result<u64, AeaError> {
        let mut buffer = Vec::with_capacity(self.root.segment_size as usize);
        let mut written = 0u64;
        for cluster in 0..self.clusters.len() {
            for segment in 0..self.clusters[cluster].segments as usize {
                self.decode_segment(cluster, segment, &mut buffer)?;
                output.write_all(&buffer)?;
                written += buffer.len() as u64;
            }
        }
        Ok(written)
    }

    /// Copy verified plaintext at `offset` into `buffer`; returns bytes copied.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, AeaError> {
        if offset >= self.root.original_size || buffer.is_empty() {
            return Ok(0);
        }
        let cluster = self
            .clusters
            .partition_point(|c| c.plain_start + c.plain_len <= offset);
        self.load_cluster(cluster)?;
        let segments = &self.loaded.as_ref().unwrap().segments;
        let segment =
            segments.partition_point(|s| s.plain_offset + u64::from(s.raw_size) <= offset);
        let entry = segments[segment];
        match self
            .segment_cache
            .iter()
            .position(|(c, s, _)| *c == cluster && *s == segment)
        {
            Some(hit) => {
                let entry = self.segment_cache.remove(hit);
                self.segment_cache.push(entry);
            }
            None => {
                let mut bytes = if self.segment_cache.len() >= self.segment_cache_capacity() {
                    self.segment_cache.remove(0).2
                } else {
                    Vec::new()
                };
                if let Err(error) = self.decode_segment(cluster, segment, &mut bytes) {
                    return Err(error);
                }
                self.segment_cache.push((cluster, segment, bytes));
            }
        }
        let bytes = &self.segment_cache.last().unwrap().2;
        let start = (offset - entry.plain_offset) as usize;
        let count = buffer.len().min(bytes.len() - start);
        buffer[..count].copy_from_slice(&bytes[start..start + count]);
        Ok(count)
    }

    /// A Read + Seek view of the verified plaintext.
    pub fn reader(self) -> AeaPlainReader<R> {
        AeaPlainReader {
            archive: self,
            pos: 0,
        }
    }
}

/// Decode one compressed segment of exactly `raw` bytes.
fn decompress(
    codec: char,
    stored: &[u8],
    raw: usize,
    out: &mut Vec<u8>,
    lzfse: &mut Option<lzfse_rust::LzfseRingDecoder>,
) -> Result<(), AeaError> {
    match codec {
        'e' => {
            let mut bounded = BoundedVec { out, limit: raw };
            lzfse
                .get_or_insert_with(crate::decmpfs::new_lzfse_decoder)
                .decode(&mut &stored[..], &mut bounded)
                .map_err(|error| invalid(format!("LZFSE: {error}")))?;
            Ok(())
        }
        'f' => {
            crate::lzvn::decode(stored, out, Some(raw), raw)
                .map_err(|error| invalid(format!("LZVN: {error}")))?;
            Ok(())
        }
        'b' => crate::lzbitmap::decode(stored, out, raw)
            .map(|_| ())
            .map_err(|error| invalid(format!("LZBITMAP: {error}"))),
        '-' => Err(invalid(
            "uncompressed archive has a segment smaller than its size",
        )),
        other => Err(AeaError::Unsupported(format!(
            "segment compression {other:?} is not decoded by this build"
        ))),
    }
}

/// A Vec writer that refuses to grow past `limit` bytes.
struct BoundedVec<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for BoundedVec<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.out.len() + bytes.len() > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decoded segment exceeds its declared size",
            ));
        }
        self.out.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Random-access reader over an archive's verified plaintext. Reads decode
/// (and authenticate) one segment at a time, so memory stays at one segment
/// plus one cluster header.
pub struct AeaPlainReader<R> {
    archive: AeaArchive<R>,
    pos: u64,
}

impl<R> AeaPlainReader<R> {
    pub fn archive(&self) -> &AeaArchive<R> {
        &self.archive
    }
}

impl<R: Read + Seek> Read for AeaPlainReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self
            .archive
            .read_at(self.pos, buffer)
            .map_err(|error| match error {
                AeaError::Io(error) => error,
                other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
            })?;
        self.pos += count as u64;
        Ok(count)
    }
}

impl<R: Read + Seek> Seek for AeaPlainReader<R> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let size = self.archive.original_size();
        let next = match target {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => size.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        self.pos = next;
        Ok(next)
    }
}

/// Build a profile 1 archive (uncompressed segments, SHA-256 checksums) with
/// a caller-supplied key, salt and padding. For tests and fixtures only:
/// production archives come from Apple's tools.
#[doc(hidden)]
pub fn encode_profile1_for_tests(
    plain: &[u8],
    key: &[u8; 32],
    auth_entries: &[(&str, &[u8])],
    segment_size: u32,
    segments_per_cluster: u32,
    padding: usize,
) -> Vec<u8> {
    encode_profile1(
        plain,
        key,
        auth_entries,
        segment_size,
        segments_per_cluster,
        padding,
        false,
    )
}

/// As [`encode_profile1_for_tests`]; with `lzfse`, segments that shrink are
/// stored LZFSE-compressed (compression `e`).
fn encode_profile1(
    plain: &[u8],
    key: &[u8; 32],
    auth_entries: &[(&str, &[u8])],
    segment_size: u32,
    segments_per_cluster: u32,
    padding: usize,
    lzfse: bool,
) -> Vec<u8> {
    let mut auth = Vec::new();
    for (name, value) in auth_entries {
        auth.extend(((4 + name.len() + 1 + value.len()) as u32).to_le_bytes());
        auth.extend(name.as_bytes());
        auth.push(0);
        auth.extend(*value);
    }
    let mut prologue = b"AEA1".to_vec();
    prologue.extend(1u32.to_le_bytes());
    prologue.extend((auth.len() as u32).to_le_bytes());
    let salt = [0x5a_u8; 32];
    let main: [u8; 32] = aea_crypto::hkdf_sha256(key, &salt, &[b"AEA_AMK", &1u32.to_le_bytes()]);
    let spc = segments_per_cluster as usize;
    let shb = 40;
    // Clusters, built back to front so each knows its successor's MAC.
    let cluster_plain = segment_size as usize * spc;
    let chunks: Vec<&[u8]> = plain.chunks(cluster_plain.max(1)).collect();
    let mut built: Vec<Vec<u8>> = Vec::new();
    let mut next_mac = [0x77_u8; 32];
    for (index, chunk) in chunks.iter().enumerate().rev() {
        let ck: [u8; 32] =
            aea_crypto::hkdf_sha256(&main, b"", &[b"AEA_CK", &(index as u32).to_le_bytes()]);
        let mut headers = vec![0u8; spc * shb];
        let mut macs = next_mac.to_vec();
        let mut data = Vec::new();
        for (j, segment) in chunk.chunks(segment_size as usize).enumerate() {
            let keys = KeyMaterial(aea_crypto::hkdf_sha256(
                &ck,
                b"",
                &[b"AEA_SK", &(j as u32).to_le_bytes()],
            ));
            let mut encrypted = segment.to_vec();
            if lzfse {
                let mut packed = Vec::new();
                lzfse_rust::encode_bytes(segment, &mut packed).expect("LZFSE encodes a segment");
                if packed.len() < segment.len() {
                    encrypted = packed;
                }
            }
            let stored_size = encrypted.len() as u32;
            keys.apply_ctr(&mut encrypted);
            let record = &mut headers[j * shb..(j + 1) * shb];
            record[0..4].copy_from_slice(&(segment.len() as u32).to_le_bytes());
            record[4..8].copy_from_slice(&stored_size.to_le_bytes());
            record[8..40].copy_from_slice(&Sha256::digest(segment));
            macs.extend(aea_crypto::aea_hmac(keys.mac_key(), &encrypted, &[]));
            data.extend(encrypted);
        }
        macs.resize(32 + 32 * spc, 0);
        let header_keys = KeyMaterial(aea_crypto::hkdf_sha256(&ck, b"", &[b"AEA_CHEK"]));
        header_keys.apply_ctr(&mut headers);
        next_mac = aea_crypto::aea_hmac(header_keys.mac_key(), &headers, &[&macs]);
        let mut cluster = headers;
        cluster.extend(macs);
        cluster.extend(data);
        built.push(cluster);
    }
    built.reverse();
    let first_mac = next_mac;
    let body: usize = built.iter().map(Vec::len).sum();
    let total = prologue.len() + auth.len() + 144 + body + padding;
    let mut root = [0u8; 48];
    root[0..8].copy_from_slice(&(plain.len() as u64).to_le_bytes());
    root[8..16].copy_from_slice(&(total as u64).to_le_bytes());
    root[16..20].copy_from_slice(&segment_size.to_le_bytes());
    root[20..24].copy_from_slice(&segments_per_cluster.to_le_bytes());
    root[24] = if lzfse { b'e' } else { b'-' };
    root[25] = 2;
    let root_keys = KeyMaterial(aea_crypto::hkdf_sha256(&main, b"", &[b"AEA_RHEK"]));
    root_keys.apply_ctr(&mut root);
    let root_mac = aea_crypto::aea_hmac(root_keys.mac_key(), &root, &[&first_mac, &auth]);
    let mut out = prologue;
    out.extend(auth);
    out.extend(salt);
    out.extend(root_mac);
    out.extend(root);
    out.extend(first_mac);
    for cluster in built {
        out.extend(cluster);
    }
    out.extend(std::iter::repeat_n(0xa5_u8, padding));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn plain(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    /// C2-L5: replies and errors name the snapshot, not the host path.
    #[test]
    fn sources_are_reported_without_host_paths() {
        let id = "ab".repeat(32);
        let root = std::env::temp_dir().join(format!("zword-aea-source-{}", std::process::id()));
        let object = root.join("objects").join("ab").join(&id);
        std::fs::create_dir_all(&object).unwrap();
        let input = object.join("input.bin");
        std::fs::write(&input, b"AEA1").unwrap();
        let (_, source) = open_source(&input, None).unwrap();
        assert_eq!(source.path, id);
        let Err(error) = open_source(&object.join("input-child-1.bin"), None) else {
            panic!("a missing source opened");
        };
        let text = format!("{error:#}");
        assert!(text.contains(&id), "{text}");
        assert!(!text.contains(&*root.to_string_lossy()), "{text}");
        let plain = root.join("plain.aea");
        std::fs::write(&plain, b"AEA1").unwrap();
        assert_eq!(open_source(&plain, None).unwrap().1.path, "plain.aea");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// TP-L3: an LZFSE archive of many segments makes one decoder.
    #[test]
    fn lzfse_segments_share_one_decoder() {
        let key = [6u8; 32];
        let data: Vec<u8> = (0..16_384).map(|i| b"zword AEA "[i % 10]).collect();
        let bytes = encode_profile1(&data, &key, &[], 1024, 4, 0, true);
        let mut archive =
            AeaArchive::open(Cursor::new(bytes), &AeaKeySource::Symmetric(key)).unwrap();
        assert_eq!(archive.segment_count(), 16);
        let before = crate::decmpfs::LZFSE_DECODERS_MADE.with(std::cell::Cell::get);
        let mut out = Vec::new();
        assert_eq!(archive.decrypt_to(&mut out).unwrap(), data.len() as u64);
        assert_eq!(out, data);
        assert_eq!(archive.verified.segments_decompressed, 16);
        let made = crate::decmpfs::LZFSE_DECODERS_MADE.with(std::cell::Cell::get) - before;
        assert_eq!(made, 1, "decoders made for 16 LZFSE segments");
    }

    #[test]
    fn decrypts_streams_and_random_reads_a_multi_cluster_archive() {
        let key = [3u8; 32];
        let data = plain(10_000);
        let bytes = encode_profile1_for_tests(&data, &key, &[("k", b"v")], 512, 4, 77);
        let mut archive =
            AeaArchive::open(Cursor::new(bytes.clone()), &AeaKeySource::Symmetric(key)).unwrap();
        assert_eq!(archive.cluster_count(), 5);
        assert_eq!(archive.segment_count(), 20);
        assert_eq!(archive.padding_bytes(), 77);
        assert_eq!(archive.segment_cache_capacity(), SEGMENT_CACHE);
        let mut out = Vec::new();
        assert_eq!(archive.decrypt_to(&mut out).unwrap(), 10_000);
        assert_eq!(out, data);
        assert_eq!(archive.verified.segment_macs, 20);
        assert_eq!(archive.verified.segment_checksums, 20);

        let archive = AeaArchive::open(Cursor::new(bytes), &AeaKeySource::Symmetric(key)).unwrap();
        let mut reader = archive.reader();
        for offset in [9_990u64, 0, 2047, 2048, 5000, 511] {
            reader.seek(SeekFrom::Start(offset)).unwrap();
            let mut chunk = vec![0u8; 700];
            let mut got = 0;
            while got < chunk.len() {
                let n = reader.read(&mut chunk[got..]).unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            let end = (offset as usize + 700).min(data.len());
            assert_eq!(&chunk[..got], &data[offset as usize..end]);
        }
    }

    #[test]
    fn wrong_keys_and_tampering_fail_without_output() {
        let key = [3u8; 32];
        let data = plain(5000);
        let bytes = encode_profile1_for_tests(&data, &key, &[], 512, 4, 0);
        let wrong = AeaArchive::open(
            Cursor::new(bytes.clone()),
            &AeaKeySource::Symmetric([4; 32]),
        );
        assert!(matches!(wrong, Err(AeaError::Authentication(_))));
        // Any flipped byte in the archive body is caught before release.
        for position in [12 + 40, 12 + 100, 300, 2000, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[position] ^= 0x10;
            let result = AeaArchive::open(Cursor::new(altered), &AeaKeySource::Symmetric(key))
                .and_then(|mut archive| archive.decrypt_to(&mut Vec::new()));
            assert!(result.is_err(), "flip at {position} was not detected");
        }
        // Truncation is a failed state.
        let short = bytes[..bytes.len() - 10].to_vec();
        assert!(AeaArchive::open(Cursor::new(short), &AeaKeySource::Symmetric(key)).is_err());
    }

    /// Every authenticated byte from the prologue to the last segment (the
    /// profile word, auth data, key salt, root MAC and header, cluster MACs,
    /// segment headers and data) fails explicitly; a failed segment releases
    /// nothing, and only the unauthenticated padding may change.
    #[test]
    fn every_authenticated_byte_is_checked_and_failures_release_nothing() {
        let key = [9u8; 32];
        let data = plain(3000);
        let auth: &[(&str, &[u8])] = &[("com.example", b"value")];
        let bytes = encode_profile1_for_tests(&data, &key, auth, 256, 4, 16);
        let padding_start = bytes.len() - 16;
        for position in 4..bytes.len() {
            let mut altered = bytes.clone();
            altered[position] ^= 0x01;
            let opened = AeaArchive::open(Cursor::new(altered), &AeaKeySource::Symmetric(key));
            if position >= padding_start {
                let mut out = Vec::new();
                opened.unwrap().decrypt_to(&mut out).unwrap();
                assert_eq!(out, data, "padding byte {position}");
                continue;
            }
            let Ok(mut archive) = opened else {
                continue;
            };
            // Header-level bytes fail at open; segment bytes fail on read.
            let mut out = Vec::new();
            let error = archive.decrypt_to(&mut out).unwrap_err();
            assert!(
                matches!(error, AeaError::Authentication(_)),
                "flip at {position}: {error}"
            );
            // Bytes written before the failure are whole verified segments
            // that precede the altered one.
            assert_eq!(out.len() % 256, 0, "flip at {position}");
            assert_eq!(&out[..], &data[..out.len()]);
            // Random access to the altered segment fails and caches nothing.
            let mut reader = archive.reader();
            reader.seek(SeekFrom::Start(out.len() as u64)).unwrap();
            let mut byte = [0u8; 1];
            assert!(reader.read(&mut byte).is_err(), "flip at {position}");
        }
        // A key differing in one bit, and the right key with another salt
        // (the salt is authenticated through the main key), both fail.
        let mut near = key;
        near[31] ^= 1;
        assert!(matches!(
            AeaArchive::open(Cursor::new(bytes.clone()), &AeaKeySource::Symmetric(near)),
            Err(AeaError::Authentication(_))
        ));
        // Truncation at every cluster boundary region is a failed state.
        for cut in [bytes.len() - 17, bytes.len() / 2, 200, 13] {
            assert!(
                AeaArchive::open(
                    Cursor::new(bytes[..cut].to_vec()),
                    &AeaKeySource::Symmetric(key)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn fcs_response_key_source_unwraps_with_hpke() {
        let key = [0x11u8; 32];
        let recipient = p256::SecretKey::from_slice(&[0x21; 32]).unwrap();
        let ephemeral = p256::SecretKey::from_slice(&[0x31; 32]).unwrap();
        let (enc, wrapped) =
            aea_crypto::hpke_seal_p256_for_tests(&recipient.public_key(), &ephemeral, &key);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let response = format!(
            r#"{{"enc-request":"{}","wrapped-key":"{}"}}"#,
            b64.encode(enc),
            b64.encode(wrapped)
        );
        let data = plain(3000);
        let bytes = encode_profile1_for_tests(
            &data,
            &key,
            &[("com.apple.wkms.fcs-response", response.as_bytes())],
            1024,
            2,
            5,
        );
        let mut archive = AeaArchive::open(
            Cursor::new(bytes.clone()),
            &AeaKeySource::PrivateKey(recipient),
        )
        .unwrap();
        assert_eq!(archive.key_source, KeySourceKind::FcsResponseHpke);
        let mut out = Vec::new();
        archive.decrypt_to(&mut out).unwrap();
        assert_eq!(out, data);
        let other = p256::SecretKey::from_slice(&[0x41; 32]).unwrap();
        assert!(matches!(
            AeaArchive::open(Cursor::new(bytes), &AeaKeySource::PrivateKey(other)),
            Err(AeaError::Authentication(_))
        ));
    }

    /// The random-access cache stays within its byte budget whatever the
    /// (authenticated) segment size.
    #[test]
    fn segment_cache_is_bounded_by_bytes() {
        let key = [5u8; 32];
        let segment = 4 * 1024 * 1024;
        let data = plain(6 * segment as usize);
        let bytes = encode_profile1_for_tests(&data, &key, &[], segment, 2, 0);
        let archive = AeaArchive::open(Cursor::new(bytes), &AeaKeySource::Symmetric(key)).unwrap();
        assert_eq!(archive.segment_cache_capacity(), 4);
        let mut reader = archive.reader();
        for offset in [
            0u64,
            5 << 20,
            9 << 20,
            13 << 20,
            17 << 20,
            21 << 20,
            1 << 20,
        ] {
            reader.seek(SeekFrom::Start(offset)).unwrap();
            let mut byte = [0u8; 1];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte[0], data[offset as usize]);
        }
        let cached: usize = reader.archive.segment_cache.iter().map(|e| e.2.len()).sum();
        assert!(cached <= SEGMENT_CACHE_BYTES);
        assert_eq!(reader.archive.segment_cache.len(), 4);
    }

    #[test]
    fn byte_window_reads_a_member_range() {
        let bytes: Vec<u8> = (0..100u8).collect();
        let mut window = ByteWindow::new(Cursor::new(bytes), 10, 20).unwrap();
        let mut all = Vec::new();
        window.read_to_end(&mut all).unwrap();
        assert_eq!(all, (10..30u8).collect::<Vec<_>>());
        window.seek(SeekFrom::End(-2)).unwrap();
        let mut two = [0u8; 4];
        assert_eq!(window.read(&mut two).unwrap(), 2);
        assert_eq!(&two[..2], &[28, 29]);
    }
}
