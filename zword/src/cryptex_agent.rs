//! One-call agent operations over Apple platform containers.
//!
//! Each operation is bounded (pages, byte limits) and returns JSON. Operations
//! that produce a file (`read`, `decode_pbzx`, `archive_entry`) stream it into
//! a content-addressed child in the caller's staging directory; the caller
//! adopts the child into its store so it opens like any other artifact
//! (find, decompile, xrefs, callers, sweep).

use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::aea_reader::{self, AeaArchive, AeaError, AeaKeySource, AeaSourceInfo};
use crate::apfs::{self, ApfsStatus};
use crate::apfs_file::{self, ApfsTarget};
use crate::apple_archive::{self, ArchiveStatus};
use crate::artifact::{self, ArtifactKind};
use crate::{aea, cryptex, dmg, pbzx, rtkit};

pub const OPERATIONS: &[&str] = &[
    "components",
    "identify",
    "firmware",
    "volumes",
    "snapshots",
    "list",
    "stat",
    "read",
    "decode_pbzx",
    "archive_entry",
    "aea_inspect",
    "aea_decrypt",
    "aea_dmg_volume",
];

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct AppleRequest {
    pub operation: String,
    pub volume_oid: Option<u64>,
    pub snapshot_xid: Option<u64>,
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub index: Option<usize>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub follow_firmlinks: Option<bool>,
    pub peek: Option<bool>,
    pub max_bytes: Option<u64>,
    pub max_scan_bytes: Option<u64>,
    /// ZIP (IPSW) member read in place, for the `aea_*` operations.
    pub member: Option<String>,
    /// AEA archive key: 64 hex digits, base64, or a path to a key file.
    pub aea_key: Option<String>,
    /// PEM P-256 private key that unwraps the archive's fcs-response key.
    pub aea_private_key: Option<PathBuf>,
}

/// A file produced by an operation, published under its SHA-256 in the staging directory.
#[derive(Debug, Serialize)]
pub struct AppleChild {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub kind: ArtifactKind,
}

#[derive(Debug)]
struct Unavailable(Value);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("operation produced no complete output")
    }
}

impl std::error::Error for Unavailable {}

fn target(request: &AppleRequest) -> Result<ApfsTarget> {
    Ok(ApfsTarget {
        volume_oid: request
            .volume_oid
            .context("volume_oid is required; list volumes with operation \"volumes\"")?,
        snapshot_xid: request.snapshot_xid,
    })
}

/// Run one operation on the artifact at `path`. `staging` receives output files.
pub fn run(
    path: &Path,
    request: &AppleRequest,
    staging: Option<&Path>,
) -> Result<(Value, Option<AppleChild>)> {
    if request.max_scan_bytes.is_some() && request.operation != "archive_entry" {
        bail!("max_scan_bytes applies only to archive_entry");
    }
    let offset = request.offset.unwrap_or(0);
    match request.operation.as_str() {
        "components" => {
            let limit = request.limit.unwrap_or(64);
            let page = cryptex::components(path, offset, limit, request.peek.unwrap_or(true))?;
            Ok((serde_json::to_value(page)?, None))
        }
        "identify" => {
            let limit = request.limit.unwrap_or(32);
            Ok((
                serde_json::to_value(cryptex::identify(path, offset, limit)?)?,
                None,
            ))
        }
        "firmware" => Ok((serde_json::to_value(rtkit::inspect_path(path)?)?, None)),
        "volumes" => {
            let report = apfs_file::volumes(&mut open_apfs(path, request)?)?;
            Ok((serde_json::to_value(report)?, None))
        }
        "snapshots" => {
            let volume = target(request)?.volume_oid;
            let limit = request.limit.unwrap_or(64);
            let page = apfs_file::snapshots(&mut open_apfs(path, request)?, volume, offset, limit)?;
            Ok((serde_json::to_value(page)?, None))
        }
        "list" => {
            let target = target(request)?;
            let limit = request.limit.unwrap_or(64);
            let mut source = open_apfs(path, request)?;
            let page = match request.inode {
                Some(inode) => apfs_file::list_inode(&mut source, target, inode, offset, limit)?,
                None => apfs_file::list_path(
                    &mut source,
                    target,
                    request.path.as_deref().unwrap_or("/"),
                    offset,
                    limit,
                )?,
            };
            Ok((serde_json::to_value(page)?, None))
        }
        "stat" => {
            let report = apfs_file::resolve_path(
                &mut open_apfs(path, request)?,
                target(request)?,
                request.path.as_deref().context("path is required")?,
                request.follow_firmlinks.unwrap_or(true),
            )?;
            Ok((serde_json::to_value(report)?, None))
        }
        "read" => read_apfs(path, request, staging),
        "decode_pbzx" => {
            let max_bytes = request.max_bytes.context("max_bytes is required")?;
            let staging = staging.context("decode_pbzx needs a staging directory")?;
            let mut source = File::open(path)?;
            produce(staging, max_bytes, |output| {
                let decoded = pbzx::decode(&mut source, max_bytes, output)?;
                let value = serde_json::to_value(&decoded)?;
                if decoded.status != pbzx::PbzxStatus::Complete {
                    return Err(Unavailable(value).into());
                }
                Ok(value)
            })
        }
        "archive_entry" => {
            let max_bytes = request.max_bytes.context("max_bytes is required")?;
            let max_scan_bytes = request
                .max_scan_bytes
                .unwrap_or(apple_archive::DEFAULT_EXTRACT_SCAN_BYTES);
            if !(1..=apple_archive::MAX_EXTRACT_SCAN_BYTES).contains(&max_scan_bytes) {
                bail!(
                    "max_scan_bytes must be between 1 and {}",
                    apple_archive::MAX_EXTRACT_SCAN_BYTES
                );
            }
            let index = request.index.context("index is required")?;
            let staging = staging.context("archive_entry needs a staging directory")?;
            produce(staging, max_bytes, |output| {
                let reader = archive_reader(path)?;
                let extracted =
                    apple_archive::extract(reader, index, max_bytes, max_scan_bytes, output);
                let value = serde_json::to_value(&extracted)?;
                if extracted.status != ArchiveStatus::Complete {
                    return Err(Unavailable(value).into());
                }
                Ok(value)
            })
        }
        "aea_inspect" => aea_inspect(path, request),
        "aea_decrypt" | "aea_dmg_volume" => aea_produce(path, request, staging),
        other => bail!(
            "unknown operation {other:?}; expected one of {}",
            OPERATIONS.join(", ")
        ),
    }
}

fn aea_key(request: &AppleRequest) -> Result<Option<AeaKeySource>> {
    AeaKeySource::from_arguments(
        request.aea_key.as_deref(),
        request.aea_private_key.as_deref(),
    )
}

fn aea_failure(source: &AeaSourceInfo, error: &AeaError) -> Value {
    json!({
        "status": error.status(),
        "state": "encrypted",
        "failure": error.kind(),
        "reason": error.to_string(),
        "source": source,
        "released_bytes": 0,
    })
}

/// Report of an opened (authenticated) archive.
pub fn aea_opened_json<R>(archive: &AeaArchive<R>, source: &AeaSourceInfo) -> Value {
    let root = &archive.root;
    json!({
        "status": "complete",
        "state": "authenticated",
        "source": source,
        "profile": archive.header.profile,
        "key_source": archive.key_source,
        "root_header": {
            "original_size": root.original_size,
            "container_size": root.container_size,
            "segment_size": root.segment_size,
            "segments_per_cluster": root.segments_per_cluster,
            "compression": root.compression_name(),
            "checksum": match root.checksum { 0 => "none", 1 => "murmur64", _ => "sha256" },
        },
        "clusters": archive.cluster_count(),
        "segments": archive.segment_count(),
        "padding": {
            "bytes": archive.padding_bytes(),
            "authenticated": false,
            "note": "random fill after the last cluster; its length is fixed by the authenticated container size",
        },
        "verified": archive.verified,
    })
}

fn aea_inspect(path: &Path, request: &AppleRequest) -> Result<(Value, Option<AppleChild>)> {
    let (mut window, source) = aea_reader::open_source(path, request.member.as_deref())?;
    let mut value = serde_json::to_value(aea::inspect(&mut window)?)?;
    value["source"] = serde_json::to_value(&source)?;
    if let Some(key) = aea_key(request)? {
        value["key_check"] = match AeaArchive::open(window, &key) {
            Ok(archive) => aea_opened_json(&archive, &source),
            Err(error) => aea_failure(&source, &error),
        };
    }
    Ok((value, None))
}

fn aea_produce(
    path: &Path,
    request: &AppleRequest,
    staging: Option<&Path>,
) -> Result<(Value, Option<AppleChild>)> {
    let max_bytes = request.max_bytes.context("max_bytes is required")?;
    let staging = staging.context("AEA decryption needs a staging directory")?;
    let key = aea_key(request)?
        .context("aea_key or aea_private_key is required; zword never fetches keys")?;
    let (window, source) = aea_reader::open_source(path, request.member.as_deref())?;
    let mut archive = match AeaArchive::open(window, &key) {
        Ok(archive) => archive,
        Err(error) => return Ok((aea_failure(&source, &error), None)),
    };
    let opened = aea_opened_json(&archive, &source);
    if request.operation == "aea_decrypt" {
        if archive.original_size() > max_bytes {
            let mut value = opened;
            value["status"] = json!("partial");
            value["reason"] = json!(format!(
                "plaintext is {} bytes, above max_bytes {max_bytes}; aea_dmg_volume decodes a disk image without writing it out",
                archive.original_size()
            ));
            return Ok((value, None));
        }
        let (mut value, child) = produce(staging, max_bytes, |output| {
            let started = std::time::Instant::now();
            match archive.decrypt_to(output) {
                Ok(written) => {
                    let mut value = aea_opened_json(&archive, &source);
                    value["state"] = json!("decrypted");
                    value["bytes_written"] = json!(written);
                    value["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
                    Ok(value)
                }
                Err(AeaError::Io(error)) => Err(error.into()),
                Err(error) => Err(Unavailable(aea_failure(&source, &error)).into()),
            }
        })?;
        if child.is_none() {
            value["released_bytes"] = json!(0);
        }
        return Ok((value, child));
    }
    // aea_dmg_volume: decode a UDIF block map straight from the verified
    // plaintext, segment by segment, without writing the disk image out.
    let index = request.index.unwrap_or(0);
    let mut reader = archive.reader();
    if !dmg::probe(&mut reader)? {
        let mut head = [0u8; 36];
        reader.read_exact(&mut head)?;
        let mut value = opened;
        value["status"] = json!("unsupported");
        value["payload"] = json!(if apfs::is_apfs(&head) {
            "apfs"
        } else {
            "unknown"
        });
        value["reason"] = json!(if apfs::is_apfs(&head) {
            "the payload is a raw APFS container, not a UDIF image: run volumes/list/stat/read with the same member and key (read lazily), or aea_decrypt for a child"
        } else {
            "decrypted payload is not a UDIF disk image; use aea_decrypt"
        });
        return Ok((value, None));
    }
    produce(staging, max_bytes, |output| {
        let started = std::time::Instant::now();
        let volume = match dmg::materialize_volume(&mut reader, &mut &mut *output, index, max_bytes)
        {
            Ok(volume) => volume,
            Err(error) => {
                let mut value = aea_opened_json(reader.archive(), &source);
                value["status"] = json!("failed");
                value["reason"] = json!(format!("{error:#}"));
                return Err(Unavailable(value).into());
            }
        };
        let mut value = aea_opened_json(reader.archive(), &source);
        value["state"] = json!("decrypted");
        value["dmg_volume"] = serde_json::to_value(&volume)?;
        value["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
        Ok(value)
    })
}

/// Read + Seek source for the APFS operations.
pub trait ApfsSource: Read + Seek {}
impl<T: Read + Seek> ApfsSource for T {}

/// The APFS container at `path`, or (with `member` and/or an AEA key) the
/// verified plaintext of an AEA archive read lazily, segment by segment.
fn open_apfs(path: &Path, request: &AppleRequest) -> Result<Box<dyn ApfsSource>> {
    if let Some(key) = aea_key(request)? {
        let (window, source) = aea_reader::open_source(path, request.member.as_deref())?;
        let archive = AeaArchive::open(window, &key).map_err(|error| {
            anyhow::anyhow!(
                "{error} (source {}{})",
                source.path,
                source
                    .member
                    .as_deref()
                    .map(|m| format!(" member {m}"))
                    .unwrap_or_default()
            )
        })?;
        let mut reader = archive.reader();
        let mut head = [0u8; 36];
        reader.read_exact(&mut head)?;
        reader.seek(std::io::SeekFrom::Start(0))?;
        if !apfs::is_apfs(&head) {
            bail!(
                "the AEA payload is not a raw APFS container; for a UDIF disk image use operation aea_dmg_volume"
            );
        }
        return Ok(Box::new(reader));
    }
    if request.member.is_some() {
        bail!("member is only read in place for AEA archives; give aea_key or aea_private_key");
    }
    let mut file = File::open(path)?;
    let mut head = [0u8; 36];
    let read = file.read(&mut head)?;
    if !apfs::is_apfs(&head[..read]) {
        bail!(
            "artifact is not an APFS container; for a UDIF disk image first call materialize_dmg_volume, for an IPSW member first call materialize_member, for an AEA archive give member and aea_key or aea_private_key"
        );
    }
    Ok(Box::new(BufReader::with_capacity(
        64 * 1024,
        File::open(path)?,
    )))
}

fn archive_reader(path: &Path) -> Result<Box<dyn Read>> {
    let mut head = [0u8; 4];
    File::open(path)?.read_exact(&mut head)?;
    if pbzx::is_pbzx(&head) {
        Ok(Box::new(cryptex::PbzxReader::open(File::open(path)?)?))
    } else if apple_archive::is_apple_archive(&head) {
        Ok(Box::new(BufReader::new(File::open(path)?)))
    } else {
        bail!("artifact is neither a pbzx payload nor an Apple Archive")
    }
}

fn read_apfs(
    path: &Path,
    request: &AppleRequest,
    staging: Option<&Path>,
) -> Result<(Value, Option<AppleChild>)> {
    let max_bytes = request.max_bytes.context("max_bytes is required")?;
    let mut target = target(request)?;
    let mut source = open_apfs(path, request)?;
    let mut resolved = None;
    let inode = match (request.inode, &request.path) {
        (Some(inode), _) => inode,
        (None, Some(file)) => {
            let report = apfs_file::resolve_path(
                &mut source,
                target,
                file,
                request.follow_firmlinks.unwrap_or(true),
            )?;
            if report.status != ApfsStatus::Complete {
                return Ok((serde_json::to_value(report)?, None));
            }
            target = report.target;
            let inode = report.inode.context("resolved path has no inode")?;
            resolved = Some(report);
            inode
        }
        (None, None) => bail!("read needs a path or an inode"),
    };
    let staging = staging.context("read needs a staging directory")?;
    let (mut value, child) = produce(staging, max_bytes, |output| {
        let report = apfs_file::read_file(&mut source, target, inode, max_bytes, output)?;
        let value = serde_json::to_value(&report)?;
        if report.status != ApfsStatus::Complete {
            return Err(Unavailable(value).into());
        }
        Ok(value)
    })?;
    if let Some(resolved) = resolved {
        value["resolved"] = serde_json::to_value(resolved)?;
    }
    Ok((value, child))
}

/// Stream into a content-addressed child, or return the operation's report
/// without a child when it did not complete (the partial file is discarded).
fn produce(
    staging: &Path,
    max_bytes: u64,
    generate: impl FnOnce(&mut dyn io::Write) -> Result<Value>,
) -> Result<(Value, Option<AppleChild>)> {
    match artifact::persist_generated(staging, max_bytes.max(1), |writer| generate(writer)) {
        Ok((path, size, sha256, value)) => {
            let kind = artifact::kind(&path)?;
            Ok((
                value,
                Some(AppleChild {
                    path,
                    sha256,
                    size,
                    kind,
                }),
            ))
        }
        Err(error) => match error.downcast::<Unavailable>() {
            Ok(unavailable) => Ok((unavailable.0, None)),
            Err(error) => Err(error),
        },
    }
}

/// Convenience for callers without a store: JSON for a child, if any.
pub fn child_json(child: &Option<AppleChild>) -> Value {
    match child {
        Some(child) => json!({
            "path": child.path,
            "sha256": child.sha256,
            "size": child.size,
            "kind": child.kind,
        }),
        None => Value::Null,
    }
}
