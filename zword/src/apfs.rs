//! Bounded APFS container metadata inspection and live catalog navigation.
//! Layouts follow the Apple File System Reference sections on containers, object maps, and B-trees.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Result, bail};
use serde::Serialize;

const NX_TYPE: u32 = 0x8000_0001;
const CHECKPOINT_MAP_TYPE: u32 = 0x4000_000c;
const OMAP_TYPE: u32 = 0x4000_000b;
const BTREE_TYPE: u32 = 0x4000_0002;
const BTREE_NODE_TYPE: u32 = 0x4000_0003;
pub(crate) const VOLUME_TYPE: u32 = 0x0000_000d;
/// File-system tree subtype (`OBJECT_TYPE_FSTREE`).
pub(crate) const FSTREE_SUBTYPE: u32 = 0x0e;
/// Sealed-volume file-extent tree subtype (`OBJECT_TYPE_FEXT_TREE`).
pub(crate) const FEXT_TREE_SUBTYPE: u32 = 0x1f;
/// Snapshot metadata tree subtype (`OBJECT_TYPE_SNAPMETATREE`).
pub(crate) const SNAP_META_SUBTYPE: u32 = 0x10;
/// `OBJ_PHYSICAL` storage flag in an object type or tree type field.
pub(crate) const OBJ_PHYSICAL: u32 = 0x4000_0000;
/// `APFS_INCOMPAT_SEALED_VOLUME`.
pub(crate) const INCOMPAT_SEALED: u64 = 0x20;
const BTNODE_HASHED: u16 = 0x8;
const BTNODE_NOHEADER: u16 = 0x10;
const MAX_DESC_BLOCKS: u32 = 4096;
const MAX_VOLUME_SLOTS: u32 = 100;
const MAX_TREE_DEPTH: u16 = 16;
const MAX_TREE_NODES: usize = 128;
const MAX_REPORTED_CHECKPOINTS: usize = 16;
const MAX_REPORTED_DIAGNOSTICS: usize = 32;
const TREE_AREA: u32 = 0x8000_0000;
const MAX_DIRECTORY_OFFSET: usize = 100_000;
/// Catalog nodes one range walk may visit (8 bytes each in the visited set).
/// Large sealed-volume files (for example a 1.2 GB dyld `.symbols` file)
/// spread their extent records over thousands of leaves.
const MAX_CATALOG_NODES: usize = 1 << 16;
/// Catalog nodes all walks of one catalog (one request) may read: 4 GiB of
/// 4 KiB nodes at most. A directory listing at its offset limit (100,000
/// entries) reads well under half of this; equal sibling keys can make every
/// walk read the whole tree, and this bounds the product.
const MAX_CATALOG_NODE_READS: usize = 1 << 20;
pub(crate) const MAX_FILE_EXTENTS: usize = 16_384;
const MAX_REPORTED_FILE_EXTENTS: usize = 32;
pub(crate) const CATALOG_OID_MASK: u64 = (1 << 60) - 1;
pub(crate) const INODE_RECORD: u64 = 3;
pub(crate) const XATTR_RECORD: u64 = 4;
pub(crate) const FILE_EXTENT_RECORD: u64 = 8;
pub(crate) const DIRECTORY_RECORD: u64 = 9;
pub(crate) const INODE_FIXED_SIZE: usize = 92;

pub const APFS_ROOT_INODE: u64 = 2;
pub const APFS_MAX_DIRECTORY_PAGE: usize = 256;
pub const APFS_MAX_EXTENT_PAGE: usize = 128;
pub const APFS_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApfsStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct ApfsReport {
    /// Completeness of container and volume metadata inventory.
    pub status: ApfsStatus,
    pub source_bytes: u64,
    pub geometry: Option<ApfsGeometry>,
    pub block_zero: Option<ApfsObject>,
    /// Newest checkpoint with a verified superblock and descriptor maps.
    pub selected_checkpoint: Option<ApfsCheckpoint>,
    pub verified_checkpoint_count: usize,
    pub container_object_map: Option<ApfsObject>,
    /// Recent verified checkpoints, newest first, limited to 16.
    pub checkpoints: Vec<ApfsCheckpoint>,
    /// Declared volume slots resolved through the selected checkpoint object map.
    pub volumes: Vec<ApfsVolume>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApfsGeometry {
    pub uuid: String,
    pub block_size: u32,
    pub block_count: u64,
    pub container_bytes: u64,
    pub features: u64,
    pub readonly_compatible_features: u64,
    pub incompatible_features: u64,
    pub checkpoint_descriptor_base: u64,
    pub checkpoint_descriptor_blocks: u32,
    pub checkpoint_descriptor_tree: bool,
}

/// Metadata observed in a block whose full APFS Fletcher-64 checksum was verified.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ApfsObject {
    pub block: u64,
    pub byte_offset: u64,
    pub oid: u64,
    pub xid: u64,
    pub object_type: u32,
    pub fletcher64: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApfsCheckpoint {
    pub superblock: ApfsObject,
    pub descriptor_index: u32,
    pub descriptor_length: u32,
    pub map_blocks_verified: u32,
    pub object_map_oid: u64,
    pub volume_oids: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct ApfsVolume {
    pub slot: u32,
    pub oid: u64,
    pub status: ApfsStatus,
    pub reason: Option<String>,
    pub superblock: Option<ApfsObject>,
    pub metadata: Option<ApfsVolumeMetadata>,
}

#[derive(Debug, Serialize)]
pub struct ApfsVolumeMetadata {
    pub name: String,
    pub uuid: String,
    pub role: u16,
    pub flags: u64,
    pub incompatible_features: u64,
    pub allocated_blocks: u64,
    pub file_count: u64,
    pub directory_count: u64,
    pub snapshot_count: u64,
}

#[derive(Debug, Serialize)]
pub struct ApfsDirectoryReport {
    /// Completeness of the requested page in the selected live checkpoint.
    pub status: ApfsStatus,
    pub volume_oid: u64,
    pub inode: u64,
    pub checkpoint_xid: Option<u64>,
    pub entries: Vec<ApfsDirectoryEntry>,
    pub next_offset: Option<usize>,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApfsDirectoryEntry {
    pub name: String,
    pub inode: u64,
    /// APFS directory entry inode type, as coded in the low four bits of flags.
    pub file_type: u16,
    pub flags: u16,
    pub date_added_unix_ns: u64,
    pub object: ApfsObject,
}

#[derive(Debug, Serialize)]
pub struct ApfsFileReport {
    pub status: ApfsStatus,
    pub volume_oid: u64,
    pub inode: u64,
    pub checkpoint_xid: Option<u64>,
    pub file_bytes: Option<u64>,
    pub inode_object: Option<ApfsObject>,
    pub extent: Option<ApfsFileExtent>,
    /// Number of supported extent records observed before traversal completed or stopped.
    pub extent_count: usize,
    pub extent_offset: usize,
    /// Observed extent records in logical order.
    pub extents: Vec<ApfsLogicalFileExtent>,
    pub next_extent_offset: Option<usize>,
    pub reason: Option<String>,
}

/// The address and length declared in the checksum-verified extent record.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ApfsFileExtent {
    pub physical_block: u64,
    pub byte_offset: u64,
    pub allocated_bytes: u64,
    pub object: ApfsObject,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ApfsLogicalFileExtent {
    pub logical_offset: u64,
    #[serde(flatten)]
    pub extent: ApfsFileExtent,
}

#[derive(Clone, Copy)]
pub(crate) struct Geometry {
    pub(crate) block_size: u32,
    pub(crate) block_count: u64,
    pub(crate) length: u64,
}

enum Descriptor {
    Map { xid: u64, last: bool },
    Superblock(ApfsCheckpoint),
}

#[derive(Clone, Copy)]
pub(crate) struct Mapping {
    pub(crate) flags: u32,
    pub(crate) size: u32,
    pub(crate) block: u64,
    pub(crate) xid: u64,
}

pub(crate) struct TreeNode {
    level: u16,
    entries: Vec<((u64, u64), Mapping)>,
}

pub fn is_apfs(prefix: &[u8]) -> bool {
    prefix.get(32..36) == Some(b"NXSB")
}

/// Inspect an APFS partition image starting at stream offset zero.
pub fn inspect(source: &mut (impl Read + Seek)) -> Result<ApfsReport> {
    let source_bytes = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut prefix = [0; 36];
    if source_bytes < prefix.len() as u64 {
        bail!("input is too short to contain the APFS magic");
    }
    source.read_exact(&mut prefix)?;
    if !is_apfs(&prefix) {
        bail!("input does not start with an APFS container");
    }

    let mut report = ApfsReport {
        status: ApfsStatus::Failed,
        source_bytes,
        geometry: None,
        block_zero: None,
        selected_checkpoint: None,
        verified_checkpoint_count: 0,
        container_object_map: None,
        checkpoints: Vec::new(),
        volumes: Vec::new(),
        diagnostics: Vec::new(),
    };
    if source_bytes < 40 {
        report
            .diagnostics
            .push("APFS block zero is truncated".into());
        return Ok(report);
    }
    let mut bytes = [0; 4];
    source.read_exact(&mut bytes)?;
    let block_size = u32::from_le_bytes(bytes);
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        report
            .diagnostics
            .push("invalid APFS logical block size".into());
        return Ok(report);
    }
    let mut buffer = vec![0; block_size as usize];
    if source_bytes < u64::from(block_size) {
        report
            .diagnostics
            .push("APFS block zero is truncated".into());
        return Ok(report);
    }
    source.seek(SeekFrom::Start(0))?;
    source.read_exact(&mut buffer)?;
    let Some(zero) = object(&buffer, 0).filter(|obj| obj.object_type == NX_TYPE && obj.oid == 1)
    else {
        report
            .diagnostics
            .push("APFS block zero has an invalid object header or Fletcher-64 checksum".into());
        return Ok(report);
    };
    report.block_zero = Some(zero);

    let block_count = u64_at(&buffer, 40);
    let Some(length) = block_count
        .checked_mul(u64::from(block_size))
        .filter(|len| *len != 0)
    else {
        report
            .diagnostics
            .push("invalid APFS container size".into());
        return Ok(report);
    };
    let geometry = Geometry {
        block_size,
        block_count,
        length: source_bytes.min(length),
    };
    let desc_base = u64_at(&buffer, 112);
    let desc_raw = u32_at(&buffer, 104);
    let desc_count = desc_raw & !TREE_AREA;
    let incompatible = u64_at(&buffer, 64);
    report.geometry = Some(ApfsGeometry {
        uuid: uuid(&buffer[72..88]),
        block_size,
        block_count,
        container_bytes: length,
        features: u64_at(&buffer, 48),
        readonly_compatible_features: u64_at(&buffer, 56),
        incompatible_features: incompatible,
        checkpoint_descriptor_base: desc_base,
        checkpoint_descriptor_blocks: desc_count,
        checkpoint_descriptor_tree: desc_raw & TREE_AREA != 0,
    });
    if incompatible & !2 != 0 {
        report.status = ApfsStatus::Unsupported;
        report.diagnostics.push(format!(
            "unsupported APFS container incompatible feature bits {:#x}",
            incompatible & !2
        ));
        return Ok(report);
    }
    if desc_raw & TREE_AREA != 0 {
        report.status = ApfsStatus::Unsupported;
        report
            .diagnostics
            .push("fragmented checkpoint descriptor trees are unsupported".into());
        return Ok(report);
    }
    if desc_count == 0
        || desc_base == 0
        || desc_base
            .checked_add(u64::from(desc_count))
            .is_none_or(|end| end > block_count)
    {
        report
            .diagnostics
            .push("checkpoint descriptor range exceeds container geometry".into());
        return Ok(report);
    }
    report.status = ApfsStatus::Partial;
    if source_bytes < length {
        report
            .diagnostics
            .push("image is shorter than its declared APFS container size".into());
    }
    if desc_count > MAX_DESC_BLOCKS {
        report.diagnostics.push(format!(
            "descriptor ring exceeds the {MAX_DESC_BLOCKS}-block scan limit"
        ));
        return Ok(report);
    }
    if geometry.full_blocks() < desc_base + u64::from(desc_count) {
        report
            .diagnostics
            .push("checkpoint descriptor ring extends beyond available bytes".into());
        return Ok(report);
    }

    let mut descriptors = BTreeMap::new();
    let mut invalid_superblocks = 0;
    for index in 0..desc_count {
        let block = desc_base + u64::from(index);
        geometry.read(source, block, &mut buffer)?;
        if is_apfs(&buffer)
            && let Some(checkpoint) = checkpoint(&buffer, block, index, &report)
        {
            descriptors.insert(index, Descriptor::Superblock(checkpoint));
        } else if is_apfs(&buffer) {
            invalid_superblocks += 1;
        } else if let Some(obj) = object(&buffer, block)
            && obj.object_type == CHECKPOINT_MAP_TYPE
            && obj.oid == block
            && (u32_at(&buffer, 36) as usize) <= (buffer.len() - 40) / 40
        {
            descriptors.insert(
                index,
                Descriptor::Map {
                    xid: obj.xid,
                    last: u32_at(&buffer, 32) & 1 != 0,
                },
            );
        }
    }

    let mut verified = Vec::new();
    let mut invalid_checkpoints = 0;
    for descriptor in descriptors.values() {
        let Descriptor::Superblock(checkpoint) = descriptor else {
            continue;
        };
        let map_blocks = checkpoint.map_blocks_verified;
        let maps_match = (0..map_blocks).all(|step| {
            let index = (checkpoint.descriptor_index + step) % desc_count;
            matches!(descriptors.get(&index), Some(Descriptor::Map { xid, last })
                if *xid == checkpoint.superblock.xid && *last == (step + 1 == map_blocks))
        });
        if maps_match {
            verified.push(checkpoint.clone());
        } else {
            invalid_checkpoints += 1;
        }
    }
    verified.sort_unstable_by_key(|cp| (std::cmp::Reverse(cp.superblock.xid), cp.superblock.block));
    if invalid_superblocks > 0 || invalid_checkpoints > 0 {
        report.diagnostics.push(format!("rejected {invalid_superblocks} malformed superblocks and {invalid_checkpoints} incomplete checkpoints"));
    }
    report.verified_checkpoint_count = verified.len();
    verified.truncate(MAX_REPORTED_CHECKPOINTS);
    report.checkpoints = verified;
    let Some(selected) = report.checkpoints.first().cloned() else {
        report
            .diagnostics
            .push("no checksum-verified checkpoint with matching descriptor maps".into());
        return Ok(report);
    };
    let unique_newest = report
        .checkpoints
        .get(1)
        .is_none_or(|next| next.superblock.xid != selected.superblock.xid);
    if !unique_newest {
        report.diagnostics.push(
            "multiple valid descriptor locations share the newest checkpoint transaction".into(),
        );
        return Ok(report);
    }
    report.selected_checkpoint = Some(selected.clone());
    let newer_rejected = descriptors.values().any(|entry| {
        matches!(entry, Descriptor::Superblock(cp) if cp.superblock.xid > selected.superblock.xid)
    }) || zero.xid > selected.superblock.xid;
    if newer_rejected {
        report
            .diagnostics
            .push("the selected checkpoint predates a newer observed superblock".into());
    }

    let volumes_complete = inspect_volumes(source, &geometry, &selected, &mut report)?;
    if volumes_complete && !newer_rejected && invalid_superblocks == 0 && source_bytes >= length {
        report.status = ApfsStatus::Complete;
    }
    Ok(report)
}

fn checkpoint(data: &[u8], block: u64, index: u32, report: &ApfsReport) -> Option<ApfsCheckpoint> {
    let superblock = object(data, block)?;
    let geometry = report.geometry.as_ref()?;
    let desc_index = u32_at(data, 136);
    let desc_len = u32_at(data, 140);
    let desc_count = geometry.checkpoint_descriptor_blocks;
    let data_count = u32_at(data, 108);
    let data_base = u64_at(data, 120);
    let data_index = u32_at(data, 144);
    let data_len = u32_at(data, 148);
    let volume_slots = u32_at(data, 180);
    if superblock.object_type != NX_TYPE
        || superblock.oid != 1
        || u32_at(data, 36) != geometry.block_size
        || u64_at(data, 40) != geometry.block_count
        || u64_at(data, 64) != geometry.incompatible_features
        || uuid(&data[72..88]) != geometry.uuid
        || u32_at(data, 104) != desc_count
        || u64_at(data, 112) != geometry.checkpoint_descriptor_base
        || desc_index >= desc_count
        || !(1..=desc_count).contains(&desc_len)
        || (desc_index + desc_len - 1) % desc_count != index
        || volume_slots > MAX_VOLUME_SLOTS
    {
        return None;
    }
    if data_count & TREE_AREA == 0
        && (data_base.checked_add(u64::from(data_count))? > geometry.block_count
            || data_len > data_count
            || (data_count != 0 && data_index >= data_count))
    {
        return None;
    }
    Some(ApfsCheckpoint {
        superblock,
        descriptor_index: desc_index,
        descriptor_length: desc_len,
        map_blocks_verified: desc_len - 1,
        object_map_oid: u64_at(data, 160),
        // Slot position remains observable, including unused entries.
        volume_oids: (0..volume_slots)
            .map(|slot| u64_at(data, 184 + slot as usize * 8))
            .collect(),
    })
}

impl Geometry {
    fn full_blocks(self) -> u64 {
        self.length / u64::from(self.block_size)
    }

    pub(crate) fn available(self, block: u64) -> bool {
        block < self.full_blocks() && block < self.block_count
    }

    pub(crate) fn read(
        self,
        source: &mut (impl Read + Seek),
        block: u64,
        data: &mut [u8],
    ) -> Result<()> {
        if !self.available(block) || data.len() != self.block_size as usize {
            bail!("APFS physical block {block} is outside the available container bytes");
        }
        source.seek(SeekFrom::Start(block * u64::from(self.block_size)))?;
        source.read_exact(data)?;
        Ok(())
    }
}

fn inspect_volumes(
    source: &mut (impl Read + Seek),
    geometry: &Geometry,
    checkpoint: &ApfsCheckpoint,
    report: &mut ApfsReport,
) -> Result<bool> {
    let oid = checkpoint.object_map_oid;
    let xid = checkpoint.superblock.xid;
    let mut buffer = vec![0; geometry.block_size as usize];
    let root = if oid != 0 && geometry.available(oid) {
        geometry.read(source, oid, &mut buffer)?;
        object(&buffer, oid)
            .filter(|obj| obj.object_type == OMAP_TYPE && obj.oid == oid && obj.xid <= xid)
            .map(|obj| {
                report.container_object_map = Some(obj);
                (u32_at(&buffer, 40), u64_at(&buffer, 48))
            })
    } else {
        None
    };
    let root = match root {
        Some((BTREE_TYPE, root)) if root != 0 && geometry.available(root) => Ok(root),
        Some((kind, _)) if kind != BTREE_TYPE => Err((
            ApfsStatus::Unsupported,
            "unsupported container object map tree type",
        )),
        _ => Err((
            ApfsStatus::Failed,
            "missing or invalid container object map",
        )),
    };
    if let Err((_, reason)) = root {
        report.diagnostics.push(reason.into());
    }
    let mut cache = HashMap::new();
    for (slot, &oid) in checkpoint
        .volume_oids
        .iter()
        .enumerate()
        .filter(|(_, oid)| **oid != 0)
    {
        let mut volume = ApfsVolume {
            slot: slot as u32,
            oid,
            status: ApfsStatus::Failed,
            reason: None,
            superblock: None,
            metadata: None,
        };
        match root {
            Ok(root) => inspect_volume(
                source,
                geometry,
                (root, xid),
                &mut cache,
                &mut buffer,
                &mut volume,
            )?,
            Err((status, reason)) => {
                volume.status = status;
                volume.reason = Some(reason.into());
            }
        }
        if let Some(reason) = &volume.reason
            && report.diagnostics.len() < MAX_REPORTED_DIAGNOSTICS
        {
            report
                .diagnostics
                .push(format!("volume OID {oid}: {reason}"));
        }
        report.volumes.push(volume);
    }
    Ok(root.is_ok()
        && report
            .volumes
            .iter()
            .all(|volume| volume.status == ApfsStatus::Complete))
}

fn inspect_volume(
    source: &mut (impl Read + Seek),
    geometry: &Geometry,
    (root, xid): (u64, u64),
    cache: &mut HashMap<u64, TreeNode>,
    buffer: &mut [u8],
    volume: &mut ApfsVolume,
) -> Result<()> {
    let target = (volume.oid, xid);
    let mapping = match lookup(source, geometry, root, target, cache, buffer)? {
        Ok(Some(mapping)) if mapping.flags & 1 == 0 => mapping,
        Ok(_) => {
            volume.reason =
                Some("volume OID has no live mapping at the selected transaction".into());
            return Ok(());
        }
        Err((status, reason)) => {
            volume.status = status;
            volume.reason = Some(reason.into());
            return Ok(());
        }
    };
    if mapping.flags & !0x12 != 0 || mapping.size != geometry.block_size {
        volume.status = ApfsStatus::Unsupported;
        volume.reason =
            Some("unsupported encoded, headerless, or multiblock volume superblock".into());
        return Ok(());
    }
    if mapping.block == 0 || !geometry.available(mapping.block) {
        volume.reason =
            Some("volume superblock address exceeds the available container bytes".into());
        return Ok(());
    }
    geometry.read(source, mapping.block, buffer)?;
    let Some(superblock) = object(buffer, mapping.block).filter(|obj| {
        obj.object_type == VOLUME_TYPE && obj.oid == volume.oid && obj.xid == mapping.xid
    }) else {
        volume.reason =
            Some("volume superblock has an invalid object header or Fletcher-64 checksum".into());
        return Ok(());
    };
    if buffer.get(32..36) != Some(b"APSB") || u32_at(buffer, 36) != volume.slot {
        volume.reason =
            Some("volume superblock magic or slot does not match the selected checkpoint".into());
        return Ok(());
    }
    volume.superblock = Some(superblock);
    let name_field = &buffer[704..960];
    let name = name_field
        .iter()
        .position(|byte| *byte == 0)
        .and_then(|end| std::str::from_utf8(&name_field[..end]).ok());
    let Some(name) = name else {
        volume.reason = Some("volume name is not a NUL-terminated UTF-8 string".into());
        return Ok(());
    };
    volume.metadata = Some(ApfsVolumeMetadata {
        name: name.into(),
        uuid: uuid(&buffer[240..256]),
        role: u16_at(buffer, 964),
        flags: u64_at(buffer, 264),
        incompatible_features: u64_at(buffer, 56),
        allocated_blocks: u64_at(buffer, 88),
        file_count: u64_at(buffer, 184),
        directory_count: u64_at(buffer, 192),
        snapshot_count: u64_at(buffer, 216),
    });
    volume.status = ApfsStatus::Complete;
    Ok(())
}

pub(crate) type TreeError = (ApfsStatus, &'static str);

pub(crate) enum CatalogError {
    Structure(TreeError),
    Io(anyhow::Error),
}

impl From<TreeError> for CatalogError {
    fn from(error: TreeError) -> Self {
        Self::Structure(error)
    }
}

impl From<anyhow::Error> for CatalogError {
    fn from(error: anyhow::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) struct Catalog {
    pub(crate) geometry: Geometry,
    pub(crate) xid: u64,
    map_root: u64,
    root_oid: u64,
    pub(crate) hashed_names: bool,
    /// Sealed volumes store their trees physically: child OIDs are block addresses.
    physical: bool,
    /// Sealed volumes use hashed B-tree nodes whose index values carry child hashes.
    sealed: bool,
    subtype: u32,
    map_nodes: HashMap<u64, TreeNode>,
    visited: HashSet<u64>,
    /// Blocks read by the current walk: two node OIDs that resolve to one
    /// block would let one block stand in for many nodes (C1-F2).
    visited_blocks: HashSet<u64>,
    /// Nodes read by every walk of this catalog, against
    /// [`MAX_CATALOG_NODE_READS`].
    node_reads: usize,
    pub(crate) trees: VolumeTrees,
    /// Hash type and root-node hash from a sealed volume's integrity metadata.
    seal: Option<SealCheck>,
    /// Nodes whose bytes matched the hash recorded by their parent or the seal.
    pub(crate) verified_nodes: usize,
}

struct SealCheck {
    kind: u32,
    root: Vec<u8>,
}

/// Digest sizes of `integrity_meta_phys_t.im_hash_type`.
pub(crate) fn seal_hash_size(kind: u32) -> Option<usize> {
    match kind {
        1 | 2 => Some(32),
        3 => Some(48),
        4 => Some(64),
        _ => None,
    }
}

fn seal_digest(kind: u32, data: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    Some(match kind {
        1 => sha2::Sha256::digest(data).to_vec(),
        2 => sha2::Sha512_256::digest(data).to_vec(),
        3 => sha2::Sha384::digest(data).to_vec(),
        4 => sha2::Sha512::digest(data).to_vec(),
        _ => return None,
    })
}

/// Tree roots observed in the volume superblock a catalog was opened from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VolumeTrees {
    pub(crate) superblock: ApfsObject,
    /// Physical root of the sealed-volume file-extent tree.
    pub(crate) fext_root: Option<u64>,
    /// Root of the snapshot metadata tree and whether it is stored physically.
    pub(crate) snap_meta_root: Option<(u64, bool)>,
}

/// Selects a snapshot instead of the live file-system tree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SnapshotRoot {
    pub(crate) superblock_block: u64,
    pub(crate) xid: u64,
}

/// List an inode's entries in on-disk order from a verified live checkpoint.
/// Pages are stable for an unchanged image. The offset counts directory entries.
pub fn list_directory(
    source: &mut (impl Read + Seek),
    volume_oid: u64,
    inode: u64,
    offset: usize,
    limit: usize,
) -> Result<ApfsDirectoryReport> {
    let mut report = ApfsDirectoryReport {
        status: ApfsStatus::Failed,
        volume_oid,
        inode,
        checkpoint_xid: None,
        entries: Vec::new(),
        next_offset: None,
        reason: None,
    };
    if !(1..=APFS_MAX_DIRECTORY_PAGE).contains(&limit) || offset > MAX_DIRECTORY_OFFSET {
        report.reason = Some(format!(
            "directory page limit must be 1..={APFS_MAX_DIRECTORY_PAGE} and offset at most {MAX_DIRECTORY_OFFSET}"
        ));
        return Ok(report);
    }
    if inode == 0 || inode > CATALOG_OID_MASK {
        report.reason = Some("invalid APFS inode identifier".into());
        return Ok(report);
    }
    let inventory = inspect(source)?;
    report.checkpoint_xid = inventory
        .selected_checkpoint
        .as_ref()
        .map(|cp| cp.superblock.xid);
    let read = (|| -> std::result::Result<(), CatalogError> {
        let mut catalog = Catalog::open(source, &inventory, volume_oid)?;
        let mut expected_count = None;
        let mut seen = 0;
        let mut names = HashSet::new();
        let hashed_names = catalog.hashed_names;
        let mut visit = |object: ApfsObject, kind: u64, key: &[u8], value: &[u8]| {
            if kind == INODE_RECORD {
                if expected_count.is_some() || key.len() != 8 || value.len() < INODE_FIXED_SIZE {
                    return Err((
                        ApfsStatus::Failed,
                        "invalid or duplicate directory inode record",
                    ));
                }
                if u16_at(value, 80) & 0xf000 != 0x4000 {
                    return Err((
                        ApfsStatus::Failed,
                        "requested APFS inode is not a directory",
                    ));
                }
                let count = u32_at(value, 56);
                if count > i32::MAX as u32 {
                    return Err((ApfsStatus::Failed, "invalid directory inode entry count"));
                }
                expected_count = Some(count as usize);
            }
            if kind == DIRECTORY_RECORD {
                let entry = directory_entry(object, key, value, hashed_names)?;
                if expected_count.is_none_or(|count| seen >= count)
                    || !names.insert(entry.name.clone())
                {
                    return Err((
                        ApfsStatus::Failed,
                        "directory records disagree with the inode or repeat a name",
                    ));
                }
                if report.entries.len() == limit {
                    return Ok(true);
                }
                if seen >= offset {
                    report.entries.push(entry);
                }
                seen += 1;
            }
            Ok(false)
        };
        let has_more = catalog.visit(source, inode, &mut visit)?;
        let Some(count) = expected_count else {
            return Err((
                ApfsStatus::Failed,
                "requested directory inode was not found",
            )
                .into());
        };
        if !has_more && count != seen {
            return Err((
                ApfsStatus::Failed,
                "directory records disagree with the inode entry count",
            )
                .into());
        }
        if has_more {
            let next = offset + report.entries.len();
            if next > MAX_DIRECTORY_OFFSET {
                return Err((
                    ApfsStatus::Partial,
                    "directory pagination offset limit reached",
                )
                    .into());
            }
            report.next_offset = Some(next);
        }
        Ok(())
    })();
    match read {
        Ok(()) => report.status = ApfsStatus::Complete,
        Err(CatalogError::Io(error)) => return Err(error),
        Err(CatalogError::Structure((status, reason))) => {
            report.status = if report.entries.is_empty() {
                status
            } else {
                ApfsStatus::Partial
            };
            report.reason = Some(reason.into());
        }
    }
    Ok(report)
}

/// Extract a regular data fork backed by ordinary extents, or an empty fork.
/// Catalog records are checked before writing. File data has no checksum in this format path.
/// Callers staging a destination should discard it if an I/O error occurs during copying.
pub fn extract_file(
    source: &mut (impl Read + Seek),
    volume_oid: u64,
    inode: u64,
    max_bytes: u64,
    output: &mut impl Write,
) -> Result<ApfsFileReport> {
    let (mut report, extents) = inspect_file_fork(source, volume_oid, inode, Some(max_bytes))?;
    if let (ApfsStatus::Complete, Some(file_bytes)) = (report.status, report.file_bytes) {
        for record in &extents {
            let remaining = file_bytes.saturating_sub(record.logical_offset);
            if remaining == 0 {
                break;
            }
            let extent = record.extent;
            let expected = remaining.min(extent.allocated_bytes);
            source.seek(SeekFrom::Start(extent.byte_offset))?;
            let copied = std::io::copy(&mut source.take(expected), output)?;
            if copied != expected {
                bail!("APFS extent was truncated while copying the data fork");
            }
        }
    }
    populate_extent_page(&mut report, extents, 0, MAX_REPORTED_FILE_EXTENTS);
    Ok(report)
}

/// Validate a regular data fork and return a page of catalog provenance without reading file data.
pub fn file_extents(
    source: &mut (impl Read + Seek),
    volume_oid: u64,
    inode: u64,
    offset: usize,
    limit: usize,
) -> Result<ApfsFileReport> {
    let (mut report, extents) = inspect_file_fork(source, volume_oid, inode, None)?;
    populate_extent_page(&mut report, extents, offset, limit);
    Ok(report)
}

fn populate_extent_page(
    report: &mut ApfsFileReport,
    extents: Vec<ApfsLogicalFileExtent>,
    offset: usize,
    limit: usize,
) {
    report.extent_offset = offset;
    report.extent_count = extents.len();
    if let [record] = extents.as_slice() {
        report.extent = Some(record.extent);
    }
    if !(1..=APFS_MAX_EXTENT_PAGE).contains(&limit) {
        report.status = ApfsStatus::Failed;
        report.reason = Some(format!(
            "APFS extent page size must be 1..={APFS_MAX_EXTENT_PAGE}"
        ));
        return;
    }
    if report.status == ApfsStatus::Complete && offset > extents.len() {
        report.status = ApfsStatus::Failed;
        report.reason = Some("APFS extent offset is past the end of the fork".into());
        return;
    }
    if offset >= extents.len() {
        return;
    }
    let end = (offset + limit).min(extents.len());
    if report.status == ApfsStatus::Complete && end < extents.len() {
        report.next_extent_offset = Some(end);
    }
    report
        .extents
        .extend(extents.into_iter().skip(offset).take(limit));
}

fn inspect_file_fork(
    source: &mut (impl Read + Seek),
    volume_oid: u64,
    inode: u64,
    max_bytes: Option<u64>,
) -> Result<(ApfsFileReport, Vec<ApfsLogicalFileExtent>)> {
    let mut report = ApfsFileReport {
        status: ApfsStatus::Failed,
        volume_oid,
        inode,
        checkpoint_xid: None,
        file_bytes: None,
        inode_object: None,
        extent: None,
        extent_count: 0,
        extent_offset: 0,
        extents: Vec::new(),
        next_extent_offset: None,
        reason: None,
    };
    let mut extents = Vec::new();
    if max_bytes.is_some_and(|limit| !(1..=APFS_MAX_FILE_BYTES).contains(&limit)) {
        report.reason = Some(format!(
            "APFS extraction limit must be 1..={APFS_MAX_FILE_BYTES} bytes"
        ));
        return Ok((report, extents));
    }
    if inode == 0 || inode > CATALOG_OID_MASK {
        report.reason = Some("invalid APFS inode identifier".into());
        return Ok((report, extents));
    }
    let inventory = inspect(source)?;
    report.checkpoint_xid = inventory
        .selected_checkpoint
        .as_ref()
        .map(|cp| cp.superblock.xid);
    let inspect_fork = (|| -> std::result::Result<(), CatalogError> {
        let mut catalog = Catalog::open(source, &inventory, volume_oid)?;
        let geometry = catalog.geometry;
        let mut stream = None;
        let mut visit = |object: ApfsObject, kind: u64, key: &[u8], value: &[u8]| {
            match kind {
                INODE_RECORD => {
                    if stream.is_some() || key.len() != 8 || value.len() < INODE_FIXED_SIZE {
                        return Err((ApfsStatus::Failed, "invalid or duplicate APFS file inode"));
                    }
                    report.inode_object = Some(object);
                    let info = ordinary_data_stream(inode, value)?;
                    stream = Some(info);
                    report.file_bytes = Some(info.size);
                    if max_bytes.is_some_and(|limit| info.size > limit) {
                        return Err((
                            ApfsStatus::Partial,
                            "APFS file exceeds the extraction byte limit",
                        ));
                    }
                }
                XATTR_RECORD => {
                    let invalid = (
                        ApfsStatus::Failed,
                        "invalid APFS file extended attribute key",
                    );
                    if key.len() < 12 || usize::from(u16_at(key, 8)) != key.len() - 10 {
                        return Err(invalid);
                    }
                    let name = key[10..].strip_suffix(&[0]).ok_or(invalid)?;
                    if name.contains(&0) {
                        return Err(invalid);
                    }
                    if name == b"com.apple.decmpfs" {
                        return Err((
                            ApfsStatus::Unsupported,
                            "compressed APFS data forks are unsupported",
                        ));
                    }
                }
                FILE_EXTENT_RECORD => {
                    if extents.len() >= MAX_FILE_EXTENTS {
                        return Err((ApfsStatus::Partial, "APFS file extent limit exceeded"));
                    }
                    extents.push(ordinary_extent(geometry, object, key, value)?);
                }
                _ => {}
            }
            Ok(false)
        };
        catalog.visit(source, inode, &mut visit)?;
        let Some(stream) = stream else {
            return Err((
                ApfsStatus::Failed,
                "requested APFS file inode was not found",
            )
                .into());
        };
        if stream.size == 0 && stream.allocated == 0 && extents.is_empty() {
            return Ok(());
        }
        if extents.is_empty() {
            return Err((
                ApfsStatus::Unsupported,
                "APFS data fork lacks a supported block-backed extent",
            )
                .into());
        }
        extents.sort_unstable_by_key(|record| record.logical_offset);
        validate_extent_layout(stream, &extents)?;
        Ok(())
    })();
    match inspect_fork {
        Ok(()) => report.status = ApfsStatus::Complete,
        Err(CatalogError::Io(error)) => return Err(error),
        Err(CatalogError::Structure((status, reason))) => {
            report.status = status;
            report.reason = Some(reason.into());
        }
    }
    // Traversal can stop before the extraction code sorts the observed records.
    if report.status != ApfsStatus::Complete {
        extents.sort_unstable_by_key(|record| record.logical_offset);
    }
    Ok((report, extents))
}

#[derive(Clone, Copy, Default)]
struct DataStream {
    size: u64,
    allocated: u64,
}

fn validate_extent_layout(
    stream: DataStream,
    extents: &[ApfsLogicalFileExtent],
) -> std::result::Result<(), TreeError> {
    let mut allocation_end = 0u64;
    let mut physical_ranges = Vec::with_capacity(extents.len());
    for record in extents {
        if record.logical_offset != allocation_end {
            return Err((
                ApfsStatus::Failed,
                "APFS data extent logical ranges have a gap or overlap",
            ));
        }
        let extent = record.extent;
        // ordinary_extent verified that both end offsets fit in u64.
        allocation_end = record.logical_offset + extent.allocated_bytes;
        physical_ranges.push((
            extent.byte_offset,
            extent.byte_offset + extent.allocated_bytes,
        ));
    }
    if allocation_end != stream.allocated || stream.size > allocation_end {
        return Err((
            ApfsStatus::Failed,
            "APFS data stream and extent lengths disagree",
        ));
    }
    physical_ranges.sort_unstable();
    if physical_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err((
            ApfsStatus::Failed,
            "APFS data extent physical ranges overlap",
        ));
    }
    Ok(())
}

fn ordinary_data_stream(inode: u64, value: &[u8]) -> std::result::Result<DataStream, TreeError> {
    if u16_at(value, 80) & 0xf000 != 0x8000 {
        return Err((
            ApfsStatus::Unsupported,
            "APFS extraction requires a regular file inode",
        ));
    }
    const BSD_COMPRESSED: u32 = 0x20;
    const INODE_HAS_UNCOMPRESSED_SIZE: u64 = 0x40000;
    const COMPLEX_STREAM_FLAGS: u64 = 0x10 | 0x80 | 0x200 | 0x400 | 0x800 | 0x10000;
    let internal_flags = u64_at(value, 48);
    if u32_at(value, 68) & BSD_COMPRESSED != 0 || internal_flags & INODE_HAS_UNCOMPRESSED_SIZE != 0
    {
        return Err((
            ApfsStatus::Unsupported,
            "compressed APFS data forks are unsupported",
        ));
    }
    if u64_at(value, 8) != inode || internal_flags & COMPLEX_STREAM_FLAGS != 0 {
        return Err((
            ApfsStatus::Unsupported,
            "shared, sparse, or incomplete APFS data streams are unsupported",
        ));
    }
    let xfields = &value[INODE_FIXED_SIZE..];
    if xfields.is_empty() {
        return Ok(DataStream::default());
    }
    let invalid = (ApfsStatus::Failed, "invalid APFS inode extended fields");
    if xfields.len() < 4 {
        return Err(invalid);
    }
    let count = usize::from(u16_at(xfields, 0));
    let data_start = 4 + 4 * count;
    let data = xfields.get(data_start..).ok_or(invalid)?;
    // macOS records xf_used_data as the padded payload size after the descriptor array.
    if usize::from(u16_at(xfields, 2)) != data.len() {
        return Err(invalid);
    }
    let mut fields = HashSet::new();
    let mut cursor = 0;
    let mut stream = DataStream::default();
    for field in xfields[4..data_start].chunks_exact(4) {
        let kind = field[0];
        let size = usize::from(u16_at(field, 2));
        let field_data = data.get(cursor..cursor + size).ok_or(invalid)?;
        cursor += size.next_multiple_of(8);
        if !fields.insert(kind) {
            return Err(invalid);
        }
        match kind {
            8 => {
                if size != 40 {
                    return Err(invalid);
                }
                if u64_at(field_data, 16) != 0 {
                    return Err((
                        ApfsStatus::Unsupported,
                        "APFS data stream specifies file encryption",
                    ));
                }
                stream = DataStream {
                    size: u64_at(field_data, 0),
                    allocated: u64_at(field_data, 8),
                };
            }
            5 | 13 => {
                return Err((
                    ApfsStatus::Unsupported,
                    "APFS data stream has a truncate or sparse extended field",
                ));
            }
            _ => {}
        }
    }
    if cursor != data.len() {
        return Err(invalid);
    }
    Ok(stream)
}

fn ordinary_extent(
    geometry: Geometry,
    object: ApfsObject,
    key: &[u8],
    value: &[u8],
) -> std::result::Result<ApfsLogicalFileExtent, TreeError> {
    let invalid = (
        ApfsStatus::Failed,
        "invalid or out-of-range APFS data extent",
    );
    if key.len() != 16 || value.len() != 24 {
        return Err(invalid);
    }
    let allocated_bytes = u64_at(value, 0);
    let physical_block = u64_at(value, 8);
    let logical_offset = u64_at(key, 8);
    if allocated_bytes >> 56 != 0 || physical_block == 0 || u64_at(value, 16) != 0 {
        return Err((
            ApfsStatus::Unsupported,
            "APFS extent has flags, a hole, or encryption",
        ));
    }
    let block_size = u64::from(geometry.block_size);
    let byte_offset = physical_block.checked_mul(block_size).ok_or(invalid)?;
    if allocated_bytes == 0
        || !allocated_bytes.is_multiple_of(block_size)
        || !logical_offset.is_multiple_of(block_size)
        || logical_offset.checked_add(allocated_bytes).is_none()
        || byte_offset
            .checked_add(allocated_bytes)
            .is_none_or(|end| end > geometry.length)
    {
        return Err(invalid);
    }
    Ok(ApfsLogicalFileExtent {
        logical_offset,
        extent: ApfsFileExtent {
            physical_block,
            byte_offset,
            allocated_bytes,
            object,
        },
    })
}

impl Catalog {
    pub(crate) fn open(
        source: &mut (impl Read + Seek),
        inventory: &ApfsReport,
        volume_oid: u64,
    ) -> std::result::Result<Self, CatalogError> {
        Self::open_at(source, inventory, volume_oid, None)
    }

    /// Open the live file-system tree, or the tree of a snapshot whose
    /// superblock copy and transaction were read from the snapshot metadata tree.
    pub(crate) fn open_at(
        source: &mut (impl Read + Seek),
        inventory: &ApfsReport,
        volume_oid: u64,
        snapshot: Option<SnapshotRoot>,
    ) -> std::result::Result<Self, CatalogError> {
        let checkpoint = inventory.selected_checkpoint.as_ref().ok_or((
            inventory.status,
            "no unambiguous live APFS checkpoint is available",
        ))?;
        let geometry = inventory.geometry.as_ref().ok_or((
            ApfsStatus::Failed,
            "missing verified APFS container geometry",
        ))?;
        let volume = inventory
            .volumes
            .iter()
            .find(|vol| vol.oid == volume_oid)
            .ok_or((
                ApfsStatus::Failed,
                "volume OID is absent from the selected checkpoint",
            ))?;
        let (Some(superblock), Some(metadata)) = (volume.superblock, &volume.metadata) else {
            return Err((volume.status, "volume superblock could not be verified").into());
        };
        if inventory.status != ApfsStatus::Complete {
            return Err((
                ApfsStatus::Partial,
                "container inspection did not establish a complete live checkpoint inventory",
            )
                .into());
        }
        if metadata.flags & 9 != 1 {
            return Err((
                ApfsStatus::Unsupported,
                "encrypted APFS volumes are unsupported",
            )
                .into());
        }
        // Sealed volumes (0x20) are read through their physical trees; key-rolled or
        // incompletely restored volumes stay unsupported.
        if metadata.incompatible_features & !(0x0b | INCOMPAT_SEALED) != 0 {
            return Err((ApfsStatus::Unsupported, "unsupported APFS volume features including key-rolled or incompletely restored volumes").into());
        }
        let sealed = metadata.incompatible_features & INCOMPAT_SEALED != 0;
        let geometry = Geometry {
            block_size: geometry.block_size,
            block_count: geometry.block_count,
            length: geometry.container_bytes,
        };
        let mut data = vec![0; geometry.block_size as usize];
        geometry.read(source, superblock.block, &mut data)?;
        if !object(&data, superblock.block)
            .is_some_and(|obj| obj.fletcher64 == superblock.fletcher64)
        {
            return Err((
                ApfsStatus::Failed,
                "volume superblock changed during catalog lookup",
            )
                .into());
        }
        if u64_at(&data, 160) != 0 || u64_at(&data, 168) != 0 {
            return Err((
                ApfsStatus::Unsupported,
                "pending APFS snapshot revert makes live catalog selection ambiguous",
            )
                .into());
        }
        let live_superblock = data.clone();
        let mut xid = superblock.xid;
        if let Some(snapshot) = snapshot {
            if snapshot.superblock_block == 0 || !geometry.available(snapshot.superblock_block) {
                return Err((
                    ApfsStatus::Failed,
                    "snapshot superblock address is outside the container",
                )
                    .into());
            }
            geometry.read(source, snapshot.superblock_block, &mut data)?;
            if !object(&data, snapshot.superblock_block).is_some_and(|obj| {
                obj.object_type & 0xffff == VOLUME_TYPE
                    && obj.oid == volume_oid
                    && obj.xid <= snapshot.xid
            }) || data.get(32..36) != Some(b"APSB")
            {
                return Err((
                    ApfsStatus::Failed,
                    "snapshot volume superblock has an invalid header or checksum",
                )
                    .into());
            }
            xid = snapshot.xid;
        }
        // A sealed volume's file-system tree is a physical object (OBJ_PHYSICAL | BTREE).
        let physical = match u32_at(&data, 116) {
            2 => false,
            value if sealed && value == OBJ_PHYSICAL | 2 => true,
            _ => {
                return Err((
                    ApfsStatus::Unsupported,
                    "unsupported APFS catalog root storage type",
                )
                    .into());
            }
        };
        let root_oid = u64_at(&data, 136);
        let snap_type = u32_at(&live_superblock, 124);
        let snap_root = u64_at(&live_superblock, 152);
        let fext_root = u64_at(&data, 1032);
        let integrity_oid = u64_at(&data, 1024);
        let trees = VolumeTrees {
            superblock,
            fext_root: (sealed && fext_root != 0 && u32_at(&data, 1040) == OBJ_PHYSICAL | 2)
                .then_some(fext_root),
            snap_meta_root: (snap_root != 0 && snap_type & 0xffff == 2)
                .then_some((snap_root, snap_type & OBJ_PHYSICAL != 0)),
        };
        let mut data = live_superblock;
        let map_oid = u64_at(&data, 128);
        if root_oid == 0 || map_oid == 0 || !geometry.available(map_oid) {
            return Err((
                ApfsStatus::Failed,
                "missing or out-of-range volume object map or catalog root",
            )
                .into());
        }
        geometry.read(source, map_oid, &mut data)?;
        if !object(&data, map_oid).is_some_and(|obj| {
            obj.object_type == OMAP_TYPE && obj.oid == map_oid && obj.xid <= superblock.xid
        }) {
            return Err((
                ApfsStatus::Failed,
                "volume object map has an invalid header or Fletcher-64 checksum",
            )
                .into());
        }
        if u32_at(&data, 40) != BTREE_TYPE || u32_at(&data, 32) != 0 {
            return Err((
                ApfsStatus::Unsupported,
                "unsupported volume object map storage type or flags",
            )
                .into());
        }
        if u64_at(&data, 72) != 0 || u64_at(&data, 80) != 0 {
            return Err((
                ApfsStatus::Unsupported,
                "pending snapshot revert in the volume object map",
            )
                .into());
        }
        let map_root = u64_at(&data, 48);
        if map_root == 0 || !geometry.available(map_root) {
            return Err((ApfsStatus::Failed, "volume object map tree is out of range").into());
        }
        if checkpoint.superblock.xid < superblock.xid {
            return Err((
                ApfsStatus::Failed,
                "volume superblock is newer than the selected checkpoint",
            )
                .into());
        }
        // The integrity metadata names the hash of the live file-system tree's root node;
        // each hashed index entry names the hash of its child. Traversed nodes are checked.
        let mut seal = None;
        if sealed && snapshot.is_none() && integrity_oid != 0 {
            let mut cache = HashMap::new();
            let found = lookup_bounded(
                source,
                &geometry,
                map_root,
                (integrity_oid, superblock.xid),
                superblock.xid,
                &mut cache,
                &mut data,
            )?;
            if let Ok(Some(mapping)) = found
                && mapping.flags & 1 == 0
                && geometry.available(mapping.block)
            {
                geometry.read(source, mapping.block, &mut data)?;
                let kind = u32_at(&data, 40);
                let offset = u32_at(&data, 44) as usize;
                if object(&data, mapping.block)
                    .is_some_and(|obj| obj.object_type & 0xffff == 0x1e && obj.oid == integrity_oid)
                    && let Some(size) = seal_hash_size(kind)
                    && offset >= 56
                    && offset + size <= data.len()
                {
                    seal = Some(SealCheck {
                        kind,
                        root: data[offset..offset + size].to_vec(),
                    });
                }
            }
        }
        Ok(Self {
            geometry,
            xid,
            map_root,
            root_oid,
            hashed_names: metadata.incompatible_features & 9 != 0,
            physical,
            sealed,
            subtype: FSTREE_SUBTYPE,
            map_nodes: HashMap::new(),
            visited: HashSet::new(),
            visited_blocks: HashSet::new(),
            node_reads: 0,
            trees,
            seal,
            verified_nodes: 0,
        })
    }

    /// A traversal of another tree of the same volume: the sealed file-extent
    /// tree or the snapshot metadata tree. Physical trees bypass the object map.
    pub(crate) fn sibling(&self, root: u64, subtype: u32, physical: bool) -> Self {
        Self {
            geometry: self.geometry,
            xid: if subtype == FSTREE_SUBTYPE {
                self.xid
            } else {
                self.trees.superblock.xid.max(self.xid)
            },
            map_root: self.map_root,
            root_oid: root,
            hashed_names: false,
            physical,
            sealed: self.sealed && subtype == FEXT_TREE_SUBTYPE,
            subtype,
            map_nodes: HashMap::new(),
            visited: HashSet::new(),
            visited_blocks: HashSet::new(),
            node_reads: 0,
            trees: self.trees,
            seal: None,
            verified_nodes: 0,
        }
    }

    /// Resolve a virtual object of this volume through its object map.
    pub(crate) fn resolve_virtual(
        &mut self,
        source: &mut (impl Read + Seek),
        oid: u64,
    ) -> std::result::Result<Option<u64>, CatalogError> {
        let mut data = vec![0; self.geometry.block_size as usize];
        let mapping = lookup(
            source,
            &self.geometry,
            self.map_root,
            (oid, self.trees.superblock.xid.max(self.xid)),
            &mut self.map_nodes,
            &mut data,
        )??;
        Ok(mapping
            .filter(|mapping| mapping.flags & 1 == 0 && mapping.size == self.geometry.block_size)
            .map(|mapping| mapping.block))
    }

    pub(crate) fn visit(
        &mut self,
        source: &mut (impl Read + Seek),
        inode: u64,
        visit: &mut impl FnMut(ApfsObject, u64, &[u8], &[u8]) -> std::result::Result<bool, TreeError>,
    ) -> std::result::Result<bool, CatalogError> {
        self.visit_range(source, inode, inode, visit)
    }

    /// Visit leaf records whose key object identifiers lie in `low..=high`.
    pub(crate) fn visit_range(
        &mut self,
        source: &mut (impl Read + Seek),
        low: u64,
        high: u64,
        visit: &mut impl FnMut(ApfsObject, u64, &[u8], &[u8]) -> std::result::Result<bool, TreeError>,
    ) -> std::result::Result<bool, CatalogError> {
        self.visited.clear();
        self.visited_blocks.clear();
        self.visit_node(source, (low, high), self.root_oid, None, visit)
    }

    /// Account one node read at `block`: each block once per walk, and every
    /// walk of the catalog within [`MAX_CATALOG_NODE_READS`].
    fn claim_block(&mut self, block: u64) -> std::result::Result<(), CatalogError> {
        if self.node_reads >= MAX_CATALOG_NODE_READS {
            return Err((
                ApfsStatus::Partial,
                "APFS catalog node read budget exceeded",
            )
                .into());
        }
        self.node_reads += 1;
        if !self.visited_blocks.insert(block) {
            return Err((
                ApfsStatus::Failed,
                "two APFS catalog nodes of one walk resolve to the same block",
            )
                .into());
        }
        Ok(())
    }

    fn visit_node(
        &mut self,
        source: &mut (impl Read + Seek),
        (low, high): (u64, u64),
        oid: u64,
        parent: Option<CatalogBranch<'_>>,
        visit: &mut impl FnMut(ApfsObject, u64, &[u8], &[u8]) -> std::result::Result<bool, TreeError>,
    ) -> std::result::Result<bool, CatalogError> {
        if self.visited.len() >= MAX_CATALOG_NODES {
            return Err((ApfsStatus::Partial, "APFS catalog node limit exceeded").into());
        }
        if oid == 0 || !self.visited.insert(oid) {
            return Err((
                ApfsStatus::Failed,
                "invalid or repeated APFS catalog node OID",
            )
                .into());
        }
        let mut data = vec![0; self.geometry.block_size as usize];
        // Hashed sealed-volume trees address their children physically below a virtual root.
        let physical = parent.map_or(self.physical, |parent| parent.physical);
        if physical {
            if !self.geometry.available(oid) {
                return Err((
                    ApfsStatus::Failed,
                    "APFS catalog node exceeds container bounds",
                )
                    .into());
            }
            self.claim_block(oid)?;
            self.geometry.read(source, oid, &mut data)?;
            let mapping = Mapping {
                flags: 0,
                size: self.geometry.block_size,
                block: oid,
                xid: 0,
            };
            let rules = NodeRules {
                subtype: self.subtype,
                sealed: self.sealed,
                physical: true,
                max_xid: self.xid.max(self.trees.superblock.xid),
            };
            self.check_hash(&data, parent)?;
            let (object, level, records, fixed) = catalog_node(&data, oid, mapping, parent, rules)?;
            let hashed = u16_at(&data, 32) & BTNODE_HASHED != 0;
            return self.visit_records(
                source,
                (low, high),
                (object, level, fixed, hashed),
                &records,
                parent,
                visit,
            );
        }
        let mapping = lookup_bounded(
            source,
            &self.geometry,
            self.map_root,
            (oid, self.xid),
            self.trees.superblock.xid.max(self.xid),
            &mut self.map_nodes,
            &mut data,
        )??
        .filter(|mapping| mapping.flags & 1 == 0)
        .ok_or((
            ApfsStatus::Failed,
            "catalog node lacks a live volume object map entry",
        ))?;
        // Sealed volumes store hash-protected nodes without object headers (OMAP_VAL_NOHEADER).
        let allowed = if self.sealed { 8 } else { 0 };
        if mapping.flags & !allowed != 0 || mapping.size != self.geometry.block_size {
            return Err((
                ApfsStatus::Unsupported,
                "encoded, headerless, or multiblock APFS catalog node",
            )
                .into());
        }
        if mapping.block == 0 || !self.geometry.available(mapping.block) {
            return Err((
                ApfsStatus::Failed,
                "APFS catalog node exceeds container bounds",
            )
                .into());
        }
        self.claim_block(mapping.block)?;
        self.geometry.read(source, mapping.block, &mut data)?;
        let rules = NodeRules {
            subtype: self.subtype,
            sealed: self.sealed,
            physical: false,
            max_xid: self.xid,
        };
        self.check_hash(&data, parent)?;
        let (object, level, records, fixed) = catalog_node(&data, oid, mapping, parent, rules)?;
        let hashed = u16_at(&data, 32) & BTNODE_HASHED != 0;
        self.visit_records(
            source,
            (low, high),
            (object, level, fixed, hashed),
            &records,
            parent,
            visit,
        )
    }

    fn check_hash(
        &mut self,
        data: &[u8],
        parent: Option<CatalogBranch<'_>>,
    ) -> std::result::Result<(), TreeError> {
        let Some(seal) = &self.seal else {
            return Ok(());
        };
        let expected = match parent {
            Some(parent) => match parent.hash {
                Some(hash) => hash,
                None => return Ok(()),
            },
            None if self.subtype == FSTREE_SUBTYPE => &seal.root[..],
            None => return Ok(()),
        };
        // `btn_index_node_val_t` reserves BTREE_NODE_HASH_SIZE_MAX (64) bytes; a
        // shorter digest fills the front and the rest must be zero.
        let matches = seal_digest(seal.kind, data).is_some_and(|digest| {
            expected.len() >= digest.len()
                && expected[..digest.len()] == digest[..]
                && expected[digest.len()..].iter().all(|byte| *byte == 0)
        });
        if !matches {
            return Err((
                ApfsStatus::Failed,
                "sealed volume B-tree node does not match its recorded hash",
            ));
        }
        self.verified_nodes += 1;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_records(
        &mut self,
        source: &mut (impl Read + Seek),
        (low, high): (u64, u64),
        (object, level, fixed, hashed): (ApfsObject, u16, Option<(usize, usize)>, bool),
        records: &[CatalogRecord<'_>],
        parent: Option<CatalogBranch<'_>>,
        visit: &mut impl FnMut(ApfsObject, u64, &[u8], &[u8]) -> std::result::Result<bool, TreeError>,
    ) -> std::result::Result<bool, CatalogError> {
        for (index, record) in records.iter().enumerate() {
            let (id, kind) = catalog_key(record.key);
            if level == 0 {
                if (low..=high).contains(&id) && visit(object, kind, record.key, record.value)? {
                    return Ok(true);
                }
                continue;
            }
            let upper = records
                .get(index + 1)
                .map(|next| catalog_key(next.key))
                .or(parent.and_then(|parent| parent.upper));
            // The previous child may still contain records with the inode at a split.
            if id <= high
                && upper.is_none_or(|(id, _)| low <= id)
                && self.visit_node(
                    source,
                    (low, high),
                    // Hashed index entries of a virtual sealed tree hold child OIDs
                    // relative to the tree's root OID, followed by the child's hash.
                    if self.sealed && hashed && !self.physical {
                        self.root_oid.wrapping_add(u64_at(record.value, 0))
                    } else {
                        u64_at(record.value, 0)
                    },
                    Some(CatalogBranch {
                        level: level - 1,
                        lower_key: record.key,
                        upper,
                        fixed,
                        physical: self.physical,
                        hash: (self.sealed && hashed).then(|| &record.value[8..]),
                    }),
                    visit,
                )?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Clone, Copy)]
struct CatalogBranch<'a> {
    level: u16,
    lower_key: &'a [u8],
    upper: Option<(u64, u64)>,
    fixed: Option<(usize, usize)>,
    /// The child is addressed by physical block rather than through the object map.
    physical: bool,
    /// The child's hash recorded by a hashed (sealed) index node.
    hash: Option<&'a [u8]>,
}

struct CatalogRecord<'a> {
    key: &'a [u8],
    value: &'a [u8],
}

fn catalog_key(key: &[u8]) -> (u64, u64) {
    let raw = u64_at(key, 0);
    (raw & CATALOG_OID_MASK, raw >> 60)
}

/// Node header, level, records, and the tree's fixed key and value sizes, if any.
type NodeContents<'a> = (
    ApfsObject,
    u16,
    Vec<CatalogRecord<'a>>,
    Option<(usize, usize)>,
);

#[derive(Clone, Copy)]
struct NodeRules {
    subtype: u32,
    /// Hashed nodes, hash-bearing index values, and headerless nodes are permitted.
    sealed: bool,
    /// Physical nodes carry `OBJ_PHYSICAL` and any transaction up to `max_xid`.
    physical: bool,
    max_xid: u64,
}

fn catalog_node<'a>(
    data: &'a [u8],
    oid: u64,
    mapping: Mapping,
    parent: Option<CatalogBranch<'_>>,
    rules: NodeRules,
) -> std::result::Result<NodeContents<'a>, TreeError> {
    let invalid = (ApfsStatus::Failed, "invalid APFS catalog B-tree node");
    let is_root = parent.is_none();
    let flags = u16_at(data, 32);
    // Headerless nodes of a sealed tree are protected by their parent's hash instead
    // of a Fletcher-64 checksum. That hash is recorded, not verified, by this reader.
    let headerless = rules.sealed && flags & BTNODE_NOHEADER != 0;
    let obj = if headerless {
        ApfsObject {
            block: mapping.block,
            byte_offset: mapping.block * data.len() as u64,
            oid,
            xid: 0,
            object_type: 0,
            fletcher64: 0,
        }
    } else {
        let obj = object(data, mapping.block).ok_or(invalid)?;
        let storage = if rules.physical { OBJ_PHYSICAL } else { 0 };
        let expected_type = (if is_root { 2 } else { 3 }) | storage;
        let xid_ok = if rules.physical {
            obj.xid <= rules.max_xid
        } else {
            obj.xid == mapping.xid
        };
        if obj.oid != oid
            || !xid_ok
            || obj.object_type != expected_type
            || u32_at(data, 28) != rules.subtype
        {
            return Err(invalid);
        }
        obj
    };
    let level = u16_at(data, 34);
    if level >= MAX_TREE_DEPTH {
        return Err((
            ApfsStatus::Partial,
            "APFS catalog tree depth limit exceeded",
        ));
    }
    if parent.is_some_and(|parent| level != parent.level)
        || (flags & 1 != 0) != is_root
        || (flags & 2 != 0) != (level == 0)
    {
        return Err(invalid);
    }
    let extended = rules.sealed || rules.physical;
    let allowed_flags = if rules.sealed {
        3 | 4 | BTNODE_HASHED | BTNODE_NOHEADER
    } else if extended {
        3 | 4
    } else {
        3
    };
    if flags & !allowed_flags != 0 {
        return Err((
            ApfsStatus::Unsupported,
            "unsupported APFS catalog B-tree node flags",
        ));
    }
    let count = u32_at(data, 36) as usize;
    let table = 56 + usize::from(u16_at(data, 40));
    let key_base = table + usize::from(u16_at(data, 42));
    let value_base = if is_root { data.len() - 40 } else { data.len() };
    let fixed_node = flags & 4 != 0;
    let toc_size = if fixed_node { 4 } else { 8 };
    if key_base > value_base || count > (key_base - table) / toc_size || count == 0 {
        return Err(invalid);
    }
    let fixed = if is_root {
        let tree_flags = u32_at(data, value_base);
        let allowed_tree_flags = if extended { 0x1ff } else { 0x43 };
        let sizes = (
            u32_at(data, value_base + 8) as usize,
            u32_at(data, value_base + 12) as usize,
        );
        if tree_flags & !allowed_tree_flags != 0
            || u32_at(data, value_base + 4) as usize != data.len()
            || (!extended && sizes != (0, 0))
        {
            return Err((
                ApfsStatus::Unsupported,
                "unsupported APFS catalog tree geometry or storage flags",
            ));
        }
        (sizes != (0, 0)).then_some(sizes)
    } else {
        parent.and_then(|parent| parent.fixed)
    };
    if fixed_node != fixed.is_some() {
        return Err(invalid);
    }
    // Hashed index values are `btn_index_node_val_t`: a child OID followed by a hash.
    let index_value_ok = |len: usize| len == 8 || (rules.sealed && matches!(len, 40 | 56 | 72));
    let mut records = Vec::with_capacity(count);
    let mut ranges = Vec::with_capacity(count * 2);
    let mut last_key = None;
    let mut key_end = key_base;
    let mut value_start = value_base;
    for i in 0..count {
        let item = table + i * toc_size;
        let key = key_base + usize::from(u16_at(data, item));
        let (key_len, value_distance, value_len) = match fixed {
            Some((key_size, value_size)) => (
                key_size,
                usize::from(u16_at(data, item + 2)),
                if level == 0 {
                    value_size
                } else if rules.sealed && flags & BTNODE_HASHED != 0 {
                    72
                } else {
                    8
                },
            ),
            None => (
                usize::from(u16_at(data, item + 2)),
                usize::from(u16_at(data, item + 4)),
                usize::from(u16_at(data, item + 6)),
            ),
        };
        let value = value_base.checked_sub(value_distance).ok_or(invalid)?;
        if key_len < 8
            || value_len == 0
            || (level != 0 && !index_value_ok(value_len))
            || key + key_len > value
            || value + value_len > value_base
        {
            return Err(invalid);
        }
        let record = CatalogRecord {
            key: &data[key..key + key_len],
            value: &data[value..value + value_len],
        };
        let parsed = catalog_key(record.key);
        if last_key.is_some_and(|previous| previous > parsed)
            || parent.is_some_and(|parent| {
                (i == 0 && parent.lower_key != record.key)
                    || parent.upper.is_some_and(|upper| parsed > upper)
            })
        {
            return Err(invalid);
        }
        last_key = Some(parsed);
        key_end = key_end.max(key + key_len);
        value_start = value_start.min(value);
        ranges.push((key, key + key_len));
        ranges.push((value, value + value_len));
        records.push(record);
    }
    ranges.sort_unstable();
    if key_end > value_start || ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(invalid);
    }
    Ok((obj, level, records, fixed))
}

pub(crate) fn directory_entry(
    object: ApfsObject,
    key: &[u8],
    value: &[u8],
    hashed: bool,
) -> std::result::Result<ApfsDirectoryEntry, TreeError> {
    let invalid = (ApfsStatus::Failed, "invalid APFS directory record");
    let name_offset = if hashed { 12 } else { 10 };
    if key.len() < name_offset || value.len() < 18 {
        return Err(invalid);
    }
    let name_len = if hashed {
        (u32_at(key, 8) & 0x3ff) as usize
    } else {
        usize::from(u16_at(key, 8))
    };
    if key.len() != name_offset + name_len || !(2..=1023).contains(&name_len) {
        return Err(invalid);
    }
    let name = key[name_offset..].strip_suffix(&[0]).ok_or(invalid)?;
    if name.contains(&0) || name.contains(&b'/') {
        return Err(invalid);
    }
    let name = std::str::from_utf8(name).map_err(|_| invalid)?;
    let inode = u64_at(value, 0);
    if inode == 0 || inode > CATALOG_OID_MASK {
        return Err(invalid);
    }
    let flags = u16_at(value, 16);
    Ok(ApfsDirectoryEntry {
        name: name.into(),
        inode,
        file_type: flags & 0xf,
        flags,
        date_added_unix_ns: u64_at(value, 8),
        object,
    })
}

pub(crate) fn lookup(
    source: &mut (impl Read + Seek),
    geometry: &Geometry,
    root: u64,
    target: (u64, u64),
    cache: &mut HashMap<u64, TreeNode>,
    buffer: &mut [u8],
) -> Result<std::result::Result<Option<Mapping>, TreeError>> {
    lookup_bounded(source, geometry, root, target, target.1, cache, buffer)
}

/// Look up the newest mapping of `target.0` at or before `target.1`. Object-map
/// nodes may be as new as `node_xid`: a snapshot lookup searches an older
/// transaction through the current object map.
pub(crate) fn lookup_bounded(
    source: &mut (impl Read + Seek),
    geometry: &Geometry,
    root: u64,
    target: (u64, u64),
    node_xid: u64,
    cache: &mut HashMap<u64, TreeNode>,
    buffer: &mut [u8],
) -> Result<std::result::Result<Option<Mapping>, TreeError>> {
    let mut block = root;
    let mut previous_level = None;
    for _ in 0..MAX_TREE_DEPTH {
        if block == 0 || !geometry.available(block) {
            return Ok(Err((
                ApfsStatus::Failed,
                "object map tree references an out-of-range block",
            )));
        }
        let limit_hit = cache.len() >= MAX_TREE_NODES;
        let node = match cache.entry(block) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if limit_hit {
                    return Ok(Err((ApfsStatus::Partial, "object map node limit exceeded")));
                }
                geometry.read(source, block, buffer)?;
                match tree_node(buffer, block, root, node_xid) {
                    Ok(node) => entry.insert(node),
                    Err(err) => return Ok(Err(err)),
                }
            }
        };
        if previous_level.is_some_and(|prev: u16| prev.checked_sub(1) != Some(node.level)) {
            return Ok(Err((
                ApfsStatus::Failed,
                "invalid object map tree level or cycle",
            )));
        }
        let index = node.entries.partition_point(|(key, _)| *key <= target);
        let Some(index) = index.checked_sub(1) else {
            return Ok(Ok(None));
        };
        let (key, mapping) = node.entries[index];
        if node.level == 0 {
            return Ok(Ok((key.0 == target.0).then_some(mapping)));
        }
        previous_level = Some(node.level);
        block = mapping.block;
    }
    Ok(Err((
        ApfsStatus::Partial,
        "object map depth limit exceeded",
    )))
}

fn tree_node(
    data: &[u8],
    block: u64,
    root: u64,
    xid: u64,
) -> std::result::Result<TreeNode, TreeError> {
    const NODE_HEADER: usize = 56;
    const FOOTER: usize = 40;
    let is_root = block == root;
    let expected_type = if is_root { BTREE_TYPE } else { BTREE_NODE_TYPE };
    let invalid = (ApfsStatus::Failed, "invalid object map B-tree node");
    let obj = object(data, block).ok_or(invalid)?;
    if obj.oid != block
        || obj.xid > xid
        || obj.object_type != expected_type
        || u32_at(data, 28) != 11
    {
        return Err(invalid);
    }
    let flags = u16_at(data, 32);
    let level = u16_at(data, 34);
    let leaf = level == 0;
    if (flags & 1 != 0) != is_root || (flags & 2 != 0) != leaf {
        return Err(invalid);
    }
    if flags & !7 != 0 {
        return Err((
            ApfsStatus::Unsupported,
            "unsupported object map B-tree node flags",
        ));
    }
    let count = u32_at(data, 36) as usize;
    let fixed = flags & 4 != 0;
    let table_start = NODE_HEADER + usize::from(u16_at(data, 40));
    let key_base = table_start + usize::from(u16_at(data, 42));
    let value_base = if is_root {
        data.len() - FOOTER
    } else {
        data.len()
    };
    let toc_entry_size = if fixed { 4 } else { 8 };
    if key_base > value_base
        || count > (key_base - table_start) / toc_entry_size
        || (!leaf && count == 0)
    {
        return Err(invalid);
    }
    if is_root {
        let node_size = u32_at(data, value_base + 4) as usize;
        let key_size = u32_at(data, value_base + 8);
        let val_size = u32_at(data, value_base + 12);
        if node_size != data.len() || (fixed && (key_size != 16 || val_size != 16)) {
            return Err((
                ApfsStatus::Unsupported,
                "unsupported object map B-tree root geometry",
            ));
        }
    }

    let value_size = if leaf { 16 } else { 8 };
    let mut entries = Vec::with_capacity(count);
    let mut last_key = None;
    let mut key_end = key_base;
    let mut ranges = Vec::with_capacity(count * 2);
    let mut value_start = value_base;
    for i in 0..count {
        let item = table_start + i * toc_entry_size;
        let key = key_base + usize::from(u16_at(data, item));
        let value_distance = usize::from(u16_at(data, item + if fixed { 2 } else { 4 }));
        let value = value_base.checked_sub(value_distance).ok_or(invalid)?;
        if (!fixed
            && (u16_at(data, item + 2) != 16 || usize::from(u16_at(data, item + 6)) != value_size))
            || key + 16 > value
            || value + value_size > value_base
        {
            return Err(invalid);
        }
        key_end = key_end.max(key + 16);
        ranges.push((key, key + 16));
        ranges.push((value, value + value_size));
        value_start = value_start.min(value);
        let key = (u64_at(data, key), u64_at(data, key + 8));
        if key.1 == 0 || last_key.is_some_and(|previous| previous >= key) {
            return Err(invalid);
        }
        last_key = Some(key);
        let mapping = if leaf {
            Mapping {
                flags: u32_at(data, value),
                size: u32_at(data, value + 4),
                block: u64_at(data, value + 8),
                xid: key.1,
            }
        } else {
            Mapping {
                flags: 0,
                size: 0,
                block: u64_at(data, value),
                xid: 0,
            }
        };
        entries.push((key, mapping));
    }
    ranges.sort_unstable();
    if key_end > value_start || ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(invalid);
    }
    Ok(TreeNode { level, entries })
}

pub(crate) fn object(data: &[u8], block: u64) -> Option<ApfsObject> {
    let xid = u64_at(data, 16);
    let checksum = u64_at(data, 0);
    if xid == 0 || checksum == 0 || checksum == u64::MAX || checksum != fletcher64(data) {
        return None;
    }
    Some(ApfsObject {
        block,
        byte_offset: block * data.len() as u64,
        oid: u64_at(data, 8),
        xid,
        object_type: u32_at(data, 24),
        fletcher64: checksum,
    })
}

pub(crate) fn fletcher64(data: &[u8]) -> u64 {
    const MODULUS: u64 = u32::MAX as u64;
    let mut sum = 0;
    let mut sum_of_sums = 0;
    // APFS stores the two words that zero both Fletcher sums when appended to the payload.
    for word in data[8..].chunks_exact(4) {
        sum += u64::from(u32_at(word, 0));
        sum_of_sums += sum;
    }
    let low = MODULUS - (sum + sum_of_sums) % MODULUS;
    let high = MODULUS - (sum + low) % MODULUS;
    (high << 32) | low
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

pub(crate) fn uuid(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            value.push('-');
        }
        use std::fmt::Write;
        let _ = write!(value, "{byte:02x}");
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const BLOCK_SIZE: usize = 4096;

    fn sealed_catalog() -> Catalog {
        let object = ApfsObject {
            block: 1,
            byte_offset: 4096,
            oid: 1,
            xid: 1,
            object_type: 0,
            fletcher64: 0,
        };
        Catalog {
            geometry: Geometry {
                block_size: 4096,
                block_count: 1,
                length: 4096,
            },
            xid: 1,
            map_root: 0,
            root_oid: 0,
            hashed_names: false,
            physical: false,
            sealed: true,
            subtype: FSTREE_SUBTYPE,
            map_nodes: HashMap::new(),
            visited: HashSet::new(),
            visited_blocks: HashSet::new(),
            node_reads: 0,
            trees: VolumeTrees {
                superblock: object,
                fext_root: None,
                snap_meta_root: None,
            },
            seal: Some(SealCheck {
                kind: 1,
                root: vec![0; 32],
            }),
            verified_nodes: 0,
        }
    }

    #[test]
    fn sealed_child_hash_accepts_a_zero_padded_index_value() {
        // Review regression: `btn_index_node_val_t` is an OID followed by
        // BTREE_NODE_HASH_SIZE_MAX (64) hash bytes, so a spec-sized 72-byte
        // index value carries a SHA-256 digest in its first 32 hash bytes.
        // The node parser accepts 72-byte values; the hash check must too.
        use sha2::Digest;
        let node = vec![0x5au8; 4096];
        let digest = sha2::Sha256::digest(&node).to_vec();
        let check = |hash: &[u8]| {
            sealed_catalog().check_hash(
                &node,
                Some(CatalogBranch {
                    level: 0,
                    lower_key: &[],
                    upper: None,
                    fixed: None,
                    physical: false,
                    hash: Some(hash),
                }),
            )
        };
        let padded = [digest.clone(), vec![0; 32]].concat();
        assert!(check(&digest).is_ok());
        assert!(check(&padded).is_ok());
        let mut dirty = padded.clone();
        dirty[40] = 1;
        assert!(check(&dirty).is_err());
        let mut wrong = padded;
        wrong[0] ^= 1;
        assert!(check(&wrong).is_err());
        assert!(check(&digest[..16]).is_err());
    }

    #[test]
    fn selects_wrapped_checkpoint_and_resolves_versioned_volume() {
        let image = fixture();
        let report = inspect(&mut Cursor::new(&image)).unwrap();
        assert_eq!(report.status, ApfsStatus::Complete);
        assert_eq!(report.verified_checkpoint_count, 2);
        assert_eq!(report.selected_checkpoint.unwrap().superblock.xid, 5);
        assert_eq!(report.volumes.len(), 1);
        let volume = &report.volumes[0];
        assert_eq!(volume.status, ApfsStatus::Complete);
        assert_eq!(volume.superblock.unwrap().block, 7);
        assert_eq!(volume.metadata.as_ref().unwrap().name, "Synthetic");
        assert_eq!(volume.metadata.as_ref().unwrap().role, 1);
    }

    #[test]
    fn damaged_newest_checkpoint_returns_partial_older_inventory() {
        let mut image = fixture();
        block(&mut image, 4)[128] ^= 1;
        let report = inspect(&mut Cursor::new(&image)).unwrap();
        assert_eq!(report.status, ApfsStatus::Partial);
        assert_eq!(report.verified_checkpoint_count, 1);
        assert_eq!(report.selected_checkpoint.unwrap().superblock.xid, 3);
        assert_eq!(report.volumes[0].superblock.unwrap().block, 8);
    }

    #[test]
    fn marks_truncated_metadata_and_unsupported_descriptor_trees() {
        let mut image = fixture();
        let report = inspect(&mut Cursor::new(&image[..36])).unwrap();
        assert_eq!(report.status, ApfsStatus::Failed);
        assert!(report.block_zero.is_none());

        let report = inspect(&mut Cursor::new(&image[..7 * BLOCK_SIZE])).unwrap();
        assert_eq!(report.status, ApfsStatus::Partial);
        assert_eq!(report.volumes[0].status, ApfsStatus::Failed);

        let zero = block(&mut image, 0);
        put32(zero, 104, TREE_AREA | 4);
        seal(zero);
        let report = inspect(&mut Cursor::new(&image)).unwrap();
        assert_eq!(report.status, ApfsStatus::Unsupported);
        assert!(report.selected_checkpoint.is_none());
    }

    #[test]
    fn does_not_use_prior_volume_mapping_after_deletion() {
        let mut image = fixture();
        let leaf = block(&mut image, 9);
        put32(leaf, BLOCK_SIZE - 32, 1);
        seal(leaf);
        let report = inspect(&mut Cursor::new(&image)).unwrap();
        assert_eq!(report.status, ApfsStatus::Partial);
        assert_eq!(report.volumes[0].status, ApfsStatus::Failed);
        assert!(report.volumes[0].metadata.is_none());
    }

    #[test]
    fn pages_catalog_entries_across_versioned_leaf_nodes() {
        let image = directory_fixture();
        let mut source = Cursor::new(&image);
        let page = list_directory(&mut source, 1026, APFS_ROOT_INODE, 0, 1).unwrap();
        assert_eq!(page.status, ApfsStatus::Complete);
        assert_eq!(page.checkpoint_xid, Some(5));
        assert_eq!(page.entries[0].name, "example.bin");
        assert_eq!(page.entries[0].inode, 1027);
        assert_eq!(page.entries[0].object.block, 13);
        assert_eq!(page.next_offset, Some(1));

        let page = list_directory(&mut source, 1026, APFS_ROOT_INODE, 1, 1).unwrap();
        assert_eq!(page.status, ApfsStatus::Complete);
        assert_eq!(page.entries[0].name, "sample");
        assert_eq!(page.entries[0].file_type, 4);
        assert_eq!(page.next_offset, None);

        let page = list_directory(&mut source, 1026, 1028, 0, 2).unwrap();
        assert_eq!(page.status, ApfsStatus::Complete);
        assert!(page.entries.is_empty());
        let page = list_directory(&mut source, 1026, 1027, 0, 2).unwrap();
        assert_eq!(page.status, ApfsStatus::Failed);
    }

    #[test]
    fn catalog_failures_retain_verified_prefix_without_continuation() {
        let mut image = directory_fixture();
        block(&mut image, 14)[128] ^= 1;
        let report = list_directory(&mut Cursor::new(&image), 1026, APFS_ROOT_INODE, 0, 5).unwrap();
        assert_eq!(report.status, ApfsStatus::Partial);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.next_offset, None);

        let volume = block(&mut image, 7);
        put64(volume, 160, 3);
        seal(volume);
        let report = list_directory(&mut Cursor::new(&image), 1026, APFS_ROOT_INODE, 0, 5).unwrap();
        assert_eq!(report.status, ApfsStatus::Unsupported);
        assert!(report.entries.is_empty());
    }

    #[test]
    fn extracts_only_the_verified_regular_fork_and_obeys_byte_limits() {
        let image = directory_fixture();
        let mut output = Vec::new();
        let mut source = Cursor::new(&image);
        let report = extract_file(&mut source, 1026, 1027, 5, &mut output).unwrap();
        assert_eq!(report.status, ApfsStatus::Partial);
        assert_eq!(report.file_bytes, Some(6));
        assert!(output.is_empty());

        let report = extract_file(&mut source, 1026, 1027, 6, &mut output).unwrap();
        assert_eq!(report.status, ApfsStatus::Complete);
        assert_eq!(report.extent.unwrap().byte_offset, 15 * BLOCK_SIZE as u64);
        assert_eq!(output, b"zword!");
    }

    #[test]
    fn corrupted_or_compressed_forks_write_no_output() {
        let mut image = directory_fixture();
        for (bsd_flags, physical_block, expected) in [
            (0x20, 15, ApfsStatus::Unsupported),
            (0, 16, ApfsStatus::Failed),
        ] {
            let leaf = block(&mut image, 14);
            let inode_distance = usize::from(u16_at(leaf, 68));
            let extent_distance = usize::from(u16_at(leaf, 76));
            put32(leaf, BLOCK_SIZE - inode_distance + 68, bsd_flags);
            put64(leaf, BLOCK_SIZE - extent_distance + 8, physical_block);
            seal(leaf);
            let mut output = Vec::new();
            let report =
                extract_file(&mut Cursor::new(&image), 1026, 1027, 6, &mut output).unwrap();
            assert_eq!(report.status, expected);
            assert!(output.is_empty());
        }
    }

    #[test]
    fn fragmented_fork_copies_in_logical_order_and_pages_provenance() {
        let mut image = directory_fixture();
        let size = BLOCK_SIZE as u64;
        // Include an allocated range after logical EOF and use descending physical addresses.
        set_test_fork(
            &mut image,
            size + 3,
            3 * size,
            &[(0, 17), (size, 16), (2 * size, 15)],
        );
        block(&mut image, 17).fill(0x11);
        block(&mut image, 16).fill(0x22);
        let mut source = Cursor::new(image);
        let mut output = Vec::new();
        let report = extract_file(&mut source, 1026, 1027, size + 3, &mut output).unwrap();
        assert_eq!(report.status, ApfsStatus::Complete);
        assert_eq!(report.extent_count, 3);
        assert_eq!(report.next_extent_offset, None);
        assert!(report.extent.is_none());
        assert_eq!(output, [&vec![0x11; BLOCK_SIZE][..], &[0x22; 3]].concat());

        let first = file_extents(&mut source, 1026, 1027, 0, 2).unwrap();
        assert_eq!(first.status, ApfsStatus::Complete);
        assert_eq!(first.extent_count, 3);
        assert_eq!(first.next_extent_offset, Some(2));
        assert_eq!(first.extents[1].logical_offset, size);
        assert_eq!(first.extents[1].extent.physical_block, 16);
        let second = file_extents(&mut source, 1026, 1027, 2, 2).unwrap();
        assert_eq!(second.status, ApfsStatus::Complete);
        assert_eq!(second.extent_offset, 2);
        assert_eq!(second.next_extent_offset, None);
        assert_eq!(second.extents[0].logical_offset, 2 * size);
        let past = file_extents(&mut source, 1026, 1027, 4, 2).unwrap();
        assert_eq!(past.status, ApfsStatus::Failed);
        assert!(past.extents.is_empty());
    }

    #[test]
    fn invalid_extent_layout_does_not_write_a_valid_prefix() {
        let mut image = directory_fixture();
        let size = BLOCK_SIZE as u64;
        for (allocated, logical_offset, physical_block) in [
            (2 * size, 0, 16),
            (2 * size, 2 * size, 16),
            (2 * size, size + 1, 16),
            (2 * size, u64::MAX - size + 1, 16),
            (2 * size, size, 15),
            (2 * size, size, 18),
            (3 * size, size, 16),
        ] {
            set_test_fork(
                &mut image,
                size + 1,
                allocated,
                &[(0, 15), (logical_offset, physical_block)],
            );
            let mut output = Vec::new();
            let report =
                extract_file(&mut Cursor::new(&image), 1026, 1027, size + 1, &mut output).unwrap();
            assert_eq!(report.status, ApfsStatus::Failed, "{report:?}");
            assert!(output.is_empty());
            assert_eq!(report.next_extent_offset, None);
        }
    }

    fn set_test_fork(image: &mut Vec<u8>, size: u64, allocated: u64, extents: &[(u64, u64)]) {
        image.resize(18 * BLOCK_SIZE, 0);
        for number in [0, 1, 3] {
            let nx = block(image, number);
            put64(nx, 40, 18);
            seal(nx);
        }
        let mut inode = inode_record(0x8000, 0).to_vec();
        put64(&mut inode, 8, 1027);
        inode.extend([1, 0, 40, 0, 8, 0, 40, 0]);
        inode.extend(size.to_le_bytes());
        inode.extend(allocated.to_le_bytes());
        inode.extend([0; 24]);
        let mut extent_records = Vec::new();
        for &(logical, physical) in extents {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&record_key(1027, FILE_EXTENT_RECORD));
            put64(&mut key, 8, logical);
            let mut value = [0; 24];
            put64(&mut value, 0, BLOCK_SIZE as u64);
            put64(&mut value, 8, physical);
            extent_records.push((key, value));
        }
        let leaf_key = drec_key(APFS_ROOT_INODE, "sample");
        let leaf_entry = drec_record(1028, 4);
        let inode_key = record_key(1027, INODE_RECORD);
        let mut records: Vec<(&[u8], &[u8])> = vec![(&leaf_key, &leaf_entry), (&inode_key, &inode)];
        records.extend(
            extent_records
                .iter()
                .map(|(key, value)| (key.as_slice(), value.as_slice())),
        );
        build_catalog_node(block(image, 14), 1030, false, 0, &records);
    }

    fn directory_fixture() -> Vec<u8> {
        let mut image = fixture();
        image.resize(16 * BLOCK_SIZE, 0);
        for number in [0, 1, 3] {
            let nx = block(&mut image, number);
            put64(nx, 40, 16);
            seal(nx);
        }
        let volume = block(&mut image, 7);
        put32(volume, 116, 2);
        put64(volume, 128, 10);
        put64(volume, 136, 1025);
        put64(volume, 264, 1);
        seal(volume);
        let map = block(&mut image, 10);
        header(map, 10, 5, OMAP_TYPE);
        put32(map, 40, BTREE_TYPE);
        put64(map, 48, 11);
        seal(map);
        let map_root = block(&mut image, 11);
        header(map_root, 11, 5, BTREE_TYPE);
        put32(map_root, 28, 11);
        put16(map_root, 32, 7);
        put32(map_root, 36, 4);
        put16(map_root, 42, 16);
        for (index, (oid, xid, physical)) in
            [(1025, 5, 12), (1029, 5, 13), (1030, 5, 14), (1030, 6, 100)]
                .into_iter()
                .enumerate()
        {
            let key = index * 16;
            let distance = key + 16;
            let value = BLOCK_SIZE - 40 - distance;
            put16(map_root, 56 + index * 4, key as u16);
            put16(map_root, 58 + index * 4, distance as u16);
            put64(map_root, 72 + key, oid);
            put64(map_root, 80 + key, xid);
            put32(map_root, value + 4, BLOCK_SIZE as u32);
            put64(map_root, value + 8, physical);
        }
        put32(map_root, BLOCK_SIZE - 36, BLOCK_SIZE as u32);
        put32(map_root, BLOCK_SIZE - 32, 16);
        put32(map_root, BLOCK_SIZE - 28, 16);
        seal(map_root);

        let root_key = record_key(APFS_ROOT_INODE, INODE_RECORD);
        let first_key = drec_key(APFS_ROOT_INODE, "example.bin");
        let second_key = drec_key(APFS_ROOT_INODE, "sample");
        let mut extent_key = [0; 16];
        extent_key[..8].copy_from_slice(&record_key(1027, FILE_EXTENT_RECORD));
        let mut extent_value = [0; 24];
        put64(&mut extent_value, 0, BLOCK_SIZE as u64);
        put64(&mut extent_value, 8, 15);
        let mut regular_inode = inode_record(0x8000, 0).to_vec();
        put64(&mut regular_inode, 8, 1027);
        regular_inode.extend([1, 0, 40, 0, 8, 0, 40, 0]);
        regular_inode.extend(6u64.to_le_bytes());
        regular_inode.extend((BLOCK_SIZE as u64).to_le_bytes());
        regular_inode.extend([0; 24]);
        build_catalog_node(
            block(&mut image, 12),
            1025,
            true,
            1,
            &[
                (&root_key, &1029u64.to_le_bytes()),
                (&second_key, &1030u64.to_le_bytes()),
            ],
        );
        build_catalog_node(
            block(&mut image, 13),
            1029,
            false,
            0,
            &[
                (&root_key, &inode_record(0x4000, 2)),
                (&first_key, &drec_record(1027, 8)),
            ],
        );
        build_catalog_node(
            block(&mut image, 14),
            1030,
            false,
            0,
            &[
                (&second_key, &drec_record(1028, 4)),
                (&record_key(1027, INODE_RECORD), &regular_inode),
                (&extent_key, &extent_value),
                (&record_key(1028, INODE_RECORD), &inode_record(0x4000, 0)),
            ],
        );
        block(&mut image, 15)[..6].copy_from_slice(b"zword!");
        image
    }

    fn record_key(oid: u64, kind: u64) -> [u8; 8] {
        (oid | (kind << 60)).to_le_bytes()
    }

    fn drec_key(parent: u64, name: &str) -> Vec<u8> {
        let mut key = record_key(parent, DIRECTORY_RECORD).to_vec();
        key.extend(((name.len() + 1) as u16).to_le_bytes());
        key.extend(name.as_bytes());
        key.push(0);
        key
    }

    fn drec_record(inode: u64, kind: u16) -> [u8; 18] {
        let mut value = [0; 18];
        put64(&mut value, 0, inode);
        put16(&mut value, 16, kind);
        value
    }

    fn inode_record(mode: u16, children: u32) -> [u8; 92] {
        let mut value = [0; 92];
        put16(&mut value, 80, mode);
        put32(&mut value, 56, children);
        value
    }

    fn build_catalog_node(
        data: &mut [u8],
        oid: u64,
        root: bool,
        level: u16,
        records: &[(&[u8], &[u8])],
    ) {
        header(data, oid, 5, if root { 2 } else { 3 });
        put32(data, 28, 14);
        put16(data, 32, u16::from(root) | (u16::from(level == 0) << 1));
        put16(data, 34, level);
        put32(data, 36, records.len() as u32);
        let key_base = 56 + 8 * records.len();
        put16(data, 42, (key_base - 56) as u16);
        let value_base = if root { BLOCK_SIZE - 40 } else { BLOCK_SIZE };
        let mut key_offset = 0;
        let mut value_offset = 0;
        for (index, (key, value)) in records.iter().enumerate() {
            let item = 56 + index * 8;
            value_offset += value.len();
            put16(data, item, key_offset as u16);
            put16(data, item + 2, key.len() as u16);
            put16(data, item + 4, value_offset as u16);
            put16(data, item + 6, value.len() as u16);
            let key_start = key_base + key_offset;
            data[key_start..key_start + key.len()].copy_from_slice(key);
            let value_start = value_base - value_offset;
            data[value_start..value_start + value.len()].copy_from_slice(value);
            key_offset += key.len();
        }
        if root {
            put32(data, value_base, 0x40);
            put32(data, value_base + 4, BLOCK_SIZE as u32);
        }
        seal(data);
    }

    fn fixture() -> Vec<u8> {
        let mut image = vec![0; 10 * BLOCK_SIZE];
        for (number, xid, desc_index) in [(0, 3, 1), (1, 5, 3), (3, 3, 1)] {
            let nx = block(&mut image, number);
            header(nx, 1, xid, NX_TYPE);
            nx[32..36].copy_from_slice(b"NXSB");
            put32(nx, 36, BLOCK_SIZE as u32);
            put64(nx, 40, 10);
            put64(nx, 64, 2);
            put32(nx, 104, 4);
            put64(nx, 112, 1);
            put32(nx, 136, desc_index);
            put32(nx, 140, 2);
            put64(nx, 160, 5);
            put32(nx, 180, 1);
            put64(nx, 184, 1026);
            seal(nx);
        }
        for (number, xid) in [(2, 3), (4, 5)] {
            let map = block(&mut image, number);
            header(map, number as u64, xid, CHECKPOINT_MAP_TYPE);
            put32(map, 32, 1);
            seal(map);
        }
        let omap = block(&mut image, 5);
        header(omap, 5, 3, OMAP_TYPE);
        put32(omap, 40, BTREE_TYPE);
        put64(omap, 48, 6);
        seal(omap);

        let root = block(&mut image, 6);
        header(root, 6, 3, BTREE_TYPE);
        put32(root, 28, 11);
        put16(root, 32, 5);
        put16(root, 34, 1);
        put32(root, 36, 1);
        put16(root, 42, 4);
        put16(root, 58, 8);
        put64(root, 60, 1026);
        put64(root, 68, 3);
        put64(root, BLOCK_SIZE - 48, 9);
        put32(root, BLOCK_SIZE - 36, BLOCK_SIZE as u32);
        put32(root, BLOCK_SIZE - 32, 16);
        put32(root, BLOCK_SIZE - 28, 16);
        seal(root);

        for (number, xid, name) in [(7, 5, b"Synthetic"), (8, 3, b"OldVolume")] {
            let volume = block(&mut image, number);
            header(volume, 1026, xid, VOLUME_TYPE);
            volume[32..36].copy_from_slice(b"APSB");
            volume[704..713].copy_from_slice(name);
            put16(volume, 964, 1);
            seal(volume);
        }

        let leaf = block(&mut image, 9);
        header(leaf, 9, 3, BTREE_NODE_TYPE);
        put32(leaf, 28, 11);
        put16(leaf, 32, 6);
        put32(leaf, 36, 3);
        put16(leaf, 42, 12);
        for (i, xid, number) in [(0, 3, 8), (1, 5, 7), (2, 6, 99)] {
            let offset = i * 16;
            put16(leaf, 56 + i * 4, offset as u16);
            put16(leaf, 58 + i * 4, (offset + 16) as u16);
            put64(leaf, 68 + offset, 1026);
            put64(leaf, 76 + offset, xid);
            put32(leaf, BLOCK_SIZE - offset - 12, BLOCK_SIZE as u32);
            put64(leaf, BLOCK_SIZE - offset - 8, number);
        }
        seal(leaf);
        image
    }

    fn block(image: &mut [u8], number: usize) -> &mut [u8] {
        &mut image[number * BLOCK_SIZE..(number + 1) * BLOCK_SIZE]
    }

    fn header(data: &mut [u8], oid: u64, xid: u64, object_type: u32) {
        put64(data, 8, oid);
        put64(data, 16, xid);
        put32(data, 24, object_type);
    }

    fn put16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(data: &mut [u8], offset: usize, value: u64) {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn seal(data: &mut [u8]) {
        put64(data, 0, fletcher64(data));
    }
}
