//! BuildManifest.plist / Restore.plist identity mapping for IPSWs and
//! unpacked firmware trees: which iBoot, SEP, kernelcache, DeviceTree and
//! other components a device or board uses, with the manifest digests
//! optionally checked against the payloads in the same package.
//!
//! Everything reported comes from the manifests (observed). Digest checks
//! hash the referenced member and compare; a match after re-tagging the
//! IM4P type (restore variants such as `rsep` or `rkrn` reuse the payload of
//! `sepi` or `krnl`) is reported separately as `matched_retagged`.

use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::{
    build_manifest_plist::{self, Value},
    im4m_der::hex,
    im4m_digest::{DigestKind, digest_stream},
};

pub const MAX_PAGE: usize = 200;
const MAX_COMPONENTS_PER_IDENTITY: usize = 256;
/// Members larger than this are not hashed unless the caller raises it.
pub const DEFAULT_MAX_DIGEST_BYTES: u64 = 256 * 1024 * 1024;

/// A [`FirmwareTree`] opened for reading members.
pub enum TreeReader {
    Zip(Box<zip::ZipArchive<File>>),
    Directory(PathBuf),
}

impl TreeReader {
    /// Run `read` over a member's bytes, or `Ok(None)` when it is absent.
    pub fn with_member<T>(
        &mut self,
        member: &str,
        read: impl FnOnce(&mut dyn Read, u64) -> Result<T>,
    ) -> Result<Option<T>> {
        ensure!(
            Path::new(member)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
            "member path {member:?} must be relative without .. components"
        );
        match self {
            Self::Directory(root) => {
                let path = root.join(member);
                let Ok(mut file) = File::open(&path) else {
                    return Ok(None);
                };
                let size = file.metadata()?.len();
                read(&mut file, size).map(Some)
            }
            Self::Zip(archive) => {
                let Ok(mut entry) = archive.by_name(member) else {
                    return Ok(None);
                };
                let size = entry.size();
                read(&mut entry, size).map(Some)
            }
        }
    }
}

/// An IPSW (ZIP) or an unpacked firmware directory.
pub enum FirmwareTree {
    Zip(PathBuf),
    Directory(PathBuf),
}

impl FirmwareTree {
    pub fn open(path: &Path) -> Result<Self> {
        if path.is_dir() {
            return Ok(Self::Directory(path.to_path_buf()));
        }
        let mut magic = [0; 4];
        File::open(path)
            .with_context(|| format!("opening {}", path.display()))?
            .read_exact(&mut magic)?;
        ensure!(
            &magic == b"PK\x03\x04" || &magic == b"PK\x05\x06",
            "{} is neither a directory nor an IPSW (ZIP) package",
            path.display()
        );
        Ok(Self::Zip(path.to_path_buf()))
    }

    /// Run `read` over a member's bytes, or `Ok(None)` when it is absent.
    /// Opens the package for this one member; a caller that reads many
    /// members uses [`Self::reader`].
    pub fn with_member<T>(
        &self,
        member: &str,
        read: impl FnOnce(&mut dyn Read, u64) -> Result<T>,
    ) -> Result<Option<T>> {
        self.reader()?.with_member(member, read)
    }

    /// The package opened once, for reading many members: a ZIP's central
    /// directory is parsed here and not again for each member (parsing it
    /// per lookup made a walk over all members quadratic in their count).
    pub fn reader(&self) -> Result<TreeReader> {
        Ok(match self {
            Self::Directory(root) => TreeReader::Directory(root.clone()),
            Self::Zip(path) => TreeReader::Zip(Box::new(
                zip::ZipArchive::new(File::open(path)?)
                    .context("reading the IPSW ZIP directory")?,
            )),
        })
    }

    pub fn read_small(&self, member: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        self.with_member(member, |reader, size| {
            ensure!(size <= limit, "{member} exceeds {limit} bytes");
            let mut bytes = Vec::with_capacity(size as usize);
            reader.take(limit + 1).read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= limit,
                "{member} exceeds {limit} bytes"
            );
            Ok(bytes)
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentRef {
    pub name: String,
    pub path: Option<String>,
    pub digest: Option<String>,
    pub digest_kind: Option<DigestKind>,
    pub trusted: Option<bool>,
    /// The Image4 type a restore variant re-tags the payload with.
    pub fourcc: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Verification {
    Matched,
    MatchedRetagged { fourcc: &'static str },
    Unmatched { computed: String },
    MemberMissing,
    NotChecked { reason: String },
}

#[derive(Debug, Serialize)]
pub struct Identity {
    pub index: usize,
    pub ap_chip_id: Option<u64>,
    pub ap_board_id: Option<u64>,
    pub ap_security_domain: Option<u64>,
    pub board_config: Option<String>,
    pub variant: Option<String>,
    pub restore_behavior: Option<String>,
    pub build_number: Option<String>,
    pub ap_product_type: Option<String>,
    pub components: Vec<ComponentRef>,
    pub components_truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct DeviceMapEntry {
    pub board_config: Option<String>,
    pub board_id: Option<u64>,
    pub chip_id: Option<u64>,
    pub platform: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct IdentityFilter {
    pub product_type: Option<String>,
    pub board: Option<String>,
    pub chip_id: Option<u64>,
    pub board_id: Option<u64>,
    pub variant: Option<String>,
    pub component: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ComponentsReport {
    pub status: &'static str,
    pub source: String,
    pub product_version: Option<String>,
    pub product_build_version: Option<String>,
    pub supported_product_types: Vec<String>,
    pub device_map: Vec<DeviceMapEntry>,
    /// How a product-type filter was applied, when one was given.
    pub product_type_basis: Option<&'static str>,
    pub total_identities: usize,
    pub matching_identities: usize,
    pub offset: usize,
    pub returned: usize,
    pub next_offset: Option<usize>,
    pub identities: Vec<Identity>,
    pub digests_checked: bool,
    pub warnings: Vec<String>,
}

/// Image4 type of each well-known manifest component.
pub fn component_fourcc(name: &str) -> Option<&'static str> {
    Some(match name {
        "AppleLogo" => "logo",
        "DeviceTree" => "dtre",
        "KernelCache" => "krnl",
        "LLB" => "illb",
        "RecoveryMode" => "recm",
        "RestoreDeviceTree" => "rdtr",
        "RestoreKernelCache" => "rkrn",
        "RestoreLogo" => "rlgo",
        "RestoreRamDisk" => "rdsk",
        "RestoreSEP" => "rsep",
        "SEP" => "sepi",
        "iBEC" => "ibec",
        "iBSS" => "ibss",
        "iBoot" => "ibot",
        "RestoreTrustCache" => "rtsc",
        "StaticTrustCache" => "trst",
        "BatteryCharging0" => "chg0",
        "BatteryCharging1" => "chg1",
        "BatteryFull" => "batF",
        "BatteryLow0" => "bat0",
        "BatteryLow1" => "bat1",
        "iBootData" => "ibdt",
        "ftap" => "ftap",
        "ftsp" => "ftsp",
        "rfta" => "rfta",
        "rfts" => "rfts",
        _ => return None,
    })
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn identity(index: usize, value: &Value) -> Identity {
    let info = value.get("Info");
    let text = |key: &str| {
        info.and_then(|info| info.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let mut components = Vec::new();
    let mut truncated = false;
    if let Some(manifest) = value.get("Manifest").and_then(Value::as_dict) {
        for (name, entry) in manifest {
            if components.len() == MAX_COMPONENTS_PER_IDENTITY {
                truncated = true;
                break;
            }
            let digest = entry.get("Digest").and_then(Value::as_data);
            components.push(ComponentRef {
                name: name.clone(),
                path: entry
                    .get("Info")
                    .and_then(|info| info.get("Path"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                digest: digest.map(hex),
                digest_kind: digest.and_then(|digest| DigestKind::for_length(digest.len())),
                trusted: entry.get("Trusted").and_then(Value::as_bool),
                fourcc: component_fourcc(name),
                verification: None,
            });
        }
    }
    Identity {
        index,
        ap_chip_id: value.get("ApChipID").and_then(Value::as_u64),
        ap_board_id: value.get("ApBoardID").and_then(Value::as_u64),
        ap_security_domain: value.get("ApSecurityDomain").and_then(Value::as_u64),
        board_config: text("DeviceClass"),
        variant: text("Variant"),
        restore_behavior: text("RestoreBehavior"),
        build_number: text("BuildNumber"),
        ap_product_type: value
            .get("ApProductType")
            .and_then(Value::as_str)
            .map(str::to_owned),
        components,
        components_truncated: truncated,
    }
}

fn board_matches(board: &str, wanted: &str) -> bool {
    let normalize = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.strip_suffix("ap").map(str::to_owned).unwrap_or(lower)
    };
    normalize(board) == normalize(wanted)
}

/// List identities and their component paths from a package's manifests.
pub fn components(
    tree: &FirmwareTree,
    filter: &IdentityFilter,
    verify_digests: bool,
    max_digest_bytes: u64,
    offset: usize,
    limit: usize,
) -> Result<ComponentsReport> {
    ensure!(limit <= MAX_PAGE, "identity page limit exceeds {MAX_PAGE}");
    let manifest_bytes = tree
        .read_small(
            "BuildManifest.plist",
            build_manifest_plist::MAX_PLIST_BYTES as u64,
        )?
        .context("the package has no BuildManifest.plist")?;
    let manifest = build_manifest_plist::parse(&manifest_bytes)?;
    let mut warnings = Vec::new();
    let device_map = match tree.read_small("Restore.plist", 4 * 1024 * 1024) {
        Ok(Some(bytes)) => match build_manifest_plist::parse(&bytes) {
            Ok(restore) => restore
                .get("DeviceMap")
                .and_then(Value::as_array)
                .unwrap_or_default()
                .iter()
                .map(|entry| DeviceMapEntry {
                    board_config: entry
                        .get("BoardConfig")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    board_id: entry.get("BDID").and_then(Value::as_u64),
                    chip_id: entry.get("CPID").and_then(Value::as_u64),
                    platform: entry
                        .get("Platform")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                })
                .collect(),
            Err(error) => {
                warnings.push(format!("Restore.plist could not be parsed: {error:#}"));
                Vec::new()
            }
        },
        Ok(None) => Vec::new(),
        Err(error) => {
            warnings.push(format!("Restore.plist could not be read: {error:#}"));
            Vec::new()
        }
    };
    let supported = strings(manifest.get("SupportedProductTypes"));
    let identities_value = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .context("BuildManifest.plist has no BuildIdentities array")?;
    let mut product_type_basis = None;
    let mut matching: Vec<Identity> = Vec::new();
    for (index, value) in identities_value.iter().enumerate() {
        let mut identity = identity(index, value);
        if let Some(product) = &filter.product_type {
            let matches = match &identity.ap_product_type {
                Some(own) => {
                    product_type_basis = Some("identity_ap_product_type");
                    own.eq_ignore_ascii_case(product)
                }
                None if supported.len() == 1 => {
                    product_type_basis.get_or_insert("single_supported_product_type");
                    supported[0].eq_ignore_ascii_case(product)
                }
                None => {
                    product_type_basis.get_or_insert("unresolved_multi_device_manifest");
                    false
                }
            };
            if !matches {
                continue;
            }
        }
        if let Some(board) = &filter.board
            && !identity
                .board_config
                .as_deref()
                .is_some_and(|own| board_matches(own, board))
        {
            continue;
        }
        if filter.chip_id.is_some() && identity.ap_chip_id != filter.chip_id {
            continue;
        }
        if filter.board_id.is_some() && identity.ap_board_id != filter.board_id {
            continue;
        }
        if let Some(variant) = &filter.variant
            && !identity.variant.as_deref().is_some_and(|own| {
                own.to_ascii_lowercase()
                    .contains(&variant.to_ascii_lowercase())
            })
        {
            continue;
        }
        if let Some(component) = &filter.component {
            identity
                .components
                .retain(|item| item.name.eq_ignore_ascii_case(component));
        }
        matching.push(identity);
    }
    if product_type_basis == Some("unresolved_multi_device_manifest") {
        warnings.push(
            "This manifest covers several product types and its identities do not name one; \
             filter by board (for example j42dap) or chip/board ID instead."
                .to_owned(),
        );
    }
    let matching_count = matching.len();
    let mut identities: Vec<Identity> = matching.into_iter().skip(offset).take(limit).collect();
    if verify_digests {
        let mut cache = HashMap::new();
        for identity in &mut identities {
            for component in &mut identity.components {
                component.verification =
                    Some(verify(tree, component, max_digest_bytes, &mut cache));
            }
        }
    }
    let end = offset.saturating_add(identities.len());
    Ok(ComponentsReport {
        status: if warnings.is_empty() {
            "complete"
        } else {
            "partial"
        },
        source: match tree {
            FirmwareTree::Zip(path) | FirmwareTree::Directory(path) => path.display().to_string(),
        },
        product_version: manifest
            .get("ProductVersion")
            .and_then(Value::as_str)
            .map(str::to_owned),
        product_build_version: manifest
            .get("ProductBuildVersion")
            .and_then(Value::as_str)
            .map(str::to_owned),
        supported_product_types: supported,
        device_map,
        product_type_basis,
        total_identities: identities_value.len(),
        matching_identities: matching_count,
        offset,
        returned: identities.len(),
        next_offset: (end < matching_count).then_some(end),
        identities,
        digests_checked: verify_digests,
        warnings,
    })
}

type DigestCache = HashMap<(String, Option<[u8; 4]>, DigestKind), Result<Option<Vec<u8>>, String>>;

/// Offset of the IM4P type string in an IM4P file, from its first bytes.
pub(crate) fn im4p_type_offset(prefix: &[u8]) -> Option<usize> {
    if prefix.first() != Some(&0x30) {
        return None;
    }
    let lead = *prefix.get(1)?;
    let header = if lead < 0x80 {
        2
    } else {
        2 + usize::from(lead & 0x7f)
    };
    let marker = prefix.get(header..header + 6)?;
    if marker != b"\x16\x04IM4P" {
        return None;
    }
    (prefix.get(header + 6..header + 8)? == b"\x16\x04").then_some(header + 8)
}

fn digest_member(
    tree: &FirmwareTree,
    path: &str,
    kind: DigestKind,
    retag: Option<[u8; 4]>,
    limit: u64,
    cache: &mut DigestCache,
) -> Result<Option<Vec<u8>>, String> {
    cache
        .entry((path.to_owned(), retag, kind))
        .or_insert_with(|| {
            let result = tree.with_member(path, |reader, size| {
                ensure!(
                    size <= limit,
                    "member is {size} bytes, above the {limit}-byte digest limit"
                );
                let mut prefix = [0_u8; 32];
                let mut filled = 0;
                while filled < prefix.len() {
                    let read = reader.read(&mut prefix[filled..])?;
                    if read == 0 {
                        break;
                    }
                    filled += read;
                }
                let patch = match retag {
                    Some(fourcc) => match im4p_type_offset(&prefix[..filled]) {
                        Some(offset) => Some((offset as u64, fourcc)),
                        None => bail!("member is not an IM4P, so it cannot be re-tagged"),
                    },
                    None => None,
                };
                let mut chained = prefix[..filled].chain(reader);
                Ok(digest_stream(&[kind], &mut chained, limit, patch)?.remove(0))
            });
            result.map_err(|error| format!("{error:#}"))
        })
        .clone()
}

fn verify(
    tree: &FirmwareTree,
    component: &ComponentRef,
    limit: u64,
    cache: &mut DigestCache,
) -> Verification {
    let (Some(path), Some(digest)) = (&component.path, &component.digest) else {
        return Verification::NotChecked {
            reason: "the manifest records no path or no digest for this component".to_owned(),
        };
    };
    let Some(kind) = component.digest_kind else {
        return Verification::NotChecked {
            reason: format!("unrecognized digest length {}", digest.len() / 2),
        };
    };
    match digest_member(tree, path, kind, None, limit, cache) {
        Ok(None) => return Verification::MemberMissing,
        Err(error) => return Verification::NotChecked { reason: error },
        Ok(Some(computed)) if hex(&computed) == *digest => return Verification::Matched,
        Ok(Some(computed)) => {
            if let Some(fourcc) = component.fourcc
                && let Ok(Some(retagged)) = digest_member(
                    tree,
                    path,
                    kind,
                    Some(fourcc.as_bytes().try_into().unwrap()),
                    limit,
                    cache,
                )
                && hex(&retagged) == *digest
            {
                return Verification::MatchedRetagged { fourcc };
            }
            Verification::Unmatched {
                computed: hex(&computed),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::im4m_digest::Sha1;

    pub(crate) fn sha1(bytes: &[u8]) -> Vec<u8> {
        let mut hasher = Sha1::default();
        hasher.update(bytes);
        hasher.finish().to_vec()
    }

    fn data(bytes: &[u8]) -> String {
        use base64::{Engine, engine::general_purpose::STANDARD};
        format!("<data>{}</data>", STANDARD.encode(bytes))
    }

    pub(crate) fn write_tree(root: &Path) -> Result<()> {
        std::fs::create_dir_all(root.join("Firmware/dfu"))?;
        let sep = b"\x30\x10\x16\x04IM4P\x16\x04sepi\x16\x00\x04\x00".to_vec();
        let ibss = b"\x30\x10\x16\x04IM4P\x16\x04ibss\x16\x00\x04\x00".to_vec();
        std::fs::write(root.join("Firmware/sep.im4p"), &sep)?;
        std::fs::write(root.join("Firmware/dfu/iBSS.im4p"), &ibss)?;
        let mut retagged = sep.clone();
        retagged[10..14].copy_from_slice(b"rsep");
        let component = |name: &str, path: &str, digest: &[u8]| {
            format!(
                "<key>{name}</key><dict><key>Digest</key>{}<key>Info</key><dict><key>Path</key><string>{path}</string></dict><key>Trusted</key><true/></dict>",
                data(digest)
            )
        };
        let manifest = format!(
            r#"<?xml version="1.0"?><plist version="1.0"><dict>
<key>ProductVersion</key><string>9.0</string>
<key>ProductBuildVersion</key><string>13T396</string>
<key>SupportedProductTypes</key><array><string>AppleTV5,3</string></array>
<key>BuildIdentities</key><array>
<dict><key>ApChipID</key><string>0x7000</string><key>ApBoardID</key><string>0x34</string>
<key>Info</key><dict><key>DeviceClass</key><string>j42dap</string><key>Variant</key><string>Customer Erase Install (IPSW)</string></dict>
<key>Manifest</key><dict>{}{}{}{}</dict></dict>
<dict><key>ApChipID</key><string>0x8000</string><key>ApBoardID</key><string>0x2</string>
<key>Info</key><dict><key>DeviceClass</key><string>n71ap</string></dict><key>Manifest</key><dict/></dict>
</array></dict></plist>"#,
            component("SEP", "Firmware/sep.im4p", &sha1(&sep)),
            component("RestoreSEP", "Firmware/sep.im4p", &sha1(&retagged)),
            component("iBSS", "Firmware/dfu/iBSS.im4p", &[0; 20]),
            component("LLB", "Firmware/missing.im4p", &[0; 20]),
        );
        std::fs::write(root.join("BuildManifest.plist"), manifest)?;
        std::fs::write(
            root.join("Restore.plist"),
            "<plist><dict><key>DeviceMap</key><array><dict><key>BDID</key><integer>52</integer><key>BoardConfig</key><string>j42dap</string><key>CPID</key><integer>28672</integer><key>Platform</key><string>t7000</string></dict></array></dict></plist>",
        )?;
        Ok(())
    }

    #[test]
    fn maps_identities_and_checks_digests_in_a_firmware_directory() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "zword-build-manifest-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        write_tree(&root)?;
        let tree = FirmwareTree::open(&root)?;
        let filter = IdentityFilter {
            product_type: Some("appletv5,3".into()),
            board: Some("J42D".into()),
            ..Default::default()
        };
        let report = components(&tree, &filter, true, 1 << 20, 0, 10)?;
        assert_eq!(report.total_identities, 2);
        assert_eq!(report.matching_identities, 1);
        assert_eq!(
            report.product_type_basis,
            Some("single_supported_product_type")
        );
        assert_eq!(report.device_map[0].board_id, Some(52));
        let identity = &report.identities[0];
        assert_eq!(identity.ap_chip_id, Some(0x7000));
        let states: Vec<_> = identity
            .components
            .iter()
            .map(|item| {
                serde_json::to_value(item.verification.as_ref().unwrap()).unwrap()["state"].clone()
            })
            .collect();
        assert_eq!(
            states,
            ["matched", "matched_retagged", "unmatched", "member_missing"]
        );
        let only_sep = IdentityFilter {
            component: Some("sep".into()),
            ..Default::default()
        };
        let report = components(&tree, &only_sep, false, 1 << 20, 0, 1)?;
        assert_eq!(report.identities[0].components.len(), 1);
        assert_eq!(report.next_offset, Some(1));
        assert!(tree.with_member("../escape", |_, _| Ok(())).is_err());
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
