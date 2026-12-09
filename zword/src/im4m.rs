//! Image4 manifest (IM4M) decoding and digest matching.
//!
//! Accepts a bare IM4M, an IMG4 that carries one, or an SHSH plist whose
//! `ApImg4Ticket` holds one. Manifest properties (MANP: ECID, CHIP, BORD,
//! SDOM, CPRO, CSEC, nonce hashes, ...) and per-component properties (DGST,
//! EPRO, ESEC, EKEY, ...) are decoded as observed values. The signature and
//! certificate chain are located but not verified. Component digests can be
//! matched against the IM4P payloads of an IPSW or firmware directory; every
//! component gets an explicit matched or unmatched state.

use std::{collections::HashMap, io::Read};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::{
    build_manifest::{FirmwareTree, im4p_type_offset},
    build_manifest_plist,
    im4m_der::{self, Class, Node, hex, sequence_marker},
    im4m_digest::{DigestKind, digest_stream},
};

const MAX_IM4M_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMPONENTS: usize = 512;
const MAX_PROPERTIES: usize = 256;
const MAX_VALUE_BYTES: usize = 128;
const MAX_TREE_MEMBERS: usize = 20_000;
const MAX_HASHED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Members opened and hashed while matching one manifest. A component that
/// matches no member of its own type is tried against every other member
/// re-tagged, so the reads are components x members at worst (512 x
/// 20,000); the byte budget does not bound that when members are empty. An
/// IPSW has a few hundred IM4P members and under a hundred components, so
/// 65,536 covers every pairing of a real package several times over.
/// Components reached after the budget is spent are reported unmatched
/// with the candidates they were checked against, and a note says why.
pub const MAX_MEMBER_READS: usize = 65_536;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PropertyValue {
    Integer {
        value: u64,
    },
    Boolean {
        value: bool,
    },
    Bytes {
        hex: String,
        length: usize,
        truncated: bool,
    },
    String {
        value: String,
    },
    Other {
        tag: String,
        length: usize,
    },
}

#[derive(Debug, Serialize)]
pub struct Property {
    pub name: String,
    pub meaning: Option<&'static str>,
    pub value: PropertyValue,
}

#[derive(Debug, Serialize)]
pub struct ManifestComponent {
    pub fourcc: String,
    pub properties: Vec<Property>,
    pub digest: Option<String>,
    pub digest_kind: Option<DigestKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_match: Option<PayloadMatch>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PayloadMatch {
    Matched {
        path: String,
        payload_type: String,
        /// True when the digest matched only after the IM4P type was
        /// replaced with this component's fourcc (restore variants).
        retagged: bool,
    },
    Unmatched {
        candidates_checked: usize,
    },
    NoDigest,
}

#[derive(Debug, Serialize)]
pub struct Im4mReport {
    pub status: &'static str,
    /// `im4m`, `img4`, or `shsh_plist`.
    pub container: &'static str,
    pub version: Option<u64>,
    pub manifest_properties: Vec<Property>,
    pub components: Vec<ManifestComponent>,
    pub components_truncated: bool,
    pub signature_length: Option<usize>,
    pub certificate_chain_length: Option<usize>,
    pub signature_verified: bool,
    pub notes: Vec<String>,
}

fn meaning(name: &str) -> Option<&'static str> {
    Some(match name {
        "ECID" => "exclusive chip ID (device unique)",
        "CHIP" => "application processor chip ID",
        "BORD" => "board ID",
        "SDOM" => "security domain",
        "CPRO" => "certificate production status",
        "CSEC" => "certificate security mode",
        "CEPO" => "certificate epoch",
        "BNCH" => "AP boot nonce hash",
        "snon" => "SEP nonce hash",
        "srvn" => "security revision nonce",
        "DGST" => "payload digest",
        "EPRO" => "effective production status",
        "ESEC" => "effective security mode",
        "EKEY" => "payload has an encryption key",
        "love" => "longest valid OS version",
        "apmv" => "AP minimum version",
        "tagt" => "target",
        "tatp" => "target type",
        "uidm" => "UID mode",
        "pave" => "payload version",
        _ => return None,
    })
}

fn property_value(node: &Node<'_>) -> PropertyValue {
    if let Some(value) = node.unsigned() {
        return PropertyValue::Integer { value };
    }
    if let Some(value) = node.boolean() {
        return PropertyValue::Boolean { value };
    }
    if let Some(bytes) = node.octets() {
        return PropertyValue::Bytes {
            hex: hex(&bytes[..bytes.len().min(MAX_VALUE_BYTES)]),
            length: bytes.len(),
            truncated: bytes.len() > MAX_VALUE_BYTES,
        };
    }
    if let Some(text) = node.ia5() {
        return PropertyValue::String {
            value: text.chars().take(MAX_VALUE_BYTES).collect(),
        };
    }
    PropertyValue::Other {
        tag: format!("{:?}/{}", node.class, node.number),
        length: node.value.len(),
    }
}

/// `[PRIVATE fourcc] { SEQUENCE { IA5 fourcc, payload } }` -> (fourcc, payload).
fn tagged_entry<'a>(node: &Node<'a>) -> Result<(String, Node<'a>)> {
    ensure!(
        node.class == Class::Private,
        "expected a private-class Image4 tag"
    );
    let fourcc = node
        .fourcc()
        .context("Image4 tag is not a four-character code")?;
    let sequence = node.children().next().context("empty Image4 tag")??;
    ensure!(
        sequence.is_sequence(),
        "Image4 tag {fourcc} does not wrap a SEQUENCE"
    );
    let mut fields = sequence.children();
    let name = fields.next().context("missing name")??;
    ensure!(
        name.ia5() == Some(fourcc.as_str()),
        "Image4 tag {fourcc} names itself {:?}",
        name.ia5()
    );
    let value = fields.next().context("missing value")??;
    Ok((fourcc, value))
}

fn properties(set: &Node<'_>) -> Result<Vec<Property>> {
    ensure!(set.is_set(), "Image4 property list is not a SET");
    let mut result = Vec::new();
    for child in set.children() {
        ensure!(result.len() < MAX_PROPERTIES, "too many Image4 properties");
        let (name, value) = tagged_entry(&child?)?;
        result.push(Property {
            meaning: meaning(&name),
            value: property_value(&value),
            name,
        });
    }
    Ok(result)
}

/// Locate the IM4M DER bytes in a manifest, IMG4 or SHSH plist.
fn locate(bytes: &[u8]) -> Result<(Vec<u8>, &'static str)> {
    ensure!(
        bytes.len() <= MAX_IM4M_BYTES,
        "manifest input exceeds {MAX_IM4M_BYTES} bytes"
    );
    if bytes.starts_with(b"<?xml") || bytes.starts_with(b"<plist") {
        let plist = build_manifest_plist::parse(bytes)?;
        let ticket = plist
            .get("ApImg4Ticket")
            .and_then(|value| value.as_data())
            .context("SHSH plist has no ApImg4Ticket data")?;
        return Ok((ticket.to_vec(), "shsh_plist"));
    }
    let root = im4m_der::read_at(bytes, 0)?;
    match sequence_marker(&root) {
        Some("IM4M") => Ok((root_bytes(bytes, &root).to_vec(), "im4m")),
        Some("IMG4") => {
            for child in root.children() {
                let child = child?;
                if child.is(Class::Context, 0) {
                    let inner = child
                        .children()
                        .next()
                        .context("empty IMG4 manifest field")??;
                    ensure!(
                        sequence_marker(&inner) == Some("IM4M"),
                        "IMG4 [0] is not an IM4M"
                    );
                    return Ok((root_bytes(bytes, &inner).to_vec(), "img4"));
                }
            }
            bail!("IMG4 carries no IM4M manifest")
        }
        other => bail!("input is not an IM4M, IMG4 or SHSH plist (marker {other:?})"),
    }
}

fn root_bytes<'a>(bytes: &'a [u8], node: &Node<'_>) -> &'a [u8] {
    &bytes[node.offset..node.end()]
}

pub fn decode(bytes: &[u8]) -> Result<Im4mReport> {
    let (manifest, container) = locate(bytes)?;
    let root = im4m_der::read_at(&manifest, 0)?;
    ensure!(sequence_marker(&root) == Some("IM4M"), "not an IM4M");
    let mut fields = root.children().skip(1);
    let version = fields.next().context("IM4M version missing")??.unsigned();
    let body = fields.next().context("IM4M body missing")??;
    ensure!(body.is_set(), "IM4M body is not a SET");
    let signature = fields.next().transpose()?;
    let certificates = fields.next().transpose()?;
    let manb = body.children().next().context("IM4M body is empty")??;
    let (name, manb_set) = tagged_entry(&manb)?;
    ensure!(
        name == "MANB",
        "IM4M body starts with {name}, expected MANB"
    );
    ensure!(manb_set.is_set(), "MANB value is not a SET");
    let mut manifest_properties = Vec::new();
    let mut components = Vec::new();
    let mut truncated = false;
    for entry in manb_set.children() {
        let (fourcc, value) = tagged_entry(&entry?)?;
        let properties = properties(&value)?;
        if fourcc == "MANP" {
            manifest_properties = properties;
            continue;
        }
        if components.len() == MAX_COMPONENTS {
            truncated = true;
            break;
        }
        let digest = properties
            .iter()
            .find_map(|property| match &property.value {
                PropertyValue::Bytes { hex, length, .. } if property.name == "DGST" => {
                    Some((hex.clone(), *length))
                }
                _ => None,
            });
        components.push(ManifestComponent {
            fourcc,
            properties,
            digest_kind: digest
                .as_ref()
                .and_then(|(_, length)| DigestKind::for_length(*length)),
            digest: digest.map(|(hex, _)| hex),
            payload_match: None,
        });
    }
    Ok(Im4mReport {
        status: if truncated { "partial" } else { "complete" },
        container,
        version,
        manifest_properties,
        components,
        components_truncated: truncated,
        signature_length: signature.and_then(|node| node.octets()).map(<[u8]>::len),
        certificate_chain_length: certificates.map(|node| node.end() - node.offset),
        signature_verified: false,
        notes: vec![
            "The manifest signature and certificate chain are located but not verified.".to_owned(),
        ],
    })
}

/// Match each component digest against the IM4P payloads of a package.
pub fn match_payloads(report: &mut Im4mReport, tree: &FirmwareTree) -> Result<()> {
    match_payloads_bounded(report, tree, MAX_MEMBER_READS)
}

/// [`match_payloads`] with the member read budget given.
pub fn match_payloads_bounded(
    report: &mut Im4mReport,
    tree: &FirmwareTree,
    max_member_reads: usize,
) -> Result<()> {
    // The package is opened once for every member read below.
    let mut reader = tree.reader()?;
    let mut member_reads = 0usize;
    let mut reads_spent = false;
    // Index candidate IM4P members by their payload type.
    let mut members: Vec<(String, String, u64)> = Vec::new();
    for path in tree_members(tree)? {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".dmg") || lower.ends_with(".plist") {
            continue;
        }
        let header = reader.with_member(&path, |reader, size| {
            let mut prefix = [0_u8; 32];
            let mut filled = 0;
            while filled < 32 {
                let read = reader.read(&mut prefix[filled..])?;
                if read == 0 {
                    break;
                }
                filled += read;
            }
            Ok(im4p_type_offset(&prefix[..filled]).and_then(|offset| {
                prefix
                    .get(offset..offset + 4)
                    .map(|kind| (String::from_utf8_lossy(kind).into_owned(), size))
            }))
        })?;
        if let Some(Some((kind, size))) = header {
            members.push((path, kind, size));
        }
    }
    let mut cache: HashMap<(String, Option<[u8; 4]>, DigestKind), Vec<u8>> = HashMap::new();
    let mut hashed = 0_u64;
    for component in &mut report.components {
        let (Some(digest), Some(kind)) = (&component.digest, component.digest_kind) else {
            component.payload_match = Some(PayloadMatch::NoDigest);
            continue;
        };
        let fourcc: [u8; 4] = match component.fourcc.as_bytes().try_into() {
            Ok(fourcc) => fourcc,
            Err(_) => {
                component.payload_match = Some(PayloadMatch::Unmatched {
                    candidates_checked: 0,
                });
                continue;
            }
        };
        let mut checked = 0;
        let mut found = None;
        // Same-type members first, then any member re-tagged to this type.
        let ordered = members
            .iter()
            .filter(|(_, own, _)| own.as_bytes() == fourcc)
            .map(|member| (member, None))
            .chain(
                members
                    .iter()
                    .filter(|(_, own, _)| own.as_bytes() != fourcc)
                    .map(|member| (member, Some(fourcc))),
            );
        for ((path, own, size), retag) in ordered {
            if hashed.saturating_add(*size) > MAX_HASHED_BYTES {
                break;
            }
            let key = (path.clone(), retag, kind);
            let computed = match cache.get(&key) {
                Some(value) => value.clone(),
                None => {
                    if member_reads >= max_member_reads {
                        reads_spent = true;
                        break;
                    }
                    member_reads += 1;
                    hashed += size;
                    let value = reader
                        .with_member(path, |reader, size| {
                            let mut prefix = [0_u8; 32];
                            let mut filled = 0;
                            while filled < 32 {
                                let read = reader.read(&mut prefix[filled..])?;
                                if read == 0 {
                                    break;
                                }
                                filled += read;
                            }
                            let patch = retag.and_then(|fourcc| {
                                im4p_type_offset(&prefix[..filled])
                                    .map(|offset| (offset as u64, fourcc))
                            });
                            let mut chained = prefix[..filled].chain(reader);
                            Ok(digest_stream(&[kind], &mut chained, size, patch)?.remove(0))
                        })?
                        .unwrap_or_default();
                    cache.insert(key, value.clone());
                    value
                }
            };
            checked += 1;
            if hex(&computed) == *digest {
                found = Some(PayloadMatch::Matched {
                    path: path.clone(),
                    payload_type: own.clone(),
                    retagged: retag.is_some(),
                });
                break;
            }
        }
        component.payload_match = Some(found.unwrap_or(PayloadMatch::Unmatched {
            candidates_checked: checked,
        }));
    }
    if reads_spent {
        report.status = "partial";
        report.notes.push(format!(
            "Payload matching stopped after {max_member_reads} member reads: components \
             reported unmatched after that were not compared with every member."
        ));
    }
    Ok(())
}

fn tree_members(tree: &FirmwareTree) -> Result<Vec<String>> {
    let mut names = Vec::new();
    match tree {
        FirmwareTree::Zip(path) => {
            let archive = zip::ZipArchive::new(std::fs::File::open(path)?)?;
            for name in archive.file_names() {
                if names.len() == MAX_TREE_MEMBERS {
                    break;
                }
                let name = name?;
                if !name.ends_with('/') {
                    names.push(name.into_owned());
                }
            }
        }
        FirmwareTree::Directory(root) => {
            let mut pending = vec![root.clone()];
            while let Some(directory) = pending.pop() {
                for entry in std::fs::read_dir(&directory)? {
                    if names.len() == MAX_TREE_MEMBERS {
                        return Ok(names);
                    }
                    let entry = entry?;
                    let kind = entry.file_type()?;
                    if kind.is_dir() {
                        pending.push(entry.path());
                    } else if kind.is_file()
                        && let Ok(relative) = entry.path().strip_prefix(root)
                    {
                        names.push(relative.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::img4_crypt::tests::der;

    /// DER identifier for a constructed private-class fourcc tag.
    fn private(fourcc: &[u8; 4], value: &[u8]) -> Vec<u8> {
        let number = u32::from_be_bytes(*fourcc);
        let mut groups = Vec::new();
        let mut rest = number;
        loop {
            groups.push((rest & 0x7f) as u8);
            rest >>= 7;
            if rest == 0 {
                break;
            }
        }
        groups.reverse();
        let count = groups.len();
        let mut encoded = vec![0xff];
        for (index, group) in groups.into_iter().enumerate() {
            encoded.push(group | if index + 1 < count { 0x80 } else { 0 });
        }
        let body = der(0x30, value);
        let tail = der(0x00, &body);
        encoded.extend_from_slice(&tail[1..]);
        encoded
    }

    fn entry(fourcc: &[u8; 4], value: Vec<u8>) -> Vec<u8> {
        let mut sequence = der(0x16, fourcc);
        sequence.extend(value);
        private(fourcc, &sequence)
    }

    pub(crate) fn manifest(component_digest: &[u8]) -> Vec<u8> {
        let mut manp = entry(b"ECID", der(0x02, &[0x00, 0x12, 0x34, 0x56, 0x78, 0x9a]));
        manp.extend(entry(b"CHIP", der(0x02, &[0x70, 0x00])));
        manp.extend(entry(b"BORD", der(0x02, &[0x34])));
        manp.extend(entry(b"CPRO", der(0x01, &[0xff])));
        manp.extend(entry(b"BNCH", der(0x04, &[0xaa; 20])));
        let mut component = entry(b"DGST", der(0x04, component_digest));
        component.extend(entry(b"EPRO", der(0x01, &[0xff])));
        let mut body = entry(b"MANP", der(0x31, &manp));
        body.extend(entry(b"sepi", der(0x31, &component)));
        body.extend(entry(
            b"rsep",
            der(0x31, &entry(b"DGST", der(0x04, &[0; 20]))),
        ));
        let manb = entry(b"MANB", der(0x31, &body));
        let mut im4m = der(0x16, b"IM4M");
        im4m.extend(der(0x02, &[0]));
        im4m.extend(der(0x31, &manb));
        im4m.extend(der(0x04, &[0x5a; 64]));
        im4m.extend(der(0x30, &der(0x30, &[0; 10])));
        der(0x30, &im4m)
    }

    #[test]
    fn decodes_manifest_properties_and_matches_component_digests() -> Result<()> {
        let root = std::env::temp_dir().join(format!("zword-im4m-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        crate::build_manifest::tests::write_tree(&root)?;
        let sep = std::fs::read(root.join("Firmware/sep.im4p"))?;
        let digest = crate::build_manifest::tests::sha1(&sep);
        let bytes = manifest(&digest);
        let mut report = decode(&bytes)?;
        assert_eq!(report.container, "im4m");
        assert_eq!(report.version, Some(0));
        let names: Vec<_> = report
            .manifest_properties
            .iter()
            .map(|property| property.name.as_str())
            .collect();
        assert_eq!(names, ["ECID", "CHIP", "BORD", "CPRO", "BNCH"]);
        assert!(matches!(
            report.manifest_properties[0].value,
            PropertyValue::Integer {
                value: 0x12_3456_789a
            }
        ));
        assert!(matches!(
            report.manifest_properties[3].value,
            PropertyValue::Boolean { value: true }
        ));
        assert_eq!(report.components[0].fourcc, "sepi");
        assert_eq!(report.components[0].digest_kind, Some(DigestKind::Sha1));
        assert_eq!(report.signature_length, Some(64));
        match_payloads(&mut report, &FirmwareTree::open(&root)?)?;
        let matched = serde_json::to_value(&report.components[0].payload_match)?;
        assert_eq!(matched["state"], "matched");
        assert_eq!(matched["path"], "Firmware/sep.im4p");
        assert_eq!(matched["retagged"], false);
        let unmatched = serde_json::to_value(&report.components[1].payload_match)?;
        assert_eq!(unmatched["state"], "unmatched");

        // The same manifest inside an IMG4 [0] field.
        let mut img4 = der(0x16, b"IMG4");
        img4.extend(der(0x30, b"\x16\x04IM4P"));
        img4.extend(der(0xa0, &bytes));
        assert_eq!(decode(&der(0x30, &img4))?.container, "img4");
        assert!(decode(b"\x30\x06\x16\x04IM4P").is_err());
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    // ---- security review 2026-12-02 ----

    /// Security review M3: a component that matches nothing is compared
    /// with every member, each read reopening the package (for a ZIP,
    /// reparsing its central directory): 512 components x 20,000 members.
    /// The package is opened once, and member reads have a budget; when it
    /// is spent the report is partial and says so.
    #[test]
    fn payload_matching_stops_at_the_member_read_budget() -> Result<()> {
        let root = std::env::temp_dir().join(format!("zword-im4m-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        crate::build_manifest::tests::write_tree(&root)?;
        let tree = FirmwareTree::open(&root)?;
        // Neither component's digest matches a member: sepi is compared
        // with sep.im4p and with iBSS re-tagged, rsep with both re-tagged.
        let bytes = manifest(&[0x11; 20]);
        let mut whole = decode(&bytes)?;
        match_payloads(&mut whole, &tree)?;
        assert_eq!(whole.status, "complete");
        let checked =
            |report: &Im4mReport, index: usize| match report.components[index].payload_match {
                Some(PayloadMatch::Unmatched { candidates_checked }) => candidates_checked,
                _ => panic!("component {index} is not unmatched"),
            };
        assert_eq!((checked(&whole, 0), checked(&whole, 1)), (2, 2));

        let mut cut = decode(&bytes)?;
        match_payloads_bounded(&mut cut, &tree, 3)?;
        assert_eq!((checked(&cut, 0), checked(&cut, 1)), (2, 1));
        assert_eq!(cut.status, "partial");
        assert!(
            cut.notes
                .iter()
                .any(|note| note.contains("stopped after 3 member reads")),
            "{:?}",
            cut.notes
        );
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// One opened reader serves many members, present and absent.
    #[test]
    fn a_tree_reader_reads_many_members_from_one_open() -> Result<()> {
        let root = std::env::temp_dir().join(format!("zword-im4m-reader-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        crate::build_manifest::tests::write_tree(&root)?;
        let mut reader = FirmwareTree::open(&root)?.reader()?;
        for _ in 0..3 {
            let size = reader.with_member("Firmware/sep.im4p", |_, size| Ok(size))?;
            assert_eq!(size, Some(18));
            assert_eq!(
                reader.with_member("Firmware/absent", |_, size| Ok(size))?,
                None
            );
        }
        assert!(reader.with_member("../escape", |_, size| Ok(size)).is_err());
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
