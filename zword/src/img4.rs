//! Bounded metadata inspection for DER-encoded Apple Image4 wrappers.

use std::{
    fs::File,
    io::{Cursor, ErrorKind, Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

const MAX_COMPONENTS: usize = 64;
const MAX_DESCRIPTION_BYTES: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Img4Kind {
    Img4,
    Im4p,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Img4ComponentKind {
    Im4p,
    Im4m,
    Im4r,
    Keybag,
    CompressionMetadata,
    PayloadProperties,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Img4Component {
    pub kind: Img4ComponentKind,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Img4CompressionSignature {
    Complzss,
    Lzfse,
}

#[derive(Debug, Serialize)]
pub struct Img4Payload {
    pub component_type: String,
    pub description: Option<String>,
    pub offset: u64,
    pub length: u64,
    pub keybag_present: bool,
    pub compression_signature: Option<Img4CompressionSignature>,
    pub declared_compression_version: Option<u64>,
    pub declared_uncompressed_length: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Img4Info {
    pub kind: Img4Kind,
    pub offset: u64,
    pub length: u64,
    pub trailing_bytes: u64,
    pub payload: Img4Payload,
    pub components: Vec<Img4Component>,
    pub components_truncated: bool,
    pub metadata_partial: bool,
}

#[derive(Clone, Copy)]
struct Tlv {
    tag: u8,
    offset: u64,
    data: u64,
    end: u64,
}

impl Tlv {
    fn length(self) -> u64 {
        self.end - self.data
    }
}

/// Identify the outer DER magic within a bounded source range.
pub fn probe<R: Read + Seek>(source: &mut R, offset: u64, length: u64) -> Result<Option<Img4Kind>> {
    offset
        .checked_add(length)
        .context("Image4 source range overflows")?;
    let mut prefix = [0; 16];
    let size = length.min(prefix.len() as u64) as usize;
    source.seek(SeekFrom::Start(offset))?;
    if let Err(error) = source.read_exact(&mut prefix[..size]) {
        if error.kind() == ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(error.into());
    }
    let mut cursor = Cursor::new(&prefix[..size]);
    let Ok(root) = read_tlv(&mut cursor, 0, length) else {
        return Ok(None);
    };
    Ok(wrapper_kind(&mut cursor, root).ok().flatten())
}

/// Read Image4 metadata at a source byte offset. Payload inspection reads at most eight bytes.
pub fn inspect(path: &Path, offset: u64, limit: usize) -> Result<Img4Info> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file
        .metadata()?
        .len()
        .checked_sub(offset)
        .context("Image4 offset exceeds source length")?;
    inspect_range(&mut file, offset, length, limit)
}

/// Inspect an Image4 wrapper within an explicit source range.
pub fn inspect_range<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    length: u64,
    limit: usize,
) -> Result<Img4Info> {
    ensure!(
        limit <= MAX_COMPONENTS,
        "Image4 component limit exceeds {MAX_COMPONENTS}"
    );
    let end = offset
        .checked_add(length)
        .context("Image4 source range overflows")?;
    let root = read_tlv(source, offset, end)?;
    let kind = wrapper_kind(source, root)?.context("expected IMG4 or IM4P DER marker")?;
    let mut components = Components {
        records: Vec::with_capacity(limit),
        limit,
        truncated: false,
        partial: root.end != end,
        scanned: 0,
    };
    let payload_node = if kind == Img4Kind::Img4 {
        let magic = read_tlv(source, root.data, root.end)?;
        let inner = read_tlv(source, magic.end, root.end)?;
        ensure!(
            wrapper_kind(source, inner)? == Some(Img4Kind::Im4p),
            "IMG4 is missing its IM4P payload wrapper"
        );
        components.push(Img4ComponentKind::Im4p, inner);
        inner
    } else {
        root
    };
    let payload = read_payload(source, payload_node, &mut components)?;
    if kind == Img4Kind::Img4 {
        let mut offset = payload_node.end;
        while offset < root.end && components.can_scan() {
            let node = read_tlv(source, offset, root.end)?;
            let kind = match node.tag {
                0xa0 => wrapped_marker(source, node, b"IM4M")?.then_some(Img4ComponentKind::Im4m),
                0xa1 => wrapped_marker(source, node, b"IM4R")?.then_some(Img4ComponentKind::Im4r),
                _ => None,
            };
            components.push(kind.unwrap_or(Img4ComponentKind::Unknown), node);
            offset = node.end;
        }
    }
    Ok(Img4Info {
        kind,
        offset,
        length: root.end - offset,
        trailing_bytes: end - root.end,
        payload,
        components: components.records,
        components_truncated: components.truncated,
        metadata_partial: components.partial,
    })
}

struct Components {
    records: Vec<Img4Component>,
    limit: usize,
    truncated: bool,
    partial: bool,
    scanned: usize,
}

impl Components {
    fn can_scan(&mut self) -> bool {
        if self.scanned < MAX_COMPONENTS {
            return true;
        }
        self.partial = true;
        self.truncated = true;
        false
    }

    fn push(&mut self, kind: Img4ComponentKind, node: Tlv) {
        self.scanned += 1;
        self.partial |= kind == Img4ComponentKind::Unknown;
        if self.records.len() == self.limit {
            self.truncated = true;
            return;
        }
        self.records.push(Img4Component {
            kind,
            offset: node.offset,
            length: node.end - node.offset,
        });
    }
}

fn read_payload<R: Read + Seek>(
    source: &mut R,
    parent: Tlv,
    components: &mut Components,
) -> Result<Img4Payload> {
    let magic = read_tlv(source, parent.data, parent.end)?;
    let type_node = read_tlv(source, magic.end, parent.end)?;
    ensure!(
        type_node.tag == 0x16 && type_node.length() == 4,
        "invalid IM4P type"
    );
    let component_type = read_ia5(source, type_node)?;
    let description_node = read_tlv(source, type_node.end, parent.end)?;
    ensure!(description_node.tag == 0x16, "invalid IM4P description tag");
    let description = if description_node.length() <= MAX_DESCRIPTION_BYTES {
        Some(read_ia5(source, description_node)?)
    } else {
        components.partial = true;
        None
    };
    let octets = read_tlv(source, description_node.end, parent.end)?;
    ensure!(octets.tag == 0x04, "invalid IM4P payload tag");
    let mut prefix = [0; 8];
    let prefix = &mut prefix[..octets.length().min(8) as usize];
    read_at(source, octets.data, prefix)?;
    let compression_signature = if prefix == b"complzss" {
        Some(Img4CompressionSignature::Complzss)
    } else if [b"bvx1", b"bvx2", b"bvx-", b"bvxn"]
        .iter()
        .any(|magic| prefix.starts_with(*magic))
    {
        Some(Img4CompressionSignature::Lzfse)
    } else {
        None
    };
    let mut payload = Img4Payload {
        component_type,
        description,
        offset: octets.data,
        length: octets.length(),
        keybag_present: false,
        compression_signature,
        declared_compression_version: None,
        declared_uncompressed_length: None,
    };
    let mut offset = octets.end;
    while offset < parent.end && components.can_scan() {
        let node = read_tlv(source, offset, parent.end)?;
        let kind = match node.tag {
            // IM4P's optional keybag occupies the field immediately after payload data.
            0x04 if offset == octets.end && node.length() != 0 => {
                if has_keybag_entry(source, node)? {
                    payload.keybag_present = true;
                    Img4ComponentKind::Keybag
                } else {
                    Img4ComponentKind::Unknown
                }
            }
            0x30 if payload.declared_compression_version.is_none() => {
                match read_compression_metadata(source, node)? {
                    Some((version, size)) => {
                        payload.declared_compression_version = Some(version);
                        payload.declared_uncompressed_length = Some(size);
                        Img4ComponentKind::CompressionMetadata
                    }
                    None => Img4ComponentKind::Unknown,
                }
            }
            0xa0 if node.end == parent.end && is_payload_properties(source, node)? => {
                Img4ComponentKind::PayloadProperties
            }
            _ => Img4ComponentKind::Unknown,
        };
        components.push(kind, node);
        offset = node.end;
    }
    Ok(payload)
}

fn is_payload_properties<R: Read + Seek>(source: &mut R, wrapper: Tlv) -> Result<bool> {
    if wrapper.length() == 0 {
        return Ok(false);
    }
    let sequence = read_tlv(source, wrapper.data, wrapper.end)?;
    if sequence.end != wrapper.end || sequence_marker(source, sequence)? != Some(*b"PAYP") {
        return Ok(false);
    }
    let marker = read_tlv(source, sequence.data, sequence.end)?;
    if marker.end == sequence.end {
        return Ok(false);
    }
    // Keep the property values opaque. Only the container and its span are observed.
    let properties = read_tlv(source, marker.end, sequence.end)?;
    Ok(properties.tag == 0x31 && properties.end == sequence.end)
}

fn has_keybag_entry<R: Read + Seek>(source: &mut R, octets: Tlv) -> Result<bool> {
    let sequence = read_tlv(source, octets.data, octets.end)?;
    if sequence.tag != 0x30 || sequence.end != octets.end || sequence.length() == 0 {
        return Ok(false);
    }
    let entry = read_tlv(source, sequence.data, sequence.end)?;
    if entry.tag != 0x30 || entry.length() == 0 {
        return Ok(false);
    }
    let identifier = read_tlv(source, entry.data, entry.end)?;
    if identifier.tag != 0x02 || identifier.length() == 0 || identifier.end == entry.end {
        return Ok(false);
    }
    let iv = read_tlv(source, identifier.end, entry.end)?;
    if iv.tag != 0x04 || iv.length() != 16 || iv.end == entry.end {
        return Ok(false);
    }
    let key = read_tlv(source, iv.end, entry.end)?;
    Ok(key.tag == 0x04 && matches!(key.length(), 16 | 24 | 32) && key.end == entry.end)
}

fn read_compression_metadata<R: Read + Seek>(
    source: &mut R,
    parent: Tlv,
) -> Result<Option<(u64, u64)>> {
    if parent.length() == 0 {
        return Ok(None);
    }
    let version = read_tlv(source, parent.data, parent.end)?;
    if version.tag != 0x02 || version.end == parent.end {
        return Ok(None);
    }
    let size = read_tlv(source, version.end, parent.end)?;
    if size.tag != 0x02 || size.end != parent.end {
        return Ok(None);
    }
    Ok(read_unsigned(source, version)?.zip(read_unsigned(source, size)?))
}

fn read_unsigned<R: Read + Seek>(source: &mut R, node: Tlv) -> Result<Option<u64>> {
    if !(1..=9).contains(&node.length()) {
        return Ok(None);
    }
    let mut bytes = [0; 9];
    let bytes = &mut bytes[..node.length() as usize];
    read_at(source, node.data, bytes)?;
    if bytes[0] & 0x80 != 0 || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0) {
        return Ok(None);
    }
    Ok(bytes.iter().try_fold(0u64, |value, &byte| {
        value.checked_mul(256)?.checked_add(u64::from(byte))
    }))
}

fn read_ia5<R: Read + Seek>(source: &mut R, node: Tlv) -> Result<String> {
    let mut bytes = vec![0; node.length() as usize];
    read_at(source, node.data, &mut bytes)?;
    ensure!(bytes.is_ascii(), "invalid IM4P IA5 string");
    Ok(String::from_utf8(bytes)?)
}

fn wrapper_kind<R: Read + Seek>(source: &mut R, root: Tlv) -> Result<Option<Img4Kind>> {
    Ok(match sequence_marker(source, root)? {
        Some(marker) if marker == *b"IMG4" => Some(Img4Kind::Img4),
        Some(marker) if marker == *b"IM4P" => Some(Img4Kind::Im4p),
        _ => None,
    })
}

fn wrapped_marker<R: Read + Seek>(
    source: &mut R,
    wrapper: Tlv,
    expected: &[u8; 4],
) -> Result<bool> {
    let inner = read_tlv(source, wrapper.data, wrapper.end)?;
    Ok(inner.end == wrapper.end && sequence_marker(source, inner)?.as_ref() == Some(expected))
}

fn sequence_marker<R: Read + Seek>(source: &mut R, root: Tlv) -> Result<Option<[u8; 4]>> {
    if root.tag != 0x30 || root.length() < 6 {
        return Ok(None);
    }
    let inner = read_tlv(source, root.data, root.end)?;
    if inner.tag != 0x16 || inner.length() != 4 {
        return Ok(None);
    }
    let mut magic = [0; 4];
    read_at(source, inner.data, &mut magic)?;
    Ok(Some(magic))
}

fn read_tlv<R: Read + Seek>(source: &mut R, offset: u64, parent_end: u64) -> Result<Tlv> {
    let mut position = offset;
    source.seek(SeekFrom::Start(offset))?;
    let tag = read_header_byte(source, &mut position, parent_end)?;
    if tag & 0x1f == 0x1f {
        let first = read_header_byte(source, &mut position, parent_end)?;
        ensure!(first & 0x7f != 0 && first >= 31, "invalid Image4 DER tag");
        let mut byte = first;
        // Seven base-128 groups comfortably hold the private Image4 fourcc tags.
        for _ in 0..6 {
            if byte & 0x80 == 0 {
                break;
            }
            byte = read_header_byte(source, &mut position, parent_end)?;
        }
        ensure!(byte & 0x80 == 0, "Image4 DER tag exceeds inspection limit");
    }
    let lead = read_header_byte(source, &mut position, parent_end)?;
    let length = if lead < 0x80 {
        u64::from(lead)
    } else {
        let count = lead & 0x7f;
        if !(1..=8).contains(&count) {
            bail!("invalid Image4 DER length width");
        }
        let first = read_header_byte(source, &mut position, parent_end)?;
        ensure!(first != 0, "nonminimal Image4 DER length");
        let mut length = u64::from(first);
        for _ in 1..count {
            length =
                (length << 8) | u64::from(read_header_byte(source, &mut position, parent_end)?);
        }
        ensure!(length >= 128, "nonminimal Image4 DER length");
        length
    };
    let end = position
        .checked_add(length)
        .context("Image4 DER length overflows")?;
    ensure!(
        end <= parent_end,
        "Image4 DER element exceeds containing range"
    );
    Ok(Tlv {
        tag,
        offset,
        data: position,
        end,
    })
}

fn read_header_byte<R: Read>(source: &mut R, position: &mut u64, end: u64) -> Result<u8> {
    ensure!(*position < end, "truncated Image4 DER header");
    let mut byte = [0];
    source.read_exact(&mut byte)?;
    *position += 1;
    Ok(byte[0])
}

fn read_at<R: Read + Seek>(source: &mut R, offset: u64, output: &mut [u8]) -> Result<()> {
    source.seek(SeekFrom::Start(offset))?;
    Ok(source.read_exact(output)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag];
        if value.len() < 128 {
            encoded.push(value.len() as u8);
        } else {
            let bytes = value.len().to_be_bytes();
            let start = bytes.iter().position(|&byte| byte != 0).unwrap();
            encoded.push(0x80 | (bytes.len() - start) as u8);
            encoded.extend_from_slice(&bytes[start..]);
        }
        encoded.extend_from_slice(value);
        encoded
    }

    fn im4p(payload: &[u8], fields: &[u8]) -> Vec<u8> {
        let mut value = b"\x16\x04IM4P\x16\x04krnl\x16\x04test".to_vec();
        value.extend(der(0x04, payload));
        value.extend_from_slice(fields);
        der(0x30, &value)
    }

    #[test]
    fn reports_payload_and_nested_components_with_absolute_offsets() -> Result<()> {
        let mut entry = b"\x02\x01\x01".to_vec();
        entry.extend(der(0x04, &[0; 16]));
        entry.extend(der(0x04, &[0; 32]));
        let mut fields = der(0x04, &der(0x30, &der(0x30, &entry)));
        fields.extend(der(0x30, b"\x02\x01\x01\x02\x02\x01\x00"));
        let mut data = vec![1; 192];
        data[..4].copy_from_slice(b"bvx2");
        let payload = im4p(&data, &fields);
        let mut sequence = b"\x16\x04IMG4".to_vec();
        sequence.extend(payload);
        sequence.extend(der(0xa0, &der(0x30, b"\x16\x04IM4M")));
        sequence.extend(der(0xa1, &der(0x30, b"\x16\x04IM4R")));
        let wrapper = der(0x30, &sequence);
        let mut prefixed = vec![0; 71];
        prefixed.extend_from_slice(&wrapper);
        let mut source = Cursor::new(prefixed.as_slice());
        assert_eq!(
            probe(&mut source, 71, wrapper.len() as u64)?,
            Some(Img4Kind::Img4)
        );
        let info = inspect_range(&mut source, 71, wrapper.len() as u64, 64)?;
        assert_eq!(info.kind, Img4Kind::Img4);
        assert_eq!(info.offset, 71);
        assert_eq!(info.length, wrapper.len() as u64);
        assert!(!info.metadata_partial);
        assert!(!info.components_truncated);
        assert_eq!(info.payload.component_type, "krnl");
        assert_eq!(info.payload.description.as_deref(), Some("test"));
        assert!(info.payload.keybag_present);
        assert_eq!(
            info.payload.compression_signature,
            Some(Img4CompressionSignature::Lzfse)
        );
        assert_eq!(info.payload.declared_uncompressed_length, Some(256));
        let start = info.payload.offset as usize;
        assert_eq!(prefixed[start..start + info.payload.length as usize], data);
        assert_eq!(
            info.components
                .iter()
                .map(|item| item.kind)
                .collect::<Vec<_>>(),
            [
                Img4ComponentKind::Im4p,
                Img4ComponentKind::Keybag,
                Img4ComponentKind::CompressionMetadata,
                Img4ComponentKind::Im4m,
                Img4ComponentKind::Im4r,
            ]
        );
        Ok(())
    }

    #[test]
    fn malformed_der_cannot_cross_parent_range() -> Result<()> {
        for bytes in [
            b"\x30\x80\x16\x04IM4P".as_slice(),
            b"\x30\x81\x06\x16\x04IM4P",
            b"\x30\x08\x16\x04IM4P",
            b"\x30\x88\xff\xff\xff\xff\xff\xff\xff\xff\x16\x04IM4P",
        ] {
            let mut source = Cursor::new(bytes);
            assert!(probe(&mut source, 0, bytes.len() as u64)?.is_none());
            assert!(inspect_range(&mut source, 0, bytes.len() as u64, 10).is_err());
        }
        let mut bytes = im4p(b"abc", &[]);
        bytes[21] = 0x7f;
        let mut source = Cursor::new(bytes.as_slice());
        assert_eq!(
            probe(&mut source, 0, bytes.len() as u64)?,
            Some(Img4Kind::Im4p)
        );
        assert!(inspect_range(&mut source, 0, bytes.len() as u64, 10).is_err());
        Ok(())
    }

    #[test]
    fn reports_payload_properties_as_an_opaque_envelope() -> Result<()> {
        let mut value = b"\x16\x04PAYP".to_vec();
        value.extend(der(0x31, &[0; 192]));
        let properties = der(0xa0, &der(0x30, &value));
        let wrapper = im4p(b"raw", &properties);
        let mut bytes = vec![0; 23];
        bytes.extend_from_slice(&wrapper);
        let mut source = Cursor::new(bytes.as_slice());
        let info = inspect_range(&mut source, 23, wrapper.len() as u64, 64)?;
        assert!(!info.metadata_partial);
        assert_eq!(info.components.len(), 1);
        let component = &info.components[0];
        assert_eq!(component.kind, Img4ComponentKind::PayloadProperties);
        assert_eq!(component.length, properties.len() as u64);
        assert_eq!(&bytes[component.offset as usize..], properties);
        assert_eq!(source.position(), bytes.len() as u64 - 192);
        Ok(())
    }

    #[test]
    fn bounds_component_scanning_and_keeps_unknown_payload_unclassified() -> Result<()> {
        let bytes = im4p(b"raw", &der(0x05, &[]).repeat(10_000));
        let mut source = Cursor::new(bytes.as_slice());
        let info = inspect_range(&mut source, 0, bytes.len() as u64, 2)?;
        assert!(info.metadata_partial);
        assert!(info.components_truncated);
        assert_eq!(info.components.len(), 2);
        assert!(info.payload.compression_signature.is_none());
        assert!(!info.payload.keybag_present);
        assert!(source.position() < 200);
        Ok(())
    }
}
