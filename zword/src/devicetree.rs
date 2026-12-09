//! Apple flattened DeviceTree (the payload of `DeviceTree.*.im4p`).
//!
//! Layout, little-endian: a node is `u32 property_count, u32 child_count`,
//! then its properties, then its children. A property is a 32-byte
//! NUL-padded name, a `u32` length whose top bit marks a placeholder that
//! iBoot fills in at boot, and the value padded to four bytes. Node names
//! come from each node's `name` property. Every read is bounded by the
//! input, a node budget and a depth limit.

use anyhow::{Result, bail, ensure};
use serde::Serialize;

use crate::im4m_der::hex;

const MAX_NODES: usize = 200_000;
const MAX_DEPTH: usize = 64;
const MAX_PROPERTIES_PER_NODE: u32 = 4096;
const MAX_CHILDREN_PER_NODE: u32 = 65_536;
const MAX_VALUE_PREVIEW: usize = 64;
/// Bytes of one node name. A name is a property value, bounded only by the
/// file, and each level's path repeats the names above it (64 levels), so
/// one long name was held some 32 times over and returned whole in every
/// path below it. Apple DeviceTree names are under 32 bytes; a longer one
/// is refused with its offset, which keeps paths under 64 x 257 bytes.
const MAX_NODE_NAME_BYTES: usize = 256;
pub const MAX_PAGE: usize = 1000;

#[derive(Debug, Clone, Serialize)]
pub struct DtNode {
    pub path: String,
    pub depth: usize,
    pub offset: usize,
    pub property_count: u32,
    pub child_count: u32,
    pub compatible: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DtProperty {
    pub name: String,
    pub offset: usize,
    pub length: u32,
    /// Top bit of the length: the value is a placeholder filled in by iBoot.
    pub placeholder: bool,
    pub value: DtValue,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DtValue {
    Empty,
    Strings {
        values: Vec<String>,
    },
    U32 {
        value: u32,
    },
    U64 {
        value: u64,
    },
    /// `reg` decoded with the parent's `#address-cells`/`#size-cells`.
    Reg {
        entries: Vec<RegEntry>,
        cells: (u32, u32),
    },
    Bytes {
        hex: String,
        truncated: bool,
    },
}

#[derive(Debug, Serialize)]
pub struct RegEntry {
    pub address: u64,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct DtPage {
    pub status: &'static str,
    pub total_nodes: usize,
    pub nodes_truncated: bool,
    pub offset: usize,
    pub returned: usize,
    pub next_offset: Option<usize>,
    pub nodes: Vec<DtNode>,
}

#[derive(Debug, Serialize)]
pub struct DtNodeReport {
    pub status: &'static str,
    pub node: DtNode,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub properties: Vec<DtProperty>,
    pub children: Vec<String>,
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    fn u32(&self, offset: usize) -> Result<u32> {
        let Some(bytes) = self.bytes.get(offset..offset + 4) else {
            bail!("DeviceTree truncated at byte {offset}");
        };
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }
}

struct RawProperty {
    name: String,
    offset: usize,
    length: u32,
    placeholder: bool,
    value_offset: usize,
}

struct RawNode {
    offset: usize,
    property_count: u32,
    child_count: u32,
    properties: Vec<RawProperty>,
    children_offset: usize,
}

fn read_node(reader: &Reader<'_>, offset: usize) -> Result<RawNode> {
    let property_count = reader.u32(offset)?;
    let child_count = reader.u32(offset + 4)?;
    ensure!(
        property_count <= MAX_PROPERTIES_PER_NODE,
        "DeviceTree node at byte {offset} declares {property_count} properties"
    );
    ensure!(
        child_count <= MAX_CHILDREN_PER_NODE,
        "DeviceTree node at byte {offset} declares {child_count} children"
    );
    let mut position = offset + 8;
    let mut properties = Vec::with_capacity(property_count as usize);
    for _ in 0..property_count {
        let Some(name) = reader.bytes.get(position..position + 32) else {
            bail!("DeviceTree property name truncated at byte {position}");
        };
        let end = name.iter().position(|&byte| byte == 0).unwrap_or(32);
        ensure!(
            end != 0 && name[..end].iter().all(|byte| byte.is_ascii_graphic()),
            "DeviceTree property name at byte {position} is not printable"
        );
        let raw_length = reader.u32(position + 32)?;
        let length = raw_length & 0x7fff_ffff;
        let value_offset = position + 36;
        let padded = (length as usize).div_ceil(4) * 4;
        ensure!(
            value_offset
                .checked_add(padded)
                .is_some_and(|end| end <= reader.bytes.len()),
            "DeviceTree property value at byte {value_offset} exceeds the input"
        );
        properties.push(RawProperty {
            name: String::from_utf8_lossy(&name[..end]).into_owned(),
            offset: position,
            length,
            placeholder: raw_length & 0x8000_0000 != 0,
            value_offset,
        });
        position = value_offset + padded;
    }
    Ok(RawNode {
        offset,
        property_count,
        child_count,
        properties,
        children_offset: position,
    })
}

fn property_strings(bytes: &[u8], property: &RawProperty) -> Option<Vec<String>> {
    let value = &bytes[property.value_offset..property.value_offset + property.length as usize];
    let trimmed = value.strip_suffix(&[0]).unwrap_or(value);
    if trimmed.is_empty()
        || !trimmed
            .iter()
            .all(|&byte| byte == 0 || (0x20..0x7f).contains(&byte))
        || trimmed.windows(2).any(|pair| pair == [0, 0])
        || trimmed[0] == 0
    {
        return None;
    }
    Some(
        trimmed
            .split(|&byte| byte == 0)
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect(),
    )
}

fn property_u32(bytes: &[u8], node: &RawNode, name: &str) -> Option<u32> {
    let property = node.properties.iter().find(|p| p.name == name)?;
    (property.length == 4).then(|| {
        u32::from_le_bytes(
            bytes[property.value_offset..property.value_offset + 4]
                .try_into()
                .unwrap(),
        )
    })
}

/// Visit every node in document order: `(node, path, depth, parent cells)`.
fn walk(
    bytes: &[u8],
    mut visit: impl FnMut(&RawNode, &str, usize, (u32, u32)) -> bool,
) -> Result<(usize, bool)> {
    let reader = Reader { bytes };
    // Stack of (offset of next child, remaining children, path, cells).
    let root = read_node(&reader, 0)?;
    let mut count = 1;
    let root_cells = (
        property_u32(bytes, &root, "#address-cells").unwrap_or(2),
        property_u32(bytes, &root, "#size-cells").unwrap_or(2),
    );
    if !visit(&root, "/", 0, (2, 2)) {
        return Ok((count, true));
    }
    let mut stack: Vec<(usize, u32, String, (u32, u32))> = vec![(
        root.children_offset,
        root.child_count,
        String::new(),
        root_cells,
    )];
    while let Some(top) = stack.last_mut() {
        if top.1 == 0 {
            // The finished frame's offset is the end of that node's subtree,
            // which is where its parent's next child starts.
            let finished = stack.pop().unwrap();
            if let Some(parent) = stack.last_mut() {
                parent.0 = finished.0;
            }
            continue;
        }
        top.1 -= 1;
        let offset = top.0;
        let parent_path = top.2.clone();
        let cells = top.3;
        let depth = stack.len();
        let node = read_node(&reader, offset)?;
        count += 1;
        if count > MAX_NODES {
            return Ok((count - 1, true));
        }
        let name = node
            .properties
            .iter()
            .find(|property| property.name == "name")
            .and_then(|property| property_strings(bytes, property))
            .and_then(|mut values| (!values.is_empty()).then(|| values.swap_remove(0)))
            .unwrap_or_else(|| format!("@{offset:x}"));
        ensure!(
            name.len() <= MAX_NODE_NAME_BYTES,
            "DeviceTree node at byte {offset} has a name of {} bytes, more than \
             {MAX_NODE_NAME_BYTES}",
            name.len()
        );
        let path = format!("{parent_path}/{}", name.replace('/', "%2f"));
        if !visit(&node, &path, depth, cells) {
            return Ok((count, true));
        }
        ensure!(depth < MAX_DEPTH, "DeviceTree nesting exceeds {MAX_DEPTH}");
        let child_cells = (
            property_u32(bytes, &node, "#address-cells").unwrap_or(cells.0),
            property_u32(bytes, &node, "#size-cells").unwrap_or(cells.1),
        );
        stack.push((node.children_offset, node.child_count, path, child_cells));
    }
    Ok((count, false))
}

fn summary(bytes: &[u8], node: &RawNode, path: &str, depth: usize) -> DtNode {
    DtNode {
        path: path.to_owned(),
        depth,
        offset: node.offset,
        property_count: node.property_count,
        child_count: node.child_count,
        compatible: node
            .properties
            .iter()
            .find(|property| property.name == "compatible")
            .and_then(|property| property_strings(bytes, property))
            .unwrap_or_default(),
    }
}

/// Whether `bytes` plausibly starts with a DeviceTree root node.
pub fn looks_like_devicetree(bytes: &[u8]) -> bool {
    let reader = Reader { bytes };
    let Ok(root) = read_node(&reader, 0) else {
        return false;
    };
    root.property_count >= 1
        && root.child_count >= 1
        && root.properties.iter().any(|property| {
            property.name == "name"
                && property_strings(bytes, property).is_some_and(|values| values.len() == 1)
        })
}

/// A page of node paths in document order.
pub fn nodes(bytes: &[u8], offset: usize, limit: usize) -> Result<DtPage> {
    ensure!(
        limit <= MAX_PAGE,
        "DeviceTree page limit exceeds {MAX_PAGE}"
    );
    let mut nodes = Vec::new();
    let mut index = 0;
    let (total, truncated) = walk(bytes, |node, path, depth, _| {
        if index >= offset && nodes.len() < limit {
            nodes.push(summary(bytes, node, path, depth));
        }
        index += 1;
        true
    })?;
    let end = offset.saturating_add(nodes.len());
    Ok(DtPage {
        status: if truncated { "partial" } else { "complete" },
        total_nodes: total,
        nodes_truncated: truncated,
        offset,
        returned: nodes.len(),
        next_offset: (end < total).then_some(end),
        nodes,
    })
}

/// Decode one node by path (`/arm-io/uart0`; a leading `/device-tree` is
/// accepted), with a page of its properties.
pub fn node(bytes: &[u8], path: &str, offset: usize, limit: usize) -> Result<DtNodeReport> {
    ensure!(
        limit <= MAX_PAGE,
        "DeviceTree page limit exceeds {MAX_PAGE}"
    );
    let wanted = normalize(path);
    let mut found = None;
    let mut children = Vec::new();
    walk(bytes, |node, node_path, depth, cells| {
        if found.is_none() && node_path == wanted {
            found = Some((
                summary(bytes, node, node_path, depth),
                node_offset(node),
                cells,
            ));
            return true;
        }
        if found.is_some() {
            let prefix = if wanted == "/" {
                String::from("/")
            } else {
                format!("{wanted}/")
            };
            if let Some(rest) = node_path.strip_prefix(&prefix)
                && !rest.contains('/')
            {
                if children.len() < MAX_PAGE {
                    children.push(node_path.to_owned());
                }
                return true;
            }
            return node_path.starts_with(&prefix);
        }
        true
    })?;
    let Some((summary, node_offset, cells)) = found else {
        bail!("DeviceTree has no node at {path}");
    };
    let raw = read_node(&Reader { bytes }, node_offset)?;
    let properties: Vec<_> = raw
        .properties
        .iter()
        .skip(offset)
        .take(limit)
        .map(|property| DtProperty {
            name: property.name.clone(),
            offset: property.offset,
            length: property.length,
            placeholder: property.placeholder,
            value: decode_value(bytes, property, cells),
        })
        .collect();
    let end = offset.saturating_add(properties.len());
    Ok(DtNodeReport {
        status: "complete",
        offset,
        next_offset: (end < raw.properties.len()).then_some(end),
        node: summary,
        properties,
        children,
    })
}

fn node_offset(node: &RawNode) -> usize {
    node.offset
}

fn normalize(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    let trimmed = trimmed
        .strip_prefix("/device-tree")
        .or_else(|| trimmed.strip_prefix("device-tree"))
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn decode_value(bytes: &[u8], property: &RawProperty, cells: (u32, u32)) -> DtValue {
    let value = &bytes[property.value_offset..property.value_offset + property.length as usize];
    if value.is_empty() {
        return DtValue::Empty;
    }
    if property.name == "reg" && (1..=2).contains(&cells.0) && cells.1 <= 2 {
        let stride = 4 * (cells.0 + cells.1) as usize;
        if value.len() % stride == 0 {
            let read = |chunk: &[u8], count: u32| -> u64 {
                (0..count as usize).fold(0, |value, index| {
                    // Little-endian cells; a two-cell number is low word first.
                    value
                        | u64::from(u32::from_le_bytes(
                            chunk[4 * index..4 * index + 4].try_into().unwrap(),
                        )) << (32 * index)
                })
            };
            return DtValue::Reg {
                entries: value
                    .chunks_exact(stride)
                    .take(MAX_VALUE_PREVIEW)
                    .map(|chunk| RegEntry {
                        address: read(chunk, cells.0),
                        size: read(&chunk[4 * cells.0 as usize..], cells.1),
                    })
                    .collect(),
                cells,
            };
        }
    }
    if let Some(values) = property_strings(bytes, property) {
        return DtValue::Strings { values };
    }
    match value.len() {
        4 => DtValue::U32 {
            value: u32::from_le_bytes(value.try_into().unwrap()),
        },
        8 => DtValue::U64 {
            value: u64::from_le_bytes(value.try_into().unwrap()),
        },
        _ => DtValue::Bytes {
            hex: hex(&value[..value.len().min(MAX_VALUE_PREVIEW)]),
            truncated: value.len() > MAX_VALUE_PREVIEW,
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn property(name: &str, value: &[u8]) -> Vec<u8> {
        let mut encoded = vec![0_u8; 32];
        encoded[..name.len()].copy_from_slice(name.as_bytes());
        encoded.extend((value.len() as u32).to_le_bytes());
        encoded.extend_from_slice(value);
        encoded.resize(encoded.len().div_ceil(4) * 4, 0);
        encoded
    }

    pub(crate) fn dt_node(properties: &[Vec<u8>], children: &[Vec<u8>]) -> Vec<u8> {
        let mut encoded = (properties.len() as u32).to_le_bytes().to_vec();
        encoded.extend((children.len() as u32).to_le_bytes());
        for property in properties {
            encoded.extend(property);
        }
        for child in children {
            encoded.extend(child);
        }
        encoded
    }

    pub(crate) fn sample() -> Vec<u8> {
        let mut reg = Vec::new();
        for word in [0x3520_0000_u32, 0x2, 0x4000, 0] {
            reg.extend(word.to_le_bytes());
        }
        let uart = dt_node(
            &[
                property("name", b"uart0\0"),
                property("compatible", b"uart-1,samsung\0uart,s5l\0"),
                property("reg", &reg),
            ],
            &[],
        );
        let arm_io = dt_node(
            &[
                property("name", b"arm-io\0"),
                property("#address-cells", &2u32.to_le_bytes()),
                property("#size-cells", &2u32.to_le_bytes()),
            ],
            &[uart],
        );
        let chosen = dt_node(
            &[
                property("name", b"chosen\0"),
                property("random-seed", &[0; 8]),
            ],
            &[],
        );
        let mut root = dt_node(
            &[
                property("name", b"device-tree\0"),
                property("model", b"J42dAP\0"),
                property("compatible", b"J42dAP\0AppleTV5,3\0AppleARM\0"),
            ],
            &[arm_io, chosen],
        );
        // Mark random-seed as a placeholder by setting the length's top bit.
        let index = root
            .windows(11)
            .position(|window| window == b"random-seed")
            .unwrap();
        root[index + 35] |= 0x80;
        root
    }

    #[test]
    fn walks_paths_and_decodes_reg_strings_and_placeholders() -> Result<()> {
        let tree = sample();
        assert!(looks_like_devicetree(&tree));
        let page = nodes(&tree, 0, 10)?;
        let paths: Vec<_> = page.nodes.iter().map(|node| node.path.as_str()).collect();
        assert_eq!(paths, ["/", "/arm-io", "/arm-io/uart0", "/chosen"]);
        assert_eq!(
            page.nodes[0].compatible,
            ["J42dAP", "AppleTV5,3", "AppleARM"]
        );
        let report = node(&tree, "/device-tree/arm-io/uart0", 0, 10)?;
        assert_eq!(report.node.compatible, ["uart-1,samsung", "uart,s5l"]);
        let DtValue::Reg { entries, cells } = &report.properties[2].value else {
            panic!("reg not decoded: {:?}", report.properties[2].value);
        };
        assert_eq!(cells, &(2, 2));
        assert_eq!(entries[0].address, 0x2_3520_0000);
        assert_eq!(entries[0].size, 0x4000);
        let chosen = node(&tree, "chosen", 0, 10)?;
        assert!(chosen.properties[1].placeholder);
        assert_eq!(chosen.properties[1].length, 8);
        let root = node(&tree, "/", 0, 10)?;
        assert_eq!(root.children, ["/arm-io", "/chosen"]);
        assert!(node(&tree, "/missing", 0, 10).is_err());
        Ok(())
    }

    // ---- security review 2026-12-02 ----

    /// Security review M2: a node name is a property value bounded only by
    /// the file, and the path of every level below repeats it. A 200 KB
    /// name above 40 levels was held 40 times and returned in every path.
    /// Names over 256 bytes are refused with the node's offset.
    #[test]
    fn long_node_names_are_refused() {
        let long = vec![b'n'; 200_000];
        let mut value = long.clone();
        value.push(0);
        let mut chain = dt_node(&[property("name", b"leaf\0")], &[]);
        for _ in 0..40 {
            chain = dt_node(&[property("name", b"level\0")], &[chain]);
        }
        let named = dt_node(&[property("name", &value)], &[chain]);
        let tree = dt_node(&[property("name", b"device-tree\0")], &[named]);
        let error = nodes(&tree, 0, 100).map(|page| page.returned).unwrap_err();
        assert!(
            error.to_string().contains("name of 200000 bytes"),
            "{error:#}"
        );

        // 256 bytes is a name.
        let mut value = vec![b'n'; 256];
        value.push(0);
        let named = dt_node(&[property("name", &value)], &[]);
        let tree = dt_node(&[property("name", b"device-tree\0")], &[named]);
        let page = nodes(&tree, 0, 100).unwrap();
        assert_eq!(page.nodes[1].path.len(), 257);
    }
}
