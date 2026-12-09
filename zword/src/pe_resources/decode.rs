//! Decoders for the common resource types. Each reads only the bytes of one
//! resource, caps the items it returns, and reports what it could not
//! decode instead of guessing.

use super::{
    RT_BITMAP, RT_DIALOG, RT_GROUP_CURSOR, RT_GROUP_ICON, RT_ICON, RT_MANIFEST, RT_MENU,
    RT_MESSAGETABLE, RT_RCDATA, RT_STRING, RT_VERSION, ResKey, ResourceEntry, u16_at, u32_at,
    utf16,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy)]
pub struct DecodeOptions {
    /// Items (strings, messages, controls, menu items, version keys) kept per
    /// resource; the decoders report how many they saw.
    pub max_items: usize,
    /// Bytes of manifest text kept.
    pub max_text_bytes: usize,
    /// An optional window of raw bytes to return as hex: (offset, length),
    /// the length capped at 4096.
    pub hex_window: Option<(usize, usize)>,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            max_items: 256,
            max_text_bytes: 64 * 1024,
            hex_window: None,
        }
    }
}

pub const MAX_HEX_WINDOW: usize = 4096;
const MAX_NESTING: usize = 16;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decoded {
    StringTable(StringTable),
    MessageTable(MessageTable),
    Version(VersionInfo),
    Manifest(Manifest),
    Dialog(Dialog),
    Menu(Menu),
    Mui(MuiConfig),
    TypeLib(TypeLib),
    Icon(ImageMeta),
    Bitmap(ImageMeta),
    GroupIcon(GroupIcon),
    Raw(Raw),
    /// A type without a decoder, or bytes the decoder refused.
    Undecoded {
        reason: String,
        raw: Raw,
    },
    Unreadable {
        reason: String,
    },
}

/// Common decoder status: `complete`, or `partial` with the reason.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Items seen; may exceed the items returned.
    pub items_seen: usize,
    pub items_truncated: bool,
}

impl Status {
    fn cut(&mut self, reason: impl Into<String>) {
        if !self.partial {
            self.partial = true;
            self.reason = Some(reason.into());
        }
    }

    fn keep(&mut self, options: &DecodeOptions) -> bool {
        self.items_seen += 1;
        if self.items_seen > options.max_items {
            self.items_truncated = true;
            false
        } else {
            true
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Raw {
    pub size: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

pub fn raw(bytes: &[u8], options: &DecodeOptions) -> Raw {
    let (hex_offset, hex_text) = match options.hex_window {
        Some((offset, length)) => {
            let start = offset.min(bytes.len());
            let end = start
                .saturating_add(length.min(MAX_HEX_WINDOW))
                .min(bytes.len());
            (Some(start), Some(hex(&bytes[start..end])))
        }
        None => (None, None),
    };
    Raw {
        size: bytes.len(),
        sha256: hex(&Sha256::digest(bytes)),
        hex_offset,
        hex: hex_text,
    }
}

/// Decode one resource's bytes by its type.
pub fn decode(entry: &ResourceEntry, bytes: &[u8], options: &DecodeOptions) -> Decoded {
    let undecoded = |reason: String| Decoded::Undecoded {
        reason,
        raw: raw(bytes, options),
    };
    match &entry.type_key {
        ResKey::Id(RT_STRING) => match entry.name.id() {
            Some(block @ 1..=4096) => Decoded::StringTable(string_table(block, bytes, options)),
            _ => undecoded(format!(
                "string table block name {} is not a block number in 1..=4096",
                entry.name
            )),
        },
        ResKey::Id(RT_MESSAGETABLE) => Decoded::MessageTable(message_table(bytes, options)),
        ResKey::Id(RT_VERSION) => match version(bytes, options) {
            Ok(info) => Decoded::Version(info),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_MANIFEST) => Decoded::Manifest(manifest(bytes, options)),
        ResKey::Id(RT_DIALOG) => match dialog(bytes, options) {
            Ok(dialog) => Decoded::Dialog(dialog),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_MENU) => match menu(bytes, options) {
            Ok(menu) => Decoded::Menu(menu),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_ICON) => match image_meta(bytes, true) {
            Ok(meta) => Decoded::Icon(meta),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_BITMAP) => match image_meta(bytes, false) {
            Ok(meta) => Decoded::Bitmap(meta),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_GROUP_ICON | RT_GROUP_CURSOR) => match group_icon(bytes, options) {
            Ok(group) => Decoded::GroupIcon(group),
            Err(reason) => undecoded(reason),
        },
        ResKey::Id(RT_RCDATA) => Decoded::Raw(raw(bytes, options)),
        ResKey::Name(name) if name == "MUI" => match mui(bytes) {
            Ok(config) => Decoded::Mui(config),
            Err(reason) => undecoded(reason),
        },
        ResKey::Name(name) if name.eq_ignore_ascii_case("TYPELIB") => {
            Decoded::TypeLib(type_lib(bytes))
        }
        key => undecoded(format!("no decoder for resource type {key}")),
    }
}

// --- RT_STRING ---------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct StringItem {
    pub id: u32,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringTable {
    pub block: u32,
    pub first_id: u32,
    /// Non-empty strings of the block; ID = (block - 1) * 16 + index.
    pub strings: Vec<StringItem>,
    #[serde(flatten)]
    pub status: Status,
}

pub fn string_table(block: u32, bytes: &[u8], options: &DecodeOptions) -> StringTable {
    let first_id = (block - 1) * 16;
    let mut table = StringTable {
        block,
        first_id,
        strings: Vec::new(),
        status: Status::default(),
    };
    let mut at = 0;
    for index in 0..16 {
        let Some(units) = u16_at(bytes, at) else {
            table
                .status
                .cut(format!("block ends after {index} of 16 strings"));
            break;
        };
        let end = at + 2 + usize::from(units) * 2;
        let Some(raw) = bytes.get(at + 2..end) else {
            table
                .status
                .cut(format!("string {index} runs past the resource"));
            break;
        };
        if units > 0 && table.status.keep(options) {
            table.strings.push(StringItem {
                id: first_id + index,
                text: utf16(raw),
            });
        }
        at = end;
    }
    table
}

// --- RT_MESSAGETABLE ---------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct MessageBlock {
    pub low_id: u32,
    pub high_id: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Message {
    pub id: u32,
    /// "unicode" (UTF-16) or "ansi" (bytes in the resource's code page,
    /// shown as UTF-8 when valid, else Latin-1).
    pub encoding: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageTable {
    pub blocks: Vec<MessageBlock>,
    pub messages: Vec<Message>,
    #[serde(flatten)]
    pub status: Status,
}

pub fn message_table(bytes: &[u8], options: &DecodeOptions) -> MessageTable {
    let mut table = MessageTable {
        blocks: Vec::new(),
        messages: Vec::new(),
        status: Status::default(),
    };
    let Some(count) = u32_at(bytes, 0) else {
        table.status.cut("no block count");
        return table;
    };
    let room = bytes.len().saturating_sub(4) / 12;
    let mut count = count as usize;
    if count > room {
        table.status.cut(format!(
            "{count} blocks declared, room for {room}: truncated"
        ));
        count = room;
    }
    // Work: every message read costs one unit; the cap is the number of
    // 4-byte entry headers the resource can hold.
    let mut work = bytes.len() / 4 + 1;
    for index in 0..count {
        let at = 4 + index * 12;
        let (low, high, offset) = (
            u32_at(bytes, at).unwrap(),
            u32_at(bytes, at + 4).unwrap(),
            u32_at(bytes, at + 8).unwrap(),
        );
        if index < options.max_items.max(64) {
            table.blocks.push(MessageBlock {
                low_id: low,
                high_id: high,
                offset,
            });
        }
        if high < low {
            table.status.cut(format!(
                "block {index} has high ID {high} below low ID {low}"
            ));
            continue;
        }
        let mut cursor = offset as usize;
        let mut id = low;
        loop {
            if work == 0 {
                table.status.cut("message work budget exhausted");
                return table;
            }
            work -= 1;
            let (Some(length), Some(flags)) = (u16_at(bytes, cursor), u16_at(bytes, cursor + 2))
            else {
                table.status.cut(format!(
                    "message 0x{id:x} entry at 0x{cursor:x} lies outside the resource"
                ));
                break;
            };
            let length = usize::from(length);
            let Some(raw) = (length >= 4)
                .then(|| bytes.get(cursor + 4..cursor + length))
                .flatten()
            else {
                table.status.cut(format!(
                    "message 0x{id:x} entry at 0x{cursor:x} has invalid length {length}"
                ));
                break;
            };
            if table.status.keep(options) {
                let (encoding, text) = if flags & 1 != 0 {
                    ("unicode", utf16(raw))
                } else {
                    ("ansi", ansi(raw))
                };
                table.messages.push(Message {
                    id,
                    encoding,
                    text: text.trim_end_matches('\0').to_owned(),
                });
            }
            cursor += length;
            if id == high {
                break;
            }
            id += 1;
        }
    }
    table
}

fn ansi(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => text.to_owned(),
        Err(_) => raw.iter().map(|&byte| char::from(byte)).collect(),
    }
}

// --- RT_VERSION --------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct FixedFileInfo {
    pub signature_valid: bool,
    pub struct_version: u32,
    pub file_version: String,
    pub product_version: String,
    pub file_flags_mask: u32,
    pub file_flags: u32,
    pub file_os: u32,
    pub file_type: u32,
    pub file_subtype: u32,
    pub file_date: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionString {
    /// The StringTable key: language and code page as 8 hex digits.
    pub table: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionVar {
    pub key: String,
    /// Translation pairs (language, code page).
    pub values: Vec<(u16, u16)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionInfo {
    pub key: String,
    pub fixed: Option<FixedFileInfo>,
    pub strings: Vec<VersionString>,
    pub vars: Vec<VersionVar>,
    #[serde(flatten)]
    pub status: Status,
}

struct Node {
    key: String,
    value_length: usize,
    text: bool,
    value: usize,
    children: usize,
    end: usize,
}

fn align4(at: usize) -> usize {
    (at + 3) & !3
}

/// The UTF-16 NUL-terminated string at `at`, at most up to `end`, and the
/// offset after its terminator.
fn sz(bytes: &[u8], at: usize, end: usize) -> (String, usize) {
    let end = end.min(bytes.len());
    let mut cursor = at;
    while cursor + 2 <= end {
        if bytes[cursor] == 0 && bytes[cursor + 1] == 0 {
            return (utf16(&bytes[at..cursor]), cursor + 2);
        }
        cursor += 2;
    }
    (utf16(&bytes[at.min(end)..cursor.min(end)]), end)
}

fn node(bytes: &[u8], at: usize, limit: usize) -> Option<Node> {
    let length = usize::from(u16_at(bytes, at)?);
    let value_length = usize::from(u16_at(bytes, at + 2)?);
    let kind = u16_at(bytes, at + 4)?;
    if length < 6 {
        return None;
    }
    let end = at.checked_add(length)?.min(limit).min(bytes.len());
    let (key, after) = sz(bytes, at + 6, end);
    let value = align4(after);
    let value_bytes = if kind == 1 {
        value_length * 2
    } else {
        value_length
    };
    let children = align4(value.saturating_add(value_bytes)).min(end);
    Some(Node {
        key,
        value_length,
        text: kind == 1,
        value,
        children,
        end,
    })
}

fn children(bytes: &[u8], parent: &Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut cursor = parent.children;
    while cursor + 6 <= parent.end && out.len() < 4096 {
        let Some(child) = node(bytes, cursor, parent.end) else {
            break;
        };
        let next = align4(child.end);
        out.push(child);
        if next <= cursor {
            break;
        }
        cursor = next;
    }
    out
}

fn version_number(high: u32, low: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        high >> 16,
        high & 0xffff,
        low >> 16,
        low & 0xffff
    )
}

pub fn version(bytes: &[u8], options: &DecodeOptions) -> Result<VersionInfo, String> {
    let root = node(bytes, 0, bytes.len()).ok_or("no VS_VERSIONINFO header")?;
    let mut info = VersionInfo {
        key: root.key.clone(),
        fixed: None,
        strings: Vec::new(),
        vars: Vec::new(),
        status: Status::default(),
    };
    if root.key != "VS_VERSION_INFO" {
        info.status
            .cut(format!("root key {:?} is not VS_VERSION_INFO", root.key));
    }
    if root.value_length >= 52 && root.value + 52 <= bytes.len() {
        let field = |index: usize| u32_at(bytes, root.value + index * 4).unwrap_or(0);
        info.fixed = Some(FixedFileInfo {
            signature_valid: field(0) == 0xfeef_04bd,
            struct_version: field(1),
            file_version: version_number(field(2), field(3)),
            product_version: version_number(field(4), field(5)),
            file_flags_mask: field(6),
            file_flags: field(7),
            file_os: field(8),
            file_type: field(9),
            file_subtype: field(10),
            file_date: (u64::from(field(11)) << 32) | u64::from(field(12)),
        });
    }
    for child in children(bytes, &root) {
        match child.key.as_str() {
            "StringFileInfo" => {
                for table in children(bytes, &child) {
                    for string in children(bytes, &table) {
                        if !info.status.keep(options) {
                            continue;
                        }
                        let value = if string.text || string.value_length > 0 {
                            sz(bytes, string.value, string.end).0
                        } else {
                            String::new()
                        };
                        info.strings.push(VersionString {
                            table: table.key.clone(),
                            key: string.key,
                            value,
                        });
                    }
                }
            }
            "VarFileInfo" => {
                for var in children(bytes, &child) {
                    if !info.status.keep(options) {
                        continue;
                    }
                    let end = var.value.saturating_add(var.value_length).min(var.end);
                    let mut values = Vec::new();
                    let mut cursor = var.value;
                    while cursor + 4 <= end && values.len() < 256 {
                        values.push((
                            u16_at(bytes, cursor).unwrap_or(0),
                            u16_at(bytes, cursor + 2).unwrap_or(0),
                        ));
                        cursor += 4;
                    }
                    info.vars.push(VersionVar {
                        key: var.key,
                        values,
                    });
                }
            }
            other => info
                .status
                .cut(format!("unknown version child {other:?} not decoded")),
        }
    }
    Ok(info)
}

// --- RT_MANIFEST -------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    pub size: usize,
    pub text: String,
    pub truncated: bool,
    /// Whether the kept bytes were valid UTF-8 (else shown lossily).
    pub utf8: bool,
}

pub fn manifest(bytes: &[u8], options: &DecodeOptions) -> Manifest {
    let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut keep = body.len().min(options.max_text_bytes);
    // Do not cut inside a UTF-8 sequence.
    while keep < body.len() && keep > 0 && body[keep] & 0xc0 == 0x80 {
        keep -= 1;
    }
    let kept = &body[..keep];
    Manifest {
        size: bytes.len(),
        utf8: std::str::from_utf8(kept).is_ok(),
        text: String::from_utf8_lossy(kept).into_owned(),
        truncated: keep < body.len(),
    }
}

// --- RT_DIALOG ---------------------------------------------------------------

/// A `sz_Or_Ord` field: absent, an ordinal, or a string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NameOrOrdinal {
    Ordinal { ordinal: u16 },
    Text(String),
}

fn name_or_ordinal(bytes: &[u8], at: usize) -> Option<(Option<NameOrOrdinal>, usize)> {
    match u16_at(bytes, at)? {
        0 => Some((None, at + 2)),
        0xffff => Some((
            Some(NameOrOrdinal::Ordinal {
                ordinal: u16_at(bytes, at + 2)?,
            }),
            at + 4,
        )),
        _ => {
            let (text, next) = sz(bytes, at, bytes.len());
            Some((Some(NameOrOrdinal::Text(text)), next))
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Control {
    pub id: u32,
    /// The class: a predefined class name for ordinals 0x80..=0x85.
    pub class: Option<String>,
    pub class_ordinal: Option<u16>,
    pub text: Option<NameOrOrdinal>,
    pub style: u32,
    pub ex_style: u32,
    pub x: i16,
    pub y: i16,
    pub cx: i16,
    pub cy: i16,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dialog {
    pub extended: bool,
    pub style: u32,
    pub ex_style: u32,
    pub x: i16,
    pub y: i16,
    pub cx: i16,
    pub cy: i16,
    pub menu: Option<NameOrOrdinal>,
    pub class: Option<NameOrOrdinal>,
    pub title: String,
    pub font: Option<String>,
    pub point_size: Option<u16>,
    pub declared_controls: u16,
    pub controls: Vec<Control>,
    #[serde(flatten)]
    pub status: Status,
}

fn class_name(ordinal: u16) -> Option<&'static str> {
    Some(match ordinal {
        0x80 => "Button",
        0x81 => "Edit",
        0x82 => "Static",
        0x83 => "ListBox",
        0x84 => "ScrollBar",
        0x85 => "ComboBox",
        _ => return None,
    })
}

fn i16_at(bytes: &[u8], at: usize) -> Option<i16> {
    u16_at(bytes, at).map(|value| value as i16)
}

pub fn dialog(bytes: &[u8], options: &DecodeOptions) -> Result<Dialog, String> {
    let short = || "dialog header runs past the resource".to_owned();
    let extended = u16_at(bytes, 0) == Some(1) && u16_at(bytes, 2) == Some(0xffff);
    let (style, ex_style, count, rect) = if extended {
        (
            u32_at(bytes, 12).ok_or_else(short)?,
            u32_at(bytes, 8).ok_or_else(short)?,
            u16_at(bytes, 16).ok_or_else(short)?,
            18,
        )
    } else {
        (
            u32_at(bytes, 0).ok_or_else(short)?,
            u32_at(bytes, 4).ok_or_else(short)?,
            u16_at(bytes, 8).ok_or_else(short)?,
            10,
        )
    };
    let coordinate = |index: usize| i16_at(bytes, rect + index * 2).ok_or_else(short);
    let (x, y, cx, cy) = (
        coordinate(0)?,
        coordinate(1)?,
        coordinate(2)?,
        coordinate(3)?,
    );
    let (menu, at) = name_or_ordinal(bytes, rect + 8).ok_or_else(short)?;
    let (class, at) = name_or_ordinal(bytes, at).ok_or_else(short)?;
    let (title, mut at) = sz(bytes, at, bytes.len());
    let mut dialog = Dialog {
        extended,
        style,
        ex_style,
        x,
        y,
        cx,
        cy,
        menu,
        class,
        title,
        font: None,
        point_size: None,
        declared_controls: count,
        controls: Vec::new(),
        status: Status::default(),
    };
    // DS_SETFONT (0x40); DS_SHELLFONT is DS_SETFONT | DS_FIXEDSYS.
    if style & 0x40 != 0 {
        dialog.point_size = u16_at(bytes, at);
        at += if extended { 6 } else { 2 };
        let (font, next) = sz(bytes, at, bytes.len());
        dialog.font = Some(font);
        at = next;
    }
    for index in 0..count {
        at = align4(at);
        let fixed = if extended { 24 } else { 18 };
        if at + fixed > bytes.len() {
            dialog
                .status
                .cut(format!("control {index} of {count} runs past the resource"));
            break;
        }
        let (style, ex_style, rect, id, next) = if extended {
            (
                u32_at(bytes, at + 8).unwrap(),
                u32_at(bytes, at + 4).unwrap(),
                at + 12,
                u32_at(bytes, at + 20).unwrap(),
                at + 24,
            )
        } else {
            (
                u32_at(bytes, at).unwrap(),
                u32_at(bytes, at + 4).unwrap(),
                at + 8,
                u32::from(u16_at(bytes, at + 16).unwrap()),
                at + 18,
            )
        };
        let Some((class, next)) = name_or_ordinal(bytes, next) else {
            dialog
                .status
                .cut(format!("control {index} class runs past the resource"));
            break;
        };
        let Some((text, next)) = name_or_ordinal(bytes, next) else {
            dialog
                .status
                .cut(format!("control {index} text runs past the resource"));
            break;
        };
        let Some(extra) = u16_at(bytes, next) else {
            dialog.status.cut(format!(
                "control {index} creation data runs past the resource"
            ));
            break;
        };
        at = next + 2 + usize::from(extra);
        if !dialog.status.keep(options) {
            continue;
        }
        let (class, class_ordinal) = match class {
            Some(NameOrOrdinal::Ordinal { ordinal }) => {
                (class_name(ordinal).map(str::to_owned), Some(ordinal))
            }
            Some(NameOrOrdinal::Text(text)) => (Some(text), None),
            None => (None, None),
        };
        dialog.controls.push(Control {
            id,
            class,
            class_ordinal,
            text,
            style,
            ex_style,
            x: i16_at(bytes, rect).unwrap(),
            y: i16_at(bytes, rect + 2).unwrap(),
            cx: i16_at(bytes, rect + 4).unwrap(),
            cy: i16_at(bytes, rect + 6).unwrap(),
        });
    }
    Ok(dialog)
}

// --- RT_MENU -----------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct MenuItem {
    pub depth: usize,
    pub popup: bool,
    /// The command ID (absent for a standard-template popup).
    pub id: Option<u32>,
    pub text: String,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Menu {
    pub extended: bool,
    pub items: Vec<MenuItem>,
    #[serde(flatten)]
    pub status: Status,
}

pub fn menu(bytes: &[u8], options: &DecodeOptions) -> Result<Menu, String> {
    let version = u16_at(bytes, 0).ok_or("menu header runs past the resource")?;
    let header = usize::from(u16_at(bytes, 2).ok_or("menu header runs past the resource")?);
    let mut menu = Menu {
        extended: version == 1,
        items: Vec::new(),
        status: Status::default(),
    };
    let mut budget = bytes.len() / 2 + 1;
    match version {
        0 => {
            let mut at = 4 + header;
            standard_menu(bytes, &mut at, 0, &mut menu, options, &mut budget);
        }
        1 => {
            let mut at = 4 + header;
            extended_menu(bytes, &mut at, 0, &mut menu, options, &mut budget);
        }
        other => return Err(format!("menu template version {other} is not 0 or 1")),
    }
    Ok(menu)
}

fn standard_menu(
    bytes: &[u8],
    at: &mut usize,
    depth: usize,
    menu: &mut Menu,
    options: &DecodeOptions,
    budget: &mut usize,
) {
    if depth >= MAX_NESTING {
        menu.status.cut("menu nesting exceeds 16 levels");
        return;
    }
    loop {
        if *budget == 0 {
            menu.status.cut("menu work budget exhausted");
            return;
        }
        *budget -= 1;
        let Some(flags) = u16_at(bytes, *at) else {
            menu.status.cut("menu item runs past the resource");
            return;
        };
        let popup = flags & 0x10 != 0;
        let mut cursor = *at + 2;
        let id = if popup {
            None
        } else {
            let Some(id) = u16_at(bytes, cursor) else {
                menu.status.cut("menu item ID runs past the resource");
                return;
            };
            cursor += 2;
            Some(u32::from(id))
        };
        let (text, next) = sz(bytes, cursor, bytes.len());
        if next <= *at {
            menu.status.cut("menu item makes no progress");
            return;
        }
        *at = next;
        if menu.status.keep(options) {
            menu.items.push(MenuItem {
                depth,
                popup,
                id,
                text,
                flags: u32::from(flags),
            });
        }
        if popup {
            standard_menu(bytes, at, depth + 1, menu, options, budget);
            if menu.status.partial {
                return;
            }
        }
        if flags & 0x80 != 0 {
            return;
        }
    }
}

fn extended_menu(
    bytes: &[u8],
    at: &mut usize,
    depth: usize,
    menu: &mut Menu,
    options: &DecodeOptions,
    budget: &mut usize,
) {
    if depth >= MAX_NESTING {
        menu.status.cut("menu nesting exceeds 16 levels");
        return;
    }
    loop {
        if *budget == 0 {
            menu.status.cut("menu work budget exhausted");
            return;
        }
        *budget -= 1;
        let start = *at;
        let (Some(kind), Some(_state), Some(id), Some(flags)) = (
            u32_at(bytes, start),
            u32_at(bytes, start + 4),
            u32_at(bytes, start + 8),
            u16_at(bytes, start + 12),
        ) else {
            menu.status.cut("menu item runs past the resource");
            return;
        };
        let (text, next) = sz(bytes, start + 14, bytes.len());
        let mut cursor = align4(next);
        let popup = flags & 0x01 != 0;
        if popup {
            cursor += 4; // dwHelpId
        }
        if cursor > bytes.len() {
            menu.status.cut("menu item runs past the resource");
            return;
        }
        *at = cursor;
        if menu.status.keep(options) {
            menu.items.push(MenuItem {
                depth,
                popup,
                id: Some(id),
                text,
                flags: kind,
            });
        }
        if popup {
            extended_menu(bytes, at, depth + 1, menu, options, budget);
            if menu.status.partial {
                return;
            }
        }
        if flags & 0x80 != 0 {
            return;
        }
    }
}

// --- MUI ---------------------------------------------------------------------

/// The MUI configuration resource (type "MUI", ID 1). The layout is the one
/// Windows writes (signature 0xFECDFECD); offsets in it are relative to the
/// resource start. Field names follow the layout, not an interpretation:
/// in a language-neutral main file the "main" lists name the types kept in
/// the main file and the "mui" lists the types moved to the `.mui`; in a
/// `.mui` file the "main" lists name the types the file itself holds.
#[derive(Debug, Clone, Serialize)]
pub struct MuiConfig {
    pub signature: u32,
    pub size: u32,
    pub version: u32,
    pub path_type: u32,
    /// Observed values: 0x11 in a language-neutral main file, 0x12 in a
    /// language-specific `.mui` file.
    pub file_type: u32,
    pub file_type_name: Option<&'static str>,
    pub system_attributes: u32,
    pub ultimate_fallback_location: u32,
    pub service_checksum: String,
    pub checksum: String,
    pub main_name_types: Vec<String>,
    pub main_id_types: Vec<u32>,
    pub mui_name_types: Vec<String>,
    pub mui_id_types: Vec<u32>,
    pub language: Option<String>,
    pub ultimate_fallback_language: Option<String>,
    pub diagnostics: Vec<String>,
}

pub fn mui(bytes: &[u8]) -> Result<MuiConfig, String> {
    let signature = u32_at(bytes, 0).ok_or("MUI resource shorter than its signature")?;
    if signature != 0xfecd_fecd {
        return Err(format!("MUI signature 0x{signature:08x} is not 0xfecdfecd"));
    }
    if bytes.len() < 0x84 {
        return Err(format!(
            "MUI resource of {} bytes is shorter than its 0x84-byte header",
            bytes.len()
        ));
    }
    let field = |at: usize| u32_at(bytes, at).unwrap();
    let declared = field(4);
    let limit = (declared as usize).min(bytes.len());
    let mut diagnostics = Vec::new();
    if declared as usize > bytes.len() {
        diagnostics.push(format!(
            "declared size 0x{declared:x} exceeds the resource's 0x{:x} bytes",
            bytes.len()
        ));
    }
    let names = [
        "main name types",
        "main ID types",
        "MUI name types",
        "MUI ID types",
        "language",
        "ultimate fallback language",
    ];
    let mut spans: [&[u8]; 6] = [&[]; 6];
    for (index, name) in names.iter().enumerate() {
        let at = 0x54 + index * 8;
        let (offset, size) = (field(at) as usize, field(at + 4) as usize);
        if size == 0 {
            continue;
        }
        match offset
            .checked_add(size)
            .filter(|&end| end <= limit && offset >= 0x84)
        {
            Some(end) => spans[index] = &bytes[offset..end],
            None => diagnostics.push(format!(
                "{name} (0x{size:x} bytes at 0x{offset:x}) lies outside the resource"
            )),
        }
    }
    let [main_names, main_ids, mui_names, mui_ids, language, fallback] = spans;
    let multi = |raw: &[u8]| -> Vec<String> {
        utf16(raw)
            .split('\0')
            .filter(|name| !name.is_empty())
            .take(1024)
            .map(str::to_owned)
            .collect()
    };
    let ids = |raw: &[u8]| -> Vec<u32> {
        raw.chunks_exact(4)
            .take(1024)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect()
    };
    let single = |raw: &[u8]| multi(raw).into_iter().next();
    let file_type = field(0x10);
    Ok(MuiConfig {
        signature,
        size: declared,
        version: field(8),
        path_type: field(0x0c),
        file_type,
        file_type_name: match file_type {
            0x11 => Some("language_neutral_main"),
            0x12 => Some("language_specific_mui"),
            _ => None,
        },
        system_attributes: field(0x14),
        ultimate_fallback_location: field(0x18),
        service_checksum: hex(&bytes[0x1c..0x2c]),
        checksum: hex(&bytes[0x2c..0x3c]),
        main_name_types: multi(main_names),
        main_id_types: ids(main_ids),
        mui_name_types: multi(mui_names),
        mui_id_types: ids(mui_ids),
        language: single(language),
        ultimate_fallback_language: single(fallback),
        diagnostics,
    })
}

// --- TYPELIB -----------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct TypeLib {
    pub size: usize,
    /// "MSFT", "SLTG" or `None` when neither signature is present.
    pub signature: Option<&'static str>,
    pub sha256: String,
}

pub fn type_lib(bytes: &[u8]) -> TypeLib {
    TypeLib {
        size: bytes.len(),
        signature: match bytes.get(..4) {
            Some(b"MSFT") => Some("MSFT"),
            Some(b"SLTG") => Some("SLTG"),
            _ => None,
        },
        sha256: hex(&Sha256::digest(bytes)),
    }
}

// --- RT_ICON / RT_BITMAP / RT_GROUP_ICON -------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ImageMeta {
    /// "png", "bitmapinfoheader" or "bitmapcoreheader".
    pub format: &'static str,
    pub width: i64,
    /// For an icon's DIB, the declared height covers the XOR and AND masks;
    /// this is half of it.
    pub height: i64,
    pub bits_per_pixel: Option<u16>,
    pub size: usize,
}

pub fn image_meta(bytes: &[u8], icon: bool) -> Result<ImageMeta, String> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let be = |at: usize| {
            bytes
                .get(at..at + 4)
                .map(|raw| u32::from_be_bytes(raw.try_into().unwrap()))
        };
        return Ok(ImageMeta {
            format: "png",
            width: i64::from(be(16).ok_or("PNG header runs past the resource")?),
            height: i64::from(be(20).ok_or("PNG header runs past the resource")?),
            bits_per_pixel: bytes.get(24).map(|&depth| u16::from(depth)),
            size: bytes.len(),
        });
    }
    let header = u32_at(bytes, 0).ok_or("no bitmap header")?;
    let (format, width, height, bits) = match header {
        12 => (
            "bitmapcoreheader",
            i64::from(u16_at(bytes, 4).ok_or("short header")?),
            i64::from(u16_at(bytes, 6).ok_or("short header")?),
            u16_at(bytes, 10),
        ),
        40.. => (
            "bitmapinfoheader",
            i64::from(u32_at(bytes, 4).ok_or("short header")? as i32),
            i64::from(u32_at(bytes, 8).ok_or("short header")? as i32),
            u16_at(bytes, 14),
        ),
        other => return Err(format!("bitmap header size {other} is not 12 or >= 40")),
    };
    Ok(ImageMeta {
        format,
        width,
        height: if icon { height / 2 } else { height },
        bits_per_pixel: bits,
        size: bytes.len(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupIconEntry {
    /// 0 means 256.
    pub width: u8,
    pub height: u8,
    pub colors: u8,
    pub planes: u16,
    pub bits_per_pixel: u16,
    pub bytes: u32,
    /// The RT_ICON (or RT_CURSOR) resource ID.
    pub id: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupIcon {
    /// 1 icon, 2 cursor.
    pub resource_type: u16,
    pub entries: Vec<GroupIconEntry>,
    #[serde(flatten)]
    pub status: Status,
}

pub fn group_icon(bytes: &[u8], options: &DecodeOptions) -> Result<GroupIcon, String> {
    let kind = u16_at(bytes, 2).ok_or("group icon header runs past the resource")?;
    let count = u16_at(bytes, 4).ok_or("group icon header runs past the resource")?;
    let mut group = GroupIcon {
        resource_type: kind,
        entries: Vec::new(),
        status: Status::default(),
    };
    for index in 0..usize::from(count) {
        let at = 6 + index * 14;
        let Some(raw) = bytes.get(at..at + 14) else {
            group
                .status
                .cut(format!("entry {index} of {count} runs past the resource"));
            break;
        };
        if !group.status.keep(options) {
            continue;
        }
        group.entries.push(GroupIconEntry {
            width: raw[0],
            height: raw[1],
            colors: raw[2],
            planes: u16_at(raw, 4).unwrap(),
            bits_per_pixel: u16_at(raw, 6).unwrap(),
            bytes: u32_at(raw, 8).unwrap(),
            id: u16_at(raw, 12).unwrap(),
        });
    }
    Ok(group)
}
