//! Bounded XML property list reader for BuildManifest.plist, Restore.plist,
//! per-component `.im4p.plist` digests and SHSH blobs.
//!
//! Binary plists are reported as unsupported. Limits: input size, nesting
//! depth and value count.

use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use quick_xml::{Reader, events::Event};

pub const MAX_PLIST_BYTES: usize = 32 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_VALUES: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    String(String),
    Integer(i128),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    Date(String),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Value::Data(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Integers, including the hexadecimal strings BuildManifest uses for
    /// chip and board IDs (`0x7000`).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Integer(value) => u64::try_from(*value).ok(),
            Value::String(text) => {
                let text = text.trim();
                match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    Some(hex) => u64::from_str_radix(hex, 16).ok(),
                    None => text.parse().ok(),
                }
            }
            _ => None,
        }
    }
}

enum Frame {
    Dict(Vec<(String, Value)>, Option<String>),
    Array(Vec<Value>),
    Scalar(&'static str, Vec<u8>),
    Key(Vec<u8>),
    Plist(Option<Value>),
}

pub fn is_binary_plist(bytes: &[u8]) -> bool {
    bytes.starts_with(b"bplist")
}

/// Parse an XML property list into a value tree.
pub fn parse(bytes: &[u8]) -> Result<Value> {
    ensure!(
        bytes.len() <= MAX_PLIST_BYTES,
        "property list exceeds {MAX_PLIST_BYTES} bytes"
    );
    if is_binary_plist(bytes) {
        bail!("binary property lists are not supported; only XML property lists are");
    }
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Frame> = Vec::new();
    let mut values = 0_usize;
    let mut result = None;
    loop {
        match reader.read_event()? {
            Event::Start(tag) => {
                ensure!(
                    stack.len() < MAX_DEPTH,
                    "property list nesting exceeds {MAX_DEPTH}"
                );
                values += 1;
                ensure!(values <= MAX_VALUES, "property list has too many values");
                if matches!(stack.last(), Some(Frame::Scalar(..) | Frame::Key(_))) {
                    bail!("nested markup in a property list scalar");
                }
                let frame = match tag.name().as_ref() {
                    b"plist" if stack.is_empty() && result.is_none() => Frame::Plist(None),
                    b"dict" => Frame::Dict(Vec::new(), None),
                    b"array" => Frame::Array(Vec::new()),
                    b"key" => Frame::Key(Vec::new()),
                    b"string" => Frame::Scalar("string", Vec::new()),
                    b"integer" => Frame::Scalar("integer", Vec::new()),
                    b"real" => Frame::Scalar("real", Vec::new()),
                    b"data" => Frame::Scalar("data", Vec::new()),
                    b"date" => Frame::Scalar("date", Vec::new()),
                    b"true" => Frame::Scalar("true", Vec::new()),
                    b"false" => Frame::Scalar("false", Vec::new()),
                    other => bail!(
                        "unexpected property list element <{}>",
                        String::from_utf8_lossy(other)
                    ),
                };
                ensure!(
                    !stack.is_empty() || matches!(frame, Frame::Plist(_)),
                    "expected a single <plist> root"
                );
                stack.push(frame);
            }
            Event::Text(text) => match stack.last_mut() {
                Some(Frame::Scalar(_, buffer) | Frame::Key(buffer)) => {
                    buffer.extend_from_slice(text.as_ref())
                }
                _ => ensure!(
                    text.iter().all(|byte| byte.is_ascii_whitespace()),
                    "unexpected text in a property list"
                ),
            },
            Event::CData(text) => {
                if let Some(Frame::Scalar(_, buffer) | Frame::Key(buffer)) = stack.last_mut() {
                    buffer.extend_from_slice(text.as_ref());
                }
            }
            Event::GeneralRef(reference) => {
                let Some(Frame::Scalar(_, buffer) | Frame::Key(buffer)) = stack.last_mut() else {
                    bail!("entity reference outside a property list scalar");
                };
                let name: &[u8] = &reference;
                let character = match name {
                    b"amp" => '&',
                    b"lt" => '<',
                    b"gt" => '>',
                    b"quot" => '"',
                    b"apos" => '\'',
                    _ => {
                        let text = std::str::from_utf8(name)?;
                        let code = if let Some(hex) = text.strip_prefix("#x") {
                            u32::from_str_radix(hex, 16)?
                        } else if let Some(decimal) = text.strip_prefix('#') {
                            decimal.parse()?
                        } else {
                            bail!("unknown entity &{text};");
                        };
                        char::from_u32(code)
                            .ok_or_else(|| anyhow::anyhow!("invalid character reference"))?
                    }
                };
                let mut encoded = [0; 4];
                buffer.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
            }
            Event::End(_) => {
                let Some(frame) = stack.pop() else {
                    bail!("unexpected property list closing tag");
                };
                let value = match frame {
                    Frame::Key(text) => {
                        let Some(Frame::Dict(_, pending)) = stack.last_mut() else {
                            bail!("<key> outside a <dict>");
                        };
                        ensure!(pending.is_none(), "two <key> elements without a value");
                        *pending = Some(String::from_utf8(text)?);
                        continue;
                    }
                    Frame::Plist(value) => {
                        result = Some(value.ok_or_else(|| anyhow::anyhow!("empty <plist>"))?);
                        continue;
                    }
                    Frame::Dict(entries, pending) => {
                        ensure!(pending.is_none(), "<dict> key without a value");
                        Value::Dict(entries)
                    }
                    Frame::Array(values) => Value::Array(values),
                    Frame::Scalar(kind, text) => scalar(kind, text)?,
                };
                match stack.last_mut() {
                    Some(Frame::Dict(entries, pending)) => {
                        let Some(key) = pending.take() else {
                            bail!("<dict> value without a <key>");
                        };
                        entries.push((key, value));
                    }
                    Some(Frame::Array(values)) => values.push(value),
                    Some(Frame::Plist(slot)) => {
                        ensure!(slot.is_none(), "<plist> holds more than one value");
                        *slot = Some(value);
                    }
                    _ => bail!("misplaced property list value"),
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(stack.is_empty(), "incomplete property list");
    result.ok_or_else(|| anyhow::anyhow!("no <plist> root"))
}

fn scalar(kind: &str, text: Vec<u8>) -> Result<Value> {
    Ok(match kind {
        "string" => Value::String(String::from_utf8(text)?),
        "integer" => {
            let text = String::from_utf8(text)?;
            let text = text.trim();
            Value::Integer(match text.strip_prefix("0x") {
                Some(hex) => i128::from_str_radix(hex, 16)?,
                None => text.parse()?,
            })
        }
        "real" => Value::Real(String::from_utf8(text)?.trim().parse()?),
        "data" => {
            let compact: Vec<u8> = text
                .into_iter()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect();
            Value::Data(STANDARD.decode(compact)?)
        }
        "date" => Value::Date(String::from_utf8(text)?),
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => bail!("unknown scalar kind"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_values_entities_and_data() -> Result<()> {
        let text = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>ApChipID</key><string>0x7000</string>
  <key>Count</key><integer>-3</integer>
  <key>Name</key><string>a &amp; b &#x41;</string>
  <key>Digest</key><data>
    s5p8qHtAofDTH6fxtrgMcJvQAIc=
  </data>
  <key>Flags</key><array><true/><false/><real>1.5</real></array>
  <key>Empty</key><dict/>
</dict></plist>"#;
        let value = parse(text)?;
        assert_eq!(value.get("ApChipID").unwrap().as_u64(), Some(0x7000));
        assert_eq!(value.get("Count"), Some(&Value::Integer(-3)));
        assert_eq!(value.get("Name").unwrap().as_str(), Some("a & b A"));
        // base64 of the bytes b3 9a 7c a8 ...
        assert_eq!(
            value.get("Digest").unwrap().as_data().unwrap()[..2],
            [0xb3, 0x9a]
        );
        assert_eq!(
            value.get("Flags").unwrap().as_array().unwrap()[..2],
            [Value::Bool(true), Value::Bool(false)]
        );
        assert_eq!(value.get("Empty"), Some(&Value::Dict(Vec::new())));
        for bad in [
            &b"<plist><dict><key>a</key></dict></plist>"[..],
            b"<plist><dict><string>x</string></dict></plist>",
            b"<plist><string><dict/></string></plist>",
            b"<dict/>",
            b"bplist00",
            b"<plist><string>&bogus;</string></plist>",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let deep = format!(
            "<plist>{}{}</plist>",
            "<array>".repeat(100),
            "</array>".repeat(100)
        );
        assert!(parse(deep.as_bytes()).is_err());
        Ok(())
    }
}
