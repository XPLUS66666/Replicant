//! MAP files: IDA's Produce file > Create MAP file, and the map the MSVC
//! linker writes (`/MAP`), which IDA's writer imitates.
//!
//! The segment table (`Start Length Name Class`) gives segment numbers and
//! names; the `Publics by Value` and `Static symbols` sections give
//! `segment:offset name`, and in the MSVC form also the virtual address
//! (`Rva+Base`) and an `f` for functions. `Preferred load address is ...`
//! states the image base.

use std::io::Read;

use anyhow::Result;
use serde_json::json;

use super::model::{Address, Item, Lines, Parsed, header_fact, parse_hex};

#[derive(PartialEq)]
enum Section {
    Header,
    Segments,
    Symbols,
}

fn segment_offset(text: &str) -> Option<(u32, u64)> {
    let (segment, offset) = text.split_once(':')?;
    if segment.is_empty()
        || segment.len() > 8
        || !segment.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some((u32::from_str_radix(segment, 16).ok()?, parse_hex(offset)?))
}

pub fn read(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<()> {
    let mut lines = Lines::new(input, limit);
    let mut line = String::new();
    let mut section = Section::Header;
    while lines.next_line(&mut line)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Preferred load address is") {
            parsed.stated_base = parse_hex(rest);
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//") {
            header_fact(parsed, trimmed);
            continue;
        }
        if trimmed.starts_with("Start") && trimmed.contains("Length") {
            section = Section::Segments;
            continue;
        }
        if trimmed.starts_with("Address") && trimmed.contains("Publics by Value") {
            section = Section::Symbols;
            continue;
        }
        if trimmed.starts_with("Static symbols") {
            section = Section::Symbols;
            continue;
        }
        if trimmed.starts_with("Program entry point") || trimmed.starts_with("entry point at") {
            parsed.ignore("entry point");
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        let Some((segment, offset)) = fields.first().and_then(|first| segment_offset(first)) else {
            if section != Section::Header {
                parsed.ignore("unrecognized line");
            }
            continue;
        };
        match section {
            Section::Header => parsed.ignore("unrecognized line"),
            Section::Segments => {
                // `0001:00000000 00027000H .text CODE`
                if let Some(name) = fields.get(2)
                    && offset == 0
                    && fields
                        .get(1)
                        .is_some_and(|length| length.ends_with(['H', 'h']))
                {
                    parsed.count("segments");
                    parsed
                        .segments
                        .entry(segment)
                        .or_insert_with(|| name.chars().take(256).collect());
                }
            }
            Section::Symbols => {
                parsed.count("names");
                let Some(name) = fields.get(1) else {
                    parsed
                        .skipped
                        .add("unreadable", || json!({"line": lines.number}));
                    continue;
                };
                if segment == 0 {
                    parsed.skipped.add(
                        "external",
                        || json!({"name": name, "why": "absolute symbol (segment 0)"}),
                    );
                    continue;
                }
                // MSVC: `name  0000000140001000 f  object`.
                let virtual_address = fields
                    .get(2)
                    .filter(|text| text.len() >= 8)
                    .and_then(|text| parse_hex(text));
                let function = virtual_address.map(|_| fields.get(3) == Some(&"f"));
                let address = match virtual_address {
                    Some(address) => Address::Absolute(address),
                    None => Address::Segment {
                        index: segment,
                        name: parsed.segments.get(&segment).cloned(),
                        offset,
                    },
                };
                parsed.push(Item::Name {
                    address,
                    name: (*name).to_owned(),
                    function: function.filter(|&function| function),
                    source: None,
                });
            }
        }
    }
    if lines.long_lines > 0 {
        parsed.limit("line_too_long");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-written in the layout IDA documents for MAP files; not
    /// produced by IDA.
    pub const IDA_SAMPLE: &str = "
 Start         Length     Name                   Class
 0001:00000000 000027000H .text                   CODE
 0002:00000000 00000B000H .rdata                  DATA

  Address         Publics by Value

 0001:00000000       parse_header
 0001:00000040       helper
 0002:00000010       g_table

Program entry point at 0001:000009C0
";

    /// Hand-written in the layout of an MSVC linker map; not produced by a
    /// linker.
    pub const MSVC_SAMPLE: &str = " notepad

 Timestamp is 5e0b0000 (Tue Dec 31 00:00:00 2019)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 00001000H .text$mn                CODE

  Address         Publics by Value              Rva+Base               Lib:Object

 0000:00000000       __guard_flags              0000000000000000     <absolute>
 0001:00000000       ?parse@@YAHPEAD@Z          0000000140001000 f   main.obj
 0002:00000010       g_table                    0000000140029010     main.obj

 entry point at        0001:000009c0

 Static symbols

 0001:00000100       static_helper              0000000140001100 f   main.obj
";

    #[test]
    fn reads_ida_and_msvc_maps() {
        let mut parsed = Parsed::default();
        read(IDA_SAMPLE.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.stated_base, None);
        assert_eq!(parsed.segments.get(&2).map(String::as_str), Some(".rdata"));
        assert_eq!(parsed.items.len(), 3);
        assert_eq!(
            parsed.items[2],
            Item::Name {
                address: Address::Segment {
                    index: 2,
                    name: Some(".rdata".into()),
                    offset: 0x10
                },
                name: "g_table".into(),
                function: None,
                source: None
            }
        );
        let mut parsed = Parsed::default();
        read(MSVC_SAMPLE.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.stated_base, Some(0x140000000));
        assert_eq!(parsed.skipped.get("external"), 1);
        assert_eq!(parsed.items.len(), 3);
        assert_eq!(
            parsed.items[0],
            Item::Name {
                address: Address::Absolute(0x140001000),
                name: "?parse@@YAHPEAD@Z".into(),
                function: Some(true),
                source: None
            }
        );
        assert!(matches!(
            &parsed.items[1],
            Item::Name { function: None, .. }
        ));
    }

    #[test]
    fn hostile_maps_stay_bounded() {
        let long = format!(
            "  Address         Publics by Value\n 0001:00000000 {}\n 0001:00000010 ok\n",
            "x".repeat(super::super::model::MAX_LINE_BYTES + 5)
        );
        let mut parsed = Parsed::default();
        read(long.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.partial.contains(&"line_too_long".to_owned()));
        let mut parsed = Parsed::default();
        read(
            "  Address  Publics by Value\n zz:1 a\n 1:zz b\n 123456789:0 c\n 0001:00000000\n"
                .as_bytes(),
            u64::MAX,
            &mut parsed,
        )
        .unwrap();
        assert!(parsed.items.is_empty());
        let mut parsed = Parsed::default();
        assert!(read(IDA_SAMPLE.as_bytes(), 10, &mut parsed).is_err());
    }
}
