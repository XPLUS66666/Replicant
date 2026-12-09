//! Plain symbol lists: `nm`-style lines and CSV.
//!
//! `nm`: `address type name` or `address size type name`; a line without
//! an address (`U name`, undefined) is skipped. Type letters `T t W w i` are
//! functions, every other letter data. `#` lines are comments that may state
//! facts (`zword-image-base: 0x...`).
//!
//! CSV (RFC 4180 quoting; a quoted field may span lines): a header naming
//! the columns `address` (or `addr`, `ea`, `location`), `name` (or `label`,
//! `symbol`), `comment` (or `cmt`), `kind` (`function`, `global`, `data`,
//! `label`; or a Ghidra `type` column with `Function` and `Label`), and
//! `prototype` (or `signature`). Without a header the columns are
//! `address,name,comment`.

use std::io::Read;

use anyhow::Result;
use serde_json::json;

use super::model::{Address, Item, Lines, MAX_LINE_BYTES, Parsed, Place, header_fact, parse_hex};

pub fn read_nm(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<()> {
    let mut lines = Lines::new(input, limit);
    let mut line = String::new();
    while lines.next_line(&mut line)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            header_fact(parsed, trimmed);
            continue;
        }
        let mut fields = trimmed
            .splitn(4, char::is_whitespace)
            .filter(|f| !f.is_empty());
        let first = fields.next().unwrap_or("");
        let Some(address) = parse_hex(first) else {
            if first.len() == 1 && first.eq_ignore_ascii_case("u") {
                parsed
                    .skipped
                    .add("undefined", || json!({"line": lines.number}));
            } else {
                parsed
                    .skipped
                    .add("unreadable", || json!({"line": lines.number}));
            }
            continue;
        };
        // Re-split the rest so a demangled name keeps its spaces.
        let rest = trimmed[first.len()..].trim_start();
        let (kind, name) = match rest.split_once(char::is_whitespace) {
            Some((second, after)) if second.len() > 1 && parse_hex(second).is_some() => {
                // `address size type name`
                match after.trim_start().split_once(char::is_whitespace) {
                    Some((kind, name)) => (kind, name.trim()),
                    None => ("", ""),
                }
            }
            Some((kind, name)) => (kind, name.trim()),
            None => ("", ""),
        };
        if kind.len() != 1 || name.is_empty() {
            parsed
                .skipped
                .add("unreadable", || json!({"line": lines.number}));
            continue;
        }
        parsed.count("names");
        let letter = kind.as_bytes()[0];
        if letter.eq_ignore_ascii_case(&b'u') {
            parsed.skipped.add("undefined", || json!({"name": name}));
            continue;
        }
        parsed.push(Item::Name {
            address: Address::Absolute(address),
            name: name.to_owned(),
            function: Some(matches!(letter, b'T' | b't' | b'W' | b'w' | b'i')),
            source: Some(kind.to_owned()),
        });
    }
    if lines.long_lines > 0 {
        parsed.limit("line_too_long");
    }
    Ok(())
}

/// Fields one CSV row may have before the rest of its line is dropped (and
/// `csv_too_many_fields` reported). IDA and Ghidra symbol exports have at
/// most a dozen columns.
const MAX_CSV_FIELDS: usize = 64;

/// One CSV record being split, fed a line at a time. The quote state is
/// carried across lines, so a quoted field over many lines costs one pass
/// over its bytes; re-splitting the joined record at every line was
/// quadratic (finding B-F6). The record's length is bounded by the caller
/// ([`MAX_LINE_BYTES`]).
#[derive(Default)]
struct CsvRecord {
    fields: Vec<String>,
    field: String,
    quoted: bool,
    /// Bytes fed so far, with one per line break; zero between records.
    bytes: usize,
}

impl CsvRecord {
    /// Feed one line (without its end). `Some(fields)` when the record ends
    /// with it, `None` while a quoted field goes on to the next line.
    fn feed(&mut self, line: &str, truncated: &mut bool) -> Option<Vec<String>> {
        // Only an open quoted field continues a record, and that field
        // already started, so a continuation line is never at a field start.
        let mut at_start = !self.is_open();
        if self.is_open() {
            self.field.push('\n');
        }
        self.bytes = self.length_with(line);
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            #[cfg(test)]
            tests::CSV_STEPS.with(|steps| steps.set(steps.get() + 1));
            if self.quoted {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        self.field.push('"');
                    } else {
                        self.quoted = false;
                    }
                } else {
                    self.field.push(c);
                }
                continue;
            }
            match c {
                '"' if at_start => {
                    self.quoted = true;
                    at_start = false;
                }
                ',' => {
                    self.fields.push(std::mem::take(&mut self.field));
                    at_start = true;
                }
                _ => {
                    self.field.push(c);
                    at_start = false;
                }
            }
            if self.fields.len() > MAX_CSV_FIELDS {
                *truncated = true;
                return Some(self.take(false));
            }
        }
        if self.quoted {
            return None;
        }
        Some(self.take(true))
    }

    fn take(&mut self, last_field: bool) -> Vec<String> {
        let field = std::mem::take(&mut self.field);
        let mut fields = std::mem::take(&mut self.fields);
        if last_field {
            fields.push(field);
        }
        self.quoted = false;
        self.bytes = 0;
        fields
    }

    fn is_open(&self) -> bool {
        self.bytes > 0
    }

    /// The record's length once `line` is added.
    fn length_with(&self, line: &str) -> usize {
        if self.is_open() {
            self.bytes + 1 + line.len()
        } else {
            line.len()
        }
    }

    fn clear(&mut self) {
        self.take(false);
    }
}

#[derive(Default)]
struct Columns {
    address: usize,
    name: Option<usize>,
    comment: Option<usize>,
    kind: Option<usize>,
    prototype: Option<usize>,
    function_comment: Option<usize>,
    data_type: Option<usize>,
    end: Option<usize>,
}

fn header(fields: &[String]) -> Option<Columns> {
    let mut columns = Columns::default();
    let mut address = None;
    for (index, field) in fields.iter().enumerate() {
        match field.trim().to_ascii_lowercase().as_str() {
            "address" | "addr" | "ea" | "location" | "entry" | "entry point" => {
                address.get_or_insert(index);
            }
            "name" | "label" | "symbol" | "function name" => {
                columns.name.get_or_insert(index);
            }
            "comment" | "cmt" | "comments" => {
                columns.comment.get_or_insert(index);
            }
            "kind" | "type" | "symbol type" => {
                columns.kind.get_or_insert(index);
            }
            "prototype" | "signature" | "function signature" | "c_type" => {
                columns.prototype.get_or_insert(index);
            }
            "function_comment" | "function comment" => {
                columns.function_comment.get_or_insert(index);
            }
            "data_type" | "data type" => {
                columns.data_type.get_or_insert(index);
            }
            "end" => {
                columns.end.get_or_insert(index);
            }
            _ => {}
        }
    }
    columns.address = address?;
    Some(columns)
}

pub fn read_csv(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<()> {
    let mut lines = Lines::new(input, limit);
    let mut line = String::new();
    let mut record = CsvRecord::default();
    let mut too_many_fields = false;
    let mut columns: Option<Columns> = None;
    let mut first = true;
    while lines.next_line(&mut line)? {
        if !record.is_open() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                header_fact(parsed, trimmed);
                continue;
            }
            if trimmed.is_empty() {
                continue;
            }
        }
        if record.length_with(&line) > MAX_LINE_BYTES {
            parsed.limit("line_too_long");
            parsed.skipped.add(
                "unreadable",
                || json!({"line": lines.number, "why": "record too long"}),
            );
            record.clear();
            continue;
        }
        let Some(fields) = record.feed(&line, &mut too_many_fields) else {
            continue; // A quoted field goes on.
        };
        if first {
            first = false;
            if let Some(found) = header(&fields) {
                columns = Some(found);
                continue;
            }
            columns = Some(Columns {
                address: 0,
                name: Some(1),
                comment: Some(2),
                ..Columns::default()
            });
        }
        let columns = columns
            .as_ref()
            .expect("columns are set at the first record");
        let field = |index: Option<usize>| {
            index
                .and_then(|index| fields.get(index))
                .map(|text| text.trim())
                .filter(|text| !text.is_empty())
        };
        let Some(address) =
            field(Some(columns.address)).and_then(|text| super::ghidra_xml::address(text))
        else {
            parsed.skipped.add(
                "unreadable",
                || json!({"line": lines.number, "address": fields.get(columns.address)}),
            );
            continue;
        };
        parsed.count("rows");
        let function =
            field(columns.kind).and_then(|kind| match kind.to_ascii_lowercase().as_str() {
                "function" | "func" | "code" | "t" => Some(true),
                "global" | "data" | "label" | "d" => Some(false),
                _ => None,
            });
        if let Some(name) = field(columns.name) {
            parsed.count("names");
            parsed.push(Item::Name {
                address: Address::Absolute(address),
                name: name.to_owned(),
                function,
                source: field(columns.kind).map(str::to_owned),
            });
        }
        if let Some(comment) = field(columns.comment) {
            parsed.count("comments");
            parsed.push(Item::Comment {
                address: Address::Absolute(address),
                text: comment.to_owned(),
                // Without a function_comment column, a function row's
                // comment is the function's.
                place: if function == Some(true) && columns.function_comment.is_none() {
                    Place::Function
                } else {
                    Place::EndOfLine
                },
            });
        }
        if let Some(comment) = field(columns.function_comment) {
            parsed.count("comments");
            parsed.push(Item::Comment {
                address: Address::Absolute(address),
                text: comment.to_owned(),
                place: Place::Function,
            });
        }
        for column in [columns.prototype, columns.data_type] {
            if let Some(declaration) = field(column) {
                parsed.count("types");
                parsed.push(Item::Type {
                    address: Address::Absolute(address),
                    c: declaration.to_owned(),
                });
            }
        }
        // A function start: an `end` (or `unknown`), or a function row
        // without a name.
        let end = field(columns.end);
        if end.is_some() || (function == Some(true) && field(columns.name).is_none()) {
            parsed.count("functions");
            parsed.push(Item::Function {
                address: Address::Absolute(address),
                end: end.and_then(parse_hex),
            });
        }
    }
    if record.is_open() {
        parsed.warn("the file ends inside a quoted CSV field".to_owned());
        parsed.skipped.add(
            "unreadable",
            || json!({"line": lines.number, "why": "open quote"}),
        );
    }
    if too_many_fields {
        parsed.limit("csv_too_many_fields");
    }
    if lines.long_lines > 0 {
        parsed.limit("line_too_long");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nm_lines() {
        let text = "# zword-image-base: 0x400000\n\
                    0000000000401000 T main\n\
                    0000000000401100 0000000000000010 t helper\n\
                    0000000000404000 D g_table\n\
                    0000000000401200 W operator new(unsigned long)\n\
                                     U printf\n\
                    garbage\n";
        let mut parsed = Parsed::default();
        read_nm(text.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.stated_base, Some(0x400000));
        assert_eq!(parsed.items.len(), 4);
        assert_eq!(
            parsed.items[1],
            Item::Name {
                address: Address::Absolute(0x401100),
                name: "helper".into(),
                function: Some(true),
                source: Some("t".into())
            }
        );
        assert!(matches!(
            &parsed.items[2],
            Item::Name {
                function: Some(false),
                ..
            }
        ));
        assert!(
            matches!(&parsed.items[3], Item::Name { name, .. } if name == "operator new(unsigned long)")
        );
        assert_eq!(parsed.skipped.get("undefined"), 1);
        assert_eq!(parsed.skipped.get("unreadable"), 1);
    }

    #[test]
    fn reads_csv_with_and_without_header() {
        let text = "Location,Name,Type,Comment\n\
                    00401000,main,Function,\"entry, \"\"real\"\"\nsecond line\"\n\
                    ram:00404000,g_table,Label,\n\
                    EXTERNAL:00000001,printf,Function,\n";
        let mut parsed = Parsed::default();
        read_csv(text.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.items.len(), 3);
        assert_eq!(
            parsed.items[1],
            Item::Comment {
                address: Address::Absolute(0x401000),
                text: "entry, \"real\"\nsecond line".into(),
                place: Place::Function
            }
        );
        assert!(matches!(
            &parsed.items[2],
            Item::Name {
                function: Some(false),
                ..
            }
        ));
        assert_eq!(parsed.skipped.get("unreadable"), 1);
        let mut parsed = Parsed::default();
        read_csv("0x10,a,hello\n0x20,b\n".as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.items.len(), 3);
        let mut parsed = Parsed::default();
        read_csv(
            "0x10,\"never closed\n0x20,b\n".as_bytes(),
            u64::MAX,
            &mut parsed,
        )
        .unwrap();
        assert!(parsed.items.is_empty());
        assert_eq!(parsed.skipped.get("unreadable"), 1);
    }

    thread_local! {
        pub(super) static CSV_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn a_quoted_field_over_many_lines_is_parsed_in_one_pass() {
        // Finding B-F6: every line of an open quoted field re-parsed the
        // whole record, so n lines cost about n^2 / 2 character steps.
        let lines = 4000;
        let mut text = String::from("0x10,name,\"");
        for _ in 0..lines {
            text.push_str("a\n");
        }
        text.push_str("end\"\n0x20,next\n");
        CSV_STEPS.with(|steps| steps.set(0));
        let mut parsed = Parsed::default();
        read_csv(text.as_bytes(), u64::MAX, &mut parsed).unwrap();
        let steps = CSV_STEPS.with(|steps| steps.get());
        assert!(
            steps <= 2 * text.len() as u64,
            "{steps} steps for {} bytes",
            text.len()
        );
        assert_eq!(parsed.items.len(), 3);
        let expected = format!("{}end", "a\n".repeat(lines));
        assert!(
            matches!(&parsed.items[1], Item::Comment { text, .. } if *text == expected),
            "{:?}",
            parsed.items[1]
        );
        assert!(parsed.partial.is_empty());
    }

    /// The former whole-record splitter, kept as the reference.
    fn reference_fields(record: &str) -> Option<Vec<String>> {
        let (mut fields, mut field, mut quoted, mut at_start) =
            (Vec::new(), String::new(), false, true);
        let mut chars = record.chars().peekable();
        while let Some(c) = chars.next() {
            if quoted {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        quoted = false;
                    }
                } else {
                    field.push(c);
                }
                continue;
            }
            match c {
                '"' if at_start => {
                    quoted = true;
                    at_start = false;
                }
                ',' => {
                    fields.push(std::mem::take(&mut field));
                    at_start = true;
                }
                _ => {
                    field.push(c);
                    at_start = false;
                }
            }
            if fields.len() > 64 {
                return Some(fields);
            }
        }
        if quoted {
            return None;
        }
        fields.push(field);
        Some(fields)
    }

    #[test]
    fn the_line_fed_splitter_matches_the_whole_record_splitter() {
        let wide = format!("a{}", ",b".repeat(80));
        let wide_quoted = format!("\"x\ny\"{}", ",z".repeat(70));
        let cases = [
            "a,b,c",
            "\"a,b\",c",
            "\"a\"\"b\",\"\"",
            "x\"y,\"z\"w",
            "\"open\nstill\"\" open\nclosed\"tail,next",
            "\"\n\n\",",
            ",,,",
            "\"\"\"\"",
            "a,\"b\nc\"\"\nd\",\"e\"",
            &wide,
            &wide_quoted,
        ];
        for case in cases {
            let mut record = CsvRecord::default();
            let mut truncated = false;
            let mut got = None;
            for line in case.split('\n') {
                got = record.feed(line, &mut truncated);
                if got.is_some() {
                    break;
                }
            }
            assert_eq!(got, reference_fields(case), "{case:?}");
        }
    }

    #[test]
    fn csv_record_and_field_caps_are_reported() {
        // A quoted record longer than MAX_LINE_BYTES is dropped and reported,
        // and parsing resumes at the next line.
        let mut text = String::from("0x10,\"");
        let chunk = "x".repeat(64 * 1024);
        for _ in 0..(MAX_LINE_BYTES / chunk.len() + 1) {
            text.push_str(&chunk);
            text.push('\n');
        }
        text.push_str("0x20,after\n");
        let mut parsed = Parsed::default();
        read_csv(text.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert!(parsed.partial.contains(&"line_too_long".to_owned()));
        assert!(parsed.skipped.get("unreadable") >= 1);
        // More than 64 fields: the row keeps its first 65 and says so.
        let mut parsed = Parsed::default();
        let wide = format!("0x30,wide,c{}\n0x40,narrow\n", ",x".repeat(200));
        read_csv(wide.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert!(parsed.partial.contains(&"csv_too_many_fields".to_owned()));
        assert_eq!(parsed.items.len(), 3);
    }
}
