//! What a reader of an interchange file returns: the statements of another
//! tool, before they are placed in zword's image.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read},
};

use anyhow::{Result, bail};
use serde_json::{Value, json};

/// Examples kept per skip reason.
pub const MAX_EXAMPLES: usize = 16;
/// Distinct ignored statement or element names counted one by one.
const MAX_IGNORED_NAMES: usize = 64;
/// Items one file may yield (the annotation set's bound).
pub const MAX_ITEMS: usize = crate::annotations::MAX_ENTRIES;
/// Bytes of one line or statement.
pub const MAX_LINE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    Idc,
    Map,
    GhidraXml,
    Symbols,
    Csv,
    IdaPython,
    GhidraScript,
}

impl Format {
    pub fn id(self) -> &'static str {
        match self {
            Self::Idc => "idc",
            Self::Map => "map",
            Self::GhidraXml => "ghidra_xml",
            Self::Symbols => "symbols",
            Self::Csv => "csv",
            Self::IdaPython => "idapython",
            Self::GhidraScript => "ghidra_script",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(
            match text.trim().to_ascii_lowercase().replace('-', "_").as_str() {
                "idc" => Self::Idc,
                "map" => Self::Map,
                "ghidra_xml" | "xml" => Self::GhidraXml,
                "symbols" | "nm" | "symbol_list" => Self::Symbols,
                "csv" => Self::Csv,
                "idapython" | "ida_python" | "ida" | "py" => Self::IdaPython,
                "ghidra_script" | "ghidra_java" | "ghidra" | "java" => Self::GhidraScript,
                other => bail!(
                    "unknown format {other:?}: import takes idc, map, ghidra_xml, symbols or csv; \
                 export takes idapython, ghidra_script, map, symbols or csv"
                ),
            },
        )
    }

    pub fn importable(self) -> bool {
        !matches!(self, Self::IdaPython | Self::GhidraScript)
    }
}

/// An address as the file states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A virtual address in the file's image base.
    Absolute(u64),
    /// `segment:offset` of a map file without a virtual address column:
    /// placed by the image's section of that number or name.
    Segment {
        index: u32,
        name: Option<String>,
        offset: u64,
    },
}

/// Where a comment sits. The order of the variants is the order in which
/// several comments at one address are joined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    Anterior,
    Pre,
    Plate,
    EndOfLine,
    Repeatable,
    Posterior,
    Post,
    /// A comment on the function that starts at the address.
    Function,
    FunctionRepeatable,
}

impl Place {
    pub fn is_function(self) -> bool {
        matches!(self, Self::Function | Self::FunctionRepeatable)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Name {
        address: Address,
        name: String,
        /// The file says the address is (true) or is not (false) a function.
        function: Option<bool>,
        /// Ghidra's SOURCE_TYPE, nm's type letter.
        source: Option<String>,
    },
    Comment {
        address: Address,
        text: String,
        place: Place,
    },
    Function {
        address: Address,
        end: Option<u64>,
    },
    /// A type applied at an address: a prototype at a function, else a
    /// data type.
    Type {
        address: Address,
        c: String,
    },
    Struct {
        name: String,
        value: Value,
    },
}

#[derive(Debug, Clone)]
pub struct StatedSection {
    pub name: String,
    pub address: u64,
    pub size: u64,
}

/// What one reader got from a file.
#[derive(Debug, Default)]
pub struct Parsed {
    pub stated_base: Option<u64>,
    pub stated_sha256: Option<String>,
    pub stated_md5: Option<String>,
    pub stated_binary_id: Option<String>,
    pub items: Vec<Item>,
    pub sections: Vec<StatedSection>,
    /// Map segments of the header: number to name.
    pub segments: BTreeMap<u32, String>,
    /// Typedefs the file defines: name to the target type as written.
    /// `None` when the file gives one name two different targets.
    pub typedefs: BTreeMap<String, Option<String>>,
    /// Counts of what was read, by name.
    pub read: BTreeMap<&'static str, u64>,
    /// Statements or elements read and not used, by name.
    pub ignored: BTreeMap<String, u64>,
    pub ignored_other: u64,
    pub skipped: Skips,
    /// Input limits that were hit.
    pub partial: Vec<String>,
    pub warnings: Vec<String>,
}

impl Parsed {
    pub fn count(&mut self, what: &'static str) {
        *self.read.entry(what).or_default() += 1;
    }

    pub fn ignore(&mut self, what: &str) {
        if let Some(count) = self.ignored.get_mut(what) {
            *count += 1;
        } else if self.ignored.len() < MAX_IGNORED_NAMES {
            self.ignored.insert(what.chars().take(64).collect(), 1);
        } else {
            self.ignored_other += 1;
        }
    }

    /// Keep an item. `false` when the item bound is reached.
    pub fn push(&mut self, item: Item) -> bool {
        if self.items.len() >= MAX_ITEMS {
            self.limit("max_items");
            return false;
        }
        self.items.push(item);
        true
    }

    pub fn limit(&mut self, what: &str) {
        if !self.partial.iter().any(|known| known == what) {
            self.partial.push(what.to_owned());
        }
    }

    pub fn warn(&mut self, warning: String) {
        if self.warnings.len() < MAX_EXAMPLES {
            self.warnings.push(warning);
        }
    }
}

/// Entries left out, by reason, with a few examples each.
#[derive(Debug, Default, Clone)]
pub struct Skips {
    reasons: BTreeMap<&'static str, (u64, Vec<Value>)>,
}

impl Skips {
    pub fn add(&mut self, reason: &'static str, example: impl FnOnce() -> Value) {
        let (count, examples) = self.reasons.entry(reason).or_default();
        *count += 1;
        if examples.len() < MAX_EXAMPLES {
            examples.push(example());
        }
    }

    pub fn total(&self) -> u64 {
        self.reasons.values().map(|(count, _)| count).sum()
    }

    pub fn get(&self, reason: &str) -> u64 {
        self.reasons.get(reason).map_or(0, |(count, _)| *count)
    }

    pub fn merge(&mut self, other: Skips) {
        for (reason, (count, examples)) in other.reasons {
            let (mine, kept) = self.reasons.entry(reason).or_default();
            *mine += count;
            for example in examples {
                if kept.len() < MAX_EXAMPLES {
                    kept.push(example);
                }
            }
        }
    }

    pub fn counts_json(&self) -> Value {
        Value::Object(
            self.reasons
                .iter()
                .map(|(reason, (count, _))| ((*reason).to_owned(), json!(count)))
                .collect(),
        )
    }

    pub fn examples_json(&self) -> Value {
        Value::Object(
            self.reasons
                .iter()
                .map(|(reason, (_, examples))| ((*reason).to_owned(), json!(examples)))
                .collect(),
        )
    }
}

/// A bounded line reader: lines of at most [`MAX_LINE_BYTES`], the whole
/// input at most `limit` bytes. A longer line is skipped and reported.
pub struct Lines<R: Read> {
    reader: BufReader<R>,
    limit: u64,
    read: u64,
    pub number: u64,
    pub long_lines: u64,
}

impl<R: Read> Lines<R> {
    pub fn new(input: R, limit: u64) -> Self {
        Self {
            reader: BufReader::with_capacity(64 * 1024, input),
            limit,
            read: 0,
            number: 0,
            long_lines: 0,
        }
    }

    /// The next line without its end (`\n` or `\r\n`), lossily decoded.
    pub fn next_line(&mut self, line: &mut String) -> Result<bool> {
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            let mut long = false;
            loop {
                let available = match self.reader.fill_buf() {
                    Ok(available) => available,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                if available.is_empty() {
                    if bytes.is_empty() && !long {
                        return Ok(false);
                    }
                    break;
                }
                let (chunk, done) = match available.iter().position(|&byte| byte == b'\n') {
                    Some(at) => (&available[..=at], true),
                    None => (available, false),
                };
                let used = chunk.len();
                if bytes.len() + used <= MAX_LINE_BYTES + 1 {
                    bytes.extend_from_slice(chunk);
                } else {
                    long = true;
                }
                self.reader.consume(used);
                self.read += used as u64;
                if self.read > self.limit {
                    bail!("the file exceeds {} bytes", self.limit);
                }
                if done {
                    break;
                }
            }
            self.number += 1;
            if long {
                self.long_lines += 1;
                continue;
            }
            while matches!(bytes.last(), Some(b'\n' | b'\r')) {
                bytes.pop();
            }
            line.clear();
            line.push_str(&String::from_utf8_lossy(&bytes));
            return Ok(true);
        }
    }
}

/// Parse a hexadecimal address: `0x`, `0X` or bare digits, with an optional
/// `h`/`H` suffix and a Ghidra `space:` prefix for the default space.
pub fn parse_hex(text: &str) -> Option<u64> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let text = text
        .strip_suffix('h')
        .or_else(|| text.strip_suffix('H'))
        .unwrap_or(text);
    if text.is_empty() || text.len() > 16 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

/// A SHA-256 written as 64 hexadecimal digits, lowercased.
pub fn sha256_text(text: &str) -> Option<String> {
    let text = text.trim();
    (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

/// Header facts any text format may state in a comment line:
/// `zword-image-base: 0x...`, `zword-binary-id: <sha256>`, IDA's
/// `Imagebase : <hex>`, `Input SHA256 : <hex>`, `Input MD5 : <hex>`.
pub fn header_fact(parsed: &mut Parsed, comment: &str) {
    let Some((key, value)) = comment.split_once(':') else {
        return;
    };
    let key = key
        .trim()
        .trim_start_matches(['#', '/', ';', ' '])
        .trim()
        .to_ascii_lowercase();
    let value = value.trim();
    match key.as_str() {
        "zword-image-base" | "imagebase" | "image base" | "image_base" => {
            if parsed.stated_base.is_none() {
                parsed.stated_base = parse_hex(value.split_whitespace().next().unwrap_or(""));
            }
        }
        "zword-binary-id" => parsed.stated_binary_id = sha256_text(value),
        "input sha256" | "sha256" | "zword-sha256" => {
            if parsed.stated_sha256.is_none() {
                parsed.stated_sha256 = sha256_text(value);
            }
        }
        "input md5" | "md5" => parsed.stated_md5 = Some(value.chars().take(32).collect()),
        _ => {}
    }
}
