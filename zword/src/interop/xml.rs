//! A bounded, streaming XML reader for the interchange formats.
//!
//! It reads elements, attributes and text, and nothing else: no DTD is
//! processed, no entity is declared or expanded (only the five predefined
//! entities and numeric character references are decoded), no external
//! resource is opened. A `<!DOCTYPE ...>` is skipped and counted. Every tag,
//! text node, attribute count and nesting depth is bounded, so memory does
//! not grow with the input.

use std::io::Read;

use anyhow::{Result, bail};

/// Bytes of one tag (`<` to `>`).
pub const MAX_TAG_BYTES: usize = 1 << 20;
/// Bytes of one text node kept; the rest is skipped and counted.
pub const MAX_TEXT_BYTES: usize = 1 << 20;
pub const MAX_DEPTH: usize = 64;
pub const MAX_ATTRIBUTES: usize = 64;
const BUFFER: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A start tag. `empty` for `<a/>`, which has no matching `End`.
    Start {
        name: String,
        attributes: Vec<(String, String)>,
        empty: bool,
    },
    End {
        name: String,
    },
    /// Character data between tags (CDATA included), entities decoded.
    /// Whitespace-only text is not returned.
    Text(String),
}

/// What the reader skipped or cut, for the reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Notes {
    pub doctype_skipped: u64,
    pub unknown_entities: u64,
    pub texts_cut: u64,
    pub bytes_read: u64,
}

pub struct Reader<R: Read> {
    input: R,
    buffer: Vec<u8>,
    position: usize,
    filled: usize,
    eof: bool,
    stack: Vec<String>,
    pub notes: Notes,
    /// The byte limit of the whole input.
    limit: u64,
}

impl<R: Read> Reader<R> {
    pub fn new(input: R, limit: u64) -> Self {
        Self {
            input,
            buffer: vec![0; BUFFER],
            position: 0,
            filled: 0,
            eof: false,
            stack: Vec::new(),
            notes: Notes::default(),
            limit,
        }
    }

    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    fn fill(&mut self) -> Result<bool> {
        if self.position < self.filled {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        let read = loop {
            match self.input.read(&mut self.buffer) {
                Ok(read) => break read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        };
        self.position = 0;
        self.filled = read;
        self.notes.bytes_read += read as u64;
        if self.notes.bytes_read > self.limit {
            bail!("the file exceeds {} bytes", self.limit);
        }
        if read == 0 {
            self.eof = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn peek(&mut self) -> Result<Option<u8>> {
        Ok(if self.fill()? {
            Some(self.buffer[self.position])
        } else {
            None
        })
    }

    fn next_byte(&mut self) -> Result<Option<u8>> {
        let byte = self.peek()?;
        if byte.is_some() {
            self.position += 1;
        }
        Ok(byte)
    }

    /// Skip past `terminator` (at most 3 bytes). Returns whether it was
    /// found before the end of the input. Nothing is kept, so a long
    /// comment or processing instruction costs no memory.
    fn skip_until(&mut self, terminator: &[u8]) -> Result<bool> {
        let mut tail = [0u8; 3];
        let mut seen = 0usize;
        while let Some(byte) = self.next_byte()? {
            tail = [tail[1], tail[2], byte];
            seen += 1;
            if seen >= terminator.len() && tail[3 - terminator.len()..] == *terminator {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Skip a `<!DOCTYPE ...>` including an internal subset in brackets.
    fn skip_doctype(&mut self) -> Result<()> {
        let mut depth = 0usize;
        let mut quote: Option<u8> = None;
        let mut skipped = 0usize;
        let mut recent = [0u8; 3];
        while let Some(byte) = self.next_byte()? {
            skipped += 1;
            if skipped > MAX_TAG_BYTES * 16 {
                bail!("a DOCTYPE declaration exceeds {} bytes", MAX_TAG_BYTES * 16);
            }
            recent = [recent[1], recent[2], byte];
            if quote.is_none() && recent == *b"<!-" && self.peek()? == Some(b'-') {
                // A comment in the internal subset may hold quotes and
                // brackets: skip it whole.
                self.position += 1;
                if !self.skip_until(b"-->")? {
                    bail!("the file ends inside a comment");
                }
                recent = [0; 3];
                continue;
            }
            match (quote, byte) {
                (Some(open), _) if byte == open => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(byte),
                (None, b'[') => depth += 1,
                (None, b']') => depth = depth.saturating_sub(1),
                (None, b'>') if depth == 0 => return Ok(()),
                _ => {}
            }
        }
        bail!("the file ends inside a DOCTYPE declaration")
    }

    /// The next event, or `None` at the end of the input.
    pub fn next(&mut self) -> Result<Option<Event>> {
        loop {
            let Some(byte) = self.peek()? else {
                if let Some(open) = self.stack.last() {
                    bail!("the file ends inside element {open}");
                }
                return Ok(None);
            };
            if byte != b'<' {
                let mut raw = Vec::new();
                let mut cut = false;
                while let Some(byte) = self.peek()? {
                    if byte == b'<' {
                        break;
                    }
                    self.position += 1;
                    if raw.len() < MAX_TEXT_BYTES {
                        raw.push(byte);
                    } else {
                        cut = true;
                    }
                }
                if cut {
                    self.notes.texts_cut += 1;
                }
                if raw.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if self.stack.is_empty() {
                    bail!("text outside the document element");
                }
                return Ok(Some(Event::Text(self.decode(&raw))));
            }
            self.position += 1;
            let mut head = Vec::new();
            match self.peek()? {
                Some(b'?') => {
                    self.position += 1;
                    if !self.skip_until(b"?>")? {
                        bail!("the file ends inside a processing instruction");
                    }
                    continue;
                }
                Some(b'!') => {
                    self.position += 1;
                    // Comment, CDATA or a declaration (DOCTYPE, ENTITY).
                    let mut opener = Vec::new();
                    while opener.len() < 7 && opener != b"--" && opener != b"[CDATA[" {
                        match self.peek()? {
                            Some(byte) if !byte.is_ascii_whitespace() && byte != b'>' => {
                                opener.push(byte);
                                self.position += 1;
                            }
                            _ => break,
                        }
                    }
                    if opener == b"--" {
                        if !self.skip_until(b"-->")? {
                            bail!("the file ends inside a comment");
                        }
                        continue;
                    }
                    if opener == b"[CDATA[" {
                        let mut text = Vec::new();
                        let mut cut = false;
                        // read_until bails on overflow; read CDATA by hand.
                        let mut matched = 0;
                        loop {
                            let Some(byte) = self.next_byte()? else {
                                bail!("the file ends inside CDATA");
                            };
                            let want = b"]]>"[matched];
                            if byte == want {
                                matched += 1;
                                if matched == 3 {
                                    break;
                                }
                                continue;
                            }
                            // Only `]]` then `]` or `]` then not `]` gets
                            // here. `]]]`: one `]` is text, two may still
                            // end the section.
                            let flushed = if byte == b']' { 1 } else { matched };
                            for _ in 0..flushed {
                                if text.len() < MAX_TEXT_BYTES {
                                    text.push(b']');
                                } else {
                                    cut = true;
                                }
                            }
                            if byte == b']' {
                                matched = 2;
                            } else {
                                matched = 0;
                                if text.len() < MAX_TEXT_BYTES {
                                    text.push(byte);
                                } else {
                                    cut = true;
                                }
                            }
                        }
                        if cut {
                            self.notes.texts_cut += 1;
                        }
                        if self.stack.is_empty() {
                            bail!("CDATA outside the document element");
                        }
                        return Ok(Some(Event::Text(
                            String::from_utf8_lossy(&text).into_owned(),
                        )));
                    }
                    // `<!DOCTYPE`, or `<!ENTITY` and the like outside one:
                    // skipped whole, never interpreted.
                    self.notes.doctype_skipped += 1;
                    self.skip_doctype()?;
                    continue;
                }
                _ => {}
            }
            // A start or end tag. Read to `>` outside quotes.
            let mut quote: Option<u8> = None;
            loop {
                let Some(byte) = self.next_byte()? else {
                    bail!("the file ends inside a tag");
                };
                match (quote, byte) {
                    (Some(open), _) if byte == open => quote = None,
                    (None, b'"' | b'\'') => quote = Some(byte),
                    (None, b'>') => break,
                    (None, b'<') => bail!("a tag holds an unquoted <"),
                    _ => {}
                }
                if head.len() >= MAX_TAG_BYTES {
                    bail!("a tag exceeds {MAX_TAG_BYTES} bytes");
                }
                head.push(byte);
            }
            return self.tag(&head).map(Some);
        }
    }

    fn tag(&mut self, head: &[u8]) -> Result<Event> {
        if let Some(rest) = head.strip_prefix(b"/") {
            let name = String::from_utf8_lossy(rest.trim_ascii()).into_owned();
            match self.stack.pop() {
                Some(open) if open == name => return Ok(Event::End { name }),
                Some(open) => bail!("</{name}> closes <{open}>"),
                None => bail!("</{name}> closes nothing"),
            }
        }
        let (head, empty) = match head.strip_suffix(b"/") {
            Some(head) => (head, true),
            None => (head, false),
        };
        let name_end = head
            .iter()
            .position(|byte| byte.is_ascii_whitespace())
            .unwrap_or(head.len());
        let name = &head[..name_end];
        if name.is_empty() || !name.iter().all(|&b| is_name_byte(b)) {
            bail!("a tag has a malformed name");
        }
        let name = String::from_utf8_lossy(name).into_owned();
        let mut attributes = Vec::new();
        let mut rest = &head[name_end..];
        loop {
            rest = rest.trim_ascii_start();
            if rest.is_empty() {
                break;
            }
            let equals = rest
                .iter()
                .position(|&byte| byte == b'=')
                .ok_or_else(|| anyhow::anyhow!("an attribute of <{name}> has no value"))?;
            let key = rest[..equals].trim_ascii();
            if key.is_empty() || !key.iter().all(|&b| is_name_byte(b)) {
                bail!("an attribute of <{name}> has a malformed name");
            }
            rest = rest[equals + 1..].trim_ascii_start();
            let quote = *rest
                .first()
                .filter(|byte| matches!(byte, b'"' | b'\''))
                .ok_or_else(|| anyhow::anyhow!("an attribute of <{name}> is not quoted"))?;
            let close = rest[1..]
                .iter()
                .position(|&byte| byte == quote)
                .ok_or_else(|| anyhow::anyhow!("an attribute of <{name}> is not closed"))?;
            let value = self.decode(&rest[1..1 + close]);
            rest = &rest[close + 2..];
            if attributes.len() >= MAX_ATTRIBUTES {
                bail!("<{name}> has more than {MAX_ATTRIBUTES} attributes");
            }
            attributes.push((String::from_utf8_lossy(key).into_owned(), value));
        }
        if !empty {
            if self.stack.len() >= MAX_DEPTH {
                bail!("elements nest deeper than {MAX_DEPTH}");
            }
            self.stack.push(name.clone());
        }
        Ok(Event::Start {
            name,
            attributes,
            empty,
        })
    }

    /// Decode the predefined entities and character references. Any other
    /// entity is kept as written and counted: nothing is expanded.
    fn decode(&mut self, raw: &[u8]) -> String {
        let text = String::from_utf8_lossy(raw);
        if !text.contains('&') {
            return text.into_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = &*text;
        while let Some(at) = rest.find('&') {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            // Searched by byte: byte 12 can fall inside a character, where
            // slicing the text would panic. `;` is ASCII, so a position
            // found this way is a character boundary.
            let end = rest.as_bytes()[..rest.len().min(12)]
                .iter()
                .position(|&byte| byte == b';');
            let decoded = end.and_then(|end| {
                let entity = &rest[1..end];
                let character = match entity {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                        .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                character.map(|character| (character, end))
            });
            match decoded {
                Some((character, end)) => {
                    out.push(character);
                    rest = &rest[end + 1..];
                }
                None => {
                    self.notes.unknown_entities += 1;
                    out.push('&');
                    rest = &rest[1..];
                }
            }
        }
        out.push_str(rest);
        out
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':') || byte >= 0x80
}

/// The value of an attribute.
pub fn attribute<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(text: &str) -> Result<Vec<Event>> {
        let mut reader = Reader::new(text.as_bytes(), u64::MAX);
        let mut out = Vec::new();
        while let Some(event) = reader.next()? {
            out.push(event);
        }
        Ok(out)
    }

    /// Security review M4: the entity search sliced the text at byte 12,
    /// which panicked when that byte lay inside a character.
    #[test]
    fn an_ampersand_before_a_multibyte_character_is_text_not_a_panic() {
        // The character starts at byte 11 or 10 after the `&`, so byte 12
        // is its second, third or fourth byte.
        for filler in ["0123456789", "012345678"] {
            for wide in ["é", "€", "𝄞"] {
                let value = format!("&{filler}{wide};tail");
                let mut reader = Reader::new(value.as_bytes(), u64::MAX);
                assert_eq!(reader.decode(value.as_bytes()), value);
                // Reported as an entity that was not expanded.
                assert_eq!(reader.notes.unknown_entities, 1, "{value}");
                let document = format!("<A x='{value}'>{value}</A>");
                let found = events(&document).unwrap();
                assert!(matches!(
                    &found[0],
                    Event::Start { attributes, .. } if attributes[0].1 == value
                ));
            }
        }
        // A reference that does end within the window still decodes.
        let mut reader = Reader::new(&b""[..], u64::MAX);
        assert_eq!(reader.decode("&#xe9;é&amp;é".as_bytes()), "éé&é");
        assert_eq!(reader.notes.unknown_entities, 0);
    }

    #[test]
    fn reads_elements_attributes_and_text() {
        let found = events(
            "<?xml version=\"1.0\"?>\n<!-- c -> -- -->\n<A x='1' y=\"a&amp;b&#x41;\"><B/>t&lt;x<![CDATA[<raw>]]]]></A>",
        )
        .unwrap();
        assert_eq!(
            found,
            vec![
                Event::Start {
                    name: "A".into(),
                    attributes: vec![("x".into(), "1".into()), ("y".into(), "a&bA".into())],
                    empty: false
                },
                Event::Start {
                    name: "B".into(),
                    attributes: vec![],
                    empty: true
                },
                Event::Text("t<x".into()),
                Event::Text("<raw>]]".into()),
                Event::End { name: "A".into() },
            ]
        );
    }

    #[test]
    fn entities_are_never_expanded() {
        let text = "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;\">]>\
                    <A v=\"&lol2;\">&lol2;&xxe;</A>";
        let mut reader = Reader::new(text.as_bytes(), u64::MAX);
        let mut out = Vec::new();
        while let Some(event) = reader.next().unwrap() {
            out.push(event);
        }
        assert_eq!(reader.notes.doctype_skipped, 1);
        assert_eq!(reader.notes.unknown_entities, 3);
        assert_eq!(out[1], Event::Text("&lol2;&xxe;".into()));
    }

    #[test]
    fn malformed_and_hostile_input_fails_cleanly() {
        let deep = "<a>".repeat(MAX_DEPTH + 1);
        for bad in [
            "<a>",
            "<a></b>",
            "</a>",
            "<a b=1/>",
            "<a b='x/>",
            "<a <b>",
            "<!DOCTYPE a [",
            "<!-- never closed",
            "<![CDATA[x]]>",
            "text",
            deep.as_str(),
        ] {
            assert!(events(bad).is_err(), "{bad}");
        }
        let many = format!(
            "<a {}/>",
            (0..=MAX_ATTRIBUTES)
                .map(|i| format!("k{i}='v'"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert!(events(&many).is_err());
        // A huge tag is refused without reading it all into memory.
        let huge = format!("<a b='{}'/>", "x".repeat(MAX_TAG_BYTES + 10));
        assert!(events(&huge).is_err());
        // A huge text is cut, not kept whole.
        let long = format!("<a>{}</a>", "y".repeat(MAX_TEXT_BYTES + 10));
        let mut reader = Reader::new(long.as_bytes(), u64::MAX);
        let mut kept = 0;
        while let Some(event) = reader.next().unwrap() {
            if let Event::Text(text) = event {
                kept = text.len();
            }
        }
        assert_eq!(kept, MAX_TEXT_BYTES);
        assert_eq!(reader.notes.texts_cut, 1);
        // The size limit of the whole input.
        let mut reader = Reader::new(long.as_bytes(), 1000);
        assert!(std::iter::from_fn(|| reader.next().transpose()).any(|event| event.is_err()));
    }
}
