//! Objective-C type encodings (`@encode`, method type strings) decoded into
//! C-like text.
//!
//! Grammar from the Objective-C runtime programming guide ("Type
//! Encodings") and `<objc/runtime.h>`. A method type string is the return
//! type and then every argument type, each followed by its frame offset;
//! the first two arguments are the receiver (`@`) and the selector (`:`).
//! Anything the grammar does not cover gives `None`, never a guess.

/// Longest encoding decoded.
const MAX_ENCODING: usize = 2_048;
/// Deepest nesting of pointers, arrays and aggregates followed.
const MAX_DEPTH: usize = 16;

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn digits(&mut self) -> Option<u64> {
        let start = self.at;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.at += 1;
        }
        if self.at == start {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .ok()?
            .parse()
            .ok()
    }

    fn skip_offset(&mut self) {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let _ = self.digits();
    }
}

/// Decode one type at the cursor.
fn decode_type(cursor: &mut Cursor<'_>, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut qualifiers = Vec::new();
    loop {
        let qualifier = match cursor.peek()? {
            b'r' => "const",
            b'n' => "in",
            b'N' => "inout",
            b'o' => "out",
            b'O' => "bycopy",
            b'R' => "byref",
            b'V' => "oneway",
            b'A' => "_Atomic",
            b'j' => "_Complex",
            _ => break,
        };
        qualifiers.push(qualifier);
        cursor.at += 1;
    }
    let base = match cursor.next()? {
        b'c' => "char".to_owned(),
        b'i' => "int".to_owned(),
        b's' => "short".to_owned(),
        // `l` is 32 bits in an encoding, even on LP64.
        b'l' => "int32_t".to_owned(),
        b'q' => "long long".to_owned(),
        b'C' => "unsigned char".to_owned(),
        b'I' => "unsigned int".to_owned(),
        b'S' => "unsigned short".to_owned(),
        b'L' => "uint32_t".to_owned(),
        b'Q' => "unsigned long long".to_owned(),
        b't' => "__int128".to_owned(),
        b'T' => "unsigned __int128".to_owned(),
        b'f' => "float".to_owned(),
        b'd' => "double".to_owned(),
        b'D' => "long double".to_owned(),
        b'B' => "BOOL".to_owned(),
        b'v' => "void".to_owned(),
        b'*' => "char *".to_owned(),
        b'#' => "Class".to_owned(),
        b':' => "SEL".to_owned(),
        b'@' => match cursor.peek() {
            Some(b'?') => {
                cursor.at += 1;
                "id /* block */".to_owned()
            }
            Some(b'"') => {
                cursor.at += 1;
                let start = cursor.at;
                while cursor.peek()? != b'"' {
                    cursor.at += 1;
                }
                let name = std::str::from_utf8(&cursor.bytes[start..cursor.at]).ok()?;
                cursor.at += 1;
                if let Some(protocols) = name.strip_prefix('<') {
                    format!("id<{}", protocols.replace("><", ", "))
                } else if let Some((class, protocols)) = name.split_once('<') {
                    format!("{class}<{} *", protocols.replace("><", ", "))
                } else if name.is_empty() {
                    "id".to_owned()
                } else {
                    format!("{name} *")
                }
            }
            _ => "id".to_owned(),
        },
        b'^' => {
            let inner = decode_type(cursor, depth + 1)?;
            if inner.ends_with('*') {
                format!("{inner}*")
            } else {
                format!("{inner} *")
            }
        }
        b'[' => {
            let count = cursor.digits()?;
            let inner = decode_type(cursor, depth + 1)?;
            if cursor.next()? != b']' {
                return None;
            }
            format!("{inner}[{count}]")
        }
        open @ (b'{' | b'(') => {
            let close = if open == b'{' { b'}' } else { b')' };
            let keyword = if open == b'{' { "struct" } else { "union" };
            let start = cursor.at;
            while !matches!(cursor.peek()?, b'=' | b'}' | b')') {
                cursor.at += 1;
            }
            let name = std::str::from_utf8(&cursor.bytes[start..cursor.at]).ok()?;
            if cursor.peek() == Some(b'=') {
                cursor.at += 1;
                // Members, possibly named (`"field"type`), are skipped: the
                // aggregate is shown by its tag.
                while cursor.peek()? != close {
                    if cursor.peek() == Some(b'"') {
                        cursor.at += 1;
                        while cursor.peek()? != b'"' {
                            cursor.at += 1;
                        }
                        cursor.at += 1;
                    }
                    decode_type(cursor, depth + 1)?;
                }
            }
            if cursor.next()? != close {
                return None;
            }
            if name.is_empty() || name == "?" {
                format!("{keyword} /* anonymous */")
            } else {
                format!("{keyword} {name}")
            }
        }
        b'b' => {
            let bits = cursor.digits()?;
            format!("unsigned int /* : {bits} */")
        }
        _ => return None,
    };
    if qualifiers.is_empty() {
        Some(base)
    } else {
        Some(format!("{} {base}", qualifiers.join(" ")))
    }
}

/// The C-like text of one encoded type (`@encode`, an ivar or property
/// type), or `None` when it is not fully understood.
pub fn decode(encoding: &str) -> Option<String> {
    if encoding.len() > MAX_ENCODING {
        return None;
    }
    let mut cursor = Cursor {
        bytes: encoding.as_bytes(),
        at: 0,
    };
    let text = decode_type(&mut cursor, 0)?;
    (cursor.at == encoding.len()).then_some(text)
}

/// The types of a method type string: the return type and every argument
/// type, receiver and selector included.
pub fn method_types(types: &str) -> Option<Vec<String>> {
    if types.len() > MAX_ENCODING {
        return None;
    }
    let mut cursor = Cursor {
        bytes: types.as_bytes(),
        at: 0,
    };
    let mut out = Vec::new();
    while cursor.peek().is_some() {
        out.push(decode_type(&mut cursor, 0)?);
        cursor.skip_offset();
        if out.len() > 64 {
            return None;
        }
    }
    (out.len() >= 3).then_some(out)
}

/// A readable signature for `-[Class selector]` with method type string
/// `types`: `- (ret)part1:(type)arg1 part2:(type)arg2`. `None` when the
/// types do not decode or disagree with the selector's argument count.
pub fn method_signature(class_method: bool, selector: &str, types: &str) -> Option<String> {
    let decoded = method_types(types)?;
    let arguments = selector.matches(':').count();
    if decoded.len() != arguments + 3 || decoded[2] != "SEL" {
        return None;
    }
    let sign = if class_method { '+' } else { '-' };
    let mut out = format!("{sign} ({})", decoded[0]);
    if arguments == 0 {
        out.push_str(selector);
        return Some(out);
    }
    for (index, part) in selector.split_inclusive(':').enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("{part}({})arg{}", decoded[3 + index], index + 1),
        );
    }
    Some(out)
}

/// Number of explicit arguments of a selector: one per colon.
pub fn selector_arguments(selector: &str) -> usize {
    selector.matches(':').count()
}
