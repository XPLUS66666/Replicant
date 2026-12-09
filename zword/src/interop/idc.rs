//! IDA's IDC export (File > Produce file > Create IDC file), read as data.
//!
//! The file is a C-like program. Nothing in it is run: a lexer splits it
//! into statements, and only these calls are read, with literal arguments:
//!
//! - names: `set_name(ea, name[, flags])`, `MakeName(ea, name)`,
//!   `MakeNameEx(ea, name, flags)`;
//! - comments: `set_cmt(ea, text, repeatable)`, `MakeComm(ea, text)`,
//!   `MakeRptCmt(ea, text)`, `update_extra_cmt(ea, E_PREV|E_NEXT + n,
//!   text)`, `ExtLinA(ea, n, text)`, `ExtLinB(ea, n, text)`;
//! - function comments: `set_func_cmt(ea, text, repeatable)`,
//!   `SetFunctionCmt(ea, text, repeatable)`;
//! - functions: `add_func(start[, end])`, `MakeFunction(start[, end])`;
//! - types: `SetType(ea, decl)`, `apply_type(ea, parse_decl(decl, flags)
//!   [, flags])`.
//!
//! An argument is a number, a string (adjacent strings join), a variable
//! assigned a number earlier in the file (`x = 0X401000`), `E_PREV` or
//! `E_NEXT`, or a sum of those. Anything else makes the statement unread
//! and counted. Header comments may state facts (`Input SHA256 : ...`,
//! `zword-image-base: 0x...`).

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read},
};

use anyhow::{Result, bail};
use serde_json::json;

use super::model::{Address, Item, MAX_LINE_BYTES, Parsed, Place, header_fact};

const MAX_DEPTH: usize = 32;
/// Tokens of one statement.
const MAX_TOKENS: usize = 4096;
/// Variables remembered (IDA uses one, `x`).
const MAX_VARIABLES: usize = 256;
/// Header comments looked at for facts.
const MAX_HEADER_COMMENTS: usize = 256;
const E_PREV: u64 = 1000;
const E_NEXT: u64 = 2000;
const BADADDR32: u64 = 0xffff_ffff;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(u64),
    Str(Vec<u8>),
    Punct(u8),
}

struct Lexer<R: Read> {
    input: BufReader<R>,
    limit: u64,
    read: u64,
    peeked: Option<u8>,
    at_line_start: bool,
    comments_seen: usize,
    line: u64,
}

impl<R: Read> Lexer<R> {
    fn byte(&mut self) -> Result<Option<u8>> {
        if let Some(byte) = self.peeked.take() {
            return Ok(Some(byte));
        }
        let available = loop {
            match self.input.fill_buf() {
                Ok(available) => break available,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let Some(&byte) = available.first() else {
            return Ok(None);
        };
        self.input.consume(1);
        self.read += 1;
        if self.read > self.limit {
            bail!("the file exceeds {} bytes", self.limit);
        }
        if byte == b'\n' {
            self.line += 1;
        }
        Ok(Some(byte))
    }

    fn peek(&mut self) -> Result<Option<u8>> {
        if self.peeked.is_none() {
            self.peeked = self.byte()?;
        }
        Ok(self.peeked)
    }

    /// Read to the end of the line, keeping at most `MAX_LINE_BYTES`.
    fn rest_of_line(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(byte) = self.byte()? {
            if byte == b'\n' {
                break;
            }
            if out.len() < MAX_LINE_BYTES {
                out.push(byte);
            }
        }
        Ok(out)
    }

    fn next(&mut self, parsed: &mut Parsed) -> Result<Option<Token>> {
        loop {
            let Some(byte) = self.byte()? else {
                return Ok(None);
            };
            let line_start = std::mem::replace(&mut self.at_line_start, byte == b'\n');
            match byte {
                b'\n' => continue,
                _ if byte.is_ascii_whitespace() => {
                    self.at_line_start = line_start;
                    continue;
                }
                b'#' if line_start => {
                    // A preprocessor line: `#include`, `#define`. Not read.
                    self.rest_of_line()?;
                    self.at_line_start = true;
                    continue;
                }
                b'/' if self.peek()? == Some(b'/') => {
                    self.peeked = None;
                    let text = self.rest_of_line()?;
                    self.at_line_start = true;
                    if self.comments_seen < MAX_HEADER_COMMENTS {
                        self.comments_seen += 1;
                        header_fact(parsed, &String::from_utf8_lossy(&text));
                    }
                    continue;
                }
                b'/' if self.peek()? == Some(b'*') => {
                    self.peeked = None;
                    let mut last = 0;
                    loop {
                        match self.byte()? {
                            None => bail!("the file ends inside a /* comment"),
                            Some(b'/') if last == b'*' => break,
                            Some(byte) => last = byte,
                        }
                    }
                    continue;
                }
                b'"' | b'\'' => return self.string(byte).map(|text| Some(Token::Str(text))),
                b'0'..=b'9' => return self.number(byte).map(|number| Some(Token::Number(number))),
                _ if byte.is_ascii_alphabetic() || byte == b'_' => {
                    let mut name = vec![byte];
                    while let Some(next) = self.peek()? {
                        if !(next.is_ascii_alphanumeric() || next == b'_') {
                            break;
                        }
                        self.peeked = None;
                        if name.len() < 256 {
                            name.push(next);
                        }
                    }
                    return Ok(Some(Token::Ident(
                        String::from_utf8_lossy(&name).into_owned(),
                    )));
                }
                _ => return Ok(Some(Token::Punct(byte))),
            }
        }
    }

    fn number(&mut self, first: u8) -> Result<u64> {
        let mut digits = vec![first];
        while let Some(next) = self.peek()? {
            if !next.is_ascii_alphanumeric() {
                break;
            }
            self.peeked = None;
            if digits.len() > 40 {
                bail!("a number is too long (line {})", self.line + 1);
            }
            digits.push(next);
        }
        let text = String::from_utf8_lossy(&digits);
        let text = text.trim_end_matches(['L', 'l', 'U', 'u']);
        let parsed = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16)
        } else if text.len() > 1 && text.starts_with('0') {
            u64::from_str_radix(&text[1..], 8)
        } else {
            text.parse()
        };
        parsed.map_err(|_| anyhow::anyhow!("malformed number {text:?} (line {})", self.line + 1))
    }

    fn string(&mut self, quote: u8) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let Some(byte) = self.byte()? else {
                bail!("the file ends inside a string");
            };
            if byte == quote {
                return Ok(out);
            }
            if byte == b'\n' {
                bail!("a string is not closed on its line (line {})", self.line);
            }
            let value = if byte == b'\\' {
                let Some(escape) = self.byte()? else {
                    bail!("the file ends inside a string");
                };
                match escape {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'a' => 7,
                    b'b' => 8,
                    b'f' => 12,
                    b'v' => 11,
                    b'x' => {
                        let mut value = 0u32;
                        let mut count = 0;
                        while let Some(next) = self.peek()? {
                            let Some(digit) = (next as char).to_digit(16) else {
                                break;
                            };
                            self.peeked = None;
                            value = (value * 16 + digit) & 0xff;
                            count += 1;
                            if count == 2 {
                                break;
                            }
                        }
                        value as u8
                    }
                    b'0'..=b'7' => {
                        let mut value = u32::from(escape - b'0');
                        for _ in 0..2 {
                            match self.peek()? {
                                Some(next @ b'0'..=b'7') => {
                                    self.peeked = None;
                                    value = value * 8 + u32::from(next - b'0');
                                }
                                _ => break,
                            }
                        }
                        (value & 0xff) as u8
                    }
                    other => other,
                }
            } else {
                byte
            };
            if out.len() < MAX_LINE_BYTES {
                out.push(value);
            }
        }
    }
}

/// An argument's value.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Number(u64),
    Text(String),
    Call(String, Vec<Value>),
    Unknown,
}

struct Interpreter<'a> {
    variables: HashMap<String, u64>,
    parsed: &'a mut Parsed,
}

impl Interpreter<'_> {
    fn value(&mut self, tokens: &[Token]) -> Value {
        // `name = expression`: an assignment inside an argument.
        if let [Token::Ident(name), Token::Punct(b'='), rest @ ..] = tokens
            && !rest.is_empty()
            && rest.first() != Some(&Token::Punct(b'='))
        {
            let value = self.value(rest);
            if let Value::Number(number) = value
                && (self.variables.len() < MAX_VARIABLES || self.variables.contains_key(name))
            {
                self.variables.insert(name.clone(), number);
            }
            return value;
        }
        if tokens.iter().all(|token| matches!(token, Token::Str(_))) && !tokens.is_empty() {
            let mut joined = Vec::new();
            for token in tokens {
                if let Token::Str(part) = token
                    && joined.len() < MAX_LINE_BYTES
                {
                    joined.extend_from_slice(part);
                }
            }
            return Value::Text(String::from_utf8_lossy(&joined).into_owned());
        }
        if let [
            Token::Ident(name),
            Token::Punct(b'('),
            ..,
            Token::Punct(b')'),
        ] = tokens
        {
            let arguments = split_arguments(&tokens[2..tokens.len() - 1])
                .into_iter()
                .map(|argument| self.value(argument))
                .collect();
            return Value::Call(name.clone(), arguments);
        }
        // A sum or difference of numbers and known names.
        let mut total: u64 = 0;
        let mut sign_negative = false;
        let mut expect_term = true;
        for token in tokens {
            let term = match token {
                Token::Number(number) if expect_term => *number,
                Token::Ident(name) if expect_term => match name.as_str() {
                    "E_PREV" => E_PREV,
                    "E_NEXT" => E_NEXT,
                    "BADADDR" => u64::MAX,
                    _ => match self.variables.get(name) {
                        Some(&value) => value,
                        None => return Value::Unknown,
                    },
                },
                Token::Punct(b'+') if !expect_term => {
                    expect_term = true;
                    sign_negative = false;
                    continue;
                }
                Token::Punct(b'-') => {
                    sign_negative = !sign_negative;
                    expect_term = true;
                    continue;
                }
                Token::Punct(b'(' | b')') => continue,
                _ => return Value::Unknown,
            };
            total = if sign_negative {
                total.wrapping_sub(term)
            } else {
                total.wrapping_add(term)
            };
            sign_negative = false;
            expect_term = false;
        }
        if expect_term {
            Value::Unknown
        } else {
            Value::Number(total)
        }
    }

    fn statement(&mut self, tokens: &[Token]) {
        let [
            Token::Ident(name),
            Token::Punct(b'('),
            ..,
            Token::Punct(b')'),
        ] = tokens
        else {
            // An assignment statement remembers its variable; anything
            // else (declarations, `static main(void)`, `return`) is not read.
            if let [Token::Ident(_), Token::Punct(b'='), ..] = tokens {
                self.value(tokens);
            } else if let Some(Token::Ident(first)) = tokens.first() {
                self.parsed.ignore(first);
            }
            return;
        };
        let arguments: Vec<Value> = split_arguments(&tokens[2..tokens.len() - 1])
            .into_iter()
            .map(|argument| self.value(argument))
            .collect();
        let number = |index: usize| match arguments.get(index) {
            Some(Value::Number(number)) => Some(*number),
            _ => None,
        };
        let text = |index: usize| match arguments.get(index) {
            Some(Value::Text(text)) => Some(text.clone()),
            _ => None,
        };
        let parsed = &mut *self.parsed;
        let unreadable = |parsed: &mut Parsed| {
            parsed.skipped.add(
                "unreadable",
                || json!({"statement": name, "arguments": arguments.len()}),
            );
        };
        let comment = |parsed: &mut Parsed, place: Place| match (number(0), text(1)) {
            (Some(at), Some(text)) => {
                parsed.count("comments");
                if !text.is_empty() {
                    parsed.push(Item::Comment {
                        address: Address::Absolute(at),
                        text,
                        place,
                    });
                }
            }
            _ => unreadable(parsed),
        };
        match name.as_str() {
            "set_name" | "MakeName" | "MakeNameEx" => match (number(0), text(1)) {
                (Some(at), Some(name)) => {
                    parsed.count("names");
                    if name.is_empty() {
                        parsed
                            .skipped
                            .add("removed", || json!({"address": format!("{at:#x}")}));
                    } else {
                        parsed.push(Item::Name {
                            address: Address::Absolute(at),
                            name,
                            function: None,
                            source: None,
                        });
                    }
                }
                _ => unreadable(parsed),
            },
            "MakeComm" => comment(parsed, Place::EndOfLine),
            "MakeRptCmt" => comment(parsed, Place::Repeatable),
            "set_cmt" => comment(
                parsed,
                if number(2).is_some_and(|repeatable| repeatable != 0) {
                    Place::Repeatable
                } else {
                    Place::EndOfLine
                },
            ),
            "set_func_cmt" | "SetFunctionCmt" => comment(
                parsed,
                if number(2).is_some_and(|repeatable| repeatable != 0) {
                    Place::FunctionRepeatable
                } else {
                    Place::Function
                },
            ),
            "update_extra_cmt" | "ExtLinA" | "ExtLinB" => match (number(0), number(1), text(2)) {
                (Some(at), Some(line), Some(text)) => {
                    parsed.count("comments");
                    let place = match name.as_str() {
                        "ExtLinA" => Place::Anterior,
                        "ExtLinB" => Place::Posterior,
                        _ if line >= E_NEXT => Place::Posterior,
                        _ => Place::Anterior,
                    };
                    if !text.is_empty() {
                        parsed.push(Item::Comment {
                            address: Address::Absolute(at),
                            text,
                            place,
                        });
                    }
                }
                _ => unreadable(parsed),
            },
            "add_func" | "MakeFunction" => match number(0) {
                Some(at) => {
                    parsed.count("functions");
                    let end =
                        number(1).filter(|&end| end > at && end != BADADDR32 && end != u64::MAX);
                    parsed.push(Item::Function {
                        address: Address::Absolute(at),
                        end,
                    });
                }
                None => unreadable(parsed),
            },
            "SetType" | "apply_type" => {
                let declaration = match arguments.get(1) {
                    Some(Value::Text(text)) => Some(text.clone()),
                    Some(Value::Call(call, inner)) if call == "parse_decl" => match inner.first() {
                        Some(Value::Text(text)) => Some(text.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                match (number(0), declaration) {
                    (Some(at), Some(declaration)) => {
                        parsed.count("types");
                        if !declaration.trim().is_empty() {
                            parsed.push(Item::Type {
                                address: Address::Absolute(at),
                                c: declaration,
                            });
                        }
                    }
                    _ => unreadable(parsed),
                }
            }
            other => parsed.ignore(other),
        }
    }
}

/// Split the tokens between a call's parentheses at top-level commas.
fn split_arguments(tokens: &[Token]) -> Vec<&[Token]> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct(b'(') => depth += 1,
            Token::Punct(b')') => depth = depth.saturating_sub(1),
            Token::Punct(b',') if depth == 0 => {
                out.push(&tokens[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    out.push(&tokens[start..]);
    out
}

pub fn read(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<()> {
    let mut lexer = Lexer {
        input: BufReader::with_capacity(64 * 1024, input),
        limit,
        read: 0,
        peeked: None,
        at_line_start: true,
        comments_seen: 0,
        line: 0,
    };
    let mut interpreter = Interpreter {
        variables: HashMap::new(),
        parsed,
    };
    let mut tokens: Vec<Token> = Vec::new();
    let mut depth = 0usize;
    let mut too_long = false;
    let mut statements = 0u64;
    while let Some(token) = lexer.next(interpreter.parsed)? {
        match token {
            Token::Punct(b'(') => {
                depth += 1;
                if depth > MAX_DEPTH {
                    bail!(
                        "parentheses nest deeper than {MAX_DEPTH} (line {})",
                        lexer.line + 1
                    );
                }
            }
            Token::Punct(b')') => depth = depth.saturating_sub(1),
            _ => {}
        }
        let ends = depth == 0 && matches!(token, Token::Punct(b';' | b'{' | b'}'));
        if !ends {
            if tokens.len() < MAX_TOKENS {
                tokens.push(token);
            } else {
                too_long = true;
            }
            continue;
        }
        statements += 1;
        if too_long {
            interpreter.parsed.limit("statement_too_long");
            interpreter.parsed.skipped.add(
                "unreadable",
                || json!({"line": lexer.line + 1, "why": "statement too long"}),
            );
        } else if !tokens.is_empty() {
            interpreter.statement(&tokens);
        }
        tokens.clear();
        too_long = false;
    }
    if !tokens.is_empty() {
        interpreter
            .parsed
            .warn("the file ends inside a statement".to_owned());
    }
    interpreter.parsed.read.insert("statements", statements);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-written from IDA's documented IDC functions; not produced by IDA.
    pub const SAMPLE: &str = r#"//
//	 This file should be used in the following way:
//	   - reload executable into IDA with using switch -c
//	   - use File, Load IDC file and load this file.
//
// Input SHA256 : 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF
// Imagebase    : 140000000
//
#define UNLOADED_FILE   1
#include <idc.idc>

static main(void)
{
	Bytes_0();
	Functions();
}

static Bytes_0(void)
{
	auto x;
#define id x
	create_insn	(x=0X140001000);
	set_name	(x,	"parse_header");
	set_cmt	(0X140001004,	"length \"field\"\n",	0);
	set_cmt	(0X140001004,	"see " "caller",	1);
	update_extra_cmt	(0X140001000,	E_PREV + 0,	"; anterior");
	ExtLinB	(0X140001000,	0,	"posterior");
	MakeName	(0X140002000,	"g_table");
	MakeNameEx	(0X140002010,	"",	0);
	MakeComm	(0X140002000,	'old style');
	SetType	(0X140002000,	"int g_table[4];");
	op_hex	(x,	1);
	/* a /* block */ comment */
}

static Functions_0(void)
{
	add_func	(0X140001000,0X140001040);
	set_func_flags	(0X140001000,0x4400);
	apply_type	(0X140001000,	parse_decl("int __fastcall parse_header(char *text, int length);", 0), TINFO_DEFINITE);
	set_func_cmt	(0X140001000,	"Parses one header.",	0);
	MakeFunction	(0X140001040,	BADADDR);
	SetFunctionCmt	(0X140001040,	"repeatable",	1);
}
"#;

    #[test]
    fn reads_the_documented_statements() {
        let mut parsed = Parsed::default();
        read(SAMPLE.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(parsed.stated_base, Some(0x140000000));
        assert_eq!(
            parsed.stated_sha256.as_deref(),
            Some("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        );
        let has = |wanted: Item| parsed.items.contains(&wanted);
        let at = Address::Absolute;
        assert!(has(Item::Name {
            address: at(0x140001000),
            name: "parse_header".into(),
            function: None,
            source: None
        }));
        assert!(has(Item::Name {
            address: at(0x140002000),
            name: "g_table".into(),
            function: None,
            source: None
        }));
        assert!(has(Item::Comment {
            address: at(0x140001004),
            text: "length \"field\"\n".into(),
            place: Place::EndOfLine
        }));
        assert!(has(Item::Comment {
            address: at(0x140001004),
            text: "see caller".into(),
            place: Place::Repeatable
        }));
        assert!(has(Item::Comment {
            address: at(0x140001000),
            text: "; anterior".into(),
            place: Place::Anterior
        }));
        assert!(has(Item::Comment {
            address: at(0x140001000),
            text: "posterior".into(),
            place: Place::Posterior
        }));
        assert!(has(Item::Comment {
            address: at(0x140002000),
            text: "old style".into(),
            place: Place::EndOfLine
        }));
        assert!(has(Item::Function {
            address: at(0x140001000),
            end: Some(0x140001040)
        }));
        assert!(has(Item::Function {
            address: at(0x140001040),
            end: None
        }));
        assert!(has(Item::Type {
            address: at(0x140001000),
            c: "int __fastcall parse_header(char *text, int length);".into()
        }));
        assert!(has(Item::Type {
            address: at(0x140002000),
            c: "int g_table[4];".into()
        }));
        assert!(has(Item::Comment {
            address: at(0x140001040),
            text: "repeatable".into(),
            place: Place::FunctionRepeatable
        }));
        assert_eq!(parsed.skipped.get("removed"), 1);
        assert_eq!(parsed.ignored.get("op_hex"), Some(&1));
        assert_eq!(parsed.ignored.get("set_func_flags"), Some(&1));
    }

    #[test]
    fn hostile_scripts_fail_or_are_not_read() {
        let deep = format!("set_name({}0x1, \"a\"{});", "(".repeat(40), ")".repeat(40));
        for bad in [
            "set_name(0x1, \"open",
            "/* never closed",
            "set_name(0x1, \"a\nb\");",
            "set_name(99999999999999999999999999, \"a\");",
            deep.as_str(),
        ] {
            let mut parsed = Parsed::default();
            assert!(
                read(bad.as_bytes(), u64::MAX, &mut parsed).is_err(),
                "{bad}"
            );
        }
        // Calls with computed arguments are counted, not guessed.
        let mut parsed = Parsed::default();
        read(
            "set_name(get_screen_ea(), \"a\"); set_name(y + 4, \"b\"); system(\"rm -rf /\");"
                .as_bytes(),
            u64::MAX,
            &mut parsed,
        )
        .unwrap();
        assert!(parsed.items.is_empty());
        assert_eq!(parsed.skipped.get("unreadable"), 2);
        assert_eq!(parsed.ignored.get("system"), Some(&1));
        // A statement past the token bound is skipped and reported.
        let long = format!(
            "set_name(0x1, {});",
            vec!["\"a\""; MAX_TOKENS + 5].join(" ")
        );
        let mut parsed = Parsed::default();
        read(long.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert!(parsed.partial.contains(&"statement_too_long".to_owned()));
        // The file size bound.
        let mut parsed = Parsed::default();
        assert!(read(SAMPLE.as_bytes(), 100, &mut parsed).is_err());
    }
}
