//! Constant addresses printed as what they point at (semantic profiles with
//! `PassSet::CONSTANT_LITERALS`, docs/pseudocode-semantics.md "Constant
//! addresses").
//!
//! A constant of a function whose every use reads it as an address (a call
//! argument, a returned or stored value, a load or store address, an offset
//! base, an equality comparison) and that points at the start of a string
//! of a read-only string section prints as that string's C literal; one that
//! points into a data object a symbol table or a PE export names prints as
//! `&name`, with `+ offset` for an interior address. Every other constant
//! keeps its address.
//!
//! What is observed and what is inferred: the bytes of the string and the
//! name of the symbol are read from the image; that the constant is used as
//! a pointer to them is inferred from its uses. The printed token carries
//! the constant's own origin and address (entity `address`) with basis
//! `assumed`, and the text keeps the address in a comment after it, so the
//! citation stays checkable. A string is read only from a section that is
//! neither writable nor executable: the bytes cannot change at run time.
//!
//! Each rendered constant is one token, as the address it replaces was, so
//! the derived documents a replay of the recorded callee answers checks
//! (which do not record these answers) are the same either way.
//!
//! The work is bounded per function: at most [`MAX_CONSTANTS`] constants
//! are looked up and at most [`MAX_BYTES`] section bytes read.

use std::collections::{HashMap, HashSet};

use super::calls::CalleeSource;
use super::hir::{Class, Function, Op, Pred, Target, Terminator, ValueId};
use crate::ir::BinaryOp;

/// Distinct constants looked up per function.
pub const MAX_CONSTANTS: usize = 128;
/// Section bytes read per function.
pub const MAX_BYTES: usize = 128 * 1024;
/// Bytes searched for the end of one string.
pub const MAX_STRING_BYTES: usize = 4096;
/// Bytes read first for one string; a longer one is read again whole.
const FIRST_READ_BYTES: usize = 256;
/// Characters of a string printed; a longer one is cut and says so.
pub const MAX_SHOWN_CHARS: usize = 200;
/// Uses followed from one constant through phis, selects and extensions.
const MAX_FLOW_STEPS: usize = 256;
/// Longest data name printed.
const MAX_NAME_BYTES: usize = 160;
/// Constants below this are not taken for addresses.
const MIN_ADDRESS: u64 = 0x1000;

/// Bytes of a read-only string section from an address on (observed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringWindow {
    pub bytes: Vec<u8>,
    /// The byte before the address; none at the start of its section.
    pub previous: Option<u8>,
    /// The section holds nothing but NUL-terminated strings (Mach-O
    /// `__cstring`, ELF merged strings): any byte starts one.
    pub pure: bool,
    /// UTF-16 strings are looked for (PE, where `wchar_t` is 16 bits).
    pub wide: bool,
}

/// The image's read-only strings and named data.
pub trait LiteralSource {
    /// Up to `max` bytes of a read-only string section from `address` on.
    fn string_window(&self, address: u64, max: usize) -> Option<StringWindow>;
    /// As `string_window`, for the readable-structure layer: also the
    /// image's log-format strings, and the shared tail of a longer string
    /// reads as starting after a NUL.
    fn layer_string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        self.string_window(address, max)
    }
    /// The data object a symbol table or export names at or around
    /// `address`: its start and name. An interior address is answered only
    /// inside an object whose symbol gives its size.
    fn data_symbol(&self, address: u64) -> Option<(u64, String)>;
}

/// What a rendered constant is printed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A string literal (observed bytes).
    String,
    /// A data symbol's name (observed name).
    Name,
}

/// One rendered constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The printed expression: one token.
    pub text: String,
    pub shape: Shape,
    /// The constant: the address the text stands for.
    pub address: u64,
    /// Plain text after the token: the address, and for a cut string its
    /// length.
    pub comment: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Constants rendered as strings and as names.
    pub strings: u32,
    pub names: u32,
    /// Constants looked up and section bytes read.
    pub examined: u32,
    pub bytes_read: u32,
    /// A bound of the function was reached: later constants keep their
    /// addresses.
    pub limited: bool,
}

/// The rendered constants of one function, by value.
#[derive(Debug, Clone, Default)]
pub struct Constants {
    shown: HashMap<ValueId, Shown>,
    pub stats: Stats,
    /// The constants a later layer's rule printed (`Hook`).
    hooked: HashSet<ValueId>,
    /// Addresses a later layer names only where the text reads or writes
    /// through them (`*(T *)&g_X`): no other rule sees them as printed.
    places: HashMap<ValueId, Shown>,
}

impl Constants {
    pub fn get(&self, value: ValueId) -> Option<&Shown> {
        self.shown.get(&value)
    }

    pub fn contains(&self, value: ValueId) -> bool {
        self.shown.contains_key(&value)
    }

    /// Whether a later layer's rule (`Hook`), not one of this module,
    /// printed the constant.
    pub fn hooked(&self, value: ValueId) -> bool {
        self.hooked.contains(&value)
    }

    /// How a constant the text reads or writes through prints there.
    pub fn place(&self, value: ValueId) -> Option<&Shown> {
        self.places.get(&value)
    }

    pub(crate) fn set_places(&mut self, places: HashMap<ValueId, Shown>) {
        self.places = places;
    }

    pub fn len(&self) -> usize {
        self.shown.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shown.is_empty()
    }
}

/// The kind and entity of a rendered constant's token: `string` for a
/// literal and `global` for a name, naming the constant's address.
pub fn token_of(shown: &Shown) -> (super::tokens::TokenKind, Option<super::tokens::EntityRef>) {
    let kind = match shown.shape {
        Shape::String => super::tokens::TokenKind::String,
        Shape::Name => super::tokens::TokenKind::Global,
    };
    (
        kind,
        Some(super::tokens::EntityRef::Address {
            address: shown.address,
        }),
    )
}

/// How the uses of a constant read it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Uses {
    /// Passed straight to a call.
    pub argument: bool,
    /// Returned, stored, or passed after a phi or select.
    pub value: bool,
    /// The address of a load or store.
    pub address: bool,
    /// An operand of an addition, or the left operand of a subtraction.
    pub offset: bool,
    /// An operand of `==` or `!=`.
    pub compare: bool,
    /// Any other use: the constant is not read as a pointer.
    pub other: bool,
}

/// A later layer's rule for a constant no rule here prints (the names
/// layer, `super::names`): the constant, its address and width, how it is
/// used, and the names the text already gives a meaning.
pub(crate) type Hook<'a> = &'a dyn Fn(ValueId, u64, u16, Uses, &HashSet<String>) -> Option<Shown>;

/// A reader of a value: a value of a block or a block's terminator.
#[derive(Debug, Clone, Copy)]
enum User {
    Value(ValueId),
    Terminator(u32),
}

/// The constants of `function` that print as strings or data names.
pub fn resolve(function: &Function, callees: &dyn CalleeSource) -> Constants {
    resolve_with(function, callees, false)
}

/// As `resolve`; with `function_starts` (the readable-structure layer) a
/// constant that is no data object's address and that a table or
/// discovery names as a function's start prints as that function's name
/// (`CalleeSource::function_start`).
pub fn resolve_with(
    function: &Function,
    callees: &dyn CalleeSource,
    function_starts: bool,
) -> Constants {
    resolve_hooked(function, callees, function_starts, None)
}

/// As `resolve_with`; a constant of an address no data object starts at
/// or contains, and that no function start names, is then offered to
/// `hook`.
pub(crate) fn resolve_hooked(
    function: &Function,
    callees: &dyn CalleeSource,
    function_starts: bool,
    hook: Option<Hook<'_>>,
) -> Constants {
    let mut out = Constants::default();
    let Some(source) = callees.constant_literals() else {
        return out;
    };
    let users = users(function);
    // Candidates in the order the blocks read them, once each.
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for block in &function.blocks {
        let mut visit = |value: ValueId| {
            if candidate(function, value).is_some() && seen.insert(value) {
                candidates.push(value);
            }
        };
        for &id in block.phis.iter().chain(&block.body) {
            function.value(id).op.for_each_operand(&mut visit);
        }
        block.term.for_each_operand(&mut visit);
    }
    let reserved = reserved_names(function);
    for id in candidates {
        let Some(address) = candidate(function, id) else {
            continue;
        };
        let uses = classify(function, &users, id);
        if uses.other {
            continue;
        }
        if out.stats.examined as usize >= MAX_CONSTANTS
            || out.stats.bytes_read as usize >= MAX_BYTES
        {
            out.stats.limited = true;
            break;
        }
        out.stats.examined += 1;
        let bits = function.value(id).bits;
        let string = (!uses.address && !uses.offset && !uses.compare)
            .then(|| {
                // A short read first: most strings end within it.
                let mut read = |max: usize| {
                    let max = max.min(MAX_BYTES - out.stats.bytes_read as usize);
                    let window = if function_starts {
                        source.layer_string_window(address, max)?
                    } else {
                        source.string_window(address, max)?
                    };
                    out.stats.bytes_read += window.bytes.len() as u32 + 1;
                    Some(window)
                };
                let window = read(FIRST_READ_BYTES)?;
                let ended = window.bytes.len() < FIRST_READ_BYTES
                    || (!window.wide && window.bytes.contains(&0));
                if let Some(literal) = string_literal(&window, address) {
                    return Some(literal);
                }
                if ended {
                    return None;
                }
                string_literal(&read(MAX_STRING_BYTES.saturating_add(2))?, address)
            })
            .flatten();
        if let Some(literal) = string {
            let text = if uses.value {
                format!("(uint{bits}_t){}", literal.text)
            } else {
                literal.text
            };
            let comment = match literal.truncated {
                Some(length) => format!(" /* {address:#x}, truncated, {length} bytes */"),
                None => format!(" /* {address:#x} */"),
            };
            out.stats.strings += 1;
            out.shown.insert(
                id,
                Shown {
                    text,
                    shape: Shape::String,
                    address,
                    comment,
                },
            );
            continue;
        }
        let Some((start, name)) = source.data_symbol(address) else {
            if function_starts
                && !uses.address
                && !uses.offset
                && let Some(shown) = function_name(callees, address, bits, uses.value, &reserved)
            {
                out.stats.names += 1;
                out.shown.insert(id, shown);
            } else if let Some(hook) = hook
                && let Some(shown) = hook(id, address, bits, uses, &reserved)
            {
                match shown.shape {
                    Shape::String => out.stats.strings += 1,
                    Shape::Name => out.stats.names += 1,
                }
                out.hooked.insert(id);
                out.shown.insert(id, shown);
            }
            continue;
        };
        if !identifier(&name) || generated_name(&name) || reserved.contains(name.as_str()) {
            continue;
        }
        let offset = address - start;
        let pointer_only = !uses.value && !uses.offset && !uses.compare;
        let text = if offset > 0 {
            format!("((uint{bits}_t)&{name} + {offset:#x})")
        } else if pointer_only {
            format!("&{name}")
        } else {
            format!("(uint{bits}_t)&{name}")
        };
        out.stats.names += 1;
        out.shown.insert(
            id,
            Shown {
                text,
                shape: Shape::Name,
                address,
                comment: format!(" /* {address:#x} */"),
            },
        );
    }
    out
}

/// A function start printed by name: its own name when a table gives one,
/// else `sub_<address>`; a start only discovery infers says so in its
/// comment. A value (stored, returned, joined) takes the integer cast C
/// needs for a function designator.
fn function_name(
    callees: &dyn CalleeSource,
    address: u64,
    bits: u16,
    value: bool,
    reserved: &HashSet<String>,
) -> Option<Shown> {
    let (name, inferred) = callees.function_start(address)?;
    let generated = format!("sub_{address:x}");
    let name = if identifier(&name) && !reserved.contains(name.as_str()) {
        name
    } else {
        generated.clone()
    };
    let text = if value {
        format!("(uint{bits}_t){name}")
    } else {
        name.clone()
    };
    let comment = match (inferred, name == generated) {
        (true, _) => " /* inferred function start */".to_owned(),
        (false, true) => String::new(),
        (false, false) => format!(" /* {address:#x} */"),
    };
    Some(Shown {
        text,
        shape: Shape::Name,
        address,
        comment,
    })
}

/// The address a value stands for when it is an integer constant that can
/// be one: 64 bits, or 32 bits (read as an address only after a zero
/// extension to 64), at least [`MIN_ADDRESS`].
fn candidate(function: &Function, id: ValueId) -> Option<u64> {
    let value = function.values.get(id as usize)?;
    let Op::Const(constant) = value.op else {
        return None;
    };
    if value.class != Class::Int || !matches!(value.bits, 32 | 64) {
        return None;
    }
    let mask = if value.bits == 64 {
        u128::from(u64::MAX)
    } else {
        u128::from(u32::MAX)
    };
    let address = u64::try_from(constant.get() & mask).ok()?;
    (address >= MIN_ADDRESS).then_some(address)
}

/// Every reader of every value the blocks hold.
fn users(function: &Function) -> HashMap<ValueId, Vec<User>> {
    let mut users: HashMap<ValueId, Vec<User>> = HashMap::new();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in block.phis.iter().chain(&block.body) {
            function.value(id).op.for_each_operand(|operand| {
                users.entry(operand).or_default().push(User::Value(id))
            });
        }
        block.term.for_each_operand(|operand| {
            users
                .entry(operand)
                .or_default()
                .push(User::Terminator(index as u32))
        });
    }
    users
}

/// How the uses of the constant `id`, followed through phis, selects and
/// zero extensions, read it.
fn classify(function: &Function, users: &HashMap<ValueId, Vec<User>>, id: ValueId) -> Uses {
    let mut uses = Uses::default();
    let narrow = function.value(id).bits == 32;
    // (value, widened to 64 bits, read straight from the constant)
    let mut stack = vec![(id, !narrow, true)];
    let mut visited = HashSet::new();
    let mut steps = 0;
    while let Some((current, wide, direct)) = stack.pop() {
        if !visited.insert((current, wide)) {
            continue;
        }
        for &user in users.get(&current).map_or(&[][..], Vec::as_slice) {
            steps += 1;
            if steps > MAX_FLOW_STEPS {
                uses.other = true;
                return uses;
            }
            match user {
                User::Value(reader) => {
                    let value = function.value(reader);
                    match &value.op {
                        Op::Phi { .. } if value.class == Class::Int => {
                            stack.push((reader, wide, false));
                        }
                        Op::Select { c, .. } if *c != current && value.class == Class::Int => {
                            stack.push((reader, wide, false));
                        }
                        Op::Ext { signed: false, .. } if !wide && value.bits == 64 => {
                            stack.push((reader, true, false));
                        }
                        _ if !wide => uses.other = true,
                        Op::Call(site) => {
                            if matches!(site.target, Target::Indirect { value } if value == current)
                            {
                                uses.other = true;
                            } else if direct {
                                uses.argument = true;
                            } else {
                                uses.value = true;
                            }
                        }
                        Op::Store { addr, v, .. } => {
                            if *addr == current {
                                uses.address = true;
                            }
                            if *v == current {
                                uses.value = true;
                            }
                        }
                        Op::Load { addr, .. } if *addr == current => uses.address = true,
                        Op::Cmp {
                            pred: Pred::Eq | Pred::Ne,
                            ..
                        } => uses.compare = true,
                        Op::Bin(BinaryOp::Add, ..) => uses.offset = true,
                        Op::Bin(BinaryOp::Subtract, a, b) if *a == current && *b != current => {
                            uses.offset = true;
                        }
                        _ => uses.other = true,
                    }
                }
                User::Terminator(block) => {
                    if !wide {
                        uses.other = true;
                        continue;
                    }
                    match &function.blocks[block as usize].term {
                        Terminator::Return { target, .. } if *target == Some(current) => {
                            uses.other = true;
                        }
                        Terminator::Return { .. } | Terminator::Unrecovered { .. } => {
                            uses.value = true;
                        }
                        Terminator::TailCall { site, values } => {
                            if matches!(site.target, Target::Indirect { value } if value == current)
                            {
                                uses.other = true;
                            }
                            if site.args.iter().any(|arg| arg.value == current) {
                                if direct {
                                    uses.argument = true;
                                } else {
                                    uses.value = true;
                                }
                            }
                            if values.iter().any(|&(_, value)| value == current) {
                                uses.value = true;
                            }
                        }
                        _ => uses.other = true,
                    }
                }
            }
            if uses.other {
                return uses;
            }
        }
    }
    uses
}

/// A decoded string literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Literal {
    /// The C literal, quotes and `L` prefix included.
    pub text: String,
    /// The whole string's length in bytes, without its terminator, when
    /// the literal shows only its first [`MAX_SHOWN_CHARS`] characters.
    pub truncated: Option<usize>,
}

/// The string that starts at `address`, from the bytes of its section.
///
/// In a section of strings only, any byte starts one and any bytes may be
/// in it. Elsewhere (ELF `.rodata`, PE `.rdata`, which hold other constants
/// too) the byte before must end a string or the section must start there,
/// and the string must read as text: at least two characters of valid
/// UTF-8 (or UTF-16 on PE), with no control character other than tab,
/// line feed and carriage return. The string must end within
/// [`MAX_STRING_BYTES`] bytes.
pub fn string_literal(window: &StringWindow, address: u64) -> Option<Literal> {
    let bytes = &window.bytes;
    let starts = window.pure || matches!(window.previous, None | Some(0));
    if window.wide && !window.pure && address.is_multiple_of(2) && bytes.get(1) == Some(&0) {
        if !starts || bytes.first() == Some(&0) {
            return None;
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        if units.len() * 2 + 2 > bytes.len() {
            return None; // no terminator within the bytes read
        }
        let text: String = char::decode_utf16(units.iter().copied())
            .collect::<Result<_, _>>()
            .ok()?;
        if text.chars().count() < 2 || !text.chars().all(textual) {
            return None;
        }
        let (body, truncated) = escape_chars(text.chars(), true);
        return Some(Literal {
            text: format!("L\"{body}\""),
            truncated: truncated.then_some(units.len() * 2),
        });
    }
    if !starts {
        return None;
    }
    let end = bytes.iter().position(|&byte| byte == 0)?;
    let run = &bytes[..end];
    if !window.pure {
        let text = std::str::from_utf8(run).ok()?;
        if text.chars().count() < 2 || !text.chars().all(textual) {
            return None;
        }
    }
    let (body, truncated) = escape_bytes(run);
    Some(Literal {
        text: format!("\"{body}\""),
        truncated: truncated.then_some(run.len()),
    })
}

/// A character text holds: not a control character other than tab, line
/// feed and carriage return.
fn textual(c: char) -> bool {
    !c.is_control() || matches!(c, '\t' | '\n' | '\r')
}

/// The body of a C literal for `bytes`: valid UTF-8 as characters, any
/// other byte as `\x` (see [`Escaper`]). Whether it was cut.
fn escape_bytes(bytes: &[u8]) -> (String, bool) {
    let mut escaper = Escaper::default();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if !escaper.char(c, false) {
                return (escaper.out, true);
            }
        }
        for &byte in chunk.invalid() {
            if !escaper.byte(byte) {
                return (escaper.out, true);
            }
        }
    }
    (escaper.out, false)
}

fn escape_chars(chars: impl Iterator<Item = char>, wide: bool) -> (String, bool) {
    let mut escaper = Escaper::default();
    for c in chars {
        if !escaper.char(c, wide) {
            return (escaper.out, true);
        }
    }
    (escaper.out, false)
}

/// Writes the body of a C string literal that only printable ASCII spells:
/// `"`, `\` and `?` (trigraphs) escaped, control characters as their C
/// escapes or `\x`, a `/` next to `*` or `/` as `\x2f` (so no tool that
/// strips comments without reading literals sees one), and every other
/// non-ASCII character as `\u` or `\U` (C1 controls, which C does not allow
/// as universal character names, as the `\x` escapes of their UTF-8
/// bytes). Bidirectional controls are therefore never printed as such. A
/// `\x` escape is followed by `""` when a hexadecimal digit comes next, so
/// the escape cannot run into it.
#[derive(Default)]
struct Escaper {
    out: String,
    chars: usize,
    /// The last thing written was a `\x` escape.
    hex: bool,
    /// The last character was `/` or `*`.
    previous: Option<char>,
    /// A `/` was written raw last and must be rewritten if a `*` or `/`
    /// follows: the position of that `/` in `out`.
    raw_slash: Option<usize>,
}

impl Escaper {
    /// Write one character; false when the shown length is reached.
    fn char(&mut self, c: char, wide: bool) -> bool {
        if self.chars >= MAX_SHOWN_CHARS {
            return false;
        }
        self.chars += 1;
        // A raw `/` before `*` or `/` is rewritten; the character after it
        // is no hexadecimal digit.
        let slash = self.raw_slash.take();
        if matches!(c, '*' | '/')
            && let Some(at) = slash
        {
            self.out.replace_range(at..at + 1, "\\x2f");
        }
        let previous = std::mem::replace(&mut self.previous, Some(c));
        let simple = match c {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '?' => Some("\\?"),
            '\n' => Some("\\n"),
            '\t' => Some("\\t"),
            '\r' => Some("\\r"),
            '\u{7}' => Some("\\a"),
            '\u{8}' => Some("\\b"),
            '\u{c}' => Some("\\f"),
            '\u{b}' => Some("\\v"),
            _ => None,
        };
        if let Some(text) = simple {
            self.out.push_str(text);
            self.hex = false;
            return true;
        }
        if c == '/' && matches!(previous, Some('*' | '/')) {
            self.push_hex(0x2f);
            return true;
        }
        if c.is_ascii_graphic() || c == ' ' {
            if self.hex && c.is_ascii_hexdigit() {
                self.out.push_str("\"\"");
            }
            if c == '/' {
                self.raw_slash = Some(self.out.len());
            }
            self.out.push(c);
            self.hex = false;
            return true;
        }
        let code = u32::from(c);
        if code < 0x80 {
            self.push_hex(code as u8);
        } else if code < 0xa0 && !wide {
            let mut buffer = [0; 4];
            for &byte in c.encode_utf8(&mut buffer).as_bytes() {
                self.push_hex(byte);
            }
        } else if code < 0xa0 {
            // One wide unit: `\x` stands for its value.
            self.out.push_str(&format!("\\x{code:x}"));
            self.hex = true;
        } else if code <= 0xffff {
            self.out.push_str(&format!("\\u{code:04x}"));
            self.hex = false;
        } else {
            self.out.push_str(&format!("\\U{code:08x}"));
            self.hex = false;
        }
        true
    }

    /// Write one byte that is not valid UTF-8; false when the shown length
    /// is reached.
    fn byte(&mut self, byte: u8) -> bool {
        if self.chars >= MAX_SHOWN_CHARS {
            return false;
        }
        self.chars += 1;
        self.raw_slash = None;
        self.previous = None;
        self.push_hex(byte);
        true
    }

    fn push_hex(&mut self, byte: u8) {
        self.raw_slash = None;
        self.out.push_str(&format!("\\x{byte:02x}"));
        self.hex = true;
    }
}

/// Whether a name can be printed as it is: ASCII identifier characters, not
/// starting with a digit, at most [`MAX_NAME_BYTES`] bytes. Any other name
/// keeps the address.
pub(crate) fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// Names the text already gives a meaning: C keywords and type names, the
/// function's register names, and the forms of its variables, parameters,
/// labels and unknown values.
fn reserved_names(function: &Function) -> HashSet<String> {
    const WORDS: &[&str] = &[
        "auto",
        "break",
        "case",
        "char",
        "const",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extern",
        "float",
        "for",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "register",
        "restrict",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "struct",
        "switch",
        "typedef",
        "union",
        "unsigned",
        "void",
        "volatile",
        "while",
        "bool",
        "true",
        "false",
        "flags_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "uint128_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "uintptr_t",
        "intptr_t",
        "size_t",
        "NULL",
        "memory",
    ];
    let mut names: HashSet<String> = WORDS.iter().map(|&word| word.to_owned()).collect();
    for var in 0..function.vars.len() {
        names.insert(function.var_name(var as u16));
    }
    names
}

/// Whether a name is one of the generated forms (`v12`, `sub_401000`,
/// `stack_28`, `L_401000`, `unknown_...`, `undefined_...`).
pub(crate) fn generated_name(name: &str) -> bool {
    let hex_after = |prefix: &str| {
        name.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    };
    name.strip_prefix('v')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
        || hex_after("sub_")
        || hex_after("stack_")
        || hex_after("L_")
        || name.starts_with("unknown_")
        || name.starts_with("undefined_")
}

#[cfg(test)]
#[path = "literals_tests.rs"]
mod tests;
