//! A small assembler for patches: x86-64 and AArch64.
//!
//! One instruction per item. Every encoding is decoded again by zword's own
//! decoder (iced-x86, or yaxpeax-arm through [`crate::aarch64::decode`]) and
//! compared operand by operand with what was parsed before it is returned. A
//! form outside the supported list is [`AsmError::Unsupported`] with the
//! reason; a malformed or out-of-range operand is [`AsmError::Invalid`].

use serde_json::{Value, json};

use super::asm_a64;
use super::asm_x86;

/// At most this many instructions per assembly request.
pub const MAX_INSTRUCTIONS: usize = 256;
/// At most this many bytes of source text per request.
pub const MAX_SOURCE_BYTES: usize = 16 * 1024;

/// An instruction set the assembler supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// From a layout architecture name (`ImageInfo::architecture`).
    pub fn from_layout(name: &str) -> Option<Self> {
        match name {
            "x86_64" | "x86-64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> anyhow::Result<Self> {
        Self::from_layout(&name.to_ascii_lowercase())
            .ok_or_else(|| anyhow::anyhow!("arch must be x86_64 or aarch64, not {name:?}"))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// The bytes of one `nop` instruction.
    pub fn nop(self) -> &'static [u8] {
        match self {
            Self::X86_64 => &[0x90],
            Self::Aarch64 => &[0x1f, 0x20, 0x03, 0xd5],
        }
    }

    /// Instruction alignment.
    pub fn alignment(self) -> u64 {
        match self {
            Self::X86_64 => 1,
            Self::Aarch64 => 4,
        }
    }
}

/// What a name resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symbol {
    /// Code or data at this address.
    Address(u64),
    /// An import slot: a pointer cell the loader fills (PE IAT, ELF GOT,
    /// Mach-O pointer section). A call through it is `call [slot]`.
    Slot(u64),
}

/// Resolves a name used as an operand.
pub type Resolve<'a> = &'a dyn Fn(&str) -> Option<Symbol>;

/// Why an instruction was not assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsmError {
    /// The mnemonic or operand form is outside what this assembler encodes.
    Unsupported(String),
    /// Malformed text, an unknown name, or an operand out of range.
    Invalid(String),
    /// The encoder produced bytes the decoder reads differently. Never
    /// expected; reported rather than emitted.
    Failed(String),
}

impl AsmError {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "unsupported",
            Self::Invalid(_) => "invalid",
            Self::Failed(_) => "failed",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Unsupported(message) | Self::Invalid(message) | Self::Failed(message) => message,
        }
    }
}

impl std::fmt::Display for AsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.status(), self.message())
    }
}

/// One assembled instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    pub address: u64,
    /// The source text as given (trimmed).
    pub source: String,
    pub bytes: Vec<u8>,
    /// The decoder's text for the bytes, as zword prints disassembly.
    pub decoded: String,
    /// The name an operand named and the address it resolved to.
    pub resolved: Option<(String, u64)>,
}

impl Assembled {
    pub fn json(&self) -> Value {
        let mut row = json!({
            "address": crate::onecall::hex(self.address),
            "source": self.source,
            "bytes": hex_bytes(&self.bytes),
            "decoded": self.decoded,
        });
        if let Some((name, address)) = &self.resolved {
            row["resolved"] = json!({"name": name, "address": crate::onecall::hex(*address)});
        }
        row
    }
}

/// Split source text into instruction lines: `;` or newlines separate
/// instructions; empty items are skipped.
pub fn split(text: &str) -> Vec<&str> {
    text.split([';', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// Assemble every instruction of `text` from `address` on. On error, the
/// index of the failing instruction and why.
pub fn assemble(
    arch: Arch,
    address: u64,
    text: &str,
    resolve: Resolve<'_>,
) -> Result<Vec<Assembled>, (usize, AsmError)> {
    if text.len() > MAX_SOURCE_BYTES {
        return Err((
            0,
            AsmError::Invalid(format!("source text exceeds {MAX_SOURCE_BYTES} bytes")),
        ));
    }
    let lines = split(text);
    if lines.is_empty() {
        return Err((0, AsmError::Invalid("no instruction given".into())));
    }
    if lines.len() > MAX_INSTRUCTIONS {
        return Err((
            MAX_INSTRUCTIONS,
            AsmError::Invalid(format!(
                "at most {MAX_INSTRUCTIONS} instructions per request"
            )),
        ));
    }
    let mut out = Vec::with_capacity(lines.len());
    let mut at = address;
    for (index, line) in lines.into_iter().enumerate() {
        let one = assemble_one(arch, at, line, resolve).map_err(|error| (index, error))?;
        at = at.wrapping_add(one.bytes.len() as u64);
        out.push(one);
    }
    Ok(out)
}

/// Assemble one instruction at `address`.
pub fn assemble_one(
    arch: Arch,
    address: u64,
    line: &str,
    resolve: Resolve<'_>,
) -> Result<Assembled, AsmError> {
    let line = line.trim();
    if line.len() > 256 {
        return Err(AsmError::Invalid(
            "an instruction exceeds 256 bytes of text".into(),
        ));
    }
    if arch == Arch::Aarch64 && address % 4 != 0 {
        return Err(AsmError::Invalid(format!(
            "AArch64 instructions start at 4-byte aligned addresses; {address:#x} is not"
        )));
    }
    // The parsers read the line in lower case; a name is resolved in the
    // case it was written.
    let lower = line.to_ascii_lowercase();
    let cased = |name: &str| -> Option<Symbol> {
        if let Some(at) = lower.find(name)
            && let Some(original) = line.get(at..at + name.len())
            && let Some(symbol) = resolve(original)
        {
            return Some(symbol);
        }
        resolve(name)
    };
    match arch {
        Arch::X86_64 => asm_x86::assemble(address, line, &cased),
        Arch::Aarch64 => asm_a64::assemble(address, line, &cased),
    }
}

/// Decode the bytes at `address` as zword prints them, one row per
/// instruction, at most `limit` rows. Undecodable bytes end the listing.
pub fn disassemble(
    arch: Arch,
    address: u64,
    bytes: &[u8],
    limit: usize,
) -> Vec<(u64, Vec<u8>, String)> {
    let mut rows = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() && rows.len() < limit {
        let at = address.wrapping_add(offset as u64);
        let (length, text) = match arch {
            Arch::X86_64 => asm_x86::decode_text(&bytes[offset..], at),
            Arch::Aarch64 => asm_a64::decode_text(&bytes[offset..]),
        };
        let length = length.max(1).min(bytes.len() - offset);
        rows.push((at, bytes[offset..offset + length].to_vec(), text));
        offset += length;
    }
    rows
}

/// The supported forms, one string each.
pub fn forms(arch: Arch) -> Vec<String> {
    match arch {
        Arch::X86_64 => asm_x86::forms(),
        Arch::Aarch64 => asm_a64::forms(),
    }
}

/// What is outside the supported forms, in words.
pub fn unsupported_summary(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => asm_x86::UNSUPPORTED,
        Arch::Aarch64 => asm_a64::UNSUPPORTED,
    }
}

/// Lower-case hex of bytes.
pub fn hex_bytes(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Parse hex bytes, allowing spaces between bytes.
pub fn parse_hex(text: &str) -> anyhow::Result<Vec<u8>> {
    let digits: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let digits = digits.strip_prefix("0x").unwrap_or(&digits);
    // Checked before slicing by byte: other text would cut a character.
    anyhow::ensure!(
        digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "hex bytes hold the digits 0-9 and a-f only"
    );
    anyhow::ensure!(
        digits.len() % 2 == 0,
        "hex bytes need an even number of digits"
    );
    (0..digits.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&digits[at..at + 2], 16)
                .map_err(|_| anyhow::anyhow!("{:?} is not a hex byte", &digits[at..at + 2]))
        })
        .collect()
}

/// A number as either assembler prints or takes it: decimal, `0x` hex,
/// MASM `0FFh` hex, with an optional sign. At most 64 bits of magnitude.
pub fn parse_number(text: &str) -> Option<i128> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() {
        return None;
    }
    let magnitude = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.len() > 16 {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()?
    } else if let Some(hex) = digits
        .strip_suffix('h')
        .or_else(|| digits.strip_suffix('H'))
    {
        // MASM: a leading decimal digit, then hex digits.
        if !hex.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let hex = hex.trim_start_matches('0');
        if hex.len() > 16 {
            return None;
        }
        if hex.is_empty() {
            0
        } else {
            u64::from_str_radix(hex, 16).ok()?
        }
    } else {
        if !digits.chars().all(|c| c.is_ascii_digit()) || digits.len() > 20 {
            return None;
        }
        digits.parse::<u64>().ok()?
    };
    let value = i128::from(magnitude);
    Some(if negative { -value } else { value })
}

/// A name operand: letters, digits and `_ . $ @ ?`, not starting with a digit.
pub fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 512
        && !text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@' | '?' | ':'))
}

/// `$+N` / `$-N` / `$`: an offset from the instruction's own address.
pub fn parse_relative(text: &str) -> Option<i128> {
    let rest = text.trim().strip_prefix('$')?.trim();
    if rest.is_empty() {
        return Some(0);
    }
    let (negative, number) = if let Some(number) = rest.strip_prefix('-') {
        (true, number)
    } else {
        (false, rest.strip_prefix('+')?)
    };
    let value = parse_number(number.trim())?;
    if value < 0 {
        return None;
    }
    Some(if negative { -value } else { value })
}
