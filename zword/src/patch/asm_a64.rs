//! AArch64 assembly for patches.
//!
//! A hand-written encoder of the integer forms patches need. Every word is
//! decoded again by zword's AArch64 decoder; the decoder's text is parsed
//! and encoded once more, and must give the same word, so the assembler
//! never emits an encoding the decoder reads as something else.

use super::asm::{AsmError, Assembled, Resolve, Symbol, is_name, parse_number, parse_relative};

pub const UNSUPPORTED: &str = "Only the integer forms listed in `forms` are encoded. Not \
    encoded: SIMD and floating point, system registers (mrs/msr) and other system \
    instructions, atomics and exclusive loads/stores, pointer authentication, \
    extended-register operands (sxtw/uxtw on an index or source register), bitfield \
    instructions other than the shift and extend aliases (ubfx, bfi, ...), conditional \
    compare, ldpsw, prefetch, `ldr Xt, =value` pseudo-instructions and immediates that need \
    more than one instruction (write movz then movk).";

/// A general register operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reg {
    n: u32,
    x: bool,
    sp: bool,
    zr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShiftKind {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

#[derive(Debug, Clone, PartialEq)]
enum MemOffset {
    None,
    Imm(i128),
    Reg(Reg, Option<(ShiftKind, u32)>),
}

#[derive(Debug, Clone, PartialEq)]
struct Mem {
    base: Reg,
    offset: MemOffset,
    writeback: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Op {
    Reg(Reg),
    /// `#value`.
    Imm(i128),
    /// A bare number: an address where a target is expected.
    Num(i128),
    Shift(ShiftKind, u32),
    Cond(u32),
    Mem(Mem),
    /// `$+N`, or a name: a resolved target.
    Target(u64),
    /// A name resolving to an import slot.
    Slot(u64),
}

fn invalid(message: impl Into<String>) -> AsmError {
    AsmError::Invalid(message.into())
}

fn unsupported(message: impl Into<String>) -> AsmError {
    AsmError::Unsupported(message.into())
}

const CONDITIONS: &[(&str, u32)] = &[
    ("eq", 0),
    ("ne", 1),
    ("cs", 2),
    ("hs", 2),
    ("cc", 3),
    ("lo", 3),
    ("mi", 4),
    ("pl", 5),
    ("vs", 6),
    ("vc", 7),
    ("hi", 8),
    ("ls", 9),
    ("ge", 10),
    ("lt", 11),
    ("gt", 12),
    ("le", 13),
    ("al", 14),
    ("nv", 15),
];

fn condition(text: &str) -> Option<u32> {
    CONDITIONS
        .iter()
        .find(|(name, _)| *name == text)
        .map(|(_, code)| *code)
}

fn register(text: &str) -> Option<Reg> {
    let plain = |n: u32, x: bool| Reg {
        n,
        x,
        sp: false,
        zr: false,
    };
    match text {
        "sp" => {
            return Some(Reg {
                n: 31,
                x: true,
                sp: true,
                zr: false,
            });
        }
        "wsp" => {
            return Some(Reg {
                n: 31,
                x: false,
                sp: true,
                zr: false,
            });
        }
        "xzr" => {
            return Some(Reg {
                n: 31,
                x: true,
                sp: false,
                zr: true,
            });
        }
        "wzr" => {
            return Some(Reg {
                n: 31,
                x: false,
                sp: false,
                zr: true,
            });
        }
        "fp" => return Some(plain(29, true)),
        "lr" => return Some(plain(30, true)),
        _ => {}
    }
    let (x, number) = match text.as_bytes().first() {
        Some(b'x') => (true, &text[1..]),
        Some(b'w') => (false, &text[1..]),
        _ => return None,
    };
    if number.is_empty() || number.len() > 2 || !number.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if number.len() == 2 && number.starts_with('0') {
        return None;
    }
    let n: u32 = number.parse().ok()?;
    (n <= 30).then(|| plain(n, x))
}

fn shift_kind(text: &str) -> Option<ShiftKind> {
    Some(match text {
        "lsl" => ShiftKind::Lsl,
        "lsr" => ShiftKind::Lsr,
        "asr" => ShiftKind::Asr,
        "ror" => ShiftKind::Ror,
        _ => return None,
    })
}

fn immediate(text: &str) -> Option<i128> {
    parse_number(text.strip_prefix('#')?.trim())
}

fn split_top(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for c in text.chars() {
        match c {
            '[' | '{' => {
                depth += 1;
                current.push(c);
            }
            ']' | '}' => {
                depth -= 1;
                current.push(c);
            }
            ',' if depth == 0 => {
                parts.push(current.trim().to_owned());
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() || !parts.is_empty() {
        parts.push(current.trim().to_owned());
    }
    parts
}

fn parse_shift(text: &str) -> Result<Option<(ShiftKind, u32)>, AsmError> {
    let mut words = text.split_whitespace();
    let Some(kind) = words.next().and_then(shift_kind) else {
        return Ok(None);
    };
    let amount = words
        .next()
        .ok_or_else(|| invalid(format!("`{text}`: no shift amount")))?;
    if words.next().is_some() {
        return Err(invalid(format!("`{text}`: one shift amount")));
    }
    let value = amount
        .strip_prefix('#')
        .map_or_else(|| parse_number(amount), parse_number)
        .filter(|value| (0..=63).contains(value))
        .ok_or_else(|| invalid(format!("`{text}`: the shift amount must be 0 to 63")))?;
    Ok(Some((kind, value as u32)))
}

fn parse_memory(text: &str) -> Result<Mem, AsmError> {
    let (inner, writeback) = match text.strip_suffix('!') {
        Some(rest) => (rest.trim(), true),
        None => (text, false),
    };
    let inner = inner
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| invalid(format!("`{text}`: unbalanced brackets")))?;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let base = register(parts[0])
        .filter(|r| r.x && !r.zr)
        .ok_or_else(|| invalid(format!("`{text}`: the base must be sp or an X register")))?;
    let offset = match parts.as_slice() {
        [_] => MemOffset::None,
        [_, second] if second.starts_with('#') => MemOffset::Imm(
            immediate(second).ok_or_else(|| invalid(format!("`{second}` is not a number")))?,
        ),
        [_, second, rest @ ..] => {
            let index =
                register(second).ok_or_else(|| invalid(format!("`{second}` is not an offset")))?;
            if index.sp {
                return Err(invalid("sp cannot be an index register"));
            }
            let shift = match rest {
                [] => None,
                [shift] => match parse_shift(shift)? {
                    Some(shift) => Some(shift),
                    None => {
                        return Err(unsupported(format!(
                            "extended index operands (`{shift}`) are not encoded; use an X \
                             index with lsl"
                        )));
                    }
                },
                _ => return Err(invalid(format!("`{text}`: too many parts"))),
            };
            if !index.x {
                return Err(unsupported(
                    "a W index register (sxtw/uxtw) is not encoded; use an X index",
                ));
            }
            MemOffset::Reg(index, shift)
        }
        _ => return Err(invalid(format!("`{text}` is not a memory operand"))),
    };
    if writeback && !matches!(offset, MemOffset::Imm(_)) {
        return Err(invalid(format!(
            "`{text}`: pre-index needs an immediate offset"
        )));
    }
    Ok(Mem {
        base,
        offset,
        writeback,
    })
}

struct Line {
    mnemonic: String,
    ops: Vec<Op>,
    resolved: Option<(String, u64)>,
}

const SUPPORTED: &[&str] = &[
    "nop", "brk", "svc", "ret", "br", "blr", "b", "bl", "cbz", "cbnz", "tbz", "tbnz", "adr",
    "adrp", "add", "adds", "sub", "subs", "cmp", "cmn", "neg", "negs", "and", "orr", "eor", "ands",
    "bic", "orn", "eon", "bics", "tst", "mvn", "mov", "movz", "movn", "movk", "lsl", "lsr", "asr",
    "ror", "lslv", "lsrv", "asrv", "rorv", "sxtb", "sxth", "sxtw", "uxtb", "uxth", "mul", "mneg",
    "madd", "msub", "smulh", "umulh", "smull", "umull", "sdiv", "udiv", "extr", "csel", "csinc",
    "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "ldr", "str", "ldrb", "strb",
    "ldrh", "strh", "ldrsb", "ldrsh", "ldrsw", "ldur", "stur", "ldurb", "sturb", "ldurh", "sturh",
    "ldursb", "ldursh", "ldursw", "ldp", "stp",
];

fn parse(address: u64, line: &str, resolve: Resolve<'_>) -> Result<Line, AsmError> {
    let line = line.trim().to_ascii_lowercase();
    let (mnemonic, rest) = match line.find(char::is_whitespace) {
        Some(at) => (line[..at].to_owned(), line[at..].trim().to_owned()),
        None => (line.clone(), String::new()),
    };
    let conditional = mnemonic
        .strip_prefix("b.")
        .is_some_and(|code| condition(code).is_some());
    if !conditional && !SUPPORTED.contains(&mnemonic.as_str()) {
        let m = mnemonic.as_str();
        return Err(
            if KNOWN_UNSUPPORTED.contains(&m)
                || m.starts_with("ld")
                || m.starts_with("st")
                || m.starts_with('f')
            {
                unsupported(format!(
                    "`{m}` is not among the supported AArch64 forms (see forms)"
                ))
            } else {
                invalid(format!(
                    "`{m}` is not a supported AArch64 mnemonic (see forms)"
                ))
            },
        );
    }
    let mut ops = Vec::new();
    let mut resolved = None;
    for part in split_top(&rest) {
        if part.is_empty() {
            return Err(invalid("an operand is empty"));
        }
        ops.push(parse_op(address, &part, resolve, &mut resolved)?);
    }
    if ops.len() > 5 {
        return Err(invalid("too many operands"));
    }
    Ok(Line {
        mnemonic,
        ops,
        resolved,
    })
}

fn parse_op(
    address: u64,
    text: &str,
    resolve: Resolve<'_>,
    resolved: &mut Option<(String, u64)>,
) -> Result<Op, AsmError> {
    if text.starts_with('[') {
        return Ok(Op::Mem(parse_memory(text)?));
    }
    if text.starts_with('{') {
        return Err(unsupported(
            "register lists (SIMD structures) are not encoded",
        ));
    }
    if text.starts_with('=') {
        return Err(unsupported(
            "`ldr Xt, =value` is a pseudo-instruction; write movz/movk or a literal load",
        ));
    }
    if let Some(register) = register(text) {
        return Ok(Op::Reg(register));
    }
    if let Some(value) = text.strip_prefix('#') {
        return parse_number(value.trim())
            .map(Op::Imm)
            .ok_or_else(|| invalid(format!("`{text}` is not a number")));
    }
    if let Some(shift) = parse_shift(text)? {
        return Ok(Op::Shift(shift.0, shift.1));
    }
    if let Some(code) = condition(text) {
        return Ok(Op::Cond(code));
    }
    if let Some(offset) = parse_relative(text) {
        let target = i128::from(address) + offset;
        if !(0..=i128::from(u64::MAX)).contains(&target) {
            return Err(invalid(format!("`{text}` is outside the address space")));
        }
        return Ok(Op::Target(target as u64));
    }
    if let Some(value) = parse_number(text) {
        return Ok(Op::Num(value));
    }
    let first = text.split_whitespace().next().unwrap_or("");
    if matches!(
        first,
        "sxtw" | "uxtw" | "sxtx" | "uxtx" | "sxtb" | "uxtb" | "sxth" | "uxth"
    ) {
        return Err(unsupported(format!(
            "extended-register operands (`{text}`) are not encoded"
        )));
    }
    if text.len() >= 2
        && matches!(text.as_bytes()[0], b'v' | b'q' | b'd' | b's' | b'h' | b'b')
        && text[1..].chars().take_while(|c| c.is_ascii_digit()).count() > 0
    {
        return Err(unsupported(format!(
            "`{text}`: SIMD and floating-point registers are not encoded"
        )));
    }
    if is_name(text) {
        return match resolve(text) {
            Some(Symbol::Address(target)) => {
                *resolved = Some((text.to_owned(), target));
                Ok(Op::Target(target))
            }
            Some(Symbol::Slot(slot)) => {
                *resolved = Some((text.to_owned(), slot));
                Ok(Op::Slot(slot))
            }
            None => Err(invalid(format!(
                "`{text}` names no function, export, import or annotated name of this binary"
            ))),
        };
    }
    Err(invalid(format!("`{text}` is not an operand")))
}

// ---- operand helpers ----

fn gp(op: &Op, what: &str) -> Result<Reg, AsmError> {
    match op {
        Op::Reg(register) if !register.sp => Ok(*register),
        Op::Reg(_) => Err(invalid(format!("{what} cannot be sp"))),
        _ => Err(invalid(format!("{what} must be a general register"))),
    }
}

fn same_width(registers: &[Reg]) -> Result<bool, AsmError> {
    let x = registers[0].x;
    if registers.iter().any(|register| register.x != x) {
        return Err(invalid("the registers must all be X or all be W"));
    }
    Ok(x)
}

fn imm(op: &Op) -> Option<i128> {
    match op {
        Op::Imm(value) | Op::Num(value) => Some(*value),
        _ => None,
    }
}

fn sf(x: bool) -> u32 {
    u32::from(x) << 31
}

fn zr() -> Reg {
    Reg {
        n: 31,
        x: true,
        sp: false,
        zr: true,
    }
}

fn zr_of(x: bool) -> Reg {
    Reg { x, ..zr() }
}

/// The branch or literal target of an operand, as an address.
fn target(op: &Op, slot_ok: bool) -> Result<u64, AsmError> {
    match op {
        Op::Target(address) => Ok(*address),
        Op::Num(value) if (0..=i128::from(u64::MAX)).contains(value) => Ok(*value as u64),
        Op::Slot(slot) if slot_ok => Ok(*slot),
        Op::Slot(_) => Err(invalid(
            "this name is an import slot: AArch64 cannot branch through a slot in one \
             instruction; call the import's stub, or load the slot (ldr x16, name) and blr x16",
        )),
        _ => Err(invalid("expected a target address, $+N or a name")),
    }
}

fn pc_offset(
    address: u64,
    target: u64,
    bits: u32,
    scale: u32,
    what: &str,
) -> Result<u32, AsmError> {
    let delta = i128::from(target) - i128::from(address);
    if delta % i128::from(scale) != 0 {
        return Err(invalid(format!(
            "{what}: the target {target:#x} is not {scale}-byte aligned"
        )));
    }
    let units = delta / i128::from(scale);
    let limit = 1i128 << (bits - 1);
    if units < -limit || units >= limit {
        return Err(invalid(format!(
            "{what}: the target {target:#x} is out of range (+/-{:#x} bytes)",
            limit * i128::from(scale)
        )));
    }
    Ok((units as i64 as u32) & ((1u32 << bits) - 1))
}

/// The logical-immediate fields (N, immr, imms) of a bitmask, if it is one.
pub fn encode_bitmask(value: u64, x: bool) -> Option<(u32, u32, u32)> {
    let width: u32 = if x { 64 } else { 32 };
    if !x && value >> 32 != 0 {
        return None;
    }
    let all = if x { u64::MAX } else { 0xffff_ffff };
    if value == 0 || value == all {
        return None;
    }
    let mut size = width;
    // Smallest repeating element.
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if (value & mask) != ((value >> half) & mask) {
            break;
        }
        size = half;
    }
    let mask = if size == 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let element = value & mask;
    // Rotate right until the run of ones starts at bit 0 and is contiguous.
    let ones = element.count_ones();
    for rotation in 0..size {
        let rotated = if rotation == 0 {
            element
        } else {
            ((element >> rotation) | (element << (size - rotation))) & mask
        };
        if rotated == (1u64 << ones) - 1 {
            // element = ROR(run, r) where r = (size - rotation) % size.
            let immr = (size - rotation) % size;
            let n = u32::from(size == 64);
            let imms = (!(size * 2 - 1) & 0x3f) | (ones - 1);
            return Some((n, immr, imms));
        }
    }
    None
}

fn invert(cond: u32) -> u32 {
    cond ^ 1
}

// ---- encoders ----

fn add_sub(sub: bool, s: bool, rd: Reg, rn: Reg, rest: &[Op], what: &str) -> Result<u32, AsmError> {
    let x = same_width(&[rd, rn])?;
    match rest {
        [value] | [value, Op::Shift(ShiftKind::Lsl, _)] if imm(value).is_some() => {
            let mut value = imm(value).unwrap_or_default();
            let mut sub = sub;
            let explicit = match rest.get(1) {
                Some(Op::Shift(ShiftKind::Lsl, amount)) => match amount {
                    0 => Some(false),
                    12 => Some(true),
                    _ => {
                        return Err(invalid(format!(
                            "{what}: the immediate shift is lsl #0 or lsl #12"
                        )));
                    }
                },
                _ => None,
            };
            if value < 0 {
                sub = !sub;
                value = -value;
            }
            let (shift, field) = match explicit {
                Some(true) if value <= 0xfff => (1, value),
                Some(false) | None if value <= 0xfff => (0, value),
                None if value & 0xfff == 0 && value >> 12 <= 0xfff => (1, value >> 12),
                _ => {
                    return Err(invalid(format!(
                        "{what}: the immediate must be 0 to 0xfff, optionally shifted left by 12"
                    )));
                }
            };
            if rd.zr && !s || rd.sp && s || rn.zr {
                return Err(invalid(format!(
                    "{what}: with an immediate, the destination is sp (not the zero register) \
                     unless flags are set, and the source is sp or a register"
                )));
            }
            Ok(0x1100_0000
                | sf(x)
                | u32::from(sub) << 30
                | u32::from(s) << 29
                | shift << 22
                | (field as u32) << 10
                | rn.n << 5
                | rd.n)
        }
        [Op::Reg(rm), shift @ ..] => {
            if rm.sp {
                return Err(invalid(format!("{what}: the second source cannot be sp")));
            }
            same_width(&[rd, rn, *rm])?;
            let shift = match shift {
                [] => None,
                [Op::Shift(kind, amount)] => Some((*kind, *amount)),
                _ => {
                    return Err(invalid(format!(
                        "{what}: expected a shift after the register"
                    )));
                }
            };
            let extended = (rd.sp && !s) || rn.sp;
            // In the extended form register 31 as the destination is sp
            // unless the flags are set: "add xzr, sp, x1" would write sp.
            if rd.sp && s || rn.zr && extended || rd.zr && extended && !s {
                return Err(invalid(format!("{what}: invalid use of sp")));
            }
            if extended {
                let amount = match shift {
                    None => 0,
                    Some((ShiftKind::Lsl, amount)) if amount <= 4 => amount,
                    _ => {
                        return Err(invalid(format!(
                            "{what}: with sp, the register may only be shifted left by 0 to 4"
                        )));
                    }
                };
                let option = if x { 0b011 } else { 0b010 };
                return Ok(0x0B20_0000
                    | sf(x)
                    | u32::from(sub) << 30
                    | u32::from(s) << 29
                    | rm.n << 16
                    | option << 13
                    | amount << 10
                    | rn.n << 5
                    | rd.n);
            }
            let (kind, amount) = shift.unwrap_or((ShiftKind::Lsl, 0));
            let code = match kind {
                ShiftKind::Lsl => 0,
                ShiftKind::Lsr => 1,
                ShiftKind::Asr => 2,
                ShiftKind::Ror => {
                    return Err(invalid(format!("{what}: ror is not a shift of add/sub")));
                }
            };
            if amount >= if x { 64 } else { 32 } {
                return Err(invalid(format!("{what}: shift amount out of range")));
            }
            Ok(0x0B00_0000
                | sf(x)
                | u32::from(sub) << 30
                | u32::from(s) << 29
                | code << 22
                | rm.n << 16
                | amount << 10
                | rn.n << 5
                | rd.n)
        }
        _ => Err(invalid(format!(
            "{what}: expected an immediate or a register"
        ))),
    }
}

/// opc: and 0, orr 1, eor 2, ands 3; `negate` selects bic/orn/eon/bics.
fn logical(
    opc: u32,
    negate: bool,
    rd: Reg,
    rn: Reg,
    rest: &[Op],
    what: &str,
) -> Result<u32, AsmError> {
    let x = same_width(&[rd, rn])?;
    match rest {
        [value] if imm(value).is_some() => {
            if negate {
                return Err(invalid(format!("{what} takes no immediate")));
            }
            let value = imm(value).unwrap_or_default();
            let bits = if x {
                if !(i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(&value) {
                    return Err(invalid(format!("{what}: immediate out of range")));
                }
                value as u64
            } else {
                if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&value) {
                    return Err(invalid(format!("{what}: immediate out of range")));
                }
                u64::from(value as u32)
            };
            let (n, immr, imms) = encode_bitmask(bits, x).ok_or_else(|| {
                invalid(format!(
                    "{what}: {bits:#x} is not a logical (bitmask) immediate"
                ))
            })?;
            if rn.sp || (rd.zr && opc != 3) || (rd.sp && opc == 3) {
                return Err(invalid(format!(
                    "{what}: invalid use of sp or the zero register"
                )));
            }
            Ok(0x1200_0000
                | sf(x)
                | opc << 29
                | n << 22
                | immr << 16
                | imms << 10
                | rn.n << 5
                | rd.n)
        }
        [Op::Reg(rm), shift @ ..] => {
            if rd.sp || rn.sp || rm.sp {
                return Err(invalid(format!(
                    "{what}: sp is not an operand of a register form"
                )));
            }
            same_width(&[rd, rn, *rm])?;
            let (kind, amount) = match shift {
                [] => (ShiftKind::Lsl, 0),
                [Op::Shift(kind, amount)] => (*kind, *amount),
                _ => {
                    return Err(invalid(format!(
                        "{what}: expected a shift after the register"
                    )));
                }
            };
            if amount >= if x { 64 } else { 32 } {
                return Err(invalid(format!("{what}: shift amount out of range")));
            }
            let code = match kind {
                ShiftKind::Lsl => 0,
                ShiftKind::Lsr => 1,
                ShiftKind::Asr => 2,
                ShiftKind::Ror => 3,
            };
            Ok(0x0A00_0000
                | sf(x)
                | opc << 29
                | code << 22
                | u32::from(negate) << 21
                | rm.n << 16
                | amount << 10
                | rn.n << 5
                | rd.n)
        }
        _ => Err(invalid(format!(
            "{what}: expected an immediate or a register"
        ))),
    }
}

/// opc: movn 0, movz 2, movk 3.
fn move_wide(opc: u32, rd: Reg, rest: &[Op], what: &str) -> Result<u32, AsmError> {
    if rd.sp {
        return Err(invalid(format!("{what}: the destination cannot be sp")));
    }
    let x = rd.x;
    let value = rest
        .first()
        .and_then(imm)
        .ok_or_else(|| invalid(format!("{what}: expected #imm16")))?;
    let (field, hw) = match rest.get(1) {
        Some(Op::Shift(ShiftKind::Lsl, amount)) => {
            if amount % 16 != 0 || *amount >= if x { 64 } else { 32 } {
                return Err(invalid(format!(
                    "{what}: the shift is lsl #0, #16 (or #32, #48 for X)"
                )));
            }
            (value, amount / 16)
        }
        None => {
            let limit = if x { 4 } else { 2 };
            let found = (0..limit).find(|hw| {
                value >= 0
                    && (value >> (16 * hw)) <= 0xffff
                    && value & ((1i128 << (16 * hw)) - 1) == 0
            });
            match found {
                Some(hw) => (value >> (16 * hw), hw as u32),
                None => {
                    return Err(invalid(format!(
                        "{what}: {value:#x} is not a 16-bit field at a 16-bit position"
                    )));
                }
            }
        }
        _ => {
            return Err(invalid(format!(
                "{what}: expected lsl #N after the immediate"
            )));
        }
    };
    if !(0..=0xffff).contains(&field) || rest.len() > 2 {
        return Err(invalid(format!("{what}: the immediate is 0 to 0xffff")));
    }
    Ok(0x1280_0000 | sf(x) | opc << 29 | hw << 21 | (field as u32) << 5 | rd.n)
}

fn mov(rd: Reg, rest: &[Op]) -> Result<u32, AsmError> {
    match rest {
        [Op::Reg(rm)] => {
            same_width(&[rd, *rm])?;
            if rd.sp || rm.sp {
                // mov to or from sp: add rd, rn, #0.
                if rd.zr || rm.zr {
                    return Err(invalid("mov: sp and the zero register cannot be combined"));
                }
                return add_sub(false, false, rd, *rm, &[Op::Imm(0)], "mov");
            }
            logical(1, false, rd, zr_of(rd.x), &[Op::Reg(*rm)], "mov")
        }
        [value] if imm(value).is_some() => {
            let value = imm(value).unwrap_or_default();
            let x = rd.x;
            let width_mask: u64 = if x { u64::MAX } else { 0xffff_ffff };
            let in_range = if x {
                (i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(&value)
            } else {
                (i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&value)
            };
            if !in_range {
                return Err(invalid(
                    "mov: immediate out of range for the register width",
                ));
            }
            let bits = (value as u64) & width_mask;
            let chunks = if x { 4 } else { 2 };
            if !rd.sp {
                for hw in 0..chunks {
                    if bits & !(0xffffu64 << (16 * hw)) == 0 {
                        let field = (bits >> (16 * hw)) & 0xffff;
                        if field != 0 || hw == 0 {
                            return Ok(0x1280_0000
                                | sf(x)
                                | 2 << 29
                                | hw << 21
                                | (field as u32) << 5
                                | rd.n);
                        }
                    }
                }
                let inverted = !bits & width_mask;
                for hw in 0..chunks {
                    if inverted & !(0xffffu64 << (16 * hw)) == 0 {
                        let field = (inverted >> (16 * hw)) & 0xffff;
                        if (field != 0 || hw == 0) && !(!x && field == 0xffff) {
                            return Ok(0x1280_0000 | sf(x) | hw << 21 | (field as u32) << 5 | rd.n);
                        }
                    }
                }
            }
            if encode_bitmask(bits, x).is_some() {
                return logical(1, false, rd, zr_of(x), &[Op::Imm(i128::from(bits))], "mov");
            }
            let mut steps = Vec::new();
            for hw in 0..chunks {
                let field = (bits >> (16 * hw)) & 0xffff;
                if field != 0 {
                    let word = if steps.is_empty() { "movz" } else { "movk" };
                    steps.push(format!(
                        "{word} {}{}, #{field:#x}, lsl #{}",
                        if x { 'x' } else { 'w' },
                        rd.n,
                        16 * hw
                    ));
                }
            }
            Err(unsupported(format!(
                "mov: {bits:#x} needs more than one instruction; write: {}",
                steps.join("; ")
            )))
        }
        _ => Err(invalid("mov: expected a register or an immediate")),
    }
}

/// opc: sbfm 0, ubfm 2.
fn bitfield(opc: u32, rd: Reg, rn: Reg, immr: u32, imms: u32) -> u32 {
    let x = rd.x;
    0x1300_0000
        | sf(x)
        | opc << 29
        | u32::from(x) << 22
        | immr << 16
        | imms << 10
        | rn.n << 5
        | rd.n
}

fn shift_imm(kind: ShiftKind, rd: Reg, rn: Reg, amount: i128) -> Result<u32, AsmError> {
    let x = same_width(&[rd, rn])?;
    if rd.sp || rn.sp {
        return Err(invalid("a shift takes no sp"));
    }
    let width = if x { 64 } else { 32 };
    if !(0..width).contains(&amount) {
        return Err(invalid(format!(
            "the shift amount must be 0 to {}",
            width - 1
        )));
    }
    let s = amount as u32;
    let top = width as u32 - 1;
    Ok(match kind {
        ShiftKind::Lsl => bitfield(2, rd, rn, (width as u32 - s) % width as u32, top - s),
        ShiftKind::Lsr => bitfield(2, rd, rn, s, top),
        ShiftKind::Asr => bitfield(0, rd, rn, s, top),
        ShiftKind::Ror => {
            0x1380_0000 | sf(x) | u32::from(x) << 22 | rn.n << 16 | s << 10 | rn.n << 5 | rd.n
        }
    })
}

fn two_source(opcode: u32, rd: Reg, rn: Reg, rm: Reg) -> Result<u32, AsmError> {
    let x = same_width(&[rd, rn, rm])?;
    if rd.sp || rn.sp || rm.sp {
        return Err(invalid("sp is not an operand here"));
    }
    Ok(0x1AC0_0000 | sf(x) | rm.n << 16 | opcode << 10 | rn.n << 5 | rd.n)
}

fn three_source(
    base: u32,
    o0: bool,
    rd: Reg,
    rn: Reg,
    rm: Reg,
    ra: Reg,
    long: bool,
) -> Result<u32, AsmError> {
    if rd.sp || rn.sp || rm.sp || ra.sp {
        return Err(invalid("sp is not an operand here"));
    }
    if long {
        if !rd.x || !ra.x || rn.x || rm.x {
            return Err(invalid(
                "long multiplies take an X destination and W sources",
            ));
        }
        return Ok(base | u32::from(o0) << 15 | rm.n << 16 | ra.n << 10 | rn.n << 5 | rd.n);
    }
    let x = same_width(&[rd, rn, rm, ra])?;
    Ok(base | sf(x) | rm.n << 16 | u32::from(o0) << 15 | ra.n << 10 | rn.n << 5 | rd.n)
}

/// op: csel/csinc 0, csinv/csneg 1; op2: csel/csinv 0, csinc/csneg 1.
fn cond_select(op: u32, op2: u32, rd: Reg, rn: Reg, rm: Reg, cond: u32) -> Result<u32, AsmError> {
    let x = same_width(&[rd, rn, rm])?;
    if rd.sp || rn.sp || rm.sp {
        return Err(invalid("sp is not an operand here"));
    }
    Ok(0x1A80_0000 | sf(x) | op << 30 | rm.n << 16 | cond << 12 | op2 << 10 | rn.n << 5 | rd.n)
}

/// (size, opc) of a load or store, given the transfer register width.
fn load_store_kind(mnemonic: &str, x: bool) -> Result<(u32, u32, bool), AsmError> {
    // (size, opc, unscaled-only)
    let (base, unscaled) = match mnemonic
        .strip_prefix("ldur")
        .map(|rest| format!("ldr{rest}"))
    {
        Some(name) => (name, true),
        None => match mnemonic
            .strip_prefix("stur")
            .map(|rest| format!("str{rest}"))
        {
            Some(name) => (name, true),
            None => (mnemonic.to_owned(), false),
        },
    };
    let pair = match (base.as_str(), x) {
        ("str", false) => (2, 0),
        ("str", true) => (3, 0),
        ("ldr", false) => (2, 1),
        ("ldr", true) => (3, 1),
        ("strb", false) => (0, 0),
        ("ldrb", false) => (0, 1),
        ("ldrsb", true) => (0, 2),
        ("ldrsb", false) => (0, 3),
        ("strh", false) => (1, 0),
        ("ldrh", false) => (1, 1),
        ("ldrsh", true) => (1, 2),
        ("ldrsh", false) => (1, 3),
        ("ldrsw", true) => (2, 2),
        _ => {
            return Err(invalid(format!(
                "{mnemonic}: wrong transfer register width ({})",
                if x { "X" } else { "W" }
            )));
        }
    };
    Ok((pair.0, pair.1, unscaled))
}

fn load_store(address: u64, mnemonic: &str, ops: &[Op]) -> Result<u32, AsmError> {
    let rt = gp(
        ops.first().ok_or_else(|| invalid("expected a register"))?,
        "the transfer register",
    )?;
    let (size, opc, unscaled_only) = load_store_kind(mnemonic, rt.x)?;
    let scale = 1i128 << size;
    match &ops[1..] {
        [Op::Mem(mem)] => {
            let rn = mem.base.n;
            match (&mem.offset, mem.writeback) {
                (MemOffset::None, false) | (MemOffset::Imm(_), false) => {
                    let offset = match mem.offset {
                        MemOffset::Imm(value) => value,
                        _ => 0,
                    };
                    if !unscaled_only
                        && offset >= 0
                        && offset % scale == 0
                        && offset / scale <= 0xfff
                    {
                        return Ok(size << 30
                            | 0x3900_0000
                            | opc << 22
                            | ((offset / scale) as u32) << 10
                            | rn << 5
                            | rt.n);
                    }
                    if (-256..=255).contains(&offset) {
                        return Ok(size << 30
                            | 0x3800_0000
                            | opc << 22
                            | ((offset as i32 as u32) & 0x1ff) << 12
                            | rn << 5
                            | rt.n);
                    }
                    Err(invalid(format!(
                        "{mnemonic}: offset {offset:#x} needs a multiple of {scale} from 0 to {:#x}, or -256 to 255",
                        scale * 0xfff
                    )))
                }
                (MemOffset::Imm(offset), true) => {
                    if unscaled_only {
                        return Err(invalid(format!("{mnemonic} has no pre-index form")));
                    }
                    if !(-256..=255).contains(offset) {
                        return Err(invalid(format!(
                            "{mnemonic}: pre-index offset is -256 to 255"
                        )));
                    }
                    Ok(size << 30
                        | 0x3800_0C00
                        | opc << 22
                        | ((*offset as i32 as u32) & 0x1ff) << 12
                        | rn << 5
                        | rt.n)
                }
                (MemOffset::Reg(index, shift), false) => {
                    if unscaled_only {
                        return Err(invalid(format!("{mnemonic} has no register-offset form")));
                    }
                    let s = match shift {
                        None => 0,
                        Some((ShiftKind::Lsl, amount)) if *amount == size => 1,
                        Some((ShiftKind::Lsl, 0)) => 0,
                        _ => {
                            return Err(invalid(format!(
                                "{mnemonic}: the index shift is lsl #{size} (or none)"
                            )));
                        }
                    };
                    Ok(size << 30
                        | 0x3820_0800
                        | opc << 22
                        | index.n << 16
                        | 0b011 << 13
                        | s << 12
                        | rn << 5
                        | rt.n)
                }
                _ => Err(invalid(format!("{mnemonic}: unsupported addressing"))),
            }
        }
        [Op::Mem(mem), post]
            if imm(post).is_some() && mem.offset == MemOffset::None && !mem.writeback =>
        {
            if unscaled_only {
                return Err(invalid(format!("{mnemonic} has no post-index form")));
            }
            let offset = imm(post).unwrap_or_default();
            if !(-256..=255).contains(&offset) {
                return Err(invalid(format!(
                    "{mnemonic}: post-index offset is -256 to 255"
                )));
            }
            Ok(size << 30
                | 0x3800_0400
                | opc << 22
                | ((offset as i32 as u32) & 0x1ff) << 12
                | mem.base.n << 5
                | rt.n)
        }
        [literal] => {
            let opc_literal = match (mnemonic, rt.x) {
                ("ldr", false) => 0b00,
                ("ldr", true) => 0b01,
                ("ldrsw", true) => 0b10,
                _ => return Err(invalid(format!("{mnemonic} has no literal form"))),
            };
            let target = target(literal, true)?;
            let field = pc_offset(address, target, 19, 4, mnemonic)?;
            Ok(opc_literal << 30 | 0x1800_0000 | field << 5 | rt.n)
        }
        _ => Err(invalid(format!("{mnemonic}: expected [base{{, offset}}]"))),
    }
}

fn load_store_pair(mnemonic: &str, ops: &[Op]) -> Result<u32, AsmError> {
    let (rt, rt2) = match ops {
        [first, second, ..] => (
            gp(first, "the first register")?,
            gp(second, "the second register")?,
        ),
        _ => return Err(invalid(format!("{mnemonic}: expected two registers"))),
    };
    let x = same_width(&[rt, rt2])?;
    let load = mnemonic == "ldp";
    let scale: i128 = if x { 8 } else { 4 };
    let opc = if x { 0b10 } else { 0b00 };
    let (mode, base, offset) = match &ops[2..] {
        [Op::Mem(mem)] => match (&mem.offset, mem.writeback) {
            (MemOffset::None, false) => (0b10, mem.base, 0),
            (MemOffset::Imm(offset), false) => (0b10, mem.base, *offset),
            (MemOffset::Imm(offset), true) => (0b11, mem.base, *offset),
            _ => return Err(invalid(format!("{mnemonic}: unsupported addressing"))),
        },
        [Op::Mem(mem), post]
            if imm(post).is_some() && mem.offset == MemOffset::None && !mem.writeback =>
        {
            (0b01, mem.base, imm(post).unwrap_or_default())
        }
        _ => return Err(invalid(format!("{mnemonic}: expected [base{{, #offset}}]"))),
    };
    if offset % scale != 0 || !(-64..=63).contains(&(offset / scale)) {
        return Err(invalid(format!(
            "{mnemonic}: the offset is a multiple of {scale} from {} to {}",
            -64 * scale,
            63 * scale
        )));
    }
    let field = ((offset / scale) as i32 as u32) & 0x7f;
    Ok(opc << 30
        | 0x2800_0000
        | mode << 23
        | u32::from(load) << 22
        | field << 15
        | rt2.n << 10
        | base.n << 5
        | rt.n)
}

fn need(ops: &[Op], count: usize, what: &str) -> Result<(), AsmError> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(invalid(format!("{what} takes {count} operands")))
    }
}

fn encode(address: u64, line: &Line) -> Result<u32, AsmError> {
    let m = line.mnemonic.as_str();
    let ops = line.ops.as_slice();
    let reg = |index: usize| -> Result<Reg, AsmError> {
        match ops.get(index) {
            Some(Op::Reg(register)) => Ok(*register),
            _ => Err(invalid(format!(
                "{m}: operand {} must be a register",
                index + 1
            ))),
        }
    };
    let cond_at = |index: usize| -> Result<u32, AsmError> {
        match ops.get(index) {
            Some(Op::Cond(code)) => Ok(*code),
            _ => Err(invalid(format!(
                "{m}: operand {} must be a condition",
                index + 1
            ))),
        }
    };
    match m {
        "nop" => {
            need(ops, 0, m)?;
            Ok(0xD503_201F)
        }
        "brk" | "svc" => {
            need(ops, 1, m)?;
            let value = imm(&ops[0])
                .filter(|v| (0..=0xffff).contains(v))
                .ok_or_else(|| invalid(format!("{m}: #imm16")))?;
            Ok(if m == "brk" { 0xD420_0000 } else { 0xD400_0001 } | (value as u32) << 5)
        }
        "ret" => {
            let rn = match ops {
                [] => 30,
                [Op::Reg(r)] if r.x && !r.sp => r.n,
                _ => return Err(invalid("ret takes an optional X register")),
            };
            Ok(0xD65F_0000 | rn << 5)
        }
        "br" | "blr" => {
            need(ops, 1, m)?;
            let rn = gp(&ops[0], "the target register")?;
            if !rn.x || rn.zr {
                return Err(invalid(format!("{m} takes an X register")));
            }
            Ok(if m == "br" { 0xD61F_0000 } else { 0xD63F_0000 } | rn.n << 5)
        }
        "b" | "bl" => {
            need(ops, 1, m)?;
            let field = pc_offset(address, target(&ops[0], false)?, 26, 4, m)?;
            Ok(if m == "b" { 0x1400_0000 } else { 0x9400_0000 } | field)
        }
        _ if m.starts_with("b.") => {
            let code =
                condition(&m[2..]).ok_or_else(|| invalid(format!("`{m}`: unknown condition")))?;
            need(ops, 1, m)?;
            let field = pc_offset(address, target(&ops[0], false)?, 19, 4, m)?;
            Ok(0x5400_0000 | field << 5 | code)
        }
        "cbz" | "cbnz" => {
            need(ops, 2, m)?;
            let rt = gp(&ops[0], "the tested register")?;
            let field = pc_offset(address, target(&ops[1], false)?, 19, 4, m)?;
            Ok(if m == "cbz" { 0x3400_0000 } else { 0x3500_0000 } | sf(rt.x) | field << 5 | rt.n)
        }
        "tbz" | "tbnz" => {
            need(ops, 3, m)?;
            let rt = gp(&ops[0], "the tested register")?;
            let bit = imm(&ops[1]).ok_or_else(|| invalid(format!("{m}: #bit")))?;
            let limit = if rt.x { 64 } else { 32 };
            if !(0..limit).contains(&bit) {
                return Err(invalid(format!("{m}: the bit is 0 to {}", limit - 1)));
            }
            let bit = bit as u32;
            let field = pc_offset(address, target(&ops[2], false)?, 14, 4, m)?;
            // Bits 0-31 are the W form: the decoder shows a W register.
            Ok(if m == "tbz" { 0x3600_0000 } else { 0x3700_0000 }
                | (bit >> 5) << 31
                | (bit & 31) << 19
                | field << 5
                | rt.n)
        }
        "adr" | "adrp" => {
            need(ops, 2, m)?;
            let rd = gp(&ops[0], "the destination")?;
            if !rd.x {
                return Err(invalid(format!("{m} takes an X destination")));
            }
            let target = target(&ops[1], true)?;
            let (delta, base) = if m == "adr" {
                (i128::from(target) - i128::from(address), 0x1000_0000u32)
            } else {
                (
                    (i128::from(target & !0xfff) - i128::from(address & !0xfff)) >> 12,
                    0x9000_0000u32,
                )
            };
            if !(-(1i128 << 20)..(1i128 << 20)).contains(&delta) {
                return Err(invalid(format!("{m}: target out of range")));
            }
            let value = (delta as i32 as u32) & 0x1f_ffff;
            Ok(base | (value & 3) << 29 | (value >> 2) << 5 | rd.n)
        }
        "add" | "adds" | "sub" | "subs" => {
            if ops.len() < 3 {
                return Err(invalid(format!(
                    "{m} takes a destination, a source and an operand"
                )));
            }
            add_sub(
                m.starts_with("sub"),
                m.ends_with('s'),
                reg(0)?,
                reg(1)?,
                &ops[2..],
                m,
            )
        }
        "cmp" | "cmn" => {
            if ops.len() < 2 {
                return Err(invalid(format!("{m} takes two operands")));
            }
            let rn = reg(0)?;
            add_sub(m == "cmp", true, zr_of(rn.x), rn, &ops[1..], m)
        }
        "neg" | "negs" => {
            if ops.len() < 2 {
                return Err(invalid(format!("{m} takes two operands")));
            }
            let rd = reg(0)?;
            if !matches!(ops[1], Op::Reg(_)) {
                return Err(invalid(format!("{m}: the source is a register")));
            }
            add_sub(true, m == "negs", rd, zr_of(rd.x), &ops[1..], m)
        }
        "and" | "orr" | "eor" | "ands" | "bic" | "orn" | "eon" | "bics" => {
            if ops.len() < 3 {
                return Err(invalid(format!(
                    "{m} takes a destination, a source and an operand"
                )));
            }
            let (opc, negate) = match m {
                "and" => (0, false),
                "orr" => (1, false),
                "eor" => (2, false),
                "ands" => (3, false),
                "bic" => (0, true),
                "orn" => (1, true),
                "eon" => (2, true),
                _ => (3, true),
            };
            logical(opc, negate, reg(0)?, reg(1)?, &ops[2..], m)
        }
        "tst" => {
            if ops.len() < 2 {
                return Err(invalid("tst takes two operands"));
            }
            let rn = reg(0)?;
            logical(3, false, zr_of(rn.x), rn, &ops[1..], m)
        }
        "mvn" => {
            if ops.len() < 2 {
                return Err(invalid("mvn takes two operands"));
            }
            let rd = reg(0)?;
            if !matches!(ops[1], Op::Reg(_)) {
                return Err(invalid("mvn: the source is a register"));
            }
            logical(1, true, rd, zr_of(rd.x), &ops[1..], m)
        }
        "mov" => {
            need(ops, 2, m)?;
            mov(reg(0)?, &ops[1..])
        }
        "movz" | "movn" | "movk" => {
            if !(2..=3).contains(&ops.len()) {
                return Err(invalid(format!(
                    "{m} takes a register, #imm16 and an optional lsl"
                )));
            }
            let opc = match m {
                "movn" => 0,
                "movz" => 2,
                _ => 3,
            };
            move_wide(opc, reg(0)?, &ops[1..], m)
        }
        "lsl" | "lsr" | "asr" | "ror" | "lslv" | "lsrv" | "asrv" | "rorv" => {
            need(ops, 3, m)?;
            let kind = shift_kind(&m[..3]).unwrap_or(ShiftKind::Lsl);
            match &ops[2] {
                Op::Reg(rm) => {
                    let opcode = match kind {
                        ShiftKind::Lsl => 0b001000,
                        ShiftKind::Lsr => 0b001001,
                        ShiftKind::Asr => 0b001010,
                        ShiftKind::Ror => 0b001011,
                    };
                    two_source(opcode, reg(0)?, reg(1)?, *rm)
                }
                other => {
                    if m.ends_with('v') {
                        return Err(invalid(format!("{m} takes a register amount")));
                    }
                    let amount =
                        imm(other).ok_or_else(|| invalid(format!("{m}: #amount or a register")))?;
                    shift_imm(kind, reg(0)?, reg(1)?, amount)
                }
            }
        }
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" => {
            need(ops, 2, m)?;
            let (rd, rn) = (reg(0)?, reg(1)?);
            if rd.sp || rn.sp || rn.x {
                return Err(invalid(format!("{m}: the source is a W register")));
            }
            let imms = match &m[3..] {
                "b" => 7,
                "h" => 15,
                _ => 31,
            };
            let signed = m.starts_with('s');
            if (!signed && rd.x) || (m == "sxtw" && !rd.x) {
                return Err(invalid(format!("{m}: wrong destination width")));
            }
            let rn = Reg { x: rd.x, ..rn };
            Ok(bitfield(if signed { 0 } else { 2 }, rd, rn, 0, imms))
        }
        "mul" | "mneg" => {
            need(ops, 3, m)?;
            let rd = reg(0)?;
            three_source(
                0x1B00_0000,
                m == "mneg",
                rd,
                reg(1)?,
                reg(2)?,
                zr_of(rd.x),
                false,
            )
        }
        "madd" | "msub" => {
            need(ops, 4, m)?;
            three_source(
                0x1B00_0000,
                m == "msub",
                reg(0)?,
                reg(1)?,
                reg(2)?,
                reg(3)?,
                false,
            )
        }
        "smulh" | "umulh" => {
            need(ops, 3, m)?;
            let (rd, rn, rm) = (reg(0)?, reg(1)?, reg(2)?);
            if !same_width(&[rd, rn, rm])? {
                return Err(invalid(format!("{m} takes X registers")));
            }
            if rd.sp || rn.sp || rm.sp {
                return Err(invalid("sp is not an operand here"));
            }
            let base = if m == "smulh" {
                0x9B40_0000
            } else {
                0x9BC0_0000
            };
            Ok(base | rm.n << 16 | 31 << 10 | rn.n << 5 | rd.n)
        }
        "extr" => {
            need(ops, 4, m)?;
            let (rd, rn, rm) = (reg(0)?, reg(1)?, reg(2)?);
            let x = same_width(&[rd, rn, rm])?;
            if rd.sp || rn.sp || rm.sp {
                return Err(invalid("sp is not an operand here"));
            }
            let lsb = imm(&ops[3])
                .filter(|lsb| (0..if x { 64 } else { 32 }).contains(lsb))
                .ok_or_else(|| invalid("extr: #lsb within the register width"))?;
            Ok(0x1380_0000
                | sf(x)
                | u32::from(x) << 22
                | rm.n << 16
                | (lsb as u32) << 10
                | rn.n << 5
                | rd.n)
        }
        "smull" | "umull" => {
            need(ops, 3, m)?;
            let base = if m == "smull" {
                0x9B20_0000
            } else {
                0x9BA0_0000
            };
            three_source(base, false, reg(0)?, reg(1)?, reg(2)?, zr(), true)
        }
        "sdiv" | "udiv" => {
            need(ops, 3, m)?;
            two_source(
                if m == "udiv" { 0b000010 } else { 0b000011 },
                reg(0)?,
                reg(1)?,
                reg(2)?,
            )
        }
        "csel" | "csinc" | "csinv" | "csneg" => {
            need(ops, 4, m)?;
            let (op, op2) = match m {
                "csel" => (0, 0),
                "csinc" => (0, 1),
                "csinv" => (1, 0),
                _ => (1, 1),
            };
            cond_select(op, op2, reg(0)?, reg(1)?, reg(2)?, cond_at(3)?)
        }
        "cset" | "csetm" => {
            need(ops, 2, m)?;
            let rd = reg(0)?;
            let cond = cond_at(1)?;
            if cond >= 14 {
                return Err(invalid(format!(
                    "{m} takes a condition other than al and nv"
                )));
            }
            let zero = zr_of(rd.x);
            cond_select(
                u32::from(m == "csetm"),
                u32::from(m == "cset"),
                rd,
                zero,
                zero,
                invert(cond),
            )
        }
        "cinc" | "cinv" | "cneg" => {
            need(ops, 3, m)?;
            let (rd, rn) = (reg(0)?, reg(1)?);
            let cond = cond_at(2)?;
            if cond >= 14 {
                return Err(invalid(format!(
                    "{m} takes a condition other than al and nv"
                )));
            }
            let (op, op2) = match m {
                "cinc" => (0, 1),
                "cinv" => (1, 0),
                _ => (1, 1),
            };
            cond_select(op, op2, rd, rn, rn, invert(cond))
        }
        "ldr" | "str" | "ldrb" | "strb" | "ldrh" | "strh" | "ldrsb" | "ldrsh" | "ldrsw"
        | "ldur" | "stur" | "ldurb" | "sturb" | "ldurh" | "sturh" | "ldursb" | "ldursh"
        | "ldursw" => load_store(address, m, ops),
        "ldp" | "stp" => load_store_pair(m, ops),
        _ => Err(
            if KNOWN_UNSUPPORTED.contains(&m)
                || m.starts_with("ld")
                || m.starts_with("st")
                || m.starts_with('f')
            {
                unsupported(format!(
                    "`{m}` is not among the supported AArch64 forms (see forms)"
                ))
            } else {
                invalid(format!(
                    "`{m}` is not a supported AArch64 mnemonic (see forms)"
                ))
            },
        ),
    }
}

const KNOWN_UNSUPPORTED: &[&str] = &[
    "mrs", "msr", "isb", "dsb", "dmb", "hint", "yield", "wfe", "wfi", "sev", "sevl", "clrex",
    "pacia", "paciasp", "autiasp", "retaa", "braa", "blraa", "xpaclri", "ubfx", "sbfx", "ubfm",
    "sbfm", "bfm", "bfi", "bfxil", "ubfiz", "sbfiz", "ccmp", "ccmn", "rbit", "rev", "rev16",
    "rev32", "clz", "cls", "adc", "adcs", "sbc", "sbcs", "ngc", "ngcs", "smaddl", "umaddl",
    "smsubl", "umsubl", "smnegl", "umnegl", "hvc", "smc", "eret", "drps", "udf", "prfm", "ldpsw",
    "cas", "swp", "ldadd", "dup", "ins", "umov", "smov", "fmov", "scvtf", "ucvtf", "fcvtzs",
    "fcvtzu",
];

/// Decode one word for a listing.
pub fn decode_text(bytes: &[u8]) -> (usize, String) {
    if bytes.len() < 4 {
        return (bytes.len(), "(truncated)".to_owned());
    }
    match crate::aarch64::decode(&bytes[..4]) {
        Ok(instruction) => (4, instruction.to_string()),
        Err(_) => (
            4,
            format!(
                ".word {:#010x}",
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            ),
        ),
    }
}

pub fn assemble(address: u64, line: &str, resolve: Resolve<'_>) -> Result<Assembled, AsmError> {
    let parsed = parse(address, line, resolve)?;
    let word = encode(address, &parsed)?;
    let bytes = word.to_le_bytes().to_vec();
    let decoded = match crate::aarch64::decode(&bytes) {
        Ok(instruction) => instruction.to_string(),
        Err(error) => {
            return Err(AsmError::Failed(format!(
                "`{line}`: zword's decoder rejects the encoding {word:#010x} ({error}); not emitted"
            )));
        }
    };
    // The decoder's text must assemble to the same word.
    let none: &dyn Fn(&str) -> Option<Symbol> = &|_| None;
    let again = parse(address, &decoded, none).and_then(|line| encode(address, &line));
    if again != Ok(word) {
        return Err(AsmError::Failed(format!(
            "`{line}`: zword's decoder reads {word:#010x} as `{decoded}`, which does not \
             assemble back to the same word; not emitted"
        )));
    }
    Ok(Assembled {
        address,
        source: line.trim().to_owned(),
        bytes,
        decoded,
        resolved: parsed.resolved,
    })
}

/// The supported forms.
pub fn forms() -> Vec<String> {
    [
        "add|adds|sub|subs Rd, Rn, #imm12{, lsl #12}  (Rd/Rn may be sp where the architecture allows; a negative immediate swaps add and sub)",
        "add|adds|sub|subs Rd, Rn, Rm{, lsl|lsr|asr #amount}",
        "add|adds|sub|subs Rd, Rn, Rm{, lsl #0-4}  with sp as Rd or Rn (extended register, uxtx/uxtw)",
        "cmp|cmn Rn, #imm12{, lsl #12} | Rn, Rm{, shift #amount}",
        "neg|negs Rd, Rm{, lsl|lsr|asr #amount}",
        "and|orr|eor|ands Rd, Rn, #bitmask",
        "and|orr|eor|ands|bic|orn|eon|bics Rd, Rn, Rm{, lsl|lsr|asr|ror #amount}",
        "tst Rn, #bitmask | Rn, Rm{, shift #amount}",
        "mvn Rd, Rm{, shift #amount}",
        "mov Rd, Rm | mov Rd|sp, sp|Rn | mov Rd, #imm (one movz, movn or orr; otherwise the reply names the movz/movk sequence)",
        "movz|movn|movk Rd, #imm16{, lsl #0|16|32|48}",
        "lsl|lsr|asr|ror Rd, Rn, #amount",
        "lsl|lsr|asr|ror Rd, Rn, Rm  (also lslv|lsrv|asrv|rorv)",
        "sxtb|sxth Rd, Wn; sxtw Xd, Wn; uxtb|uxth Wd, Wn",
        "mul|mneg Rd, Rn, Rm; madd|msub Rd, Rn, Rm, Ra; smulh|umulh Xd, Xn, Xm; smull|umull Xd, Wn, Wm; sdiv|udiv Rd, Rn, Rm",
        "csel|csinc|csinv|csneg Rd, Rn, Rm, cond; cset|csetm Rd, cond; cinc|cinv|cneg Rd, Rn, cond",
        "b|bl target (+/-128 MiB); b.cond target (+/-1 MiB); cbz|cbnz Rt, target (+/-1 MiB); tbz|tbnz Rt, #bit, target (+/-32 KiB)",
        "br|blr Xn; ret {Xn}",
        "ldr|str Wt|Xt, ldrb|strb|ldrh|strh Wt, ldrsb|ldrsh Wt|Xt, ldrsw Xt: [Xn|sp] | [Xn|sp, #imm] (scaled unsigned, else unscaled -256..255) | [Xn|sp, #imm]! | [Xn|sp], #imm | [Xn|sp, Xm{, lsl #size}]",
        "ldur|stur|ldurb|sturb|ldurh|sturh|ldursb|ldursh|ldursw: [Xn|sp{, #-256..255}]",
        "ldr Wt|Xt, target; ldrsw Xt, target (literal, +/-1 MiB; a name of an import slot loads the slot)",
        "ldp|stp Wt1, Wt2 | Xt1, Xt2: [Xn|sp{, #imm7*size}] | [Xn|sp, #imm]! | [Xn|sp], #imm",
        "adr Xd, target (+/-1 MiB); adrp Xd, target (+/-4 GiB, the target's 4 KiB page)",
        "nop; brk #imm16; svc #imm16",
        "registers: x0-x30, w0-w30, xzr, wzr, sp, wsp, fp (x29), lr (x30); conditions: eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al nv; targets: an address, $+N / $-N from the instruction, or a function name",
    ]
    .iter()
    .map(|form| (*form).to_owned())
    .collect()
}
