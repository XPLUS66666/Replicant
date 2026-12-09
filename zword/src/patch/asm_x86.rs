//! x86-64 assembly for patches, on iced-x86's encoder.
//!
//! The text is parsed into operands; every iced-x86 `Code` of the mnemonic
//! that is valid in 64-bit mode, uses the legacy encoding and whose operand
//! kinds accept the operands is tried; the shortest encoding wins. The bytes
//! are decoded again and compared with the parsed operands.

use std::collections::HashMap;
use std::sync::OnceLock;

use iced_x86::{
    Code, Decoder, DecoderOptions, Encoder, EncodingKind, Formatter, Instruction, MasmFormatter,
    MemoryOperand, MemorySize, Mnemonic, OpCodeOperandKind as K, OpKind, Register,
};

use super::asm::{AsmError, Assembled, Resolve, Symbol, is_name, parse_number, parse_relative};

pub const UNSUPPORTED: &str = "Only general-purpose integer instructions are encoded: the \
    mnemonics in `forms`, with 8/16/32/64-bit general registers, immediates, memory operands \
    [base+index*scale+disp] (bare [address] is RIP-relative; fs:/gs: with no base is absolute) \
    and near branch targets. Not encoded: SSE/AVX/x87 and other vector or floating-point \
    instructions, string instructions, segment registers as operands, far branches, moffs \
    forms, 16- and 32-bit addressing, and prefixes (lock, rep).";

/// The mnemonics this assembler encodes, as written, with the iced-x86
/// mnemonic they denote.
const MNEMONICS: &[(&str, Mnemonic)] = &[
    ("mov", Mnemonic::Mov),
    ("movzx", Mnemonic::Movzx),
    ("movsx", Mnemonic::Movsx),
    ("movsxd", Mnemonic::Movsxd),
    ("lea", Mnemonic::Lea),
    ("add", Mnemonic::Add),
    ("adc", Mnemonic::Adc),
    ("sub", Mnemonic::Sub),
    ("sbb", Mnemonic::Sbb),
    ("and", Mnemonic::And),
    ("or", Mnemonic::Or),
    ("xor", Mnemonic::Xor),
    ("cmp", Mnemonic::Cmp),
    ("test", Mnemonic::Test),
    ("inc", Mnemonic::Inc),
    ("dec", Mnemonic::Dec),
    ("neg", Mnemonic::Neg),
    ("not", Mnemonic::Not),
    ("mul", Mnemonic::Mul),
    ("imul", Mnemonic::Imul),
    ("div", Mnemonic::Div),
    ("idiv", Mnemonic::Idiv),
    ("shl", Mnemonic::Shl),
    ("sal", Mnemonic::Shl),
    ("shr", Mnemonic::Shr),
    ("sar", Mnemonic::Sar),
    ("rol", Mnemonic::Rol),
    ("ror", Mnemonic::Ror),
    ("push", Mnemonic::Push),
    ("pop", Mnemonic::Pop),
    ("xchg", Mnemonic::Xchg),
    ("bswap", Mnemonic::Bswap),
    ("bt", Mnemonic::Bt),
    ("bts", Mnemonic::Bts),
    ("btr", Mnemonic::Btr),
    ("jmp", Mnemonic::Jmp),
    ("call", Mnemonic::Call),
    ("ret", Mnemonic::Ret),
    ("nop", Mnemonic::Nop),
    ("int3", Mnemonic::Int3),
    ("ud2", Mnemonic::Ud2),
    ("hlt", Mnemonic::Hlt),
    ("leave", Mnemonic::Leave),
    ("cdq", Mnemonic::Cdq),
    ("cqo", Mnemonic::Cqo),
    ("cdqe", Mnemonic::Cdqe),
    ("cwde", Mnemonic::Cwde),
    ("int", Mnemonic::Int3),
];

/// Condition codes: every spelling and the canonical one.
const CONDITIONS: &[(&str, &str)] = &[
    ("o", "o"),
    ("no", "no"),
    ("b", "b"),
    ("c", "b"),
    ("nae", "b"),
    ("ae", "ae"),
    ("nb", "ae"),
    ("nc", "ae"),
    ("e", "e"),
    ("z", "e"),
    ("ne", "ne"),
    ("nz", "ne"),
    ("be", "be"),
    ("na", "be"),
    ("a", "a"),
    ("nbe", "a"),
    ("s", "s"),
    ("ns", "ns"),
    ("p", "p"),
    ("pe", "p"),
    ("np", "np"),
    ("po", "np"),
    ("l", "l"),
    ("nge", "l"),
    ("ge", "ge"),
    ("nl", "ge"),
    ("le", "le"),
    ("ng", "le"),
    ("g", "g"),
    ("nle", "g"),
];

fn mnemonic_table() -> &'static HashMap<String, Mnemonic> {
    static TABLE: OnceLock<HashMap<String, Mnemonic>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let by_name: HashMap<String, Mnemonic> = Mnemonic::values()
            .map(|mnemonic| (format!("{mnemonic:?}").to_ascii_lowercase(), mnemonic))
            .collect();
        let mut table: HashMap<String, Mnemonic> = MNEMONICS
            .iter()
            .map(|(name, mnemonic)| ((*name).to_owned(), *mnemonic))
            .collect();
        for prefix in ["j", "set", "cmov"] {
            for (spelling, canonical) in CONDITIONS {
                if let Some(mnemonic) = by_name.get(&format!("{prefix}{canonical}")) {
                    table.insert(format!("{prefix}{spelling}"), *mnemonic);
                }
            }
        }
        table
    })
}

fn register_table() -> &'static HashMap<String, Register> {
    static TABLE: OnceLock<HashMap<String, Register>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = HashMap::new();
        for register in Register::values().filter(|register| register.is_gpr()) {
            let name = format!("{register:?}").to_ascii_lowercase();
            if let Some(number) = name.strip_suffix('l').filter(|n| n.starts_with('r')) {
                // iced spells r8b..r15b as R8L..R15L.
                table.insert(format!("{number}b"), register);
            }
            table.insert(name, register);
        }
        table
    })
}

fn is_branch(mnemonic: Mnemonic) -> bool {
    matches!(mnemonic, Mnemonic::Jmp | Mnemonic::Call) || format!("{mnemonic:?}").starts_with('J')
}

/// One parsed operand.
#[derive(Debug, Clone, PartialEq)]
enum Operand {
    Reg(Register),
    Imm(i128),
    Mem(Memory),
    /// A branch target (absolute).
    Target(u64),
}

#[derive(Debug, Clone, PartialEq)]
struct Memory {
    /// Size in bytes from a `ptr` hint.
    size: Option<usize>,
    segment: Register,
    base: Register,
    index: Register,
    scale: u32,
    displacement: i64,
    /// RIP-relative with a displacement from the next instruction (`[rip+N]`).
    rip_offset: Option<i64>,
    /// A RIP-relative operand at this absolute address.
    rip_target: Option<u64>,
}

struct Parsed {
    mnemonic: Mnemonic,
    operands: Vec<Operand>,
    resolved: Option<(String, u64)>,
}

fn invalid(message: impl Into<String>) -> AsmError {
    AsmError::Invalid(message.into())
}

fn unsupported(message: impl Into<String>) -> AsmError {
    AsmError::Unsupported(message.into())
}

fn split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() || !parts.is_empty() {
        parts.push(last);
    }
    parts
}

fn parse(address: u64, line: &str, resolve: Resolve<'_>) -> Result<Parsed, AsmError> {
    let line = line.trim().to_ascii_lowercase();
    let (word, rest) = match line.find(char::is_whitespace) {
        Some(at) => (&line[..at], line[at..].trim()),
        None => (line.as_str(), ""),
    };
    if matches!(
        word,
        "lock" | "rep" | "repe" | "repz" | "repne" | "repnz" | "notrack" | "bnd"
    ) {
        return Err(unsupported(format!(
            "the prefix `{word}` is not encoded; write the instruction without it"
        )));
    }
    let mnemonic = *mnemonic_table().get(word).ok_or_else(|| {
        let known = Mnemonic::values().any(|m| format!("{m:?}").eq_ignore_ascii_case(word));
        if known {
            unsupported(format!(
                "`{word}` is not among the supported mnemonics (general-purpose integer \
                 instructions; see forms)"
            ))
        } else {
            invalid(format!("`{word}` is not an x86 mnemonic"))
        }
    })?;
    let branch = is_branch(mnemonic);
    let mut resolved = None;
    let mut operands = Vec::new();
    for text in split_operands(rest) {
        if text.is_empty() {
            return Err(invalid("an operand is empty"));
        }
        operands.push(parse_operand(
            address,
            text,
            branch,
            resolve,
            &mut resolved,
        )?);
    }
    if operands.len() > 3 {
        return Err(invalid("at most three operands"));
    }
    let mut mnemonic = mnemonic;
    if word == "int" {
        // `int 3` is how the formatter prints int3; other vectors are not
        // encoded.
        if operands != [Operand::Imm(3)] {
            return Err(unsupported("only `int 3` (int3) is encoded"));
        }
        mnemonic = Mnemonic::Int3;
        operands.clear();
    }
    if mnemonic == Mnemonic::Imul
        && let [Operand::Reg(register), Operand::Imm(value)] = operands.as_slice()
    {
        // `imul r, imm` is `imul r, r, imm`.
        operands = vec![
            Operand::Reg(*register),
            Operand::Reg(*register),
            Operand::Imm(*value),
        ];
    }
    Ok(Parsed {
        mnemonic,
        operands,
        resolved,
    })
}

fn parse_operand(
    address: u64,
    text: &str,
    branch: bool,
    resolve: Resolve<'_>,
    resolved: &mut Option<(String, u64)>,
) -> Result<Operand, AsmError> {
    let mut text = text.trim();
    // Branch size words the formatter prints.
    for word in ["short ", "near ptr ", "near "] {
        if let Some(rest) = text.strip_prefix(word) {
            if !branch {
                return Err(invalid(format!(
                    "`{}` applies to branches only",
                    word.trim()
                )));
            }
            text = rest.trim();
        }
    }
    if text.starts_with("far ") {
        return Err(unsupported("far branches are not encoded"));
    }
    let mut size = None;
    for (word, bytes) in [
        ("byte ptr", 1),
        ("word ptr", 2),
        ("dword ptr", 4),
        ("qword ptr", 8),
    ] {
        if let Some(rest) = text.strip_prefix(word) {
            size = Some(bytes);
            text = rest.trim();
        }
    }
    for word in [
        "xmmword ptr",
        "ymmword ptr",
        "zmmword ptr",
        "tbyte ptr",
        "fword ptr",
    ] {
        if text.starts_with(word) {
            return Err(unsupported(format!("`{word}` operands are not encoded")));
        }
    }
    let mut segment = Register::None;
    for (prefix, register) in [("fs:", Register::FS), ("gs:", Register::GS)] {
        if let Some(rest) = text.strip_prefix(prefix) {
            segment = register;
            text = rest.trim();
        }
    }
    for prefix in ["cs:", "ds:", "es:", "ss:"] {
        if text.starts_with(prefix) {
            return Err(unsupported(
                "only fs: and gs: segment overrides are encoded",
            ));
        }
    }
    if text.starts_with('[') {
        let inner = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| invalid(format!("`{text}`: unbalanced brackets")))?;
        let memory = parse_memory(inner, size, segment, resolve, resolved)?;
        return Ok(Operand::Mem(memory));
    }
    if size.is_some() || segment != Register::None {
        return Err(invalid(format!(
            "`{text}`: a size or segment needs a memory operand in brackets"
        )));
    }
    if let Some(register) = register_table().get(text) {
        return Ok(Operand::Reg(*register));
    }
    if Register::values().any(|r| format!("{r:?}").eq_ignore_ascii_case(text)) {
        return Err(unsupported(format!(
            "register `{text}` is not a general-purpose register; only those are encoded"
        )));
    }
    if let Some(offset) = parse_relative(text) {
        let target = i128::from(address) + offset;
        if !(0..=i128::from(u64::MAX)).contains(&target) {
            return Err(invalid(format!("`{text}` is outside the address space")));
        }
        return Ok(Operand::Target(target as u64));
    }
    if let Some(value) = parse_number(text) {
        if branch {
            if !(0..=i128::from(u64::MAX)).contains(&value) {
                return Err(invalid(format!("branch target `{text}` is not an address")));
            }
            return Ok(Operand::Target(value as u64));
        }
        return Ok(Operand::Imm(value));
    }
    if is_name(text) {
        if !branch {
            return Err(invalid(format!(
                "`{text}`: a name is accepted as a branch target or inside brackets as a \
                 RIP-relative memory operand"
            )));
        }
        return match resolve(text) {
            Some(Symbol::Address(target)) => {
                *resolved = Some((text.to_owned(), target));
                Ok(Operand::Target(target))
            }
            Some(Symbol::Slot(slot)) => {
                *resolved = Some((text.to_owned(), slot));
                Ok(Operand::Mem(Memory {
                    size: Some(8),
                    segment: Register::None,
                    base: Register::RIP,
                    index: Register::None,
                    scale: 1,
                    displacement: 0,
                    rip_offset: None,
                    rip_target: Some(slot),
                }))
            }
            None => Err(invalid(format!(
                "`{text}` names no function, export, import or annotated name of this binary"
            ))),
        };
    }
    Err(invalid(format!("`{text}` is not an operand")))
}

fn parse_memory(
    inner: &str,
    size: Option<usize>,
    segment: Register,
    resolve: Resolve<'_>,
    resolved: &mut Option<(String, u64)>,
) -> Result<Memory, AsmError> {
    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1u32;
    let mut displacement: i128 = 0;
    let mut rip = false;
    let mut symbol = None;
    // Split into signed terms.
    let mut terms: Vec<(bool, String)> = Vec::new();
    let mut current = String::new();
    let mut negative = false;
    for c in inner.chars() {
        match c {
            '+' | '-' => {
                let term = current.trim();
                if term.is_empty() {
                    // Only a leading minus may stand without a term before it.
                    if !terms.is_empty() || c == '+' || negative {
                        return Err(invalid(format!("[{inner}]: a sign without a term")));
                    }
                } else {
                    terms.push((negative, term.to_owned()));
                }
                current.clear();
                negative = c == '-';
            }
            c if c.is_whitespace() => current.push(' '),
            c => current.push(c),
        }
    }
    if current.trim().is_empty() {
        return Err(invalid(format!("[{inner}]: ends with a sign or is empty")));
    }
    terms.push((negative, current.trim().to_owned()));
    for (negative, term) in terms {
        let term = term.replace(' ', "");
        if let Some((left, right)) = term.split_once('*') {
            let (register, factor) = match (register_table().get(left), register_table().get(right))
            {
                (Some(register), None) => (*register, right),
                (None, Some(register)) => (*register, left),
                _ => {
                    return Err(invalid(format!(
                        "[{inner}]: `{term}` is not register*scale"
                    )));
                }
            };
            let factor = parse_number(factor)
                .filter(|f| matches!(f, 1 | 2 | 4 | 8))
                .ok_or_else(|| invalid(format!("[{inner}]: the scale must be 1, 2, 4 or 8")))?;
            if negative || index != Register::None {
                return Err(invalid(format!(
                    "[{inner}]: one positive index register at most"
                )));
            }
            index = register;
            scale = factor as u32;
            continue;
        }
        if term == "rip" {
            if negative || base != Register::None || rip {
                return Err(invalid(format!("[{inner}]: rip must be the only base")));
            }
            rip = true;
            continue;
        }
        if let Some(register) = register_table().get(term.as_str()) {
            if negative {
                return Err(invalid(format!(
                    "[{inner}]: a register cannot be subtracted"
                )));
            }
            if base == Register::None && !rip {
                base = *register;
            } else if index == Register::None {
                index = *register;
            } else {
                return Err(invalid(format!("[{inner}]: at most a base and an index")));
            }
            continue;
        }
        if let Some(value) = parse_number(&term) {
            displacement += if negative { -value } else { value };
            continue;
        }
        if is_name(&term) && !negative && symbol.is_none() {
            match resolve(&term) {
                Some(Symbol::Address(address)) | Some(Symbol::Slot(address)) => {
                    *resolved = Some((term.clone(), address));
                    symbol = Some(address);
                    continue;
                }
                None => {
                    return Err(invalid(format!(
                        "`{term}` names no function, export, import or annotated name of this \
                         binary"
                    )));
                }
            }
        }
        return Err(invalid(format!(
            "[{inner}]: `{term}` is not a register or a number"
        )));
    }
    for register in [base, index] {
        if register != Register::None && !register.is_gpr64() {
            return Err(unsupported(format!(
                "[{inner}]: only 64-bit address registers are encoded (16- and 32-bit \
                 addressing is not)"
            )));
        }
    }
    if index == Register::RSP {
        return Err(invalid(format!(
            "[{inner}]: rsp cannot be an index register"
        )));
    }
    if let Some(address) = symbol {
        if base != Register::None || index != Register::None || rip {
            return Err(invalid(format!(
                "[{inner}]: a name is RIP-relative and takes no register"
            )));
        }
        displacement += i128::from(address);
    }
    let mut memory = Memory {
        size,
        segment,
        base,
        index,
        scale,
        displacement: 0,
        rip_offset: None,
        rip_target: None,
    };
    if rip {
        if index != Register::None {
            return Err(invalid(format!("[{inner}]: rip takes no index")));
        }
        memory.base = Register::RIP;
        memory.rip_offset = Some(
            i64::try_from(displacement)
                .ok()
                .filter(|d| i32::try_from(*d).is_ok())
                .ok_or_else(|| invalid(format!("[{inner}]: displacement out of 32-bit range")))?,
        );
        return Ok(memory);
    }
    if base == Register::None && index == Register::None && segment == Register::None {
        // A bare address: RIP-relative, as zword prints RIP-relative operands.
        if !(0..=i128::from(u64::MAX)).contains(&displacement) {
            return Err(invalid(format!("[{inner}]: not an address")));
        }
        memory.base = Register::RIP;
        memory.rip_target = Some(displacement as u64);
        return Ok(memory);
    }
    // Absolute (with a segment) or register-based: a 32-bit signed
    // displacement, or an unsigned 32-bit one that wraps the same way.
    let value = if let Ok(value) = i32::try_from(displacement) {
        i64::from(value)
    } else if (0..=i128::from(u32::MAX)).contains(&displacement) && base == Register::None {
        return Err(invalid(format!(
            "[{inner}]: an absolute address above 0x7fffffff cannot be encoded in 64-bit mode"
        )));
    } else if (i128::from(u64::MAX) - i128::from(i32::MAX)..=i128::from(u64::MAX))
        .contains(&displacement)
    {
        (displacement as u64) as i64
    } else {
        return Err(invalid(format!(
            "[{inner}]: displacement out of 32-bit range"
        )));
    };
    memory.displacement = value;
    Ok(memory)
}

fn gpr_size(register: Register) -> usize {
    if register.is_gpr8() {
        1
    } else if register.is_gpr16() {
        2
    } else if register.is_gpr32() {
        4
    } else {
        8
    }
}

/// Whether an iced operand kind accepts a parsed operand.
fn accepts(kind: K, operand: &Operand, memory_size: MemorySize) -> bool {
    let register_of = |size: usize| match operand {
        Operand::Reg(register) => gpr_size(*register) == size,
        _ => false,
    };
    let memory_of = |size: usize| match operand {
        Operand::Mem(memory) => {
            let code_size = memory_size.size();
            memory.size.is_none_or(|hint| hint == code_size) && code_size == size
        }
        _ => false,
    };
    match kind {
        K::r8_or_mem => register_of(1) || memory_of(1),
        K::r16_or_mem => register_of(2) || memory_of(2),
        K::r32_or_mem => register_of(4) || memory_of(4),
        K::r64_or_mem => register_of(8) || memory_of(8),
        K::r8_reg | K::r8_opcode => register_of(1),
        K::r16_reg | K::r16_rm | K::r16_opcode => register_of(2),
        K::r32_reg | K::r32_rm | K::r32_opcode => register_of(4),
        K::r64_reg | K::r64_rm | K::r64_opcode => register_of(8),
        K::mem => match operand {
            Operand::Mem(memory) => {
                let code_size = memory_size.size();
                code_size == 0 || memory.size.is_none_or(|hint| hint == code_size)
            }
            _ => false,
        },
        K::al => *operand == Operand::Reg(Register::AL),
        K::cl => *operand == Operand::Reg(Register::CL),
        K::ax => *operand == Operand::Reg(Register::AX),
        K::dx => *operand == Operand::Reg(Register::DX),
        K::eax => *operand == Operand::Reg(Register::EAX),
        K::rax => *operand == Operand::Reg(Register::RAX),
        K::imm8
        | K::imm8sex16
        | K::imm8sex32
        | K::imm8sex64
        | K::imm16
        | K::imm32
        | K::imm32sex64
        | K::imm64 => matches!(operand, Operand::Imm(_)),
        K::imm8_const_1 => *operand == Operand::Imm(1),
        K::br64_1 | K::br64_4 => matches!(operand, Operand::Target(_)),
        _ => false,
    }
}

/// Codes of a mnemonic this assembler may emit.
fn candidates(mnemonic: Mnemonic) -> impl Iterator<Item = Code> {
    static TABLE: OnceLock<HashMap<Mnemonic, Vec<Code>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let wanted: std::collections::HashSet<Mnemonic> =
            mnemonic_table().values().copied().collect();
        let mut table: HashMap<Mnemonic, Vec<Code>> = HashMap::new();
        for code in Code::values() {
            let info = code.op_code();
            // 16-bit operand-size forms without a register or memory
            // operand (the formatter spells them pushw, leavew, retw), and
            // far (segment:offset) pointers. Decided from the operand kinds,
            // not the code's name: the names table costs startup memory.
            let sized_by_name_only = info.operand_size() == 16
                && info.op_kinds().iter().all(|kind| {
                    matches!(
                        kind,
                        K::imm8 | K::imm8sex16 | K::imm16 | K::imm8sex32 | K::imm8sex64
                    )
                });
            let excluded = sized_by_name_only
                || matches!(
                    info.memory_size(),
                    MemorySize::SegPtr16 | MemorySize::SegPtr32 | MemorySize::SegPtr64
                );
            if !excluded
                && wanted.contains(&info.mnemonic())
                && info.is_instruction()
                && info.mode64()
                && info.encoding() == EncodingKind::Legacy
                && info.op_kinds().iter().all(|kind| kind_supported(*kind))
            {
                table.entry(info.mnemonic()).or_default().push(code);
            }
        }
        table
    });
    table.get(&mnemonic).into_iter().flatten().copied()
}

fn kind_supported(kind: K) -> bool {
    matches!(
        kind,
        K::r8_or_mem
            | K::r16_or_mem
            | K::r32_or_mem
            | K::r64_or_mem
            | K::r8_reg
            | K::r8_opcode
            | K::r16_reg
            | K::r16_rm
            | K::r16_opcode
            | K::r32_reg
            | K::r32_rm
            | K::r32_opcode
            | K::r64_reg
            | K::r64_rm
            | K::r64_opcode
            | K::mem
            | K::al
            | K::cl
            | K::ax
            | K::dx
            | K::eax
            | K::rax
            | K::imm8
            | K::imm8sex16
            | K::imm8sex32
            | K::imm8sex64
            | K::imm16
            | K::imm32
            | K::imm32sex64
            | K::imm64
            | K::imm8_const_1
            | K::br64_1
            | K::br64_4
    )
}

fn memory_operand(memory: &Memory, next_ip: u64) -> MemoryOperand {
    if memory.base == Register::RIP {
        let target = match (memory.rip_target, memory.rip_offset) {
            (Some(target), _) => target,
            (None, Some(offset)) => next_ip.wrapping_add(offset as u64),
            (None, None) => next_ip,
        };
        return MemoryOperand::new(
            Register::RIP,
            Register::None,
            1,
            target as i64,
            8,
            false,
            memory.segment,
        );
    }
    let displ_size = if memory.base == Register::None {
        // 64-bit addressing: a sign-extended disp32 (size 4 would mean the
        // 0x67 32-bit address-size form).
        8
    } else if memory.displacement == 0 {
        0
    } else if i8::try_from(memory.displacement).is_ok() {
        1
    } else {
        4
    };
    MemoryOperand::new(
        memory.base,
        memory.index,
        memory.scale,
        memory.displacement,
        displ_size,
        false,
        memory.segment,
    )
}

/// Integer forms of an immediate that may be tried.
#[derive(Clone, Copy)]
enum Int {
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
}

fn ints(value: i128) -> Vec<Int> {
    let mut out = Vec::new();
    if let Ok(v) = i32::try_from(value) {
        out.push(Int::I32(v));
    }
    if let Ok(v) = u32::try_from(value) {
        out.push(Int::U32(v));
    }
    if let Ok(v) = i64::try_from(value) {
        out.push(Int::I64(v));
    }
    if let Ok(v) = u64::try_from(value) {
        out.push(Int::U64(v));
        // A 64-bit pattern of a sign-extended immediate (0xffff...80 for
        // -0x80): tried as the negative number; `immediate_denotes` checks
        // the width.
        if v > i64::MAX as u64 {
            if let Ok(small) = i32::try_from(v as i64) {
                out.push(Int::I32(small));
            }
            out.push(Int::I64(v as i64));
        }
    }
    out
}

/// Build the instruction for `code` with the operands, or `None` when the
/// operands do not fit it.
fn build(code: Code, operands: &[Operand], next_ip: u64) -> Vec<Instruction> {
    use Operand::*;
    let mem = |memory: &Memory| memory_operand(memory, next_ip);
    let mut out = Vec::new();
    let mut push = |result: Result<Instruction, iced_x86::IcedError>| {
        if let Ok(instruction) = result {
            out.push(instruction);
        }
    };
    match operands {
        [] => push(Ok(Instruction::with(code))),
        [Reg(r)] => push(Instruction::with1(code, *r)),
        [Mem(m)] => push(Instruction::with1(code, mem(m))),
        [Target(t)] => push(Instruction::with_branch(code, *t)),
        [Imm(v)] => {
            for int in ints(*v) {
                match int {
                    Int::I32(i) => push(Instruction::with1(code, i)),
                    Int::U32(u) => push(Instruction::with1(code, u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Reg(b)] => push(Instruction::with2(code, *a, *b)),
        [Reg(a), Mem(m)] => push(Instruction::with2(code, *a, mem(m))),
        [Mem(m), Reg(b)] => push(Instruction::with2(code, mem(m), *b)),
        [Reg(a), Imm(v)] => {
            for int in ints(*v) {
                match int {
                    Int::I32(i) => push(Instruction::with2(code, *a, i)),
                    Int::U32(u) => push(Instruction::with2(code, *a, u)),
                    Int::I64(i) => push(Instruction::with2(code, *a, i)),
                    Int::U64(u) => push(Instruction::with2(code, *a, u)),
                }
            }
        }
        [Mem(m), Imm(v)] => {
            for int in ints(*v) {
                match int {
                    Int::I32(i) => push(Instruction::with2(code, mem(m), i)),
                    Int::U32(u) => push(Instruction::with2(code, mem(m), u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Reg(b), Imm(v)] => {
            for int in ints(*v) {
                match int {
                    Int::I32(i) => push(Instruction::with3(code, *a, *b, i)),
                    Int::U32(u) => push(Instruction::with3(code, *a, *b, u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Mem(m), Imm(v)] => {
            for int in ints(*v) {
                match int {
                    Int::I32(i) => push(Instruction::with3(code, *a, mem(m), i)),
                    Int::U32(u) => push(Instruction::with3(code, *a, mem(m), u)),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

fn immediate_width(kind: OpKind) -> Option<u32> {
    Some(match kind {
        OpKind::Immediate8 | OpKind::Immediate8_2nd => 8,
        OpKind::Immediate16 | OpKind::Immediate8to16 => 16,
        OpKind::Immediate32 | OpKind::Immediate8to32 => 32,
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => 64,
        _ => return None,
    })
}

/// The immediate operand denotes the value asked for at its width (as
/// either a signed or an unsigned number).
fn immediate_denotes(instruction: &Instruction, operand: u32, wanted: i128) -> bool {
    let kind = instruction.op_kind(operand);
    let Some(width) = immediate_width(kind) else {
        return false;
    };
    let raw = instruction.immediate(operand);
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let unsigned = i128::from(raw & mask);
    let signed = if width == 64 {
        i128::from(raw as i64)
    } else {
        let shift = 64 - width;
        i128::from(((raw << shift) as i64) >> shift)
    };
    wanted == unsigned || wanted == signed
}

/// Compare a decoded instruction with the one built: operation, registers,
/// immediates, memory and branch target.
fn same(decoded: &Instruction, built: &Instruction) -> bool {
    if decoded.code() != built.code() || decoded.op_count() != built.op_count() {
        return false;
    }
    for operand in 0..built.op_count() {
        let kind = built.op_kind(operand);
        if decoded.op_kind(operand) != kind {
            return false;
        }
        let equal = match kind {
            OpKind::Register => decoded.op_register(operand) == built.op_register(operand),
            OpKind::NearBranch64 => decoded.near_branch64() == built.near_branch64(),
            OpKind::Memory => {
                decoded.memory_base() == built.memory_base()
                    && decoded.memory_index() == built.memory_index()
                    && (built.memory_index() == Register::None
                        || decoded.memory_index_scale() == built.memory_index_scale())
                    && decoded.memory_displacement64() == built.memory_displacement64()
                    && decoded.segment_prefix() == built.segment_prefix()
            }
            _ if immediate_width(kind).is_some() => {
                decoded.immediate(operand) == built.immediate(operand)
            }
            _ => false,
        };
        if !equal {
            return false;
        }
    }
    true
}

/// MASM text of an instruction, as zword prints disassembly.
fn text(instruction: &Instruction) -> String {
    let mut out = String::new();
    MasmFormatter::new().format(instruction, &mut out);
    out
}

/// Decode one instruction for a listing: its length and text.
pub fn decode_text(bytes: &[u8], address: u64) -> (usize, String) {
    let window = &bytes[..bytes.len().min(15)];
    let mut decoder = Decoder::with_ip(64, window, address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return (1, format!("(bad) {:02x}", bytes[0]));
    }
    (instruction.len(), text(&instruction))
}

/// The shortest encoding of the operands among the candidate codes; whether
/// any code took operands of these kinds; the memory sizes of the codes that
/// encoded an unsized memory operand.
struct Search {
    encodings: Vec<(Vec<u8>, Instruction)>,
    matched_kinds: bool,
    sizes: std::collections::BTreeSet<usize>,
}

fn search(address: u64, mnemonic: Mnemonic, operands: &[Operand]) -> Search {
    let mut found = Search {
        encodings: Vec::new(),
        matched_kinds: false,
        sizes: std::collections::BTreeSet::new(),
    };
    let rip_relative = operands
        .iter()
        .any(|operand| matches!(operand, Operand::Mem(memory) if memory.rip_offset.is_some()));
    let has_unsized = operands
        .iter()
        .any(|operand| matches!(operand, Operand::Mem(memory) if memory.size.is_none()));
    for code in candidates(mnemonic) {
        let info = code.op_code();
        if info.op_count() as usize != operands.len()
            || !info
                .op_kinds()
                .iter()
                .zip(operands)
                .all(|(kind, operand)| accepts(*kind, operand, info.memory_size()))
        {
            continue;
        }
        found.matched_kinds = true;
        // RIP-relative `[rip+N]` depends on the instruction's own length:
        // encode, then encode again with the length found.
        let mut guess = 7u64;
        for _ in 0..3 {
            let mut length_found = None;
            for instruction in build(code, operands, address.wrapping_add(guess)) {
                // Immediates must denote the value asked for.
                let fits = operands
                    .iter()
                    .enumerate()
                    .all(|(index, operand)| match operand {
                        Operand::Imm(value) => {
                            immediate_denotes(&instruction, index as u32, *value)
                        }
                        _ => true,
                    });
                if !fits {
                    continue;
                }
                let mut encoder = Encoder::new(64);
                let Ok(length) = encoder.encode(&instruction, address) else {
                    continue;
                };
                let bytes = encoder.take_buffer();
                length_found.get_or_insert(length as u64);
                if rip_relative && length as u64 != guess {
                    continue;
                }
                if has_unsized {
                    found.sizes.insert(info.memory_size().size());
                }
                found.encodings.push((bytes, instruction));
            }
            match length_found {
                Some(length) if rip_relative && length != guess => guess = length,
                _ => break,
            }
        }
    }
    found.sizes.remove(&0);
    // Shortest first; among equals, the first code.
    found.encodings.sort_by_key(|(bytes, _)| bytes.len());
    found
}

pub fn assemble(address: u64, line: &str, resolve: Resolve<'_>) -> Result<Assembled, AsmError> {
    let parsed = parse(address, line, resolve)?;
    let mut operands = parsed.operands.clone();
    let mut found = search(address, parsed.mnemonic, &operands);
    if !found.matched_kinds
        && matches!(parsed.mnemonic, Mnemonic::Xchg | Mnemonic::Test)
        && operands.len() == 2
    {
        // Both orders denote the same operation.
        operands.swap(0, 1);
        found = search(address, parsed.mnemonic, &operands);
    }
    let unsized_memory = operands
        .iter()
        .any(|operand| matches!(operand, Operand::Mem(memory) if memory.size.is_none()));
    if unsized_memory && found.sizes.len() > 1 {
        let stack_or_branch = matches!(
            parsed.mnemonic,
            Mnemonic::Push | Mnemonic::Pop | Mnemonic::Jmp | Mnemonic::Call
        );
        if stack_or_branch && found.sizes.contains(&8) {
            // Intel syntax defaults these to 64 bits.
            for operand in &mut operands {
                if let Operand::Mem(memory) = operand {
                    memory.size = Some(8);
                }
            }
            found = search(address, parsed.mnemonic, &operands);
        } else {
            return Err(invalid(format!(
                "`{line}`: the memory operand size is ambiguous ({}); write byte ptr, word \
                 ptr, dword ptr or qword ptr",
                found
                    .sizes
                    .iter()
                    .map(|size| format!("{} bits", size * 8))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    finish(
        address,
        line,
        found.encodings,
        found.matched_kinds,
        parsed.resolved,
    )
}

fn finish(
    address: u64,
    line: &str,
    encodings: Vec<(Vec<u8>, Instruction)>,
    matched_kinds: bool,
    resolved: Option<(String, u64)>,
) -> Result<Assembled, AsmError> {
    if encodings.is_empty() {
        return Err(if matched_kinds {
            invalid(format!(
                "`{line}`: an operand is out of range for every encoding (an immediate too \
                 wide for the operand size, or a branch or RIP-relative target beyond +/-2 GiB)"
            ))
        } else {
            unsupported(format!(
                "`{line}`: no supported encoding takes these operands (see forms for the \
                 operand forms of this mnemonic)"
            ))
        });
    }
    // The shortest encoding the decoder reads back as the same instruction
    // (`xchg eax,eax` as 90 is `nop` in 64-bit mode, for one).
    let mut rejected = None;
    for (bytes, built) in encodings {
        let mut decoder = Decoder::with_ip(64, &bytes, address, DecoderOptions::NONE);
        let decoded = decoder.decode();
        if decoded.is_invalid() || decoded.len() != bytes.len() || !same(&decoded, &built) {
            rejected.get_or_insert_with(|| text(&decoded));
            continue;
        }
        return Ok(Assembled {
            address,
            source: line.trim().to_owned(),
            decoded: text(&decoded),
            bytes,
            resolved,
        });
    }
    Err(AsmError::Failed(format!(
        "`{line}`: the decoder reads every encoding back as something else (`{}`); not emitted",
        rejected.unwrap_or_default()
    )))
}

/// The supported forms: iced-x86's instruction strings of every code the
/// assembler may emit, per mnemonic.
pub fn forms() -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (_, mnemonic) in MNEMONICS {
        if !seen.insert(*mnemonic) {
            continue;
        }
        for code in candidates(*mnemonic) {
            out.push(code.op_code().instruction_string().to_owned());
        }
    }
    let mut conditional = Vec::new();
    for prefix in ["j", "set", "cmov"] {
        for (_, canonical) in CONDITIONS {
            let name = format!("{prefix}{canonical}");
            if let Some(mnemonic) = mnemonic_table().get(&name)
                && seen.insert(*mnemonic)
            {
                for code in candidates(*mnemonic) {
                    conditional.push(code.op_code().instruction_string().to_owned());
                }
            }
        }
    }
    out.extend(conditional);
    out
}

/// Every code the assembler may emit (for tests).
#[cfg(test)]
pub fn supported_codes() -> Vec<Code> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for mnemonic in mnemonic_table().values() {
        if seen.insert(*mnemonic) {
            out.extend(candidates(*mnemonic));
        }
    }
    out.sort_by_key(|code| *code as u32);
    out
}

/// Texts of sample instructions of every supported code, as zword's
/// decoder prints them: each code with sample registers, memory operands,
/// immediates and branch targets, built by iced-x86 and formatted after a
/// decode. For the round-trip tests.
#[cfg(test)]
pub(super) fn sample_texts(address: u64) -> Vec<String> {
    let registers = |size: usize| -> Vec<Register> {
        let names: &[&str] = match size {
            1 => &["al", "cl", "bl", "ah", "spl", "sil", "r8b", "r13b", "r15b"],
            2 => &["ax", "cx", "sp", "bp", "si", "r9w", "r12w", "r15w"],
            4 => &[
                "eax", "ecx", "esp", "ebp", "edi", "r8d", "r12d", "r13d", "r15d",
            ],
            _ => &[
                "rax", "rcx", "rdx", "rsp", "rbp", "rsi", "r8", "r12", "r13", "r15",
            ],
        };
        names.iter().map(|name| register_table()[*name]).collect()
    };
    let memories = |size: Option<usize>| -> Vec<Operand> {
        let mut out = Vec::new();
        let plain = |base: &str, index: &str, scale: u32, displacement: i64| Memory {
            size,
            segment: Register::None,
            base: register_table()
                .get(base)
                .copied()
                .unwrap_or(Register::None),
            index: register_table()
                .get(index)
                .copied()
                .unwrap_or(Register::None),
            scale,
            displacement,
            rip_offset: None,
            rip_target: None,
        };
        for memory in [
            plain("rax", "", 1, 0),
            plain("rbx", "", 1, 8),
            plain("rsp", "", 1, -8),
            plain("rbp", "", 1, 0),
            plain("r12", "", 1, 0x100),
            plain("r13", "", 1, 0),
            plain("rbx", "rcx", 4, 0x10),
            plain("r8", "r15", 8, -0x80),
            plain("rsi", "rbp", 2, 0x7fff_ffff),
        ] {
            out.push(Operand::Mem(memory));
        }
        out.push(Operand::Mem(Memory {
            size,
            segment: Register::None,
            base: Register::RIP,
            index: Register::None,
            scale: 1,
            displacement: 0,
            rip_offset: None,
            rip_target: Some(address.wrapping_add(0x1234)),
        }));
        out.push(Operand::Mem(Memory {
            size,
            segment: Register::GS,
            base: Register::None,
            index: Register::None,
            scale: 1,
            displacement: 0x30,
            rip_offset: None,
            rip_target: None,
        }));
        out
    };
    let immediates = |kind: K| -> Vec<i128> {
        match kind {
            K::imm8 => vec![0, 1, 0x7f, 0xff],
            K::imm8sex16 | K::imm8sex32 | K::imm8sex64 => vec![0, 1, -1, 0x7f, -0x80],
            K::imm16 => vec![0, 0x1234, 0xffff],
            K::imm32 => vec![0, 0x1234_5678, 0xffff_ffff],
            K::imm32sex64 => vec![0, 0x7fff_ffff, -0x8000_0000, -2],
            K::imm64 => vec![0x1234_5678_9abc_def0, -1, 0x8000_0000_0000_0000],
            K::imm8_const_1 => vec![1],
            _ => vec![],
        }
    };
    let operand_choices = |kind: K, memory_size: MemorySize| -> Vec<Operand> {
        let size = memory_size.size();
        let hint = (size != 0).then_some(size);
        match kind {
            K::r8_or_mem => registers(1)
                .into_iter()
                .map(Operand::Reg)
                .chain(memories(hint))
                .collect(),
            K::r16_or_mem => registers(2)
                .into_iter()
                .map(Operand::Reg)
                .chain(memories(hint))
                .collect(),
            K::r32_or_mem => registers(4)
                .into_iter()
                .map(Operand::Reg)
                .chain(memories(hint))
                .collect(),
            K::r64_or_mem => registers(8)
                .into_iter()
                .map(Operand::Reg)
                .chain(memories(hint))
                .collect(),
            K::r8_reg | K::r8_opcode => registers(1).into_iter().map(Operand::Reg).collect(),
            K::r16_reg | K::r16_rm | K::r16_opcode => {
                registers(2).into_iter().map(Operand::Reg).collect()
            }
            K::r32_reg | K::r32_rm | K::r32_opcode => {
                registers(4).into_iter().map(Operand::Reg).collect()
            }
            K::r64_reg | K::r64_rm | K::r64_opcode => {
                registers(8).into_iter().map(Operand::Reg).collect()
            }
            K::mem => memories(hint),
            K::al => vec![Operand::Reg(Register::AL)],
            K::cl => vec![Operand::Reg(Register::CL)],
            K::ax => vec![Operand::Reg(Register::AX)],
            K::dx => vec![Operand::Reg(Register::DX)],
            K::eax => vec![Operand::Reg(Register::EAX)],
            K::rax => vec![Operand::Reg(Register::RAX)],
            K::br64_1 => vec![
                Operand::Target(address.wrapping_add(2)),
                Operand::Target(address.wrapping_add(0x40)),
                Operand::Target(address.wrapping_sub(0x30)),
            ],
            K::br64_4 => vec![
                Operand::Target(address.wrapping_add(0x1000)),
                Operand::Target(address.wrapping_sub(0x10_0000)),
            ],
            other => immediates(other).into_iter().map(Operand::Imm).collect(),
        }
    };
    let mut texts = Vec::new();
    for code in supported_codes() {
        let info = code.op_code();
        let choices: Vec<Vec<Operand>> = info
            .op_kinds()
            .iter()
            .map(|kind| operand_choices(*kind, info.memory_size()))
            .collect();
        let mut combos: Vec<Vec<Operand>> = vec![Vec::new()];
        for options in &choices {
            let mut next = Vec::new();
            for combo in &combos {
                for option in options {
                    let mut extended = combo.clone();
                    extended.push(option.clone());
                    next.push(extended);
                }
            }
            combos = next;
        }
        for combo in combos {
            // A segment on lea is meaningless; the formatter drops it.
            if info.mnemonic() == Mnemonic::Lea
                && combo
                    .iter()
                    .any(|operand| matches!(operand, Operand::Mem(memory) if memory.segment != Register::None))
            {
                continue;
            }
            for instruction in build(code, &combo, address) {
                let mut encoder = Encoder::new(64);
                if encoder.encode(&instruction, address).is_err() {
                    continue;
                }
                let bytes = encoder.take_buffer();
                let mut decoder = Decoder::with_ip(64, &bytes, address, DecoderOptions::NONE);
                let decoded = decoder.decode();
                if decoded.is_invalid() {
                    continue;
                }
                texts.push(text(&decoded));
            }
        }
    }
    texts.sort();
    texts.dedup();
    texts
}
