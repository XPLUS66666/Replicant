//! Position-independent features of every indexed function of one binary.
//!
//! One linear decode of each function's extent gives two 32-bit tokens per
//! instruction, the references behind every masked operand, the constants,
//! and the shape of the control-flow graph. Operands that only say where
//! the code or its data was placed are masked, so the same function built
//! at another address has the same tokens.
//!
//! The file is a [`nav_file`] container beside the function index it was
//! built from. A build that runs out of budget saves what it has between
//! batches and continues on the next call.

use std::{collections::HashMap, path::Path, time::Instant};

use anyhow::{Context, Result, ensure};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::{
    analysis::InstructionSet,
    function_index::FunctionIndex,
    image::Image,
    nav_file::{self, ReadOutcome, u32_at, u64_at},
    store::object_directory,
};

pub(crate) const FEATURES_PROFILE: &str = "diff-features-v1";
const MAGIC: &[u8; 8] = b"ZWDFEA01";
const PARTIAL_MAGIC: &[u8; 8] = b"ZWDFPT01";
const FILE_NAME: &str = "diff-features-v1.zwi";
const PARTIAL_NAME: &str = "diff-features-v1.partial";
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Bytes of one function decoded. A larger extent is cut there and flagged.
pub(crate) const MAX_FUNCTION_BYTES: u64 = 4 * 1024 * 1024;
/// Bytes decoded for a function whose end the index does not know.
const UNKNOWN_EXTENT_BYTES: u64 = 64 * 1024;
const MAX_INSTRUCTIONS: usize = 64_000_000;
const MAX_REFERENCES: usize = 16_000_000;
const MAX_CONSTANTS_PER_FUNCTION: usize = 64;
/// Invalid encodings after which a function's decode stops.
const MAX_INVALID: u32 = 64;
const BATCH_FUNCTIONS: usize = 256;
/// Instructions after an `adrp` within which its page still pairs with a
/// low-12 offset. Every write the decoder models to the register ends the
/// pairing earlier.
const ADRP_WINDOW: u32 = 1024;
/// Longest string read behind a data reference.
pub(crate) const MAX_STRING_BYTES: usize = 256;
const MIN_STRING_CHARS: usize = 4;
const FUNC_BYTES: usize = 72;
const REF_BYTES: usize = 16;
const STRING_BYTES: usize = 16;
/// Token of an encoding the decoder rejects.
const INVALID_TOKEN: u32 = 0x1bad_c0de;

pub(crate) mod flag {
    /// The decoder rejected at least one encoding inside the extent.
    pub const INVALID: u32 = 1;
    /// The index gives no end; the decode stopped at the first return or
    /// jump that no earlier branch passes.
    pub const EXTENT_GUESSED: u32 = 2;
    /// The extent is larger than the per-function bound.
    pub const TRUNCATED: u32 = 4;
    /// The function has a jump through a register or a table.
    pub const INDIRECT_JUMP: u32 = 8;
    /// No byte of the extent could be read as code.
    pub const UNREADABLE: u32 = 16;
    /// The binary's instruction or reference bound was reached before
    /// this function.
    pub const SKIPPED: u32 = 32;
}

/// FNV-1a with a final mix: a fixed, portable hash. The standard library's
/// hasher is not specified to stay the same between releases.
#[derive(Clone, Copy)]
pub(crate) struct Hash(u64);

impl Hash {
    pub fn new(tag: u8) -> Self {
        let mut hash = Self(0xcbf2_9ce4_8422_2325);
        hash.byte(tag);
        hash
    }

    pub fn byte(&mut self, byte: u8) {
        self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.byte(*byte);
        }
    }

    pub fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes());
    }

    pub fn finish(self) -> u64 {
        let mut value = self.0;
        value ^= value >> 33;
        value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
        value ^= value >> 33;
        value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        value ^ (value >> 33)
    }

    pub fn finish32(self) -> u32 {
        let value = self.finish();
        (value ^ (value >> 32)) as u32
    }
}

/// The instruction sets the diff decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Isa {
    X86 { bits: u32 },
    Aarch64,
}

impl Isa {
    pub fn for_format(format: &str, architecture: &str) -> Option<Self> {
        match InstructionSet::for_format(format, architecture)? {
            InstructionSet::X86 => Some(Self::X86 { bits: 64 }),
            InstructionSet::X86_32 => Some(Self::X86 { bits: 32 }),
            InstructionSet::Aarch64 => Some(Self::Aarch64),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RefKind {
    /// A direct call.
    Call = 0,
    /// A direct jump or branch that leaves the function's extent.
    Jump = 1,
    /// An address an instruction computes or reads from.
    Data = 2,
    /// A call through the pointer stored at the target.
    SlotCall = 3,
    /// A jump through the pointer stored at the target.
    SlotJump = 4,
}

impl RefKind {
    fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Call,
            1 => Self::Jump,
            2 => Self::Data,
            3 => Self::SlotCall,
            4 => Self::SlotJump,
            _ => return None,
        })
    }

    pub fn is_transfer(self) -> bool {
        self != Self::Data
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reference {
    pub target: u64,
    /// Ordinal of the instruction among the function's tokens.
    pub instruction: u32,
    pub kind: RefKind,
}

/// How control leaves an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    Call,
    /// A conditional branch, with its target when inside the function.
    Conditional(Option<u64>),
    /// An unconditional jump, with its target when inside the function.
    Jump(Option<u64>),
    IndirectJump,
    /// A return or a trap: nothing follows.
    Stop,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DecodedInstruction {
    pub address: u64,
    pub strict: u32,
    pub loose: u32,
    pub flow: Flow,
}

/// One function, decoded for comparison.
#[derive(Debug, Default)]
pub(crate) struct Decoded {
    pub instructions: Vec<DecodedInstruction>,
    pub references: Vec<Reference>,
    /// Distinct constants in order of first use.
    pub constants: Vec<u64>,
    pub flags: u32,
    /// Bytes of the extent that were decoded.
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    /// Ordinals of the first instruction and of the one past the last.
    pub first: u32,
    pub end: u32,
    pub successors: [Option<u32>; 2],
    pub predecessors: u32,
    pub calls: u32,
}

impl Decoded {
    fn constant(&mut self, value: u64) {
        if (value as i64).unsigned_abs() >= 0x100
            && self.constants.len() < MAX_CONSTANTS_PER_FUNCTION
            && !self.constants.contains(&value)
        {
            self.constants.push(value);
        }
    }

    fn reference(&mut self, kind: RefKind, target: u64) {
        self.references.push(Reference {
            target,
            instruction: self.instructions.len() as u32,
            kind,
        });
    }

    /// The ordinal of the first instruction at or above `address`.
    fn ordinal_at(&self, address: u64) -> Option<u32> {
        let at = self
            .instructions
            .partition_point(|instruction| instruction.address < address);
        (at < self.instructions.len()).then_some(at as u32)
    }

    /// Basic blocks in address order. A block starts at the entry, at a
    /// branch target inside the function, and after every branch.
    pub fn blocks(&self) -> Vec<Block> {
        let count = self.instructions.len();
        if count == 0 {
            return Vec::new();
        }
        let mut leader = vec![false; count];
        leader[0] = true;
        for (ordinal, instruction) in self.instructions.iter().enumerate() {
            let target = match instruction.flow {
                Flow::Conditional(target) | Flow::Jump(target) => target,
                _ => None,
            };
            if let Some(target) = target.and_then(|target| self.ordinal_at(target)) {
                leader[target as usize] = true;
            }
            if !matches!(instruction.flow, Flow::Next | Flow::Call) && ordinal + 1 < count {
                leader[ordinal + 1] = true;
            }
        }
        let mut block_of = vec![0_u32; count];
        let mut blocks: Vec<Block> = Vec::new();
        for ordinal in 0..count {
            if leader[ordinal] {
                blocks.push(Block {
                    first: ordinal as u32,
                    end: ordinal as u32,
                    successors: [None; 2],
                    predecessors: 0,
                    calls: 0,
                });
            }
            let block = blocks.last_mut().expect("the entry starts a block");
            block.end = ordinal as u32 + 1;
            if self.instructions[ordinal].flow == Flow::Call {
                block.calls += 1;
            }
            block_of[ordinal] = blocks.len() as u32 - 1;
        }
        for index in 0..blocks.len() {
            let last = blocks[index].end as usize - 1;
            let next = (last + 1 < count).then(|| block_of[last + 1]);
            let target = |target: Option<u64>| {
                target
                    .and_then(|target| self.ordinal_at(target))
                    .map(|ordinal| block_of[ordinal as usize])
            };
            let successors = match self.instructions[last].flow {
                Flow::Next | Flow::Call => [next, None],
                Flow::Conditional(to) => [next, target(to)],
                Flow::Jump(to) => [target(to), None],
                Flow::IndirectJump | Flow::Stop => [None, None],
            };
            blocks[index].successors = successors;
            for successor in successors.into_iter().flatten() {
                blocks[successor as usize].predecessors += 1;
            }
        }
        blocks
    }
}

/// Counts and the shape hash of a block list.
pub(crate) fn shape(blocks: &[Block]) -> (u32, u32, u32, u64) {
    let mut rows: Vec<(u32, u32, u32)> = blocks
        .iter()
        .map(|block| {
            (
                block.predecessors,
                block.successors.iter().flatten().count() as u32,
                block.calls,
            )
        })
        .collect();
    rows.sort_unstable();
    let mut hash = Hash::new(b'S');
    let (mut edges, mut calls) = (0_u32, 0_u32);
    for (predecessors, successors, block_calls) in rows {
        hash.u32(predecessors);
        hash.u32(successors);
        hash.u32(block_calls);
        edges += successors;
        calls += block_calls;
    }
    (blocks.len() as u32, edges, calls, hash.finish())
}

/// The hash of a strict token sequence.
pub(crate) fn sequence_hash(tokens: impl Iterator<Item = u32>) -> u64 {
    let mut hash = Hash::new(b'Q');
    for token in tokens {
        hash.u32(token);
    }
    hash.finish()
}

/// Where the image's memory is, to tell an address from a number.
pub(crate) struct Layout {
    mapped: Vec<(u64, u64)>,
    /// False when the image is mapped so low that small numbers would read
    /// as addresses. Immediates are then never taken as addresses.
    immediates_can_be_addresses: bool,
}

impl Layout {
    pub fn new(image: &Image) -> Self {
        let mut mapped: Vec<(u64, u64)> = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.memory_size != 0)
            .map(|segment| {
                (
                    segment.address,
                    segment.address.saturating_add(segment.memory_size),
                )
            })
            .collect();
        mapped.sort_unstable();
        let immediates_can_be_addresses = mapped.first().is_some_and(|first| first.0 >= 0x10000);
        Self {
            mapped,
            immediates_can_be_addresses,
        }
    }

    pub fn is_mapped(&self, address: u64) -> bool {
        let at = self.mapped.partition_point(|range| range.1 <= address);
        self.mapped.get(at).is_some_and(|range| range.0 <= address)
            || self
                .mapped
                .iter()
                .any(|range| range.0 <= address && address < range.1)
    }

    fn immediate_address(&self, value: u64) -> bool {
        self.immediates_can_be_addresses && self.is_mapped(value)
    }
}

/// The text of a string at `address`: NUL-terminated UTF-8 without control
/// characters, or UTF-16LE in the Latin-1 range, of 4 to 256 units.
pub(crate) fn string_at(image: &Image, address: u64) -> Option<String> {
    let bytes = image
        .read_mapped_prefix(address, 2 * MAX_STRING_BYTES + 2)
        .ok()?
        .bytes;
    let visible = |unit: u32| matches!(unit, 9 | 10 | 13) || (0x20..0x7f).contains(&unit);
    let end = bytes.iter().position(|byte| *byte == 0)?;
    if (MIN_STRING_CHARS..=MAX_STRING_BYTES).contains(&end)
        && let Ok(text) = std::str::from_utf8(&bytes[..end])
        && text
            .chars()
            .all(|character| visible(character as u32) || character as u32 >= 0xa0)
    {
        return Some(text.to_owned());
    }
    let mut text = String::new();
    for pair in bytes.chunks_exact(2) {
        let unit = u32::from(u16::from_le_bytes([pair[0], pair[1]]));
        if unit == 0 {
            return (text.chars().count() >= MIN_STRING_CHARS).then_some(text);
        }
        if !(visible(unit) || (0xa0..0x100).contains(&unit)) || text.len() >= MAX_STRING_BYTES {
            return None;
        }
        text.push(char::from_u32(unit)?);
    }
    None
}

pub(crate) fn string_hash(text: &str) -> u64 {
    let mut hash = Hash::new(b'T');
    hash.bytes(text.as_bytes());
    hash.finish()
}

/// Decodes functions of one image.
pub(crate) struct FunctionDecoder<'a> {
    pub image: &'a Image,
    pub isa: Isa,
    pub layout: Layout,
    buffer: Vec<u8>,
}

impl<'a> FunctionDecoder<'a> {
    pub fn new(image: &'a Image, isa: Isa) -> Self {
        Self {
            image,
            isa,
            layout: Layout::new(image),
            buffer: Vec::new(),
        }
    }

    /// Decode the function at `start`. `end` is exclusive; at or below
    /// `start` it is unknown.
    pub fn decode(&mut self, start: u64, end: u64) -> Decoded {
        let mut decoded = Decoded::default();
        let known = end > start;
        let mut length = if known {
            end - start
        } else {
            decoded.flags |= flag::EXTENT_GUESSED;
            UNKNOWN_EXTENT_BYTES
        };
        if length > MAX_FUNCTION_BYTES {
            length = MAX_FUNCTION_BYTES;
            decoded.flags |= flag::TRUNCATED;
        }
        let start = match self.isa {
            Isa::Aarch64 => start & !3,
            Isa::X86 { .. } => start,
        };
        self.buffer.clear();
        while (self.buffer.len() as u64) < length {
            let want = (length - self.buffer.len() as u64).min(64 * 1024) as usize;
            let Some(address) = start.checked_add(self.buffer.len() as u64) else {
                break;
            };
            match self.image.read_code(address, want) {
                Ok(bytes) if !bytes.is_empty() => {
                    let short = bytes.len() < want;
                    self.buffer.extend_from_slice(&bytes);
                    if short {
                        break;
                    }
                }
                _ => break,
            }
        }
        if self.buffer.is_empty() {
            decoded.flags |= flag::UNREADABLE;
            return decoded;
        }
        let bytes = std::mem::take(&mut self.buffer);
        match self.isa {
            Isa::X86 { bits } => decode_x86(&self.layout, bits, start, &bytes, known, &mut decoded),
            Isa::Aarch64 => decode_aarch64(&self.layout, start, &bytes, known, &mut decoded),
        }
        self.buffer = bytes;
        decoded
    }
}

/// True when a function of unknown extent ends after this instruction:
/// control does not continue and no earlier branch goes further.
fn ends_unknown_extent(flow: Flow, next: u64, furthest: u64) -> bool {
    matches!(flow, Flow::Stop | Flow::Jump(_) | Flow::IndirectJump) && furthest < next
}

fn x86_absolute_memory(instruction: &Instruction) -> bool {
    instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && !matches!(instruction.segment_prefix(), Register::FS | Register::GS)
}

fn decode_x86(
    layout: &Layout,
    bits: u32,
    start: u64,
    bytes: &[u8],
    known: bool,
    decoded: &mut Decoded,
) {
    let end = start + bytes.len() as u64;
    let inside = |target: u64| target >= start && target < end;
    let mut decoder = Decoder::with_ip(bits, bytes, start, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut after_stop = false;
    let mut invalid = 0_u32;
    let mut furthest = start;
    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        decoded.bytes = decoder.ip() - start;
        if instruction.is_invalid() {
            decoded.flags |= flag::INVALID;
            invalid += 1;
            if invalid > MAX_INVALID {
                break;
            }
            decoded.instructions.push(DecodedInstruction {
                address: instruction.ip(),
                strict: INVALID_TOKEN,
                loose: INVALID_TOKEN,
                flow: Flow::Stop,
            });
            after_stop = true;
            continue;
        }
        // Alignment padding says where the linker put the next block, not
        // what the function does.
        if instruction.mnemonic() == Mnemonic::Nop
            || (after_stop && instruction.code() == Code::Int3)
        {
            continue;
        }
        let mut strict = Hash::new(b'x');
        let mut loose = Hash::new(b'l');
        strict.u32(instruction.code() as u32);
        loose.u32(instruction.mnemonic() as u32);
        strict.byte(
            u8::from(instruction.has_rep_prefix())
                | u8::from(instruction.has_repne_prefix()) << 1
                | u8::from(instruction.has_lock_prefix()) << 2,
        );
        let flow_control = instruction.flow_control();
        let is_transfer = !matches!(flow_control, FlowControl::Next);
        let mut slot = None;
        for operand in 0..instruction.op_count() {
            match instruction.op_kind(operand) {
                OpKind::Register => {
                    strict.byte(1);
                    strict.u32(instruction.op_register(operand) as u32);
                    loose.byte(1);
                }
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    strict.byte(2);
                    loose.byte(2);
                }
                OpKind::FarBranch16 | OpKind::FarBranch32 => {
                    strict.byte(3);
                    loose.byte(3);
                }
                kind @ (OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64) => {
                    let value = instruction.immediate(operand);
                    let wide = matches!(
                        kind,
                        OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
                    );
                    loose.byte(4);
                    if wide && layout.immediate_address(value) {
                        strict.byte(4);
                        decoded.reference(RefKind::Data, value);
                    } else {
                        strict.byte(5);
                        strict.u64(value);
                        decoded.constant(value);
                    }
                }
                OpKind::Memory => {
                    loose.byte(6);
                    strict.byte(6);
                    strict.u32(instruction.memory_base() as u32);
                    strict.u32(instruction.memory_index() as u32);
                    strict.u32(instruction.memory_index_scale());
                    strict.u32(instruction.segment_prefix() as u32);
                    let displacement = instruction.memory_displacement64();
                    let target = if instruction.is_ip_rel_memory_operand() {
                        Some(instruction.ip_rel_memory_address())
                    } else if x86_absolute_memory(&instruction) {
                        layout.is_mapped(displacement).then_some(displacement)
                    } else {
                        (instruction.memory_displ_size() >= 4
                            && layout.immediate_address(displacement))
                        .then_some(displacement)
                    };
                    match target {
                        Some(target) => {
                            strict.byte(1);
                            let direct = instruction.is_ip_rel_memory_operand()
                                || x86_absolute_memory(&instruction);
                            if is_transfer && direct {
                                slot = Some(target);
                            } else {
                                decoded.reference(RefKind::Data, target);
                            }
                        }
                        None => {
                            strict.byte(0);
                            strict.u64(displacement);
                        }
                    }
                }
                other => {
                    strict.byte(7);
                    strict.u32(other as u32);
                    loose.byte(7);
                }
            }
        }
        let near = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
        .then(|| instruction.near_branch_target());
        let flow = match flow_control {
            FlowControl::Next | FlowControl::XbeginXabortXend => Flow::Next,
            FlowControl::Call => {
                if let Some(target) = near {
                    decoded.reference(RefKind::Call, target);
                }
                Flow::Call
            }
            FlowControl::IndirectCall => {
                if let Some(slot) = slot {
                    decoded.reference(RefKind::SlotCall, slot);
                }
                Flow::Call
            }
            FlowControl::ConditionalBranch => match near {
                Some(target) if inside(target) => Flow::Conditional(Some(target)),
                Some(target) => {
                    decoded.reference(RefKind::Jump, target);
                    Flow::Conditional(None)
                }
                None => Flow::Conditional(None),
            },
            FlowControl::UnconditionalBranch => match near {
                Some(target) if inside(target) => Flow::Jump(Some(target)),
                Some(target) => {
                    decoded.reference(RefKind::Jump, target);
                    Flow::Jump(None)
                }
                None => Flow::Jump(None),
            },
            FlowControl::IndirectBranch => match slot {
                Some(slot) => {
                    decoded.reference(RefKind::SlotJump, slot);
                    Flow::Jump(None)
                }
                None => {
                    decoded.flags |= flag::INDIRECT_JUMP;
                    Flow::IndirectJump
                }
            },
            FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => {
                // `int n` other than a breakpoint returns to the next
                // instruction; a fast-fail (`int 0x29`) does not, and the
                // two builds agree on it either way.
                if instruction.code() == Code::Int_imm8 && instruction.immediate8() != 0x29 {
                    Flow::Next
                } else {
                    Flow::Stop
                }
            }
        };
        if let Flow::Conditional(Some(target)) | Flow::Jump(Some(target)) = flow {
            furthest = furthest.max(target);
        }
        after_stop = matches!(flow, Flow::Stop | Flow::Jump(_) | Flow::IndirectJump);
        decoded.instructions.push(DecodedInstruction {
            address: instruction.ip(),
            strict: strict.finish32(),
            loose: loose.finish32(),
            flow,
        });
        if !known && ends_unknown_extent(flow, decoder.ip(), furthest) {
            break;
        }
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

fn decode_aarch64(_layout: &Layout, start: u64, bytes: &[u8], known: bool, decoded: &mut Decoded) {
    let end = start + bytes.len() as u64;
    let inside = |target: u64| target >= start && target < end;
    // The page an `adrp` put in a register, and the instruction count then.
    let mut pages: [Option<(u64, u32)>; 32] = [None; 32];
    // A constant being assembled by `movz` and `movk`.
    let mut moving: Option<(u32, u64)> = None;
    let mut count = 0_u32;
    let mut after_stop = false;
    let mut invalid = 0_u32;
    let mut furthest = start;
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let pc = start + 4 * index as u64;
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        decoded.bytes = pc + 4 - start;
        count += 1;
        // `nop`, and zero or `udf` words after the end of a path: padding.
        if word == 0xd503_201f || (after_stop && word >> 16 == 0) {
            continue;
        }
        let rd = (word & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let is_move_wide = word & 0x1f80_0000 == 0x1280_0000;
        if let Some((register, value)) = moving
            && !(is_move_wide && (word >> 29) & 3 == 3 && rd as u32 == register)
        {
            decoded.constant(value);
            moving = None;
        }
        let live = |pages: &[Option<(u64, u32)>; 32], register: usize| {
            pages[register]
                .filter(|(_, at)| register != 31 && count - at <= ADRP_WINDOW)
                .map(|(page, _)| page)
        };
        let mut masked = word;
        let mut loose = word >> 21;
        let mut flow = Flow::Next;
        let branch = |decoded: &mut Decoded, target: u64, conditional: bool| {
            if inside(target) {
                if conditional {
                    Flow::Conditional(Some(target))
                } else {
                    Flow::Jump(Some(target))
                }
            } else {
                decoded.reference(RefKind::Jump, target);
                if conditional {
                    Flow::Conditional(None)
                } else {
                    Flow::Jump(None)
                }
            }
        };
        if word >> 16 == 0 {
            // `udf`: permanently undefined.
            decoded.flags |= flag::INVALID;
            invalid += 1;
            if invalid > MAX_INVALID {
                break;
            }
            flow = Flow::Stop;
        } else if word & 0x7c00_0000 == 0x1400_0000 {
            // b and bl.
            let target = pc.wrapping_add_signed(sign_extend(word & 0x03ff_ffff, 26) << 2);
            masked = word & 0xfc00_0000;
            loose = masked >> 21;
            if word >> 31 == 1 {
                decoded.reference(RefKind::Call, target);
                flow = Flow::Call;
                for page in pages.iter_mut().take(19) {
                    *page = None;
                }
            } else {
                flow = branch(decoded, target, false);
            }
        } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
            // b.cond, cbz, cbnz.
            let target = pc.wrapping_add_signed(sign_extend((word >> 5) & 0x7_ffff, 19) << 2);
            masked = word & 0xff00_001f;
            loose = masked >> 21;
            flow = branch(decoded, target, true);
        } else if word & 0x7e00_0000 == 0x3600_0000 {
            // tbz, tbnz.
            let target = pc.wrapping_add_signed(sign_extend((word >> 5) & 0x3fff, 14) << 2);
            masked = word & 0xfff8_001f;
            loose = masked >> 21;
            flow = branch(decoded, target, true);
        } else if word & 0xfe00_0000 == 0xd600_0000 {
            // br, blr, ret and their authenticated forms; eret, drps.
            match (word >> 21) & 0xf {
                0 | 8 => {
                    decoded.flags |= flag::INDIRECT_JUMP;
                    flow = Flow::IndirectJump;
                }
                1 | 9 => {
                    flow = Flow::Call;
                    for page in pages.iter_mut().take(19) {
                        *page = None;
                    }
                }
                _ => flow = Flow::Stop,
            }
        } else if word & 0xffe0_001f == 0xd420_0000 {
            // brk.
            flow = Flow::Stop;
        } else if word & 0x1f00_0000 == 0x1000_0000 {
            // adr and adrp.
            let immediate = sign_extend(((word >> 5) & 0x7_ffff) << 2 | ((word >> 29) & 3), 21);
            masked = word & 0x9f00_001f;
            loose = masked >> 21;
            if word >> 31 == 1 {
                pages[rd] = Some(((pc & !0xfff).wrapping_add_signed(immediate << 12), count));
            } else {
                pages[rd] = None;
                decoded.reference(RefKind::Data, pc.wrapping_add_signed(immediate));
            }
        } else if word & 0x3b00_0000 == 0x1800_0000 {
            // A literal load.
            let target = pc.wrapping_add_signed(sign_extend((word >> 5) & 0x7_ffff, 19) << 2);
            masked = word & 0xff00_001f;
            loose = masked >> 21;
            decoded.reference(RefKind::Data, target);
            if word & 0x0400_0000 == 0 {
                pages[rd] = None;
            }
        } else if word & 0xff80_0000 == 0x9100_0000 {
            // 64-bit add with an unshifted immediate.
            let immediate = u64::from((word >> 10) & 0xfff);
            match live(&pages, rn) {
                Some(page) => {
                    masked = word & 0xffc0_03ff;
                    loose = masked >> 21;
                    decoded.reference(RefKind::Data, page.wrapping_add(immediate));
                }
                None => decoded.constant(immediate),
            }
            pages[rd] = None;
        } else if word & 0x3b00_0000 == 0x3900_0000 {
            // A load or store with a scaled unsigned offset.
            let vector = word & 0x0400_0000 != 0;
            let scale = if vector && (word >> 23) & 1 == 1 {
                4
            } else {
                word >> 30
            };
            let is_load = (word >> 22) & 1 == 1;
            if let Some(page) = live(&pages, rn) {
                let offset = u64::from((word >> 10) & 0xfff) << scale;
                masked = word & 0xffc0_03ff;
                loose = masked >> 21;
                decoded.reference(RefKind::Data, page.wrapping_add(offset));
            }
            if is_load && !vector {
                pages[rd] = None;
            }
        } else if is_move_wide {
            // movn, movz, movk.
            let shift = ((word >> 21) & 3) * 16;
            let piece = u64::from((word >> 5) & 0xffff) << shift;
            match (word >> 29) & 3 {
                2 => moving = Some((rd as u32, piece)),
                3 => {
                    if let Some((_, value)) = &mut moving {
                        *value = (*value & !(0xffff_u64 << shift)) | piece;
                    }
                }
                _ => {}
            }
            pages[rd] = None;
        } else if word & 0x1f00_0000 == 0x1100_0000 {
            // Other add and sub immediates (32-bit, shifted, flag-setting).
            let shift = if (word >> 22) & 1 == 1 { 12 } else { 0 };
            decoded.constant(u64::from((word >> 10) & 0xfff) << shift);
            pages[rd] = None;
        } else if word & 0x0a00_0000 == 0x0a00_0000 || word & 0x1c00_0000 == 0x1000_0000 {
            // Data processing with a register or immediate destination.
            pages[rd] = None;
        }
        // Any other load, and the second register of a load pair, ends a
        // page the register held.
        if (word >> 25) & 0b0101 == 0b0100 && (word >> 22) & 1 == 1 && word & 0x0400_0000 == 0 {
            pages[rd] = None;
            if word & 0x3800_0000 == 0x2800_0000 {
                pages[((word >> 10) & 31) as usize] = None;
            }
        }
        if let Flow::Conditional(Some(target)) | Flow::Jump(Some(target)) = flow {
            furthest = furthest.max(target);
        }
        after_stop = matches!(flow, Flow::Stop | Flow::Jump(_) | Flow::IndirectJump);
        let mut strict = Hash::new(b'a');
        strict.u32(masked);
        decoded.instructions.push(DecodedInstruction {
            address: pc,
            strict: strict.finish32(),
            loose,
            flow,
        });
        if !known && ends_unknown_extent(flow, pc + 4, furthest) {
            break;
        }
    }
    if let Some((_, value)) = moving {
        decoded.constant(value);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Coverage {
    pub function_count: usize,
    pub instructions: usize,
    pub references: usize,
    pub constants: usize,
    pub strings: usize,
    /// Functions with no readable code byte.
    pub unreadable_functions: usize,
    /// Functions cut at the per-function byte bound.
    pub truncated_functions: usize,
    /// Functions with an encoding the decoder rejects.
    pub functions_with_invalid_code: usize,
    /// Functions whose end the index does not give.
    pub functions_of_guessed_extent: usize,
    /// Functions left out because a bound of the whole file was reached.
    pub skipped_functions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FeaturesHeader {
    pub profile: String,
    pub binary_id: String,
    pub function_index_id: String,
    pub format: String,
    pub architecture: String,
    pub coverage: Coverage,
}

#[derive(Debug, Serialize, Deserialize)]
struct PartialHeader {
    profile: String,
    binary_id: String,
    function_index_id: String,
    next_function: usize,
    coverage: Coverage,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Function {
    pub address: u64,
    pub end: u64,
    pub token_start: u32,
    pub token_count: u32,
    pub reference_start: u32,
    pub reference_count: u32,
    pub constant_start: u32,
    pub constant_count: u32,
    // The graph counts are stored for readers of the file; the matcher
    // uses the shape hash.
    #[allow(dead_code)]
    pub blocks: u32,
    #[allow(dead_code)]
    pub edges: u32,
    #[allow(dead_code)]
    pub calls: u32,
    pub flags: u32,
    pub strict_hash: u64,
    pub shape_hash: u64,
}

/// The loaded features of one binary. Function ordinals are those of the
/// function index the features were built from.
pub(crate) struct Features {
    pub id: String,
    pub header: FeaturesHeader,
    pub functions: Vec<Function>,
    pub strict: Vec<u32>,
    pub loose: Vec<u32>,
    pub references: Vec<Reference>,
    pub constants: Vec<u64>,
    /// String addresses and content hashes, by address.
    pub strings: Vec<(u64, u64)>,
}

impl Features {
    pub fn strict_of(&self, function: &Function) -> &[u32] {
        &self.strict[function.token_start as usize..][..function.token_count as usize]
    }

    pub fn loose_of(&self, function: &Function) -> &[u32] {
        &self.loose[function.token_start as usize..][..function.token_count as usize]
    }

    pub fn references_of(&self, function: &Function) -> &[Reference] {
        &self.references[function.reference_start as usize..][..function.reference_count as usize]
    }

    pub fn constants_of(&self, function: &Function) -> &[u64] {
        &self.constants[function.constant_start as usize..][..function.constant_count as usize]
    }

    pub fn string_hash_at(&self, address: u64) -> Option<u64> {
        self.strings
            .binary_search_by_key(&address, |row| row.0)
            .ok()
            .map(|at| self.strings[at].1)
    }
}

fn u32s(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect()
}

fn open(loaded: nav_file::Loaded, binary_id: &str, function_index_id: &str) -> Result<Features> {
    let header: FeaturesHeader =
        serde_json::from_slice(loaded.section(0)).context("diff features header")?;
    ensure!(
        header.profile == FEATURES_PROFILE
            && header.binary_id == binary_id
            && header.function_index_id == function_index_id,
        "diff features belong to another profile, binary or function index"
    );
    let table = loaded.section(1);
    ensure!(
        table.len() % FUNC_BYTES == 0
            && table.len() / FUNC_BYTES == header.coverage.function_count
            && loaded.section(2).len() % 4 == 0
            && loaded.section(2).len() == loaded.section(3).len()
            && loaded.section(4).len() % REF_BYTES == 0
            && loaded.section(5).len() % 8 == 0
            && loaded.section(6).len() % STRING_BYTES == 0,
        "diff feature tables do not match their header"
    );
    let strict = u32s(loaded.section(2));
    let loose = u32s(loaded.section(3));
    let references = loaded
        .section(4)
        .chunks_exact(REF_BYTES)
        .map(|row| {
            Ok(Reference {
                target: u64_at(row, 0),
                instruction: u32_at(row, 8),
                kind: RefKind::from_u32(u32_at(row, 12)).context("unknown reference kind")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let constants: Vec<u64> = loaded
        .section(5)
        .chunks_exact(8)
        .map(|chunk| u64_at(chunk, 0))
        .collect();
    let strings: Vec<(u64, u64)> = loaded
        .section(6)
        .chunks_exact(STRING_BYTES)
        .map(|row| (u64_at(row, 0), u64_at(row, 8)))
        .collect();
    ensure!(
        strings.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "diff feature string table is not sorted"
    );
    let mut functions = Vec::with_capacity(table.len() / FUNC_BYTES);
    for row in table.chunks_exact(FUNC_BYTES) {
        let function = Function {
            address: u64_at(row, 0),
            end: u64_at(row, 8),
            token_start: u32_at(row, 16),
            token_count: u32_at(row, 20),
            reference_start: u32_at(row, 24),
            reference_count: u32_at(row, 28),
            constant_start: u32_at(row, 32),
            constant_count: u32_at(row, 36),
            blocks: u32_at(row, 40),
            edges: u32_at(row, 44),
            calls: u32_at(row, 48),
            flags: u32_at(row, 52),
            strict_hash: u64_at(row, 56),
            shape_hash: u64_at(row, 64),
        };
        let within = |start: u32, count: u32, total: usize| {
            (start as usize)
                .checked_add(count as usize)
                .is_some_and(|end| end <= total)
        };
        ensure!(
            within(function.token_start, function.token_count, strict.len())
                && within(
                    function.reference_start,
                    function.reference_count,
                    references.len()
                )
                && within(
                    function.constant_start,
                    function.constant_count,
                    constants.len()
                ),
            "diff feature function row is out of range"
        );
        ensure!(
            references[function.reference_start as usize..][..function.reference_count as usize]
                .iter()
                .all(|reference| reference.instruction <= function.token_count),
            "diff feature reference names an instruction outside its function"
        );
        functions.push(function);
    }
    Ok(Features {
        id: loaded.id.clone(),
        header,
        functions,
        strict,
        loose,
        references,
        constants,
        strings,
    })
}

pub(crate) enum Stored {
    Ready(Box<Features>),
    Absent,
}

impl Stored {
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

#[cfg(windows)]
pub(super) fn read_local_cache(
    root: &Path,
    path: &Path,
    magic: &[u8; 8],
    max_bytes: u64,
) -> Result<ReadOutcome> {
    match nav_file::read_with_admission(path, magic, max_bytes, |opened| {
        crate::store::trust::admit_local_cached_file(root, path, opened)
    }) {
        Err(error) if error.is::<crate::store::trust::UnsafeLocalCache>() => {
            Ok(ReadOutcome::Absent)
        }
        result => result,
    }
}

#[cfg(not(windows))]
pub(super) fn read_local_cache(
    root: &Path,
    path: &Path,
    magic: &[u8; 8],
    max_bytes: u64,
) -> Result<ReadOutcome> {
    let _ = root;
    nav_file::read(path, magic, max_bytes)
}

/// Load the published features if they exist, verify, and were built for
/// this function index. A damaged file reads as absent and is rebuilt.
pub(crate) fn load(root: &Path, binary_id: &str, function_index_id: &str) -> Result<Stored> {
    let Ok(directory) = object_directory(root, binary_id, false) else {
        return Ok(Stored::Absent);
    };
    let path = directory.join(FILE_NAME);
    Ok(
        match read_local_cache(root, &path, MAGIC, MAX_FILE_BYTES)? {
            ReadOutcome::Loaded(loaded) => match open(loaded, binary_id, function_index_id) {
                Ok(features) => Stored::Ready(Box::new(features)),
                Err(_) => Stored::Absent,
            },
            ReadOutcome::Absent | ReadOutcome::Damaged(_) => Stored::Absent,
        },
    )
}

pub(crate) enum BuildOutcome {
    Ready(Box<Features>),
    /// The deadline passed. The fraction of functions decoded so far.
    Preparing(f64),
}

#[derive(Default)]
struct Tables {
    functions: Vec<u8>,
    strict: Vec<u8>,
    loose: Vec<u8>,
    references: Vec<u8>,
    constants: Vec<u8>,
    /// Data targets already read: the string hash, or zero for no string.
    strings: Vec<u8>,
}

fn load_partial(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    function_index_id: &str,
    function_count: usize,
) -> Option<(PartialHeader, Tables)> {
    let path = directory.join(PARTIAL_NAME);
    let ReadOutcome::Loaded(loaded) =
        read_local_cache(root, &path, PARTIAL_MAGIC, MAX_FILE_BYTES).ok()?
    else {
        return None;
    };
    let header: PartialHeader = serde_json::from_slice(loaded.section(0)).ok()?;
    (header.profile == FEATURES_PROFILE
        && header.binary_id == binary_id
        && header.function_index_id == function_index_id
        && header.coverage.function_count == function_count
        && header.next_function <= function_count
        && loaded.section(1).len() == header.next_function * FUNC_BYTES
        && loaded.section(2).len() % 4 == 0
        && loaded.section(2).len() == loaded.section(3).len()
        && loaded.section(4).len() % REF_BYTES == 0
        && loaded.section(5).len() % 8 == 0
        && loaded.section(6).len() % STRING_BYTES == 0)
        .then(|| {
            let tables = Tables {
                functions: loaded.section(1).to_vec(),
                strict: loaded.section(2).to_vec(),
                loose: loaded.section(3).to_vec(),
                references: loaded.section(4).to_vec(),
                constants: loaded.section(5).to_vec(),
                strings: loaded.section(6).to_vec(),
            };
            (header, tables)
        })
}

/// Build or continue the features of a verified image. With a `deadline`
/// the build stops at the first batch boundary after it, saves its state,
/// and returns [`BuildOutcome::Preparing`]. Every call decodes at least one
/// batch, so repeated calls finish.
pub(crate) fn build(
    root: &Path,
    binary_id: &str,
    image: &Image,
    index: &FunctionIndex,
    deadline: Option<Instant>,
) -> Result<BuildOutcome> {
    let isa = Isa::for_format(&image.info.format, &image.info.architecture)
        .context("the diff has no decoder for this instruction set")?;
    let directory = object_directory(root, binary_id, true)?;
    let function_count = index.len();
    let (mut next, mut tables, mut coverage) = match load_partial(
        root,
        &directory,
        binary_id,
        index.index_id(),
        function_count,
    ) {
        Some((header, tables)) => (header.next_function, tables, header.coverage),
        None => (
            0,
            Tables::default(),
            Coverage {
                function_count,
                ..Coverage::default()
            },
        ),
    };
    // Data targets and what they read as: a string's content hash, or
    // `None`. Kept across a resumed build in the string section.
    let mut targets: HashMap<u64, Option<u64>> = tables
        .strings
        .chunks_exact(STRING_BYTES)
        .map(|row| {
            let hash = u64_at(row, 8);
            (u64_at(row, 0), (hash != 0).then_some(hash))
        })
        .collect();
    let mut decoder = FunctionDecoder::new(image, isa);
    while next < function_count {
        let batch_end = (next + BATCH_FUNCTIONS).min(function_count);
        for ordinal in next..batch_end {
            let function = index.function(ordinal);
            let over = tables.strict.len() / 4 >= MAX_INSTRUCTIONS
                || tables.references.len() / REF_BYTES >= MAX_REFERENCES;
            let decoded = if over {
                Decoded {
                    flags: flag::SKIPPED,
                    ..Decoded::default()
                }
            } else {
                decoder.decode(function.address, function.end)
            };
            for (bit, counter) in [
                (flag::UNREADABLE, &mut coverage.unreadable_functions),
                (flag::TRUNCATED, &mut coverage.truncated_functions),
                (flag::INVALID, &mut coverage.functions_with_invalid_code),
                (
                    flag::EXTENT_GUESSED,
                    &mut coverage.functions_of_guessed_extent,
                ),
                (flag::SKIPPED, &mut coverage.skipped_functions),
            ] {
                if decoded.flags & bit != 0 {
                    *counter += 1;
                }
            }
            let (blocks, edges, calls, shape_hash) = shape(&decoded.blocks());
            let strict_hash = sequence_hash(decoded.instructions.iter().map(|row| row.strict));
            let row = &mut tables.functions;
            row.extend_from_slice(&function.address.to_le_bytes());
            let end = function.address.saturating_add(decoded.bytes);
            row.extend_from_slice(&end.to_le_bytes());
            for value in [
                (tables.strict.len() / 4) as u32,
                decoded.instructions.len() as u32,
                (tables.references.len() / REF_BYTES) as u32,
                decoded.references.len() as u32,
                (tables.constants.len() / 8) as u32,
                decoded.constants.len() as u32,
                blocks,
                edges,
                calls,
                decoded.flags,
            ] {
                row.extend_from_slice(&value.to_le_bytes());
            }
            row.extend_from_slice(&strict_hash.to_le_bytes());
            row.extend_from_slice(&shape_hash.to_le_bytes());
            for instruction in &decoded.instructions {
                tables
                    .strict
                    .extend_from_slice(&instruction.strict.to_le_bytes());
                tables
                    .loose
                    .extend_from_slice(&instruction.loose.to_le_bytes());
            }
            for reference in &decoded.references {
                tables
                    .references
                    .extend_from_slice(&reference.target.to_le_bytes());
                tables
                    .references
                    .extend_from_slice(&reference.instruction.to_le_bytes());
                tables
                    .references
                    .extend_from_slice(&(reference.kind as u32).to_le_bytes());
                if reference.kind == RefKind::Data {
                    targets.entry(reference.target).or_insert_with(|| {
                        string_at(image, reference.target).map(|text| string_hash(&text).max(1))
                    });
                }
            }
            for constant in &decoded.constants {
                tables.constants.extend_from_slice(&constant.to_le_bytes());
            }
            coverage.instructions += decoded.instructions.len();
            coverage.references += decoded.references.len();
            coverage.constants += decoded.constants.len();
        }
        next = batch_end;
        if next < function_count && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            let header = PartialHeader {
                profile: FEATURES_PROFILE.to_owned(),
                binary_id: binary_id.to_owned(),
                function_index_id: index.index_id().to_owned(),
                next_function: next,
                coverage,
            };
            nav_file::write(
                &directory.join(PARTIAL_NAME),
                PARTIAL_MAGIC,
                &[
                    &serde_json::to_vec(&header)?,
                    &tables.functions,
                    &tables.strict,
                    &tables.loose,
                    &tables.references,
                    &tables.constants,
                    &string_rows(&targets, true),
                ],
            )?;
            return Ok(BuildOutcome::Preparing(
                next as f64 / function_count.max(1) as f64,
            ));
        }
    }
    let strings = string_rows(&targets, false);
    coverage.strings = strings.len() / STRING_BYTES;
    let header = FeaturesHeader {
        profile: FEATURES_PROFILE.to_owned(),
        binary_id: binary_id.to_owned(),
        function_index_id: index.index_id().to_owned(),
        format: image.info.format.clone(),
        architecture: image.info.architecture.clone(),
        coverage,
    };
    nav_file::write(
        &directory.join(FILE_NAME),
        MAGIC,
        &[
            &serde_json::to_vec(&header)?,
            &tables.functions,
            &tables.strict,
            &tables.loose,
            &tables.references,
            &tables.constants,
            &strings,
        ],
    )?;
    let _ = std::fs::remove_file(directory.join(PARTIAL_NAME));
    match load(root, binary_id, index.index_id())? {
        Stored::Ready(features) => Ok(BuildOutcome::Ready(features)),
        Stored::Absent => anyhow::bail!("diff features are unreadable after they were published"),
    }
}

/// The string table, by address. `with_misses` keeps the targets that read
/// as no string (hash zero), so a resumed build does not read them again.
fn string_rows(targets: &HashMap<u64, Option<u64>>, with_misses: bool) -> Vec<u8> {
    let mut rows: Vec<(u64, u64)> = targets
        .iter()
        .filter(|(_, hash)| with_misses || hash.is_some())
        .map(|(address, hash)| (*address, hash.unwrap_or(0)))
        .collect();
    rows.sort_unstable();
    let mut bytes = Vec::with_capacity(rows.len() * STRING_BYTES);
    for (address, hash) in rows {
        bytes.extend_from_slice(&address.to_le_bytes());
        bytes.extend_from_slice(&hash.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout {
            mapped: vec![(0x40_0000, 0x80_0000)],
            immediates_can_be_addresses: true,
        }
    }

    fn x86(start: u64, bytes: &[u8]) -> Decoded {
        let mut decoded = Decoded::default();
        decode_x86(&layout(), 64, start, bytes, true, &mut decoded);
        decoded
    }

    /// `lea rax, [rip+d]; call rel32; mov eax, 0x1234; ret`, placed at
    /// `start` with both targets fixed in absolute terms.
    fn x86_body(start: u64, data: u64, callee: u64) -> Vec<u8> {
        let mut bytes = vec![0x48, 0x8d, 0x05];
        bytes.extend(((data as i64 - (start as i64 + 7)) as i32).to_le_bytes());
        bytes.push(0xe8);
        bytes.extend(((callee as i64 - (start as i64 + 12)) as i32).to_le_bytes());
        bytes.extend([0xb8, 0x34, 0x12, 0, 0, 0xc3, 0xcc, 0xcc, 0x90]);
        bytes
    }

    #[test]
    fn x86_tokens_do_not_depend_on_placement() {
        let first = x86(0x40_1000, &x86_body(0x40_1000, 0x60_0000, 0x40_2000));
        let moved = x86(0x40_5010, &x86_body(0x40_5010, 0x60_0100, 0x40_7000));
        let strict = |decoded: &Decoded| -> Vec<u32> {
            decoded.instructions.iter().map(|i| i.strict).collect()
        };
        assert_eq!(first.instructions.len(), 4, "padding after ret is left out");
        assert_eq!(strict(&first), strict(&moved));
        assert_eq!(first.references.len(), 2);
        assert_eq!(first.references[0].kind, RefKind::Data);
        assert_eq!(first.references[0].target, 0x60_0000);
        assert_eq!(first.references[1].kind, RefKind::Call);
        assert_eq!(first.references[1].target, 0x40_2000);
        assert_eq!(moved.references[1].target, 0x40_7000);
        assert_eq!(first.constants, vec![0x1234]);
        // Another immediate changes the strict token but not the loose one.
        let mut other = x86_body(0x40_1000, 0x60_0000, 0x40_2000);
        other[13] = 0x35;
        let other = x86(0x40_1000, &other);
        assert_ne!(strict(&first), strict(&other));
        let loose = |decoded: &Decoded| -> Vec<u32> {
            decoded.instructions.iter().map(|i| i.loose).collect()
        };
        assert_eq!(loose(&first), loose(&other));
    }

    fn a64(start: u64, words: &[u32]) -> Decoded {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut decoded = Decoded::default();
        decode_aarch64(&layout(), start, &bytes, true, &mut decoded);
        decoded
    }

    /// `adrp x0, page; add x0, x0, #lo; bl callee; ret` at `start`.
    fn a64_body(start: u64, data: u64, callee: u64) -> Vec<u32> {
        let pages = ((data & !0xfff) as i64 - (start & !0xfff) as i64) >> 12;
        let immlo = (pages as u32) & 3;
        let immhi = ((pages as u32) >> 2) & 0x7_ffff;
        let adrp = 0x9000_0000 | (immlo << 29) | (immhi << 5);
        let add = 0x9100_0000 | (((data & 0xfff) as u32) << 10);
        let bl = 0x9400_0000 | ((((callee as i64 - (start as i64 + 8)) >> 2) as u32) & 0x03ff_ffff);
        vec![adrp, add, bl, 0xd65f_03c0, 0xd503_201f]
    }

    #[test]
    fn aarch64_page_pairs_and_calls_are_masked() {
        let first = a64(0x40_1000, &a64_body(0x40_1000, 0x60_0123, 0x40_2000));
        let moved = a64(0x40_8ff0, &a64_body(0x40_8ff0, 0x61_0456, 0x40_3000));
        let strict = |decoded: &Decoded| -> Vec<u32> {
            decoded.instructions.iter().map(|i| i.strict).collect()
        };
        assert_eq!(first.instructions.len(), 4, "the nop is padding");
        assert_eq!(strict(&first), strict(&moved));
        let targets: Vec<(RefKind, u64)> = first
            .references
            .iter()
            .map(|r| (r.kind, r.target))
            .collect();
        assert_eq!(
            targets,
            vec![(RefKind::Data, 0x60_0123), (RefKind::Call, 0x40_2000)]
        );
    }

    #[test]
    fn blocks_follow_branches() {
        // test edi, edi; je +3; mov eax, 1; ret; xor eax, eax; ret
        let decoded = x86(
            0x40_1000,
            &[
                0x85, 0xff, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3,
            ],
        );
        let blocks = decoded.blocks();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].successors, [Some(1), Some(2)]);
        assert_eq!(blocks[1].successors, [None, None]);
        let (count, edges, calls, _) = shape(&blocks);
        assert_eq!((count, edges, calls), (3, 2, 0));
    }

    #[test]
    fn hostile_bytes_end_the_decode_without_panic() {
        let junk: Vec<u8> = (0..4096_u32).map(|i| (i * 7919 % 251) as u8).collect();
        let decoded = x86(0x40_1000, &junk);
        assert!(decoded.instructions.len() <= junk.len());
        let words: Vec<u32> = (0..1024_u32).map(|i| i.wrapping_mul(0x9e37_79b9)).collect();
        let decoded = a64(0x40_1000, &words);
        assert!(decoded.instructions.len() <= words.len());
        // Unknown extent: stops at the first return no branch passes.
        let mut decoded = Decoded::default();
        decode_x86(
            &layout(),
            64,
            0x40_1000,
            &[0x31, 0xc0, 0xc3, 0x0f, 0x0b],
            false,
            &mut decoded,
        );
        assert_eq!(decoded.instructions.len(), 2);
    }

    /// A unique scratch root `%TEMP%/zword-test-<name>-<pid>-<n>` made with
    /// `create_dir` (never an existing directory), the work under
    /// `<root>/work`; dropping it removes that root alone.
    struct Scratch {
        root: std::path::PathBuf,
        work: std::path::PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            #[cfg(windows)]
            let base = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
            #[cfg(not(windows))]
            let base = std::env::temp_dir();
            let root = base.join(format!(
                "zword-test-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            crate::store::private_directory_builder(false)
                .create(&root)
                .expect("a fresh scratch root");
            let work = root.join("work");
            crate::store::private_directory_builder(false)
                .create(&work)
                .unwrap();
            Self { root, work }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn damaged_feature_files_read_as_absent() {
        let scratch = Scratch::new("diff-features");
        let root = scratch.work.clone();
        let binary_id = "ab".repeat(32);
        let directory = object_directory(&root, &binary_id, true).unwrap();
        let file = directory.join(FILE_NAME);
        std::fs::write(&file, b"not a container").unwrap();
        assert!(load(&root, &binary_id, "x").unwrap().is_absent());
        // A verified container whose tables disagree with the header.
        let header = FeaturesHeader {
            profile: FEATURES_PROFILE.to_owned(),
            binary_id: binary_id.clone(),
            function_index_id: "x".to_owned(),
            format: "elf".to_owned(),
            architecture: "x86_64".to_owned(),
            coverage: Coverage {
                function_count: 1,
                ..Coverage::default()
            },
        };
        let mut row = vec![0_u8; FUNC_BYTES];
        row[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        nav_file::write(
            &file,
            MAGIC,
            &[
                &serde_json::to_vec(&header).unwrap(),
                &row,
                &[],
                &[],
                &[],
                &[],
                &[],
            ],
        )
        .unwrap();
        assert!(load(&root, &binary_id, "x").unwrap().is_absent());
        // A reference kind the format does not define.
        let mut row = vec![0_u8; FUNC_BYTES];
        row[28..32].copy_from_slice(&1_u32.to_le_bytes());
        let mut reference = vec![0_u8; REF_BYTES];
        reference[12..16].copy_from_slice(&99_u32.to_le_bytes());
        nav_file::write(
            &file,
            MAGIC,
            &[
                &serde_json::to_vec(&header).unwrap(),
                &row,
                &[],
                &[],
                &reference,
                &[],
                &[],
            ],
        )
        .unwrap();
        assert!(load(&root, &binary_id, "x").unwrap().is_absent());
        drop(scratch);
    }

    #[cfg(windows)]
    fn grant_world_modify(path: &Path, directory: bool) {
        let rule = if directory {
            "*S-1-1-0:(OI)(CI)(M)"
        } else {
            "*S-1-1-0:(M)"
        };
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(rule)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(windows)]
    fn write_empty_features(root: &Path, binary_id: &str) -> std::path::PathBuf {
        let directory = object_directory(root, binary_id, true).unwrap();
        let header = FeaturesHeader {
            profile: FEATURES_PROFILE.to_owned(),
            binary_id: binary_id.to_owned(),
            function_index_id: "empty-index".to_owned(),
            format: "elf".to_owned(),
            architecture: "x86_64".to_owned(),
            coverage: Coverage::default(),
        };
        let file = directory.join(FILE_NAME);
        nav_file::write(
            &file,
            MAGIC,
            &[
                &serde_json::to_vec(&header).unwrap(),
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            ],
        )
        .unwrap();
        file
    }

    #[cfg(windows)]
    #[test]
    fn local_features_reject_public_leaf_and_partial_state() {
        let scratch = Scratch::new("diff-features-public-leaf");
        let root = &scratch.work;
        let binary_id = "ab".repeat(32);
        let file = write_empty_features(root, &binary_id);
        assert_eq!(
            crate::store::trust::origin(root),
            crate::store::trust::Origin::Local
        );
        assert!(matches!(
            load(root, &binary_id, "empty-index").unwrap(),
            Stored::Ready(_)
        ));
        let partial = file.parent().unwrap().join(PARTIAL_NAME);
        let partial_header = PartialHeader {
            profile: FEATURES_PROFILE.to_owned(),
            binary_id: binary_id.clone(),
            function_index_id: "empty-index".to_owned(),
            next_function: 0,
            coverage: Coverage::default(),
        };
        nav_file::write(
            &partial,
            PARTIAL_MAGIC,
            &[
                &serde_json::to_vec(&partial_header).unwrap(),
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            ],
        )
        .unwrap();
        assert!(load_partial(root, file.parent().unwrap(), &binary_id, "empty-index", 0).is_some());
        grant_world_modify(&file, false);
        grant_world_modify(&partial, false);
        assert!(load(root, &binary_id, "empty-index").unwrap().is_absent());
        assert!(load_partial(root, file.parent().unwrap(), &binary_id, "empty-index", 0).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn local_features_reject_public_nested_directory() {
        let scratch = Scratch::new("diff-features-public-directory");
        let root = &scratch.work;
        let binary_id = "ab".repeat(32);
        let file = write_empty_features(root, &binary_id);
        assert!(matches!(
            load(root, &binary_id, "empty-index").unwrap(),
            Stored::Ready(_)
        ));
        grant_world_modify(file.parent().unwrap(), true);
        assert!(load(root, &binary_id, "empty-index").unwrap().is_absent());
    }
}
