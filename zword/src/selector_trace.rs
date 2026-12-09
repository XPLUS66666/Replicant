//! Bounded selector trace for a string that one case of a switch selects.
//!
//! A diagnostic string is often returned by a function that maps an integer
//! code to a message through a jump table. The routine that detects the
//! condition does not reference the string: it stores the code, and some
//! caller later passes the code to the mapping function. This module
//! answers two bounded questions for `find_string`:
//!
//! * [`detect`]: is the instruction that addresses the string the target of
//!   decoded jump-table entries, and which selector values do those entries
//!   stand for? The table entry bytes, the guard comparison and the
//!   instructions between a selector's origin and the guard are observed.
//! * [`walk`]: which functions reachable over decoded direct calls and
//!   jumps from the mapping function's direct callers hold an instruction
//!   that stores one of those values to memory? Each store instruction is
//!   observed. That it supplies the selector, and the path to it, are
//!   inferred: a store of the same constant may be unrelated.
//!
//! Both are x86-64 only. Nothing here follows data flow.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    MasmFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use serde_json::{Value, json};

use crate::{
    analysis::{self, Block, FunctionGraph, InstructionRecord, Limits},
    function_index::{Function, FunctionIndex},
    image::Image,
    jump_table::JumpTableEvidence,
    quick_refs::{RefKind, ReferenceSource},
};

/// Bounds of the holder analysis that looks for the jump table.
const HOLDER_INSTRUCTIONS: usize = 4096;
const HOLDER_BLOCKS: usize = 1024;
/// Most selector values of one site that are searched for.
pub(crate) const MAX_VALUES: usize = 4;
/// Blocks walked backwards from the guard to the selector's origin.
const ORIGIN_BLOCKS: usize = 8;
/// Direct or tail edges followed from a direct caller.
pub(crate) const MAX_DEPTH: usize = 6;
/// Distinct functions whose references and bytes are read in one trace.
pub(crate) const MAX_FUNCTIONS: usize = 1024;
/// Frontier entries and edges the walk visits between time tests when it
/// re-walks functions already read.
const REWALK_STOP_INTERVAL: usize = 256;
/// `Image::read_code` reads at most this many bytes, and
/// `ReferenceSource::references_from` materializes every row of a function:
/// a larger function is reported as skipped.
pub(crate) const MAX_FUNCTION_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_ROWS_PER_FUNCTION: usize = 4096;
pub(crate) const MAX_STORE_FUNCTIONS: usize = 8;
pub(crate) const MAX_STORES_PER_FUNCTION: usize = 3;
const MAX_SKIPPED_LISTED: usize = 4;
/// A field that receives at least this many other values of the switch is
/// ranked as a likely code field.
const CODE_FIELD_VALUES: usize = 2;

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

/// A selector value: the jump-table rows that stand for it.
#[derive(Debug, Clone)]
pub(crate) struct Selected {
    pub value: i64,
    pub index: u32,
    pub entry_address: u64,
}

/// The switch cases that select one reference site.
#[derive(Debug, Clone)]
pub(crate) struct Selector {
    /// Values that select the site, ascending, at most [`MAX_VALUES`].
    pub values: Vec<i64>,
    /// Every value the switch admits, for the same-field count.
    pub switch_values: Vec<i64>,
    /// More values select the site than `values` holds.
    pub values_truncated: bool,
    pub json: Value,
}

pub(crate) enum Detection {
    Found(Selector),
    /// The site is not shown to be selected by specific cases.
    NotDetected(&'static str),
    Unsupported(String),
}

impl Detection {
    /// The full-detail record of a detection that found nothing.
    pub(crate) fn absent_json(&self) -> Option<Value> {
        match self {
            Self::Found(_) => None,
            Self::NotDetected(reason) => Some(json!({
                "status": "not_detected",
                "reason": reason,
            })),
            Self::Unsupported(message) => Some(json!({
                "status": "unsupported",
                "message": message,
            })),
        }
    }
}

fn decode_record(record: &InstructionRecord) -> Option<Instruction> {
    let text = record.bytes.as_bytes();
    if text.is_empty() || text.len() > 30 || !text.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = [0_u8; 15];
    for (slot, pair) in bytes.iter_mut().zip(text.chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    let length = text.len() / 2;
    let mut decoder = Decoder::with_ip(64, &bytes[..length], record.address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    (!instruction.is_invalid() && instruction.len() == length).then_some(instruction)
}

fn register_name(register: Register) -> String {
    format!("{register:?}").to_ascii_lowercase()
}

fn immediate(instruction: &Instruction, operand: u32) -> Option<i64> {
    Some(match instruction.op_kind(operand) {
        OpKind::Immediate8 => i64::from(instruction.immediate8() as i8),
        OpKind::Immediate16 => i64::from(instruction.immediate16() as i16),
        OpKind::Immediate32 => i64::from(instruction.immediate32() as i32),
        OpKind::Immediate64 => instruction.immediate64() as i64,
        OpKind::Immediate8to16 => i64::from(instruction.immediate8to16()),
        OpKind::Immediate8to32 => i64::from(instruction.immediate8to32()),
        OpKind::Immediate8to64 => instruction.immediate8to64(),
        OpKind::Immediate32to64 => instruction.immediate32to64(),
        _ => return None,
    })
}

/// Where the value compared at a guard comes from, and what to add to a
/// table index to get that original value.
struct Origin {
    bias: i64,
    json: Value,
}

/// Walk backwards from the guard comparison to the instruction that gives
/// the compared register its value. Only moves, zero and sign extensions
/// and additions of a constant are followed; anything else is refused.
fn selector_origin(
    graph: &FunctionGraph,
    guard_block: &Block,
    compare_position: usize,
    compared: Register,
) -> Result<Origin, &'static str> {
    let mut factory = InstructionInfoFactory::new();
    let mut register = compared.full_register();
    let mut bias = 0_i64;
    let mut adjusted_at = Vec::new();
    let mut block = guard_block;
    let mut end = compare_position;
    for _ in 0..ORIGIN_BLOCKS {
        for record in block.instructions[..end].iter().rev() {
            let Some(instruction) = decode_record(record) else {
                return Err("selector_origin_undecodable");
            };
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                // The value may be a call's result or be changed by it.
                return Err("selector_crosses_call");
            }
            let writes = factory
                .info(&instruction)
                .used_registers()
                .iter()
                .any(|used| {
                    used.register().full_register() == register
                        && matches!(
                            used.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        )
                });
            if !writes {
                continue;
            }
            let destination = instruction.op0_kind() == OpKind::Register
                && instruction.op0_register().full_register() == register;
            if !destination {
                return Err("selector_computed");
            }
            // A 32-bit or wider destination: a narrower write keeps other bits.
            let wide = instruction.op0_register().size() >= 4;
            match instruction.mnemonic() {
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Movsx
                    if wide && instruction.op_count() == 2 =>
                {
                    match instruction.op1_kind() {
                        OpKind::Register => {
                            register = instruction.op1_register().full_register();
                        }
                        OpKind::Memory => {
                            return Ok(Origin {
                                bias,
                                json: json!({
                                    "kind": "memory_load",
                                    "instruction": hex(record.address),
                                    "bytes": record.bytes,
                                    "adjusted_at": adjusted_at,
                                }),
                            });
                        }
                        _ => return Err("selector_computed"),
                    }
                }
                Mnemonic::Sub | Mnemonic::Add if wide && instruction.op_count() == 2 => {
                    let Some(constant) = immediate(&instruction, 1) else {
                        return Err("selector_computed");
                    };
                    bias = if instruction.mnemonic() == Mnemonic::Sub {
                        bias.checked_add(constant)
                    } else {
                        bias.checked_sub(constant)
                    }
                    .ok_or("selector_computed")?;
                    adjusted_at.push(hex(record.address));
                }
                Mnemonic::Dec | Mnemonic::Inc if wide => {
                    bias += if instruction.mnemonic() == Mnemonic::Dec {
                        1
                    } else {
                        -1
                    };
                    adjusted_at.push(hex(record.address));
                }
                Mnemonic::Lea
                    if wide
                        && instruction.memory_index() == Register::None
                        && instruction.memory_base() != Register::None
                        && !instruction.is_ip_rel_memory_operand() =>
                {
                    bias = bias
                        .checked_sub(instruction.memory_displacement64() as i64)
                        .ok_or("selector_computed")?;
                    register = instruction.memory_base().full_register();
                    adjusted_at.push(hex(record.address));
                }
                _ => return Err("selector_computed"),
            }
        }
        if block.start == graph.entry {
            // A branch back to the entry is a second way into this block.
            if graph
                .blocks
                .iter()
                .any(|candidate| candidate.successors.contains(&graph.entry))
            {
                return Err("selector_origin_ambiguous");
            }
            return Ok(Origin {
                bias,
                json: json!({
                    "kind": "register_at_function_entry",
                    "register": register_name(register),
                    "adjusted_at": adjusted_at,
                }),
            });
        }
        let mut predecessors = graph
            .blocks
            .iter()
            .filter(|candidate| candidate.successors.contains(&block.start));
        let (Some(previous), None) = (predecessors.next(), predecessors.next()) else {
            return Err("selector_origin_ambiguous");
        };
        block = previous;
        end = block.instructions.len();
    }
    Err("selector_origin_ambiguous")
}

/// The switch cases of `holder` that select the instructions at `sites`.
pub(crate) fn detect(image: &Image, holder: u64, sites: &[u64]) -> Detection {
    if image.info.architecture != "x86_64" {
        return Detection::Unsupported(format!(
            "Selector detection decodes x86-64 jump tables only; this image is {}.",
            image.info.architecture
        ));
    }
    if sites.is_empty() {
        return Detection::NotDetected("no_reference_site");
    }
    let limits = Limits {
        max_instructions: HOLDER_INSTRUCTIONS,
        max_blocks: HOLDER_BLOCKS,
    };
    let Ok(graph) = analysis::analyze_function(image, holder, limits) else {
        return Detection::NotDetected("holder_analysis_failed");
    };
    let tables: Vec<(u64, &JumpTableEvidence)> = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(|record| Some((record.address, record.jump_table.as_ref()?)))
        .collect();
    if tables.is_empty() {
        return Detection::NotDetected("no_jump_table");
    }
    // Every site must be the target block of entries of one table.
    let mut table = None;
    let mut site_blocks = BTreeSet::new();
    for site in sites {
        let Some(block) = graph.blocks.iter().find(|block| {
            block
                .instructions
                .iter()
                .any(|record| record.address == *site)
        }) else {
            return Detection::NotDetected("reference_site_not_in_holder_graph");
        };
        let mut selecting = tables.iter().enumerate().filter(|(_, (_, evidence))| {
            evidence
                .entries
                .iter()
                .any(|entry| entry.target_address == block.start)
        });
        let Some((position, _)) = selecting.next() else {
            return Detection::NotDetected("reference_site_not_a_jump_table_target");
        };
        if selecting.next().is_some() || table.is_some_and(|known| known != position) {
            return Detection::NotDetected("several_jump_tables_select_the_site");
        }
        table = Some(position);
        site_blocks.insert(block.start);
    }
    let (jump_address, evidence) = tables[table.expect("sites is not empty")];
    if evidence.index_remap.is_some() || evidence.selector_proof.is_some() {
        return Detection::NotDetected("unsupported_jump_table_form");
    }
    let Some(default_address) = evidence.default_address else {
        return Detection::NotDetected("unsupported_jump_table_form");
    };
    if site_blocks.contains(&default_address) {
        // Every out-of-range value reaches the site too.
        return Detection::NotDetected("reference_site_is_the_switch_default");
    }
    // The guard: `cmp register, constant` directly before the branch.
    let Some((guard_block, guard_position)) = graph.blocks.iter().find_map(|block| {
        let position = block
            .instructions
            .iter()
            .position(|record| record.address == evidence.guard_address)?;
        Some((block, position))
    }) else {
        return Detection::NotDetected("guard_not_found");
    };
    let Some(compare_position) = guard_position.checked_sub(1) else {
        return Detection::NotDetected("guard_not_found");
    };
    let compare_record = &guard_block.instructions[compare_position];
    let Some(compare) = decode_record(compare_record) else {
        return Detection::NotDetected("guard_not_found");
    };
    if compare.mnemonic() != Mnemonic::Cmp
        || compare.op0_kind() != OpKind::Register
        || immediate(&compare, 1).is_none()
        || register_name(compare.op0_register()) != evidence.selector
    {
        return Detection::NotDetected("unsupported_jump_table_form");
    }
    let origin = match selector_origin(
        &graph,
        guard_block,
        compare_position,
        compare.op0_register(),
    ) {
        Ok(origin) => origin,
        Err(reason) => return Detection::NotDetected(reason),
    };
    let value_of = |index: u32| i64::from(index).checked_add(origin.bias);
    let mut selected = Vec::new();
    let mut switch_values = Vec::new();
    for entry in &evidence.entries {
        let Some(value) = value_of(entry.index) else {
            return Detection::NotDetected("selector_value_overflow");
        };
        switch_values.push(value);
        if site_blocks.contains(&entry.target_address) {
            selected.push((
                Selected {
                    value,
                    index: entry.index,
                    entry_address: entry.entry_address,
                },
                entry,
            ));
        }
    }
    selected.sort_by_key(|(selected, _)| selected.value);
    let values_truncated = selected.len() > MAX_VALUES;
    let total = selected.len();
    selected.truncate(MAX_VALUES);
    let values: Vec<i64> = selected
        .iter()
        .map(|(selected, _)| selected.value)
        .collect();
    let mut json = json!({
        "status": "detected",
        "values": values.iter().map(|value| signed_hex(*value)).collect::<Vec<_>>(),
        "basis": "jump_table_entry",
        "table_entries": selected
            .iter()
            .map(|(selected, entry)| json!({
                "value": signed_hex(selected.value),
                "index": selected.index,
                "entry_address": hex(selected.entry_address),
                "file_offset": entry.file_offset,
                "bytes": entry.bytes,
                "selects": hex(entry.target_address),
            }))
            .collect::<Vec<_>>(),
        "sites": sites.iter().map(|site| hex(*site)).collect::<Vec<_>>(),
        "table_address": hex(evidence.table_address),
        "dispatch_jump": hex(jump_address),
        "compare": {
            "address": hex(compare_record.address),
            "bytes": compare_record.bytes,
            "register": evidence.selector,
        },
        "value_minus_index": origin.bias,
        "origin": origin.json,
        "cases_in_switch": evidence.entries.len(),
        "observed": ["table_entries", "compare", "origin"],
    });
    if values_truncated {
        json["values_total"] = json!(total);
        json["values_truncated"] = json!(true);
    }
    if !evidence.assumptions.is_empty() {
        json["assumptions"] = json!(evidence.assumptions);
    }
    Detection::Found(Selector {
        values,
        switch_values,
        values_truncated,
        json,
    })
}

/// One `mov [memory], immediate` whose immediate is a switch value.
#[derive(Debug, Clone)]
struct Store {
    address: u64,
    bytes: Vec<u8>,
    value: i64,
    width_bits: u8,
    base: Register,
    index: Register,
    displacement: i64,
    /// RIP-relative or absolute: the address is static.
    static_address: Option<u64>,
}

impl Store {
    /// The field a store writes when its base is a pointer: displacement
    /// and width. Stack slots and static addresses are not fields.
    fn field(&self) -> Option<(i64, u8)> {
        (self.static_address.is_none()
            && self.index == Register::None
            && !matches!(
                self.base,
                Register::RSP | Register::RBP | Register::ESP | Register::EBP | Register::None
            ))
        .then_some((self.displacement, self.width_bits))
    }

    fn json(&self) -> Value {
        let mut decoder = Decoder::with_ip(64, &self.bytes, self.address, DecoderOptions::NONE);
        let mut text = String::new();
        MasmFormatter::new().format(&decoder.decode(), &mut text);
        let mut row = json!({
            "address": hex(self.address),
            "bytes": self.bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "text": text,
            "value": signed_hex(self.value),
            "width_bits": self.width_bits,
        });
        match self.static_address {
            Some(address) => row["static_address"] = json!(hex(address)),
            None => {
                row["displacement"] = json!(signed_hex(self.displacement));
                if self.base != Register::None {
                    row["base"] = json!(register_name(self.base));
                }
                if self.index != Register::None {
                    row["index"] = json!(register_name(self.index));
                }
            }
        }
        row
    }
}

#[derive(Debug, Clone, Copy)]
struct Edge {
    site: u64,
    to: u64,
    via: &'static str,
}

#[derive(Debug, Default)]
struct Node {
    edges: Vec<Edge>,
    stores: Vec<Store>,
}

/// The value among `wanted` that an immediate of `width_bits` holds.
fn stored_value(raw: u64, width_bits: u8, wanted: &[i64]) -> Option<i64> {
    let mask = if width_bits >= 64 {
        u64::MAX
    } else {
        (1_u64 << width_bits) - 1
    };
    wanted.iter().copied().find(|value| {
        let fits = if width_bits >= 64 {
            true
        } else if *value < 0 {
            *value >= -(1_i64 << (width_bits - 1))
        } else {
            (*value as u64) <= mask
        };
        fits && (*value as u64) & mask == raw & mask
    })
}

/// Decode `bytes` linearly from `start` and keep the immediate stores of a
/// wanted value. `boundaries` are instruction addresses the reference index
/// decoded: a decode that runs across one restarts at it. Bytes that are
/// data inside the extent may still decode as instructions.
fn scan_stores(bytes: &[u8], start: u64, boundaries: &[u64], wanted: &[i64]) -> Vec<Store> {
    let mut stores = Vec::new();
    let mut offset = 0_usize;
    let mut next_boundary = 0_usize;
    while offset < bytes.len() {
        let address = start + offset as u64;
        while next_boundary < boundaries.len() && boundaries[next_boundary] <= address {
            next_boundary += 1;
        }
        let window = &bytes[offset..bytes.len().min(offset + 15)];
        let mut decoder = Decoder::with_ip(64, window, address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            offset += 1;
            continue;
        }
        let end = address + instruction.len() as u64;
        if let Some(boundary) = boundaries.get(next_boundary)
            && *boundary < end
        {
            // Misaligned: a known instruction starts inside this one.
            offset = (*boundary - start) as usize;
            continue;
        }
        if instruction.mnemonic() == Mnemonic::Mov
            && instruction.op_count() == 2
            && instruction.op0_kind() == OpKind::Memory
            && let Some(raw) = immediate(&instruction, 1)
        {
            let width_bits = (instruction.memory_size().size() * 8).min(64) as u8;
            if width_bits != 0
                && let Some(value) = stored_value(raw as u64, width_bits, wanted)
            {
                let relative = instruction.is_ip_rel_memory_operand();
                let absolute = instruction.memory_base() == Register::None
                    && instruction.memory_index() == Register::None
                    && !matches!(instruction.memory_segment(), Register::FS | Register::GS);
                stores.push(Store {
                    address,
                    bytes: window[..instruction.len()].to_vec(),
                    value,
                    width_bits,
                    base: if relative {
                        Register::None
                    } else {
                        instruction.memory_base()
                    },
                    index: instruction.memory_index(),
                    displacement: if relative {
                        0
                    } else {
                        instruction.memory_displacement64() as i64
                    },
                    static_address: if relative {
                        Some(instruction.ip_rel_memory_address())
                    } else if absolute {
                        Some(instruction.memory_displacement64())
                    } else {
                        None
                    },
                });
            }
        }
        offset += instruction.len();
    }
    stores
}

pub(crate) struct Walk<'a> {
    pub index: &'a FunctionIndex,
    pub refs: &'a dyn ReferenceSource,
    pub image: &'a Image,
    pub holder: u64,
    /// Entry addresses of the holder's direct callers.
    pub callers: &'a [u64],
    pub callers_truncated: bool,
    pub index_complete: bool,
    pub selector: &'a Selector,
    /// True when the trace must stop: the call's time is spent.
    pub stop: &'a dyn Fn() -> bool,
    /// The address and name of a function, as other rows show it.
    pub brief: &'a dyn Fn(&Function) -> Value,
}

/// Functions below the holder's direct callers that store a selector value.
pub(crate) fn walk(walk: &Walk<'_>) -> Value {
    let Walk {
        index,
        refs,
        image,
        holder,
        callers,
        selector,
        ..
    } = *walk;
    let mut stopped: BTreeSet<&'static str> = BTreeSet::new();
    if !walk.index_complete {
        stopped.insert("index_incomplete");
    }
    if walk.callers_truncated {
        stopped.insert("callers_truncated");
    }
    if selector.values_truncated {
        stopped.insert("selector_values");
    }
    let mut nodes: BTreeMap<u64, Node> = BTreeMap::new();
    let mut skipped: BTreeMap<u64, (&'static str, u64)> = BTreeMap::new();
    let mut functions_scanned = 0_usize;
    // Reads one function: its direct transfers to other function entries
    // and its stores of a switch value.
    let mut load = |address: u64,
                    nodes: &mut BTreeMap<u64, Node>,
                    skipped: &mut BTreeMap<u64, (&'static str, u64)>,
                    stopped: &mut BTreeSet<&'static str>|
     -> bool {
        if nodes.contains_key(&address) || skipped.contains_key(&address) {
            return true;
        }
        if nodes.len() + skipped.len() >= MAX_FUNCTIONS {
            stopped.insert("functions");
            return false;
        }
        if (walk.stop)() {
            stopped.insert("budget");
            return false;
        }
        let Some(function) = index.at_entry(address) else {
            skipped.insert(address, ("not_a_function_entry", 0));
            return true;
        };
        let size = function.end.saturating_sub(function.address);
        if size > MAX_FUNCTION_BYTES {
            skipped.insert(address, ("function_bytes", size));
            return true;
        }
        let mut node = Node::default();
        let mut rows = refs.references_from(function.ordinal as u32);
        if rows.len() > MAX_ROWS_PER_FUNCTION {
            stopped.insert("rows_per_function");
            rows.truncate(MAX_ROWS_PER_FUNCTION);
        }
        let mut boundaries = Vec::with_capacity(rows.len());
        // Targets already given an edge: a set, since a linear scan of
        // `node.edges` per row was quadratic in the function's rows. Edges
        // keep the first row's order as before.
        let mut targets: HashSet<u64> = HashSet::new();
        for row in &rows {
            boundaries.push(row.source);
            let via = match row.kind {
                RefKind::Call => "call",
                RefKind::Jump => "tail_jump",
                RefKind::ConditionalBranch => "conditional_branch",
                _ => continue,
            };
            if row.target == holder
                || row.target == address
                || index.at_entry(row.target).is_none()
                || !targets.insert(row.target)
            {
                continue;
            }
            node.edges.push(Edge {
                site: row.source,
                to: row.target,
                via,
            });
        }
        if size == 0 {
            // Edges are known from the reference rows; the bytes to scan
            // for stores are not.
            skipped.insert(address, ("unknown_extent", 0));
            nodes.insert(address, node);
            return true;
        }
        match image.read_code(function.address, size as usize) {
            Ok(bytes) => {
                if (bytes.len() as u64) < size {
                    stopped.insert("unreadable_bytes");
                }
                boundaries.sort_unstable();
                boundaries.dedup();
                node.stores = scan_stores(
                    &bytes,
                    function.address,
                    &boundaries,
                    &selector.switch_values,
                );
                functions_scanned += 1;
            }
            Err(_) => {
                skipped.insert(address, ("unreadable_bytes", size));
            }
        }
        nodes.insert(address, node);
        true
    };

    // One breadth-first walk per caller, advanced one level at a time so
    // that the function cap is shared fairly.
    type Reached = BTreeMap<u64, (usize, Option<(u64, Edge)>)>;
    let mut reached: Vec<Reached> = callers
        .iter()
        .map(|caller| BTreeMap::from([(*caller, (0, None))]))
        .collect();
    let mut frontiers: Vec<Vec<u64>> = callers.iter().map(|caller| vec![*caller]).collect();
    // `load` tests the time only when it reads a new function; callers that
    // re-walk functions already read (up to MAX_FUNCTIONS per caller) test
    // it here, every REWALK_STOP_INTERVAL frontier entries and edges.
    let mut rewalk_steps = 0_usize;
    let mut rewalk_spent = |stopped: &mut BTreeSet<&'static str>| -> bool {
        rewalk_steps += 1;
        if rewalk_steps % REWALK_STOP_INTERVAL == 0 && (walk.stop)() {
            stopped.insert("budget");
            return true;
        }
        false
    };
    'levels: for depth in 0..=MAX_DEPTH {
        for (caller, frontier) in frontiers.iter_mut().enumerate() {
            let mut next = Vec::new();
            for address in std::mem::take(frontier) {
                if rewalk_spent(&mut stopped) {
                    break 'levels;
                }
                if !load(address, &mut nodes, &mut skipped, &mut stopped) {
                    break 'levels;
                }
                let Some(node) = nodes.get(&address) else {
                    continue;
                };
                for edge in &node.edges {
                    if rewalk_spent(&mut stopped) {
                        break 'levels;
                    }
                    if reached[caller].contains_key(&edge.to) {
                        continue;
                    }
                    if depth == MAX_DEPTH {
                        stopped.insert("depth");
                        break;
                    }
                    reached[caller].insert(edge.to, (depth + 1, Some((address, *edge))));
                    next.push(edge.to);
                }
            }
            *frontier = next;
        }
        if frontiers.iter().all(Vec::is_empty) {
            break;
        }
    }

    // The caller that reaches a function over the fewest edges, and that
    // edge count.
    let nearest = |address: u64| {
        reached
            .iter()
            .enumerate()
            .filter_map(|(caller, reached)| Some((caller, reached.get(&address)?.0)))
            .min_by_key(|(caller, depth)| (*depth, callers[*caller]))
    };
    // The first function on that shortest path: the caller's own callee
    // through which the function is reached, or the caller itself.
    let branch = |address: u64| {
        let (from, _) = nearest(address)?;
        let mut at = address;
        while let Some((_, Some((parent, _)))) = reached[from].get(&at) {
            if reached[from].get(parent)?.1.is_none() {
                break;
            }
            at = *parent;
        }
        Some(at)
    };
    // How many distinct switch values the functions of one branch store to
    // one field (displacement and width through a pointer register).
    let mut fields: BTreeMap<(u64, i64, u8), BTreeSet<i64>> = BTreeMap::new();
    for (address, node) in &nodes {
        if node.stores.is_empty() {
            continue;
        }
        let Some(branch) = branch(*address) else {
            continue;
        };
        for store in &node.stores {
            if let Some((displacement, width)) = store.field() {
                fields
                    .entry((branch, displacement, width))
                    .or_default()
                    .insert(store.value);
            }
        }
    }
    struct Hit<'a> {
        address: u64,
        stores: Vec<&'a Store>,
        reached_from: usize,
        depth: usize,
        from: usize,
        other_cases: usize,
    }
    let mut total_stores = 0_usize;
    let mut hits: Vec<Hit<'_>> = Vec::new();
    for (address, node) in &nodes {
        let stores: Vec<&Store> = node
            .stores
            .iter()
            .filter(|store| selector.values.contains(&store.value))
            .collect();
        if stores.is_empty() {
            continue;
        }
        let (Some((from, depth)), Some(branch)) = (nearest(*address), branch(*address)) else {
            continue;
        };
        total_stores += stores.len();
        let other_cases = stores
            .iter()
            .filter_map(|store| {
                let (displacement, width) = store.field()?;
                let values = fields.get(&(branch, displacement, width))?;
                Some(values.len() - usize::from(values.contains(&store.value)))
            })
            .max()
            .unwrap_or(0);
        hits.push(Hit {
            address: *address,
            stores,
            reached_from: reached
                .iter()
                .filter(|reached| reached.contains_key(address))
                .count(),
            depth,
            from,
            other_cases,
        });
    }
    hits.sort_by(|left, right| {
        right
            .reached_from
            .cmp(&left.reached_from)
            .then_with(|| {
                (right.other_cases >= CODE_FIELD_VALUES)
                    .cmp(&(left.other_cases >= CODE_FIELD_VALUES))
            })
            .then_with(|| left.depth.cmp(&right.depth))
            .then_with(|| left.address.cmp(&right.address))
    });
    let functions_found = hits.len();
    if functions_found > MAX_STORE_FUNCTIONS {
        stopped.insert("rows");
    }
    let rows: Vec<Value> = hits
        .iter()
        .take(MAX_STORE_FUNCTIONS)
        .map(|hit| {
            let mut row = match index.at_entry(hit.address) {
                Some(function) => (walk.brief)(&function),
                None => json!({ "address": hex(hit.address) }),
            };
            row["stores"] = json!(
                hit.stores
                    .iter()
                    .take(MAX_STORES_PER_FUNCTION)
                    .map(|store| store.json())
                    .collect::<Vec<_>>()
            );
            if hit.stores.len() > MAX_STORES_PER_FUNCTION {
                row["stores_total"] = json!(hit.stores.len());
            }
            row["other_switch_values_at_field"] = json!(hit.other_cases);
            let mut path = Vec::new();
            let mut at = hit.address;
            while let Some((_, Some((from, edge)))) = reached[hit.from].get(&at) {
                path.push(json!({
                    "from": hex(*from),
                    "site": hex(edge.site),
                    "to": hex(edge.to),
                    "via": edge.via,
                }));
                at = *from;
            }
            path.reverse();
            row["linkage"] = json!({
                "inferred": true,
                "depth": hit.depth,
                "reached_from": hit.reached_from,
                "from_caller": hex(callers[hit.from]),
                "path": path,
            });
            row
        })
        .collect();
    let partial = !stopped.is_empty() || !skipped.is_empty();
    let mut answer = json!({
        "status": if partial { "partial" } else { "complete" },
        "values": selector.values.iter().map(|value| signed_hex(*value)).collect::<Vec<_>>(),
        "rows": rows,
        "total_found": total_stores,
        "functions_found": functions_found,
        "functions_visited": nodes.len(),
        "functions_scanned": functions_scanned,
        "callers_walked": callers.len(),
        "index_complete": walk.index_complete,
        "limits": {
            "depth": MAX_DEPTH,
            "functions": MAX_FUNCTIONS,
            "function_bytes": MAX_FUNCTION_BYTES,
            "rows_per_function": MAX_ROWS_PER_FUNCTION,
            "store_functions": MAX_STORE_FUNCTIONS,
            "stores_per_function": MAX_STORES_PER_FUNCTION,
            "selector_values": MAX_VALUES,
        },
        "note": "Each store is an observed instruction: `mov [memory], immediate` with a \
                 selector value, decoded linearly over the function's indexed extent (data \
                 inside an extent may decode as instructions). That a store supplies the \
                 selector reaching the string is inferred, and so is the path: a store of the \
                 same constant may be unrelated, and no data flow is followed. \
                 other_switch_values_at_field counts the distinct other values of this switch \
                 stored at the same displacement and width through a pointer register by \
                 functions reached through the same callee of the caller. Rows are ranked by \
                 reached_from, then rows whose count is at least 2 first, then depth, then \
                 address. Only decoded \
                 direct calls, jumps and conditional branches to function entries are \
                 followed; indirect calls are not. A selector value passed in a register, \
                 returned, or computed is not found.",
    });
    if partial {
        let mut reasons: Vec<&str> = stopped.into_iter().collect();
        if !skipped.is_empty() {
            reasons.push("skipped_functions");
        }
        answer["partial_reasons"] = json!(reasons);
    }
    if !skipped.is_empty() {
        answer["skipped_total"] = json!(skipped.len());
        answer["skipped"] = json!(
            skipped
                .iter()
                .take(MAX_SKIPPED_LISTED)
                .map(|(address, (reason, bytes))| json!({
                    "address": hex(*address),
                    "reason": reason,
                    "bytes": bytes,
                }))
                .collect::<Vec<_>>()
        );
    }
    answer
}
