//! Bounded AArch64 Go recovery epilogues named by runtime function metadata.

use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};
use iced_x86::FlowControl;
use yaxpeax_arm::armv8::a64::{Instruction, Opcode, Operand};

use super::{
    Block, DecodedInstruction, FunctionGraph, GoFunctionRow, GoImageFunctions, GoPclnLayout, Image,
    InstructionDecoder, InstructionRecord, InstructionSet, aarch64, hex,
};
use crate::go_pclntab::GoFunction;

pub(crate) const MAX_INSTRUCTIONS: usize = 16;

const WORD_BYTES: usize = aarch64::INSTRUCTION_BYTES;
const RET_X30: u32 = 0xd65f_03c0;
const LDUR_X29_FROM_FRAME: u32 = 0xf85f_83fd;
const LDP_FRAME_AND_LINK: u32 = 0xa97f_fbfd;
const ADD_SP_FROM_X27: u32 = 0x8b3b_63ff;

pub(super) struct Recovery {
    pub block: Block,
    pub entry_file_offset: u64,
    pub epilogue_bytes: Vec<u8>,
    pub callee: GoFunctionRow,
}

pub(super) fn recover(
    image: &Image,
    graph: &FunctionGraph,
    index: &GoImageFunctions,
    owner: &GoFunction,
    deferreturn_offset: u32,
) -> Result<Option<Recovery>> {
    if deferreturn_offset == 0 {
        return Ok(None);
    }
    ensure!(
        index.table.layout == GoPclnLayout::Go120
            && matches!(image.info.format.as_str(), "elf" | "macho")
            && image.info.architecture == "aarch64"
            && graph.entry == owner.address
            && owner.flag == 0,
        "recovery metadata is outside the supported compiled AArch64 Go layout"
    );
    let start = owner
        .address
        .checked_add(u64::from(deferreturn_offset))
        .filter(|&start| start.is_multiple_of(WORD_BYTES as u64) && start < owner.end)
        .context("deferreturn offset is outside the aligned function extent")?;
    let ordinary = || graph.blocks.iter().flat_map(|block| &block.instructions);
    let excluded = index
        .recovery_non_code
        .as_ref()
        .map_err(|reason| anyhow::anyhow!("{reason}"))?;
    let call_last = start
        .checked_add((WORD_BYTES - 1) as u64)
        .context("deferreturn call wraps")?;
    ensure!(
        call_last < owner.end && !crosses_data(excluded, start, call_last),
        "deferreturn call crosses its owner or declared Mach-O data"
    );
    let lookup = |address: u64| {
        let entries = &index.table.entries;
        let position = entries
            .binary_search_by_key(&address, |entry| entry.address)
            .ok()?;
        let callee = &entries[position];
        let executable_end = address.checked_add((WORD_BYTES - 1) as u64)?;
        if callee.name.as_deref() != Some("runtime.deferreturn")
            || callee.flag != 0
            || (owner.address..owner.end).contains(&address)
            || !image.is_executable_address(address)
            || !image.is_executable_address(executable_end)
            || crosses_data(excluded, address, executable_end)
        {
            return None;
        }
        let file_offset = |offset| index.table_file_offset.checked_add(offset);
        Some(GoFunctionRow {
            address,
            table_entry_file_offset: file_offset(callee.table_offset)?,
            function_id: callee.func_id,
            function_id_file_offset: file_offset(callee.func_id_offset)?,
            function_flags: callee.flag,
            function_flags_file_offset: file_offset(callee.flag_offset)?,
            name: callee.name.clone(),
        })
    };
    if ordinary().any(|record| record.address == start) {
        // Already-reachable code needs no detached copy, but a malformed
        // field must still be distinguished from an ordinary recovery call.
        let original = image.read_code_evidence(start, WORD_BYTES)?;
        let (_, target) = deferreturn_call(start, &original.bytes)?;
        lookup(target).context("ordinary recovery site has the wrong deferreturn target")?;
        return Ok(None);
    }
    let remaining = graph
        .limits
        .max_instructions
        .saturating_sub(graph.instruction_count);
    let owner_words = (owner.end - start) / WORD_BYTES as u64;
    let words = remaining
        .min(MAX_INSTRUCTIONS)
        .min(usize::try_from(owner_words).unwrap_or(usize::MAX));
    ensure!(
        graph.block_count() < graph.limits.max_blocks && words >= 4,
        "insufficient traversal or owner bounds for a recovery epilogue"
    );
    let original = image.read_code_evidence(start, words * WORD_BYTES)?;
    ensure!(
        original.source_index == 0,
        "recovery bytes lack original file provenance"
    );
    let (block, callee) = decode_epilogue(start, &original.bytes, lookup)?;
    let size = block.instructions.len() * WORD_BYTES;
    let end = start + size as u64;
    ensure!(
        !crosses_data(excluded, start, end - 1),
        "recovery epilogue crosses declared Mach-O data"
    );
    let enters = |target: &u64| (start..end).contains(target);
    ensure!(
        ordinary().all(|record| {
            record
                .address
                .checked_add(u64::from(record.size))
                .is_some_and(|record_end| record_end <= start || record.address >= end)
                && !record.successors.iter().any(enters)
        }) && !graph
            .blocks
            .iter()
            .flat_map(|block| &block.successors)
            .chain(&graph.call_targets)
            .any(enters),
        "recovery epilogue overlaps ordinary control flow"
    );
    let mut epilogue_bytes = original.bytes;
    epilogue_bytes.truncate(size);
    Ok(Some(Recovery {
        block,
        entry_file_offset: original.file_offset,
        epilogue_bytes,
        callee,
    }))
}

fn crosses_data(excluded: &[Range<u64>], start: u64, last: u64) -> bool {
    excluded
        .get(excluded.partition_point(|data| data.end <= start))
        .is_some_and(|data| data.start <= last)
}

fn decode_epilogue<T>(
    start: u64,
    bytes: &[u8],
    lookup_deferreturn: impl FnOnce(u64) -> Option<T>,
) -> Result<(Block, T)> {
    let mut words = bytes.chunks_exact(WORD_BYTES).take(MAX_INSTRUCTIONS);
    let first = words.next().context("deferreturn call is truncated")?;
    let (call, target) = deferreturn_call(start, first)?;
    let callee = lookup_deferreturn(target)
        .context("deferreturn call does not target the compiled runtime.deferreturn table entry")?;
    let mut instructions = vec![call];
    for (ordinal, raw) in words.enumerate() {
        let address = start + ((ordinal + 1) * WORD_BYTES) as u64;
        let decoded = decode_word(address, raw)?;
        if decoded.0 == RET_X30 && decoded.1.opcode == Opcode::RET {
            ensure!(
                restores_frame(&instructions[1..]),
                "recovery epilogue does not restore the compiled frame before RET"
            );
            instructions.push(decoded);
            return Ok((build_block(start, instructions), callee));
        }
        ensure!(
            aarch64::flow(&decoded.1) == Some(FlowControl::Next),
            "unexpected control transfer in recovery epilogue at 0x{address:x}"
        );
        instructions.push(decoded);
    }
    bail!("recovery epilogue has no bounded RET")
}

fn deferreturn_call(start: u64, raw: &[u8]) -> Result<((u32, Instruction), u64)> {
    let call = decode_word(start, raw)?;
    let [Operand::PCOffset(displacement), ..] = call.1.operands else {
        bail!("deferreturn offset does not name a direct BL");
    };
    ensure!(
        call.1.opcode == Opcode::BL,
        "deferreturn offset does not name a direct BL"
    );
    let target = start
        .checked_add_signed(displacement)
        .context("deferreturn target wraps")?;
    Ok((call, target))
}

fn decode_word(address: u64, raw: &[u8]) -> Result<(u32, Instruction)> {
    let mut decoder = InstructionDecoder::new(InstructionSet::Aarch64, raw, address);
    let DecodedInstruction::Aarch64(Ok(instruction), WORD_BYTES) = decoder.decode() else {
        bail!("unsupported instruction in recovery epilogue at 0x{address:x}");
    };
    Ok((u32::from_le_bytes(raw.try_into()?), instruction))
}

fn build_block(start: u64, instructions: Vec<(u32, Instruction)>) -> Block {
    let count = instructions.len();
    let instructions = instructions
        .into_iter()
        .enumerate()
        .map(|(ordinal, (word, instruction))| {
            let address = start + (ordinal * WORD_BYTES) as u64;
            let last = ordinal + 1 == count;
            InstructionRecord {
                address,
                size: WORD_BYTES as u32,
                bytes: hex(&word.to_le_bytes()),
                text: instruction.to_string(),
                flow: if last {
                    "return"
                } else if ordinal == 0 {
                    "call"
                } else {
                    "next"
                }
                .to_owned(),
                successors: if last {
                    Vec::new()
                } else {
                    vec![address + WORD_BYTES as u64]
                },
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            }
        })
        .collect();
    Block {
        start,
        instructions,
        successors: Vec::new(),
    }
}

fn restores_frame(body: &[(u32, Instruction)]) -> bool {
    let reloads = match body {
        // LDUR x29, [sp, #-8]; LDR x30, [sp], #positive-frame-size.
        [prefix @ .., (LDUR_X29_FROM_FRAME, _), (pop_link, _)]
            if *pop_link & 0xffe0_0fff == 0xf840_07fe
                && aligned_frame(u64::from((*pop_link >> 12) & 0x1ff))
                && *pop_link & (1 << 20) == 0 =>
        {
            prefix
        }
        // LDP x29, x30, [sp, #-8]; ADD sp, sp, #positive-frame-size.
        [prefix @ .., (LDP_FRAME_AND_LINK, _), (adjust, _)]
            if *adjust & 0xff80_03ff == 0x9100_03ff
                && aligned_frame(
                    u64::from((*adjust >> 10) & 0xfff) << (12 * ((*adjust >> 22) & 1)),
                ) =>
        {
            prefix
        }
        // Large frames load the same amount through the compiler's x27 scratch register.
        [
            prefix @ ..,
            (LDP_FRAME_AND_LINK, _),
            (size, _),
            (ADD_SP_FROM_X27, _),
        ] if *size & 0xff80_001f == 0xd280_001b
            && aligned_frame(u64::from((*size >> 5) & 0xffff) << (16 * ((*size >> 21) & 3))) =>
        {
            prefix
        }
        _ => return false,
    };
    let mut scratch_address = false;
    reloads.iter().all(|(word, instruction)| {
        // ADD x27, sp, #offset supplies a base for large spill displacements.
        if *word & 0xff80_03ff == 0x9100_03fb {
            scratch_address = true;
            return true;
        }
        let from_frame = |operand| {
            matches!(operand, Operand::RegPreIndex(31, _, false))
                || (scratch_address && matches!(operand, Operand::RegPreIndex(27, _, false)))
        };
        let result_register = |operand| {
            matches!(
                operand,
                Operand::Register(_, 0..=15) | Operand::SIMDRegister(_, 0..=15)
            )
        };
        match instruction.opcode {
            Opcode::LDP => {
                let [first, second, memory, _] = instruction.operands;
                result_register(first) && result_register(second) && from_frame(memory)
            }
            Opcode::LDR
            | Opcode::LDRB
            | Opcode::LDRH
            | Opcode::LDRSB
            | Opcode::LDRSH
            | Opcode::LDRSW
            | Opcode::LDUR
            | Opcode::LDURB
            | Opcode::LDURH
            | Opcode::LDURSB
            | Opcode::LDURSH
            | Opcode::LDURSW => {
                let [destination, memory, ..] = instruction.operands;
                result_register(destination) && from_frame(memory)
            }
            _ => false,
        }
    })
}

fn aligned_frame(bytes: u64) -> bool {
    bytes != 0 && bytes.is_multiple_of(16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(words: &[u32], target: u64) -> Result<(Block, u64)> {
        let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        decode_epilogue(0x1000, &bytes, |actual| {
            (actual == target).then_some(actual)
        })
    }

    #[test]
    fn deferreturn_recovery_preserves_local_spill_and_return_bytes() {
        let words = [
            0x97ff_ffc0, // BL 0xf00
            0x910d_83fb, // ADD x27, sp, #0x360
            0xa940_0760, // LDP x0, x1, [x27]
            LDP_FRAME_AND_LINK,
            0x9117_43ff, // ADD sp, sp, #0x5d0
            RET_X30,
            0x1400_0000, // Bytes beyond RET are not a recovery instruction.
        ];
        let (block, callee) = decode(&words, 0xf00).unwrap();
        assert_eq!(callee, 0xf00);
        assert_eq!(block.start, 0x1000);
        assert_eq!(block.instructions.len(), 6);
        assert_eq!(block.instructions[0].bytes, "c0ffff97");
        assert_eq!(block.instructions[0].successors, [0x1004]);
        assert_eq!(block.instructions[5].flow, "return");
        assert!(block.instructions[5].successors.is_empty() && block.successors.is_empty());
    }

    #[test]
    fn unsupported_recovery_cannot_supply_an_epilogue() {
        let mut words = [0x9400_0040, LDUR_X29_FROM_FRAME, 0xf846_07fe, RET_X30];
        assert!(decode(&words, 0x1100).is_ok());
        assert!(decode(&words, 0x1104).is_err());
        assert!(decode(&words[..3], 0x1100).is_err());
        words[0] = 0x1400_0040; // B rather than BL.
        assert!(decode(&words, 0x1100).is_err());
        words[0] = 0x9400_0040;
        words[1] = 0x9400_0080; // Another call in the candidate body.
        assert!(decode(&words, 0x1100).is_err());
        assert!(decode(&[words[0], RET_X30], 0x1100).is_err());
        assert!(
            decode(
                &[
                    words[0],
                    0xa940_0760,
                    LDP_FRAME_AND_LINK,
                    0x9104_c3ff,
                    RET_X30
                ],
                0x1100
            )
            .is_err()
        );
    }

    #[test]
    fn large_frame_recovery_and_instruction_cap_are_explicit() {
        let tail = [LDP_FRAME_AND_LINK, 0xd282_1a1b, ADD_SP_FROM_X27, RET_X30];
        let mut words = vec![0x9400_0040];
        words.extend(std::iter::repeat_n(0xf940_03e0, MAX_INSTRUCTIONS - 5));
        words.extend(tail);
        assert_eq!(
            decode(&words, 0x1100).unwrap().0.instructions.len(),
            MAX_INSTRUCTIONS
        );
        words.insert(1, 0xf940_03e0);
        assert!(decode(&words, 0x1100).is_err());
    }
}
