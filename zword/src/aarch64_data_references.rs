//! Static data uses from A64 instruction encodings. ADRP is setup for an
//! adjacent use, and does not itself establish a reference to an object.

use crate::{
    aarch64::INSTRUCTION_BYTES,
    analysis::{Block, InstructionRecord},
    ir::decode_hex_into,
};

use super::{DataUse, ReferenceKind};

const REGISTER_MASK: u32 = 31;
const PAGE_MASK: u64 = 0xfff;

pub(super) fn find(block: &Block, index: usize) -> Option<DataUse> {
    let record = block.instructions.get(index)?;
    let instruction = instruction_bytes(record)?;
    let word = u32::from_le_bytes(instruction);
    let mut bytes = [0; 15];
    bytes[..INSTRUCTION_BYTES].copy_from_slice(&instruction);
    let setup = index
        .checked_sub(1)
        .and_then(|previous| block.instructions.get(previous))
        .filter(|previous| {
            previous.address.checked_add(INSTRUCTION_BYTES as u64) == Some(record.address)
                && previous.successors.as_slice() == [record.address]
        })
        .and_then(instruction_bytes);
    let (target, kind, used_setup) = classify(record.address, word, setup.map(u32::from_le_bytes))?;
    Some(DataUse {
        target,
        kind,
        bytes,
        setup: setup.filter(|_| used_setup),
    })
}

/// The static data use of one fallthrough A64 instruction word at `address`.
/// `previous` is the word of the fallthrough instruction that immediately
/// precedes it, when there is one. Returns the target, the kind, and whether
/// the target was formed from an ADRP in `previous`.
pub(super) fn classify(
    address: u64,
    word: u32,
    previous: Option<u32>,
) -> Option<(u64, ReferenceKind, bool)> {
    if word & 0x9f00_0000 == 0x1000_0000 && word & REGISTER_MASK != REGISTER_MASK {
        return Some((
            address.checked_add_signed(adr_offset(word))?,
            ReferenceKind::DataAddress,
            false,
        ));
    }

    // The literal class includes scalar LDR/LDRSW and SIMD LDR S/D/Q.
    // Opcode 3 is scalar prefetch or an unallocated SIMD encoding.
    if word & 0x3b00_0000 == 0x1800_0000 && word >> 30 != 3 {
        let offset = signed_field((word >> 5) & 0x7ffff, 19) << 2;
        return Some((
            address.checked_add_signed(offset)?,
            ReferenceKind::DataRead,
            false,
        ));
    }

    let base = (word >> 5) & REGISTER_MASK;
    if base == REGISTER_MASK {
        return None;
    }
    let immediate = u64::from((word >> 10) & 0xfff);
    let (kind, offset) =
        if word & 0xffc0_0000 == 0x9100_0000 && word & REGISTER_MASK != REGISTER_MASK {
            (ReferenceKind::DataAddress, immediate)
        } else {
            // Plain unsigned-offset integer STR/LDR, including byte and halfword.
            // The mask excludes SIMD, sign-extending loads, and other addressing modes.
            let kind = match word & 0x3fc0_0000 {
                0x3900_0000 => ReferenceKind::DataWrite,
                0x3940_0000 => ReferenceKind::DataRead,
                _ => return None,
            };
            let offset = immediate << (word >> 30);
            if offset > PAGE_MASK {
                return None;
            }
            (kind, offset)
        };

    let adrp = previous?;
    if adrp & 0x9f00_0000 != 0x9000_0000 || adrp & REGISTER_MASK != base {
        return None;
    }
    let previous_address = address.checked_sub(INSTRUCTION_BYTES as u64)?;
    let page = (previous_address & !PAGE_MASK).checked_add_signed(adr_offset(adrp) << 12)?;
    Some((page.checked_add(offset)?, kind, true))
}

fn instruction_bytes(record: &InstructionRecord) -> Option<[u8; INSTRUCTION_BYTES]> {
    if record.size as usize != INSTRUCTION_BYTES
        || !record.address.is_multiple_of(INSTRUCTION_BYTES as u64)
        || record.flow != "next"
    {
        return None;
    }
    let mut bytes = [0; INSTRUCTION_BYTES];
    (decode_hex_into(&record.bytes, &mut bytes) == Some(INSTRUCTION_BYTES)).then_some(bytes)
}

fn adr_offset(word: u32) -> i64 {
    let immediate = (((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3);
    signed_field(immediate, 21)
}

fn signed_field(value: u32, bits: u32) -> i64 {
    let shift = u32::BITS - bits;
    i64::from(((value << shift) as i32) >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(start: u64, words: &[u32]) -> Block {
        let instructions = words
            .iter()
            .enumerate()
            .map(|(index, word)| {
                let address = start + (index * INSTRUCTION_BYTES) as u64;
                let bytes = word.to_le_bytes();
                let decoded = crate::aarch64::decode(&bytes).unwrap();
                assert_eq!(
                    crate::aarch64::flow(&decoded),
                    Some(iced_x86::FlowControl::Next)
                );
                InstructionRecord {
                    address,
                    size: INSTRUCTION_BYTES as u32,
                    bytes: format!("{:08x}", word.swap_bytes()),
                    text: decoded.to_string(),
                    flow: "next".into(),
                    successors: address
                        .checked_add(INSTRUCTION_BYTES as u64)
                        .into_iter()
                        .collect(),
                    jump_table: None,
                    go_call: None,
                    thumb_it: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                }
            })
            .collect();
        Block {
            start,
            instructions,
            successors: vec![],
        }
    }

    #[test]
    fn finds_adr_and_literal_loads_with_signed_offsets() {
        for (word, target, kind) in [
            (0x1000_0087, 0x2010, ReferenceKind::DataAddress), // ADR x7, +16
            (0x10ff_ffe7, 0x1ffc, ReferenceKind::DataAddress), // ADR x7, -4
            (0x5800_0087, 0x2010, ReferenceKind::DataRead),    // LDR x7, +16
            (0x98ff_ffe7, 0x1ffc, ReferenceKind::DataRead),    // LDRSW x7, -4
            (0x9c00_0087, 0x2010, ReferenceKind::DataRead),    // LDR q7, +16
        ] {
            let hit = find(&block(0x2000, &[word]), 0).unwrap();
            assert_eq!((hit.target, hit.kind, hit.setup), (target, kind, None));
            assert_eq!(&hit.bytes[..4], &word.to_le_bytes());
        }
    }

    #[test]
    fn uses_adrp_pc_page_at_a_boundary_and_scales_memory_offsets() {
        let adrp = 0xf0ff_ffe7u32; // ADRP x7, -1 page
        for (word, target, kind) in [
            (0x9100_60e9, 0x2018, ReferenceKind::DataAddress), // ADD x9, x7, #24
            (0xf940_0ce9, 0x2018, ReferenceKind::DataRead),    // LDR x9, [x7, #24]
            (0x7900_0ce9, 0x2006, ReferenceKind::DataWrite),   // STRH w9, [x7, #6]
        ] {
            let block = block(0x3ffc, &[adrp, word]);
            assert!(find(&block, 0).is_none());
            let hit = find(&block, 1).unwrap();
            assert_eq!((hit.target, hit.kind), (target, kind));
            assert_eq!(hit.setup, Some(adrp.to_le_bytes()));
        }
    }

    #[test]
    fn excludes_unmodeled_uses_and_unproven_setup() {
        for word in [
            0x9140_60e9, // ADD with a shifted immediate
            0x9100_60c9, // ADD with an unrelated base register
            0x9100_60ff, // ADD to SP
            0xf948_00e9, // LDR with an offset of 4096 bytes
            0xf840_80e9, // LDUR
            0xfd40_0ce9, // SIMD LDR
            0xf980_0ce9, // PRFM
            0xd800_0087, // Literal PRFM
        ] {
            assert!(find(&block(0x2000, &[0x9000_0007, word]), 1).is_none());
        }

        assert!(find(&block(0x2000, &[0x9100_60e9]), 0).is_none());
        let mut pair = block(0x2000, &[0x9000_0007, 0x9100_60e9]);
        pair.instructions[0].successors.clear();
        assert!(find(&pair, 1).is_none());
        pair.instructions[0].successors.push(0x2008);
        pair.instructions[1].address = 0x2008;
        assert!(find(&pair, 1).is_none());
    }

    #[test]
    fn rejects_discarded_addresses_and_address_wraparound() {
        assert!(find(&block(0x2000, &[0x1000_009f]), 0).is_none());
        assert!(find(&block(0, &[0x10ff_ffe7]), 0).is_none());
        assert!(find(&block(u64::MAX - 3, &[0x5800_0087]), 0).is_none());
        assert!(find(&block(0, &[0xf0ff_ffe7, 0x9100_60e9]), 1).is_none());
    }
}
