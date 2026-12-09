//! Static data uses from RISC-V instruction pairs. An `auipc` (or `lui`)
//! sets a base register to an address's upper part; a later `addi`, load or
//! store in the same block adds the low 12 bits. The pair, not either
//! instruction alone, establishes the reference: this is the shape of the
//! `la`, `lla` and `%pcrel_hi`/`%pcrel_lo` sequences compilers emit, and of
//! `%hi`/`%lo` in the medlow code model.
//!
//! The setup is searched backwards over at most [`MAX_LOOKBACK`]
//! fallthrough instructions of the same block; any other write to the base
//! register in between, or an instruction that does not decode, stops the
//! search. Compressed uses are not considered (their base registers are
//! limited to `x8..x15` and compilers do not pair them with `auipc`).

use crate::{
    analysis::{Block, InstructionRecord},
    ir::decode_hex_into,
    riscv::{self, Instruction, Xlen},
};

use super::{DataUse, ReferenceKind};

const MAX_LOOKBACK: usize = 8;

pub(super) fn find(block: &Block, index: usize, xlen: Xlen) -> Option<DataUse> {
    let record = block.instructions.get(index)?;
    let (use_bytes, instruction) = decoded(record, xlen)?;
    if instruction.len != 4 {
        return None;
    }
    let kind = match instruction.mnemonic {
        "addi" if instruction.rd != riscv::ZERO => ReferenceKind::DataAddress,
        "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" | "flw" | "fld" => {
            ReferenceKind::DataRead
        }
        "sb" | "sh" | "sw" | "sd" | "fsw" | "fsd" => ReferenceKind::DataWrite,
        _ => return None,
    };
    let base = instruction.rs1;
    if base == riscv::ZERO {
        return None;
    }
    let mut cursor = index;
    let mut expected_next = record.address;
    for _ in 0..MAX_LOOKBACK {
        cursor = cursor.checked_sub(1)?;
        let previous = block.instructions.get(cursor)?;
        if previous.address.checked_add(u64::from(previous.size)) != Some(expected_next)
            || previous.successors.as_slice() != [expected_next]
            || previous.flow != "next"
        {
            return None;
        }
        expected_next = previous.address;
        let (setup_bytes, setup) = decoded(previous, xlen)?;
        if setup.rd != base {
            continue;
        }
        let upper = match setup.mnemonic {
            "auipc" => previous.address.wrapping_add_signed(setup.imm),
            "lui" => setup.imm as u64,
            _ => return None,
        };
        let target = mask(xlen, upper.wrapping_add_signed(instruction.imm));
        let mut bytes = [0; 15];
        bytes[..4].copy_from_slice(&use_bytes);
        // The index stores a setup only as the 4-byte word right before an
        // aligned 4-byte use; a setup further back is evidence of the target
        // but is not stored with the row.
        let adjacent = previous.size == 4
            && record.address.is_multiple_of(4)
            && previous.address.checked_add(4) == Some(record.address);
        let setup = adjacent.then(|| {
            let mut setup = [0; 4];
            setup.copy_from_slice(&setup_bytes[..4]);
            setup
        });
        return Some(DataUse {
            target,
            kind,
            bytes,
            setup,
        });
    }
    None
}

/// A call or jump whose JALR took its base from the AUIPC right before it
/// in the same block (`call`/`tail` that the linker did not relax). The
/// row holds the JALR bytes; the target is the pair's.
pub(super) fn paired_transfer(
    block: &Block,
    index: usize,
    xlen: Xlen,
    kind: super::ReferenceKind,
    graph: u32,
) -> Option<super::Row> {
    let record = block.instructions.get(index)?;
    let previous = block.instructions.get(index.checked_sub(1)?)?;
    if previous.address.checked_add(u64::from(previous.size)) != Some(record.address)
        || previous.successors.as_slice() != [record.address]
    {
        return None;
    }
    let (_, mut auipc) = decoded(previous, xlen)?;
    let (use_bytes, mut jalr) = decoded(record, xlen)?;
    let mut pairing = riscv::Pairing::default();
    pairing.observe(xlen, previous.address, &mut auipc);
    pairing.observe(xlen, record.address, &mut jalr);
    let target = jalr.target.filter(|_| jalr.paired_auipc.is_some())?;
    if kind != super::ReferenceKind::Call && !record.successors.contains(&target) {
        return None;
    }
    let mut bytes = [0; 15];
    bytes[..4].copy_from_slice(&use_bytes);
    Some(super::Row {
        target,
        source: record.address,
        graph,
        kind,
        size: 4,
        bytes,
        has_setup: false,
    })
}

fn mask(xlen: Xlen, address: u64) -> u64 {
    match xlen {
        Xlen::Rv32 => address & 0xffff_ffff,
        Xlen::Rv64 => address,
    }
}

fn decoded(record: &InstructionRecord, xlen: Xlen) -> Option<([u8; 4], Instruction)> {
    if !matches!(record.size, 2 | 4) || !record.address.is_multiple_of(2) {
        return None;
    }
    let mut bytes = [0; 4];
    let length = decode_hex_into(&record.bytes, &mut bytes)?;
    if length != record.size as usize {
        return None;
    }
    match riscv::decode(xlen, record.address, &bytes[..length]) {
        (Some(instruction), len) if len == length => Some((bytes, instruction)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(start: u64, words: &[u32]) -> Block {
        let mut address = start;
        let instructions = words
            .iter()
            .map(|word| {
                let bytes = word.to_le_bytes();
                let record = InstructionRecord {
                    address,
                    size: 4,
                    bytes: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
                    text: String::new(),
                    flow: "next".into(),
                    successors: vec![address + 4],
                    jump_table: None,
                    go_call: None,
                    thumb_it: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                };
                address += 4;
                record
            })
            .collect();
        Block {
            start,
            instructions,
            successors: vec![address],
        }
    }

    #[test]
    fn pairs_auipc_and_lui_setups_with_their_uses() {
        // auipc a0, 0x2 ; addi a0, a0, -0x10
        let pair = block(0x1000, &[0x0000_2517, 0xff05_0513]);
        let found = find(&pair, 1, Xlen::Rv64).unwrap();
        assert_eq!(found.target, 0x2ff0);
        assert_eq!(found.kind, ReferenceKind::DataAddress);
        assert!(find(&pair, 0, Xlen::Rv64).is_none());
        // auipc t2, 0x2 ; ld t3, 0x188(t2) through an unrelated instruction.
        let load = block(0x1970, &[0x0000_2397, 0x41c3_0333, 0x188_3be03]);
        let found = find(&load, 2, Xlen::Rv64).unwrap();
        assert_eq!(found.target, 0x1970 + 0x2000 + 0x188);
        assert_eq!(found.kind, ReferenceKind::DataRead);
        // lui a5, 0x12 ; sd a0, 0x10(a5)
        let store = block(0x1000, &[0x0001_27b7, 0x00a7_b823]);
        let found = find(&store, 1, Xlen::Rv64).unwrap();
        assert_eq!(found.target, 0x12010);
        assert_eq!(found.kind, ReferenceKind::DataWrite);
        // An intervening write of the base register breaks the pair.
        let broken = block(0x1000, &[0x0000_2517, 0x0010_0513, 0xff05_0513]);
        assert!(find(&broken, 2, Xlen::Rv64).is_none());
    }
}
