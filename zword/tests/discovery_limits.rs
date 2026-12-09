//! Metadata ceilings that used to cut discovery short of a large binary.
//!
//! The images are generated here, so every expected count follows from
//! their construction.

mod common;

use anyhow::Result;
use common::{Scratch, corpus};
use zword::{
    discovery::{self, CandidateEvidence, DiscoveryLimits},
    image::Image,
};

const BASE: u64 = 0x40_0000;
const CODE_OFFSET: usize = 0x1000;
const FUNCTION_BYTES: usize = 16;

/// A sectionless x86-64 ELF whose only function evidence is a
/// `.eh_frame_hdr` binary search table (`PT_GNU_EH_FRAME`) with one row per
/// function. Each function is a RET and 15 bytes of INT3 padding, and no
/// function calls another, so nothing but the table finds them.
///
/// The table uses the encodings every linker emits: version 1, a pcrel
/// sdata4 frame pointer, a udata4 row count, and datarel sdata4 rows of
/// `(initial location, FDE address)`, both relative to the table's address.
fn unwind_indexed_elf(functions: usize) -> Vec<u8> {
    let code_bytes = functions * FUNCTION_BYTES;
    let header_offset = CODE_OFFSET + code_bytes;
    let table_bytes = 12 + functions * 8;
    // 16 bytes after the table stand in for `.eh_frame`.
    let mut bytes = vec![0_u8; header_offset + table_bytes + 16];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    corpus::le16(&mut bytes, 16, 2); // ET_EXEC
    corpus::le16(&mut bytes, 18, 62); // EM_X86_64
    corpus::le32(&mut bytes, 20, 1);
    corpus::le64(&mut bytes, 24, BASE + CODE_OFFSET as u64); // e_entry
    corpus::le64(&mut bytes, 32, 64); // e_phoff
    corpus::le16(&mut bytes, 52, 64); // e_ehsize
    corpus::le16(&mut bytes, 54, 56); // e_phentsize
    corpus::le16(&mut bytes, 56, 3); // e_phnum
    let mut program = |index: usize, kind: u32, flags: u32, offset: usize, size: usize| {
        let at = 64 + index * 56;
        corpus::le32(&mut bytes, at, kind);
        corpus::le32(&mut bytes, at + 4, flags);
        corpus::le64(&mut bytes, at + 8, offset as u64);
        corpus::le64(&mut bytes, at + 16, BASE + offset as u64);
        corpus::le64(&mut bytes, at + 24, BASE + offset as u64);
        corpus::le64(&mut bytes, at + 32, size as u64);
        corpus::le64(&mut bytes, at + 40, size as u64);
        corpus::le64(&mut bytes, at + 48, 0x1000);
    };
    program(0, 1, 5, CODE_OFFSET, code_bytes); // PT_LOAD, R+X
    program(1, 1, 4, header_offset, table_bytes + 16); // PT_LOAD, R
    program(2, 0x6474_e550, 4, header_offset, table_bytes); // PT_GNU_EH_FRAME

    for function in 0..functions {
        let at = CODE_OFFSET + function * FUNCTION_BYTES;
        bytes[at] = 0xc3;
        bytes[at + 1..at + FUNCTION_BYTES].fill(0xcc);
    }
    bytes[header_offset..header_offset + 4].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
    // The frame pointer is relative to its own field at header + 4.
    corpus::le32(&mut bytes, header_offset + 4, (table_bytes - 4) as u32);
    corpus::le32(&mut bytes, header_offset + 8, functions as u32);
    for function in 0..functions {
        let row = header_offset + 12 + function * 8;
        let location = CODE_OFFSET + function * FUNCTION_BYTES;
        corpus::le32(
            &mut bytes,
            row,
            (location as i64 - header_offset as i64) as i32 as u32,
        );
        corpus::le32(&mut bytes, row + 4, table_bytes as u32);
    }
    bytes
}

/// The unwind index of an ELF with more than 20,000 functions used to be
/// skipped whole ("invalid or excessive ELF unwind index row count"), which
/// left a large stripped binary with no table evidence at all.
#[test]
fn an_unwind_index_with_more_than_twenty_thousand_rows_is_read() -> Result<()> {
    const FUNCTIONS: usize = 25_000;
    let scratch = Scratch::new("unwind-rows");
    let path = scratch.file("indexed.elf", &unwind_indexed_elf(FUNCTIONS));
    let image = Image::open(&path)?;
    let found = discovery::discover(&image, DiscoveryLimits::default());
    assert!(
        !found
            .warnings
            .iter()
            .any(|warning| warning.contains("unwind index")),
        "{:?}",
        found.warnings
    );
    assert!(
        found.limits_reached.is_empty(),
        "{:?}",
        found.limits_reached
    );
    assert_eq!(found.candidates.len(), FUNCTIONS);
    for (index, candidate) in found.candidates.iter().enumerate() {
        assert_eq!(
            candidate.address,
            BASE + (CODE_OFFSET + index * FUNCTION_BYTES) as u64
        );
        assert!(
            candidate
                .evidence
                .iter()
                .any(|evidence| matches!(evidence, CandidateEvidence::UnwindTable)),
            "candidate {index}: {:?}",
            candidate.evidence
        );
    }
    // One RET per function was decoded; its padding was not.
    assert_eq!(found.decoded_instructions, FUNCTIONS);
    assert_eq!(found.decoded_bytes, FUNCTIONS);

    // A row count the table's own program header does not cover is not
    // trusted: the index is skipped with a warning, no row becomes a
    // candidate, and the discovery is not reported as complete.
    let mut lying = unwind_indexed_elf(64);
    let header = CODE_OFFSET + 64 * FUNCTION_BYTES;
    corpus::le32(&mut lying, header + 8, 3_000_000);
    let image = Image::open(&scratch.file("lying.elf", &lying))?;
    let found = discovery::discover(&image, DiscoveryLimits::default());
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("ELF unwind index skipped")),
        "{:?}",
        found.warnings
    );
    assert!(
        !found
            .candidates
            .iter()
            .flat_map(|candidate| &candidate.evidence)
            .any(|evidence| matches!(evidence, CandidateEvidence::UnwindTable))
    );
    assert_ne!(found.status, discovery::DiscoveryStatus::Complete);
    Ok(())
}

/// A PE whose COFF symbol table is larger than one metadata read (8 MiB).
/// Go and MinGW toolchains write such tables into large executables. The
/// image must open with the table left unread and say so, and its sections
/// must be the ones the same image has without the table.
///
/// The COFF file header follows the `PE\0\0` signature: PointerToSymbolTable
/// is at +12 and NumberOfSymbols at +16 from the signature, each row is 18
/// bytes, and the string table (a 4-byte length first) follows the rows.
#[test]
fn a_pe_with_an_oversized_coff_symbol_table_opens_without_it() -> Result<()> {
    let scratch = Scratch::new("pe-symbols");
    let layout = corpus::pe(true, 0x8664, &corpus::X86_64_CODE);
    let reference = Image::open(&scratch.file("small.exe", &layout.bytes))?;
    assert!(
        !reference
            .dyld_warnings()
            .iter()
            .any(|warning| warning.contains("metadata read budget"))
    );

    let mut bytes = layout.bytes.clone();
    let rows = (9 << 20) / 18 + 1;
    let pointer = bytes.len();
    corpus::le32(&mut bytes, corpus::PE_HEADER + 12, pointer as u32);
    corpus::le32(&mut bytes, corpus::PE_HEADER + 16, rows as u32);
    bytes.resize(pointer + rows * 18, 0);
    bytes.extend(4_u32.to_le_bytes());
    let image = Image::open(&scratch.file("large-symbols.exe", &bytes))?;
    let warning = image
        .dyld_warnings()
        .iter()
        .find(|warning| warning.contains("metadata read budget"))
        .expect("the unread symbol table is reported");
    assert!(warning.contains("symbol names"), "{warning}");
    assert!(warning.contains("limit of the reader"), "{warning}");
    assert_eq!(image.info.format, "pe");
    assert_eq!(image.info.entry, reference.info.entry);
    let sections = |image: &Image| {
        image
            .info
            .segments
            .iter()
            .map(|segment| {
                (
                    segment.address,
                    segment.file_offset,
                    segment.file_size,
                    segment.executable,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(sections(&image), sections(&reference));

    // The code is still discovered, and the unread table keeps the result
    // from being reported as complete.
    let limits = DiscoveryLimits {
        max_candidates: 64,
        max_instructions: 2_000,
        max_scan_bytes: 0,
    };
    let found = discovery::discover(&image, limits);
    let expected = discovery::discover(&reference, limits);
    assert!(!found.candidates.is_empty());
    assert_eq!(
        found
            .candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect::<Vec<_>>(),
        expected
            .candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect::<Vec<_>>()
    );
    assert_ne!(found.status, discovery::DiscoveryStatus::Complete);
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("metadata read budget")),
        "{:?}",
        found.warnings
    );
    Ok(())
}
