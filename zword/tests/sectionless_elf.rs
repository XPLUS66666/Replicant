use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use zword::{
    analysis::{self, AnalysisStatus, Limits},
    discovery::{self, CandidateConfidence, CandidateEvidence, DiscoveryLimits},
    image::Image,
    store,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn fixture_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "zword-sectionless-{}-{}.elf",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn sectionless_elf64(code: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELF64
    bytes[5] = 1; // little endian
    bytes[6] = 1; // ELF version
    bytes[7] = 9; // FreeBSD OS ABI, as used by the PS5 sample
    bytes[8] = 2;
    bytes[16..18].copy_from_slice(&0xfe18_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes()); // x86-64
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes()); // program header offset
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());

    let ph = 64;
    bytes[ph..ph + 4].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
    bytes[ph + 4..ph + 8].copy_from_slice(&5_u32.to_le_bytes()); // R|X
    bytes[ph + 8..ph + 16].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[ph + 16..ph + 24].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[0x100..].copy_from_slice(code);
    bytes
}

#[test]
fn maps_executable_bytes_without_section_headers() {
    let path = fixture_path();
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3];
    fs::write(&path, sectionless_elf64(&code)).unwrap();
    let result = (|| {
        let image = Image::open(&path).unwrap();
        assert!(image.is_executable_address(0x1000));
        assert!(!image.is_executable_address(0x1007));
        assert_eq!(image.read_code(0x1000, 64).unwrap(), code);
        assert!(image.read_code(0x1007, 1).is_err());
    })();
    fs::remove_file(path).unwrap();
    result
}

#[test]
fn analyzes_and_retrieves_sectionless_function() {
    let path = fixture_path();
    let store_path = fixture_path().with_extension("store");
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3];
    fs::write(&path, sectionless_elf64(&code)).unwrap();
    let snapshot = store::snapshot_input(&path, &store_path, 1024 * 1024).unwrap();
    let image = Image::open(&snapshot.path).unwrap();
    let graph = analysis::analyze_function(
        &image,
        0x1000,
        Limits {
            max_instructions: 32,
            max_blocks: 8,
        },
    )
    .unwrap();
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(graph.instruction_count, 4);
    assert_eq!(
        store::open_snapshot(&store_path, &snapshot.binary_id).unwrap(),
        snapshot.path
    );
    store::save_function(&store_path, &snapshot.binary_id, &graph).unwrap();
    let page = store::read_function_page(&store_path, &snapshot.binary_id, 0x1000, 0, 1).unwrap();
    assert_eq!(page.stage, "reachable_disassembly");
    assert_eq!(page.blocks.len(), 1);
    assert_eq!(page.blocks[0].instructions[0].bytes, "55");
    assert_eq!(page.blocks[0].instructions.last().unwrap().flow, "return");
    let (loaded, artifact_id) = store::load_function_graph(
        &store_path,
        &snapshot.binary_id,
        0x1000,
        Some(&page.artifact_id),
        32,
        8,
    )
    .unwrap();
    assert_eq!(artifact_id, page.artifact_id);
    assert_eq!(loaded.instruction_count, graph.instruction_count);
    assert_eq!(loaded.blocks[0].instructions[0].bytes, "55");
    fs::remove_file(path).unwrap();
    fs::remove_dir_all(store_path).unwrap();
}

#[test]
fn discovers_named_unreachable_elf_function_and_rejects_invalid_symbol_extent() {
    let mut bytes = sectionless_elf64(&[0xc3, 0x90, 0xc3]);
    bytes.resize(0x300, 0);
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&0x200_u64.to_le_bytes());
    bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4_u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&3_u16.to_le_bytes());

    // .text, .symtab, and a string table shared by section and symbol names.
    let strings = b"\0hidden_helper\0bad\0";
    for (index, kind, flags, address, offset, size, link, align, stride) in [
        (
            1, 1_u32, 6_u64, 0x1000_u64, 0x100_u64, 3_u64, 0_u32, 1_u64, 0_u64,
        ),
        (2, 2, 0, 0, 0x120, 72, 3, 8, 24),
        (3, 3, 0, 0, 0x180, strings.len() as u64, 0, 1, 0),
    ] {
        let section = &mut bytes[0x200 + index * 64..0x200 + (index + 1) * 64];
        section[4..8].copy_from_slice(&kind.to_le_bytes());
        section[8..16].copy_from_slice(&flags.to_le_bytes());
        section[16..24].copy_from_slice(&address.to_le_bytes());
        section[24..32].copy_from_slice(&offset.to_le_bytes());
        section[32..40].copy_from_slice(&size.to_le_bytes());
        section[40..44].copy_from_slice(&link.to_le_bytes());
        section[48..56].copy_from_slice(&align.to_le_bytes());
        section[56..64].copy_from_slice(&stride.to_le_bytes());
    }
    for (index, name, address, size) in [(1, 1_u32, 0x1002_u64, 1_u64), (2, 15, 0x1001, 8)] {
        let row = &mut bytes[0x120 + index * 24..0x120 + (index + 1) * 24];
        row[..4].copy_from_slice(&name.to_le_bytes());
        row[4] = 0x12; // STB_GLOBAL | STT_FUNC
        row[6..8].copy_from_slice(&1_u16.to_le_bytes());
        row[8..16].copy_from_slice(&address.to_le_bytes());
        row[16..24].copy_from_slice(&size.to_le_bytes());
    }
    bytes[0x180..0x180 + strings.len()].copy_from_slice(strings);

    let path = fixture_path();
    fs::write(&path, bytes).unwrap();
    let image = Image::open(&path).unwrap();
    let found = discovery::discover(&image, DiscoveryLimits::default());
    drop(image);
    fs::remove_file(path).unwrap();
    assert_eq!(
        found
            .candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect::<Vec<_>>(),
        [0x1000, 0x1002],
        "{found:?}"
    );
    assert_eq!(found.candidates[1].name.as_deref(), Some("hidden_helper"));
    assert_eq!(
        found.candidates[1].confidence,
        CandidateConfidence::SymbolTable
    );
    assert_eq!(
        found.candidates[1].evidence,
        [CandidateEvidence::ElfSymbol {
            declared_size: Some(1),
            dynamic: false,
        }]
    );
    assert_eq!(found.unexplored_ranges[0].start, 0x1001);
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("outside executable section"))
    );
}
