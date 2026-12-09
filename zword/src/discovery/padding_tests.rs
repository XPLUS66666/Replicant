//! PE x86-64 alignment padding never starts a function (sweep v125 on).

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: u64 = BASE + 0x1000;

/// A PE32+ x64 image with one executable section `.text` at RVA 0x1000
/// (file offset 0x200, 0x200 bytes), its entry at the start of `.text`,
/// holding these code bytes; the rest of the section is INT3.
fn pe_with_code(code: &[(u64, &[u8])]) -> Vec<u8> {
    let mut file = vec![0_u8; 0x400];
    file[0..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    file[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    file[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    file[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
    file[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
    let optional = coff + 20;
    file[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
    file[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[optional + 24..optional + 32].copy_from_slice(&BASE.to_le_bytes());
    file[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    file[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
    file[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    file[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
    let section = optional + 240;
    file[section..section + 5].copy_from_slice(b".text");
    file[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 36..section + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    file[0x200..0x400].fill(0xcc);
    for (offset, bytes) in code {
        let at = 0x200 + *offset as usize;
        file[at..at + bytes.len()].copy_from_slice(bytes);
    }
    file
}

fn padding_starts(bytes: &[u8], strict: bool) -> Vec<u64> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-pe-padding-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::File::create(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    let image = Image::open(&path).unwrap();
    let found = discover_with_policy(
        &image,
        DiscoveryLimits::default(),
        DiscoveryPolicy {
            stub_sections_and_padding: strict,
            ..DiscoveryPolicy::CURRENT
        },
    );
    drop(image);
    std::fs::remove_file(path).unwrap();
    found
        .candidates
        .iter()
        .filter(|candidate| {
            candidate
                .evidence
                .contains(&CandidateEvidence::PaddingAlignedStart)
        })
        .map(|candidate| candidate.address)
        .collect()
}

#[test]
fn alignment_filler_between_functions_is_not_a_function_start() {
    let bytes = pe_with_code(&[
        // The entry function: ret, then three INT3.
        (0x00, &[0xc3]),
        // Filler that only returns: xchg ax, ax; ret (notepad.exe 0x140023ad4).
        (0x04, &[0x66, 0x90, 0xc3]),
        // A leaf reached by nothing: mov rax, rcx; ret.
        (0x10, &[0x48, 0x89, 0xc8, 0xc3]),
        // Zero fill after INT3 padding.
        (0x20, &[0, 0, 0, 0]),
        // A hot-patchable leaf: xchg ax, ax; mov eax, 1; ret.
        (0x30, &[0x66, 0x90, 0xb8, 1, 0, 0, 0, 0xc3]),
    ]);
    // Before v125 the filler and the zero fill each start a speculative
    // function.
    assert_eq!(
        padding_starts(&bytes, false),
        [TEXT + 0x04, TEXT + 0x10, TEXT + 0x20, TEXT + 0x30]
    );
    // From v125 only the code after padding does.
    assert_eq!(padding_starts(&bytes, true), [TEXT + 0x10, TEXT + 0x30]);
}
