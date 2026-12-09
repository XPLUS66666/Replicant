//! A synthetic ARM64X image: ARM64 code at RVA 0x1000 and x64 code at
//! 0x1100, as its code map declares.

use super::*;
use crate::analysis::{AnalysisProfile, AnalysisStatus, Limits};
use crate::discovery::{DiscoveryLimits, DiscoveryPolicy, discover_with_policy};
use crate::image::pe_hybrid::CodeArchitecture;
use crate::strings::fixtures;

const BASE: u64 = 0x1_4000_0000;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn word(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// PE32+ ARM64: `.text` RX at RVA 0x1000 (file 0x400), `.rdata` R at RVA
/// 0x2000 (file 0x1400) holding the load configuration and ARM64EC
/// metadata. The code map makes [0x1000, 0x1100) ARM64 and [0x1100,
/// 0x1200) x64; the extra runtime-function table names 0x1100.
fn arm64x(code_map: &[(u32, u32)]) -> Vec<u8> {
    let mut b = vec![0_u8; 0x2400];
    put(&mut b, 0, b"MZ");
    word(&mut b, 0x3c, 0x80);
    put(&mut b, 0x80, b"PE\0\0");
    put(&mut b, 0x84, &0xaa64_u16.to_le_bytes());
    put(&mut b, 0x86, &2_u16.to_le_bytes());
    put(&mut b, 0x94, &0xf0_u16.to_le_bytes());
    put(&mut b, 0x96, &0x22_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut b, optional, &0x20b_u16.to_le_bytes());
    word(&mut b, optional + 16, 0x1000);
    word(&mut b, optional + 20, 0x1000);
    put(&mut b, optional + 24, &BASE.to_le_bytes());
    word(&mut b, optional + 32, 0x1000);
    word(&mut b, optional + 36, 0x200);
    put(&mut b, optional + 40, &6_u16.to_le_bytes());
    put(&mut b, optional + 48, &6_u16.to_le_bytes());
    word(&mut b, optional + 56, 0x3000);
    word(&mut b, optional + 60, 0x400);
    put(&mut b, optional + 68, &3_u16.to_le_bytes());
    word(&mut b, optional + 108, 16);
    // Data directory 10: the load configuration.
    word(&mut b, optional + 112 + 80, 0x2000);
    word(&mut b, optional + 112 + 84, 0x140);
    for (index, (name, rva, raw, flags)) in [
        (b".text\0\0\0", 0x1000_u32, 0x400_u32, 0x6000_0020_u32),
        (b".rdata\0\0", 0x2000, 0x1400, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x188 + index * 40;
        put(&mut b, at, name);
        word(&mut b, at + 8, 0x1000);
        word(&mut b, at + 12, rva);
        word(&mut b, at + 16, 0x1000);
        word(&mut b, at + 20, raw);
        word(&mut b, at + 36, flags);
    }
    let text = |rva: usize| 0x400 + rva - 0x1000;
    let rdata = |rva: usize| 0x1400 + rva - 0x2000;
    // ARM64 at 0x1000: mov x0, #1; ret. At 0x10f8: nop; nop, falling into
    // the x64 range.
    word(&mut b, text(0x1000), 0xd280_0020);
    word(&mut b, text(0x1004), 0xd65f_03c0);
    word(&mut b, text(0x10f8), 0xd503_201f);
    word(&mut b, text(0x10fc), 0xd503_201f);
    // x64 at 0x1100: mov eax, 1; ret. Decoded as A64 these bytes are not
    // this code.
    put(&mut b, text(0x1100), &[0xb8, 0x01, 0, 0, 0, 0xc3]);
    // Load configuration: Size, CHPEMetadataPointer.
    word(&mut b, rdata(0x2000), 0x140);
    put(&mut b, rdata(0x2000) + 0xc8, &(BASE + 0x2200).to_le_bytes());
    // IMAGE_ARM64EC_METADATA: version 2, code map, extra runtime functions.
    let metadata = rdata(0x2200);
    word(&mut b, metadata, 2);
    word(&mut b, metadata + 4, 0x2300);
    word(&mut b, metadata + 8, code_map.len() as u32);
    word(&mut b, metadata + 16 * 4, 0x2280);
    word(&mut b, metadata + 17 * 4, 12);
    for (index, &(start, length)) in code_map.iter().enumerate() {
        word(&mut b, rdata(0x2300) + 8 * index, start);
        word(&mut b, rdata(0x2300) + 8 * index + 4, length);
    }
    word(&mut b, rdata(0x2280), 0x1100);
    word(&mut b, rdata(0x2284), 0x1106);
    word(&mut b, rdata(0x2288), 0x2290);
    b
}

fn open(name: &str, bytes: &[u8]) -> (Image, fixtures::Scratch) {
    let scratch = fixtures::Scratch::new(name);
    let path = fixtures::write(&scratch.0, bytes);
    (Image::open(&path).expect("fixture opens"), scratch)
}

const MAP: [(u32, u32); 2] = [(0x1000, 0x100), (0x1100 | 2, 0x100)];

#[test]
fn discovery_decodes_each_range_with_its_own_instruction_set() {
    let (image, _scratch) = open("hybrid-discovery", &arm64x(&MAP));
    let hybrid = image.pe_hybrid().expect("ARM64X metadata");
    assert_eq!(hybrid.code_ranges.len(), 2);
    let discovery =
        discover_with_policy(&image, DiscoveryLimits::default(), DiscoveryPolicy::CURRENT);
    let found: Vec<_> = discovery
        .candidates
        .iter()
        .map(|candidate| {
            (
                candidate.address - BASE,
                candidate
                    .code_architecture
                    .as_ref()
                    .map(|label| label.architecture),
            )
        })
        .collect();
    assert!(
        found.contains(&(0x1000, Some(CodeArchitecture::Arm64))),
        "{found:?}"
    );
    assert!(
        found.contains(&(0x1100, Some(CodeArchitecture::X64))),
        "{found:?}"
    );
    let x64 = discovery
        .candidates
        .iter()
        .find(|candidate| candidate.address == BASE + 0x1100)
        .unwrap();
    assert!(
        matches!(
            x64.evidence[0],
            CandidateEvidence::PeExceptionDirectory {
                declared_size: Some(6),
                fragment: false
            }
        ),
        "{:?}",
        x64.evidence
    );
    let label = *x64.code_architecture.as_deref().unwrap();
    assert_eq!(
        (label.range_start, label.range_end),
        (BASE + 0x1100, BASE + 0x1200)
    );
    // Without the policy (sweep profiles before v121) the image is AArch64
    // throughout and no candidate is labelled.
    let legacy = discover_with_policy(
        &image,
        DiscoveryLimits::default(),
        DiscoveryPolicy {
            pe_hybrid_code_map: false,
            ..DiscoveryPolicy::CURRENT
        },
    );
    assert!(
        legacy
            .candidates
            .iter()
            .all(|c| c.code_architecture.is_none())
    );
}

#[test]
fn analysis_chooses_the_instruction_set_of_the_entry_range() {
    let (image, _scratch) = open("hybrid-analysis", &arm64x(&MAP));
    let limits = Limits {
        max_instructions: 64,
        max_blocks: 16,
    };
    let x64 = crate::analysis::analyze_function(&image, BASE + 0x1100, limits).unwrap();
    assert_eq!(x64.architecture, "x86_64");
    assert_eq!(x64.format, "pe");
    assert_eq!(x64.instruction_count, 2, "{:?}", x64.blocks);
    assert_eq!(x64.status, AnalysisStatus::Complete, "{:?}", x64.warnings);
    let arm = crate::analysis::analyze_function(&image, BASE + 0x1000, limits).unwrap();
    assert_eq!(arm.architecture, "aarch64");
    assert_eq!(arm.status, AnalysisStatus::Complete, "{:?}", arm.warnings);
    // An A64 path that runs into the x64 range stops there, partial.
    let crossing = crate::analysis::analyze_function(&image, BASE + 0x10f8, limits).unwrap();
    assert_eq!(crossing.status, AnalysisStatus::Partial);
    assert_eq!(crossing.instruction_count, 2);
    assert!(
        crossing
            .warnings
            .iter()
            .any(|warning| warning.contains("in an x64 range of the ARM64X code map")),
        "{:?}",
        crossing.warnings
    );
    // instructions-at decodes by the same rows.
    let window = crate::instruction_window::instructions_at(&image, BASE + 0x1100, 2).unwrap();
    assert_eq!(window.architecture, "x86_64");
    assert!(window.instructions[0].instruction.starts_with("mov eax"));
    assert_eq!(
        window.code_architecture.map(|label| label.architecture),
        Some(CodeArchitecture::X64)
    );
    let window = crate::instruction_window::instructions_at(&image, BASE + 0x1000, 1).unwrap();
    assert_eq!(window.architecture, "aarch64");
    // v70 sweeps analyse as `PreXbeKernelImports`: AArch64 throughout, as
    // before.
    let legacy = crate::analysis::analyze_function_with_profile(
        &image,
        BASE + 0x1100,
        limits,
        AnalysisProfile::PreXbeKernelImports,
        None,
    )
    .unwrap();
    assert_eq!(legacy.architecture, "aarch64");
}

#[test]
fn bytes_without_a_declared_instruction_set_are_not_decoded() {
    // Only the ARM64 row: the x64 bytes have no instruction set.
    let (image, _scratch) = open("hybrid-undeclared", &arm64x(&MAP[..1]));
    let error = crate::analysis::analyze_function(
        &image,
        BASE + 0x1100,
        Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("outside the ARM64X code map"),
        "{error}"
    );
    let discovery =
        discover_with_policy(&image, DiscoveryLimits::default(), DiscoveryPolicy::CURRENT);
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("declares no instruction set")),
        "{:?}",
        discovery.warnings
    );
    assert!(
        discovery
            .candidates
            .iter()
            .all(|candidate| candidate.address < BASE + 0x1100)
    );
}
