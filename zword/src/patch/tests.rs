//! Tests of patch sets, the file layout reader and the PE checksum.

use serde_json::json;

use super::asm::Arch;
use super::layout::{self, Format};
use super::*;

/// A minimal PE32+ with one executable section `.text` at RVA 0x1000, file
/// offset 0x200, 0x200 bytes.
pub(crate) fn tiny_pe(checksum: u32, certificate: Option<(u32, u32)>) -> Vec<u8> {
    let mut file = vec![0u8; 0x400];
    file[0..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    file[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    file[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    file[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    file[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    let optional = coff + 20;
    file[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    file[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    file[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    file[optional + 64..optional + 68].copy_from_slice(&checksum.to_le_bytes());
    file[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    if let Some((offset, size)) = certificate {
        let directory = optional + 112 + 4 * 8;
        file[directory..directory + 4].copy_from_slice(&offset.to_le_bytes());
        file[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
    }
    let section = optional + 240;
    file[section..section + 5].copy_from_slice(b".text");
    file[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    file[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    file[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    file[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    file[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    for (at, byte) in file[0x200..0x400].iter_mut().enumerate() {
        *byte = (at % 251) as u8;
    }
    file
}

#[test]
fn pe_layout_locates_sections_and_refuses_headers() {
    let file = tiny_pe(0x1234, None);
    let layout = layout::parse(&file).unwrap();
    assert_eq!(layout.format, Format::Pe);
    assert_eq!(layout.arch, Some(Arch::X86_64));
    let located = layout.locate(0x1_4000_1010, 4).unwrap();
    assert_eq!(located.file_offset, 0x210);
    assert!(located.executable);
    assert_eq!(layout.locate(0x1_4000_11fe, 4).unwrap_err().0, "unmapped");
    assert_eq!(layout.locate(0x1_4000_0000, 2).unwrap_err().0, "unmapped");
    assert_eq!(layout.pe.as_ref().unwrap().checksum, 0x1234);
}

#[test]
fn pe_checksum_matches_the_reference_algorithm() {
    // The reference: 16-bit one's-complement-style sum with carries folded,
    // the checksum field skipped, plus the file length.
    let mut file = tiny_pe(0, None);
    let layout = layout::parse(&file).unwrap();
    let offset = layout.pe.unwrap().checksum_offset;
    let mut sum: u32 = 0;
    for (at, pair) in file.chunks(2).enumerate() {
        if at * 2 == offset as usize || at * 2 == offset as usize + 2 {
            continue;
        }
        sum += u32::from(u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let expected = (sum & 0xffff) + file.len() as u32;
    assert_eq!(layout::pe_checksum(&file, offset), expected);
    // The field's own value does not change the result.
    file[offset as usize] = 0xaa;
    assert_eq!(layout::pe_checksum(&file, offset), expected);
}

#[test]
fn malformed_headers_are_errors_not_panics() {
    let base = tiny_pe(0, None);
    for cut in [0usize, 1, 2, 0x3c, 0x40, 0x84, 0x90, 0x100, 0x190, 0x1ff] {
        let _ = layout::parse(&base[..cut]);
    }
    let mut bad = base.clone();
    bad[0x84 + 2..0x84 + 4].copy_from_slice(&0xffffu16.to_le_bytes());
    assert!(layout::parse(&bad).is_err());
    let mut bad = base.clone();
    bad[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(layout::parse(&bad).is_err());
    // ELF and Mach-O headers cut at every length up to 128 bytes.
    let mut elf = vec![0u8; 128];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[56] = 0xff;
    elf[57] = 0xff; // phnum 65535
    for cut in 0..elf.len() {
        let _ = layout::parse(&elf[..cut]);
    }
    assert!(layout::parse(&elf).is_err());
    let mut macho = vec![0u8; 64];
    macho[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
    macho[16..20].copy_from_slice(&3u32.to_le_bytes());
    macho[20..24].copy_from_slice(&0xffffu32.to_le_bytes());
    for cut in 0..macho.len() {
        let _ = layout::parse(&macho[..cut]);
    }
    assert!(layout::parse(&macho).is_err());
    assert!(
        layout::parse(&0xbebafecau32.to_le_bytes())
            .unwrap_err()
            .contains("fat")
    );
    assert!(layout::parse(b"PK\x03\x04").is_err());
}

#[test]
fn certificate_tables_and_signatures_are_refused_regions() {
    let file = tiny_pe(0, Some((0x300, 0x40)));
    let layout = layout::parse(&file).unwrap();
    assert!(
        layout
            .refused
            .iter()
            .any(|refused| refused.kind == "signature")
    );
    // The certificate table overlaps .text's file bytes here, so a patch
    // there is refused.
    assert_eq!(layout.locate(0x1_4000_1100, 4).unwrap_err().0, "signature");
}

#[test]
fn patch_sets_round_trip_and_reject_damage() {
    let mut set = PatchSet::new("demo", Arch::X86_64);
    set.version = 2;
    set.ops.push(Op {
        id: 1,
        kind: OpKind::Assemble,
        address: 0x40_1000,
        bytes: vec![0xeb, 0x10],
        source: Some("jmp $+0x12".into()),
        instructions: vec![json!({"address": "0x401000"})],
        replaced: Some(1),
        padding: Some(0),
        function: Some(0x40_0ff0),
        forced: vec![],
        notes: vec!["n".into()],
    });
    let value = set.value();
    let back = PatchSet::from_value("demo", &value).unwrap();
    assert_eq!(
        back,
        PatchSet {
            next_id: 1,
            ..set.clone()
        }
    );
    let mut overlapping = value.clone();
    let op = overlapping["ops"][0].clone();
    overlapping["ops"].as_array_mut().unwrap().push(op);
    assert!(PatchSet::from_value("demo", &overlapping).is_err());
    let mut big = value.clone();
    big["ops"][0]["bytes"] = json!("00".repeat(5000));
    assert!(PatchSet::from_value("demo", &big).is_err());
    let mut wrong = value.clone();
    wrong["format"] = json!(2);
    assert!(PatchSet::from_value("demo", &wrong).is_err());
    assert!(validate_name("ok-name_1.2").is_ok());
    assert!(validate_name("").is_err());
    assert!(validate_name("a/b").is_err());
    assert!(validate_name(&"a".repeat(65)).is_err());
}

#[test]
fn operation_requests_parse_and_reject_unknown_fields() {
    let op = OpRequest::from_json(&json!({"kind": "assemble", "address": "0x401000",
        "text": "nop", "replace": 2, "force": true}))
    .unwrap();
    assert_eq!(
        op,
        OpRequest::Assemble {
            address: 0x40_1000,
            text: "nop".into(),
            replace: Some(2),
            force: true
        }
    );
    assert!(
        OpRequest::from_json(&json!({"kind": "bytes", "address": 1, "hex": "90", "x": 1})).is_err()
    );
    assert!(OpRequest::from_json(&json!({"kind": "teleport"})).is_err());
    assert!(OpRequest::from_json(&json!({"kind": "fill", "address": "zz", "length": 1})).is_err());
}

/// Two addresses of one file byte: the second operation is refused, and an
/// operation's original bytes are the input's.
#[test]
fn operations_that_share_file_bytes_are_refused() {
    let file = tiny_pe(0, None);
    let mut layout = layout::parse(&file).unwrap();
    // A second mapping of the same file range at another address, as an
    // image with overlapping segments has.
    let mut alias = layout.mappings[0].clone();
    alias.address += 0x10_0000;
    alias.name = "alias".to_owned();
    let (first, second) = (layout.mappings[0].address + 0x10, alias.address + 0x12);
    layout.mappings.push(alias);
    let input = Input {
        bytes: std::sync::Arc::new(file.clone()),
        layout,
        arch: Arch::X86_64,
    };
    let mut set = PatchSet::new("alias", Arch::X86_64);
    let op = |id: u64, address: u64, bytes: &[u8]| Op {
        id,
        kind: OpKind::Bytes,
        address,
        bytes: bytes.to_vec(),
        source: None,
        instructions: Vec::new(),
        replaced: None,
        padding: None,
        function: None,
        forced: Vec::new(),
        notes: Vec::new(),
    };
    set.ops.push(op(1, first, &[0x90; 4]));
    let applied = apply_set(&input, &set).unwrap();
    let at = applied.changes[0].2 as usize;
    assert_eq!(applied.changes[0].3, file[at..at + 4]);
    set.ops.push(op(2, second, &[0xcc; 4]));
    let (id, message) = apply_set(&input, &set)
        .err()
        .expect("the overlap is refused");
    assert_eq!(id, 2);
    assert!(message.contains("also written by operation 1"), "{message}");
}
