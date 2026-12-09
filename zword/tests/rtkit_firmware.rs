//! Coprocessor firmware identification through the file entry point: IM4P
//! wrappers (plaintext and keybag-encrypted), `rkosftab` tables, and data
//! that is not CPU code. Inputs are assembled here from the IM4P DER layout,
//! the `rkosftab` table layout, and exact ARM64/Thumb instruction encodings.

use std::path::PathBuf;

use zword::rtkit;

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend(&bytes[skip..]);
    }
    out.extend(body);
    out
}

fn im4p(tag: &str, payload: &[u8], keybag: bool) -> Vec<u8> {
    let mut body = der(0x16, b"IM4P");
    body.extend(der(0x16, tag.as_bytes()));
    body.extend(der(0x16, b"zword test"));
    body.extend(der(0x04, payload));
    if keybag {
        let mut bag = der(0x02, &[1]);
        bag.extend(der(0x04, &[0xaa; 16]));
        bag.extend(der(0x04, &[0xbb; 32]));
        body.extend(der(0x04, &der(0x30, &der(0x30, &bag))));
    }
    der(0x30, &body)
}

fn arm64_code(words: usize) -> Vec<u8> {
    let mut code = Vec::new();
    // PACIBSP; STP X29, X30, [SP, #-16]!; NOP; RET
    for _ in 0..words / 4 {
        for word in [0xd503_237fu32, 0xa9bf_7bfd, 0xd503_201f, 0xd65f_03c0] {
            code.extend(word.to_le_bytes());
        }
    }
    code
}

fn temp(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-rtkit-{}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn plaintext_im4p_raw_rtkit_image_is_identified() {
    let mut payload = arm64_code(4096);
    payload.extend(b"\0RTKit_armv8_test_Oz-1234.5.6.release\0syslog\0crashlog\0");
    let path = temp("aop.im4p", &im4p("aopf", &payload, false));
    let report = rtkit::inspect_path(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(report.code_kind, "raw_arm64");
    assert_eq!(report.status, "partial");
    assert!(report.rtkit);
    assert_eq!(
        report.rtkit_version.as_deref(),
        Some("RTKit_armv8_test_Oz-1234.5.6.release")
    );
    let container = report.container.unwrap();
    assert_eq!(container.im4p_type.as_deref(), Some("aopf"));
    assert!(!container.keybag_present);
    assert_eq!(report.component.unwrap().basis, "im4p_type");
    let roles: Vec<_> = report.endpoints.iter().filter_map(|hit| hit.role).collect();
    assert_eq!(roles, ["syslog_endpoint", "crashlog_endpoint"]);
}

#[test]
fn keybag_im4p_reports_encrypted_without_analysis() {
    let path = temp("sep.im4p", &im4p("sepi", &[0x5a; 4096], true));
    let report = rtkit::inspect_path(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(report.code_kind, "encrypted");
    assert_eq!(report.status, "unsupported");
    assert!(report.versions.is_empty());
}

#[test]
fn rkosftab_tables_analyse_their_rkos_segment() {
    let mut thumb = Vec::new();
    for _ in 0..1024 {
        // PUSH {R4-R7, LR}; MOVS R0, #0; POP {R4-R7, PC}; BX LR
        for half in [0xb5f0u16, 0x2000, 0xbdf0, 0x4770] {
            thumb.extend(half.to_le_bytes());
        }
    }
    thumb.extend(b"\0RTKit_armv7em_Oz-9.9.9.release\0");
    let mut table = vec![0u8; 0x30];
    table[4] = 1;
    table[0x20..0x28].copy_from_slice(b"rkosftab");
    table[0x28..0x2c].copy_from_slice(&2u32.to_le_bytes());
    let rkos_offset = 0x60u32;
    let blob_offset = rkos_offset + thumb.len() as u32;
    for (tag, offset, size) in [
        (b"rkos", rkos_offset, thumb.len() as u32),
        (b"bver", blob_offset, 8),
    ] {
        table.extend(tag);
        table.extend(offset.to_le_bytes());
        table.extend(size.to_le_bytes());
        table.extend(0u32.to_le_bytes());
    }
    table.resize(rkos_offset as usize, 0);
    table.extend(&thumb);
    table.extend(b"12345678");
    let path = temp("ftab.bin", &table);
    let report = rtkit::inspect_path(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(report.ftab.len(), 2);
    assert_eq!(report.ftab[0].tag, "rkos");
    assert_eq!(report.code_kind, "raw_thumb");
    assert_eq!(
        report.rtkit_version.as_deref(),
        Some("RTKit_armv7em_Oz-9.9.9.release")
    );
    assert!(
        report
            .format
            .starts_with("rkosftab firmware table (2 segments)")
    );
}

#[test]
fn data_payloads_are_not_cpu_code() {
    let plist = b"<dict><key>Haptic</key><array><integer>1</integer></array></dict>".repeat(200);
    let path = temp("haptics.im4p", &im4p("hpas", &plist, false));
    let report = rtkit::inspect_path(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(report.code_kind, "not_cpu_code");
    assert_eq!(report.format, "XML property list data");
    assert!(
        report
            .reason
            .unwrap()
            .starts_with("unsupported: not CPU code")
    );
}
