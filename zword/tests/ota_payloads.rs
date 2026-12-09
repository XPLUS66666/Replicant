//! xz, pbzx, Apple Archive and AEA handling against fixtures produced by an
//! independent encoder (Python's liblzma and the xz command-line tool; see
//! tests/fixtures/apple_platform/MANIFEST.txt for the decoded SHA-256 digests).

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use zword::{aea, apple_archive, cryptex, cryptex_agent, pbzx, pbzx_xz};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apple_platform")
}

fn manifest() -> HashMap<String, (usize, String)> {
    fs::read_to_string(fixture_dir().join("MANIFEST.txt"))
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.split(' ');
            let name = parts.next().unwrap().to_string();
            let size = parts.next().unwrap().parse().unwrap();
            let digest = parts.next().unwrap().to_string();
            (name, (size, digest))
        })
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn xz_streams_from_liblzma_decode_to_the_recorded_digests() {
    let expected = manifest();
    for name in [
        "crc64-multichunk.xz",
        "crc32.xz",
        "sha256.xz",
        "none.xz",
        "lc0-lp2-pb0.xz",
        "noise.xz",
        "multiblock.xz",
    ] {
        let input = fs::read(fixture_dir().join(name)).unwrap();
        let mut output = Vec::new();
        let decoded = pbzx_xz::decode(&input, &mut output, 1 << 24)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let (size, digest) = &expected[name];
        assert_eq!(output.len(), *size, "{name}");
        assert_eq!(&sha256(&output), digest, "{name}");
        assert_eq!(decoded.consumed, input.len(), "{name}");
    }
    let multi = fs::read(fixture_dir().join("multiblock.xz")).unwrap();
    let decoded = pbzx_xz::decode(&multi, &mut Vec::new(), 1 << 24).unwrap();
    assert!(
        decoded.blocks > 1,
        "xz --block-size must produce several blocks"
    );
}

#[test]
fn xz_rejects_branch_filters_corruption_and_limits() {
    let bcj = fs::read(fixture_dir().join("bcj.xz")).unwrap();
    assert!(matches!(
        pbzx_xz::decode(&bcj, &mut Vec::new(), 1 << 20),
        Err(pbzx_xz::XzError::Unsupported(_))
    ));
    let input = fs::read(fixture_dir().join("crc64-multichunk.xz")).unwrap();
    assert!(matches!(
        pbzx_xz::decode(&input, &mut Vec::new(), 1000),
        Err(pbzx_xz::XzError::Limit(1000))
    ));
    // Flip one byte of compressed data: either the LZMA decoder or the CRC64 check must fail.
    let mut corrupt = input.clone();
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 0x40;
    assert!(pbzx_xz::decode(&corrupt, &mut Vec::new(), 1 << 24).is_err());
    for cut in [13, 100, input.len() - 13, input.len() - 1] {
        assert!(pbzx_xz::decode(&input[..cut], &mut Vec::new(), 1 << 24).is_err());
    }
}

#[test]
fn pbzx_payload_decodes_and_lists_its_apple_archive() {
    let expected = manifest();
    let path = fixture_dir().join("payload.pbzx");
    let mut file = fs::File::open(&path).unwrap();
    let report = pbzx::inspect(&mut file, 0, 16).unwrap();
    assert_eq!(report.status, pbzx::PbzxStatus::Complete);
    assert_eq!(report.chunk_size, Some(16_384));
    assert_eq!(report.chunk_count, 4);
    assert_eq!(report.chunks[1].encoding, "raw");
    assert_eq!(report.chunks[0].encoding, "xz");
    assert_eq!(report.uncompressed_bytes, expected["payload.pbzx"].0 as u64);

    let mut output = Vec::new();
    let decoded = pbzx::decode(&mut file, 1 << 24, &mut output).unwrap();
    assert_eq!(decoded.status, pbzx::PbzxStatus::Complete);
    assert_eq!(sha256(&output), expected["payload.pbzx"].1);
    let limited = pbzx::decode(&mut file, 100, &mut Vec::new()).unwrap();
    assert_eq!(limited.status, pbzx::PbzxStatus::Partial);

    let identified = cryptex::identify(&path, 0, 10).unwrap();
    assert_eq!(identified.format, "pbzx");
    let listing = identified
        .apple_archive
        .expect("pbzx payload holds an archive");
    assert_eq!(listing.status, apple_archive::ArchiveStatus::Complete);
    let paths: Vec<_> = listing
        .entries
        .iter()
        .filter_map(|e| e.path.clone())
        .collect();
    assert_eq!(
        paths,
        [
            "usr",
            "usr/lib",
            "usr/lib/dyld",
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            "etc/motd"
        ]
    );
    let reader = cryptex::PbzxReader::open(fs::File::open(&path).unwrap()).unwrap();
    let mut dyld = Vec::new();
    let extracted = apple_archive::extract(reader, 2, 1 << 20, 1 << 20, &mut dyld);
    assert_eq!(extracted.status, apple_archive::ArchiveStatus::Complete);
    assert_eq!(sha256(&dyld), expected["payload.aar#usr/lib/dyld"].1);
}

#[test]
fn archive_entry_scan_limit_returns_partial_without_child() {
    let staging = std::env::temp_dir().join(format!(
        "zword-archive-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&staging).unwrap();
    let request = cryptex_agent::AppleRequest {
        operation: "archive_entry".into(),
        index: Some(2),
        max_bytes: Some(1 << 20),
        max_scan_bytes: Some(64),
        ..Default::default()
    };
    let (report, child) = cryptex_agent::run(
        &fixture_dir().join("payload.pbzx"),
        &request,
        Some(&staging),
    )
    .unwrap();
    assert_eq!(report["status"], "partial");
    assert!(report["bytes_scanned"].as_u64().unwrap() <= 64);
    assert!(report["retry"].as_str().unwrap().contains("max_scan_bytes"));
    assert!(child.is_none());
    let temporary = staging.join(".zword-generated-tmp");
    assert!(temporary.is_dir());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 1);
    assert!(fs::read_dir(&temporary).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));

    let request = cryptex_agent::AppleRequest {
        max_scan_bytes: Some(1 << 20),
        ..request
    };
    for name in ["payload.aar", "payload.pbzx"] {
        let (report, child) =
            cryptex_agent::run(&fixture_dir().join(name), &request, Some(&staging)).unwrap();
        assert_eq!(report["status"], "complete", "{name}: {report}");
        assert_eq!(
            child.unwrap().sha256,
            manifest()["payload.aar#usr/lib/dyld"].1,
            "{name}"
        );
    }
    fs::remove_dir_all(&staging).unwrap();
}

#[test]
fn hostile_pbzx_inputs_stop_with_explicit_states() {
    let good = fs::read(fixture_dir().join("payload.pbzx")).unwrap();
    // Truncated last chunk: the table walk returns the verified prefix as partial.
    let report = pbzx::inspect(&mut Cursor::new(&good[..good.len() - 5]), 0, 16).unwrap();
    assert_eq!(report.status, pbzx::PbzxStatus::Partial);
    // Absurd chunk length.
    let mut huge = good.clone();
    huge[20..28].copy_from_slice(&u64::MAX.to_be_bytes());
    let report = pbzx::inspect(&mut Cursor::new(&huge), 0, 16).unwrap();
    assert_eq!(report.status, pbzx::PbzxStatus::Failed);
    // Corrupted xz data inside the first chunk fails decoding without panicking.
    let mut corrupt = good.clone();
    corrupt[200] ^= 0xff;
    let decoded = pbzx::decode(&mut Cursor::new(&corrupt), 1 << 24, &mut Vec::new()).unwrap();
    assert_ne!(decoded.status, pbzx::PbzxStatus::Complete);
    let report = pbzx::inspect(&mut Cursor::new(b"pbzx"), 0, 16).unwrap();
    assert_eq!(report.status, pbzx::PbzxStatus::Failed);
}

#[test]
fn aea_archives_are_reported_encrypted_with_their_profile() {
    let mut bytes = b"AEA1".to_vec();
    bytes.extend(1u32.to_le_bytes());
    let key = b"com.apple.wkms.fcs-key-url\0https://example.invalid/never-contacted";
    let mut auth = ((key.len() + 4) as u32).to_le_bytes().to_vec();
    auth.extend(key);
    bytes.extend((auth.len() as u32).to_le_bytes());
    bytes.extend(&auth);
    bytes.extend([0u8; 512]);
    let report = aea::inspect(&mut Cursor::new(bytes)).unwrap();
    assert_eq!(report.state, "encrypted");
    assert_eq!(
        report.profile_name,
        Some("hkdf_sha256_aesctr_hmac__symmetric__none")
    );
    assert_eq!(report.auth_data.len(), 1);
    assert!(report.note.contains("never fetches"));
    let sources = report.key_sources.unwrap();
    assert_eq!(sources.decryption, "supported");
    assert_eq!(sources.fcs_response, "absent");
    assert_eq!(
        sources.fcs_key_url.as_deref(),
        Some("https://example.invalid/never-contacted")
    );
}
