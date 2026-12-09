//! Apple Encrypted Archive (`AEA1`) identification.
//!
//! The prologue is `AEA1`, a u32 whose low 24 bits are the profile and high
//! 8 bits the scrypt strength, a u32 authentication-data size, and that many
//! bytes of authentication data made of `u32 length | key NUL value` records.
//! Everything after the prologue (signature, salt, MACs, encrypted headers
//! and segments) is reported only by size.
//!
//! This module only identifies; [`crate::aea_reader`] decrypts profile 1
//! with a key the user supplies. No key is fetched or guessed: auth-data
//! values (which may name a key-delivery URL) are shown as observed bytes
//! and never contacted. `key_sources` reports which user-supplied keys can
//! open the archive.

use std::io::{Read, Seek, SeekFrom};

use anyhow::Result;
use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"AEA1";
const MAX_AUTH_DATA: u32 = 1024 * 1024;
const MAX_AUTH_ENTRIES: usize = 64;
const VALUE_PREVIEW: usize = 512;

pub fn is_aea(prefix: &[u8]) -> bool {
    prefix.starts_with(MAGIC)
}

#[derive(Debug, Serialize)]
pub struct AeaReport {
    /// Always `encrypted` for profiles with an encryption mode, `signed_only` for profile 0.
    pub state: &'static str,
    pub status: &'static str,
    pub profile: Option<u32>,
    pub profile_name: Option<&'static str>,
    pub encryption_mode: Option<&'static str>,
    pub signature_mode: Option<&'static str>,
    pub scrypt_strength: Option<u8>,
    pub auth_data_bytes: Option<u32>,
    pub auth_data: Vec<AeaAuthEntry>,
    pub source_bytes: u64,
    pub reason: Option<String>,
    pub key_sources: Option<AeaKeySources>,
    pub note: &'static str,
}

/// Which user-supplied keys can open the archive (observed from the header).
#[derive(Debug, Serialize)]
pub struct AeaKeySources {
    /// `supported` for profile 1; otherwise `unsupported`.
    pub decryption: &'static str,
    /// A raw 32-byte archive key: `--aea-key` / `aea_key` (hex, base64, or a key file).
    pub symmetric_key: &'static str,
    /// `com.apple.wkms.fcs-response` is present: the archive key is HPKE-wrapped
    /// (P-256, AES-256-GCM) and opens with `--aea-private-key` / `aea_private_key`.
    pub fcs_response: &'static str,
    /// Observed key URL; zword never contacts it.
    pub fcs_key_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AeaAuthEntry {
    pub key: String,
    pub value_bytes: usize,
    pub value_preview: String,
    pub value_truncated: bool,
}

/// Profile names as listed in Apple's public `AEAProfiles` documentation.
fn profile(id: u32) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match id {
        0 => ("hkdf_sha256_hmac__none__ecdsa_p256", "none", "ecdsa_p256"),
        1 => (
            "hkdf_sha256_aesctr_hmac__symmetric__none",
            "symmetric_key",
            "none",
        ),
        2 => (
            "hkdf_sha256_aesctr_hmac__symmetric__ecdsa_p256",
            "symmetric_key",
            "ecdsa_p256",
        ),
        3 => (
            "hkdf_sha256_aesctr_hmac__ecdhe_p256__none",
            "ecdhe_p256",
            "none",
        ),
        4 => (
            "hkdf_sha256_aesctr_hmac__ecdhe_p256__ecdsa_p256",
            "ecdhe_p256",
            "ecdsa_p256",
        ),
        5 => (
            "hkdf_sha256_aesctr_hmac__scrypt__none",
            "password_scrypt",
            "none",
        ),
        _ => return None,
    })
}

pub fn inspect(source: &mut (impl Read + Seek)) -> Result<AeaReport> {
    let source_bytes = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut report = AeaReport {
        state: "encrypted",
        status: "failed",
        profile: None,
        profile_name: None,
        encryption_mode: None,
        signature_mode: None,
        scrypt_strength: None,
        auth_data_bytes: None,
        auth_data: Vec::new(),
        source_bytes,
        reason: None,
        key_sources: None,
        note: "profile 1 decrypts with a user-supplied key (aea_key, or aea_private_key for the fcs-response key wrap); zword never fetches or guesses keys",
    };
    let mut prologue = [0u8; 12];
    if source_bytes < 12 {
        report.reason = Some("input is shorter than the AEA prologue".into());
        return Ok(report);
    }
    source.read_exact(&mut prologue)?;
    if !is_aea(&prologue) {
        report.reason = Some("missing AEA1 magic".into());
        return Ok(report);
    }
    let word = u32::from_le_bytes(prologue[4..8].try_into().unwrap());
    let id = word & 0x00ff_ffff;
    report.profile = Some(id);
    report.scrypt_strength = Some((word >> 24) as u8);
    match profile(id) {
        Some((name, encryption, signature)) => {
            report.profile_name = Some(name);
            report.encryption_mode = Some(encryption);
            report.signature_mode = Some(signature);
            if encryption == "none" {
                report.state = "signed_only";
            }
        }
        None => {
            report.status = "unsupported";
            report.reason = Some(format!("unknown AEA profile {id}"));
        }
    }
    let size = u32::from_le_bytes(prologue[8..12].try_into().unwrap());
    report.auth_data_bytes = Some(size);
    if size > MAX_AUTH_DATA || 12 + u64::from(size) > source_bytes {
        report.reason = Some("authentication data exceeds the input or the 1 MiB limit".into());
        return Ok(report);
    }
    let mut auth = vec![0; size as usize];
    source.read_exact(&mut auth)?;
    let mut pos = 0;
    while pos < auth.len() {
        if report.auth_data.len() >= MAX_AUTH_ENTRIES {
            report.reason = Some("more than 64 authentication-data entries".into());
            break;
        }
        let Some(length) = auth
            .get(pos..pos + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        else {
            report.reason = Some("truncated authentication-data entry".into());
            return Ok(report);
        };
        let Some(record) = (length >= 4)
            .then(|| auth.get(pos + 4..pos + length))
            .flatten()
        else {
            report.reason = Some("authentication-data entry exceeds its area".into());
            return Ok(report);
        };
        let split = record.iter().position(|b| *b == 0).unwrap_or(record.len());
        let value = record.get(split + 1..).unwrap_or(&[]);
        report.auth_data.push(AeaAuthEntry {
            key: String::from_utf8_lossy(&record[..split]).into_owned(),
            value_bytes: value.len(),
            value_preview: String::from_utf8_lossy(&value[..value.len().min(VALUE_PREVIEW)])
                .into_owned(),
            value_truncated: value.len() > VALUE_PREVIEW,
        });
        pos += length;
    }
    let has = |key: &str| report.auth_data.iter().any(|entry| entry.key == key);
    let profile1 = report.profile == Some(1);
    report.key_sources = Some(AeaKeySources {
        decryption: if profile1 { "supported" } else { "unsupported" },
        symmetric_key: if profile1 {
            "accepted"
        } else {
            "not_applicable"
        },
        fcs_response: match (has("com.apple.wkms.fcs-response"), profile1) {
            (true, true) => "present_unwrap_with_private_key",
            (true, false) => "present",
            (false, _) => "absent",
        },
        fcs_key_url: report
            .auth_data
            .iter()
            .find(|entry| entry.key == "com.apple.wkms.fcs-key-url")
            .map(|entry| entry.value_preview.clone()),
    });
    if report.reason.is_none() {
        report.status = if report.state == "signed_only" {
            "unsupported"
        } else {
            "complete"
        };
        if report.state == "signed_only" {
            report.reason = Some(
                "signed-only AEA archives are identified but their segments are not decoded".into(),
            );
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample(profile: u32, entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut auth = Vec::new();
        for (key, value) in entries {
            let length = 4 + key.len() + 1 + value.len();
            auth.extend((length as u32).to_le_bytes());
            auth.extend(key.as_bytes());
            auth.push(0);
            auth.extend(*value);
        }
        let mut bytes = MAGIC.to_vec();
        bytes.extend((profile | (3 << 24)).to_le_bytes());
        bytes.extend((auth.len() as u32).to_le_bytes());
        bytes.extend(auth);
        bytes.extend([0x5a; 256]);
        bytes
    }

    #[test]
    fn reports_profile_and_auth_data_without_decrypting() {
        let bytes = sample(
            1,
            &[("com.apple.wkms.fcs-key-url", b"https://example.invalid/k")],
        );
        let report = inspect(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(report.state, "encrypted");
        assert_eq!(report.status, "complete");
        assert_eq!(report.profile, Some(1));
        assert_eq!(report.encryption_mode, Some("symmetric_key"));
        assert_eq!(report.scrypt_strength, Some(3));
        assert_eq!(report.auth_data[0].key, "com.apple.wkms.fcs-key-url");
        assert_eq!(report.auth_data[0].value_bytes, 25);

        let signed = inspect(&mut Cursor::new(sample(0, &[]))).unwrap();
        assert_eq!(signed.state, "signed_only");
        assert_eq!(signed.status, "unsupported");
    }

    #[test]
    fn hostile_prologues_fail_explicitly() {
        let mut bytes = sample(1, &[("k", b"v")]);
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(inspect(&mut Cursor::new(bytes)).unwrap().status, "failed");
        let mut bytes = sample(1, &[("k", b"v")]);
        bytes[12..16].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(inspect(&mut Cursor::new(bytes)).unwrap().status, "failed");
        assert_eq!(
            inspect(&mut Cursor::new(b"AEA1".to_vec())).unwrap().status,
            "failed"
        );
        let unknown = inspect(&mut Cursor::new(sample(77, &[]))).unwrap();
        assert_eq!(unknown.status, "unsupported");
    }
}
