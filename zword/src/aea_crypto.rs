//! Cryptographic building blocks of Apple Encrypted Archive decryption.
//!
//! Every primitive comes from a RustCrypto crate (`hkdf`, `hmac`, `sha2`,
//! `aes`, `ctr`, `aes-gcm`, `p256`); this module only composes them the way
//! the AEA format and RFC 9180 (HPKE) specify:
//!
//! * AEA derives every key with HKDF-SHA256 and authenticates with an
//!   HMAC-SHA256 over `salt || data || u64le(len(salt))`, where the "salt" is
//!   the chained material that binds the authenticated region (for example a
//!   cluster's next-cluster MAC and segment MACs).
//! * Encryption is AES-256 in CTR mode with a 128-bit big-endian counter.
//! * Apple's key service (`com.apple.wkms.fcs-response`) wraps the 32-byte
//!   archive key with HPKE base mode, DHKEM(P-256, HKDF-SHA256),
//!   HKDF-SHA256, AES-256-GCM, empty `info` and `aad`.
//!
//! zword never fetches keys: the symmetric key or the P-256 private key is
//! supplied by the user as a file or argument.

use std::io::Read;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// HKDF-SHA256 with an optional salt (empty means zeros, per RFC 5869).
pub fn hkdf_sha256<const N: usize>(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> [u8; N] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; N];
    hk.expand_multi_info(info, &mut okm)
        .expect("AEA key lengths are far below the HKDF output limit");
    okm
}

/// AEA's HMAC: HMAC-SHA256(key, salt || data || u64le(len(salt))).
pub fn aea_hmac(key: &[u8], data: &[u8], salt: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    let mut salt_len = 0u64;
    for part in salt {
        mac.update(part);
        salt_len += part.len() as u64;
    }
    mac.update(data);
    mac.update(&salt_len.to_le_bytes());
    mac.finalize().into_bytes().into()
}

/// Constant-time comparison of an AEA HMAC with its expected value.
pub fn aea_hmac_matches(key: &[u8], data: &[u8], salt: &[&[u8]], expected: &[u8]) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    let mut salt_len = 0u64;
    for part in salt {
        mac.update(part);
        salt_len += part.len() as u64;
    }
    mac.update(data);
    mac.update(&salt_len.to_le_bytes());
    mac.verify_slice(expected).is_ok()
}

/// A derived `mac key (32) | AES key (32) | CTR IV (16)` triple.
pub struct KeyMaterial(pub [u8; 80]);

impl KeyMaterial {
    pub fn mac_key(&self) -> &[u8] {
        &self.0[..32]
    }

    /// Decrypt (or encrypt) `data` in place with AES-256-CTR.
    pub fn apply_ctr(&self, data: &mut [u8]) {
        let mut cipher = Aes256Ctr::new(self.0[32..64].into(), self.0[64..80].into());
        cipher.apply_keystream(data);
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        // A plain assignment of zeros is a dead store the compiler may drop.
        crate::secret::wipe(&mut self.0);
    }
}

/// Parse a raw 32-byte symmetric key given as hex, base64, or 32 raw bytes.
/// `text` may be the content of a key file or a command-line argument.
pub fn parse_symmetric_key(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() == 32 && std::str::from_utf8(bytes).is_err() {
        return Ok(bytes.try_into().unwrap());
    }
    let text = std::str::from_utf8(bytes)
        .context("AEA key is neither 32 raw bytes nor text")?
        .trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("base64:"))
        .unwrap_or(text);
    let decoded = crate::secret::SecretBytes::new(
        if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..32)
                .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(text))
                .context("AEA key is not 64 hex digits or base64")?
        },
    );
    ensure!(
        decoded.expose().len() == 32,
        "AEA symmetric key must be 32 bytes, got {}",
        decoded.expose().len()
    );
    Ok(decoded.expose().try_into().unwrap())
}

/// Read a key argument: a path to a key file if it exists, otherwise the text itself.
pub fn load_symmetric_key(argument: &str) -> Result<[u8; 32]> {
    // A literal key is never reinterpreted as a path (callers that confine
    // key files to a root rely on this).
    if let Ok(key) = parse_symmetric_key(argument.as_bytes()) {
        return Ok(key);
    }
    let path = Path::new(argument);
    if argument.len() < 4096 && path.is_file() {
        let bytes = crate::secret::SecretBytes::new(read_key_file(
            path,
            4096,
            "AEA key file is larger than 4 KiB",
        )?);
        // A file with exactly 32 bytes is a raw key, even if it is valid UTF-8.
        if let Ok(key) = <[u8; 32]>::try_from(bytes.expose()) {
            return Ok(key);
        }
        return parse_symmetric_key(bytes.expose());
    }
    parse_symmetric_key(argument.as_bytes())
}

/// Load a P-256 private key from a PEM file (PKCS#8 or SEC1 `EC PRIVATE KEY`).
pub fn load_p256_private_key(path: &Path) -> Result<p256::SecretKey> {
    use p256::pkcs8::DecodePrivateKey;
    let bytes = crate::secret::SecretBytes::new(read_key_file(
        path,
        64 * 1024,
        "private key file is larger than 64 KiB",
    )?);
    let text = std::str::from_utf8(bytes.expose()).context("the AEA private key is not UTF-8")?;
    if let Ok(key) = p256::SecretKey::from_pkcs8_pem(text) {
        return Ok(key);
    }
    p256::SecretKey::from_sec1_pem(text)
        .ok()
        .context("private key is not a PEM PKCS#8 or SEC1 P-256 key")
}

fn read_key_file(path: &Path, maximum: u64, too_large: &str) -> Result<Vec<u8>> {
    let resolved = path.canonicalize().context("resolving AEA key file")?;
    let file =
        crate::source_index::open_checked(&resolved, false).context("opening AEA key file")?;
    ensure!(file.metadata()?.len() <= maximum, "{too_large}");
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .context("reading AEA key file")?;
    ensure!(bytes.len() as u64 <= maximum, "{too_large}");
    Ok(bytes)
}

const HPKE_KEM_P256: u16 = 0x0010;
const HPKE_KDF_SHA256: u16 = 0x0001;
/// AEAD identifiers of RFC 9180 section 7.3.
pub const HPKE_AES128_GCM: u16 = 0x0001;
pub const HPKE_AES256_GCM: u16 = 0x0002;

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    input.extend_from_slice(b"HPKE-v1");
    input.extend_from_slice(suite);
    input.extend_from_slice(label);
    input.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &input);
    // The input holds the (shared-secret) key material: clear it.
    crate::secret::wipe(&mut input);
    prk.into()
}

fn labeled_expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let length = (out.len() as u16).to_be_bytes();
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("PRK has the hash length");
    hk.expand_multi_info(&[&length, b"HPKE-v1", suite, label, info], out)
        .expect("HPKE output lengths are small");
}

/// RFC 9180 base-mode `Open` for DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256,
/// sequence number 0, with AES-128-GCM or AES-256-GCM.
pub fn hpke_open_p256(
    recipient: &p256::SecretKey,
    enc: &[u8],
    aead_id: u16,
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    ensure!(
        enc.len() == 65 && enc[0] == 4,
        "HPKE encapsulated key is not an uncompressed P-256 point"
    );
    let ephemeral = p256::PublicKey::from_sec1_bytes(enc)
        .ok()
        .context("HPKE encapsulated key is not on P-256")?;
    let shared = p256::ecdh::diffie_hellman(recipient.to_nonzero_scalar(), ephemeral.as_affine());
    let recipient_public = recipient.public_key().to_sec1_point(false);
    // DHKEM ExtractAndExpand.
    let kem_suite = [
        b'K',
        b'E',
        b'M',
        (HPKE_KEM_P256 >> 8) as u8,
        HPKE_KEM_P256 as u8,
    ];
    let eae_prk = labeled_extract(&kem_suite, b"", b"eae_prk", shared.raw_secret_bytes());
    let mut kem_context = Vec::with_capacity(130);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(recipient_public.as_bytes());
    let mut shared_secret = [0u8; 32];
    labeled_expand(
        &kem_suite,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut shared_secret,
    );
    // Key schedule, mode_base.
    let mut suite = b"HPKE".to_vec();
    for id in [HPKE_KEM_P256, HPKE_KDF_SHA256, aead_id] {
        suite.extend_from_slice(&id.to_be_bytes());
    }
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let mut context = vec![0u8];
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret =
        crate::secret::Secret::new(labeled_extract(&suite, &shared_secret, b"secret", b""));
    crate::secret::wipe(&mut shared_secret);
    let mut eae_prk = eae_prk;
    crate::secret::wipe(&mut eae_prk);
    let mut nonce = [0u8; 12];
    labeled_expand(&suite, secret.expose(), b"base_nonce", &context, &mut nonce);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let opened = match aead_id {
        HPKE_AES128_GCM => {
            let key = crate::secret::Secret::new({
                let mut key = [0u8; 16];
                labeled_expand(&suite, secret.expose(), b"key", &context, &mut key);
                key
            });
            aes_gcm::Aes128Gcm::new_from_slice(key.expose())?.decrypt(&nonce.into(), payload)
        }
        HPKE_AES256_GCM => {
            let key = crate::secret::Secret::new({
                let mut key = [0u8; 32];
                labeled_expand(&suite, secret.expose(), b"key", &context, &mut key);
                key
            });
            aes_gcm::Aes256Gcm::new_from_slice(key.expose())?.decrypt(&nonce.into(), payload)
        }
        other => bail!("HPKE AEAD {other:#06x} is not supported"),
    };
    opened.ok().context(
        "HPKE open failed: the private key does not match the archive's key wrap or the wrap was altered",
    )
}

/// The `com.apple.wkms.fcs-response` auth-data value: an HPKE-wrapped archive key.
#[derive(Debug)]
pub struct FcsResponse {
    pub enc: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

pub fn parse_fcs_response(value: &[u8]) -> Result<FcsResponse> {
    #[derive(serde::Deserialize)]
    struct Raw {
        #[serde(rename = "enc-request")]
        enc_request: String,
        #[serde(rename = "wrapped-key")]
        wrapped_key: String,
    }
    ensure!(
        value.len() <= 64 * 1024,
        "fcs-response is larger than 64 KiB"
    );
    let raw: Raw = serde_json::from_slice(trim_nul(value))
        .context("fcs-response is not the expected JSON object")?;
    let engine = base64::engine::general_purpose::STANDARD;
    Ok(FcsResponse {
        enc: engine
            .decode(raw.enc_request.trim())
            .context("fcs-response enc-request is not base64")?,
        wrapped_key: engine
            .decode(raw.wrapped_key.trim())
            .context("fcs-response wrapped-key is not base64")?,
    })
}

fn trim_nul(value: &[u8]) -> &[u8] {
    let end = value.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    &value[..end]
}

/// Unwrap the 32-byte archive key from an fcs-response with the recipient key.
pub fn unwrap_fcs_key(response: &FcsResponse, recipient: &p256::SecretKey) -> Result<[u8; 32]> {
    let key = crate::secret::SecretBytes::new(hpke_open_p256(
        recipient,
        &response.enc,
        HPKE_AES256_GCM,
        b"",
        b"",
        &response.wrapped_key,
    )?);
    ensure!(
        key.expose().len() == 32,
        "unwrapped AEA key is {} bytes, not 32",
        key.expose().len()
    );
    Ok(key.expose().try_into().unwrap())
}

/// Test-only HPKE `Seal` (base mode, sequence 0) for building fixtures with
/// generated keys. Mirrors [`hpke_open_p256`].
#[doc(hidden)]
pub fn hpke_seal_p256_for_tests(
    recipient: &p256::PublicKey,
    ephemeral: &p256::SecretKey,
    plaintext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let enc = ephemeral
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
    let kem_suite = [b'K', b'E', b'M', 0x00, 0x10];
    let eae_prk = labeled_extract(&kem_suite, b"", b"eae_prk", shared.raw_secret_bytes());
    let mut kem_context = enc.clone();
    kem_context.extend_from_slice(recipient.to_sec1_point(false).as_bytes());
    let mut shared_secret = [0u8; 32];
    labeled_expand(
        &kem_suite,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut shared_secret,
    );
    let suite = b"HPKE\x00\x10\x00\x01\x00\x02".to_vec();
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", b"");
    let mut context = vec![0u8];
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite, &shared_secret, b"secret", b"");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    labeled_expand(&suite, &secret, b"key", &context, &mut key);
    labeled_expand(&suite, &secret, b"base_nonce", &context, &mut nonce);
    let sealed = aes_gcm::Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(&nonce.into(), plaintext)
        .unwrap();
    (enc, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9180 appendix A.3.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    /// AES-128-GCM, base mode, sequence number 0.
    #[test]
    fn rfc9180_a31_p256_base_mode_opens() {
        let sk = p256::SecretKey::from_slice(&hex(
            "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        ))
        .unwrap();
        let enc = hex(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325
             ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        );
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let aad = hex("436f756e742d30");
        let ct = hex(
            "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f
             9076ac232e3ab2523f39513434",
        );
        let pt = hpke_open_p256(&sk, &enc, HPKE_AES128_GCM, &info, &aad, &ct).unwrap();
        assert_eq!(
            pt,
            hex("4265617574792069732074727574682c20747275746820626561757479")
        );
        // Wrong aad or a flipped ciphertext bit is an explicit failure.
        assert!(hpke_open_p256(&sk, &enc, HPKE_AES128_GCM, &info, b"x", &ct).is_err());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(hpke_open_p256(&sk, &enc, HPKE_AES128_GCM, &info, &aad, &bad).is_err());
    }

    #[test]
    fn aes256_gcm_seal_and_open_round_trip_with_generated_keys() {
        let recipient = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let ephemeral = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let (enc, sealed) =
            hpke_seal_p256_for_tests(&recipient.public_key(), &ephemeral, &[0x42; 32]);
        let response = FcsResponse {
            enc,
            wrapped_key: sealed,
        };
        assert_eq!(unwrap_fcs_key(&response, &recipient).unwrap(), [0x42; 32]);
        let other = p256::SecretKey::from_slice(&[8u8; 32]).unwrap();
        assert!(unwrap_fcs_key(&response, &other).is_err());
    }

    #[test]
    fn symmetric_keys_parse_from_hex_base64_and_raw() {
        let key = [0xabu8; 32];
        let hex_text: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_symmetric_key(hex_text.as_bytes()).unwrap(), key);
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(parse_symmetric_key(b64.as_bytes()).unwrap(), key);
        assert_eq!(parse_symmetric_key(&key).unwrap(), key);
        assert!(parse_symmetric_key(b"abcd").is_err());
    }

    #[test]
    fn aea_key_files_accept_raw_bytes_and_enforce_size_limits() -> Result<()> {
        let staging = crate::store::Materialization::new(
            &std::env::temp_dir().join("zword-test-aea-key-files"),
        )?;
        let path = staging.directory().join("key");
        let raw = [b'A'; 32];
        std::fs::write(&path, raw)?;
        assert_eq!(load_symmetric_key(path.to_str().unwrap())?, raw);
        std::fs::write(&path, vec![0; 4097])?;
        let error = load_symmetric_key(path.to_str().unwrap()).unwrap_err();
        assert!(error.to_string().contains("larger than 4 KiB"));
        std::fs::write(&path, vec![0; 64 * 1024 + 1])?;
        let error = load_p256_private_key(&path).err().unwrap();
        assert!(error.to_string().contains("larger than 64 KiB"));
        Ok(())
    }

    #[test]
    fn fcs_response_parses_json() {
        let parsed = parse_fcs_response(br#"{"enc-request":"AAEC","wrapped-key":"AwQ="}"#).unwrap();
        assert_eq!(parsed.enc, [0, 1, 2]);
        assert_eq!(parsed.wrapped_key, [3, 4]);
        assert!(parse_fcs_response(b"not json").is_err());
    }
}
