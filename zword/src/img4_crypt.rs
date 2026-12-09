//! Image4 payload encryption state and user-keyed decryption.
//!
//! An IM4P whose payload is followed by a keybag (KBAG) is encrypted with
//! AES-CBC. Each keybag entry holds an IV and key wrapped by the device's
//! GID key: type 1 is the production keybag and type 2 the development one.
//! The wrapped values are reported as observed bytes. Without the unwrapped
//! IV and key the payload stays encrypted: this module never attempts to
//! recover, guess or search for keys. When the user supplies an IV and key,
//! the payload is decrypted and accepted only when the plaintext is a
//! recognized format (and, if compressed, expands with its own integrity
//! check). A wrong key therefore yields an explicit failed state instead of
//! bytes that would be analysed as code.

use std::io::Cursor;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::{
    im4m_der::{self, hex},
    img4::{self, Img4ComponentKind, Img4CompressionSignature},
    img4_crypt_aes::Aes,
    img4_decode::{self, DecodeOutcome, DecodedPayload},
    secret::SecretBytes,
};

/// Largest IM4P accepted for in-memory decryption.
pub const MAX_ENCRYPTED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_KEYBAGS: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub struct Keybag {
    pub index: usize,
    /// Keybag type as recorded: 1 production, 2 development.
    pub kind: u64,
    pub kind_name: &'static str,
    /// GID-wrapped IV, hexadecimal, as stored in the IM4P.
    pub wrapped_iv: String,
    /// GID-wrapped key, hexadecimal, as stored in the IM4P.
    pub wrapped_key: String,
    pub key_bits: u32,
}

#[derive(Debug, Serialize)]
pub struct EncryptionReport {
    /// `encrypted`, `plaintext`, or `unknown` when a keybag field exists but
    /// its layout is not recognized.
    pub state: &'static str,
    pub component_type: String,
    pub description: Option<String>,
    pub payload_offset: u64,
    pub payload_length: u64,
    pub keybags: Vec<Keybag>,
    pub compression_signature: Option<Img4CompressionSignature>,
    pub note: &'static str,
}

/// Report whether the IM4P in `bytes` is encrypted, with its keybags.
pub fn encryption_state(bytes: &[u8]) -> Result<EncryptionReport> {
    let info = img4::inspect_range(&mut Cursor::new(bytes), 0, bytes.len() as u64, 64)?;
    let mut keybags = Vec::new();
    let mut keybag_field = false;
    for component in &info.components {
        if component.kind != Img4ComponentKind::Keybag {
            continue;
        }
        keybag_field = true;
        let start = component.offset as usize;
        let end = start + component.length as usize;
        keybags = parse_keybags(&bytes[start..end]).unwrap_or_default();
    }
    let state = match (keybag_field, keybags.is_empty()) {
        (false, _) => "plaintext",
        (true, false) => "encrypted",
        (true, true) => "unknown",
    };
    Ok(EncryptionReport {
        state,
        component_type: info.payload.component_type,
        description: info.payload.description,
        payload_offset: info.payload.offset,
        payload_length: info.payload.length,
        keybags,
        compression_signature: if keybag_field {
            None
        } else {
            info.payload.compression_signature
        },
        note: if keybag_field {
            "The payload is AES-CBC ciphertext. Keybag IV and key are wrapped by the device GID key \
             and cannot be used directly. Supply an unwrapped IV+key to decrypt; keys are never \
             searched for or recovered."
        } else {
            "No keybag: the payload bytes are stored in plaintext."
        },
    })
}

/// Parse the keybag field (an OCTET STRING holding a SEQUENCE of entries).
fn parse_keybags(field: &[u8]) -> Result<Vec<Keybag>> {
    let octets = im4m_der::read_at(field, 0)?;
    let inner = octets
        .octets()
        .context("keybag field is not an OCTET STRING")?;
    let sequence = im4m_der::read_at(inner, 0)?;
    ensure!(sequence.is_sequence(), "keybag list is not a SEQUENCE");
    let mut keybags = Vec::new();
    for (index, entry) in sequence.children().enumerate() {
        ensure!(index < MAX_KEYBAGS, "too many keybag entries");
        let entry = entry?;
        ensure!(entry.is_sequence(), "keybag entry is not a SEQUENCE");
        let mut fields = entry.children();
        let kind = fields
            .next()
            .context("keybag type missing")??
            .unsigned()
            .context("keybag type is not an INTEGER")?;
        let iv = fields
            .next()
            .context("keybag IV missing")??
            .octets()
            .context("keybag IV is not an OCTET STRING")?;
        let key = fields
            .next()
            .context("keybag key missing")??
            .octets()
            .context("keybag key is not an OCTET STRING")?;
        ensure!(iv.len() == 16, "keybag IV is not 16 bytes");
        ensure!(
            matches!(key.len(), 16 | 24 | 32),
            "keybag key length is not an AES key size"
        );
        keybags.push(Keybag {
            index,
            kind,
            kind_name: match kind {
                1 => "production",
                2 => "development",
                _ => "unknown",
            },
            wrapped_iv: hex(iv),
            wrapped_key: hex(key),
            key_bits: key.len() as u32 * 8,
        });
    }
    Ok(keybags)
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DecryptOutcome {
    Decrypted(DecryptedPayload),
    Failed {
        reason: &'static str,
        detail: String,
    },
    Unsupported {
        reason: &'static str,
    },
}

#[derive(Debug, Serialize)]
pub struct DecryptedPayload {
    pub cipher: String,
    pub payload_offset: u64,
    pub payload_length: u64,
    /// Bytes after the last whole AES block, stored unencrypted.
    pub unencrypted_tail_bytes: u64,
    /// What the plaintext was recognized as, from its own magic bytes.
    pub plaintext_kind: &'static str,
    /// Whether the first AES block (the only block an IV affects in CBC)
    /// was checked by the recognized magic. False for iBoot-family and SEP
    /// images, whose banner/marker lies past block 0: a wrong IV with the
    /// right key would corrupt the first 16 bytes undetected.
    pub iv_verified: bool,
    /// Explicit caveats about what could not be verified.
    pub warnings: Vec<&'static str>,
    /// Present when the plaintext was a compressed stream that was expanded.
    pub decoded: Option<DecodedPayload>,
    pub output_length: u64,
}

/// Split user text `IV || KEY` (hex) into a 16-byte IV and an AES key.
/// The parsed bytes live only in buffers that are cleared on drop, and no
/// error message repeats any part of the text.
pub fn parse_iv_key(text: &str) -> Result<([u8; 16], SecretBytes)> {
    const MAX: usize = 48;
    let text = text.trim();
    let text = text.strip_prefix("0x").unwrap_or(text);
    // Reserved once: pushes below never reallocate (and so never leave a
    // stale copy of the key in freed memory).
    let mut bytes = SecretBytes::new(Vec::with_capacity(MAX));
    let mut high = None;
    let mut digits = 0_usize;
    for character in text.bytes() {
        if matches!(character, b' ' | b':' | b'-') {
            continue;
        }
        let value = (character as char)
            .to_digit(16)
            .context("IV+key text holds a character that is not a hex digit")?
            as u8;
        digits += 1;
        match high.take() {
            None => high = Some(value),
            Some(high) => {
                ensure!(
                    bytes.expose().len() < MAX,
                    "IV+key must be 16 bytes of IV followed by a 16, 24 or 32 byte AES key \
                     (more than {MAX} bytes given)"
                );
                bytes.push(high << 4 | value);
            }
        }
    }
    ensure!(
        digits % 2 == 0,
        "IV+key hex text has an odd number of digits"
    );
    let length = bytes.expose().len();
    ensure!(
        matches!(length, 32 | 40 | 48),
        "IV+key must be 16 bytes of IV followed by a 16, 24 or 32 byte AES key ({length} bytes given)"
    );
    let mut key = SecretBytes::new(Vec::with_capacity(length - 16));
    for &byte in &bytes.expose()[16..] {
        key.push(byte);
    }
    Ok((bytes.expose()[..16].try_into().unwrap(), key))
}

/// Decrypt the payload of the IM4P in `bytes` with a user-supplied IV and
/// key, then expand it if it is compressed. `output` receives the final
/// plaintext only on success.
///
/// The payload is decrypted inside the input's own allocation (no second
/// copy), and an expansion is reserved once at its declared size: one call
/// holds the input plus at most `maximum_output_bytes`.
pub fn decrypt(
    bytes: Vec<u8>,
    iv: &[u8; 16],
    key: &[u8],
    maximum_output_bytes: u64,
    output: &mut Vec<u8>,
) -> Result<DecryptOutcome> {
    ensure!(
        bytes.len() as u64 <= MAX_ENCRYPTED_BYTES,
        "IM4P exceeds the {MAX_ENCRYPTED_BYTES}-byte decryption limit"
    );
    let info = img4::inspect_range(&mut Cursor::new(&bytes), 0, bytes.len() as u64, 64)?;
    let Some(aes) = Aes::new(key) else {
        return Ok(DecryptOutcome::Unsupported {
            reason: "aes_key_length_unsupported",
        });
    };
    if !info.payload.keybag_present {
        return Ok(DecryptOutcome::Unsupported {
            reason: "im4p_has_no_keybag",
        });
    }
    let start = info.payload.offset as usize;
    let mut plaintext = bytes;
    plaintext.truncate(start + info.payload.length as usize);
    plaintext.drain(..start);
    aes.cbc_decrypt(iv, &mut plaintext);
    let tail = plaintext.len() % 16;
    let kind = recognize_plaintext(&plaintext);
    let cipher = format!("aes-{}-cbc", aes.key_bits());
    let Some(kind) = kind else {
        return Ok(DecryptOutcome::Failed {
            reason: "decrypted_payload_unrecognized",
            detail: "The decrypted bytes match no known payload format (complzss, LZFSE, \
                     Mach-O, iBoot/SecureROM banner, SEP firmware, DeviceTree, trust cache). \
                     The IV or key is most likely wrong; nothing was published."
                .to_owned(),
        });
    };
    let decoded = match kind {
        "complzss" | "lzfse" => {
            let mut compressed = plaintext.as_slice();
            if kind == "complzss" && compressed.len() >= 20 {
                // Whole-block encryption pads the stream; trim to the declared end.
                let declared = u32::from_be_bytes(compressed[16..20].try_into().unwrap()) as usize;
                let end = 384 + declared;
                if end <= compressed.len() && compressed.len() - end < 16 {
                    compressed = &compressed[..end];
                }
            }
            let mut expanded = Vec::new();
            let signature = if kind == "complzss" {
                Img4CompressionSignature::Complzss
            } else {
                Img4CompressionSignature::Lzfse
            };
            if let Some(declared) = img4_decode::declared_expanded_length(
                compressed,
                signature,
                info.payload.declared_uncompressed_length,
            ) {
                if declared > maximum_output_bytes {
                    return Ok(DecryptOutcome::Failed {
                        reason: "decrypted_stream_not_expandable",
                        detail: "im4p_expanded_length_exceeds_limit".to_owned(),
                    });
                }
                if expanded.try_reserve_exact(declared as usize).is_err() {
                    return Ok(DecryptOutcome::Failed {
                        reason: "decrypted_stream_not_expandable",
                        detail: "im4p_expanded_length_exceeds_limit".to_owned(),
                    });
                }
            }
            match img4_decode::decode_plaintext(
                compressed,
                info.payload.declared_compression_version,
                info.payload.declared_uncompressed_length,
                maximum_output_bytes,
                &mut expanded,
            ) {
                Ok(DecodeOutcome::Decoded(decoded)) => {
                    *output = expanded;
                    Some(decoded)
                }
                Ok(DecodeOutcome::Unsupported { reason }) => {
                    return Ok(DecryptOutcome::Failed {
                        reason: "decrypted_stream_not_expandable",
                        detail: reason.to_owned(),
                    });
                }
                Err(error) => {
                    return Ok(DecryptOutcome::Failed {
                        reason: "decrypted_stream_corrupt",
                        detail: format!(
                            "{error:#}. The compressed stream failed its integrity checks; the \
                             IV or key is most likely wrong."
                        ),
                    });
                }
            }
        }
        _ => {
            ensure!(
                plaintext.len() as u64 <= maximum_output_bytes,
                "decrypted payload exceeds the output limit"
            );
            *output = plaintext;
            None
        }
    };
    // In CBC an IV error corrupts only plaintext block 0. Every recognized
    // kind except iBoot-family banners and SEP markers checks magic bytes
    // inside block 0, so only those two leave the IV unverified.
    let iv_verified = !matches!(kind, "iboot_family" | "sep_firmware");
    let warnings = if iv_verified {
        Vec::new()
    } else {
        vec![
            "first_block_unverified: the recognized banner or marker lies past the first 16 \
             bytes, so a wrong IV with the right key would corrupt bytes 0..16 (the reset \
             vector) without detection",
        ]
    };
    Ok(DecryptOutcome::Decrypted(DecryptedPayload {
        cipher,
        payload_offset: info.payload.offset,
        payload_length: info.payload.length,
        unencrypted_tail_bytes: tail as u64,
        plaintext_kind: kind,
        iv_verified,
        warnings,
        decoded,
        output_length: output.len() as u64,
    }))
}

/// Recognize a plaintext payload by its own magic bytes.
pub fn recognize_plaintext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"complzss") {
        return Some("complzss");
    }
    if [b"bvx1", b"bvx2", b"bvx-", b"bvxn"]
        .iter()
        .any(|magic| bytes.starts_with(*magic))
    {
        return Some("lzfse");
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce"
        )
    {
        return Some("macho");
    }
    if crate::iboot::identify_banner(bytes).is_some() {
        return Some("iboot_family");
    }
    if crate::sep::looks_like_sep_firmware(bytes) {
        return Some("sep_firmware");
    }
    if crate::devicetree::looks_like_devicetree(bytes) {
        return Some("devicetree");
    }
    if crate::trustcache::looks_like_trustcache(bytes) {
        return Some("trust_cache");
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag];
        let length = value.len();
        if length < 128 {
            encoded.push(length as u8);
        } else {
            let bytes = (length as u32).to_be_bytes();
            let first = bytes.iter().position(|&byte| byte != 0).unwrap();
            encoded.push(0x80 | (4 - first) as u8);
            encoded.extend_from_slice(&bytes[first..]);
        }
        encoded.extend_from_slice(value);
        encoded
    }

    /// An IM4P of `kind` with `payload` and optional keybag entries.
    pub(crate) fn im4p(
        kind: &[u8; 4],
        payload: &[u8],
        keybags: &[(u8, [u8; 16], Vec<u8>)],
    ) -> Vec<u8> {
        let mut value = der(0x16, b"IM4P");
        value.extend(der(0x16, kind));
        value.extend(der(0x16, b"test"));
        value.extend(der(0x04, payload));
        if !keybags.is_empty() {
            let mut entries = Vec::new();
            for (kind, iv, key) in keybags {
                let mut entry = der(0x02, &[*kind]);
                entry.extend(der(0x04, iv));
                entry.extend(der(0x04, key));
                entries.extend(der(0x30, &entry));
            }
            value.extend(der(0x04, &der(0x30, &entries)));
        }
        der(0x30, &value)
    }

    fn iboot_plaintext() -> Vec<u8> {
        let mut image = vec![0_u8; 0x400];
        image[..4].copy_from_slice(&0x1400_0100_u32.to_le_bytes());
        image[0x200..0x200 + 9].copy_from_slice(b"iBoot for");
        image[0x200 + 9..0x200 + 46].copy_from_slice(b" j42d, Copyright 2007-2015, Apple Inc");
        image[0x280..0x280 + 15].copy_from_slice(b"iBoot-2817.1.94");
        image.extend([0xaa; 5]);
        image
    }

    #[test]
    fn reports_keybags_and_decrypts_only_with_the_right_key() -> Result<()> {
        // Key and IV for this fixture only. The keybag stores unrelated bytes,
        // as a real GID-wrapped keybag would.
        let iv: [u8; 16] = *b"0123456789abcdef";
        let key: Vec<u8> = (0..32).collect();
        let plaintext = iboot_plaintext();
        let mut ciphertext = plaintext.clone();
        Aes::new(&key).unwrap().cbc_encrypt(&iv, &mut ciphertext);
        assert_ne!(ciphertext[0x200..0x209], plaintext[0x200..0x209]);
        let file = im4p(
            b"ibot",
            &ciphertext,
            &[
                (1, [0x11; 16], vec![0x22; 32]),
                (2, [0x33; 16], vec![0x44; 32]),
            ],
        );
        let report = encryption_state(&file)?;
        assert_eq!(report.state, "encrypted");
        assert_eq!(report.keybags.len(), 2);
        assert_eq!(report.keybags[0].kind_name, "production");
        assert_eq!(report.keybags[1].kind_name, "development");
        assert_eq!(report.keybags[0].wrapped_iv, "11".repeat(16));
        assert_eq!(report.keybags[1].wrapped_key, "44".repeat(32));
        assert_eq!(report.keybags[0].key_bits, 256);

        let mut output = Vec::new();
        let DecryptOutcome::Decrypted(result) =
            decrypt(file.clone(), &iv, &key, 1 << 20, &mut output)?
        else {
            anyhow::bail!("expected a decrypted payload");
        };
        assert_eq!(output, plaintext);
        assert_eq!(result.plaintext_kind, "iboot_family");
        assert_eq!(result.unencrypted_tail_bytes, 5);
        assert_eq!(result.cipher, "aes-256-cbc");

        let mut wrong = key.clone();
        wrong[31] ^= 1;
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(file.clone(), &iv, &wrong, 1 << 20, &mut output)?,
            DecryptOutcome::Failed {
                reason: "decrypted_payload_unrecognized",
                ..
            }
        ));
        assert!(output.is_empty());
        let (parsed_iv, parsed_key) = parse_iv_key(&format!("{}{}", hex(&iv), hex(&key)))?;
        assert_eq!(parsed_iv, iv);
        assert_eq!(parsed_key.expose(), key.as_slice());
        assert!(parse_iv_key("00").is_err());

        let plain = im4p(b"ibot", &plaintext, &[]);
        assert_eq!(encryption_state(&plain)?.state, "plaintext");
        assert!(matches!(
            decrypt(plain.clone(), &iv, &key, 1 << 20, &mut output)?,
            DecryptOutcome::Unsupported {
                reason: "im4p_has_no_keybag"
            }
        ));
        Ok(())
    }

    #[test]
    fn decrypts_and_expands_complzss_and_rejects_a_wrong_key_by_checksum() -> Result<()> {
        // complzss vector from img4_decode tests: tokens from blacktop/lzss
        // Compress, Adler-32 from Go's hash/adler32 ("    ABABABAB" x3).
        let tokens = b"\x06\xed\xf1AB\xf2\xf3\xee\xff\x00\x03";
        let mut payload = vec![0; 384];
        payload[..8].copy_from_slice(b"complzss");
        payload[8..12].copy_from_slice(&0x8730_07a5u32.to_be_bytes());
        payload[12..16].copy_from_slice(&36u32.to_be_bytes());
        payload[16..20].copy_from_slice(&(tokens.len() as u32).to_be_bytes());
        payload[20..24].copy_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(tokens);
        payload.resize(400, 0); // whole-block padding, as an encrypted payload carries
        let iv = [7_u8; 16];
        let key: Vec<u8> = (100..116).collect();
        let mut ciphertext = payload.clone();
        Aes::new(&key).unwrap().cbc_encrypt(&iv, &mut ciphertext);
        let file = im4p(b"krnl", &ciphertext, &[(1, [0; 16], vec![0; 16])]);
        let mut output = Vec::new();
        let DecryptOutcome::Decrypted(result) =
            decrypt(file.clone(), &iv, &key, 1 << 20, &mut output)?
        else {
            anyhow::bail!("expected decrypted complzss");
        };
        assert_eq!(output, b"    ABABABAB".repeat(3));
        assert_eq!(result.cipher, "aes-128-cbc");
        assert_eq!(result.decoded.unwrap().adler32, Some(0x8730_07a5));

        // Flip one ciphertext bit in the token block: the header still
        // decrypts, the stream does not verify.
        let mut damaged = ciphertext.clone();
        damaged[384] ^= 0x40;
        let file = im4p(b"krnl", &damaged, &[(1, [0; 16], vec![0; 16])]);
        let mut output = Vec::new();
        let outcome = decrypt(file.clone(), &iv, &key, 1 << 20, &mut output)?;
        assert!(
            matches!(outcome, DecryptOutcome::Failed { .. }),
            "{outcome:?}"
        );
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn a_wrong_iv_is_flagged_where_block_zero_has_no_magic() -> Result<()> {
        // CBC: P0 = D(C0) ^ IV, so a wrong IV changes exactly bytes 0..16.
        let iv = [9_u8; 16];
        let key: Vec<u8> = (0..32).collect();
        let plaintext = iboot_plaintext();
        let mut ciphertext = plaintext.clone();
        Aes::new(&key).unwrap().cbc_encrypt(&iv, &mut ciphertext);
        let file = im4p(b"ibot", &ciphertext, &[(1, [0; 16], vec![0; 32])]);

        let mut output = Vec::new();
        let DecryptOutcome::Decrypted(right) =
            decrypt(file.clone(), &iv, &key, 1 << 20, &mut output)?
        else {
            anyhow::bail!("expected decrypted iBoot");
        };
        assert!(!right.iv_verified);
        assert_eq!(right.warnings.len(), 1);

        let mut wrong_iv = iv;
        wrong_iv[0] ^= 0x80;
        let mut output = Vec::new();
        let DecryptOutcome::Decrypted(wrong) =
            decrypt(file.clone(), &wrong_iv, &key, 1 << 20, &mut output)?
        else {
            anyhow::bail!("banner past block 0 still matches");
        };
        // Exactly byte 0 differs (0x80 flipped), everything else is intact,
        // and the result says the first block was not verified.
        assert_eq!(output[0], plaintext[0] ^ 0x80);
        assert_eq!(output[1..], plaintext[1..]);
        assert!(!wrong.iv_verified);

        // complzss keeps its magic in block 0: a wrong IV fails outright.
        let mut payload = vec![0; 400];
        payload[..8].copy_from_slice(b"complzss");
        let mut ciphertext = payload.clone();
        Aes::new(&key).unwrap().cbc_encrypt(&iv, &mut ciphertext);
        let file = im4p(b"krnl", &ciphertext, &[(1, [0; 16], vec![0; 32])]);
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(file.clone(), &wrong_iv, &key, 1 << 20, &mut output)?,
            DecryptOutcome::Failed {
                reason: "decrypted_payload_unrecognized",
                ..
            }
        ));
        Ok(())
    }
}
