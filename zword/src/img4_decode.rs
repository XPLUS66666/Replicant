//! Bounded expansion of recognized plaintext IM4P payloads.

use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::img4::{Img4CompressionSignature, Img4Payload, inspect_range};

const LZSS_HEADER_LENGTH: u64 = 384;
const MAX_EXPANDED_LENGTH: u64 = 1024 * 1024 * 1024;
const MAX_LZFSE_LENGTH: u64 = 2 * MAX_EXPANDED_LENGTH;
const WINDOW_LENGTH: usize = 4096;
const WINDOW_MASK: usize = WINDOW_LENGTH - 1;
const INITIAL_WINDOW_POSITION: usize = WINDOW_LENGTH - 18;

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DecodeOutcome {
    Decoded(DecodedPayload),
    Unsupported { reason: &'static str },
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedPayload {
    pub codec: Img4CompressionSignature,
    pub compressed_offset: u64,
    pub compressed_length: u64,
    pub expanded_length: u64,
    pub adler32: Option<u32>,
}

/// Expand the payload from an exact IMG4 or IM4P source range. The writer may
/// receive bytes before validation completes. Publish only a successful decode.
pub fn decode_range<R: Read + Seek, W: Write>(
    source: &mut R,
    offset: u64,
    length: u64,
    maximum_output_bytes: u64,
    output: &mut W,
) -> Result<DecodeOutcome> {
    let info = inspect_range(source, offset, length, 64)?;
    if info.payload.keybag_present {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_keybag_present",
        });
    }
    if info.metadata_partial || info.components_truncated {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_metadata_partial",
        });
    }
    match info.payload.compression_signature {
        Some(Img4CompressionSignature::Complzss) => {
            decode_complzss(source, &info.payload, maximum_output_bytes, output)
        }
        Some(Img4CompressionSignature::Lzfse) => {
            decode_lzfse(source, &info.payload, maximum_output_bytes, output)
        }
        None => Ok(DecodeOutcome::Unsupported {
            reason: "im4p_compression_unrecognized",
        }),
    }
}

/// The expanded size a compressed `payload` declares, read before decoding
/// so a caller can refuse or reserve it once: the complzss header field, or
/// the IM4P DER metadata for LZFSE. `None` when it is not present.
pub fn declared_expanded_length(
    payload: &[u8],
    signature: Img4CompressionSignature,
    declared_uncompressed_length: Option<u64>,
) -> Option<u64> {
    match signature {
        Img4CompressionSignature::Complzss => payload
            .get(12..16)
            .map(|field| u64::from(u32::from_be_bytes(field.try_into().unwrap()))),
        Img4CompressionSignature::Lzfse => declared_uncompressed_length,
    }
}

/// Expand a compressed payload already held in memory, such as one that
/// `img4_crypt` decrypted with a user-supplied key. The DER compression
/// metadata of the enclosing IM4P is passed in. Same checks as `decode_range`.
pub fn decode_plaintext<W: Write>(
    bytes: &[u8],
    declared_compression_version: Option<u64>,
    declared_uncompressed_length: Option<u64>,
    maximum_output_bytes: u64,
    output: &mut W,
) -> Result<DecodeOutcome> {
    let signature = if bytes.starts_with(b"complzss") {
        Img4CompressionSignature::Complzss
    } else if [b"bvx1", b"bvx2", b"bvx-", b"bvxn"]
        .iter()
        .any(|magic| bytes.starts_with(*magic))
    {
        Img4CompressionSignature::Lzfse
    } else {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_compression_unrecognized",
        });
    };
    let payload = Img4Payload {
        component_type: String::new(),
        description: None,
        offset: 0,
        length: bytes.len() as u64,
        keybag_present: false,
        compression_signature: Some(signature),
        declared_compression_version,
        declared_uncompressed_length,
    };
    let mut source = io::Cursor::new(bytes);
    match signature {
        Img4CompressionSignature::Complzss => {
            decode_complzss(&mut source, &payload, maximum_output_bytes, output)
        }
        Img4CompressionSignature::Lzfse => {
            decode_lzfse(&mut source, &payload, maximum_output_bytes, output)
        }
    }
}

fn decode_lzfse<R: Read + Seek, W: Write>(
    source: &mut R,
    payload: &Img4Payload,
    maximum_output_bytes: u64,
    output: &mut W,
) -> Result<DecodeOutcome> {
    let (Some(1), Some(expected_length)) = (
        payload.declared_compression_version,
        payload.declared_uncompressed_length,
    ) else {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_lzfse_requires_version_one_size_metadata",
        });
    };
    if expected_length > MAX_EXPANDED_LENGTH.min(maximum_output_bytes) {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_expanded_length_exceeds_limit",
        });
    }
    if payload.length > MAX_LZFSE_LENGTH {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_compressed_length_exceeds_limit",
        });
    }
    source.seek(SeekFrom::Start(payload.offset))?;
    let mut input = source.take(payload.length);
    let mut bounded_output = BoundedOutput {
        remaining: expected_length,
        inner: output,
    };
    let (compressed_length, expanded_length) = lzfse_rust::LzfseRingDecoder::default()
        .decode(&mut input, &mut bounded_output)
        .context("decoding IM4P LZFSE stream")?;
    ensure!(
        compressed_length == payload.length,
        "IM4P LZFSE stream did not consume the payload range"
    );
    ensure!(
        expanded_length == expected_length && bounded_output.remaining == 0,
        "IM4P LZFSE expanded size disagrees with DER metadata"
    );
    Ok(DecodeOutcome::Decoded(DecodedPayload {
        codec: Img4CompressionSignature::Lzfse,
        compressed_offset: payload.offset,
        compressed_length,
        expanded_length,
        adler32: None,
    }))
}

struct BoundedOutput<'a, W> {
    remaining: u64,
    inner: &'a mut W,
}

impl<W: Write> Write for BoundedOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IM4P LZFSE stream exceeds declared expanded size",
            ));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn decode_complzss<R: Read + Seek, W: Write>(
    source: &mut R,
    payload: &Img4Payload,
    maximum_output_bytes: u64,
    output: &mut W,
) -> Result<DecodeOutcome> {
    // Apple's BootX kernel header and img4tool's complzss writer both place the
    // token stream after the 384-byte header.
    let available = payload
        .length
        .checked_sub(LZSS_HEADER_LENGTH)
        .context("truncated IM4P complzss header")?;
    source.seek(SeekFrom::Start(payload.offset))?;
    let mut header = [0; LZSS_HEADER_LENGTH as usize];
    source.read_exact(&mut header)?;
    ensure!(&header[..8] == b"complzss", "IM4P complzss magic changed");
    let expected_adler = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let expanded_length = u64::from(u32::from_be_bytes(header[12..16].try_into().unwrap()));
    let compressed_length = u64::from(u32::from_be_bytes(header[16..20].try_into().unwrap()));
    ensure!(
        compressed_length <= available,
        "IM4P complzss stream exceeds payload range"
    );
    if compressed_length != available {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_complzss_payload_suffix",
        });
    }
    if let Some(declared) = payload.declared_uncompressed_length {
        ensure!(
            declared == expanded_length,
            "IM4P complzss size disagrees with DER metadata"
        );
    }
    if expanded_length > MAX_EXPANDED_LENGTH.min(maximum_output_bytes) {
        return Ok(DecodeOutcome::Unsupported {
            reason: "im4p_expanded_length_exceeds_limit",
        });
    }
    let compressed_offset = payload
        .offset
        .checked_add(LZSS_HEADER_LENGTH)
        .context("IM4P complzss offset overflows")?;
    let mut input = BufReader::new(source.take(compressed_length));
    let adler32 = decode_lzss(&mut input, expanded_length, expected_adler, output)?;
    Ok(DecodeOutcome::Decoded(DecodedPayload {
        codec: Img4CompressionSignature::Complzss,
        compressed_offset,
        compressed_length,
        expanded_length,
        adler32: Some(adler32),
    }))
}

fn decode_lzss<R: Read, W: Write>(
    input: &mut BufReader<std::io::Take<R>>,
    expanded_length: u64,
    expected_adler: u32,
    output: &mut W,
) -> Result<u32> {
    // Okumura LZSS initializes only the history before the initial cursor.
    // Reject references to uninitialized history, including mid-token reads.
    let mut history = [b' '; WINDOW_LENGTH];
    let mut position = INITIAL_WINDOW_POSITION;
    let mut remaining = expanded_length;
    let mut flags = 0;
    let mut flag_bits = 0;
    let mut pending = [0; 4096];
    let mut pending_length = 0;
    let mut adler = (1, 0);
    while remaining != 0 {
        if flag_bits == 0 {
            input
                .read_exact(std::slice::from_mut(&mut flags))
                .context("reading IM4P LZSS flags")?;
            flag_bits = 8;
        }
        let mut token = [0; 2];
        let literal = flags & 1 != 0;
        let token_length = if literal { 1 } else { 2 };
        input
            .read_exact(&mut token[..token_length])
            .context("reading IM4P LZSS token")?;
        flags >>= 1;
        flag_bits -= 1;

        let match_start = usize::from(token[0]) | (usize::from(token[1] & 0xf0) << 4);
        let count = if literal { 1 } else { (token[1] & 0x0f) + 3 };
        ensure!(
            u64::from(count) <= remaining,
            "IM4P LZSS token exceeds expanded length"
        );
        for displacement in 0..usize::from(count) {
            let byte = if literal {
                token[0]
            } else {
                let index = (match_start + displacement) & WINDOW_MASK;
                ensure!(
                    expanded_length - remaining >= 18 || index < position,
                    "IM4P LZSS token references uninitialized history"
                );
                history[index]
            };
            history[position] = byte;
            position = (position + 1) & WINDOW_MASK;
            remaining -= 1;
            pending[pending_length] = byte;
            pending_length += 1;
            if pending_length == pending.len() {
                update_adler(&mut adler, &pending);
                output.write_all(&pending)?;
                pending_length = 0;
            }
        }
    }
    ensure!(
        input.get_ref().limit() == 0 && input.buffer().is_empty(),
        "IM4P LZSS stream extends beyond expanded length"
    );
    update_adler(&mut adler, &pending[..pending_length]);
    let adler32 = (adler.1 << 16) | adler.0;
    ensure!(adler32 == expected_adler, "IM4P complzss Adler-32 mismatch");
    output.write_all(&pending[..pending_length])?;
    Ok(adler32)
}

fn update_adler(adler: &mut (u32, u32), bytes: &[u8]) {
    // At most 4096 additions keep both accumulators within u32.
    for &byte in bytes {
        adler.0 += u32::from(byte);
        adler.1 += adler.0;
    }
    adler.0 %= 65_521;
    adler.1 %= 65_521;
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const PAYLOAD_PROPERTIES: &[u8] = b"\xa0\x0a\x30\x08\x16\x04PAYP\x31\x00";

    fn im4p(payload: &[u8], fields: &[u8]) -> Vec<u8> {
        fn der(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut result = vec![tag];
            match value.len() {
                0..=127 => result.push(value.len() as u8),
                128..=255 => result.extend([0x81, value.len() as u8]),
                _ => {
                    result.push(0x82);
                    result.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
                }
            }
            result.extend_from_slice(value);
            result
        }

        let mut contents = b"\x16\x04IM4P\x16\x04krnl\x16\x00".to_vec();
        contents.extend(der(4, payload));
        contents.extend_from_slice(fields);
        der(0x30, &contents)
    }

    fn decode(bytes: &[u8], max: u64, output: &mut Vec<u8>) -> Result<DecodeOutcome> {
        decode_range(&mut Cursor::new(bytes), 0, bytes.len() as u64, max, output)
    }

    fn complzss_vector() -> Vec<u8> {
        // Tokens from blacktop/lzss Compress; checksum from Go's hash/adler32.
        let tokens = b"\x06\xed\xf1AB\xf2\xf3\xee\xff\x00\x03";
        let mut payload = vec![0; LZSS_HEADER_LENGTH as usize];
        payload[..8].copy_from_slice(b"complzss");
        payload[8..12].copy_from_slice(&0x8730_07a5u32.to_be_bytes());
        payload[12..16].copy_from_slice(&36u32.to_be_bytes());
        payload[16..20].copy_from_slice(&(tokens.len() as u32).to_be_bytes());
        payload[20..24].copy_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(tokens);
        payload
    }

    #[test]
    fn expands_complzss_at_an_embedded_source_offset() -> Result<()> {
        let payload = complzss_vector();
        let wrapper = im4p(&payload, &[]);
        let mut bytes = vec![0; 23];
        bytes.extend_from_slice(&wrapper);
        bytes.extend_from_slice(b"outside");
        let mut source = Cursor::new(bytes.as_slice());
        let mut output = Vec::new();
        let DecodeOutcome::Decoded(result) =
            decode_range(&mut source, 23, wrapper.len() as u64, 36, &mut output)?
        else {
            anyhow::bail!("expected decoded complzss vector");
        };
        assert_eq!(output, b"    ABABABAB".repeat(3));
        assert_eq!(result.adler32, Some(0x8730_07a5));
        assert_eq!(result.expanded_length, 36);
        let start = result.compressed_offset as usize;
        let end = start + result.compressed_length as usize;
        assert_eq!(&bytes[start..end], &payload[LZSS_HEADER_LENGTH as usize..]);
        assert_eq!(end, 23 + wrapper.len());
        Ok(())
    }

    #[test]
    fn rejects_malformed_complzss_and_never_writes_beyond_the_limit() -> Result<()> {
        let payload = complzss_vector();
        let mut output = Vec::new();
        assert!(matches!(
            decode(&im4p(&payload, &[]), 35, &mut output)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_expanded_length_exceeds_limit"
            }
        ));
        for (offset, byte) in [(8, 0), (15, 35), (19, 250), (384, 1), (385, 0xee)] {
            let mut invalid = payload.clone();
            invalid[offset] = byte;
            assert!(
                decode(&im4p(&invalid, &[]), 36, &mut output).is_err(),
                "offset {offset}"
            );
        }
        let mut with_suffix = payload;
        with_suffix.push(0);
        assert!(matches!(
            decode(&im4p(&with_suffix, &[]), 36, &mut output)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_complzss_payload_suffix"
            }
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn refuses_keybags_and_unclassified_fields_even_with_a_valid_stream() -> Result<()> {
        let payload = complzss_vector();
        let mut keybag = b"\x04\x3b\x30\x39\x30\x37\x02\x01\x01\x04\x10".to_vec();
        keybag.extend([0; 16]);
        keybag.extend(b"\x04\x20");
        keybag.extend([0; 32]);
        keybag.extend(PAYLOAD_PROPERTIES);
        let mut output = Vec::new();
        assert!(matches!(
            decode(&im4p(&payload, &keybag), 36, &mut output)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_keybag_present"
            }
        ));
        assert!(matches!(
            decode(&im4p(&payload, b"\x04\x02\x04\x00"), 36, &mut output)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_metadata_partial"
            }
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn refuses_ambiguous_or_malformed_payload_properties() -> Result<()> {
        let payload = complzss_vector();
        let mut output = Vec::new();
        let repeated = PAYLOAD_PROPERTIES.repeat(2);
        for fields in [
            repeated.as_slice(),
            b"\xa0\x0a\x30\x08\x16\x04NOPE\x31\x00",
            b"\xa0\x0a\x30\x08\x16\x04PAYP\x30\x00",
            b"\xa0\x08\x30\x06\x16\x04PAYP",
        ] {
            assert!(matches!(
                decode(&im4p(&payload, fields), 36, &mut output)?,
                DecodeOutcome::Unsupported {
                    reason: "im4p_metadata_partial"
                }
            ));
        }
        let invalid_set_range = b"\xa0\x0a\x30\x08\x16\x04PAYP\x31\x01";
        assert!(decode(&im4p(&payload, invalid_set_range), 36, &mut output).is_err());
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn expands_apple_lzfse_vector_and_checks_frame_bounds() -> Result<()> {
        // Apple's lzfse CLI encoded 6144 bytes of repeated ABCD into one bvx2 block.
        let mut payload = vec![
            0x62, 0x76, 0x78, 0x32, 0x00, 0x18, 0x00, 0x00, 0x0c, 0x00, 0x30, 0x00, 0x00, 0x04,
            0x00, 0x70, 0x00, 0x40, 0x05, 0x2a, 0xfc, 0x0f, 0x00, 0x00, 0x8a, 0x00, 0x00, 0x00,
            0x23, 0xc0, 0x80, 0x0c, 0x8f, 0x00, 0x70, 0x08, 0x1c, 0x02, 0x00, 0x00, 0x87, 0x00,
            0x00, 0x00, 0x00, 0xf0, 0x18, 0x3c, 0x1a, 0x8f, 0x02, 0x3c, 0x0a,
        ];
        payload.resize(84, 0);
        payload.extend([0x8f, 0xce, 0xa3, 0xf3, 0xe8, 0x3c, 0x3a]);
        payload.resize(150, 0);
        payload.extend([0x27, 0xf2, 0x7f, 0xf0, 0x7f, 0]);
        payload.extend_from_slice(b"bvx$");
        let mut fields = b"\x30\x07\x02\x01\x01\x02\x02\x18\x00".to_vec();
        fields.extend(PAYLOAD_PROPERTIES);
        let mut output = Vec::new();
        let DecodeOutcome::Decoded(result) = decode(&im4p(&payload, &fields), 6144, &mut output)?
        else {
            anyhow::bail!("expected decoded LZFSE vector");
        };
        assert_eq!(result.codec, Img4CompressionSignature::Lzfse);
        assert_eq!(result.adler32, None);
        assert_eq!(output, b"ABCD".repeat(1536));
        output.clear();
        assert!(matches!(
            decode(&im4p(&payload, &[]), 6144, &mut output)?,
            DecodeOutcome::Unsupported { .. }
        ));
        assert!(matches!(
            decode(&im4p(&payload, &fields), 6143, &mut output)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_expanded_length_exceeds_limit"
            }
        ));
        assert!(output.is_empty());
        let short = b"\x30\x07\x02\x01\x01\x02\x02\x17\xff";
        assert!(decode(&im4p(&payload, short), 6144, &mut output).is_err());
        assert!(output.len() <= 6143);
        payload.push(0);
        assert!(decode(&im4p(&payload, &fields), 6144, &mut output).is_err());
        Ok(())
    }
}
