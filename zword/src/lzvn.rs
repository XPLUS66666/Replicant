//! Bounded LZVN decoder.
//!
//! LZVN is the byte-oriented LZ77 coder used by AppleFSCompression (decmpfs
//! types 7 and 8) and by `bvxn` blocks inside LZFSE streams. Opcode layouts
//! follow the public reference decoder shipped with Apple's open-source LZFSE
//! release (`lzvn_decode_base.c`):
//!
//! | opcode bits          | name  | literals | match length     | distance           |
//! |----------------------|-------|----------|------------------|--------------------|
//! | `LLMMMDDD D8`        | sml_d | `LL`     | `MMM + 3`        | 11 bits            |
//! | `101LLMMM DDDDDDMM D8` | med_d | `LL`   | `MMMMM + 3`      | 14 bits            |
//! | `LLMMM111 D16`       | lrg_d | `LL`     | `MMM + 3`        | 16 bits (LE)       |
//! | `LLMMM110`           | pre_d | `LL`     | `MMM + 3`        | previous           |
//! | `1111MMMM`           | sml_m | 0        | `MMMM`           | previous           |
//! | `11110000 M8`        | lrg_m | 0        | `M8 + 16`        | previous           |
//! | `1110LLLL`           | sml_l | `LLLL`   | 0                | -                  |
//! | `11100000 L8`        | lrg_l | `L8 + 16`| 0                | -                  |
//! | `00000110`           | eos   |          |                  |                    |
//! | `00001110`, `00010110` | nop |          |                  |                    |
//!
//! Every other opcode (`0x1e`-`0x3e` with low bits `110`, `0x70`-`0x7f`,
//! `0xd0`-`0xdf`) is undefined and rejected.

use std::fmt;

/// Why a stream was rejected. Output written before the error is discarded by callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LzvnError {
    /// The input ended inside an opcode, its literals, or before an end-of-stream marker.
    Truncated { input_offset: usize },
    /// An opcode that the format leaves undefined.
    UndefinedOpcode { input_offset: usize, opcode: u8 },
    /// A match distance of zero or one reaching before the start of the output.
    InvalidDistance {
        input_offset: usize,
        distance: usize,
    },
    /// Decoding would exceed the caller's output limit.
    OutputLimit { limit: usize },
}

impl fmt::Display for LzvnError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { input_offset } => {
                write!(out, "LZVN stream is truncated at input byte {input_offset}")
            }
            Self::UndefinedOpcode {
                input_offset,
                opcode,
            } => write!(
                out,
                "LZVN opcode {opcode:#04x} at input byte {input_offset} is undefined"
            ),
            Self::InvalidDistance {
                input_offset,
                distance,
            } => write!(
                out,
                "LZVN match distance {distance} at input byte {input_offset} is invalid"
            ),
            Self::OutputLimit { limit } => {
                write!(out, "LZVN output exceeds the {limit}-byte limit")
            }
        }
    }
}

impl std::error::Error for LzvnError {}

/// Result of a successful decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzvnDecoded {
    /// Input bytes consumed through the end-of-stream opcode.
    pub consumed: usize,
    /// Whether decoding stopped at an end-of-stream opcode (as opposed to the expected size).
    pub saw_end_of_stream: bool,
}

/// Decode `input` and append to `output`.
///
/// Decoding stops at the end-of-stream opcode, or as soon as `expected` output bytes have
/// been produced when `expected` is given (decmpfs chunks carry their size out of band).
/// Matches may reference any byte appended to `output` during this call, never bytes that
/// were already present.
pub fn decode(
    input: &[u8],
    output: &mut Vec<u8>,
    expected: Option<usize>,
    limit: usize,
) -> Result<LzvnDecoded, LzvnError> {
    let base = output.len();
    let mut pos = 0usize;
    let mut previous = 0usize;
    let done = |output: &Vec<u8>| expected.is_some_and(|size| output.len() - base >= size);
    let target = expected.map_or(limit, |size| size.min(limit));
    if expected.is_some_and(|size| size > limit) {
        return Err(LzvnError::OutputLimit { limit });
    }
    while !done(output) {
        let start = pos;
        let opcode = *input
            .get(pos)
            .ok_or(LzvnError::Truncated { input_offset: pos })?;
        let byte = |offset: usize| {
            input
                .get(start + offset)
                .copied()
                .ok_or(LzvnError::Truncated {
                    input_offset: start + offset,
                })
        };
        let (literals, length, distance, size): (usize, usize, Option<usize>, usize) = match opcode
        {
            0x06 => {
                return Ok(LzvnDecoded {
                    consumed: pos + 1,
                    saw_end_of_stream: true,
                });
            }
            0x0e | 0x16 => (0, 0, None, 1),
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => {
                return Err(LzvnError::UndefinedOpcode {
                    input_offset: start,
                    opcode,
                });
            }
            0xa0..=0xbf => {
                let b1 = usize::from(byte(1)?);
                let b2 = usize::from(byte(2)?);
                let literals = usize::from((opcode >> 3) & 3);
                let length = ((usize::from(opcode & 7) << 2) | (b1 & 3)) + 3;
                (literals, length, Some((b2 << 6) | (b1 >> 2)), 3)
            }
            0xe0 => (usize::from(byte(1)?) + 16, 0, None, 2),
            0xe1..=0xef => (usize::from(opcode & 0x0f), 0, None, 1),
            0xf0 => (0, usize::from(byte(1)?) + 16, Some(previous), 2),
            0xf1..=0xff => (0, usize::from(opcode & 0x0f), Some(previous), 1),
            _ => {
                let literals = usize::from(opcode >> 6);
                let length = usize::from((opcode >> 3) & 7) + 3;
                match opcode & 7 {
                    6 => (literals, length, Some(previous), 1),
                    7 => {
                        let distance = usize::from(u16::from_le_bytes([byte(1)?, byte(2)?]));
                        (literals, length, Some(distance), 3)
                    }
                    low => {
                        let distance = (usize::from(low) << 8) | usize::from(byte(1)?);
                        (literals, length, Some(distance), 2)
                    }
                }
            }
        };
        pos = start + size;
        if literals > 0 {
            let end = pos
                .checked_add(literals)
                .filter(|end| *end <= input.len())
                .ok_or(LzvnError::Truncated {
                    input_offset: input.len(),
                })?;
            let produced = output.len() - base;
            let take = literals.min(target.saturating_sub(produced));
            if take < literals && expected.is_none() {
                return Err(LzvnError::OutputLimit { limit });
            }
            output.extend_from_slice(&input[pos..pos + take]);
            pos = end;
            if done(output) {
                break;
            }
        }
        if length > 0 {
            let distance = distance.unwrap_or(previous);
            let produced = output.len() - base;
            if distance == 0 || distance > produced {
                return Err(LzvnError::InvalidDistance {
                    input_offset: start,
                    distance,
                });
            }
            previous = distance;
            let take = length.min(target.saturating_sub(produced));
            if take < length && expected.is_none() {
                return Err(LzvnError::OutputLimit { limit });
            }
            let from = output.len() - distance;
            if distance >= take {
                output.extend_from_within(from..from + take);
            } else {
                for index in 0..take {
                    let value = output[from + index];
                    output.push(value);
                }
            }
        } else if let Some(distance) = distance {
            previous = distance;
        }
    }
    Ok(LzvnDecoded {
        consumed: pos,
        saw_end_of_stream: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap a raw LZVN payload in the `bvxn` block framing that the independent
    /// `lzfse_rust` decoder accepts, so that both decoders see identical opcodes.
    fn lzfse_reference(payload: &[u8], raw: usize) -> Vec<u8> {
        let mut framed = b"bvxn".to_vec();
        framed.extend((raw as u32).to_le_bytes());
        framed.extend((payload.len() as u32).to_le_bytes());
        framed.extend(payload);
        framed.extend(b"bvx$");
        let mut output = Vec::new();
        lzfse_rust::decode_bytes(&framed, &mut output).unwrap();
        output
    }

    #[test]
    fn hand_assembled_opcodes_decode_per_the_reference_table() {
        // sml_l "abc", sml_d L=1 ('d') M=3+0 distance 4 => "abcd" + "abc"
        // pre_d L=0? (opcode 0x46 => L=1 M=3 previous) literal 'e' then "dab"? computed by hand:
        //   after "abcdabc" (len 7) literal 'e' -> "abcdabce", copy 3 from distance 4 -> "abce"[..3] = "abc"
        // sml_m 0xf2 => copy 2 from distance 4: output "...abceabc" ends with "eabc", take "ea"
        // nop 0x0e, then eos.
        let stream = [
            0xe3, b'a', b'b', b'c', // sml_l 3
            0x40, 0x04, b'd', // sml_d: L=1 M=3 D=4
            0x46, b'e', // pre_d: L=1 M=3 previous D=4
            0xf2, // sml_m: M=2 previous D=4
            0x0e, // nop
            0x06, 0, 0, 0, 0, 0, 0, 0, // eos with padding
        ];
        let mut out = Vec::new();
        let decoded = decode(&stream, &mut out, None, 1 << 20).unwrap();
        assert!(decoded.saw_end_of_stream);
        assert_eq!(decoded.consumed, 12);
        assert_eq!(out, b"abcdabceabcea");
        assert_eq!(lzfse_reference(&stream, out.len()), out);
    }

    #[test]
    fn medium_large_and_long_forms_match_the_independent_decoder() {
        // lrg_l: 16 + 252 = 268 literals
        let literals: Vec<u8> = (0..268u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut stream = vec![0xe0, (literals.len() - 16) as u8];
        stream.extend(&literals);
        // med_d: 101LLMMM DDDDDDMM DDDDDDDD, L=0, M=(0b111<<2|0b11)+3 = 34, D = 260
        let distance = 260usize;
        stream.extend([
            0xa7,
            (((distance & 0x3f) << 2) | 3) as u8,
            (distance >> 6) as u8,
        ]);
        // lrg_d: LLMMM111 with L=2 M=3+3=6, D=268 (LE). 0x9f stays below the med_d range.
        stream.extend([0b1001_1111, 0x0c, 0x01, b'x', b'y']);
        // lrg_m: 16 + 20 = 36 bytes from the previous distance
        stream.extend([0xf0, 20]);
        stream.extend([0x06, 0, 0, 0, 0, 0, 0, 0]);
        let mut out = Vec::new();
        decode(&stream, &mut out, None, 1 << 20).unwrap();
        assert_eq!(out.len(), 268 + 34 + 2 + 6 + 36);
        assert_eq!(&out[302..304], b"xy");
        assert_eq!(&out[304..310], &out[304 - 268..310 - 268]);
        assert_eq!(&out[268..268 + 34], &out[8..8 + 34]);
        assert_eq!(lzfse_reference(&stream, out.len()), out);
    }

    #[test]
    fn decodes_streams_from_an_independent_encoder() {
        // lzfse_rust encodes inputs between 20 bytes and 4 KiB as a single bvxn block.
        let text: Vec<u8> = b"RTKit syslog crashlog ioreport management "
            .iter()
            .cycle()
            .take(3_000)
            .enumerate()
            .map(|(i, b)| if i % 97 == 0 { b'#' } else { *b })
            .collect();
        let mut encoded = Vec::new();
        lzfse_rust::encode_bytes(&text, &mut encoded).unwrap();
        assert_eq!(&encoded[..4], b"bvxn");
        let payload_len = u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize;
        let payload = &encoded[12..12 + payload_len];
        let mut out = Vec::new();
        let decoded = decode(payload, &mut out, None, 1 << 20).unwrap();
        assert!(decoded.saw_end_of_stream);
        assert_eq!(out, text);
        let mut sized = Vec::new();
        decode(payload, &mut sized, Some(text.len()), 1 << 20).unwrap();
        assert_eq!(sized, text);
    }

    #[test]
    fn rejects_hostile_streams() {
        let mut out = Vec::new();
        assert!(matches!(
            decode(&[0x70], &mut out, None, 64),
            Err(LzvnError::UndefinedOpcode { opcode: 0x70, .. })
        ));
        assert!(matches!(
            decode(&[0xf3], &mut out, None, 64),
            Err(LzvnError::InvalidDistance { distance: 0, .. })
        ));
        assert!(matches!(
            decode(&[0xe1, b'a', 0x00, 0x05], &mut out, None, 64),
            Err(LzvnError::InvalidDistance { distance: 5, .. })
        ));
        assert!(matches!(
            decode(&[0xe5, b'a'], &mut out, None, 64),
            Err(LzvnError::Truncated { .. })
        ));
        assert!(matches!(
            decode(
                &[[0xef].as_slice(), &[b'z'; 15]].concat(),
                &mut Vec::new(),
                None,
                8
            ),
            Err(LzvnError::OutputLimit { limit: 8 })
        ));
        assert!(matches!(
            decode(&[0xe1, b'a'], &mut Vec::new(), None, 8),
            Err(LzvnError::Truncated { .. })
        ));
    }
}
