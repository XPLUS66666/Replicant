//! One bounded reader for LEB128 integers in untrusted input.
//!
//! Every reader takes the bytes at the integer and returns the value with
//! the number of bytes it occupies, or says why there is none:
//!
//! * [`LebError::Truncated`]: the input ends inside the integer. A partial
//!   value is never returned.
//! * [`LebError::Overflow`]: the encoding is longer than the type allows
//!   (ten bytes for 64 bits, five for 32), or its last byte carries bits
//!   the type has no room for. The value is refused, not cut down.
//!
//! No shift is by a decoded amount, and every shift is checked, so no input
//! reaches a shift of the type's width.
//!
//! Padded encodings (`0x80 0x00` for zero) are accepted while they stay
//! within the length limit: assemblers and linkers emit them where a field
//! is sized before its value is known (DWARF augmentation lengths, Mach-O
//! bind and rebase opcodes), so refusing them would refuse real files.

use std::fmt;

/// Why no integer was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LebError {
    /// The input ends before the integer does.
    Truncated,
    /// The integer does not fit its type, or runs past the longest encoding
    /// of that type.
    Overflow,
}

impl fmt::Display for LebError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Truncated => "truncated LEB128",
            Self::Overflow => "LEB128 overflows its type",
        })
    }
}

impl std::error::Error for LebError {}

/// Longest encoding of a 64-bit integer: nine bytes of seven bits and one
/// byte with the last bit.
pub(crate) const MAX_BYTES_64: usize = 10;
/// Longest encoding of a 32-bit integer: four bytes of seven bits and one
/// byte with the last four bits.
pub(crate) const MAX_BYTES_32: usize = 5;

/// An unsigned LEB128 integer of at most `bits` bits in at most `max_bytes`.
fn unsigned(bytes: &[u8], bits: u32, max_bytes: usize) -> Result<(u64, usize), LebError> {
    let mut value = 0_u64;
    for (index, &byte) in bytes.iter().take(max_bytes).enumerate() {
        let low = u64::from(byte & 0x7f);
        let shift = 7 * index as u32;
        // Bits of this byte that would land at or above the type's width.
        let room = bits.saturating_sub(shift);
        if room < 7 && low >> room != 0 {
            return Err(LebError::Overflow);
        }
        value |= low.checked_shl(shift).ok_or(LebError::Overflow)?;
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(if bytes.len() >= max_bytes {
        LebError::Overflow
    } else {
        LebError::Truncated
    })
}

/// An unsigned LEB128 integer that fits 64 bits, with its encoded length.
pub(crate) fn uleb64(bytes: &[u8]) -> Result<(u64, usize), LebError> {
    unsigned(bytes, 64, MAX_BYTES_64)
}

/// An unsigned LEB128 integer that fits 32 bits, with its encoded length.
#[allow(dead_code)] // The readers still to be moved onto this module need it.
pub(crate) fn uleb32(bytes: &[u8]) -> Result<(u32, usize), LebError> {
    let (value, length) = unsigned(bytes, 32, MAX_BYTES_32)?;
    Ok((value as u32, length))
}

/// A signed LEB128 integer that fits 64 bits, with its encoded length.
pub(crate) fn sleb64(bytes: &[u8]) -> Result<(i64, usize), LebError> {
    let mut value = 0_u64;
    for (index, &byte) in bytes.iter().take(MAX_BYTES_64).enumerate() {
        let low = u64::from(byte & 0x7f);
        let shift = 7 * index as u32;
        // The tenth byte holds bit 63 and six copies of the sign: anything
        // but all zeros or all ones does not fit.
        if index == MAX_BYTES_64 - 1 && low != 0 && low != 0x7f {
            return Err(LebError::Overflow);
        }
        value |= low.checked_shl(shift).ok_or(LebError::Overflow)?;
        if byte & 0x80 == 0 {
            let used = shift + 7;
            if byte & 0x40 != 0
                && let Some(sign) = u64::MAX.checked_shl(used)
            {
                value |= sign;
            }
            return Ok((value as i64, index + 1));
        }
    }
    Err(if bytes.len() >= MAX_BYTES_64 {
        LebError::Overflow
    } else {
        LebError::Truncated
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_unsigned(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn encode_signed(mut value: i64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            if done {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    #[test]
    fn unsigned_values_round_trip_with_their_length() {
        for value in [
            0,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            u64::from(u32::MAX),
            1 << 62,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut bytes = encode_unsigned(value);
            let length = bytes.len();
            assert!(length <= MAX_BYTES_64);
            // Bytes after the integer are not read.
            bytes.extend_from_slice(&[0xff, 0xff]);
            assert_eq!(uleb64(&bytes), Ok((value, length)), "{value:#x}");
        }
        assert_eq!(uleb64(&encode_unsigned(u64::MAX)).unwrap().1, 10);
    }

    #[test]
    fn signed_values_round_trip_with_their_length() {
        for value in [
            0,
            1,
            -1,
            63,
            64,
            -64,
            -65,
            i64::from(i32::MIN),
            i64::MAX,
            i64::MIN,
            i64::MIN + 1,
            -8,
        ] {
            let mut bytes = encode_signed(value);
            let length = bytes.len();
            assert!(length <= MAX_BYTES_64);
            bytes.push(0x80);
            assert_eq!(sleb64(&bytes), Ok((value, length)), "{value}");
        }
        assert_eq!(sleb64(&encode_signed(i64::MIN)).unwrap().1, 10);
    }

    #[test]
    fn truncated_input_never_yields_a_partial_value() {
        assert_eq!(uleb64(&[]), Err(LebError::Truncated));
        assert_eq!(sleb64(&[]), Err(LebError::Truncated));
        assert_eq!(uleb32(&[]), Err(LebError::Truncated));
        for length in 1..MAX_BYTES_64 {
            let bytes = vec![0xff; length];
            assert_eq!(uleb64(&bytes), Err(LebError::Truncated), "{length}");
            assert_eq!(sleb64(&bytes), Err(LebError::Truncated), "{length}");
        }
        for length in 1..MAX_BYTES_32 {
            assert_eq!(uleb32(&vec![0x80; length]), Err(LebError::Truncated));
        }
    }

    #[test]
    fn encodings_past_the_longest_are_refused() {
        // Eleven and more bytes, whatever follows.
        for length in [10, 11, 64, 4096] {
            assert_eq!(uleb64(&vec![0x80; length]), Err(LebError::Overflow));
            assert_eq!(sleb64(&vec![0x80; length]), Err(LebError::Overflow));
        }
        let mut eleven = vec![0x80; 10];
        eleven.push(0x00);
        assert_eq!(uleb64(&eleven), Err(LebError::Overflow));
        assert_eq!(sleb64(&eleven), Err(LebError::Overflow));
        assert_eq!(
            uleb32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
            Err(LebError::Overflow)
        );
    }

    #[test]
    fn bits_the_type_has_no_room_for_are_refused_not_dropped() {
        // The tenth byte of a u64 has room for one bit.
        let mut bytes = vec![0xff; 9];
        bytes.push(0x01);
        assert_eq!(uleb64(&bytes), Ok((u64::MAX, 10)));
        for last in [0x02, 0x03, 0x40, 0x7f] {
            *bytes.last_mut().unwrap() = last;
            assert_eq!(uleb64(&bytes), Err(LebError::Overflow), "{last:#x}");
        }
        // The fifth byte of a u32 has room for four.
        assert_eq!(uleb32(&[0xff, 0xff, 0xff, 0xff, 0x0f]), Ok((u32::MAX, 5)));
        assert_eq!(
            uleb32(&[0xff, 0xff, 0xff, 0xff, 0x1f]),
            Err(LebError::Overflow)
        );
        // The tenth byte of an i64 is all sign or no sign.
        let mut bytes = vec![0x80; 9];
        bytes.push(0x7f);
        assert_eq!(sleb64(&bytes), Ok((i64::MIN, 10)));
        *bytes.last_mut().unwrap() = 0x00;
        assert_eq!(sleb64(&bytes), Ok((0, 10)));
        for last in [0x01, 0x3f, 0x40, 0x41, 0x7e] {
            *bytes.last_mut().unwrap() = last;
            assert_eq!(sleb64(&bytes), Err(LebError::Overflow), "{last:#x}");
        }
    }

    #[test]
    fn padded_encodings_within_the_limit_are_values() {
        assert_eq!(uleb64(&[0x80, 0x00]), Ok((0, 2)));
        assert_eq!(uleb64(&[0x81, 0x80, 0x80, 0x00]), Ok((1, 4)));
        assert_eq!(sleb64(&[0xff, 0xff, 0x7f]), Ok((-1, 3)));
        assert_eq!(sleb64(&[0x80, 0x80, 0x00]), Ok((0, 3)));
        assert_eq!(uleb32(&[0x80, 0x80, 0x80, 0x80, 0x00]), Ok((0, 5)));
    }

    #[test]
    fn every_two_byte_input_is_a_value_or_a_stated_refusal() {
        for first in 0..=255_u8 {
            for second in 0..=255_u8 {
                let bytes = [first, second];
                match uleb64(&bytes) {
                    Ok((_, length)) => assert!(length == 1 || length == 2),
                    Err(error) => assert_eq!(error, LebError::Truncated),
                }
                match sleb64(&bytes) {
                    Ok((_, length)) => assert!(length == 1 || length == 2),
                    Err(error) => assert_eq!(error, LebError::Truncated),
                }
            }
        }
    }
}
