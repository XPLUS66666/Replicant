//! Byte patterns with wildcard bytes and nibble masks, and their matcher.

use anyhow::{Result, bail, ensure};

/// Longest pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;
/// Longest pattern text accepted, in bytes.
pub const MAX_PATTERN_TEXT: usize = 4096;

/// A sequence of `(value, mask)` bytes: a byte `b` matches when
/// `b & mask == value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytePattern {
    values: Vec<u8>,
    masks: Vec<u8>,
    /// Index of the fully fixed byte the scan looks for first.
    anchor: Option<usize>,
}

fn nibble(byte: u8) -> Option<(u8, u8)> {
    match byte {
        b'?' => Some((0, 0)),
        b'0'..=b'9' => Some((byte - b'0', 0xf)),
        b'a'..=b'f' => Some((byte - b'a' + 10, 0xf)),
        b'A'..=b'F' => Some((byte - b'A' + 10, 0xf)),
        _ => None,
    }
}

/// How common a byte value is in code and data, coarsely: the anchor is the
/// fixed byte with the lowest rank.
fn rank(byte: u8) -> u8 {
    match byte {
        0x00 => 9,
        0xff => 8,
        0x48 | 0x8b | 0x89 | 0x0f | 0xe8 | 0x24 | 0x20 | 0x01 | 0x4c => 6,
        0x02..=0x10 | 0x40..=0x4f | 0x80..=0x8f | 0xf0..=0xfe => 4,
        b'a'..=b'z' => 3,
        _ => 1,
    }
}

impl BytePattern {
    /// Parse hex text: two characters per byte, `?` for a free nibble,
    /// optional spaces, commas or `0x` prefixes between bytes.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= MAX_PATTERN_TEXT,
            "byte pattern text must be at most {MAX_PATTERN_TEXT} bytes"
        );
        let mut values = Vec::new();
        let mut masks = Vec::new();
        for token in text.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            let token = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(token);
            if token.is_empty() {
                continue;
            }
            ensure!(
                token.len().is_multiple_of(2),
                "byte pattern token `{token}` has an odd number of hex digits; write two \
                 characters per byte, `??` for any byte"
            );
            for pair in token.as_bytes().chunks_exact(2) {
                let (Some((high, high_mask)), Some((low, low_mask))) =
                    (nibble(pair[0]), nibble(pair[1]))
                else {
                    bail!("byte pattern token `{token}` is not hexadecimal; use 0-9, a-f and `?`");
                };
                ensure!(
                    values.len() < MAX_PATTERN_BYTES,
                    "byte pattern must be at most {MAX_PATTERN_BYTES} bytes"
                );
                values.push(high << 4 | low);
                masks.push(high_mask << 4 | low_mask);
            }
        }
        Self::from_parts(values, masks)
    }

    /// A pattern of fixed bytes.
    pub fn literal(bytes: &[u8]) -> Result<Self> {
        Self::from_parts(bytes.to_vec(), vec![0xff; bytes.len()])
    }

    fn from_parts(values: Vec<u8>, masks: Vec<u8>) -> Result<Self> {
        ensure!(!values.is_empty(), "byte pattern is empty");
        ensure!(
            values.len() <= MAX_PATTERN_BYTES,
            "byte pattern must be at most {MAX_PATTERN_BYTES} bytes"
        );
        ensure!(
            masks.iter().any(|mask| *mask != 0),
            "byte pattern has no fixed nibble: every position matches"
        );
        let anchor = (0..values.len())
            .filter(|index| masks[*index] == 0xff)
            .min_by_key(|index| (rank(values[*index]), *index));
        Ok(Self {
            values,
            masks,
            anchor,
        })
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// True when no byte or nibble is free.
    pub fn is_literal(&self) -> bool {
        self.masks.iter().all(|mask| *mask == 0xff)
    }

    /// The pattern in canonical text: lower-case hex, `?` for a free nibble.
    pub fn text(&self) -> String {
        let mut text = String::with_capacity(self.values.len() * 3);
        for (value, mask) in self.values.iter().zip(&self.masks) {
            if !text.is_empty() {
                text.push(' ');
            }
            for shift in [4, 0] {
                if (mask >> shift) & 0xf == 0 {
                    text.push('?');
                } else {
                    text.push(char::from_digit(u32::from((value >> shift) & 0xf), 16).unwrap());
                }
            }
        }
        text
    }

    fn matches_at(&self, window: &[u8]) -> bool {
        window
            .iter()
            .zip(&self.values)
            .zip(&self.masks)
            .all(|((byte, value), mask)| byte & mask == *value)
    }

    /// Call `hit` with the offset of every match in `buffer`, in order.
    /// `hit` returns false to stop.
    pub fn find_all(&self, buffer: &[u8], mut hit: impl FnMut(usize) -> bool) {
        let length = self.values.len();
        if buffer.len() < length {
            return;
        }
        let last = buffer.len() - length;
        let Some(anchor) = self.anchor else {
            for start in 0..=last {
                if self.matches_at(&buffer[start..start + length]) && !hit(start) {
                    return;
                }
            }
            return;
        };
        let wanted = self.values[anchor];
        // Positions of the anchor byte for starts 0..=last.
        let haystack = &buffer[anchor..=anchor + last];
        let mut base = 0;
        const BLOCK: usize = 32;
        while base < haystack.len() {
            let end = (base + BLOCK).min(haystack.len());
            let block = &haystack[base..end];
            // No early exit, so the comparison vectorizes.
            let any = block
                .iter()
                .fold(false, |any, byte| any | (*byte == wanted));
            if any {
                for (index, byte) in block.iter().enumerate() {
                    if *byte == wanted {
                        let start = base + index;
                        if self.matches_at(&buffer[start..start + length]) && !hit(start) {
                            return;
                        }
                    }
                }
            }
            base = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(pattern: &str, buffer: &[u8]) -> Vec<usize> {
        let pattern = BytePattern::parse(pattern).unwrap();
        let mut hits = Vec::new();
        pattern.find_all(buffer, |at| {
            hits.push(at);
            true
        });
        hits
    }

    #[test]
    fn parses_wildcards_and_nibble_masks() {
        let pattern = BytePattern::parse("48 8b ?? 05 4? ?f").unwrap();
        assert_eq!(pattern.len(), 6);
        assert_eq!(pattern.text(), "48 8b ?? 05 4? ?f");
        assert!(!pattern.is_literal());
        assert_eq!(
            BytePattern::parse("488B??05").unwrap().text(),
            "48 8b ?? 05"
        );
        assert_eq!(BytePattern::parse("0x48,0x8b").unwrap().text(), "48 8b");
    }

    #[test]
    fn rejects_malformed_patterns() {
        for bad in ["", "  ", "4", "48 8", "zz", "?? ??", "4g", "48 8b ?"] {
            assert!(BytePattern::parse(bad).is_err(), "{bad:?}");
        }
        let long = "00 ".repeat(MAX_PATTERN_BYTES + 1);
        assert!(BytePattern::parse(&long).is_err());
        assert!(BytePattern::parse(&"00 ".repeat(MAX_PATTERN_BYTES)).is_ok());
        assert!(BytePattern::parse(&"0".repeat(MAX_PATTERN_TEXT + 2)).is_err());
    }

    #[test]
    fn finds_every_match_including_overlaps_and_edges() {
        assert_eq!(all("aa aa", &[0xaa, 0xaa, 0xaa, 0x00, 0xaa]), [0, 1]);
        assert_eq!(all("01 ?? 03", &[1, 2, 3, 1, 9, 3, 1, 3]), [0, 3]);
        assert_eq!(all("4? 8b", &[0x48, 0x8b, 0x4c, 0x8b, 0x58, 0x8b]), [0, 2]);
        assert_eq!(all("?8 8b", &[0x48, 0x8b, 0x4c, 0x8b, 0x58, 0x8b]), [0, 4]);
        assert_eq!(all("ff", &[]), [] as [usize; 0]);
        assert_eq!(all("ff ff", &[0xff]), [] as [usize; 0]);
        // A buffer longer than one comparison block, matches at both ends.
        let mut buffer = vec![0_u8; 200];
        buffer[0] = 7;
        buffer[1] = 9;
        buffer[100] = 7;
        buffer[101] = 9;
        buffer[198] = 7;
        buffer[199] = 9;
        assert_eq!(all("07 09", &buffer), [0, 100, 198]);
        assert_eq!(all("?7 09", &buffer), [0, 100, 198]);
    }

    #[test]
    fn matcher_agrees_with_a_naive_scan() {
        // Deterministic pseudo-random bytes with a small alphabet.
        let mut state = 0x1234_5678_u32;
        let buffer: Vec<u8> = (0..5000)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                ((state >> 16) % 4) as u8
            })
            .collect();
        for pattern in ["00 01", "03 ?? 03", "0? 02 01", "01 01 01", "?1 00"] {
            let parsed = BytePattern::parse(pattern).unwrap();
            let naive: Vec<usize> = (0..=buffer.len() - parsed.len())
                .filter(|start| parsed.matches_at(&buffer[*start..start + parsed.len()]))
                .collect();
            assert_eq!(all(pattern, &buffer), naive, "{pattern}");
        }
    }

    #[test]
    fn stops_when_the_callback_says_so() {
        let pattern = BytePattern::parse("00").unwrap();
        let mut seen = 0;
        pattern.find_all(&[0; 100], |_| {
            seen += 1;
            seen < 3
        });
        assert_eq!(seen, 3);
    }
}
