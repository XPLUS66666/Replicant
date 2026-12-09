//! Text found anywhere inside a long string run, and the data words that
//! point at it.
//!
//! The string index keeps the first [`crate::strings::MAX_TEXT_BYTES`] bytes
//! of each run. Some toolchains (Go above all) pack many string constants
//! into one long run with no separator, and code addresses each piece at
//! its own offset, so a query may sit kilobytes into a run. This module reads
//! the bytes of the long runs back from the image and searches them.
//!
//! The bytes and their addresses are observed. That a match is a string of
//! its own, where it ends, and that a data word equal to its address is a
//! pointer to it are inferred.

use crate::{
    image::{Image, MAX_MAPPED_BYTE_READ},
    strings::{Encoding, MAX_TEXT_BYTES, StringRow},
};

/// Long runs searched for one query.
pub const MAX_LONG_RUNS: usize = 65_536;
/// Bytes of one run searched. A longer run is searched up to here.
pub const MAX_RUN_BYTES: u64 = 1024 * 1024;
/// Bytes of all long runs searched for one query.
pub const MAX_SEARCH_BYTES: u64 = 64 * 1024 * 1024;
/// Matches counted for one query. Later ones are not counted.
pub const MAX_MATCHES: usize = 65_536;
/// Bytes of context returned before a match.
pub const CONTEXT_BEFORE_BYTES: usize = 32;
/// Data bytes read by one pointer scan.
pub const MAX_POINTER_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Slots kept per pointed-to address, and in all, per level.
pub const MAX_SLOTS_PER_TARGET: usize = 16;
pub const MAX_SLOTS: usize = 256;

/// One occurrence of the query inside a long run, past the run's stored
/// prefix.
#[derive(Debug, Clone)]
pub struct InsideRun {
    /// Position of the run in the slice of long rows searched.
    pub run: usize,
    /// Address of the first byte of the match.
    pub address: u64,
    /// Bytes from the run's start to the match.
    pub offset_in_run: u64,
    /// Bytes the match covers.
    pub match_bytes: u64,
    /// Text from the match on, at most [`MAX_TEXT_BYTES`] bytes and never
    /// past the run's end.
    pub text: String,
    /// Bytes of the run the text covers (twice its characters in UTF-16LE).
    pub text_bytes: u64,
    /// Up to [`CONTEXT_BEFORE_BYTES`] bytes of text before the match.
    pub before: String,
}

/// Why a search did not read every byte of every long run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchLimit {
    /// More long runs exist than [`MAX_LONG_RUNS`].
    RunCount,
    /// A run is longer than [`MAX_RUN_BYTES`]; its tail was not searched.
    RunBytes,
    /// [`MAX_SEARCH_BYTES`] were read.
    TotalBytes,
    /// More than [`MAX_MATCHES`] matches.
    MatchCount,
    /// A run's bytes could not be read back from the image.
    Unreadable,
}

#[derive(Debug, Default)]
pub struct Search {
    /// The matches from `skip` on, at most `room`.
    pub matches: Vec<InsideRun>,
    /// Matches counted in all.
    pub total: usize,
    pub bytes_read: u64,
    pub runs_searched: usize,
    pub limits: Vec<SearchLimit>,
}

impl Search {
    fn limit(&mut self, limit: SearchLimit) {
        if !self.limits.contains(&limit) {
            self.limits.push(limit);
        }
    }
}

/// Read up to `length` mapped bytes from `address`, in bounded reads.
fn read_run(image: &Image, address: u64, length: u64) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(length as usize);
    while (out.len() as u64) < length {
        let at = address.checked_add(out.len() as u64)?;
        let want = (length - out.len() as u64).min(MAX_MAPPED_BYTE_READ as u64) as usize;
        let read = image.read_mapped_prefix(at, want).ok()?;
        if read.bytes.is_empty() {
            return None;
        }
        out.extend_from_slice(&read.bytes);
    }
    Some(out)
}

fn fold(unit: u16, ignore_case: bool) -> u16 {
    if ignore_case && (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

/// Positions of `needle` in `haystack`, overlapping ones included, in order.
fn positions(haystack: &[u16], needle: &[u16], ignore_case: bool) -> impl Iterator<Item = usize> {
    let last = haystack.len().checked_sub(needle.len());
    (0..last.map_or(0, |last| last + 1)).filter(move |&at| {
        haystack[at..at + needle.len()]
            .iter()
            .zip(needle)
            .all(|(&have, &want)| fold(have, ignore_case) == want)
    })
}

/// Search the long runs `rows` (rows whose stored text is truncated) for
/// `needle`, past each run's stored prefix. `covered(start, end)` drops a
/// match another listing already shows. Matches are counted in run order;
/// those from `skip` on are kept, at most `room`. Letters are compared
/// ignoring ASCII case when `ignore_case` is set.
pub fn search(
    image: &Image,
    rows: &[StringRow],
    needle: &str,
    ignore_case: bool,
    skip: usize,
    room: usize,
    covered: impl Fn(u64, u64) -> bool,
) -> Search {
    let mut out = Search::default();
    if needle.is_empty() {
        return out;
    }
    for (run, row) in rows.iter().enumerate() {
        let Some(start) = row.address else { continue };
        if !row.text_truncated {
            continue;
        }
        if out.bytes_read >= MAX_SEARCH_BYTES {
            out.limit(SearchLimit::TotalBytes);
            break;
        }
        let mut length = row.byte_length;
        if length > MAX_RUN_BYTES {
            length = MAX_RUN_BYTES;
            out.limit(SearchLimit::RunBytes);
        }
        if length > MAX_SEARCH_BYTES - out.bytes_read {
            length = MAX_SEARCH_BYTES - out.bytes_read;
            out.limit(SearchLimit::TotalBytes);
        }
        let Some(bytes) = read_run(image, start, length) else {
            out.limit(SearchLimit::Unreadable);
            continue;
        };
        out.bytes_read += bytes.len() as u64;
        out.runs_searched += 1;
        let wide = row.encoding == Encoding::Utf16le;
        // Units: bytes of an 8-bit run, 16-bit units of a UTF-16LE run.
        let (units, unit_bytes): (Vec<u16>, u64) = if wide {
            (
                bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect(),
                2,
            )
        } else {
            (bytes.iter().map(|&byte| u16::from(byte)).collect(), 1)
        };
        let wanted: Vec<u16> = if wide {
            needle
                .encode_utf16()
                .map(|u| fold(u, ignore_case))
                .collect()
        } else {
            needle
                .bytes()
                .map(|b| fold(u16::from(b), ignore_case))
                .collect()
        };
        // Units of the run the stored prefix holds: a match inside it is
        // already the index row's own.
        let prefix = if wide {
            row.text.encode_utf16().count()
        } else {
            row.text.len()
        };
        // Matches do not overlap: a repeated character is one match per
        // query length, not one per byte.
        let mut free_from = 0_usize;
        for at in positions(&units, &wanted, ignore_case) {
            if at < free_from {
                continue;
            }
            free_from = at + wanted.len();
            if at + wanted.len() <= prefix {
                continue;
            }
            let address = start + at as u64 * unit_bytes;
            let match_bytes = wanted.len() as u64 * unit_bytes;
            if covered(address, address + match_bytes) {
                continue;
            }
            if out.total >= MAX_MATCHES {
                out.limit(SearchLimit::MatchCount);
                break;
            }
            if out.total >= skip && out.matches.len() < room {
                let (text, text_bytes) = text_from(&bytes, at * unit_bytes as usize, wide);
                let before_start = (at * unit_bytes as usize).saturating_sub(CONTEXT_BEFORE_BYTES);
                let before = text_between(&bytes, before_start, at * unit_bytes as usize, wide);
                out.matches.push(InsideRun {
                    run,
                    address,
                    offset_in_run: at as u64 * unit_bytes,
                    match_bytes,
                    text,
                    text_bytes,
                    before,
                });
            }
            out.total += 1;
        }
        if out.limits.contains(&SearchLimit::MatchCount) {
            break;
        }
    }
    out
}

/// Text of `bytes` from `from`, at most [`MAX_TEXT_BYTES`] bytes of UTF-8,
/// and the run bytes it covers.
fn text_from(bytes: &[u8], from: usize, wide: bool) -> (String, u64) {
    if wide {
        let mut text = String::new();
        let mut used = 0_u64;
        for pair in bytes[from..].chunks_exact(2) {
            let Some(c) = char::from_u32(u32::from(u16::from_le_bytes([pair[0], pair[1]]))) else {
                break;
            };
            if text.len() + c.len_utf8() > MAX_TEXT_BYTES {
                break;
            }
            text.push(c);
            used += 2;
        }
        (text, used)
    } else {
        let end = bytes.len().min(from + MAX_TEXT_BYTES);
        let slice = &bytes[from..end];
        let valid = match std::str::from_utf8(slice) {
            Ok(text) => text.len(),
            Err(error) => error.valid_up_to(),
        };
        (
            std::str::from_utf8(&slice[..valid])
                .unwrap_or_default()
                .to_owned(),
            valid as u64,
        )
    }
}

/// Text of `bytes[from..to]`, starting at the first character boundary.
fn text_between(bytes: &[u8], from: usize, to: usize, wide: bool) -> String {
    if wide {
        let from = from + (from % 2);
        return bytes[from..to]
            .chunks_exact(2)
            .filter_map(|pair| char::from_u32(u32::from(u16::from_le_bytes([pair[0], pair[1]]))))
            .collect();
    }
    let mut start = from;
    while start < to && (bytes[start] & 0xc0) == 0x80 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..to]).into_owned()
}

/// Cut `text` (of a run of the given encoding) to cover at most `bytes` run
/// bytes, never below `keep` run bytes. Returns the text and the bytes kept.
pub fn cut_text(text: &str, wide: bool, bytes: u64, keep: u64) -> (String, u64) {
    let bound = bytes.max(keep) as usize;
    if wide {
        let chars: String = text.chars().take(bound / 2).collect();
        let used = chars.chars().count() as u64 * 2;
        return (chars, used);
    }
    let mut end = bound.min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    (text[..end].to_owned(), end as u64)
}

/// A data word whose value is a wanted address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    /// Address of the word.
    pub address: u64,
    /// The address it holds.
    pub value: u64,
}

/// The data words in `ranges` that hold one of `wanted` (sorted), at most
/// [`MAX_SLOTS_PER_TARGET`] per value and [`MAX_SLOTS`] in all. The flag is
/// false when a bound stopped the scan or dropped a slot.
pub fn pointer_slots(
    image: &Image,
    ranges: &[(u64, u64)],
    width: usize,
    big_endian: bool,
    wanted: &[u64],
) -> (Vec<Slot>, bool) {
    let mut slots: Vec<Slot> = Vec::new();
    let mut per_value: Vec<usize> = vec![0; wanted.len()];
    let mut dropped = false;
    let mut scanned = 0_u64;
    let complete = crate::quick_refs::scan_data_words(
        image,
        ranges,
        width,
        big_endian,
        MAX_POINTER_SCAN_BYTES,
        &mut scanned,
        |address, value| {
            if let Ok(position) = wanted.binary_search(&value) {
                if per_value[position] >= MAX_SLOTS_PER_TARGET || slots.len() >= MAX_SLOTS {
                    dropped = true;
                    return;
                }
                per_value[position] += 1;
                slots.push(Slot { address, value });
            }
        },
    );
    (slots, complete && !dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_overlap_and_fold_ascii_case() {
        let hay: Vec<u16> = "aAaXa".bytes().map(u16::from).collect();
        let needle: Vec<u16> = "aa".bytes().map(u16::from).collect();
        assert_eq!(positions(&hay, &needle, true).collect::<Vec<_>>(), [0, 1]);
        assert_eq!(positions(&hay, &needle, false).count(), 0);
        assert_eq!(positions(&hay[..1], &needle, true).count(), 0);
        assert_eq!(positions(&[], &needle, true).count(), 0);
    }

    #[test]
    fn texts_stop_at_bounds_and_character_boundaries() {
        let bytes = "xxé".as_bytes();
        assert_eq!(text_between(bytes, 3, 4, false), "");
        assert_eq!(text_from(bytes, 0, false), ("xxé".to_owned(), 4));
        let long = vec![b'a'; MAX_TEXT_BYTES * 2];
        assert_eq!(text_from(&long, 1, false).1, MAX_TEXT_BYTES as u64);
        let wide: Vec<u8> = "ab".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(text_from(&wide, 2, true), ("b".to_owned(), 2));
        assert_eq!(text_between(&wide, 1, 4, true), "b");
        assert_eq!(cut_text("abcdef", false, 2, 4), ("abcd".to_owned(), 4));
        assert_eq!(cut_text("aé", false, 2, 1), ("aé".to_owned(), 3));
        assert_eq!(cut_text("abc", true, 4, 2), ("ab".to_owned(), 4));
    }
}
