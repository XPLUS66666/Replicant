//! Function range declarations in PS2Dev's little-endian ELF32 `.eh_frame`.
//! The accepted CIEs describe location and range fields. Reading those fields
//! does not recover unwind state, exception handling, or code semantics.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};

pub(super) const MAX_SECTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 100_000;
const ELF32_ADDRESS_END: u64 = 1 << 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrameStart {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) fde_file_offset: u64,
    pub(crate) cie_file_offset: u64,
    /// Eight original bytes starting at `fde_file_offset + 8`.
    pub(crate) pointer_range_bytes: [u8; 8],
}

/// The caller establishes a unique mapped section and checks the entire
/// half-open code interval against file-backed EE instruction ranges.
pub(super) fn read(
    bytes: &[u8],
    address: u64,
    file_offset: u64,
    accepts: impl Fn(u64, u64) -> bool,
) -> Result<Vec<FrameStart>> {
    ensure!(
        bytes.len() <= MAX_SECTION_BYTES
            && address.is_multiple_of(4)
            && file_offset.is_multiple_of(4)
            && address
                .checked_add(bytes.len() as u64)
                .is_some_and(|end| end <= ELF32_ADDRESS_END)
            && file_offset.checked_add(bytes.len() as u64).is_some(),
        "invalid or excessive R5900 .eh_frame section"
    );
    let mut at = 0;
    let mut records = 0;
    let mut cies = BTreeMap::new();
    let mut frames = Vec::new();
    while at < bytes.len() {
        let rest = &bytes[at..];
        let length = word(rest).context("short R5900 .eh_frame record length")? as usize;
        if length == 0 {
            ensure!(
                rest.iter().all(|&byte| byte == 0),
                "nonzero bytes after R5900 .eh_frame terminator"
            );
            break;
        }
        records += 1;
        ensure!(
            records <= MAX_RECORDS,
            "excessive R5900 .eh_frame record count"
        );
        ensure!(
            length.is_multiple_of(4),
            "unsupported R5900 .eh_frame record length"
        );
        let body = rest
            .get(4..)
            .and_then(|bytes| bytes.get(..length))
            .context("truncated R5900 .eh_frame record")?;
        let back = word(body).context("short R5900 .eh_frame CIE pointer")? as usize;
        if back == 0 {
            cies.insert(at, read_cie(&body[4..])?);
        } else {
            let cie_at = (at + 4)
                .checked_sub(back)
                .context("R5900 FDE CIE pointer leaves the section")?;
            let cie = cies
                .get(&cie_at)
                .context("R5900 FDE CIE pointer does not name an earlier CIE")?;
            let (witness, augmentation) = body[4..]
                .split_first_chunk::<8>()
                .context("short R5900 FDE location or range")?;
            ensure!(
                augmentation.first() == Some(&cie.fde_augmentation_bytes)
                    && augmentation.len() > usize::from(cie.fde_augmentation_bytes),
                "invalid R5900 FDE augmentation length"
            );
            let field = address + at as u64 + 8;
            if let Some((start, end)) = cie.encoding.range(witness, field)
                && accepts(start, end)
            {
                frames.push(FrameStart {
                    start,
                    end,
                    fde_file_offset: file_offset + at as u64,
                    cie_file_offset: file_offset + cie_at as u64,
                    pointer_range_bytes: *witness,
                });
            }
        }
        at += 4 + length;
    }
    Ok(frames)
}

fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.first_chunk()?))
}

struct Cie {
    encoding: Encoding,
    fde_augmentation_bytes: u8,
}

/// Read the v1 PS2Dev `zR` and `zPLR` CIEs. P has a four-byte personality
/// reference and L describes only an auxiliary four-byte LSDA pointer in the
/// FDE. Neither pointer contributes function-start evidence.
fn read_cie(body: &[u8]) -> Result<Cie> {
    // The one-byte alignment factors are ULEB128(1) and SLEB128(-4).
    // Column 31 is the R5900 return address register.
    let (encoding, fde_augmentation_bytes) = match body {
        [1, b'z', b'R', 0, 1, 0x7c, 31, 1, encoding, ..] => (*encoding, 0),
        [
            1,
            b'z',
            b'P',
            b'L',
            b'R',
            0,
            1,
            0x7c,
            31,
            7,
            0x00 | 0x80,
            _,
            _,
            _,
            _,
            0x00,
            encoding,
            ..,
        ] => (*encoding, 4),
        _ => bail!("unsupported or truncated R5900 .eh_frame CIE"),
    };
    let encoding = match encoding {
        0x00 | 0x03 => Encoding::AbsoluteUnsigned,
        0x0b => Encoding::AbsoluteSigned,
        0x1b => Encoding::PcRelativeSigned,
        _ => bail!("unsupported R5900 FDE pointer encoding"),
    };
    Ok(Cie {
        encoding,
        fde_augmentation_bytes,
    })
}

enum Encoding {
    AbsoluteUnsigned,
    AbsoluteSigned,
    PcRelativeSigned,
}

impl Encoding {
    fn range(&self, bytes: &[u8; 8], field: u64) -> Option<(u64, u64)> {
        let [location, range] = [
            u32::from_le_bytes(*bytes.first_chunk().unwrap()),
            u32::from_le_bytes(*bytes.last_chunk().unwrap()),
        ];
        let start = match self {
            // In ELF32, the absolute signed encoding describes the same
            // four address bytes as the native-width pointer encoding.
            Self::AbsoluteUnsigned | Self::AbsoluteSigned => u64::from(location),
            Self::PcRelativeSigned => field.checked_add_signed(i64::from(location as i32))?,
        };
        let length = match self {
            Self::AbsoluteUnsigned => u64::from(range),
            Self::AbsoluteSigned | Self::PcRelativeSigned => u64::try_from(range as i32).ok()?,
        };
        let end = start.checked_add(length)?;
        (location != 0
            && start != 0
            && length != 0
            && start.is_multiple_of(4)
            && end.is_multiple_of(4)
            && end <= ELF32_ADDRESS_END)
            .then_some((start, end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(section: &mut Vec<u8>, body: &[u8]) -> usize {
        let at = section.len();
        let length = body.len().next_multiple_of(4);
        section.extend((length as u32).to_le_bytes());
        section.extend(body);
        section.resize(at + 4 + length, 0);
        at
    }

    fn cie(section: &mut Vec<u8>, encoding: u8, lsda: bool) -> usize {
        let mut body = vec![0; 4];
        if lsda {
            body.extend([1, b'z', b'P', b'L', b'R', 0, 1, 0x7c, 31, 7]);
            body.extend([0x80, 0x34, 0x12, 0, 0, 0, encoding]);
        } else {
            body.extend([1, b'z', b'R', 0, 1, 0x7c, 31, 1, encoding]);
        }
        record(section, &body)
    }

    fn fde(
        section: &mut Vec<u8>,
        cie: usize,
        start: u32,
        length: u32,
        augmentation: &[u8],
    ) -> usize {
        let back = (section.len() + 4 - cie) as u32;
        let mut body = back.to_le_bytes().to_vec();
        body.extend(start.to_le_bytes());
        body.extend(length.to_le_bytes());
        body.extend(augmentation);
        record(section, &body)
    }

    #[test]
    fn records_exact_witness_for_both_gcc_augmentations() {
        let mut section = Vec::new();
        let simple = cie(&mut section, 0x0b, false);
        let first = fde(&mut section, simple, 0x1000, 0x10, &[0]);
        let lsda = cie(&mut section, 0x0b, true);
        let second = fde(&mut section, lsda, 0x1020, 0x18, &[4, 0x78, 0x56, 0, 0]);
        section.extend([0; 4]);

        let rows = read(&section, 0x2000, 0x400, |_, _| true).unwrap();
        assert_eq!(
            rows,
            [
                FrameStart {
                    start: 0x1000,
                    end: 0x1010,
                    fde_file_offset: 0x400 + first as u64,
                    cie_file_offset: 0x400,
                    pointer_range_bytes: [0, 0x10, 0, 0, 0x10, 0, 0, 0],
                },
                FrameStart {
                    start: 0x1020,
                    end: 0x1038,
                    fde_file_offset: 0x400 + second as u64,
                    cie_file_offset: 0x400 + lsda as u64,
                    pointer_range_bytes: [0x20, 0x10, 0, 0, 0x18, 0, 0, 0],
                },
            ]
        );
    }

    #[test]
    fn checks_signed_relative_fields_and_the_entire_code_range() {
        let mut section = Vec::new();
        let common = cie(&mut section, 0x1b, false);
        let field = 0x2000 + section.len() as i32 + 8;
        let start = 0x1000;
        fde(&mut section, common, (start - field) as u32, 0x20, &[0]);
        // An aligned start with an end beyond the mapped EE code.
        let field = 0x2000 + section.len() as i32 + 8;
        fde(&mut section, common, (start - field) as u32, 0x44, &[0]);
        let absolute = cie(&mut section, 0x0b, false);
        for (address, length) in [(0x1000, 0), (0x1000, u32::MAX), (0x1002, 4), (0x1000, 2)] {
            fde(&mut section, absolute, address, length, &[0]);
        }

        let rows = read(&section, 0x2000, 0x400, |start, end| {
            assert!(start.is_multiple_of(4) && end.is_multiple_of(4));
            assert!(start < end);
            0x1000 <= start && end <= 0x1040
        })
        .unwrap();
        let [row] = rows.as_slice() else {
            panic!("expected a single mapped FDE");
        };
        assert_eq!((row.start, row.end), (0x1000, 0x1020));
    }

    #[test]
    fn malformed_records_never_return_a_partial_seed_table() {
        let mut section = Vec::new();
        let common = cie(&mut section, 0x0b, false);
        let entry = fde(&mut section, common, 0x1000, 0x18, &[0]);
        let next = fde(&mut section, common, 0x2000, 0x14, &[0]);

        for (offset, value) in [
            (next, u32::MAX),                      // Unsupported extended record length.
            (next, 0),                             // Terminator followed by nonzero data.
            (next + 4, (next + 4 - entry) as u32), // Backpointer to an FDE.
            (next + 4, next as u32),               // Backpointer inside a CIE.
            (next + 4, (next + 8) as u32),         // Backpointer before the section.
        ] {
            let mut malformed = section.clone();
            malformed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(read(&malformed, 0x2000, 0x400, |_, _| true).is_err());
        }
        section[next + 16] = 4;
        assert!(read(&section, 0x2000, 0x400, |_, _| true).is_err());
        assert!(read(&section[..section.len() - 1], 0x2000, 0x400, |_, _| true).is_err());
    }
}
