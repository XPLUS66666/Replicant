//! PlayStation TIM upload rectangles and deterministic RGBA8 previews.

use std::io::{self, BufReader, Read, Seek, SeekFrom};

use serde::Serialize;

const ID: [u8; 4] = [0x10, 0, 0, 0];
const HEADER_BYTES: u64 = 8;
const BLOCK_HEADER_BYTES: u64 = 12;
const VRAM_WIDTH_WORDS: u16 = 1024;
const VRAM_HEIGHT: u16 = 512;
const HAS_CLUT: u32 = 8;
const MODE_MASK: u32 = 7;
const STP: u16 = 0x8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimMode {
    Indexed4,
    Indexed8,
    Direct16,
    Direct24,
    Mixed,
}

impl TimMode {
    fn palette_colors(self) -> Option<u16> {
        match self {
            Self::Indexed4 => Some(16),
            Self::Indexed8 => Some(256),
            _ => None,
        }
    }

    fn raster_width(self, width_words: u16) -> Option<u16> {
        match self {
            Self::Indexed4 => Some(width_words * 4),
            Self::Indexed8 => Some(width_words * 2),
            Self::Direct16 => Some(width_words),
            Self::Direct24 => Some(width_words * 2 / 3),
            Self::Mixed => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TimBlock {
    pub offset: u64,
    pub data_offset: u64,
    pub end_offset: u64,
    pub vram_x_words: u16,
    pub vram_y: u16,
    pub width_words: u16,
    pub height: u16,
    pub row_bytes: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct TimInfo {
    pub offset: u64,
    pub end_offset: u64,
    pub flags: u32,
    pub reserved_flags: u32,
    pub mode: TimMode,
    pub image: TimBlock,
    pub palette: Option<TimBlock>,
    pub width: Option<u16>,
    pub height: u16,
    pub palettes_per_row: u16,
    pub palette_count: usize,
    /// A structurally valid record can require externally supplied color or layout data.
    pub decode_unsupported: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TimPalette {
    pub index: usize,
    pub offset: u64,
    pub vram_x_words: u32,
    pub vram_y: u32,
    pub colors: u16,
}

impl TimInfo {
    /// Palette indexes run left to right, then top to bottom in the CLUT rectangle.
    pub fn palette_at(&self, index: usize) -> Option<TimPalette> {
        let block = self.palette?;
        let colors = self.mode.palette_colors()?;
        let per_row = usize::from(self.palettes_per_row);
        if index >= self.palette_count || per_row == 0 {
            return None;
        }
        let y = u32::try_from(index / per_row).ok()?;
        let x = u32::try_from(index % per_row).ok()? * u32::from(colors);
        if y >= u32::from(block.height) || x + u32::from(colors) > u32::from(block.width_words) {
            return None;
        }
        let offset = block
            .data_offset
            .checked_add(u64::from(y) * u64::from(block.row_bytes) + u64::from(x) * 2)?;
        if offset.checked_add(u64::from(colors) * 2)? > block.end_offset {
            return None;
        }
        Some(TimPalette {
            index,
            offset,
            vram_x_words: u32::from(block.vram_x_words) + x,
            vram_y: u32::from(block.vram_y) + y,
            colors,
        })
    }
}

pub const RGBA8_PROFILE: &str = "tim_rgba8_v1";

/// STP marks a source color's blend eligibility. Draw state determines blending.
pub const ALPHA_MAPPING: &str =
    "zero_word_transparent_nonblack_stp_128_other_words_opaque_direct24_opaque";

#[derive(Debug)]
pub struct TimRgba8 {
    pub width: u16,
    pub height: u16,
    pub selected_palette: Option<TimPalette>,
    /// Count of pixels whose source color has STP set, including opaque black.
    pub stp_pixels: u64,
    /// Row-major R, G, B, A bytes. See `ALPHA_MAPPING` for the preview alpha.
    pub rgba8: Vec<u8>,
}

#[derive(Debug)]
pub enum TimError {
    Unrecognized,
    Unsupported(&'static str),
    Malformed(&'static str),
    PaletteSelection(&'static str),
    Limit,
    Io(io::Error),
}

impl std::fmt::Display for TimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrecognized => f.write_str("input does not have a PlayStation TIM header"),
            Self::Unsupported(message)
            | Self::Malformed(message)
            | Self::PaletteSelection(message) => f.write_str(message),
            Self::Limit => f.write_str("TIM raster exceeds the output byte limit"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for TimError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Malformed("TIM source is truncated")
        } else {
            Self::Io(error)
        }
    }
}

/// A signature is only a candidate. Use `inspect` to validate its block layout.
pub fn signature(bytes: &[u8]) -> bool {
    bytes.starts_with(&ID)
}

fn read_header<const N: usize>(
    reader: &mut (impl Read + Seek),
    offset: u64,
    source_end: u64,
) -> Result<[u8; N], TimError> {
    if offset
        .checked_add(N as u64)
        .is_none_or(|end| end > source_end)
    {
        return Err(TimError::Malformed("TIM header exceeds the source range"));
    }
    let mut bytes = [0; N];
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_block(
    reader: &mut (impl Read + Seek),
    offset: u64,
    source_end: u64,
) -> Result<TimBlock, TimError> {
    let bytes = read_header::<12>(reader, offset, source_end)?;
    let declared_bytes = u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()));
    let width_words = u16::from_le_bytes([bytes[8], bytes[9]]);
    let height = u16::from_le_bytes([bytes[10], bytes[11]]);
    if width_words == 0 || height == 0 {
        return Err(TimError::Malformed("TIM rectangle has invalid dimensions"));
    }
    if width_words > VRAM_WIDTH_WORDS || height > VRAM_HEIGHT {
        return Err(TimError::Unsupported(
            "TIM rectangle exceeds the PlayStation VRAM dimensions",
        ));
    }
    let row_bytes = width_words * 2;
    if declared_bytes != BLOCK_HEADER_BYTES + u64::from(row_bytes) * u64::from(height) {
        return Err(TimError::Malformed(
            "TIM block length disagrees with its rectangle",
        ));
    }
    let end_offset = offset
        .checked_add(declared_bytes)
        .filter(|end| *end <= source_end)
        .ok_or(TimError::Malformed("TIM block exceeds the source range"))?;
    Ok(TimBlock {
        offset,
        data_offset: offset + BLOCK_HEADER_BYTES,
        end_offset,
        vram_x_words: u16::from_le_bytes([bytes[4], bytes[5]]),
        vram_y: u16::from_le_bytes([bytes[6], bytes[7]]),
        width_words,
        height,
        row_bytes,
    })
}

/// Validate one record at an absolute source offset. Trailing bytes may belong to its parent.
/// The caller supplies the exclusive end of its readable source region.
pub fn inspect(
    reader: &mut (impl Read + Seek),
    offset: u64,
    source_end: u64,
) -> Result<TimInfo, TimError> {
    let header = read_header::<8>(reader, offset, source_end)?;
    if header[0] != ID[0] {
        return Err(TimError::Unrecognized);
    }
    if !signature(&header) {
        return Err(TimError::Unsupported(
            "TIM header version or identifier is unsupported",
        ));
    }
    let flags = u32::from_le_bytes(header[4..].try_into().unwrap());
    let mode = match flags & MODE_MASK {
        0 => TimMode::Indexed4,
        1 => TimMode::Indexed8,
        2 => TimMode::Direct16,
        3 => TimMode::Direct24,
        4 => TimMode::Mixed,
        _ => return Err(TimError::Unsupported("TIM pixel mode is unsupported")),
    };
    let body_offset = offset + HEADER_BYTES;
    let palette = (flags & HAS_CLUT != 0)
        .then(|| read_block(reader, body_offset, source_end))
        .transpose()?;
    let image_offset = palette.map_or(body_offset, |block| block.end_offset);
    let image = read_block(reader, image_offset, source_end)?;
    read_header::<1>(reader, image.end_offset - 1, source_end)?;
    let width = mode.raster_width(image.width_words);
    if width == Some(0) {
        return Err(TimError::Malformed(
            "TIM row does not contain a whole pixel",
        ));
    }
    let (palettes_per_row, palette_count) =
        if let (Some(block), Some(colors)) = (palette, mode.palette_colors()) {
            if !block.width_words.is_multiple_of(colors) {
                return Err(TimError::Malformed(
                    "TIM CLUT row does not contain whole palettes",
                ));
            }
            let per_row = block.width_words / colors;
            (per_row, usize::from(per_row) * usize::from(block.height))
        } else {
            (0, 0)
        };
    let decode_unsupported = if mode == TimMode::Mixed {
        Some("mixed TIM pixel layout requires external placement information")
    } else if mode.palette_colors().is_some() && palette.is_none() {
        Some("indexed TIM requires an external CLUT")
    } else {
        None
    };
    Ok(TimInfo {
        offset,
        end_offset: image.end_offset,
        flags,
        reserved_flags: flags & !(MODE_MASK | HAS_CLUT),
        mode,
        image,
        palette,
        width,
        height: image.height,
        palettes_per_row,
        palette_count,
        decode_unsupported,
    })
}

fn rgba_from_word(word: u16) -> [u8; 4] {
    let expand = |shift| {
        let channel = ((word >> shift) as u8) & 31;
        (channel << 3) | (channel >> 2)
    };
    let alpha = match word {
        0 => 0,
        STP => 255,
        _ if word & STP != 0 => 128,
        _ => 255,
    };
    [expand(0), expand(5), expand(10), alpha]
}

/// Decode a single supported image and, for an indexed image, an identified embedded palette.
/// A palette need only be specified when the source contains multiple choices.
pub fn decode_rgba8(
    reader: &mut (impl Read + Seek),
    tim: &TimInfo,
    palette_index: Option<usize>,
    max_bytes: u64,
) -> Result<TimRgba8, TimError> {
    if inspect(reader, tim.offset, tim.end_offset)? != *tim {
        return Err(TimError::Malformed("TIM header changed before decoding"));
    }
    if let Some(reason) = tim.decode_unsupported {
        return Err(TimError::Unsupported(reason));
    }
    let width = tim.width.unwrap();
    let rgba_bytes = usize::from(width) * usize::from(tim.height) * 4;
    if rgba_bytes as u64 > max_bytes {
        return Err(TimError::Limit);
    }
    let selected_palette = match (tim.mode.palette_colors(), palette_index) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(TimError::PaletteSelection(
                "direct TIM pixels do not use a palette",
            ));
        }
        (Some(_), None) if tim.palette_count > 1 => {
            return Err(TimError::PaletteSelection(
                "select one of the embedded TIM palettes",
            ));
        }
        (Some(_), index) => Some(tim.palette_at(index.unwrap_or(0)).ok_or(
            TimError::PaletteSelection("TIM palette index exceeds the palette count"),
        )?),
    };
    let mut palette_words = [0; 256];
    if let Some(palette) = selected_palette {
        let mut data = [0; 512];
        let data = &mut data[..usize::from(palette.colors) * 2];
        reader.seek(SeekFrom::Start(palette.offset))?;
        reader.read_exact(data)?;
        for (word, entry) in palette_words.iter_mut().zip(data.chunks_exact(2)) {
            *word = u16::from_le_bytes([entry[0], entry[1]]);
        }
    }
    let mut rgba8 = Vec::new();
    rgba8
        .try_reserve_exact(rgba_bytes)
        .map_err(|_| TimError::Limit)?;
    let mut stp_pixels = 0;
    let mut row = [0; VRAM_WIDTH_WORDS as usize * 2];
    let row = &mut row[..usize::from(tim.image.row_bytes)];
    reader.seek(SeekFrom::Start(tim.image.data_offset))?;
    let mut image_data = BufReader::new(reader.take(tim.image.end_offset - tim.image.data_offset));
    for _ in 0..tim.height {
        image_data.read_exact(row)?;
        if tim.mode == TimMode::Direct24 {
            for rgb in row.chunks_exact(3) {
                rgba8.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
            }
            continue;
        }
        for x in 0..usize::from(width) {
            let word = match tim.mode {
                TimMode::Indexed4 => {
                    let index = row[x / 2] >> ((x % 2) * 4) & 15;
                    palette_words[usize::from(index)]
                }
                TimMode::Indexed8 => palette_words[usize::from(row[x])],
                TimMode::Direct16 => u16::from_le_bytes([row[x * 2], row[x * 2 + 1]]),
                TimMode::Direct24 | TimMode::Mixed => unreachable!(),
            };
            stp_pixels += u64::from(word & STP != 0);
            rgba8.extend_from_slice(&rgba_from_word(word));
        }
    }
    Ok(TimRgba8 {
        width,
        height: tim.height,
        selected_palette,
        stp_pixels,
        rgba8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn block(bytes: &mut Vec<u8>, x: u16, y: u16, width: u16, height: u16, data: &[u8]) {
        bytes.extend_from_slice(&(data.len() as u32 + BLOCK_HEADER_BYTES as u32).to_le_bytes());
        for field in [x, y, width, height] {
            bytes.extend_from_slice(&field.to_le_bytes());
        }
        bytes.extend_from_slice(data);
    }

    fn header(flags: u32) -> Vec<u8> {
        [ID, flags.to_le_bytes()].concat()
    }

    #[test]
    fn indexed4_uses_absolute_offsets_and_explicit_clut_selection() {
        let mut payload = vec![0; 64 * 2];
        for (i, word) in [0x001fu16, 0x8000, 0x83e0].into_iter().enumerate() {
            let offset = (16 + i + 1) * 2;
            payload[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
        }
        let mut bytes = vec![0x6b; 11];
        bytes.extend(header(0x3fff_fff8));
        block(&mut bytes, 64, 480, 32, 2, &payload);
        block(&mut bytes, 320, 12, 1, 1, &[0x10, 0x32]);
        let end = bytes.len() as u64;
        bytes.extend(b"trailing source");
        let mut reader = Cursor::new(bytes);
        let tim = inspect(&mut reader, 11, end).unwrap();
        assert_eq!(tim.flags, 0x3fff_fff8);
        assert_eq!(tim.reserved_flags, 0x3fff_fff0);
        assert_eq!(tim.palette_count, 4);
        assert_eq!(tim.width, Some(4));
        assert_eq!(tim.image.data_offset, end - 2);
        assert_eq!(tim.end_offset, end);
        assert!(matches!(
            decode_rgba8(&mut reader, &tim, None, 16),
            Err(TimError::PaletteSelection(_))
        ));
        assert!(matches!(
            decode_rgba8(&mut reader, &tim, Some(1), 15),
            Err(TimError::Limit)
        ));
        let raster = decode_rgba8(&mut reader, &tim, Some(1), 16).unwrap();
        assert_eq!(
            raster.selected_palette.unwrap(),
            TimPalette {
                index: 1,
                offset: 63,
                vram_x_words: 80,
                vram_y: 480,
                colors: 16
            },
        );
        assert_eq!(tim.palette_at(2).unwrap().offset, 95);
        assert_eq!(raster.stp_pixels, 2);
        assert_eq!(
            raster.rgba8,
            [0, 0, 0, 0, 255, 0, 0, 255, 0, 0, 0, 255, 0, 255, 0, 128],
        );
    }

    #[test]
    fn indexed8_uses_unsigned_incomplete_palette_rejection() {
        let mut bytes = header(9);
        block(&mut bytes, 0, 480, 16, 1, &[0; 32]);
        block(&mut bytes, 0, 0, 1, 1, &[255, 1]);
        let size = bytes.len() as u64;
        assert!(matches!(
            inspect(&mut Cursor::new(bytes), 0, size),
            Err(TimError::Malformed(_)),
        ));

        let mut bytes = header(9);
        let mut palette = [0; 512];
        palette[510..].copy_from_slice(&0x7c00u16.to_le_bytes());
        block(&mut bytes, 0, 480, 256, 1, &palette);
        block(&mut bytes, 0, 0, 1, 1, &[255, 1]);
        let size = bytes.len() as u64;
        let mut reader = Cursor::new(bytes);
        let tim = inspect(&mut reader, 0, size).unwrap();
        assert_eq!(
            decode_rgba8(&mut reader, &tim, None, 8).unwrap().rgba8,
            [0, 0, 255, 255, 0, 0, 0, 0],
        );
        assert!(matches!(
            decode_rgba8(&mut reader, &tim, Some(1), 8),
            Err(TimError::PaletteSelection(_))
        ));
    }

    #[test]
    fn direct_colors_keep_stp_and_24_bit_row_padding_separate() {
        let mut bytes = header(2);
        block(&mut bytes, 0, 0, 2, 1, &[0, 128, 31, 128]);
        let size = bytes.len() as u64;
        let mut reader = Cursor::new(bytes);
        let tim = inspect(&mut reader, 0, size).unwrap();
        let raster = decode_rgba8(&mut reader, &tim, None, 8).unwrap();
        assert_eq!(raster.rgba8, [0, 0, 0, 255, 255, 0, 0, 128]);
        assert_eq!(raster.stp_pixels, 2);
        assert!(matches!(
            decode_rgba8(&mut reader, &tim, Some(0), 8),
            Err(TimError::PaletteSelection(_))
        ));

        let mut bytes = header(3);
        block(&mut bytes, 0, 0, 2, 2, &[0, 0, 0, 64, 8, 7, 6, 17]);
        let size = bytes.len() as u64;
        let mut reader = Cursor::new(bytes);
        let tim = inspect(&mut reader, 0, size).unwrap();
        let raster = decode_rgba8(&mut reader, &tim, None, 8).unwrap();
        assert_eq!(raster.rgba8, [0, 0, 0, 255, 8, 7, 6, 255]);
        assert_eq!(raster.stp_pixels, 0);
    }

    #[test]
    fn rejects_truncated_malformed_and_unsupported_records() {
        let mut bytes = header(2);
        block(&mut bytes, 0, 0, 1, 1, &[0, 0]);
        let size = bytes.len() as u64;
        for end in 0..size {
            assert!(inspect(&mut Cursor::new(&bytes), 0, end).is_err());
        }
        assert!(matches!(
            inspect(&mut Cursor::new(&bytes[..bytes.len() - 1]), 0, size),
            Err(TimError::Malformed(_)),
        ));
        assert!(inspect(&mut Cursor::new(&bytes), u64::MAX - 2, u64::MAX).is_err());
        let mut changed_bytes = bytes.clone();
        changed_bytes[8] = 12;
        assert!(inspect(&mut Cursor::new(&changed_bytes), 0, size).is_err());
        changed_bytes[8] = 14;
        changed_bytes[17] = 16;
        assert!(inspect(&mut Cursor::new(&changed_bytes), 0, size).is_err());

        for unsupported_mode in [0, 1, 4] {
            bytes[4] = unsupported_mode;
            let mut reader = Cursor::new(&bytes);
            let tim = inspect(&mut reader, 0, size).unwrap();
            assert!(tim.decode_unsupported.is_some());
            assert!(matches!(
                decode_rgba8(&mut reader, &tim, None, u64::MAX),
                Err(TimError::Unsupported(_))
            ));
        }
        for unknown_mode in [5, 6, 7] {
            bytes[4] = unknown_mode;
            assert!(matches!(
                inspect(&mut Cursor::new(&bytes), 0, size),
                Err(TimError::Unsupported(_))
            ));
        }
        bytes[0] = 0x11;
        assert!(matches!(
            inspect(&mut Cursor::new(&bytes), 0, size),
            Err(TimError::Unrecognized)
        ));
    }
}
