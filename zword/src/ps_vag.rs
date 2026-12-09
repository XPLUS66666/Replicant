//! Linear, native-rate PCM previews for bounded PlayStation VAGp streams.

use std::io::{self, Read, Seek, SeekFrom, Write};

use serde::Serialize;

const MAGIC: &[u8; 4] = b"VAGp";
const HEADER_BYTES: u64 = 48;
const FRAME_BYTES: usize = 16;
const SAMPLES_PER_FRAME: usize = 28;
const PCM_FRAME_BYTES: usize = SAMPLES_PER_FRAME * 2;
const WAV_HEADER_BYTES: u64 = 44;
const BUFFER_FRAMES: usize = 256;

pub const PCM_PROFILE: &str = "vagp_mono_native_s16le_linear_v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct VagInfo {
    pub offset: u64,
    pub data_offset: u64,
    pub end_offset: u64,
    pub version: u32,
    pub data_bytes: u32,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub declared_reserved: u32,
    pub reserved_bytes: [u8; 12],
    pub name_bytes: [u8; 16],
    pub frame_count: u64,
    pub pcm_samples: u64,
}

impl VagInfo {
    pub fn wav_bytes(&self) -> u64 {
        WAV_HEADER_BYTES + self.pcm_samples * 2
    }
}

#[derive(Debug)]
pub enum VagError {
    Unrecognized,
    Malformed(&'static str),
    Unsupported(&'static str),
    UnsupportedFrame {
        offset: u64,
        parameter: u8,
        flags: u8,
    },
    OutputLimit,
    Io(io::Error),
}

impl std::fmt::Display for VagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrecognized => f.write_str("input does not have a VAGp header"),
            Self::Malformed(message) | Self::Unsupported(message) => f.write_str(message),
            Self::UnsupportedFrame {
                offset,
                parameter,
                flags,
            } => write!(
                f,
                "VAGp frame at {offset:#x} exceeds the decoder profile (parameter {parameter:#04x}, flags {flags:#04x})"
            ),
            Self::OutputLimit => f.write_str("VAGp PCM exceeds the output byte limit"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for VagError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// A four-byte header candidate. A hit still needs structural validation.
pub fn signature(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Validate the observed header, mono layout, and original byte extent.
/// Audio frames are checked when decoding.
pub fn inspect(
    reader: &mut (impl Read + Seek),
    start_offset: u64,
    end_offset: u64,
) -> Result<VagInfo, VagError> {
    if end_offset.saturating_sub(start_offset) < MAGIC.len() as u64 {
        return Err(VagError::Unrecognized);
    }
    let mut header = [0; HEADER_BYTES as usize];
    reader
        .seek(SeekFrom::Start(start_offset))
        .map_err(VagError::Io)?;
    read_source(reader, &mut header[..MAGIC.len()])?;
    if !signature(&header) {
        return Err(VagError::Unrecognized);
    }
    let data_offset = start_offset
        .checked_add(HEADER_BYTES)
        .filter(|offset| *offset <= end_offset)
        .ok_or(VagError::Malformed("VAGp header exceeds the source range"))?;
    read_source(reader, &mut header[MAGIC.len()..])?;

    let version = read_be32(&header, 4);
    if !matches!(version, 0x02 | 0x20) {
        return Err(VagError::Unsupported("VAGp header version is unsupported"));
    }
    let declared_reserved = read_be32(&header, 8);
    let data_bytes = read_be32(&header, 12);
    let sample_rate_hz = read_be32(&header, 16);
    let reserved_bytes: [u8; 12] = header[20..32].try_into().unwrap();
    if declared_reserved != 0
        || reserved_bytes[..10] != [0; 10]
        || reserved_bytes[11] != 0
        || !matches!((version, reserved_bytes[10]), (0x02, 0) | (0x20, 0 | 1))
    {
        return Err(VagError::Unsupported(
            "VAGp header does not describe the supported mono layout",
        ));
    }
    if data_bytes == 0 || !data_bytes.is_multiple_of(FRAME_BYTES as u32) {
        return Err(VagError::Malformed(
            "VAGp payload length must contain whole ADPCM frames",
        ));
    }
    if sample_rate_hz == 0 {
        return Err(VagError::Malformed("VAGp sample rate must be nonzero"));
    }
    if sample_rate_hz > u32::MAX / 2 {
        return Err(VagError::Unsupported(
            "VAGp sample rate exceeds the PCM WAV byte-rate field",
        ));
    }
    let stream_end = data_offset
        .checked_add(u64::from(data_bytes))
        .filter(|offset| *offset <= end_offset)
        .ok_or(VagError::Malformed("VAGp payload exceeds the source range"))?;
    let frame_count = u64::from(data_bytes) / FRAME_BYTES as u64;
    let pcm_samples = frame_count * SAMPLES_PER_FRAME as u64;
    if pcm_samples * 2 + WAV_HEADER_BYTES - 8 > u64::from(u32::MAX) {
        return Err(VagError::Unsupported(
            "VAGp PCM exceeds the RIFF size field",
        ));
    }
    Ok(VagInfo {
        offset: start_offset,
        data_offset,
        end_offset: stream_end,
        version,
        data_bytes,
        sample_rate_hz,
        channels: 1,
        declared_reserved,
        reserved_bytes,
        name_bytes: header[32..48].try_into().unwrap(),
        frame_count,
        pcm_samples,
    })
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ObservedFlag {
    pub value: u8,
    pub count: u64,
    pub first_frame_offset: u64,
    pub last_frame_offset: u64,
}

#[derive(Debug, Serialize)]
pub struct VagDecodeReport {
    pub profile: &'static str,
    pub source: VagInfo,
    pub wav_bytes: u64,
    pub saturated_samples: u64,
    /// Observed raw values. The PCM follows the declared frames once, in
    /// order, without applying playback loops or synthesizing any markers.
    pub observed_flags: Vec<ObservedFlag>,
}

/// Emit mono signed little-endian PCM WAV at the original rate.
pub fn decode_wav(
    reader: &mut (impl Read + Seek),
    info: &VagInfo,
    writer: &mut impl Write,
    max_output_bytes: u64,
) -> Result<VagDecodeReport, VagError> {
    let observed = inspect(reader, info.offset, info.end_offset)?;
    if *info != observed {
        return Err(VagError::Malformed("VAGp header changed before decode"));
    }
    let wav_bytes = info.wav_bytes();
    if wav_bytes > max_output_bytes {
        return Err(VagError::OutputLimit);
    }
    let header = wav_header(info.sample_rate_hz, (info.pcm_samples * 2) as u32);
    writer.write_all(&header).map_err(VagError::Io)?;
    let mut flags = [ObservedFlag::default(); 8];
    let mut saturated_samples = 0;
    let mut history = [0; 2];
    let mut encoded = [0; FRAME_BYTES * BUFFER_FRAMES];
    let mut pcm = [0; PCM_FRAME_BYTES * BUFFER_FRAMES];
    let mut frame_offset = info.data_offset;
    while frame_offset < info.end_offset {
        let bytes = (info.end_offset - frame_offset).min(encoded.len() as u64) as usize;
        read_source(reader, &mut encoded[..bytes])?;
        let output_bytes = bytes / FRAME_BYTES * PCM_FRAME_BYTES;
        let frames = encoded[..bytes].chunks_exact(FRAME_BYTES);
        let output = pcm[..output_bytes].chunks_exact_mut(PCM_FRAME_BYTES);
        for (frame, dst) in frames.zip(output) {
            let parameter = frame[0];
            let flag = frame[1];
            let error = || VagError::UnsupportedFrame {
                offset: frame_offset,
                parameter,
                flags: flag,
            };
            let count = flags.get_mut(usize::from(flag)).ok_or_else(error)?;
            saturated_samples += decode_frame(frame, &mut history, dst).ok_or_else(error)?;
            if count.count == 0 {
                count.value = flag;
                count.first_frame_offset = frame_offset;
            }
            count.count += 1;
            count.last_frame_offset = frame_offset;
            frame_offset += FRAME_BYTES as u64;
        }
        writer
            .write_all(&pcm[..output_bytes])
            .map_err(VagError::Io)?;
    }
    Ok(VagDecodeReport {
        profile: PCM_PROFILE,
        source: observed,
        wav_bytes,
        saturated_samples,
        observed_flags: flags.into_iter().filter(|flag| flag.count != 0).collect(),
    })
}

fn read_be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_source(reader: &mut impl Read, dst: &mut [u8]) -> Result<(), VagError> {
    reader.read_exact(dst).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            VagError::Malformed("VAGp source is truncated")
        } else {
            VagError::Io(error)
        }
    })
}

fn wav_header(sample_rate_hz: u32, pcm_bytes: u32) -> [u8; 44] {
    let mut header =
        *b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\0\0\0\0\0\0\0\0\x02\0\x10\0data\0\0\0\0";
    header[4..8].copy_from_slice(&(pcm_bytes + 36).to_le_bytes());
    header[24..28].copy_from_slice(&sample_rate_hz.to_le_bytes());
    header[28..32].copy_from_slice(&(sample_rate_hz * 2).to_le_bytes());
    header[40..44].copy_from_slice(&pcm_bytes.to_le_bytes());
    header
}

/// Keep the unclamped history of the float-coefficient PS-ADPCM profile.
/// Only the PCM samples written to WAV are limited to the signed 16-bit range.
fn decode_frame(frame: &[u8], history: &mut [i32; 2], output: &mut [u8]) -> Option<u64> {
    const COEFFICIENTS: &[[f32; 2]] = &[
        [0.0, 0.0],
        [60.0 / 64.0, 0.0],
        [115.0 / 64.0, -52.0 / 64.0],
        [98.0 / 64.0, -55.0 / 64.0],
        [122.0 / 64.0, -60.0 / 64.0],
    ];
    let [recent, older] = *COEFFICIENTS.get(usize::from(frame[0] >> 4))?;
    let shift = frame[0] & 0x0f;
    if shift > 12 {
        return None;
    }
    if frame[1] == 7 {
        output.fill(0);
        *history = [0, 0];
        return Some(0);
    }

    let mut saturated = 0;
    for (index, pair) in output.chunks_exact_mut(2).enumerate() {
        let nibble = (frame[2 + index / 2] >> (4 * (index % 2))) & 15;
        let signed = i32::from((nibble << 4) as i8 >> 4);
        let scaled = signed << (20 - shift);
        let prediction = (recent * history[0] as f32 + older * history[1] as f32) * 256.0;
        if !((i32::MIN as f32)..(i32::MAX as f32)).contains(&prediction) {
            return None;
        }
        let sample = scaled.checked_add(prediction as i32)? >> 8;
        *history = [sample, history[0]];
        let clamped = sample.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
        saturated += u64::from(clamped != sample);
        pair.copy_from_slice(&(clamped as i16).to_le_bytes());
    }
    Some(saturated)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn fixture(frames: &[[u8; 16]]) -> Vec<u8> {
        let mut bytes = vec![0; 48];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4..8].copy_from_slice(&0x20u32.to_be_bytes());
        bytes[12..16].copy_from_slice(&((frames.len() * 16) as u32).to_be_bytes());
        bytes[16..20].copy_from_slice(&22_051u32.to_be_bytes());
        bytes[30] = 1;
        bytes[32..36].copy_from_slice(&[b'a', 0xff, 0, b'b']);
        bytes.extend(frames.iter().flatten());
        bytes
    }

    #[test]
    fn embedded_extent_and_raw_flags_are_preserved() {
        let mut first = [0x87; 16];
        first[..2].copy_from_slice(&[0x0c, 4]);
        let mut last = [0x69; 16];
        last[..2].copy_from_slice(&[0x0c, 3]);
        let mut bytes = vec![0xa5, 0xa5];
        bytes.extend(fixture(&[first, last]));
        bytes.extend([0xff; 32]);
        let end = bytes.len() as u64;
        let mut source = Cursor::new(bytes);
        let info = inspect(&mut source, 2, end).unwrap();
        assert_eq!((info.data_offset, info.end_offset), (50, 82));
        assert_eq!(info.name_bytes[..4], [b'a', 0xff, 0, b'b']);
        assert_eq!(info.sample_rate_hz, 22_051);
        assert_eq!(info.pcm_samples, 56);
        let mut wav = Vec::new();
        let report = decode_wav(&mut source, &info, &mut wav, info.wav_bytes()).unwrap();
        assert_eq!(wav.len() as u64, info.wav_bytes());
        assert_eq!(wav[24..28], 22_051u32.to_le_bytes());
        assert_eq!(wav[44..48], [7, 0, 0xf8, 0xff]);
        assert_eq!(wav[100..104], [0xf9, 0xff, 6, 0]);
        assert_eq!(report.observed_flags.len(), 2);
        assert_eq!(report.observed_flags[0].value, 3);
        assert_eq!(report.observed_flags[0].first_frame_offset, 66);
        assert_eq!(report.observed_flags[1].value, 4);
        assert_eq!(report.observed_flags[1].first_frame_offset, 50);
    }

    #[test]
    fn header_range_and_layout_are_checked_before_writing() {
        let bytes = fixture(&[[0; 16]]);
        let extent = bytes.len() as u64;
        let mut source = Cursor::new(bytes);
        assert!(matches!(
            inspect(&mut source, 0, extent - 1),
            Err(VagError::Malformed(_))
        ));
        let info = inspect(&mut source, 0, extent).unwrap();
        let mut wav = Vec::new();
        assert!(matches!(
            decode_wav(&mut source, &info, &mut wav, info.wav_bytes() - 1),
            Err(VagError::OutputLimit)
        ));
        assert!(wav.is_empty());
        source.get_mut()[30] = 2;
        assert!(matches!(
            decode_wav(&mut source, &info, &mut wav, info.wav_bytes()),
            Err(VagError::Unsupported(_))
        ));
        assert!(wav.is_empty());
        source.get_mut()[30] = 1;
        source.get_mut()[15] = 15;
        assert!(matches!(
            inspect(&mut source, 0, extent),
            Err(VagError::Malformed(_))
        ));
    }

    #[test]
    fn frame_validation_retains_original_offset_and_raw_parameters() {
        let mut invalid = [0; 16];
        invalid[0] = 0x4d;
        invalid[1] = 0x81;
        let mut source = Cursor::new(fixture(&[[0; 16], invalid]));
        let info = inspect(&mut source, 0, 80).unwrap();
        assert!(matches!(
            decode_wav(&mut source, &info, &mut io::sink(), info.wav_bytes()),
            Err(VagError::UnsupportedFrame {
                offset: 64,
                parameter: 0x4d,
                flags: 0x81,
            })
        ));
    }

    #[test]
    fn float_history_is_not_clamped_and_silent_frame_clears_it() {
        let mut frame = [0x77; 16];
        frame[..2].copy_from_slice(&[0x10, 0]);
        let mut history = [0, 0];
        let mut pcm = [0; PCM_FRAME_BYTES];
        let saturated = decode_frame(&frame, &mut history, &mut pcm).unwrap();
        assert_eq!(saturated, 27);
        assert_eq!(pcm[..4], [0, 0x70, 0xff, 0x7f]);
        assert!(history[0] > i32::from(i16::MAX));
        frame[1] = 7;
        assert_eq!(decode_frame(&frame, &mut history, &mut pcm), Some(0));
        assert_eq!(pcm, [0; PCM_FRAME_BYTES]);
        assert_eq!(history, [0, 0]);
    }
}
