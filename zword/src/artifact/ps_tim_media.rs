use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use flate2::{Compression, Crc, write::ZlibEncoder};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ps_tim::{self, TimError, TimInfo, TimPalette, TimRgba8};

use super::{MAX_MATERIALIZED_BYTES, embedded_media, persist_generated};

pub const DEFAULT_TIM_SCAN_BYTES: u64 = embedded_media::DEFAULT_SCAN_BYTES;
pub const DEFAULT_TIM_SCAN_LIMIT: usize = embedded_media::DEFAULT_SCAN_LIMIT;
pub const DEFAULT_TIM_PNG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RASTER_BYTES: u64 = 4096 * 512 * 4;

pub type TimScanPage = embedded_media::MediaScanPage<TimInfo>;

/// Scan candidate start positions in a bounded window. Checked records can
/// end after that window. The next page starts after any accepted record.
pub fn scan_ps_tim(path: &Path, offset: u64, scan_bytes: u64, limit: usize) -> Result<TimScanPage> {
    embedded_media::scan(
        path,
        offset,
        scan_bytes,
        limit,
        "TIM",
        ps_tim::signature,
        |file, start, end| match ps_tim::inspect(file, start, end) {
            Ok(info) => Ok(Some((info.end_offset, info))),
            Err(TimError::Io(error)) => Err(error.into()),
            Err(_) => Ok(None),
        },
    )
}

#[derive(Debug, Serialize)]
pub struct MaterializedTim {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub media_type: &'static str,
    pub observed: TimInfo,
    pub decoded: TimDecodeReport,
}

#[derive(Debug, Serialize)]
pub struct TimDecodeReport {
    pub profile: &'static str,
    pub alpha_mapping: &'static str,
    pub width: u16,
    pub height: u16,
    pub selected_palette: Option<TimPalette>,
    pub stp_pixels: u64,
    pub rgba8_sha256: String,
}

/// Save one validated TIM rectangle as a digest-addressed PNG.
pub fn decode_ps_tim(
    path: &Path,
    offset: u64,
    palette_index: Option<usize>,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MaterializedTim> {
    ensure!(
        (1..=MAX_MATERIALIZED_BYTES).contains(&max_bytes),
        "materialization limit must be between 1 and {MAX_MATERIALIZED_BYTES} bytes"
    );
    let mut file = File::open(path)?;
    let source_bytes = file.metadata()?.len();
    let observed = ps_tim::inspect(&mut file, offset, source_bytes)?;
    let raster = ps_tim::decode_rgba8(&mut file, &observed, palette_index, MAX_RASTER_BYTES)?;
    let rgba8_sha256 = format!("{:x}", Sha256::digest(&raster.rgba8));
    let (path, size, sha256, ()) = persist_generated(output_dir, max_bytes, |output| {
        write_png(&raster, output).context("writing RGBA8 PNG")
    })?;
    Ok(MaterializedTim {
        path,
        size,
        sha256,
        media_type: "image/png",
        observed,
        decoded: TimDecodeReport {
            profile: ps_tim::RGBA8_PROFILE,
            alpha_mapping: ps_tim::ALPHA_MAPPING,
            width: raster.width,
            height: raster.height,
            selected_palette: raster.selected_palette,
            stp_pixels: raster.stp_pixels,
            rgba8_sha256,
        },
    })
}

fn write_png(raster: &TimRgba8, writer: &mut impl Write) -> Result<()> {
    let mut header = [0_u8; 13];
    header[..4].copy_from_slice(&u32::from(raster.width).to_be_bytes());
    header[4..8].copy_from_slice(&u32::from(raster.height).to_be_bytes());
    header[8] = 8;
    header[9] = 6;

    writer.write_all(b"\x89PNG\r\n\x1a\n")?;
    write_chunk(writer, b"IHDR", &header)?;
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    for row in raster.rgba8.chunks_exact(usize::from(raster.width) * 4) {
        zlib.write_all(&[0])?;
        zlib.write_all(row)?;
    }
    write_chunk(writer, b"IDAT", &zlib.finish()?)?;
    write_chunk(writer, b"IEND", &[])?;
    Ok(())
}

fn write_chunk(writer: &mut impl Write, kind: &[u8; 4], bytes: &[u8]) -> Result<()> {
    let size = u32::try_from(bytes.len())?;
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(bytes);
    writer.write_all(&size.to_be_bytes())?;
    writer.write_all(kind)?;
    writer.write_all(bytes)?;
    writer.write_all(&crc.sum().to_be_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;
    use std::fs;
    use std::io::Read;

    fn direct16() -> Vec<u8> {
        [16_u32, 2, 14]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .chain(
                [0_u16, 0, 1, 1, 0x801f]
                    .into_iter()
                    .flat_map(u16::to_le_bytes),
            )
            .collect()
    }

    #[test]
    fn scans_embedded_texels_across_window_and_page_boundaries() -> Result<()> {
        let directory = super::super::temporary_path(&std::env::temp_dir());
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let record = direct16();
            let standalone = directory.join("standalone");
            fs::write(&standalone, &record)?;
            assert_eq!(
                super::super::kind(&standalone)?,
                super::super::ArtifactKind::PsTim
            );
            let observed = super::super::inspect(&standalone, 16)?.ps_tim.unwrap();
            assert_eq!(observed.end_offset, record.len() as u64);

            let parent = directory.join("embedded");
            let mut bytes = vec![0x91; 9];
            bytes.extend_from_slice(&record);
            bytes.extend_from_slice(&[0x42; 3]);
            let second = bytes.len() as u64;
            bytes.extend_from_slice(&record);
            fs::write(&parent, bytes)?;
            let first_page = scan_ps_tim(&parent, 0, 10, 1)?;
            assert_eq!(first_page.candidates[0].offset, 9);
            let cursor = first_page.next_offset.context("remaining range")?;
            assert_eq!(cursor, 9 + record.len() as u64);
            let last_page = scan_ps_tim(&parent, cursor, 8 * 1024 * 1024, 1)?;
            assert_eq!(last_page.candidates[0].offset, second);
            assert_eq!(last_page.next_offset, None);

            let output = directory.join("png");
            assert!(decode_ps_tim(&parent, second, None, &output, 32).is_err());
            assert!(output.join(super::super::GENERATED_TEMP_DIRECTORY).is_dir());
            assert_eq!(fs::read_dir(&output)?.count(), 1);
            let png = decode_ps_tim(&parent, second, None, &output, DEFAULT_TIM_PNG_BYTES)?;
            assert_eq!(png.observed.offset, second);
            assert_eq!(png.decoded.stp_pixels, 1);
            let png = fs::read(png.path)?;
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(&png[37..41], b"IDAT");
            let packed = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
            let mut pixels = Vec::new();
            ZlibDecoder::new(&png[41..41 + packed]).read_to_end(&mut pixels)?;
            assert_eq!(pixels, [0, 255, 0, 0, 128]);
            Ok(())
        })();
        fs::remove_dir_all(directory)?;
        result
    }
}
