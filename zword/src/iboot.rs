//! Identification, load base and layout of raw iBoot-family images
//! (SecureROM dumps, LLB, iBSS, iBEC, iBoot, iBootStage1/2, AVPBooter and
//! other iBoot-based firmwares) after their Image4 wrapper is removed.
//!
//! iBoot-family images place their build banner at 0x200
//! (`iBoot for j42d, Copyright 2007-2015, Apple Inc.`), the build style at
//! 0x240 (`RELEASE`) and the build tag at 0x280 (`iBoot-2817.1.94`). Current
//! images (iBoot-20457, iOS 27) moved the block by 0x80: banner at 0x280
//! (`iBoot for v53 Copyright 2007-2026, Apple Inc.`), style at 0x2c0 and tag
//! at 0x300, and start with reset code instead of a branch. These strings are
//! observed. The load base, the code/data split and every function label are
//! inferred and carry their evidence.

use serde::Serialize;

use crate::firmware_base::{self, BaseInference, RawArch};

pub const BANNER_OFFSET: usize = 0x200;
pub const STYLE_OFFSET: usize = 0x240;
pub const TAG_OFFSET: usize = 0x280;
/// Banner slots, oldest layout first; style and tag follow the banner at
/// +0x40 and +0x80 in both layouts.
pub const BANNER_OFFSETS: [usize; 2] = [BANNER_OFFSET, 0x280];
const STYLE_DELTA: usize = STYLE_OFFSET - BANNER_OFFSET;
const TAG_DELTA: usize = TAG_OFFSET - BANNER_OFFSET;
const PAGE: usize = 0x1000;

const KNOWN_FAMILIES: &[&str] = &[
    "iBoot",
    "iBSS",
    "iBEC",
    "LLB",
    "SecureROM",
    "AVPBooter",
    "iBootStage1",
    "iBootStage2",
    "iBootData",
];

#[derive(Debug, Clone, Serialize)]
pub struct BannerInfo {
    pub family: String,
    pub family_known: bool,
    pub target: Option<String>,
    pub banner: String,
    pub banner_offset: u64,
    pub build_style: Option<String>,
    pub build_tag: Option<String>,
    pub version: Option<String>,
}

fn c_string(bytes: &[u8], offset: usize, limit: usize) -> Option<String> {
    let window = bytes.get(offset..bytes.len().min(offset + limit))?;
    let end = window.iter().position(|&byte| byte == 0)?;
    let text = &window[..end];
    (!text.is_empty() && text.iter().all(|byte| (0x20..0x7f).contains(byte)))
        .then(|| String::from_utf8_lossy(text).into_owned())
}

/// Read the observed banner, build style and build tag at their fixed slots
/// (either layout; see the module documentation).
pub fn identify_banner(bytes: &[u8]) -> Option<BannerInfo> {
    BANNER_OFFSETS
        .iter()
        .find_map(|&offset| banner_at(bytes, offset))
}

fn banner_at(bytes: &[u8], offset: usize) -> Option<BannerInfo> {
    let banner = c_string(bytes, offset, 0x40)?;
    let (family, rest) = banner.split_once(" for ")?;
    if family.is_empty() || family.contains(' ') || !banner.contains("Apple") {
        return None;
    }
    // `j42d, Copyright ...` (older) or `v53 Copyright ...` (current).
    let target = rest
        .split([',', ' '])
        .next()
        .map(str::trim)
        .filter(|text| !text.is_empty());
    let build_tag = c_string(bytes, offset + TAG_DELTA, 0x80);
    let version = build_tag
        .as_deref()
        .and_then(|tag| tag.split_once('-'))
        .map(|(_, version)| version.to_owned());
    Some(BannerInfo {
        family_known: KNOWN_FAMILIES.contains(&family),
        family: family.to_owned(),
        target: target.map(str::to_owned),
        banner_offset: offset as u64,
        build_style: c_string(bytes, offset + STYLE_DELTA, 0x40),
        build_tag,
        version,
        banner,
    })
}

/// Instruction set from the first instruction: an AArch64 `B`, or an ARM
/// `B`/`LDR PC` vector, or AArch64 reset code. `None` when none is present.
pub fn guess_arch(bytes: &[u8]) -> Option<RawArch> {
    guess_arch_with_basis(bytes).map(|(arch, _)| arch)
}

/// [`guess_arch`] with what decided it: `first_instruction` (a branch or
/// vector at offset 0) or `reset_sequence` (AArch64 reset code that writes
/// a system register and synchronizes with a barrier in its first eight
/// instructions, as current iBoot images do).
pub fn guess_arch_with_basis(bytes: &[u8]) -> Option<(RawArch, &'static str)> {
    let word = |index: usize| {
        bytes
            .get(index * 4..index * 4 + 4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
    };
    let first = word(0)?;
    if first & 0xfc00_0000 == 0x1400_0000 {
        return Some((RawArch::Aarch64, "first_instruction"));
    }
    if first & 0xff00_0000 == 0xea00_0000 || first & 0xffff_f000 == 0xe59f_f000 {
        return Some((RawArch::Arm32, "first_instruction"));
    }
    // MSR/MRS (system register move, op0 = 2 or 3): 1101 0101 00L1 ...
    let system_move = |insn: u32| insn & 0xffd0_0000 == 0xd510_0000;
    // DSB, DMB, ISB: 0xd503301f | CRm << 8 | op2 << 5, op2 = 4, 5 or 6.
    let barrier =
        |insn: u32| insn & 0xffff_f01f == 0xd503_301f && (4..=6).contains(&((insn >> 5) & 7));
    if system_move(first) && (1..8).filter_map(word).any(barrier) {
        return Some((RawArch::Aarch64, "reset_sequence"));
    }
    None
}

/// Header words a 64-bit iBoot carries after its banner block. They are
/// only candidates: inference validates them like any other.
pub fn header_candidates(bytes: &[u8], arch: RawArch) -> Vec<(u64, u64)> {
    if arch != RawArch::Aarch64 {
        return Vec::new();
    }
    [0x300_usize, 0x318]
        .iter()
        .filter_map(|&offset| {
            let word = bytes.get(offset..offset + 8)?;
            Some((offset as u64, u64::from_le_bytes(word.try_into().ok()?)))
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct RawSegment {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Layout {
    /// `inferred_layout` (page classification) or `declared` (from a
    /// container's own records, such as Mach-O segments).
    pub state: &'static str,
    pub code_end: u64,
    pub pages_examined: usize,
    pub code_like_pages: usize,
    pub data_like_pages: usize,
    pub segments: Vec<RawSegment>,
}

/// Split an image into a leading code region and the data after it by
/// classifying 4 KiB pages: a page is code-like when most of its words are
/// neither zero, printable text, nor pointers into the image.
pub fn infer_layout(bytes: &[u8], arch: RawArch, base: Option<u64>) -> Layout {
    let length = bytes.len() as u64;
    let end = base.map(|base| base.saturating_add(length));
    let mut kinds = Vec::new();
    for page in bytes.chunks(PAGE) {
        let mut other = 0;
        let mut words = 0;
        let width = match arch {
            RawArch::Aarch64 => 8,
            RawArch::Arm32 => 4,
        };
        for chunk in page.chunks_exact(width) {
            let value = if width == 8 {
                u64::from_le_bytes(chunk.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
            };
            words += 1;
            let text = chunk
                .iter()
                .filter(|byte| (0x20..0x7f).contains(*byte))
                .count();
            let zeros = chunk.iter().filter(|byte| **byte == 0).count();
            let pointer = base.is_some_and(|base| value >= base && Some(value) < end);
            if value != 0 && text + zeros < width && !pointer {
                other += 1;
            }
        }
        kinds.push(words != 0 && other * 10 >= words * 6);
    }
    let code_like = kinds.iter().filter(|kind| **kind).count();
    // Page 0 holds the reset vector. The code region ends before the first
    // run of two data-like pages.
    let mut code_pages = kinds.len();
    for index in 1..kinds.len() {
        if !kinds[index] && kinds.get(index + 1).is_none_or(|kind| !kind) {
            code_pages = index;
            break;
        }
    }
    let code_end = ((code_pages * PAGE) as u64).min(length);
    let mut segments = vec![RawSegment {
        name: "__TEXT".to_owned(),
        offset: 0,
        size: code_end,
        executable: true,
        writable: false,
    }];
    if code_end < length {
        segments.push(RawSegment {
            name: "__DATA".to_owned(),
            offset: code_end,
            size: length - code_end,
            executable: false,
            writable: true,
        });
    }
    Layout {
        state: "inferred_layout",
        code_end,
        pages_examined: kinds.len(),
        code_like_pages: code_like,
        data_like_pages: kinds.len() - code_like,
        segments,
    }
}

#[derive(Debug, Serialize)]
pub struct IbootInspection {
    pub status: &'static str,
    pub size: u64,
    pub banner: Option<BannerInfo>,
    pub architecture: Option<RawArch>,
    pub architecture_basis: &'static str,
    pub reset_offset: u64,
    pub entry_address: Option<u64>,
    pub base: BaseInference,
    pub layout: Option<Layout>,
    pub notes: Vec<String>,
}

/// Inspect a plaintext iBoot-family image. `arch` and `base` override the
/// inferred values.
pub fn inspect(bytes: &[u8], arch: Option<RawArch>, base: Option<u64>) -> IbootInspection {
    let banner = identify_banner(bytes);
    let (architecture, basis) = match (arch, guess_arch_with_basis(bytes)) {
        (Some(arch), _) => (Some(arch), "user_supplied"),
        (None, Some((arch, basis))) => (Some(arch), basis),
        (None, None) => (None, "unknown"),
    };
    let mut notes = Vec::new();
    let Some(architecture) = architecture else {
        notes.push(
            "The first word is neither an AArch64 nor an ARM branch, nor AArch64 reset code; \
             pass the architecture explicitly to analyse this image."
                .to_owned(),
        );
        return IbootInspection {
            status: "unsupported",
            size: bytes.len() as u64,
            banner,
            architecture: None,
            architecture_basis: basis,
            reset_offset: 0,
            entry_address: None,
            base: firmware_base::infer(&[], RawArch::Aarch64, &[], None),
            layout: None,
            notes,
        };
    };
    if banner.is_none() {
        notes.push(
            "No iBoot-family banner at 0x200 or 0x280; treated as a generic raw image.".to_owned(),
        );
    }
    let header = header_candidates(bytes, architecture);
    let inference = firmware_base::infer(bytes, architecture, &header, base);
    let layout = infer_layout(bytes, architecture, inference.base);
    let reset = firmware_base::reset_offset(bytes, architecture);
    let status = if inference.base.is_some() {
        "complete"
    } else {
        notes.push("No load base could be inferred; supply one with --base.".to_owned());
        "partial"
    };
    IbootInspection {
        status,
        size: bytes.len() as u64,
        banner,
        architecture: Some(architecture),
        architecture_basis: basis,
        reset_offset: reset,
        // Execution starts at the first byte; the reset handler is the
        // target of its branch.
        entry_address: inference.base,
        base: inference,
        layout: Some(layout),
        notes,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn with_banner(mut image: Vec<u8>, family: &str) -> Vec<u8> {
        let banner = format!("{family} for j42d, Copyright 2007-2015, Apple Inc.");
        image[BANNER_OFFSET..BANNER_OFFSET + banner.len()].copy_from_slice(banner.as_bytes());
        image[STYLE_OFFSET..STYLE_OFFSET + 7].copy_from_slice(b"RELEASE");
        image[TAG_OFFSET..TAG_OFFSET + 15].copy_from_slice(b"iBoot-2817.1.94");
        image
    }

    #[test]
    fn reads_banner_slots_and_infers_layout() {
        let base = 0x1_8001_c000;
        let mut image = crate::firmware_base::tests::aarch64_image(base);
        image = with_banner(image, "iBSS");
        let info = identify_banner(&image).unwrap();
        assert_eq!(info.family, "iBSS");
        assert!(info.family_known);
        assert_eq!(info.target.as_deref(), Some("j42d"));
        assert_eq!(info.build_style.as_deref(), Some("RELEASE"));
        assert_eq!(info.version.as_deref(), Some("2817.1.94"));
        assert_eq!(guess_arch(&image), Some(RawArch::Aarch64));
        let report = inspect(&image, None, None);
        assert_eq!(report.base.base, Some(base));
        assert_eq!(report.reset_offset, 0x400);
        assert!(identify_banner(&[0; 0x400]).is_none());

        // Two code-like pages followed by two pages of text.
        let mut layout_image = Vec::new();
        for index in 0..0x800_u32 {
            layout_image.extend((0x9100_0000 | index).to_le_bytes());
        }
        layout_image.extend(b"string data\0".repeat(700));
        layout_image.resize(0x4000, 0);
        let layout = infer_layout(&layout_image, RawArch::Aarch64, None);
        assert_eq!(layout.code_end, 0x2000);
        assert_eq!(layout.segments.len(), 2);
        assert!(!layout.segments[1].executable);
    }

    /// The layout of the iOS 27.2.1 iBoot, LLB, iBSS and iBEC (iBoot-20457):
    /// reset code at 0 (no branch), banner at 0x280, style at 0x2c0 and tag
    /// at 0x300. robustness-4 ids 799, 801-803 were refused by firmware
    /// select ("the image architecture is unknown") and firmware inspect
    /// ("matches no supported firmware format").
    #[test]
    fn current_iboot_layout_is_recognized() {
        let base = 0x1_fc00_0000;
        let mut image = crate::firmware_base::tests::aarch64_image(base);
        // The first instructions of the real image: msr vbar_el1-class
        // write, isb, mrs, orr, orr, msr, isb, adrp.
        for (index, insn) in [
            0xd51c_211f_u32,
            0xd503_3fdf,
            0xd53c_1102,
            0xb25e_0042,
            0xb265_0042,
            0xd51c_1102,
            0xd503_3fdf,
            0x9000_0000,
        ]
        .iter()
        .enumerate()
        {
            image[index * 4..index * 4 + 4].copy_from_slice(&insn.to_le_bytes());
        }
        let banner = b"iBoot for v53 Copyright 2007-2026, Apple Inc.";
        image[0x280..0x280 + banner.len()].copy_from_slice(banner);
        image[0x2c0..0x2c7].copy_from_slice(b"RELEASE");
        image[0x300..0x310].copy_from_slice(b"iBoot-20457.42.5");
        let info = identify_banner(&image).expect("banner at 0x280");
        assert_eq!(info.family, "iBoot");
        assert!(info.family_known);
        assert_eq!(info.banner_offset, 0x280);
        assert_eq!(info.target.as_deref(), Some("v53"));
        assert_eq!(info.build_style.as_deref(), Some("RELEASE"));
        assert_eq!(info.version.as_deref(), Some("20457.42.5"));
        assert_eq!(
            guess_arch_with_basis(&image),
            Some((RawArch::Aarch64, "reset_sequence"))
        );
        assert_eq!(crate::raw_firmware::payload_kind(&image), "iboot_family");
        let report = inspect(&image, None, None);
        assert_eq!(report.architecture, Some(RawArch::Aarch64));
        assert_eq!(report.architecture_basis, "reset_sequence");
        assert!(report.layout.is_some());
        assert_ne!(report.status, "unsupported");

        // A system register write without a barrier, or a barrier without
        // a system register write first, is not enough.
        let mut lone = vec![0_u8; 0x40];
        lone[..4].copy_from_slice(&0xd51c_211f_u32.to_le_bytes());
        assert_eq!(guess_arch(&lone), None);
        lone[..4].copy_from_slice(&0xd503_3fdf_u32.to_le_bytes());
        lone[4..8].copy_from_slice(&0xd503_3fdf_u32.to_le_bytes());
        assert_eq!(guess_arch(&lone), None);
    }
}
