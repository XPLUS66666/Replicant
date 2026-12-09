//! Load-base inference for raw (non-Mach-O) AArch64 and ARM32 firmware.
//!
//! Raw boot images carry no load commands, so their link address is
//! inferred from the image itself and always reported as INFERRED with the
//! evidence that supports it:
//!
//! - `self_relocation_compare`: the reset path computes its own address with
//!   `ADR` and compares it with a literal holding the link address
//!   (`adr x0, _start; ldr x1, =_start; cmp x0, x1`). The literal is the base.
//! - `header_field`: a value from a fixed header slot of the image format
//!   (for 64-bit iBoot, the word at 0x300). Validated like any candidate.
//! - `string_pointer_vote`: aligned words treated as pointers vote for the
//!   page-aligned base that makes them point at the start of a C string.
//! - `pointer_density`: how many aligned words fall inside the image when it
//!   is loaded at the candidate base (validation of every candidate).
//!
//! Every inferred candidate must be loadable: on AArch64 the whole image
//! range is canonical (see [`loadable`]), on ARM32 it fits in 32 bits.
//!
//! A user-supplied base overrides inference and is labelled as such.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawArch {
    Aarch64,
    Arm32,
}

impl RawArch {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::Arm32 => "arm",
        }
    }

    fn pointer_bytes(self) -> usize {
        match self {
            Self::Aarch64 => 8,
            Self::Arm32 => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaseEvidence {
    SelfRelocationCompare {
        adr_offset: u64,
        literal_load_offset: u64,
        literal_offset: u64,
        compare_offset: u64,
        value: u64,
    },
    HeaderField {
        offset: u64,
        value: u64,
    },
    StringPointerVote {
        votes: usize,
        runner_up_votes: usize,
    },
    PointerDensity {
        in_image_pointers: usize,
        aligned_words: usize,
    },
    UserSupplied {
        value: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseCandidate {
    pub base: u64,
    pub sources: Vec<&'static str>,
    pub in_image_pointers: usize,
    pub string_votes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaseInference {
    /// `inferred`, `user_supplied`, or `unknown`.
    pub state: &'static str,
    pub base: Option<u64>,
    /// `high`, `medium`, `low`, `user`, or `none`.
    pub confidence: &'static str,
    pub evidence: Vec<BaseEvidence>,
    pub candidates: Vec<BaseCandidate>,
}

const MAX_SCAN_INSTRUCTIONS: usize = 512;
const MAX_POINTER_WORDS: usize = 4 * 1024 * 1024;
const MAX_STRINGS: usize = 200_000;
const MAX_CANDIDATES: usize = 16;

/// Infer the load base of `bytes`. `header` lists `(offset, value)` header
/// slots the caller's format defines; `user` overrides inference.
pub fn infer(
    bytes: &[u8],
    arch: RawArch,
    header: &[(u64, u64)],
    user: Option<u64>,
) -> BaseInference {
    if let Some(value) = user {
        let density = pointer_density(bytes, arch, value);
        return BaseInference {
            state: "user_supplied",
            base: Some(value),
            confidence: "user",
            evidence: vec![
                BaseEvidence::UserSupplied { value },
                BaseEvidence::PointerDensity {
                    in_image_pointers: density.0,
                    aligned_words: density.1,
                },
            ],
            candidates: Vec::new(),
        };
    }
    let mut sources: BTreeMap<u64, Vec<&'static str>> = BTreeMap::new();
    let mut evidence = Vec::new();
    let length = bytes.len() as u64;
    let relocation = match arch {
        RawArch::Aarch64 => self_relocation_aarch64(bytes),
        RawArch::Arm32 => self_relocation_arm32(bytes),
    };
    if let Some(found) = &relocation
        && loadable(arch, found.value(), length)
    {
        sources
            .entry(found.value())
            .or_default()
            .push("self_relocation_compare");
        evidence.push(found.clone());
    }
    for &(offset, value) in header {
        if value != 0 && loadable(arch, value, length) && value % 0x1000 == 0 {
            sources.entry(value).or_default().push("header_field");
            evidence.push(BaseEvidence::HeaderField { offset, value });
        }
    }
    let votes = string_pointer_votes(bytes, arch);
    let mut ranked: Vec<(u64, usize)> = votes.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top_votes: HashMap<u64, usize> = ranked.iter().take(MAX_CANDIDATES).copied().collect();
    if let Some(&(base, count)) = ranked.first()
        && count >= 4
    {
        sources.entry(base).or_default().push("string_pointer_vote");
    }
    let runner_up = ranked.get(1).map_or(0, |entry| entry.1);
    let mut candidates: Vec<BaseCandidate> = sources
        .into_iter()
        .take(MAX_CANDIDATES)
        .map(|(base, sources)| BaseCandidate {
            base,
            in_image_pointers: pointer_density(bytes, arch, base).0,
            string_votes: top_votes.get(&base).copied().unwrap_or(0),
            sources,
        })
        .collect();
    candidates.sort_by(|a, b| {
        b.sources
            .len()
            .cmp(&a.sources.len())
            .then(b.string_votes.cmp(&a.string_votes))
            .then(b.in_image_pointers.cmp(&a.in_image_pointers))
            .then(a.base.cmp(&b.base))
    });
    let Some(best) = candidates.first().cloned() else {
        return BaseInference {
            state: "unknown",
            base: None,
            confidence: "none",
            evidence,
            candidates,
        };
    };
    if best.sources.contains(&"string_pointer_vote") {
        evidence.push(BaseEvidence::StringPointerVote {
            votes: best.string_votes,
            runner_up_votes: runner_up,
        });
    }
    let density = pointer_density(bytes, arch, best.base);
    evidence.push(BaseEvidence::PointerDensity {
        in_image_pointers: density.0,
        aligned_words: density.1,
    });
    let strong = best
        .sources
        .iter()
        .any(|source| matches!(*source, "self_relocation_compare" | "header_field"));
    let confidence = if best.sources.len() >= 2 && density.0 >= 4 {
        "high"
    } else if (strong && density.0 >= 4)
        || (best.string_votes >= 16 && best.string_votes >= 4 * runner_up.max(1))
    {
        "medium"
    } else {
        "low"
    };
    BaseInference {
        state: "inferred",
        base: Some(best.base),
        confidence,
        evidence,
        candidates,
    }
}

impl BaseEvidence {
    fn value(&self) -> u64 {
        match self {
            Self::SelfRelocationCompare { value, .. }
            | Self::HeaderField { value, .. }
            | Self::UserSupplied { value } => *value,
            _ => 0,
        }
    }
}

/// Whether an image of `length` bytes can be loaded at `base`: the range
/// must not wrap, and on AArch64 both ends must be canonical virtual
/// addresses (bits 63..48 all clear, or all set), which every AArch64
/// translation regime requires. Two instructions or eight bytes of text read
/// as one 64-bit word are almost never canonical, so this keeps them from
/// voting for a load base.
pub fn loadable(arch: RawArch, base: u64, length: u64) -> bool {
    let Some(end) = base.checked_add(length.max(1) - 1) else {
        return false;
    };
    match arch {
        RawArch::Aarch64 => canonical(base) && canonical(end) && (base >> 48) == (end >> 48),
        RawArch::Arm32 => end <= u64::from(u32::MAX),
    }
}

fn canonical(address: u64) -> bool {
    matches!(address >> 48, 0 | 0xffff)
}

fn word32(bytes: &[u8], offset: u64) -> Option<u32> {
    let offset = usize::try_from(offset).ok()?;
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn word64(bytes: &[u8], offset: u64) -> Option<u64> {
    let offset = usize::try_from(offset).ok()?;
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// The reset handler offset: the target of an initial unconditional branch,
/// or 0 when the image does not start with one.
pub fn reset_offset(bytes: &[u8], arch: RawArch) -> u64 {
    let Some(first) = word32(bytes, 0) else {
        return 0;
    };
    let target = match arch {
        RawArch::Aarch64 if first & 0xfc00_0000 == 0x1400_0000 => {
            sign_extend(u64::from(first & 0x03ff_ffff), 26) * 4
        }
        RawArch::Arm32 if first & 0xff00_0000 == 0xea00_0000 => {
            8 + sign_extend(u64::from(first & 0x00ff_ffff), 24) * 4
        }
        _ => 0,
    };
    u64::try_from(target)
        .ok()
        .filter(|&target| target < bytes.len() as u64)
        .unwrap_or(0)
}

fn self_relocation_aarch64(bytes: &[u8]) -> Option<BaseEvidence> {
    let start = reset_offset(bytes, RawArch::Aarch64);
    // Per register: ADR of offset 0, and the literal load of a 64-bit value.
    let mut adr: [Option<u64>; 32] = [None; 32];
    let mut literal: [Option<(u64, u64, u64)>; 32] = [None; 32];
    for index in 0..MAX_SCAN_INSTRUCTIONS as u64 {
        let pc = start + index * 4;
        let insn = word32(bytes, pc)?;
        let rd = (insn & 31) as usize;
        if insn & 0x9f00_0000 == 0x1000_0000 {
            let immediate = (u64::from(insn >> 5) & 0x7_ffff) << 2 | u64::from(insn >> 29) & 3;
            let target = pc as i64 + sign_extend(immediate, 21);
            adr[rd] = (target == 0).then_some(pc);
            literal[rd] = None;
        } else if insn & 0xff00_0000 == 0x5800_0000 {
            let offset = sign_extend(u64::from(insn >> 5) & 0x7_ffff, 19) * 4;
            let at = u64::try_from(pc as i64 + offset).ok();
            literal[rd] = at.and_then(|at| word64(bytes, at).map(|value| (pc, at, value)));
            adr[rd] = None;
        } else if insn & 0xff20_fc1f == 0xeb00_001f {
            let n = ((insn >> 5) & 31) as usize;
            let m = ((insn >> 16) & 31) as usize;
            for (a, l) in [(n, m), (m, n)] {
                if let (Some(adr_offset), Some((load, at, value))) = (adr[a], literal[l])
                    && value % 4 == 0
                {
                    return Some(BaseEvidence::SelfRelocationCompare {
                        adr_offset,
                        literal_load_offset: load,
                        literal_offset: at,
                        compare_offset: pc,
                        value,
                    });
                }
            }
        } else if insn == 0xd65f_03c0 {
            // RET ends the reset path without a comparison.
            return None;
        } else if insn & 0xfc00_0000 == 0x1400_0000 {
            // Unconditional branches write no register.
        } else if insn & 0xfc00_0000 == 0x9400_0000 || insn & 0xffff_fc1f == 0xd63f_0000 {
            // BL / BLR: the callee may clobber x0-x18 and the link register
            // (AAPCS64 caller-saved set), so nothing tracked survives there.
            for register in (0..=18).chain([30]) {
                adr[register] = None;
                literal[register] = None;
            }
        } else {
            if rd != 31 {
                adr[rd] = None;
                literal[rd] = None;
            }
            // Load/store pair (bits 29..27 = 0b101, bit 25 = 0; L = bit 22):
            // a load also writes Rt2 (bits 14..10).
            if insn & 0x3a00_0000 == 0x2800_0000 && insn & (1 << 22) != 0 {
                let rt2 = ((insn >> 10) & 31) as usize;
                if rt2 != 31 {
                    adr[rt2] = None;
                    literal[rt2] = None;
                }
            }
        }
    }
    None
}

fn arm_immediate(insn: u32) -> u32 {
    let rotate = ((insn >> 8) & 15) * 2;
    (insn & 0xff).rotate_right(rotate)
}

fn self_relocation_arm32(bytes: &[u8]) -> Option<BaseEvidence> {
    let start = reset_offset(bytes, RawArch::Arm32);
    let mut adr: [Option<u64>; 16] = [None; 16];
    let mut literal: [Option<(u64, u64, u64)>; 16] = [None; 16];
    for index in 0..MAX_SCAN_INSTRUCTIONS as u64 {
        let pc = start + index * 4;
        let insn = word32(bytes, pc)?;
        if insn >> 28 != 0xe {
            continue;
        }
        let rd = ((insn >> 12) & 15) as usize;
        if insn & 0x0fff_0000 == 0x028f_0000 || insn & 0x0fff_0000 == 0x024f_0000 {
            let immediate = i64::from(arm_immediate(insn));
            let delta = if insn & 0x0fff_0000 == 0x028f_0000 {
                immediate
            } else {
                -immediate
            };
            adr[rd] = (pc as i64 + 8 + delta == 0).then_some(pc);
            literal[rd] = None;
        } else if insn & 0x0f7f_0000 == 0x051f_0000 {
            let immediate = i64::from(insn & 0xfff);
            let delta = if insn & (1 << 23) != 0 {
                immediate
            } else {
                -immediate
            };
            let at = u64::try_from(pc as i64 + 8 + delta).ok();
            literal[rd] =
                at.and_then(|at| word32(bytes, at).map(|value| (pc, at, u64::from(value))));
            adr[rd] = None;
        } else if insn & 0x0ff0_fff0 == 0x0150_0000 {
            let n = ((insn >> 16) & 15) as usize;
            let m = (insn & 15) as usize;
            for (a, l) in [(n, m), (m, n)] {
                if let (Some(adr_offset), Some((load, at, value))) = (adr[a], literal[l]) {
                    return Some(BaseEvidence::SelfRelocationCompare {
                        adr_offset,
                        literal_load_offset: load,
                        literal_offset: at,
                        compare_offset: pc,
                        value,
                    });
                }
            }
        } else if insn & 0x0c00_0000 == 0 {
            // Data processing writes Rd.
            adr[rd] = None;
            literal[rd] = None;
        } else if insn & 0x0c10_0000 == 0x0410_0000 {
            // Single data transfer load (LDR/LDRB, L = bit 20) writes Rd.
            adr[rd] = None;
            literal[rd] = None;
        } else if insn & 0x0e10_0000 == 0x0810_0000 {
            // LDM writes every register in its list.
            for register in 0..16 {
                if insn & (1 << register) != 0 {
                    adr[register] = None;
                    literal[register] = None;
                }
            }
        } else if insn & 0x0f00_0000 == 0x0b00_0000 || insn & 0x0fff_fff0 == 0x012f_ff30 {
            // BL / BLX: the callee may clobber r0-r3, r12 and lr (AAPCS).
            for register in [0, 1, 2, 3, 12, 14] {
                adr[register] = None;
                literal[register] = None;
            }
        }
    }
    None
}

fn pointer_words(bytes: &[u8], arch: RawArch) -> impl Iterator<Item = u64> + '_ {
    let width = arch.pointer_bytes();
    bytes
        .chunks_exact(width)
        .take(MAX_POINTER_WORDS)
        .map(move |chunk| match width {
            8 => u64::from_le_bytes(chunk.try_into().unwrap()),
            _ => u64::from(u32::from_le_bytes(chunk.try_into().unwrap())),
        })
}

/// `(aligned words pointing into [base, base + len), aligned words)`.
pub fn pointer_density(bytes: &[u8], arch: RawArch, base: u64) -> (usize, usize) {
    let end = base.saturating_add(bytes.len() as u64);
    let mut inside = 0;
    let mut total = 0;
    for value in pointer_words(bytes, arch) {
        total += 1;
        // Values below one page are too ambiguous to count.
        if value >= base && value < end && value >= 0x1000 {
            inside += 1;
        }
    }
    (inside, total)
}

/// Offsets where printable C strings of at least six bytes start.
pub fn string_starts(bytes: &[u8]) -> Vec<u64> {
    let mut starts = Vec::new();
    let mut run_start = None;
    for (index, &byte) in bytes.iter().enumerate() {
        let printable = (0x20..0x7f).contains(&byte) || byte == b'\n' || byte == b'\t';
        match (printable, run_start) {
            (true, None) => run_start = Some(index),
            (false, Some(start)) => {
                if byte == 0 && index - start >= 6 {
                    starts.push(start as u64);
                    if starts.len() == MAX_STRINGS {
                        return starts;
                    }
                }
                run_start = None;
            }
            _ => {}
        }
    }
    starts
}

fn string_pointer_votes(bytes: &[u8], arch: RawArch) -> HashMap<u64, usize> {
    let starts = string_starts(bytes);
    let mut by_page_offset: HashMap<u64, Vec<u64>> = HashMap::new();
    for start in starts {
        by_page_offset.entry(start & 0xfff).or_default().push(start);
    }
    let mut votes: HashMap<u64, usize> = HashMap::new();
    let length = bytes.len() as u64;
    for value in pointer_words(bytes, arch) {
        // A pointer must itself be an address the CPU can hold.
        if value < length || !loadable(arch, value, 1) {
            continue;
        }
        let Some(starts) = by_page_offset.get(&(value & 0xfff)) else {
            continue;
        };
        // Strings sharing a page offset would all vote; cap fan-out.
        if starts.len() > 64 {
            continue;
        }
        for &start in starts {
            let base = value - start;
            if base != 0 && loadable(arch, base, length) && votes.len() < 1_000_000 {
                *votes.entry(base).or_default() += 1;
            }
        }
    }
    votes
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small AArch64 image whose reset path compares ADR(_start) with a
    /// literal holding the link address, and which holds string pointers.
    pub(crate) fn aarch64_image(base: u64) -> Vec<u8> {
        let mut image = vec![0_u8; 0x2000];
        let put = |image: &mut Vec<u8>, offset: usize, insn: u32| {
            image[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
        };
        // 0x000: b 0x400
        put(&mut image, 0, 0x1400_0100);
        // 0x400: adr x0, #-0x400 (target 0): immlo = 0, immhi = (-0x400 >> 2)
        let imm = ((-0x400_i64) as u64) & 0x1f_ffff;
        put(
            &mut image,
            0x400,
            0x1000_0000 | (((imm >> 2) as u32 & 0x7_ffff) << 5) | ((imm as u32 & 3) << 29),
        );
        // 0x404: ldr x1, 0x800 (imm19 = (0x800 - 0x404) / 4)
        put(
            &mut image,
            0x404,
            0x5800_0001 | ((((0x800 - 0x404) / 4) as u32) << 5),
        );
        // 0x408: cmp x0, x1  (subs xzr, x0, x1)
        put(&mut image, 0x408, 0xeb01_001f);
        put(&mut image, 0x40c, 0xd65f_03c0);
        image[0x800..0x808].copy_from_slice(&base.to_le_bytes());
        // Strings at 0x1000.. and pointers to them at 0x1800..
        let mut offset = 0x1000;
        for (index, text) in [
            "usb_serial_init",
            "platform_get_nonce",
            "image4_validate",
            "nvram_save",
            "boot_tethered",
        ]
        .iter()
        .enumerate()
        {
            image[offset..offset + text.len()].copy_from_slice(text.as_bytes());
            let pointer = base + offset as u64;
            image[0x1800 + 8 * index..0x1808 + 8 * index].copy_from_slice(&pointer.to_le_bytes());
            offset += text.len() + 1;
        }
        image
    }

    #[test]
    fn infers_the_link_address_from_self_relocation_and_string_pointers() {
        let base = 0x1_8001_c000;
        let image = aarch64_image(base);
        let inference = infer(&image, RawArch::Aarch64, &[(0x300, 0)], None);
        assert_eq!(inference.state, "inferred");
        assert_eq!(inference.base, Some(base));
        assert_eq!(inference.confidence, "high");
        assert!(matches!(
            inference.evidence[0],
            BaseEvidence::SelfRelocationCompare {
                adr_offset: 0x400,
                literal_offset: 0x800,
                compare_offset: 0x408,
                ..
            }
        ));
        let user = infer(&image, RawArch::Aarch64, &[], Some(0x4000_0000));
        assert_eq!(user.state, "user_supplied");
        assert_eq!(user.base, Some(0x4000_0000));
        let blank = infer(&[0; 64], RawArch::Aarch64, &[], None);
        assert_eq!(blank.state, "unknown");
        assert_eq!(blank.base, None);
    }

    #[test]
    fn a_register_overwritten_before_the_compare_is_not_relocation_evidence() {
        // Encodings from the Arm ARM (A64 LDP signed offset, BL; A32 LDR
        // immediate), hand assembled.
        let put = |image: &mut Vec<u8>, offset: usize, insn: u32| {
            image[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
        };
        for clobber in [
            0xa940_07e2_u32, // ldp x2, x1, [sp]  (writes x1 as Rt2)
            0x9400_0002,     // bl #8             (caller-saved x0..x18 clobbered)
        ] {
            let mut image = aarch64_image(0x1_8001_c000);
            assert!(self_relocation_aarch64(&image).is_some());
            put(&mut image, 0x408, clobber);
            put(&mut image, 0x40c, 0xeb01_001f); // cmp x0, x1
            put(&mut image, 0x410, 0xd65f_03c0);
            assert!(
                self_relocation_aarch64(&image).is_none(),
                "{clobber:#x} must invalidate the tracked registers"
            );
        }

        let mut image = vec![0_u8; 0x1000];
        put(&mut image, 0, 0xea00_0000 | ((0x40 - 8) / 4));
        put(&mut image, 0x40, 0xe24f_0048); // sub r0, pc, #0x48 (= 0)
        put(&mut image, 0x44, 0xe59f_11b4); // ldr r1, [pc, #0x1b4]
        put(&mut image, 0x48, 0xe150_0001); // cmp r0, r1
        image[0x200..0x204].copy_from_slice(&0x5ff0_0000_u32.to_le_bytes());
        assert!(self_relocation_arm32(&image).is_some());
        for clobber in [
            0xe592_1000_u32, // ldr r1, [r2]
            0xe892_0002,     // ldm r2, {r1}
            0xeb00_0010,     // bl  (r0-r3 clobbered)
        ] {
            put(&mut image, 0x48, clobber);
            put(&mut image, 0x4c, 0xe150_0001);
            assert!(
                self_relocation_arm32(&image).is_none(),
                "{clobber:#x} must invalidate the tracked registers"
            );
        }
    }

    /// Pairs of AArch64 instructions read as one 64-bit word used to vote
    /// for page-aligned "bases" such as 0xd503201fd4172000 (nop; brk). The
    /// iOS 27.2.1 exclavecore bundle, AOP and AppleLPM firmware
    /// (robustness-4 ids 814, 806, 811) were mapped at such addresses with
    /// low confidence. A base must be a canonical virtual address.
    #[test]
    fn instruction_words_do_not_vote_for_a_non_canonical_base() {
        let base = 0x1_8001_c000_u64;
        let mut image = aarch64_image(base);
        // Drop the relocation compare so the votes decide.
        image[0x408..0x40c].copy_from_slice(&0xd503_201f_u32.to_le_bytes());
        image.resize(0x8000, 0);
        let starts = string_starts(&image);
        assert!(starts.len() >= 5);
        let bogus = 0xd503_201f_d417_2000_u64;
        let mut at = 0x2000;
        for _ in 0..40 {
            for &start in &starts {
                if at + 8 > image.len() {
                    break;
                }
                // Each word is `bogus + start`, so all of them vote for
                // `bogus` (200 votes against the 5 real string pointers).
                let word = bogus + start;
                image[at..at + 8].copy_from_slice(&word.to_le_bytes());
                at += 8;
            }
        }
        let inference = infer(&image, RawArch::Aarch64, &[], None);
        assert_eq!(inference.base, Some(base));
        assert!(
            inference.candidates.iter().all(|candidate| loadable(
                RawArch::Aarch64,
                candidate.base,
                image.len() as u64
            )),
            "{:?}",
            inference.candidates
        );
        assert!(!loadable(RawArch::Aarch64, bogus, 0x1000));
        assert!(loadable(RawArch::Aarch64, 0xffff_fff0_0700_4000, 0x1000));
        assert!(loadable(RawArch::Aarch64, 0x1_fc00_0000, 0x40_0000));
        assert!(!loadable(RawArch::Aarch64, 0x0000_ffff_ffff_f000, 0x2000));
        assert!(!loadable(RawArch::Arm32, 0xffff_f000, 0x2000));
    }

    #[test]
    fn infers_arm32_base_from_adr_ldr_cmp() {
        let base = 0x5ff0_0000_u64;
        let mut image = vec![0_u8; 0x1000];
        let put = |image: &mut Vec<u8>, offset: usize, insn: u32| {
            image[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
        };
        // 0x00: b 0x40   (imm24 = (0x40 - 8) / 4)
        put(&mut image, 0, 0xea00_0000 | ((0x40 - 8) / 4));
        // 0x40: sub r0, pc, #0x48  -> 0x40 + 8 - 0x48 = 0
        put(&mut image, 0x40, 0xe24f_0048);
        // 0x44: ldr r1, [pc, #0x1b4] -> 0x44 + 8 + 0x1b4 = 0x200
        put(&mut image, 0x44, 0xe59f_11b4);
        // 0x48: cmp r0, r1
        put(&mut image, 0x48, 0xe150_0001);
        image[0x200..0x204].copy_from_slice(&(base as u32).to_le_bytes());
        let inference = infer(&image, RawArch::Arm32, &[], None);
        assert_eq!(inference.base, Some(base));
        assert!(matches!(
            inference.evidence[0],
            BaseEvidence::SelfRelocationCompare {
                literal_offset: 0x200,
                ..
            }
        ));
    }
}
