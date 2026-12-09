//! Chained fixups of kernel collections and kernelcaches, decoded statically
//! (slide 0).
//!
//! The general loader-fixup decoder (`macho_fixups`, arm64e-fixups track)
//! materializes one row per slot. A kernel collection has about a million
//! slots, so this module keeps its own compact index (4 bytes per slot) and
//! decodes values on demand, for the kernel formats of Apple's
//! `mach-o/fixup-chains.h`; `tests/kernelcache.rs` checks that both decoders
//! agree on every slot, and `AuthInfo` converts from `macho_fixups::PointerAuth`:
//!
//! * `DYLD_CHAINED_PTR_ARM64E_KERNEL` (7): arm64e rebase/auth-rebase layout,
//!   stride 4, targets are offsets from the image base;
//! * `DYLD_CHAINED_PTR_64_KERNEL_CACHE` (8), stride 4, and
//!   `DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE` (11), stride 1:
//!   `target:30 cacheLevel:2 diversity:16 addrDiv:1 key:2 next:12 isAuth:1`,
//!   targets are offsets from the base of collection `cacheLevel`.
//!
//! Other formats are reported as unsupported rather than guessed.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

pub use crate::thread_starts::AuthInfo;

pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
const START_NONE: u16 = 0xffff;
const START_MULTI: u16 = 0x8000;
const START_LAST: u16 = 0x8000;
const MAX_SEGMENTS: usize = 1024;
const MAX_PAGES: usize = 4 * 1024 * 1024;

/// One decoded pointer slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KernelPointer {
    /// Unslid target address, when the collection level is this one.
    pub target: Option<u64>,
    /// Raw collection-relative target for another collection level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<(u8, u64)>,
    pub auth: Option<AuthInfo>,
    /// Bytes to the next slot, 0 at the end of the chain.
    pub next_delta: u64,
}

pub fn stride(format: u16) -> Option<u64> {
    match format {
        DYLD_CHAINED_PTR_ARM64E_KERNEL | DYLD_CHAINED_PTR_64_KERNEL_CACHE => Some(4),
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Some(1),
        _ => None,
    }
}

pub fn format_name(format: u16) -> &'static str {
    match format {
        1 => "arm64e",
        2 => "64",
        3 => "32",
        4 => "32_cache",
        5 => "32_firmware",
        6 => "64_offset",
        7 => "arm64e_kernel",
        8 => "64_kernel_cache",
        9 => "arm64e_userland",
        10 => "arm64e_firmware",
        11 => "x86_64_kernel_cache",
        12 => "arm64e_userland24",
        13 => "arm64e_shared_cache",
        14 => "arm64e_segmented",
        _ => "unknown",
    }
}

/// Decode a raw slot. `base` is this collection's base address.
pub fn decode(format: u16, raw: u64, base: u64) -> Option<KernelPointer> {
    let stride = stride(format)?;
    match format {
        DYLD_CHAINED_PTR_64_KERNEL_CACHE | DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => {
            let offset = raw & 0x3fff_ffff;
            let level = ((raw >> 30) & 3) as u8;
            let auth = (raw >> 63) & 1 != 0;
            let (target, external) = if level == 0 {
                (Some(base.wrapping_add(offset)), None)
            } else {
                (None, Some((level, offset)))
            };
            Some(KernelPointer {
                target,
                external,
                auth: auth.then(|| AuthInfo {
                    key: ((raw >> 49) & 3) as u8,
                    diversity: ((raw >> 32) & 0xffff) as u16,
                    address_diversity: (raw >> 48) & 1 != 0,
                }),
                next_delta: ((raw >> 51) & 0xfff) * stride,
            })
        }
        DYLD_CHAINED_PTR_ARM64E_KERNEL => {
            let auth = (raw >> 63) & 1 != 0;
            let bind = (raw >> 62) & 1 != 0;
            if bind {
                return None;
            }
            let next_delta = ((raw >> 51) & 0x7ff) * stride;
            if auth {
                Some(KernelPointer {
                    target: Some(base.wrapping_add(raw & 0xffff_ffff)),
                    external: None,
                    auth: Some(AuthInfo {
                        key: ((raw >> 49) & 3) as u8,
                        diversity: ((raw >> 32) & 0xffff) as u16,
                        address_diversity: (raw >> 48) & 1 != 0,
                    }),
                    next_delta,
                })
            } else {
                let high8 = (raw >> 43) & 0xff;
                let target = base.wrapping_add(raw & 0x7ff_ffff_ffff) | (high8 << 56);
                Some(KernelPointer {
                    target: Some(target),
                    external: None,
                    auth: None,
                    next_delta,
                })
            }
        }
        _ => None,
    }
}

/// Chain starts for one segment.
#[derive(Debug, Clone, Serialize)]
pub struct SegmentStarts {
    pub segment_index: usize,
    pub page_size: u16,
    pub pointer_format: u16,
    pub segment_offset: u64,
    pub page_count: usize,
    #[serde(skip)]
    page_starts: Vec<u16>,
}

impl SegmentStarts {
    /// Offsets within page `page` where chains begin.
    pub fn chain_starts(&self, page: usize) -> Vec<u16> {
        let Some(&start) = self.page_starts.get(page) else {
            return Vec::new();
        };
        if start == START_NONE {
            return Vec::new();
        }
        if start & START_MULTI == 0 {
            return vec![start];
        }
        let mut starts = Vec::new();
        let mut index = usize::from(start & !START_MULTI);
        while let Some(&value) = self.page_starts.get(index) {
            starts.push(value & !START_LAST);
            if value & START_LAST != 0 || starts.len() >= 4096 {
                break;
            }
            index += 1;
        }
        starts
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainedStarts {
    pub fixups_version: u32,
    pub imports_count: u32,
    pub segments: Vec<SegmentStarts>,
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("chained fixups truncated")?
            .try_into()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("chained fixups truncated")?
            .try_into()?,
    ))
}

/// Parse the `LC_DYLD_CHAINED_FIXUPS` payload.
pub fn parse(blob: &[u8]) -> Result<ChainedStarts> {
    let version = u32_at(blob, 0)?;
    ensure!(version == 0, "unsupported chained fixups version {version}");
    let starts_offset = u32_at(blob, 4)? as usize;
    let imports_count = u32_at(blob, 16)?;
    let segment_count = u32_at(blob, starts_offset)? as usize;
    ensure!(
        segment_count <= MAX_SEGMENTS,
        "chained fixups declare {segment_count} segments"
    );
    let mut segments = Vec::new();
    let mut pages = 0usize;
    for index in 0..segment_count {
        let info = u32_at(blob, starts_offset + 4 + index * 4)? as usize;
        if info == 0 {
            continue;
        }
        let at = starts_offset
            .checked_add(info)
            .context("segment starts offset overflow")?;
        let size = u32_at(blob, at)? as usize;
        let page_size = u16_at(blob, at + 4)?;
        let pointer_format = u16_at(blob, at + 6)?;
        let segment_offset = u64::from_le_bytes(
            blob.get(at + 8..at + 16)
                .context("chained fixups truncated")?
                .try_into()?,
        );
        let page_count = usize::from(u16_at(blob, at + 20)?);
        ensure!(size >= 22, "segment starts record is too small");
        ensure!(page_size != 0, "segment starts page size is zero");
        let entries = (size - 22) / 2;
        ensure!(entries >= page_count, "segment page starts are truncated");
        pages = pages.saturating_add(entries);
        ensure!(pages <= MAX_PAGES, "chained fixups declare too many pages");
        let mut page_starts = Vec::with_capacity(entries);
        for entry in 0..entries {
            page_starts.push(u16_at(blob, at + 22 + entry * 2)?);
        }
        segments.push(SegmentStarts {
            segment_index: index,
            page_size,
            pointer_format,
            segment_offset,
            page_count,
            page_starts,
        });
    }
    Ok(ChainedStarts {
        fixups_version: version,
        imports_count,
        segments,
    })
}

/// Summary of a full walk.
#[derive(Debug, Default, Serialize)]
pub struct ChainedWalk {
    /// Slot offsets from the collection base, sorted and unique.
    #[serde(skip)]
    pub locations: Vec<u32>,
    /// `(first slot offset, pointer format)` per segment, sorted.
    #[serde(skip)]
    pub formats: Vec<(u32, u16)>,
    pub slot_count: usize,
    pub auth_count: usize,
    pub external_count: usize,
    pub unsupported_formats: Vec<u16>,
    pub chains_cut: usize,
    pub warnings: Vec<String>,
}

/// Visit every slot. `read_u64` reads the slot at a virtual address.
pub fn walk(
    starts: &ChainedStarts,
    base: u64,
    max_slots: usize,
    mut read_u64: impl FnMut(u64) -> Option<u64>,
) -> Result<ChainedWalk> {
    let mut walk = ChainedWalk::default();
    // Chain starts tried, whether or not they gave a slot. A chain that is
    // cut at its first read counted for nothing, so 4 million pages that
    // all name one 4,096-entry start list were 2^34 starts under a slot
    // limit that never moved. Every chain of a real table holds at least
    // one slot, so starts are bounded by the same number as slots.
    let mut chain_starts = 0usize;
    for segment in &starts.segments {
        if stride(segment.pointer_format).is_none() {
            if !walk.unsupported_formats.contains(&segment.pointer_format) {
                walk.unsupported_formats.push(segment.pointer_format);
            }
            continue;
        }
        if let Ok(first) = u32::try_from(segment.segment_offset) {
            walk.formats.push((first, segment.pointer_format));
        }
        for page in 0..segment.page_count {
            let page_address = base
                .wrapping_add(segment.segment_offset)
                .wrapping_add(page as u64 * u64::from(segment.page_size));
            for start in segment.chain_starts(page) {
                chain_starts += 1;
                if chain_starts > max_slots {
                    bail!("chained fixups exceed {max_slots} chain starts");
                }
                let mut offset = u64::from(start);
                let mut steps = 0usize;
                loop {
                    if walk.slot_count >= max_slots {
                        bail!("chained fixups exceed {max_slots} slots");
                    }
                    if offset + 8 > u64::from(segment.page_size) || steps > 65_536 {
                        walk.chains_cut += 1;
                        if walk.warnings.len() < 64 {
                            walk.warnings.push(format!(
                                "chain leaves page at 0x{:x}",
                                page_address.wrapping_add(offset)
                            ));
                        }
                        break;
                    }
                    let address = page_address.wrapping_add(offset);
                    let Some(raw) = read_u64(address) else {
                        walk.chains_cut += 1;
                        break;
                    };
                    let Some(pointer) = decode(segment.pointer_format, raw, base) else {
                        walk.chains_cut += 1;
                        break;
                    };
                    walk.slot_count += 1;
                    walk.auth_count += usize::from(pointer.auth.is_some());
                    walk.external_count += usize::from(pointer.external.is_some());
                    let Some(slot) = address
                        .checked_sub(base)
                        .and_then(|slot| u32::try_from(slot).ok())
                    else {
                        walk.chains_cut += 1;
                        break;
                    };
                    walk.locations.push(slot);
                    if pointer.next_delta == 0 {
                        break;
                    }
                    offset += pointer.next_delta;
                    steps += 1;
                }
            }
        }
    }
    walk.locations.sort_unstable();
    walk.locations.dedup();
    walk.formats.sort_unstable();
    Ok(walk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_cache_rebase_fields_by_hand() {
        // isAuth, next 3, key IA, addrDiv, diversity 0xbeef, level 0, offset 0x1230.
        let raw = (1u64 << 63) | (3 << 51) | (1 << 48) | (0xbeef << 32) | 0x1230;
        let pointer = decode(8, raw, 0xffff_fe00_0700_4000).unwrap();
        assert_eq!(pointer.target, Some(0xffff_fe00_0700_5230));
        assert_eq!(pointer.next_delta, 12);
        let auth = pointer.auth.unwrap();
        assert_eq!(
            (auth.key, auth.diversity, auth.address_diversity),
            (0, 0xbeef, true)
        );
        // level 1, x86: stride 1.
        let raw = (5u64 << 51) | (1 << 30) | 0x40;
        let pointer = decode(11, raw, 0).unwrap();
        assert_eq!(pointer.target, None);
        assert_eq!(pointer.external, Some((1, 0x40)));
        assert_eq!(pointer.next_delta, 5);
        assert!(decode(2, 0, 0).is_none());
    }

    // ---- security review 2026-12-02 ----

    /// Security review M9: a chain cut at its first read gave no slot, so
    /// it never counted toward `max_slots`. 200 pages that all name one
    /// 4,096-entry start list, none of whose slots can be read: 819,200
    /// starts under a limit of 10,000 (the review's case: 4 million pages).
    #[test]
    fn chain_starts_that_give_no_slot_count_toward_the_limit() {
        let pages = 200usize;
        let mut page_starts = vec![START_MULTI | pages as u16; pages];
        page_starts.extend(vec![0u16; 4096]);
        let starts = ChainedStarts {
            fixups_version: 0,
            imports_count: 0,
            segments: vec![SegmentStarts {
                segment_index: 0,
                page_size: 0x4000,
                pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                segment_offset: 0,
                page_count: pages,
                page_starts,
            }],
        };
        let mut reads = 0usize;
        let result = walk(&starts, 0x1000, 10_000, |_| {
            reads += 1;
            None
        });
        let error = result.map(|walk| walk.chains_cut).unwrap_err();
        assert!(error.to_string().contains("chain starts"), "{error}");
        assert_eq!(reads, 10_000);

        // Inside the limit the cut chains are counted, not refused.
        let walked = walk(&starts, 0x1000, 1 << 20, |_| None).unwrap();
        assert_eq!(walked.chains_cut, pages * 4096);
        assert_eq!(walked.slot_count, 0);
    }
}
