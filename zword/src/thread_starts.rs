//! Threaded rebases of iOS 12 to 14 era arm64e kernelcaches.
//!
//! The section `__TEXT,__thread_starts` begins with a 32-bit header whose bit
//! 0 selects the chain stride (8 bytes when set, 4 otherwise), followed by
//! 32-bit offsets from the kernel's Mach-O header address. Each offset starts
//! a chain of 64-bit slots. Every slot encodes (as in xnu
//! `rebase_threaded_starts` / `rebase_chain`):
//!
//! * bit 63: authenticated pointer; bit 62: bind (never valid in a kernel);
//! * bits 51..=61: delta to the next slot in units of the stride, 0 ends;
//! * authenticated: target = header address + bits 0..=31, diversity bits
//!   32..=47, address diversity bit 48, key bits 49..=50;
//! * plain: target = (bits 43..=50 << 56) | sign_extend_43(bits 0..=42).
//!
//! Decoding here is static (slide 0): the target is the unslid address.

use anyhow::{Result, ensure};
use serde::Serialize;

/// The most slots one decode will visit, across all chains.
pub const MAX_THREADED_SLOTS: usize = 16 * 1024 * 1024;
const MAX_STARTS: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AuthInfo {
    /// 0 IA, 1 IB, 2 DA, 3 DB.
    pub key: u8,
    pub diversity: u16,
    pub address_diversity: bool,
}

impl From<crate::macho_fixups::PointerAuth> for AuthInfo {
    /// The loader-fixup track's authenticated-pointer model.
    fn from(auth: crate::macho_fixups::PointerAuth) -> Self {
        use crate::macho_fixups::PacKey;
        Self {
            key: match auth.key {
                PacKey::Ia => 0,
                PacKey::Ib => 1,
                PacKey::Da => 2,
                PacKey::Db => 3,
            },
            diversity: auth.diversity,
            address_diversity: auth.address_diversity,
        }
    }
}

impl AuthInfo {
    pub fn key_name(self) -> &'static str {
        match self.key {
            0 => "IA",
            1 => "IB",
            2 => "DA",
            _ => "DB",
        }
    }
}

/// One decoded slot value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ThreadedPointer {
    pub target: u64,
    pub auth: Option<AuthInfo>,
    /// Bytes to the next slot in the chain, 0 for the last slot.
    pub next_delta: u64,
}

/// Decode one raw slot. `None` marks a bind, which kernels never use.
pub fn decode_slot(raw: u64, header_address: u64, stride: u64) -> Option<ThreadedPointer> {
    if raw & (1 << 62) != 0 {
        return None;
    }
    let next_delta = ((raw >> 51) & 0x7ff) * stride;
    if raw & (1 << 63) != 0 {
        return Some(ThreadedPointer {
            target: header_address.wrapping_add(raw & 0xffff_ffff),
            auth: Some(AuthInfo {
                key: ((raw >> 49) & 3) as u8,
                diversity: ((raw >> 32) & 0xffff) as u16,
                address_diversity: raw & (1 << 48) != 0,
            }),
            next_delta,
        });
    }
    let top8 = (raw >> 43) & 0xff;
    let bottom43 = raw & 0x7ff_ffff_ffff;
    let extended = (((bottom43 << 21) as i64) >> 21) as u64 & 0x00ff_ffff_ffff_ffff;
    Some(ThreadedPointer {
        target: (top8 << 56) | extended,
        auth: None,
        next_delta,
    })
}

/// The parsed `__thread_starts` header.
#[derive(Debug, Clone, Serialize)]
pub struct ThreadStarts {
    pub stride: u64,
    pub starts: Vec<u32>,
}

pub fn parse_starts(section: &[u8]) -> Result<ThreadStarts> {
    ensure!(
        section.len() >= 4,
        "__thread_starts is shorter than its header"
    );
    let header = u32::from_le_bytes(section[..4].try_into().unwrap());
    let stride = if header & 1 != 0 { 8 } else { 4 };
    let mut starts = Vec::new();
    for word in section[4..].chunks_exact(4) {
        let value = u32::from_le_bytes(word.try_into().unwrap());
        if value == u32::MAX {
            break;
        }
        ensure!(starts.len() < MAX_STARTS, "too many thread starts");
        starts.push(value);
    }
    Ok(ThreadStarts { stride, starts })
}

/// Outcome of walking every chain.
#[derive(Debug, Default, Serialize)]
pub struct ChainWalk {
    /// Slot offsets from the header address, sorted and unique.
    #[serde(skip)]
    pub locations: Vec<u32>,
    pub slot_count: usize,
    pub auth_count: usize,
    pub bind_count: usize,
    pub chains_cut: usize,
    pub warnings: Vec<String>,
}

/// Walk all chains. `read_u64` reads the 64-bit slot at a virtual address
/// (`None` when unmapped). A chain ends at a zero delta, a bind, an unmapped
/// slot, a slot already visited (a cycle or overlap), or the global bound.
pub fn walk(
    starts: &ThreadStarts,
    header_address: u64,
    mut read_u64: impl FnMut(u64) -> Option<u64>,
) -> ChainWalk {
    let mut walk = ChainWalk::default();
    'chains: for &start in &starts.starts {
        let mut address = header_address.wrapping_add(u64::from(start));
        loop {
            if walk.slot_count >= MAX_THREADED_SLOTS {
                walk.warnings
                    .push(format!("stopped after {MAX_THREADED_SLOTS} threaded slots"));
                walk.chains_cut += 1;
                break 'chains;
            }
            let Some(offset) = address
                .checked_sub(header_address)
                .and_then(|offset| u32::try_from(offset).ok())
            else {
                walk.chains_cut += 1;
                walk.warnings
                    .push(format!("threaded chain leaves the image at 0x{address:x}"));
                break;
            };
            // A nonzero delta always moves forward, so one chain cannot
            // cycle; chains that overlap are deduplicated below and the
            // global slot bound limits the repeated work.
            let Some(raw) = read_u64(address) else {
                walk.chains_cut += 1;
                walk.warnings
                    .push(format!("threaded chain reaches unmapped 0x{address:x}"));
                break;
            };
            let Some(pointer) = decode_slot(raw, header_address, starts.stride) else {
                walk.bind_count += 1;
                walk.chains_cut += 1;
                break;
            };
            walk.slot_count += 1;
            walk.auth_count += usize::from(pointer.auth.is_some());
            walk.locations.push(offset);
            if pointer.next_delta == 0 {
                break;
            }
            address = address.wrapping_add(pointer.next_delta);
        }
        if walk.warnings.len() > 64 {
            walk.warnings.truncate(64);
        }
    }
    walk.locations.sort_unstable();
    walk.locations.dedup();
    walk.slot_count = walk.locations.len();
    walk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_auth_and_plain_slots_by_hand() {
        // auth, key DA (2), addrDiv, diversity 0x1234, delta 2, offset 0x5000.
        let raw = (1u64 << 63) | (2 << 51) | (2 << 49) | (1 << 48) | (0x1234 << 32) | 0x5000;
        let slot = decode_slot(raw, 0xffff_fff0_0700_4000, 8).unwrap();
        assert_eq!(slot.target, 0xffff_fff0_0700_9000);
        assert_eq!(
            slot.auth,
            Some(AuthInfo {
                key: 2,
                diversity: 0x1234,
                address_diversity: true
            })
        );
        assert_eq!(slot.next_delta, 16);
        // plain kernel pointer 0xfffffff007123450: low 43 bits sign-extend
        // to 0x00fffff007123450, top byte 0xff goes in bits 43..=50.
        let low43 = 0xffff_fff0_0712_3450u64 & 0x7ff_ffff_ffff;
        let raw = (0xffu64 << 43) | low43;
        let slot = decode_slot(raw, 0, 8).unwrap();
        assert_eq!(slot.target, 0xffff_fff0_0712_3450);
        assert_eq!(slot.next_delta, 0);
        assert!(decode_slot(1 << 62, 0, 8).is_none());
    }
}
