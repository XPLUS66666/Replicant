//! Apple trust caches (static, restore and loadable), versions 0, 1 and 2.
//!
//! Little-endian header: `u32 version`, 16-byte UUID, `u32 entry_count`.
//! Entries: v0 is a 20-byte CDHash; v1 adds `hash_type` and `flags`; v2
//! adds `constraint_category` and a reserved byte (24 bytes per entry).
//! The declared count must fill the input exactly; anything else is
//! reported as an explicit failed state.

use anyhow::{Result, bail, ensure};
use serde::Serialize;

use crate::im4m_der::hex;

pub const MAX_PAGE: usize = 1000;

#[derive(Debug, Serialize)]
pub struct TrustCacheEntry {
    pub index: usize,
    pub cdhash: String,
    pub hash_type: Option<u8>,
    pub hash_type_name: Option<&'static str>,
    pub flags: Option<u8>,
    pub flag_names: Vec<&'static str>,
    pub constraint_category: Option<u8>,
}

#[derive(Debug, Serialize)]
pub struct TrustCachePage {
    pub status: &'static str,
    pub version: u32,
    pub uuid: String,
    pub entry_count: u32,
    pub entry_size: usize,
    pub offset: usize,
    pub returned: usize,
    pub next_offset: Option<usize>,
    pub entries: Vec<TrustCacheEntry>,
}

fn layout(bytes: &[u8]) -> Result<(u32, u32, usize)> {
    ensure!(bytes.len() >= 24, "trust cache header is truncated");
    let version = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let count = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let entry_size = match version {
        0 => 20,
        1 => 22,
        2 => 24,
        _ => bail!("trust cache version {version} is not supported (0, 1 and 2 are)"),
    };
    let expected = (count as u64)
        .checked_mul(entry_size as u64)
        .and_then(|size| size.checked_add(24));
    ensure!(
        expected == Some(bytes.len() as u64),
        "trust cache declares {count} entries of {entry_size} bytes, which does not fill its {} bytes",
        bytes.len()
    );
    Ok((version, count, entry_size))
}

pub fn looks_like_trustcache(bytes: &[u8]) -> bool {
    layout(bytes).is_ok_and(|(_, count, _)| count != 0)
}

fn hash_type_name(value: u8) -> Option<&'static str> {
    // CS_HASHTYPE_* from xnu's cs_blobs.h.
    Some(match value {
        1 => "sha1",
        2 => "sha256",
        3 => "sha256_truncated",
        4 => "sha384",
        _ => return None,
    })
}

pub fn page(bytes: &[u8], offset: usize, limit: usize) -> Result<TrustCachePage> {
    ensure!(
        limit <= MAX_PAGE,
        "trust cache page limit exceeds {MAX_PAGE}"
    );
    let (version, count, entry_size) = layout(bytes)?;
    let entries: Vec<_> = (offset..(count as usize).min(offset.saturating_add(limit)))
        .map(|index| {
            let entry = &bytes[24 + index * entry_size..24 + (index + 1) * entry_size];
            let hash_type = (version >= 1).then(|| entry[20]);
            let flags = (version >= 1).then(|| entry[21]);
            let mut flag_names = Vec::new();
            if let Some(flags) = flags {
                // CS_TRUST_CACHE_AMFID and CS_TRUST_CACHE_ANE (xnu trust_cache).
                if flags & 1 != 0 {
                    flag_names.push("amfid");
                }
                if flags & 2 != 0 {
                    flag_names.push("ane");
                }
                if flags & !3 != 0 {
                    flag_names.push("unknown_bits");
                }
            }
            TrustCacheEntry {
                index,
                cdhash: hex(&entry[..20]),
                hash_type,
                hash_type_name: hash_type.and_then(hash_type_name),
                flags,
                flag_names,
                constraint_category: (version >= 2).then(|| entry[22]),
            }
        })
        .collect();
    let end = offset.saturating_add(entries.len());
    Ok(TrustCachePage {
        status: "complete",
        version,
        uuid: hex(&bytes[4..20]),
        entry_count: count,
        entry_size,
        offset,
        returned: entries.len(),
        next_offset: (end < count as usize).then_some(end),
        entries,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn build(version: u32, entries: &[([u8; 20], u8, u8, u8)]) -> Vec<u8> {
        let mut bytes = version.to_le_bytes().to_vec();
        bytes.extend(0x10_u8..0x20);
        bytes.extend((entries.len() as u32).to_le_bytes());
        for (hash, kind, flags, category) in entries {
            bytes.extend(hash);
            if version >= 1 {
                bytes.extend([*kind, *flags]);
            }
            if version >= 2 {
                bytes.extend([*category, 0]);
            }
        }
        bytes
    }

    #[test]
    fn decodes_each_version_and_rejects_inconsistent_counts() -> Result<()> {
        let entries = [([0xab; 20], 2, 1, 0), ([0xcd; 20], 4, 3, 7)];
        for (version, size) in [(0, 20), (1, 22), (2, 24)] {
            let bytes = build(version, &entries);
            assert_eq!(bytes.len(), 24 + 2 * size);
            assert!(looks_like_trustcache(&bytes));
            let page = page(&bytes, 1, 10)?;
            assert_eq!(page.uuid, "101112131415161718191a1b1c1d1e1f");
            assert_eq!(page.entries[0].cdhash, "cd".repeat(20));
            assert_eq!(page.entries[0].index, 1);
            if version >= 1 {
                assert_eq!(page.entries[0].hash_type_name, Some("sha384"));
                assert_eq!(page.entries[0].flag_names, ["amfid", "ane"]);
            } else {
                assert_eq!(page.entries[0].hash_type, None);
            }
            assert_eq!(
                page.entries[0].constraint_category,
                (version == 2).then_some(7)
            );
        }
        let mut short = build(1, &entries);
        short.pop();
        assert!(page(&short, 0, 10).is_err());
        let mut huge = build(2, &entries);
        huge[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(page(&huge, 0, 10).is_err());
        assert!(page(&build(3, &entries), 0, 10).is_err());
        Ok(())
    }
}
