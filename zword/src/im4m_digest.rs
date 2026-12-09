//! Streaming digests used by Image4 manifests and BuildManifest files.
//!
//! SHA-1 (FIPS 180-4) is implemented here because no SHA-1 crate is
//! available offline; SHA-256/384 come from the `sha2` dependency. Apple
//! manifests use SHA-1 (20-byte digests, older builds) and SHA-384 (48-byte
//! digests). The digest family is chosen by the recorded digest length.

use std::io::Read;

use anyhow::Result;
use serde::Serialize;
use sha2::Digest;

#[derive(Clone)]
pub(crate) struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ],
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }
}

impl Sha1 {
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len() as u64);
        if self.buffered != 0 {
            let take = (64 - self.buffered).min(bytes.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&bytes[..take]);
            self.buffered += take;
            bytes = &bytes[take..];
            if self.buffered < 64 {
                return;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffered = 0;
        }
        let mut chunks = bytes.chunks_exact(64);
        for chunk in &mut chunks {
            self.compress(chunk.try_into().unwrap());
        }
        let rest = chunks.remainder();
        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.length.wrapping_mul(8);
        let mut padding = vec![0x80_u8];
        let zeros = (55_usize.wrapping_sub(self.buffered)) % 64;
        padding.extend(std::iter::repeat_n(0, zeros));
        padding.extend(bits.to_be_bytes());
        let length = self.length;
        self.update(&padding);
        self.length = length;
        let mut output = [0; 20];
        for (chunk, word) in output.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        output
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut schedule = [0_u32; 80];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            schedule[index] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for index in 16..80 {
            schedule[index] = (schedule[index - 3]
                ^ schedule[index - 8]
                ^ schedule[index - 14]
                ^ schedule[index - 16])
                .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (index, word) in schedule.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (state, value) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(value);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestKind {
    Sha1,
    Sha256,
    Sha384,
}

impl DigestKind {
    /// The digest family implied by a recorded digest length.
    pub fn for_length(length: usize) -> Option<Self> {
        match length {
            20 => Some(Self::Sha1),
            32 => Some(Self::Sha256),
            48 => Some(Self::Sha384),
            _ => None,
        }
    }
}

pub(crate) enum Hasher {
    Sha1(Sha1),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
}

impl Hasher {
    pub fn new(kind: DigestKind) -> Self {
        match kind {
            DigestKind::Sha1 => Self::Sha1(Sha1::default()),
            DigestKind::Sha256 => Self::Sha256(sha2::Sha256::new()),
            DigestKind::Sha384 => Self::Sha384(sha2::Sha384::new()),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hasher) => hasher.update(bytes),
            Self::Sha256(hasher) => hasher.update(bytes),
            Self::Sha384(hasher) => hasher.update(bytes),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha1(hasher) => hasher.finish().to_vec(),
            Self::Sha256(hasher) => hasher.finalize().to_vec(),
            Self::Sha384(hasher) => hasher.finalize().to_vec(),
        }
    }
}

/// Digest a stream with up to `limit` bytes, replacing the bytes at
/// `patch.0` with `patch.1` (used to re-tag an IM4P's type field).
pub(crate) fn digest_stream<R: Read>(
    kinds: &[DigestKind],
    reader: &mut R,
    limit: u64,
    patch: Option<(u64, [u8; 4])>,
) -> Result<Vec<Vec<u8>>> {
    let mut hashers: Vec<Hasher> = kinds.iter().map(|&kind| Hasher::new(kind)).collect();
    let mut buffer = vec![0_u8; 1 << 16];
    let mut position = 0_u64;
    let mut reader = reader.take(limit);
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &mut buffer[..read];
        if let Some((offset, bytes)) = patch {
            for (index, byte) in bytes.iter().enumerate() {
                let at = offset + index as u64;
                if (position..position + read as u64).contains(&at) {
                    chunk[(at - position) as usize] = *byte;
                }
            }
        }
        for hasher in &mut hashers {
            hasher.update(chunk);
        }
        position += read as u64;
    }
    Ok(hashers.into_iter().map(Hasher::finish).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::im4m_der::hex;

    #[test]
    fn sha1_matches_fips_180_examples() {
        // FIPS 180-4 / RFC 3174 test vectors.
        for (message, expected) in [
            (&b""[..], "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ] {
            let mut hasher = Sha1::default();
            // Feed in uneven pieces to exercise buffering.
            for piece in message.chunks(7) {
                hasher.update(piece);
            }
            assert_eq!(hex(&hasher.finish()), expected);
        }
        let mut hasher = Sha1::default();
        hasher.update(&vec![b'a'; 1_000_000]);
        assert_eq!(
            hex(&hasher.finish()),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn patched_stream_digest_equals_digest_of_patched_bytes() {
        let original = b"0123456789IM4Pkrnlabcdef".to_vec();
        let mut patched = original.clone();
        patched[14..18].copy_from_slice(b"rkrn");
        let mut expected = Sha1::default();
        expected.update(&patched);
        let digests = digest_stream(
            &[DigestKind::Sha1],
            &mut original.as_slice(),
            u64::MAX,
            Some((14, *b"rkrn")),
        )
        .unwrap();
        assert_eq!(digests[0], expected.finish());
    }
}
