//! AES (FIPS-197) block cipher and CBC mode, in safe Rust.
//!
//! The cipher is implemented here from the standard (the `aes` crate, which
//! the AEA reader uses, is also a dependency and could replace it). It is
//! used only to decrypt Image4 payloads with a key the user supplies; it is
//! not constant-time (table lookups, branching `gf_mul`) and must not be used
//! to protect secrets. The key schedule is cleared when the cipher is
//! dropped (see [`crate::secret`]).

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

const fn gf_inverse(value: u8) -> u8 {
    // value^254 is the multiplicative inverse in GF(2^8); 0 maps to 0.
    let mut result = 1_u8;
    let mut base = value;
    let mut exponent = 254_u32;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    if value == 0 { 0 } else { result }
}

const fn build_sbox() -> [u8; 256] {
    let mut table = [0_u8; 256];
    let mut index = 0;
    while index < 256 {
        let b = gf_inverse(index as u8);
        table[index] =
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        index += 1;
    }
    table
}

const fn build_inverse(sbox: &[u8; 256]) -> [u8; 256] {
    let mut table = [0_u8; 256];
    let mut index = 0;
    while index < 256 {
        table[sbox[index] as usize] = index as u8;
        index += 1;
    }
    table
}

const SBOX: [u8; 256] = build_sbox();
const INV_SBOX: [u8; 256] = build_inverse(&SBOX);

pub(crate) struct Aes {
    rounds: usize,
    round_keys: [[u8; 16]; 15],
}

impl Aes {
    /// Expand a 16-, 24- or 32-byte key.
    pub fn new(key: &[u8]) -> Option<Self> {
        let words = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = words + 6;
        let total = 4 * (rounds + 1);
        let mut schedule = [[0_u8; 4]; 60];
        for (index, chunk) in key.chunks(4).enumerate() {
            schedule[index].copy_from_slice(chunk);
        }
        let mut rcon = 1_u8;
        for index in words..total {
            let mut word = schedule[index - 1];
            if index % words == 0 {
                word.rotate_left(1);
                for byte in &mut word {
                    *byte = SBOX[*byte as usize];
                }
                word[0] ^= rcon;
                rcon = gf_mul(rcon, 2);
            } else if words > 6 && index % words == 4 {
                for byte in &mut word {
                    *byte = SBOX[*byte as usize];
                }
            }
            for (byte, previous) in word.iter_mut().zip(schedule[index - words]) {
                *byte ^= previous;
            }
            schedule[index] = word;
        }
        let mut round_keys = [[0_u8; 16]; 15];
        for (round, key) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            for column in 0..4 {
                key[4 * column..4 * column + 4].copy_from_slice(&schedule[4 * round + column]);
            }
        }
        crate::secret::wipe(schedule.as_flattened_mut());
        Some(Self { rounds, round_keys })
    }

    /// Clear the expanded key (what `Drop` does).
    fn clear(&mut self) {
        crate::secret::wipe(self.round_keys.as_flattened_mut());
    }

    /// Whether every round key is zero (true only after a wipe).
    #[cfg(test)]
    fn schedule_is_clear(&self) -> bool {
        self.round_keys.iter().flatten().all(|&byte| byte == 0)
    }

    pub fn key_bits(&self) -> u32 {
        ((self.rounds - 6) * 32) as u32
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        add(block, &self.round_keys[0]);
        for round in 1..=self.rounds {
            for byte in block.iter_mut() {
                *byte = SBOX[*byte as usize];
            }
            shift_rows(block);
            if round != self.rounds {
                mix_columns(block);
            }
            add(block, &self.round_keys[round]);
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        add(block, &self.round_keys[self.rounds]);
        for round in (0..self.rounds).rev() {
            inverse_shift_rows(block);
            for byte in block.iter_mut() {
                *byte = INV_SBOX[*byte as usize];
            }
            add(block, &self.round_keys[round]);
            if round != 0 {
                inverse_mix_columns(block);
            }
        }
    }

    /// Decrypt whole 16-byte blocks in CBC mode in place. A trailing partial
    /// block is left unchanged: Image4 encrypts only whole blocks.
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut previous = *iv;
        for chunk in data.chunks_exact_mut(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            let ciphertext = block;
            self.decrypt_block(&mut block);
            add(&mut block, &previous);
            chunk.copy_from_slice(&block);
            previous = ciphertext;
        }
    }

    /// Encrypt whole 16-byte blocks in CBC mode in place (fixtures and checks).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cbc_encrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut previous = *iv;
        for chunk in data.chunks_exact_mut(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            add(&mut block, &previous);
            self.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            previous = block;
        }
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        self.clear();
    }
}

fn add(block: &mut [u8; 16], key: &[u8; 16]) {
    for (byte, key) in block.iter_mut().zip(key) {
        *byte ^= key;
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn shift_rows(block: &mut [u8; 16]) {
    let old = *block;
    for row in 0..4 {
        for column in 0..4 {
            block[row + 4 * column] = old[row + 4 * ((column + row) % 4)];
        }
    }
}

fn inverse_shift_rows(block: &mut [u8; 16]) {
    let old = *block;
    for row in 0..4 {
        for column in 0..4 {
            block[row + 4 * ((column + row) % 4)] = old[row + 4 * column];
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn mix_columns(block: &mut [u8; 16]) {
    for column in block.chunks_exact_mut(4) {
        let [a, b, c, d] = [column[0], column[1], column[2], column[3]];
        column[0] = gf_mul(a, 2) ^ gf_mul(b, 3) ^ c ^ d;
        column[1] = a ^ gf_mul(b, 2) ^ gf_mul(c, 3) ^ d;
        column[2] = a ^ b ^ gf_mul(c, 2) ^ gf_mul(d, 3);
        column[3] = gf_mul(a, 3) ^ b ^ c ^ gf_mul(d, 2);
    }
}

fn inverse_mix_columns(block: &mut [u8; 16]) {
    for column in block.chunks_exact_mut(4) {
        let [a, b, c, d] = [column[0], column[1], column[2], column[3]];
        column[0] = gf_mul(a, 14) ^ gf_mul(b, 11) ^ gf_mul(c, 13) ^ gf_mul(d, 9);
        column[1] = gf_mul(a, 9) ^ gf_mul(b, 14) ^ gf_mul(c, 11) ^ gf_mul(d, 13);
        column[2] = gf_mul(a, 13) ^ gf_mul(b, 9) ^ gf_mul(c, 14) ^ gf_mul(d, 11);
        column[3] = gf_mul(a, 11) ^ gf_mul(b, 13) ^ gf_mul(c, 9) ^ gf_mul(d, 14);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::im4m_der::parse_hex;

    fn block(text: &str) -> [u8; 16] {
        parse_hex(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn matches_fips_197_appendix_c_vectors() {
        // FIPS-197 Appendix C.1, C.2 and C.3.
        let plaintext = block("00112233445566778899aabbccddeeff");
        for (key, ciphertext) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "dda97ca4864cdfe06eaf70a0ec0d7191",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let aes = Aes::new(&parse_hex(key).unwrap()).unwrap();
            let mut data = plaintext;
            aes.encrypt_block(&mut data);
            assert_eq!(data, block(ciphertext), "encrypt with {key}");
            aes.decrypt_block(&mut data);
            assert_eq!(data, plaintext, "decrypt with {key}");
        }
        assert!(Aes::new(&[0; 17]).is_none());
        // The schedule holds the key; clearing it (as Drop does) zeroes it.
        let mut aes = Aes::new(&[0x5a; 32]).unwrap();
        assert!(!aes.schedule_is_clear());
        aes.clear();
        assert!(aes.schedule_is_clear());
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(INV_SBOX[0xed], 0x53);
    }

    #[test]
    fn matches_sp_800_38a_cbc_vectors() {
        // NIST SP 800-38A F.2.1/F.2.2 (AES-128) and F.2.5/F.2.6 (AES-256),
        // first two blocks; the trailing three bytes stay unencrypted.
        let iv = block("000102030405060708090a0b0c0d0e0f");
        let plaintext =
            parse_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51").unwrap();
        for (key, ciphertext) in [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
            ),
        ] {
            let aes = Aes::new(&parse_hex(key).unwrap()).unwrap();
            let mut data = parse_hex(ciphertext).unwrap();
            data.extend([1, 2, 3]);
            aes.cbc_decrypt(&iv, &mut data);
            assert_eq!(&data[..32], plaintext.as_slice());
            assert_eq!(&data[32..], &[1, 2, 3]);
            aes.cbc_encrypt(&iv, &mut data);
            assert_eq!(&data[..32], parse_hex(ciphertext).unwrap().as_slice());
        }
    }
}
