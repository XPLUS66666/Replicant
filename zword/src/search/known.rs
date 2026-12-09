//! Well-known constants an agent can search for by name. The bytes a search
//! finds are observed; that they are the named constant is inferred from
//! equality alone.

/// One way a constant appears in a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// These exact bytes.
    Bytes(&'static [u8]),
    /// Consecutive 16-bit words, searched in both byte orders.
    Words16(&'static [u16]),
    /// Consecutive 32-bit words, searched in both byte orders.
    Words32(&'static [u32]),
    /// Consecutive 64-bit words, searched in both byte orders.
    Words64(&'static [u64]),
    /// One 32-bit value: an instruction immediate or a data word.
    Value32(u32),
    /// One 64-bit value: an instruction immediate or a data word.
    Value64(u64),
}

#[derive(Debug, Clone, Copy)]
pub struct Known {
    pub name: &'static str,
    pub description: &'static str,
    pub forms: &'static [(&'static str, Form)],
}

pub const KNOWN: &[Known] = &[
    Known {
        name: "crc32",
        description: "CRC-32 (IEEE 802.3, zlib, PNG): polynomial and lookup table heads",
        forms: &[
            ("polynomial_reflected", Form::Value32(0xedb8_8320)),
            ("polynomial_normal", Form::Value32(0x04c1_1db7)),
            (
                "table_reflected_head",
                Form::Words32(&[0x0000_0000, 0x7707_3096, 0xee0e_612c, 0x9909_51ba]),
            ),
            (
                "table_normal_head",
                Form::Words32(&[0x0000_0000, 0x04c1_1db7, 0x0982_3b6e, 0x0d43_26d9]),
            ),
        ],
    },
    Known {
        name: "crc32c",
        description: "CRC-32C (Castagnoli): polynomial and lookup table head",
        forms: &[
            ("polynomial_reflected", Form::Value32(0x82f6_3b78)),
            ("polynomial_normal", Form::Value32(0x1edc_6f41)),
            (
                "table_reflected_head",
                Form::Words32(&[0x0000_0000, 0xf26b_8303, 0xe13b_70f7, 0x1350_f3f4]),
            ),
        ],
    },
    Known {
        name: "crc64",
        description: "CRC-64 (ECMA-182, xz): polynomials",
        forms: &[
            ("polynomial_normal", Form::Value64(0x42f0_e1eb_a9ea_3693)),
            ("polynomial_reflected", Form::Value64(0xc96c_5795_d787_0f42)),
        ],
    },
    Known {
        name: "md5_init",
        description: "MD5 initial state (its four words also start the SHA-1 state)",
        forms: &[
            (
                "state_words",
                Form::Words32(&[0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]),
            ),
            ("a", Form::Value32(0x6745_2301)),
            ("b", Form::Value32(0xefcd_ab89)),
            ("c", Form::Value32(0x98ba_dcfe)),
            ("d", Form::Value32(0x1032_5476)),
        ],
    },
    Known {
        name: "md5_t",
        description: "MD5 sine table (round constants), first entries",
        forms: &[
            (
                "table_head",
                Form::Words32(&[0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee]),
            ),
            ("t1", Form::Value32(0xd76a_a478)),
            ("t2", Form::Value32(0xe8c7_b756)),
        ],
    },
    Known {
        name: "sha1_init",
        description: "SHA-1 initial state",
        forms: &[
            (
                "state_words",
                Form::Words32(&[
                    0x6745_2301,
                    0xefcd_ab89,
                    0x98ba_dcfe,
                    0x1032_5476,
                    0xc3d2_e1f0,
                ]),
            ),
            ("h4", Form::Value32(0xc3d2_e1f0)),
        ],
    },
    Known {
        name: "sha1_k",
        description: "SHA-1 round constants",
        forms: &[
            ("k0", Form::Value32(0x5a82_7999)),
            ("k1", Form::Value32(0x6ed9_eba1)),
            ("k2", Form::Value32(0x8f1b_bcdc)),
            ("k3", Form::Value32(0xca62_c1d6)),
        ],
    },
    Known {
        name: "sha256_init",
        description: "SHA-256 initial state",
        forms: &[
            (
                "state_words",
                Form::Words32(&[
                    0x6a09_e667,
                    0xbb67_ae85,
                    0x3c6e_f372,
                    0xa54f_f53a,
                    0x510e_527f,
                    0x9b05_688c,
                    0x1f83_d9ab,
                    0x5be0_cd19,
                ]),
            ),
            ("h0", Form::Value32(0x6a09_e667)),
            ("h1", Form::Value32(0xbb67_ae85)),
        ],
    },
    Known {
        name: "sha256_k",
        description: "SHA-256 round constants, first entries",
        forms: &[
            (
                "table_head",
                Form::Words32(&[0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]),
            ),
            ("k0", Form::Value32(0x428a_2f98)),
        ],
    },
    Known {
        name: "sha512_init",
        description: "SHA-512 initial state, first words",
        forms: &[
            (
                "state_head",
                Form::Words64(&[0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b]),
            ),
            ("h0", Form::Value64(0x6a09_e667_f3bc_c908)),
        ],
    },
    Known {
        name: "sha512_k",
        description: "SHA-512 round constants, first entries",
        forms: &[
            (
                "table_head",
                Form::Words64(&[0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd]),
            ),
            ("k0", Form::Value64(0x428a_2f98_d728_ae22)),
        ],
    },
    Known {
        name: "sha3_rc",
        description: "Keccak (SHA-3) round constants, first entries",
        forms: &[(
            "table_head",
            Form::Words64(&[
                0x0000_0000_0000_0001,
                0x0000_0000_0000_8082,
                0x8000_0000_0000_808a,
                0x8000_0000_8000_8000,
            ]),
        )],
    },
    Known {
        name: "aes_sbox",
        description: "AES forward S-box, first 16 bytes",
        forms: &[(
            "sbox_head",
            Form::Bytes(&[
                0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
                0xab, 0x76,
            ]),
        )],
    },
    Known {
        name: "aes_inv_sbox",
        description: "AES inverse S-box, first 16 bytes",
        forms: &[(
            "inv_sbox_head",
            Form::Bytes(&[
                0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3,
                0xd7, 0xfb,
            ]),
        )],
    },
    Known {
        name: "aes_te0",
        description: "AES encryption T-table Te0, first entries",
        forms: &[(
            "te0_head",
            Form::Words32(&[0xc663_63a5, 0xf87c_7c84, 0xee77_7799, 0xf67b_7b8d]),
        )],
    },
    Known {
        name: "aes_rcon",
        description: "AES key schedule round constants as bytes",
        forms: &[(
            "rcon_bytes",
            Form::Bytes(&[0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]),
        )],
    },
    Known {
        name: "chacha_sigma",
        description: "ChaCha and Salsa20 constant \"expand 32-byte k\" (and the 16-byte key variant)",
        forms: &[
            ("sigma", Form::Bytes(b"expand 32-byte k")),
            ("tau", Form::Bytes(b"expand 16-byte k")),
            ("sigma_word0", Form::Value32(0x6170_7865)),
            ("sigma_word1", Form::Value32(0x3320_646e)),
            ("sigma_word2", Form::Value32(0x7962_2d32)),
            ("sigma_word3", Form::Value32(0x6b20_6574)),
        ],
    },
    Known {
        name: "tea_delta",
        description: "TEA/XTEA delta, the 32-bit golden ratio constant (also used by hash mixers)",
        forms: &[
            ("delta", Form::Value32(0x9e37_79b9)),
            ("golden_ratio_64", Form::Value64(0x9e37_79b9_7f4a_7c15)),
        ],
    },
    Known {
        name: "blowfish_p",
        description: "Blowfish P-array head (hex digits of pi)",
        forms: &[(
            "p_array_head",
            Form::Words32(&[0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344]),
        )],
    },
    Known {
        name: "fnv",
        description: "FNV-1 and FNV-1a offset bases and primes",
        forms: &[
            ("offset_basis_32", Form::Value32(0x811c_9dc5)),
            ("prime_32", Form::Value32(0x0100_0193)),
            ("offset_basis_64", Form::Value64(0xcbf2_9ce4_8422_2325)),
            ("prime_64", Form::Value64(0x0000_0100_0000_01b3)),
        ],
    },
    Known {
        name: "murmur3",
        description: "MurmurHash3 32-bit constants",
        forms: &[
            ("c1", Form::Value32(0xcc9e_2d51)),
            ("c2", Form::Value32(0x1b87_3593)),
            ("fmix1", Form::Value32(0x85eb_ca6b)),
            ("fmix2", Form::Value32(0xc2b2_ae35)),
        ],
    },
    Known {
        name: "siphash",
        description: "SipHash initialization constants (\"somepseudorandomlygeneratedbytes\")",
        forms: &[
            ("v0", Form::Value64(0x736f_6d65_7073_6575)),
            ("v1", Form::Value64(0x646f_7261_6e64_6f6d)),
            ("v2", Form::Value64(0x6c79_6765_6e65_7261)),
            ("v3", Form::Value64(0x7465_6462_7974_6573)),
        ],
    },
    Known {
        name: "zlib",
        description: "zlib: inflate length and distance base tables, Adler-32 modulus",
        forms: &[
            (
                "inflate_length_base",
                Form::Words16(&[3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31]),
            ),
            (
                "inflate_distance_base",
                Form::Words16(&[1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193]),
            ),
            ("adler32_modulus", Form::Value32(65521)),
        ],
    },
    Known {
        name: "base64_alphabet",
        description: "Standard Base64 alphabet",
        forms: &[(
            "alphabet",
            Form::Bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
        )],
    },
    Known {
        name: "magic_gzip",
        description: "gzip member header with the deflate method (1f 8b 08)",
        forms: &[("header", Form::Bytes(&[0x1f, 0x8b, 0x08]))],
    },
    Known {
        name: "magic_zip",
        description: "ZIP local file header and end of central directory signatures",
        forms: &[
            ("local_file_header", Form::Bytes(b"PK\x03\x04")),
            ("end_of_central_directory", Form::Bytes(b"PK\x05\x06")),
        ],
    },
    Known {
        name: "magic_xz",
        description: "xz stream header",
        forms: &[("header", Form::Bytes(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]))],
    },
    Known {
        name: "magic_zstd",
        description: "Zstandard frame magic",
        forms: &[("frame", Form::Bytes(&[0x28, 0xb5, 0x2f, 0xfd]))],
    },
    Known {
        name: "magic_lz4",
        description: "LZ4 frame magic",
        forms: &[("frame", Form::Bytes(&[0x04, 0x22, 0x4d, 0x18]))],
    },
    Known {
        name: "magic_bzip2",
        description: "bzip2 block header magic (BCD pi)",
        forms: &[("block", Form::Bytes(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]))],
    },
    Known {
        name: "magic_png",
        description: "PNG file signature",
        forms: &[(
            "signature",
            Form::Bytes(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        )],
    },
    Known {
        name: "magic_elf",
        description: "ELF file magic (an embedded ELF image)",
        forms: &[("ident", Form::Bytes(b"\x7fELF"))],
    },
    Known {
        name: "magic_sqlite",
        description: "SQLite database header",
        forms: &[("header", Form::Bytes(b"SQLite format 3\0"))],
    },
    Known {
        name: "magic_7z",
        description: "7-Zip archive signature",
        forms: &[(
            "signature",
            Form::Bytes(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]),
        )],
    },
];

/// The entry for a name, compared without case and with `-` as `_`.
pub fn find(name: &str) -> Option<&'static Known> {
    let wanted = name.trim().to_ascii_lowercase().replace('-', "_");
    KNOWN.iter().find(|known| known.name == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc_table(polynomial: u32, entries: usize) -> Vec<u32> {
        (0..entries as u32)
            .map(|index| {
                (0..8).fold(index, |crc, _| {
                    if crc & 1 != 0 {
                        (crc >> 1) ^ polynomial
                    } else {
                        crc >> 1
                    }
                })
            })
            .collect()
    }

    fn words32(name: &str, form: &str) -> &'static [u32] {
        let known = find(name).unwrap();
        match known.forms.iter().find(|(label, _)| *label == form) {
            Some((_, Form::Words32(words))) => words,
            other => panic!("{name}.{form}: {other:?}"),
        }
    }

    #[test]
    fn crc_table_heads_follow_from_their_polynomials() {
        assert_eq!(
            words32("crc32", "table_reflected_head"),
            crc_table(0xedb8_8320, 4)
        );
        assert_eq!(
            words32("crc32c", "table_reflected_head"),
            crc_table(0x82f6_3b78, 4)
        );
        let normal: Vec<u32> = (0..4_u32)
            .map(|index| {
                (0..8).fold(index << 24, |crc, _| {
                    if crc & 0x8000_0000 != 0 {
                        (crc << 1) ^ 0x04c1_1db7
                    } else {
                        crc << 1
                    }
                })
            })
            .collect();
        assert_eq!(words32("crc32", "table_normal_head"), normal);
    }

    #[test]
    fn names_are_unique_lower_case_and_found_loosely() {
        let mut names: Vec<_> = KNOWN.iter().map(|known| known.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), KNOWN.len());
        for known in KNOWN {
            assert_eq!(known.name, known.name.to_ascii_lowercase());
            assert!(!known.forms.is_empty());
        }
        assert_eq!(find("SHA256-K").unwrap().name, "sha256_k");
        assert!(find("nope").is_none());
    }

    #[test]
    fn chacha_words_spell_sigma() {
        let known = find("chacha_sigma").unwrap();
        let mut bytes = Vec::new();
        for (_, form) in known.forms {
            if let Form::Value32(word) = form {
                bytes.extend(word.to_le_bytes());
            }
        }
        assert_eq!(bytes, b"expand 32-byte k");
    }
}
