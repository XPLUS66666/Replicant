//! IR schema 60 through the emulator: interleaved structure loads and
//! stores and signed register-offset loads. Each expected value is worked
//! out by hand from the A64 definition (DDI 0602, LD2/LD4/ST2/ST4
//! "multiple structures": element `j` of structure `i` is lane `i` of
//! register `t + j`), not taken from the tool. No ARM64 machine runs them
//! natively here.

use super::*;

/// The bytes 0, 1, ..., len - 1 as a `hex:` argument.
fn counting(len: u8) -> String {
    let hex: String = (0..len).map(|byte| format!("{byte:02x}")).collect();
    format!("hex:{hex}")
}

fn run_a64(name: &str, words: &[u32], args: &[&str]) -> String {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let fixture = open(name, &elf(183, &code, &[]));
    let (status, body) = go(&fixture, &request(CODE, args));
    assert_eq!(status, "complete", "{name}: {body:?}");
    assert_eq!(reason(&body), "returned", "{name}: {body:?}");
    body["return"]["x0"].as_str().unwrap().to_owned()
}

const RET: u32 = 0xd65f_03c0;

/// `umov x0, v<n>.d[<lane>]`.
fn umov_d(n: u32, lane: u32) -> u32 {
    0x4e08_3c00 | (lane << 20) | (n << 5)
}

#[test]
fn ld2_and_ld4_deinterleave_lanes_and_clear_upper_halves() {
    for (name, load, read, args, expected) in [
        // ld2 {v0.8b, v1.8b}, [x0]: even and odd bytes of 16.
        (
            "ld2-8b-v0",
            0x0c40_8000,
            umov_d(0, 0),
            counting(16),
            0x0e0c_0a08_0604_0200_u64,
        ),
        (
            "ld2-8b-v1",
            0x0c40_8000,
            umov_d(1, 0),
            counting(16),
            0x0f0d_0b09_0705_0301,
        ),
        ("ld2-8b-high", 0x0c40_8000, umov_d(0, 1), counting(16), 0),
        // ld2 {v0.16b, v1.16b}, [x0]: lanes 8 to 15 of the odd bytes.
        (
            "ld2-16b",
            0x4c40_8000,
            umov_d(1, 1),
            counting(32),
            0x1f1d_1b19_1715_1311,
        ),
        // ld4 {v0.4s - v3.4s}, [x0]: v1 lanes 0, 1 are words 1 and 5; v2
        // lanes 2, 3 are words 10 and 14.
        (
            "ld4-4s-v1",
            0x4c40_0800,
            umov_d(1, 0),
            counting(64),
            0x1716_1514_0706_0504,
        ),
        (
            "ld4-4s-v2",
            0x4c40_0800,
            umov_d(2, 1),
            counting(64),
            0x3b3a_3938_2b2a_2928,
        ),
        // ld4 {v0.8b - v3.8b}, [x0]: v3 holds bytes 3, 7, ..., 31.
        (
            "ld4-8b-v3",
            0x0c40_0000,
            umov_d(3, 0),
            counting(32),
            0x1f1b_1713_0f0b_0703,
        ),
        ("ld4-8b-high", 0x0c40_0000, umov_d(3, 1), counting(32), 0),
    ] {
        let got = run_a64(name, &[load, read, RET], &[&args]);
        assert_eq!(got, format!("0x{expected:x}"), "{name}");
    }
}

#[test]
fn st2_and_st4_interleave_registers_and_post_index_by_the_transfer() {
    let zeros = format!("hex:{}", "00".repeat(64));
    for (name, words, expected) in [
        // ld1 {v0.8h, v1.8h}, [x0]; st2 {v0.8h, v1.8h}, [x1]; ldr x0, [x1]
        (
            "st2-8h-first",
            vec![0x4c40_a400, 0x4c00_8420, 0xf940_0020],
            0x1312_0302_1110_0100_u64,
        ),
        // ... ldr x0, [x1, #24]: halfwords 6, 14, 7 and 15.
        (
            "st2-8h-last",
            vec![0x4c40_a400, 0x4c00_8420, 0xf940_0c20],
            0x1f1e_0f0e_1d1c_0d0c,
        ),
        // ld1 {v4.16b - v7.16b}, [x0]; st4 {v4.16b - v7.16b}, [x1], #64;
        // sub x1, x1, #64; ldr x0, [x1, #8]: structures 2 and 3.
        (
            "st4-16b-post",
            vec![0x4c40_2004, 0x4c9f_0024, 0xd101_0021, 0xf940_0420],
            0x3323_1303_3222_1202,
        ),
        // ... ldr x0, [x1, #56]: structures 14 and 15.
        (
            "st4-16b-last",
            vec![0x4c40_2004, 0x4c9f_0024, 0xd101_0021, 0xf940_1c20],
            0x3f2f_1f0f_3e2e_1e0e,
        ),
        // ld1 {v0.8b - v3.8b}, [x0]; st4 {v0.8b - v3.8b}, [x1];
        // ldr x0, [x1, #24]: structures 6 and 7 of the 64-bit form.
        (
            "st4-8b",
            vec![0x0c40_2000, 0x0c00_0020, 0xf940_0c20],
            0x1f17_0f07_1e16_0e06,
        ),
    ] {
        let mut words = words;
        words.push(RET);
        let got = run_a64(name, &words, &[&counting(64), &zeros]);
        assert_eq!(got, format!("0x{expected:x}"), "{name}");
    }
}

#[test]
fn ldrsb_and_ldrsh_register_offset_sign_extend() {
    // ldrsb x0, [x0, x1]: the byte 0x80 at offset 1.
    let got = run_a64("ldrsb", &[0x38a1_6800, RET], &["hex:0080ff", "1"]);
    assert_eq!(got, "0xffffffffffffff80");
    // ldrsh w0, [x0, x1, lsl #1]: the halfword 0xff80 at offset 2; the W
    // write clears bits 63:32.
    let got = run_a64("ldrsh", &[0x78e1_7800, RET], &["hex:000080ff7f00", "1"]);
    assert_eq!(got, "0xffffff80");
}

#[test]
fn single_structure_lanes_keep_other_lanes_and_replicates_fill_every_lane() {
    let zeros = format!("hex:{}", "00".repeat(64));
    for (name, words, args, expected) in [
        // ld4 {v0.b - v3.b}[0], [x0], #4; umov w0, v3.b[0]: byte 3.
        (
            "ld4-lane",
            vec![0x0dff_2000, 0x0e01_3c60],
            vec![counting(16)],
            0x3_u64,
        ),
        // ... ldrb w0, [x0]: the post-index moved the base by 4.
        (
            "ld4-lane-post",
            vec![0x0dff_2000, 0x3940_0000],
            vec![counting(16)],
            0x4,
        ),
        // ld1 {v0.16b - v3.16b}, [x0]; st4 {v0.b - v3.b}[5], [x1];
        // ldr w0, [x1]: lane 5 of each register, in register order.
        (
            "st4-lane",
            vec![0x4c40_2000, 0x0d20_3420, 0xb940_0020],
            vec![counting(64), zeros.clone()],
            0x3525_1505,
        ),
        // ld1r {v0.8h}, [x0]; umov x0, v0.d[1]: halfword 0x0100 in lanes 4-7.
        (
            "ld1r",
            vec![0x4d40_c400, umov_d(0, 1)],
            vec![counting(16)],
            0x0100_0100_0100_0100,
        ),
        // ld2r {v0.8b, v1.8b}, [x0]; v1 holds byte 1 eight times and a
        // zero upper half.
        (
            "ld2r",
            vec![0x0d60_c000, umov_d(1, 0)],
            vec![counting(16)],
            0x0101_0101_0101_0101,
        ),
        (
            "ld2r-high",
            vec![0x0d60_c000, umov_d(1, 1)],
            vec![counting(16)],
            0,
        ),
    ] {
        let mut words = words;
        words.push(RET);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let got = run_a64(name, &words, &args);
        assert_eq!(got, format!("0x{expected:x}"), "{name}");
    }
}
