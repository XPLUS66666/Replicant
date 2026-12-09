//! Round-trip tests of the patch assembler against zword's decoders.

use super::asm::{self, Arch, AsmError, Symbol};
use super::{asm_a64, asm_a64_samples, asm_x86};

fn no_names(_: &str) -> Option<Symbol> {
    None
}

fn names(name: &str) -> Option<Symbol> {
    match name {
        "target_function" => Some(Symbol::Address(0x40_2000)),
        "imported" => Some(Symbol::Slot(0x40_8000)),
        _ => None,
    }
}

fn swapped_xchg(text: &str, decoded: &str) -> bool {
    let operands = |line: &str| -> Option<(String, String)> {
        let rest = line.strip_prefix("xchg ")?;
        let (a, b) = rest.split_once(',')?;
        Some((a.to_owned(), b.to_owned()))
    };
    matches!((operands(text), operands(decoded)), (Some((a, b)), Some((c, d))) if a == d && b == c)
}

/// Up to three failures per mnemonic.
fn digest(failures: &[String]) -> String {
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut out = Vec::new();
    for failure in failures {
        let word = failure.split_whitespace().next().unwrap_or("").to_owned();
        let count = seen.entry(word).or_default();
        *count += 1;
        if *count <= 3 {
            out.push(failure.clone());
        }
    }
    out.join("\n")
}

#[test]
fn every_supported_x86_code_round_trips_through_the_decoder() {
    let address = 0x1_4000_1000u64;
    let samples = asm_x86::sample_texts(address);
    assert!(samples.len() > 5_000, "only {} samples", samples.len());
    let mut failures = Vec::new();
    for text in &samples {
        let assembled = match asm::assemble_one(Arch::X86_64, address, text, &no_names) {
            Ok(assembled) => assembled,
            Err(error) => {
                failures.push(format!("{text}: {error}"));
                continue;
            }
        };
        // The decoder reads our bytes as the same instruction text (xchg
        // of two registers in either order).
        if &assembled.decoded != text && !swapped_xchg(text, &assembled.decoded) {
            failures.push(format!(
                "{text}: decoded as {} ({})",
                assembled.decoded,
                asm::hex_bytes(&assembled.bytes)
            ));
            continue;
        }
        // And the decoder's text assembles to the same bytes.
        match asm::assemble_one(Arch::X86_64, address, &assembled.decoded, &no_names) {
            Ok(again) if again.bytes == assembled.bytes => {}
            // Two encodings of xchg of two registers; both decode alike.
            Ok(again)
                if swapped_xchg(&again.decoded, &assembled.decoded)
                    || again.decoded == assembled.decoded => {}
            other => failures.push(format!("{text}: second pass {other:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} samples failed:\n{}",
        failures.len(),
        samples.len(),
        digest(&failures)
    );
}

#[test]
fn every_supported_x86_code_has_a_sample() {
    let address = 0x40_1000u64;
    let samples = asm_x86::sample_texts(address);
    let mut covered = std::collections::HashSet::new();
    for text in &samples {
        if let Ok(assembled) = asm::assemble_one(Arch::X86_64, address, text, &no_names) {
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
                &assembled.bytes,
                address,
                iced_x86::DecoderOptions::NONE,
            );
            covered.insert(decoder.decode().mnemonic());
        }
    }
    for code in asm_x86::supported_codes() {
        assert!(
            covered.contains(&code.op_code().mnemonic()),
            "no sample assembles for {:?}",
            code
        );
    }
}

#[test]
fn x86_names_relative_targets_and_rip_operands() {
    let at = 0x40_1000;
    let call = asm::assemble_one(Arch::X86_64, at, "call target_function", &names).unwrap();
    assert_eq!(call.bytes, [0xe8, 0xfb, 0x0f, 0x00, 0x00]);
    assert_eq!(call.resolved, Some(("target_function".into(), 0x40_2000)));
    let through = asm::assemble_one(Arch::X86_64, at, "call imported", &names).unwrap();
    assert_eq!(through.bytes, [0xff, 0x15, 0xfa, 0x6f, 0x00, 0x00]);
    let short = asm::assemble_one(Arch::X86_64, at, "jmp $+0x10", &no_names).unwrap();
    assert_eq!(short.bytes, [0xeb, 0x0e]);
    let near = asm::assemble_one(Arch::X86_64, at, "je 0x402000", &no_names).unwrap();
    assert_eq!(near.bytes, [0x0f, 0x84, 0xfa, 0x0f, 0x00, 0x00]);
    let jz = asm::assemble_one(Arch::X86_64, at, "jz $+2", &no_names).unwrap();
    assert_eq!(jz.bytes, [0x74, 0x00]);
    let rip =
        asm::assemble_one(Arch::X86_64, at, "mov eax, dword ptr [rip+0x10]", &no_names).unwrap();
    assert_eq!(rip.bytes, [0x8b, 0x05, 0x10, 0x00, 0x00, 0x00]);
    let absolute = asm::assemble_one(Arch::X86_64, at, "mov rax, [0x401016]", &no_names).unwrap();
    assert_eq!(absolute.bytes, [0x48, 0x8b, 0x05, 0x0f, 0x00, 0x00, 0x00]);
    let teb = asm::assemble_one(Arch::X86_64, at, "mov rax, gs:[0x30]", &no_names).unwrap();
    assert_eq!(teb.bytes, [0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0]);
    let decimal = asm::assemble_one(Arch::X86_64, at, "mov eax, 1", &no_names).unwrap();
    assert_eq!(decimal.bytes, [0xb8, 1, 0, 0, 0]);
    let masm =
        asm::assemble_one(Arch::X86_64, at, "add rax, 0FFFFFFFFFFFFFFFFh", &no_names).unwrap();
    assert_eq!(masm.bytes, [0x48, 0x83, 0xc0, 0xff]);
    let xor = asm::assemble_one(Arch::X86_64, at, "XOR EAX, EAX", &no_names).unwrap();
    assert_eq!(xor.bytes, [0x31, 0xc0]);
    let push = asm::assemble_one(Arch::X86_64, at, "push [rax]", &no_names).unwrap();
    assert_eq!(push.bytes, [0xff, 0x30]);
    let many = asm::assemble(Arch::X86_64, at, "xor eax, eax; inc eax\nret", &no_names).unwrap();
    assert_eq!(many.len(), 3);
    assert_eq!(many[2].address, at + 4);
}

#[test]
fn x86_rejections_name_the_reason() {
    let at = 0x40_1000;
    let unsupported = |text: &str| match asm::assemble_one(Arch::X86_64, at, text, &names) {
        Err(AsmError::Unsupported(message)) => message,
        other => panic!("{text}: {other:?}"),
    };
    let invalid = |text: &str| match asm::assemble_one(Arch::X86_64, at, text, &names) {
        Err(AsmError::Invalid(message)) => message,
        other => panic!("{text}: {other:?}"),
    };
    unsupported("movaps xmm0, xmm1");
    unsupported("lock add [rax], eax");
    unsupported("mov ax, ds");
    unsupported("mov eax, [ebx]");
    unsupported("rep movsb");
    invalid("frobnicate eax");
    invalid("mov eax, 0x100000000");
    invalid("mov al, 256");
    assert!(invalid("mov [rax], 1").contains("ambiguous"));
    invalid("call nowhere");
    invalid("mov eax, [rax+rsp*2]");
    invalid("jmp 0x7fffffffffff");
    invalid("mov rax, [rbx+0x100000000]");
    invalid("mov eax,");
    invalid("mov eax, [rax");
    invalid("add eax, [rax + + 1]");
    // Text too long, empty, many instructions.
    assert!(asm::assemble(Arch::X86_64, at, "", &no_names).is_err());
    assert!(asm::assemble(Arch::X86_64, at, &"nop;".repeat(300), &no_names).is_err());
    assert!(asm::assemble_one(Arch::X86_64, at, &"a".repeat(300), &no_names).is_err());
}

#[test]
fn every_aarch64_sample_round_trips_through_the_decoder() {
    let address = 0x1000_0000u64;
    let samples = asm_a64_samples::sample_texts();
    assert!(samples.len() > 2_000, "only {} samples", samples.len());
    let mut failures = Vec::new();
    for (text, canonical) in &samples {
        let assembled = match asm::assemble_one(Arch::Aarch64, address, text, &no_names) {
            Ok(assembled) => assembled,
            Err(error) => {
                failures.push(format!("{text}: {error}"));
                continue;
            }
        };
        if *canonical && &assembled.decoded != text {
            failures.push(format!(
                "{text}: decoded as {} ({})",
                assembled.decoded,
                asm::hex_bytes(&assembled.bytes)
            ));
            continue;
        }
        match asm::assemble_one(Arch::Aarch64, address, &assembled.decoded, &no_names) {
            Ok(again) if again.bytes == assembled.bytes => {}
            other => failures.push(format!("{text}: second pass {other:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} samples failed:\n{}",
        failures.len(),
        samples.len(),
        digest(&failures)
    );
}

#[test]
fn aarch64_every_register_in_every_slot() {
    let address = 0x10_0000u64;
    let templates = [
        "add {x}, {y}, #0x10",
        "add {x}, {y}, {z}, lsl #2",
        "orr {x}, {y}, #0xff",
        "eor {x}, {y}, {z}",
        "ldr {x}, [{yb}, #0x8]",
        "str {w}, [{yb}, {zx}, lsl #2]",
        "ldp {x}, {z}, [{yb}, #0x10]",
        "madd {x}, {y}, {z}, {x}",
        "csel {x}, {y}, {z}, gt",
        "cbz {x}, $+0x40",
        "lsl {x}, {y}, #0x3",
        "mov {x}, {y}",
        "br {x}",
    ];
    let name = |n: u32, x: bool, sp: bool| match (n, x, sp) {
        (31, true, true) => "sp".to_owned(),
        (31, true, false) => "xzr".to_owned(),
        (31, false, _) => "wzr".to_owned(),
        (n, true, _) => format!("x{n}"),
        (n, false, _) => format!("w{n}"),
    };
    let mut count = 0;
    for template in templates {
        for a in 0..31u32 {
            for b in [0u32, 1, 9, 16, 29, 30] {
                let text = template
                    .replace("{x}", &name(a, true, false))
                    .replace("{w}", &name(a, false, false))
                    .replace("{y}", &name(b, true, false))
                    .replace("{yb}", &name(b, true, false))
                    .replace("{z}", &name((a + b) % 31, true, false))
                    .replace("{zx}", &name((a + b) % 31, true, false));
                let assembled = asm::assemble_one(Arch::Aarch64, address, &text, &no_names)
                    .unwrap_or_else(|error| panic!("{text}: {error}"));
                let again =
                    asm::assemble_one(Arch::Aarch64, address, &assembled.decoded, &no_names)
                        .unwrap_or_else(|error| panic!("{text} -> {}: {error}", assembled.decoded));
                assert_eq!(
                    again.bytes, assembled.bytes,
                    "{text} -> {}",
                    assembled.decoded
                );
                // The decoded text names the same registers.
                for register in text
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|word| word.starts_with('x') || word.starts_with('w'))
                    .filter(|word| word[1..].chars().all(|c| c.is_ascii_digit()) && word.len() > 1)
                {
                    assert!(
                        assembled.decoded.contains(register),
                        "{text}: decoded {} lacks {register}",
                        assembled.decoded
                    );
                }
                count += 1;
            }
        }
    }
    assert!(count > 2_000);
}

/// DecodeBitMasks of the Arm ARM, 64-bit.
fn decode_bitmask(n: u32, immr: u32, imms: u32) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    let size = 1u32 << len;
    let levels = size - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem = if s + 1 == 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let mask = if size == 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let rotated = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (size - r))) & mask
    };
    let mut value = 0u64;
    let mut at = 0;
    while at < 64 {
        value |= rotated << at;
        at += size;
    }
    Some(value)
}

#[test]
fn every_logical_immediate_encodes_to_its_fields() {
    let mut count = 0;
    for n in 0..2 {
        for immr in 0..64 {
            for imms in 0..64 {
                let Some(value) = decode_bitmask(n, immr, imms) else {
                    continue;
                };
                let encoded = asm_a64::encode_bitmask(value, true).expect("bitmask");
                assert_eq!(
                    decode_bitmask(encoded.0, encoded.1, encoded.2),
                    Some(value),
                    "{value:#x}"
                );
                if n == 0 {
                    let low = value & 0xffff_ffff;
                    if low == value >> 32 {
                        let encoded = asm_a64::encode_bitmask(low, false).expect("32-bit");
                        assert_eq!(encoded.0, 0);
                        assert_eq!(
                            decode_bitmask(0, encoded.1, encoded.2).map(|v| v & 0xffff_ffff),
                            Some(low)
                        );
                    }
                }
                count += 1;
            }
        }
    }
    // 5,334 distinct 64-bit logical immediates.
    assert!(count >= 5_334, "{count}");
    assert_eq!(asm_a64::encode_bitmask(0, true), None);
    assert_eq!(asm_a64::encode_bitmask(u64::MAX, true), None);
    assert_eq!(asm_a64::encode_bitmask(0x1234, true), None);
}

#[test]
fn aarch64_names_targets_and_rejections() {
    let at = 0x40_1000;
    let call = asm::assemble_one(Arch::Aarch64, at, "bl target_function", &names).unwrap();
    assert_eq!(call.bytes, 0x9400_0400u32.to_le_bytes());
    let slot = asm::assemble_one(Arch::Aarch64, at, "ldr x16, imported", &names).unwrap();
    assert_eq!(slot.bytes, 0x5803_8010u32.to_le_bytes());
    assert!(matches!(
        asm::assemble_one(Arch::Aarch64, at, "bl imported", &names),
        Err(AsmError::Invalid(_))
    ));
    let absolute = asm::assemble_one(Arch::Aarch64, at, "b 0x401010", &no_names).unwrap();
    assert_eq!(absolute.bytes, 0x1400_0004u32.to_le_bytes());
    let unsupported = |text: &str| match asm::assemble_one(Arch::Aarch64, at, text, &names) {
        Err(AsmError::Unsupported(message)) => message,
        other => panic!("{text}: {other:?}"),
    };
    let invalid = |text: &str| match asm::assemble_one(Arch::Aarch64, at, text, &names) {
        Err(AsmError::Invalid(message)) => message,
        other => panic!("{text}: {other:?}"),
    };
    assert!(unsupported("mov x0, #0x12345678").contains("movz x0, #0x5678"));
    unsupported("fadd d0, d1, d2");
    unsupported("mrs x0, tpidr_el0");
    unsupported("ldr x0, [x1, w2, sxtw]");
    unsupported("ldr x0, =0x1234");
    unsupported("ubfx x0, x1, #4, #8");
    invalid("add x0, x1, #0x1001");
    invalid("add x0, w1, #1");
    invalid("orr x0, x1, #0x1234");
    invalid("ldr x0, [x1, #0x7]x");
    invalid("ldr x0, [x1, #0x10000]");
    invalid("b $+0x2");
    invalid("b $+0x8000000");
    invalid("cbz x0, $+0x100000");
    invalid("tbz w0, #0x20, $+0x8");
    invalid("ldp x0, x1, [sp, #0x4]");
    invalid("mov x0, xzr, sp");
    invalid("qux x0");
    invalid("add sp, xzr, #1");
    assert!(asm::assemble_one(Arch::Aarch64, 0x40_1002, "nop", &no_names).is_err());
}

/// The zero register as the destination of an add or sub from sp encodes
/// register 31 in the extended form, where it is sp: refused, not emitted
/// as a write to the stack pointer.
#[test]
fn a64_never_encodes_a_discarded_result_as_a_write_to_sp() {
    for text in ["add xzr, sp, x1", "sub xzr, sp, x1", "add wzr, wsp, w1"] {
        let result = asm::assemble_one(Arch::Aarch64, 0x1000, text, &no_names);
        assert!(result.is_err(), "{text}: {result:?}");
    }
    // The forms that mean what they say still assemble.
    for text in ["add sp, sp, x1", "adds xzr, sp, x1", "add x0, sp, x1"] {
        let result = asm::assemble_one(Arch::Aarch64, 0x1000, text, &no_names);
        assert!(result.is_ok(), "{text}: {result:?}");
    }
}

#[test]
fn hex_bytes_refuse_text_that_is_not_hex_without_panicking() {
    assert!(asm::parse_hex("9\u{e9}0").is_err());
    assert!(asm::parse_hex("\u{e9}\u{e9}").is_err());
    assert!(asm::parse_hex("+1+2").is_err());
    assert_eq!(asm::parse_hex("90 c3").unwrap(), [0x90, 0xc3]);
}
