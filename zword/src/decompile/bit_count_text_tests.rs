//! The printed form of the x86 bit scans and counts (BSF, BSR, POPCNT,
//! LZCNT, TZCNT; IR `X86BitCount`). The text must carry everything the
//! instruction computes from (Intel SDM, each instruction's Operation
//! section): the operand width, the source value as read (a register
//! narrowed to the width, or a memory read of that width at the operand's
//! address), and, for a 16-bit destination, the destination's prior value,
//! whose bits 16-63 the instruction keeps. `include/zword.h` computes the
//! result from exactly these.

use crate::decompile::emit::tests::{check_citations, run, side, text};
use crate::decompile::ssa_build::tests::{
    absolute, based, block, function, memory, read, read_bits, slice, store,
};
use crate::ir::{Effect, EffectiveAddress, EffectiveAddressParts, Value, X86BitCountOp};

fn count(op: X86BitCountOp, root: &str, bits: u8, source: Value) -> Effect {
    Effect::X86BitCount {
        op,
        destination: slice(root, 0, bits),
        source,
    }
}

fn from_memory(address: EffectiveAddress, bits: u16) -> Value {
    Value::Read {
        location: Box::new(memory(address, bits)),
    }
}

/// Each count stored to its own address, so its result is printed once.
fn emitted(effects: Vec<(Effect, &str)>) -> String {
    let mut body = Vec::new();
    for (index, (effect, root)) in effects.into_iter().enumerate() {
        body.push(effect);
        body.push(store(absolute(0x2000 + 8 * index as u64), read(root)));
    }
    body.push(Effect::Return { stack_pop_bytes: 0 });
    let ir = function(vec![block(0, &[], body)]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    check_citations("bit counts", &output);
    text(&output)
}

#[test]
fn a_register_source_prints_its_width_in_the_name_and_its_narrowed_value() {
    let text = emitted(vec![
        (
            count(X86BitCountOp::Population, "rax", 32, read_bits("rcx", 32)),
            "rax",
        ),
        (
            count(X86BitCountOp::ForwardScan, "r9", 64, read("rdx")),
            "r9",
        ),
    ]);
    for expected in [
        // popcnt eax, ecx: a 32-bit count of the low half of RCX.
        "__x86_bit_count_population_bits32(src=(uint32_t)rcx).rax",
        // bsf r9, rdx: all 64 bits, no cast.
        "__x86_bit_count_forward_scan_bits64(src=rdx).r9",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in\n{text}");
    }
}

#[test]
fn a_zero_extended_source_prints_the_value_once_without_its_extension() {
    use crate::decompile::ssa_build::tests::location;
    use crate::ir::BinaryOp;
    // add ecx, 1 (a 32-bit write zero-extends into RCX); bsr eax, ecx.
    let sum = Value::Binary {
        op: BinaryOp::Add,
        left: Box::new(read_bits("rcx", 32)),
        right: Box::new(Value::Constant { value: 1, bits: 32 }),
        bits: 32,
    };
    let text = emitted(vec![
        (
            Effect::Write {
                destination: location("rcx", 0, 32),
                value: sum,
                zero_extend_upper: true,
            },
            "rcx",
        ),
        (
            count(X86BitCountOp::ReverseScan, "rax", 32, read_bits("rcx", 32)),
            "rax",
        ),
    ]);
    let line = text
        .lines()
        .find(|line| line.contains("__x86_bit_count_reverse_scan_bits32("))
        .unwrap_or_else(|| panic!("no bit count in\n{text}"));
    assert!(line.contains("(src=(uint32_t)"), "{line}");
    assert!(!line.contains("(uint32_t)(uint64_t)"), "{line}");
}

#[test]
fn a_memory_source_prints_as_a_memory_read_of_the_operand_width() {
    let text = emitted(vec![
        (
            // lzcnt rdx, qword ptr [rsi + 8]
            count(
                X86BitCountOp::LeadingZeros,
                "rdx",
                64,
                from_memory(based("rsi", 8), 64),
            ),
            "rdx",
        ),
        (
            // bsr eax, dword ptr [0x3000]
            count(
                X86BitCountOp::ReverseScan,
                "rax",
                32,
                from_memory(absolute(0x3000), 32),
            ),
            "rax",
        ),
    ]);
    for expected in [
        "__x86_bit_count_leading_zeros_bits64(src=*(uint64_t*)(rsi + 8)).rdx",
        "__x86_bit_count_reverse_scan_bits32(src=*(uint32_t*)0x3000).rax",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in\n{text}");
    }
    // The address registers alone are no longer printed as the operand.
    assert!(!text.contains("(rsi="), "{text}");
}

#[test]
fn a_sixteen_bit_count_names_its_destination_prior_value() {
    let indexed = EffectiveAddress::from(EffectiveAddressParts {
        index: Some(slice("rcx", 0, 64)),
        scale: 2,
        displacement: -4,
        ..based("rdi", 0).into_parts()
    });
    let text = emitted(vec![
        (
            // tzcnt r8w, word ptr [rdi + rcx*2 - 4]
            count(
                X86BitCountOp::TrailingZeros,
                "r8",
                16,
                from_memory(indexed, 16),
            ),
            "r8",
        ),
        (
            // bsf ax, ax: source and destination are one register.
            count(X86BitCountOp::ForwardScan, "rax", 16, read_bits("rax", 16)),
            "rax",
        ),
    ]);
    for expected in [
        "__x86_bit_count_trailing_zeros_bits16(src=*(uint16_t*)(rdi + rcx * 2 - 4), r8=r8).r8",
        "__x86_bit_count_forward_scan_bits16(src=(uint16_t)rax, rax=rax).rax",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in\n{text}");
    }
}

#[test]
fn a_segment_source_prints_no_source_so_the_replay_stops() {
    let address = EffectiveAddress::from(EffectiveAddressParts {
        segment: Some("gs".to_owned()),
        ..absolute(0x60).into_parts()
    });
    let text = emitted(vec![(
        count(
            X86BitCountOp::Population,
            "rax",
            64,
            from_memory(address, 64),
        ),
        "rax",
    )]);
    // popcnt rax, gs:[0x60]: the segment base is not a plain address, so
    // the operation prints with its width and without `src=`.
    assert!(
        text.contains("__x86_bit_count_population_bits64("),
        "{text}"
    );
    assert!(!text.contains("src="), "{text}");
}

#[test]
fn a_narrowed_address_source_prints_one_cast() {
    use crate::decompile::ssa_build::tests::location;
    // lea edx, [rdx + 0x80]; bsr ecx, edx (ntdll 0x1800e2880). The source
    // prints its own cast to 32 bits; a second one says nothing more.
    let body = vec![
        Effect::Write {
            destination: location("rdx", 0, 32),
            value: Value::Address {
                address: based("rdx", 0x80),
                bits: 32,
            },
            zero_extend_upper: true,
        },
        count(X86BitCountOp::ReverseScan, "rcx", 32, read_bits("rdx", 32)),
        store(absolute(0x2000), read("rcx")),
        Effect::Return { stack_pop_bytes: 0 },
    ];
    let ir = function(vec![block(0, &[], body)]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    check_citations("bit counts", &output);
    let text = text(&output);
    let line = text
        .lines()
        .find(|line| line.contains("__x86_bit_count_reverse_scan_bits32("))
        .unwrap_or_else(|| panic!("no bit count in\n{text}"));
    assert!(line.contains("(src=(uint32_t)(rdx + 0x80))"), "{line}");
    assert!(!line.contains("(uint32_t)(uint32_t)"), "{line}");
}
