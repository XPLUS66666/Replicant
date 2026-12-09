//! What a hostile function can cost the host, and what it cannot do to it:
//! kept memory, time, and guest values that would be faults on a processor
//! (zero divisors, quotient overflow, any shift count, addresses at either
//! end of the address space). Expected values are worked out from the
//! instruction listings and the limits, not taken from the tool.

use std::time::Instant;

use super::*;

/// The fixture's data segment declared this large: 4 KiB from the file,
/// zero-fill after.
const BSS: u64 = 4 << 30;

fn elf_bss(code: &[u8]) -> Vec<u8> {
    let mut bytes = elf(62, code, &[]);
    // p_memsz of the second program header.
    le64(&mut bytes, 64 + 56 + 40, BSS);
    bytes
}

fn with_registers(mut request: Request, registers: &[(&str, u64)]) -> Request {
    request.registers = registers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), *value))
        .collect();
    request
}

/// Run x86-64 `code` followed by `ret` with the registers given.
fn x86(code: &[u8], registers: &[(&str, u64)]) -> Map<String, Value> {
    let mut bytes = code.to_vec();
    bytes.push(0xc3);
    let fixture = open("emu-limit-x86", &elf(62, &bytes, &[]));
    go(&fixture, &with_registers(request(CODE, &[]), registers)).1
}

/// Run one AArch64 instruction followed by `ret` with x0 and x1 given.
fn a64(word: u32, x0: u64, x1: u64) -> Map<String, Value> {
    let code: Vec<u8> = [word, 0xd65f_03c0]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let fixture = open("emu-limit-a64", &elf(183, &code, &[]));
    let request = with_registers(request(CODE, &[]), &[("x0", x0), ("x1", x1)]);
    go(&fixture, &request).1
}

fn hex64(value: u64) -> String {
    format!("0x{value:x}")
}

/// | 0x1000 | c6 07 01             | mov byte [rdi], 1 |
/// | 0x1003 | 48 81 c7 00 10 00 00 | add rdi, 0x1000   |
/// | 0x100a | eb f4                | jmp 0x1000        |
const TOUCH_A_PAGE: [u8; 12] = [
    0xc6, 0x07, 0x01, 0x48, 0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, 0xeb, 0xf4,
];

/// The finding: one byte written to each page of a zero-fill segment cost
/// 4608 host bytes a byte, and the default limits let a run write a million
/// of them. The bound is the pages kept.
#[test]
fn one_byte_a_page_stops_at_the_resident_bound() {
    let fixture = open("emu-limit-pages", &elf_bss(&TOUCH_A_PAGE));
    let touching = with_registers(request(CODE, &[]), &[("rdi", DATA)]);
    let started = Instant::now();
    let (status, body) = go(&fixture, &touching);
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "resident_memory_limit", "{:?}", body["stop"]);
    // 32 MiB of pages at 4608 host bytes each.
    let pages = DEFAULT_MAX_RESIDENT / 4608;
    assert_eq!(pages, 7281);
    assert_eq!(body["stop"]["pages"], pages);
    assert_eq!(body["stop"]["at"], "0x1000");
    // Two pages hold the initial contents (the return address on the stack,
    // the thread block); every other one took one write of the loop.
    let written = pages - 2;
    assert_eq!(body["memory_written"]["bytes_written"], written);
    assert_eq!(body["stop"]["bytes_written"], written);
    assert_eq!(body["instructions"], 3 * written);
    assert!(
        body["partial_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "the run stopped: resident_memory_limit"),
        "{:?}",
        body["partial_reasons"]
    );
    // The same request stops at the same place.
    assert_eq!(go(&fixture, &touching).1, body);
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());

    // The bound is the request's, between a floor and a ceiling.
    let mut small = touching.clone();
    small.limits.max_resident = MIN_RESIDENT;
    let (_, body) = go(&fixture, &small);
    assert_eq!(reason(&body), "resident_memory_limit");
    assert_eq!(body["stop"]["pages"], MIN_RESIDENT / 4608);
    assert_eq!(body["instructions"], 3 * (MIN_RESIDENT / 4608 - 2));
    for out_of_range in [0, MIN_RESIDENT - 1, MAX_RESIDENT + 1, u64::MAX] {
        let mut request = touching.clone();
        request.limits.max_resident = out_of_range;
        assert!(request.check().is_err(), "{out_of_range}");
    }

    // The written-bytes bound still stops a run that writes densely first:
    // rep stosb over 8 MiB of the segment with the default 4 MiB.
    let fixture = open("emu-limit-dense", &elf_bss(&[0xf3, 0xaa, 0xc3]));
    let mut filling = with_registers(request(CODE, &[]), &[("rdi", DATA), ("rcx", 8 << 20)]);
    filling.limits.max_instructions = 10_000_000;
    let (_, body) = go(&fixture, &filling);
    assert_eq!(reason(&body), "memory_limit", "{:?}", body["stop"]);
}

/// A segment declared 4 GiB maps and reads at both ends without being
/// materialised; the byte after it is unmapped.
#[test]
fn a_huge_declared_segment_is_backed_only_where_it_is_touched() {
    // mov al, [rdi]; ret
    let fixture = open("emu-limit-sparse", &elf_bss(&[0x8a, 0x07, 0xc3]));
    let started = Instant::now();
    for address in [DATA, DATA + 0x1000, DATA + BSS / 2, DATA + BSS - 1] {
        let reading = with_registers(request(CODE, &[]), &[("rdi", address), ("rax", 0xff)]);
        let (status, body) = go(&fixture, &reading);
        assert_eq!(status, "complete", "{address:x}: {body:?}");
        assert_eq!(body["return"]["rax"], "0x0");
    }
    let reading = with_registers(request(CODE, &[]), &[("rdi", DATA + BSS)]);
    let (_, body) = go(&fixture, &reading);
    assert_eq!(reason(&body), "memory_fault");
    assert_eq!(body["stop"]["address"], hex64(DATA + BSS));
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// | 0x1000 | e8 fb 3f 00 00 | call 0x5000 |
/// | 0x1005 | eb f9          | jmp 0x1000  |
const CALL_FOREVER: [u8; 7] = [0xe8, 0xfb, 0x3f, 0x00, 0x00, 0xeb, 0xf9];

/// The finding: `memcmp(bss, bss + 64 MiB, 64 MiB)` in a loop was 128 MiB
/// of checked byte reads for two counted instructions, a million
/// instructions long. Built-in work is charged at 64 bytes a step.
#[test]
fn built_in_work_is_charged_to_the_instruction_budget() {
    let fixture = open("emu-limit-memcmp", &elf_bss(&CALL_FOREVER));
    let names = HashMap::from([(0x5000, "memcmp")]);
    let left = DATA + 0x1000;
    let right = left + (64 << 20);
    let started = Instant::now();

    // One call needs 2 * 64 MiB / 64 = 2,097,152 steps: more than are left
    // after the call instruction.
    let comparing = request(CODE, &[&hex64(left), &hex64(right), "0x4000000"]);
    let (status, body) = run_with(&fixture, &comparing, &names, Render::default());
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "instruction_limit", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["in_builtin"], "memcmp");
    assert_eq!(body["stop"]["at"], "0x1000");
    assert_eq!(body["instructions"], 1);
    assert_eq!(body["stop"]["builtin_steps"], DEFAULT_MAX_INSTRUCTIONS - 1);
    assert_eq!(
        run_with(&fixture, &comparing, &names, Render::default()).1,
        body
    );

    // 64 KiB a call: 2 * 65536 / 64 = 2048 steps and two instructions an
    // iteration. 487 iterations use 998,350 of the million; the 488th call
    // instruction leaves 1,649 steps, fewer than its compare needs.
    let comparing = request(CODE, &[&hex64(left), &hex64(right), "0x10000"]);
    let (_, body) = run_with(&fixture, &comparing, &names, Render::default());
    assert_eq!(reason(&body), "instruction_limit", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["in_builtin"], "memcmp");
    assert_eq!(body["instructions"], 487 * 2 + 1);
    assert_eq!(body["stop"]["builtin_steps"], 487 * 2048 + 1649);
    assert_eq!(body["calls"]["total"], 487);
    assert_eq!(
        run_with(&fixture, &comparing, &names, Render::default()).1,
        body
    );

    // A small compare is one step: 8 bytes a call, so 3 steps an iteration.
    // 333,333 iterations use 999,999; the next call instruction is the
    // millionth step and its compare has none.
    let comparing = request(CODE, &[&hex64(left), &hex64(right), "4"]);
    let (_, body) = run_with(&fixture, &comparing, &names, Render::default());
    assert_eq!(reason(&body), "instruction_limit", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["in_builtin"], "memcmp");
    assert_eq!(body["instructions"], 333_333 * 2 + 1);
    assert_eq!(body["stop"]["builtin_steps"], 333_333);

    // Every scanning or copying built-in is bounded the same way.
    for (name, arguments) in [
        ("strncmp", [left, right, 64 << 20]),
        ("memset", [left, 0, 64 << 20]),
        ("memcpy", [left, right, 64 << 20]),
        ("memmove", [left, left + 1, 64 << 20]),
    ] {
        let names = HashMap::from([(0x5000, name)]);
        let mut calling = request(
            CODE,
            &[
                &hex64(arguments[0]),
                &hex64(arguments[1]),
                &hex64(arguments[2]),
            ],
        );
        calling.limits.max_written = MAX_WRITTEN;
        calling.limits.max_instructions = 100_000;
        let (_, body) = run_with(&fixture, &calling, &names, Render::default());
        if name == "strncmp" {
            // Two empty strings: equal at the first byte, forever.
            assert_eq!(body["instructions"], 33_333 * 2 + 1, "{name}");
        } else {
            assert_eq!(body["stop"]["in_builtin"], name, "{:?}", body["stop"]);
            assert_eq!(body["instructions"], 1, "{name}");
            // Only the return address the call pushed: the built-in wrote
            // nothing before it stopped.
            assert_eq!(body["memory_written"]["bytes_written"], 8, "{name}");
        }
        assert_eq!(reason(&body), "instruction_limit", "{name}");
    }
    assert!(started.elapsed().as_secs() < 120, "{:?}", started.elapsed());
}

/// A deadline ends a run the instruction budget would let go on: between
/// instructions, and inside one that repeats.
#[test]
fn a_run_past_its_deadline_stops_and_says_the_stop_is_not_the_codes() {
    // jmp $
    let fixture = open("emu-limit-wall", &elf(62, &[0xeb, 0xfe], &[]));
    let mut looping = request(CODE, &[]);
    looping.limits.max_instructions = MAX_INSTRUCTIONS;
    looping.limits.max_wall_ms = 50;
    let started = Instant::now();
    let (status, body) = go(&fixture, &looping);
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "wall_clock_limit", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["deterministic"], false);
    assert_eq!(body["stop"]["max_wall_ms"], 50);
    assert_eq!(body["stop"]["at"], "0x1000");
    assert!(body["instructions"].as_u64().unwrap() < MAX_INSTRUCTIONS);
    assert!(
        body["partial_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "the run stopped: wall_clock_limit")
    );
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());

    // rep lodsb over the zero-fill segment, forty million iterations of one
    // instruction: stopped inside it, so no instruction completed.
    let fixture = open("emu-limit-wall-rep", &elf_bss(&[0xf3, 0xac, 0xc3]));
    let mut loading = with_registers(request(CODE, &[]), &[("rsi", DATA), ("rcx", 40_000_000)]);
    loading.limits.max_instructions = MAX_INSTRUCTIONS;
    loading.limits.max_wall_ms = 50;
    let started = Instant::now();
    let (_, body) = go(&fixture, &loading);
    assert_eq!(reason(&body), "wall_clock_limit", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["deterministic"], false);
    assert_eq!(body["instructions"], 0);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());

    // The same instruction inside its budgets is not touched by the clock.
    loading.registers[1].1 = 1000;
    loading.limits.max_wall_ms = 0;
    let (status, body) = go(&fixture, &loading);
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["instructions"], 1001);
}

#[test]
fn the_wall_clock_bound_has_a_default_and_a_ceiling() {
    let limits = Limits::default();
    assert_eq!(limits.max_wall_ms, 0);
    assert_eq!(limits.wall_ms(), DEFAULT_WALL_MS);
    assert_eq!(limits.max_resident, DEFAULT_MAX_RESIDENT);
    limits.check().unwrap();
    // Two microseconds an instruction once that is more than the default.
    for (max_instructions, wall_ms) in [
        (1, 10_000),
        (5_000_000, 10_000),
        (20_000_000, 40_000),
        (MAX_INSTRUCTIONS, 100_000),
    ] {
        let limits = Limits {
            max_instructions,
            ..Limits::default()
        };
        assert_eq!(limits.wall_ms(), wall_ms, "{max_instructions}");
        assert!(limits.wall_ms() <= MAX_WALL_MS);
    }
    for (max_wall_ms, valid) in [
        (1, true),
        (MAX_WALL_MS, true),
        (MAX_WALL_MS + 1, false),
        (u64::MAX, false),
    ] {
        let limits = Limits {
            max_wall_ms,
            max_instructions: MAX_INSTRUCTIONS,
            ..Limits::default()
        };
        assert_eq!(limits.check().is_ok(), valid, "{max_wall_ms}");
        if valid {
            assert_eq!(limits.wall_ms(), max_wall_ms);
        }
    }
}

fn assert_divide_error(body: &Map<String, Value>, what: &str) {
    assert_eq!(reason(body), "trap", "{what}: {:?}", body["stop"]);
    assert!(
        body["stop"]["why"]
            .as_str()
            .unwrap()
            .contains("divide error"),
        "{what}: {:?}",
        body["stop"]
    );
}

#[test]
fn x86_division_faults_are_traps() {
    const DIV_RCX: [u8; 3] = [0x48, 0xf7, 0xf1];
    const IDIV_RCX: [u8; 3] = [0x48, 0xf7, 0xf9];
    const DIV_ECX: [u8; 2] = [0xf7, 0xf1];
    const IDIV_ECX: [u8; 2] = [0xf7, 0xf9];
    const DIV_CX: [u8; 3] = [0x66, 0xf7, 0xf1];
    const IDIV_CX: [u8; 3] = [0x66, 0xf7, 0xf9];
    const DIV_CL: [u8; 2] = [0xf6, 0xf1];
    const IDIV_CL: [u8; 2] = [0xf6, 0xf9];
    let min = 1_u64 << 63;
    let cases: [(&str, &[u8], u64, u64, u64); 16] = [
        // Zero divisors; only the operand's width of rcx is the divisor.
        ("div rcx by 0", &DIV_RCX, 0, 1, 0),
        ("idiv rcx by 0", &IDIV_RCX, 0, 1, 0),
        ("div ecx by 0", &DIV_ECX, 0, 1, 1 << 32),
        ("idiv ecx by 0", &IDIV_ECX, 0, 1, 1 << 32),
        ("div cx by 0", &DIV_CX, 0, 1, 1 << 16),
        ("idiv cx by 0", &IDIV_CX, 0, 1, 1 << 16),
        ("div cl by 0", &DIV_CL, 0, 1, 1 << 8),
        ("idiv cl by 0", &IDIV_CL, 0, 1, 1 << 8),
        // Quotients that do not fit: 2^64 / 1, and the most negative
        // dividend of each width by -1.
        ("div rcx 2^64 / 1", &DIV_RCX, 1, 0, 1),
        ("idiv rcx -2^127 / -1", &IDIV_RCX, min, 0, u64::MAX),
        ("idiv rcx -2^63 / -1", &IDIV_RCX, u64::MAX, min, u64::MAX),
        (
            "idiv ecx -2^31 / -1",
            &IDIV_ECX,
            0xffff_ffff,
            0x8000_0000,
            0xffff_ffff,
        ),
        ("idiv cx -2^15 / -1", &IDIV_CX, 0xffff, 0x8000, 0xffff),
        ("idiv cl -2^15 / -1", &IDIV_CL, 0, 0x8000, 0xff),
        ("idiv cl -2^7 / -1", &IDIV_CL, 0, 0xff80, 0xff),
        ("div cl 2^8 / 1", &DIV_CL, 0, 0x100, 1),
    ];
    for (what, code, rdx, rax, rcx) in cases {
        let body = x86(code, &[("rdx", rdx), ("rax", rax), ("rcx", rcx)]);
        assert_divide_error(&body, what);
    }
    // Divisions that are defined: 100 / 7, and -7 / 2 truncating to -3
    // remainder -1.
    let body = x86(&DIV_RCX, &[("rdx", 0), ("rax", 100), ("rcx", 7)]);
    assert_eq!(body["return"]["rax"], "0xe");
    assert_eq!(body["return"]["rdx"], "0x2");
    let body = x86(
        &IDIV_RCX,
        &[("rdx", u64::MAX), ("rax", (-7_i64) as u64), ("rcx", 2)],
    );
    assert_eq!(body["return"]["rax"], hex64((-3_i64) as u64));
    assert_eq!(body["return"]["rdx"], hex64(u64::MAX));
    // The most negative quotient that fits: -2^63 / 1.
    let body = x86(&IDIV_RCX, &[("rdx", u64::MAX), ("rax", min), ("rcx", 1)]);
    assert_eq!(body["return"]["rax"], hex64(min));
}

#[test]
fn aarch64_division_by_zero_and_overflow_have_their_defined_results() {
    const UDIV: u32 = 0x9ac1_0800; // udiv x0, x0, x1
    const SDIV: u32 = 0x9ac1_0c00; // sdiv x0, x0, x1
    const UDIV_W: u32 = 0x1ac1_0800; // udiv w0, w0, w1
    const SDIV_W: u32 = 0x1ac1_0c00; // sdiv w0, w0, w1
    let min = 1_u64 << 63;
    for (what, word, x0, x1, result) in [
        ("udiv by 0", UDIV, 5, 0, 0),
        ("sdiv by 0", SDIV, min, 0, 0),
        ("udiv", UDIV, 100, 7, 14),
        ("sdiv -7 / 2", SDIV, (-7_i64) as u64, 2, (-3_i64) as u64),
        ("sdiv -2^63 / -1", SDIV, min, u64::MAX, min),
        // Only the low halves of the registers are the operands.
        ("udiv w by 0", UDIV_W, 0x1_0000_0009, 0x1_0000_0000, 0),
        ("sdiv w by 0", SDIV_W, 9, 0x7_0000_0000, 0),
        (
            "sdiv w -2^31 / -1",
            SDIV_W,
            0xdead_beef_8000_0000,
            0x1_ffff_ffff,
            0x8000_0000,
        ),
    ] {
        let body = a64(word, x0, x1);
        assert_eq!(reason(&body), "returned", "{what}: {:?}", body["stop"]);
        assert_eq!(body["return"]["x0"], hex64(result), "{what}");
    }
}

/// Stops a shift may end in (an encoding the lifter does not know is one of
/// them): never a host panic.
const NO_PANIC: [&str; 5] = [
    "returned",
    "unmodeled_instruction",
    "undefined_value",
    "trap",
    "code_not_found",
];

#[test]
fn x86_shift_and_bit_counts_of_any_size_are_masked() {
    let top = 1_u64 << 63;
    // Results the processor defines: a 64-bit count is taken modulo 64, a
    // narrower one modulo 32.
    for (what, code, rax, cl, result) in [
        ("shl rax, 255", [0x48, 0xd3, 0xe0], 1, 0xff_u64, top),
        ("shl rax, 64", [0x48, 0xd3, 0xe0], 1, 0x40, 1),
        ("shr rax, 127", [0x48, 0xd3, 0xe8], top, 0x7f, 1),
        ("sar rax, 255", [0x48, 0xd3, 0xf8], top, 0xff, u64::MAX),
        ("rol rax, 65", [0x48, 0xd3, 0xc0], 1, 0x41, 2),
        ("ror rax, 65", [0x48, 0xd3, 0xc8], 1, 0x41, top),
    ] {
        let body = x86(&code, &[("rax", rax), ("rcx", cl)]);
        assert_eq!(reason(&body), "returned", "{what}: {:?}", body["stop"]);
        assert_eq!(body["return"]["rax"], hex64(result), "{what}");
    }
    let body = x86(&[0xd3, 0xe0], &[("rax", 1), ("rcx", 0x3f)]);
    assert_eq!(body["return"]["rax"], "0x80000000", "shl eax, 63");

    // Every shift, rotate and bit instruction with a register count, at
    // every operand width, for counts around each width and the largest.
    let mut codes: Vec<Vec<u8>> = Vec::new();
    // Group 2 by cl: rol, ror, rcl, rcr, shl, shr, sal, sar on al/ax/eax/rax.
    for extension in 0..8_u8 {
        let modrm = 0xc0 | extension << 3;
        codes.push(vec![0xd2, modrm]);
        codes.push(vec![0x66, 0xd3, modrm]);
        codes.push(vec![0xd3, modrm]);
        codes.push(vec![0x48, 0xd3, modrm]);
    }
    // shld, shrd (a5, ad) and bt, bts, btr, btc (a3, ab, b3, bb) with
    // rax or its narrower forms as destination, rbx or rcx as the other.
    for opcode in [0xa5, 0xad] {
        codes.push(vec![0x66, 0x0f, opcode, 0xd8]);
        codes.push(vec![0x0f, opcode, 0xd8]);
        codes.push(vec![0x48, 0x0f, opcode, 0xd8]);
    }
    for opcode in [0xa3, 0xab, 0xb3, 0xbb] {
        codes.push(vec![0x66, 0x0f, opcode, 0xc8]);
        codes.push(vec![0x0f, opcode, 0xc8]);
        codes.push(vec![0x48, 0x0f, opcode, 0xc8]);
    }
    // shlx, shrx, sarx rax, rbx, rcx (VEX.LZ.0F38.W1 f7 /r, pp 66/f2/f3).
    for third in [0xf1, 0xf3, 0xf2] {
        codes.push(vec![0xc4, 0xe2, third, 0xf7, 0xc3]);
    }
    // Packed shifts by xmm1's low quadword: psrlw/d/q, psraw/d, psllw/d/q.
    for opcode in [0xd1, 0xd2, 0xd3, 0xe1, 0xe2, 0xf1, 0xf2, 0xf3] {
        codes.push(vec![0x66, 0x0f, opcode, 0xc1]);
    }
    let counts = [
        0,
        1,
        7,
        8,
        9,
        15,
        16,
        17,
        31,
        32,
        33,
        63,
        64,
        65,
        127,
        128,
        255,
        256,
        u64::from(u32::MAX),
        u64::MAX,
    ];
    for code in &codes {
        let mut bytes = code.clone();
        bytes.push(0xc3);
        let fixture = open("emu-limit-shift", &elf(62, &bytes, &[]));
        for count in counts {
            let registers = [
                ("rax", 0x8000_0000_8000_8081),
                ("rbx", 0xfedc_ba98_7654_3210),
                ("rcx", count),
                ("xmm0", u64::MAX),
                ("xmm1", count),
            ];
            let body = go(&fixture, &with_registers(request(CODE, &[]), &registers)).1;
            assert!(
                NO_PANIC.contains(&reason(&body)),
                "{code:02x?} count {count:#x}: {:?}",
                body["stop"]
            );
        }
    }
}

#[test]
fn aarch64_shift_counts_of_any_size_are_masked() {
    const LSLV: u32 = 0x9ac1_2000; // lslv x0, x0, x1
    const LSRV: u32 = 0x9ac1_2400;
    const ASRV: u32 = 0x9ac1_2800;
    const RORV: u32 = 0x9ac1_2c00;
    const LSLV_W: u32 = 0x1ac1_2000; // lslv w0, w0, w1
    let top = 1_u64 << 63;
    for (what, word, x0, x1, result) in [
        ("lslv 255", LSLV, 1, 0xff, top),
        ("lslv 64", LSLV, 1, 64, 1),
        ("lsrv 127", LSRV, top, 0x7f, 1),
        ("asrv max", ASRV, top, u64::MAX, u64::MAX),
        ("rorv 65", RORV, 1, 65, top),
        ("lslv w 32", LSLV_W, 1, 32, 1),
        ("lslv w 63", LSLV_W, 1, 63, 0x8000_0000),
    ] {
        let body = a64(word, x0, x1);
        assert_eq!(reason(&body), "returned", "{what}: {:?}", body["stop"]);
        assert_eq!(body["return"]["x0"], hex64(result), "{what}");
    }
    for word in [LSLV, LSRV, ASRV, RORV] {
        for wide in [word, word & 0x7fff_ffff] {
            for count in [0, 31, 32, 33, 63, 64, 65, 255, 256, u64::MAX] {
                let body = a64(wide, 0x8000_0000_8000_8081, count);
                assert_eq!(
                    reason(&body),
                    "returned",
                    "{wide:08x} count {count:#x}: {:?}",
                    body["stop"]
                );
            }
        }
    }
}

#[test]
fn addresses_at_the_ends_of_the_address_space_are_guest_faults() {
    let top = u64::MAX;
    // (what, code before ret, registers): each is a memory fault.
    let faults: [(&str, &[u8], &[(&str, u64)]); 22] = [
        ("mov rax, [0]", &[0x48, 0x8b, 0x07], &[("rdi", 0)]),
        ("mov rax, [max]", &[0x48, 0x8b, 0x07], &[("rdi", top)]),
        ("mov rax, [max-3]", &[0x48, 0x8b, 0x07], &[("rdi", top - 3)]),
        ("mov rax, [max-7]", &[0x48, 0x8b, 0x07], &[("rdi", top - 7)]),
        ("mov rax, [max-8]", &[0x48, 0x8b, 0x07], &[("rdi", top - 8)]),
        // Eight bytes that start one below the first mapped page.
        (
            "mov rax, [code-1]",
            &[0x48, 0x8b, 0x07],
            &[("rdi", CODE - 1)],
        ),
        ("mov [0], rax", &[0x48, 0x89, 0x07], &[("rdi", 0)]),
        ("mov [max], rax", &[0x48, 0x89, 0x07], &[("rdi", top)]),
        ("mov [max-3], rax", &[0x48, 0x89, 0x07], &[("rdi", top - 3)]),
        (
            "mov rax, [rdi+rsi*8] wrapping",
            &[0x48, 0x8b, 0x04, 0xf7],
            &[("rdi", top), ("rsi", top)],
        ),
        (
            "mov rax, [rdi+rsi*8] to zero",
            &[0x48, 0x8b, 0x04, 0xf7],
            &[("rdi", 8), ("rsi", top)],
        ),
        ("push rax at 0", &[0x50], &[("rsp", 0)]),
        ("push rax at 4", &[0x50], &[("rsp", 4)]),
        ("push rax at 8", &[0x50], &[("rsp", 8)]),
        ("pop rax at max-3", &[0x58], &[("rsp", top - 3)]),
        ("ret at max-3", &[], &[("rsp", top - 3)]),
        ("ret at max", &[], &[("rsp", top)]),
        (
            "rep movsb from max-4",
            &[0xf3, 0xa4],
            &[("rsi", top - 4), ("rdi", DATA), ("rcx", 16)],
        ),
        (
            "rep stosb to max-2",
            &[0xf3, 0xaa],
            &[("rdi", top - 2), ("rcx", 16)],
        ),
        (
            "movdqu xmm0, [max-8]",
            &[0xf3, 0x0f, 0x6f, 0x07],
            &[("rdi", top - 8)],
        ),
        ("jmp rax to max", &[0xff, 0xe0], &[("rax", top)]),
        ("jmp rax to 0", &[0xff, 0xe0], &[("rax", 0)]),
    ];
    for (what, code, registers) in faults {
        let body = x86(code, registers);
        assert_eq!(reason(&body), "memory_fault", "{what}: {:?}", body["stop"]);
    }
    // A fault names the first byte that could not be accessed.
    let body = x86(&[0x48, 0x8b, 0x07], &[("rdi", CODE - 1)]);
    assert_eq!(body["stop"]["address"], hex64(CODE - 1));
    let body = x86(&[0x50], &[("rsp", 8)]);
    assert_eq!(body["stop"]["address"], "0x0");
    assert_eq!(body["stop"]["access"], "write");
    let body = x86(&[0xff, 0xe0], &[("rax", top)]);
    assert_eq!(body["stop"]["address"], hex64(top));
    assert_eq!(body["stop"]["access"], "execute");

    // A call to the last address is a call out of the image.
    let body = x86(&[0xff, 0xd0], &[("rax", top)]);
    assert_eq!(reason(&body), "stopped_at_call", "{:?}", body["stop"]);
    assert_eq!(body["stop"]["target"], hex64(top));

    // bt [rdi], rcx addresses the bit string at any signed bit offset.
    for (rdi, rcx) in [(0, 1 << 63), (top, top), (DATA, i64::MAX as u64), (DATA, 8)] {
        let body = x86(&[0x48, 0x0f, 0xa3, 0x0f], &[("rdi", rdi), ("rcx", rcx)]);
        assert!(
            [
                "memory_fault",
                "unmodeled_instruction",
                "undefined_value",
                "returned"
            ]
            .contains(&reason(&body)),
            "bt [{rdi:#x}], {rcx:#x}: {:?}",
            body["stop"]
        );
    }

    // Built-ins given the last address: a fault in the built-in.
    for (name, registers) in [
        ("strlen", [("rdi", top), ("rsi", 0), ("rdx", 0)]),
        ("strcmp", [("rdi", DATA), ("rsi", top - 1), ("rdx", 0)]),
        ("memcmp", [("rdi", top - 4), ("rsi", DATA), ("rdx", 16)]),
        ("memcpy", [("rdi", DATA), ("rsi", top - 4), ("rdx", 16)]),
        ("memmove", [("rdi", top - 4), ("rsi", top - 2), ("rdx", 16)]),
        ("memset", [("rdi", top), ("rsi", 0), ("rdx", 1)]),
        ("memset", [("rdi", DATA), ("rsi", 0), ("rdx", top)]),
        ("strcpy", [("rdi", top), ("rsi", DATA), ("rdx", 0)]),
    ] {
        let fixture = open("emu-limit-builtin", &elf(62, &CALL_FOREVER, &[]));
        let names = HashMap::from([(0x5000, name)]);
        let mut calling = with_registers(request(CODE, &[]), &registers);
        calling.limits.max_written = MAX_WRITTEN;
        let (_, body) = run_with(&fixture, &calling, &names, Render::default());
        let expected = if registers[2].1 == top {
            // More than max_written to set: that bound's stop.
            "memory_limit"
        } else {
            "memory_fault"
        };
        assert_eq!(reason(&body), expected, "{name}: {:?}", body["stop"]);
        assert_eq!(body["stop"]["in_builtin"], name);
    }

    // AArch64 loads, stores and branches at the same addresses.
    const LDR: u32 = 0xf940_0000; // ldr x0, [x0]
    const LDR_INDEXED: u32 = 0xf861_7800; // ldr x0, [x0, x1, lsl #3]
    const STR: u32 = 0xf900_0020; // str x0, [x1]
    const BR: u32 = 0xd61f_0020; // br x1
    for (what, word, x0, x1) in [
        ("ldr [0]", LDR, 0, 0),
        ("ldr [max]", LDR, top, 0),
        ("ldr [max-3]", LDR, top - 3, 0),
        ("ldr [max+max*8]", LDR_INDEXED, top, top),
        ("ldr [8+max*8]", LDR_INDEXED, 8, top),
        ("str [max-3]", STR, 1, top - 3),
        ("str [0]", STR, 1, 0),
        ("br max", BR, 0, top),
        ("br 0", BR, 0, 0),
    ] {
        let body = a64(word, x0, x1);
        assert_eq!(reason(&body), "memory_fault", "{what}: {:?}", body["stop"]);
    }
}

/// P2-M2: lifted code is counted in host bytes against max_resident; past
/// it the cache is dropped and code is lifted again where the run next
/// reaches it, each lift counting toward the fragment bound.
#[test]
fn the_code_cache_is_bounded_and_lifted_again_past_its_bound() {
    // 0x1000 jmp 0x1004; 0x1002 nop; 0x1003 nop; 0x1004 ret. Lifting from 0x1000 skips the nops; lifting from 0x1002 is a second fragment.
    let fixture = open(
        "emu-limit-cache",
        &elf(62, &[0xeb, 0x02, 0x90, 0x90, 0xc3], &[]),
    );
    let mut code = Code {
        image: &fixture.image,
        schema: crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION,
        instructions: eval::AddressMap::default(),
        texts: HashMap::new(),
        fragments: 0,
        failed: HashMap::new(),
        cache_bytes: 0,
        cache_limit: 1,
        evictions: 0,
    };
    code.fetch(CODE).ok().expect("the entry lifts");
    assert!(code.cache_bytes > 1, "{}", code.cache_bytes);
    assert!(!code.instructions.is_empty());
    assert_eq!(code.evictions, 0);
    // Over the bound: the next miss drops the cache first, then lifts.
    code.fetch(CODE + 2).ok().expect("the nops lift");
    assert_eq!(code.evictions, 1);
    assert!(code.instructions.contains_key(&(CODE + 2)));
    assert!(!code.instructions.contains_key(&CODE));
    assert_eq!(code.fragments, 2);
    // A hit costs nothing and drops nothing.
    code.fetch(CODE + 2).ok().expect("cached");
    assert_eq!((code.evictions, code.fragments), (1, 2));
    // The entry lifts again on demand.
    code.fetch(CODE).ok().expect("lifted again");
    assert_eq!((code.evictions, code.fragments), (2, 3));

    // With the default bound the same run neither drops nor lifts twice.
    let (status, body) = run_with(
        &fixture,
        &request(CODE, &[]),
        &HashMap::new(),
        Render {
            full: true,
            ..Render::default()
        },
    );
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["code"]["cache_evictions"], 0);
}
