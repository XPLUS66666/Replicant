//! Code patches that turn the images of `native_fixtures.rs` into images
//! with a caller, a callee, a string reference, and names, for the one-call
//! navigation tools.
//!
//! Each function takes the bytes of the matching base fixture and overwrites
//! fixed offsets. Every instruction below is encoded by hand from the Intel
//! SDM opcode tables, and the expected addresses in the tests are the
//! literals of these tables, not output of the tool.
//!
//! This file is included with `#[path]` by integration and MCP tests, so it
//! uses only the standard library and does not name the base fixture module.

#![allow(dead_code)]

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// Patch `native_fixtures::elf64()`.
///
/// | address  | bytes                | instruction                         |
/// |----------|----------------------|-------------------------------------|
/// | 0x400100 | 48 8d 05 f9 00 20 00 | `main`: lea rax, [rip+0x2000f9]     |
/// | 0x400107 | e8 04 00 00 00       | call 0x400110                       |
/// | 0x40010c | c3                   | ret                                 |
/// | 0x400110 | e8 1b 00 00 00       | `helper`: call 0x400130             |
/// | 0x400115 | 31 c0                | xor eax, eax                        |
/// | 0x400117 | c3                   | ret                                 |
/// | 0x400130 | ff 25 5a 01 30 00    | jmp qword ptr [rip+0x30015a]        |
///
/// - The lea ends at 0x400107 and addresses 0x400107 + 0x2000f9 = 0x600200,
///   the string "Hello, zword!".
/// - The first call ends at 0x40010c and targets 0x40010c + 4 = 0x400110.
/// - The second call ends at 0x400115 and targets 0x400115 + 0x1b = 0x400130.
/// - The jmp ends at 0x400136 and reads 0x400136 + 0x30015a = 0x700290, the
///   JUMP_SLOT of `puts`. The six bytes at 0x400130 are a PLT-style thunk.
///
/// `main` becomes 13 bytes and `helper` 8 bytes. The symbol sizes are
/// updated in `.symtab` (entries 1, 2, 3 at 0x300) and `.dynsym` (entry 2
/// at 0x3c0): `st_size` is at offset 16 of a 24 byte `Elf64_Sym`.
/// `helper` keeps its aliases `exported_fn` and the legacy Rust name.
pub fn elf(mut bytes: Vec<u8>) -> Vec<u8> {
    put(
        &mut bytes,
        0x100,
        &[
            0x48, 0x8d, 0x05, 0xf9, 0x00, 0x20, 0x00, 0xe8, 0x04, 0x00, 0x00, 0x00, 0xc3,
        ],
    );
    put(
        &mut bytes,
        0x110,
        &[0xe8, 0x1b, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3],
    );
    put(&mut bytes, 0x130, &[0xff, 0x25, 0x5a, 0x01, 0x30, 0x00]);
    for (entry, size) in [
        (0x300 + 24, 8_u64), // helper
        (0x300 + 48, 13),    // main
        (0x300 + 72, 8),     // legacy Rust alias of helper
        (0x3c0 + 48, 8),     // exported_fn
    ] {
        put(&mut bytes, entry + 16, &size.to_le_bytes());
    }
    bytes
}

/// Patch `native_fixtures::pe64()` (image base 0x140000000).
///
/// | address      | file  | bytes                | instruction                |
/// |--------------|-------|----------------------|----------------------------|
/// | 0x140001000  | 0x200 | 48 8d 0d f9 0f 00 00 | `pe_entry`: lea rcx, [rip+0xff9] |
/// | 0x140001007  | 0x207 | e8 04 00 00 00       | call 0x140001010           |
/// | 0x14000100c  | 0x20c | c3                   | ret                        |
/// | 0x140001010  | 0x210 | 31 c0                | `pe_helper`: xor eax, eax  |
/// | 0x140001012  | 0x212 | c3                   | ret                        |
///
/// - The lea ends at 0x140001007 and addresses 0x140001007 + 0xff9 =
///   0x140002000, the string "Hello from PE".
/// - The call ends at 0x14000100c and targets 0x14000100c + 4.
///
/// An export directory names both functions (PE/COFF specification,
/// "The .edata Section"). It lives in `.rdata`, whose virtual size grows to
/// 0x200. RVA 0x2000 is file offset 0x400.
///
/// | RVA    | content                                                    |
/// |--------|------------------------------------------------------------|
/// | 0x2080 | IMAGE_EXPORT_DIRECTORY: Name 0x20f8, Base 1, 2 functions,  |
/// |        | 2 names, tables at 0x20b0, 0x20c0, 0x20d0                  |
/// | 0x20b0 | export address table: 0x1000, 0x1010                       |
/// | 0x20c0 | name pointers: 0x20e0, 0x20e9 (sorted by name)             |
/// | 0x20d0 | ordinals: 0, 1                                             |
/// | 0x20e0 | "pe_entry\0", then "pe_helper\0" at 0x20e9                 |
/// | 0x20f8 | "fixture.dll\0"                                            |
///
/// Data directory 0 (export) is at optional header offset 112, which is
/// file offset 0x98 + 112 = 0x108. `.text` has no unwind data, so
/// `pe_entry` is taken to end at the next start, 0x140001010. `.text`
/// declares 0x20 virtual bytes.
pub fn pe(mut bytes: Vec<u8>) -> Vec<u8> {
    put(
        &mut bytes,
        0x200,
        &[
            0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00, 0xe8, 0x04, 0x00, 0x00, 0x00, 0xc3,
        ],
    );
    put(&mut bytes, 0x210, &[0x31, 0xc0, 0xc3]);
    // Section table at 0x188: VirtualSize is at offset 8 of each 40 byte row.
    put(&mut bytes, 0x188 + 8, &0x20_u32.to_le_bytes());
    put(&mut bytes, 0x188 + 40 + 8, &0x200_u32.to_le_bytes());
    // Export data directory: RVA and size.
    put(&mut bytes, 0x108, &0x2080_u32.to_le_bytes());
    put(&mut bytes, 0x10c, &0x90_u32.to_le_bytes());
    let directory = 0x480;
    put(&mut bytes, directory + 12, &0x20f8_u32.to_le_bytes()); // Name
    put(&mut bytes, directory + 16, &1_u32.to_le_bytes()); // Base
    put(&mut bytes, directory + 20, &2_u32.to_le_bytes()); // NumberOfFunctions
    put(&mut bytes, directory + 24, &2_u32.to_le_bytes()); // NumberOfNames
    put(&mut bytes, directory + 28, &0x20b0_u32.to_le_bytes()); // AddressOfFunctions
    put(&mut bytes, directory + 32, &0x20c0_u32.to_le_bytes()); // AddressOfNames
    put(&mut bytes, directory + 36, &0x20d0_u32.to_le_bytes()); // AddressOfNameOrdinals
    put(&mut bytes, 0x4b0, &0x1000_u32.to_le_bytes());
    put(&mut bytes, 0x4b4, &0x1010_u32.to_le_bytes());
    put(&mut bytes, 0x4c0, &0x20e0_u32.to_le_bytes());
    put(&mut bytes, 0x4c4, &0x20e9_u32.to_le_bytes());
    put(&mut bytes, 0x4d0, &0_u16.to_le_bytes());
    put(&mut bytes, 0x4d2, &1_u16.to_le_bytes());
    put(&mut bytes, 0x4e0, b"pe_entry\0pe_helper\0");
    put(&mut bytes, 0x4f8, b"fixture.dll\0");
    bytes
}

/// Patch `native_fixtures::macho64()`.
///
/// | address      | bytes                | instruction                      |
/// |--------------|----------------------|----------------------------------|
/// | 0x100000300  | e8 03 00 00 00       | `_main`: call 0x100000308        |
/// | 0x100000305  | c3                   | ret                              |
/// | 0x100000306  | cc cc                | padding                          |
/// | 0x100000308  | 48 8d 05 11 00 00 00 | `_local_helper`: lea rax, [rip+0x11] |
/// | 0x10000030f  | c3                   | ret                              |
///
/// - The call ends at 0x100000305 and targets 0x100000305 + 3.
/// - The lea ends at 0x10000030f and addresses 0x10000030f + 0x11 =
///   0x100000320, the string "Hello Mach-O".
///
/// `__TEXT,__text` is 0x100000300..0x100000310. Mach-O symbols carry no
/// size, so `_main` is taken to end at 0x100000308 and `_local_helper` at
/// the end of the section.
pub fn macho(mut bytes: Vec<u8>) -> Vec<u8> {
    put(
        &mut bytes,
        0x300,
        &[
            0xe8, 0x03, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc, 0x48, 0x8d, 0x05, 0x11, 0x00, 0x00,
            0x00, 0xc3,
        ],
    );
    bytes
}

/// An x86-64 function that calls `count` one-byte functions, for
/// `native_fixtures::elf64_code`, which maps the code at 0x1000.
///
/// `count` instructions `call rel32` (e8, 5 bytes each) are followed by one
/// `ret`, then `count` single `ret` bytes. Call `i` is at `0x1000 + 5 * i`
/// and targets `0x1000 + 5 * count + 1 + i`.
pub fn many_calls(count: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(6 * count + 1);
    let first_target = 5 * count + 1;
    for index in 0..count {
        let next = 5 * (index + 1);
        code.push(0xe8);
        code.extend_from_slice(&((first_target + index - next) as u32).to_le_bytes());
    }
    code.push(0xc3);
    code.extend(std::iter::repeat_n(0xc3, count));
    code
}
