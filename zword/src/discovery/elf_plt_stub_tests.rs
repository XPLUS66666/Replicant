//! Import stubs of the `.plt`, `.plt.sec` and `.plt.got` sections of an
//! x86-64 ELF image (sweep v125 discovery).

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::discovery::{DiscoveryLimits, DiscoveryPolicy, FunctionCandidate, discover_with_policy};

const PLT: usize = 0x400;
const PLT_GOT: usize = 0x440;
const PLT_SEC: usize = 0x460;
const TEXT: usize = 0x500;
const GOT_PLT: u64 = 0x2100;
const GOT: u64 = 0x2180;
const RELA_PLT: usize = 0x200;
const RELA_DYN: usize = 0x240;
const DYNSYM: usize = 0x100;
const DYNSTR: usize = 0x180;
const STRINGS: &[u8] = b"\0strcasecmp\0gmtime_r\0sigaddset\0";

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// `disp32` of a RIP-relative operand whose instruction ends at `next`.
fn rel(next: usize, target: u64) -> [u8; 4] {
    ((target as i64 - next as i64) as i32).to_le_bytes()
}

/// A linked x86-64 ELF shared object with IBT PLTs, as GNU ld lays them
/// out with `-z ibtplt`: the lazy `.plt` (header and two trampolines), one
/// `.plt.got` entry through a GLOB_DAT slot, and two `.plt.sec` entries
/// through JUMP_SLOT slots. Code at the entry calls only the first
/// `.plt.sec` entry (`strcasecmp`); `gmtime_r` and `sigaddset` are never
/// reached by a call.
fn ibt_fixture() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x1380];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, elf::ET_DYN.0);
    put16(&mut bytes, 18, elf::EM_X86_64.0);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 24, TEXT as u64);
    put64(&mut bytes, 32, 64);
    put64(&mut bytes, 40, 0x1200);
    for (offset, value) in [(52, 64), (54, 56), (56, 3), (58, 64), (60, 6), (62, 5)] {
        put16(&mut bytes, offset, value);
    }
    for (index, (kind, flags, offset, address, size)) in [
        (elf::PT_LOAD, elf::PF_R | elf::PF_X, 0, 0, 0x600),
        (elf::PT_LOAD, elf::PF_R | elf::PF_W, 0x1000, 0x2000, 0x200),
        (elf::PT_DYNAMIC, elf::PF_R | elf::PF_W, 0x1000, 0x2000, 0xb0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 64 + index * 56;
        put32(&mut bytes, at, kind.0);
        put32(&mut bytes, at + 4, flags.0);
        put64(&mut bytes, at + 8, offset);
        put64(&mut bytes, at + 16, address);
        put64(&mut bytes, at + 32, size);
        put64(&mut bytes, at + 40, size);
        put64(&mut bytes, at + 48, 0x1000);
    }
    // .dynsym: null, then three undefined global functions.
    for (index, name) in [1_u32, 12, 21].into_iter().enumerate() {
        let at = DYNSYM + (index + 1) * 24;
        put32(&mut bytes, at, name);
        bytes[at + 4] = (elf::STB_GLOBAL.0 << 4) | elf::STT_FUNC.0;
    }
    bytes[DYNSTR..DYNSTR + STRINGS.len()].copy_from_slice(STRINGS);
    // .rela.plt (JUMP_SLOT) and .rela.dyn (GLOB_DAT).
    for (at, slot, symbol, kind) in [
        (RELA_PLT, GOT_PLT + 0x18, 1_u64, elf::R_X86_64_JUMP_SLOT),
        (RELA_PLT + 24, GOT_PLT + 0x20, 2, elf::R_X86_64_JUMP_SLOT),
        (RELA_DYN, GOT, 3, elf::R_X86_64_GLOB_DAT),
    ] {
        put64(&mut bytes, at, slot);
        put64(&mut bytes, at + 8, (symbol << 32) | u64::from(kind.0));
    }
    // .plt header: push [GOT+8]; bnd jmp [GOT+16]; nop.
    let mut header = vec![0xff, 0x35];
    header.extend(rel(PLT + 6, GOT_PLT + 8));
    header.extend([0xf2, 0xff, 0x25]);
    header.extend(rel(PLT + 13, GOT_PLT + 16));
    header.extend([0x0f, 0x1f, 0x00]);
    bytes[PLT..PLT + 16].copy_from_slice(&header);
    // Lazy trampolines: endbr64; push index; bnd jmp header; nop.
    for index in 0..2_usize {
        let at = PLT + 16 * (index + 1);
        let mut entry = vec![
            0xf3,
            0x0f,
            0x1e,
            0xfa,
            0x68,
            index as u8,
            0,
            0,
            0,
            0xf2,
            0xe9,
        ];
        entry.extend(rel(at + 15, PLT as u64));
        entry.push(0x90);
        bytes[at..at + 16].copy_from_slice(&entry);
    }
    // .plt.got and .plt.sec: endbr64; bnd jmp [slot]; nopl 0(rax,rax).
    for (at, slot) in [
        (PLT_GOT, GOT),
        (PLT_SEC, GOT_PLT + 0x18),
        (PLT_SEC + 16, GOT_PLT + 0x20),
    ] {
        let mut entry = vec![0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25];
        entry.extend(rel(at + 11, slot));
        entry.extend([0x0f, 0x1f, 0x44, 0x00, 0x00]);
        bytes[at..at + 16].copy_from_slice(&entry);
    }
    // .text: call strcasecmp@plt; ret.
    bytes[TEXT] = 0xe8;
    bytes[TEXT + 1..TEXT + 5].copy_from_slice(&rel(TEXT + 5, PLT_SEC as u64));
    bytes[TEXT + 5] = 0xc3;
    // .dynamic.
    for (index, (tag, value)) in [
        (elf::DT_SYMTAB, DYNSYM as u64),
        (elf::DT_STRTAB, DYNSTR as u64),
        (elf::DT_STRSZ, STRINGS.len() as u64),
        (elf::DT_SYMENT, 24),
        (elf::DT_JMPREL, RELA_PLT as u64),
        (elf::DT_PLTRELSZ, 48),
        (elf::DT_PLTREL, elf::DT_RELA.0 as u64),
        (elf::DT_RELA, RELA_DYN as u64),
        (elf::DT_RELASZ, 24),
        (elf::DT_PLTGOT, GOT_PLT),
    ]
    .into_iter()
    .enumerate()
    {
        put64(&mut bytes, 0x1000 + index * 16, tag.0 as u64);
        put64(&mut bytes, 0x1008 + index * 16, value);
    }
    // .got.plt: _DYNAMIC, two reserved words, then the lazy targets.
    put64(&mut bytes, 0x1100, 0x2000);
    put64(&mut bytes, 0x1118, (PLT + 16) as u64);
    put64(&mut bytes, 0x1120, (PLT + 32) as u64);
    // Section headers: null, .plt, .plt.got, .plt.sec, .text, .shstrtab.
    let names = b"\0.plt\0.plt.got\0.plt.sec\0.text\0.shstrtab\0";
    bytes[0x1180..0x1180 + names.len()].copy_from_slice(names);
    for (index, (name, kind, flags, address, size, entsize)) in [
        (1_u32, elf::SHT_PROGBITS, 6_u64, PLT, 0x30, 16),
        (6, elf::SHT_PROGBITS, 6, PLT_GOT, 0x10, 16),
        (15, elf::SHT_PROGBITS, 6, PLT_SEC, 0x20, 16),
        (24, elf::SHT_PROGBITS, 6, TEXT, 0x6, 0),
        (30, elf::SHT_STRTAB, 0, 0x1180, names.len(), 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x1200 + (index + 1) * 64;
        put32(&mut bytes, at, name);
        put32(&mut bytes, at + 4, kind.0);
        put64(&mut bytes, at + 8, flags);
        put64(
            &mut bytes,
            at + 16,
            if index == 4 { 0 } else { address as u64 },
        );
        put64(&mut bytes, at + 24, address as u64);
        put64(&mut bytes, at + 32, size as u64);
        put64(&mut bytes, at + 48, 16);
        put64(&mut bytes, at + 56, entsize);
    }
    bytes
}

fn discover_fixture(bytes: &[u8], policy: bool) -> Vec<FunctionCandidate> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-elf-plt-stubs-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    File::create(&path).unwrap().write_all(bytes).unwrap();
    let image = Image::open(&path).unwrap();
    let found = discover_with_policy(
        &image,
        DiscoveryLimits::default(),
        DiscoveryPolicy {
            stub_sections_and_padding: policy,
            ..DiscoveryPolicy::CURRENT
        },
    )
    .candidates;
    drop(image);
    std::fs::remove_file(path).unwrap();
    found
}

fn stub_evidence(candidate: &FunctionCandidate) -> Option<&ElfPltStubEvidence> {
    candidate
        .evidence
        .iter()
        .find_map(|evidence| match evidence {
            CandidateEvidence::ElfPltStub { witness } => Some(witness.as_ref()),
            _ => None,
        })
}

#[test]
fn every_relocated_plt_entry_is_a_named_import_stub() {
    let found = discover_fixture(&ibt_fixture(), true);
    let at = |address: usize| {
        found
            .iter()
            .find(|candidate| candidate.address == address as u64)
    };
    for (address, name, slot, relocation, symbol, string) in [
        (PLT_GOT, "sigaddset@plt", GOT, RELA_DYN, 3, 21),
        (PLT_SEC, "strcasecmp@plt", GOT_PLT + 0x18, RELA_PLT, 1, 1),
        (
            PLT_SEC + 16,
            "gmtime_r@plt",
            GOT_PLT + 0x20,
            RELA_PLT + 24,
            2,
            12,
        ),
    ] {
        let candidate = at(address).unwrap_or_else(|| panic!("no stub at {address:#x}"));
        assert_eq!(candidate.name.as_deref(), Some(name));
        assert_eq!(
            stub_evidence(candidate),
            Some(&ElfPltStubEvidence {
                stub_file_offset: address as u64,
                got_slot: slot,
                got_slot_file_offset: slot - 0x1000,
                relocation_file_offset: relocation as u64,
                symbol_file_offset: (DYNSYM + symbol * 24) as u64,
                name_file_offset: (DYNSTR + string) as u64,
            })
        );
    }
    // The called stub keeps its call evidence beside the relocation.
    assert!(
        at(PLT_SEC)
            .unwrap()
            .evidence
            .iter()
            .any(|evidence| matches!(evidence, CandidateEvidence::DirectCall { .. }))
    );
    // The lazy header and trampolines jump to the resolver, not through a
    // relocated slot: no import stub evidence or name.
    for address in [PLT, PLT + 16, PLT + 32] {
        assert!(at(address).is_none_or(|candidate| {
            stub_evidence(candidate).is_none() && candidate.name.is_none()
        }));
    }
}

#[test]
fn plans_before_v125_keep_their_plt_discovery() {
    let found = discover_fixture(&ibt_fixture(), false);
    assert!(
        found
            .iter()
            .all(|candidate| stub_evidence(candidate).is_none())
    );
    assert!(found.iter().all(|candidate| candidate.name.is_none()));
}

#[test]
fn a_stub_whose_slot_has_no_relocation_is_not_named() {
    let mut bytes = ibt_fixture();
    // The second JUMP_SLOT row now relocates an unrelated address.
    put64(&mut bytes, RELA_PLT + 24, GOT_PLT + 0x40);
    let found = discover_fixture(&bytes, true);
    let gmtime = found
        .iter()
        .find(|candidate| candidate.address == (PLT_SEC + 16) as u64);
    assert!(gmtime.is_none_or(|candidate| stub_evidence(candidate).is_none()));
    assert!(
        found
            .iter()
            .any(|candidate| candidate.name.as_deref() == Some("strcasecmp@plt"))
    );
}

#[test]
fn stub_jump_slots_of_each_plt_form() {
    // Classic lazy .plt entry: jmp [rip+0x200]; push 1; jmp header.
    let classic = [
        0xff, 0x25, 0x00, 0x02, 0, 0, 0x68, 1, 0, 0, 0, 0xe9, 0xd0, 0xff, 0xff, 0xff,
    ];
    assert_eq!(stub_jump_slot(0x1010, &classic), Some(0x1216));
    // Non-IBT .plt.got entry of 8 bytes: jmp [rip-0x10]; xchg ax, ax.
    assert_eq!(
        stub_jump_slot(0x2000, &[0xff, 0x25, 0xf0, 0xff, 0xff, 0xff, 0x66, 0x90]),
        Some(0x1ff6)
    );
    // endbr64 + bnd jmp, and endbr64 + plain jmp.
    let ibt = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x10, 0, 0, 0, 0x90,
    ];
    assert_eq!(stub_jump_slot(0x3000, &ibt), Some(0x301b));
    let plain = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0x10, 0, 0, 0, 0x66, 0x90,
    ];
    assert_eq!(stub_jump_slot(0x3000, &plain), Some(0x301a));
    // A lazy IBT trampoline and the header jump elsewhere.
    let lazy = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x68, 0, 0, 0, 0, 0xf2, 0xe9, 0, 0, 0, 0, 0x90,
    ];
    assert_eq!(stub_jump_slot(0x4000, &lazy), None);
    assert_eq!(stub_jump_slot(0x4000, &[0xff, 0x35, 0, 0, 0, 0]), None);
    // A truncated jump.
    assert_eq!(stub_jump_slot(0x4000, &[0xff, 0x25, 0, 0]), None);
}
