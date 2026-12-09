use std::collections::BTreeMap;

use super::entry_names::{Imports, name_entries};
use super::*;
use crate::pe_resources::Bytes;

const BASE: u64 = 0x1_4000_0000;
const PE_AT: usize = 0xc0;
const OPTIONAL_AT: usize = PE_AT + 24;
const TEXT_RVA: u32 = 0x1000;
const TEXT_RAW: u32 = 0x400;
const DATA_RVA: u32 = 0x2000;
const DATA_RAW: u32 = 0x600;
const DATA_SIZE: u32 = 0x400;
const IMAGE_END: usize = (DATA_RAW + DATA_SIZE) as usize;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn directory(bytes: &mut [u8], index: usize, rva: u32, size: u32) {
    let at = OPTIONAL_AT + 112 + index * 8;
    put32(bytes, at, rva);
    put32(bytes, at + 4, size);
}

/// A PE32+ x86-64 image: `.text` (0x200 bytes at RVA 0x1000) and `.rdata`
/// (0x400 bytes at RVA 0x2000), no directories.
fn image(subsystem: u16, characteristics: u16, entry_rva: u32) -> Vec<u8> {
    let mut bytes = vec![0_u8; IMAGE_END];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, PE_AT as u32);
    bytes[PE_AT..PE_AT + 4].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, PE_AT + 4, 0x8664);
    put16(&mut bytes, PE_AT + 6, 2);
    put32(&mut bytes, PE_AT + 8, 0x5f00_0000);
    put16(&mut bytes, PE_AT + 20, 240);
    put16(&mut bytes, PE_AT + 22, characteristics);
    let o = OPTIONAL_AT;
    put16(&mut bytes, o, 0x20b);
    bytes[o + 2] = 14;
    bytes[o + 3] = 38;
    put32(&mut bytes, o + 16, entry_rva);
    put64(&mut bytes, o + 24, BASE);
    put32(&mut bytes, o + 32, 0x1000);
    put32(&mut bytes, o + 36, 0x200);
    put16(&mut bytes, o + 40, 10);
    put16(&mut bytes, o + 48, 6);
    put16(&mut bytes, o + 50, 1);
    put32(&mut bytes, o + 56, 0x3000);
    put32(&mut bytes, o + 60, 0x400);
    put16(&mut bytes, o + 68, subsystem);
    put16(&mut bytes, o + 70, 0x4160);
    put32(&mut bytes, o + 108, 16);
    let table = o + 240;
    for (index, (name, rva, size, raw, flags)) in [
        (
            b".text\0\0\0",
            TEXT_RVA,
            0x200_u32,
            TEXT_RAW,
            0x6000_0020_u32,
        ),
        (b".rdata\0\0", DATA_RVA, DATA_SIZE, DATA_RAW, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = table + index * 40;
        bytes[at..at + 8].copy_from_slice(name);
        put32(&mut bytes, at + 8, size);
        put32(&mut bytes, at + 12, rva);
        put32(&mut bytes, at + 16, size);
        put32(&mut bytes, at + 20, raw);
        put32(&mut bytes, at + 36, flags);
    }
    bytes
}

fn text(bytes: &mut [u8], rva: u32, code: &[u8]) {
    let at = (TEXT_RAW + rva - TEXT_RVA) as usize;
    bytes[at..at + code.len()].copy_from_slice(code);
}

fn data_offset(rva: u32) -> usize {
    (DATA_RAW + rva - DATA_RVA) as usize
}

/// A rel32 from the end of an instruction at `from` (its length `len`) to `to`.
fn rel(from: u32, len: u32, to: u32) -> [u8; 4] {
    (to as i64 - (from + len) as i64).to_le_bytes()[..4]
        .try_into()
        .unwrap()
}

fn parsed(bytes: &[u8]) -> PeHeaderReport {
    parse(&mut Bytes(bytes)).unwrap()
}

/// The independent PE checksum, word by word.
fn reference_checksum(bytes: &[u8], field: usize) -> u32 {
    let mut sum: u64 = 0;
    for (index, pair) in bytes.chunks(2).enumerate() {
        let at = index * 2;
        let word = if (field..field + 4).contains(&at) {
            0
        } else {
            u64::from(pair[0]) | (u64::from(*pair.get(1).unwrap_or(&0)) << 8)
        };
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u32 & 0xffff) + bytes.len() as u32
}

#[test]
fn reads_identity_versions_and_protections() {
    let bytes = image(3, 0x22, 0);
    let report = parsed(&bytes);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    let coff = report.coff.as_ref().unwrap();
    assert_eq!(coff.machine, "0x8664");
    assert_eq!(coff.machine_name, "x86_64");
    assert_eq!(coff.timestamp, 0x5f00_0000);
    assert_eq!(
        coff.characteristics.names,
        ["executable_image", "large_address_aware"]
    );
    let optional = report.optional.as_ref().unwrap();
    assert_eq!(optional.subsystem_name, "windows_cui");
    assert_eq!(
        optional.dll_characteristics.names,
        ["high_entropy_va", "dynamic_base", "nx_compat", "guard_cf"]
    );
    let security = report.security.as_ref().unwrap();
    assert!(security.aslr && security.high_entropy_va && security.nx && security.cfg);
    assert!(!security.no_seh && !security.appcontainer && !security.force_integrity);
    let versions = report.versions.as_ref().unwrap();
    assert_eq!(versions.linker, "14.38");
    assert_eq!(versions.operating_system, "10.0");
    assert_eq!(versions.subsystem, "6.1");
    assert!(report.overlay.is_none());
    assert_eq!(report.sections.len(), 2);
}

#[test]
fn checksum_matches_an_independent_computation() {
    let mut bytes = image(2, 0x22, 0);
    bytes.push(0x5a); // an odd length
    let expected = reference_checksum(&bytes, OPTIONAL_AT + 64);
    let report = parsed(&bytes);
    let checksum = report.checksum.as_ref().unwrap();
    assert_eq!(
        checksum.computed.as_deref(),
        Some(&*format!("0x{expected:08x}"))
    );
    assert_eq!(checksum.matches, Some(false));
    put32(&mut bytes, OPTIONAL_AT + 64, expected);
    let report = parsed(&bytes);
    assert_eq!(report.checksum.unwrap().matches, Some(true));
}

#[test]
fn tls_callbacks_debug_certificates_and_overlay() {
    let mut bytes = image(2, 0x22, 0);
    // TLS directory at .rdata+0x00, callback array at +0x40.
    let tls = data_offset(DATA_RVA);
    put64(&mut bytes, tls + 24, BASE + u64::from(DATA_RVA) + 0x40);
    put64(&mut bytes, data_offset(DATA_RVA + 0x40), BASE + 0x1010);
    put64(&mut bytes, data_offset(DATA_RVA + 0x48), BASE + 0x1020);
    directory(&mut bytes, 9, DATA_RVA, 40);
    // Debug directory at +0x80 with one CodeView entry whose data is at +0x100.
    let debug = data_offset(DATA_RVA + 0x80);
    let cv = data_offset(DATA_RVA + 0x100);
    let path = b"C:\\build\\app.pdb\0";
    put32(&mut bytes, debug + 12, 2);
    put32(&mut bytes, debug + 16, 24 + path.len() as u32);
    put32(&mut bytes, debug + 20, DATA_RVA + 0x100);
    put32(&mut bytes, debug + 24, cv as u32);
    bytes[cv..cv + 4].copy_from_slice(b"RSDS");
    bytes[cv + 4..cv + 20].copy_from_slice(&[
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8,
    ]);
    put32(&mut bytes, cv + 20, 3);
    bytes[cv + 24..cv + 24 + path.len()].copy_from_slice(path);
    directory(&mut bytes, 6, DATA_RVA + 0x80, 28);
    // An overlay: 0x10 bytes of data, then a 0x20-byte certificate table.
    bytes.extend_from_slice(&[0xab; 0x10]);
    let certificate = bytes.len();
    let mut entry = vec![0_u8; 0x20];
    put32(&mut entry, 0, 0x20);
    put16(&mut entry, 4, 0x0200);
    put16(&mut entry, 6, 2);
    bytes.extend_from_slice(&entry);
    directory(&mut bytes, 4, certificate as u32, 0x20);
    let report = parsed(&bytes);
    assert_eq!(report.status, "complete", "{:?}", report.diagnostics);
    let tls = report.tls.as_ref().unwrap();
    assert_eq!(tls.callbacks.len(), 2);
    assert_eq!(tls.callbacks[0].address, "0x140001010");
    assert!(tls.callbacks[0].in_executable_section);
    let codeview = report.debug.as_ref().unwrap().codeview.as_ref().unwrap();
    assert_eq!(codeview.pdb_path, "C:\\build\\app.pdb");
    assert_eq!(
        codeview.guid.as_deref(),
        Some("12345678-9ABC-DEF0-0102-030405060708")
    );
    assert_eq!(codeview.age, 3);
    let certificates = report.certificates.as_ref().unwrap();
    assert_eq!(certificates.status, "complete");
    assert!(certificates.within_file && certificates.at_end_of_file);
    assert_eq!(certificates.entries[0].type_name, "pkcs_signed_data");
    assert_eq!(certificates.entries[0].revision, "0x0200");
    let overlay = report.overlay.as_ref().unwrap();
    assert_eq!(overlay.file_offset, IMAGE_END as u64);
    assert_eq!(overlay.size, 0x30);
    assert!(overlay.contains_certificate_table);
    assert_eq!(overlay.size_excluding_certificate_table, 0x10);
    use sha2::{Digest, Sha256};
    assert_eq!(
        overlay.sha256.as_deref(),
        Some(&*format!("{:x}", Sha256::digest(&bytes[IMAGE_END..])))
    );
    // TLS callbacks are named, and the summary stays small.
    let naming = name_entries(&report, &Imports::default(), &[], &mut |_, _| None);
    let names: Vec<_> = naming.names.iter().map(|name| name.name.as_str()).collect();
    assert!(names.contains(&"tls_callback_0") && names.contains(&"tls_callback_1"));
    let summary = report.summary();
    assert_eq!(summary["tls_callbacks"], 2);
    assert_eq!(
        summary["debug"]["codeview"]["pdb_path"],
        "C:\\build\\app.pdb"
    );
    assert!(serde_json::to_string(&summary).unwrap().len() < 4096);
}

#[test]
fn rich_header_entries_and_checksum() {
    let mut bytes = image(2, 0x22, 0);
    // DanS at 0x80, three pads, two entries, then Rich and the key.
    let entries = [(0x0104_6f6b_u32, 7_u32), (0x0103_7809, 12)];
    let start = 0x80;
    let mut checksum = start as u32;
    for (index, &byte) in bytes[..start].iter().enumerate() {
        if !(0x3c..0x40).contains(&index) {
            checksum = checksum.wrapping_add(u32::from(byte).rotate_left(index as u32));
        }
    }
    for &(comp, count) in &entries {
        checksum = checksum.wrapping_add(comp.rotate_left(count % 32));
    }
    let key = checksum;
    put32(&mut bytes, start, 0x536e_6144 ^ key);
    for pad in 1..4 {
        put32(&mut bytes, start + pad * 4, key);
    }
    for (index, &(comp, count)) in entries.iter().enumerate() {
        put32(&mut bytes, start + 16 + index * 8, comp ^ key);
        put32(&mut bytes, start + 20 + index * 8, count ^ key);
    }
    bytes[start + 32..start + 36].copy_from_slice(b"Rich");
    put32(&mut bytes, start + 36, key);
    let rich = parsed(&bytes).rich.unwrap();
    assert!(rich.checksum_valid);
    assert_eq!(rich.entries.len(), 2);
    assert_eq!(rich.entries[0].product_id, 0x0104);
    assert_eq!(rich.entries[0].build, 0x6f6b);
    assert_eq!(rich.entries[1].count, 12);
}

#[test]
fn role_follows_subsystem_characteristics_and_directories() {
    let imports = |libraries: &[&str]| Imports {
        libraries: libraries.iter().map(|name| (*name).to_owned()).collect(),
        ..Imports::default()
    };
    let role_of =
        |bytes: &[u8], libraries: &[&str]| role(&parsed(bytes), &imports(libraries)).unwrap().value;
    assert_eq!(role_of(&image(2, 0x22, 0x1000), &[]), "application");
    assert_eq!(role_of(&image(2, 0x2022, 0x1000), &[]), "dll");
    assert_eq!(
        role_of(&image(1, 0x22, 0x1000), &["ntoskrnl.exe"]),
        "kernel_driver"
    );
    assert_eq!(
        role_of(&image(1, 0x22, 0x1000), &["ntdll.dll"]),
        "native_application"
    );
    // EFI images often carry IMAGE_FILE_DLL; the subsystem decides.
    assert_eq!(role_of(&image(10, 0x2022, 0x1000), &[]), "efi_application");
    assert_eq!(role_of(&image(11, 0x2022, 0x1000), &[]), "efi_driver");
    assert_eq!(role_of(&image(12, 0x2022, 0x1000), &[]), "efi_driver");
    assert_eq!(role_of(&image(16, 0x22, 0x1000), &[]), "boot_application");
    let mut managed = image(3, 0x22, 0x1000);
    directory(&mut managed, 14, DATA_RVA, 72);
    assert_eq!(role_of(&managed, &[]), "dotnet_assembly");
    // No code and a resource directory: resource-only (.mui).
    let mut mui = image(2, 0x2102, 0);
    put32(&mut mui, OPTIONAL_AT + 240 + 36, 0x4000_0040);
    directory(&mut mui, 2, DATA_RVA, 0x10);
    assert_eq!(role_of(&mui, &[]), "resource_only");
    // A CHPE metadata pointer in the load configuration: ARM64X/ARM64EC.
    let mut hybrid = image(2, 0x2022, 0x1000);
    let config = data_offset(DATA_RVA);
    put32(&mut hybrid, config, 0x140);
    put64(&mut hybrid, config + 200, BASE + 0x2200);
    directory(&mut hybrid, 10, DATA_RVA, 0x140);
    let report = parsed(&hybrid);
    assert_eq!(
        report
            .load_config
            .as_ref()
            .unwrap()
            .chpe_metadata_pointer
            .as_deref(),
        Some("0x140002200")
    );
    assert_eq!(role(&report, &imports(&[])).unwrap().value, "arm64x_hybrid");
}

/// `__security_init_cookie` reduced to its recognisable comparison.
const COOKIE_RVA: u32 = 0x1100;
const COOKIE: [u8; 11] = [
    0x48, 0xb8, 0x32, 0xa2, 0xdf, 0x2d, 0x99, 0x2b, 0x00, 0x00, 0xc3,
];

fn code_reader(bytes: &[u8]) -> impl FnMut(u64, usize) -> Option<Vec<u8>> + '_ {
    move |va, len| {
        let rva = (va - BASE) as u32;
        if !(TEXT_RVA..TEXT_RVA + 0x200).contains(&rva) {
            return None;
        }
        let start = (TEXT_RAW + rva - TEXT_RVA) as usize;
        let end = (start + len).min((TEXT_RAW + 0x200) as usize);
        Some(bytes[start..end].to_vec())
    }
}

fn names_of(bytes: &[u8], libraries: &[&str], slots: BTreeMap<u64, String>) -> Vec<EntryName> {
    let mut report = parsed(bytes);
    let imports = Imports {
        names: slots.values().cloned().collect(),
        slots,
        libraries: libraries.iter().map(|name| (*name).to_owned()).collect(),
        note: None,
    };
    report.role = role(&report, &imports);
    name_entries(&report, &imports, &[], &mut code_reader(bytes)).names
}

fn find<'a>(names: &'a [EntryName], name: &str) -> &'a EntryName {
    names
        .iter()
        .find(|entry| entry.name == name)
        .unwrap_or_else(|| panic!("{name} not in {names:?}"))
}

#[test]
fn gs_driver_entry_names_driver_entry() {
    let mut bytes = image(1, 0x22, TEXT_RVA);
    let mut code = vec![
        0x48, 0x89, 0x5c, 0x24, 0x08, // mov [rsp+8], rbx
        0x57, // push rdi
        0x48, 0x83, 0xec, 0x20, // sub rsp, 20h
        0x48, 0x8b, 0xda, // mov rbx, rdx
        0x48, 0x8b, 0xf9, // mov rdi, rcx
    ];
    let call = TEXT_RVA + code.len() as u32;
    code.push(0xe8);
    code.extend_from_slice(&rel(call, 5, COOKIE_RVA));
    code.extend_from_slice(&[0x48, 0x8b, 0xd3, 0x48, 0x8b, 0xcf]);
    let call = TEXT_RVA + code.len() as u32;
    code.push(0xe8);
    code.extend_from_slice(&rel(call, 5, 0x1180));
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x20, 0x5f, 0xc3]);
    text(&mut bytes, TEXT_RVA, &code);
    text(&mut bytes, COOKIE_RVA, &COOKIE);
    text(&mut bytes, 0x1180, &[0x33, 0xc0, 0xc3]);
    let names = names_of(&bytes, &["ntoskrnl.exe"], BTreeMap::new());
    let gs = find(&names, "GsDriverEntry");
    assert_eq!(
        (gs.address.as_str(), gs.basis),
        ("0x140001000", "crt_pattern")
    );
    let driver = find(&names, "DriverEntry");
    assert_eq!(
        (driver.address.as_str(), driver.basis, driver.role),
        ("0x140001180", "crt_pattern", "user_entry")
    );
    // Without the cookie call the name rests on the subsystem alone.
    text(&mut bytes, COOKIE_RVA, &[0xc3; 11]);
    let names = names_of(&bytes, &["ntoskrnl.exe"], BTreeMap::new());
    let driver = find(&names, "DriverEntry");
    assert_eq!(
        (driver.address.as_str(), driver.basis),
        ("0x140001000", "subsystem_derived")
    );
    assert!(driver.answers("GsDriverEntry", false));
}

#[test]
fn dll_main_crt_startup_names_dll_main() {
    let mut bytes = image(2, 0x2022, TEXT_RVA);
    let dispatch = 0x1040;
    let mut stub = vec![0x83, 0xfa, 0x01, 0x75, 0x05, 0xe8];
    stub.extend_from_slice(&rel(TEXT_RVA + 5, 5, COOKIE_RVA));
    stub.push(0xe9);
    stub.extend_from_slice(&rel(TEXT_RVA + 10, 5, dispatch));
    text(&mut bytes, TEXT_RVA, &stub);
    let (crt_dispatch, dll_main) = (0x1180_u32, 0x11a0_u32);
    let mut body = Vec::new();
    for (zero, target) in [
        (false, crt_dispatch),
        (false, dll_main),
        (true, dll_main),
        (true, crt_dispatch),
    ] {
        body.extend_from_slice(if zero { &[0x33, 0xd2] } else { &[0x8b, 0xd7] });
        let at = dispatch + body.len() as u32;
        body.push(0xe8);
        body.extend_from_slice(&rel(at, 5, target));
    }
    body.extend_from_slice(&[0xc3, 0xcc, 0xcc]);
    text(&mut bytes, dispatch, &body);
    text(&mut bytes, COOKIE_RVA, &COOKIE);
    let names = names_of(&bytes, &[], BTreeMap::new());
    assert_eq!(find(&names, "_DllMainCRTStartup").basis, "crt_pattern");
    assert_eq!(find(&names, "dllmain_dispatch").address, "0x140001040");
    let main = find(&names, "DllMain");
    assert_eq!(
        (main.address.as_str(), main.basis),
        ("0x1400011a0", "crt_pattern")
    );
    // Calls in another order are not the dispatcher's shape: no DllMain.
    body.clear();
    for target in [dll_main, crt_dispatch] {
        body.extend_from_slice(&[0x33, 0xd2]);
        let at = dispatch + body.len() as u32;
        body.push(0xe8);
        body.extend_from_slice(&rel(at, 5, target));
    }
    body.extend_from_slice(&[0xc3, 0xcc, 0xcc]);
    text(&mut bytes, dispatch, &body);
    let names = names_of(&bytes, &[], BTreeMap::new());
    assert!(names.iter().all(|entry| entry.name != "DllMain"));
}

#[test]
fn wwinmain_crt_startup_names_wwinmain() {
    let mut bytes = image(2, 0x22, TEXT_RVA);
    let common = 0x1040;
    let mut stub = vec![0x48, 0x83, 0xec, 0x28, 0xe8];
    stub.extend_from_slice(&rel(TEXT_RVA + 4, 5, COOKIE_RVA));
    stub.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xe9]);
    stub.extend_from_slice(&rel(TEXT_RVA + 13, 5, common));
    text(&mut bytes, TEXT_RVA, &stub);
    // The import thunk: jmp [rip+slot], slot in .rdata.
    let (thunk, slot, user) = (0x11c0_u32, DATA_RVA + 0x300, 0x1180_u32);
    let mut jump = vec![0xff, 0x25];
    jump.extend_from_slice(&rel(thunk, 6, slot));
    text(&mut bytes, thunk, &jump);
    let mut body = vec![0xe8];
    body.extend_from_slice(&rel(common, 5, thunk));
    let lea = common + 5;
    body.extend_from_slice(&[0x48, 0x8d, 0x0d]);
    body.extend_from_slice(&(-((lea + 7) as i64) as i32).to_le_bytes());
    let call = common + body.len() as u32;
    body.push(0xe8);
    body.extend_from_slice(&rel(call, 5, user));
    body.extend_from_slice(&[0xc3, 0xcc, 0xcc]);
    text(&mut bytes, common, &body);
    text(&mut bytes, COOKIE_RVA, &COOKIE);
    let slots = BTreeMap::from([(
        BASE + u64::from(slot),
        "_get_wide_winmain_command_line".to_owned(),
    )]);
    let names = names_of(
        &bytes,
        &["api-ms-win-crt-runtime-l1-1-0.dll"],
        slots.clone(),
    );
    assert_eq!(find(&names, "wWinMainCRTStartup").basis, "crt_pattern");
    let main = find(&names, "wWinMain");
    assert_eq!(
        (main.address.as_str(), main.role),
        ("0x140001180", "user_entry")
    );
    // Without the image base passed as hInstance it is not WinMain.
    text(&mut bytes, lea, &[0x90; 7]);
    let names = names_of(&bytes, &[], slots);
    assert!(names.iter().all(|entry| entry.name != "wWinMain"));
    assert_eq!(find(&names, "WinMainCRTStartup").basis, "crt_pattern");
}

#[test]
fn other_entries_are_subsystem_derived() {
    let names = names_of(&image(10, 0x2022, TEXT_RVA), &[], BTreeMap::new());
    let efi = find(&names, "_ModuleEntryPoint");
    assert_eq!(efi.basis, "subsystem_derived");
    assert!(efi.answers("efi_main", false));
    let names = names_of(&image(3, 0x22, TEXT_RVA), &[], BTreeMap::new());
    assert_eq!(find(&names, "mainCRTStartup").basis, "subsystem_derived");
    let names = names_of(&image(2, 0x2022, TEXT_RVA), &[], BTreeMap::new());
    let dll = find(&names, "_DllMainCRTStartup");
    assert!(dll.answers("DllMain", false) && dll.answers("dllmain", true));
    assert!(!dll.answers("dllmain", false));
    // No entry point: nothing is named.
    assert!(names_of(&image(2, 0x2022, 0), &[], BTreeMap::new()).is_empty());
}

#[test]
fn hostile_headers_give_explicit_states() {
    // Not MZ, no PE signature, e_lfanew past the header bytes read.
    assert_eq!(parsed(b"ZM").status, "failed");
    let mut bytes = image(2, 0x22, 0);
    put32(&mut bytes, 0x3c, 0xffff_fff0);
    assert_eq!(parsed(&bytes).status, "failed");
    // Optional header smaller than its data directories.
    let mut bytes = image(2, 0x22, 0);
    put16(&mut bytes, PE_AT + 20, 0x10);
    assert_eq!(parsed(&bytes).status, "failed");
    // A bad optional magic.
    let mut bytes = image(2, 0x22, 0);
    put16(&mut bytes, OPTIONAL_AT, 0x1234);
    assert_eq!(parsed(&bytes).status, "failed");
    // Too many sections.
    let mut bytes = image(2, 0x22, 0);
    put16(&mut bytes, PE_AT + 6, 0xffff);
    let report = parsed(&bytes);
    assert_eq!(report.status, "partial");
    assert!(report.sections.is_empty());
    // NumberOfRvaAndSizes past the optional header.
    let mut bytes = image(2, 0x22, 0);
    put32(&mut bytes, OPTIONAL_AT + 108, 0xffff_ffff);
    assert_eq!(parsed(&bytes).status, "partial");
    // A TLS callback array that never terminates.
    let mut bytes = image(2, 0x22, 0);
    let tls = data_offset(DATA_RVA);
    put64(&mut bytes, tls + 24, BASE + u64::from(DATA_RVA) + 0x40);
    for index in 0..0x70 {
        put64(
            &mut bytes,
            data_offset(DATA_RVA + 0x40) + index * 8,
            BASE + 0x1000,
        );
    }
    directory(&mut bytes, 9, DATA_RVA, 40);
    let report = parsed(&bytes);
    let tls = report.tls.as_ref().unwrap();
    assert_eq!(tls.status, "partial");
    assert!(tls.callbacks_truncated && tls.callbacks.len() == MAX_TLS_CALLBACKS);
    // A TLS callback pointer outside the image.
    let mut bytes = image(2, 0x22, 0);
    put64(&mut bytes, tls_offset() + 24, 0x10);
    directory(&mut bytes, 9, DATA_RVA, 40);
    assert_eq!(parsed(&bytes).tls.unwrap().status, "partial");
    // A debug directory declaring millions of entries.
    let mut bytes = image(2, 0x22, 0);
    directory(&mut bytes, 6, DATA_RVA, 0xffff_fff0);
    let debug = parsed(&bytes).debug.unwrap();
    assert!(debug.entries_truncated && debug.entries.len() <= MAX_DEBUG_ENTRIES);
    // A CodeView record with no terminator and a path running off its data.
    let mut bytes = image(2, 0x22, 0);
    let entry = data_offset(DATA_RVA);
    put32(&mut bytes, entry + 12, 2);
    put32(&mut bytes, entry + 16, 0x7fff_0000);
    put32(&mut bytes, entry + 24, data_offset(DATA_RVA + 0x100) as u32);
    directory(&mut bytes, 6, DATA_RVA, 28);
    let report = parsed(&bytes);
    assert_eq!(report.status, "partial");
    // A certificate table past the end of the file; entries with bad lengths.
    let mut bytes = image(2, 0x22, 0);
    directory(&mut bytes, 4, 0x300, 0x10_0000);
    let certificates = parsed(&bytes).certificates.unwrap();
    assert_eq!(certificates.status, "failed");
    assert!(!certificates.within_file);
    let mut bytes = image(2, 0x22, 0);
    bytes.extend_from_slice(&[0; 0x20]);
    put32(&mut bytes, IMAGE_END, 0xffff);
    directory(&mut bytes, 4, IMAGE_END as u32, 0x20);
    let certificates = parsed(&bytes).certificates.unwrap();
    assert_eq!(certificates.status, "partial");
    assert!(certificates.entries.is_empty());
    // A load configuration whose Size exceeds the bytes there.
    let mut bytes = image(2, 0x22, 0);
    put32(&mut bytes, data_offset(DATA_RVA + 0x3f0), 0xffff_ffff);
    directory(&mut bytes, 10, DATA_RVA + 0x3f0, 0x10);
    let config = parsed(&bytes).load_config.unwrap();
    assert_eq!(config.status, "partial");
    assert!(config.security_cookie.is_none());
    // A section whose raw data runs past the end of the file.
    let mut bytes = image(2, 0x22, 0);
    put32(&mut bytes, OPTIONAL_AT + 240 + 40 + 16, 0x7fff_0000);
    assert_eq!(parsed(&bytes).status, "partial");
    // A rich marker without a DanS start is ignored.
    let mut bytes = image(2, 0x22, 0);
    bytes[0x90..0x94].copy_from_slice(b"Rich");
    assert!(parsed(&bytes).rich.is_none());
}

fn tls_offset() -> usize {
    data_offset(DATA_RVA)
}

#[test]
fn truncated_and_corrupted_images_never_panic() {
    let mut full = image(2, 0x2022, TEXT_RVA);
    directory(&mut full, 9, DATA_RVA, 40);
    directory(&mut full, 6, DATA_RVA + 0x80, 28 * 3);
    directory(&mut full, 10, DATA_RVA + 0x100, 0x140);
    directory(&mut full, 14, DATA_RVA + 0x200, 72);
    directory(&mut full, 4, IMAGE_END as u32, 0x40);
    put32(&mut full, data_offset(DATA_RVA + 0x100), 0x140);
    for length in (0..full.len()).step_by(7) {
        let report = parsed(&full[..length]);
        let _ = report.summary();
    }
    let mut state = 0x2545_f491_u32;
    for _ in 0..400 {
        let mut bytes = full.clone();
        for _ in 0..8 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let at = 0x40 + state as usize % (bytes.len() - 0x40);
            bytes[at] = (state >> 8) as u8;
        }
        let mut report = parsed(&bytes);
        report.role = role(&report, &Imports::default());
        let _ = name_entries(&report, &Imports::default(), &[], &mut code_reader(&bytes));
        let _ = serde_json::to_string(&report).unwrap();
    }
}

fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let directory =
        std::env::temp_dir().join(format!("zword-pe-header-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn ne_stub(signature: &[u8; 2]) -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x200];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x82].copy_from_slice(signature);
    bytes
}

#[test]
fn ne_le_and_lx_are_recognised_and_unsupported() {
    use crate::pe_header::legacy::{self, LegacyFormat};
    let mut ne = ne_stub(b"NE");
    ne[0x82] = 5;
    ne[0x83] = 10;
    put16(&mut ne, 0x80 + 0x0c, 0x8302);
    put16(&mut ne, 0x80 + 0x1c, 3);
    put16(&mut ne, 0x80 + 0x26, 0x60);
    ne[0x80 + 0x36] = 2;
    ne[0x80 + 0x3e] = 10;
    ne[0x80 + 0x3f] = 3;
    ne[0xe0] = 6;
    ne[0xe1..0xe7].copy_from_slice(b"SOUNDS");
    let path = temp_file("ne16.drv", &ne);
    let mut file = File::open(&path).unwrap();
    let (format, lfanew) = legacy::probe(&mut file).unwrap().unwrap();
    assert_eq!((format, lfanew), (LegacyFormat::Ne, 0x80));
    let header = legacy::read(&mut file, format, lfanew).unwrap();
    assert_eq!(header.status, "unsupported");
    assert_eq!(
        header.reason,
        "unsupported executable format: 16-bit NE (Windows 3.x / OS/2)"
    );
    assert_eq!(header.module_name.as_deref(), Some("SOUNDS"));
    assert_eq!(header.target_os, Some("windows"));
    assert_eq!(header.library, Some(true));
    assert_eq!(header.linker_version.as_deref(), Some("5.10"));
    assert_eq!(header.expected_windows_version.as_deref(), Some("3.10"));
    assert_eq!(header.segment_count, Some(3));
    // The artifact inspection reports the kind and the unsupported state.
    let info = crate::artifact::inspect(&path, 16).unwrap();
    assert_eq!(info.kind, crate::artifact::ArtifactKind::Ne);
    let value = serde_json::to_value(&info).unwrap();
    assert_eq!(value["kind"], "ne");
    assert_eq!(value["image_status"]["status"], "unsupported");
    assert!(
        value["image_status"]["reason"]
            .as_str()
            .unwrap()
            .contains("16-bit NE")
    );
    assert_eq!(value["legacy_executable"]["module_name"], "SOUNDS");
    assert!(info.pe_header.is_none());
    assert!(
        crate::sweep::unsupported_input(&path)
            .unwrap()
            .contains("16-bit NE")
    );
    // LE: a virtual device driver.
    let mut le = ne_stub(b"LE");
    put16(&mut le, 0x80 + 0x08, 2);
    put16(&mut le, 0x80 + 0x0a, 4);
    put32(&mut le, 0x80 + 0x10, 0x28000);
    put32(&mut le, 0x80 + 0x44, 4);
    put32(&mut le, 0x80 + 0x58, 0x100);
    le[0x180] = 4;
    le[0x181..0x185].copy_from_slice(b"VCOM");
    let path = temp_file("vcom.386", &le);
    let info = serde_json::to_value(crate::artifact::inspect(&path, 16).unwrap()).unwrap();
    assert_eq!(info["kind"], "le");
    assert_eq!(
        info["legacy_executable"]["module_type"],
        "virtual_device_driver"
    );
    assert_eq!(info["legacy_executable"]["cpu"], "i386");
    assert_eq!(info["legacy_executable"]["target_os"], "windows_386");
    assert_eq!(info["legacy_executable"]["module_name"], "VCOM");
    let path = temp_file("os2.exe", &ne_stub(b"LX"));
    let info = serde_json::to_value(crate::artifact::inspect(&path, 16).unwrap()).unwrap();
    assert_eq!(info["kind"], "lx");
    // Hostile: a resident-name offset past the file, a truncated header, an
    // e_lfanew past the end (an MZ-only file stays kind pe).
    let mut hostile = ne_stub(b"NE");
    put16(&mut hostile, 0x80 + 0x26, 0xfff0);
    hostile.truncate(0x90);
    let path = temp_file("short.exe", &hostile);
    let mut file = File::open(&path).unwrap();
    let header = legacy::read(&mut file, LegacyFormat::Ne, 0x80).unwrap();
    assert_eq!(header.fields, "partial");
    assert!(header.module_name.is_none());
    // A resident-name offset of zero points into the header itself.
    let path = temp_file("zero.drv", &ne_stub(b"NE"));
    let header = legacy::read(&mut File::open(&path).unwrap(), LegacyFormat::Ne, 0x80).unwrap();
    assert!(header.module_name.is_none());
    let mut dos = ne_stub(b"NE");
    put32(&mut dos, 0x3c, 0xffff_0000);
    let path = temp_file("dos.exe", &dos);
    assert!(
        legacy::probe(&mut File::open(&path).unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::artifact::kind(&path).unwrap(),
        crate::artifact::ArtifactKind::Pe
    );
}

#[test]
fn read_from_a_file_fills_role_resources_and_entry_names() {
    let mut bytes = image(1, 0x22, TEXT_RVA);
    text(&mut bytes, TEXT_RVA, &[0x33, 0xc0, 0xc3]);
    let path = temp_file("driver.sys", &bytes);
    let report = read(&path).unwrap();
    assert_eq!(report.role.as_ref().unwrap().value, "kernel_driver");
    assert_eq!(
        report.resources.as_ref().unwrap().state,
        crate::pe_resources::State::NotPresent
    );
    let names = entry_names::read_for_lookup(&path).unwrap();
    assert_eq!(names[0].name, "DriverEntry");
    assert_eq!(names[0].basis, "subsystem_derived");
    let light = read_light(&path).unwrap();
    assert!(light.checksum.is_none() && light.resources.is_none());
    let info = crate::artifact::inspect(&path, 16).unwrap();
    let shaped = shape(info.pe_header.as_ref().unwrap(), false);
    assert_eq!(shaped["role"]["value"], "kernel_driver");
    assert_eq!(shaped["subsystem"], "native");
    assert_eq!(shaped["entry_points"][0]["name"], "DriverEntry");
    let detail = shape(info.pe_header.as_ref().unwrap(), true);
    assert!(detail["sections"].is_array() && detail["coff"].is_object());
}
