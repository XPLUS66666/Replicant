//! Regression tests for defects found by the robustness sweep over real
//! binaries (benchmarks/robustness, results in
//! benchmarks/results/robustness-1). Real system files are not committed:
//! each defect is reproduced by a small synthetic input built here from the
//! format specification, and the expected values come from that
//! specification, not from zword's output.

use std::path::{Path, PathBuf};

use zword::image::Image;

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zword-robustness-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn le32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn le64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// Mach-O constants from <mach-o/loader.h> and <mach/machine.h>.
const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MH_EXECUTE: u32 = 2;
const MH_FILESET: u32 = 0xc;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const ARM_THREAD_STATE64: u32 = 6;
const ARM_THREAD_STATE64_COUNT: u32 = 68;
/// AArch64 `ret`.
const RET: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6];

fn segment64(name: &[u8], vm: u64, size: u64, file_offset: u64, protection: u32) -> Vec<u8> {
    let mut command = vec![0_u8; 72];
    le32(&mut command, 0, LC_SEGMENT_64);
    le32(&mut command, 4, 72);
    command[8..8 + name.len()].copy_from_slice(name);
    le64(&mut command, 24, vm);
    le64(&mut command, 32, size);
    le64(&mut command, 40, file_offset);
    le64(&mut command, 48, size);
    le32(&mut command, 56, protection);
    le32(&mut command, 60, protection);
    command
}

/// LC_UNIXTHREAD with an ARM_THREAD_STATE64: x0-x28, fp, lr, sp, pc, cpsr.
/// pc is register word pair 32, so it sits 8 + 8 + 32 * 8 bytes into the command.
fn unix_thread(pc: u64) -> Vec<u8> {
    let size = 16 + ARM_THREAD_STATE64_COUNT as usize * 4;
    let mut command = vec![0_u8; size];
    le32(&mut command, 0, LC_UNIXTHREAD);
    le32(&mut command, 4, size as u32);
    le32(&mut command, 8, ARM_THREAD_STATE64);
    le32(&mut command, 12, ARM_THREAD_STATE64_COUNT);
    le64(&mut command, 16 + 32 * 8, pc);
    command
}

fn write_header(bytes: &mut [u8], at: usize, file_type: u32, commands: &[Vec<u8>]) {
    le32(bytes, at, MH_MAGIC_64);
    le32(bytes, at + 4, CPU_TYPE_ARM64);
    le32(bytes, at + 12, file_type);
    le32(bytes, at + 16, commands.len() as u32);
    le32(
        bytes,
        at + 20,
        commands.iter().map(Vec::len).sum::<usize>() as u32,
    );
    let mut cursor = at + 32;
    for command in commands {
        bytes[cursor..cursor + command.len()].copy_from_slice(command);
        cursor += command.len();
    }
}

const KERNEL_VM: u64 = 0xffff_fe00_0700_4000;
const KERNEL_FILE: usize = 0x1000;
const CODE_AT: u64 = 0x800;

/// An MH_FILESET holding one MH_EXECUTE image (a kernel) at file offset
/// 0x1000 with one executable segment of 0x1000 bytes at KERNEL_VM. The
/// image's LC_UNIXTHREAD pc is `pc`.
fn fileset_with_kernel_pc(pc: u64) -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x2000];
    let id = b"com.apple.kernel\0";
    let size = (32 + id.len()).next_multiple_of(8);
    let mut entry = vec![0_u8; size];
    le32(&mut entry, 0, LC_FILESET_ENTRY);
    le32(&mut entry, 4, size as u32);
    le64(&mut entry, 8, KERNEL_VM);
    le64(&mut entry, 16, KERNEL_FILE as u64);
    le32(&mut entry, 24, 32);
    entry[32..32 + id.len()].copy_from_slice(id);
    let top = segment64(b"__TEXT", KERNEL_VM - 0x1000, 0x1000, 0, 1);
    write_header(&mut bytes, 0, MH_FILESET, &[top, entry]);
    // VM_PROT_READ | VM_PROT_EXECUTE = 5.
    let text = segment64(b"__TEXT_EXEC", KERNEL_VM, 0x1000, KERNEL_FILE as u64, 5);
    write_header(
        &mut bytes,
        KERNEL_FILE,
        MH_EXECUTE,
        &[text, unix_thread(pc)],
    );
    let code = KERNEL_FILE + CODE_AT as usize;
    bytes[code..code + 4].copy_from_slice(&RET);
    bytes
}

/// Defect R1 (robustness-1): selecting XNU (`com.apple.kernel`, fileset
/// ordinal 0) from the iOS 27.2.1 arm64e kernelcache failed with "selected
/// fileset entry point is outside file-backed executable memory", because its
/// LC_UNIXTHREAD pc (0xfffffc000ebb4000) lies outside every segment of the
/// image. The kernel could not be analyzed at all. An unmapped thread pc is
/// not an observed entry of the image: the selection must succeed without
/// an entry.
#[test]
fn fileset_image_with_unmapped_thread_pc_opens_without_entry() {
    let scratch = Scratch::new("fileset-pc");
    let path = scratch.file(
        "kernelcache.bin",
        &fileset_with_kernel_pc(0xffff_fc00_0ebb_4000),
    );
    let image = Image::open_fileset_image(&path, 0).expect("kernel image must open");
    assert_eq!(image.info.entry, None);
    assert_eq!(image.info.architecture, "aarch64");
    // The one executable segment is the observed __TEXT_EXEC mapping.
    let executable: Vec<_> = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.executable)
        .map(|segment| (segment.address, segment.memory_size))
        .collect();
    assert_eq!(executable, [(KERNEL_VM, 0x1000)]);
    let _ = scratch.path();
}

const PE_IMAGE_BASE: u64 = 0x1_8000_0000;

/// A PE32+ x86-64 DLL laid out by the PE/COFF specification: DOS header with
/// e_lfanew = 0x80, COFF header, a 240-byte optional header with 16 data
/// directories, and one `.text` section (RVA 0x1000, raw data at 0x200)
/// holding `ret`.
fn pe64_dll(address_of_entry_point: u32) -> Vec<u8> {
    pe64_with_code(address_of_entry_point, &[0xc3]) // ret
}

/// As `pe64_dll`, with `code` as the `.text` contents at RVA 0x1000.
fn pe64_with_code(address_of_entry_point: u32, code: &[u8]) -> Vec<u8> {
    let raw = code.len().next_multiple_of(0x200) as u32;
    let mut b = vec![0_u8; 0x200 + raw as usize];
    b[0..2].copy_from_slice(b"MZ");
    le32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    b[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes()); // NumberOfSections
    b[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes()); // SizeOfOptionalHeader
    // IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL
    b[coff + 18..coff + 20].copy_from_slice(&0x2022_u16.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20b_u16.to_le_bytes()); // PE32+
    le32(&mut b, opt + 4, raw); // SizeOfCode
    le32(&mut b, opt + 16, address_of_entry_point);
    le32(&mut b, opt + 20, 0x1000); // BaseOfCode
    le64(&mut b, opt + 24, PE_IMAGE_BASE);
    le32(&mut b, opt + 32, 0x1000); // SectionAlignment
    le32(&mut b, opt + 36, 0x200); // FileAlignment
    b[opt + 40..opt + 42].copy_from_slice(&6_u16.to_le_bytes()); // MajorOperatingSystemVersion
    b[opt + 48..opt + 50].copy_from_slice(&6_u16.to_le_bytes()); // MajorSubsystemVersion
    le32(&mut b, opt + 56, 0x1000 + raw.next_multiple_of(0x1000)); // SizeOfImage
    le32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    b[opt + 68..opt + 70].copy_from_slice(&2_u16.to_le_bytes()); // IMAGE_SUBSYSTEM_WINDOWS_GUI
    le64(&mut b, opt + 72, 0x10_0000); // SizeOfStackReserve
    le64(&mut b, opt + 80, 0x1000); // SizeOfStackCommit
    le64(&mut b, opt + 88, 0x10_0000); // SizeOfHeapReserve
    le64(&mut b, opt + 96, 0x1000); // SizeOfHeapCommit
    le32(&mut b, opt + 108, 16); // NumberOfRvaAndSizes
    let section = opt + 240;
    b[section..section + 5].copy_from_slice(b".text");
    le32(&mut b, section + 8, code.len() as u32); // VirtualSize
    le32(&mut b, section + 12, 0x1000); // VirtualAddress
    le32(&mut b, section + 16, raw); // SizeOfRawData
    le32(&mut b, section + 20, 0x200); // PointerToRawData
    // IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    le32(&mut b, section + 36, 0x6000_0020);
    b[0x200..0x200 + code.len()].copy_from_slice(code);
    b
}

/// x86-64 code at RVA 0x1000: an entry that calls `callees` leaf functions
/// (`call rel32`, opcode E8) and returns, followed by the leaves, each a `ret`
/// padded with `int3` to 16 bytes. Returns the code and the callee RVAs.
fn calls_to_leaves(callees: usize) -> (Vec<u8>, Vec<u32>) {
    let leaves_at = (callees * 5 + 1).next_multiple_of(16) as u32;
    let mut code = Vec::new();
    let mut targets = Vec::new();
    for i in 0..callees {
        let call_at = 0x1000 + code.len() as u32;
        let target = 0x1000 + leaves_at + 16 * i as u32;
        code.push(0xe8);
        code.extend_from_slice(&(target.wrapping_sub(call_at + 5)).to_le_bytes());
        targets.push(target);
    }
    code.push(0xc3);
    code.resize(leaves_at as usize, 0xcc);
    for _ in 0..callees {
        code.push(0xc3);
        code.extend_from_slice(&[0xcc; 15]);
    }
    (code, targets)
}

/// Defect R3 (robustness-1): `functions` with no filter (a plain page of the
/// sweep's functions) read every page of the sweep to answer one page:
/// 7 s of CPU per 32-row page at 127k candidates, 34 to 58 s at 500k to 700k.
/// An unfiltered page must list the same rows as the sweep page at that
/// offset, with the candidate count as total.
#[test]
fn unfiltered_function_pages_match_the_sweep_pages() {
    use zword::{discovery::DiscoveryLimits, lookup, sweep};
    let scratch = Scratch::new("function-pages");
    let (code, targets) = calls_to_leaves(40);
    let path = scratch.file("calls.dll", &pe64_with_code(0x1000, &code));
    let store = scratch.path().join("store");
    let snapshot = zword::store::snapshot_input(&path, &store, 1 << 20).unwrap();
    let id = snapshot.binary_id;
    let plan = sweep::prepare_sweep(&store, &id, DiscoveryLimits::default()).unwrap();
    while sweep::run_sweep_slice(&store, &id, &plan.sweep_id, 8)
        .unwrap()
        .pending
        > 0
    {}
    let progress = sweep::sweep_progress(&store, &id, &plan.sweep_id).unwrap();
    let none = lookup::FunctionQuery::default();
    let mut seen = Vec::new();
    let mut offset = Some(0);
    while let Some(at) = offset {
        let page = lookup::find_functions(&store, &id, &plan.sweep_id, &none, at, 7, 16).unwrap();
        assert_eq!(page.total, progress.candidate_count);
        let expected = sweep::read_sweep_page(&store, &id, &plan.sweep_id, at, 7).unwrap();
        let rows: Vec<_> = page
            .functions
            .iter()
            .map(|f| (f.index, f.address))
            .collect();
        let want: Vec<_> = expected
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (at + i, e.candidate.address))
            .collect();
        assert_eq!(rows, want);
        seen.extend(page.functions.iter().map(|f| f.address));
        offset = page.next_offset;
    }
    assert_eq!(seen.len(), progress.candidate_count);
    // Every callee the code calls is a discovered function (by construction).
    for target in targets {
        assert!(seen.contains(&(PE_IMAGE_BASE + u64::from(target))));
    }
    // An address-filtered query (the general path) agrees on each row.
    let one = lookup::FunctionQuery {
        address: Some(seen[3]),
        ..lookup::FunctionQuery::default()
    };
    let found = lookup::find_functions(&store, &id, &plan.sweep_id, &one, 0, 8, 16).unwrap();
    assert_eq!(found.total, 1);
    assert_eq!(found.functions[0].index, 3);
    assert_eq!(
        lookup::find_functions(&store, &id, &plan.sweep_id, &none, seen.len() + 1, 8, 16)
            .unwrap_err()
            .to_string(),
        format!("function lookup offset exceeds total {}", seen.len())
    );
}

/// Defect R2 (robustness-1): a PE whose AddressOfEntryPoint is zero (no
/// entry point: resource-only and /NOENTRY DLLs) was reported with entry =
/// ImageBase, which is the DOS header, not code. The PE/COFF specification
/// says a zero AddressOfEntryPoint means no entry point is present.
#[test]
fn pe_without_entry_point_reports_none() {
    let scratch = Scratch::new("pe-entry");
    let path = scratch.file("noentry.dll", &pe64_dll(0));
    let image = Image::open(&path).expect("PE must open");
    assert_eq!(image.info.entry, None);
    assert_eq!(image.info.architecture, "x86_64");

    let path = scratch.file("entry.dll", &pe64_dll(0x1000));
    let image = Image::open(&path).expect("PE must open");
    assert_eq!(image.info.entry, Some(PE_IMAGE_BASE + 0x1000));
}

/// The same image with a pc inside its executable segment keeps that entry.
#[test]
fn fileset_image_with_mapped_thread_pc_keeps_entry() {
    let scratch = Scratch::new("fileset-pc-mapped");
    let path = scratch.file(
        "kernelcache.bin",
        &fileset_with_kernel_pc(KERNEL_VM + CODE_AT),
    );
    let image = Image::open_fileset_image(&path, 0).expect("kernel image must open");
    assert_eq!(image.info.entry, Some(KERNEL_VM + CODE_AT));
}

/// Review of R2: the zero-entry rule of the PE/COFF specification is for
/// DLLs only ("For DLLs, an entry point is optional. When no entry point is
/// present, this field must be zero"). An EXE (IMAGE_FILE_DLL clear) whose
/// AddressOfEntryPoint is zero is started by the Windows loader at
/// ImageBase + 0, so that address stays its entry.
#[test]
fn pe_exe_with_zero_entry_point_keeps_image_base() {
    let scratch = Scratch::new("pe-exe-entry");
    let mut bytes = pe64_dll(0);
    // COFF Characteristics at e_lfanew (0x80) + 4 + 18: clear IMAGE_FILE_DLL
    // (0x2000), keeping EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE (0x0022).
    let characteristics = 0x80 + 4 + 18;
    bytes[characteristics..characteristics + 2].copy_from_slice(&0x0022_u16.to_le_bytes());
    let path = scratch.file("zero-entry.exe", &bytes);
    let image = Image::open(&path).expect("PE must open");
    assert_eq!(image.info.entry, Some(PE_IMAGE_BASE));
}
