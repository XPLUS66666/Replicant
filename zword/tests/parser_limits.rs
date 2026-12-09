//! Crafted inputs for the parser security review of 2026-12-02 (findings
//! H2, H3 and others reachable through public functions). Each input is a
//! scaled-down form of the review's trigger: small enough that the unfixed
//! code only wasted tens of megabytes here, with an assertion on the size,
//! count or state the fix bounds. None allocates gigabytes or relies on a
//! crash.

/// A COFF object header for AMD64 with `sections` section headers and no
/// symbols.
fn coff_header(sections: u16) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    out[2..4].copy_from_slice(&sections.to_le_bytes());
    out
}

fn coff_section(name: &str, virtual_size: u32, raw_size: u32, raw_at: u32, flags: u32) -> Vec<u8> {
    let mut out = vec![0u8; 40];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out[8..12].copy_from_slice(&virtual_size.to_le_bytes());
    out[16..20].copy_from_slice(&raw_size.to_le_bytes());
    out[20..24].copy_from_slice(&raw_at.to_le_bytes());
    out[36..40].copy_from_slice(&flags.to_le_bytes());
    out
}

/// H2: `CNT_CODE | CNT_UNINITIALIZED` with a declared size and no bytes.
/// The section was grouped as code, so its declared size was written out as
/// `0xcc` filler (the review's trigger declares 3.5 GiB; this one 48 MiB).
/// It is zero-fill: address space, no bytes.
#[test]
fn coff_uninitialized_code_section_is_not_materialised() {
    let mut object = coff_header(1);
    object.extend(coff_section(".text", 48 << 20, 0, 0, 0x0000_00A0));
    assert_eq!(object.len(), 60);
    let layout = zword::coff_obj::layout(&object, "t").expect("lays out as zero-fill");
    assert!(
        layout.bytes.len() < 1 << 20,
        "a 60-byte object laid out to {} bytes",
        layout.bytes.len()
    );
    let section = &layout.report.sections[0];
    assert_eq!(section.size, 48 << 20);
    assert!(!section.executable, "a section with no bytes holds no code");
    assert_eq!(section.object_file_offset, None);
}

/// H2: section headers sharing one raw range multiply the object. 48
/// headers naming the same 4 MiB lay out to 192 MiB; the limit for this
/// object is 4 x 4 MiB + 64 MiB.
#[test]
fn coff_sections_sharing_bytes_are_refused_over_the_layout_budget() {
    let sections = 48u16;
    let raw_at = 20 + u32::from(sections) * 40;
    let raw_size = 4u32 << 20;
    let mut object = coff_header(sections);
    for _ in 0..sections {
        // CNT_INITIALIZED_DATA | MEM_READ, 1-byte alignment.
        object.extend(coff_section(".rdata", 0, raw_size, raw_at, 0x4010_0040));
    }
    object.resize(raw_at as usize + raw_size as usize, 0x41);
    let error = zword::coff_obj::layout(&object, "t")
        .map(|layout| layout.bytes.len())
        .expect_err("over the layout budget");
    assert!(error.to_string().contains("layout limit"), "{error:#}");

    // The same object with 16 such sections (64 MiB) is inside the budget.
    let mut object = coff_header(16);
    let raw_at = 20 + 16 * 40;
    for _ in 0..16 {
        object.extend(coff_section(".rdata", 0, raw_size, raw_at, 0x4010_0040));
    }
    object.resize(raw_at as usize + raw_size as usize, 0x41);
    zword::coff_obj::layout(&object, "t").expect("inside the layout budget");
}

/// An ELF64 x86-64 relocatable object: the header, `sections` (after the
/// null section) and `payload` bytes at offset 64.
fn elf_object(sections: &[(u64, u64, u64, u64)], payload: &[u8]) -> Vec<u8> {
    let typed: Vec<_> = sections
        .iter()
        .map(|&(flags, offset, size, align)| (1u32, flags, offset, size, 0u32, align))
        .collect();
    elf_object_typed(&typed, payload)
}

/// As `elf_object`, each section `(type, flags, offset, size, link, align)`.
fn elf_object_typed(sections: &[(u32, u64, u64, u64, u32, u64)], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    out[16..18].copy_from_slice(&1u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&(sections.len() as u16 + 1).to_le_bytes());
    out.extend_from_slice(payload);
    let table = out.len() as u64;
    out[40..48].copy_from_slice(&table.to_le_bytes());
    out.extend_from_slice(&[0u8; 64]);
    for &(kind, flags, offset, size, link, align) in sections {
        let mut header = [0u8; 64];
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[8..16].copy_from_slice(&flags.to_le_bytes());
        header[24..32].copy_from_slice(&offset.to_le_bytes());
        header[32..40].copy_from_slice(&size.to_le_bytes());
        header[40..44].copy_from_slice(&link.to_le_bytes());
        header[48..56].copy_from_slice(&align.to_le_bytes());
        if kind == 2 {
            header[56..64].copy_from_slice(&24u64.to_le_bytes());
        }
        out.extend_from_slice(&header);
    }
    out
}

/// H3 trigger A: one-byte allocated sections aligned to 64 KiB. 2,000 of
/// them (a 128 KiB object) lay out to 131 MiB; the review's 60,000 lay out
/// to 3.9 GiB, held twice.
#[test]
fn elf_alignment_padding_is_refused_over_the_layout_budget() {
    let sections = vec![(2u64, 64u64, 1u64, 0x10000u64); 2000];
    let object = elf_object(&sections, &[0x90]);
    assert!(object.len() < 200_000);
    let error = zword::elf_rel::layout(&object, "t")
        .map(|layout| layout.bytes.len())
        .expect_err("over the layout budget");
    assert!(error.to_string().contains("layout limit"), "{error:#}");

    // 500 such sections (33 MiB of padding) are inside the budget and lay
    // out with every section at its aligned address.
    let object = elf_object(&sections[..500], &[0x90]);
    let layout = zword::elf_rel::layout(&object, "t").expect("inside the layout budget");
    assert_eq!(layout.report.sections.len(), 500);
    assert_eq!(
        layout.report.sections[499].address - layout.report.sections[0].address,
        499 * 0x10000
    );
}

/// H3 trigger B: section headers naming one byte range. 48 headers over the
/// same 4 MiB lay out to 192 MiB from a 4 MiB object.
#[test]
fn elf_sections_sharing_bytes_are_refused_over_the_layout_budget() {
    let payload = vec![0x41u8; 4 << 20];
    let sections = vec![(2u64, 64u64, 4u64 << 20, 1u64); 48];
    let object = elf_object(&sections, &payload);
    let error = zword::elf_rel::layout(&object, "t")
        .map(|layout| layout.bytes.len())
        .expect_err("over the layout budget");
    assert!(error.to_string().contains("layout limit"), "{error:#}");
}

/// Second review 2-H4: every 24-byte symbol row may name the same 4 KiB
/// string, and each row got its own copy (16 GiB at the row limit). 20,000
/// rows here would hold 82 MB of names from a 0.5 MB object; the limit is
/// twice the object plus 16 MiB.
#[test]
fn elf_symbol_rows_sharing_a_long_name_are_refused_over_the_name_budget() {
    let rows = 20_000usize;
    let mut payload = vec![0u8; rows * 24];
    let strings_at = 64 + payload.len() as u64;
    payload.extend(vec![b'A'; 4096]);
    // .symtab (link: section 2) and .strtab.
    let object = elf_object_typed(
        &[
            (2, 0, 64, rows as u64 * 24, 2, 8),
            (3, 0, strings_at, 4096, 0, 1),
        ],
        &payload,
    );
    let error = zword::elf_rel::layout(&object, "t")
        .map(|layout| layout.bytes.len())
        .expect_err("over the name budget");
    assert!(
        error.to_string().contains("symbol names add up"),
        "{error:#}"
    );

    // 2,000 such rows (8 MB of names) are inside the budget.
    let rows = 2_000usize;
    let mut payload = vec![0u8; rows * 24];
    let strings_at = 64 + payload.len() as u64;
    payload.extend(vec![b'A'; 4096]);
    let object = elf_object_typed(
        &[
            (2, 0, 64, rows as u64 * 24, 2, 8),
            (3, 0, strings_at, 4096, 0, 1),
        ],
        &payload,
    );
    zword::elf_rel::layout(&object, "t").expect("inside the name budget");
}

/// Second review 2-M12: relocation section headers may all name one table.
/// 400 headers over one 512-row table were 204,800 rows from a 38 KB
/// object, each examined and reported (the review's 65,000 headers: 32
/// million). Tables that add up to more bytes than the object are refused.
#[test]
fn elf_relocation_tables_sharing_bytes_are_refused() {
    let build = |headers: usize| {
        let rows = 512u64;
        let mut payload = vec![0x90u8; 16]; // .text at 64
        payload.extend([0u8; 24]); // .symtab at 80: the null symbol
        payload.push(0); // .strtab at 104
        payload.extend(vec![0u8; 7]);
        payload.extend(vec![0u8; rows as usize * 24]); // the table at 112
        let mut sections = vec![
            (1u32, 6u64, 64u64, 16u64, 0u32, 16u64),
            (2, 0, 80, 24, 3, 8),
            (3, 0, 104, 1, 0, 1),
        ];
        sections.extend(vec![(4u32, 0u64, 112u64, rows * 24, 2u32, 8u64); headers]);
        let mut object = elf_object_typed(&sections, &payload);
        // sh_info of each relocation section: the .text section (index 1).
        let table = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
        for index in 4..4 + headers {
            let at = table + index * 64 + 44;
            object[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        }
        object
    };
    let error = zword::elf_rel::layout(&build(400), "t")
        .map(|layout| layout.report.relocations_unapplied)
        .expect_err("aliased relocation tables");
    assert!(
        error.to_string().contains("relocation tables add up"),
        "{error:#}"
    );
    // One header over the table is an ordinary object.
    zword::elf_rel::layout(&build(1), "t").expect("one relocation table");
}

/// Second review 2-H5: the same for 18-byte COFF symbol rows.
#[test]
fn coff_symbol_rows_sharing_a_long_name_are_refused_over_the_name_budget() {
    let build = |rows: u32| {
        let mut object = coff_header(1);
        let symbols_at = 20 + 40;
        object[8..12].copy_from_slice(&(symbols_at as u32).to_le_bytes());
        object[12..16].copy_from_slice(&rows.to_le_bytes());
        // One empty data section so the object has something to lay out.
        object.extend(coff_section(".data", 0, 0, 0, 0xC000_0040));
        for _ in 0..rows {
            let mut row = [0u8; 18];
            // Zero short name, string table offset 4; value 0, section 1,
            // static.
            row[4..8].copy_from_slice(&4u32.to_le_bytes());
            row[12..14].copy_from_slice(&1u16.to_le_bytes());
            row[16] = 3;
            object.extend(row);
        }
        object.extend((4u32 + 4096).to_le_bytes());
        object.extend(vec![b'A'; 4096]);
        object
    };
    let error = zword::coff_obj::layout(&build(20_000), "t")
        .map(|layout| layout.bytes.len())
        .expect_err("over the name budget");
    assert!(error.to_string().contains("names add up"), "{error:#}");
    zword::coff_obj::layout(&build(2_000), "t").expect("inside the name budget");
}

/// Real-artifact check for the layout and name budgets: set
/// `ZWORD_REAL_OBJECTS_DIR` to a directory of compiler-produced ELF and
/// COFF relocatable objects (for example the members of `libc.a` and
/// `libstdc++.a`). Every object that lays out without the budgets must
/// still lay out; none may be refused by one of them. Without the variable
/// the test does nothing.
#[test]
fn real_objects_lay_out_inside_the_budgets() {
    let Some(directory) = std::env::var_os("ZWORD_REAL_OBJECTS_DIR") else {
        return;
    };
    let mut stack = vec![std::path::PathBuf::from(directory)];
    let (mut elf, mut coff, mut other_errors) = (0usize, 0usize, 0usize);
    let mut refused = Vec::new();
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                stack.push(entry.unwrap().path());
            }
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let result = if bytes.starts_with(b"\x7fELF") {
            elf += 1;
            zword::elf_rel::layout(&bytes, "real").map(|_| ())
        } else if bytes.len() >= 20 && matches!(&bytes[..2], [0x64, 0x86] | [0x4c, 0x01]) {
            coff += 1;
            zword::coff_obj::layout(&bytes, "real").map(|_| ())
        } else {
            continue;
        };
        if let Err(error) = result {
            let text = format!("{error:#}");
            if [
                "layout limit",
                "names add up",
                "relocation tables add up",
                "lies past the end",
            ]
            .iter()
            .any(|budget| text.contains(budget))
            {
                refused.push(format!("{}: {text}", path.display()));
            } else {
                other_errors += 1;
            }
        }
    }
    eprintln!("real objects: {elf} ELF, {coff} COFF, {other_errors} refused for other reasons");
    assert!(elf + coff > 0, "no object under ZWORD_REAL_OBJECTS_DIR");
    assert!(refused.is_empty(), "{refused:#?}");
}
