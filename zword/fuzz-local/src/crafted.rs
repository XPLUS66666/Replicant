//! Hand-built inputs. Two kinds:
//!
//! * `review-*`: the triggers a source-reading review described for its
//!   High findings (H1..H12), built as files so the claim can be confirmed
//!   or refuted by running it. `zfuzz review` runs each one unmutated.
//! * small valid seeds for formats the repository has no fixture of.

use std::io::Write;

use crate::mutate::Seed;

#[path = "../../tests/objc_builder.rs"]
#[allow(clippy::all, unused)]
mod macho_builder;

fn le16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn le32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn le64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn be32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn name16(out: &mut Vec<u8>, name: &str) {
    let mut field = [0u8; 16];
    field[..name.len()].copy_from_slice(name.as_bytes());
    out.extend_from_slice(&field);
}

pub struct ElfSection {
    pub name: &'static str,
    pub kind: u32,
    pub flags: u64,
    pub data: Vec<u8>,
    pub align: u64,
    pub link: u32,
    pub info: u32,
    pub entsize: u64,
}

impl ElfSection {
    pub fn new(name: &'static str, kind: u32, flags: u64, data: Vec<u8>) -> Self {
        ElfSection {
            name,
            kind,
            flags,
            data,
            align: 1,
            link: 0,
            info: 0,
            entsize: 0,
        }
    }
}

/// A 64-bit little-endian ELF of `kind` (1 relocatable, 2 executable, 3
/// shared) for `machine`, with the given sections after the null section
/// and a `.shstrtab` at the end. No program headers.
pub fn elf64(kind: u16, machine: u16, sections: &[ElfSection]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_offsets = Vec::new();
    for section in sections {
        name_offsets.push(names.len() as u32);
        names.extend_from_slice(section.name.as_bytes());
        names.push(0);
    }
    let shstrtab_name = names.len() as u32;
    names.extend_from_slice(b".shstrtab\0");
    let mut out = vec![0u8; 64];
    let mut headers = vec![0u8; 64];
    let mut header = |out: &Vec<u8>,
                      name: u32,
                      kind: u32,
                      flags: u64,
                      offset: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      align: u64,
                      entsize: u64| {
        let _ = out;
        let mut h = Vec::with_capacity(64);
        le32(&mut h, name);
        le32(&mut h, kind);
        le64(&mut h, flags);
        le64(&mut h, 0);
        le64(&mut h, offset);
        le64(&mut h, size);
        le32(&mut h, link);
        le32(&mut h, info);
        le64(&mut h, align);
        le64(&mut h, entsize);
        headers.extend_from_slice(&h);
    };
    for (index, section) in sections.iter().enumerate() {
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let offset = out.len() as u64;
        if section.kind != 8 {
            out.extend_from_slice(&section.data);
        }
        header(
            &out,
            name_offsets[index],
            section.kind,
            section.flags,
            offset,
            section.data.len() as u64,
            section.link,
            section.info,
            section.align,
            section.entsize,
        );
    }
    let offset = out.len() as u64;
    out.extend_from_slice(&names);
    header(
        &out,
        shstrtab_name,
        3,
        0,
        offset,
        names.len() as u64,
        0,
        0,
        1,
        0,
    );
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u64;
    let shnum = sections.len() as u16 + 2;
    out.extend_from_slice(&headers);
    out[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out[16..18].copy_from_slice(&kind.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&shnum.to_le_bytes());
    out[62..64].copy_from_slice(&(shnum - 1).to_le_bytes());
    out
}

const X86_CODE: [u8; 16] = [
    0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3,
];

fn symtab_one_function() -> (Vec<u8>, Vec<u8>) {
    let strtab = b"\0f\0".to_vec();
    let mut symtab = vec![0u8; 24];
    le32(&mut symtab, 1);
    symtab.push(0x12); // GLOBAL FUNC
    symtab.push(0);
    le16(&mut symtab, 1); // section 1
    le64(&mut symtab, 0);
    le64(&mut symtab, 8);
    (symtab, strtab)
}

/// H2: a 60-byte AMD64 COFF object whose one section is code and
/// uninitialized with `VirtualSize` 0xE0000000.
pub fn review_h2_coff() -> Vec<u8> {
    let mut out = Vec::new();
    le16(&mut out, 0x8664);
    le16(&mut out, 1);
    le32(&mut out, 0);
    le32(&mut out, 0);
    le32(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    out.extend_from_slice(b".text\0\0\0");
    le32(&mut out, 0xe000_0000); // VirtualSize
    le32(&mut out, 0);
    le32(&mut out, 0); // SizeOfRawData
    le32(&mut out, 0);
    le32(&mut out, 0);
    le32(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le32(&mut out, 0x0000_00a0); // CNT_CODE | CNT_UNINITIALIZED_DATA
    out
}

/// H3 trigger A: 60,000 one-byte allocated sections aligned to 0x10000.
pub fn review_h3a_elf_alignment() -> Vec<u8> {
    let mut sections = vec![ElfSection::new(".text", 1, 6, X86_CODE.to_vec())];
    let (symtab, strtab) = symtab_one_function();
    for _ in 0..59_990 {
        let mut section = ElfSection::new(".d", 1, 2, vec![0x41]);
        section.align = 0x1_0000;
        sections.push(section);
    }
    let strtab_index = sections.len() as u32 + 2;
    let mut symbols = ElfSection::new(".symtab", 2, 0, symtab);
    symbols.link = strtab_index;
    symbols.info = 1;
    symbols.entsize = 24;
    symbols.align = 8;
    sections.push(symbols);
    sections.push(ElfSection::new(".strtab", 3, 0, strtab));
    elf64(1, 62, &sections)
}

/// H3 trigger B: 60,000 allocated sections that all name one large range
/// of the file.
pub fn review_h3b_elf_shared_range() -> Vec<u8> {
    let mut bytes = review_h3a_elf_alignment();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let span = (shoff as u64 - 64) & !0xfff;
    for index in 2..shnum - 3 {
        let at = shoff + index * 64;
        bytes[at + 24..at + 32].copy_from_slice(&64u64.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&span.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
    }
    bytes
}

fn segment64(out: &mut Vec<u8>, name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64) {
    le32(out, 0x19);
    le32(out, 72);
    name16(out, name);
    le64(out, vmaddr);
    le64(out, vmsize);
    le64(out, fileoff);
    le64(out, filesize);
    le32(out, 5);
    le32(out, 5);
    le32(out, 0);
    le32(out, 0);
}

/// H4: an arm64 `MH_EXECUTE` whose `__PRELINK_TEXT` declares 2^62 bytes,
/// with no `__PRELINK_INFO`.
pub fn review_h4_prelink_text() -> Vec<u8> {
    review_h4_prelink_text_at(0xffff_fff0_0800_0000)
}

/// As above with `__PRELINK_TEXT` at `vmaddr`. At a kernel address,
/// `vmaddr + 2^62` overflows: a panic with overflow checks, a wrapped (and
/// so empty) scan range without them. At a low address nothing wraps and
/// the scan has 2^50 pages to visit.
pub fn review_h4_prelink_text_at(vmaddr: u64) -> Vec<u8> {
    let mut commands = Vec::new();
    segment64(
        &mut commands,
        "__TEXT",
        0xffff_fff0_0700_4000,
        0x4000,
        0,
        0x1000,
    );
    segment64(&mut commands, "__PRELINK_TEXT", vmaddr, 1 << 62, 0, 1 << 62);
    let mut out = Vec::new();
    le32(&mut out, 0xfeed_facf);
    le32(&mut out, 0x0100_000c);
    le32(&mut out, 0);
    le32(&mut out, 2); // MH_EXECUTE
    le32(&mut out, 2);
    le32(&mut out, commands.len() as u32);
    le32(&mut out, 0);
    le32(&mut out, 0);
    out.extend_from_slice(&commands);
    out.resize(0x1000, 0);
    out
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn compressed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    le32(&mut out, 1); // ELFCOMPRESS_ZLIB
    le32(&mut out, 0);
    le64(&mut out, data.len() as u64);
    le64(&mut out, 1);
    out.extend_from_slice(&zlib(data));
    out
}

/// H8: `.debug_info` made of `count` one-byte, attribute-less
/// `DW_TAG_structure_type` DIEs, zlib-compressed.
pub fn review_h8_dwarf_dies(count: usize) -> Vec<u8> {
    let abbrev = vec![
        0x01, 0x11, 0x01, 0x00, 0x00, // 1: compile_unit, children
        0x02, 0x13, 0x00, 0x00, 0x00, // 2: structure_type, no children
        0x00,
    ];
    let mut info = Vec::with_capacity(count + 16);
    le32(&mut info, (7 + 1 + count + 1) as u32);
    le16(&mut info, 4);
    le32(&mut info, 0);
    info.push(8);
    info.push(1);
    info.resize(info.len() + count, 2);
    info.push(0);
    let (symtab, strtab) = symtab_one_function();
    let mut symbols = ElfSection::new(".symtab", 2, 0, symtab);
    symbols.link = 5;
    symbols.info = 1;
    symbols.entsize = 24;
    elf64(
        2,
        62,
        &[
            ElfSection::new(".text", 1, 6, X86_CODE.to_vec()),
            ElfSection::new(".debug_abbrev", 1, 0, abbrev),
            ElfSection::new(".debug_info", 1, 0x800, compressed(&info)),
            symbols,
            ElfSection::new(".strtab", 3, 0, strtab),
        ],
    )
}

/// H1: a Swift type whose parent is an extension descriptor whose extended
/// type is a symbolic reference back to that extension.
pub fn review_h1_swift_extension() -> Vec<u8> {
    use macho_builder::{BASE, CPU_TYPE_ARM64, MachO, S_CSTRING_LITERALS};
    let a = |offset: u64| BASE + offset;
    let mut m = MachO::new(CPU_TYPE_ARM64);
    m.section("__TEXT", "__text", 0x1000, 0x100, 0x8000_0400);
    m.section("__TEXT", "__const", 0x2000, 0x400, 0);
    m.section("__TEXT", "__swift5_types", 0x2B00, 4, 0);
    m.section("__TEXT", "__cstring", 0x2C00, 0x40, S_CSTRING_LITERALS);
    m.string(a(0x2C00), "Point");
    // The type: a struct (kind 17) named Point, parent E.
    m.u32(a(0x2000), 0x51);
    m.rel(a(0x2004), a(0x2100));
    m.rel(a(0x2008), a(0x2C00));
    // E: an extension (kind 1), no parent, extended type at 0x2180.
    m.u32(a(0x2100), 0x01);
    m.rel(a(0x2108), a(0x2180));
    // The extended type: a direct symbolic reference to E.
    m.bytes(a(0x2180), &[0x01]);
    m.rel(a(0x2181), a(0x2100));
    m.bytes(a(0x2185), &[0x00]);
    m.rel(a(0x2B00), a(0x2000));
    m.finish()
}

fn named(name: &str, bytes: Vec<u8>) -> Seed {
    Seed::new(format!("crafted:{name}"), bytes)
}

fn base36(mut value: usize) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = Vec::new();
    loop {
        out.push(DIGITS[value % 36]);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

/// P2-H2: an Itanium name whose substitutions build a DAG that doubles per
/// level (`S_IS_S_E`, `S0_IS0_S0_E`, ...), under a pack expansion so the
/// pack search walks the unfolded tree. `levels` levels, about 11 bytes each.
pub fn review_p2_h2_itanium(levels: usize) -> Vec<u8> {
    let mut name = String::from("_Z1fDp1CI1A");
    for level in 0..levels {
        let id = if level == 0 {
            "S_".to_owned()
        } else {
            format!("S{}_", base36(level - 1))
        };
        name.push_str(&format!("{id}I{id}{id}E"));
    }
    name.push_str("EE");
    name.into_bytes()
}

/// P1-L2: a Swift name nesting `levels` types (`1AV` each) in one module.
pub fn review_p1_l2_swift_nesting(levels: usize) -> Vec<u8> {
    let mut name = String::from("$s4main");
    for _ in 0..levels {
        name.push_str("1AV");
    }
    name.push_str("N");
    name.into_bytes()
}

/// P2-L10: an IDC script assigning through `count` chained `=`.
pub fn review_p2_l10_idc(count: usize) -> Vec<u8> {
    let mut text = String::from("#include <idc.idc>\nstatic main() {\n  auto a;\n  ");
    for _ in 0..count {
        text.push_str("a=");
    }
    text.push_str("1;\n}\n");
    text.into_bytes()
}

/// STO-M4a / P2-L9: an XML entity reference cut inside a 3-byte character.
pub fn review_sto_m4a_xml() -> Vec<u8> {
    "<PROGRAM NAME=\"&aaaaaaaaaa\u{20ac}\"></PROGRAM>\n"
        .as_bytes()
        .to_vec()
}

/// FZ-7: a CSV record whose quote never closes, continued over `lines`
/// short lines. Each line re-splits the whole record so far.
pub fn fz_csv_open_quote(lines: usize) -> Vec<u8> {
    let mut text = b"address,name\n\"0x1000".to_vec();
    for _ in 0..lines {
        text.extend_from_slice(b"\na");
    }
    text.push(b'\n');
    text
}

/// The review triggers, by finding ID and the target that reaches them.
pub fn review() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    vec![
        ("P2-H2-itanium-dag-40", "demangle", review_p2_h2_itanium(40)),
        ("P2-H2-itanium-dag-24", "demangle", review_p2_h2_itanium(24)),
        (
            "P1-L2-swift-nesting-1300",
            "demangle",
            review_p1_l2_swift_nesting(1300),
        ),
        (
            "P2-L10-idc-assign-chain",
            "interop",
            review_p2_l10_idc(20_000),
        ),
        ("STO-M4a-xml-char-boundary", "interop", review_sto_m4a_xml()),
        (
            "FZ-7-csv-open-quote-200k",
            "interop",
            fz_csv_open_quote(200_000),
        ),
        ("H1-swift-extension", "native", review_h1_swift_extension()),
        ("H1-swift-extension", "session", review_h1_swift_extension()),
        ("H2-coff-virtualsize", "native", review_h2_coff()),
        ("H2-coff-virtualsize", "session", review_h2_coff()),
        ("H3a-elf-alignment", "native", review_h3a_elf_alignment()),
        ("H3a-elf-alignment", "session", review_h3a_elf_alignment()),
        (
            "H3b-elf-shared-range",
            "native",
            review_h3b_elf_shared_range(),
        ),
        ("H4-prelink-text", "firmware", review_h4_prelink_text()),
        (
            "H4-prelink-text-low-address",
            "firmware",
            review_h4_prelink_text_at(0x1_0000_0000),
        ),
        (
            "H8-dwarf-dies-24M",
            "debuginfo",
            review_h8_dwarf_dies(24 << 20),
        ),
        (
            "H8-dwarf-dies-24M",
            "session",
            review_h8_dwarf_dies(24 << 20),
        ),
    ]
}

pub fn native() -> Vec<Seed> {
    // The review triggers themselves are not seeds: every mutant of one
    // fails the same way and hides what lies behind it. `zfuzz review`
    // runs them.
    vec![named("dwarf-dies-small", review_h8_dwarf_dies(64))]
}

pub fn debuginfo() -> Vec<Seed> {
    vec![named("dwarf-dies-small", review_h8_dwarf_dies(64))]
}

fn devicetree() -> Vec<u8> {
    fn property(out: &mut Vec<u8>, name: &str, value: &[u8]) {
        let mut field = [0u8; 32];
        field[..name.len()].copy_from_slice(name.as_bytes());
        out.extend_from_slice(&field);
        le32(out, value.len() as u32);
        out.extend_from_slice(value);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    let mut out = Vec::new();
    le32(&mut out, 2);
    le32(&mut out, 2);
    property(&mut out, "name", b"device-tree\0");
    property(&mut out, "compatible", b"J71AP\0iPad6,11\0AAPL\0");
    for child in ["chosen", "cpus"] {
        le32(&mut out, 2);
        le32(&mut out, 0);
        property(&mut out, "name", format!("{child}\0").as_bytes());
        property(&mut out, "reg", &[1, 0, 0, 0, 0, 0x10, 0, 0]);
    }
    out
}

fn trustcache() -> Vec<u8> {
    let mut out = Vec::new();
    le32(&mut out, 1);
    out.extend_from_slice(&[0x11; 16]);
    le32(&mut out, 3);
    for index in 0..3u8 {
        out.extend_from_slice(&[index; 20]);
        out.push(2);
        out.push(0);
    }
    out
}

fn tim() -> Vec<u8> {
    let mut out = Vec::new();
    le32(&mut out, 0x10);
    le32(&mut out, 0x08); // 4-bit with CLUT
    le32(&mut out, 12 + 32);
    le16(&mut out, 0);
    le16(&mut out, 480);
    le16(&mut out, 16);
    le16(&mut out, 1);
    for index in 0..16u16 {
        le16(&mut out, index * 0x421);
    }
    le32(&mut out, 12 + 32);
    le16(&mut out, 320);
    le16(&mut out, 0);
    le16(&mut out, 4);
    le16(&mut out, 4);
    out.extend_from_slice(&[0x12; 32]);
    out
}

fn vag() -> Vec<u8> {
    let mut out = b"VAGp".to_vec();
    be32(&mut out, 0x20);
    be32(&mut out, 0);
    be32(&mut out, 64);
    be32(&mut out, 22_050);
    out.extend_from_slice(&[0; 12]);
    name16(&mut out, "fuzz");
    out.extend_from_slice(&[0; 16]);
    for frame in 0..3u8 {
        out.push(0x14 + frame);
        out.push(if frame == 2 { 1 } else { 0 });
        out.extend_from_slice(&[0x3c; 14]);
    }
    out
}

fn sfo() -> Vec<u8> {
    let keys = b"TITLE\0VERSION\0";
    let mut out = b"\0PSF".to_vec();
    le32(&mut out, 0x101);
    let key_table = 20 + 2 * 16;
    let data_table = key_table + 16;
    le32(&mut out, key_table as u32);
    le32(&mut out, data_table as u32);
    le32(&mut out, 2);
    for (key, kind, used, max, data) in [(0u16, 0x0204u16, 5u32, 8u32, 0u32), (6, 0x0404, 4, 4, 8)]
    {
        le16(&mut out, key);
        le16(&mut out, kind);
        le32(&mut out, used);
        le32(&mut out, max);
        le32(&mut out, data);
    }
    out.extend_from_slice(keys);
    out.resize(data_table, 0);
    out.extend_from_slice(b"fuzz\0\0\0\0");
    le32(&mut out, 0x0100);
    out
}

fn iso9660() -> Vec<u8> {
    const SECTOR: usize = 2048;
    fn both32(out: &mut [u8], at: usize, value: u32) {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&value.to_be_bytes());
    }
    fn record(extent: u32, size: u32, flags: u8, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 33 + name.len() + (1 - name.len() % 2)];
        r[0] = r.len() as u8;
        both32(&mut r, 2, extent);
        both32(&mut r, 10, size);
        r[25] = flags;
        r[28] = 1;
        r[31] = 1;
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    }
    let mut out = vec![0u8; SECTOR * 21];
    let pvd = 16 * SECTOR;
    out[pvd] = 1;
    out[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    out[pvd + 6] = 1;
    both32(&mut out, pvd + 80, 21);
    out[pvd + 128] = 0x00;
    out[pvd + 129] = 0x08;
    out[pvd + 130] = 0x08;
    out[pvd + 131] = 0x00;
    let root = record(18, SECTOR as u32, 2, &[0]);
    out[pvd + 156..pvd + 156 + root.len()].copy_from_slice(&root);
    let end = 17 * SECTOR;
    out[end] = 255;
    out[end + 1..end + 6].copy_from_slice(b"CD001");
    out[end + 6] = 1;
    let mut directory = Vec::new();
    directory.extend(record(18, SECTOR as u32, 2, &[0]));
    directory.extend(record(18, SECTOR as u32, 2, &[1]));
    directory.extend(record(19, SECTOR as u32, 2, b"SUB"));
    directory.extend(record(20, 12, 0, b"A.TXT;1"));
    out[18 * SECTOR..18 * SECTOR + directory.len()].copy_from_slice(&directory);
    let mut sub = Vec::new();
    sub.extend(record(19, SECTOR as u32, 2, &[0]));
    sub.extend(record(18, SECTOR as u32, 2, &[1]));
    sub.extend(record(20, 12, 0, b"B.BIN;1"));
    out[19 * SECTOR..19 * SECTOR + sub.len()].copy_from_slice(&sub);
    out[20 * SECTOR..20 * SECTOR + 12].copy_from_slice(b"hello, disc\n");
    out
}

pub fn firmware() -> Vec<Seed> {
    let plist = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>_PrelinkInfoDictionary</key><array><dict><key>CFBundleIdentifier</key><string>com.apple.kernel</string><key>_PrelinkExecutableLoadAddr</key><integer ID=\"1\" size=\"64\">0xfffffff007004000</integer><key>data</key><data>AAEC</data><key>ref</key><integer IDREF=\"1\"/></dict></array><key>flag</key><true/></dict></plist>";
    vec![
        named("devicetree", devicetree()),
        named("trustcache", trustcache()),
        named("tim", tim()),
        named("vag", vag()),
        named("sfo", sfo()),
        named("iso9660", iso9660()),
        named("xnu-plist", plist.as_bytes().to_vec()),
    ]
}
