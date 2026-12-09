//! Seed corpora per target: the repository's fixtures, the synthetic
//! builders of `tests/common/corpus.rs`, optional real files from a corpus
//! directory, and the crafted inputs of `crafted.rs`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{
    common::{self, checks, corpus},
    crafted, formats,
    mutate::{Field, Seed},
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Fixture files whose content starts with one of `magics`.
fn fixtures(accept: impl Fn(&[u8], &str) -> bool) -> Vec<Seed> {
    let mut paths = Vec::new();
    walk(&repo().join("tests/fixtures"), &mut paths);
    let mut seeds = Vec::new();
    for path in paths {
        let Ok(bytes) = fs::read(&path) else { continue };
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if accept(&bytes, &name) {
            seeds.push(Seed::new(format!("fixture:{name}"), bytes));
        }
    }
    seeds
}

fn is_native(bytes: &[u8], _: &str) -> bool {
    matches!(
        bytes,
        [0x7f, b'E', b'L', b'F', ..]
            | [b'M', b'Z', ..]
            | [0xcf | 0xce, 0xfa, 0xed, 0xfe, ..]
            | [0xfe, 0xed, 0xfa, 0xcf | 0xce, ..]
            | [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..]
            | [b'!', b'<', b'a', b'r', b'c', b'h', ..]
            | [0x64, 0x86, ..]
            | [0x64, 0xaa, ..]
    )
}

fn from_common(prefix: &str, seeds: Vec<common::Seed>) -> Vec<Seed> {
    seeds
        .into_iter()
        .map(|seed| Seed {
            name: format!("{prefix}:{}", seed.name),
            fields: seed
                .fields
                .iter()
                .map(|field| Field {
                    offset: field.offset,
                    width: field.width,
                    big_endian: field.big_endian,
                })
                .collect(),
            cuts: seed.cuts.clone(),
            bytes: seed.bytes,
            ..Seed::default()
        })
        .collect()
}

/// Real files: whole when small, otherwise the head and the tail (the
/// Mach-O link-edit data and the ELF section headers sit at the end).
fn external(dirs: &[PathBuf], accept: impl Fn(&[u8], &str) -> bool) -> Vec<Seed> {
    const WHOLE: usize = 512 * 1024;
    const SLICE: usize = 192 * 1024;
    let mut seeds = Vec::new();
    for dir in dirs {
        let mut paths = Vec::new();
        walk(dir, &mut paths);
        for path in paths {
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if metadata.len() > 64 << 20 {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else { continue };
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !accept(&bytes, &name) {
                continue;
            }
            if bytes.len() <= WHOLE {
                seeds.push(Seed::new(format!("corpus:{name}"), bytes));
            } else {
                seeds.push(Seed::new(
                    format!("corpus:{name}:head"),
                    bytes[..SLICE].to_vec(),
                ));
            }
        }
    }
    seeds
}

fn natives(dirs: &[PathBuf], heavy: bool) -> Vec<Seed> {
    let mut seeds = fixtures(is_native);
    for (prefix, family) in [
        ("elf", corpus::elf_seeds()),
        ("go", corpus::go_seeds()),
        ("pe", corpus::pe_seeds()),
        ("managed", corpus::managed_seeds()),
        ("macho", corpus::macho_seeds()),
        ("fat", corpus::fat_seeds()),
        ("fileset", corpus::fileset_seeds()),
    ] {
        seeds.extend(from_common(prefix, family));
    }
    seeds.extend(external(dirs, is_native));
    seeds.extend(crafted::native());
    if heavy {
        // The whole-pipeline targets spend most of their time per byte of
        // code; the large crafted layouts belong to the `native` target.
        seeds.retain(|seed| seed.bytes.len() <= 600 * 1024);
    }
    seeds
}

const MANGLED: &[&str] = &[
    "_ZN3foo3barEv",
    "_ZNSt6vectorIiSaIiEE9push_backERKi",
    "_ZN4core3fmt9Formatter9write_str17h1234567890abcdefE",
    "_ZNK5Shape4areaEv",
    "_ZTV5Shape",
    "_ZTI5Shape",
    "_ZTS5Shape",
    "_ZThn8_N7Derived3fooEv",
    "_ZN9__gnu_cxx13new_allocatorIcED2Ev",
    "_ZSt4cout",
    "_ZN1AC1ERKS_",
    "_Z1fIiEvT_",
    "_ZN1N1fIJidEEEvDpT_",
    "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc",
    "_RNvCs1234_7mycrate3foo",
    "_RINvNtC3std3mem8align_ofjE",
    "?func@Class@@QEAAHXZ",
    "??0Class@@QEAA@XZ",
    "??_7Shape@@6B@",
    "??_R0?AVShape@@@8",
    ".?AVShape@@",
    ".?AV?$vector@HV?$allocator@H@std@@@std@@",
    "?f@?$A@H@@QEAAXXZ",
    "??$f@H@@YAXH@Z",
    "$s4main3FooV3baryyF",
    "$sSayxGD",
    "$s4main5ShapeCMa",
    "_$s4main3FooVMn",
    "$sSS10FoundationE4dataAA4DataVSgSSAAE8EncodingV_tF",
    "_TtC4main3Foo",
    "_T04main3FooC3baryyF",
    "$ss5Int32VD",
    "$sSDySSypGD",
    "$sxq_r0_lD",
    "v24@0:8@16",
    "@\"NSString\"16@0:8",
    "{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8",
    "^{__CFString=}",
    "[12^{foo=i[4c](bar=if)}]",
    "-[NSObject initWithFrame:]",
    "+[Foo(Category) bar:baz:]",
    "struct point { int x; int y; };",
    "typedef unsigned long (*handler_t)(struct ctx *c, char buf[16], ...);",
    "union u { struct { int a : 3; unsigned b : 5; } bits; long long raw; };",
    "enum color { RED = 1, GREEN = RED << 2, BLUE = sizeof(int) };",
    "int (*(*table[4])(void))[8];",
    "#pragma pack(push, 1)\nstruct s { char c; double d; } __attribute__((packed));",
];

const INTEROP: &[&str] = &[
    r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="t" IMAGE_BASE="400000">
    <MEMORY_MAP>
        <MEMORY_SECTION NAME=".text" START_ADDR="401000" LENGTH="0x2000" PERMISSIONS="rx">
            <MEMORY_CONTENTS FILE_NAME="t.bytes" FILE_OFFSET="0x0" />
        </MEMORY_SECTION>
        <MEMORY_SECTION NAME="tdb" START_ADDR="ff00000000" LENGTH="0x10" ARTIFICIAL="y" />
    </MEMORY_MAP>
    <DATATYPES>
        <STRUCTURE NAME="point" NAMESPACE="/my" SIZE="0x8">
            <MEMBER OFFSET="0x0" DATATYPE="int" DATATYPE_NAMESPACE="/" NAME="x" SIZE="0x4" />
            <MEMBER OFFSET="0x4" DATATYPE="point *" DATATYPE_NAMESPACE="/my" NAME="y" SIZE="0x4" />
        </STRUCTURE>
        <UNION NAME="u" NAMESPACE="/" SIZE="0x8">
            <MEMBER OFFSET="0x0" DATATYPE="point" DATATYPE_NAMESPACE="/my" NAME="p" SIZE="0x8" />
        </UNION>
        <TYPE_DEF NAME="point_t" NAMESPACE="/" DATATYPE="point" DATATYPE_NAMESPACE="/my" />
        <TYPE_DEF NAME="self_t" NAMESPACE="/" DATATYPE="self_t" DATATYPE_NAMESPACE="/" />
    </DATATYPES>
    <DATA>
        <DEFINED_DATA ADDRESS="402000" DATATYPE="point" DATATYPE_NAMESPACE="/my" SIZE="0x8" />
        <DEFINED_DATA ADDRESS="402010" DATATYPE="string" DATATYPE_NAMESPACE="/" SIZE="0x4" />
    </DATA>
    <COMMENTS>
        <COMMENT ADDRESS="401004" TYPE="end-of-line">counts &lt;bytes&gt;</COMMENT>
        <COMMENT ADDRESS="EXTERNAL:00000001" TYPE="pre">gone</COMMENT>
    </COMMENTS>
    <PROPERTIES>
        <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="AB00000000000000000000000000000000000000000000000000000000000000" />
    </PROPERTIES>
    <SYMBOL_TABLE>
        <SYMBOL ADDRESS="401000" NAME="parse" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
        <SYMBOL ADDRESS="402000" NAME="origin" NAMESPACE="geo" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
        <SYMBOL ADDRESS="EXTERNAL:00000002" NAME="printf" NAMESPACE="libc.so.6" TYPE="global" SOURCE_TYPE="IMPORTED" PRIMARY="y" />
    </SYMBOL_TABLE>
    <FUNCTIONS>
        <FUNCTION ENTRY_POINT="401000" NAME="parse" LIBRARY_FUNCTION="n">
            <RETURN_TYPE DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="0x4" />
            <ADDRESS_RANGE START="401000" END="40103f" />
            <REGULAR_CMT>a comment</REGULAR_CMT>
            <TYPEINFO_CMT>int parse(point_t * text, u value, char buf[16])</TYPEINFO_CMT>
            <STACK_FRAME LOCAL_VAR_SIZE="0x8">
                <STACK_VAR STACK_PTR_OFFSET="-0x8" NAME="local_8" DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="0x4" />
            </STACK_FRAME>
            <REGISTER_VAR NAME="r" REGISTER="RAX" DATATYPE="int" DATATYPE_NAMESPACE="/" />
        </FUNCTION>
        <FUNCTION ENTRY_POINT="401040" NAME="FUN_00401040" LIBRARY_FUNCTION="n" />
    </FUNCTIONS>
</PROGRAM>
"#,
    "// Imagebase    : 400000\n#include <idc.idc>\nstatic main(void) {\n\tset_name\t(0X400100,\t\"start_parser\");\n\tset_name\t(0X600200,\t\"g_greeting\");\n\tset_cmt\t(0X400100,\t\"loads the \\\"greeting\\\"\",\t0);\n\tset_func_cmt\t(0X400100,\t\"Entry of the parser.\",\t0);\n\tadd_func\t(0X400120,\t0X400129);\n\tSetType\t(0X400100,\t\"int __cdecl start_parser(struct point *p, char buf[14]);\");\n\tSetType\t(0X600200,\t\"char g_greeting[14];\");\n\top_hex\t(0X400100,\t1);\n\tMakeName(0x400110, \"old_style\");\n\tMakeComm(0x400110, \"old comment\");\n}\n",
    " Start         Length     Name                   Class\n 0001:00000000 00001000H .text                  CODE\n 0002:00000000 00000200H .data                  DATA\n\n  Address         Publics by Value\n\n 0001:00000100       start_parser\n 0001:00000110       helper\n 0002:00000000       g_greeting\n\nProgram entry point at 0001:00000100\n",
    "0000000000400100 T start_parser\n0000000000400110 t helper\n0000000000600200 D g_greeting\n                 U printf\n0000000000400120 W weak_one\n",
    "address,name,comment,type\n0x400100,start_parser,\"entry, quoted\",int f(void)\n0x400110,helper,,\n4194592,decimal_addr,\"multi\nline\",\n",
];

pub fn for_target(target: &str, corpus_dirs: &[PathBuf]) -> Vec<Seed> {
    let mut seeds = match target {
        "native" | "real" => natives(corpus_dirs, false),
        "session" | "preview" => natives(corpus_dirs, true),
        "decode" => {
            // Selector byte, then code: the synthetic code of the in-tree
            // corpus for the four main architectures, and for every
            // selector a run of that code so each decoder has a seed.
            let mut seeds = Vec::new();
            for selector in 0..16u8 {
                let code: &[u8] = match selector {
                    0 => &corpus::X86_64_CODE,
                    1 => &corpus::I386_CODE,
                    2 => &corpus::AARCH64_CODE,
                    3 => &corpus::ARM_CODE,
                    _ => &corpus::AARCH64_CODE,
                };
                let mut bytes = vec![selector];
                for _ in 0..4 {
                    bytes.extend_from_slice(code);
                }
                seeds.push(Seed::new(format!("code:{selector}"), bytes));
            }
            seeds
        }
        "debuginfo" => {
            let mut seeds = fixtures(|bytes, name| {
                name.ends_with(".debug")
                    || name.ends_with(".pdb")
                    || (name.ends_with(".elf") && bytes.starts_with(b"\x7fELF"))
            });
            seeds.extend(crafted::debuginfo());
            seeds
        }
        "store" => {
            // File choice, damage, offset, data (see targets::store_files).
            let mut seeds = Vec::new();
            for file in 0..48u16 {
                for damage in 0..4u8 {
                    let mut bytes = file.to_le_bytes().to_vec();
                    bytes.push(damage);
                    bytes.extend(((file as u32) * 37).to_le_bytes());
                    bytes.extend_from_slice(&[0xff; 8]);
                    bytes.extend_from_slice(b"\x00\x00\x00\x80{\"a\":1}");
                    seeds.push(Seed::new(format!("store:{file}:{damage}"), bytes));
                }
            }
            seeds
        }
        "leb" => {
            // ULEB runs, then a two-node export trie (`_main` at +0x10),
            // then a bind opcode stream.
            let mut trie = vec![0x00, 0x01];
            trie.extend_from_slice(b"_main\0");
            trie.extend_from_slice(&[0x09, 0x02, 0x00, 0x10, 0x00]);
            vec![
                Seed::new("leb:runs", vec![0x7f, 0x80, 0x01, 0xff, 0xff, 0xff, 0xff, 0x0f, 0xe5, 0x8e, 0x26]),
                Seed::new("leb:long", [0x80u8; 12].iter().copied().chain([0x01]).collect()),
                Seed::new("trie:main", trie),
                Seed::new(
                    "bind:opcodes",
                    vec![0x11, 0x40, b'_', b'f', 0x00, 0x51, 0x72, 0x10, 0x90, 0x00],
                ),
            ]
        }
        "types_debug_elf" => {
            let mut seeds = fixtures(|bytes, _| bytes.starts_with(b"\x7fELF"));
            seeds.extend(crafted::debuginfo());
            seeds
        }
        "lzfse" => {
            let text = b"zword lzfse seed: the quick brown fox jumps over the lazy dog. ".repeat(64);
            let mut encoded = Vec::new();
            lzfse_rust::encode_bytes(&text, &mut encoded).expect("encoding the lzfse seed");
            let mut seeds = vec![
                Seed::new("lzfse:text", [vec![0u8], encoded.clone()].concat()),
                Seed::new("lzfse:bytes", [vec![3u8], encoded].concat()),
            ];
            seeds.extend(from_common("img4", corpus::img4_seeds()));
            seeds
        }
        "arm_decode" => vec![
            Seed::new("a64", [vec![0u8], corpus::AARCH64_CODE.repeat(8)].concat()),
            Seed::new("arm", [vec![1u8], corpus::ARM_CODE.repeat(8)].concat()),
            Seed::new("thumb", [vec![5u8], corpus::ARM_CODE.repeat(8)].concat()),
            Seed::new("armbe", [vec![2u8], corpus::ARM_CODE.repeat(8)].concat()),
        ],
        "xml_plist" => {
            let mut seeds = fixtures(|_, name| name.ends_with(".plist"));
            seeds.push(Seed::text(
                "plist:manifest",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>BuildIdentities</key><array><dict><key>Manifest</key><dict><key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kernelcache.release.x</string></dict><key>Digest</key><data>AAEC</data></dict></dict><key>ApBoardID</key><string>0x10</string><key>UniqueBuildID</key><integer>12</integer><true/><real>1.5</real><date>2024-01-01T00:00:00Z</date></dict></array></dict></plist>\n",
            ));
            seeds.push(Seed::text(
                "plist:xnu",
                "<dict><key ID=\"1\">CFBundleIdentifier</key><string ID=\"2\">com.apple.kpi</string><key>OSBundleLibraries</key><dict IDREF=\"1\"/><integer size=\"64\">0x10</integer></dict>",
            ));
            seeds
        }
        "source_rust" => [
            "pub fn main() { let x = foo::<u8>(1); println!(\"{x}\"); }\nimpl<T: Clone> S<T> { pub const fn new() -> Self { Self { a: 0 } } }\n",
            "mod a { pub mod b { pub(crate) struct C(u8); trait D { fn e(&self) -> impl Iterator<Item = u8> + '_; } } }\nmacro_rules! m { ($x:expr) => { $x + 1 }; }\n#[cfg(test)] mod tests { #[test] fn t() { assert!(r#\"raw\"# != \"\"); } }\n",
            "async fn f<'a>(x: &'a mut [u8]) -> Result<(), Box<dyn std::error::Error>> { loop { match x { [a, .., b] if *a > *b => break, _ => continue } } Ok(()) }\nunion U { a: u32, b: f32 }\nextern \"C\" { fn g(...); }\n",
        ]
        .iter()
        .enumerate()
        .map(|(index, text)| Seed::text(format!("rust:{index}"), text))
        .collect(),
        "zip_member" => from_common("zip", corpus::zip_seeds()),
        "demangle" => MANGLED
            .iter()
            .enumerate()
            .map(|(index, text)| Seed::text(format!("name:{index}"), text))
            .collect(),
        "interop" => INTEROP
            .iter()
            .enumerate()
            .map(|(index, text)| Seed::text(format!("interop:{index}"), text))
            .collect(),
        "firmware" => {
            let mut seeds = fixtures(|_, name| {
                name.ends_with(".xz") || name.ends_with(".pbzx") || name.ends_with(".aar")
            });
            for (prefix, family) in [
                ("img4", corpus::img4_seeds()),
                ("dmg", corpus::dmg_seeds()),
                ("hfs", corpus::hfs_seeds()),
                ("slb2", corpus::slb2_seeds()),
                ("macho", corpus::macho_seeds()),
                ("fileset", corpus::fileset_seeds()),
            ] {
                seeds.extend(from_common(prefix, family));
            }
            seeds.extend(crafted::firmware());
            seeds
        }
        name => match name.strip_prefix("fam-") {
            Some(family) => from_common(family, (checks::family_named(family).seeds)()),
            None => panic!("unknown target {name}"),
        },
    };
    for seed in &mut seeds {
        let mut annotated = seed.clone();
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            formats::annotate(&mut annotated)
        }))
        .is_ok()
        {
            *seed = annotated;
        }
    }
    assert!(!seeds.is_empty(), "target {target} has no seeds");
    seeds
}
