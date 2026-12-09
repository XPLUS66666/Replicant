//! Code search over hand-assembled images: expected addresses and offsets
//! are the literals documented in `common/native_fixtures.rs` or derived here
//! from the bytes written, not from the tool's output.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::Value;
use zword::{
    lookup::{self, OpenedImage},
    native_view::ImageSource,
    onecall::{self, Budget, Detail, FunctionListing, Session},
    search::{self, ByteSearch, ConstSearch, InsnSearch, Paging, Scope},
    store,
};

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn import(root: &Path, bytes: &[u8]) -> String {
    let path = fixtures::write(root, bytes);
    store::snapshot_input(&path, root, 1 << 24)
        .unwrap()
        .binary_id
}

/// Run `task` with a session on `binary_id`.
fn with_session<T>(root: &Path, binary_id: &str, task: impl FnOnce(&Session<'_>) -> T) -> T {
    let open = || -> Result<(PathBuf, OpenedImage)> {
        let snapshot = store::open_snapshot(root, binary_id)?;
        let image =
            lookup::open_image(&snapshot, |path| ImageSource::resolve_in_store(root, path))?;
        Ok((snapshot, image))
    };
    let mut session = Session::new(root, binary_id, &open);
    session.budget = Budget::new(Some(60_000));
    task(&session)
}

fn paging(limit: usize) -> Paging {
    Paging {
        cursor: None,
        limit,
        detail: Detail::Full,
        build_functions: false,
        ..Paging::default()
    }
}

fn addresses(reply: &Value) -> Vec<String> {
    reply["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["address"].as_str().unwrap_or("null").to_owned())
        .collect()
}

#[test]
fn bytes_are_found_by_address_offset_and_section() {
    let scratch = fixtures::Scratch::new("search-bytes");
    let id = import(&scratch.0, &fixtures::elf64());
    let reply = with_session(&scratch.0, &id, |session| {
        search::search_bytes(
            session,
            &ByteSearch {
                // "Hello, z" with a masked nibble and a wildcard byte.
                pattern: "48 65 6c 6c 6? 2c ?? 7a".into(),
                scope: Scope::Mapped,
                paging: paging(8),
            },
        )
    })
    .unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["total"], 1);
    let hit = &reply["hits"][0];
    assert_eq!(hit["address"], "0x600200");
    assert_eq!(hit["file_offset"], 0x200);
    assert_eq!(hit["section"], ".rodata");
    assert_eq!(hit["bytes"], "48 65 6c 6c 6f 2c 20 7a");

    // .comment is not mapped: only scope file finds it, with no address.
    let comment = |scope: Scope| {
        with_session(&scratch.0, &id, |session| {
            search::search_bytes(
                session,
                &ByteSearch {
                    pattern: "47 43 43 3a".into(),
                    scope,
                    paging: paging(8),
                },
            )
        })
        .unwrap()
    };
    assert_eq!(comment(Scope::Mapped)["total"], 0);
    let file = comment(Scope::File);
    assert_eq!(file["total"], 1);
    assert_eq!(file["hits"][0]["file_offset"], 0x2c0);
    assert!(file["hits"][0]["address"].is_null());
    // A section scope and an address range.
    let section = comment(Scope::Section(".comment".into()));
    assert_eq!(section["total"], 1);
    let range = with_session(&scratch.0, &id, |session| {
        search::search_bytes(
            session,
            &ByteSearch {
                pattern: "c3".into(),
                scope: Scope::Range(0x400100, 0x400108),
                paging: paging(8),
            },
        )
    })
    .unwrap();
    assert_eq!(addresses(&range), ["0x400107"]);
}

#[test]
fn pages_cover_every_match_once() {
    let scratch = fixtures::Scratch::new("search-pages");
    let bytes = fixtures::elf64();
    let id = import(&scratch.0, &bytes);
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut total = None;
    for _ in 0..1000 {
        let reply = with_session(&scratch.0, &id, |session| {
            search::search_bytes(
                session,
                &ByteSearch {
                    pattern: "00".into(),
                    scope: Scope::File,
                    paging: Paging {
                        cursor: cursor.clone(),
                        ..paging(7)
                    },
                },
            )
        })
        .unwrap();
        total = reply["total"].as_u64();
        for hit in reply["hits"].as_array().unwrap() {
            seen.push(hit["file_offset"].as_u64().unwrap());
        }
        match reply["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let expected: Vec<u64> = (0..bytes.len() as u64)
        .filter(|at| bytes[*at as usize] == 0)
        .collect();
    assert_eq!(seen, expected);
    assert_eq!(total, Some(expected.len() as u64));
}

#[test]
fn instruction_sequences_and_named_targets() {
    let scratch = fixtures::Scratch::new("search-insns");
    let id = import(&scratch.0, &fixtures::elf64());
    // main: lea rax, [rip+0x2000f9]; ret (addresses 0x600200).
    let reply = with_session(&scratch.0, &id, |session| {
        search::search_instructions(
            session,
            &InsnSearch {
                pattern: "lea rax, mem:addr=0x600200; ret".into(),
                source: search::CodeSource::Linear,
                section: None,
                paging: Paging {
                    build_functions: true,
                    ..paging(8)
                },
            },
        )
    })
    .unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(addresses(&reply), ["0x400100"]);
    let hit = &reply["hits"][0];
    assert_eq!(hit["reached"], "linear_scan");
    assert_eq!(hit["function"]["address"], "0x400100");
    assert_eq!(hit["function"]["name"], "main");
    assert_eq!(reply["functions"]["state"], "built");
    // An unknown mnemonic or architecture-foreign register is an error.
    let error = with_session(&scratch.0, &id, |session| {
        search::search_instructions(
            session,
            &InsnSearch {
                pattern: "movz x0, imm".into(),
                ..InsnSearch::default()
            },
        )
    });
    assert!(error.is_err());
}

/// ELF64 AArch64 executable: one R+X segment at 0x1000.
fn a64_elf(words: &[u32]) -> Vec<u8> {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut bytes = fixtures::elf64_code(&code);
    bytes[18..20].copy_from_slice(&183_u16.to_le_bytes());
    bytes
}

#[test]
fn aarch64_code_constants_use_the_declared_function_over_a_mapping_symbol() {
    let scratch = fixtures::Scratch::new("search-a64-mapping-name");
    let entry = 0x400100;
    for has_function_symbol in [true, false] {
        let mut bytes = fixtures::elf64();
        bytes[18..20].copy_from_slice(&183_u16.to_le_bytes());
        let code: Vec<_> = [0xd290_6400_u32, 0xf2bd_b700, 0xd65f_03c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        bytes[0x100..0x10c].copy_from_slice(&code);
        bytes[0x110..0x114].copy_from_slice(&0xd65f_03c0_u32.to_le_bytes());

        // .symtab: LOCAL NOTYPE mapping and GLOBAL NOTYPE alias at entry.
        // GLOBAL FUNC either declares the same entry or names a later routine.
        let function_address = if has_function_symbol {
            entry
        } else {
            entry + 0x10
        };
        let symbol_table = [
            fixtures::elf64_symbol(1, 0, 1, entry, 0),
            fixtures::elf64_symbol(6, 0x10, 1, entry, 0),
            fixtures::elf64_symbol(
                16,
                0x12,
                1,
                function_address,
                4 + 8 * u64::from(has_function_symbol),
            ),
        ];
        for (slot, symbol) in bytes[0x318..0x360].chunks_exact_mut(24).zip(symbol_table) {
            slot.copy_from_slice(&symbol);
        }
        let strings = b"\0$x.0\0asm_alias\0report_magic\0";
        bytes[0x360..0x3c0].fill(0);
        bytes[0x360..0x360 + strings.len()].copy_from_slice(strings);
        bytes[0x3c0..0x420].fill(0);
        let binary_id = import(&scratch.0, &bytes);
        let name = has_function_symbol.then_some("report_magic");

        for build_functions in [true, false] {
            with_session(&scratch.0, &binary_id, |session| {
                let reply = search::search_constants(
                    session,
                    &ConstSearch {
                        value: Some("0xedb88320".into()),
                        source: search::CodeSource::Linear,
                        place: Some("code".into()),
                        paging: Paging {
                            build_functions,
                            ..paging(4)
                        },
                        ..ConstSearch::default()
                    },
                )
                .unwrap();
                assert_eq!(reply["total"], 1, "{reply}");
                let hit = &reply["hits"][0];
                assert_eq!(hit["function"]["address"], "0x400100");
                assert_eq!(hit["function"]["name"].as_str(), name);
                assert_eq!(hit["instructions"][0]["bytes"], "00 64 90 d2");
                assert_eq!(hit["instructions"][1]["bytes"], "00 b7 bd f2");

                let at = onecall::function_at(session, entry).unwrap();
                assert_eq!(at["match"], "entry");
                assert_eq!(at["function"]["name"].as_str(), name);
                assert!(
                    at["function"]["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|alias| alias == "$x.0")
                );
                let list = onecall::list_functions(
                    session,
                    &FunctionListing {
                        from: Some(entry),
                        limit: 1,
                        ..FunctionListing::default()
                    },
                )
                .unwrap();
                assert_eq!(list["functions"][0]["address"], "0x400100");
                assert_eq!(list["functions"][0]["name"].as_str(), name);
            });
        }
    }
}

#[test]
fn constants_in_code_immediates_built_values_and_page_addresses() {
    let scratch = fixtures::Scratch::new("search-const");
    // x86-64: mov eax, 0xedb88320; ret
    let x86 = import(
        &scratch.0,
        &fixtures::elf64_code(&[0xb8, 0x20, 0x83, 0xb8, 0xed, 0xc3]),
    );
    let by_name = with_session(&scratch.0, &x86, |session| {
        search::search_constants(
            session,
            &ConstSearch {
                name: Some("crc32".into()),
                source: search::CodeSource::Linear,
                paging: paging(8),
                ..ConstSearch::default()
            },
        )
    })
    .unwrap();
    assert_eq!(by_name["total"], 1, "{by_name}");
    let hit = &by_name["hits"][0];
    assert_eq!(hit["address"], "0x1000");
    assert_eq!(hit["kind"], "immediate");
    assert_eq!(hit["width"], 32);
    assert_eq!(hit["label"]["name"], "crc32");
    assert_eq!(hit["label"]["form"], "polynomial_reflected");

    // AArch64 at 0x1000: movz x0, #0x8320; movk x0, #0xedb8, lsl #16;
    // adrp x1, 0x2000; add x1, x1, #0x10; ret.
    let a64 = import(
        &scratch.0,
        &a64_elf(&[
            0xd290_6400,
            0xf2bd_b700,
            0xb000_0001,
            0x9100_4021,
            0xd65f_03c0,
        ]),
    );
    let value = |value: &str| {
        with_session(&scratch.0, &a64, |session| {
            search::search_constants(
                session,
                &ConstSearch {
                    value: Some(value.into()),
                    source: search::CodeSource::Linear,
                    paging: paging(8),
                    ..ConstSearch::default()
                },
            )
        })
        .unwrap()
    };
    let built = value("0xedb88320");
    assert_eq!(built["total"], 1, "{built}");
    assert_eq!(built["hits"][0]["kind"], "materialized");
    assert_eq!(built["hits"][0]["address"], "0x1000");
    assert_eq!(
        built["hits"][0]["instructions"].as_array().unwrap().len(),
        2
    );
    let address = value("0x2010");
    assert_eq!(address["total"], 1, "{address}");
    assert_eq!(address["hits"][0]["kind"], "address");
    assert_eq!(address["hits"][0]["address"], "0x1008");
    // The page alone is not reported as the address.
    assert_eq!(value("0x2000")["total"], 0);
}

/// Dogfood 4, Q9: gofmt builds 0xedb88320 in an X register as
/// `mov x1, #-0x7ce0` (movn) then `movk x1, #0xedb8, lsl #16`, a 64-bit
/// value of 0xffff_ffff_edb8_8320. The search found nothing and said
/// `complete`. Every width and sign form is found, by the scan and by the
/// index, and the x86-64 sign-extended immediate form too.
#[test]
fn constants_built_sign_extended_in_a_wide_register_are_found() {
    let scratch = fixtures::Scratch::new("search-const-sext");
    // 0x1000 movz x0, #0x8320; 0x1004 movk x0, #0xedb8, lsl #16
    // 0x1008 movn x1, #0x7cdf;  0x100c movk x1, #0xedb8, lsl #16
    // 0x1010 movn w2, #0x7cdf;  0x1014 movk w2, #0xedb8, lsl #16
    // 0x1018 ret
    let a64 = import(
        &scratch.0,
        &a64_elf(&[
            0xd290_6400,
            0xf2bd_b700,
            0x928f_9be1,
            0xf2bd_b701,
            0x128f_9be2,
            0x72bd_b702,
            0xd65f_03c0,
        ]),
    );
    let search = |id: &str, value: Option<&str>, name: Option<&str>, index| {
        with_session(&scratch.0, id, |session| {
            search::search_constants(
                session,
                &ConstSearch {
                    value: value.map(Into::into),
                    name: name.map(Into::into),
                    source: search::CodeSource::Linear,
                    paging: Paging { index, ..paging(8) },
                    ..ConstSearch::default()
                },
            )
        })
        .unwrap()
    };
    for index in [search::index::IndexUse::Off, search::index::IndexUse::Build] {
        for (value, name) in [(Some("0xedb88320"), None), (None, Some("crc32"))] {
            let reply = search(&a64, value, name, index);
            assert_eq!(reply["status"], "complete", "{reply}");
            assert_eq!(
                addresses(&reply),
                ["0x1000", "0x1008", "0x1010"],
                "{index:?} {reply}"
            );
            for hit in reply["hits"].as_array().unwrap() {
                assert_eq!(hit["kind"], "materialized", "{hit}");
                assert_eq!(hit["instructions"].as_array().unwrap().len(), 2);
            }
        }
        // The full 64-bit value and the negative 32-bit spelling find the
        // sign-extended chain too; the 64-bit spelling does not find the
        // zero-extended one.
        let wide = search(&a64, Some("0xffffffffedb88320"), None, index);
        assert_eq!(addresses(&wide), ["0x1008"], "{wide}");
        let negative = search(&a64, Some("-0x12477ce0"), None, index);
        assert_eq!(addresses(&negative), ["0x1008", "0x1010"], "{negative}");
    }
    // x86-64: mov rcx, 0xffffffffedb88320 (sign-extended imm32);
    // movabs rdx, 0xffffffffedb88320; ret.
    let x86 = import(
        &scratch.0,
        &fixtures::elf64_code(&[
            0x48, 0xc7, 0xc1, 0x20, 0x83, 0xb8, 0xed, // mov rcx, imm32
            0x48, 0xba, 0x20, 0x83, 0xb8, 0xed, 0xff, 0xff, 0xff, 0xff, // movabs rdx
            0xc3,
        ]),
    );
    for index in [search::index::IndexUse::Off, search::index::IndexUse::Build] {
        let reply = search(&x86, Some("0xedb88320"), None, index);
        assert_eq!(addresses(&reply), ["0x1000", "0x1007"], "{index:?} {reply}");
    }
}

#[test]
fn a_relocatable_object_has_no_linear_instructions_to_place() {
    let scratch = fixtures::Scratch::new("search-relocatable");
    // The fixture's sections are data; make `.rodata.a` (section header 1
    // at 0x440, flags at +8) SHF_ALLOC | SHF_EXECINSTR.
    let mut object = fixtures::elf64_relocatable();
    object[0x448..0x450].copy_from_slice(&6_u64.to_le_bytes());
    let id = import(&scratch.0, &object);
    let reply = with_session(&scratch.0, &id, |session| {
        search::search_instructions(
            session,
            &InsnSearch {
                pattern: "ret".into(),
                source: search::CodeSource::Linear,
                section: None,
                paging: paging(8),
            },
        )
    })
    .unwrap();
    assert_eq!(reply["status"], "unsupported", "{reply}");
    let bytes = with_session(&scratch.0, &id, |session| {
        search::search_bytes(
            session,
            &ByteSearch {
                pattern: "c3".into(),
                scope: Scope::File,
                paging: paging(8),
            },
        )
    })
    .unwrap();
    assert_eq!(bytes["status"], "complete", "{bytes}");
}

#[test]
fn hostile_images_give_answers_or_errors_not_panics() {
    let scratch = fixtures::Scratch::new("search-hostile");
    let mut inputs = Vec::new();
    for seed in [fixtures::elf64(), fixtures::pe64(), fixtures::macho64()] {
        inputs.extend(fixtures::mutations(&seed, 0x60).into_iter().step_by(3));
    }
    inputs.push(Vec::new());
    inputs.push(vec![0x7f, b'E', b'L', b'F']);
    for bytes in inputs {
        let path = fixtures::write(&scratch.0, &bytes);
        let Ok(snapshot) = store::snapshot_input(&path, &scratch.0, 1 << 24) else {
            continue;
        };
        let id = snapshot.binary_id;
        with_session(&scratch.0, &id, |session| {
            let small = Paging {
                limit: 3,
                ..paging(3)
            };
            for reply in [
                search::search_bytes(
                    session,
                    &ByteSearch {
                        pattern: "00 ?? ff".into(),
                        scope: Scope::Mapped,
                        paging: small.clone(),
                    },
                ),
                search::search_instructions(
                    session,
                    &InsnSearch {
                        pattern: "* reg; ret".into(),
                        source: search::CodeSource::Linear,
                        section: None,
                        paging: small.clone(),
                    },
                ),
                search::search_constants(
                    session,
                    &ConstSearch {
                        value: Some("0".into()),
                        source: search::CodeSource::Linear,
                        paging: small.clone(),
                        ..ConstSearch::default()
                    },
                ),
            ]
            .into_iter()
            .flatten()
            {
                let status = reply["status"].as_str().unwrap_or("");
                assert!(
                    ["complete", "partial", "unsupported", "failed"].contains(&status),
                    "{reply}"
                );
                if let Some(hits) = reply["hits"].as_array() {
                    assert!(hits.len() <= 3);
                }
            }
        });
    }
}
