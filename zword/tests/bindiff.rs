//! `zword diff` on two synthetic builds made from one function list with
//! known edits: one function changed, one removed, one added, and every
//! address moved. The expected classification follows from the edits, not
//! from the tool's output.

mod common;

use std::{path::Path, process::Command};

use common::{Scratch, corpus};
use serde_json::Value;

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// One function: `mov edi, a; [call next]; add eax, b; ret`, so `a` is
/// the argument of the call, padded to 16
/// bytes with `int3`.
fn function(a: u32, b: u32, call: bool) -> Vec<u8> {
    let mut code = vec![0xbf];
    code.extend(a.to_le_bytes());
    if call {
        // Patched once the layout is known.
        code.extend([0xe8, 0, 0, 0, 0]);
    }
    code.push(0x05);
    code.extend(b.to_le_bytes());
    code.push(0xc3);
    code
}

/// Lay out `(name, body, calls the next named function)` and return the
/// code and the symbols.
fn build(functions: &[(&str, Vec<u8>, Option<&str>)]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut offsets = Vec::new();
    for (_, body, _) in functions {
        offsets.push(code.len() as u64);
        code.extend(body);
        while code.len() % 16 != 0 {
            code.push(0xcc);
        }
    }
    for (at, (_, body, callee)) in functions.iter().enumerate() {
        if let Some(callee) = callee {
            let target = functions
                .iter()
                .position(|(name, _, _)| name == callee)
                .unwrap();
            let call = body.iter().position(|byte| *byte == 0xe8).unwrap();
            let end = offsets[at] + call as u64 + 5;
            let relative = (offsets[target] as i64 - end as i64) as i32;
            let at = offsets[at] as usize + call + 1;
            code[at..at + 4].copy_from_slice(&relative.to_le_bytes());
        }
    }
    let symbols: Vec<(String, u64, u64)> = functions
        .iter()
        .zip(&offsets)
        .map(|((name, body, _), offset)| ((*name).to_owned(), *offset, body.len() as u64))
        .collect();
    corpus::elf64(EM_X86_64, &code, &symbols, Vec::new(), false).bytes
}

fn names() -> Vec<String> {
    (0..10).map(|i| format!("f{i}")).collect()
}

fn old_build() -> Vec<u8> {
    let names = names();
    let mut functions: Vec<(&str, Vec<u8>, Option<&str>)> = Vec::new();
    for i in 0..10 {
        let next = (i < 9).then(|| names[i + 1].as_str());
        functions.push((
            &names[i],
            function(0x1000 + 0x111 * i as u32, 0x2000 + i as u32, next.is_some()),
            next,
        ));
        if i == 5 {
            // gone: xor eax, eax; inc eax; imul eax, eax, 0x5555; ret
            functions.push((
                "gone",
                vec![0x31, 0xc0, 0xff, 0xc0, 0x69, 0xc0, 0x55, 0x55, 0, 0, 0xc3],
                None,
            ));
        }
    }
    build(&functions)
}

fn new_build() -> Vec<u8> {
    let names = names();
    // fresh: push rbx; mov ebx, 0x7777; shl ebx, 3; pop rbx; ret
    let mut functions: Vec<(&str, Vec<u8>, Option<&str>)> = vec![(
        "fresh",
        vec![0x53, 0xbb, 0x77, 0x77, 0, 0, 0xc1, 0xe3, 3, 0x5b, 0xc3],
        None,
    )];
    for i in 0..10 {
        let next = (i < 9).then(|| names[i + 1].as_str());
        let a = if i == 3 {
            0x9999
        } else {
            0x1000 + 0x111 * i as u32
        };
        functions.push((
            &names[i],
            function(a, 0x2000 + i as u32, next.is_some()),
            next,
        ));
    }
    build(&functions)
}

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| panic!("{error}: {stdout}"))
}

fn names_of(rows: &Value, side: &str) -> Vec<String> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let row = if side.is_empty() { row } else { &row[side] };
            row["name"].as_str().unwrap_or("?").to_owned()
        })
        .collect()
}

#[test]
fn a_synthetic_pair_is_classified_as_built() {
    let scratch = std::env::temp_dir().join(format!("zword-bindiff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let (old, new) = (scratch.join("old.elf"), scratch.join("new.elf"));
    std::fs::write(&old, old_build()).unwrap();
    std::fs::write(&new, new_build()).unwrap();
    let store = scratch.join("store");
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
    let budget = ["--budget-ms", "600000"];

    let summary = zword(&store, &[&["diff", old, new][..], &budget].concat());
    // The fixture's function index reports undecoded bytes, so the diff
    // says partial and lists that cause.
    assert!(
        matches!(summary["status"].as_str(), Some("complete" | "partial")),
        "{summary}"
    );
    let counts = &summary["counts"];
    assert_eq!(counts["matched"], 10, "{summary}");
    assert_eq!(counts["identical"], 9, "{summary}");
    assert_eq!(counts["changed"], 1, "{summary}");
    assert_eq!(counts["added"], 1, "{summary}");
    assert_eq!(counts["removed"], 1, "{summary}");
    assert_eq!(counts["by_basis"]["name"], 10, "{summary}");
    assert_eq!(names_of(&summary["most_changed"], "old"), ["f3"]);
    let changes = &summary["most_changed"][0]["changes"];
    assert!(
        changes.as_array().unwrap().contains(&"instructions".into())
            && changes.as_array().unwrap().contains(&"constants".into()),
        "{changes}"
    );
    let added = zword(
        &store,
        &[&["diff", old, new, "--view", "added"][..], &budget].concat(),
    );
    assert_eq!(names_of(&added["rows"], ""), ["fresh"]);
    let removed = zword(
        &store,
        &[&["diff", old, new, "--view", "removed"][..], &budget].concat(),
    );
    assert_eq!(names_of(&removed["rows"], ""), ["gone"]);
    // Paging over identical pairs.
    let page = zword(
        &store,
        &[
            &[
                "diff",
                old,
                new,
                "--view",
                "identical",
                "--limit",
                "4",
                "--offset",
                "8",
            ][..],
            &budget,
        ]
        .concat(),
    );
    assert_eq!(page["total"], 9);
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page["next_offset"], Value::Null);

    // Without names the same pairs are found from code and structure.
    let blind = zword(
        &store,
        &[
            &["diff", old, new, "--no-names", "--view", "changed"][..],
            &budget,
        ]
        .concat(),
    );
    assert_eq!(blind["counts"]["matched"], 10, "{blind}");
    assert_eq!(blind["counts"]["added"], 1, "{blind}");
    assert_eq!(blind["counts"]["removed"], 1, "{blind}");
    assert_eq!(blind["counts"]["by_basis"].get("name"), None, "{blind}");
    let row = &blind["rows"][0];
    assert_eq!(
        (row["old"]["name"].as_str(), row["new"]["name"].as_str()),
        (Some("f3"), Some("f3"))
    );
    assert_eq!(row["basis"], "structure", "{row}");
    assert_ne!(blind["diff_id"], summary["diff_id"]);

    // The detail of the changed pair.
    let pair = zword(
        &store,
        &[
            &["diff", old, new, "--view", "pair", "--function", "f3"][..],
            &budget,
        ]
        .concat(),
    );
    assert_eq!(pair["pair"]["old"]["name"], "f3", "{pair}");
    let constants = &pair["code"]["constants"];
    assert_eq!(constants["added"]["items"][0], "0x9999", "{pair}");
    assert_eq!(constants["removed"]["items"][0], "0x1333", "{pair}");
    assert_eq!(pair["code"]["calls"]["added"]["total"], 0, "{pair}");
    assert_eq!(pair["code"]["blocks"]["changed_total"], 1, "{pair}");
    let lines = &pair["pseudocode_diff"];
    assert_eq!(lines["equal"], false, "{pair}");
    assert!(lines["lines_added"].as_u64().unwrap() >= 1, "{pair}");
    // Calls read as the pair's name, not an address.
    let text: Vec<&str> = lines["hunk_lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| line["text"].as_str())
        .collect();
    assert!(text.iter().all(|line| !line.contains("sub_")), "{text:?}");
    // An identical pair diffs to no lines.
    let same = zword(
        &store,
        &[
            &["diff", old, new, "--view", "pair", "--function", "f5"][..],
            &budget,
        ]
        .concat(),
    );
    assert_eq!(same["pseudocode_diff"]["equal"], true, "{same}");
    // A removed function is not paired.
    let gone = zword(
        &store,
        &[
            &["diff", old, new, "--view", "pair", "--function", "gone"][..],
            &budget,
        ]
        .concat(),
    );
    assert_eq!(gone["status"], "not_found");
    assert_eq!(gone["where"], "removed");

    // Another architecture is unsupported.
    let other = scratch.join("a64.elf");
    std::fs::write(
        &other,
        corpus::elf64(EM_AARCH64, &corpus::AARCH64_CODE, &[], Vec::new(), false).bytes,
    )
    .unwrap();
    let mixed = zword(
        &store,
        &[&["diff", old, other.to_str().unwrap()][..], &budget].concat(),
    );
    assert_eq!(mixed["status"], "unsupported", "{mixed}");
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn an_address_gap_does_not_pair_unrelated_aarch64_functions() {
    // The former routine loops over its input. Its replacement occupies the
    // same gap between two shared symbols, but computes a different result
    // with straight-line arithmetic.
    let retired = [
        0x72001008, 0x540001e0, 0x52800009, 0x52800020, 0x5282a96a, 0x52872b4b, 0x0b00080c,
        0x4a09018c, 0x7200001f, 0x1a8a016d, 0x0b0d000d, 0x0b0d0180, 0x11000529, 0x6b09011f,
        0x54ffff01, 0xd65f03c0, 0x52800020, 0xd65f03c0,
    ];
    let introduced = [
        0x52852028, 0x0b080008, 0x0b081d09, 0x4a080128, 0x52832029, 0x4ac84d28, 0x4a400409,
        0x528468aa, 0x1b0a2128, 0x528b4d49, 0x5290c52a, 0x5284e92b, 0x6b09011f, 0x1a8a8169,
        0x0b080120, 0xd65f03c0,
    ];
    let build_gap = |middle_name: &str, middle: &[u32], mov: u32| {
        let changed = [
            0x531d7008, mov, 0x4b000108, 0x0b090108, 0x4a400d00, 0xd65f03c0,
        ];
        let anchor = [
            0x531c6c08, 0x4a400d08, 0x52905289, 0x72a008c9, 0x4a090100, 0xd65f03c0,
        ];
        let mut code = Vec::new();
        let mut symbols = Vec::new();
        for (name, body) in [
            ("changed", changed.as_slice()),
            (middle_name, middle),
            ("after_anchor", anchor.as_slice()),
        ] {
            symbols.push((name.to_owned(), code.len() as u64, (body.len() * 4) as u64));
            code.extend(
                body.iter()
                    .flat_map(|instruction| instruction.to_le_bytes()),
            );
        }
        corpus::elf64(EM_AARCH64, &code, &symbols, Vec::new(), false).bytes
    };
    let scratch = Scratch::new("diff-aarch64-gap");
    let old = scratch.file("old.elf", &build_gap("retired", &retired, 0x528a4569));
    let new = scratch.file("new.elf", &build_gap("introduced", &introduced, 0x529626e9));
    let store = scratch.path().join("store");
    let listing = |view| {
        zword(
            &store,
            &[
                "diff",
                old.to_str().unwrap(),
                new.to_str().unwrap(),
                "--view",
                view,
                "--budget-ms",
                "600000",
            ],
        )
    };
    let changed = listing("changed");
    assert_eq!(names_of(&changed["rows"], "old"), ["changed"], "{changed}");
    assert_eq!(names_of(&changed["rows"], "new"), ["changed"], "{changed}");
    assert_eq!(names_of(&listing("removed")["rows"], ""), ["retired"]);
    assert_eq!(names_of(&listing("added")["rows"], ""), ["introduced"]);
}

#[test]
fn concurrent_first_calls_publish_one_diff() {
    let scratch = std::env::temp_dir().join(format!("zword-bindiff-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let (old, new) = (scratch.join("old.elf"), scratch.join("new.elf"));
    std::fs::write(&old, old_build()).unwrap();
    std::fs::write(&new, new_build()).unwrap();
    let store = scratch.join("store");
    let children: Vec<_> = (0..4)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_zword"))
                .args(["diff", old.to_str().unwrap(), new.to_str().unwrap()])
                .args(["--budget-ms", "600000", "--store"])
                .arg(&store)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let answers: Vec<Value> = children
        .into_iter()
        .map(|child| {
            let output = child.wait_with_output().unwrap();
            serde_json::from_slice(&output.stdout).unwrap_or(Value::Null)
        })
        .collect();
    // A racing import may lose; every answer that ran agrees.
    let finished: Vec<&Value> = answers
        .iter()
        .filter(|a| matches!(a["status"].as_str(), Some("complete" | "partial")))
        .collect();
    assert!(!finished.is_empty(), "{answers:?}");
    for answer in &finished {
        assert_eq!(answer["diff_id"], finished[0]["diff_id"]);
        assert_eq!(answer["counts"], finished[0]["counts"]);
    }
    // A later call reads the published diff.
    let again = zword(
        &store,
        &[
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--budget-ms",
            "600000",
        ],
    );
    assert_eq!(again["diff_id"], finished[0]["diff_id"]);
    let _ = std::fs::remove_dir_all(&scratch);
}
