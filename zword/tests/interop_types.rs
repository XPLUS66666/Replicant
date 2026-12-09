//! Prototypes of a Ghidra export reach `decompile` through the `zword` CLI,
//! labelled as imported; saved types a user or a debug file stated are never
//! replaced; prototypes with unknown types stay text; and a binary without
//! imports gets none of the import fields.
//!
//! The XML here is hand-written in the shape Ghidra's XML exporter writes
//! (the real exports are checked in `docs/coming-from-ghidra.md`).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn run(store: &Path, args: &[&str]) -> Value {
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
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

fn fixture(into: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/types/dwarf/c_gcc_dwarf4_O0.elf");
    std::fs::create_dir_all(into).unwrap();
    let target = into.join(source.file_name().unwrap());
    std::fs::copy(&source, &target).unwrap();
    target
}

/// A Ghidra export of the fixture: `process` (0x1175) renamed and typed by
/// its user with Ghidra's spellings, `other` typed with a type the file
/// does not define, and a function start zword's index does not have.
fn ghidra_xml(binary_id: &str, other: &str, prototype: &str) -> String {
    let other = other.trim_start_matches("0x");
    format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="c_gcc_dwarf4_O0.elf">
  <DATATYPES>
    <STRUCTURE NAME="node" NAMESPACE="/a.c" SIZE="0x18">
      <MEMBER OFFSET="0x0" DATATYPE="node *" DATATYPE_NAMESPACE="/a.c" NAME="next" SIZE="0x8" />
    </STRUCTURE>
    <TYPE_DEF NAME="node_t" NAMESPACE="/a.c" DATATYPE="node" DATATYPE_NAMESPACE="/a.c" />
    <TYPE_DEF NAME="twice" NAMESPACE="/a.c" DATATYPE="int" DATATYPE_NAMESPACE="/" />
    <TYPE_DEF NAME="twice" NAMESPACE="/b.c" DATATYPE="char" DATATYPE_NAMESPACE="/" />
  </DATATYPES>
  <COMMENTS><COMMENT ADDRESS="1175" TYPE="plate">walks the list</COMMENT></COMMENTS>
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <SYMBOL_TABLE><SYMBOL ADDRESS="1175" NAME="process_nodes" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="1175" NAME="process_nodes" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="{other}" NAME="FUN_{other}" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>int FUN_{other}(HWND__ * window, twice value)</TYPEINFO_CMT>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="1176" NAME="inner" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>int inner(int a)</TYPEINFO_CMT>
    </FUNCTION>
  </FUNCTIONS>
</PROGRAM>"#
    )
}

const PROTOTYPE: &str = "int process_nodes(node_t * n, uint count, char * label)";

fn write(path: &Path, text: &str) -> String {
    std::fs::write(path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

fn entry(store: &Path, id: &str, kind: &str, address: &str) -> Value {
    let listed = run(
        store,
        &[
            "annotations",
            id,
            "--kind",
            kind,
            "--address",
            address,
            "--full",
        ],
    );
    listed["entries"][0].clone()
}

#[test]
fn an_imported_prototype_is_applied_and_labelled() {
    let scratch = fixtures::Scratch::new("interop-types-apply");
    let store = scratch.0.join("store");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let plain = run(&store, &["decompile", elf, "process"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain_text = plain["pseudocode"].as_str().unwrap().to_owned();
    assert_eq!(plain["address"], "0x1175");
    let other = run(&store, &["decompile", &id, "main"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let xml = write(
        &scratch.0.join("export.xml"),
        &ghidra_xml(&id, &other, PROTOTYPE),
    );

    let dry = run(&store, &["interop-import", &id, &xml, "--dry-run"]);
    assert_eq!(dry["status"], "dry_run", "{dry:#}");
    assert_eq!(dry["would_write"]["type.function_signature"], 1, "{dry:#}");
    let imported = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(imported["verification"]["recorded_sha256"], "match");
    let types = &imported["types"];
    assert_eq!(types["mode"], "apply", "{imported:#}");
    assert_eq!(types["source"], "imported");
    assert_eq!(types["origin"]["format"], "ghidra_xml");
    assert_eq!(types["prototypes"]["stated"], 3, "{imported:#}");
    assert_eq!(types["prototypes"]["promoted"], 1);
    assert_eq!(types["prototypes"]["kept_as_text"], 2);
    // A signature is saved only where zword has a function to show it on.
    assert_eq!(imported["skipped"]["type_no_function"], 1, "{imported:#}");
    assert_eq!(
        imported["skipped_examples"]["type_no_function"][0]["address"],
        "0x1176"
    );
    // node (the struct, printed bare), node_t and uint.
    assert_eq!(types["typedefs_from_file"], 3, "{imported:#}");
    assert_eq!(imported["written"]["type.function_signature"], 1);
    assert_eq!(imported["written"]["type.typedef"], 3);
    assert_eq!(imported["written"]["interop.prototype"], 3);
    // The unknown type is reported with the text, and not guessed.
    assert_eq!(imported["skipped"]["type_unknown"], 1, "{imported:#}");
    let example = &imported["skipped_examples"]["type_unknown"][0];
    assert_eq!(example["address"], other.as_str(), "{imported:#}");
    assert!(
        example["why"].as_str().unwrap().contains("HWND__"),
        "{example}"
    );
    assert!(
        example["prototype"]
            .as_str()
            .unwrap()
            .contains("HWND__ * window"),
        "{example}"
    );
    let kept = entry(&store, &id, "interop.prototype", &other);
    assert!(
        kept["value"]["c"].as_str().unwrap().contains("HWND__"),
        "the text stays stored: {kept}"
    );
    assert_eq!(
        entry(&store, &id, "type.function_signature", &other),
        Value::Null,
        "nothing is saved as a type for it"
    );

    let saved = entry(&store, &id, "type.function_signature", "0x1175");
    assert_eq!(saved["value"]["source"], "imported", "{saved}");
    assert_eq!(saved["value"]["from"], "ghidra_xml");
    assert_eq!(saved["value"]["origin"]["format"], "ghidra_xml");
    assert_eq!(
        saved["value"]["origin"]["file_sha256"],
        imported["origin"]["sha256"]
    );
    assert_eq!(saved["value"]["stated"], PROTOTYPE);
    assert_eq!(saved["author"], imported["author"]);

    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process_nodes(node_t *n, uint count, char *label)"),
        "{text}"
    );
    assert_eq!(text.lines().count(), plain_text.lines().count());
    let shown = &typed["types"];
    assert_eq!(shown["applied"], true, "{typed:#}");
    assert_eq!(shown["signature"]["source"], "imported", "{typed:#}");
    assert_eq!(shown["signature"]["from"], "ghidra_xml");
    assert_eq!(shown["signature"]["header_rewritten"], true);
    assert_eq!(shown["signature"]["origin"]["format"], "ghidra_xml");
    assert!(
        shown["imported_note"]
            .as_str()
            .unwrap()
            .contains("neither observed nor inferred"),
        "{typed:#}"
    );
    assert!(
        shown["types_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["name"] == "typedef node_t" && row["source"] == "imported"),
        "{typed:#}"
    );
    // The Ghidra-supplied name and comment say where they came from.
    let function = &typed["annotations"]["function"];
    assert_eq!(function["name"], "process_nodes", "{typed:#}");
    assert_eq!(function["name_source"], "imported", "{typed:#}");
    assert_eq!(function["name_origin"]["format"], "ghidra_xml");
    assert_eq!(function["name_origin"]["file_name"], "export.xml");
    assert_eq!(function["comment"], "walks the list");
    assert_eq!(function["comment_source"], "imported");
    assert_eq!(typed["annotations"]["imports"]["count"], 1, "{typed:#}");
    assert_eq!(
        typed["annotations"]["imports"]["files"][0]["format"],
        "ghidra_xml"
    );
    // Without types and annotations, the stored text.
    let bare = run(
        &store,
        &[
            "decompile",
            &id,
            "process",
            "--no-types",
            "--no-annotations",
        ],
    );
    assert_eq!(bare["pseudocode"].as_str().unwrap(), plain_text);

    // The same file again changes nothing.
    let again = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(again["status"], "unchanged", "{again:#}");

    // A name typed here afterwards is a hand annotation again.
    let renamed = run(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "function_name",
            "--address",
            "0x1175",
            "--value",
            "walk_list",
        ],
    );
    assert_eq!(renamed["status"], "applied", "{renamed}");
    let after = run(&store, &["decompile", &id, "process"]);
    let function = &after["annotations"]["function"];
    assert_eq!(function["name"], "walk_list");
    assert_eq!(function["name_source"], Value::Null, "{after:#}");
    assert_eq!(function["comment_source"], "imported");

    // types text keeps prototypes as text only.
    let (fresh, _) = (scratch.0.join("store-text"), ());
    run(&fresh, &["decompile", elf, "process"]);
    let text_only = run(&fresh, &["interop-import", &id, &xml, "--types", "text"]);
    assert_eq!(text_only["status"], "applied", "{text_only:#}");
    assert_eq!(text_only["types"]["mode"], "text");
    assert_eq!(text_only["written"]["type.function_signature"], Value::Null);
    assert_eq!(text_only["written"]["interop.prototype"], 3);
}

#[test]
fn an_import_never_replaces_a_declared_or_debug_info_signature() {
    let scratch = fixtures::Scratch::new("interop-types-kept");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();

    // Declared by a user.
    let store = scratch.0.join("declared");
    let id = run(&store, &["decompile", elf, "process"])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = run(&store, &["decompile", &id, "main"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let xml = write(
        &scratch.0.join("export.xml"),
        &ghidra_xml(&id, &other, PROTOTYPE),
    );
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "long process(void *items, long count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let imported = run(
        &store,
        &["interop-import", &id, &xml, "--on-conflict", "overwrite"],
    );
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(imported["skipped"]["type_kept"], 1, "{imported:#}");
    assert_eq!(
        imported["skipped_examples"]["type_kept"][0]["kept_source"],
        "declared"
    );
    assert_eq!(imported["types"]["prototypes"]["promoted"], 0);
    assert_eq!(imported["written"]["type.function_signature"], Value::Null);
    let typed = run(&store, &["decompile", &id, "process"]);
    assert_eq!(
        typed["types"]["signature"]["source"], "declared",
        "{typed:#}"
    );
    assert_eq!(typed["types"]["imported_note"], Value::Null);
    assert!(
        typed["pseudocode"]
            .as_str()
            .unwrap()
            .contains("long process_nodes(void *items, long count, const char *label)"),
        "{typed:#}"
    );

    // Read from the binary's DWARF.
    let store = scratch.0.join("debug");
    run(&store, &["decompile", elf, "process"]);
    let loaded = run(&store, &["types-load", &id]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    let imported = run(
        &store,
        &["interop-import", &id, &xml, "--on-conflict", "overwrite"],
    );
    assert_eq!(imported["status"], "applied", "{imported:#}");
    // Both functions have a signature from the debug file.
    assert_eq!(imported["skipped"]["type_kept"], 2, "{imported:#}");
    assert_eq!(imported["types"]["prototypes"]["promoted"], 0);
    assert_eq!(
        imported["skipped_examples"]["type_kept"][0]["kept_source"],
        "debug_info"
    );
    let typed = run(&store, &["decompile", &id, "process"]);
    assert_eq!(
        typed["types"]["signature"]["source"], "debug_info",
        "{typed:#}"
    );
    assert!(
        typed["pseudocode"]
            .as_str()
            .unwrap()
            .contains("int process_nodes(node_t *n, int count, const char *label)"),
        "{typed:#}"
    );
}

/// Every key below `value`, as a path.
fn keys(value: &Value, path: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                let path = format!("{path}/{key}");
                out.push(path.clone());
                keys(child, &path, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                keys(item, path, out);
            }
        }
        _ => {}
    }
}

#[test]
fn a_binary_without_imports_gets_no_import_fields() {
    let scratch = fixtures::Scratch::new("interop-types-none");
    let store = scratch.0.join("store");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let plain = run(&store, &["decompile", elf, "process"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    for (kind, value) in [
        ("function_name", "walk_list"),
        ("function_comment", "typed by hand"),
    ] {
        let set = run(
            &store,
            &[
                "annotate",
                &id,
                "--kind",
                kind,
                "--address",
                "0x1175",
                "--value",
                value,
            ],
        );
        assert_eq!(set["status"], "applied", "{set}");
    }
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "int process(void *items, int count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = run(&store, &["decompile", &id, "process"]);
    // Exactly the fields these objects had before imports were labelled.
    assert_eq!(
        typed["annotations"]["function"],
        serde_json::json!({
            "name": "walk_list",
            "name_kind": "function_name",
            "comment": "typed by hand",
            "comment_kind": "function_comment",
        })
    );
    let mut found = Vec::new();
    keys(&typed, "", &mut found);
    for path in &found {
        for field in [
            "imports",
            "imported_note",
            "name_source",
            "name_origin",
            "comment_source",
            "comment_origin",
            "origin",
            "from",
        ] {
            assert!(
                !path.ends_with(&format!("/{field}")),
                "{path} in an answer without imports: {typed:#}"
            );
        }
    }
    assert_eq!(typed["types"]["signature"]["source"], "declared");
    let mut top: Vec<&str> = typed["annotations"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        ["applied", "function", "note", "revision", "rows_annotated"],
        "{typed:#}"
    );
    let mut top: Vec<&str> = typed["types"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        [
            "abi",
            "applied",
            "note",
            "revision",
            "signature",
            "substitution_count",
            "substitutions",
            "variable_sources"
        ],
        "{typed:#}"
    );
}
