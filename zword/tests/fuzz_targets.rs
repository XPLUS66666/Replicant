//! Keeps the cargo-fuzz targets under `fuzz/` buildable and meaningful on
//! platforms where libFuzzer is unavailable.
//!
//! `fuzz/src/lib.rs` is compiled here as a module. Each fuzz target is a
//! one-line call into it, so running the entry point over the seed corpus
//! exercises everything a target does except libFuzzer's own driver.

#[path = "../fuzz/src/lib.rs"]
mod zword_fuzz;

use std::{fs, path::Path};

#[test]
fn fuzz_entry_points_accept_their_seed_corpus() {
    for name in zword_fuzz::target_names() {
        let family = zword_fuzz::common::checks::family_named(name);
        for seed in (family.seeds)() {
            // `run` panics on an invariant violation, as it does for libFuzzer.
            zword_fuzz::run(name, &seed.bytes);
            // Inputs a fuzzer starts from: empty, one byte, and a truncation.
            zword_fuzz::run(name, &[]);
            zword_fuzz::run(name, &seed.bytes[..1.min(seed.bytes.len())]);
            zword_fuzz::run(name, &seed.bytes[..seed.bytes.len() / 2]);
        }
    }
}

#[test]
fn boundary_entry_points_accept_their_seed_corpus() {
    for name in zword_fuzz::boundary_target_names() {
        for (index, seed) in zword_fuzz::boundary_seeds(name).into_iter().enumerate() {
            eprintln!("{name} seed {index}");
            zword_fuzz::run_boundary(name, &seed);
        }
    }
}

#[test]
fn every_parser_family_has_a_fuzz_target() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    // Compare with normalized line endings: a checkout may use CRLF.
    let manifest = fs::read_to_string(fuzz.join("Cargo.toml"))
        .unwrap()
        .replace("\r\n", "\n");
    // The fuzz crate must stay out of the root workspace.
    assert!(manifest.contains("\n[workspace]\n"));
    let root =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(
        !root.contains("fuzz"),
        "the root manifest must not build fuzz/"
    );
    let names = zword_fuzz::target_names();
    let boundary_names = zword_fuzz::boundary_target_names();
    for name in boundary_names {
        let source = fs::read_to_string(fuzz.join("fuzz_targets").join(format!("{name}.rs")))
            .unwrap_or_else(|error| panic!("fuzz target {name} is missing: {error}"));
        assert!(
            source.contains(&format!("zword_fuzz::run_boundary(\"{name}\", data)")),
            "fuzz target {name} does not call its boundary entry point"
        );
        assert!(
            manifest.contains(&format!(
                "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
            )),
            "fuzz/Cargo.toml has no [[bin]] for {name}"
        );
    }
    for name in &names {
        let source = fs::read_to_string(fuzz.join("fuzz_targets").join(format!("{name}.rs")))
            .unwrap_or_else(|error| panic!("fuzz target {name} is missing: {error}"));
        assert!(
            source.contains(&format!("zword_fuzz::run(\"{name}\", data)")),
            "fuzz target {name} does not call its family"
        );
        assert!(
            manifest.contains(&format!(
                "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
            )),
            "fuzz/Cargo.toml has no [[bin]] for {name}"
        );
    }
    // `deep_*` entries run the targets of the std-only fuzzer in
    // `fuzz-local/` under libFuzzer; every other entry is a family here.
    let mut targets = 0;
    for entry in fs::read_dir(fuzz.join("fuzz_targets")).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let name = file.strip_suffix(".rs").expect("a Rust fuzz target");
        if name.starts_with("deep_") {
            let source = fs::read_to_string(fuzz.join("fuzz_targets").join(&file)).unwrap();
            assert!(
                source.contains("fuzz-local/src/targets.rs") || boundary_names.contains(&name),
                "{name} does not run a fuzz-local or boundary target"
            );
            assert!(
                manifest.contains(&format!(
                    "name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\""
                )),
                "fuzz/Cargo.toml has no [[bin]] for {name}"
            );
        } else {
            targets += 1;
        }
    }
    assert_eq!(targets, names.len(), "a fuzz target has no parser family");
}

/// Seeds `fuzz/corpus/<target>/` for cargo-fuzz. Does nothing unless
/// `ZWORD_FUZZ_CORPUS_DIR` names the corpus directory.
#[test]
fn write_seed_corpus() {
    let Some(directory) = std::env::var_os("ZWORD_FUZZ_CORPUS_DIR") else {
        return;
    };
    for name in zword_fuzz::target_names() {
        let written = zword_fuzz::write_seed_corpus(name, &Path::new(&directory).join(name))
            .unwrap_or_else(|error| panic!("writing the {name} corpus: {error}"));
        assert!(written > 0, "{name} has an empty corpus");
        eprintln!("{name}: {written} seed(s)");
    }
    for name in zword_fuzz::boundary_target_names() {
        let written =
            zword_fuzz::write_boundary_seed_corpus(name, &Path::new(&directory).join(name))
                .unwrap_or_else(|error| panic!("writing the {name} corpus: {error}"));
        assert!(written > 0, "{name} has an empty corpus");
        eprintln!("{name}: {written} seed(s)");
    }
}
