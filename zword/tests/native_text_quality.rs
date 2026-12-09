//! Measurement harness, not a correctness test: for each binary named in
//! `ZWORD_TEXT_PATHS` (separated by `;`), discover its functions with the
//! limits the Borer gate gives `sweep-prepare`, decompile a sample of them
//! under the current semantic profile, and write one JSON line per function
//! (address, instruction count, status, text) to
//! `ZWORD_TEXT_OUT/<file name>.jsonl`, so that the gate's own m4 parser can
//! count lines and calls offline.
//!
//! With `ZWORD_TEXT_TRACE=1` every sampled function is also checked by
//! translation validation at three levels, on three seeds each: the HIR as
//! built (with `calls::prepare`) against the IR, the stored (simplified)
//! HIR against the HIR as built, and the emitted statement tree against the
//! IR. Mismatches are counted and the first few are reported.
//!
//! `ZWORD_TEXT_EVERY=n` keeps every n-th candidate (default 1).
//!
//! Run with `cargo test --release --test native_text_quality -- --ignored --nocapture`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use zword::analysis::{Limits, analyze_function};
use zword::decompile::eval::{self, HirError};
use zword::decompile::pipeline::{self, Context};
use zword::decompile::ssa_build::{self, BuildOptions};
use zword::discovery::{DiscoveryLimits, discover};
use zword::image::Image;

const FUNCTION_LIMITS: Limits = Limits {
    max_instructions: 8192,
    max_blocks: 2048,
};

#[derive(Default)]
struct Checks {
    compared: [usize; 3],
    skipped: [usize; 3],
    mismatches: [usize; 3],
    examples: Vec<String>,
}

fn bump(map: &mut BTreeMap<String, usize>, key: String) {
    *map.entry(key).or_default() += 1;
}

fn measure(path: &Path, out: &Path, every: usize, trace: bool) -> serde_json::Value {
    let image = Image::open(path).expect("open image");
    let discovery = discover(&image, DiscoveryLimits::default());
    let context = Context::current();
    // Names the image handle reads by itself: PE exports, imports and
    // thunks, Go's function table. ELF and Mach-O symbol tables need a store.
    let names = zword::decompile::callees::CalleeNames::build(&image, None);
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let mut file = std::io::BufWriter::new(
        std::fs::File::create(out.join(format!("{name}.jsonl"))).expect("create output"),
    );
    let mut checks = Checks::default();
    let mut skip_reasons = BTreeMap::new();
    let mut functions = 0;
    let only: Vec<u64> = std::env::var("ZWORD_TEXT_ONLY")
        .map(|list| {
            list.split(',')
                .filter_map(|item| {
                    u64::from_str_radix(item.trim().trim_start_matches("0x"), 16).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    for (index, candidate) in discovery.candidates.iter().enumerate() {
        if only.is_empty() && index % every != 0
            || !only.is_empty() && !only.contains(&candidate.address)
        {
            continue;
        }
        let Ok(graph) = analyze_function(&image, candidate.address, FUNCTION_LIMITS) else {
            continue;
        };
        if !only.is_empty() {
            for block in &graph.blocks {
                eprintln!("block {:x} -> {:x?}", block.start, block.successors);
                for record in &block.instructions {
                    eprintln!("  {:x}: {} [{}]", record.address, record.text, record.flow);
                }
            }
            eprintln!("warnings {:?}", graph.warnings);
        }
        let output = pipeline::run_with(&graph, &context, &names);
        functions += 1;
        let line = serde_json::json!({
            "address": format!("0x{:x}", candidate.address),
            "instruction_count": graph.instruction_count,
            "status": format!("{:?}", output.decompilation.status).to_lowercase(),
            "lines": output.decompilation.text().lines().collect::<Vec<_>>(),
        });
        writeln!(file, "{line}").unwrap();
        if !trace {
            continue;
        }
        let Some(stored) = output.ssa.hir() else {
            bump(&mut skip_reasons, "no hir".to_owned());
            continue;
        };
        let options = BuildOptions {
            call_results: true,
            ..BuildOptions::default()
        };
        let Ok(build) = ssa_build::build(&output.ir, &options) else {
            bump(&mut skip_reasons, "build failed".to_owned());
            continue;
        };
        let mut built = build.function;
        zword::decompile::calls::prepare(&mut built, output.side.as_ref());
        let fail = |level: usize, seed: u64, error: String, checks: &mut Checks| {
            checks.mismatches[level] += 1;
            if checks.examples.len() < 40 {
                checks.examples.push(format!(
                    "level {level} 0x{:x} seed {seed}: {}",
                    candidate.address,
                    error.chars().take(400).collect::<String>()
                ));
            }
        };
        for seed in 1..4u64 {
            let Ok(expected) = eval::run_ir(&output.ir, seed, 16) else {
                checks.skipped[0] += 1;
                checks.skipped[2] += 1;
                break;
            };
            match eval::run_hir(&built, seed, 16) {
                Ok(actual) => {
                    checks.compared[0] += 1;
                    if let Err(error) = eval::check_refines(&expected, &actual) {
                        fail(0, seed, error, &mut checks);
                    }
                    match eval::run_hir(stored, seed, 16) {
                        Ok(after) => {
                            checks.compared[1] += 1;
                            if let Err(error) = eval::check_refines_hir(&actual, &after) {
                                fail(1, seed, error, &mut checks);
                            }
                        }
                        Err(HirError::Unmodeled(_)) => checks.skipped[1] += 1,
                        Err(HirError::Invalid(what)) => fail(1, seed, what, &mut checks),
                    }
                }
                Err(HirError::Unmodeled(eval::Unmodeled(what))) => {
                    checks.skipped[0] += 1;
                    bump(&mut skip_reasons, what.chars().take(60).collect());
                }
                Err(HirError::Invalid(what)) => fail(0, seed, what, &mut checks),
            }
            if let Some(emitted) = output.emitted.as_ref() {
                match eval::run_tree(stored, &emitted.tree, &emitted.calls, seed, 100_000) {
                    Ok(tree) => {
                        checks.compared[2] += 1;
                        if let Err(error) = eval::check_refines_tree(&expected, &tree) {
                            fail(2, seed, error, &mut checks);
                        }
                    }
                    Err(HirError::Unmodeled(_)) => checks.skipped[2] += 1,
                    Err(HirError::Invalid(what)) => fail(2, seed, what, &mut checks),
                }
            }
        }
    }
    serde_json::json!({
        "path": path.display().to_string(),
        "candidates": discovery.candidates.len(),
        "functions": functions,
        "trace_levels": ["built vs IR", "stored vs built", "tree vs IR"],
        "trace_compared": checks.compared,
        "trace_skipped": checks.skipped,
        "trace_mismatches": checks.mismatches,
        "trace_examples": checks.examples,
        "skip_reasons": skip_reasons,
    })
}

#[test]
#[ignore = "measurement over real binaries named in ZWORD_TEXT_PATHS"]
fn native_text_of_real_binaries() {
    let Ok(paths) = std::env::var("ZWORD_TEXT_PATHS") else {
        return;
    };
    let out = std::env::var("ZWORD_TEXT_OUT").unwrap_or_else(|_| ".".to_owned());
    std::fs::create_dir_all(&out).unwrap();
    let every = std::env::var("ZWORD_TEXT_EVERY")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1usize)
        .max(1);
    let trace = std::env::var("ZWORD_TEXT_TRACE").is_ok_and(|value| value == "1");
    let reports: Vec<_> = paths
        .split(';')
        .filter(|path| !path.is_empty())
        .map(|path| measure(Path::new(path), Path::new(&out), every, trace))
        .collect();
    let text = serde_json::to_string_pretty(&reports).unwrap();
    std::fs::write(Path::new(&out).join("report.json"), &text).unwrap();
    println!("{text}");
}
