//! Measurement of why functions of a stored sweep do not come out
//! structured (a control keyword, no `goto`, no raw fallback: metric 4 of
//! `benchmarks/replay/borer-compare/m4_quality.py`).
//!
//! This is not a pass/fail fixture. It reads a real store named by the
//! environment, so it is ignored by default. For each address listed in
//! `ZWORD_STRUCT_ADDRESSES` (one hexadecimal address per line; every row of
//! the sweep when unset) it renders the stored graph again under the profile
//! `ZWORD_STRUCT_PROFILE` names (the current one when unset) and records
//! whether the text is structured, why not, and the cause of each `goto`.
//! The texts go to `ZWORD_STRUCT_OUT.texts`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

/// The m4 definition, on zword's text: a control keyword, no `goto`, no
/// raw-fallback marker, counted on the lines after the definition.
fn m4_shape(lines: &[String]) -> (bool, usize, bool) {
    let word = |line: &str, words: &[&str]| {
        line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|token| words.contains(&token))
    };
    let mut body = lines
        .iter()
        .filter(|line| !line.trim_start().starts_with("//"));
    body.next();
    let (mut control, mut gotos, mut fallback) = (false, 0, false);
    for line in body {
        control |= word(line, &["if", "while", "for", "switch", "do"]);
        gotos += line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|token| *token == "goto")
            .count();
        fallback |= line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|token| {
                token == "unknown_effects"
                    || token == "unknown_continuation"
                    || token.starts_with("unsupported")
                    || token.starts_with("opaque")
            });
    }
    (control, gotos, fallback)
}

#[test]
#[ignore = "measures a real stored sweep: set ZWORD_STRUCT_STORE, _BINARY, _SWEEP and _OUT"]
fn structure_causes_of_a_stored_sweep() {
    let variable = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run this measurement"))
    };
    let store = variable("ZWORD_STRUCT_STORE");
    let binary = variable("ZWORD_STRUCT_BINARY");
    let sweep = variable("ZWORD_STRUCT_SWEEP");
    let out = variable("ZWORD_STRUCT_OUT");
    let root = Path::new(&store);
    let wanted: Option<BTreeSet<u64>> = std::env::var("ZWORD_STRUCT_ADDRESSES").ok().map(|path| {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter_map(|line| {
                let line = line.trim().trim_start_matches("0x");
                u64::from_str_radix(line, 16).ok()
            })
            .collect()
    });
    let profile = match std::env::var("ZWORD_STRUCT_PROFILE") {
        Ok(id) => crate::decompile::profile::profile(id.parse().unwrap()).expect("known profile"),
        Err(_) => crate::decompile::profile::current(),
    };
    let context = crate::decompile::pipeline::Context::for_profile(profile);
    let callees = crate::decompile::callees::for_binary(root, &binary, None);

    let mut shapes = BTreeMap::<String, usize>::new();
    let mut causes = BTreeMap::<String, usize>::new();
    let mut functions_by_cause = BTreeMap::<String, usize>::new();
    let mut examples = BTreeMap::<String, Vec<u64>>::new();
    let mut rows = String::new();
    let mut texts = String::new();
    let (mut lines_total, mut instructions_total) = (0usize, 0usize);
    let mut offset = 0;
    loop {
        let page = crate::sweep::read_sweep_page(root, &binary, &sweep, offset, 128).unwrap();
        for entry in &page.entries {
            let Some(result) = &entry.result else {
                continue;
            };
            if wanted
                .as_ref()
                .is_some_and(|wanted| !wanted.contains(&result.address))
            {
                continue;
            }
            let Some(graph_id) = &result.graph_artifact_id else {
                *shapes.entry("no graph".into()).or_default() += 1;
                continue;
            };
            let (graph, _) = crate::store::load_function_graph(
                root,
                &binary,
                result.address,
                Some(graph_id.as_str()),
                65_536,
                4_096,
            )
            .unwrap();
            let instructions: usize = graph.blocks.iter().map(|b| b.instructions.len()).sum();
            let output =
                crate::decompile::pipeline::run_owned_with(graph, &context, callees.as_ref());
            let lines: Vec<String> = output
                .decompilation
                .lines
                .iter()
                .map(|line| line.text.clone())
                .collect();
            let (control, gotos, fallback) = m4_shape(&lines);
            let tree_causes: Vec<String> = output
                .emitted
                .as_ref()
                .map(|emitted| {
                    emitted
                        .tree
                        .goto_causes
                        .iter()
                        .map(|cause| format!("{cause:?}"))
                        .collect()
                })
                .unwrap_or_default();
            let shape = if output.fallback.is_some() {
                "emitter fallback"
            } else if fallback {
                "raw fallback"
            } else if gotos > 0 {
                "goto"
            } else if !control {
                "no control keyword"
            } else {
                "structured"
            };
            *shapes.entry(shape.into()).or_default() += 1;
            lines_total += lines.len();
            instructions_total += instructions;
            if gotos > 0 {
                let distinct: BTreeSet<&String> = tree_causes.iter().collect();
                for cause in &tree_causes {
                    *causes.entry(cause.clone()).or_default() += 1;
                }
                for cause in distinct {
                    *functions_by_cause.entry(cause.clone()).or_default() += 1;
                    let list = examples.entry(cause.clone()).or_default();
                    if list.len() < 8 {
                        list.push(result.address);
                    }
                }
            }
            writeln!(
                rows,
                "{:#x}\t{shape}\t{gotos}\t{}\t{}\t{}",
                result.address,
                lines.len(),
                instructions,
                tree_causes.join(",")
            )
            .unwrap();
            writeln!(texts, "===== {:#x} {shape}", result.address).unwrap();
            for line in &lines {
                writeln!(texts, "{line}").unwrap();
            }
        }
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    let mut report = String::new();
    writeln!(report, "profile {}", profile.id).unwrap();
    writeln!(report, "shapes: {shapes:?}").unwrap();
    writeln!(
        report,
        "lines {lines_total} instructions {instructions_total}"
    )
    .unwrap();
    writeln!(report, "\n## gotos by cause").unwrap();
    for (cause, count) in &causes {
        writeln!(report, "{count:>6}  {cause}").unwrap();
    }
    writeln!(report, "\n## functions with a goto of each cause").unwrap();
    for (cause, count) in &functions_by_cause {
        let list: Vec<String> = examples[cause].iter().map(|a| format!("{a:#x}")).collect();
        writeln!(report, "{count:>6}  {cause}  e.g. {}", list.join(" ")).unwrap();
    }
    std::fs::write(&out, &report).unwrap();
    std::fs::write(format!("{out}.rows"), &rows).unwrap();
    std::fs::write(format!("{out}.texts"), &texts).unwrap();
    eprintln!("{report}");
}
