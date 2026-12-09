//! Measurement of why functions of a stored sweep finished partial.
//!
//! This is not a pass/fail fixture. It reads a real store named by the
//! environment, so it is ignored by default. It tabulates, for every row
//! whose status is partial, the diagnostics stored with its decompilation,
//! the mnemonics of the instructions named by an unmodeled-instruction
//! diagnostic and the effect reasons the lifter gave them, and the graph
//! warnings of partial graphs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::ir::{Effect, NATIVE_IR_SCHEMA_VERSION, lift_function_for_schema};
use crate::sweep::SweepResultStatus;

fn top(map: &BTreeMap<String, usize>, limit: usize) -> Vec<(&String, &usize)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    entries.truncate(limit);
    entries
}

/// The diagnostic reason without counts, so that "3 unknown values are
/// read" and "5 unknown values are read" fall in one group.
fn reason_group(reason: &str) -> String {
    // A reason of a routine rendered for an exception continuation groups
    // like the reason itself, under its prefix.
    const IN_CONTINUATION: &str = "in an exception continuation: ";
    if let Some(rest) = reason.strip_prefix(IN_CONTINUATION) {
        return format!("{IN_CONTINUATION}{}", reason_group(rest));
    }
    if reason.starts_with("exception continuation is not rendered: ")
        || reason.starts_with("the exception filter at RVA ")
    {
        // Without the address the reason names.
        return reason
            .split(' ')
            .map(|word| if word.starts_with("0x") { "0x.." } else { word })
            .collect::<Vec<_>>()
            .join(" ");
    }
    let trimmed = reason.trim_start_matches(|c: char| c.is_ascii_digit() || c == ' ');
    if trimmed.len() != reason.len() {
        format!("N {trimmed}")
    } else {
        reason.to_owned()
    }
}

/// The unknown values that something reads after simplification, as
/// (variable, address of the instruction that left it unknown), from a
/// fresh run of the native pipeline over the stored graph with the
/// binary's callee answers.
fn live_unknowns(
    root: &Path,
    binary: &str,
    graph: crate::analysis::FunctionGraph,
) -> Vec<(String, Option<u64>)> {
    let context = crate::decompile::pipeline::Context::current();
    let callees = crate::decompile::callees::for_binary(root, binary, None);
    let output = crate::decompile::pipeline::run_owned_with(graph, &context, callees.as_ref());
    // The printed unknowns: `unknown_<name>_<address>` and
    // `undefined_<name>_bit_<address>_<id>`.
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for line in &output.decompilation.lines {
        for token in line
            .text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        {
            if !(token.starts_with("unknown_") || token.starts_with("undefined_")) {
                continue;
            }
            if !seen.insert(token.to_owned()) {
                continue;
            }
            let parts: Vec<&str> = token.split('_').collect();
            let (name, address) = if token.starts_with("unknown_") {
                (
                    parts[1..parts.len() - 1].join("_"),
                    parts.last().copied().unwrap_or(""),
                )
            } else {
                let bit = parts.iter().position(|part| *part == "bit").unwrap_or(1);
                (
                    format!("{} (flag bit)", parts[1..bit].join("_")),
                    parts.get(bit + 1).copied().unwrap_or(""),
                )
            };
            found.push((name, u64::from_str_radix(address, 16).ok()));
        }
    }
    if std::env::var_os("ZWORD_CAUSES_TEXT").is_some() && !found.is_empty() {
        eprintln!(
            "==== {:#x}\n{}",
            output.ir.entry,
            output.decompilation.text()
        );
    }
    found
}

#[test]
#[ignore = "measures a real stored sweep: set ZWORD_CAUSES_STORE, _BINARY, _SWEEP and _OUT"]
fn partial_causes_of_a_stored_sweep() {
    let variable = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run this measurement"))
    };
    let store = variable("ZWORD_CAUSES_STORE");
    let binary = variable("ZWORD_CAUSES_BINARY");
    let sweep = variable("ZWORD_CAUSES_SWEEP");
    let out = variable("ZWORD_CAUSES_OUT");
    let root = Path::new(&store);

    let mut statuses = BTreeMap::<String, usize>::new();
    // IR schema of the stored partial results the reasons were lifted at.
    let mut ir_schemas = BTreeMap::<u32, usize>::new();
    // Functions carrying each diagnostic group (counted once per function).
    let mut by_reason = BTreeMap::<String, usize>::new();
    // Functions whose only diagnostic group is this one.
    let mut only_reason = BTreeMap::<String, usize>::new();
    // Unmodeled instructions: mnemonic -> occurrences, and functions.
    let mut mnemonics = BTreeMap::<String, usize>::new();
    let mut mnemonic_functions = BTreeMap::<String, usize>::new();
    // Functions whose only cause is unmodeled instructions of one mnemonic.
    let mut sole_mnemonic = BTreeMap::<String, usize>::new();
    // Functions whose only diagnostic is unmodeled instructions, by the set
    // of their mnemonics: the functions a model of that whole set can
    // complete (an upper bound: a partial graph still keeps one partial).
    let mut sole_sets = BTreeMap::<String, usize>::new();
    let mut effect_reasons = BTreeMap::<String, usize>::new();
    let mut graph_warnings = BTreeMap::<String, usize>::new();
    let mut continuation_mnemonics = BTreeMap::<String, usize>::new();
    // Floating-point results the text does not show: "<reason>: <mnemonic
    // of the instruction that left the value>".
    let mut hidden_float = BTreeMap::<String, usize>::new();
    // One line per partial row: address, diagnostic groups, and the
    // instructions behind the floating-point diagnostics.
    let mut rows = String::new();
    let mut examples = BTreeMap::<String, Vec<u64>>::new();
    // Unknown values read: "<variable> after <mnemonic of the cause>".
    let mut unknown_reads = BTreeMap::<String, usize>::new();
    let mut sole_unknown_reads = BTreeMap::<String, BTreeSet<u64>>::new();
    let mut offset = 0;
    loop {
        let page = crate::sweep::read_sweep_page(root, &binary, &sweep, offset, 128).unwrap();
        for entry in &page.entries {
            let Some(result) = &entry.result else {
                *statuses.entry("pending".into()).or_default() += 1;
                continue;
            };
            *statuses.entry(format!("{:?}", result.status)).or_default() += 1;
            if result.status != SweepResultStatus::Partial {
                continue;
            }
            let (Some(graph_id), Some(artifact)) =
                (&result.graph_artifact_id, &result.decompilation_artifact_id)
            else {
                *by_reason.entry("<no artifacts>".into()).or_default() += 1;
                continue;
            };
            let unknowns = crate::decomp_store::read_decompilation_diagnostics(
                root,
                &binary,
                result.address,
                artifact,
            )
            .unwrap();
            let (graph, _) = crate::store::load_function_graph(
                root,
                &binary,
                result.address,
                Some(graph_id.as_str()),
                65_536,
                4_096,
            )
            .unwrap();
            let records: BTreeMap<u64, &crate::analysis::InstructionRecord> = graph
                .blocks
                .iter()
                .flat_map(|block| block.instructions.iter())
                .map(|record| (record.address, record))
                .collect();
            let mnemonic_at = |address: Option<u64>| {
                address
                    .and_then(|address| records.get(&address))
                    .map(|record| {
                        record
                            .text
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .to_owned()
                    })
                    .unwrap_or_else(|| "<none>".to_owned())
            };
            // The reasons are those of the IR schema the stored result was
            // made with, so an instruction that schema lifts is not listed.
            let stored_schema = crate::decomp_store::read_decompilation_page(
                root,
                &binary,
                result.address,
                artifact,
                0,
                1,
            )
            .map(|page| page.artifact.ir_schema_version)
            .ok()
            .filter(|version| crate::ir::supports_schema(*version))
            .unwrap_or(NATIVE_IR_SCHEMA_VERSION);
            *ir_schemas.entry(stored_schema).or_default() += 1;
            let ir = lift_function_for_schema(&graph, stored_schema);
            let effects: BTreeMap<u64, &Vec<Effect>> = ir
                .blocks
                .iter()
                .flat_map(|block| block.instructions.iter())
                .map(|instruction| (instruction.address, &instruction.effects))
                .collect();
            if graph.status != crate::analysis::AnalysisStatus::Complete {
                for warning in &graph.warnings {
                    *graph_warnings.entry(warning.clone()).or_default() += 1;
                }
            }
            let mut groups = BTreeSet::<String>::new();
            let mut hidden = Vec::<String>::new();
            let mut unmodeled = BTreeSet::<String>::new();
            for unknown in &unknowns {
                let group = reason_group(&unknown.reason);
                groups.insert(group.clone());
                if unknown.reason.starts_with("instruction is not modeled") {
                    let mnemonic = mnemonic_at(unknown.address);
                    *mnemonics.entry(mnemonic.clone()).or_default() += 1;
                    unmodeled.insert(mnemonic);
                    if let Some(effects) = unknown.address.and_then(|a| effects.get(&a)) {
                        for effect in effects.iter() {
                            match effect {
                                Effect::Opaque { reason }
                                | Effect::BoundedOpaque { reason, .. } => {
                                    *effect_reasons.entry(reason.clone()).or_default() += 1;
                                }
                                Effect::Call { .. } => {
                                    *effect_reasons
                                        .entry("<unconventioned call>".into())
                                        .or_default() += 1;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if unknown.reason.starts_with("floating-point") {
                    let text = unknown
                        .address
                        .and_then(|address| records.get(&address))
                        .map_or("<none>", |record| record.text.as_str());
                    *hidden_float
                        .entry(format!(
                            "{}: {}",
                            unknown.reason,
                            mnemonic_at(unknown.address)
                        ))
                        .or_default() += 1;
                    hidden.push(format!(
                        "{:#x} {}",
                        unknown.address.unwrap_or_default(),
                        text.split_whitespace().collect::<Vec<_>>().join(" ")
                    ));
                }
                if unknown.reason.starts_with("block continuation")
                    || unknown.reason.starts_with("an edge leaves")
                {
                    *continuation_mnemonics
                        .entry(format!(
                            "{}: {}",
                            unknown.reason,
                            mnemonic_at(unknown.address)
                        ))
                        .or_default() += 1;
                }
            }
            if groups
                .iter()
                .any(|group| group.ends_with("unknown values are read"))
            {
                for (variable, cause) in live_unknowns(root, &binary, graph.clone()) {
                    let mnemonic = cause
                        .map(|address| mnemonic_at(Some(address)))
                        .unwrap_or_else(|| "<entry>".to_owned());
                    *unknown_reads
                        .entry(format!("{variable} after {mnemonic}"))
                        .or_default() += 1;
                    if groups.len() == 1 {
                        sole_unknown_reads
                            .entry(format!("{variable} after {mnemonic}"))
                            .or_default()
                            .insert(result.address);
                    }
                }
            }
            // An unmodeled instruction also makes the source IR partial.
            if groups.contains("instruction is not modeled; its results are unknown") {
                groups.remove("source IR coverage is partial");
            }
            // The graph warnings about exception handling, without the
            // provenance of the language handler (which a complete
            // function carries too) and without addresses, so that equal
            // causes compare equal.
            let exception_warnings: BTreeSet<String> = graph
                .warnings
                .iter()
                .filter(|warning| {
                    warning.starts_with("Windows ")
                        && !warning.starts_with(crate::analysis::HANDLER_PROVENANCE_PREFIX)
                })
                .map(|warning| {
                    let mut text = String::new();
                    let mut rest = warning.as_str();
                    while let Some(at) = rest.find("0x") {
                        text.push_str(&rest[..at]);
                        text.push_str("0x..");
                        rest = rest[at + 2..].trim_start_matches(|c: char| c.is_ascii_hexdigit());
                    }
                    text.push_str(rest);
                    text
                })
                .collect();
            writeln!(
                rows,
                "{:#x}	{}	{}	{}",
                result.address,
                groups.iter().cloned().collect::<Vec<_>>().join(" | "),
                hidden.join("; "),
                exception_warnings
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ")
            )
            .unwrap();
            for group in &groups {
                *by_reason.entry(group.clone()).or_default() += 1;
                let list = examples.entry(group.clone()).or_default();
                if list.len() < 6 {
                    list.push(result.address);
                }
            }
            for mnemonic in &unmodeled {
                *mnemonic_functions.entry(mnemonic.clone()).or_default() += 1;
            }
            if groups.len() == 1 {
                let group = groups.iter().next().unwrap().clone();
                if group.starts_with("instruction is not modeled") && unmodeled.len() == 1 {
                    *sole_mnemonic
                        .entry(unmodeled.iter().next().unwrap().clone())
                        .or_default() += 1;
                }
                if group.starts_with("instruction is not modeled") {
                    let set: Vec<&str> = unmodeled.iter().map(String::as_str).collect();
                    *sole_sets.entry(set.join(" + ")).or_default() += 1;
                }
                *only_reason.entry(group).or_default() += 1;
            } else if groups.is_empty() {
                *only_reason.entry("<no diagnostics>".into()).or_default() += 1;
            }
        }
        match page.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }

    let mut report = String::new();
    writeln!(report, "statuses: {statuses:?}").unwrap();
    writeln!(report, "IR schema of partial results: {ir_schemas:?}").unwrap();
    let sections: [(&str, &BTreeMap<String, usize>, usize); 10] = [
        (
            "partial functions whose only diagnostic is unmodeled instructions, by mnemonic set",
            &sole_sets,
            80,
        ),
        ("partial functions carrying each diagnostic", &by_reason, 40),
        (
            "partial functions whose only diagnostic is this one",
            &only_reason,
            40,
        ),
        (
            "unmodeled instruction occurrences by mnemonic",
            &mnemonics,
            80,
        ),
        (
            "partial functions with an unmodeled mnemonic",
            &mnemonic_functions,
            80,
        ),
        (
            "partial functions whose only cause is one unmodeled mnemonic",
            &sole_mnemonic,
            60,
        ),
        (
            "lifter reasons of unmodeled instructions",
            &effect_reasons,
            60,
        ),
        (
            "graph warnings of partial functions with a partial graph",
            &graph_warnings,
            30,
        ),
        (
            "continuation diagnostics by mnemonic",
            &continuation_mnemonics,
            40,
        ),
        (
            "floating-point results not rendered, by the instruction that left the value",
            &hidden_float,
            60,
        ),
    ];
    for (title, map, limit) in sections {
        writeln!(report, "\n## {title}").unwrap();
        for (key, count) in top(map, limit) {
            writeln!(report, "{count:>7}  {key}").unwrap();
        }
    }
    writeln!(
        report,
        "\n## used unknown values: variable after the cause's mnemonic"
    )
    .unwrap();
    for (key, count) in top(&unknown_reads, 60) {
        writeln!(report, "{count:>7}  {key}").unwrap();
    }
    let sole: BTreeMap<String, usize> = sole_unknown_reads
        .iter()
        .map(|(key, set)| (key.clone(), set.len()))
        .collect();
    writeln!(
        report,
        "\n## functions whose only diagnostic is unknown reads, by unknown"
    )
    .unwrap();
    for (key, count) in top(&sole, 60) {
        let list: Vec<String> = sole_unknown_reads[key]
            .iter()
            .take(4)
            .map(|a| format!("{a:#x}"))
            .collect();
        writeln!(report, "{count:>7}  {key}  e.g. {}", list.join(" ")).unwrap();
    }
    writeln!(report, "\n## examples").unwrap();
    for (group, addresses) in &examples {
        let list: Vec<String> = addresses.iter().map(|a| format!("{a:#x}")).collect();
        writeln!(report, "{group}: {}", list.join(" ")).unwrap();
    }
    std::fs::write(&out, &report).unwrap();
    if let Ok(path) = std::env::var("ZWORD_CAUSES_ROWS") {
        std::fs::write(path, &rows).unwrap();
    }
    eprintln!("{report}");
}
