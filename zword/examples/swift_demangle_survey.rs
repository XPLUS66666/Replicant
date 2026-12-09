//! Survey the Swift demangler on real dyld shared cache images.
//!
//! `cargo run --release --example swift_demangle_survey -- <cache> <image>...`
//!
//! For each image: every Swift-mangled name in its symbol sources is
//! demangled and counted as full or partial (with the most common partial
//! reasons). As an independent check, every nominal type descriptor symbol
//! (`...Mn`) that sits at the address of a Swift type descriptor parsed
//! from `__swift5_types` is compared with that descriptor's module-qualified
//! name: the demangled text must read `nominal type descriptor for <name>`
//! (generic parameters and private discriminators aside).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use zword::demangle_swift::{self, Demangled};
use zword::dyld_reader::DyldFiles;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    anyhow::ensure!(args.len() >= 2, "usage: <cache> <image>...");
    let files = DyldFiles::open(Path::new(&args[0]))?;
    let mut totals = (0usize, 0usize, 0usize);
    for selector in &args[1..] {
        let image = files.select_image(selector)?;
        let symbols = files.image_symbols(image.index)?;
        let layout = files.layout(image.index)?;
        let mut names: Vec<&str> = symbols
            .names
            .iter()
            .map(|n| n.name.as_str())
            .filter(|n| demangle_swift::is_swift_symbol(n))
            .collect();
        names.sort_unstable();
        names.dedup();
        let (mut full, mut partial) = (0usize, 0usize);
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        let mut examples: HashMap<String, String> = HashMap::new();
        for name in &names {
            match demangle_swift::demangle(name) {
                Demangled::Full(_) => full += 1,
                Demangled::Partial { reason, .. } => {
                    partial += 1;
                    let key: String = reason.chars().take(60).collect();
                    *reasons.entry(key.clone()).or_default() += 1;
                    examples.entry(key).or_insert_with(|| name.to_string());
                }
                Demangled::NotSwift => {}
            }
        }
        // Descriptor names from metadata vs. demangled descriptor symbols.
        let metadata = zword::dyld_meta::read(&files, &layout).map_err(anyhow::Error::msg)?;
        let by_address: HashMap<u64, &str> = metadata
            .swift
            .types
            .iter()
            .filter_map(|t| Some((t.address, t.qualified_name.as_deref()?)))
            .collect();
        let (mut checked, mut agree, mut suffix, mut disagree) =
            (0usize, 0usize, 0usize, Vec::new());
        for named in &symbols.names {
            let Some(expected) = by_address.get(&named.address) else {
                continue;
            };
            if !named.name.ends_with("Mn") || !demangle_swift::is_swift_symbol(&named.name) {
                continue;
            }
            let Demangled::Full(text) = demangle_swift::demangle(&named.name) else {
                continue;
            };
            checked += 1;
            let got = text
                .strip_prefix("nominal type descriptor for ")
                .unwrap_or(&text);
            let (got, expected) = (normalize(got), normalize(expected));
            if got == expected {
                agree += 1;
            } else if got.ends_with(&format!(".{expected}")) {
                // Metadata names a context it could not follow (an extension
                // or symbolic parent) more briefly than the symbol does.
                suffix += 1;
            } else if disagree.len() < 5 {
                disagree.push(format!("{got}  vs  {expected}"));
            }
        }
        println!(
            "{}: swift names {} full {} partial {} ({:.2}% partial); descriptor check {}/{} agree, {} agree as a suffix; types {}",
            image.path.as_deref().unwrap_or(selector),
            names.len(),
            full,
            partial,
            100.0 * partial as f64 / names.len().max(1) as f64,
            agree,
            checked,
            suffix,
            metadata.swift.types.len(),
        );
        let mut top: Vec<_> = reasons.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1));
        for (reason, count) in top.iter().take(8) {
            println!("    {count:6}  {reason}  e.g. {}", examples[reason]);
        }
        for line in disagree {
            println!("    mismatch: {line}");
        }
        totals.0 += names.len();
        totals.1 += full;
        totals.2 += partial;
    }
    println!(
        "total swift names {} full {} partial {} ({:.3}% partial)",
        totals.0,
        totals.1,
        totals.2,
        100.0 * totals.2 as f64 / totals.0.max(1) as f64
    );
    Ok(())
}

/// Compare spellings: drop `(extension in M):` qualifiers, generic
/// arguments, and whitespace; keep a private name's identifier
/// (`(Name in _HASH)` becomes `Name`).
fn normalize(text: &str) -> String {
    let mut text = text.to_owned();
    while let Some(start) = text.find("(extension in ") {
        let Some(end) = text[start..].find("):") else {
            break;
        };
        text.replace_range(start..start + end + 2, "");
    }
    // "(Name in _HASH)" -> "Name".
    while let Some(start) = text.find('(') {
        let Some(close) = text[start..].find(')') else {
            break;
        };
        let inner = text[start + 1..start + close].to_owned();
        let name = inner.split(" in ").next().unwrap_or("").to_owned();
        text.replace_range(start..start + close + 1, &name);
    }
    let mut out = String::new();
    let mut angle = 0;
    for c in text.chars() {
        match c {
            '<' => angle += 1,
            '>' if angle > 0 => angle -= 1,
            _ if angle > 0 || c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}
