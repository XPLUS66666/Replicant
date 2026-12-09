//! Corruption evidence for every persisted artifact kind.
//!
//! One store is populated through the public interface with a native sweep
//! (snapshot, plan manifest, result batches, graph packs, semantic packs), a
//! reference index, bytecode artifacts for Wasm, DEX, CIL and JVM, and a
//! child-origin record. Every file in that store is then truncated,
//! bit-flipped, overwritten, extended, swapped with a sibling and deleted.
//! After each change every reader runs, and must either
//!
//! * fail or report an explicit integrity state, or
//! * return exactly what it returned for the intact store.
//!
//! A reader that returns different content from a corrupted store has
//! returned unverified bytes. A reader that panics has failed outright.
//!
//! `ZWORD_HOSTILE_SCALE` multiplies the number of seeded bit positions per
//! file. `ZWORD_HOSTILE_SEED` changes the positions.

mod common;

#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use common::{Rng, base_seed, corpus, files_under, guarded, make_writable, remove_tree, scale};
use serde_json::Value;
use zword::{
    cil_store, decomp_store, dex_store,
    discovery::DiscoveryLimits,
    jvm_store, references, store,
    sweep::{self, SweepKind},
    wasm_store,
};

/// How a reader may answer when the store was damaged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Policy {
    /// Content reader: an `Ok` answer must equal the intact answer.
    Exact,
    /// Sweep rows: a committed result may disappear (become pending), but a
    /// result that is returned must equal the intact one.
    SweepRows,
    /// Integrity audit: rows may become invalid or pending. A row still
    /// reported as verified must keep its recorded status.
    Audit,
    /// Progress counters: results may move from finished to pending only.
    Progress,
    /// Cache probe: a miss (`null`) is an explicit answer.
    ExactOrMiss,
}

struct Reader {
    name: String,
    policy: Policy,
    read: Box<dyn Fn() -> Result<Value>>,
}

fn reader(
    name: impl Into<String>,
    policy: Policy,
    read: impl Fn() -> Result<Value> + 'static,
) -> Reader {
    Reader {
        name: name.into(),
        policy,
        read: Box::new(read),
    }
}

fn json<T: serde::Serialize>(value: T) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

/// What a reader did on a damaged store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reaction {
    /// Same answer as the intact store.
    Unchanged,
    /// An error, a miss, or an explicit degraded state.
    Reported,
}

fn judge(policy: Policy, intact: &Value, damaged: &Value) -> std::result::Result<Reaction, String> {
    if intact == damaged {
        return Ok(Reaction::Unchanged);
    }
    match policy {
        Policy::Exact => Err("returned content that differs from the intact store".into()),
        Policy::ExactOrMiss => {
            if damaged.is_null() {
                Ok(Reaction::Reported)
            } else {
                Err("cache probe returned different content instead of a miss".into())
            }
        }
        Policy::SweepRows => {
            let (Some(before), Some(after)) =
                (intact["entries"].as_array(), damaged["entries"].as_array())
            else {
                return Err("sweep page lost its entry list".into());
            };
            if before.len() != after.len() {
                return Err("sweep page changed its number of rows".into());
            }
            for (index, (old, new)) in before.iter().zip(after).enumerate() {
                if old["candidate"] != new["candidate"] {
                    return Err(format!("sweep row {index} changed its candidate"));
                }
                if !new["result"].is_null() && new["result"] != old["result"] {
                    return Err(format!("sweep row {index} returned a different result"));
                }
            }
            Ok(Reaction::Reported)
        }
        Policy::Audit => {
            let (Some(before), Some(after)) =
                (intact["entries"].as_array(), damaged["entries"].as_array())
            else {
                return Err("integrity page lost its entry list".into());
            };
            if before.len() != after.len() {
                return Err("integrity page changed its number of rows".into());
            }
            for (index, (old, new)) in before.iter().zip(after).enumerate() {
                match new["integrity"].as_str() {
                    Some("invalid" | "pending") => {}
                    Some("verified") if old == new => {}
                    other => {
                        return Err(format!(
                            "integrity row {index} reports {other:?} with changed content"
                        ));
                    }
                }
            }
            Ok(Reaction::Reported)
        }
        Policy::Progress => {
            let count = |value: &Value, key: &str| value[key].as_u64().unwrap_or(u64::MAX);
            if count(damaged, "candidate_count") != count(intact, "candidate_count") {
                return Err("progress changed the candidate count".into());
            }
            let finished = |value: &Value| {
                ["complete", "partial", "unsupported", "failed"]
                    .iter()
                    .map(|key| count(value, key))
                    .sum::<u64>()
            };
            if count(damaged, "pending") < count(intact, "pending")
                || finished(damaged) > finished(intact)
            {
                return Err("progress reports more finished results than the intact store".into());
            }
            Ok(Reaction::Reported)
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Result<Self> {
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let parent = parent
            .canonicalize()
            .context("resolving the scratch parent")?;
        let path = parent.join(format!(
            "zword-store-{label}-{}-{:x}",
            std::process::id(),
            base_seed()
        ));
        let _ = remove_tree(&path);
        fs::create_dir(&path)?;
        #[cfg(windows)]
        zword::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &path,
        )?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = remove_tree(&self.0);
    }
}

/// A path with content digests replaced, so files group by artifact kind.
fn kind_of(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let mut parts = Vec::new();
    for component in relative.components() {
        let text = component.as_os_str().to_string_lossy();
        let mut generic = String::new();
        let mut hex_run = String::new();
        let flush = |run: &mut String, out: &mut String| {
            if run.len() >= 8 {
                out.push('#');
            } else {
                out.push_str(run);
            }
            run.clear();
        };
        for character in text.chars() {
            if character.is_ascii_hexdigit() {
                hex_run.push(character);
            } else {
                flush(&mut hex_run, &mut generic);
                generic.push(character);
            }
        }
        flush(&mut hex_run, &mut generic);
        parts.push(generic);
    }
    parts.join("/")
}

struct Store {
    _scratch: Scratch,
    root: PathBuf,
    readers: Vec<Reader>,
}

fn build_store() -> Result<Store> {
    let scratch = Scratch::new("corruption")?;
    let root = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fs::create_dir(&inputs)?;
    let mut readers = Vec::new();

    // Native sweep: snapshot, plan manifest, result batches, graph and
    // semantic packs.
    let source = inputs.join("sample.elf");
    let symbols = vec![("entry".to_owned(), 0, 11), ("leaf".to_owned(), 12, 3)];
    fs::write(
        &source,
        corpus::elf64(62, &corpus::X86_64_CODE, &symbols, Vec::new(), false).bytes,
    )?;
    let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
    let binary = snapshot.binary_id.clone();
    let prepared = sweep::prepare_sweep(&root, &binary, DiscoveryLimits::default())?;
    let sweep_id = prepared.sweep_id.clone();
    let candidates = prepared.candidate_count;
    anyhow::ensure!(
        candidates >= 2,
        "the sweep fixture found {candidates} functions"
    );
    // The first candidate is published as pack files in its function
    // directory, the layout of earlier releases and of single-function
    // saves. The rest go to batch containers. The damage below then covers
    // every file of both layouts.
    {
        let mut runner = sweep::SweepRunner::open(&root, &binary, &sweep_id)?;
        runner.use_function_files();
        let open = || zword::image::Image::open(&store::open_snapshot(&root, &binary)?);
        anyhow::ensure!(
            runner.run(1, open)?.processed_this_call == Some(1),
            "the pack-file slice published nothing"
        );
    }
    for _ in 0..64 {
        if sweep::run_sweep_slice(&root, &binary, &sweep_id, 1)?.pending == 0 {
            break;
        }
    }
    let finished = sweep::sweep_progress(&root, &binary, &sweep_id)?;
    anyhow::ensure!(finished.pending == 0, "the sweep fixture did not finish");
    let rows = sweep::read_sweep_page(&root, &binary, &sweep_id, 0, 128)?;

    {
        let (root, binary) = (root.clone(), binary.clone());
        readers.push(reader("snapshot", Policy::Exact, move || {
            let path = store::open_snapshot(&root, &binary)?;
            // A returned snapshot must hash to its identity.
            anyhow::ensure!(
                store::hash_file(&path)? == binary,
                "open_snapshot returned bytes that do not hash to the binary id"
            );
            json(fs::read(&path)?)
        }));
    }
    {
        let (root, binary, sweep_id) = (root.clone(), binary.clone(), sweep_id.clone());
        readers.push(reader("sweep_progress", Policy::Progress, move || {
            json(sweep::sweep_progress(&root, &binary, &sweep_id)?)
        }));
    }
    {
        let (root, binary, sweep_id) = (root.clone(), binary.clone(), sweep_id.clone());
        readers.push(reader("sweep_page", Policy::SweepRows, move || {
            json(sweep::read_sweep_page(&root, &binary, &sweep_id, 0, 128)?)
        }));
    }
    {
        let (root, binary, sweep_id) = (root.clone(), binary.clone(), sweep_id.clone());
        readers.push(reader("sweep_ranges", Policy::Exact, move || {
            json(sweep::read_sweep_ranges(&root, &binary, &sweep_id, 0, 128)?)
        }));
    }
    {
        let (root, binary, sweep_id) = (root.clone(), binary.clone(), sweep_id.clone());
        readers.push(reader("sweep_integrity", Policy::Audit, move || {
            json(sweep::read_sweep_integrity(
                &root,
                &binary,
                &sweep_id,
                SweepKind::Native,
                0,
                128,
            )?)
        }));
    }

    let mut targets = Vec::new();
    for entry in &rows.entries {
        let Some(result) = &entry.result else {
            continue;
        };
        let address = result.address;
        targets.push(address);
        if let Some(graph) = result.graph_artifact_id.clone() {
            {
                let (root, binary, graph) = (root.clone(), binary.clone(), graph.clone());
                readers.push(reader(
                    format!("graph_page@{address:#x}"),
                    Policy::Exact,
                    move || {
                        // Page through the whole graph so every block is read.
                        let mut pages = Vec::new();
                        let mut offset = 0;
                        loop {
                            let page = store::read_function_page_artifact(
                                &root,
                                &binary,
                                address,
                                offset,
                                2,
                                Some(&graph),
                            )?;
                            let next = page.next_offset;
                            pages.push(serde_json::to_value(page)?);
                            match next {
                                Some(next) => offset = next,
                                None => break,
                            }
                        }
                        json(pages)
                    },
                ));
            }
            {
                let (root, binary, graph) = (root.clone(), binary.clone(), graph.clone());
                readers.push(reader(
                    format!("graph_load@{address:#x}"),
                    Policy::Exact,
                    move || {
                        let (loaded, id) = store::load_function_graph(
                            &root,
                            &binary,
                            address,
                            Some(&graph),
                            100_000,
                            10_000,
                        )?;
                        json((loaded, id))
                    },
                ));
            }
            {
                let (root, binary) = (root.clone(), binary.clone());
                readers.push(reader(
                    format!("graph_latest@{address:#x}"),
                    Policy::Exact,
                    move || json(store::read_function_page(&root, &binary, address, 0, 2)?),
                ));
            }
            {
                let (root, binary) = (root.clone(), binary.clone());
                let limits = finished.function_limits;
                readers.push(reader(
                    format!("graph_cached@{address:#x}"),
                    Policy::ExactOrMiss,
                    move || json(store::cached_function(&root, &binary, address, limits)?),
                ));
            }
            {
                let (root, binary, graph) = (root.clone(), binary.clone(), graph.clone());
                readers.push(reader(
                    format!("data_references@{address:#x}"),
                    Policy::Exact,
                    move || {
                        json(references::page_from(
                            &root, &binary, &graph, address, 0, 16,
                        )?)
                    },
                ));
            }
            if let Some(semantic) = result.decompilation_artifact_id.clone() {
                {
                    let (root, binary, semantic) = (root.clone(), binary.clone(), semantic.clone());
                    readers.push(reader(
                        format!("pseudocode@{address:#x}"),
                        Policy::Exact,
                        move || {
                            let mut pages = Vec::new();
                            let mut offset = 0;
                            loop {
                                let page = decomp_store::read_decompilation_page(
                                    &root, &binary, address, &semantic, offset, 4,
                                )?;
                                let next = page.next_offset;
                                pages.push(serde_json::to_value(page)?);
                                match next {
                                    Some(next) => offset = next,
                                    None => break,
                                }
                            }
                            json(pages)
                        },
                    ));
                }
                for document in [
                    decomp_store::SemanticDocument::Ir,
                    decomp_store::SemanticDocument::Ssa,
                ] {
                    let (root, binary, semantic) = (root.clone(), binary.clone(), semantic.clone());
                    readers.push(reader(
                        format!("semantic_{document:?}@{address:#x}"),
                        Policy::Exact,
                        move || {
                            let mut pages = Vec::new();
                            let mut offset = 0;
                            loop {
                                let page = decomp_store::read_semantic_document_page(
                                    &root, &binary, address, &semantic, document, offset, 4096,
                                )?;
                                let next = page.next_offset;
                                pages.push(serde_json::to_value(page)?);
                                match next {
                                    Some(next) => offset = next,
                                    None => break,
                                }
                            }
                            json(pages)
                        },
                    ));
                }
                {
                    let (root, binary, semantic) = (root.clone(), binary.clone(), semantic.clone());
                    readers.push(reader(
                        format!("diagnostics@{address:#x}"),
                        Policy::Exact,
                        move || {
                            json((
                                decomp_store::read_decompilation_diagnostics(
                                    &root, &binary, address, &semantic,
                                )?,
                                decomp_store::read_diagnostic_page(
                                    &root, &binary, address, &semantic, 0, 16,
                                )?,
                            ))
                        },
                    ));
                }
                {
                    let (root, binary, graph) = (root.clone(), binary.clone(), graph.clone());
                    readers.push(reader(
                        format!("semantic_cached@{address:#x}"),
                        Policy::ExactOrMiss,
                        move || {
                            json(decomp_store::cached_decompilation(
                                &root, &binary, address, &graph,
                            )?)
                        },
                    ));
                }
            }
        }
    }
    anyhow::ensure!(
        !targets.is_empty(),
        "the sweep fixture committed no results"
    );

    // Reference index chunks.
    let index = references::build_with_options(&root, &binary, &sweep_id, true)?;
    for target in targets.clone() {
        let (root, binary, index_id) = (root.clone(), binary.clone(), index.index_id.clone());
        readers.push(reader(
            format!("references@{target:#x}"),
            Policy::Exact,
            move || json(references::page(&root, &binary, &index_id, target, 0, 128)?),
        ));
    }

    // Bytecode artifacts.
    let wasm = inputs.join("sample.wasm");
    fs::write(&wasm, corpus::wasm_module())?;
    let operators = wasm_store::build(&wasm, &root, 1)?;
    let wasm_snapshot = store::snapshot_input(&wasm, &root, 1 << 20)?;
    {
        let (root, id, artifact) = (
            root.clone(),
            wasm_snapshot.binary_id.clone(),
            operators.artifact_id.clone(),
        );
        readers.push(reader("wasm_operators", Policy::Exact, move || {
            json(wasm_store::page(&root, &id, 1, &artifact, 0, 64)?)
        }));
    }
    let pseudocode = wasm_store::build_pseudocode_with_snapshot(
        &root,
        &wasm_snapshot.binary_id,
        1,
        &wasm_snapshot.path,
    )?;
    {
        let (root, id, artifact) = (
            root.clone(),
            wasm_snapshot.binary_id.clone(),
            pseudocode.artifact_id.clone(),
        );
        readers.push(reader("wasm_pseudocode", Policy::Exact, move || {
            json(wasm_store::pseudocode_page(
                &root, &id, 1, &artifact, 0, 64,
            )?)
        }));
    }

    let dex = inputs.join("classes.dex");
    fs::write(&dex, corpus::dex())?;
    let dex_artifact = dex_store::build(&dex, &root, 0, 0)?;
    let dex_snapshot = store::snapshot_input(&dex, &root, 1 << 20)?;
    {
        let (root, id, artifact) = (
            root.clone(),
            dex_snapshot.binary_id.clone(),
            dex_artifact.artifact_id.clone(),
        );
        readers.push(reader("dex_method", Policy::Exact, move || {
            json(dex_store::page(&root, &id, 0, 0, &artifact, 0, 64)?)
        }));
    }

    let managed = inputs.join("managed.dll");
    fs::write(&managed, corpus::managed_pe().bytes)?;
    let cil_artifact = cil_store::build(&managed, &root, 0x0600_0002)?;
    let cil_snapshot = store::snapshot_input(&managed, &root, 1 << 20)?;
    {
        let (root, id, artifact) = (
            root.clone(),
            cil_snapshot.binary_id.clone(),
            cil_artifact.artifact_id.clone(),
        );
        readers.push(reader("cil_method", Policy::Exact, move || {
            json(cil_store::page(&root, &id, 0x0600_0002, &artifact, 0, 64)?)
        }));
    }

    let class = inputs.join("C.class");
    fs::write(&class, corpus::jvm_class(b"()V", &[0x03, 0x3c, 0xb1], &[]))?;
    let class_snapshot = store::snapshot_input(&class, &root, 1 << 20)?;
    let jvm_artifact =
        jvm_store::build_with_snapshot(&root, &class_snapshot.binary_id, 0, &class_snapshot.path)?;
    {
        let (root, id, artifact) = (
            root.clone(),
            class_snapshot.binary_id.clone(),
            jvm_artifact.artifact_id.clone(),
        );
        readers.push(reader("jvm_method", Policy::Exact, move || {
            json(jvm_store::page(&root, &id, 0, &artifact, 0, 64)?)
        }));
    }
    // Builders read the published artifact pointers (`*.id`) before they
    // write. A damaged pointer must not redirect a build to other content.
    {
        let (root, id, path) = (
            root.clone(),
            dex_snapshot.binary_id.clone(),
            dex_snapshot.path.clone(),
        );
        readers.push(reader("dex_rebuild", Policy::Exact, move || {
            json(dex_store::build_with_snapshot(&root, &id, 0, 0, &path)?)
        }));
    }
    {
        let (root, id, path) = (
            root.clone(),
            cil_snapshot.binary_id.clone(),
            cil_snapshot.path.clone(),
        );
        readers.push(reader("cil_rebuild", Policy::Exact, move || {
            json(cil_store::build_with_snapshot(
                &root,
                &id,
                0x0600_0002,
                &path,
            )?)
        }));
    }
    {
        let (root, id, path) = (
            root.clone(),
            class_snapshot.binary_id.clone(),
            class_snapshot.path.clone(),
        );
        readers.push(reader("jvm_rebuild", Policy::Exact, move || {
            json(jvm_store::build_with_snapshot(&root, &id, 0, &path)?)
        }));
    }
    // `wasm_store::build_with_snapshot` is exercised separately below: it
    // does not verify the snapshot digest (see the ignored test).
    for (name, id) in [
        ("wasm_snapshot", wasm_snapshot.binary_id),
        ("dex_snapshot", dex_snapshot.binary_id),
        ("cil_snapshot", cil_snapshot.binary_id),
        ("jvm_snapshot", class_snapshot.binary_id),
    ] {
        let root = root.clone();
        readers.push(reader(name, Policy::Exact, move || {
            let path = store::open_snapshot(&root, &id)?;
            anyhow::ensure!(
                store::hash_file(&path)? == id,
                "open_snapshot returned bytes that do not hash to the binary id"
            );
            json(fs::read(&path)?)
        }));
    }

    // Child-origin record.
    let origin = serde_json::json!({"parent": binary, "kind": "zip_entry", "index": 3});
    let origin_id = store::save_child_origin(&root, &origin)?;
    {
        let root = root.clone();
        readers.push(reader("child_origin", Policy::Exact, move || {
            store::read_child_origin(&root, &origin_id)
        }));
    }
    Ok(Store {
        _scratch: scratch,
        root,
        readers,
    })
}

#[derive(Clone)]
enum Damage {
    Truncate(usize),
    Flip(usize, u8),
    Zero(usize, usize),
    Append(usize),
    Replace(PathBuf),
    Delete,
}

impl Damage {
    fn label(&self) -> String {
        match self {
            Self::Truncate(length) => format!("truncate to {length}"),
            Self::Flip(offset, bit) => format!("flip bit {bit} of byte {offset}"),
            Self::Zero(offset, length) => format!("zero {length} bytes at {offset}"),
            Self::Append(length) => format!("append {length} bytes"),
            Self::Replace(other) => format!(
                "swap in {}",
                other.file_name().unwrap_or_default().to_string_lossy()
            ),
            Self::Delete => "delete".into(),
        }
    }

    fn class(&self) -> &'static str {
        match self {
            Self::Truncate(_) => "truncate",
            Self::Flip(..) => "bit_flip",
            Self::Zero(..) => "zero_fill",
            Self::Append(_) => "append",
            Self::Replace(_) => "swap",
            Self::Delete => "delete",
        }
    }

    fn apply(&self, path: &Path, original: &[u8]) -> std::io::Result<()> {
        let mut bytes = original.to_vec();
        match self {
            Self::Truncate(length) => bytes.truncate(*length),
            Self::Flip(offset, bit) => bytes[*offset] ^= 1 << bit,
            Self::Zero(offset, length) => bytes[*offset..*offset + *length].fill(0),
            Self::Append(length) => bytes.extend(std::iter::repeat_n(0x5a, *length)),
            Self::Replace(other) => bytes = fs::read(other)?,
            Self::Delete => return fs::remove_file(path),
        }
        fs::write(path, bytes)
    }
}

fn damages(rng: &mut Rng, path: &Path, original: &[u8], siblings: &[PathBuf]) -> Vec<Damage> {
    let len = original.len();
    let mut damages = vec![Damage::Delete, Damage::Append(1), Damage::Append(64)];
    if len > 0 {
        damages.extend([
            Damage::Truncate(0),
            Damage::Truncate(len - 1),
            Damage::Truncate(len / 2),
        ]);
        let mut offsets = vec![0, len / 2, len - 1];
        let extra = (8 * scale() as usize).min(len);
        offsets.extend((0..extra).map(|_| rng.below(len)));
        if scale() >= 64 {
            // A long run flips a bit in every byte of every file.
            offsets.extend(0..len);
        }
        offsets.sort_unstable();
        offsets.dedup();
        for offset in offsets {
            damages.push(Damage::Flip(offset, rng.below(8) as u8));
        }
        let window = len.min(16);
        damages.push(Damage::Zero(rng.below(len - window + 1), window));
        damages.push(Damage::Zero(0, window));
    }
    for sibling in siblings
        .iter()
        .filter(|sibling| sibling.as_path() != path)
        .take(2)
    {
        if fs::read(sibling).is_ok_and(|other| other != original) {
            damages.push(Damage::Replace(sibling.clone()));
        }
    }
    damages
}

#[derive(Default)]
struct KindReport {
    files: usize,
    damages: usize,
    detected: usize,
    undetected: BTreeMap<&'static str, usize>,
}

#[test]
fn damaged_store_files_are_reported_and_never_returned_as_content() -> Result<()> {
    let store = build_store()?;
    let root = store.root.clone();

    // The intact answers. Every reader must succeed and be deterministic.
    let mut intact = Vec::new();
    for reader in &store.readers {
        let first =
            (reader.read)().with_context(|| format!("{} on the intact store", reader.name))?;
        let second = (reader.read)()?;
        assert_eq!(first, second, "{} is not deterministic", reader.name);
        intact.push(first);
    }

    let files = files_under(&root);
    assert!(
        files.len() >= 10,
        "the store holds only {} files",
        files.len()
    );
    let mut by_kind: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for file in &files {
        by_kind
            .entry(kind_of(&root, file))
            .or_default()
            .push(file.clone());
    }

    let mut violations = Vec::new();
    let mut known_manifest_defects = Vec::new();
    let mut report: BTreeMap<String, KindReport> = BTreeMap::new();
    let mut checks = 0_u64;
    for (file_index, file) in files.iter().enumerate() {
        let kind = kind_of(&root, file);
        let original = fs::read(file)?;
        let original_permissions = fs::metadata(file)?.permissions();
        #[cfg(unix)]
        let writable_permissions = {
            let mut permissions = original_permissions.clone();
            permissions.set_mode(permissions.mode() | 0o200);
            fs::set_permissions(file, permissions.clone())?;
            permissions
        };
        #[cfg(not(unix))]
        let writable_permissions = {
            make_writable(file)?;
            fs::metadata(file)?.permissions()
        };
        let mut rng = Rng::for_stream(base_seed(), "store_corruption", file_index as u64);
        let entry = report.entry(kind.clone()).or_default();
        entry.files += 1;
        for damage in damages(&mut rng, file, &original, &by_kind[&kind]) {
            damage.apply(file, &original)?;
            if fs::read(file).is_ok_and(|damaged| damaged == original) {
                // Zeroing bytes that were already zero changes nothing.
                continue;
            }
            let mut detected = false;
            // A batch container's verified index is cached by the process.
            // Start cold so every reader sees the file as it is now.
            zword::batch_pack::clear_caches();
            for (reader, expected) in store.readers.iter().zip(&intact) {
                checks += 1;
                let outcome = guarded(|| (reader.read)());
                let verdict = match outcome {
                    Err(panic) => Err(panic),
                    Ok(Err(_)) => Ok(Reaction::Reported),
                    Ok(Ok(value)) => judge(reader.policy, expected, &value),
                };
                match verdict {
                    Ok(Reaction::Reported) => detected = true,
                    Ok(Reaction::Unchanged) => {}
                    Err(problem) => {
                        let violation = format!(
                            "{}: {} after [{}] of {kind}: {problem}",
                            reader.name,
                            file.strip_prefix(&root).unwrap_or(file).display(),
                            damage.label(),
                        );
                        // Until profile v46 the sweep manifest was
                        // identified by its analysis profile, not by its
                        // content, and such a change was excused here. The
                        // sealed manifest has no excuse left.
                        if is_sweep_manifest(&kind) {
                            known_manifest_defects.push(violation.clone());
                        }
                        violations.push(violation);
                    }
                }
            }
            entry.damages += 1;
            if detected {
                entry.detected += 1;
            } else {
                *entry.undetected.entry(damage.class()).or_default() += 1;
            }
            // Restore the intact file before the next change.
            #[cfg(unix)]
            {
                let mut restored = fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(file)?;
                restored.write_all(&original)?;
            }
            #[cfg(not(unix))]
            fs::write(file, &original)?;
            fs::set_permissions(file, writable_permissions.clone())?;
            zword::batch_pack::clear_caches();
        }
        fs::set_permissions(file, original_permissions)?;
    }

    // The restored store answers exactly as it did before any damage.
    for (reader, expected) in store.readers.iter().zip(&intact) {
        let restored =
            (reader.read)().with_context(|| format!("{} on the restored store", reader.name))?;
        assert_eq!(
            &restored, expected,
            "{} changed after restoration",
            reader.name
        );
    }

    for (kind, entry) in &report {
        eprintln!(
            "store kind={kind} files={} damages={} reported={} silent={:?}",
            entry.files, entry.damages, entry.detected, entry.undetected
        );
    }
    eprintln!(
        "store corruption: {} files, {} reader checks, {} sweep-manifest violation(s), seed={:#x} scale={}",
        files.len(),
        checks,
        known_manifest_defects.len(),
        base_seed(),
        scale()
    );
    for defect in known_manifest_defects.iter().take(8) {
        eprintln!("sweep manifest violation: {defect}");
    }
    assert!(
        violations.is_empty(),
        "{} reader(s) returned unverified content or panicked:\n  {}",
        violations.len(),
        violations
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    );

    // Content that a reader returns must be covered by an integrity check:
    // for these kinds no truncation or bit flip may pass unnoticed by every
    // reader. Lock files, directory markers and write-side staging state
    // carry no returned content and are exempt.
    let mut silent = Vec::new();
    for (kind, entry) in &report {
        // The sealed sweep manifest and its inventory (`.bin`) are content.
        let content = kind.ends_with(".bin")
            || kind.ends_with(".pack")
            || kind.ends_with(".zwb")
            || kind.contains("/results/")
            || kind.contains("origins/")
            || is_sweep_manifest(kind);
        if !content {
            continue;
        }
        for class in ["truncate", "bit_flip", "zero_fill"] {
            if let Some(count) = entry.undetected.get(class) {
                silent.push(format!("{kind}: {count} unreported {class} change(s)"));
            }
        }
    }
    assert!(
        silent.is_empty(),
        "damage to returned content went unreported by every reader:\n  {}",
        silent.join("\n  ")
    );
    // Both layouts of native packs were damaged: the graph and semantic
    // pack files of a function directory, and a batch container.
    for name in ["/manifest-#.pack", "/decompilation-#.pack", ".zwb"] {
        assert!(
            report
                .iter()
                .any(|(kind, entry)| kind.ends_with(name) && entry.damages > 0),
            "no {name} file was damaged; kinds: {:?}",
            report.keys().collect::<Vec<_>>()
        );
    }
    Ok(())
}

/// A graph pack is the block payload, the manifest, and a 16-byte footer
/// (magic, manifest length). Every block is JSON followed by one newline.
/// The per-block digests cover the JSON, and nothing covered the newline: a
/// damaged separator byte was accepted without a diagnostic. The exhaustive
/// bit-flip run (`ZWORD_HOSTILE_SCALE=64`) found it. Readers now verify each
/// separator they pass.
#[test]
fn graph_pack_block_separators_are_verified() -> Result<()> {
    let scratch = Scratch::new("pack-separator")?;
    let root = scratch.0.join("store");
    let source = scratch.0.join("sample.elf");
    let symbols = vec![("entry".to_owned(), 0, 11), ("leaf".to_owned(), 12, 3)];
    fs::write(
        &source,
        corpus::elf64(62, &corpus::X86_64_CODE, &symbols, Vec::new(), false).bytes,
    )?;
    let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
    let binary = snapshot.binary_id;
    let prepared = sweep::prepare_sweep(&root, &binary, DiscoveryLimits::default())?;
    // This test is about the pack file format, so the sweep writes pack
    // files. Containers are covered by the damage test above and, bit by
    // bit, by `every_flipped_bit_truncation_and_extension_is_reported` in
    // `src/batch_pack.rs`.
    let mut runner = sweep::SweepRunner::open(&root, &binary, &prepared.sweep_id)?;
    runner.use_function_files();
    for _ in 0..64 {
        let open = || zword::image::Image::open(&store::open_snapshot(&root, &binary)?);
        if runner.run(8, open)?.pending == 0 {
            break;
        }
    }
    let rows = sweep::read_sweep_page(&root, &binary, &prepared.sweep_id, 0, 128)?;
    let mut checked_packs = 0;
    for entry in &rows.entries {
        let Some(result) = &entry.result else {
            continue;
        };
        let Some(graph) = result.graph_artifact_id.as_deref() else {
            continue;
        };
        let address = result.address;
        let read_all = || -> Result<usize> {
            let (loaded, _) =
                store::load_function_graph(&root, &binary, address, Some(graph), 100_000, 10_000)?;
            let mut paged = 0;
            let mut offset = 0;
            loop {
                let page = store::read_function_page_artifact(
                    &root,
                    &binary,
                    address,
                    offset,
                    1,
                    Some(graph),
                )?;
                paged += page.blocks.len();
                match page.next_offset {
                    Some(next) => offset = next,
                    None => break,
                }
            }
            anyhow::ensure!(paged == loaded.blocks.len(), "page and load disagree");
            Ok(paged)
        };
        let blocks = read_all()?;
        assert!(blocks > 0);

        let name = format!("manifest-{graph}.pack");
        let pack = files_under(&root)
            .into_iter()
            .find(|path| path.file_name().is_some_and(|file| file == name.as_str()))
            .context("graph pack not found")?;
        let original = fs::read(&pack)?;
        let footer = original.len() - 16;
        let manifest_bytes = u64::from_le_bytes(original[footer + 8..].try_into()?) as usize;
        let payload = footer - manifest_bytes;
        // Compact JSON has no raw newline, so each newline in the payload is
        // a block separator, and there is exactly one per block.
        let separators: Vec<usize> = (0..payload)
            .filter(|&offset| original[offset] == b'\n')
            .collect();
        assert_eq!(separators.len(), blocks);
        assert_eq!(separators.last(), Some(&(payload - 1)));

        let was_readonly = make_writable(&pack)?;
        for &separator in &separators {
            for bit in [0, 5, 7] {
                let mut damaged = original.clone();
                damaged[separator] ^= 1 << bit;
                fs::write(&pack, &damaged)?;
                assert!(
                    read_all().is_err(),
                    "bit {bit} of the separator at byte {separator} was not verified"
                );
            }
        }
        fs::write(&pack, &original)?;
        if was_readonly {
            let mut permissions = fs::metadata(&pack)?.permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&pack, permissions)?;
        }
        assert_eq!(read_all()?, blocks);
        checked_packs += 1;
    }
    assert!(
        checked_packs >= 2,
        "the fixture produced {checked_packs} graph packs"
    );
    Ok(())
}

fn is_sweep_manifest(kind: &str) -> bool {
    kind.starts_with("sweeps/") && kind.ends_with("/manifest.json")
}

/// Up to sweep profile v45 a sweep's `manifest.json` held the discovered
/// candidates and unexplored ranges, but the sweep ID names only the analysis
/// profile and limits. Nothing tied the stored candidates to an integrity
/// value, so a single flipped bit that kept the JSON valid changed the
/// candidate a reader returned (46 such flips in the fixture).
///
/// From profile v46 the manifest is sealed by its SHA-256 and lists the
/// digest of every chunk of the candidate inventory, which now holds the
/// candidates. The same flip, applied where the address is stored, must be
/// reported.
#[test]
fn sweep_manifest_candidate_change_is_detected() -> Result<()> {
    let scratch = Scratch::new("sweep-manifest")?;
    let root = scratch.0.join("store");
    let source = scratch.0.join("sample.elf");
    let symbols = vec![("entry".to_owned(), 0, 11), ("leaf".to_owned(), 12, 3)];
    fs::write(
        &source,
        corpus::elf64(62, &corpus::X86_64_CODE, &symbols, Vec::new(), false).bytes,
    )?;
    let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
    let binary = snapshot.binary_id;
    let prepared = sweep::prepare_sweep(&root, &binary, DiscoveryLimits::default())?;
    let intact = serde_json::to_value(sweep::read_sweep_page(
        &root,
        &binary,
        &prepared.sweep_id,
        0,
        128,
    )?)?;
    let first = intact["entries"][0]["candidate"]["address"]
        .as_u64()
        .context("no candidate address")?;
    // The first candidate is the ELF entry point, 0x400200 (4194816).
    assert_eq!(first, corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64);

    // Flip the low bit of that address in the plan file that stores it: the
    // last decimal digit where a plan spells it as JSON, the low byte where
    // a sealed plan's inventory keeps it as a little-endian address row
    // (its candidate chunks are stored deflated, so the JSON spelling is
    // not in the file).
    let needle = format!("\"address\":{first}");
    let row = first.to_le_bytes();
    let plan = root.join("sweeps").join(&binary).join(&prepared.sweep_id);
    let (file, mut bytes, at) = files_under(&plan)
        .into_iter()
        .filter_map(|file| {
            let bytes = fs::read(&file).ok()?;
            let at = bytes
                .windows(needle.len())
                .position(|window| window == needle.as_bytes())
                .map(|at| at + needle.len() - 1)
                .or_else(|| bytes.windows(row.len()).position(|window| window == row))?;
            Some((file, bytes, at))
        })
        .next()
        .context("candidate address not found in the sweep plan")?;
    bytes[at] ^= 1;
    make_writable(&file)?;
    fs::write(&file, &bytes)?;

    let damaged = sweep::read_sweep_page(&root, &binary, &prepared.sweep_id, 0, 128);
    assert!(
        damaged.is_err(),
        "a modified sweep plan was returned as candidate 0x{:x}",
        damaged
            .ok()
            .and_then(|page| serde_json::to_value(page).ok())
            .and_then(|page| page["entries"][0]["candidate"]["address"].as_u64())
            .unwrap_or_default()
    );

    // The sealed manifest itself: no single-bit change of any byte may be
    // read back as a plan.
    bytes[at] ^= 1;
    fs::write(&file, &bytes)?;
    assert_eq!(
        serde_json::to_value(sweep::read_sweep_page(
            &root,
            &binary,
            &prepared.sweep_id,
            0,
            128
        )?)?,
        intact
    );
    // Every byte of a sealed plan's inventory, deflated candidate chunks
    // included, is covered: a single-bit change is never read back.
    for inventory in files_under(&plan).into_iter().filter(|file| {
        file.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("inventory-"))
    }) {
        let original = fs::read(&inventory)?;
        make_writable(&inventory)?;
        for offset in 0..original.len() {
            let mut flipped = original.clone();
            flipped[offset] ^= 1 << (offset % 8);
            fs::write(&inventory, &flipped)?;
            assert!(
                sweep::read_sweep_page(&root, &binary, &prepared.sweep_id, 0, 128).is_err()
                    || sweep::read_sweep_ranges(&root, &binary, &prepared.sweep_id, 0, 128)
                        .is_err(),
                "bit {} of inventory byte {offset} was not verified",
                offset % 8
            );
        }
        fs::write(&inventory, &original)?;
    }
    let manifest = plan.join("manifest.json");
    let original = fs::read(&manifest)?;
    make_writable(&manifest)?;
    for offset in 0..original.len() {
        let mut flipped = original.clone();
        flipped[offset] ^= 1 << (offset % 8);
        fs::write(&manifest, &flipped)?;
        assert!(
            sweep::read_sweep_page(&root, &binary, &prepared.sweep_id, 0, 128).is_err()
                && sweep::sweep_progress(&root, &binary, &prepared.sweep_id).is_err()
                && sweep::read_sweep_ranges(&root, &binary, &prepared.sweep_id, 0, 128).is_err(),
            "bit {} of manifest byte {offset} was not verified",
            offset % 8
        );
    }
    Ok(())
}

/// The Wasm builder once trusted the snapshot path and never checked that the
/// bytes hash to the binary ID, unlike the DEX, CIL and JVM builders: a
/// snapshot modified after import was analyzed and published under the
/// original identity. It now verifies the digest before building.
#[test]
fn wasm_build_rejects_a_snapshot_that_no_longer_matches_its_id() -> Result<()> {
    let scratch = Scratch::new("wasm-digest")?;
    let root = scratch.0.join("store");
    let source = scratch.0.join("sample.wasm");
    fs::write(&source, corpus::wasm_module())?;
    let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
    let intact = wasm_store::build_with_snapshot(&root, &snapshot.binary_id, 1, &snapshot.path)?;
    assert_eq!(intact.metadata.operator_count, 4);

    // Flip one bit of an operand in the stored snapshot: `local.get 1`
    // becomes `local.get 0`.
    let mut bytes = fs::read(&snapshot.path)?;
    let at = bytes
        .windows(4)
        .position(|window| window == [0x20, 0, 0x20, 1])
        .context("fixture body not found")?
        + 3;
    bytes[at] ^= 1;
    make_writable(&snapshot.path)?;
    fs::write(&snapshot.path, &bytes)?;
    assert_ne!(store::hash_file(&snapshot.path)?, snapshot.binary_id);
    assert!(store::open_snapshot(&root, &snapshot.binary_id).is_err());
    let rebuilt = wasm_store::build_with_snapshot(&root, &snapshot.binary_id, 1, &snapshot.path);
    assert!(
        rebuilt.is_err(),
        "a modified snapshot was analyzed under the original binary id"
    );
    Ok(())
}
