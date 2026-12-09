//! Resumable JVM method sweeps for a class file or a class archive.

use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    dex_store::{checked_file, digest},
    jvm_archive::{self, ClassMember, MemberIssue},
    jvm_store::{FORMAT, JvmInputCache, Profile, build_sweep_batch},
    store::{object_directory, trust, validate_binary_id},
    sweep::{SweepResultStatus, SweepStatus, publish_json},
    sweep_results::{
        self, BatchRecord, Isolated, checked_directory, claim_batch, isolate_batch,
        open_checked_lock,
    },
};

const MAX_METHODS: usize = 1_000_000;
const MAX_PLAN_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SLICE: usize = sweep_results::MAX_BATCH_ROWS;
pub const MAX_PAGE: usize = 128;
pub const MAX_CLASS_PAGE: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    binary_id: String,
    profile: String,
    classes: Vec<ClassMember>,
}

impl Plan {
    fn id(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }

    fn inventory(&self) -> Result<Inventory> {
        ensure!(
            self.classes.len() <= jvm_archive::MAX_CLASSES,
            "too many JVM class members"
        );
        let mut inventory = Inventory::default();
        let mut previous = None;
        let mut name_bytes = 0;
        for member in &self.classes {
            match (&member.entry_index, &member.entry_name) {
                (Some(index), Some(name)) => {
                    ensure!(
                        previous.is_none_or(|old| old < *index)
                            && *index < jvm_archive::MAX_ARCHIVE_ENTRIES
                            && name.len() <= jvm_archive::MAX_ENTRY_NAME_BYTES
                            && name.ends_with(".class"),
                        "invalid JVM sweep archive member"
                    );
                    name_bytes += name.len();
                    ensure!(
                        name_bytes <= jvm_archive::MAX_TOTAL_NAME_BYTES,
                        "JVM archive names exceed the plan budget"
                    );
                    previous = Some(*index);
                }
                (None, None) => ensure!(
                    self.classes.len() == 1
                        && member.binary_id.as_deref() == Some(self.binary_id.as_str()),
                    "invalid JVM standalone class member"
                ),
                _ => bail!("invalid JVM class member identity"),
            }
            if let Some(id) = &member.binary_id {
                validate_binary_id(id)?;
            }
            if let Some(issue) = &member.issue {
                ensure!(
                    member.method_count == 0,
                    "failed JVM class member has methods"
                );
                let message = match issue {
                    MemberIssue::Unsupported(message) => {
                        inventory.unsupported_classes += 1;
                        message
                    }
                    MemberIssue::Failed(message) => {
                        inventory.failed_classes += 1;
                        message
                    }
                };
                ensure!(
                    message.len() <= 512,
                    "JVM class member diagnostic exceeds the limit"
                );
            } else {
                ensure!(
                    member.binary_id.is_some() && member.method_count <= usize::from(u16::MAX),
                    "invalid JVM class method count or input pin"
                );
            }
            inventory.methods = inventory
                .methods
                .checked_add(member.method_count)
                .context("JVM method count overflow")?;
            ensure!(
                inventory.methods <= MAX_METHODS,
                "JVM sweep exceeds the one-million-method limit"
            );
            inventory.ends.push(inventory.methods);
        }
        Ok(inventory)
    }
}

#[derive(Default)]
struct Inventory {
    /// Exclusive end ordinal for each class, including classes with no methods.
    ends: Vec<usize>,
    methods: usize,
    failed_classes: usize,
    unsupported_classes: usize,
}

#[derive(Debug, Serialize)]
pub struct Progress {
    pub binary_id: String,
    pub sweep_id: String,
    pub status: SweepStatus,
    pub class_count: usize,
    pub failed_classes: usize,
    pub unsupported_classes: usize,
    pub method_count: usize,
    pub pending: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed_this_call: Option<usize>,
    pub complete: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub failed: usize,
}

#[derive(Debug, Serialize)]
pub struct ClassPage<'a> {
    binary_id: &'a str,
    sweep_id: &'a str,
    offset: usize,
    entries: &'a [ClassMember],
    next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub binary_id: String,
    pub sweep_id: String,
    pub offset: usize,
    pub entries: Vec<Entry>,
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub class_ordinal: usize,
    pub class_binary_id: String,
    pub method_index: usize,
    pub result: Option<MethodResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
    Absent,
}

impl MethodStatus {
    fn parse(status: &str) -> Result<Self> {
        match status {
            "complete" => Ok(Self::Complete),
            "partial" => Ok(Self::Partial),
            "unsupported" => Ok(Self::Unsupported),
            "failed" => Ok(Self::Failed),
            "absent" => Ok(Self::Absent),
            _ => bail!("unknown JVM method coverage status"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodResult {
    pub status: MethodStatus,
    /// The pinned decompilation artifact. It serializes exactly as the
    /// string it was before isolation. It is `null` only in a failed row
    /// recorded for an isolated panic; that row carries the cause in
    /// `diagnostic` and could not be recorded before.
    pub artifact_id: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResult {
    sweep_id: String,
    class_ordinal: usize,
    method_index: usize,
    result: MethodResult,
}

impl BatchRecord for StoredResult {
    fn status(&self) -> SweepResultStatus {
        match self.result.status {
            MethodStatus::Complete => SweepResultStatus::Complete,
            MethodStatus::Partial => SweepResultStatus::Partial,
            MethodStatus::Absent | MethodStatus::Unsupported => SweepResultStatus::Unsupported,
            MethodStatus::Failed => SweepResultStatus::Failed,
        }
    }
}

/// The caller supplies a verified snapshot of a class, JAR, or supported archive.
pub fn prepare_with_snapshot(
    cache: &JvmInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Progress> {
    let profile = Profile::CURRENT;
    let parent = plans_directory(root, binary_id, true)?;
    let version = profile.version();
    let pointer = parent.join(format!("current-v{version}.json"));
    let prepared = || -> Result<Option<Progress>> {
        match read_checked::<String>(root, &pointer, 1024) {
            Ok(id) => {
                let runner = Runner::open(root, binary_id, &id)?;
                ensure!(
                    runner.profile == profile,
                    "JVM sweep current pointer profile mismatch"
                );
                Ok(Some(runner.progress()?))
            }
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|source| source.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    };
    if let Some(progress) = prepared()? {
        return Ok(progress);
    }
    let lock = open_checked_lock(&parent.join(format!("prepare-v{version}.lock")))?;
    lock.lock()?;
    if let Some(progress) = prepared()? {
        return Ok(progress);
    }
    let plan = Plan {
        binary_id: binary_id.to_owned(),
        profile: profile.name().into(),
        classes: jvm_archive::inventory(cache, root, binary_id, path)?,
    };
    let inventory = plan.inventory()?;
    let sweep_id = plan.id()?;
    let directory = checked_directory(&parent, &sweep_id, true)?;
    checked_directory(&directory, "claims", true)?;
    checked_directory(&directory, "results", true)?;
    let manifest = directory.join("plan.json");
    let runner = if manifest.try_exists()? {
        Runner::open(root, binary_id, &sweep_id)?
    } else {
        publish_json(&manifest, &plan, MAX_PLAN_BYTES)?;
        Runner {
            root: root.to_owned(),
            plan,
            profile,
            inventory,
            directory,
            sweep_id: sweep_id.clone(),
        }
    };
    publish_json(&pointer, &sweep_id, 1024)?;
    runner.progress()
}

pub struct Runner {
    root: PathBuf,
    plan: Plan,
    profile: Profile,
    inventory: Inventory,
    directory: PathBuf,
    sweep_id: String,
}

pub(crate) fn read_integrity(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    offset: usize,
    limit: usize,
) -> Result<sweep_results::IntegrityPage> {
    let runner = Runner::open(root, binary_id, sweep_id)?;

    let first_body = 0;
    let results = checked_directory(&runner.directory, "results", false)?;
    let index = sweep_results::scan_batches_for_store(
        root,
        &results,
        runner.inventory.methods,
        first_body,
    )?;
    index.integrity_page(
        &results,
        binary_id,
        sweep_id,
        first_body,
        offset,
        limit,
        |row, saved: &StoredResult| validate_result_row(sweep_id, runner.selector(row), saved),
    )
}

fn validate_result_row(
    sweep_id: &str,
    (class_ordinal, method_index): (usize, usize),
    saved: &StoredResult,
) -> Result<()> {
    ensure!(
        saved.sweep_id == sweep_id
            && saved.class_ordinal == class_ordinal
            && saved.method_index == method_index,
        "JVM sweep result does not match its plan"
    );
    if let Some(artifact_id) = &saved.result.artifact_id {
        validate_binary_id(artifact_id)?;
    } else {
        ensure!(
            saved.result.status == MethodStatus::Failed && saved.result.diagnostic.is_some(),
            "JVM sweep method result lacks an artifact ID or failure diagnostic"
        );
    }
    Ok(())
}

impl Runner {
    pub fn open(root: &Path, binary_id: &str, sweep_id: &str) -> Result<Self> {
        validate_binary_id(sweep_id)?;
        let parent = plans_directory(root, binary_id, false)?;
        let directory = checked_directory(&parent, sweep_id, false)?;
        let plan: Plan = read_checked(root, &directory.join("plan.json"), MAX_PLAN_BYTES)?;
        ensure!(
            plan.binary_id == binary_id && plan.id()? == sweep_id,
            "JVM sweep plan pin mismatch"
        );
        let profile = Profile::from_name(&plan.profile)?;
        let inventory = plan.inventory()?;
        Ok(Self {
            root: root.to_owned(),
            plan,
            profile,
            inventory,
            directory,
            sweep_id: sweep_id.to_owned(),
        })
    }

    pub fn progress(&self) -> Result<Progress> {
        let directory = checked_directory(&self.directory, "results", false)?;
        Ok(self.summarize(&self.statuses(&directory)?, None))
    }

    /// Resolve each class only after the slice has claimed one of its methods.
    ///
    /// A method whose build panics is recorded as failed, with no artifact
    /// and a `panic: ` diagnostic, and the rest of the slice is published.
    /// An error returned by a class's batch build, transient or not, still
    /// fails the slice without recording a row, so it is retried by the next
    /// slice without a bound.
    pub fn run(
        &self,
        cache: &JvmInputCache,
        limit: usize,
        mut resolve: impl FnMut(&str) -> Result<PathBuf>,
    ) -> Result<Progress> {
        ensure!(
            (1..=MAX_SLICE).contains(&limit),
            "invalid JVM sweep slice limit"
        );
        let directory = checked_directory(&self.directory, "results", true)?;
        let claims_path = checked_directory(&self.directory, "claims", true)?;
        let claims = claim_batch(&claims_path, 0, limit, || self.statuses(&directory))?;
        let selected: Vec<_> = claims
            .iter()
            .map(|(row, _)| {
                let (class, method) = self.selector(*row);
                (*row, class, method)
            })
            .collect();
        let mut saved = Vec::with_capacity(selected.len());
        for group in selected.chunk_by(|left, right| left.1 == right.1) {
            let class_ordinal = group[0].1;
            let binary_id = self.class_id(class_ordinal)?;
            let path = resolve(binary_id)?;
            let methods: Vec<_> = group.iter().map(|(_, _, method)| *method).collect();
            // A panic in one method becomes that row's failure only.
            let artifacts = isolate_batch(&methods, |methods| {
                build_sweep_batch(cache, &self.root, binary_id, methods, &path, self.profile)
            })?;
            for ((row, ordinal, method_index), artifact) in group.iter().copied().zip(artifacts) {
                let artifact = match artifact {
                    Isolated::Built(artifact) => artifact,
                    Isolated::Panicked(diagnostic) => {
                        saved.push((
                            row,
                            StoredResult {
                                sweep_id: self.sweep_id.clone(),
                                class_ordinal: ordinal,
                                method_index,
                                result: MethodResult {
                                    status: MethodStatus::Failed,
                                    artifact_id: None,
                                    diagnostic: Some(diagnostic),
                                },
                            },
                        ));
                        continue;
                    }
                };
                let metadata = &artifact.metadata;
                ensure!(
                    metadata.binary_id == binary_id
                        && metadata.method_index == method_index
                        && metadata.schema_version == self.profile.version()
                        && metadata.semantic_format == FORMAT,
                    "JVM decompilation does not match the claimed method"
                );
                validate_binary_id(&artifact.artifact_id)?;
                saved.push((
                    row,
                    StoredResult {
                        sweep_id: self.sweep_id.clone(),
                        class_ordinal: ordinal,
                        method_index,
                        result: MethodResult {
                            status: MethodStatus::parse(&metadata.status)?,
                            artifact_id: Some(artifact.artifact_id),
                            diagnostic: metadata.diagnostics.first().cloned(),
                        },
                    },
                ));
            }
        }
        if !saved.is_empty() {
            sweep_results::publish_batch(&directory, &saved)?;
        }
        drop(claims);
        Ok(self.summarize(&self.statuses(&directory)?, Some(saved.len())))
    }

    pub fn read_classes(&self, offset: usize, limit: usize) -> Result<ClassPage<'_>> {
        let count = self.plan.classes.len();
        let end = page_end(count, offset, limit, MAX_CLASS_PAGE)?;
        Ok(ClassPage {
            binary_id: &self.plan.binary_id,
            sweep_id: &self.sweep_id,
            offset,
            entries: &self.plan.classes[offset..end],
            next_offset: (end < count).then_some(end),
        })
    }

    pub fn read_page(&self, offset: usize, limit: usize) -> Result<Page> {
        let count = self.inventory.methods;
        let end = page_end(count, offset, limit, MAX_PAGE)?;
        let mut entries = Vec::with_capacity(end - offset);
        for index in offset..end {
            let (class_ordinal, method_index) = self.selector(index);
            entries.push(Entry {
                class_ordinal,
                class_binary_id: self.class_id(class_ordinal)?.to_owned(),
                method_index,
                result: None,
            });
        }
        let directory = checked_directory(&self.directory, "results", false)?;
        let index = sweep_results::scan_batches_for_store(&self.root, &directory, count, 0)?;
        index.visit_records(&directory, offset..end, |row, saved: StoredResult| {
            let entry = &mut entries[row - offset];
            validate_result_row(
                &self.sweep_id,
                (entry.class_ordinal, entry.method_index),
                &saved,
            )?;
            entry.result = Some(saved.result);
            Ok(())
        })?;
        Ok(Page {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            offset,
            entries,
            next_offset: (end < count).then_some(end),
        })
    }

    fn class_id(&self, class_ordinal: usize) -> Result<&str> {
        self.plan.classes[class_ordinal]
            .binary_id
            .as_deref()
            .context("missing class input pin")
    }

    fn selector(&self, ordinal: usize) -> (usize, usize) {
        let class = self.inventory.ends.partition_point(|end| *end <= ordinal);
        let start = class
            .checked_sub(1)
            .map_or(0, |previous| self.inventory.ends[previous]);
        (class, ordinal - start)
    }

    fn statuses(&self, directory: &Path) -> Result<Vec<Option<SweepResultStatus>>> {
        sweep_results::scan_batch_statuses_for_store(
            &self.root,
            directory,
            self.inventory.methods,
            0,
        )
    }

    fn summarize(
        &self,
        statuses: &[Option<SweepResultStatus>],
        processed_this_call: Option<usize>,
    ) -> Progress {
        let method_count = self.inventory.methods;
        let class_count = self.plan.classes.len();
        let mut value = Progress {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            status: SweepStatus::Pending,
            class_count,
            method_count,
            failed_classes: self.inventory.failed_classes,
            unsupported_classes: self.inventory.unsupported_classes,
            pending: 0,
            complete: 0,
            partial: 0,
            unsupported: 0,
            failed: 0,
            processed_this_call,
        };
        for status in statuses {
            match status {
                None => value.pending += 1,
                Some(SweepResultStatus::Complete) => value.complete += 1,
                Some(SweepResultStatus::Partial) => value.partial += 1,
                Some(SweepResultStatus::Unsupported) => value.unsupported += 1,
                Some(SweepResultStatus::Failed) => value.failed += 1,
            }
        }
        let classes_valid = value.failed_classes == 0 && value.unsupported_classes == 0;
        value.status = match value.pending {
            0 if value.complete == method_count && classes_valid => SweepStatus::Complete,
            0 if value.failed == method_count
                && (classes_valid || value.failed_classes == class_count) =>
            {
                SweepStatus::Failed
            }
            0 if value.unsupported == method_count
                && (classes_valid || value.unsupported_classes == class_count) =>
            {
                SweepStatus::Unsupported
            }
            0 => SweepStatus::Partial,
            pending if pending == method_count => SweepStatus::Pending,
            _ => SweepStatus::InProgress,
        };
        value
    }
}

fn page_end(count: usize, offset: usize, limit: usize, max_limit: usize) -> Result<usize> {
    ensure!(
        offset <= count && (1..=max_limit).contains(&limit),
        "invalid JVM sweep page range"
    );
    Ok((offset + limit).min(count))
}

fn plans_directory(root: &Path, binary_id: &str, create: bool) -> Result<PathBuf> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    checked_directory(&directory, "jvm-sweeps", create)
}

fn read_checked<T: DeserializeOwned>(root: &Path, path: &Path, limit: u64) -> Result<T> {
    let input = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &input)?;
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "JVM sweep metadata exceeds its size limit"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{jvm::tests::class_with_method, store};
    use std::fs;

    struct TestRoot {
        path: PathBuf,
        cleanup: bool,
    }

    impl TestRoot {
        fn new() -> Self {
            #[cfg(windows)]
            {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let path = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"))
                    .join(format!("zword-jvm-sweep-{}-{sequence}", std::process::id()));
                Self {
                    path,
                    cleanup: true,
                }
            }
            #[cfg(not(windows))]
            {
                Self {
                    path: std::env::temp_dir(),
                    cleanup: false,
                }
            }
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            if self.cleanup {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn test_materialization() -> Result<(TestRoot, store::Materialization)> {
        let root = TestRoot::new();
        let materialization = store::Materialization::new(&root.path)?;
        Ok((root, materialization))
    }

    #[cfg(windows)]
    #[test]
    fn local_jvm_plan_with_public_acl_is_refused() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let binary_id = "c".repeat(64);
        store::object_directory(root, &binary_id, true)?;
        ensure!(
            trust::origin(root) == trust::Origin::Local,
            "test store was not local"
        );
        let plan = Plan {
            binary_id: binary_id.clone(),
            profile: Profile::CURRENT.name().to_owned(),
            classes: Vec::new(),
        };
        let sweep_id = plan.id()?;
        let parent = plans_directory(root, &binary_id, true)?;
        let directory = checked_directory(&parent, &sweep_id, true)?;
        let manifest = directory.join("plan.json");
        publish_json(&manifest, &plan, MAX_PLAN_BYTES)?;
        Runner::open(root, &binary_id, &sweep_id)?;
        let changed = std::process::Command::new("icacls")
            .arg(&manifest)
            .arg("/grant")
            .arg("*S-1-1-0:(M)")
            .output()?;
        ensure!(
            changed.status.success(),
            "icacls could not change JVM plan ACL"
        );
        let refused = Runner::open(root, &binary_id, &sweep_id)
            .err()
            .context("a public Local JVM plan was admitted")?;
        ensure!(
            refused.downcast_ref::<trust::UnsafeLocalCache>().is_some(),
            "unexpected Local JVM plan refusal: {refused:#}"
        );
        Ok(())
    }

    #[test]
    fn isolated_failure_rows_validate_and_pinned_rows_keep_their_bytes() {
        let row = |status, artifact_id: Option<String>, diagnostic: Option<&str>| StoredResult {
            sweep_id: "s".to_owned(),
            class_ordinal: 1,
            method_index: 2,
            result: MethodResult {
                status,
                artifact_id,
                diagnostic: diagnostic.map(str::to_owned),
            },
        };
        // A pinned row has the bytes it had when the ID was a plain string.
        let id = "a".repeat(64);
        let pinned = row(MethodStatus::Complete, Some(id.clone()), None);
        assert_eq!(
            serde_json::to_string(&pinned).unwrap(),
            format!(
                r#"{{"sweep_id":"s","class_ordinal":1,"method_index":2,"result":{{"status":"complete","artifact_id":"{id}","diagnostic":null}}}}"#
            )
        );
        validate_result_row("s", (1, 2), &pinned).unwrap();
        let panicked = row(MethodStatus::Failed, None, Some("panic: boom at a.rs:1:1"));
        let stored = serde_json::to_string(&panicked).unwrap();
        assert!(stored.contains(r#""status":"failed","artifact_id":null,"diagnostic":"panic: "#));
        let decoded: StoredResult = serde_json::from_str(&stored).unwrap();
        validate_result_row("s", (1, 2), &decoded).unwrap();
        assert_eq!(decoded.status(), SweepResultStatus::Failed);
        // Only a failed row with a diagnostic may lack its artifact.
        assert!(validate_result_row("s", (1, 2), &row(MethodStatus::Failed, None, None)).is_err());
        let unpinned = row(MethodStatus::Complete, None, Some("x"));
        assert!(validate_result_row("s", (1, 2), &unpinned).is_err());
    }

    #[test]
    fn legacy_sweep_and_current_profiles_keep_separate_pins() -> Result<()> {
        let (_test_root, staging) = test_materialization()?;
        let root = staging.directory();
        let input = root.join("Sample.class");
        fs::write(&input, class_with_method(b"()I", &[3, 0xac], &[0, 0, 0, 0]))?;
        let snapshot = store::snapshot_input(&input, root, 4096)?;
        let id = &snapshot.binary_id;
        let cache = JvmInputCache::default();
        let parent = plans_directory(root, id, true)?;
        let old = Plan {
            binary_id: id.clone(),
            profile: "jvm_pseudocode-v1".into(),
            classes: jvm_archive::inventory(&cache, root, id, &snapshot.path)?,
        };
        let old_id = old.id()?;
        let directory = checked_directory(&parent, &old_id, true)?;
        checked_directory(&directory, "claims", true)?;
        checked_directory(&directory, "results", true)?;
        let plan = directory.join("plan.json");
        let old_plan = serde_json::to_vec(&old)?;
        fs::write(&plan, &old_plan)?;
        let pointer = parent.join("current-v1.json");
        let old_pointer = serde_json::to_vec(&old_id)?;
        fs::write(&pointer, &old_pointer)?;

        let new = prepare_with_snapshot(&cache, root, id, &snapshot.path)?;
        assert_ne!(old_id, new.sweep_id);
        assert_eq!(fs::read(&pointer)?, old_pointer);
        assert_eq!(fs::read(&plan)?, old_plan);
        let new_pointer = parent.join("current-v2.json");
        assert_eq!(
            read_checked::<String>(root, &new_pointer, 1024)?,
            new.sweep_id
        );
        let old_runner = Runner::open(root, id, &old_id)?;
        assert_eq!(old_runner.progress()?.pending, 1);
        assert_eq!(
            old_runner
                .run(&cache, 1, |_| Ok(snapshot.path.clone()))?
                .complete,
            1
        );
        let page = old_runner.read_page(0, 1)?;
        let v1_pin = page.entries[0]
            .result
            .as_ref()
            .unwrap()
            .artifact_id
            .as_deref();
        let v1_pin = v1_pin.unwrap();
        let read = |pin: &str| crate::jvm_store::page(root, id, 0, pin, 0, 1);
        assert_eq!(read(v1_pin)?.artifact.metadata.schema_version, 1);

        let v2 = cache.build_with_snapshot(root, id, 0, &snapshot.path)?;
        assert_ne!(v2.artifact_id, *v1_pin);
        assert_eq!(read(v1_pin)?.artifact.metadata.schema_version, 1);
        assert_eq!(read(&v2.artifact_id)?.artifact.metadata.schema_version, 2);
        assert!(
            read(&"0".repeat(64))
                .unwrap_err()
                .to_string()
                .contains("pin does not match")
        );

        let new_runner = Runner::open(root, id, &new.sweep_id)?;
        assert_eq!(
            new_runner
                .run(&cache, 1, |_| Ok(snapshot.path.clone()))?
                .complete,
            1
        );
        let page = new_runner.read_page(0, 1)?;
        assert_eq!(
            page.entries[0].result.as_ref().unwrap().artifact_id,
            Some(v2.artifact_id)
        );
        fs::write(new_pointer, old_pointer)?;
        assert!(
            prepare_with_snapshot(&cache, root, id, &snapshot.path)
                .unwrap_err()
                .to_string()
                .contains("pointer profile mismatch")
        );
        Ok(())
    }

    #[test]
    fn class_sweep_retries_a_missing_snapshot_and_reopens_offline() -> Result<()> {
        let (_test_root, staging) = test_materialization()?;
        let root = staging.directory();
        let input = root.join("Sample.class");
        fs::write(&input, class_with_method(b"()I", &[3, 0xac], &[0, 0, 0, 0]))?;
        let snapshot = store::snapshot_input(&input, root, 4096)?;
        let id = &snapshot.binary_id;
        let cache = JvmInputCache::default();
        let prepared = prepare_with_snapshot(&cache, root, id, &snapshot.path)?;
        assert_eq!((prepared.class_count, prepared.pending), (1, 1));
        let runner = Runner::open(root, id, &prepared.sweep_id)?;
        assert!(
            runner
                .run(&cache, 1, |_| bail!("temporary snapshot interruption"))
                .is_err()
        );
        assert!(runner.read_page(0, 1)?.entries[0].result.is_none());
        let done = runner.run(&cache, 1, |child| {
            assert_eq!(child, id);
            Ok(snapshot.path.clone())
        })?;
        assert_eq!((done.complete, done.processed_this_call), (1, Some(1)));
        fs::rename(&snapshot.path, root.join("offline.class"))?;
        let restarted = Runner::open(root, id, &prepared.sweep_id)?;
        assert_eq!(restarted.progress()?.pending, 0);
        assert_eq!(restarted.read_classes(0, 1)?.entries.len(), 1);
        let page = restarted.read_page(0, 1)?;
        let method = page.entries[0].result.as_ref().unwrap();
        assert_eq!(method.status, MethodStatus::Complete);
        assert_eq!(
            crate::jvm_store::page(root, id, 0, method.artifact_id.as_deref().unwrap(), 0, 1)?
                .lines[0]
                .opcode,
            3
        );
        let manifest = restarted.directory.join("plan.json");
        let mut changed: Plan = read_checked(root, &manifest, MAX_PLAN_BYTES)?;
        changed.classes[0].method_count = 2;
        fs::write(manifest, serde_json::to_vec(&changed)?)?;
        assert!(
            Runner::open(root, id, &prepared.sweep_id)
                .err()
                .unwrap()
                .to_string()
                .contains("plan pin mismatch")
        );
        Ok(())
    }
}
