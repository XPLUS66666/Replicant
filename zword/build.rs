use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    emit_build_commit();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Debug Clap parsers use larger stack frames as the command set grows.
    // Give the CLI an 8 MiB stack reservation, leaving the initial commit size alone.
    let flag = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => "/STACK:8388608",
        Ok("gnu") => "-Wl,--stack,8388608",
        _ => return,
    };
    println!("cargo:rustc-link-arg-bin=zword={flag}");
}

/// Sets `ZWORD_BUILD_COMMIT` for `--version`. Sources, in order: the
/// `ZWORD_BUILD_COMMIT` environment variable, the git checkout, the
/// `build-commit.txt` line that `git archive` fills in through
/// `export-subst`, and finally `unknown`.
fn emit_build_commit() {
    println!("cargo:rerun-if-env-changed=ZWORD_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=build-commit.txt");
    let commit = std::env::var("ZWORD_BUILD_COMMIT")
        .ok()
        .and_then(|value| clean_commit(&value))
        .or_else(git_commit)
        .or_else(archive_commit)
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=ZWORD_BUILD_COMMIT={commit}");
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=ZWORD_BUILD_TARGET={target}");
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn git_commit() -> Option<String> {
    // Only trust git when this package is the top of the work tree, so a
    // source archive unpacked inside another repository reports its own commit.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let same = std::fs::canonicalize(&top).ok()? == std::fs::canonicalize(&manifest).ok()?;
    if !same {
        return None;
    }
    let head = git(&["rev-parse", "--git-path", "HEAD"]).map(PathBuf::from);
    let packed_refs = git(&["rev-parse", "--git-path", "packed-refs"]).map(PathBuf::from);
    let branch_ref = git(&["symbolic-ref", "-q", "HEAD"])
        .and_then(|name| git(&["rev-parse", "--git-path", &name]))
        .map(PathBuf::from);
    for path in commit_watch_paths(
        head.as_deref(),
        packed_refs.as_deref(),
        branch_ref.as_deref(),
    ) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    // Uncommitted edits are not detected: the script reruns only when HEAD
    // moves, so a dirty marker could go stale.
    clean_commit(&git(&["rev-parse", "HEAD"])?)
}

/// The git files whose change can move the commit HEAD names. Cargo treats a
/// `rerun-if-changed` path that does not exist as always stale and then
/// rebuilds the whole package on every build, so only existing paths are
/// returned. `packed-refs` is absent in many repositories, and `git gc` packs
/// branch refs and deletes their loose files; a missing branch ref is
/// therefore watched through its nearest existing directory up to `refs`,
/// where the next commit creates the loose file again.
pub fn commit_watch_paths(
    head: Option<&Path>,
    packed_refs: Option<&Path>,
    branch_ref: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = [head, packed_refs]
        .into_iter()
        .flatten()
        .filter(|path| path.is_file())
        .map(Path::to_path_buf)
        .collect();
    if let Some(branch_ref) = branch_ref {
        if branch_ref.is_file() {
            paths.push(branch_ref.to_path_buf());
        } else {
            for ancestor in branch_ref.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                if ancestor.is_dir() {
                    paths.push(ancestor.to_path_buf());
                    break;
                }
                if ancestor.file_name().is_some_and(|name| name == "refs") {
                    break;
                }
            }
        }
    }
    paths
}

fn archive_commit() -> Option<String> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let text = std::fs::read_to_string(Path::new(&manifest).join("build-commit.txt")).ok()?;
    clean_commit(text.lines().next()?)
}

/// Accepts a 7-64 digit hexadecimal commit and shortens it to 12 digits.
/// An unexpanded `$Format:%H$` placeholder is rejected.
pub fn clean_commit(value: &str) -> Option<String> {
    let value = value.trim();
    if !(7..=64).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value[..value.len().min(12)].to_ascii_lowercase())
}
