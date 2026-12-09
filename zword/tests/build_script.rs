//! Tests for the helpers in `build.rs` that record the build commit.
//!
//! Cargo reruns a build script, and so rebuilds the whole package, on every
//! build while any `rerun-if-changed` path is missing. The watch list must
//! therefore name only existing paths, whatever state the git directory is in.

#[allow(dead_code)]
#[path = "../build.rs"]
mod build_script;

use std::fs;
use std::path::{Path, PathBuf};

use build_script::{clean_commit, commit_watch_paths};

/// A fresh directory laid out like a `.git` directory.
fn git_dir(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("zword-build-script-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("refs").join("heads")).unwrap();
    fs::write(root.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    root
}

fn all_exist(paths: &[PathBuf]) -> bool {
    paths.iter().all(|path| path.exists())
}

#[test]
fn loose_ref_and_packed_refs_are_watched_as_files() {
    let git = git_dir("loose");
    let head = git.join("HEAD");
    let packed = git.join("packed-refs");
    let branch = git.join("refs").join("heads").join("main");
    fs::write(&packed, "# pack-refs with: peeled\n").unwrap();
    fs::write(&branch, "0123456789abcdef0123456789abcdef01234567\n").unwrap();
    let paths = commit_watch_paths(Some(&head), Some(&packed), Some(&branch));
    assert_eq!(paths, vec![head, packed, branch]);
    fs::remove_dir_all(git).unwrap();
}

#[test]
fn missing_packed_refs_is_not_watched() {
    // A new repository has no packed-refs file until `git pack-refs` runs.
    let git = git_dir("nopacked");
    let head = git.join("HEAD");
    let packed = git.join("packed-refs");
    let branch = git.join("refs").join("heads").join("main");
    fs::write(&branch, "0123456789abcdef0123456789abcdef01234567\n").unwrap();
    let paths = commit_watch_paths(Some(&head), Some(&packed), Some(&branch));
    assert_eq!(paths, vec![head, branch]);
    assert!(all_exist(&paths));
    fs::remove_dir_all(git).unwrap();
}

#[test]
fn packed_branch_ref_is_watched_through_its_directory() {
    // After `git gc` the branch lives only in packed-refs; the next commit
    // writes refs/heads/<branch> again, which changes refs/heads.
    let git = git_dir("packedref");
    let head = git.join("HEAD");
    let packed = git.join("packed-refs");
    fs::write(&packed, "0123 refs/heads/feature/x\n").unwrap();
    let branch = git.join("refs").join("heads").join("feature").join("x");
    let paths = commit_watch_paths(Some(&head), Some(&packed), Some(&branch));
    assert_eq!(paths, vec![head, packed, git.join("refs").join("heads")]);
    assert!(all_exist(&paths));
    fs::remove_dir_all(git).unwrap();
}

#[test]
fn walk_stops_at_refs_and_never_watches_the_git_directory() {
    let git = git_dir("norefs");
    fs::remove_dir_all(git.join("refs")).unwrap();
    let head = git.join("HEAD");
    let branch = git.join("refs").join("heads").join("main");
    let paths = commit_watch_paths(Some(&head), None, Some(&branch));
    assert_eq!(paths, vec![head]);
    fs::remove_dir_all(git).unwrap();
}

#[test]
fn detached_head_watches_head_only() {
    let git = git_dir("detached");
    let head = git.join("HEAD");
    let paths = commit_watch_paths(Some(&head), Some(&git.join("packed-refs")), None);
    assert_eq!(paths, vec![head]);
    fs::remove_dir_all(git).unwrap();
}

#[test]
fn nothing_missing_is_ever_returned() {
    let git = git_dir("gone");
    fs::remove_dir_all(&git).unwrap();
    let branch = git.join("refs").join("heads").join("main");
    let paths = commit_watch_paths(
        Some(&git.join("HEAD")),
        Some(Path::new(&git.join("packed-refs"))),
        Some(&branch),
    );
    assert!(paths.is_empty(), "{paths:?}");
}

#[test]
fn commit_ids_are_validated_and_shortened() {
    // A SHA-1 object name is 40 hex digits, SHA-256 is 64 (gitformat-hash).
    assert_eq!(
        clean_commit("0123456789ABCDEF0123456789abcdef01234567\n").as_deref(),
        Some("0123456789ab")
    );
    assert_eq!(clean_commit("abcdef1").as_deref(), Some("abcdef1"));
    assert_eq!(
        clean_commit(&"a".repeat(64)).as_deref(),
        Some("aaaaaaaaaaaa")
    );
    // The unexpanded `git archive` placeholder, short or long values, non-hex.
    assert_eq!(clean_commit("$Format:%H$"), None);
    assert_eq!(clean_commit("abcdef"), None);
    assert_eq!(clean_commit(&"a".repeat(65)), None);
    assert_eq!(clean_commit("0123456789abcdeg"), None);
    assert_eq!(clean_commit(""), None);
}
