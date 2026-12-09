//! Only use a kernel-confirmed writable tmpfs as bootstrap scratch.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};

use super::{Destination, Draft, Policy, same_object};

const MOUNTINFO_LIMIT: usize = 256 * 1024;
const FDINFO_LIMIT: usize = 4096;

struct Parent {
    path: PathBuf,
    directory: File,
    mount_id: u64,
}

impl Parent {
    fn verify(path: &Path, info: &str) -> Option<Self> {
        let canonical = path.canonicalize().ok()?;
        // These candidate names describe system directories. An alias
        // into user-selected storage is not a memory-placement hint.
        if canonical != path {
            return None;
        }
        let directory = File::open(&canonical).ok()?;
        let metadata = directory.metadata().ok()?;
        let mode = metadata.mode();
        if !metadata.is_dir() || metadata.uid() != 0 || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
            return None;
        }
        let named = fs::symlink_metadata(&canonical).ok()?;
        if !named.is_dir() || !same_object(&metadata, &named) {
            return None;
        }
        let mount_id = mount_id(&directory)?;
        writable_tmpfs(info, mount_id).then_some(Self {
            path: canonical,
            directory,
            mount_id,
        })
    }

    fn check(&self, draft: &Draft) -> Result<()> {
        let named = fs::symlink_metadata(&self.path)?;
        ensure!(
            named.is_dir()
                && same_object(&self.directory.metadata()?, &named)
                && mount_id(&draft.directory) == Some(self.mount_id),
            "memory draft mount or parent changed"
        );
        draft.check()
    }
}

pub(super) fn create(destination: &Destination, policy: Policy) -> Result<Option<Draft>> {
    let Some(info) = read_proc(Path::new("/proc/self/mountinfo"), MOUNTINFO_LIMIT) else {
        return Ok(None);
    };
    for candidate in [Path::new("/tmp"), Path::new("/dev/shm")] {
        let Some(parent) = Parent::verify(candidate, &info) else {
            continue;
        };
        match Draft::create_at(destination, &parent.path, policy) {
            Ok(mut draft) => {
                parent.check(&draft)?;
                draft.memory_backed = true;
                return Ok(Some(draft));
            }
            Err(error) if unavailable(&error) => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn unavailable(error: &anyhow::Error) -> bool {
    super::is_storage_exhausted(error)
        || error.downcast_ref::<io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ReadOnlyFilesystem
            )
        })
}

fn read_proc(path: &Path, max: usize) -> Option<String> {
    let mut value = String::new();
    File::open(path)
        .ok()?
        .take((max + 1) as u64)
        .read_to_string(&mut value)
        .ok()?;
    (value.len() <= max).then_some(value)
}

fn mount_id(file: &File) -> Option<u64> {
    let info = read_proc(
        &PathBuf::from(format!("/proc/self/fdinfo/{}", file.as_raw_fd())),
        FDINFO_LIMIT,
    )?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))?
        .trim()
        .parse()
        .ok()
}

fn writable_tmpfs(info: &str, mount_id: u64) -> bool {
    info.lines().any(|line| {
        let Some((mount, type_and_source)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = mount.split_ascii_whitespace();
        fields.next().and_then(|value| value.parse::<u64>().ok()) == Some(mount_id)
            && fields
                .nth(4)
                .is_some_and(|options| options.split(',').any(|one| one == "rw"))
            && type_and_source.split_ascii_whitespace().next() == Some("tmpfs")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_mount_id_and_writable_tmpfs_are_both_required() {
        let info = "11 10 0:4 / /tmp rw,nosuid - tmpfs tmpfs rw\n\
                    12 10 0:5 / /dev/shm ro,relatime optional:f - tmpfs tmpfs rw\n\
                    13 10 8:4 / /tmp rw,relatime - ext4 /dev/sdd rw";
        assert!(writable_tmpfs(info, 11));
        assert!(!writable_tmpfs(info, 12));
        assert!(!writable_tmpfs(info, 13));
        assert!(!writable_tmpfs(info, 10));
    }

    #[test]
    fn only_explicit_unavailability_permits_local_draft() {
        for error in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::ReadOnlyFilesystem,
            io::ErrorKind::StorageFull,
        ] {
            assert!(unavailable(&io::Error::from(error).into()));
        }
        assert!(!unavailable(&io::Error::from_raw_os_error(5).into()));
        assert!(!unavailable(
            &io::Error::from(io::ErrorKind::AlreadyExists).into()
        ));
    }
}
