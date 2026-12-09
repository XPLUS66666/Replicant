#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Error, ErrorKind};
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
const ACL_FIRST_ENTRY: libc::c_int = 0;
const ACL_NEXT_ENTRY: libc::c_int = -1;
const ACL_EXTENDED_ALLOW: libc::c_int = 1;
const ACL_EXTENDED_DENY: libc::c_int = 2;
const ACL_MAX_ENTRIES: usize = 128;
const ACL_READ_DATA: u64 = 1 << 1;
const ACL_WRITE_DATA: u64 = 1 << 2;
const ACL_EXECUTE: u64 = 1 << 3;
const ACL_DELETE: u64 = 1 << 4;
const ACL_APPEND_DATA: u64 = 1 << 5;
const ACL_DELETE_CHILD: u64 = 1 << 6;
const ACL_READ_ATTRIBUTES: u64 = 1 << 7;
const ACL_WRITE_ATTRIBUTES: u64 = 1 << 8;
const ACL_READ_EXTATTRIBUTES: u64 = 1 << 9;
const ACL_WRITE_EXTATTRIBUTES: u64 = 1 << 10;
const ACL_READ_SECURITY: u64 = 1 << 11;
const ACL_WRITE_SECURITY: u64 = 1 << 12;
const ACL_CHANGE_OWNER: u64 = 1 << 13;
const ACL_SYNCHRONIZE: u64 = 1 << 20;
const ACL_ENTRY_FILE_INHERIT: libc::c_int = 1 << 5;
const ACL_ENTRY_DIRECTORY_INHERIT: libc::c_int = 1 << 6;
const KNOWN_PERMISSIONS: u64 = ACL_READ_DATA
    | ACL_WRITE_DATA
    | ACL_EXECUTE
    | ACL_DELETE
    | ACL_APPEND_DATA
    | ACL_DELETE_CHILD
    | ACL_READ_ATTRIBUTES
    | ACL_WRITE_ATTRIBUTES
    | ACL_READ_EXTATTRIBUTES
    | ACL_WRITE_EXTATTRIBUTES
    | ACL_READ_SECURITY
    | ACL_WRITE_SECURITY
    | ACL_CHANGE_OWNER
    | ACL_SYNCHRONIZE;
const MUTATION_PERMISSIONS: u64 = ACL_WRITE_DATA
    | ACL_DELETE
    | ACL_APPEND_DATA
    | ACL_DELETE_CHILD
    | ACL_WRITE_ATTRIBUTES
    | ACL_WRITE_EXTATTRIBUTES
    | ACL_WRITE_SECURITY
    | ACL_CHANGE_OWNER;
const READ_PERMISSIONS: u64 = ACL_READ_DATA | ACL_READ_EXTATTRIBUTES;
const PRIVATE_DIRECTORY_READ_PERMISSIONS: u64 =
    READ_PERMISSIONS | ACL_EXECUTE | ACL_READ_ATTRIBUTES | ACL_READ_SECURITY;
const MNT_LOCAL: u64 = 0x1000;
const MNT_IGNORE_OWNERSHIP: u64 = 0x0020_0000;
const ATTR_CMN_EXTENDED_SECURITY: u32 = 0x0040_0000;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
const FSOPT_REPORT_FULLSIZE: libc::c_ulong = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    MutationProtectedDirectory,
    ContainerForConfidentialFile,
    ConfidentialDirectory,
    MutationProtectedFile,
    ConfidentialFile,
}

#[repr(C)]
struct AttrList {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

#[repr(C)]
struct AttributeSet {
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

#[repr(C)]
struct AttrResponse {
    length: u32,
    returned: AttributeSet,
    payload: [u8; 8192],
}

#[link(name = "System")]
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
    fn acl_free(acl: *mut c_void) -> libc::c_int;
    fn acl_valid(acl: *mut c_void) -> libc::c_int;
    fn acl_get_entry(
        acl: *mut c_void,
        entry_id: libc::c_int,
        entry: *mut *mut c_void,
    ) -> libc::c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> libc::c_int;
    fn acl_get_flagset_np(entry: *mut c_void, flags: *mut *mut c_void) -> libc::c_int;
    fn acl_get_flag_np(flags: *mut c_void, flag: libc::c_int) -> libc::c_int;
    fn fgetattrlist(
        fd: libc::c_int,
        attrs: *const AttrList,
        response: *mut c_void,
        size: libc::size_t,
        options: libc::c_ulong,
    ) -> libc::c_int;
}

struct Acl(*mut c_void);

impl Drop for Acl {
    fn drop(&mut self) {
        unsafe { acl_free(self.0) };
    }
}

fn rejected(reason: &str) -> Error {
    Error::new(ErrorKind::PermissionDenied, reason)
}

fn last_error(context: &str) -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        format!("{context}: {}", Error::last_os_error()),
    )
}

fn extended_security_present(fd: RawFd) -> io::Result<bool> {
    let attrs = AttrList {
        bitmapcount: 5,
        reserved: 0,
        commonattr: ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut response = AttrResponse {
        length: 0,
        returned: AttributeSet {
            commonattr: 0,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        },
        payload: [0; 8192],
    };
    if unsafe {
        fgetattrlist(
            fd,
            &attrs,
            (&mut response as *mut AttrResponse).cast(),
            size_of::<AttrResponse>(),
            FSOPT_REPORT_FULLSIZE,
        )
    } != 0
    {
        return Err(last_error("fgetattrlist"));
    }
    if (response.length as usize) < size_of::<u32>() + size_of::<AttributeSet>()
        || (response.length as usize) > size_of::<AttrResponse>()
        || response.returned.commonattr & ATTR_CMN_RETURNED_ATTRS == 0
    {
        return Err(rejected("ambiguous extended-security attributes"));
    }
    Ok(response.returned.commonattr & ATTR_CMN_EXTENDED_SECURITY != 0)
}

fn checked_mount(fd: RawFd) -> io::Result<()> {
    let mut fs = MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0 {
        return Err(last_error("fstatfs"));
    }
    let fs = unsafe { fs.assume_init() };
    let flags = fs.f_flags as u64;
    if flags & MNT_LOCAL == 0 || flags & MNT_IGNORE_OWNERSHIP != 0 {
        return Err(rejected("filesystem does not enforce local ownership"));
    }
    let mut name = Vec::with_capacity(fs.f_fstypename.len());
    for byte in fs.f_fstypename {
        if byte == 0 {
            break;
        }
        name.push(byte as u8);
    }
    if name != b"apfs" {
        return Err(rejected("filesystem ACL semantics are not qualified"));
    }
    Ok(())
}

fn flag(flags: *mut c_void, bit: libc::c_int) -> io::Result<bool> {
    let value = unsafe { acl_get_flag_np(flags, bit) };
    if value < 0 {
        return Err(last_error("acl_get_flag_np"));
    }
    Ok(value != 0)
}

fn check_acl(acl: &Acl, kind: ObjectKind) -> io::Result<()> {
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(last_error("acl_valid"));
    }
    for index in 0..ACL_MAX_ENTRIES {
        let mut entry = std::ptr::null_mut();
        let result = unsafe {
            acl_get_entry(
                acl.0,
                if index == 0 {
                    ACL_FIRST_ENTRY
                } else {
                    ACL_NEXT_ENTRY
                },
                &mut entry,
            )
        };
        if result != 0 {
            if result == -1 && Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            return Err(last_error("acl_get_entry"));
        }
        if entry.is_null() {
            return Err(rejected("null ACL entry"));
        }
        let mut tag = 0;
        let mut permissions = 0u64;
        let mut flags = std::ptr::null_mut();
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
            || unsafe { acl_get_permset_mask_np(entry, &mut permissions) } != 0
            || unsafe { acl_get_flagset_np(entry, &mut flags) } != 0
        {
            return Err(last_error("ACL entry parser"));
        }
        if flags.is_null() || permissions & !KNOWN_PERMISSIONS != 0 {
            return Err(rejected("unknown ACL entry data"));
        }
        let inherits =
            flag(flags, ACL_ENTRY_FILE_INHERIT)? || flag(flags, ACL_ENTRY_DIRECTORY_INHERIT)?;
        match tag {
            ACL_EXTENDED_DENY => {}
            ACL_EXTENDED_ALLOW => {
                if permissions & MUTATION_PERMISSIONS != 0 {
                    return Err(rejected("ACL grants mutation rights"));
                }
                if kind == ObjectKind::ConfidentialFile && permissions & READ_PERMISSIONS != 0 {
                    return Err(rejected("ACL grants confidential-file read rights"));
                }
                if kind == ObjectKind::ConfidentialDirectory
                    && permissions & PRIVATE_DIRECTORY_READ_PERMISSIONS != 0
                {
                    return Err(rejected("ACL grants confidential-directory access"));
                }
                if kind == ObjectKind::ContainerForConfidentialFile
                    && inherits
                    && permissions & READ_PERMISSIONS != 0
                {
                    return Err(rejected("ACL can inherit confidential-file read rights"));
                }
            }
            _ => return Err(rejected("unknown ACL entry tag")),
        }
    }
    let mut extra = std::ptr::null_mut();
    let result = unsafe { acl_get_entry(acl.0, ACL_NEXT_ENTRY, &mut extra) };
    if result == -1 && Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        return Ok(());
    }
    if result == 0 {
        return Err(rejected("ACL exceeds parser entry limit"));
    }
    Err(last_error("ACL entry termination"))
}

pub fn admit_fd(fd: RawFd, kind: ObjectKind) -> io::Result<()> {
    let mut stat = MaybeUninit::<libc::stat>::zeroed();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(last_error("fstat"));
    }
    let stat = unsafe { stat.assume_init() };
    let is_directory = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let is_regular = (stat.st_mode & libc::S_IFMT) == libc::S_IFREG;
    let expects_directory = matches!(
        kind,
        ObjectKind::MutationProtectedDirectory
            | ObjectKind::ContainerForConfidentialFile
            | ObjectKind::ConfidentialDirectory
    );
    if (expects_directory && !is_directory) || (!expects_directory && !is_regular) {
        return Err(rejected("descriptor has unexpected object type"));
    }
    checked_mount(fd)?;
    let attributes_say_acl = extended_security_present(fd)?;
    let raw_acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
    if raw_acl.is_null() {
        let errno = Error::last_os_error().raw_os_error();
        if !attributes_say_acl && errno == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(rejected("ambiguous or unavailable ACL state"));
    }
    let acl = Acl(raw_acl);
    if !attributes_say_acl {
        return Err(rejected(
            "ACL getter disagrees with extended-security attributes",
        ));
    }
    check_acl(&acl, kind)
}

pub fn admit_open_path(path: &Path, kind: ObjectKind) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() {
        return Err(rejected("trusted path is a symlink"));
    }
    let directory = matches!(
        kind,
        ObjectKind::MutationProtectedDirectory
            | ObjectKind::ContainerForConfidentialFile
            | ObjectKind::ConfidentialDirectory
    );
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(
        libc::O_NOFOLLOW | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 },
    );
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if before.dev() != opened.dev()
        || before.ino() != opened.ino()
        || before.is_dir() != opened.is_dir()
        || before.is_file() != opened.is_file()
    {
        return Err(rejected("trusted path changed while opening"));
    }
    admit_fd(file.as_raw_fd(), kind)?;
    Ok(file)
}

pub fn admit_original_path(
    path: &Path,
    leaf_kind: ObjectKind,
    allow_missing_suffix: bool,
) -> io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let uid = unsafe { libc::geteuid() };
    let components = absolute.components().collect::<Vec<_>>();
    if components
        .iter()
        .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(rejected("trusted path has a noncanonical component"));
    }
    let mut current = PathBuf::new();
    let mut parent = None;
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir | Component::Normal(_) => current.push(component.as_os_str()),
            _ => return Err(rejected("trusted path has a noncanonical component")),
        }
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound && allow_missing_suffix => {
                if let Some(parent) = &parent {
                    let parent: &fs::Metadata = parent;
                    if parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0 {
                        return Err(rejected("trusted path has a writable non-sticky parent"));
                    }
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if metadata.uid() != uid && metadata.uid() != 0 {
            return Err(rejected("trusted path has an untrusted owner"));
        }
        if let Some(parent) = &parent {
            let parent: &fs::Metadata = parent;
            if parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0 {
                return Err(rejected("trusted path has a writable non-sticky parent"));
            }
        }
        let is_leaf = index + 1 == components.len();
        if metadata.file_type().is_symlink() {
            let target = fs::canonicalize(&current)?;
            let kind = if is_leaf {
                leaf_kind
            } else {
                ObjectKind::MutationProtectedDirectory
            };
            let resolved = admit_open_path(&target, kind)?;
            parent = Some(resolved.metadata()?);
        } else {
            let kind = if is_leaf {
                leaf_kind
            } else {
                ObjectKind::MutationProtectedDirectory
            };
            let opened = admit_open_path(&current, kind)?;
            parent = Some(opened.metadata()?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            for _ in 0..128 {
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let sequence = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "zword-macos-acl-guard-{}-{nonce}-{sequence}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                        return Self(path);
                    }
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("creating ACL fixture directory: {error}"),
                }
            }
            panic!("unable to create a unique ACL fixture directory")
        }

        fn directory(&self, name: &str, mode: u32) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        fn file(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, b"fixture").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn open(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .unwrap()
    }

    fn add_acl(path: &Path, rule: &str) {
        let output = Command::new("chmod")
            .arg("+a")
            .arg(format!("_www {rule}"))
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn no_acl_errno_two_and_returned_bit_zero_admit() {
        let fixture = Fixture::new();
        let directory = fixture.directory("private", 0o700);
        let file = fixture.file("private_file");
        for (path, kind) in [
            (directory, ObjectKind::ContainerForConfidentialFile),
            (file, ObjectKind::ConfidentialFile),
        ] {
            let opened = open(&path);
            assert!(!extended_security_present(opened.as_raw_fd()).unwrap());
            let raw = unsafe { acl_get_fd_np(opened.as_raw_fd(), ACL_TYPE_EXTENDED) };
            assert!(raw.is_null());
            assert_eq!(Error::last_os_error().raw_os_error(), Some(libc::ENOENT));
            admit_fd(opened.as_raw_fd(), kind).unwrap();
        }
    }

    #[test]
    fn named_mutation_and_read_aces_refuse_without_mode_change() {
        let fixture = Fixture::new();
        let directory = fixture.directory("mutable", 0o700);
        add_acl(&directory, "allow add_file,delete_child");
        let opened = open(&directory);
        assert!(extended_security_present(opened.as_raw_fd()).unwrap());
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::MutationProtectedDirectory).is_err());

        let file = fixture.file("readable");
        add_acl(&file, "allow read");
        let opened = open(&file);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::ConfidentialFile).is_err());

        let executable = fixture.file("executable");
        add_acl(&executable, "allow write,delete");
        let opened = open(&executable);
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::MutationProtectedFile).is_err());
    }

    #[test]
    fn inherited_read_refuses_before_content_write() {
        let fixture = Fixture::new();
        let parent = fixture.directory("inherited", 0o700);
        add_acl(&parent, "allow read,file_inherit");
        let opened = open(&parent);
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::ContainerForConfidentialFile).is_err());
        drop(opened);

        let child = parent.join("child");
        fs::write(&child, b"").unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o600)).unwrap();
        let opened = open(&child);
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::ConfidentialFile).is_err());
    }

    #[test]
    fn deny_only_acl_and_sticky_parent_admit() {
        let fixture = Fixture::new();
        let directory = fixture.directory("deny", 0o700);
        add_acl(&directory, "deny delete");
        let opened = open(&directory);
        admit_fd(opened.as_raw_fd(), ObjectKind::MutationProtectedDirectory).unwrap();

        let readable = fixture.directory("readable", 0o700);
        add_acl(&readable, "allow read,search");
        let opened = open(&readable);
        admit_fd(opened.as_raw_fd(), ObjectKind::ContainerForConfidentialFile).unwrap();
        assert!(admit_fd(opened.as_raw_fd(), ObjectKind::ConfidentialDirectory).is_err());

        let sticky = fixture.directory("sticky", 0o1777);
        let opened = open(&sticky);
        admit_fd(opened.as_raw_fd(), ObjectKind::MutationProtectedDirectory).unwrap();
    }

    #[test]
    fn invalid_descriptor_refuses() {
        assert!(admit_fd(-1, ObjectKind::ConfidentialFile).is_err());
    }

    #[test]
    fn full_128_entry_acl_admits_when_terminated() {
        let fixture = Fixture::new();
        let directory = fixture.directory("full", 0o700);
        for index in 0..ACL_MAX_ENTRIES {
            let output = Command::new("chmod")
                .arg("+a")
                .arg("_www deny delete")
                .arg(&directory)
                .output()
                .unwrap();
            if !output.status.success() {
                eprintln!(
                    "ACL host supports only {index} duplicate deny ACEs: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }
        }
        let opened = open(&directory);
        let raw = unsafe { acl_get_fd_np(opened.as_raw_fd(), ACL_TYPE_EXTENDED) };
        assert!(!raw.is_null());
        let acl = Acl(raw);
        let mut count = 0;
        loop {
            let mut entry = std::ptr::null_mut();
            let result = unsafe {
                acl_get_entry(
                    acl.0,
                    if count == 0 {
                        ACL_FIRST_ENTRY
                    } else {
                        ACL_NEXT_ENTRY
                    },
                    &mut entry,
                )
            };
            if result != 0 {
                break;
            }
            count += 1;
            assert!(count <= ACL_MAX_ENTRIES);
        }
        if count != ACL_MAX_ENTRIES {
            eprintln!("ACL host merged duplicate ACEs into {count} entries");
            return;
        }
        admit_fd(opened.as_raw_fd(), ObjectKind::MutationProtectedDirectory).unwrap();
    }
}
