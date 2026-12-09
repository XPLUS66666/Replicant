//! The static libraries already installed on this machine that `--system`
//! builds sets from. Nothing is downloaded; a library that is not present
//! is not listed.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
};

/// Libraries of a Linux distribution's multiarch directory.
const LINUX_LIBRARIES: &[&str] = &[
    "libc.a",
    "libmvec.a",
    "libresolv.a",
    "librt.a",
    "libcrypt.a",
    "libutil.a",
    "libanl.a",
    "libz.a",
    "libbz2.a",
    "liblzma.a",
    "libzstd.a",
    "libcrypto.a",
    "libssl.a",
    "libsqlite3.a",
    "libxml2.a",
    "libexpat.a",
    "libpcre2-8.a",
    "libffi.a",
    "libc++.a",
    "libc++abi.a",
    "libunwind.a",
    "libgcrypt.a",
    "libgpg-error.a",
    "libuuid.a",
    "libdeflate.a",
    "libbrotlicommon.a",
    "libbrotlidec.a",
    "libbrotlienc.a",
    "libpng16.a",
    "libjpeg.a",
    "libicuuc.a",
    "libicui18n.a",
    "libicuio.a",
];

/// Libraries of a GCC installation's own directory.
const GCC_LIBRARIES: &[&str] = &["libgcc.a", "libgcc_eh.a", "libstdc++.a", "libsupc++.a"];

/// MinGW-w64 run-time libraries with code (most other `.a` files there are
/// import libraries, whose thunks are too short to name anything).
const MINGW_LIBRARIES: &[&str] = &[
    "libmingwex.a",
    "libmingw32.a",
    "libmsvcrt.a",
    "libucrt.a",
    "libucrtbase.a",
    "libmoldname.a",
    "libwinpthread.a",
    "libpthread.a",
];

/// Rust standard library crates whose rlibs are read.
const RUST_CRATES: &[&str] = &["libstd-", "libcore-", "liballoc-", "libcompiler_builtins-"];

/// Files smaller than this are stubs or linker scripts.
const MIN_LIBRARY_BYTES: u64 = 4096;
/// Directories listed under one parent at most.
const MAX_LISTED: usize = 4096;

/// One library to build a set from, with the version this machine records.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SystemLibrary {
    pub path: PathBuf,
    pub version: Option<String>,
}

fn listed(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .take(MAX_LISTED)
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    out.sort();
    out
}

fn usable(path: &Path) -> bool {
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() >= MIN_LIBRARY_BYTES)
}

fn push(out: &mut BTreeSet<SystemLibrary>, path: PathBuf, version: Option<String>) {
    if usable(&path) {
        out.insert(SystemLibrary { path, version });
    }
}

/// `libm-2.39.a` style names: the real libm beside a linker-script libm.a.
fn versioned_libm(directory: &Path) -> Vec<PathBuf> {
    listed(directory)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("libm-") && name.ends_with(".a"))
        })
        .collect()
}

fn gcc_directories(base: &Path, out: &mut BTreeSet<SystemLibrary>) {
    // <base>/<target>/<version>/libgcc.a
    for target in listed(base) {
        for version in listed(&target) {
            let label = version
                .file_name()
                .map(|name| format!("gcc {}", name.to_string_lossy()));
            for library in GCC_LIBRARIES {
                push(out, version.join(library), label.clone());
            }
        }
    }
}

fn rust_toolchains(home: &Path, out: &mut BTreeSet<SystemLibrary>) {
    for toolchain in listed(&home.join("toolchains")) {
        let Some(name) = toolchain
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
        else {
            continue;
        };
        // The stable toolchain only: one set per crate, not one per release
        // installed.
        if !name.starts_with("stable-") {
            continue;
        }
        for target in listed(&toolchain.join("lib").join("rustlib")) {
            for file in listed(&target.join("lib")) {
                let Some(file_name) = file.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if file_name.ends_with(".rlib")
                    && RUST_CRATES
                        .iter()
                        .any(|prefix| file_name.starts_with(prefix))
                {
                    push(out, file.clone(), Some(format!("rust {name}")));
                }
            }
        }
    }
}

/// Debian package versions of the files, from the package database.
fn dpkg_versions(paths: &[PathBuf]) -> HashMap<PathBuf, String> {
    let mut out = HashMap::new();
    let Ok(status) = fs::read_to_string("/var/lib/dpkg/status") else {
        return out;
    };
    if status.len() > 256 << 20 {
        return out;
    }
    let mut versions: HashMap<&str, &str> = HashMap::new();
    for stanza in status.split("\n\n") {
        let mut package = None;
        let mut version = None;
        for line in stanza.lines() {
            if let Some(value) = line.strip_prefix("Package: ") {
                package = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("Version: ") {
                version = Some(value.trim());
            }
        }
        if let (Some(package), Some(version)) = (package, version) {
            versions.insert(package, version);
        }
    }
    let wanted: HashMap<String, &PathBuf> = paths
        .iter()
        .map(|path| (path.to_string_lossy().into_owned(), path))
        .collect();
    for list in listed(Path::new("/var/lib/dpkg/info"))
        .into_iter()
        .take(MAX_LISTED * 8)
    {
        let Some(file_name) = list.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(package) = file_name.strip_suffix(".list") else {
            continue;
        };
        let package = package.split(':').next().unwrap_or(package);
        if fs::metadata(&list).is_ok_and(|metadata| metadata.len() > 16 << 20) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&list) else {
            continue;
        };
        for line in text.lines() {
            if let Some(path) = wanted.get(line.trim())
                && let Some(version) = versions.get(package)
            {
                out.insert((*path).clone(), format!("{package} {version}"));
            }
        }
    }
    out
}

/// The libraries this machine has, with versions where it records them.
pub fn libraries() -> Vec<SystemLibrary> {
    let mut out = BTreeSet::new();
    if cfg!(unix) {
        for (multiarch, gcc) in [
            ("/usr/lib/x86_64-linux-gnu", "/usr/lib/gcc"),
            ("/usr/lib/aarch64-linux-gnu", "/usr/lib/gcc"),
            ("/usr/aarch64-linux-gnu/lib", "/usr/lib/gcc-cross"),
        ] {
            let directory = Path::new(multiarch);
            for library in LINUX_LIBRARIES {
                push(&mut out, directory.join(library), None);
            }
            for path in versioned_libm(directory) {
                push(&mut out, path, None);
            }
            gcc_directories(Path::new(gcc), &mut out);
        }
        let mingw = Path::new("/usr/x86_64-w64-mingw32/lib");
        for library in MINGW_LIBRARIES {
            push(&mut out, mingw.join(library), None);
        }
        let home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")));
        if let Some(home) = home {
            rust_toolchains(&home, &mut out);
        }
    } else {
        // MinGW-w64 installations on PATH: <root>/bin/gcc.exe.
        if let Some(path) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&path).take(256) {
                if !directory.join("gcc.exe").is_file() {
                    continue;
                }
                let Some(root) = directory.parent() else {
                    continue;
                };
                for target in ["x86_64-w64-mingw32"] {
                    for library in MINGW_LIBRARIES {
                        push(&mut out, root.join(target).join("lib").join(library), None);
                    }
                }
                gcc_directories(&root.join("lib").join("gcc"), &mut out);
            }
        }
        let home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join(".rustup"))
            });
        if let Some(home) = home {
            rust_toolchains(&home, &mut out);
        }
    }
    let mut libraries: Vec<SystemLibrary> = out.into_iter().collect();
    if cfg!(unix) {
        let paths: Vec<PathBuf> = libraries
            .iter()
            .filter(|library| library.version.is_none())
            .map(|library| library.path.clone())
            .collect();
        let versions = dpkg_versions(&paths);
        for library in &mut libraries {
            if library.version.is_none() {
                library.version = versions.get(&library.path).cloned();
            }
        }
    }
    libraries
}
