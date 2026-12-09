use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use object::{
    Architecture, BinaryFormat, Object, ObjectKind,
    read::elf::{ElfFile64, ProgramHeader},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, DateTime, ZipWriter, write::SimpleFileOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_REQUIRED_GLIBC: [u32; 3] = [2, 34, 0];

#[derive(Parser)]
#[command(
    version,
    about = "Package prebuilt Zword executables and verify their target format"
)]
struct Args {
    #[arg(long)]
    target: Target,

    /// Path to the release binaries for the selected target.
    #[arg(long)]
    bin_dir: PathBuf,

    /// Notices generated for the same target, lockfile and features as the binaries.
    #[arg(long)]
    third_party_notices: PathBuf,

    /// Parent directory for the new candidate directory.
    #[arg(long)]
    out_dir: PathBuf,

    /// Candidate label, for example beta.1.
    #[arg(long, value_parser = release_label)]
    label: String,
}

fn release_label(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    if (1..=48).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        Ok(value.to_owned())
    } else {
        Err(
            "use 1–48 ASCII letters, digits, dots, or hyphens, starting with a letter or digit"
                .into(),
        )
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Target {
    #[value(name = "windows-x86_64")]
    Windows,
    #[value(name = "linux-x86_64")]
    Linux,
}

impl Target {
    fn name(self) -> &'static str {
        match self {
            Self::Windows => "windows-x86_64",
            Self::Linux => "linux-x86_64",
        }
    }

    fn binary_names(self) -> [&'static str; 2] {
        match self {
            Self::Windows => ["zword.exe", "zword-mcp.exe"],
            Self::Linux => ["zword", "zword-mcp"],
        }
    }

    fn rust_triples(self) -> &'static [&'static str] {
        match self {
            Self::Windows => &["x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu"],
            Self::Linux => &["x86_64-unknown-linux-gnu"],
        }
    }

    fn format(self) -> BinaryFormat {
        match self {
            Self::Windows => BinaryFormat::Pe,
            Self::Linux => BinaryFormat::Elf,
        }
    }
}

#[derive(Serialize)]
struct Entry {
    path: &'static str,
    size: usize,
    sha256: String,
}

#[derive(Serialize)]
struct Release {
    schema_version: u32,
    version: &'static str,
    label: String,
    target: &'static str,
    files: Vec<Entry>,
}

struct Output {
    directory: PathBuf,
    files: Vec<PathBuf>,
    finished: bool,
}

impl Output {
    fn create(parent: &Path, name: &str) -> Result<Self> {
        fs::create_dir_all(parent)?;
        let directory = parent.join(name);
        fs::create_dir(&directory).with_context(|| format!("creating {}", directory.display()))?;
        Ok(Self {
            directory,
            files: Vec::with_capacity(4),
            finished: false,
        })
    }

    fn stage(&mut self, name: &str) -> Result<(PathBuf, File)> {
        let path = self.directory.join(name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating {}", path.display()))?;
        self.files.push(path.clone());
        Ok((path, file))
    }

    fn publish(&mut self, staged: &Path, name: &str) -> Result<PathBuf> {
        let path = self.directory.join(name);
        fs::hard_link(staged, &path).with_context(|| format!("publishing {}", path.display()))?;
        self.files.push(path.clone());
        fs::remove_file(staged)?;
        Ok(path)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.finished {
            for path in self.files.iter().rev() {
                let _ = fs::remove_file(path);
            }
            let _ = fs::remove_dir(&self.directory);
        }
    }
}

fn read_binary(path: &Path, target: Target) -> Result<Vec<u8>> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "expected a regular release binary at {}",
        path.display()
    );
    let mut data = Vec::new();
    File::open(path)?
        .take(MAX_BINARY_BYTES + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= MAX_BINARY_BYTES,
        "{} exceeds the binary size limit",
        path.display()
    );
    let binary = object::File::parse(data.as_slice())
        .with_context(|| format!("reading executable header for {}", path.display()))?;
    let executable = match target {
        Target::Windows => {
            binary.kind() == ObjectKind::Executable
                && binary.entry() > binary.relative_address_base()
        }
        Target::Linux => {
            matches!(binary.kind(), ObjectKind::Executable | ObjectKind::Dynamic)
                && binary.entry() != 0
        }
    };
    ensure!(
        binary.format() == target.format()
            && binary.architecture() == Architecture::X86_64
            && binary.is_64()
            && executable,
        "{} is not an executable for {}",
        path.display(),
        target.name()
    );
    if let object::File::Elf64(image) = binary {
        verify_glibc_floor(&image).with_context(|| {
            format!("checking Linux runtime requirements for {}", path.display())
        })?;
    }
    Ok(data)
}

fn verify_glibc_floor(image: &ElfFile64<'_>) -> Result<()> {
    let endian = image.endian();
    if !image
        .elf_program_headers()
        .iter()
        .any(|header| header.p_type(endian) == object::elf::PT_INTERP)
    {
        return Ok(());
    }
    let sections = image.elf_section_table();
    let (needs, strings) = sections
        .gnu_verneed(endian, image.data())?
        .context("dynamic beta binaries must contain GNU version requirements")?;
    let strings = sections.strings(endian, image.data(), strings)?;
    let mut glibc = false;
    for need in needs {
        let (_, auxiliary) = need?;
        for requirement in auxiliary {
            let name = strings
                .get(requirement?.vna_name.get(endian))
                .map_err(|()| anyhow::anyhow!("invalid ELF version requirement name"))?;
            if let Some(suffix) = name.strip_prefix(b"GLIBC_") {
                glibc = true;
                let version = glibc_version(suffix);
                ensure!(
                    version.is_some_and(|required| required <= MAX_REQUIRED_GLIBC),
                    "{} exceeds the glibc 2.34 beta runtime floor or has an unknown ABI",
                    String::from_utf8_lossy(name)
                );
            }
        }
    }
    ensure!(
        glibc,
        "dynamic beta binaries must declare glibc symbol requirements"
    );
    Ok(())
}

fn glibc_version(suffix: &[u8]) -> Option<[u32; 3]> {
    let mut fields = std::str::from_utf8(suffix).ok()?.split('.');
    let major = fields.next()?.parse().ok()?;
    let minor = fields.next()?.parse().ok()?;
    let patch = fields.next().map(str::parse).transpose().ok()?.unwrap_or(0);
    fields.next().is_none().then_some([major, minor, patch])
}

fn append(
    zip: &mut ZipWriter<BufWriter<File>>,
    path: &'static str,
    data: &[u8],
    permissions: u32,
) -> Result<Entry> {
    let options = SimpleFileOptions::default()
        .last_modified_time(DateTime::default())
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(permissions);
    zip.start_file(path, options)?;
    zip.write_all(data)?;
    Ok(Entry {
        path,
        size: data.len(),
        sha256: format!("{:x}", Sha256::digest(data)),
    })
}

fn read_third_party_notices(path: &Path, target: Target) -> Result<String> {
    let notices = fs::read_to_string(path)
        .with_context(|| format!("reading third-party notices from {}", path.display()))?;
    let mut lines = notices.lines();
    ensure!(
        lines.next() == Some("Zword third-party notices v1"),
        "{} is not a version 1 Zword third-party notices file",
        path.display()
    );
    ensure!(
        lines
            .next()
            .and_then(|line| line.strip_prefix("Target: "))
            .is_some_and(|triple| target.rust_triples().contains(&triple)),
        "{} has the wrong target for {}; regenerate it for {}",
        path.display(),
        target.name(),
        target.rust_triples().join(" or ")
    );
    let lockfile = include_str!("../../Cargo.lock").replace("\r\n", "\n");
    let lock_digest = Sha256::digest(lockfile.as_bytes());
    let expected_lock = format!("Cargo.lock SHA-256: {lock_digest:x}");
    ensure!(
        lines.next() == Some(expected_lock.as_str()),
        "{} was generated for a different Cargo.lock",
        path.display()
    );
    ensure!(
        lines
            .next()
            .and_then(|line| line.strip_prefix("Features: "))
            .is_some_and(|features| !features.trim().is_empty()),
        "{} is missing its Cargo features",
        path.display()
    );
    ensure!(
        lines.clone().any(|line| line == "Cargo packages")
            && lines.clone().any(|line| line == "Embedded prototype data")
            && lines.any(|line| line == "Rust standard library"),
        "{} is missing Cargo, prototype data, or Rust standard library notices",
        path.display()
    );
    Ok(notices)
}

#[path = "zword_mcp/panic_hook.rs"]
mod panic_hook;

fn main() -> Result<()> {
    panic_hook::install();
    let args = Args::parse();
    let notices = read_third_party_notices(&args.third_party_notices, args.target)?;
    let name = format!("zword-{VERSION}-{}-{}", args.label, args.target.name());
    let mut output = Output::create(&args.out_dir, &name)?;
    let (staged_archive, file) = output.stage("archive.part")?;
    let mut zip = ZipWriter::new(BufWriter::new(file));
    let mut files = Vec::with_capacity(9);
    for path in args.target.binary_names() {
        let data = read_binary(&args.bin_dir.join(path), args.target)?;
        files.push(append(&mut zip, path, &data, 0o755)?);
    }
    files.push(append(
        &mut zip,
        "LICENSE",
        include_bytes!("../../LICENSE"),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "THIRD-PARTY-NOTICES.txt",
        notices.as_bytes(),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "README.md",
        include_bytes!("../../README.md"),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "docs/quickstart.md",
        include_bytes!("../../docs/quickstart.md"),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "docs/agent-workflow.md",
        include_bytes!("../../docs/agent-workflow.md"),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "docs/quickstart-agents.md",
        include_bytes!("../../docs/quickstart-agents.md"),
        0o644,
    )?);
    files.push(append(
        &mut zip,
        "docs/install.md",
        include_bytes!("../../docs/install.md"),
        0o644,
    )?);
    let release = Release {
        schema_version: 1,
        version: VERSION,
        label: args.label,
        target: args.target.name(),
        files,
    };
    let mut manifest = serde_json::to_vec_pretty(&release)?;
    manifest.push(b'\n');
    let record = append(&mut zip, "release.json", &manifest, 0o644)?;
    let mut sums = String::new();
    for entry in release.files.iter().chain([&record]) {
        use std::fmt::Write as _;
        writeln!(sums, "{}  {}", entry.sha256, entry.path)?;
    }
    append(&mut zip, "SHA256SUMS", sums.as_bytes(), 0o644)?;
    zip.finish()?.into_inner()?.sync_all()?;

    let digest = zword::store::hash_file(&staged_archive)?;
    let archive_name = format!("{name}.zip");
    let checksum_name = format!("{archive_name}.sha256");
    let (staged_checksum, mut checksum) = output.stage("checksum.part")?;
    writeln!(checksum, "{digest}  {archive_name}")?;
    checksum.sync_all()?;
    drop(checksum);
    let archive = output.publish(&staged_archive, &archive_name)?;
    let checksum = output.publish(&staged_checksum, &checksum_name)?;
    output.finished = true;
    println!("{}", archive.display());
    println!("{}", checksum.display());
    Ok(())
}
