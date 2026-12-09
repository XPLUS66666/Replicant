# Installing zword

**Quick install** (any platform with Rust 1.98+ and a C linker):

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
```

```sh
zword --version
```

Then connect your agent: see [the agent quickstart](quickstart-agents.md). The rest of this page covers prebuilt archives, each platform's linker, smaller builds and tests.

zword is two executables:

- `zword`, the command-line tool. Every command prints one JSON document on stdout.
- `zword-mcp`, the MCP server for agents (stdio or Streamable HTTP on loopback).

The executables run locally and share an on-disk store (`.zword` in the current directory unless `--store` says otherwise). On Windows, use a new empty store root under a trusted owner-controlled parent, such as your `%LOCALAPPDATA%` tree, or an existing store with a verified private ACL. Zword checks the store before use and can refuse a path it cannot make private safely. A short path at a drive root may inherit read access for other users. A preexisting nonempty custom store or state directory with a public ACL is not repaired in place: use a fresh private store and reimport, or have the owner migrate and verify the ACLs of the full tree.

## Prebuilt binaries

The release workflow builds the six target archives below. Use the checksum, provenance, and native qualification receipt for the exact archive you install. Historical package tests do not qualify a later source or downloadable build. [Release readiness](preview-readiness.md) · [Evidence status](../benchmarks/evidence-status.md)

| Target | Archive |
| --- | --- |
| Linux x86-64 (glibc 2.34 or newer) | `zword-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` |
| Linux AArch64 (glibc 2.34 or newer) | `zword-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` |
| Windows x86-64 | `zword-vX.Y.Z-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `zword-vX.Y.Z-aarch64-pc-windows-msvc.zip` |
| macOS Apple silicon | `zword-vX.Y.Z-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `zword-vX.Y.Z-x86_64-apple-darwin.tar.gz` |

For the tagged Linux packages, run `getconf GNU_LIBC_VERSION` to check the local
glibc version and `uname -m` to check the architecture. The producer and
qualifier receipts record the ELF interpreter and highest required glibc
symbol version for both packaged executables. The `linux-runtime-<target>.json`
receipt records qualification of the CLI and MCP in the pinned AlmaLinux
glibc 2.34 userspace on a matching native Linux runner. It binds the clean
qualification and any store-upgrade receipt to the exact release archive.

On Windows, the MSVC builds use the Microsoft Visual C++ v14 runtime. If it is missing, install Microsoft's redistributable for the archive architecture before running either executable. [Microsoft Visual C++ Redistributable downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/)

Each archive holds both executables and the guides. Check the exact archive name and digest against the external `SHA256SUMS` from the same release, or the matching `<archive>.sha256` for a build-only archive. A `SHA256SUMS` inside the extracted archive checks the individual files. [Commands for verifying and extracting a download](quickstart.md#verify-and-extract-the-archive)

Then put the directory on your `PATH`, or call the executables by absolute path. On macOS, verify the public archive attestation below or the digest from your trusted private Actions run before clearing quarantine with `xattr -d com.apple.quarantine zword zword-mcp`.

Earlier local beta archives (`zword-0.1.0-beta.N-<os>-x86_64.zip`, made by the `zword-release` packer) follow the [local beta archive instructions](quickstart.md#earlier-local-beta-archives).

### Verifying a release candidate

In the source repository, open **Actions → Release → Run workflow**. Select
the workflow branch and select `build_only`.

- For an existing version tag, enter it as `tag` and leave `source_commit` blank.
- For an exact commit, enter its full lowercase 40-character SHA as
  `source_commit`. Enter a package label matching its version as `tag`, for
  example `v0.1.0-private.3b5857d`. This mode needs no Git tag.

Both modes use all six native runners. Each `zword-<target>` run artifact
includes the archive, its `.sha256` file, and the `verification-<target>.json`
receipt for that digest. Select `qualify` to test the downloads again on
separate native runners and assemble the `release-candidate` artifact. The
qualifiers regenerate third-party notices with the same pinned Rust version
as the builds and compare the file with the archive. Current Linux
qualification adds both `linux-runtime-<target>.json` receipts to the staged
checksums. To check store upgrades, supply `baseline_run_id` from a successful
Release workflow run with GitHub-reported artifact digests. Qualification pins
each target's artifact ID and verifies the downloaded ZIP's SHA-256 before
extracting the package. The staged `baseline-provenance.json` binds the
approved run and observed attempt to the artifact IDs, ZIP digests and
upgrade receipts for all six targets.

The workflow must already be registered on the remote default branch. A new
`v*` tag triggers a build, qualification, and staging run. To attach qualified
assets to a draft, dispatch the workflow manually with an existing version
tag, `build_only` cleared, and a successful `baseline_run_id`. Use the same tag
for the workflow ref and the `tag` input. The workflow requires the exact tag
ref and the commit that triggered the run. The signed public provenance
identifies both.

```sh
gh workflow run release.yml --ref "$TAG" -f tag="$TAG" \
  -f baseline_run_id="$BASELINE_RUN_ID"
```

Review the draft and verify the public attestation for every staged file before
publishing it. The public workflow binds those attestations to the release
workflow, source ref, and source revision. For a draft staged in the private
repository, stage the archives with the public workflow after the source
snapshot has been approved for publication.

### Checking a public archive's provenance

From the download directory, replace `ARCHIVE` with the downloaded filename,
`TAG` with the release tag and `SOURCE_SHA` with the full commit SHA the tag
points to on GitHub. Use GitHub CLI 2.106.0 or newer to verify the archive
digest, the signing workflow, the source commit and the exact tag ref. Run it
before extracting the archive. [GitHub CLI verification reference](https://cli.github.com/manual/gh_attestation_verify)

```text
gh attestation verify "ARCHIVE" --repo sai2fast/zword --signer-workflow sai2fast/zword/.github/workflows/release.yml --source-ref refs/tags/TAG --source-digest SOURCE_SHA --deny-self-hosted-runners
```

The same command can verify the signed external `SHA256SUMS` and release
receipts by using each filename in place of `ARCHIVE`. The per-file checksum
and extraction commands work for both public and private builds.
[Verify and extract the archive](quickstart.md#verify-and-extract-the-archive)

## Build from source

Requirements on every platform:

- Rust 1.98 or newer (`rust-version` in `Cargo.toml`), installed with [rustup](https://rustup.rs). Check with `rustc --version`.
- A C linker for the host (see the platform notes below). zword has no C dependencies of its own; the linker is only for the final link.
- About 2 GiB of free disk for the build directory.

Install both executables into `~/.cargo/bin` (on your `PATH` after a rustup install):

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
```

Without the `--bin` options, `cargo install` also installs three developer tools (`zword-bench`, `zword-protogen`, `zword-release`) that users do not need. `cargo install` uses the `release` profile. The release workflow uses the `dist` profile, which enables fat LTO, one codegen unit and stripping. In an earlier Linux x86-64 trial this reduced the two executable sizes by 30% and 39% and increased one-CPU build time from 12.5 to 17 minutes. For your build, keep the toolchain and options fixed, time clean builds of each profile and compare the size of each corresponding executable.

```sh
cargo build --locked --profile dist --bin zword --bin zword-mcp
# binaries: target/dist/zword and target/dist/zword-mcp (.exe on Windows)
```

A plain `cargo build --release` puts them in `target/release/`.

The tagged release workflow uses profile-guided optimization (PGO). `scripts/pgo-build.sh` builds `zword` instrumented, trains it with whole-binary sweeps, merges the profile with the toolchain's `llvm-profdata` (`rustup component add llvm-tools`), and builds `zword` and `zword-mcp` with it into `target/<triple>/dist/`. The training set comes from the checkout alone: the instrumented `zword` executable itself (ELF, PE or Mach-O, whichever the platform builds, with its sweep bounded to 4,000 candidates) and the committed objects under `tests/fixtures/relocatable` and `tests/fixtures/macho_fixups`. The script writes the training inputs and their SHA-256 digests to `target/pgo/training.txt`. The archives carry it as `docs/pgo-training.txt`. The script checks that the PGO build's sweep rows on the fixtures equal a plain build's. It costs two more builds. Set `PGO_PROFILE=release` for a PGO build of the `release` profile. To measure the effect, run the two builds over the same inputs with the same worker count and record timings along with sweep coverage. [Benchmark methods](benchmark-results.md)

```sh
scripts/pgo-build.sh
# binaries: target/<host triple>/dist/zword and zword-mcp
```

`--features mimalloc` (`PGO_FEATURES=mimalloc` for the script) makes mimalloc 2.3.2 the global allocator. It is off by default. Measure both CPU and peak memory on the exact workload before choosing it for a release build. The C source is vendored in the `libmimalloc-sys` crate and compiled by the `cc` crate; nothing is downloaded at build time.

Use the exact build configuration recorded for each benchmark. For a PGO run, the build script can write the executables and `build-info.json` into a directory. The harnesses record the profile, PGO setting, features, commit, and training digest. A public comparison must pin the resulting executable and archive hashes and qualify equal deliverables. [Benchmark method](benchmark-results.md) · [Evidence status](../benchmarks/evidence-status.md)

```sh
PGO_INSTALL_DIR=~/zword-builds/$(git rev-parse --short HEAD)-dist-pgo scripts/pgo-build.sh
```

Record `build-info.json` and the hashes of both executables before a comparison. If comparing with a non-PGO build, use `cargo build --profile dist` for that arm and qualify its output separately.

Check the build:

```sh
zword --version       # zword 0.1.0 (commit <12 hex digits>, <target triple>)
zword-mcp --version
```

The commit comes, in this order, from the `ZWORD_BUILD_COMMIT` environment variable if it holds a hexadecimal commit ID, from `git rev-parse HEAD` when the source directory is the top of a git checkout, or from `build-commit.txt`, which `git archive` fills in. It reads `unknown` otherwise. Uncommitted edits are not marked: the commit names the checked-out `HEAD`.

### Linux

Install a C toolchain if you do not have one (`sudo apt install build-essential` on Debian and Ubuntu, `sudo dnf install gcc` on Fedora). The release binaries link dynamically against glibc; build on the oldest distribution you need to support.

### macOS

Install the Xcode command line tools: `xcode-select --install`. Both Apple silicon and Intel hosts are supported; to build the other architecture, `rustup target add x86_64-apple-darwin` (or `aarch64-apple-darwin`) and pass `--target`.

### Windows

Two toolchains work:

- **MSVC (the rustup default).** Install the Visual Studio Build Tools with the "Desktop development with C++" workload, which provides `link.exe`. Then `cargo install --locked --path . --bin zword --bin zword-mcp` works from any shell.
- **GNU (MinGW-w64).** Use this when the MSVC linker is not installed. Install a MinGW-w64 toolchain (for example a WinLibs or MSYS2 `mingw-w64-x86_64-gcc` build), put its `bin` directory first on `PATH`, and select the GNU Rust toolchain explicitly:

  ```powershell
  rustup toolchain install stable-x86_64-pc-windows-gnu
  $env:PATH = "C:\path\to\mingw64\bin;$env:PATH"
  cargo +stable-x86_64-pc-windows-gnu install --locked --path . --bin zword --bin zword-mcp
  ```

  Without `mingw64\bin` first on `PATH`, the GNU toolchain can pick up an incompatible `gcc` or fail to find `dlltool`.

The build script reserves an 8 MiB main-thread stack for `zword.exe` with either linker.

## Running the tests

```sh
cargo test --release
```

The release profile matters: several tests decompile real-size inputs and are slow in a debug build. The hostile-input harness can be scaled up with `ZWORD_HOSTILE_SCALE=<n>` (see `tests/hostile_inputs.rs`).

The Linux benchmark harness tests require GNU time at `/usr/bin/time`. On a minimal Debian or Ubuntu installation, install the `time` package before running the full suite.

## Reporting a preview problem

Include the output of `zword --version` or `zword-mcp --version`, the archive checksum, the command or MCP request, and the status and message it returned. For a wrong or missing result, include the input SHA-256, requested address or member, and the expected bytes or behavior if known. Keep any returned binary, sweep, graph, and decompilation IDs so the same result can be reopened. A minimized shareable input can help reproduce the problem. For a suspected vulnerability, follow the private reporting instructions. [Security policy](../SECURITY.md)

## Uninstall

`cargo uninstall zword`, or delete the two executables. Analysis results live in the store directories you created (`.zword` by default); delete those separately. See [the agent quickstart](quickstart-agents.md#the-store) for what is in a store.
