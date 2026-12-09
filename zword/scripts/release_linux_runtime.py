#!/usr/bin/env python3
"""Run release qualification at the Linux glibc floor and bind its receipts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from release_linux_abi import GLIBC_CEILING, LINUX_ABIS


BASE_IMAGE = "quay.io/almalinuxorg/almalinux@sha256:b47d8370be0b2981b257c5ecbb02ead92be6c9a248502e84de149ee51c1eaf2f"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def runtime_receipt(target, qualification, upgrade):
    archive = json.loads(qualification.read_text(encoding="utf-8"))
    return {
        "archive_sha256": archive["archive_sha256"],
        "base_image": BASE_IMAGE,
        "glibc_version": GLIBC_CEILING,
        "machine": LINUX_ABIS[target][0],
        "qualification_sha256": sha256(qualification),
        "source_revision": archive["expected_source_revision"],
        "target": target,
        "upgrade_sha256": sha256(upgrade) if upgrade.is_file() else None,
    }


def qualify(args):
    machine = LINUX_ABIS[args.target][0]
    observed = (sys.platform, platform.machine(), os.confstr("CS_GNU_LIBC_VERSION"))
    if observed != ("linux", machine, f"glibc {GLIBC_CEILING}"):
        raise ValueError(f"expected Linux/{machine} at glibc {GLIBC_CEILING}, found {observed}")
    qualification = args.output / f"qualification-{args.target}.json"
    upgrade = args.output / f"upgrade-{args.target}.json"
    runtime = args.output / f"linux-runtime-{args.target}.json"
    if any(path.exists() or path.is_symlink() for path in (qualification, upgrade, runtime)):
        raise ValueError("Linux runtime qualification needs a fresh output directory")

    flags = ["--baseline-run-id", args.baseline_run_id] if args.baseline_run_id else []
    subprocess.run(
        [sys.executable, Path(__file__).with_name("qualify-release-asset.py"),
         "--archive", args.archive, "--receipt", args.receipt, "--target", args.target,
         "--source-revision", args.source_revision, "--output", args.output,
         "--baseline-directory", args.baseline_directory,
         "--expected-third-party-notices", args.notices, "--require-arm64e-coverage",
         "--require-linux-glibc-floor", *flags], check=True,
    )
    result = runtime_receipt(args.target, qualification, upgrade)
    runtime.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=LINUX_ABIS)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--baseline-run-id")
    for name in ("archive", "receipt", "output", "baseline-directory", "notices"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    qualify(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Linux runtime qualification failed: {error}")
