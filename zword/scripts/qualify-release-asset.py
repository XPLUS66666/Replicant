#!/usr/bin/env python3
"""Repeat release archive checks on the runner that downloaded the asset."""

import argparse
from importlib import import_module
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


archive_check = import_module("verify-release-archive")


def verified_receipt(archive, path, target):
    receipt = json.loads(path.read_text(encoding="utf-8"))
    archive_check.require(
        receipt["target"] == target and receipt["archive_name"] == archive.name,
        f"{path.name} identifies another archive or host",
    )
    archive_check.require(
        archive_check.digest(archive) == receipt["archive_sha256"],
        f"{archive.name} digest differs from the build receipt",
    )
    for field in ("archive_sha256", "cli_sha256", "mcp_sha256"):
        archive_check.require(
            re.fullmatch(r"[0-9a-f]{64}", receipt[field]), f"invalid {field} in {path.name}"
        )
    archive_check.require(
        re.fullmatch(r"[0-9a-f]{40}", receipt["expected_source_revision"]),
        f"invalid source revision in {path.name}",
    )
    return receipt


def run_verifier(name, *args):
    script = Path(__file__).resolve().with_name(name)
    completed = subprocess.run(
        [sys.executable, script, *args], check=True, capture_output=True, encoding="utf-8",
        timeout=180,
    )
    return json.loads(completed.stdout)


def qualify(args):
    if args.baseline_run_id is not None:
        archive_check.require(re.fullmatch(r"[1-9][0-9]*", args.baseline_run_id),
                              "invalid baseline run ID")
        archive_check.require(args.baseline_directory.is_dir(), "missing baseline download")
    receipt = verified_receipt(args.archive, args.receipt, args.target)
    archive_check.require(
        receipt["expected_source_revision"] == args.source_revision,
        "downloaded archive is from a different source revision",
    )
    with tempfile.TemporaryDirectory(prefix="zw-qualify-") as folder:
        expected_notices = args.expected_third_party_notices
        if expected_notices is None:
            files = archive_check.unpack(args.archive, Path(folder))
            notices = [path for path in files if path.name == "THIRD-PARTY-NOTICES.txt"]
            archive_check.require(len(notices) == 1, "expected one set of packaged notices")
            expected_notices = notices[0]
        format_checks = []
        if args.require_arm64e_coverage:
            format_checks.append("--require-arm64e-coverage")
        if args.require_linux_glibc_floor:
            format_checks.append("--require-linux-glibc-floor")
        if args.require_boundary_smoke or "boundary_smoke" in receipt:
            format_checks.append("--require-boundary-smoke")
        requested = receipt.get("hosted_account_smoke_requested", False)
        archive_check.require(type(requested) is bool
                              and args.allow_hosted_account_smoke == requested,
                              "hosted-account smoke requires a matching explicit qualifier opt-in")
        if args.allow_hosted_account_smoke:
            format_checks.append("--allow-hosted-account-smoke")
        observed = run_verifier(
            "verify-release-archive.py",
            "--archive", args.archive, "--target", args.target,
            "--sha256", receipt["archive_sha256"], "--source-revision", args.source_revision,
            "--require-complete-guides", "--expected-third-party-notices", expected_notices, *format_checks,
        )
    archive_check.require(observed == receipt, "clean runner result diverges from build receipt")
    (args.output / f"qualification-{args.target}.json").write_text(
        json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    if args.baseline_directory.is_dir():
        previous_path = args.baseline_directory / f"verification-{args.target}.json"
        previous_data = json.loads(previous_path.read_text(encoding="utf-8"))
        name = previous_data["archive_name"]
        archive_check.require(
            re.fullmatch(r"[A-Za-z0-9._+-]+\.(?:tar\.gz|zip)", name), "invalid baseline archive name"
        )
        previous_archive = args.baseline_directory / name
        previous = verified_receipt(previous_archive, previous_path, args.target)
        upgrade = run_verifier(
            "verify-release-store-upgrade.py",
            "--target", args.target,
            "--old-archive", previous_archive,
            "--old-sha256", previous["archive_sha256"],
            "--old-revision", previous["expected_source_revision"],
            "--new-archive", args.archive,
            "--new-sha256", receipt["archive_sha256"],
            "--new-revision", args.source_revision,
        )
        if args.baseline_run_id is not None:
            upgrade["baseline_run_id"] = args.baseline_run_id
        (args.output / f"upgrade-{args.target}.json").write_text(
            json.dumps(upgrade, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--target", required=True, choices=archive_check.TARGETS)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--baseline-directory", required=True, type=Path)
    parser.add_argument("--baseline-run-id")
    parser.add_argument("--expected-third-party-notices", type=Path, metavar="FILE",
                        help="Compare packaged notices with an independently generated reference")
    parser.add_argument("--require-arm64e-coverage", action="store_true",
                        help="Repeat the archived CLI's ARM64e coverage check on this runner")
    parser.add_argument("--require-linux-glibc-floor", action="store_true",
                        help="Require the packaged Linux ELF glibc 2.34 ABI checks")
    parser.add_argument("--require-boundary-smoke", action="store_true",
                        help="Repeat packaged security and concurrent-client checks")
    parser.add_argument("--allow-hosted-account-smoke", action="store_true",
                        help="Permit alternate-account checks on identified GitHub-hosted runners")
    qualify(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or f"release verifier exited with status {error.returncode}")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"release qualification failed: {error}")
