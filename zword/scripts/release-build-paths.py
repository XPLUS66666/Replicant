#!/usr/bin/env python3
"""Remap local Rust source paths and check both executables before packaging."""

import argparse
import os
from pathlib import Path
import re
import sys


REMAP_ROOT = "/__zword_build__"


def native_path(path):
    if os.name == "nt":
        msys = re.fullmatch(r"/([A-Za-z])(/.*)?", path)
        if msys:
            return f"{msys[1]}:{msys[2] or '/'}"
    return path


def path_forms(path, windows):
    if not windows:
        return {path}
    native = path.replace("/", "\\")
    if native.startswith("\\\\?\\UNC\\"):
        native = "\\\\" + native[8:]
    elif native.startswith("\\\\?\\"):
        native = native[4:]
    forward = native.replace("\\", "/")
    if re.match(r"^[A-Za-z]:/", forward):
        drive, rest = forward[0], forward[2:]
        forms = {f"/{drive.lower()}{rest}"}
        for drive in (drive.lower(), drive.upper()):
            drive_forward = f"{drive}:{rest}"
            drive_native = drive_forward.replace("/", "\\")
            forms.update((drive_forward, drive_native, "\\\\?\\" + drive_native))
        return forms
    if native.startswith("\\\\"):
        return {native, forward, "\\\\?\\UNC\\" + native[2:]}
    raise ValueError("build directory must have a drive or network root")


def build_roots():
    home = Path.home()
    cwd = Path.cwd()
    roots = {
        "home": [str(home), os.environ.get("HOME"), os.environ.get("USERPROFILE")],
        "cargo": [os.environ.get("CARGO_HOME") or str(home / ".cargo")],
        "workspace": [str(cwd), os.environ.get("PWD"), os.environ.get("GITHUB_WORKSPACE")],
    }
    prefixes = {}
    for kind, paths in roots.items():
        for path in paths:
            if not path:
                continue
            absolute = Path(os.path.abspath(native_path(path)))
            for location in {absolute, absolute.resolve()}:
                if location == location.parent:
                    raise ValueError("the filesystem root cannot be remapped")
                for spelling in path_forms(str(location), os.name == "nt"):
                    if "\x1f" in spelling:
                        raise ValueError("build directory contains the Cargo flag separator")
                    prefixes[spelling] = kind
    return prefixes


def remap_flags(roots):
    # rustc uses the last matching remap, so emit more specific prefixes last.
    return "\x1f".join(
        f"--remap-path-prefix={prefix}={REMAP_ROOT}/{roots[prefix]}"
        for prefix in sorted(roots, key=lambda prefix: (len(prefix), prefix))
    )


def check_binary(path, label, roots):
    try:
        if not path.is_file():
            raise ValueError("not a regular file")
        data = path.read_bytes()
        if not data:
            raise ValueError("empty binary")
    except (OSError, ValueError):
        print(f"{label}: executable missing, empty or unreadable", file=sys.stderr)
        return False

    windows = os.name == "nt"
    if windows:
        data = data.lower()
    found = set()
    for prefix, kind in roots.items():
        spellings = {prefix, prefix.replace("\\", "\\\\")} if windows else {prefix}
        for spelling in spellings:
            for encoding in ("utf-8", "utf-16le", "utf-16be"):
                pattern = spelling.encode(encoding)
                if (pattern.lower() if windows else pattern) in data:
                    found.add(kind)
    if found:
        kinds = ", ".join(sorted(found))
        print(f"{label}: embedded local build path ({kinds})", file=sys.stderr)
        return False
    print(f"{label}: no local build paths found")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("flags", help="print Cargo-encoded rustc remapping flags")
    check = commands.add_parser("check", help="scan both native executables")
    check.add_argument("cli", type=Path)
    check.add_argument("mcp", type=Path)
    args = parser.parse_args()
    try:
        roots = build_roots()
        if args.command == "flags":
            sys.stdout.buffer.write(remap_flags(roots).encode("utf-8"))
            return 0
        cli_ok = check_binary(args.cli, "zword", roots)
        mcp_ok = check_binary(args.mcp, "zword-mcp", roots)
        return 0 if cli_ok and mcp_ok else 1
    except (OSError, ValueError, RuntimeError):
        print("could not normalize or encode the local build paths", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
