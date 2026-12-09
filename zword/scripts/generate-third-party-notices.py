#!/usr/bin/env python3
"""Collect distribution notices for the locked Zword build and Rust toolchain."""

import argparse
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
FALLBACKS = ROOT / "licenses" / "cargo"
PROTOTYPE_NOTICES = ROOT / "licenses" / "prototypes"
LEGAL_FILE = re.compile(
    r"^(?:licen[cs]e|unlicense|copying|copyright|notice|third[ _-]party[ _-](?:licenses|notices))"
    r"(?:$|[-_. ])",
    re.IGNORECASE,
)
ATTRIBUTION_FILE = re.compile(r"^(?:authors|credits|patents)(?:$|[-_. ])", re.IGNORECASE)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Rust target triple of the distributed build")
    parser.add_argument("--features", help="Cargo features used for that build, if any")
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args()


def run(*args):
    return subprocess.run(
        args, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    ).stdout


def release_packages(metadata):
    resolve = metadata["resolve"]
    nodes = {node["id"]: node for node in resolve["nodes"]}
    root_id = resolve["root"]
    pending = [root_id]
    selected = set()
    while pending:
        package_id = pending.pop()
        if package_id in selected:
            continue
        selected.add(package_id)
        pending.extend(
            dep["pkg"]
            for dep in nodes[package_id]["deps"]
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
        )
    selected.remove(root_id)
    packages = sorted(
        (pkg for pkg in metadata["packages"] if pkg["id"] in selected),
        key=lambda pkg: (pkg["name"], pkg["version"], pkg["source"] or ""),
    )
    return packages, nodes[root_id]["features"]


def package_documents(package, fallbacks):
    key = f'{package["name"]}@{package["version"]}'
    directory = Path(package["manifest_path"]).parent
    paths = {
        path
        for path in directory.rglob("*")
        if (LEGAL_FILE.match(path.name) or ATTRIBUTION_FILE.match(path.name)) and path.is_file()
    }
    license_file = package["license_file"]
    if license_file:
        paths.add(directory / license_file)
    documents = [
        (path.relative_to(directory).as_posix(), path.read_text(encoding="utf-8-sig"))
        for path in sorted(paths)
    ]
    if key in fallbacks:
        documents.extend(
            (f"upstream supplemental text: {name}", (FALLBACKS / name).read_text(encoding="utf-8-sig"))
            for name in fallbacks[key]
        )
    if not (
        license_file
        or any(LEGAL_FILE.match(path.name) for path in paths)
        or fallbacks.get(key)
    ):
        raise ValueError(f"{key} has no packaged license text or reviewed upstream fallback")
    if not package["license"] and not license_file:
        raise ValueError(f"{key} has no Cargo license declaration")
    if any(not content.strip() for _, content in documents):
        raise ValueError(f"{key} contains an empty license or notice file")
    return documents


class CopyrightText(HTMLParser):
    block_tags = {"h1", "h2", "h3", "h4", "p", "li", "pre", "br", "summary", "details"}

    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self.block_tags:
            self.parts.append("\n")
        if tag == "a":
            href = dict(attrs).get("href", "")
            if href.startswith(("https://", "http://")):
                self.parts.append(f" [{href}] ")

    def handle_endtag(self, tag):
        if tag in self.block_tags:
            self.parts.append("\n")

    def handle_data(self, text):
        self.parts.append(text)

    def get_text(self):
        return re.sub(r"\n[ \t]*\n(?:[ \t]*\n)+", "\n\n", "".join(self.parts)).strip()


def rust_standard_library():
    rustc = os.environ.get("RUSTC", "rustc")
    version = run(rustc, "--version").strip()
    sysroot = Path(run(rustc, "--print", "sysroot").strip())
    copyright_page = sysroot / "share" / "doc" / "rust" / "COPYRIGHT-library.html"
    if not copyright_page.is_file():
        raise ValueError("Rust standard library notices missing. Install rust-docs for the build toolchain.")
    parser = CopyrightText()
    parser.feed(copyright_page.read_text(encoding="utf-8"))
    parser.close()
    content = parser.get_text()
    if "Copyright notices for The Rust Standard Library" not in content:
        raise ValueError("Rust standard library notice does not have the expected heading")
    return version, content


def generate(args):
    cargo_args = ["metadata", "--locked", "--format-version", "1", "--filter-platform", args.target]
    if args.features:
        cargo_args.extend(("--features", args.features))
    metadata = json.loads(run(os.environ.get("CARGO", "cargo"), *cargo_args))
    packages, features = release_packages(metadata)
    if not packages:
        raise ValueError("Cargo resolved no dependencies for the release")
    fallbacks = json.loads((FALLBACKS / "fallbacks.json").read_text(encoding="utf-8"))
    lock = (ROOT / "Cargo.lock").read_bytes().replace(b"\r\n", b"\n")
    lines = [
        "Zword third-party notices v1",
        f"Target: {args.target}",
        f"Cargo.lock SHA-256: {hashlib.sha256(lock).hexdigest()}",
        f"Features: {', '.join(sorted(features)) or 'default'}",
        "",
        "Cargo packages",
        "Locked dependencies reachable from Zword via normal or build dependencies.",
        "Declared license choices and package-supplied notices are reproduced below.",
        "Identical documents share a numbered entry.",
        "",
    ]
    documents = {}
    for package in packages:
        lines.append(f'{package["name"]} {package["version"]}')
        lines.append(f'Declared license: {package["license"] or package["license_file"]}')
        if package["repository"]:
            lines.append(f'Source: {package["repository"]}')
        for name, content in package_documents(package, fallbacks):
            number = documents.setdefault(content, len(documents) + 1)
            lines.append(f"  [{number}] {name}")
        lines.append("")
    lines.append("License and notice texts")
    for content, number in documents.items():
        lines.extend(("", f"----- [{number}] -----", content.rstrip("\n")))
    lines.extend(("", "Embedded prototype data"))
    lines.append((PROTOTYPE_NOTICES / "README.md").read_text(encoding="utf-8").rstrip("\n"))
    for path in sorted(PROTOTYPE_NOTICES.glob("*.txt")):
        lines.extend(("", f"----- {path.name} -----", path.read_text(encoding="utf-8").rstrip("\n")))
    rust_version, rust_notice = rust_standard_library()
    lines.extend(("", "Rust standard library", f"Build toolchain: {rust_version}", "", rust_notice, ""))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes("\n".join(lines).encode("utf-8"))
    print(f"{args.output}: {len(packages)} Cargo packages, {len(documents)} unique documents")


def main():
    try:
        generate(parse_args())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Failed to generate third-party notices: {error}")


if __name__ == "__main__":
    main()
