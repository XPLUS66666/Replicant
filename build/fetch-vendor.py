#!/usr/bin/env python3
"""Pre-fetch every crates.io dependency of ~/workspace/zword into a cargo
vendor directory, using plain curl (cargo's own downloader stalls on this
VM's egress proxy, while curl works fine).

Reads ~/workspace/zword/Cargo.lock, downloads each .crate from
static.crates.io, verifies sha256 against the lockfile, extracts it into
vendor/{name}-{version}/ and writes .cargo-checksum.json.

Usage: python3 fetch_vendor.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tomllib
from concurrent.futures import ThreadPoolExecutor, as_completed

LOCK = os.path.expanduser("~/workspace/zword/Cargo.lock")
WORK = os.path.expanduser("~/workspace/zword-vendor-work")
VENDOR = os.path.expanduser("~/workspace/zword/vendor")
CRATE_DIR = os.path.join(WORK, "crates")
os.makedirs(CRATE_DIR, exist_ok=True)
os.makedirs(VENDOR, exist_ok=True)

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def packages():
    with open(LOCK, "rb") as f:
        lock = tomllib.load(f)
    out = []
    for pkg in lock.get("package", []):
        if pkg.get("source") == REGISTRY:
            out.append((pkg["name"], pkg["version"], pkg["checksum"]))
    return out


def fetch_one(pkg):
    name, version, checksum = pkg
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    dest = os.path.join(CRATE_DIR, f"{name}-{version}.crate")
    if os.path.exists(dest):
        with open(dest, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        if digest == checksum:
            return (name, version, "cached-ok")
    for attempt in range(1, 4):
        r = subprocess.run(
            ["curl", "-fsSL", "--retry", "2", "--max-time", "180",
             "-o", dest, url],
            capture_output=True, text=True)
        if r.returncode == 0:
            with open(dest, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            if digest == checksum:
                return (name, version, "downloaded")
            return (name, version, f"CHECKSUM MISMATCH got={digest}")
        last_err = (r.stderr or "").strip().splitlines()[-1] if r.stderr else "curl failed"
    return (name, version, f"DOWNLOAD FAILED: {last_err}")


def extract_one(pkg):
    name, version, checksum = pkg
    crate = os.path.join(CRATE_DIR, f"{name}-{version}.crate")
    target = os.path.join(VENDOR, f"{name}-{version}")
    marker = os.path.join(target, ".cargo-checksum.json")
    if os.path.exists(marker):
        return (name, version, "extracted-ok")
    with tarfile.open(crate, "r:gz") as tf:
        members = []
        for m in tf.getmembers():
            parts = m.name.split("/", 1)
            if len(parts) == 2 and parts[1]:
                m.name = parts[1]
                members.append(m)
        tf.extractall(target, members=members)
    with open(marker, "w") as f:
        json.dump({"files": {}, "package": checksum}, f)
    return (name, version, "extracted")


def main():
    pkgs = packages()
    print(f"{len(pkgs)} registry packages in Cargo.lock", flush=True)
    failures = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(fetch_one, p): p for p in pkgs}
        done = 0
        for fut in as_completed(futs):
            name, version, status = fut.result()
            done += 1
            if status not in ("downloaded", "cached-ok"):
                failures.append((name, version, status))
                print(f"[{done}/{len(pkgs)}] FAIL {name} {version}: {status}", flush=True)
            elif done % 25 == 0:
                print(f"[{done}/{len(pkgs)}] ...", flush=True)
    print(f"fetch done: {len(pkgs) - len(failures)} ok, {len(failures)} failed", flush=True)
    if failures:
        for name, version, status in failures:
            print(f"  FAILED: {name} {version} {status}")
        sys.exit(1)
    bad = []
    for p in pkgs:
        name, version, status = extract_one(p)
        if status != "extracted-ok" and status != "extracted":
            bad.append((name, version, status))
    print(f"extract done: {len(pkgs) - len(bad)} ok, {len(bad)} failed", flush=True)
    if bad:
        for name, version, status in bad:
            print(f"  FAILED: {name} {version} {status}")
        sys.exit(1)
    print("VENDOR READY:", VENDOR)


if __name__ == "__main__":
    main()
