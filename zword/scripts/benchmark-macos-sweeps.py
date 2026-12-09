#!/usr/bin/env python3
"""Replay the pinned Apple Silicon CLI sweep benchmark."""

import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import struct
import subprocess
import sys
import tempfile


TARGETS = (
    ("/bin/ls", "6c1b760a3a81bc201c5b11f465a85ad5934bf176afd10bb56a02f745626b4284"),
    ("/usr/libexec/sshd-session", "2587a38f40d829855d98d88caa497622ac64180846309d212d1c2a0fb215b85c"),
    ("/usr/bin/codesign", "7f395b51260fb761cfc5bea6b884aa36eae2b4ca16116871e1fb1e67bb72bf38"),
)
ARM64E = (0x0100000C, 0x80000002)
STATES = ("complete", "partial", "unsupported", "failed")
ENV = {key: value for key, value in os.environ.items() if not key.startswith("ZWORD_")}
ENV.update(LC_ALL="C")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def output(*args):
    return subprocess.check_output(args, text=True, env=ENV, timeout=15).strip()


def file_hash(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def pinned_slice(path, digest):
    universal = Path(path).read_bytes()
    magic, count = struct.unpack_from(">2I", universal)
    require(magic == 0xCAFEBABE and 0 < count <= (len(universal) - 8) // 20,
            f"{path} is outside the pinned FAT Mach-O input format")
    entries = (struct.unpack_from(">5I", universal, 8 + index * 20) for index in range(count))
    matches = [entry for entry in entries if entry[:2] == ARM64E]
    require(len(matches) == 1, f"{path} does not contain exactly one recorded arm64e slice")
    _, _, offset, size, _ = matches[0]
    require(8 + count * 20 <= offset < offset + size <= len(universal), f"invalid slice range in {path}")
    image = universal[offset:offset + size]
    require(hashlib.sha256(image).hexdigest() == digest,
            f"{path} differs from the recorded arm64e input. Use the pinned macOS build.")
    return image


def read_time(stderr):
    elapsed = re.search(r"^\s*([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys\s*$", stderr, re.M)
    require(elapsed, "Darwin time omitted process timing")
    wall, user, system = map(float, elapsed.groups())
    values = {"wall_seconds": wall, "user_seconds": user, "system_seconds": system}
    for key, label in (("peak_rss_bytes", "maximum resident set size"),
                       ("peak_memory_footprint_bytes", "peak memory footprint")):
        counter = re.search(rf"^\s*(\d+)\s+{label}\s*$", stderr, re.M)
        require(counter, f"Darwin time omitted {label}")
        values[key] = int(counter[1])
    return values


def check_export(export, reply, expected_hash):
    states = Counter()
    addresses = set()
    with export.open(encoding="utf-8") as stream:
        for line in stream:
            address, state, encoded, metadata = line.rstrip("\n").split("\t")
            require(re.fullmatch(r"0x[0-9a-f]+", address) and address not in addresses,
                    "export has an invalid or repeated address")
            require(state in STATES and json.loads(metadata)["sweep_status"] == state,
                    "invalid or inconsistent export status")
            base64.b64decode(encoded, validate=True)
            states[state] += 1
            addresses.add(address)
    sweep = reply["sweep"]
    coverage = {key: sweep["progress"][key]
                for key in (*STATES, "pending", "candidate_count", "discovery_status", "unexplored_bytes")}
    require(reply["binary_id"] == expected_hash and sweep["workers"] == 1
            and sweep["stop_reason"] == "finished" and coverage["pending"] == 0
            and len(addresses) == reply["exported"] == coverage["candidate_count"]
            and all(states[state] == coverage[state] for state in STATES),
            "sweep result and export counters disagree or the sweep is unfinished")
    require(coverage["failed"] == coverage["unsupported"] == 0, "sweep contains failed or unsupported rows")
    return {"sha256": file_hash(export), "rows": len(addresses), "coverage": coverage}


def trial(cli, artifact, expected_hash, scratch):
    with tempfile.TemporaryDirectory(dir=scratch, prefix="trial-") as temp:
        work = Path(temp)
        export = work / "output.tsv"
        proc = subprocess.run(
            ["/usr/bin/time", "-l", cli, "sweep-export", artifact, "--store", work / "store",
             "--workers", "1", "--output", export],
            capture_output=True, text=True, env=ENV, timeout=120,
        )
        require(proc.returncode == 0, f"timed sweep failed with exit {proc.returncode}\n{proc.stderr}")
        reply = json.loads(proc.stdout)
        return {"metrics": read_time(proc.stderr), "export": check_export(export, reply, expected_hash)}


def distributions(values):
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def benchmark(builds, inputs, rounds, scratch):
    results = {}
    for target_index, (source, input_hash, artifact) in enumerate(inputs):
        record = {"source": source, "slice_sha256": input_hash, "trials": [],
                  "equal_exports": True, "distributions": None}
        first_export = None
        for index in range(rounds):
            order = list(builds)
            if (target_index + index) % 2:
                order.reverse()
            for label in order:
                result = trial(builds[label], artifact, input_hash, scratch)
                if first_export is None:
                    first_export = result["export"]
                record["equal_exports"] &= result["export"] == first_export
                record["trials"].append({"round": index + 1, "build": label, **result})
        if record["equal_exports"]:
            keys = tuple(record["trials"][0]["metrics"])
            record["distributions"] = {
                label: {key: distributions([r["metrics"][key] for r in record["trials"] if r["build"] == label])
                        for key in keys}
                for label in builds
            }
        results[artifact.name] = record
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zword", type=Path, help="Path to the primary Apple Silicon CLI")
    parser.add_argument("--compare", type=Path, help="Optional second CLI to interleave")
    parser.add_argument("--rounds", type=int, default=8, help="Fresh-store rounds per CLI and input (default 8)")
    args = parser.parse_args()
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "run on native Apple Silicon macOS")
    require(1 <= args.rounds <= 32, "rounds must be between 1 and 32")
    builds = {"primary": args.zword.resolve(strict=True)}
    if args.compare is not None:
        builds["comparison"] = args.compare.resolve(strict=True)
    identity = {label: {"version": output(cli, "--version"), "sha256": file_hash(cli)}
                for label, cli in builds.items()}
    require(all(build["version"].endswith(", aarch64-apple-darwin)") for build in identity.values()),
            "every CLI must report an aarch64-apple-darwin build")
    with tempfile.TemporaryDirectory(prefix="zword-macos-benchmark-") as temp:
        scratch = Path(temp)
        inputs = []
        for source, expected in TARGETS:
            artifact = scratch / Path(source).name
            artifact.write_bytes(pinned_slice(source, expected))
            inputs.append((source, expected, artifact))
        results = benchmark(builds, inputs, args.rounds, scratch)
    require(all(file_hash(cli) == identity[label]["sha256"] for label, cli in builds.items()),
            "a CLI changed during timing")
    host = {
        "os_version": output("/usr/bin/sw_vers", "-productVersion"),
        "os_build": output("/usr/bin/sw_vers", "-buildVersion"),
        "model": output("/usr/sbin/sysctl", "-n", "hw.model"),
        "cpu": output("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
    }
    comparable = all(result["equal_exports"] for result in results.values())
    print(json.dumps({"host": host, "executables": identity, "workers": 1, "rounds": args.rounds,
                      "equal_exports_for_all_inputs": comparable, "targets": results}, indent=2))
    if not comparable:
        print("Output differs across trials. See per-target equal_exports in the JSON report.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error) as error:
        raise SystemExit(str(error)) from None
