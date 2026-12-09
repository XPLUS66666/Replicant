#!/usr/bin/env python3
"""Prove that a prototype-database change moved only artifact IDs and digests.

Inputs are two dumps of the same tests built from two commits that differ in
the prototype database:

  ZWORD_ARTIFACT_DUMP=<file> cargo test --lib -- profile_36_pins
  ZWORD_SWEEP_DUMP=<file>    cargo test --lib -- dump_pinned_sweep_profiles

Each dump holds, per artifact, the stored manifest, every stored blob in hex,
every pseudocode line page and every semantic document as served
(`decomp_store::artifact_contents`); the sweep dump also holds the profile key,
the sweep ID and every row of a finished sweep.

The two dumps are walked in parallel. A leaf may differ only under a key that
names an identifier or a digest (ALLOWED_KEYS, or anything under a manifest's
`dependencies`); each such difference becomes an old -> new substitution,
which must be one-to-one. Every other leaf must be equal after those
substitutions are applied to the old side (so an ID quoted in another string
is not counted as content). Any remaining difference is reported and the exit
status is 1.

usage: compare_artifacts.py OLD.json NEW.json [OLD2.json NEW2.json ...]
"""

import json
import sys

ALLOWED_KEYS = {
    "artifact_id",
    "decompilation_artifact_id",
    "sweep_id",
    "callee_sources",
    "proto_db_digest",
}


def walk(old, new, path, pairs, pending, stats):
    if isinstance(old, dict) and isinstance(new, dict):
        if sorted(old) != sorted(new):
            pending.append((path, "keys", sorted(old), sorted(new)))
            return
        for key in old:
            walk(old[key], new[key], path + (key,), pairs, pending, stats)
        return
    if isinstance(old, list) and isinstance(new, list):
        if len(old) != len(new):
            pending.append((path, "length", len(old), len(new)))
            return
        for index, (a, b) in enumerate(zip(old, new)):
            walk(a, b, path + (index,), pairs, pending, stats)
        return
    stats["leaves"] += 1
    if isinstance(old, str):
        stats["string_bytes"] += len(old)
    if old == new:
        return
    allowed = (path and path[-1] in ALLOWED_KEYS) or "dependencies" in path
    if allowed and isinstance(old, str) and isinstance(new, str):
        stats["allowed"].setdefault(path_kind(path), 0)
        stats["allowed"][path_kind(path)] += 1
        if pairs.setdefault(old, new) != new:
            pending.append((path, "inconsistent substitution", old, new))
        return
    pending.append((path, "value", old, new))


def path_kind(path):
    # One kind per field, across entries: the entry name is replaced by `*`.
    parts = list(path)
    if len(parts) > 1 and parts[0] in ("artifacts", "sweeps"):
        parts[1] = "*"
    return "/".join(str(part) for part in parts if not isinstance(part, int))


def substitute(value, pairs):
    if isinstance(value, str):
        for old, new in pairs.items():
            value = value.replace(old, new)
    return value


def compare(old_file, new_file):
    with open(old_file, encoding="utf-8") as handle:
        old = json.load(handle)
    with open(new_file, encoding="utf-8") as handle:
        new = json.load(handle)
    pairs, pending = {}, []
    stats = {"leaves": 0, "string_bytes": 0, "allowed": {}}
    walk(old, new, (), pairs, pending, stats)
    inverse = {}
    for a, b in pairs.items():
        if inverse.setdefault(b, a) != a:
            pending.append(((), "substitution not one-to-one", a, b))
    residual = []
    for entry in pending:
        path, kind, a, b = entry
        if kind == "value" and substitute(a, pairs) == b:
            stats["allowed"].setdefault("(quoted id) " + path_kind(path), 0)
            stats["allowed"]["(quoted id) " + path_kind(path)] += 1
            continue
        residual.append(entry)
    return old, new, pairs, stats, residual


def main(argv):
    if len(argv) < 2 or len(argv) % 2:
        print(__doc__)
        return 2
    failed = False
    for old_file, new_file in zip(argv[0::2], argv[1::2]):
        old, new, pairs, stats, residual = compare(old_file, new_file)
        groups = old.get("artifacts") or old.get("sweeps") or {}
        print(f"{old_file} -> {new_file}")
        print(f"  proto_db_digest: {old.get('proto_db_digest')} -> {new.get('proto_db_digest')}")
        print(f"  entries compared: {len(groups)}; leaves: {stats['leaves']}; "
              f"string bytes: {stats['string_bytes']}")
        for kind, count in sorted(stats["allowed"].items()):
            print(f"  differs only in identifier/digest field {kind}: {count}")
        print(f"  substitutions (old -> new): {len(pairs)}")
        if residual:
            failed = True
            print(f"  CONTENT DIFFERS in {len(residual)} places:")
            for path, kind, a, b in residual[:50]:
                print(f"    {'/'.join(map(str, path))}: {kind}: {str(a)[:120]!r} -> {str(b)[:120]!r}")
        else:
            print("  content identical apart from identifiers and digests")
        if "artifacts" in old and isinstance(old["artifacts"], dict):
            for name in old["artifacts"]:
                a = old["artifacts"][name]["artifact_id"]
                b = new["artifacts"][name]["artifact_id"]
                print(f"    {name}: {a} -> {b}")
        if "sweeps" in old:
            for name in old["sweeps"]:
                a = old["sweeps"][name]["sweep_id"]
                b = new["sweeps"][name]["sweep_id"]
                rows = len(old["sweeps"][name]["page"]["entries"])
                arts = len(old["sweeps"][name]["artifacts"])
                print(f"    {name}: {a} -> {b} ({rows} rows, {arts} artifacts)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
