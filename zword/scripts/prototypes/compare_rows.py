#!/usr/bin/env python3
"""Compare prototype rows of two `zword-protogen dump-resolved` outputs.

    python -I compare_rows.py OLD.tsv NEW.tsv SOURCES.tsv > diff.tsv
    python -I compare_rows.py --posix OLD.tsv NEW.tsv --all > diff.tsv

For every symbol of SOURCES (`msdocs-windows-sources.tsv`), or with `--all`
every symbol of either table, it prints one line: symbol, verdict and the
differences found, from strongest to weakest:

* `missing` / `added`: the row exists in one table only;
* `arity`: a different number of parameters;
* `abi`: a parameter or the return type differs after every typedef and
  struct/enum tag is removed (width, signedness, pointer depth, aggregate
  versus scalar): the calling-convention view of the row changed;
* `const`: only the constness of a pointee differs;
* `tag`: only struct/union/enum tag spellings differ (`_WS_HEAP` / `WS_HEAP`);
* `typedef`: only the typedef names differ (`WINBOOL` / `BOOL`);
* `names`: only parameter names differ (MinGW often leaves them out);
* `convention`, `flags`: calling convention or noreturn/variadic flags.

A final summary counts the verdicts.

`--posix` compares `posix` rows: there `long` and `intptr_t` (and their
unsigned forms) are the same type, as both data models the family is read
under (LP64 and ILP32) make `long` pointer-sized; a difference between them
counts as a typedef spelling (`__ssize_t=>long` / `ssize_t=>intptr_t`). The
lines then also give the old and new declaring header and row source.
"""

from __future__ import annotations

import re
import sys
from collections import Counter


def load(path: str) -> dict[str, dict]:
    rows = {}
    for line in open(path, encoding="utf-8-sig"):
        fields = line.rstrip("\r\n").split("\t")
        if len(fields) < 7:
            continue
        symbol, header, source, conv, flags, ret, params = fields[:7]
        plist = []
        for part in params.split("; ") if params else []:
            name, _, ty = part.partition(" ")
            plist.append((name, ty))
        rows[symbol] = {
            "header": header, "source": source, "conv": conv, "flags": flags,
            "ret": ret, "params": plist,
        }
    return rows


POSIX = False


def no_typedefs(ty: str) -> str:
    ty = re.sub(r"\b[\w]+=>", "", ty)
    if POSIX:
        ty = re.sub(r"\buintptr_t\b", "unsigned long", ty)
        ty = re.sub(r"\bintptr_t\b", "long", ty)
    return ty


def no_tags(ty: str) -> str:
    return re.sub(r"\b(struct|union|enum) \w+", r"\1", ty)


def no_const(ty: str) -> str:
    return ty.replace("*const ", "*")


def abi_view(ty: str) -> str:
    # Enums travel as int; a pointer is a pointer whatever it points to.
    ty = no_const(no_tags(no_typedefs(ty)))
    ty = ty.replace("enum", "int")
    ty = re.sub(r"\*\(.*\)$", "*", ty)
    ty = ty.replace("HANDLE", "*")
    return ty


def compare(old: dict, new: dict) -> list[str]:
    out = []
    if old["conv"] != new["conv"]:
        out.append(f"convention {old['conv']}->{new['conv']}")
    if old["flags"] != new["flags"]:
        out.append(f"flags {old['flags']}->{new['flags']}")
    if len(old["params"]) != len(new["params"]):
        out.append(f"arity {len(old['params'])}->{len(new['params'])}")
        return out
    pairs = [("return", old["ret"], new["ret"], None, None)] + [
        (f"p{index}", o[1], n[1], o[0], n[0])
        for index, (o, n) in enumerate(zip(old["params"], new["params"]))
    ]
    for where, o, n, oname, nname in pairs:
        if o != n:
            if abi_view(o) != abi_view(n):
                kind = "abi"
            elif no_const(no_tags(no_typedefs(o))) != no_const(no_tags(no_typedefs(n))):
                kind = "pointee"
            elif no_tags(no_typedefs(o)) != no_tags(no_typedefs(n)):
                kind = "const"
            elif no_typedefs(o) != no_typedefs(n):
                kind = "tag"
            else:
                kind = "typedef"
            out.append(f"{kind} {where}: {o} | {n}")
        if oname is not None and oname != nname:
            out.append(f"names {where}: {oname}->{nname}")
    return out


RANK = ["missing", "added", "arity", "abi", "convention", "flags", "pointee", "const", "tag", "typedef", "names"]


def main() -> None:
    global POSIX
    args = sys.argv[1:]
    if args and args[0] == "--posix":
        POSIX = True
        args = args[1:]
    old, new = load(args[0]), load(args[1])
    symbols = []
    if args[2] == "--all":
        symbols = sorted(set(old) | set(new))
    else:
        for line in open(args[2], encoding="utf-8"):
            if line.startswith("#") or not line.strip():
                continue
            symbols.append(line.split("\t")[0])
    verdicts = Counter()
    kinds = Counter()
    header = "header (source) old -> new\t" if POSIX else ""
    print(f"# symbol\tverdict\t{header}differences (old | new)")
    for symbol in symbols:
        o, n = old.get(symbol), new.get(symbol)
        if o is None and n is None:
            verdict, diffs = "absent", []
        elif n is None:
            verdict, diffs = "missing", [f"old: {o['ret']} ({len(o['params'])} params)"]
        elif o is None:
            verdict, diffs = "added", []
        else:
            diffs = compare(o, n)
            found = {d.split(" ", 1)[0] for d in diffs}
            for kind in found:
                kinds[kind] += 1
            verdict = next((k for k in RANK if k in found), "identical")
        verdicts[verdict] += 1
        if POSIX:
            origin = " -> ".join(
                f"{row['header']} ({row['source']})" if row else "-" for row in (o, n)
            )
            print(f"{symbol}\t{verdict}\t{origin}\t" + " ;; ".join(diffs))
        else:
            print(f"{symbol}\t{verdict}\t" + " ;; ".join(diffs))
    print("# verdicts (strongest difference per row): " + ", ".join(f"{k}={v}" for k, v in sorted(verdicts.items())))
    print("# rows with each kind of difference: " + ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())))


if __name__ == "__main__":
    main()
