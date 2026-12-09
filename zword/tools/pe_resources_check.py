#!/usr/bin/env python3
"""Independent PE resource reader used to cross-check `zword resources`.

Standard library only; shares no code with zword. It walks the resource
directory of a PE file and prints JSON:

    python -I tools/pe_resources_check.py counts <file>
    python -I tools/pe_resources_check.py string <file> <id> [<lang>]
    python -I tools/pe_resources_check.py message <file> <id>
    python -I tools/pe_resources_check.py ids <file>
    python -I tools/pe_resources_check.py mui <file>

`counts` lists the number of entries per resource type; `string` prints the
RT_STRING text of one string ID (all languages unless one is given); `mui`
prints the raw fields of the MUI configuration resource.
"""

import json
import struct
import sys


def load(path):
    with open(path, "rb") as handle:
        data = handle.read()
    if data[:2] != b"MZ":
        raise SystemExit("not MZ")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise SystemExit("not PE")
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    directories = optional + (96 if magic == 0x10B else 112)
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, directories + 2 * 8)
    table = optional + optional_size
    mapped = []
    for index in range(sections):
        at = table + index * 40
        vsize, rva, raw_size, raw_at = struct.unpack_from("<IIII", data, at + 8)
        mapped.append((rva, max(vsize, raw_size), raw_at, raw_size))

    def offset(rva):
        for start, size, raw_at, raw_size in mapped:
            if start <= rva < start + size and rva - start < raw_size:
                return raw_at + rva - start
        return None

    return data, rsrc_rva, rsrc_size, offset


def walk(path):
    data, rsrc_rva, _, offset = load(path)
    base = offset(rsrc_rva)
    if base is None:
        return []

    def name(value):
        if value & 0x80000000:
            at = base + (value & 0x7FFFFFFF)
            length = struct.unpack_from("<H", data, at)[0]
            return data[at + 2 : at + 2 + 2 * length].decode("utf-16-le")
        return value & 0xFFFF

    def directory(at):
        named, ids = struct.unpack_from("<HH", data, base + at + 12)
        for index in range(named + ids):
            key, target = struct.unpack_from("<II", data, base + at + 16 + 8 * index)
            yield name(key), target

    out = []
    for type_key, type_target in directory(0):
        for name_key, name_target in directory(type_target & 0x7FFFFFFF):
            for lang_key, lang_target in directory(name_target & 0x7FFFFFFF):
                rva, size, codepage, _ = struct.unpack_from("<IIII", data, base + lang_target)
                at = offset(rva)
                out.append((type_key, name_key, lang_key, data[at : at + size], codepage))
    return out


def string_table(blob, block):
    texts = {}
    at = 0
    for index in range(16):
        if at + 2 > len(blob):
            break
        length = struct.unpack_from("<H", blob, at)[0]
        text = blob[at + 2 : at + 2 + 2 * length].decode("utf-16-le", "replace")
        at += 2 + 2 * length
        if length:
            texts[(block - 1) * 16 + index] = text
    return texts


def message_table(blob):
    texts = {}
    (blocks,) = struct.unpack_from("<I", blob, 0)
    for index in range(blocks):
        low, high, at = struct.unpack_from("<III", blob, 4 + 12 * index)
        for message in range(low, high + 1):
            length, flags = struct.unpack_from("<HH", blob, at)
            body = blob[at + 4 : at + length]
            text = body.decode("utf-16-le" if flags & 1 else "latin-1")
            texts[message] = text.rstrip("\0")
            at += length
    return texts


def main():
    command, path = sys.argv[1], sys.argv[2]
    entries = walk(path)
    if command == "counts":
        counts = {}
        for type_key, *_ in entries:
            counts[str(type_key)] = counts.get(str(type_key), 0) + 1
        print(json.dumps(counts, sort_keys=True))
    elif command == "string":
        wanted = int(sys.argv[3])
        lang = int(sys.argv[4]) if len(sys.argv) > 4 else None
        found = []
        for type_key, name_key, lang_key, blob, _ in entries:
            if type_key != 6 or name_key != wanted // 16 + 1:
                continue
            if lang is not None and lang_key != lang:
                continue
            text = string_table(blob, name_key).get(wanted)
            if text is not None:
                found.append({"lang": lang_key, "text": text})
        print(json.dumps(found, ensure_ascii=False))
    elif command == "message":
        wanted = int(sys.argv[3], 0)
        found = []
        for type_key, _, lang_key, blob, _ in entries:
            if type_key == 11 and wanted in message_table(blob):
                found.append({"lang": lang_key, "text": message_table(blob)[wanted]})
        print(json.dumps(found, ensure_ascii=False))
    elif command == "ids":
        strings, messages = [], []
        for type_key, name_key, _, blob, _ in entries:
            if type_key == 6:
                strings += sorted(string_table(blob, name_key))
            elif type_key == 11:
                messages += sorted(message_table(blob))
        print(json.dumps({"strings": strings, "messages": messages}))
    elif command == "mui":
        for type_key, name_key, lang_key, blob, _ in entries:
            if type_key == "MUI":
                words = struct.unpack_from("<7I", blob, 0)
                print(
                    json.dumps(
                        {
                            "name": name_key,
                            "lang": lang_key,
                            "size": len(blob),
                            "header": [hex(word) for word in words],
                            "service_checksum": blob[0x1C:0x2C].hex(),
                            "checksum": blob[0x2C:0x3C].hex(),
                            "rest": [
                                hex(word)
                                for word in struct.unpack_from(
                                    "<%dI" % ((min(len(blob), 0x88) - 0x3C) // 4), blob, 0x3C
                                )
                            ],
                            "tail": blob[0x3C:].hex(),
                        }
                    )
                )
    else:
        raise SystemExit("unknown command")


if __name__ == "__main__":
    main()
