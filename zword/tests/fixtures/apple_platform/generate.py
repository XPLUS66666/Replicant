#!/usr/bin/env python3
"""Write replacement parser fixtures from synthetic bytes into a new directory."""

import argparse
import hashlib
import lzma
import struct
from pathlib import Path
from zlib import crc32


CHUNK_SIZE = 16_384
LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 8 * 1024 * 1024}


def repeat(pattern, size):
    return (pattern * ((size + len(pattern) - 1) // len(pattern)))[:size]


def noise(label, size):
    return hashlib.shake_256(b"zword synthetic parser fixture: " + label).digest(size)


def xz(data, check=lzma.CHECK_CRC64, filters=None):
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=check, filters=filters or [LZMA2])


def multiblock_xz(blocks):
    # liblzma supplies each Block and its Index record. Python's lzma
    # interface has no block-size setting, so assemble the shared Index.
    streams = [xz(block) for block in blocks]
    block_data = []
    records = []
    for stream in streams:
        backward_size, = struct.unpack_from("<I", stream, len(stream) - 8)
        index_start = len(stream) - 12 - (backward_size + 1) * 4
        if stream[index_start:index_start + 2] != b"\x00\x01":
            raise ValueError("expected a one-block XZ stream")
        block_data.append(stream[12:index_start])
        # Both integers in a record are positive, so the final VLI byte
        # cannot be zero. Only Index padding is stripped.
        records.append(stream[index_start + 2:-16].rstrip(b"\x00"))
    index = bytes((0, len(records))) + b"".join(records)
    index += bytes(-len(index) % 4)
    index += struct.pack("<I", crc32(index))
    footer_fields = struct.pack("<I", len(index) // 4 - 1) + streams[0][6:8]
    footer = struct.pack("<I", crc32(footer_fields)) + footer_fields + b"YZ"
    return streams[0][:12] + b"".join(block_data) + index + footer


def archive_entry(path, data=None):
    path = path.encode("ascii")
    mode = 0o755 if data is None else 0o644
    fields = b"TYP1" + (b"D" if data is None else b"F")
    fields += b"PATP" + struct.pack("<H", len(path)) + path
    fields += b"MOD2" + struct.pack("<H", mode) + b"UID1\x00GID1\x00"
    if data is not None:
        fields += b"DATB" + struct.pack("<I", len(data))
    return b"AA01" + struct.pack("<H", len(fields) + 6) + fields + (data or b"")


def apple_archive():
    # The magic strings exercise recognition. The remaining bytes are
    # data patterns with no executable headers or load commands.
    dyld = b"\xcf\xfa\xed\xfe" + b"invalid CPU type\n" + noise(b"archive member", 512)
    dyld += repeat(b"synthetic loader parser fixture\n", 20_004 - len(dyld))
    cache = b"dyld_v1  arm64e\x00" + repeat(b"synthetic cache parser fixture\n", 40_000)
    archive = b"".join((
        archive_entry("usr"),
        archive_entry("usr/lib"),
        archive_entry("usr/lib/dyld", dyld),
        archive_entry("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e", cache),
        archive_entry("etc/motd", b"synthetic parser fixture.\n"),
    ))
    return archive, dyld


def pbzx(data):
    stream = bytearray(b"pbzx" + struct.pack(">Q", CHUNK_SIZE))
    for index, start in enumerate(range(0, len(data), CHUNK_SIZE)):
        chunk = data[start:start + CHUNK_SIZE]
        # Mix compression and storage even though both chunks are compressible.
        stored = chunk if index == 1 else xz(chunk)
        stream.extend(struct.pack(">QQ", len(chunk), len(stored)))
        stream.extend(stored)
    return bytes(stream)


def fixture_files():
    short = repeat(b"plain synthetic parser fixture\n" + bytes(range(32)), 5_000)
    mixed = repeat(b"repeating parser fixture block\n", 300_000 - 48_000)
    mixed += noise(b"mixed LZMA2 input", 48_000)
    custom = repeat(b"LZMA2 custom lc lp pb settings\n", 60_000)
    random_bytes = noise(b"incompressible LZMA2 input", 150_000)
    blocks = [mixed[start:start + 65_536] for start in range(0, len(mixed), 65_536)]
    archive, dyld = apple_archive()
    return [
        ("crc64-multichunk.xz", xz(mixed), mixed),
        ("crc32.xz", xz(short, lzma.CHECK_CRC32), short),
        ("sha256.xz", xz(short, lzma.CHECK_SHA256), short),
        ("none.xz", xz(short, lzma.CHECK_NONE), short),
        ("lc0-lp2-pb0.xz", xz(custom, filters=[dict(LZMA2, lc=0, lp=2, pb=0)]), custom),
        ("noise.xz", xz(random_bytes), random_bytes),
        ("bcj.xz", xz(short, filters=[{"id": lzma.FILTER_X86}, LZMA2]), short),
        ("multiblock.xz", multiblock_xz(blocks), mixed),
        ("payload.aar", archive, archive),
        ("payload.aar#usr/lib/dyld", None, dyld),
        ("payload.pbzx", pbzx(archive), archive),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for generated files")
    args = parser.parse_args()
    files = fixture_files()
    args.output.mkdir()
    manifest = []
    for name, encoded, decoded in files:
        if encoded is not None:
            (args.output / name).write_bytes(encoded)
        manifest.append(f"{name} {len(decoded)} {hashlib.sha256(decoded).hexdigest()}\n")
    (args.output / "MANIFEST.txt").write_bytes("".join(manifest).encode("ascii"))


if __name__ == "__main__":
    main()
