#!/usr/bin/env python3
"""Check the exploit mitigations of built zword executables.

    python scripts/release_hardening.py check [--require-cfg] [--allow-mimalloc] FILE...

Reads the headers of each PE, ELF or Mach-O executable, prints what it found as JSON, and
exits 1 unless every file has the mitigations its format requires:

  PE      ASLR (DYNAMIC_BASE with relocations kept), high-entropy ASLR, DEP (NX_COMPAT).
          Control Flow Guard is reported, and required with --require-cfg.
  ELF     position-independent executable, full RELRO (PT_GNU_RELRO and immediate binding),
          non-executable stack, no text relocations, no segment both writable and executable.
  Mach-O  PIE, and no MH_ALLOW_STACK_EXECUTION. Hardened runtime is reported; it needs a
          code signature made with the runtime option, which release builds do not have yet.

Release executables must also use the system allocator: a file that contains mimalloc's
message prefix fails unless --allow-mimalloc is given.

The check reads bytes only; it never runs the files.
"""

import argparse
import json
from pathlib import Path
import struct
import sys


MIMALLOC_MARKERS = (b"mimalloc: ", b"mimalloc_", b"MIMALLOC_")

PE_RELOCS_STRIPPED = 0x0001
PE_HIGH_ENTROPY_VA = 0x0020
PE_DYNAMIC_BASE = 0x0040
PE_NX_COMPAT = 0x0100
PE_GUARD_CF = 0x4000
PE_DIRECTORY_BASERELOC = 5
PE_DIRECTORY_LOAD_CONFIG = 10

ET_DYN = 3
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X, PF_W = 1, 2
DT_NULL, DT_TEXTREL, DT_FLAGS, DT_BIND_NOW, DT_FLAGS_1 = 0, 22, 30, 24, 0x6FFFFFFB
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x4, 0x8, 0x1, 0x08000000

MH_MAGIC_64, FAT_MAGIC, FAT_MAGIC_64 = 0xFEEDFACF, 0xCAFEBABE, 0xCAFEBABF
MH_EXECUTE = 2
MH_ALLOW_STACK_EXECUTION, MH_PIE = 0x20000, 0x200000
LC_CODE_SIGNATURE = 0x1D
CS_SUPERBLOB, CS_CODEDIRECTORY, CS_RUNTIME = 0xFADE0CC0, 0xFADE0C02, 0x10000


class Malformed(ValueError):
    pass


def take(data, offset, layout):
    size = struct.calcsize(layout)
    if offset < 0 or offset + size > len(data):
        raise Malformed(f"header field at {offset:#x} is outside the file")
    return struct.unpack_from(layout, data, offset)


def inspect_pe(data):
    (pe_offset,) = take(data, 0x3C, "<I")
    if take(data, pe_offset, "<4s")[0] != b"PE\0\0":
        raise Malformed("missing PE signature")
    machine, _, _, _, _, optional_size, characteristics = take(data, pe_offset + 4, "<HHIIIHH")
    optional = pe_offset + 24
    (magic,) = take(data, optional, "<H")
    if magic != 0x20B:
        raise Malformed("expected a 64-bit PE32+ image")
    (dll_characteristics,) = take(data, optional + 70, "<H")
    (directory_count,) = take(data, optional + 108, "<I")

    def directory(index):
        if index >= directory_count or optional + 112 + 8 * index + 8 > optional + optional_size:
            return 0, 0
        return take(data, optional + 112 + 8 * index, "<II")

    relocations = directory(PE_DIRECTORY_BASERELOC)[1] > 0 and not characteristics & PE_RELOCS_STRIPPED
    facts = {
        "format": "pe",
        "machine": f"{machine:#06x}",
        "aslr": bool(dll_characteristics & PE_DYNAMIC_BASE) and relocations,
        "high_entropy_aslr": bool(dll_characteristics & PE_HIGH_ENTROPY_VA),
        "dep": bool(dll_characteristics & PE_NX_COMPAT),
        "control_flow_guard": bool(dll_characteristics & PE_GUARD_CF)
                              and directory(PE_DIRECTORY_LOAD_CONFIG)[1] > 0,
    }
    required = ["aslr", "high_entropy_aslr", "dep"]
    return facts, required


def inspect_elf(data):
    if data[4:6] != b"\x02\x01":
        raise Malformed("expected a little-endian ELF64 file")
    kind, machine = take(data, 16, "<HH")
    (program_offset,) = take(data, 32, "<Q")
    entry_size, count = take(data, 54, "<HH")
    interpreter = relro = False
    stack_flags = None
    writable_executable = False
    dynamic = None
    for index in range(count):
        tag, flags, offset, _, _, file_size, _, _ = take(
            data, program_offset + index * entry_size, "<IIQQQQQQ")
        if tag == PT_INTERP:
            interpreter = True
        elif tag == PT_GNU_RELRO:
            relro = True
        elif tag == PT_GNU_STACK:
            stack_flags = flags
        elif tag == PT_DYNAMIC:
            dynamic = (offset, file_size)
        elif tag == PT_LOAD and flags & PF_W and flags & PF_X:
            writable_executable = True
    bind_now = text_relocations = False
    flags_1 = 0
    if dynamic is not None:
        offset, size = dynamic
        for position in range(offset, offset + size - 15, 16):
            tag, value = take(data, position, "<qQ")
            if tag == DT_NULL:
                break
            if tag == DT_FLAGS:
                bind_now |= bool(value & DF_BIND_NOW)
                text_relocations |= bool(value & DF_TEXTREL)
            elif tag == DT_BIND_NOW:
                bind_now = True
            elif tag == DT_TEXTREL:
                text_relocations = True
            elif tag == DT_FLAGS_1:
                flags_1 = value
                bind_now |= bool(value & DF_1_NOW)
    facts = {
        "format": "elf",
        "machine": f"{machine:#06x}",
        # A shared object with an interpreter, or one the linker marked as PIE.
        "pie": kind == ET_DYN and (interpreter or bool(flags_1 & DF_1_PIE)),
        "relro": relro,
        "bind_now": bind_now,
        "full_relro": relro and bind_now,
        "nonexecutable_stack": stack_flags is not None and not stack_flags & PF_X,
        "no_text_relocations": not text_relocations,
        "no_writable_executable_segment": not writable_executable,
    }
    required = ["pie", "full_relro", "nonexecutable_stack", "no_text_relocations",
                "no_writable_executable_segment"]
    return facts, required


def macho_slice(data, base):
    magic, cpu, _, file_type, command_count, _, flags, _ = take(data, base, "<IiiIIIII")
    if magic != MH_MAGIC_64:
        raise Malformed("expected a 64-bit little-endian Mach-O slice")
    hardened = signed = False
    position = base + 32
    for _ in range(command_count):
        command, size = take(data, position, "<II")
        if size < 8:
            raise Malformed("invalid Mach-O load command size")
        if command == LC_CODE_SIGNATURE:
            signature, _ = take(data, position + 8, "<II")
            signature += base
            blob_magic, _, blob_count = take(data, signature, ">III")
            if blob_magic == CS_SUPERBLOB:
                signed = True
                for index in range(min(blob_count, 64)):
                    _, blob_offset = take(data, signature + 12 + 8 * index, ">II")
                    if take(data, signature + blob_offset, ">I")[0] == CS_CODEDIRECTORY:
                        (code_flags,) = take(data, signature + blob_offset + 12, ">I")
                        hardened |= bool(code_flags & CS_RUNTIME)
        position += size
    return {
        "cpu": f"{cpu & 0xFFFFFFFF:#010x}",
        "executable": file_type == MH_EXECUTE,
        "pie": bool(flags & MH_PIE),
        "no_stack_execution": not flags & MH_ALLOW_STACK_EXECUTION,
        "code_signature": signed,
        "hardened_runtime": hardened,
    }


def inspect_macho(data):
    (magic,) = take(data, 0, ">I")
    slices = []
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        (count,) = take(data, 4, ">I")
        if count > 16:
            raise Malformed("unreasonable universal slice count")
        for index in range(count):
            if magic == FAT_MAGIC:
                _, _, offset, _, _ = take(data, 8 + 20 * index, ">iiIII")
            else:
                _, _, offset, _, _, _ = take(data, 8 + 32 * index, ">iiQQII")
            slices.append(macho_slice(data, offset))
    else:
        slices.append(macho_slice(data, 0))
    if not slices:
        raise Malformed("universal file without slices")
    facts = {"format": "macho", "slices": slices}
    for key in ("executable", "pie", "no_stack_execution", "code_signature", "hardened_runtime"):
        facts[key] = all(item[key] for item in slices)
    return facts, ["executable", "pie", "no_stack_execution"]


def inspect(path, require_cfg=False, allow_mimalloc=False):
    """Return (facts, failures) for one executable."""
    data = Path(path).read_bytes()
    if data[:2] == b"MZ":
        facts, required = inspect_pe(data)
        if require_cfg:
            required.append("control_flow_guard")
    elif data[:4] == b"\x7fELF":
        facts, required = inspect_elf(data)
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        facts, required = inspect_macho(data)
    else:
        raise Malformed("not a PE, ELF64 or 64-bit Mach-O file")
    facts["system_allocator"] = not any(marker in data for marker in MIMALLOC_MARKERS)
    if not allow_mimalloc:
        required.append("system_allocator")
    facts["required"] = required
    return facts, [name for name in required if facts[name] is not True]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="inspect executables and fail on a missing mitigation")
    check.add_argument("files", nargs="+", type=Path)
    check.add_argument("--require-cfg", action="store_true",
                       help="require Control Flow Guard in PE files")
    check.add_argument("--allow-mimalloc", action="store_true",
                       help="accept a build that links the mimalloc allocator")
    args = parser.parse_args()
    report = {}
    failed = False
    for path in args.files:
        try:
            facts, failures = inspect(path, args.require_cfg, args.allow_mimalloc)
        except (OSError, Malformed, struct.error) as error:
            facts, failures = {"error": str(error)}, ["readable"]
        facts["missing"] = failures
        failed |= bool(failures)
        report[path.name] = facts
    print(json.dumps(report, indent=2, sort_keys=True))
    if failed:
        for name, facts in report.items():
            if facts["missing"]:
                print(f"{name}: missing {', '.join(facts['missing'])}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
