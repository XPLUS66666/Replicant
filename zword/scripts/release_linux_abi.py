"""Verify the ELF ABI of the Linux GNU release executables."""

import os
import re
import subprocess


GLIBC_CEILING = "2.34"
LINUX_ABIS = {
    "x86_64-unknown-linux-gnu": (
        "x86_64", "Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2",
    ),
    "aarch64-unknown-linux-gnu": (
        "aarch64", "AArch64", "/lib/ld-linux-aarch64.so.1",
    ),
}
EXECUTABLES = ("zword", "zword-mcp")
GLIBC_VERSION = r"[0-9]+(?:\.[0-9]+)+"
RELR = re.compile(r"\b(?:GLIBC_ABI_DT_RELR|RELR(?:SZ|ENT)?)\b", re.IGNORECASE)


def _abi(target):
    if target not in LINUX_ABIS:
        raise ValueError(f"unsupported Linux ABI target {target}")
    return LINUX_ABIS[target]


def _version_tuple(version):
    return tuple(int(component) for component in version.split("."))


def _elf_header(report, field):
    match = re.search(rf"^[ \t]*{field}:[ \t]*([^\n]+)$", report, re.MULTILINE)
    return match.group(1).strip() if match else None


def _verify_executable(path, target):
    machine, elf_machine, interpreter = _abi(target)
    report = subprocess.run(
        ["readelf", "-WhldV", os.path.abspath(path)],
        check=True, capture_output=True, encoding="utf-8", timeout=30,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout
    if (_elf_header(report, "Class") != "ELF64"
            or _elf_header(report, "Data") != "2's complement, little endian"
            or _elf_header(report, "Machine") != elf_machine):
        raise ValueError(f"{path} is not a little-endian ELF64 executable for {target}")
    if re.findall(r"\[Requesting program interpreter: ([^\]\n]+)\]", report) != [interpreter]:
        raise ValueError(f"{path} does not use the expected Linux interpreter {interpreter}")
    if RELR.search(report):
        raise ValueError(f"{path} uses RELR, which exceeds the glibc {GLIBC_CEILING} floor")

    versions = re.findall(rf"\bName:[ \t]+GLIBC_({GLIBC_VERSION})(?=\s|$)", report)
    if not versions:
        raise ValueError(f"{path} has no numeric glibc version requirements")
    maximum = max(map(_version_tuple, versions))
    maximum_version = ".".join(map(str, maximum))
    if maximum > _version_tuple(GLIBC_CEILING):
        raise ValueError(f"{path} requires glibc {maximum_version}, above the {GLIBC_CEILING} floor")
    return {
        "interpreter": interpreter,
        "maximum_glibc_symbol_version": maximum_version,
        "machine": machine,
        "dt_relr": False,
    }


def verify_linux_abi(cli, mcp, target):
    """Inspect both packaged executables and return their target ABI evidence."""
    return {
        "glibc_ceiling": GLIBC_CEILING,
        "executables": {
            name: _verify_executable(path, target)
            for name, path in zip(EXECUTABLES, (cli, mcp))
        },
    }


def require_linux_abi(abi, target):
    """Require a valid Linux ABI receipt section for the given target."""
    machine, _, interpreter = _abi(target)
    if not isinstance(abi, dict) or abi.get("glibc_ceiling") != GLIBC_CEILING:
        raise ValueError(f"missing glibc {GLIBC_CEILING} ABI evidence for {target}")
    executables = abi.get("executables")
    if not isinstance(executables, dict) or executables.keys() != set(EXECUTABLES):
        raise ValueError(f"missing executable ABI evidence for {target}")
    for name in EXECUTABLES:
        evidence = executables[name]
        version = evidence.get("maximum_glibc_symbol_version") if isinstance(evidence, dict) else None
        if (not isinstance(version, str) or not re.fullmatch(GLIBC_VERSION, version)
                or _version_tuple(version) > _version_tuple(GLIBC_CEILING)
                or evidence.get("machine") != machine
                or evidence.get("interpreter") != interpreter
                or evidence.get("dt_relr") is not False):
            raise ValueError(f"invalid ABI evidence for {target}/{name}")
