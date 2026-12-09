#!/usr/bin/env python3
"""Prepare the permissively licensed header inputs of the `posix` prototype table.

    python3 -I posix_sources.py prepare --musl TARBALL --freebsd DIR --work DIR

The `posix` rows used to come from the GNU C Library headers (LGPL). They are
now generated from:

1. musl libc's public headers (MIT; `include/*` and `arch/*/bits/*` may even
   be used without attribution, see musl's COPYRIGHT), x86_64 configuration;
2. FreeBSD libc headers (BSD-2-Clause / BSD-3-Clause), for the few functions
   musl does not declare (`posix-bsd.h`, written by `freebsd` below);
3. `posix-facts.h` and `posix-abi.h` in this directory: declarations and type
   definitions written by hand from the POSIX specification, the Linux
   Standard Base and the System V psABI supplements, as plain facts (names,
   parameter and return types). These keep the rows on glibc's ABI where
   musl's types differ, and declare the glibc-specific entry points real
   binaries import (`__printf_chk`, `__isoc99_sscanf`, `lseek64`, ...).

Everything here treats the downloads as data. Nothing from them is executed
or built: the tarball is checked against its pinned SHA-256, unpacked with
path checks, and the two headers musl's build would generate with `sed`
(`bits/alltypes.h`, `bits/syscall.h`) are written by this script from their
`.in` files. The generator then runs the system's own `gcc -E -nostdinc` over
the result.

`prepare` writes into WORK:

* `musl/`             the unpacked release (only include/, arch/x86_64,
                      arch/generic, src/ and COPYRIGHT are kept);
* `musl-gen/bits/`    alltypes.h and syscall.h for x86_64;
* `extra/`            copies of the non-LGPL system headers that also feed the
                      table (zlib, Expat, libselinux), so the preprocessor
                      never searches /usr/include;
* `param-names.tsv`   parameter names of musl's own function definitions
                      (src/**/*.c, MIT), which name the parameters its
                      headers leave unnamed;
* `inputs.txt`        what was used, with versions and digests.

`freebsd` fetches the listed FreeBSD headers at a pinned release tag into
WORK/freebsd (or reads them from DIR), checks each against its pinned SHA-256
and writes `posix-bsd.h`: the declarations of BSD_FUNCTIONS, normalised to
plain C, with `# 1 "bsd/<header>"` markers.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

MUSL_VERSION = "1.2.6"
MUSL_URL = f"https://musl.libc.org/releases/musl-{MUSL_VERSION}.tar.gz"
MUSL_SHA256 = "d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a"
MUSL_ARCH = "x86_64"

# Non-LGPL headers of the generation machine that declare rows of their own.
EXTRA_HEADERS = [
    ("zlib1g-dev", "/usr/include/zlib.h", "zlib.h"),
    ("zlib1g-dev", "/usr/include/zconf.h", "zconf.h"),
    ("libexpat1-dev", "/usr/include/expat.h", "expat.h"),
    ("libexpat1-dev", "/usr/include/expat_external.h", "expat_external.h"),
    ("libselinux1-dev", "/usr/include/selinux/selinux.h", "selinux/selinux.h"),
    ("libselinux1-dev", "/usr/include/selinux/context.h", "selinux/context.h"),
    ("libselinux1-dev", "/usr/include/selinux/label.h", "selinux/label.h"),
]

LGPL_MARKERS = ("Lesser General Public", "GNU C Library", "GNU Library General Public")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_extract(tarball: Path, dest: Path, keep) -> None:
    """Unpack regular files and directories whose path `keep` accepts."""
    with tarfile.open(tarball, "r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            parts = Path(name).parts
            if name.startswith("/") or ".." in parts:
                raise SystemExit(f"unsafe path in archive: {name}")
            if not (member.isfile() or member.isdir()):
                continue
            rel = Path(*parts[1:]) if len(parts) > 1 else Path()
            if not keep(rel.as_posix()):
                continue
            target = dest / rel
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            assert source is not None
            with open(target, "wb") as out:
                shutil.copyfileobj(source, out)


def alltypes(arch_in: str, generic_in: str) -> str:
    """bits/alltypes.h as musl's tools/mkalltypes.sed would write it."""
    out = []
    for line in (arch_in + generic_in).splitlines():
        m = re.match(r"^TYPEDEF (.*) ([^ ]*);$", line)
        if m:
            body, name = m.groups()
            out += [
                f"#if defined(__NEED_{name}) && !defined(__DEFINED_{name})",
                f"typedef {body} {name};",
                f"#define __DEFINED_{name}",
                "#endif",
                "",
            ]
            continue
        m = re.match(r"^(STRUCT|UNION) * ([^ ]*) (.*);$", line)
        if m:
            kind, name, body = m.groups()
            word = kind.lower()
            out += [
                f"#if defined(__NEED_{word}_{name}) && !defined(__DEFINED_{word}_{name})",
                f"{word} {name} {body};",
                f"#define __DEFINED_{word}_{name}",
                "#endif",
                "",
            ]
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def syscall_h(text: str) -> str:
    """bits/syscall.h: the .in file followed by its SYS_ spellings."""
    extra = [line.replace("__NR_", "SYS_", 1) for line in text.splitlines() if "__NR_" in line]
    return text + "\n".join(extra) + "\n"


# --------------------------------------------------------------- parameter names

def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def split_top(params: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in params:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [p.strip() for p in out]


QUALS = {"const", "volatile", "restrict", "__restrict", "struct", "union", "enum",
         "unsigned", "signed", "int", "long", "short", "char", "void", "float", "double"}


def param_name(param: str) -> str | None:
    param = param.strip()
    if param in ("", "void", "..."):
        return None
    m = re.search(r"\(\s*\*+\s*(?:const\s+|restrict\s+)*([A-Za-z_]\w*)\s*\)", param)
    if m:
        return m.group(1)
    param = re.sub(r"\[[^\]]*\]", "", param).strip()
    m = re.search(r"([A-Za-z_]\w*)\s*$", param)
    if not m or m.group(1) in QUALS:
        return None
    # A lone type with no name (`int`, `size_t`) has a single word.
    words = re.findall(r"[A-Za-z_]\w*", param)
    if len(words) < 2 and "*" not in param:
        return None
    return m.group(1)


DEF = re.compile(
    r"(?m)^(?!static\b)(?!#)([A-Za-z_][\w \t\*]*?[\s\*])([A-Za-z_]\w*)[ \t]*\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)\s*\{"
)
ALIAS = re.compile(r"\b(?:weak_alias|strong_alias)\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)")


def param_names(src: Path) -> dict[str, tuple[list[str], str]]:
    """Function name -> (parameter names, defining file) from musl's sources."""
    defs: dict[str, tuple[list[str], str]] = {}
    aliases: list[tuple[str, str, str]] = []
    for path in sorted(src.rglob("*.c")):
        rel = path.relative_to(src).as_posix()
        text = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
        for m in DEF.finditer(text):
            ret, name, params = m.groups()
            if "static" in ret.split() or ret.strip() in ("return", "else"):
                continue
            parts = split_top(params)
            if parts == ["void"] or parts == [""]:
                names = []
            else:
                names = [param_name(p) for p in parts if p.strip() != "..."]
                if any(n is None for n in names):
                    continue
            if name not in defs:
                defs[name] = (names, rel)
        for old, new in ALIAS.findall(text):
            aliases.append((old, new, rel))
    for old, new, rel in aliases:
        if new not in defs and old in defs:
            defs[new] = (defs[old][0], rel)
    return defs


# ----------------------------------------------------------------------- prepare

def dpkg_version(package: str) -> str:
    try:
        out = subprocess.run(["dpkg-query", "-W", "-f=${Version}", package],
                             capture_output=True, text=True, check=True).stdout
        return out.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def prepare(args) -> None:
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    tarball = Path(args.musl)
    digest = sha256(tarball)
    if digest != MUSL_SHA256:
        raise SystemExit(f"{tarball}: SHA-256 {digest}, expected {MUSL_SHA256}")
    musl = work / "musl"
    if musl.exists():
        shutil.rmtree(musl)
    keep = lambda rel: rel == "" or rel == "COPYRIGHT" or rel == "VERSION" or any(
        rel == p or rel.startswith(p + "/")
        for p in ("include", f"arch/{MUSL_ARCH}", "arch/generic", "src")
    )
    safe_extract(tarball, musl, keep)
    version = (musl / "VERSION").read_text().strip()
    if version != MUSL_VERSION:
        raise SystemExit(f"unpacked musl reports version {version}")

    gen = work / "musl-gen" / "bits"
    gen.mkdir(parents=True, exist_ok=True)
    (gen / "alltypes.h").write_text(alltypes(
        (musl / "arch" / MUSL_ARCH / "bits" / "alltypes.h.in").read_text(),
        (musl / "include" / "alltypes.h.in").read_text(),
    ))
    (gen / "syscall.h").write_text(
        syscall_h((musl / "arch" / MUSL_ARCH / "bits" / "syscall.h.in").read_text()))

    extra = work / "extra"
    if extra.exists():
        shutil.rmtree(extra)
    lines = [
        f"musl {MUSL_VERSION} {MUSL_URL} sha256:{MUSL_SHA256} (arch {MUSL_ARCH})",
    ]
    for package, source, rel in EXTRA_HEADERS:
        target = extra / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        text = Path(source).read_text(encoding="utf-8", errors="replace")
        if any(marker in text for marker in LGPL_MARKERS):
            raise SystemExit(f"{source} carries an LGPL notice")
        target.write_text(text)
        lines.append(f"{package}:{dpkg_version(package)} {source} sha256:{sha256(target)}")
    # selinux.h includes the kernel's <asm/bitsperlong.h> only for
    # __BITS_PER_LONG (x86_64: 64); a one-line stand-in keeps the Linux UAPI
    # headers out of the unit.
    shim = extra / "asm" / "bitsperlong.h"
    shim.parent.mkdir(parents=True, exist_ok=True)
    shim.write_text("/* written by posix_sources.py: x86_64 long width */\n#define __BITS_PER_LONG 64\n")

    names = param_names(musl / "src")
    with open(work / "param-names.tsv", "w", encoding="utf-8") as out:
        out.write("# symbol\tparameter names (comma-separated)\tmusl source file\n")
        for name in sorted(names):
            params, rel = names[name]
            out.write(f"{name}\t{','.join(params)}\t{rel}\n")
    lines.append(f"param-names.tsv: {len(names)} definitions from musl src/")
    (work / "inputs.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


# ----------------------------------------------------------------------- FreeBSD

FREEBSD_RELEASE = "release/15.1.0"
FREEBSD_COMMIT = "96841ea08dcfa84b954a32dc5ae1a26c28966cf4"
FREEBSD_RAW = "https://raw.githubusercontent.com/freebsd/freebsd-src/{commit}/{path}"

# File -> SHA-256 at FREEBSD_COMMIT. Every file is BSD-2-Clause or
# BSD-3-Clause (the notice is in each file; COPYRIGHT has the texts).
FREEBSD_FILES = {
    "COPYRIGHT": "4bb0fdcd07d8a7774ba71faecf86d7db64d7a8574ee395f51a86d629c39f77cc",
    "include/arpa/inet.h": "4308fbdc4d092f933d353e714ca4f9934953587fb4efb6f96b50f5276e9573f7",
    "include/arpa/nameser.h": "fcaf86d0f566ccaf830ba5167eeb5587aa73cc05d0506dfa91661c75016d0372",
    "include/dirent.h": "e923fef71ce7eb53f54f6a6087e381d95c40f78ee3ba827b14aff6d9069fd9db",
    "include/dlfcn.h": "5cabe1a56d2e2f711703ca35fce2a42dd6dd6d33c0dbd47b6024678d623c51d2",
    "include/fts.h": "1c29652bf23e9ff514a30b06cf98dba35b3d670955f5db7be26b271e1921a272",
    "include/grp.h": "48a4c9990817b10dbff7cee4dfefe26c2e41f6be0436bb7721165ad4d46a21bd",
    "include/netdb.h": "0f5403414219b43bd402bdce5b3e69a48d22ac2f7494dba572621a401d6cae01",
    "include/pwd.h": "ab477454765c59ec0e095aeefc4b77cd6c1cb7293d0f04c4d4d9a0daf898fdcd",
    "include/resolv.h": "dd55dc009bb0c08ba741b781e7bef61dcaa2217e6e76995f864dad8e291e9698",
    "include/rpc/rpcent.h": "ef9ef81c4eec73a16c644e6ed55c67ce7a942aed65564f76d2fbf67048ee475a",
    "include/signal.h": "f9d17b9c53bbf3f1df5bd385287cd79cea91c413edff84946c48e8b12a82526f",
    "include/spawn.h": "c654af125ffa44fdb9c85d164ae5eab58dc094216898218a30fd0f34f4766acd",
    "include/stdio.h": "92e8717ef82c97b77257e41c9008cc5ff72fe0cb850af0a177933ad5c5ee06cf",
    "include/stdlib.h": "f6d831b4a9b9b51d99d8e06048e6757c71132d9aa08f414d48aef68d8becc6e3",
    "include/time.h": "4c43026caa4432608d71216592a1de88e21782986d71645bedc156e3f304172d",
    "include/ttyent.h": "5df9b151f6e316ffac811fa9825f9f7b62491a7f712eb8808b9dcaa0b3d84288",
    "include/unistd.h": "06e2a33ba02cef55163c4e31f2082ef4e9921eaec3d6889d67d767080504a3f9",
    "include/wchar.h": "4659f65dce61a83c9dc7d1a72dd7b0ace72bfbf53fab1d215fb951b997a67715",
    "include/xlocale/_stdlib.h": "137c76ddd2f03d0c5e4484f0cf344322aaa23fe064bf7c305e932dbc4437ab99",
    "include/xlocale/_time.h": "902498ae384afad98ea11104554b3b20114fcfc9a373680c02fb3d9f794c78df",
    "include/xlocale/_wchar.h": "ba890dd63b75d1197ba81abe5cb17be76ed66104ab3427483348ee242c9e60dd",
    "lib/msun/x86/fenv.h": "e5434f46f492769c65b45a38a09853c98d39731bb0237aa7026efa14f941bbc6",
    "sys/netinet6/in6.h": "a802c751c4a47975c20397651f21cfa6d01cfe4f760943c2d2780b29ce609c3f",
}

# Functions musl does not declare, taken from FreeBSD: name -> FreeBSD file.
# Only functions whose FreeBSD declaration has glibc's parameter and result
# layout are listed; zword-protogen's row comparison
# (scripts/prototypes/posix-diff.tsv) checks each against the old row.
BSD_FUNCTIONS: dict[str, str] = {
    "arc4random": "include/stdlib.h",
    "arc4random_buf": "include/stdlib.h",
    "arc4random_uniform": "include/stdlib.h",
    "close_range": "include/unistd.h",
    "closefrom": "include/unistd.h",
    "dlvsym": "include/dlfcn.h",
    "endnetgrent": "include/netdb.h",
    "endrpcent": "include/rpc/rpcent.h",
    "endttyent": "include/ttyent.h",
    "fedisableexcept": "lib/msun/x86/fenv.h",
    "feenableexcept": "lib/msun/x86/fenv.h",
    "fts_children": "include/fts.h",
    "fts_close": "include/fts.h",
    "fts_open": "include/fts.h",
    "fts_read": "include/fts.h",
    "fts_set": "include/fts.h",
    "getdirentries": "include/dirent.h",
    "getgrent_r": "include/grp.h",
    "gethostent_r": "include/netdb.h",
    "getnetbyaddr_r": "include/netdb.h",
    "getnetbyname_r": "include/netdb.h",
    "getnetent_r": "include/netdb.h",
    "getnetgrent": "include/netdb.h",
    "getnetgrent_r": "include/netdb.h",
    "getprotobyname_r": "include/netdb.h",
    "getprotobynumber_r": "include/netdb.h",
    "getprotoent_r": "include/netdb.h",
    "getpwent_r": "include/pwd.h",
    "getrpcbyname": "include/rpc/rpcent.h",
    "getrpcbynumber": "include/rpc/rpcent.h",
    "getrpcent": "include/rpc/rpcent.h",
    "getservent_r": "include/netdb.h",
    "getttyent": "include/ttyent.h",
    "getttynam": "include/ttyent.h",
    "getwd": "include/unistd.h",
    "inet6_opt_append": "sys/netinet6/in6.h",
    "inet6_opt_find": "sys/netinet6/in6.h",
    "inet6_opt_finish": "sys/netinet6/in6.h",
    "inet6_opt_get_val": "sys/netinet6/in6.h",
    "inet6_opt_init": "sys/netinet6/in6.h",
    "inet6_opt_next": "sys/netinet6/in6.h",
    "inet6_opt_set_val": "sys/netinet6/in6.h",
    "inet6_option_alloc": "sys/netinet6/in6.h",
    "inet6_option_append": "sys/netinet6/in6.h",
    "inet6_option_find": "sys/netinet6/in6.h",
    "inet6_option_init": "sys/netinet6/in6.h",
    "inet6_option_next": "sys/netinet6/in6.h",
    "inet6_option_space": "sys/netinet6/in6.h",
    "inet6_rth_add": "sys/netinet6/in6.h",
    "inet6_rth_getaddr": "sys/netinet6/in6.h",
    "inet6_rth_init": "sys/netinet6/in6.h",
    "inet6_rth_reverse": "sys/netinet6/in6.h",
    "inet6_rth_segments": "sys/netinet6/in6.h",
    "inet6_rth_space": "sys/netinet6/in6.h",
    "inet_net_ntop": "include/arpa/inet.h",
    "inet_net_pton": "include/arpa/inet.h",
    "inet_neta": "include/arpa/inet.h",
    "inet_nsap_addr": "include/arpa/inet.h",
    "inet_nsap_ntoa": "include/arpa/inet.h",
    "innetgr": "include/netdb.h",
    "ns_datetosecs": "include/arpa/nameser.h",
    "ns_format_ttl": "include/arpa/nameser.h",
    "ns_makecanon": "include/arpa/nameser.h",
    "ns_msg_getflag": "include/arpa/nameser.h",
    "ns_name_compress": "include/arpa/nameser.h",
    "ns_name_ntol": "include/arpa/nameser.h",
    "ns_name_ntop": "include/arpa/nameser.h",
    "ns_name_pack": "include/arpa/nameser.h",
    "ns_name_pton": "include/arpa/nameser.h",
    "ns_name_rollback": "include/arpa/nameser.h",
    "ns_name_skip": "include/arpa/nameser.h",
    "ns_name_unpack": "include/arpa/nameser.h",
    "ns_parse_ttl": "include/arpa/nameser.h",
    "ns_samedomain": "include/arpa/nameser.h",
    "ns_samename": "include/arpa/nameser.h",
    "ns_sprintrr": "include/arpa/nameser.h",
    "ns_sprintrrf": "include/arpa/nameser.h",
    "ns_subdomain": "include/arpa/nameser.h",
    "posix_spawn_file_actions_addclosefrom_np": "include/spawn.h",
    "res_dnok": "include/resolv.h",
    "res_hnok": "include/resolv.h",
    "res_mailok": "include/resolv.h",
    "res_nmkquery": "include/resolv.h",
    "res_nquery": "include/resolv.h",
    "res_nquerydomain": "include/resolv.h",
    "res_nsearch": "include/resolv.h",
    "res_nsend": "include/resolv.h",
    "res_ownok": "include/resolv.h",
    "revoke": "include/unistd.h",
    "rpmatch": "include/stdlib.h",
    "rresvport": "include/unistd.h",
    "ruserok": "include/unistd.h",
    "scandirat": "include/dirent.h",
    "setlogin": "include/unistd.h",
    "setrpcent": "include/rpc/rpcent.h",
    "setttyent": "include/ttyent.h",
    "sigblock": "include/signal.h",
    "sigsetmask": "include/signal.h",
    "sigstack": "include/signal.h",
    "strptime_l": "include/xlocale/_time.h",
    "strtol_l": "include/xlocale/_stdlib.h",
    "strtoll_l": "include/xlocale/_stdlib.h",
    "strtoq": "include/stdlib.h",
    "strtoul_l": "include/xlocale/_stdlib.h",
    "strtoull_l": "include/xlocale/_stdlib.h",
    "strtouq": "include/stdlib.h",
    "timelocal": "include/time.h",
    "timespec_getres": "include/time.h",
    "wcslcat": "include/wchar.h",
    "wcslcpy": "include/wchar.h",
    "wcstod_l": "include/xlocale/_wchar.h",
    "wcstof_l": "include/xlocale/_wchar.h",
    "wcstol_l": "include/xlocale/_wchar.h",
    "wcstold_l": "include/xlocale/_wchar.h",
    "wcstoll_l": "include/xlocale/_wchar.h",
    "wcstoul_l": "include/xlocale/_wchar.h",
    "wcstoull_l": "include/xlocale/_wchar.h",
    "wmempcpy": "include/wchar.h",
}

# Opaque type declarations the extracted functions need that musl does not
# provide, written as facts: the tag and typedef names FreeBSD's (and
# glibc's) headers give these types. No member is recorded.
BSD_TYPES = {
    "FTS": "typedef struct FTS FTS;",
    "FTSENT": "typedef struct _ftsent FTSENT;",
    "ttyent": "struct ttyent;",
    "rpcent": "struct rpcent;",
    "sigstack": "struct sigstack;",
}

# FreeBSD spellings of internal type names, mapped to the public names the
# musl unit defines.
BSD_TYPE_NAMES = {
    "__size_t": "size_t", "__ssize_t": "ssize_t", "__off_t": "off_t",
    "__pid_t": "pid_t", "__uid_t": "uid_t", "__gid_t": "gid_t",
    "__mode_t": "mode_t", "__socklen_t": "socklen_t", "__va_list": "va_list",
    "__time_t": "time_t", "__dev_t": "dev_t", "__wchar_t": "wchar_t",
    "__wint_t": "wint_t", "__mbstate_t": "mbstate_t", "__uint32_t": "uint32_t",
    "__uint16_t": "uint16_t", "__uint8_t": "uint8_t", "__int64_t": "int64_t",
    "__uint64_t": "uint64_t", "__intmax_t": "intmax_t", "__uintmax_t": "uintmax_t",
    "__ct_rune_t": "int", "__nl_item": "nl_item", "__locale_t": "locale_t",
    "__u_char": "unsigned char", "__u_int": "unsigned int", "__u_long": "unsigned long",
    "u_char": "unsigned char", "u_int": "unsigned int", "u_long": "unsigned long",
    "u_int16_t": "uint16_t", "u_int32_t": "uint32_t", "u_int8_t": "uint8_t",
    "quad_t": "long long", "u_quad_t": "unsigned long long",
}

# FreeBSD attribute macros, dropped from the extracted text.
BSD_DROP = re.compile(
    r"\b(?:__dead2|__pure2?|__malloc_like|__result_use_check|__returns_twice|__unused|__noinline|"
    r"__wur|__deprecated|__hidden|__exported|__pure|__const)\b"
    r"|\b(?:__printflike|__scanflike|__format_arg|__nonnull|__alloc_size2?|__alloc_align|"
    r"__min_size|__sym_compat|__deprecated1|__attribute__|__wchar_printflike|__wchar_scanflike|"
    r"__requires_exclusive|__locks_exclusive|__unlocks)\s*\((?:[^()]|\([^()]*\))*\)"
)


def bsd_statements(text: str) -> list[str]:
    """Top-level statements of a header, without comments and directives."""
    text = strip_comments(text).replace("\\\n", " ")
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            lines.append("")
            continue
        lines.append(line)
    text = "\n".join(lines)
    text = re.sub(r"\b__(?:BEGIN|END)_DECLS\b", " ", text)
    out, depth, cur, body = [], 0, [], False
    for ch in text:
        cur.append(ch)
        if ch == "{":
            if depth == 0:
                # A brace after `)` opens a function body (an inline
                # definition), which ends without a semicolon.
                body = "".join(cur[:-1]).rstrip().endswith(")")
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and body:
                out.append("".join(cur))
                cur, body = [], False
        elif ch == ";" and depth == 0:
            out.append("".join(cur))
            cur = []
    return [" ".join(s.split()) for s in out]


def bsd_declaration(statements: list[str], name: str) -> str | None:
    pattern = re.compile(r"(?:^|[\s\*(])" + re.escape(name) + r"\s*\(")
    for statement in statements:
        if "{" in statement or statement.startswith("typedef"):
            continue
        if not pattern.search(statement):
            continue
        decl = BSD_DROP.sub(" ", statement)
        decl = re.sub(r"\b(?:extern|static|__inline|inline)\b", " ", decl)
        for old, new in BSD_TYPE_NAMES.items():
            decl = re.sub(r"\b" + re.escape(old) + r"\b", new, decl)
        decl = " ".join(decl.split())
        # The declarator must be this name: `T name(...)`, `T *name(...)`.
        if re.search(r"(?:^|[\s\*])" + re.escape(name) + r"\s*\(", decl):
            return decl
    return None


def freebsd(args) -> None:
    root = Path(args.root)
    work = Path(args.work) if args.work else None
    statements: dict[str, list[str]] = {}
    digests = {}
    for path in sorted(set(BSD_FUNCTIONS.values()) | set(FREEBSD_FILES)):
        local = root / path
        if not local.exists():
            if not args.fetch:
                raise SystemExit(f"{local} is missing (pass --fetch to download it)")
            local.parent.mkdir(parents=True, exist_ok=True)
            url = FREEBSD_RAW.format(commit=FREEBSD_COMMIT, path=path)
            with urllib.request.urlopen(url) as response, open(local, "wb") as out:
                shutil.copyfileobj(response, out)
        digest = sha256(local)
        pinned = FREEBSD_FILES.get(path)
        if pinned and pinned != digest:
            raise SystemExit(f"{path}: SHA-256 {digest}, pinned {pinned}")
        digests[path] = digest
        text = local.read_text(encoding="utf-8", errors="replace")
        if any(marker in text for marker in LGPL_MARKERS):
            raise SystemExit(f"{path} carries an LGPL notice")
        statements[path] = bsd_statements(text)
    by_header: dict[str, list[str]] = {}
    for name, path in sorted(BSD_FUNCTIONS.items()):
        decl = bsd_declaration(statements[path], name)
        if decl is None:
            raise SystemExit(f"{name}: no declaration in {path}")
        header = path.removeprefix("include/").removeprefix("sys/").removeprefix("lib/msun/x86/")
        by_header.setdefault(header, []).append(decl)
    out = [
        "/* Declarations taken from FreeBSD's libc headers for functions musl does",
        " * not declare. Written by scripts/prototypes/posix_sources.py freebsd from",
        f" * freebsd-src {FREEBSD_RELEASE} ({FREEBSD_COMMIT}); each file is under",
        " * the BSD licence its own notice states (licenses/prototypes/FreeBSD-*).",
        " * Attribute macros are removed and FreeBSD's internal type names are",
        " * replaced by the public names. Do not edit. */",
        "",
        '# 1 "bsd/types"',
        "/* Opaque types the declarations below use, written as facts. */",
    ]
    out += [f"{decl}" for decl in BSD_TYPES.values()]
    for header in sorted(by_header):
        out.append("")
        out.append(f'# 1 "bsd/{header}"')
        out += by_header[header]
    Path(args.out).write_text("\n".join(out) + "\n", encoding="utf-8")
    Path(args.out).with_suffix(".version").write_text(
        f"FreeBSD {FREEBSD_RELEASE} ({FREEBSD_COMMIT})", encoding="utf-8")
    if args.digests:
        for path, digest in sorted(digests.items()):
            print(f'    "{path}": "{digest}",')
    print(f"{sum(len(v) for v in by_header.values())} declarations from {len(by_header)} FreeBSD headers")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--musl", required=True, help="musl release tarball")
    p.add_argument("--work", required=True)
    p.set_defaults(func=prepare)
    p = sub.add_parser("freebsd")
    p.add_argument("--root", required=True, help="directory holding the FreeBSD files")
    p.add_argument("--fetch", action="store_true", help="download files missing under --root")
    p.add_argument("--digests", action="store_true", help="print the files' SHA-256s")
    p.add_argument("--work")
    p.add_argument("--out", required=True)
    p.set_defaults(func=freebsd)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
