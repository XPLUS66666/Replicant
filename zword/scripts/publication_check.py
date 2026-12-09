#!/usr/bin/env python3
"""Report content in tracked files that needs a decision before the repository is published.

    python scripts/publication_check.py [--report FILE] [--allow FILE] [--no-gz]

The check reads every file `git ls-files` names (and the decompressed content of tracked
`.gz` files) and reports:

  user-path                  a home directory of a named local account
                             (C:\\Users\\<name>, /Users/<name>, /home/<name>, /mnt/c/Users/<name>)
  host-name                 a machine name (DESKTOP-..., LAPTOP-..., WIN-..., *MacBook*)
  email                      an e-mail address outside licence notices
  proprietary-subject-path   a file named after a proprietary analysis subject
                             (Microsoft, Apple or Sony binaries and firmware)
  other-tool-output-path     a benchmark file that holds another tool's output
  proprietary-content        vendor or other-tool text inside a benchmark or fixture file
                             (one hit per vendor label and file)
  private-subject            a name, digest or path of content the owner licensed for private,
                             noncommercial use only (one game DLL; see RIGHTS-AUDIT.md), in any
                             tracked file, as ASCII or UTF-16LE, in content or file name
  proprietary-listing        a code listing (5 or more lines that look like C pseudocode or
                             disassembly) of a proprietary input: in a JSON string or array of
                             lines, a Markdown code block or a text file under benchmarks/,
                             tests/fixtures/ or docs/, tied to a proprietary input by the file
                             name, an enclosing JSON key or field, the block's own text or the
                             lines just before it. The rules of RIGHTS-AUDIT.md.

and, for information only (these do not fail the check):

  root-home-path             /root/... (the superuser's home in a container or WSL)
  generic-user-path         a home directory of a placeholder or service account
  licence-email              an e-mail address inside licenses/ or a licence notice file

It changes nothing. It exits 1 when any failing category has a finding that the allow file
does not cover, 0 otherwise, and 2 when it cannot run.

The allow file (default scripts/publication-allow.txt, optional) records reviewed findings,
one per line, as `category:path-glob`, for example `root-home-path:benchmarks/results/**`.
`#` starts a comment. Allowed findings are still counted in the report.
"""

import argparse
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
import gzip
import json
from pathlib import Path
import re
import subprocess
import sys
import zlib


FAILING = (
    "user-path",
    "host-name",
    "email",
    "proprietary-subject-path",
    "other-tool-output-path",
    "proprietary-content",
    "private-subject",
    "proprietary-listing",
)
# /root/... names the superuser's home in a container or WSL, not a person; it is listed so a
# reviewer can see where build paths leak, but it does not fail the check.
INFORMATIONAL = ("root-home-path", "generic-user-path", "licence-email")
CATEGORIES = FAILING + INFORMATIONAL

# Account names that identify nobody: documentation placeholders and CI or container users.
GENERIC_USERS = {
    "user", "username", "users", "you", "yourname", "your_name", "your-name", "name", "me",
    "someone", "somebody", "alice", "bob", "example", "public", "shared", "default", "all users",
    "runner", "runneradmin", "vsts", "ubuntu", "debian", "vagrant", "builder", "build", "ci",
    "dev", "developer", "analyst", "zword", "nobody", "admin", "administrator", "test", "tester",
    "foo", "bar", "x", "u", "a", "b", "linuxbrew", "git",
}
PLACEHOLDER_USER = re.compile(rb"^[<{$%\[*.]|[>}%\]*]$")

NAME = rb"[^\\/\s\"'<>|:*?`,;()\[\]{}=&#]{1,64}"
USER_PATHS = (
    # C:\Users\name, C:/Users/name, and the JSON-escaped C:\\Users\\name.
    re.compile(rb"(?i)(?<![A-Za-z0-9])[A-Z]:[\\/]{1,4}Users[\\/]{1,4}(" + NAME + rb")"),
    # WSL and MSYS spellings of the same directory.
    re.compile(rb"(?<![\w.-])(?:/mnt)?/[A-Za-z]/Users/(" + NAME + rb")"),
    # macOS.
    re.compile(rb"(?<![\w.:-])/Users/(" + NAME + rb")"),
    # Linux.
    re.compile(rb"(?<![\w.-])/home/(" + NAME + rb")"),
)
# C:\Users\name stored as UTF-16LE (debug information, resources).
USER_PATH_UTF16 = re.compile(
    rb":\x00\\\x00U\x00s\x00e\x00r\x00s\x00\\\x00((?:[\x21-\x5b\x5d-\x7e]\x00){1,64})")
ROOT_HOME = re.compile(rb"(?<![\w.$~-])/root/")
HOST_NAMES = (
    re.compile(rb"(?<![A-Za-z0-9-])(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{6,15}(?![A-Za-z0-9-])"),
    re.compile(rb"(?<![A-Za-z0-9])[A-Za-z0-9-]*(?:MacBook|Mac-mini|Mac-Studio|iMac)"
               rb"[A-Za-z0-9-]*\.(?:local|lan)(?![A-Za-z0-9])"),
)
EMAIL = re.compile(
    rb"(?<![A-Za-z0-9._%+/-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@"
    rb"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9-])")
# Addresses that identify nobody, and URL forms that only look like addresses.
IGNORED_EMAIL_LOCAL = {b"noreply", b"no-reply", b"git", b"user", b"you", b"name", b"someone"}
IGNORED_EMAIL_DOMAIN = re.compile(
    rb"(?i)^(?:example\.(?:com|org|net)|localhost\.[a-z]+|users\.noreply\.github\.com|"
    rb"[a-z0-9.-]+\.(?:invalid|example|test|local))$")
# A dotted name after `@` that is a file, an attribute or a symbol version, not a mail domain.
NOT_A_DOMAIN_SUFFIX = {
    b"rs", b"py", b"sh", b"md", b"json", b"toml", b"yml", b"yaml", b"txt", b"so", b"dll", b"exe",
    b"dylib", b"plt", b"got", b"gz", b"zip", b"png", b"html", b"lock", b"cfg", b"ini", b"c", b"h",
}
LICENCE_FILE = re.compile(
    r"(?i)(^|/)(licenses?|licences?)/|(^|/)(LICENSE|LICENCE|COPYING|NOTICE|AUTHORS|"
    r"THIRD-PARTY-NOTICES)[^/]*$")

# Analysis subjects that are not free to redistribute, by file or directory name.
SUBJECT_PATH = re.compile(
    r"(?i)(?:^|[/._-])(?:"
    r"shell32|ntdll|notepad|kernel32|kernelbase|ntoskrnl|win32k\w*|user32|combase|"
    r"bootabilitybrain|dsc|dyld[-_]?(?:shared[-_]?)?cache|kernelcache|ipsw|cryptex|"
    r"apple[-_]?tv|apple[-_]batch\d*|mac[-_]kernelcache|mac[-_]range[-_]provenance|"
    r"ps[345]|playstation|xbox|real[-_]firmware[-_]\w+"
    r")(?=$|[/._-])")
SUBJECT_ROOTS = ("benchmarks/", "tests/", "docs/", "examples/")
# Other tools whose output is committed under benchmarks/results.
TOOL_PATH = re.compile(
    r"(?i)(?:^|[/._-])(?:"
    r"competitor[-_]cache|ghidra|radare2|r2|rizin|angr|ida|idat|ida[-_]?pro|hex[-_]?rays|"
    r"binja|binary[-_]?ninja|borer|re[-_]?argo|rea|retdec|jadx|objdump|capstone"
    r")(?=$|[/._-])")
TOOL_ROOT = "benchmarks/results/"
# Vendor and tool text inside benchmark and fixture content.
CONTENT_ROOTS = ("benchmarks/", "tests/fixtures/")
CONTENT_MARKERS = (
    ("microsoft", re.compile(
        rb"Microsoft Corporation|Microsoft\x00? ?Windows|\(c\) Microsoft|"
        rb"(?i:\b(?:shell32|ntdll|notepad|kernel32|kernelbase)\.(?:dll|exe|pdb)\b)")),
    ("apple", re.compile(
        rb"Apple Inc\.|Apple Computer, Inc\.|com\.apple\.[A-Za-z]|"
        rb"/System/Library/(?:Frameworks|PrivateFrameworks)/|BootabilityBrain|"
        rb"(?i:\bkernelcache\b|dyld_shared_cache)")),
    ("sony", re.compile(
        rb"Sony Interactive Entertainment|Sony Computer Entertainment|"
        rb"(?i:\bPlayStation ?[345]?\b|\bPS5\b|\bSCE[IA]?\b)")),
    ("other-tool", re.compile(
        rb"Hex-Rays|IDA Pro|\bidat(?:64)?\b|Binary Ninja|(?i:\bghidra\b|\bradare2\b|\brizin\b|"
        rb"\bangr\b|\bretdec\b)")),
)

# Content the owner allowed for private, noncommercial use only. The patterns are spelled so
# that this file does not match them itself: a bracketed letter, or a digest split in two.
PRIVATE_TERMS = (
    rb"j[a]ssimp",
    rb"z[o]mboid",
    rb"55469ff2" rb"f1176008c8bc038f",            # the DLL's SHA-256
    rb"Incorrect hex digit after [\\]+u esc[a]pe",  # the task's original-file clue
)
PRIVATE_SUBJECT = re.compile(rb"(?i)" + rb"|".join(PRIVATE_TERMS))
PRIVATE_SUBJECT_UTF16 = re.compile(
    rb"(?i)j\x00[a]\x00s\x00s\x00i\x00m\x00p\x00|z\x00[o]\x00m\x00b\x00o\x00i\x00d\x00")
PRIVATE_PATH = re.compile(r"(?i)j[a]ssimp|z[o]mboid")

# Proprietary listings (RIGHTS-AUDIT.md): the inputs whose code may not be published, and the
# lines that count as pseudocode or disassembly.
LISTING_ROOTS = ("benchmarks/", "tests/fixtures/", "docs/")
LISTING_SUFFIXES = (".json", ".jsonl", ".md", ".txt", ".c", ".h", ".s", ".asm", ".lst", ".out",
                    ".log", ".err", ".dis", ".pseudo", ".tsv")
LISTING_MIN_LINES = 5
PROPRIETARY_INPUT = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:shell32|ntdll|notepad|kernel32|kernelbase|ntoskrnl|win32k\w*|user32|"
    r"combase|bootabilitybrain|kernelcache|dyld[-_ ]?shared[-_ ]?cache|mobilesafarisettings|"
    r"safariusagebundle|cloudbookmarksaccountsnotifier|libsce\w*|\w+\.sprx|eboot\.bin|"
    r"j[a]ssimp\w*)(?=$|[^a-z0-9])")
_C_LINE = re.compile(
    r"^\s*(?:"
    r"(?:if|while|for|switch)\s*\(.*"                                    # control flow
    r"|\}?\s*else\b.*|do\s*\{.*"
    r"|(?:return\b[^;]*|goto\s+\w+|break|continue);.*"
    r"|[A-Za-z_*(](?:[\w \t*()\[\].+]|->)*?[\w)\]]?\s*[-+*/%&|^<>]?=\s*[^=].*;\s*(?://.*|/\*.*)?"  # assignment
    r"|[A-Za-z_][\w \t]*\**\s+\**[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*;\s*(?://.*|/\*.*)?"  # declaration
    r"|\(?\*?[A-Za-z_][\w\.\->\*\)\(]*\s*\(.*\)\s*;\s*(?://.*|/\*.*)?"   # call statement
    r")$")
_MNEMONIC = (
    r"(?:mov\w{0,3}|lea|call|jmp|j[a-z]{1,3}|push|pop|ret[nq]?|add|sub|cmp|test|xor|and|or|not|neg|"
    r"sh[lr]|sa[lr]|ro[lr]|imul|mul|idiv|div|cmov\w{1,3}|set\w{1,3}|nop|int3|cdqe|cqo|endbr64|"
    r"ldr\w{0,2}|str\w{0,2}|ldp|stp|ldur\w?|stur\w?|bl|blr|br|b|b\.\w{2}|cbn?z|tbn?z|adrp?|"
    r"mov[zkn]|csel|cset|csinc|madd|msub|ubfx|sbfx|lsl|lsr|asr|orr|eor|ands?|subs|adds|"
    r"paciasp|autiasp|bti|mrs|msr|svc|brk|ldxr|stxr|fmov|fadd|fmul|scvtf|ucvtf)")
_ASM_LINE = re.compile(
    r"^\s*(?:"
    # An address (and optional bytes) before the mnemonic.
    r"(?:0x)?[0-9a-fA-F]{4,16}:?\s+(?:(?:[0-9a-fA-F]{2}\s){1,15}\s*)?" + _MNEMONIC + r"\b.*"
    # Or a mnemonic with register or memory operands.
    r"|" + _MNEMONIC + r"\s+(?:[a-z]{1,3}[0-9]{0,2}|\[[^\]]+\]|#?-?(?:0x)?[0-9a-f]+)\s*,.*"
    # Or a mnemonic with one register, memory or address operand, or none.
    r"|" + _MNEMONIC + r"\s+(?:[re]?[a-z]{1,2}[0-9]{0,2}[dwb]?|(?:[a-z]+ (?:ptr )?)?\[[^\]]+\]"
    r"|0x[0-9a-f]+|[0-9a-f]{6,16})"
    r"|(?:ret[nq]?|retab|leave|nop|int3|cdqe|cqo|endbr64|paciasp|autiasp|hlt|ud2)"
    r")\s*$")


def code_lines(lines):
    """How many lines look like C pseudocode or disassembly."""
    lines = (line.rstrip("\r") for line in lines)
    return sum(1 for line in lines
               if len(line) < 400 and (_C_LINE.match(line) or _ASM_LINE.match(line)))


def tied(text):
    return isinstance(text, str) and len(text) < 512 and PROPRIETARY_INPUT.search(text) is not None


def json_listings(value, context, found, where="$"):
    """Collect (JSON path, lines) for every listing string or line array under `value`.

    `context` is True when the file name, an enclosing key or a short string field of an
    enclosing object names a proprietary input. A key ties only its own value; a string field
    ties the whole object."""
    if isinstance(value, dict):
        context = context or any(tied(item) for item in value.values())
        for key, item in value.items():
            json_listings(item, context or tied(key), found, f"{where}.{key}"[:160])
    elif isinstance(value, list):
        if value and all(isinstance(item, str) and "\n" not in item for item in value):
            count = code_lines(value)
            if count >= LISTING_MIN_LINES and context:
                found.append((where, count))
            return
        for index, item in enumerate(value):
            json_listings(item, context, found, f"{where}[{index}]")
    elif isinstance(value, str) and "\n" in value:
        count = code_lines(value.split("\n"))
        if count >= LISTING_MIN_LINES and (context or tied(value[:512])):
            found.append((where, count))


def markdown_listings(text, file_tied):
    """(first line, code lines) of each fenced block that is a proprietary listing."""
    found = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        if not lines[index].lstrip().startswith(("```", "~~~")):
            index += 1
            continue
        start = index
        index += 1
        while index < len(lines) and not lines[index].lstrip().startswith(("```", "~~~")):
            index += 1
        block = lines[start + 1:index]
        index += 1
        count = code_lines(block)
        if count < LISTING_MIN_LINES:
            continue
        before = [line for line in lines[max(0, start - 8):start] if line.strip()][-4:]
        if (file_tied or any(PROPRIETARY_INPUT.search(line) for line in before)
                or any(PROPRIETARY_INPUT.search(line) for line in block)):
            found.append((f"line {start + 1}", count))
    return found


def scan_listings(name, data, findings):
    """Proprietary listings in one file's (decompressed) content."""
    base = name[:-3] if name.endswith(".gz") else name
    if not base.startswith(LISTING_ROOTS) or not base.lower().endswith(LISTING_SUFFIXES):
        return
    if not re.search(rb";|\b(?:mov|ldr|str|call|bl|ret)\b", data):
        return
    file_tied = PROPRIETARY_INPUT.search(base) is not None
    text = data.decode("utf-8", "replace")
    found = []
    if base.endswith(".json"):
        try:
            json_listings(json.loads(text), file_tied, found)
        except ValueError:
            pass
    elif base.endswith(".jsonl"):
        for number, line in enumerate(text.split("\n"), 1):
            if line.strip():
                try:
                    json_listings(json.loads(line), file_tied, found, f"line {number}")
                except ValueError:
                    pass
    elif base.endswith(".md"):
        found = markdown_listings(text, file_tied)
    else:
        count = code_lines(text.split("\n"))
        if count >= LISTING_MIN_LINES and (file_tied or PROPRIETARY_INPUT.search(text[:4096])):
            found.append(("whole file", count))
    for where, count in found:
        findings.add("proprietary-listing", name, f"{where}: {count} code lines")


MAX_DECOMPRESSED = 1 << 30
CHUNK = 4 << 20
OVERLAP = 512
EXAMPLES_PER_FILE = 4


def tracked(root):
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True).stdout
    return [name.decode("utf-8", "surrogateescape") for name in listing.split(b"\0") if name]


def load_allow(path):
    rules = []
    if path is None or not path.is_file():
        return rules
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        category, separator, pattern = line.partition(":")
        if not separator or category not in CATEGORIES or not pattern:
            raise ValueError(f"{path}:{number}: expected `category:path-glob`")
        rules.append((category, pattern))
    return rules


def chunks(path, gz):
    """Yield the file's bytes, decompressed for .gz, in bounded pieces."""
    if not gz:
        with path.open("rb") as handle:
            while block := handle.read(CHUNK):
                yield block
        return
    total = 0
    with gzip.open(path, "rb") as handle:
        while block := handle.read(CHUNK):
            total += len(block)
            if total > MAX_DECOMPRESSED:
                raise OverflowError("decompressed content exceeds the scan limit")
            yield block


def excerpt(data, start, end):
    left = max(data.rfind(b"\n", 0, start) + 1, start - 40)
    right = data.find(b"\n", end)
    right = min(end + 40, len(data) if right < 0 else right)
    text = data[left:right].decode("utf-8", "replace")
    return "".join(character if character.isprintable() else "." for character in text)


class Findings:
    def __init__(self):
        # category -> path -> [hit count, examples, detail counter]
        self.by_category = {category: {} for category in CATEGORIES}
        self.errors = []

    def add(self, category, path, example, detail=None):
        entry = self.by_category[category].setdefault(path, [0, [], Counter()])
        entry[0] += 1
        if example is not None and len(entry[1]) < EXAMPLES_PER_FILE and example not in entry[1]:
            entry[1].append(example)
        if detail:
            entry[2][detail] += 1


def scan_names(name, findings):
    if name.startswith(SUBJECT_ROOTS):
        match = SUBJECT_PATH.search(name)
        if match:
            findings.add("proprietary-subject-path", name, None, match.group(0).strip("/._-").lower())
    if name.startswith(TOOL_ROOT):
        match = TOOL_PATH.search(name[len(TOOL_ROOT):])
        if match:
            findings.add("other-tool-output-path", name, None, match.group(0).strip("/._-").lower())
    match = PRIVATE_PATH.search(name)
    if match:
        findings.add("private-subject", name, "file name", match.group(0).lower())


def scan_block(name, data, base_line, skip, findings, content_markers):
    """Scan one piece. Matches that end inside the first `skip` bytes were seen already.

    `content_markers` holds the vendor labels still unseen in this file; one hit per label is
    recorded, since the question is which files hold such content, not how often.
    """

    def where(match):
        # No backslash inside the f-string: Python before 3.12 rejects it.
        line = base_line + data.count(b"\n", 0, match.start())
        return f"line {line}: {excerpt(data, match.start(), match.end())}"

    def fresh(pattern):
        return (match for match in pattern.finditer(data) if match.end() > skip)

    paths = b"sers" in data or b"/home/" in data
    for pattern in USER_PATHS if paths else ():
        for match in fresh(pattern):
            user = match.group(1).rstrip(b".")
            lowered = user.decode("utf-8", "replace").lower()
            generic = lowered in GENERIC_USERS or PLACEHOLDER_USER.search(user) is not None
            findings.add("generic-user-path" if generic else "user-path", name, where(match), lowered)
    for match in fresh(USER_PATH_UTF16) if b"s\x00e\x00r\x00s\x00" in data else ():
        user = match.group(1).decode("utf-16-le", "replace").lower()
        category = "generic-user-path" if user in GENERIC_USERS else "user-path"
        findings.add(category, name, f"UTF-16 path of account {user!r}", user)
    for match in fresh(ROOT_HOME) if b"/root/" in data else ():
        findings.add("root-home-path", name, where(match))
    hosts = any(word in data for word in (b"DESKTOP-", b"LAPTOP-", b"WIN-", b"Mac"))
    for pattern in HOST_NAMES if hosts else ():
        for match in fresh(pattern):
            findings.add("host-name", name, where(match), match.group(0).decode("ascii", "replace"))
    licence = LICENCE_FILE.search(name) is not None
    for match in fresh(EMAIL) if b"@" in data else ():
        local, domain = match.group(1).lower(), match.group(2).lower()
        if (local in IGNORED_EMAIL_LOCAL or IGNORED_EMAIL_DOMAIN.match(domain)
                or domain.rsplit(b".", 1)[-1] in NOT_A_DOMAIN_SUFFIX):
            continue
        findings.add("licence-email" if licence else "email", name, where(match),
                     domain.decode("ascii", "replace"))
    for match in fresh(PRIVATE_SUBJECT):
        findings.add("private-subject", name, where(match),
                     match.group(0).decode("ascii", "replace").lower())
    for match in fresh(PRIVATE_SUBJECT_UTF16) if b"\x00" in data else ():
        findings.add("private-subject", name, "UTF-16 text",
                     match.group(0).decode("utf-16-le", "replace").lower())
    for label, pattern in CONTENT_MARKERS:
        if label in content_markers:
            match = pattern.search(data)
            if match:
                content_markers.discard(label)
                findings.add("proprietary-content", name, where(match), label)


def scan_file(root, name, findings, read_gz):
    scan_names(name, findings)
    path = root / name
    if path.is_symlink() or not path.is_file():
        return
    gz = name.endswith(".gz")
    if gz and not read_gz:
        return
    content_markers = set()
    if name.startswith(CONTENT_ROOTS):
        content_markers = {label for label, _ in CONTENT_MARKERS}
    base = name[:-3] if gz else name
    listing = base.startswith(LISTING_ROOTS) and base.lower().endswith(LISTING_SUFFIXES)
    whole = []
    tail = b""
    line = 1
    try:
        for block in chunks(path, gz):
            data = tail + block
            scan_block(name, data, line, len(tail), findings, content_markers)
            keep = data[-OVERLAP:]
            line += data.count(b"\n", 0, len(data) - len(keep))
            tail = keep
            if listing:
                whole.append(block)
        if listing:
            scan_listings(name, b"".join(whole), findings)
    except (OSError, EOFError, OverflowError, zlib.error, gzip.BadGzipFile) as error:
        findings.errors.append(f"{name}: {error}")


def allowed(rules, category, name):
    return any(rule == category and fnmatchcase(name, pattern) for rule, pattern in rules)


def render(findings, rules, files, read_gz):
    lines = ["zword publication check",
             f"tracked files scanned: {files}" + ("" if read_gz else " (.gz content skipped)"), ""]
    open_total = 0
    summary = []
    for category in CATEGORIES:
        entries = findings.by_category[category]
        hits = sum(entry[0] for entry in entries.values())
        waived = [name for name in entries if allowed(rules, category, name)]
        unresolved = len(entries) - len(waived)
        failing = category in FAILING
        if failing:
            open_total += unresolved
        state = "information only" if not failing else ("FAIL" if unresolved else "ok")
        summary.append(f"  {category:<26} {len(entries):>6} files {hits:>9} hits "
                       f"{len(waived):>6} allowed  {state}")
    lines += ["Summary by category", *summary, ""]
    if findings.errors:
        lines += [f"Unreadable files ({len(findings.errors)}; not scanned completely)",
                  *(f"  {error}" for error in findings.errors), ""]
    for category in CATEGORIES:
        entries = findings.by_category[category]
        if not entries:
            continue
        directories = Counter()
        details = Counter()
        for name, (_, _, detail) in entries.items():
            parts = name.split("/")
            directories["/".join(parts[:3]) if len(parts) > 3 else "/".join(parts[:-1]) or "."] += 1
            details.update(detail)
        lines.append(f"== {category}: {len(entries)} files")
        if details:
            top = ", ".join(f"{value} ({count})" for value, count in details.most_common(12))
            lines.append(f"  values: {top}")
        lines.append("  by directory:")
        lines += [f"    {count:>6}  {directory}" for directory, count in directories.most_common()]
        lines.append("  files:")
        for name in sorted(entries):
            count, examples, _ = entries[name]
            mark = " [allowed]" if allowed(rules, category, name) else ""
            lines.append(f"    {name} ({count}){mark}")
            lines += [f"        {example[:200]}" for example in examples]
        lines.append("")
    verdict = (f"FAIL: {open_total} file findings in failing categories need a decision"
               if open_total or findings.errors else "PASS: no unresolved findings")
    lines.append(verdict)
    return "\n".join(lines) + "\n", open_total


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="checkout to scan (default: the one holding this script)")
    parser.add_argument("--report", type=Path, help="also write the full report to FILE")
    parser.add_argument("--allow", type=Path, help="reviewed findings (category:path-glob lines)")
    parser.add_argument("--no-gz", action="store_true", help="do not read inside .gz files")
    parser.add_argument("--summary-only", action="store_true",
                        help="print only the summary table and the verdict")
    args = parser.parse_args()
    root = args.root.resolve()
    allow = args.allow if args.allow is not None else root / "scripts" / "publication-allow.txt"
    try:
        rules = load_allow(allow)
        names = tracked(root)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"publication check could not run: {error}", file=sys.stderr)
        return 2
    findings = Findings()
    for name in names:
        scan_file(root, name, findings, not args.no_gz)
    report, unresolved = render(findings, rules, len(names), not args.no_gz)
    if args.report is not None:
        args.report.write_text(report, encoding="utf-8", newline="\n")
    if args.summary_only:
        head, _, _ = report.partition("\n== ")
        report = head.rstrip("\n") + "\n\n" + report.rstrip("\n").rsplit("\n", 1)[-1] + "\n"
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.write(report)
    return 1 if unresolved or findings.errors else 0


if __name__ == "__main__":
    sys.exit(main())
