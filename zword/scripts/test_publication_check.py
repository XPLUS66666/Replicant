"""Unit tests for the detectors of scripts/publication_check.py (synthetic inputs only)."""

import gzip
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publication_check as pc  # noqa: E402

PSEUDOCODE = """int64_t sub_180001000(int64_t arg1)
{
    int32_t x = 0;
    if (arg1 == 0) {
        return 0;
    }
    x = helper(arg1, 2);
    *(arg1 + 8) = x;
    return x;
}"""
DISASSEMBLY = """0x180001000: 48 89 5c 24 08  mov qword [rsp+8], rbx
  180001005:  push rdi
  sub rsp, 0x20
  call 0x180002000
  test eax, eax
  ret"""
PROSE = "This is prose.\nWe add the tool.\nIt returns 0 when done.\nmov is a word.\nCall it."
# Built at run time so that this file holds no private term itself.
PRIVATE = "J" + "Assimp"


def scan(name, content):
    """Findings of one synthetic tracked file."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(gzip.compress(content) if name.endswith(".gz") else content)
        findings = pc.Findings()
        pc.scan_file(root, name, findings, True)
        return {category: sorted(entries) for category, entries in findings.by_category.items()
                if entries}


class LineTests(unittest.TestCase):
    def test_pseudocode_and_disassembly_count_prose_does_not(self):
        self.assertGreaterEqual(pc.code_lines(PSEUDOCODE.split("\n")), 6)
        self.assertGreaterEqual(pc.code_lines(DISASSEMBLY.split("\n")), 5)
        self.assertLess(pc.code_lines(PROSE.split("\n")), 2)
        self.assertGreaterEqual(pc.code_lines(PSEUDOCODE.replace("\n", "\r\n").split("\n")), 6)


class ListingTests(unittest.TestCase):
    def test_json_listing_is_tied_by_a_sibling_field(self):
        found = []
        pc.json_listings({"binary": "pe-x64-ntdll.dll", "text": PSEUDOCODE}, False, found)
        self.assertEqual([where for where, _ in found], ["$.text"])
        found = []
        pc.json_listings({"binary": "elf-x64-tar", "text": PSEUDOCODE}, False, found)
        self.assertEqual(found, [])

    def test_line_array_and_key_context(self):
        found = []
        pc.json_listings({"shell32.dll": {"lines": DISASSEMBLY.split("\n")}}, False, found)
        self.assertEqual(len(found), 1)

    def test_files(self):
        listing = b'{"binary": "notepad.exe", "text": ' + pc.json.dumps(PSEUDOCODE).encode() + b"}"
        self.assertIn("proprietary-listing", scan("benchmarks/results/x/a.json", listing))
        self.assertIn("proprietary-listing", scan("benchmarks/results/x/a.json.gz", listing))
        self.assertNotIn("proprietary-listing", scan("src/a.json", listing))
        markdown = ("## ntdll example\n\n```c\n" + PSEUDOCODE + "\n```\n").encode()
        self.assertIn("proprietary-listing", scan("benchmarks/notes.md", markdown))
        markdown = ("## tar example\n\n```c\n" + PSEUDOCODE + "\n```\n").encode()
        self.assertNotIn("proprietary-listing", scan("benchmarks/notes.md", markdown))
        self.assertIn("proprietary-listing",
                      scan("benchmarks/samples/pe-x64-shell32.dll/f.txt", PSEUDOCODE.encode()))


class PrivateSubjectTests(unittest.TestCase):
    def test_names_digest_utf16_and_file_names(self):
        self.assertIn("private-subject", scan("docs/a.md", f"the {PRIVATE} DLL".encode()))
        self.assertIn("private-subject", scan("docs/a.md", ("55469ff2" "f1176008c8bc038f").encode()))
        self.assertIn("private-subject", scan("tests/fixtures/a.bin",
                                              b"\x00" + PRIVATE.encode("utf-16-le")))
        self.assertIn("private-subject", scan(f"benchmarks/{PRIVATE.lower()}.md", b"text"))
        self.assertNotIn("private-subject", scan("docs/a.md", b"a proprietary game DLL (private)"))

    def test_the_check_does_not_match_itself(self):
        source = Path(pc.__file__).read_bytes()
        self.assertIsNone(pc.PRIVATE_SUBJECT.search(source))


class PathTests(unittest.TestCase):
    def test_personal_paths_fail_and_placeholders_pass(self):
        # Built at run time, so this file itself holds no personal path.
        name = b"Jd" + b"oe"
        self.assertIn("user-path", scan("docs/a.md", b"C:\\Users\\" + name + b"\\Desktop\\zword"))
        self.assertIn("user-path", scan("docs/a.md", b"/mnt/c/Users/" + name + b"/x"))
        self.assertNotIn("user-path", scan("docs/a.md", b"<repo>/x and <home>/winlibs"))
        self.assertNotIn("user-path", scan("docs/a.md", b"${WIN_HOME:-$HOME}/winlibs"))


if __name__ == "__main__":
    unittest.main()
