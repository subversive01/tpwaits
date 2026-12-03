#!/usr/bin/env python3
"""The baselines this repository ships, in baselines/. Run: python3 -I tests/test_shipped_baselines.py

WHAT IS CHECKED
    check_folder(folder) holds a folder of baselines against its list, SHA256SUMS:
    - the list is in the format sha256sum writes: 64 lower-case hex digits, two spaces, the file name; one
      line per file, sorted by name, each name once, LF line ends, a final newline (an empty list is valid);
    - every name is build-<B>-<label>.jsonl (B 4 to 7 digits with no leading zero; label of a to z, 0 to 9
      and "-", 1 to 40);
    - the folder holds the list and the listed files, and nothing else; every listed file is there; neither
      the list nor a listed file is a symbolic link;
    - any other file is a fault, a .DS_Store that Finder wrote included, except in the test of the real
      folder, which sets that one name aside (SET_ASIDE; .gitignore keeps it out of git);
    - each file passes the tool's own check with its listed hash (baseline check FILE --sha256 HEX gives 0);
    - the build in each file's first line is the build in its name.

WHAT THE LIST SHOWS, AND WHAT IT DOES NOT
    It shows that a file is the one we listed, whole. It sits in the same repository as the files, so it
    cannot catch anyone who rewrites both, and it cannot show that a file's rows were ever seen on a machine.

The function is tested on made-up folders (baselines made by tests/baseline_made.py from the golden facts, in a
temporary folder), then on the real baselines/ folder, whose names are held too (class Shipped). No capture
is read.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tpwaits import baseline                             # noqa: E402
import baseline_made                                     # noqa: E402  the made-up findings
from baseline_made import make                           # noqa: E402

SHIPPED = os.path.join(ROOT, "baselines")
LIST = "SHA256SUMS"
# The build has no leading zero, so that one build has one spelling.
NAME = re.compile(r"build-([1-9][0-9]{3,6})-[a-z0-9-]{1,40}\.jsonl")
# Names the real folder's test sets aside: Finder writes .DS_Store into a folder it shows, and .gitignore
# keeps it out of git. check_folder itself sets nothing aside unless told to.
SET_ASIDE = frozenset({".DS_Store"})
LIST_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")


def _list_faults(data):
    """(faults, [(hex, name)]) of the bytes of a SHA256SUMS file."""
    faults, entries = [], []
    if b"\r" in data:
        faults.append("the list holds a CR: its lines must end with LF only")
    if data and not data.endswith(b"\n"):
        faults.append("the list does not end with a line break")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return faults + ["the list is not ASCII text"], entries
    for number, line in enumerate(text.split("\n")[:-1] if text else [], 1):
        found = LIST_LINE.fullmatch(line.rstrip("\r"))
        if not found:
            faults.append("line %d of the list is not '<64 lower-case hex>  <name>'" % number)
            continue
        entries.append((found.group(1), found.group(2)))
    names = [name for _, name in entries]
    if len(set(names)) != len(names):
        faults.append("the list names a file twice")
    if names != sorted(names):
        faults.append("the list is not sorted by name")
    return faults, entries


def _file_faults(folder, sha, name):
    """The faults of one listed file that is in the folder."""
    path = os.path.join(folder, name)
    found = NAME.fullmatch(name)
    if not found:
        return ["%s: the name is not build-<B>-<label>.jsonl" % name]
    if os.path.islink(path):                    # it could point at a file outside the folder
        return ["%s: a symbolic link, not a file" % name]
    screen = io.StringIO()
    with contextlib.redirect_stdout(screen), contextlib.redirect_stderr(screen):
        code = baseline.main(["check", path, "--sha256", sha])
    if code != 0:
        return ["%s: the tool's check with the listed hash gives %d: %s" % (name, code,
                                                                          screen.getvalue().splitlines()[0])]
    with open(path, "rb") as stream:
        build = json.loads(stream.readline())["build"]
    if build != int(found.group(1)):
        return ["%s: the first line gives build %d, the name build %s" % (name, build, found.group(1))]
    return []


def check_folder(folder, set_aside=frozenset()):
    """The faults of a folder of baselines against its SHA256SUMS; an empty list when it has none.

    set_aside   names of files that are neither checked nor counted as stray (the real folder's test passes
                SET_ASIDE); every other file the list does not name is a fault."""
    list_path = os.path.join(folder, LIST)
    if os.path.islink(list_path):
        return ["%s is a symbolic link, not a file" % LIST]
    if not os.path.isfile(list_path):
        return ["the folder has no %s" % LIST]
    with open(list_path, "rb") as stream:
        faults, entries = _list_faults(stream.read())
    listed = {name for _, name in entries}
    present = set(os.listdir(folder)) - {LIST} - set(set_aside)
    faults += ["%s is in the folder but not in the list" % name for name in sorted(present - listed)]
    faults += ["%s is in the list but not in the folder" % name for name in sorted(listed - present)]
    for sha, name in entries:
        if name in present:
            faults += _file_faults(folder, sha, name)
    return faults


def setUpModule():
    baseline_made.start()


def tearDownModule():
    baseline_made.stop()


class CheckFolder(unittest.TestCase):
    """check_folder on made-up folders: one that passes, then one for each fault."""

    @classmethod
    def setUpClass(cls):
        cls.made, code, _, _ = make("default")          # build 10000
        assert code == 0

    def setUp(self):
        self.folder = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)

    def tearDown(self):
        shutil.rmtree(self.folder)

    def put(self, name, source=None):
        """Copy the made baseline (or source) into the folder under name; returns its SHA-256."""
        path = os.path.join(self.folder, name)
        shutil.copyfile(source or self.made, path)
        with open(path, "rb") as stream:
            return hashlib.sha256(stream.read()).hexdigest()

    def write_list(self, data):
        with open(os.path.join(self.folder, LIST), "wb") as stream:
            stream.write(data)

    def line(self, sha, name):
        return ("%s  %s\n" % (sha, name)).encode("ascii")

    def assertFault(self, words):
        faults = check_folder(self.folder)
        self.assertTrue(any(words in fault for fault in faults), faults)

    def test_an_empty_list_passes(self):
        self.write_list(b"")
        self.assertEqual(check_folder(self.folder), [])

    def test_listed_files_that_fit_pass(self):
        first = self.put("build-10000-made-up.jsonl")
        second = self.put("build-10000-made-up-2.jsonl", make("default", "behind")[0])
        self.write_list(self.line(second, "build-10000-made-up-2.jsonl")
                        + self.line(first, "build-10000-made-up.jsonl"))
        self.assertEqual(check_folder(self.folder), [])

    def test_a_folder_with_no_list_fails(self):
        self.assertFault("has no SHA256SUMS")

    def test_a_file_not_listed_fails(self):
        sha = self.put("build-10000-made-up.jsonl")
        self.put("build-10000-other.jsonl")
        self.write_list(self.line(sha, "build-10000-made-up.jsonl"))
        self.assertFault("build-10000-other.jsonl is in the folder but not in the list")

    def test_a_listed_file_that_is_missing_fails(self):
        self.write_list(self.line("0" * 64, "build-10000-made-up.jsonl"))
        self.assertFault("build-10000-made-up.jsonl is in the list but not in the folder")

    def test_a_wrong_hash_fails(self):
        self.put("build-10000-made-up.jsonl")
        self.write_list(self.line("0" * 64, "build-10000-made-up.jsonl"))
        self.assertFault("the tool's check with the listed hash gives 2: NOT WHOLE: whole_file_sha256")

    def test_a_file_changed_after_it_was_listed_fails(self):
        """A CRLF rewrite, such as a checkout that changes line ends, gives another hash and a broken file."""
        sha = self.put("build-10000-made-up.jsonl")
        path = os.path.join(self.folder, "build-10000-made-up.jsonl")
        with open(path, "rb") as stream:
            data = stream.read()
        with open(path, "wb") as stream:
            stream.write(data.replace(b"\n", b"\r\n"))
        self.write_list(self.line(sha, "build-10000-made-up.jsonl"))
        self.assertFault("the tool's check with the listed hash gives 2: NOT WHOLE")

    def test_a_link_fails_for_a_listed_file_and_for_the_list(self):
        """A symbolic link could point at a file outside the folder: neither a baseline nor the list may be one."""
        elsewhere = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)
        outside = os.path.join(elsewhere, "build-10000-made-up.jsonl")
        shutil.copyfile(self.made, outside)
        with open(outside, "rb") as stream:
            sha = hashlib.sha256(stream.read()).hexdigest()
        os.symlink(outside, os.path.join(self.folder, "build-10000-made-up.jsonl"))
        self.write_list(self.line(sha, "build-10000-made-up.jsonl"))
        self.assertFault("build-10000-made-up.jsonl: a symbolic link, not a file")
        os.remove(os.path.join(self.folder, LIST))
        list_outside = os.path.join(elsewhere, LIST)
        with open(list_outside, "wb") as stream:
            stream.write(b"")
        os.remove(os.path.join(self.folder, "build-10000-made-up.jsonl"))
        os.symlink(list_outside, os.path.join(self.folder, LIST))
        self.assertFault("SHA256SUMS is a symbolic link, not a file")

    def test_a_stray_file_fails_unless_it_is_a_name_the_caller_sets_aside(self):
        """Finder writes .DS_Store into a folder it shows. check_folder counts it as a stray file; the test of
        the real folder sets that one name aside (.gitignore keeps it out of git)."""
        self.write_list(b"")
        with open(os.path.join(self.folder, ".DS_Store"), "wb") as stream:
            stream.write(b"\0")
        self.assertFault(".DS_Store is in the folder but not in the list")
        self.assertEqual(check_folder(self.folder, set_aside=SET_ASIDE), [])

    def test_a_name_not_in_the_pattern_fails(self):
        for name in ("Build-10000-made-up.jsonl", "build-10000-Made-up.jsonl", "build-100-made-up.jsonl",
                     "build-010000-made-up.jsonl", "build-0100-made-up.jsonl",
                     "build-10000-made_up.jsonl", "build-10000-.jsonl", "build-10000-%s.jsonl" % ("x" * 41),
                     "build-10000-made-up.json", "notes.txt"):
            with self.subTest(name=name):
                for old in os.listdir(self.folder):
                    os.remove(os.path.join(self.folder, old))
                sha = self.put(name)
                self.write_list(self.line(sha, name))
                self.assertFault("%s: the name is not build-<B>-<label>.jsonl" % name)

    def test_a_file_whose_build_is_not_the_build_in_its_name_fails(self):
        sha = self.put("build-10001-made-up.jsonl")
        self.write_list(self.line(sha, "build-10001-made-up.jsonl"))
        self.assertFault("the first line gives build 10000, the name build 10001")

    def test_a_list_line_not_in_the_format_fails(self):
        sha = self.put("build-10000-made-up.jsonl")
        for data, words in ((("%s build-10000-made-up.jsonl\n" % sha).encode(), "is not '<64 lower-case hex>"),
                            (("%s  build-10000-made-up.jsonl\n" % sha.upper()).encode(), "is not '<64 lower-case"),
                            (("%s *build-10000-made-up.jsonl\n" % sha).encode(), "is not '<64 lower-case hex>"),
                            (("%s  build-10000-made-up.jsonl\r\n" % sha).encode(), "holds a CR"),
                            (("%s  build-10000-made-up.jsonl" % sha).encode(), "does not end with a line break")):
            with self.subTest(words=words, data=data[-6:]):
                self.write_list(data)
                self.assertFault(words)

    def test_a_name_listed_twice_fails(self):
        sha = self.put("build-10000-made-up.jsonl")
        self.write_list(self.line(sha, "build-10000-made-up.jsonl") * 2)
        self.assertFault("the list names a file twice")

    def test_a_list_not_sorted_fails(self):
        first = self.put("build-10000-a.jsonl")
        second = self.put("build-10000-b.jsonl", make("default", "behind")[0])
        self.write_list(self.line(second, "build-10000-b.jsonl") + self.line(first, "build-10000-a.jsonl"))
        self.assertFault("the list is not sorted by name")


# The baselines this repository ships: the four the lab made with kit v31 (order a49).
SHIPPED_NAMES = ("build-17763-lab-2026-12.jsonl", "build-19045-lab-2026-12.jsonl", "build-20348-lab-2026-12.jsonl",
                 "build-26100-lab-2026-12.jsonl")


class Shipped(unittest.TestCase):
    """The real folder: the four lab baselines of SHIPPED_NAMES and their list, SHA256SUMS. The first test holds
    each file against its listed hash and the tool's own check. That test passes when a file is taken out
    together with its line of the list, so the second test holds the names themselves."""

    def test_the_shipped_folder_is_whole_and_listed(self):
        self.assertEqual(check_folder(SHIPPED, set_aside=SET_ASIDE), [])

    def test_the_shipped_folder_holds_exactly_the_four_lab_baselines(self):
        what_to_do = ("baselines/ does not hold exactly SHIPPED_NAMES and SHA256SUMS. If a baseline was added "
                      "or taken out on purpose, change SHIPPED_NAMES in this file to match, in the same commit.")
        present = set(os.listdir(SHIPPED)) - set(SET_ASIDE)
        self.assertEqual(sorted(present), sorted(SHIPPED_NAMES + (LIST,)), what_to_do)
        with open(os.path.join(SHIPPED, LIST), "rb") as stream:
            _, entries = _list_faults(stream.read())
        self.assertEqual([name for _, name in entries], sorted(SHIPPED_NAMES), what_to_do)


if __name__ == "__main__":
    unittest.main()
