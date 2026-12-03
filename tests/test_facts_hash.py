#!/usr/bin/env python3
"""The lab's hash of a facts file without the reader's version. Run: python3 -I tests/test_facts_hash.py

The facts are the plugin's for the made-up capture of tests/test_plugin.py, written the way the tool writes
them. The expected hash is worked out here another way than the script does it: by cutting the reader's text
out of the file's own bytes and hashing what is left.

A second check holds the script against values it had no part in: for every scenario of
tests/golden/make_golden.py, the hash of the plugin's facts must be the SHA-256 kept for that scenario's
golden file (tests/test_reader_golden.py), because a golden file is those facts without the reader's text.
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "golden"))
from _worlds import ROOT                                    # noqa: E402
import test_plugin as made                                  # noqa: E402
import make_golden as golden                                # noqa: E402  every made-up scenario
from test_reader_golden import GOLDEN_SHA256                # noqa: E402  the hash kept for each golden file
from test_reader_golden import CHANGED_BY_A_RULE, expected_today   # noqa: E402  facts a later rule changed

sys.path.insert(0, os.path.join(ROOT, "lab"))
import facts_hash                                           # noqa: E402

from tpwaits import report                                  # noqa: E402

MARKER = "MARKER-THAT-MUST-NOT-BE-PRINTED"


def records():
    kernel, user, proc = made.capture()
    return made.run_reader(kernel, user, [proc])[1]


def expected(data):
    """The hash the lab must get, from the file's own bytes: the reader's text cut out of the first line."""
    first, rest = data.split(b"\n", 1)
    reader = json.loads(first)["reader"]
    cut = first.replace(b'"reader": ' + json.dumps(reader).encode("utf-8") + b", ", b"", 1)
    assert cut != first, "the reader's text was not found where the tool writes it"
    return hashlib.sha256(cut + b"\n" + rest).hexdigest()


class Hash(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.records = records()
        self.data = report.to_bytes(self.records)

    def path(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as stream:
            stream.write(data)
        return path

    def hashed(self, data, name="facts.jsonl"):
        return facts_hash.hash_file(self.path(name, data))

    def with_line(self, extra):
        """The facts with one more line before the end line, given as bytes, and an end line that counts
        it under `kind`. The other lines are the tool's own."""
        kind, line = extra
        end = self.records[-1]
        counts = dict(end["records"])
        counts[kind] = counts.get(kind, 0) + 1
        return report.to_bytes(self.records[:-1]) + line + report.to_bytes([dict(end, records=counts)])

    def keys_turned_round(self, line):
        """One line of facts with its keys in the opposite order: the same record, other bytes."""
        record = json.loads(line)
        turned = json.dumps(dict(reversed(sorted(record.items())))).encode("utf-8")
        self.assertNotEqual(turned, line)
        self.assertEqual(json.loads(turned), record)
        return turned

    def run_script(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = facts_hash.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_the_hash_is_the_files_own_bytes_without_the_readers_text(self):
        self.assertEqual(self.hashed(self.data), (expected(self.data), len(self.records)))

    def test_two_runs_that_differ_only_in_the_readers_version_have_one_hash(self):
        other = report.to_bytes([dict(self.records[0], reader="tpwaits 9.9.9")] + self.records[1:])
        self.assertNotEqual(self.data, other)
        self.assertEqual(self.hashed(self.data)[0], self.hashed(other, "other.jsonl")[0])

    def test_any_other_difference_changes_the_hash(self):
        changed = report.to_bytes([dict(self.records[0], format=5)] + self.records[1:])
        self.assertNotEqual(self.hashed(self.data)[0], self.hashed(changed, "changed.jsonl")[0])
        odd = report.to_bytes(self.records[:1] + [dict(self.records[1], reader="not the meta line")] + self.records[2:])
        self.assertNotEqual(self.hashed(self.data)[0], self.hashed(odd, "odd.jsonl")[0])

    def test_a_line_not_written_the_way_the_tool_writes_facts_is_refused(self):
        # The hash must stand for the bytes. So a line that only READS the same is refused, not hashed.
        lines = self.data.split(b"\n")
        for name, data in (
                ("space", b"\n".join(lines[:1] + [lines[1].replace(b'": ', b'":  ', 1)] + lines[2:])),
                ("crlf", self.data.replace(b"\n", b"\r\n")),
                ("key-order", b"\n".join(lines[:1] + [self.keys_turned_round(lines[1])] + lines[2:])),
                ("twice", b"\n".join(lines[:1] + [lines[1][:-1] + b', "kind": "handle"}'] + lines[2:])),
                ("meta-reader-twice", b"\n".join([lines[0][:-1] + b', "reader": "tpwaits 1"}'] + lines[1:]))):
            with self.assertRaises(facts_hash.NotFacts, msg=name):
                self.hashed(data, name)

    def test_a_file_that_is_no_whole_facts_file_is_refused(self):
        meta, rest = self.records[0], self.records[1:]
        for name, data in (("empty", b""), ("not-json", b"not json\n"), ("no-meta", report.to_bytes(rest)),
                           ("no-reader", report.to_bytes([{k: v for k, v in meta.items() if k != "reader"}] + rest)),
                           ("odd-reader", report.to_bytes([dict(meta, reader="r3 frozen")] + rest)),
                           ("reader-no-text", report.to_bytes([dict(meta, reader=5)] + rest)),
                           ("a-list", b"[1, 2]\n"), ("not-utf8", b"\xff\n"),
                           ("last-line-open", self.data[:-1]),
                           ("cut-at-a-line", report.to_bytes(self.records[:3])),
                           ("a-line-gone", report.to_bytes(self.records[:-2] + self.records[-1:])),
                           # the last line counts the others rightly but is not of the kind "end"
                           ("last-not-end", report.to_bytes(self.records[:-1] + [dict(self.records[-1], kind="inventory")])),
                           # two whole files, one after the other: each line is the tool's own
                           ("two-files", self.data + self.data),
                           ("end-in-the-middle", self.with_line(("end", report.to_bytes([{"kind": "end", "records": {}}])))),
                           ("meta-twice", self.with_line(("meta", report.to_bytes([meta]))))):
            with self.assertRaises(facts_hash.NotFacts, msg=name):
                self.hashed(data, name)

    def test_a_line_that_does_not_name_its_kind_is_refused(self):
        meta, rest = self.records[0], self.records[1:]
        for name, odd in (("no-kind", {"pid": 4}), ("kind-is-a-list", {"kind": ["handle"]}),
                          ("kind-is-a-number", {"kind": 7}), ("kind-is-null", {"kind": None})):
            with self.assertRaises(facts_hash.NotFacts, msg=name):
                self.hashed(report.to_bytes([meta, odd] + rest), name)

    def test_a_kind_is_a_short_plain_word(self):
        # Every kind the tool writes is lower-case letters and underscores. Anything else in its place is
        # refused, even with an end line that counts it: the kinds are kept while the file is read, and a
        # kind of any length would let a file grow that without limit.
        for name, kind in (("capital", "Handle"), ("space", "a b"), ("empty", ""), ("long", "k" * 65)):
            with self.assertRaises(facts_hash.NotFacts, msg=name) as refused:
                self.hashed(self.with_line((kind, report.to_bytes([{"kind": kind}]))), name)
            self.assertIn("does not name its kind", str(refused.exception))
        self.assertEqual(self.hashed(self.with_line(("k" * 64, report.to_bytes([{"kind": "k" * 64}]))), "64")[1],
                         len(self.records) + 1)

    def test_a_whole_number_longer_than_any_the_tool_writes_is_refused(self):
        # Without this, how a very long number is handled depends on the Python that runs the script: one
        # takes minutes over it, another refuses it. The tool's longest numbers have 20 digits.
        def line(digits, sign=""):
            return ("handle", ('{"kind": "handle", "v": %s%s}\n' % (sign, "9" * digits)).encode("ascii"))
        for name, extra in (("33", line(33)), ("minus-33", line(33, "-")), ("300000", line(300000))):
            with self.assertRaises(facts_hash.NotFacts, msg=name) as refused:
                self.hashed(self.with_line(extra), name)
            self.assertIn("a number longer than any the tool writes", str(refused.exception))
        # The limit counts digits: a minus sign is not one.
        for name, extra in (("32", line(32)), ("minus-32", line(32, "-"))):
            self.assertEqual(self.hashed(self.with_line(extra), name)[1], len(self.records) + 1)

    def test_a_file_with_more_kinds_of_line_than_the_tool_has_is_refused(self):
        # The kinds met are kept until the end line is checked. Without a limit on how many there may be, a
        # file with a new kind on every line would make that table as large as the file.
        def facts_with(kinds):
            end = self.records[-1]
            counts = dict(end["records"], **{kind: 1 for kind in kinds})
            return report.to_bytes(self.records[:-1] + [{"kind": kind} for kind in kinds] + [dict(end, records=counts)])
        already = len(self.records[-1]["records"])
        letters = "abcdefghijklmnopqrstuvwxyz"
        spare = ["made_up_kind_%s%s" % (a, b) for a in letters for b in letters]
        at_the_limit = facts_with(spare[:facts_hash.MAX_KINDS - already])
        self.assertEqual(self.hashed(at_the_limit, "at")[0], expected(at_the_limit))
        with self.assertRaises(facts_hash.NotFacts) as refused:
            self.hashed(facts_with(spare[:facts_hash.MAX_KINDS - already + 1]), "over")
        self.assertIn("more kinds of line than the tool writes", str(refused.exception))

    def test_the_file_is_opened_as_bytes_and_without_waiting(self):
        # On Windows a file opened without the bytes flag is read as text (CR LF arrives as LF). No system
        # this test runs on may have that flag, so a spare bit stands in for it and the call is watched.
        spare, seen, real = 1 << 30, [], os.open

        def watched(path, flags, *more):
            seen.append(flags)
            return real(path, flags & ~spare, *more)

        for name, value in (("OPEN_AS_BYTES", facts_hash.OPEN_AS_BYTES), ("OPEN_NO_WAIT", facts_hash.OPEN_NO_WAIT)):
            self.addCleanup(setattr, facts_hash, name, value)
        self.addCleanup(setattr, os, "open", real)
        facts_hash.OPEN_AS_BYTES = spare
        os.open = watched
        self.assertEqual(self.hashed(self.data)[0], expected(self.data))
        os.open = real
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0] & spare, "the bytes flag was not passed")
        self.assertEqual(seen[0] & facts_hash.OPEN_NO_WAIT, facts_hash.OPEN_NO_WAIT)
        self.assertEqual(facts_hash.OPEN_NO_WAIT, getattr(os, "O_NONBLOCK", 0))

    def test_a_line_nested_deeper_than_the_tool_ever_writes_is_refused(self):
        def line(levels):                                  # the record itself is one level
            return ("deep", ('{"kind": "deep", "v": %s1%s}\n' % ("[" * (levels - 1), "]" * (levels - 1))).encode("ascii"))
        self.assertEqual(self.hashed(self.with_line(line(facts_hash.MAX_DEPTH)), "at")[1], len(self.records) + 1)
        with self.assertRaises(facts_hash.NotFacts) as refused:
            self.hashed(self.with_line(line(facts_hash.MAX_DEPTH + 1)), "over")
        self.assertIn("nested deeper than any line the tool writes", str(refused.exception))
        # A list inside an object inside a list: objects count as levels too.
        nested = ("deep", b'{"kind": "deep", "v": ' + b'{"a": [' * 8 + b"1" + b"]}" * 8 + b"}\n")
        with self.assertRaises(facts_hash.NotFacts):
            self.hashed(self.with_line(nested), "objects")

    def test_no_line_is_read_further_than_the_cap(self):
        # The cap must bound what is READ, not only what is accepted: a file that is one endless line may
        # not be taken into memory before it is refused.
        asked = []

        class Recording(io.BytesIO):
            def readline(self, size=-1):
                asked.append(size)
                return super().readline(size)

        kept = facts_hash.LINE_CAP
        self.addCleanup(setattr, facts_hash, "LINE_CAP", kept)
        facts_hash.LINE_CAP = 64
        with self.assertRaises(facts_hash.NotFacts) as refused:
            facts_hash._hash_lines(Recording(b"x" * 100000 + b"\n"))
        self.assertIn("longer than any line the tool writes", str(refused.exception))
        self.assertTrue(asked)
        self.assertTrue(all(0 < size <= 65 for size in asked), asked)

    def test_an_end_line_whose_counts_are_not_the_tools_whole_numbers_is_refused(self):
        # 1.0 and true both EQUAL 1 in Python. The counts are compared as written, so neither passes for 1.
        end = self.records[-1]
        kind = sorted(kind for kind, count in end["records"].items() if count == 1)[0]
        for name, value in (("a-fraction", 1.0), ("a-yes", True), ("one-too-many", 2)):
            odd = dict(end, records=dict(end["records"], **{kind: value}))
            with self.assertRaises(facts_hash.NotFacts, msg=name):
                self.hashed(report.to_bytes(self.records[:-1] + [odd]), name)
        for name, odd in (("no-counts", {"kind": "end"}), ("counts-are-a-list", {"kind": "end", "records": []})):
            with self.assertRaises(facts_hash.NotFacts, msg=name):
                self.hashed(report.to_bytes(self.records[:-1] + [odd]), name)

    def test_a_line_longer_than_the_cap_is_refused_and_one_at_the_cap_is_not(self):
        longest = max(len(line) + 1 for line in self.data.split(b"\n"))
        kept = facts_hash.LINE_CAP
        self.addCleanup(setattr, facts_hash, "LINE_CAP", kept)
        facts_hash.LINE_CAP = longest
        self.assertEqual(self.hashed(self.data)[0], expected(self.data))
        facts_hash.LINE_CAP = longest - 1
        with self.assertRaises(facts_hash.NotFacts) as refused:
            self.hashed(self.data)
        self.assertIn("longer than any line the tool writes", str(refused.exception))

    def test_a_refused_file_is_closed_again(self):
        folder = os.path.join(self.tmp.name, "a-folder")
        os.mkdir(folder)
        bad = self.path("bad.jsonl", b"not json\n")
        before = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else None
        for _ in range(64):
            for path in (folder, bad):
                with self.assertRaises(facts_hash.NotFacts):
                    facts_hash.hash_file(path)
        if before is not None:
            self.assertEqual(len(os.listdir("/dev/fd")), before)

    def test_lists_nested_deeper_than_python_goes_are_refused_not_crashed_on(self):
        # A line may nest lists so deep that reading it works and writing it again does not, or neither.
        # Whatever the depth, the answer is a hash or a refusal, never another error.
        meta, end = self.records[0], self.records[-1]
        limit = sys.getrecursionlimit()
        depths = sorted(set([1, 10, 100] + list(range(limit - 60, limit + 20, 4)) + [2 * limit, 10 * limit, 200000]))
        for depth in depths:
            line = ('{"deep": %s1%s, "kind": "deep"}\n' % ("[" * depth, "]" * depth)).encode("ascii")
            counts = dict(end["records"], deep=1)
            data = report.to_bytes([meta]) + line + report.to_bytes(self.records[1:-1] + [dict(end, records=counts)])
            try:
                self.assertEqual(self.hashed(data, "deep-%d.jsonl" % depth)[1], len(self.records) + 1)
                self.assertLess(depth, facts_hash.MAX_DEPTH, "a line nested this deep was hashed")
            except facts_hash.NotFacts:
                self.assertGreaterEqual(depth, facts_hash.MAX_DEPTH, "a line of ordinary depth was refused")
        code, out, err = self.run_script(self.path("too-deep.jsonl", data), self.path("facts.jsonl", self.data))
        self.assertEqual((code, len(out.splitlines()), err.count("could not use")), (2, 1, 1))

    def test_a_path_holding_a_line_end_is_shown_on_one_line(self):
        try:
            odd = self.path("two\nlines.jsonl", self.data)
        except OSError:
            self.skipTest("this system keeps no file with a line end in its name")
        code, out, _ = self.run_script(odd)
        self.assertEqual((code, len(out.splitlines())), (0, 1))
        self.assertIn("two\\nlines.jsonl", out)

    def test_a_path_the_system_does_not_take_is_said_so_and_the_run_goes_on(self):
        code, out, err = self.run_script("a\0b.jsonl", self.path("facts.jsonl", self.data))
        self.assertEqual((code, len(out.splitlines()), err.count("could not use")), (2, 1, 1))

    def test_what_is_no_plain_file_is_refused_without_being_read(self):
        folder = os.path.join(self.tmp.name, "a-folder")
        os.mkdir(folder)
        with self.assertRaises(facts_hash.NotFacts):
            facts_hash.hash_file(folder)
        if hasattr(os, "mkfifo"):
            pipe = os.path.join(self.tmp.name, "a-pipe")
            os.mkfifo(pipe)
            seen = []

            def ask():
                try:
                    facts_hash.hash_file(pipe)
                    seen.append("hashed")
                except facts_hash.NotFacts:
                    seen.append("refused")

            # In a thread of its own, so that a script that waits for a writer FAILS this test and does
            # not hang it: a thread still waiting after the time limit is the failure.
            thread = threading.Thread(target=ask, daemon=True)
            thread.start()
            thread.join(10)
            self.assertEqual(seen, ["refused"], "the script waited on a pipe with no writer")

    def test_the_command_prints_one_line_per_file(self):
        good = self.path("facts.jsonl", self.data)
        code, out, _ = self.run_script(good, good)
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), ["%s  %d lines  %s" % (expected(self.data), len(self.records), good)] * 2)

    def test_the_command_exits_2_for_a_file_it_cannot_use_and_still_does_the_others(self):
        good = self.path("facts.jsonl", self.data)
        bad = self.path("bad.jsonl", report.to_bytes([{"kind": "meta", "reader": "tpwaits 1", "note": MARKER}])
                        + b"not json " + MARKER.encode() + b"\n")
        code, out, err = self.run_script(bad, os.path.join(self.tmp.name, "none.jsonl"), self.tmp.name, good)
        self.assertEqual(code, 2)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertEqual(err.count("could not use"), 3)
        self.assertNotIn(MARKER, out + err)                         # nothing from inside a file, ever

    def test_no_refusal_shows_anything_from_inside_the_file(self):
        # One file per reason the script can give, each holding MARKER where that reason looks. The reason
        # printed must be the fixed words, and MARKER must be nowhere.
        meta, rest, end = self.records[0], self.records[1:], self.records[-1]
        noted = dict(meta, note=MARKER)
        mark = MARKER.encode("ascii")
        cases = (
            ("not written the way the tool writes facts", json.dumps(noted).encode() + b"\n"),
            ("is not JSON", report.to_bytes([noted]) + b"not json " + mark + b"\n"),
            ("is not UTF-8 text", report.to_bytes([noted]) + b"\xff" + mark + b"\n"),
            ("is not a JSON object", report.to_bytes([noted]) + b'["' + mark + b'"]\n'),
            ("does not name its kind", report.to_bytes([noted, {"note": MARKER}] + rest)),
            ("does not name its kind", report.to_bytes([noted, {"kind": MARKER + " x"}] + rest)),
            ("does not end", report.to_bytes([noted]) + b'{"kind": "' + mark + b'"'),
            ("a number longer than any the tool writes",
             report.to_bytes([noted]) + b'{"kind": "handle", "note": "' + mark + b'", "v": ' + b"9" * 40 + b"}\n"),
            ("nested deeper than any line the tool writes",
             report.to_bytes([noted]) + b'{"kind": "deep", "v": ' + b"[" * 40 + b'"' + mark + b'"' + b"]" * 40 + b"}\n"),
            ("the first line is not the meta line", report.to_bytes([dict(noted, kind="handle")] + rest)),
            ("no reader's version text", report.to_bytes([{k: v for k, v in noted.items() if k != "reader"}] + rest)),
            ("no reader's version text", report.to_bytes([dict(noted, reader=MARKER)] + rest)),
            ("no reader's version text", report.to_bytes([dict(noted, reader=[MARKER])] + rest)),
            ("a second meta line", report.to_bytes([noted, dict(noted, reader="tpwaits " + MARKER)] + rest)),
            ("an end line before the last line", report.to_bytes([noted, dict(end, note=MARKER)] + rest)),
            ("does not close with an end line", report.to_bytes([noted, {"kind": "handle", "name": MARKER}] + rest)),
            ("does not close with an end line", report.to_bytes([noted] + rest[:-1] + [dict(end, records=MARKER)])),
        )
        for number, (reason, data) in enumerate(cases):
            code, out, err = self.run_script(self.path("case-%d.jsonl" % number, data))
            self.assertEqual((code, out), (2, ""), reason)
            self.assertIn(reason, err, "case %d" % number)
            self.assertNotIn(MARKER, err, reason)
        kept = facts_hash.LINE_CAP
        self.addCleanup(setattr, facts_hash, "LINE_CAP", kept)
        facts_hash.LINE_CAP = 4096
        code, out, err = self.run_script(self.path("long.jsonl", report.to_bytes([noted, {"kind": "handle", "name": MARKER * 400}] + rest)))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("longer than any line the tool writes", err)
        self.assertNotIn(MARKER, err)

    def test_a_file_too_large_for_the_memory_is_said_so_and_the_run_goes_on(self):
        good = self.path("facts.jsonl", self.data)
        real = facts_hash.hash_file

        def short_of_memory(path):
            if path.endswith("huge.jsonl"):
                raise MemoryError()
            return real(path)

        self.addCleanup(setattr, facts_hash, "hash_file", real)
        facts_hash.hash_file = short_of_memory
        code, out, err = self.run_script(os.path.join(self.tmp.name, "huge.jsonl"), good)
        self.assertEqual((code, len(out.splitlines())), (2, 1))
        self.assertIn("not enough memory to read it", err)

    def test_the_command_with_no_file_says_how_it_is_used(self):
        code, out, err = self.run_script()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("usage", err)

    def test_a_path_the_screen_cannot_show_does_not_stop_the_run(self):
        odd = self.path("f\u20ac.jsonl", self.data)
        out = io.TextIOWrapper(io.BytesIO(), encoding="latin-1", errors="strict")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = facts_hash.main([odd, self.path("facts.jsonl", self.data)])
        out.flush()
        self.assertEqual(code, 0)
        self.assertEqual(out.buffer.getvalue().decode("latin-1").count(expected(self.data)), 2)


class EveryScenario(unittest.TestCase):
    """The script against values it had no part in: the hashes kept for the golden files."""

    def test_every_scenarios_facts_are_accepted_and_hash_to_the_golden_files_hash(self):
        self.assertEqual(set(golden.SCENARIOS), set(GOLDEN_SHA256))
        with tempfile.TemporaryDirectory() as folder:
            for name, scenario in sorted(golden.SCENARIOS.items()):
                made_now = scenario()
                path = os.path.join(folder, name + ".jsonl")
                with open(path, "wb") as stream:
                    stream.write(report.to_bytes(made_now))
                wanted = GOLDEN_SHA256[name]
                if name in CHANGED_BY_A_RULE:
                    # The kept file's hash is of the facts before the rule; today's are that file with the named
                    # changes (tests/test_reader_golden.py, CHANGED_BY_A_RULE).
                    with open(golden.path_of(name), "rb") as stream:
                        wanted = hashlib.sha256(expected_today(name, stream.read())).hexdigest()
                with self.subTest(scenario=name):
                    self.assertEqual(facts_hash.hash_file(path), (wanted, len(made_now)))

    def test_a_golden_file_itself_is_refused_because_it_names_no_reader(self):
        # A golden file is the facts WITHOUT the reader's text. The script hashes facts as a reader wrote
        # them, so it must not take a file that lacks the text for one that has it.
        with self.assertRaises(facts_hash.NotFacts):
            facts_hash.hash_file(golden.path_of("default"))


if __name__ == "__main__":
    unittest.main()
