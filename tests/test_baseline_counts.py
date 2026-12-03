#!/usr/bin/env python3
"""The lab's counts of baseline and comparison files (lab/baseline_counts.py). Run:
python3 -I tests/test_baseline_counts.py

WHAT IS TESTED
    counts         its rows-by-answer and program lines agree with compare's own screen and with a count over
                   the comparison file's lines, for every made-up findings file compare accepts; a baseline
                   file's counts agree with counts made in the test from the findings.
    leave-one-out  the blocks, the self-check line, the closing block, the files it leaves in its folder.
    refusals       each is one line on standard error and exit code 2, never a traceback.
    nothing leaks  made-up findings whose program names, paths and function names are marker words: without
                   --names none of them is printed and no "0x"; with --names only the program names due.
    the program    run as a child process, as the lab runs it (the suite runs on both Pythons).

Everything here is made-up data from tests/baseline_made.py (the golden facts, judged). No capture is read.
"""
import ast
import contextlib
import hashlib
import io
import json
import os
import re
import string
import subprocess
import sys
import tempfile
import shutil
import unittest
from fractions import Fraction
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lab"))

from tpwaits import baseline, note, note_compared, report      # noqa: E402
import baseline_made                                           # noqa: E402  the made-up findings
from baseline_made import FILES, SOURCES, compare, make, out_path, read_lines   # noqa: E402
import baseline_counts as counts_script                        # noqa: E402

SCRIPT = os.path.join(ROOT, "lab", "baseline_counts.py")
SAYS = "Made-up captures for the tests of the lab's counts"
PRINTED = []                    # every output of the script in these tests: the words rule is held over all of it

# Marker words: made-up findings carry them as program names, a folder, a file name and function names.
SEEN_NAME, UNSEEN_NAME = "markerseenqz.exe", "markerunseenqz.exe"
MARK_FOLDER, MARK_FILE = "markerdirqz", "markerfileqz.dll"
MARK_FUNCTIONS = {"FirstFunction": "MarkerFirstQz", "SecondFunction": "MarkerSecondQz"}
MARKERS = (SEEN_NAME, UNSEEN_NAME, MARK_FOLDER, MARK_FILE) + tuple(MARK_FUNCTIONS.values())
MARK_PATH = "\\Windows\\%s\\%s" % (MARK_FOLDER, MARK_FILE)
CASE_NAME = "MarkerCaseQz.EXE"


def rename_functions(lines):
    """An edit of golden facts: every exported function name of MARK_FUNCTIONS gets its marker name."""
    for line in lines:
        if line["kind"] == "export":
            line["exact"] = [MARK_FUNCTIONS.get(name, name) for name in line["exact"]]
            if line["before"]:
                line["before"] = [MARK_FUNCTIONS.get(line["before"][0], line["before"][0])] + line["before"][1:]


MARKED = {
    "marked_seen_named": ("exports_named", baseline_made.both(
        baseline_made.rename_program("service.exe", SEEN_NAME),
        baseline_made.move_file("\\Windows\\System32\\kernel32.dll", MARK_PATH), rename_functions)),
    "marked_seen": ("default", baseline_made.both(
        baseline_made.rename_program("service.exe", SEEN_NAME),
        baseline_made.move_file("\\Windows\\System32\\kernel32.dll", MARK_PATH))),
    "marked_unseen": ("default", baseline_made.rename_program("service.exe", UNSEEN_NAME)),
    # Two names that differ only in the case of A to Z: --names puts them together.
    "case_lower": ("default", baseline_made.rename_program("service.exe", CASE_NAME.lower())),
    "case_upper": ("default", baseline_made.rename_program("service.exe", CASE_NAME)),
    # Captures taken while the machine ran, and taken in a way the facts do not say.
    "taken_running": ("default", baseline_made.edit_meta("capture_taken", "running")),
    "taken_not_known": ("default", baseline_made.edit_meta("capture_taken", None)),
}


def setUpModule():
    baseline_made.start()
    for name, (base, edit) in MARKED.items():
        FILES[name] = baseline_made.write_findings(name, baseline_made.judged(base, edit)[1])


def tearDownModule():
    baseline_made.stop()


def run(*argv):
    """Run the script in-process. Returns (exit code, standard output, standard error)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = counts_script.main([str(one) for one in argv])
    PRINTED.append(out.getvalue() + err.getvalue())
    return code, out.getvalue(), err.getvalue()


def split_line(text, label, indent="  "):
    """(total, {word: n}) of the line "{indent}{label}: {total} | word n, word n, ..." of the script's output."""
    found = [line for line in text.splitlines() if line.startswith(indent + label + ": ")]
    assert len(found) == 1, (label, found)
    total, _, words = found[0][len(indent + label) + 2:].partition(" | ")
    pairs = [part.rsplit(" ", 1) for part in words.split(", ")]
    return int(total), {word: int(number) for word, number in pairs}


def by_answer(records, kind, words):
    """A count over the comparison file's lines of one kind, by answer, 0 included."""
    counted = {word: 0 for word in words}
    for record in records:
        if record["record"] == kind:
            counted[record["answer"]] += 1
    return counted


def regex_of(template):
    """A pattern for one of baseline.py's sentences: each {field} becomes a group of digits. {rows} is a count
    with its noun ("1 row", "5 rows"), so its digits are taken and the noun matched."""
    parts = []
    for text, field, _, _ in string.Formatter().parse(template):
        parts.append(re.escape(text))
        if field == "rows":
            parts.append(r"(?P<rows>\d+) rows?")
        elif field is not None:
            parts.append(r"(?P<%s>\d+)" % field)
    return re.compile("".join(parts))


def screen_number(screen, pattern):
    found = re.search(pattern, screen)
    return int(found.group(1)) if found else None


def sha_file(path):
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


class ScreenAndFile(unittest.TestCase):
    """For every made-up findings file compare accepts: the script's counts are compare's screen counts and a
    count over the comparison file's lines."""

    @classmethod
    def setUpClass(cls):
        cls.base, code, _, err = make(*SOURCES)
        assert code == 0, err
        cls.other_build, code, _, err = make("build10001", "matches_build10001")
        assert code == 0, err

    def assert_agrees(self, name, code, screen, records, path):
        done, out, err = run("counts", path, "--findings", FILES[name])
        self.assertEqual((done, err), (0, ""))
        total, rows = split_line(out, "rows")
        from_file = by_answer(records, "row", baseline.WEAKEST_FIRST)
        self.assertEqual(rows, from_file)
        self.assertEqual(total, sum(from_file.values()))
        if code == 0:
            found = regex_of(baseline.OF_ROWS).search(screen).groupdict()
            self.assertEqual(int(found.pop("rows")), total)
            words = {"place": baseline.SEEN_PLACE, "shape": baseline.SEEN_SHAPE, "program": baseline.PROGRAM_SEEN,
                     "no_program": baseline.PROGRAM_NOT_SEEN, "changed": baseline.NAME_CHANGED,
                     "not_keyed": baseline.NOT_KEYED}
            self.assertEqual({words[field]: int(value) for field, value in found.items()},
                             {word: rows[word] for word in words.values()})
            self.assertEqual(rows[baseline.NOT_COMPARED], 0)
        else:
            found = regex_of(baseline.NONE_COMPARED).search(screen)
            self.assertEqual(int(found.group("rows")), total)
            self.assertEqual(rows[baseline.NOT_COMPARED], total)
        programs_total, programs = split_line(out, "program lines")
        from_file = by_answer(records, "program", baseline.PROGRAM_ANSWERS)
        self.assertEqual(programs, from_file)
        self.assertEqual(programs_total, sum(from_file.values()))
        self.assertEqual(screen_number(screen, r"NOT EXAMINED: the tool did not examine (\d+) program"),
                         programs[baseline.NOT_EXAMINED])
        if code == 0:
            self.assertEqual(screen_number(screen, r"PROGRAM NOT SEEN: (\d+) program"),
                             programs[baseline.PROGRAM_NOT_SEEN])
            no_key = screen_number(screen, r"NO KEY: .*?(\d+) programs? here")
            self.assertEqual(no_key or 0, programs[baseline.NAME_CHANGED] + programs[baseline.NOT_KEYED])
        # Every split is printed in the tool's order, each word once, and the rows and program lines with no key
        # are split by the word that says why, as the comparison file gives it.
        no_key_words = (baseline.NAME_CHANGED,) + baseline.NO_KEY_REASONS
        for label, kind, words in (("rows", "row", baseline.WEAKEST_FIRST),
                                   ("program lines", "program", baseline.PROGRAM_ANSWERS),
                                   ("rows with no key", "row", no_key_words),
                                   ("program lines with no key", "program", no_key_words)):
            total, split = split_line(out, label)
            self.assertEqual(tuple(split), words, label)
            if "no key" in label:
                why = [record["answer"] if record["answer"] == baseline.NAME_CHANGED else record["no_key_reason"]
                       for record in records if record["record"] == kind
                       and record["answer"] in (baseline.NAME_CHANGED, baseline.NOT_KEYED)]
                self.assertEqual(split, {word: why.count(word) for word in words}, label)
                self.assertEqual(total, len(why))
                self.found_no_key[label] = self.found_no_key.get(label, 0) + total
        # The rows with a signal, with the named match and of the read-first list (ranks 1 to 3, never 4), as a
        # count over the comparison file's row lines gives them.
        row_lines = [record for record in records if record["record"] == "row"]
        for label, test in (("rows with a signal", lambda row: row["signals"]),
                            ("rows with the findings' named match", lambda row: row["suspicious"]),
                            ("rows of the read-first list", lambda row: row["rank"] <= 3)):
            chosen = [row for row in row_lines if test(row)]
            self.assertEqual(split_line(out, label), (len(chosen), by_answer(chosen, "row", baseline.WEAKEST_FIRST)),
                             label)
        self.rank_four = getattr(self, "rank_four", 0) + sum(1 for row in row_lines if row["rank"] == 4)
        return rows, programs

    def test_every_findings_file_compare_accepts(self):
        seen_rows, seen_programs, tried = {}, {}, 0
        self.found_no_key = {}
        for name in sorted(FILES):
            code, screen, _, records, path = compare(name, self.base)
            if code not in (0, 3):
                continue                                    # compare refused it: nothing to count
            tried += 1
            with self.subTest(name=name):
                rows, programs = self.assert_agrees(name, code, screen, records, path)
                for word, number in rows.items():
                    seen_rows[word] = seen_rows.get(word, 0) + number
                for word, number in programs.items():
                    seen_programs[word] = seen_programs.get(word, 0) + number
        self.assertGreaterEqual(tried, 30)
        # The made-up files give every answer of a row and of a program line at least once, so each is tried.
        self.assertTrue(all(seen_rows[word] for word in baseline.WEAKEST_FIRST), seen_rows)
        self.assertTrue(all(seen_programs[word] for word in baseline.PROGRAM_ANSWERS), seen_programs)
        self.assertTrue(self.found_no_key["rows with no key"] and self.found_no_key["program lines with no key"])
        self.assertGreater(self.rank_four, 0)           # rows of rank 4 are met, so the read-first line is tried

    def test_with_two_baselines_one_of_another_build(self):
        self.found_no_key = {}
        for name in ("default", "signals_world", "zero_width", "hexname", "ended", "build10001"):
            code, screen, _, records, path = compare(name, self.base, self.other_build)
            with self.subTest(name=name):
                self.assert_agrees(name, code, screen, records, path)
                _, out, _ = run("counts", path, "--findings", FILES[name])
                self.assertIn("  baselines: named 2, used 1, not_compared 1\n", out)

    def test_the_lines_on_signals_named_match_read_first_and_no_key(self):
        code, _, _, records, path = compare("signals_world", self.base)
        _, out, _ = run("counts", path, "--findings", FILES["signals_world"])
        rows = [record for record in records if record["record"] == "row"]
        for label, test in (("rows with a signal", lambda row: row["signals"]),
                            ("rows with the findings' named match", lambda row: row["suspicious"]),
                            ("rows of the read-first list", lambda row: row["rank"] <= 3)):
            chosen = [row for row in rows if test(row)]
            self.assertTrue(chosen, label)
            self.assertEqual(split_line(out, label), (len(chosen), by_answer(chosen, "row", baseline.WEAKEST_FIRST)))
        header = records[0]
        self.assertIn("  windows build: %d\n" % header["build"], out)
        self.assertIn("  sha256: %s\n" % sha_file(path), out)
        shape = [row["shape_reason"] for row in rows if row["answer"] == baseline.SEEN_SHAPE]
        self.assertIn("  rows seen_same_shape by shape_reason: other_place %d, not_compared %d, not_in_files %d, "
                      "no_callback_shown %d\n" % tuple(shape.count(word) for word in (
                          "other_place", "not_compared", "not_in_files", "no_callback_shown")), out)
        code, _, _, records, path = compare("hexname_signals", self.base)
        _, out, _ = run("counts", path, "--findings", FILES["hexname_signals"])
        reasons = [row["no_key_reason"] for row in records if row["record"] == "row"]
        total, split = split_line(out, "rows with no key")
        self.assertEqual(total, len(reasons))
        self.assertEqual(split["address_like_text"], reasons.count("address_like_text"))
        self.assertGreater(total, 0)


class BaselineFile(unittest.TestCase):
    """A baseline file's counts against counts made in the test from the made-up findings."""

    # Sets of sources whose counts tell each line from its neighbours: rows and names held by one source only,
    # by all, and by all but one; program lines counted and not examined in different numbers; every exit code
    # and every capture_taken word.
    SETS = ((("default", "behind", "renamed", "ended", "zero_width"), ("testprog.exe",)),
            (("default", "behind"), ()),
            (("default", "ended_service"), ()),
            (("default", "taken_running", "taken_not_known", "second_program"), ()),
            (("default",), ()))

    def hand_count(self, path, names, leave_out):
        """The lines "counts" is to print for the baseline at path, made of names, worked out here; and the
        numbers that tell its lines apart."""
        found = [baseline.Findings(FILES[name]) for name in names]
        keys, programs = [], []
        rows = left = no_key = signal = matched = counted = not_examined = 0
        for one in found:
            readings = baseline.NameReadings(one)
            mine = set()
            for row in one.rows:
                if row["process"].get("name") in leave_out:
                    left += 1
                    continue
                rows += 1
                signal += bool(row["signals"])
                matched += bool(row["suspicious"])
                key = baseline.key_of(row)
                if key is None:
                    no_key += 1
                else:
                    mine.add(baseline.key_text(key))
            keys.append(mine)
            held_names = set()
            for program in one.programs:
                if program.get("name") in leave_out:
                    continue
                if program["statement"] == "not_analysed":
                    not_examined += 1
                elif readings.fault(program) is None:
                    counted += 1
                    held_names.add(baseline.key_text(baseline.program_key(program.get("name"), program["pid"])))
            programs.append(held_names)

        def holders(sets):
            every = set().union(*sets)
            return [sum(text in one for one in sets) for text in sorted(every)]

        def held(sets):
            numbers = holders(sets)
            return len(numbers), numbers.count(1), numbers.count(len(sets))

        exit_codes = [one.exit_code for one in found]
        taken = [one.header["capture_taken"] for one in found]
        wanted = [
            "file 1 of 1: %s" % report.clean(path, 300),
            "  what the file says it is: baseline file",
            "  sha256: %s" % sha_file(path),
            "  windows build: 10000",
            "  source captures: %d" % len(names),
            "  sources by exit_code: 0 %d, 3 %d" % (exit_codes.count(0), exit_codes.count(3)),
            "  sources by capture_taken: paused %d, running %d, not_known %d" % tuple(
                taken.count(word) for word in ("paused", "running", "not_known")),
            "  row shapes: %d | held by one source only %d, held by all sources %d" % held(keys),
            "  row shapes at the shape level: %d" % len({baseline.key_text(baseline.shape_of(json.loads(text)))
                                                         for text in set().union(*keys)}),
            "  program names: %d | held by one source only %d, held by all sources %d" % held(programs),
            "  rows of the sources: %d | kept %d, left out by name %d" % (rows + left, rows, left),
            "  rows kept: %d | with no key %d, with a signal %d, with the findings' named match %d"
            % (rows, no_key, signal, matched),
            "  program lines of the sources: counted %d, not examined %d" % (counted, not_examined),
            "  names left out by its maker: %d" % len(leave_out),
        ]
        tells = {"left": left, "no_key": no_key, "signal": signal, "not_examined": not_examined,
                 "counted_differs": counted != not_examined, "exit_3": exit_codes.count(3),
                 "keys_all": held(keys)[2], "programs_all": held(programs)[2],
                 "keys_all_but_one": len(names) > 2 and holders(keys).count(len(names) - 1),
                 "programs_all_but_one": len(names) > 2 and holders(programs).count(len(names) - 1)}
        tells.update(("taken_" + word, taken.count(word)) for word in report.CAPTURE_TAKEN)
        return wanted, tells

    def test_against_the_findings(self):
        met = {}
        for names, leave_out in self.SETS:
            with self.subTest(names=names):
                path, code, _, err = make(*names, leave_out=leave_out)
                self.assertEqual(code, 0, err)
                done, out, err = run("counts", path)
                self.assertEqual((done, err), (0, ""))
                wanted, tells = self.hand_count(path, names, leave_out)
                self.assertEqual(out.splitlines(), wanted)
                for word, number in tells.items():
                    met[word] = met.get(word, 0) + bool(number)
        # Every number above is other than 0 in at least one set, so a line that gave 0 there would be caught.
        self.assertEqual([word for word, sets in met.items() if not sets], [])

    def test_a_baseline_and_a_comparison_in_one_run(self):
        path, _, _, _ = make("default", "behind")
        _, _, _, _, compared = compare("signals_world", path)
        code, out, err = run("counts", path, compared, "--findings", FILES["signals_world"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("file 1 of 2: %s\n  what the file says it is: baseline file\n" % report.clean(path, 300), out)
        self.assertIn("file 2 of 2: %s\n  what the file says it is: comparison file\n" % report.clean(compared, 300),
                      out)


class LeaveOneOut(unittest.TestCase):
    # hexname gives rows with no key: the self-check must leave them out of the rows with a key.
    NAMES = ("default", "behind", "signals_world", "exports_named", "hexname")

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)
        cls.work = os.path.join(cls.folder, "work")
        cls.paths = [FILES[name] for name in cls.NAMES]
        cls.code, cls.out, cls.err = run("leave-one-out", "--work", cls.work, "--says", SAYS, *cls.paths)

    def test_it_runs_and_writes_only_into_its_folder(self):
        self.assertEqual((self.code, self.err), (0, ""))
        self.assertEqual(os.listdir(self.folder), ["work"])
        total = len(self.NAMES)
        names = (["all.baseline.jsonl"] + ["all-%d.compared.jsonl" % n for n in range(1, total + 1)]
                 + ["leave-out-%d.%s.jsonl" % (n, kind) for n in range(1, total + 1) for kind in ("baseline",
                                                                                             "compared")])
        self.assertEqual(sorted(os.listdir(self.work)), sorted(names))

    def test_the_files_it_leaves_pass_the_tools_readers(self):
        for name in sorted(os.listdir(self.work)):
            path = os.path.join(self.work, name)
            if name.endswith(".baseline.jsonl"):
                code, screen, _ = baseline_made.run("check", path)
                self.assertEqual(code, 0, name)
                self.assertIn("SHA-256 %s." % sha_file(path), screen)
                self.assertIn("%s, sha256 %s" % (name, sha_file(path)), self.out)
            else:
                position = int(re.search(r"(\d+)", name).group(1))
                findings = FILES[self.NAMES[position - 1]]
                with open(findings, "rb") as stream:
                    data = stream.read()
                with open(path, "rb") as stream:
                    note_compared.read_comparison(stream.read(), note.read_findings(data), data)

    def test_the_baselines_are_those_make_writes(self):
        """The same findings, through "tpwaits baseline make" with the same words, give the same bytes."""
        for number in range(1, len(self.NAMES) + 1):
            others = [name for index, name in enumerate(self.NAMES) if index != number - 1]
            path, code, _, _ = make(*others, says=SAYS)
            self.assertEqual(code, 0)
            made = os.path.join(self.work, "leave-out-%d.baseline.jsonl" % number)
            self.assertEqual(sha_file(path), sha_file(made))
        path, _, _, _ = make(*self.NAMES, says=SAYS)
        self.assertEqual(sha_file(path), sha_file(os.path.join(self.work, "all.baseline.jsonl")))

    def test_each_block_is_the_counts_of_its_comparison_file(self):
        total = len(self.NAMES)
        self.assertTrue(self.out.startswith("leave-one-out: %d findings files of Windows build 10000; the files "
                                            "below were written to %s\n" % (total, report.clean(self.work, 300))))
        for number, path in enumerate(self.paths, 1):
            compared = os.path.join(self.work, "leave-out-%d.compared.jsonl" % number)
            _, alone, _ = run("counts", compared, "--findings", path)
            block = alone.splitlines()[1:]              # without its "file 1 of 1" heading
            base = "leave-out-%d.baseline.jsonl" % number
            heading = ["leave-out %d of %d: %s" % (number, total, report.clean(path, 300)),
                       "  baseline of the other %d captures: %s, sha256 %s"
                       % (total - 1, base, sha_file(os.path.join(self.work, base))),
                       "  comparison file: leave-out-%d.compared.jsonl" % number]
            self.assertIn("\n".join(heading + block) + "\n", self.out)

    def test_the_self_check_says_0_for_every_file(self):
        lines = self.out.splitlines()
        start = lines.index("self-check: each file held against the baseline of all %d captures" % len(self.NAMES))
        checks = [line for line in lines[start:] if line.startswith("    rows with a key: ")]
        self.assertEqual(len(checks), len(self.NAMES))
        weaker_somewhere = no_key_somewhere = 0
        for number, line in enumerate(checks, 1):
            records = read_lines(os.path.join(self.work, "all-%d.compared.jsonl" % number))
            rows = [row for row in records if row["record"] == "row"]
            no_key_somewhere += sum(1 for row in rows if row["answer"] in counts_script.NO_KEY_ANSWERS)
            keyed = [row for row in rows if row["answer"] in counts_script.KEYED_ANSWERS]
            weaker = [row for row in keyed if row["answer"] != baseline.SEEN_PLACE]
            in_files = sum(1 for row in weaker if row["shape_reason"] == "not_in_files")
            offsets = sum(1 for row in weaker if row["shape_reason"] == "not_compared"
                          and row["offsets"] == "not_compared")
            no_callback = sum(1 for row in weaker if row["shape_reason"] == "no_callback_shown")
            self.assertEqual(line, "    rows with a key: %d | weaker than seen_same_place %d: seen_same_shape with "
                                   "shape_reason not_in_files %d, seen_same_shape with shape_reason not_compared "
                                   "where offsets were not compared %d, seen_same_shape with shape_reason "
                                   "no_callback_shown %d, any other answer 0"
                             % (len(keyed), len(weaker), in_files, offsets, no_callback))
            self.assertEqual(len(weaker), in_files + offsets + no_callback)
            weaker_somewhere += len(weaker)
            self.assertIn("    comparison file: all-%d.compared.jsonl, sha256 %s"
                          % (number, sha_file(os.path.join(self.work, "all-%d.compared.jsonl" % number))), self.out)
        self.assertGreater(weaker_somewhere, 0)         # the split is tried, not only the 0
        self.assertGreater(no_key_somewhere, 0)         # rows with no key are met, and are not counted as keyed

    def test_the_closing_block(self):
        """Worked out here from the comparison files: per answer, the shares sorted, the lower middle."""
        shares = {answer: [] for answer in counts_script.KEYED_ANSWERS}
        none_keyed = 0
        for number in range(1, len(self.NAMES) + 1):
            rows = [row for row in read_lines(os.path.join(self.work, "leave-out-%d.compared.jsonl" % number))
                    if row["record"] == "row" and row["answer"] in counts_script.KEYED_ANSWERS]
            if not rows:
                none_keyed += 1                         # hexname: no row with a key, so no share
                continue
            for answer in shares:
                count = sum(1 for row in rows if row["answer"] == answer)
                shares[answer].append((count / len(rows), number, count, len(rows)))
        lines = self.out.splitlines()
        start = lines.index("closing: over the %d leave-one-out comparisons, the share of the rows with a key "
                            "that got each answer" % len(self.NAMES))
        self.assertEqual(none_keyed, 1)
        self.assertEqual(lines[start + 1], "  comparisons with no row with a key, left out of the shares: 1")
        for offset, answer in enumerate(counts_script.KEYED_ANSWERS, 2):
            ranked = sorted(shares[answer])
            words = ["%s %d of %d (%d%%)" % (word, one[2], one[3], int(one[0] * 100 + 0.5))
                     for word, one in (("smallest", ranked[0]), ("middle", ranked[(len(ranked) - 1) // 2]),
                                                     ("largest", ranked[-1]))]
            self.assertEqual(lines[start + offset], "  %s: %s" % (answer, ", ".join(words)))
        self.assertEqual(len(lines), start + 2 + len(counts_script.KEYED_ANSWERS))

    def test_the_closing_block_on_counts_worked_out_by_hand(self):
        def comparison(**answers):
            rows, number = {}, 0
            for answer, count in answers.items():
                for _ in range(count):
                    number += 1
                    rows[str(number)] = {"answer": answer}
            return note_compared.Comparison({}, rows, [], None)

        three = [comparison(seen_same_place=1, seen_same_shape=3), comparison(seen_same_place=3, program_seen=1),
                 comparison(seen_same_place=2), comparison(not_keyed=5)]
        lines = counts_script.closing_lines(three)
        self.assertEqual(lines[1], "  comparisons with no row with a key, left out of the shares: 1")
        self.assertEqual(lines[5], "  seen_same_place: smallest 1 of 4 (25%), middle 3 of 4 (75%), largest 2 of 2 "
                                   "(100%)")
        self.assertEqual(lines[4], "  seen_same_shape: smallest 0 of 4 (0%), middle 0 of 2 (0%), largest 3 of 4 "
                                   "(75%)")
        # Four comparisons: the lower of the two middle ones. 1 of 8 is 12.5%: rounded half up, 13.
        four = [comparison(seen_same_place=1, program_not_seen=7), comparison(seen_same_place=1, program_seen=2),
                comparison(seen_same_place=2, program_seen=1), comparison(seen_same_place=1)]
        self.assertEqual(counts_script.closing_lines(four)[5],
                         "  seen_same_place: smallest 1 of 8 (13%), middle 1 of 3 (33%), largest 1 of 1 (100%)")
        one = counts_script.closing_lines([comparison(not_keyed=1)])
        self.assertEqual(one[2:], [])
        self.assertEqual(one[0], "closing: over the 1 leave-one-out comparison, the share of the rows with a key "
                                 "that got each answer")


class EveryKindOfPlace(unittest.TestCase):
    """2026-12-02 (orders a47 and a48): almost half of the rows of quiet lab boots show no callback at all, and
    the two lines below counted them as rows whose functions do not all lie in a file. Here findings hold a row
    of every place a key can hold (tests/baseline_made.py, places_of_every_kind): no callback, private memory,
    mapped memory with no file name, a region not listed, and files; "timer_queue" and "behind" add a row with
    no callback and one with a function behind the helper in private memory. Both lines count the four reasons
    apart, and the self-check's last count is still 0."""

    NAMES = ("every_place", "timer_queue", "behind")

    @classmethod
    def setUpClass(cls):
        FILES["every_place"] = baseline_made.write_findings_edited("signals_world",
                                                                   baseline_made.places_of_every_kind)
        cls.folder = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)
        cls.work = os.path.join(cls.folder, "work")
        cls.code, cls.out, cls.err = run("leave-one-out", "--work", cls.work, "--says", SAYS,
                                         *[FILES[name] for name in cls.NAMES])

    @classmethod
    def tearDownClass(cls):
        del FILES["every_place"]

    def test_the_shape_reason_line_counts_the_four_reasons_apart(self):
        base, code, _, err = make("every_place", says=SAYS)
        self.assertEqual(code, 0, err)
        _, _, _, records, path = compare("every_place", base)
        _, out, _ = run("counts", path, "--findings", FILES["every_place"])
        shape = [row["shape_reason"] for row in records if row["record"] == "row"
                 and row["answer"] == baseline.SEEN_SHAPE]
        self.assertEqual((shape.count("not_in_files"), shape.count("no_callback_shown")), (3, 1))
        self.assertIn("  rows seen_same_shape by shape_reason: other_place 0, not_compared 0, not_in_files 3, "
                      "no_callback_shown 1\n", out)

    def test_the_self_check_names_rows_with_no_callback_apart_and_its_last_count_is_0(self):
        self.assertEqual((self.code, self.err), (0, ""))
        lines = self.out.splitlines()
        start = lines.index("self-check: each file held against the baseline of all %d captures" % len(self.NAMES))
        checks = [line for line in lines[start:] if line.startswith("    rows with a key: ")]
        self.assertEqual(len(checks), len(self.NAMES))
        pattern = re.compile(r"    rows with a key: (\d+) \| weaker than seen_same_place (\d+): seen_same_shape with "
                             r"shape_reason not_in_files (\d+), seen_same_shape with shape_reason not_compared where "
                             r"offsets were not compared (\d+), seen_same_shape with shape_reason no_callback_shown "
                             r"(\d+), any other answer (\d+)")
        found = [tuple(int(one) for one in pattern.fullmatch(line).groups()) for line in checks]
        # every_place: 3 rows with a function in no file, 1 with no callback; timer_queue: 1 with no callback;
        # behind: 1 with a function behind the helper in private memory.
        self.assertEqual([(a, b, c, d) for _, _, a, b, c, d in found], [(3, 0, 1, 0), (0, 0, 1, 0), (1, 0, 0, 0)])
        for _, weaker, a, b, c, other in found:
            self.assertEqual(weaker, a + b + c + other)


class MoreSuspiciousRowsThanAListMayName(unittest.TestCase):
    """2026-12-02. Findings with more suspicious rows than an AI's list may name (note.MAX_ROWS) are counted like
    any other findings: the 50-row limit belongs to the list of "tpwaits note", not to a count. Before the mend
    the script refused them with the note's words."""

    @classmethod
    def setUpClass(cls):
        baseline_made.write_many_suspicious()
        cls.names = sorted(baseline_made.MANY_SUSPICIOUS)

    def test_counts_of_the_baseline_and_of_the_comparison(self):
        for name in self.names:
            with self.subTest(name=name):
                path, code, _, err = make(name)
                self.assertEqual(code, 0, err)
                done, out, err = run("counts", path)
                self.assertEqual((done, err), (0, ""))
                self.assertIn("  what the file says it is: baseline file\n", out)
                _, _, _, records, compared = compare(name, path)
                self.assertIsNotNone(records)
                done, out, err = run("counts", compared, "--findings", FILES[name])
                self.assertEqual((done, err), (0, ""))
                total, rows = split_line(out, "rows")
                self.assertEqual(rows, by_answer(records, "row", baseline.WEAKEST_FIRST))
                marked, _ = split_line(out, "rows with the findings' named match")
                self.assertEqual(marked, baseline_made.MANY_SUSPICIOUS[name][2])

    def test_leave_one_out_over_files_that_hold_such_rows(self):
        work = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "work")
        paths = [FILES[name] for name in self.names] + [FILES["default"]]
        code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("leave-one-out: 3 findings files of Windows build 10000; "))


class Refusals(unittest.TestCase):
    def assertRefused(self, done, words):
        code, out, err = done
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith("refused: "), err)
        self.assertIn(words, err)
        self.assertNotIn("Traceback", err)

    def fresh(self):
        return os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "work")

    def test_one_findings_file_only(self):
        work = self.fresh()
        self.assertRefused(run("leave-one-out", "--work", work, "--says", SAYS, FILES["default"]),
                           "at least two findings files")
        self.assertFalse(os.path.exists(work))

    def test_files_of_two_builds(self):
        work = self.fresh()
        self.assertRefused(run("leave-one-out", "--work", work, "--says", SAYS, FILES["default"],
                               FILES["build10001"]), "more than one Windows build (10000, 10001)")
        self.assertFalse(os.path.exists(work))          # the folder it made, still empty, is not left
        os.mkdir(work)
        self.assertRefused(run("leave-one-out", "--work", work, "--says", SAYS, FILES["default"],
                               FILES["build10001"]), "more than one Windows build")
        self.assertEqual(os.listdir(work), [])          # a folder it did not make stays

    def test_a_damaged_findings_file_and_words_the_tool_refuses(self):
        damaged = out_path("findings.jsonl")
        with open(FILES["default"], "rb") as stream, open(damaged, "wb") as copy:
            copy.write(stream.read() + b"not json\n")
        self.assertRefused(run("leave-one-out", "--work", self.fresh(), "--says", SAYS, FILES["behind"], damaged),
                           report.clean(damaged, 300)[-40:])
        self.assertRefused(run("leave-one-out", "--work", self.fresh(), "--says", "two  spaces", FILES["behind"],
                               FILES["default"]), "--says must be")

    def test_a_folder_that_holds_a_file(self):
        work = self.fresh()
        os.mkdir(work)
        with open(os.path.join(work, "kept.txt"), "w") as stream:
            stream.write("x")
        self.assertRefused(run("leave-one-out", "--work", work, "--says", SAYS, FILES["default"], FILES["behind"]),
                           "is not empty")
        self.assertEqual(os.listdir(work), ["kept.txt"])
        self.assertRefused(run("leave-one-out", "--work", os.path.join(work, "kept.txt"), "--says", SAYS,
                               FILES["default"], FILES["behind"]), "is not a folder")

    def test_a_damaged_comparison_file(self):
        base, _, _, _ = make("default", "behind")
        _, _, _, records, path = compare("signals_world", base)
        records[1]["rank"] = 6 if records[1]["rank"] != 6 else 5    # a rank changed, the end line kept
        damaged = out_path("damaged.jsonl")
        with open(damaged, "wb") as stream:
            stream.write(baseline.to_bytes(records))
        self.assertRefused(run("counts", damaged, "--findings", FILES["signals_world"]), "the comparison file")
        resealed = out_path("resealed.jsonl")
        with open(resealed, "wb") as stream:
            stream.write(baseline.to_bytes(baseline.with_end(records[:-1])))
        self.assertRefused(run("counts", resealed, "--findings", FILES["signals_world"]), "the comparison file")
        self.assertRefused(run("counts", path), "was not given with --findings")
        self.assertRefused(run("counts", path, "--findings", FILES["default"]), "was not given with --findings")

    def test_a_damaged_baseline_file(self):
        base, _, _, _ = make("default", "behind")
        records = read_lines(base)
        records[1]["rows"] += 1
        self.assertRefused(run("counts", baseline_made.write_records(records, end="original")), "not whole")

    def test_a_file_that_is_neither_kind(self):
        for data in (b"", b"\n", b"not json\n", b"\xff\xfe\n", b'{"record": "header"}\n', b"[1]\n",
                     b'"compared"\n'):
            path = out_path("odd.jsonl")
            with open(path, "wb") as stream:
                stream.write(data)
            with self.subTest(data=data):
                self.assertRefused(run("counts", path), "neither a baseline file nor a comparison file")
        self.assertRefused(run("counts", FILES["default"]), "neither a baseline file nor a comparison file")

    def test_files_that_say_what_they_are_but_hold_nothing_else(self):
        for data, words in ((b'{"record": "compared"}\n', "was not given with --findings"),
                            (b'{"record": "baseline"}\n', "not whole"),
                            (b'{"record": "baseline", "format": 1}', "not whole")):
            path = out_path("odd.jsonl")
            with open(path, "wb") as stream:
                stream.write(data)
            with self.subTest(data=data):
                self.assertRefused(run("counts", path), words)

    def test_a_work_folder_that_is_a_link(self):
        target = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)
        work = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "link")
        os.symlink(target, work)
        self.assertRefused(run("leave-one-out", "--work", work, "--says", SAYS, FILES["default"], FILES["behind"]),
                           "is not a folder")
        self.assertEqual(os.listdir(target), [])

    def test_an_error_the_script_does_not_foresee(self):
        with mock.patch.object(counts_script, "counts_mode", side_effect=KeyError("row")):
            self.assertRefused(run("counts", FILES["default"]),
                               "the script stopped on an error it does not foresee (KeyError)")

    def test_the_refusal_line_goes_through_report_clean(self):
        """argparse puts the operator's argument into its message as it was given."""
        code, out, err = run("counts", FILES["default"], "--bad\x1b[31m\u202e\nsecond")
        self.assertRefused((code, out, err), "unrecognized arguments")
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\u202e", err)

    def test_a_file_that_cannot_be_read_and_wrong_arguments(self):
        self.assertRefused(run("counts", os.path.join(baseline_made.SCRATCH.name, "absent.jsonl")),
                           "could not be read")
        self.assertRefused(run("counts"), "required")
        self.assertRefused(run("leave-one-out", FILES["default"], FILES["behind"]), "required")
        self.assertRefused(run(), "required")
        self.assertRefused(run("counts", FILES["default"], "--findings", out_path("none.jsonl")), "could not be read")


class FileChanged(unittest.TestCase):
    """A findings file that changes while leave-one-out runs: refused, naming the file, never counted."""

    def copies(self):
        folder = tempfile.mkdtemp(dir=baseline_made.SCRATCH.name)
        paths = []
        for number, name in enumerate(("default", "behind", "signals_world"), 1):
            path = os.path.join(folder, "copy-%d.jsonl" % number)
            shutil.copyfile(FILES[name], path)
            paths.append(path)
        return paths, os.path.join(folder, "work")

    def changed_after(self, function, calls, victim):
        """Run leave-one-out with the tool's function wrapped so that, after its first `calls` calls, the file at
        victim holds other findings (those of exports_named, of the same build)."""
        original, done = getattr(baseline, function), []

        def wrapped(*args, **kwargs):
            result = original(*args, **kwargs)
            done.append(1)
            if len(done) == calls:
                shutil.copyfile(FILES["exports_named"], victim)
            return result
        return mock.patch.object(baseline, function, wrapped)

    def check(self, function, calls, which):
        paths, work = self.copies()
        with self.changed_after(function, calls, paths[which]):
            code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, out), (2, ""), err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn("refused: %s: " % report.clean(paths[which], 300), err)
        self.assertIn("changed while the run went on", err)

    def test_changed_after_the_baseline_of_all(self):
        for which in (0, 1, 2):
            with self.subTest(which=which):
                self.check("make", 1, which)

    def test_changed_after_a_comparison(self):
        for which in (0, 1, 2):
            with self.subTest(which=which):
                self.check("compare", 1, which)

    def test_changed_and_changed_back(self):
        """The first file changes after its own comparison and is back before the self-check: only the
        baseline of the next leave-out was made from other bytes, and the run is refused there."""
        paths, work = self.copies()
        original, kept, done = baseline.compare, paths[0] + ".kept", []
        shutil.copyfile(paths[0], kept)

        def wrapped(*args, **kwargs):
            result = original(*args, **kwargs)
            done.append(1)
            if len(done) == 1:
                shutil.copyfile(FILES["exports_named"], paths[0])
            elif len(done) == 2:
                shutil.copyfile(kept, paths[0])
            return result
        with mock.patch.object(baseline, "compare", wrapped):
            code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, out), (2, ""), err)
        self.assertIn("refused: %s: changed while the run went on" % report.clean(paths[0], 300), err)

    def test_damaged_while_the_run_went_on(self):
        """compare refuses a findings file damaged after the baseline of all: the line names the file."""
        paths, work = self.copies()
        original = baseline.make

        def wrapped(*args, **kwargs):
            result = original(*args, **kwargs)
            with open(paths[0], "ab") as stream:
                stream.write(b"not json\n")
            return result
        with mock.patch.object(baseline, "make", wrapped):
            code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, out), (2, ""), err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith("refused: %s: " % report.clean(paths[0], 300)), err)

    def test_changed_before_the_baseline_of_all(self):
        """Between the script's own read and the tool's make: the baseline of all is checked too."""
        paths, work = self.copies()
        original = counts_script.FindingsFile.__init__

        def read_then_change(one, path):
            original(one, path)
            if path == paths[-1]:
                shutil.copyfile(FILES["exports_named"], paths[1])
        with mock.patch.object(counts_script.FindingsFile, "__init__", read_then_change):
            code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, out), (2, ""), err)
        self.assertIn("refused: %s: " % report.clean(paths[1], 300), err)
        self.assertIn("changed while the run went on", err)


class OperatorNames(unittest.TestCase):
    """File names the operator gives go through report.clean: no control or format character reaches the screen."""

    def test_a_file_name_with_control_characters(self):
        folder = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "odd\x1b[2J\u202e\x07")
        os.mkdir(folder)
        paths = []
        for name in ("default", "behind"):
            paths.append(os.path.join(folder, name + "\x1b]0;title\x07.jsonl"))
            shutil.copyfile(FILES[name], paths[-1])
        work = os.path.join(folder, "work\x1b[1m")
        code, out, err = run("leave-one-out", "--work", work, "--says", SAYS, *paths)
        self.assertEqual((code, err), (0, ""))
        compared = os.path.join(work, "leave-out-1.compared.jsonl")
        code, alone, err = run("counts", compared, "--findings", paths[0])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("default]0;title.jsonl", out)
        self.assertIn("odd[2J/work[1m/leave-out-1.compared.jsonl", alone)
        for text in (out, alone):
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\x07", text)
            self.assertNotIn("\u202e", text)


class NothingLeaks(unittest.TestCase):
    """Marker words stand as program names, a folder, a file name and function names in the findings."""

    MARKED = ("marked_seen_named", "marked_seen", "marked_unseen")

    @classmethod
    def setUpClass(cls):
        cls.paths = [FILES[name] for name in cls.MARKED]
        data = b""
        for path in cls.paths:
            with open(path, "rb") as stream:
                data += stream.read()
        for marker in MARKERS:                          # the findings do hold every marker word
            assert marker.encode() in data, marker
        cls.runs = {}
        for flag in ((), ("--names",)):
            work = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "work")
            cls.runs[flag] = (work, run("leave-one-out", "--work", work, "--says", SAYS, *(cls.paths + list(flag))))

    def without_names_given(self, text, work):
        """The output with the file names the test gave taken out: they are the operator's, not the capture's."""
        for path in sorted(self.paths + [work], key=len, reverse=True):
            text = text.replace(report.clean(path, 300), "")
        return text

    def test_without_names_no_marker_and_no_address(self):
        work, (code, out, err) = self.runs[()]
        self.assertEqual((code, err), (0, ""))
        with open(os.path.join(work, "all.baseline.jsonl"), "rb") as stream:
            held = stream.read().decode()
        self.assertTrue(all(marker.lower() in held.lower() for marker in MARKERS))   # in reach of the script
        text = self.without_names_given(out, work)
        for marker in MARKERS:
            self.assertNotIn(marker.lower(), text.lower())
        self.assertNotIn("0x", text)
        self.assertNotIn("program_not_seen names", text)
        # The only runs of hex digits are SHA-256 values of files.
        for found in note.ADDRESS.finditer(text):
            self.assertEqual(len(found.group(0)), 64, found.group(0))
        compared = os.path.join(work, "leave-out-3.compared.jsonl")
        _, alone, _ = run("counts", compared, os.path.join(work, "all.baseline.jsonl"), "--findings", self.paths[2])
        alone = self.without_names_given(alone.replace(compared, "").replace(os.path.join(work, "all.baseline.jsonl"),
                                                                             ""), work)
        for marker in MARKERS:
            self.assertNotIn(marker.lower(), alone.lower())
        self.assertNotIn("0x", alone)

    def test_with_names_only_the_names_due(self):
        work, (code, out, err) = self.runs[("--names",)]
        self.assertEqual((code, err), (0, ""))
        text = self.without_names_given(out, work)
        tail = text.split("program_not_seen names (lab machines only), over the 3 captures compared in this run:\n")
        self.assertEqual(len(tail), 2, text)
        self.assertEqual(tail[1], '  in 1 of 3 captures: "%s"\n' % UNSEEN_NAME)
        for marker in MARKERS:
            if marker != UNSEEN_NAME:
                self.assertNotIn(marker.lower(), text.lower())
        self.assertEqual(text.lower().count(UNSEEN_NAME), 1)
        self.assertNotIn("0x", text)

    def test_counts_with_names(self):
        work, _ = self.runs[()]
        compared = [os.path.join(work, "leave-out-%d.compared.jsonl" % n) for n in (1, 2, 3)]
        code, out, _ = run("counts", *(compared + ["--names"] + [part for path in self.paths
                                                                 for part in ("--findings", path)]))
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("program_not_seen names (lab machines only), over the 3 captures compared in "
                                     'this run:\n  in 1 of 3 captures: "%s"\n' % UNSEEN_NAME), out)
        code, out, _ = run("counts", os.path.join(work, "all.baseline.jsonl"), "--names")
        self.assertTrue(out.endswith("over the 0 captures compared in this run:\n  none\n"), out)

    def test_a_capture_counts_once_however_many_of_its_comparisons_are_given(self):
        """The same comparison file twice, and a capture's leave-one-out and self-check comparisons: one capture
        each, not one per comparison file."""
        work, _ = self.runs[()]
        compared = os.path.join(work, "leave-out-3.compared.jsonl")
        _, out, _ = run("counts", compared, compared, "--names", "--findings", self.paths[2])
        self.assertTrue(out.endswith("over the 1 capture compared in this run:\n"
                                     '  in 1 of 1 captures: "%s"\n' % UNSEEN_NAME), out)
        every = sorted(os.path.join(work, name) for name in os.listdir(work) if name.endswith(".compared.jsonl"))
        self.assertEqual(len(every), 6)
        _, out, _ = run("counts", *(every + ["--names"] + [part for path in self.paths
                                                             for part in ("--findings", path)]))
        self.assertTrue(out.endswith("over the 3 captures compared in this run:\n"
                                     '  in 1 of 3 captures: "%s"\n' % UNSEEN_NAME), out)

    def test_names_that_differ_only_in_case_are_one_name(self):
        base, _, _, _ = make("default", "behind")
        names = ("case_lower", "case_upper")
        argv = ["counts"] + [compare(name, base)[4] for name in names] + ["--names"]
        for name in names:
            argv += ["--findings", FILES[name]]
        code, out, err = run(*argv)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.endswith("over the 2 captures compared in this run:\n"
                                     '  in 2 of 2 captures: "%s"\n' % CASE_NAME.lower()), out)

    def test_a_name_goes_through_report_clean_and_cannot_pass_for_a_count(self):
        """A name the tool keys is already clean; this holds the block to it for any name it is handed."""
        lines = counts_script.names_lines({"a": {"evil\x1b[31m\u202ename\": in 9 of 9 captures"}})
        self.assertEqual(lines[1], "  in 1 of 1 captures: \"evil[31mname': in 9 of 9 captures\"")


class AsAProgram(unittest.TestCase):
    """The script as the lab runs it: a child process, python3 -I, from the repository root."""

    def child(self, *argv):
        return subprocess.run([sys.executable, "-I", "-B", SCRIPT] + list(argv), cwd=ROOT, capture_output=True,
                              text=True)

    def test_counts_and_leave_one_out(self):
        base, _, _, _ = make("default", "behind")
        _, _, _, _, compared = compare("signals_world", base)
        argv = ["counts", base, compared, "--findings", FILES["signals_world"]]
        done = self.child(*argv)
        PRINTED.append(done.stdout + done.stderr)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertEqual(done.stdout, run(*argv)[1])
        work = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "work")
        done = self.child("leave-one-out", "--work", work, "--says", SAYS, FILES["default"], FILES["behind"],
                          FILES["timer_queue"])
        PRINTED.append(done.stdout + done.stderr)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("leave-out 3 of 3: ", done.stdout)
        self.assertIn("any other answer 0\n", done.stdout)

    def test_a_refusal_is_one_line_and_exit_2(self):
        work = os.path.join(tempfile.mkdtemp(dir=baseline_made.SCRATCH.name), "w")
        for argv in (["counts", FILES["default"]],
                     ["leave-one-out", "--work", work, "--says", SAYS, FILES["default"]], ["nothing"], []):
            done = self.child(*argv)
            PRINTED.append(done.stdout + done.stderr)
            with self.subTest(argv=argv):
                self.assertEqual((done.returncode, done.stdout), (2, ""))
                self.assertEqual(len(done.stderr.splitlines()), 1, done.stderr)
                self.assertTrue(done.stderr.startswith("refused: "), done.stderr)
        self.assertFalse(os.path.exists(work))


class ZWordsRule(unittest.TestCase):
    """Runs last (unittest sorts classes by name): every output of the tests above, and every string literal of
    the script, keep the words rule. "suspicious" is only ever the findings' own field name."""

    def test_everything_printed(self):
        self.assertGreater(len(PRINTED), 20)
        for text in PRINTED:
            found = note.VERDICT_PATTERN.search(baseline_made.without_paths(text))
            self.assertIsNone(found, "%r in %r" % (found and found.group(0), text[:400]))

    def test_a_path_is_not_read_as_words_and_a_word_beside_it_still_is(self):
        # A temporary folder's random name once held "ok" between two digits, and the test above failed by
        # chance. Paths under the scratch folder are taken out first; nothing else is.
        scratch = baseline_made.SCRATCH.name
        path = os.path.join(scratch, "tmpmj2ok42n", "odd.jsonl")
        self.assertIsNotNone(note.VERDICT_PATTERN.search("refused: %s: the file was cut" % path))
        for given in (path, os.path.join(os.path.realpath(scratch), "tmp2ok4"), "[76 more]...mj2ok42n/odd.jsonl"):
            line = "refused: %s: the file was cut" % given
            self.assertNotIn("2ok4", baseline_made.without_paths(line), given)
        self.assertEqual(baseline_made.without_paths("refused: %s: the file was cut" % path),
                         "refused: <path>: the file was cut")
        beside = baseline_made.without_paths("Baseline A: %s, ok as it is" % path)
        self.assertEqual(note.VERDICT_PATTERN.search(beside).group(0), "ok")

    def test_every_string_literal(self):
        with open(SCRIPT, encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docstrings.add(id(first.value))
        literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                    and isinstance(node.value, str) and id(node) not in docstrings]
        self.assertGreater(len(literals), 50)
        for text in literals:
            if text == "suspicious":
                continue
            self.assertIsNone(note.VERDICT_PATTERN.search(text), text)

    def test_it_says_never_to_use_names_on_a_real_machine(self):
        self.assertIn("NEVER USE --names ON A CAPTURE OF A REAL MACHINE", counts_script.__doc__)


if __name__ == "__main__":
    unittest.main()
