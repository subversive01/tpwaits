#!/usr/bin/env python3
"""The lab's check of version 0.8.0 against kit v11, on the made-up capture of tests/test_matches.py.
Run: python3 -I tests/test_suspicious_check.py

"What kit v11 gave" is made from what the tool gives now by taking the match out again: the list on each row,
the end of its sentence, and the first line's two new parts. The end of a marked row's sentence is cut here at
the place the fixed words begin: no name in this made-up capture looks like them, so that place is plain.
"""
import contextlib
import copy
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT
import test_matches as made                                 # noqa: E402  its made-up capture, with one suspicious row

sys.path.insert(0, os.path.join(ROOT, "lab"))
import suspicious_check as check                            # noqa: E402

from tpwaits import __version__, collect, matches, report, signals   # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402
from tpwaits.source import ONE_HANDLE_WALK, OWN_HANDLE_SOURCE   # noqa: E402


def as_kit_v11(findings):
    old = []
    for record in copy.deepcopy(findings):
        if record["record"] == "header":
            del record["suspicious"], record["read_first_order"]
            record.update(schema=5, tool="tpwaits 0.7.0")
        elif record["record"] == "finding":
            if record.pop("suspicious"):
                record["sentence"] = record["sentence"][:record["sentence"].index(check.FIXED_START)]
        old.append(record)
    return old


def marked(records):
    """The first row with a non-empty suspicious list."""
    return next(r for r in records if r["record"] == "finding" and r.get("suspicious"))


def same_row(records, row):
    """The row of `records` with the same id as `row`."""
    return next(r for r in records if r["record"] == "finding" and r["id"] == row["id"])


def write(folder, name, records):
    """Write records as a findings file; return its path."""
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
    return path


def as_bytes(records):
    """Records as the bytes of a findings file."""
    return "".join(json.dumps(r, sort_keys=True) + "\n" for r in records).encode("utf-8")


def write_bytes(folder, name, data):
    """Write the bytes of a file; return its path."""
    path = os.path.join(folder, name)
    with open(path, "wb") as stream:
        stream.write(data)
    return path


class Check(unittest.TestCase):
    def setUp(self):
        self.new = copy.deepcopy(made.FINDINGS)
        self.old = as_kit_v11(self.new)
        # This class exercises both historical first-line forms explicitly. The current standalone fixture
        # already carries handle_walk, so start each side without it and add it only in with_walk().
        self.new[0].pop(check.HANDLE_WALK_KEY, None)
        self.old[0].pop(check.HANDLE_WALK_KEY, None)

    def run_main(self, *argv):
        """(exit code, what was printed, what was said on the error output) of the command."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = check.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    # ---- a file that is not a findings file the tool wrote is refused in one fixed line -----------------------

    def refused(self, data, reason, as_old=False):
        """Run the command with `data` as the new (or the old) findings; it must refuse in one line."""
        with tempfile.TemporaryDirectory() as folder:
            bad = write_bytes(folder, "bad.jsonl", data)
            good = write(folder, "good.jsonl", self.new)             # the new findings, when `data` is the old
            argv = ["--old-findings", bad, "--new-findings", good] if as_old else ["--new-findings", bad]
            code, out, err = self.run_main(*argv)
        self.assertEqual((code, out), (2, ""), reason)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn("could not read", err)
        self.assertIn(reason, err)
        self.assertNotIn("Traceback", err)
        return err

    def test_a_file_that_is_not_utf8_is_refused_without_showing_a_byte_of_it(self):
        for as_old in (False, True):
            err = self.refused(as_bytes(self.old if as_old else self.new) + b'{"x": "\xff"}\n', "is not UTF-8 text", as_old)
            self.assertNotIn("0xff", err)
            self.assertNotIn("position", err)

    def test_a_line_nested_deeper_than_the_tool_writes_is_refused_not_crashed_on(self):
        # Python stops with an error of its own on deep nesting: when it reads the line, when it copies a
        # row, or when it compares two. None may reach the screen: its exit code would read as "the files differ".
        for depth in (check.MAX_DEPTH + 1, 600, 3000, 100000):
            for where in ("row", "header"):
                records = copy.deepcopy(self.new)
                target = records[0] if where == "header" else next(r for r in records if r["record"] == "finding")
                marker = '"zz": %s1%s' % ("[" * depth, "]" * depth)
                line = json.dumps(target, sort_keys=True)[:-1] + ", " + marker + "}\n"
                lines = [line if r is target else json.dumps(r, sort_keys=True) + "\n" for r in records]
                for as_old in (False, True):
                    self.refused("".join(lines).encode("utf-8"), "line", as_old)
        records = copy.deepcopy(self.new)
        row = next(r for r in records if r["record"] == "finding")
        deep = 1
        for _ in range(check.MAX_DEPTH - 2):                 # the row is one level, "zz" the next
            deep = [deep]
        row["zz"] = deep
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(len(check.load(write(folder, "at-the-limit.jsonl", records))), len(records))

    def test_a_number_longer_than_the_tool_writes_and_a_value_that_is_no_json_are_refused(self):
        def with_value(value):
            extra = ('{"record": "process", "pid": 4, "x": %s}\n' % value).encode("ascii")
            return as_bytes(self.new[:1]) + extra + as_bytes(self.new[1:])

        # 33 digits: every Python reads such a number, so only this script's own limit can refuse it.
        for value in ("9" * 33, "-" + "9" * 33, "9" * 200000):
            self.refused(with_value(value), "line 2 holds a number longer than any the tool writes")
        for value in ("NaN", "Infinity", "-Infinity"):
            self.refused(with_value(value), "line 2 is not JSON")
        with tempfile.TemporaryDirectory() as folder:
            for value in ("9" * 32, "-" + "9" * 32):
                self.assertEqual(len(check.load(write_bytes(folder, "ok.jsonl", with_value(value)))), len(self.new) + 1)

    def test_a_key_given_twice_is_refused(self):
        row = next(r for r in self.new if r["record"] == "finding")
        twice = json.dumps(row, sort_keys=True)[:-1] + ', "status": "armed_verified"}\n'
        data = b"".join(twice.encode("utf-8") if r is row else as_bytes([r]) for r in self.new)
        self.refused(data, "gives a key twice")

    def test_a_line_that_is_none_of_the_three_kinds_the_tool_writes_is_refused(self):
        # A findings file holds its first line, programs' lines and rows. Anything else would be passed
        # over by every check below, and the verdict lines would still say all is well.
        for name, extra in (("another record", {"record": "note", "x": 1}), ("no record", {"x": 1}),
                            ("a second first line", {"record": "header", "schema": 1}),
                            ("a record that is not text", {"record": ["finding"]})):
            for as_old in (False, True):
                base = self.old if as_old else self.new
                self.refused(as_bytes(base + [extra]), "line %d is neither a program's line nor a row" % (len(base) + 1), as_old)

    def test_a_row_whose_program_is_not_told_by_a_number_and_a_name_is_refused(self):
        # A program's number is a whole number, or nothing for a row under no program; its name is text or
        # nothing. Anything else cannot be told apart from other programs, and is not the tool's.
        for name, program in (("list", {"pid": [1], "name": "x"}), ("dict", {"pid": {"a": 1}, "name": "x"}),
                              ("yes", {"pid": True, "name": "x"}), ("text", {"pid": "4", "name": "x"}),
                              ("name", {"pid": 4, "name": ["x"]})):
            records = copy.deepcopy(self.new)
            next(r for r in records if r["record"] == "finding")["process"] = program
            self.refused(as_bytes(records), "lacks a text id, a program", as_old=False)
        records = copy.deepcopy(self.new)
        next(r for r in records if r["record"] == "finding")["process"] = {"pid": None, "name": None}
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(len(check.load(write(folder, "no-program.jsonl", records))), len(records))

    def test_what_is_no_plain_file_is_refused_without_waiting(self):
        with tempfile.TemporaryDirectory() as folder:
            good = write(folder, "good.jsonl", self.new)
            paths = [folder]
            if hasattr(os, "mkfifo"):
                paths.append(os.path.join(folder, "a-pipe"))
                os.mkfifo(paths[-1])
            if os.path.exists("/dev/zero"):
                paths.append("/dev/zero")                    # a device that never ends
            seen = []

            def ask():
                for path in paths:
                    seen.append(self.run_main("--new-findings", path))
                    seen.append(self.run_main("--old-findings", path, "--new-findings", good))

            # In a thread of its own: a script that waits on a pipe FAILS this test and does not hang it.
            thread = threading.Thread(target=ask, daemon=True)
            thread.start()
            thread.join(20)
            self.assertEqual(len(seen), 2 * len(paths), "the script waited on something that is no plain file")
            for code, out, err in seen:
                self.assertEqual((code, out, len(err.splitlines())), (2, "", 1), err)
                self.assertIn("could not read", err)
                self.assertIn("it is not a plain file", err)
            code, out, err = self.run_main("--new-findings", os.path.join(folder, "none.jsonl"))
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1), err)
            self.assertIn("could not read", err)

    def test_a_file_larger_than_any_findings_file_is_refused_before_it_is_read(self):
        kept = check.MAX_FILE
        self.assertLessEqual(kept, 64 * 1024 * 1024)          # a pair this large takes about 600 MB to check
        self.addCleanup(setattr, check, "MAX_FILE", kept)
        data = as_bytes(self.new)
        check.MAX_FILE = len(data)
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(len(check.load(write_bytes(folder, "at.jsonl", data))), len(self.new))
        check.MAX_FILE = len(data) - 1
        self.refused(data, "larger than any findings file")

    def test_a_path_with_a_line_end_in_it_is_shown_on_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            try:
                odd = write_bytes(folder, "two\nlines.jsonl", b"{}\n")
            except OSError:
                self.skipTest("this system keeps no file with a line end in its name")
            code, out, err = self.run_main("--new-findings", odd)
        self.assertEqual((code, out, len(err.splitlines())), (2, "", 1), err)
        self.assertIn("two\\nlines.jsonl", err)

    def test_a_fault_nobody_foresaw_is_said_in_one_fixed_line_and_never_reads_as_a_verdict(self):
        # Exit code 1 means "the files differ". A crash must never leave that code behind, nor half a report.
        def broken(new):
            raise RuntimeError("SECRETzq")

        self.addCleanup(setattr, check, "two_facts", check.two_facts)
        check.two_facts = broken
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = self.run_main("--old-findings", write(folder, "old.jsonl", self.old),
                                           "--new-findings", write(folder, "new.jsonl", self.new))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.splitlines(), ["could not check: a file is not in a shape this script foresaw"])

    def test_a_blank_line_is_refused_and_lines_are_numbered_as_they_stand_in_the_file(self):
        # The tool writes no blank line. Refusing one keeps a line's number in a refusal the same as its
        # number in the file, whichever rule refuses it.
        head, rest = as_bytes(self.new[:1]), as_bytes(self.new[1:])
        self.refused(head + b"\n" + rest, "line 2 is empty")
        self.refused(head + b"   \n" + rest, "line 2 is empty")
        self.refused(head + rest + b"\n", "line %d is empty" % (len(self.new) + 1))
        self.refused(head + b'{"record": "x"}\n' + rest, "line 2 is neither a program's line nor a row")
        self.refused(head + b'{"x": 1, "x": 2}\n' + rest, "line 2 gives a key twice")

    def test_a_line_longer_than_the_cap_is_refused_and_one_at_the_cap_is_not(self):
        data = as_bytes(self.new)
        longest = max(len(line) + 1 for line in data.split(b"\n")[:-1])      # each with its line end
        kept = check.LINE_CAP
        self.addCleanup(setattr, check, "LINE_CAP", kept)
        check.LINE_CAP = longest
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(len(check.load(write_bytes(folder, "at.jsonl", data))), len(self.new))
        check.LINE_CAP = longest - 1
        self.refused(data, "is longer than any line the tool writes")

    def test_findings_with_no_row_at_all_are_checked_and_said_plainly(self):
        none = [r for r in self.new if r["record"] != "finding"]
        none[0]["suspicious"].update(count=0, rows=[], programs=[])
        none[0]["read_first_order"] = []
        ok, lines = check.report(None, none)
        self.assertTrue(ok, lines)
        self.assertIn("rows by their number of signals: no rows", lines)
        self.assertIn("suspicious rows: 0 (the first line says 0)", lines)

    def test_the_same_means_the_same_kind_of_value_too(self):
        # In Python a yes equals 1 and 1234 equals 1234.0. Two findings files that differ so are not the same.
        for name, change, said in (
                ("a program's number as a fraction",
                 lambda new: next(r for r in new if r["record"] == "process").update(pid=1234.0),
                 "the programs' lines differ"),
                ("a yes for a 1 in the first line",
                 lambda new: new[0].update(facts_format=True if new[0]["facts_format"] == 1 else float(new[0]["facts_format"])),
                 "the header differs in: facts_format"),
                ("a number for a no on a row",
                 lambda new: next(r for r in new if r["record"] == "finding")["checks"].update(zz_made_up=0),
                 'rows that differ, by the part that differs: {"checks": 1}')):
            old, new = copy.deepcopy(self.old), copy.deepcopy(self.new)
            if name.startswith("a number for a no"):
                next(r for r in old if r["record"] == "finding")["checks"]["zz_made_up"] = False
            change(new)
            same, lines = check.same_rows(old, new)
            self.assertFalse(same, name)
            self.assertIn(said, lines, name)

    def test_its_copy_of_the_fixed_words_is_the_tools_own(self):
        # A lab script runs alone, so it keeps the fixed parts of the words. They must be the tool's.
        found = marked(self.new)["suspicious"][0]
        words = matches.WORDS.format(function=found["function"], file=found["file"], path="", resume=found["resumes_at"],
                                     where="WHERE", checks="", source=found["sources"][0])
        for part in check.fixed_parts(found):
            self.assertIn(part, words)
        self.assertTrue(words.startswith(check.fixed_parts(found)[0]))
        self.assertTrue(words.endswith(check.fixed_parts(found)[-1]))
        self.assertEqual(len(check.fixed_parts(found)), 3)

    def test_a_marked_row_must_carry_the_fixed_words_whole_not_only_their_two_ends(self):
        row = marked(self.new)
        found = row["suspicious"][0]
        before = same_row(self.old, row)["sentence"]
        self.assertTrue(check.suspicious_rows(self.new)[0])
        for name, sentence in (
                ("only the two ends", before + check.FIXED_START + check.FIXED_END + found["sources"][0]),
                ("another function", row["sentence"].replace("Its function is NtContinue", "Its function is Other")),
                ("another place to go on", row["sentence"].replace("go on at " + found["resumes_at"], "go on at 0x1")),
                ("the parts in another order", before + check.fixed_parts(found)[1] + check.fixed_parts(found)[0]
                 + check.fixed_parts(found)[2]),
                # The middle ends with a space and the end begins with one: one space may not serve both.
                ("the middle runs into the end", before + check.fixed_parts(found)[0] + check.fixed_parts(found)[1][:-1]
                 + check.fixed_parts(found)[2])):
            new = copy.deepcopy(self.new)
            marked(new)["sentence"] = sentence
            agrees, lines = check.suspicious_rows(new)
            self.assertFalse(agrees, name)
            self.assertIn("marked rows without the fixed words: 1", lines, name)
        for odd in (None, 7, ["0x1"]):
            new = copy.deepcopy(self.new)
            marked(new)["suspicious"][0]["resumes_at"] = odd
            self.assertIn("marked rows without the fixed words: 1", check.suspicious_rows(new)[1])

    # ---- the same rows means the same lines, in the same order ------------------------------------------------

    def test_rows_in_another_order_are_not_the_same(self):
        rows = [i for i, r in enumerate(self.new) if r["record"] == "finding"]
        self.new[rows[0]], self.new[rows[1]] = self.new[rows[1]], self.new[rows[0]]
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn("the lines are not the same ones in the same order", lines)
        self.assertEqual(lines[-1], "DIFFERENT")

    def test_a_program_line_in_another_place_is_not_the_same(self):
        at = next(i for i, r in enumerate(self.new) if r["record"] == "process")
        self.new.append(self.new.pop(at))
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn("the lines are not the same ones in the same order", lines)

    # ---- a number is printed only when it can be a count ------------------------------------------------------

    def test_a_number_too_large_to_be_a_count_is_not_printed(self):
        # 18446735277921949304 is an address written as a whole number.
        address = 0xfffff80012345678
        self.new[0]["schema"] = address
        self.new[0]["suspicious"]["count"] = address
        self.new[0]["signals"]["saved_states_found_by_the_reader"] = address
        self.new[0]["signals"]["saved_states_set_aside"] = -1
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = self.run_main("--old-findings", write(folder, "old.jsonl", self.old),
                                           "--new-findings", write(folder, "new.jsonl", self.new))
        self.assertEqual(code, 1)
        self.assertNotIn(str(address), out + err)
        for part in ("schema 5 -> ?", "the first line says ?", "saved states the reader found: ? | set aside, so on no row: ?"):
            self.assertIn(part, out)

    def test_a_number_is_printed_only_when_it_can_be_what_it_is_said_to_be(self):
        # A count cannot be larger than the number of rows in the file, and the schema is a small number.
        # So a small address written as a number (0x401000 is 4198400) is not printed either.
        rows = sum(1 for r in self.new if r["record"] == "finding")
        self.assertEqual(check.shown_count(rows, rows), str(rows))
        self.assertEqual(check.shown_count(0, rows), "0")
        # The reader can find more saved states than there are rows (it looks behind a record too), so a
        # count above the rows is still printed while it is below the lowest address a program can have.
        self.assertEqual(check.LOWEST_ADDRESS, collect.USER_MIN)
        self.assertEqual(check.shown_count(44, rows), "44")
        self.assertEqual(check.shown_count(0xFFFF, rows), "65535")
        self.assertEqual(check.shown_count(70000, 70000), "70000")
        for value in (0x10000, 131072, 4198400, -1, True, 1.0, "3", None):
            self.assertEqual(check.shown_count(value, rows), "?", repr(value))
        self.assertEqual(check.shown_schema(6), "6")
        for value in (100, 5112576, -1, True, 6.0, "6", None):
            self.assertEqual(check.shown_schema(value), "?", repr(value))
        self.new[0]["schema"] = 5112576
        self.new[0]["suspicious"]["count"] = 4198400
        self.new[0]["signals"]["saved_states_found_by_the_reader"] = 4198400
        self.new[0]["signals"]["saved_states_set_aside"] = 999999999
        said = "\n".join(check.report(self.old, self.new)[1])
        for number in ("5112576", "4198400", "999999999"):
            self.assertNotIn(number, said)
        for part in ("schema 5 -> ?", "the first line says ?", "saved states the reader found: ? | set aside, so on no row: ?"):
            self.assertIn(part, said)

    def test_a_first_line_whose_programs_are_not_told_by_a_number_and_a_name_does_not_agree(self):
        for programs in ([{"pid": [1], "name": "x"}], [{"pid": {"a": 1}, "name": "service.exe"}], [["x"]], "x"):
            new = copy.deepcopy(self.new)
            new[0]["suspicious"]["programs"] = programs
            agrees, lines = check.suspicious_rows(new)
            self.assertFalse(agrees)
            self.assertIn("the first line's programs do not agree with the rows", lines)

    def test_the_match_and_the_order_are_the_only_things_that_are_new(self):
        same, lines = check.same_rows(self.old, self.new)
        self.assertTrue(same, lines)
        self.assertIn("schema 5 -> %d | tool tpwaits 0.7.0 -> tpwaits %s" % (report.SCHEMA, __version__), lines[0])
        self.assertEqual(lines[-1], "SAME-ROWS")

    def test_a_changed_status_a_missing_row_and_a_changed_program_line_are_each_caught(self):
        next(r for r in self.new if r["record"] == "finding")["status"] = "unknown"
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn('rows that differ, by the part that differs: {"status": 1}', lines)
        self.assertEqual(lines[-1], "DIFFERENT")
        first = next(x for x in made.FINDINGS if x["record"] == "finding")
        gone = [r for r in made.FINDINGS if r is not first]
        self.assertIn("rows only in the old findings: 1 | only in the new: 0", check.same_rows(self.old, gone)[1])
        changed = copy.deepcopy(made.FINDINGS)
        next(r for r in changed if r["record"] == "process")["statement"] = "something else"
        self.assertIn("the programs' lines differ", check.same_rows(self.old, changed)[1])

    def test_a_changed_signal_is_caught_because_signals_are_not_new(self):
        row = next(r for r in self.new if r["record"] == "finding" and r["signals"])
        row["signals"] = []
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn('rows that differ, by the part that differs: {"signals": 1}', lines)

    def test_a_row_without_the_new_list_is_caught(self):
        del next(r for r in self.new if r["record"] == "finding")["suspicious"]
        self.assertIn("new rows with no suspicious list: 1", check.same_rows(self.old, self.new)[1])

    def test_the_fixed_words_on_a_row_that_is_not_marked_are_caught(self):
        # "Each fact alone must not give the word": the words on a row with an empty list are a difference.
        row = next(r for r in self.new if r["record"] == "finding" and r["signals"] and not r["suspicious"])
        row["sentence"] += " Suspicious: this row shows the two facts a public write-up of a hostile technique describes."
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn('rows that differ, by the part that differs: {"sentence": 1}', lines)

    def test_a_name_from_the_capture_that_holds_the_word_does_not_cut_a_row_short(self):
        # An object or program name is capture text. One that reads " Suspicious: ..." is in the old row too.
        for records in (self.old, self.new):
            row = next(r for r in records if r["record"] == "finding" and not r["signals"])
            row["sentence"] = row["sentence"].replace("armed", "armed on 'a Suspicious: b'", 1)
        same, lines = check.same_rows(self.old, self.new)
        self.assertTrue(same, lines)

    def test_a_path_from_the_capture_that_holds_the_fixed_start_does_not_move_the_cut(self):
        # The fixed words hold the file's full path and the place a state resumes, both capture text. One
        # that reads like the fixed start must not be taken for the place the fixed words begin.
        row = marked(self.new)
        path = row["suspicious"][0]["file_path"]
        planted = "\\Users" + check.FIXED_START + "\\ntdll.dll"
        before = same_row(self.old, row)["sentence"]
        self.assertIn("(%s)" % path, row["sentence"][len(before):])
        row["sentence"] = before + row["sentence"][len(before):].replace(path, planted)
        same, lines = check.same_rows(self.old, self.new)
        self.assertTrue(same, lines)
        self.assertEqual(lines[-1], "SAME-ROWS")

    def test_a_marked_row_that_does_not_start_with_the_old_sentence_is_a_difference(self):
        row = marked(self.new)
        row["sentence"] = row["sentence"].replace("In program", "In the program", 1)
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn('rows that differ, by the part that differs: {"sentence": 1}', lines)

    def test_a_marked_row_whose_added_words_are_not_the_fixed_ones_is_a_difference(self):
        row = marked(self.new)
        before = same_row(self.old, row)["sentence"]
        # Nothing added; other words; the fixed start with no space before it, so glued to the old sentence.
        for added in ("", " Something else was added.", check.FIXED_START.strip()):
            row["sentence"] = before + added
            same, lines = check.same_rows(self.old, self.new)
            self.assertFalse(same, repr(added))
            self.assertIn('rows that differ, by the part that differs: {"sentence": 1}', lines, repr(added))

    def test_a_marked_row_without_the_fixed_words_is_reported(self):
        row = marked(self.new)
        row["sentence"] = row["sentence"][:row["sentence"].index(check.FIXED_START)]
        right, lines = check.suspicious_rows(self.new)
        self.assertFalse(right)
        self.assertIn("marked rows without the fixed words: 1", lines)
        self.assertNotIn("marked rows without the fixed words: 1", check.suspicious_rows(made.FINDINGS)[1])

    def test_capture_text_that_holds_the_fixed_start_does_not_stand_in_for_missing_fixed_words(self):
        # The program name is capture text and stands early in the sentence. A marked row whose own fixed
        # words are gone must still be reported, whatever that name holds.
        row = marked(self.new)
        cut = row["sentence"][:row["sentence"].index(check.FIXED_START)]
        name = row["process"]["name"]
        self.assertIn("(%s)" % name, cut)
        row["sentence"] = cut.replace("(%s)" % name, "(%s%s)" % (name, check.FIXED_START), 1)
        right, lines = check.suspicious_rows(self.new)
        self.assertFalse(right)
        self.assertIn("marked rows without the fixed words: 1", lines)

    def test_fixed_words_that_end_in_another_source_are_not_the_row_s_own(self):
        row = marked(self.new)
        row["sentence"] += " Source: somewhere else"
        right, lines = check.suspicious_rows(self.new)
        self.assertFalse(right)
        self.assertIn("marked rows without the fixed words: 1", lines)

    def test_a_suspicious_part_that_is_not_a_list_is_a_disagreement(self):
        for wrong in (5, True, "x", {"function": "NtContinue"}):
            new = copy.deepcopy(made.FINDINGS)
            marked(new)["suspicious"] = wrong
            right, lines = check.suspicious_rows(new)
            self.assertFalse(right, wrong)
            self.assertIn("rows whose suspicious part is not a list: 1", lines, wrong)

    def test_a_place_to_resume_that_is_not_an_object_is_shown_as_not_known(self):
        marked(self.new)["suspicious"][0]["resumes_in"] = "x"
        right, lines = check.suspicious_rows(self.new)
        self.assertTrue(right, lines)
        self.assertIn("NtContinue in ntdll.dll; its state would resume in memory of the kind: ?", "\n".join(lines))

    def test_a_row_that_cannot_be_read_gives_one_line_and_exit_code_2(self):
        def no_id(records):
            del next(r for r in records if r["record"] == "finding")["id"]

        def no_program(records):
            next(r for r in records if r["record"] == "finding")["process"] = "service.exe"

        def signals_not_a_list(records):
            next(r for r in records if r["record"] == "finding")["signals"] = 5

        def not_an_object(records):
            records.append(["finding"])

        with tempfile.TemporaryDirectory() as folder:
            for damage in (no_id, no_program, signals_not_a_list, not_an_object):
                for which in ("old", "new"):
                    old, new = copy.deepcopy(self.old), copy.deepcopy(self.new)
                    damage(old if which == "old" else new)
                    said, out = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(said):
                        code = check.main(["--old-findings", write(folder, "old.jsonl", old),
                                           "--new-findings", write(folder, "new.jsonl", new)])
                    where = "%s %s" % (damage.__name__, which)
                    self.assertEqual(code, 2, where)
                    self.assertEqual(out.getvalue(), "", where)
                    self.assertEqual(len(said.getvalue().splitlines()), 1, where)
                    self.assertIn("could not read", said.getvalue(), where)

    def test_rows_whose_file_path_was_cut_are_counted_apart(self):
        # Since item D the file is named from the whole path, where kit v11 named it from the cut one. Rows
        # whose function's file path was cut are said apart, so a difference on them can be told for what it is.
        self.assertFalse(any(line.startswith("rows whose file path was cut")
                             for line in check.same_rows(self.old, self.new)[1]))
        row = next(r for r in self.new if r["record"] == "finding" and r["action"].get("callback_region")
                   and not r["action"].get("behind"))
        row["action"]["callback_region"]["file"] = "\\" + "d" * 199 + "...[12 more]"
        behind = marked(self.new)["action"]["behind"]
        behind["callback_region"]["file"] = "\\" + "e" * 199 + "...[3 more]"
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn("rows whose file path was cut at the length limit: 2 (named from the whole path since "
                      "0.8.0, from the cut one by kit v11: they, and the first line's functions_named and "
                      "signals parts, may differ)", lines)

    def test_a_match_entry_without_its_function_or_file_is_a_disagreement(self):
        for part in ("function", "file"):
            new = copy.deepcopy(made.FINDINGS)
            del marked(new)["suspicious"][0][part]
            right, lines = check.suspicious_rows(new)
            self.assertFalse(right, part)
            self.assertIn("match entries without their function or file: 1", lines, part)
            self.assertNotIn("None", "\n".join(lines), part)

    def test_the_suspicious_rows_are_listed_by_name_and_never_by_address(self):
        right, lines = check.suspicious_rows(self.new)
        self.assertTrue(right)
        self.assertEqual(lines[0], "suspicious rows: 2 (the first line says 2)")
        self.assertIn("NtContinue in ntdll.dll", lines[1])
        self.assertNotIn("0x", "\n".join(lines))

    def test_a_first_line_that_counts_wrongly_is_caught(self):
        self.new[0]["suspicious"]["count"] = 0
        self.assertFalse(check.suspicious_rows(self.new)[0])

    def test_a_first_line_that_names_other_rows_or_programs_is_caught(self):
        for part, wrong in (("rows", []), ("programs", [])):
            new = copy.deepcopy(made.FINDINGS)
            new[0]["suspicious"][part] = wrong
            right, lines = check.suspicious_rows(new)
            self.assertFalse(right, part)
            self.assertIn("the first line's %s do not agree with the rows" % part, lines)

    def test_the_order_is_checked(self):
        self.assertEqual(check.right_order(self.new)[0], True)
        self.assertIn("ORDER-OK", check.right_order(self.new)[1])
        self.new[0]["read_first_order"].reverse()
        right, line = check.right_order(self.new)
        self.assertFalse(right)
        self.assertIn("ORDER-WRONG", line)

    def test_the_rows_are_counted_by_their_number_of_signals(self):
        self.assertTrue(check.by_signals(self.new).startswith("rows by their number of signals: 3 with 2, "))

    # ---- nothing from a findings file is printed but what the script says it prints ---------------------------

    def test_its_lists_of_keys_and_of_kinds_of_memory_hold_the_tools_own(self):
        # A lab script runs alone, so it keeps copies. A key or a kind the tool writes must be on them.
        header = made.FINDINGS[0]
        rows = [r for r in made.FINDINGS if r["record"] == "finding"]
        self.assertLessEqual(set(header), set(check.HEADER_KEYS))
        self.assertLessEqual(set().union(*rows), set(check.ROW_KEYS))
        with open(os.path.join(ROOT, "tpwaits", "facts.py"), encoding="utf-8") as stream:
            source = stream.read()
        # Every kind region_detail can give: the words in quotes after each {"kind": ...} in its source, up
        # to the end of that value (a key in square brackets, as in region["private"], is not one).
        detail = source[source.index("    def region_detail("):source.index("    def code_hint(")]
        kinds = {word for value in re.findall(r'\{"kind": ([^,}]*)[,}]', detail)
                 for word in re.findall(r'(?<!\[)"([a-z_]+)"', value)}
        self.assertEqual(kinds, set(check.REGION_KINDS))
        self.assertEqual(len(kinds), 5)

    def with_marks(self):
        """New findings with a marker in every place a value of the file's own could reach the output, and
        old findings that differ from them there."""
        mark, address = "MARKERzq", "0xfffff80012345678"
        new = copy.deepcopy(self.new)
        new[0]["suspicious"]["count"] = mark
        new[0]["schema"], new[0]["tool"] = mark, "tpwaits 0" + mark + address[1:]
        new[0][mark + "_key"] = 1
        row = next(r for r in new if r["record"] == "finding" and not r["signals"])
        row[mark + "_part"] = 1
        found = marked(new)["suspicious"][0]
        found["resumes_in"] = {"kind": mark + " " + address}
        return mark, address, new

    def test_a_value_that_is_not_the_tools_own_is_never_printed(self):
        mark, address, new = self.with_marks()
        with tempfile.TemporaryDirectory() as folder:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = check.main(["--old-findings", write(folder, "old.jsonl", self.old),
                                   "--new-findings", write(folder, "new.jsonl", new)])
        said = out.getvalue() + err.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn(mark, said)
        self.assertNotIn(address[2:], said)
        for part in ("schema 5 -> ? | tool tpwaits 0.7.0 -> ?", "the first line says ?",
                     "its state would resume in memory of the kind: ?",
                     "the header differs in: 1 key that is not one of the tool's",
                     'rows that differ, by the part that differs: {"?": 1}'):
            self.assertIn(part, said)

    def test_a_key_of_the_tools_own_that_differs_is_named_and_others_are_counted(self):
        self.new[0]["capture_taken"] = "running"
        self.new[0]["layout"] = {}
        self.new[0]["not_the_tools_a"] = self.new[0]["not_the_tools_b"] = 1
        self.assertIn("the header differs in: capture_taken, layout, and 2 keys that are not the tool's",
                      check.same_rows(self.old, self.new)[1])

    def test_a_name_on_a_marked_row_is_printed_only_when_it_is_a_plain_name_with_no_address_in_it(self):
        for name, shown in (("service.exe", "service.exe"), ("My Program (x86).exe", "My Program (x86).exe"),
                            ("evil 0xfffff80012345678", "?"), ("fffff80012345678", "?"), ("0Xab", "?"),
                            ("two\nlines", "?"), ("tab\there", "?"), ("caf\u00e9.exe", "?"), ("", "?"),
                            ("x" * 129, "?"), ("x" * 128, "x" * 128), (7, "?"), (None, "?"), (["a"], "?"),
                            # A run of digits that is 65536 or more could be an address written in decimal.
                            ("4198400", "?"), ("131072.exe", "?"), ("backup20241130", "?"), ("a65536b", "?"),
                            ("65535", "65535"), ("setup64.exe", "setup64.exe"), ("7z2408-x64.exe", "7z2408-x64.exe")):
            self.assertEqual(check.shown_name(name), shown, repr(name))
        row = marked(self.new)
        row["process"]["name"] = "evil 0xfffff80012345678"
        row["suspicious"][0]["resumes_in"] = {"kind": "file", "function": "Resume\nFAKE LINE"}
        lines = "\n".join(check.suspicious_rows(self.new)[1])
        self.assertIn("  program ?: NtContinue in ntdll.dll; its state would resume in memory of the kind: file", lines)
        self.assertNotIn("FAKE", lines)
        self.assertNotIn("12345678", lines)
        # The other two names are printed only when they are the tool's own: a row is marked only for a
        # listed function in a file of the listed name, so anything else there is not what the tool wrote.
        for function, file_name, shown in (("Fn 0xfffff80012345678", "fffff800.dll", "? in ?"),
                                           ("SECRETzq", "ntdll.dll", "? in ntdll.dll"),
                                           ("NtContinue", "SECRETzq", "? in ?"),
                                           ("ZwContinue", "NTDLL.DLL", "ZwContinue in NTDLL.DLL"),
                                           ("NtContinue", "kernel32.dll", "? in ?")):
            row["suspicious"][0]["function"], row["suspicious"][0]["file"] = function, file_name
            lines = "\n".join(check.suspicious_rows(self.new)[1])
            self.assertIn("  program ?: %s; its state would resume in memory of the kind: file" % shown, lines)
            for part in ("12345678", "fffff800", "SECRET", "kernel32"):
                self.assertNotIn(part, lines)

    def test_the_tools_version_is_printed_only_as_numbers_with_dots(self):
        # "tpwaits 0x..." would be an address on the first line of the output, and letters could be anything.
        # The tool's versions so far are 0.x.y. Longer runs of digits could spell an address in decimal
        # ("140.737.488.355", "4.198.400", "13.10.72"), so no more than 0, two digits and two digits pass.
        self.assertEqual(check._tool("tpwaits " + __version__), "tpwaits " + __version__)
        for tool, shown in (("tpwaits 0.8.0", "tpwaits 0.8.0"), ("tpwaits 0.10.12", "tpwaits 0.10.12"),
                            ("tpwaits 0.7.0", "tpwaits 0.7.0"), ("tpwaits 12.34.56", "?"), ("tpwaits 13.10.72", "?"),
                            ("tpwaits 140.737.488.355", "?"), ("tpwaits 4.198.400", "?"), ("tpwaits 0.123.4", "?"),
                            ("tpwaits 1.0", "?"), ("tpwaits 1.0.0", "?"), ("tpwaits 4.19.84", "?"),
                            ("tpwaits 0xfffff80012345678", "?"),
                            ("tpwaits 0MARKERzq", "?"), ("tpwaits 0.8.0 MARKERzq", "?"), ("tpwaits 0.8.0\n", "?"),
                            ("tpwaits 1234.5", "?"), ("tpwaits 8", "?"), ("tpwaits 1.2.3.4.5", "?"),
                            ("tpwaits", "?"), ("other 0.8.0", "?"), (8, "?"), (None, "?")):
            self.new[0]["tool"] = tool
            line = check.same_rows(self.old, self.new)[1][0]
            self.assertTrue(line.endswith("| tool tpwaits 0.7.0 -> %s" % shown), (tool, line))
            self.assertNotIn("MARKER", line)
            self.assertNotIn("12345678", line)

    def test_the_place_to_resume_is_shown_by_its_kind_of_memory_and_never_by_a_name(self):
        # The lab's rule lets three names of a marked row come back: its program, its file, its function.
        # The function a state would resume in is a fourth name from the capture, so only its kind is shown.
        found = marked(self.new)["suspicious"][0]
        for resumes_in, shown in (({"kind": "file", "function": "ResumeHere"}, "file"),
                                  ({"kind": "private_no_file"}, "private_no_file"),
                                  ({"kind": "not_listed"}, "not_listed"),
                                  ({"kind": "some_other_kind"}, "?"), ({"kind": 7}, "?"), ({}, "?")):
            found["resumes_in"] = resumes_in
            lines = "\n".join(check.suspicious_rows(self.new)[1])
            self.assertIn("its state would resume in memory of the kind: %s" % shown, lines)
            self.assertNotIn("ResumeHere", lines)

    def test_a_count_in_the_first_line_that_is_a_yes_is_not_taken_for_one(self):
        only = [r for r in self.new if r["record"] != "finding" or not r.get("suspicious") or r is marked(self.new)]
        only[0]["suspicious"].update(count=True, rows=[marked(only)["id"]])
        agrees, lines = check.suspicious_rows(only)
        self.assertFalse(agrees)
        self.assertEqual(lines[0], "suspicious rows: 1 (the first line says ?)")

    def test_its_list_of_restoring_functions_is_the_tools_own(self):
        # A lab script runs alone, so it keeps its own copy of the short list. It must not drift.
        listed = {entry["file"]: tuple(entry["functions"]) for entry in signals.KNOWN_USES
                  if entry.get("restores_a_saved_state")}
        self.assertEqual(check.RESTORING, listed)
        self.assertTrue(listed)

    def test_the_rows_are_counted_by_the_signals_they_carry(self):
        # The made-up capture: two rows with the match, one with both signals but an ordinary function, two
        # with a named function only (one of them the restoring function with an ordinary argument), one
        # with a saved state only.
        self.assertEqual(check.by_signal_names(self.new),
                         "rows by the signals they carry: argument_is_a_saved_processor_state + "
                         "named_function_as_callback 3, named_function_as_callback 2, "
                         "argument_is_a_saved_processor_state 1")

    def test_no_row_with_a_signal_is_said_in_words(self):
        for row in self.new:
            if row["record"] == "finding":
                row["signals"] = []
        self.assertEqual(check.by_signal_names(self.new), "rows by the signals they carry: no row carries a signal")

    def test_its_list_of_signal_names_is_the_tools_own(self):
        self.assertEqual(set(check.SIGNAL_NAMES), set(signals.WORDS))
        self.assertIn(check.NAMED_SIGNAL, check.SIGNAL_NAMES)
        self.assertIn(check.STATE_SIGNAL, check.SIGNAL_NAMES)

    def test_a_signal_name_that_is_not_one_of_the_tools_own_is_never_printed(self):
        # A findings file is not trusted to hold only what the tool wrote. A word in a signal's place that is
        # not one of the tool's names could be anything from a capture, however plain it looks.
        row = next(r for r in self.new if r["record"] == "finding" and len(r["signals"]) == 1)
        for odd in ("SECRET text from a capture", "secret_word", "function_in_no_filex", "", 7, None, ["a"]):
            row["signals"][0]["signal"] = odd
            line = check.by_signal_names(self.new)
            self.assertNotIn("secret", line.lower())
            self.assertNotIn("filex", line)
            self.assertIn("? 1", line)
        row["signals"][0] = "not an object"
        self.assertIn("? 1", check.by_signal_names(self.new))

    def test_the_two_facts_are_counted_apart_and_the_marked_rows_are_the_rows_with_both(self):
        agrees, lines = check.two_facts(self.new)
        self.assertTrue(agrees, lines)
        self.assertEqual(lines, [
            "the two facts of the match: the function is one listed as restoring a saved state on 3 rows | "
            "the argument is a saved state on 4 rows | both on 2 rows",
            "saved states the reader found: 4 | set aside, so on no row: 0",
            "MATCH-OK: the rows called suspicious are exactly the rows that carry both facts"])

    def test_a_row_with_both_facts_that_is_not_marked_is_caught(self):
        row = marked(self.new)
        row["suspicious"] = []
        agrees, lines = check.two_facts(self.new)
        self.assertFalse(agrees)
        self.assertEqual(lines[-1], "MATCH-WRONG: 2 rows carry both facts, 1 are called suspicious; "
                                    "1 carry both and are not marked, 0 are marked and do not carry both")

    def test_a_marked_row_that_lacks_one_of_the_facts_is_caught(self):
        row = next(r for r in self.new if r["record"] == "finding" and len(r["signals"]) == 1)
        row["suspicious"] = copy.deepcopy(marked(self.new)["suspicious"])
        agrees, lines = check.two_facts(self.new)
        self.assertFalse(agrees)
        self.assertEqual(lines[-1], "MATCH-WRONG: 2 rows carry both facts, 3 are called suspicious; "
                                    "0 carry both and are not marked, 1 are marked and do not carry both")

    def test_two_rows_with_one_id_are_refused_because_every_part_tells_rows_by_their_id(self):
        # A row that carries both facts and is not marked must not hide behind a marked row of the same id.
        with tempfile.TemporaryDirectory() as folder:
            twice = copy.deepcopy(self.new)
            first, second = [r for r in twice if r["record"] == "finding" and r.get("suspicious")]
            second["suspicious"], second["id"] = [], first["id"]
            said, out = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(said):
                code = check.main(["--new-findings", write(folder, "twice.jsonl", twice)])
            self.assertEqual((code, out.getvalue()), (2, ""))
            self.assertIn("two rows share one id", said.getvalue())
            self.assertNotIn(first["id"], said.getvalue())                 # an id holds addresses: never printed
            with self.assertRaises(check.NotTheToolsShape):
                check.load(write(folder, "twice.jsonl", twice))
            said, out = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(said):
                code = check.main(["--old-findings", write(folder, "twice.jsonl", twice),
                                   "--new-findings", write(folder, "new.jsonl", self.new)])
            self.assertEqual((code, out.getvalue()), (2, ""))
            self.assertIn("two rows share one id", said.getvalue())
            self.assertNotIn(first["id"], said.getvalue())

    def test_the_function_is_told_by_its_file_and_by_either_of_its_names(self):
        named = next(s for r in self.new if r["record"] == "finding" and r.get("suspicious")
                     for s in r["signals"] if s["signal"] == "named_function_as_callback")
        self.assertTrue(check.restores(named))
        self.assertTrue(check.restores(dict(named, function="Other", function_also=["ZwContinue"])))
        self.assertTrue(check.restores(dict(named, file="C:\\Somewhere\\Else\\NTDLL.DLL")))
        self.assertFalse(check.restores(dict(named, file="kernel32.dll")))
        self.assertFalse(check.restores(dict(named, function="Plain", function_also=[])))
        for odd in (dict(named, file=None), dict(named, function=None, function_also="ZwContinue"),
                    dict(named, signal="function_in_no_file"), "text", None):
            self.assertFalse(check.restores(odd), odd)

    def test_counts_in_the_first_line_that_are_not_whole_numbers_are_shown_as_not_known(self):
        self.new[0]["signals"]["saved_states_set_aside"] = "SECRET"
        self.new[0]["signals"]["saved_states_found_by_the_reader"] = True
        self.assertIn("saved states the reader found: ? | set aside, so on no row: ?", check.two_facts(self.new)[1])
        self.new[0]["signals"] = "SECRET"
        self.assertIn("saved states the reader found: ? | set aside, so on no row: ?", check.two_facts(self.new)[1])

    def test_the_command_says_it_all_and_its_exit_code_follows(self):
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, records in (("old.jsonl", self.old), ("new.jsonl", self.new)):
                paths.append(os.path.join(folder, name))
                with open(paths[-1], "w", encoding="utf-8") as stream:
                    stream.write("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = check.main(["--old-findings", paths[0], "--new-findings", paths[1]])
            self.assertEqual(code, 0)
            said = out.getvalue()
            for part in ("SAME-ROWS", "suspicious rows: 2", "rows by their number of signals",
                         "rows by the signals they carry", "the two facts of the match", "MATCH-OK", "ORDER-OK"):
                self.assertIn(part, said)
            # A row with both facts that the tool did not mark turns the exit code BY ITSELF: the first line
            # is made to agree with the rows and the order is made right, so nothing else can turn it.
            wrong = copy.deepcopy(self.new)
            marked(wrong)["suspicious"] = []
            rows = [r for r in wrong if r["record"] == "finding"]
            still = [r for r in rows if r.get("suspicious")]
            wrong[0]["suspicious"].update(count=len(still), rows=sorted(r["id"] for r in still))
            wrong[0]["read_first_order"] = [r["id"] for r in sorted(
                (r for r in rows if r["signals"]), key=lambda r: (not r["suspicious"], -len(r["signals"]), r["id"]))]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = check.main(["--new-findings", write(folder, "wrong.jsonl", wrong)])
            said = out.getvalue()
            self.assertIn("MATCH-WRONG", said)
            self.assertIn("ORDER-OK", said)
            self.assertIn("suspicious rows: 1 (the first line says 1)", said)
            self.assertNotIn("do not agree", said)
            self.assertEqual(code, 1)
            empty = os.path.join(folder, "empty.jsonl")
            open(empty, "w").close()
            for unusable in (os.path.join(folder, "none.jsonl"), empty):
                said = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(said):
                    self.assertEqual(check.main(["--new-findings", unusable]), 2)
                self.assertIn("could not read", said.getvalue())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check.main(["--old-findings", empty, "--new-findings", paths[1]]), 2)

    def test_a_first_line_whose_suspicious_part_is_not_an_object_gives_one_line_and_exit_code_2(self):
        with tempfile.TemporaryDirectory() as folder:
            for wrong in ([], "two", 2, None):
                new = copy.deepcopy(self.new)
                new[0]["suspicious"] = wrong
                said, out = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(said):
                    code = check.main(["--new-findings", write(folder, "new.jsonl", new)])
                self.assertEqual(code, 2, wrong)
                self.assertEqual(out.getvalue(), "", wrong)
                self.assertEqual(len(said.getvalue().splitlines()), 1, said.getvalue())
                self.assertIn("could not read", said.getvalue())


class TheOwnReadersFirstLine(unittest.TestCase):
    """Findings made from the own reader's facts carry one more key on their first line, handle_walk, with one
    fixed text (it says the reader has no second handle walk). It is let through with that text only, and
    an old file and a new one that disagree on it differ in the header, by that key's name."""

    def setUp(self):
        self.new = copy.deepcopy(made.FINDINGS)
        self.old = as_kit_v11(self.new)
        # Exercise both historical header forms explicitly. The current standalone fixture already carries
        # handle_walk, so remove it here and add it only in the cases that are meant to have it.
        self.new[0].pop(check.HANDLE_WALK_KEY, None)
        self.old[0].pop(check.HANDLE_WALK_KEY, None)

    def with_walk(self, records, value=check.HANDLE_WALK_TEXT):
        records = copy.deepcopy(records)
        records[0][check.HANDLE_WALK_KEY] = value
        return records

    def test_the_key_and_its_text_are_the_ones_named_for_the_own_reader(self):
        # tpwaits/source.py and tpwaits/report.py own these; the next test ties the lab's copies to them.
        self.assertEqual(check.HANDLE_WALK_KEY, "handle_walk")
        self.assertEqual(check.HANDLE_WALK_TEXT, "one handle walk, no second walk to check it against")
        self.assertIn(check.HANDLE_WALK_KEY, check.HEADER_KEYS)

    def test_the_lab_copies_are_the_key_report_writes_and_the_text_source_owns(self):
        # The lab's script runs alone and cannot import the tool, so it keeps copies; this ties them. The key is
        # found the way report.py writes it, not written out: the one key the first line gains when the facts
        # are the own reader's, whose value is ONE_HANDLE_WALK.
        historical = made.build()
        historical[0] = dict(historical[0], handle_source="raw table walk, Volatility walk as cross-check")
        plugin = report.build(Facts(records=historical))["findings"][0]
        records = made.build()
        records[0] = dict(records[0], handle_source=OWN_HANDLE_SOURCE)
        own = report.build(Facts(records=records))["findings"][0]
        added = {key: own[key] for key in own if key not in plugin}
        self.assertEqual(added, {check.HANDLE_WALK_KEY: ONE_HANDLE_WALK})
        self.assertEqual(check.HANDLE_WALK_TEXT, ONE_HANDLE_WALK)

    def test_a_first_line_with_the_fixed_text_is_loaded_as_old_and_as_new_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            old = write(folder, "old.jsonl", self.with_walk(self.old))
            new = write(folder, "new.jsonl", self.with_walk(self.new))
            self.assertEqual(check.load(old)[0][check.HANDLE_WALK_KEY], check.HANDLE_WALK_TEXT)
            self.assertEqual(check.load_new(new)[0][check.HANDLE_WALK_KEY], check.HANDLE_WALK_TEXT)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = check.main(["--old-findings", old, "--new-findings", new])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("SAME-ROWS", out.getvalue())

    def test_any_other_value_is_refused_in_one_line_that_shows_none_of_it(self):
        for value in ("one handle walk", check.HANDLE_WALK_TEXT + " ", check.HANDLE_WALK_TEXT.upper(),
                      "MARKERzq 0xfffff80012345678", None, 1, True, [check.HANDLE_WALK_TEXT],
                      {"text": check.HANDLE_WALK_TEXT}):
            for as_old in (False, True):
                with tempfile.TemporaryDirectory() as folder:
                    bad = write(folder, "bad.jsonl", self.with_walk(self.old if as_old else self.new, value))
                    good = write(folder, "good.jsonl", self.new)
                    argv = ["--old-findings", bad, "--new-findings", good] if as_old else ["--new-findings", bad]
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = check.main(argv)
                    with self.assertRaises(check.NotTheToolsShape):
                        check.load(bad)
                self.assertEqual((code, out.getvalue()), (2, ""), value)
                self.assertEqual(err.getvalue().count("\n"), 1, err.getvalue())
                self.assertIn("could not read", err.getvalue())
                self.assertIn("line 1 has a handle_walk that is not the tool's text", err.getvalue())
                self.assertNotIn("MARKER", err.getvalue())
                self.assertNotIn("12345678", err.getvalue())

    def test_a_file_with_the_key_against_one_without_it_differs_in_the_header_by_its_name(self):
        for old, new in ((self.old, self.with_walk(self.new)), (self.with_walk(self.old), self.new)):
            same, lines = check.same_rows(old, new)
            self.assertFalse(same)
            self.assertIn("the header differs in: handle_walk", lines)
            self.assertEqual(lines[-1], "DIFFERENT")

    def test_nothing_else_about_the_check_changes_with_the_key(self):
        """The new findings' own checks (marked rows, the two facts, the order) read the same with the key."""
        self.assertEqual(check.report(self.old, self.new), check.report(self.with_walk(self.old), self.with_walk(self.new)))


if __name__ == "__main__":
    unittest.main()
