#!/usr/bin/env python3
"""The lab's check of kit v9 against kit v8, on the made-up capture of tests/test_signals.py.
Run: python3 -I tests/test_signals_check.py

"What kit v8 gave" is made from what the tool gives now by taking the signals out again: the list on each row,
the end of its sentence, and the header's count.
"""
import contextlib
import copy
import io
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT
import test_signals as made                                 # noqa: E402  its made-up capture, with every signal in it

sys.path.insert(0, os.path.join(ROOT, "lab"))
import signals_check as check                                 # noqa: E402


def as_kit_v8(findings):
    old = []
    for record in copy.deepcopy(findings):
        if record["record"] == "header":
            del record["signals"]
            record.update(schema=4, tool="tpwaits 0.6.0")
        elif record["record"] == "finding":
            record = check.without_signals(record)
        old.append(record)
    return old


class Check(unittest.TestCase):
    def setUp(self):
        self.new = copy.deepcopy(made.FINDINGS)
        self.old = as_kit_v8(self.new)

    def test_the_signals_are_the_only_thing_that_is_new(self):
        same, lines = check.same_rows(self.old, self.new)
        self.assertTrue(same, lines)
        self.assertIn("schema 4 -> %d | tool tpwaits 0.6.0 -> " % made.FINDINGS[0]["schema"], lines[0])
        self.assertEqual(lines[-1], "SAME-ROWS")

    def test_a_changed_status_a_missing_row_and_a_changed_program_line_are_each_caught(self):
        row = next(r for r in self.new if r["record"] == "finding")
        row["status"] = "unknown"
        same, lines = check.same_rows(self.old, self.new)
        self.assertFalse(same)
        self.assertIn('rows that differ, by the part that differs: {"status": 1}', lines)
        self.assertEqual(lines[-1], "DIFFERENT")
        gone = [r for r in made.FINDINGS if r is not next(x for x in made.FINDINGS if x["record"] == "finding")]
        self.assertIn("rows only in the old findings: 1 | only in the new: 0", check.same_rows(self.old, gone)[1])
        changed = copy.deepcopy(made.FINDINGS)
        next(r for r in changed if r["record"] == "process")["statement"] = "something else"
        self.assertIn("the programs' lines differ", check.same_rows(self.old, changed)[1])

    def test_the_header_may_differ_only_in_what_is_new(self):
        changed = copy.deepcopy(made.FINDINGS)
        changed[0]["capture_taken"] = "running"
        same, lines = check.same_rows(self.old, changed)
        self.assertFalse(same)
        self.assertIn("the header differs in: capture_taken", lines)

    def test_a_sentence_that_changed_before_its_signal_is_caught(self):
        row = next(r for r in self.new if r["record"] == "finding" and r["signals"])
        row["sentence"] = "Something else." + row["sentence"]
        self.assertFalse(check.same_rows(self.old, self.new)[0])

    def test_a_new_row_without_a_signals_list_is_caught(self):
        del next(r for r in self.new if r["record"] == "finding")["signals"]
        self.assertIn("new rows without a signals list: 1", check.same_rows(self.old, self.new)[1])

    def test_the_signals_are_counted_without_an_address(self):
        text = "\n".join(check.signals_block(self.new))
        self.assertIn("rows with a signal: 6 of ", text)
        self.assertIn("the header says 6 | saved processor states the reader found: 5, set aside: 1", text)
        self.assertIn('"argument_is_a_saved_processor_state": 4', text)
        self.assertIn('function_in_no_file, by program: {"service.exe": 1}', text)
        self.assertIn('"service.exe: ntdll.dll!NtContinue": 1', text)
        self.assertIn('"service.exe: kernel32.dll!Plain": 1', text)
        self.assertIn('a function with a publicly described hostile use: {"service.exe: ntdll.dll!NtContinue": 1}', text)
        self.assertIn('"service.exe: kernel32.dll!ResumeHere (stack in private_no_file)": 2', text)
        self.assertIn('"service.exe: kernel32.dll!ResumeHere+0x10 (stack in private_no_file)": 1', text)
        self.assertIn('rows by how many signals they carry: {"1": 5, "2": 1}', text)
        self.assertIsNone(re.search(r"0x[0-9a-fA-F]{5,}", text))

    def test_the_whole_script_and_its_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            def write(name, records):
                path = os.path.join(folder, name)
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write("".join(json.dumps(record) + "\n" for record in records))
                return path
            old, new = write("old", self.old), write("new", self.new)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(check.main(["--old-findings", old, "--new-findings", new]), 0)
            self.assertIn("1. rows", out.getvalue())
            self.assertIn("2. the signals", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(["--old-findings", new, "--new-findings", new]), 1)
            alone = io.StringIO()
            with contextlib.redirect_stdout(alone):
                self.assertEqual(check.main(["--new-findings", new]), 0)       # no earlier kit read this capture
            self.assertIn("not compared: no earlier findings given", alone.getvalue())
            self.assertIn("rows with a signal: 6 of ", alone.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check.main(["--old-findings", old, "--new-findings", os.path.join(folder, "nothing")]), 2)


if __name__ == "__main__":
    unittest.main()
