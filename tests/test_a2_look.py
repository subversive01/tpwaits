#!/usr/bin/env python3
"""The lab's "who is behind these rows" script, on made-up data. Run: python3 -I tests/test_a2_look.py

The script may print program names, object type names, reason names and numbers. It must never print an
address, and it must count every row of a chosen reason exactly once.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT
import test_report                                         # its scenario() holds a case for every reason

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a2_look                                             # noqa: E402

from tpwaits import report                                # noqa: E402


class Look(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        records, _ = test_report.scenario(cls.tmp.name)
        cls.findings = test_report.findings_of(records)
        cls.rows = [record for record in cls.findings if record["record"] == "finding"]
        cls.names = {record["pid"]: record["name"] for record in cls.findings if record["record"] == "process"}

    def run_script(self, *reasons):
        """Write the findings to a file, run the script on it, and return (exit code, what it printed)."""
        path = os.path.join(self.tmp.name, "findings.jsonl")
        report.write(path, self.findings)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2_look.main([path] + list(reasons))
        return code, out.getvalue() + err.getvalue()

    def test_every_row_of_a_chosen_reason_is_counted_once(self):
        every_reason = sorted({row["reason"] for row in self.rows})
        looked = a2_look.look(self.findings, every_reason)
        for reason in every_reason:
            expected = sum(1 for row in self.rows if row["reason"] == reason)
            self.assertEqual(looked["by_reason"][reason]["rows"], expected, reason)
            self.assertEqual(sum(looked["by_reason"][reason]["groups"].values()), expected, reason)

    def test_the_holder_of_a_packet_handle_is_shown_by_program_name(self):
        looked = a2_look.look(self.findings, ["packet_handle_held_by_another_program"])
        holders = {held_by for (_, _, held_by) in looked["by_reason"]["packet_handle_held_by_another_program"]["groups"]}
        # The scenario has one such wait whose handle sits in program 924, and one shared by 4 and 964.
        self.assertIn(self.names[924], holders)
        self.assertTrue(any(self.names[964] in held_by and "+" in held_by for held_by in holders), holders)

    def test_a_row_with_no_holder_shows_a_dash(self):
        looked = a2_look.look(self.findings, ["both_sides_agree"])
        self.assertEqual({held_by for (_, _, held_by) in looked["by_reason"]["both_sides_agree"]["groups"]}, {"-"})

    def test_a_reason_with_no_rows_is_printed_as_zero(self):
        code, printed = self.run_script("no_such_reason")
        self.assertEqual(code, 0)
        self.assertIn("no_such_reason: 0 rows\n", printed)

    def test_with_no_reason_named_the_default_reasons_are_shown(self):
        code, printed = self.run_script()
        self.assertEqual(code, 0)
        for reason in a2_look.DEFAULT_REASONS:
            self.assertIn(reason + ": ", printed)
        self.assertTrue(printed.startswith("identity: "))

    def test_it_prints_no_address_and_no_program_number(self):
        """Names and counts only. A program number would let a reader tie a row to one process of a capture."""
        every_reason = sorted({row["reason"] for row in self.rows})
        _, printed = self.run_script(*every_reason)
        self.assertNotIn("0x", printed)
        body = "\n".join(line for line in printed.splitlines() if line.startswith("  "))
        for pid in self.names:
            if pid > 99:                      # small numbers also occur as counts
                self.assertNotIn(" %d " % pid, body)
                self.assertNotIn("%d+" % pid, body)

    def test_a_file_that_is_not_a_findings_file_is_refused(self):
        path = os.path.join(self.tmp.name, "other.jsonl")
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(json.dumps({"kind": "edge"}) + "\n")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2_look.main([path])
        self.assertEqual(code, 2)
        self.assertIn("refused", err.getvalue())


if __name__ == "__main__":
    unittest.main()
