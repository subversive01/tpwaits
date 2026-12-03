#!/usr/bin/env python3
"""The lab's counting script for a blind run, on made-up data. Run: python3 -I tests/test_v0_counts.py

The script's one line that matters most is "handle count complete": a blind run is void when it says False
(design/VALIDATION.md, rule 8), and the operator decides that before the answer key is opened.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, as_format_4, big_world, read, with_end

sys.path.insert(0, os.path.join(ROOT, "lab"))
import v0_counts                                           # noqa: E402

from tpwaits import layout as layouts, report             # noqa: E402
from tpwaits.facts import Facts                            # noqa: E402

LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]


class Counts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path, _ = big_world(LAYOUTS["lab_shape"]).write(self.tmp.name, "w")
        self.records = as_format_4(read(path))

    def findings(self, records):
        return report.build(Facts(records=with_end(records)), known=LAB)["findings"]

    def run_script(self, findings):
        """Write the findings to a file, run the script on it, and return (exit code, what it printed)."""
        path = os.path.join(self.tmp.name, "findings.jsonl")
        report.write(path, findings)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = v0_counts.main([path])
        return code, out.getvalue() + err.getvalue()

    def test_every_row_is_counted_once_by_status_and_once_by_reason(self):
        findings = self.findings(self.records)
        rows = [record for record in findings if record["record"] == "finding"]
        counted = v0_counts.counts(findings)
        self.assertTrue(rows)
        self.assertEqual(sum(counted["rows_by_status"].values()), len(rows))
        self.assertEqual(sum(counted["rows_by_reason"].values()), len(rows))
        self.assertEqual(sum(counted["programs_by_statement"].values()),
                         sum(1 for record in findings if record["record"] == "process"))

    def test_a_complete_handle_count_is_said_in_one_plain_line(self):
        code, printed = self.run_script(self.findings(self.records))
        self.assertEqual(code, 0)
        self.assertIn("handle count complete: True\n", printed)
        self.assertIn("layout: evidence ", printed)
        self.assertIn("capture_gaps: []", printed)

    def test_an_incomplete_handle_count_is_said_and_never_called_complete(self):
        records = [dict(record, complete=False) if record["kind"] == "inventory" else record
                   for record in self.records if record["kind"] != "end"]
        code, printed = self.run_script(self.findings(records))
        self.assertEqual(code, 0)
        self.assertIn("handle count complete: False\n", printed)
        self.assertNotIn("handle count complete: True", printed)

    def test_only_the_value_true_counts_as_complete(self):
        findings = self.findings(self.records)
        for odd in ("true", 1, None, "yes"):
            findings[0]["handle_inventory"] = dict(findings[0]["handle_inventory"], complete=odd)
            self.assertFalse(v0_counts.counts(findings)["handle_count_complete"], odd)
        del findings[0]["handle_inventory"]
        self.assertFalse(v0_counts.counts(findings)["handle_count_complete"])

    def test_it_prints_names_and_numbers_only(self):
        """Nothing read from memory may reach the channel: no address, no object name, no program name."""
        findings = self.findings(self.records)
        _, printed = self.run_script(findings)
        self.assertNotIn("0x", printed)
        for record in findings:
            if record["record"] == "process" and record.get("name"):
                self.assertNotIn(record["name"], printed)

    def test_a_file_that_is_not_a_findings_file_is_refused(self):
        path = os.path.join(self.tmp.name, "other.jsonl")
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(json.dumps({"kind": "edge"}) + "\n")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = v0_counts.main([path])
        self.assertEqual(code, 2)
        self.assertIn("refused", err.getvalue())
        self.assertNotIn("handle count complete", out.getvalue())


if __name__ == "__main__":
    unittest.main()
