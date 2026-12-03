#!/usr/bin/env python3
"""The lab's "where do the callbacks lie" script, on made-up data. Run: python3 -I tests/test_a6_regions.py"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT
import test_report                                         # its scenario() has callbacks in files and outside

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a6_regions                                          # noqa: E402

from tpwaits import report                                # noqa: E402


class Regions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        records, _ = test_report.scenario(cls.tmp.name)
        cls.findings = test_report.findings_of(records)
        cls.verified = [r for r in cls.findings if r["record"] == "finding" and r["status"] == "armed_verified"]

    def test_every_verified_wait_is_counted_once(self):
        counted = a6_regions.regions(self.findings)
        self.assertEqual(counted["verified"], len(self.verified))
        self.assertGreater(counted["verified"], 0)
        self.assertEqual(sum(counted["by_kind"].values()), len(self.verified))
        self.assertEqual(sum(counted["by_file"].values()) + sum(counted["outside_files"].values()), len(self.verified))

    def test_a_callback_outside_every_file_is_listed_under_its_program(self):
        outside = [r for r in self.verified if r["action"]["callback_region"]["kind"] != "file"]
        self.assertTrue(outside, "the scenario should hold a verified wait whose callback is in private memory")
        counted = a6_regions.regions(self.findings)
        for row in outside:
            key = (a6_regions.base_name(row["process"]["name"]), row["action"]["callback_region"]["kind"])
            self.assertIn(key, counted["outside_files"])

    def test_the_functions_behind_the_helper_are_counted_too(self):
        findings = [dict(self.findings[0])] + [dict(r) for r in self.findings[1:]]
        row = next(r for r in findings if r.get("record") == "finding" and r["status"] == "armed_verified")
        row["action"] = dict(row["action"], behind={"callback_region": {"kind": "private_no_file"}})
        findings[0]["behind_helper"], findings[0]["read_first"] = {"older_wait_call": 1}, {"count": 1}
        counted = a6_regions.regions(findings)
        self.assertEqual(sum(counted["behind_outside"].values()), 1)
        printed = "\n".join(a6_regions.lines("x", counted))
        self.assertIn("waits made with the older call (the function behind Windows' helper is shown): 1", printed)
        self.assertIn("rows on the read-first list: 1", printed)

    def test_a_file_is_shown_by_the_last_part_of_its_path_in_lower_case(self):
        self.assertEqual(a6_regions.base_name("\\Windows\\System32\\NTDLL.DLL"), "ntdll.dll")
        self.assertEqual(a6_regions.base_name("\\wdt\\WDT2.EXE"), "wdt2.exe")
        self.assertEqual(a6_regions.base_name(None), "(no name)")

    def test_it_prints_no_address_and_no_folder_path(self):
        path = os.path.join(self.tmp.name, "run-x", "judge-findings.jsonl")
        os.makedirs(os.path.dirname(path))
        report.write(path, self.findings)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(a6_regions.main([path]), 0)
        printed = out.getvalue()
        self.assertTrue(printed.startswith("== run-x | "))
        self.assertNotIn("0x", printed)
        self.assertNotIn("\\", printed)

    def test_a_file_that_is_not_a_findings_file_is_refused(self):
        path = os.path.join(self.tmp.name, "other.jsonl")
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(json.dumps({"kind": "edge"}) + "\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(a6_regions.main([path]), 2)


if __name__ == "__main__":
    unittest.main()
