#!/usr/bin/env python3
"""The made-up sample: the tool must give exactly the kept findings for the kept facts file.

Run: python3 -I tests/test_example.py

This is the check a user can do by hand (README, "Try it without a capture"). Both files are invented.
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tpwaits import cli                                   # noqa: E402

FACTS = os.path.join(ROOT, "examples", "made-up-facts.jsonl")
FINDINGS = os.path.join(ROOT, "examples", "expected-findings.jsonl")


class Sample(unittest.TestCase):
    def judge(self, *more):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["judge", FACTS, *more])
        return code, out.getvalue()

    def test_the_tool_writes_the_kept_findings_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as folder:
            mine = os.path.join(folder, "mine.jsonl")
            code, _ = self.judge("--out", mine, "--quiet")
            self.assertEqual(code, 0)
            with open(mine, "rb") as got, open(FINDINGS, "rb") as kept:
                self.assertEqual(got.read(), kept.read())

    def test_the_sample_shows_a_confirmed_layout_and_rows_to_read_first(self):
        code, said = self.judge("--summary")
        self.assertEqual(code, 0)
        self.assertIn("layout: confirmed_on_this_capture", said)
        self.assertIn("SIGNALS:", said)
        self.assertIn("function_in_no_file", said)


if __name__ == "__main__":
    unittest.main()
