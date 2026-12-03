#!/usr/bin/env python3
"""The lab's check of kit v7 against kit v6, on a made-up capture. Run: python3 -I tests/test_a14_names.py

"What kit v6 wrote" is made from what the reader writes now with the lines that name functions taken out.
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end
import test_plugin as made                                  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a14_names as check                                   # noqa: E402

from tpwaits import report                                  # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402


def readings():
    kernel, user, proc = made.capture(timer=True)
    made.timer_queue(kernel, user, proc)
    made.map_image(user, made.K32, made.module_image((("FirstFunction", 0x1000), ("TimerFunction", 0x2010))))
    new = made.run_reader(kernel, user, [proc])[1]
    old = with_end([r for r in new if r["kind"] not in ("export", "exports_not_read")])
    build = lambda records: report.build(Facts(records=records))["findings"]
    return build(old), build(new), new


class Check(unittest.TestCase):
    def setUp(self):
        self.old, self.new, self.facts = readings()

    def test_the_names_are_set_aside_and_every_row_is_otherwise_the_same(self):
        named = [r for r in self.new if r.get("record") == "finding" and r["action"]["callback_region"].get("function")]
        self.assertGreater(len(named), 1)                   # there is something to set aside: a wait and a timer
        same, lines = check.same_rows(self.old, self.new)
        self.assertTrue(same, lines)
        self.assertTrue(lines[1].startswith("SAME-ROWS"))

    def test_a_changed_status_callback_or_check_is_caught(self):
        for change in (lambda r: r.update(status="not_armed"), lambda r: r["action"].update(callback="0x1"),
                       lambda r: r["checks"].update(wait_names_this_packet="fail"),
                       lambda r: r["action"]["callback_region"].update(offset="0x9")):
            old, new, _ = readings()
            change(next(r for r in new if r.get("record") == "finding" and r["kind"] == "wait"))
            self.assertFalse(check.same_rows(old, new)[0])

    def test_on_timer_rows_only_the_mark_check_and_the_clock_may_differ(self):
        old, new, _ = readings()
        timer = next(r for r in new if r.get("record") == "finding" and r["kind"] == "timer")
        timer["checks"]["armed_mark"] = "fail"
        timer["trigger"]["due_clock"] = "wall_clock"
        self.assertTrue(check.same_rows(old, new)[0])
        timer["trigger"]["due_in_seconds"] = 5
        self.assertFalse(check.same_rows(old, new)[0])

    def test_a_missing_row_and_a_changed_count_are_caught(self):
        gone = next(r for r in self.new if r.get("record") == "finding")
        same, lines = check.same_rows(self.old, [r for r in self.new if r is not gone])
        self.assertFalse(same)
        self.assertIn("rows only in the old findings", lines[1])
        old, new, _ = readings()
        next(r for r in new if r.get("record") == "process")["counts"]["armed_verified"] += 1
        self.assertFalse(check.same_rows(old, new)[0])

    def test_the_names_are_counted_without_an_address(self):
        text = "\n".join(check.names_block(self.new, self.facts))
        self.assertIn("waits, named: the very start of an exported function", text)
        self.assertIn("waits, not named: past the start of an exported function", text)
        self.assertIn("kernel32.dll!FirstFunction", text)
        self.assertIn("kernel32.dll!TimerFunction", text)                # a timer's callback, named too
        self.assertIn("files whose list was not read: 1,", text)         # the made-up ntdll.dll is not in the capture
        self.assertIn('by how many programs\' views were tried: {"1": 1}', text)
        self.assertIn("ntdll.dll 1", text)
        self.assertIsNone(re.search(r"0x[0-9a-fA-F]{6,}", text))

    def test_the_whole_script_and_its_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            def write(name, records):
                path = os.path.join(folder, name)
                with open(path, "w") as stream:
                    stream.write("".join(json.dumps(r) + "\n" for r in records))
                return path
            argv = ["--old-findings", write("a", self.old), "--new-findings", write("b", self.new), "--new-facts", write("c", self.facts)]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main(argv), 0)
            self.assertIn("1. rows", out.getvalue())
            self.assertIn("2. the names", out.getvalue())
            spoiled = [dict(r, status="unknown") if r.get("record") == "finding" and r["kind"] == "wait" else r for r in self.new]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(argv[:2] + ["--new-findings", write("d", spoiled)] + argv[4:]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check.main(argv[:4] + ["--new-facts", os.path.join(folder, "none")]), 2)


if __name__ == "__main__":
    unittest.main()
