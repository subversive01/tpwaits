#!/usr/bin/env python3
"""Whose are the rows that carry a signal? Run: python3 -I tests/test_signal_owners.py"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT

sys.path.insert(0, os.path.join(ROOT, "lab"))
import signal_owners as check                                # noqa: E402

LIST = ('noise\r\nWDT-TRUTH {"kind":"meta","pid":700,"role":"parent"}\r\n[COM1] WDT-TRUTH {"kind":"wait","pid":704,"tp_wait":"0x1c2a3b4c5d0"}\r\n'
        'WDT-TRUTH {broken\r\nWDT-READY W\r\n')


def row(pid, name, signals):
    return {"record": "finding", "id": "%s-%d" % (name, len(signals)), "process": {"pid": pid, "name": name},
            "signals": [{"signal": s} for s in signals]}


FINDINGS = [{"record": "header"}, row(700, "powershell.exe", ["function_in_no_file"]),
            row(704, "powershell.exe", ["function_in_no_file", "named_function_as_callback"]),
            row(704, "powershell.exe", []), row(900, "svchost.exe", [])]


class Owners(unittest.TestCase):
    def run_on(self, findings, text=LIST):
        with tempfile.TemporaryDirectory() as folder:
            log, path = os.path.join(folder, "serial.log"), os.path.join(folder, "findings.jsonl")
            with open(log, "w", encoding="utf-8", newline="") as stream:
                stream.write(text)
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("".join(json.dumps(r) + "\n" for r in findings))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = check.main([log, path])
        return code, out.getvalue()

    def test_rows_in_the_lists_own_processes_are_the_test_programs(self):
        code, text = self.run_on(FINDINGS)
        self.assertEqual(code, 0)
        self.assertIn("processes in the run's list: 2 | rows with a signal: 2 | of those, in a process of the list: 2 "
                      '({"powershell.exe": 2}) | in any other process: 0 ({})', text)
        self.assertIn("ALL THE TEST PROGRAM'S", text)

    def test_a_row_with_a_signal_in_another_process_is_said_even_under_the_same_name(self):
        code, text = self.run_on(FINDINGS + [row(1234, "powershell.exe", ["function_in_no_file"]),
                                             row(900, "svchost.exe", ["named_function_as_callback"])])
        self.assertEqual(code, 1)
        self.assertIn('in any other process: 2 ({"powershell.exe": 1, "svchost.exe": 1})', text)
        self.assertIn("SOME ARE NOT THE TEST PROGRAM'S", text)

    def test_nothing_of_the_list_but_counts_is_printed(self):
        text = self.run_on(FINDINGS)[1]
        self.assertNotIn("0x", text)
        self.assertNotIn("tp_wait", text)
        self.assertNotIn("700", text)

    def test_files_that_cannot_be_used(self):
        self.assertEqual(self.run_on(FINDINGS, text="no list here\n")[0], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check.main(["nothing", "nothing"]), 2)
            self.assertEqual(check.main([]), 2)


if __name__ == "__main__":
    unittest.main()
