#!/usr/bin/env python3
"""The count of signals on a capture of an honest machine. Run: python3 -I tests/test_noise_count.py"""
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
import noise_count as check                                  # noqa: E402

from tpwaits import signals                                  # noqa: E402

KERNEL32 = {"kind": "file", "file": "\\Windows\\System32\\kernel32.dll", "offset": "0x1000"}


def row(pid, name, status="armed_verified", region=KERNEL32, marks=(), reason="both_sides_agree", behind=None, kind="wait"):
    action = {"callback": "0x7ff800001000" if region else None, "callback_region": region or {"kind": "not_read"}}
    if behind:
        action["behind"] = {"callback": "0x7ff800002000", "callback_region": behind}
    return {"record": "finding", "id": "%s-%s-%d" % (pid, name, id(action)), "kind": kind, "status": status, "reason": reason,
            "process": {"pid": pid, "name": name}, "action": action, "signals": [{"signal": mark} for mark in marks]}


def capture(*rows, programs=None):
    names = programs or sorted({(r["process"]["pid"], r["process"]["name"]) for r in rows})
    return ([{"record": "header", "handle_inventory": {"complete": True}}]
            + [{"record": "process", "pid": pid, "name": name} for pid, name in names] + list(rows))


class Count(unittest.TestCase):
    def test_the_made_up_capture(self):
        counted = check.count(copy.deepcopy(made.FINDINGS))
        self.assertEqual((counted["programs"], counted["rows"], counted["could"], counted["marked"]), (1, 17, 16, 6))
        self.assertEqual(counted["by_program"], {"service.exe": {"processes": 1, "rows": 17, "could": 16, "marked": 6}})
        self.assertEqual(counted["by_memory"], {"file": 15, "private_no_file": 1})
        self.assertEqual(counted["by_file"], {"kernel32.dll": 14, "ntdll.dll": 1})
        self.assertEqual(counted["by_signal"], {"argument_is_a_saved_processor_state": 4, "function_in_no_file": 1,
                                                "named_function_as_callback": 2})
        self.assertEqual(counted["reading"], "FEW")
        self.assertTrue(counted["handle_count_complete"])

    def test_the_states_that_can_carry_a_signal_are_the_tools_own(self):
        self.assertEqual(check.ARMED, signals.ARMED)
        self.assertEqual(check.NO_FILE, signals.NO_FILE)

    def test_its_copied_helpers_answer_as_the_ones_they_were_copied_from(self):
        import signals_check as first
        regions = [None, {"kind": "private_no_file"}, {"kind": "file", "file": "\\Windows\\System32\\NTDLL.dll", "function": "A"},
                   {"kind": "file", "file": "C:/x/y.DLL", "offset": "0x10", "nearest_function_before": {"name": "B", "offset": "0x4"}},
                   {"kind": "file", "file": "\\a\\b.exe\\", "offset": "0x20"}, {"kind": "file", "file": None, "offset": "0x1"}]
        for region in regions:
            self.assertEqual(check.place(region), first.place(region), region)
        for path in (None, "", "a", "\\a\\B.dll", "c:/d/E.EXE", "\\a\\b\\"):
            self.assertEqual(check.base_name(path), first.base_name(path), path)
        self.assertEqual(check.SHOWN, 60)
        many = check.Counter({"f%03d" % n: 200 - n for n in range(check.SHOWN + 3)})
        text = check.as_text(many)
        self.assertTrue(text.endswith(" | and 3 more"), text)
        self.assertEqual(len(json.loads(text.split(" | and")[0])), check.SHOWN)
        self.assertEqual(check.as_text(check.Counter({"b": 1, "a": 1, "c": 5})), '{"c": 5, "a": 1, "b": 1}')

    def test_programs_are_counted_by_name_and_a_program_with_no_row_is_still_a_program(self):
        counted = check.count(capture(row(4, "svchost.exe"), row(8, "svchost.exe", marks=["named_function_as_callback"]),
                                      row(8, "svchost.exe", status="not_armed", region=None, reason="idle"),
                                      row(12, "w3wp.exe"),
                                      programs=[(4, "svchost.exe"), (8, "svchost.exe"), (12, "w3wp.exe"), (16, "dns.exe")]))
        self.assertEqual(counted["programs"], 4)
        self.assertEqual(counted["by_program"]["svchost.exe"], {"processes": 2, "rows": 3, "could": 2, "marked": 1})
        self.assertEqual(counted["by_program"]["dns.exe"], {"processes": 1, "rows": 0, "could": 0, "marked": 0})
        self.assertEqual(counted["by_program_and_file"], {"svchost.exe: kernel32.dll": 2, "w3wp.exe: kernel32.dll": 1})

    def test_the_function_counted_is_the_one_behind_windows_helper_where_one_is_shown(self):
        behind = {"kind": "file", "file": "\\Windows\\System32\\inetsrv\\iiscore.dll", "offset": "0x10"}
        counted = check.count(capture(row(12, "w3wp.exe", behind=behind)))
        self.assertEqual(counted["by_file"], {"iiscore.dll": 1})

    def test_a_row_that_is_not_armed_or_shows_no_function_cannot_carry_a_signal(self):
        counted = check.count(capture(row(4, "a.exe", status="armed_unverified"), row(4, "a.exe", region=None),
                                      row(4, "a.exe", status="armed_program_side", kind="timer")))
        self.assertEqual((counted["rows"], counted["could"]), (3, 1))

    def test_the_reading_goes_by_the_number_of_rows_with_a_signal(self):
        def reading(number):
            rows = [row(4, "a.exe", marks=["function_in_no_file"]) for _ in range(number)] + [row(4, "a.exe")]
            return check.count(capture(*rows))["reading"]
        self.assertEqual([reading(n) for n in (0, 1, 10, 11, 100, 101)], ["NONE", "FEW", "FEW", "SOME", "SOME", "MANY"])

    def test_a_verified_row_whose_function_lies_in_no_listed_region_and_a_row_with_no_reason_are_counted(self):
        nowhere = {"kind": "not_listed"}
        counted = check.count(capture(row(4, "a.exe", region=nowhere, marks=["function_in_no_file"]),
                                      row(4, "a.exe", behind=nowhere), row(4, "a.exe", reason=None),
                                      row(4, "a.exe", status="armed_program_side", region=nowhere, kind="timer")))
        self.assertEqual(counted["verified_in_no_listed_region"], 2)
        self.assertEqual(counted["rows_with_no_reason"], 1)
        self.assertFalse(counted["sane"])
        self.assertTrue(check.count(capture(row(4, "a.exe")))["sane"])
        self.assertFalse(check.count(capture(row(4, "a.exe", reason=None)))["sane"])
        self.assertFalse(check.count(capture(row(4, "a.exe", region=nowhere)))["sane"])

    def test_an_incomplete_handle_count_is_said_and_only_true_counts_as_complete(self):
        findings = capture(row(4, "a.exe"))
        findings[0]["handle_inventory"] = {"complete": "yes"}
        self.assertFalse(check.count(findings)["handle_count_complete"])

    def test_each_row_with_a_signal_gets_one_line_with_no_address_in_it(self):
        text = "\n".join(check.lines(check.count(copy.deepcopy(made.FINDINGS))))
        self.assertIn("service.exe | wait, armed_verified | named_function_as_callback + argument_is_a_saved_processor_state | "
                      "ntdll.dll!NtContinue | known use: yes", text)
        self.assertIn("service.exe | wait, armed_verified | function_in_no_file | private_no_file", text)
        self.assertEqual(text.count("service.exe | "), 6)
        self.assertIsNone(re.search(r"0x[0-9a-f]{6,}", text), text)
        self.assertIn("ROWS OF THIS CAPTURE WITH A SIGNAL: 6 (FEW)", text)

    def test_more_rows_with_a_signal_than_are_listed_is_said(self):
        rows = [row(4, "a.exe", marks=["function_in_no_file"]) for _ in range(check.LISTED + 5)]
        text = "\n".join(check.lines(check.count(capture(*rows))))
        self.assertIn("and 5 more rows with a signal, not listed", text)
        self.assertEqual(text.count("a.exe | wait"), check.LISTED)


class CommandLine(unittest.TestCase):
    def run_on(self, findings):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "findings.jsonl")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(findings if isinstance(findings, str) else "".join(json.dumps(r) + "\n" for r in findings))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = check.main([path])
            return code, out.getvalue(), err.getvalue()

    def test_it_prints_the_counts_and_ends_with_the_reading(self):
        code, out, _ = self.run_on(copy.deepcopy(made.FINDINGS))
        self.assertEqual(code, 0)
        self.assertEqual(out.strip().splitlines()[-1], "ROWS OF THIS CAPTURE WITH A SIGNAL: 6 (FEW)")
        self.assertIn("SANE: yes", out)

    def test_a_capture_that_is_not_sane_gives_exit_code_1(self):
        code, out, _ = self.run_on(capture(row(4, "a.exe", region={"kind": "not_listed"})))
        self.assertEqual(code, 1)
        self.assertIn("SANE: NO", out)

    def test_a_file_that_is_not_a_findings_file_is_refused(self):
        for text in ("", "not json\n", json.dumps({"record": "finding"}) + "\n"):
            code, out, err = self.run_on(text)
            self.assertEqual((code, out), (2, ""), text)
            self.assertIn("refused", err)
        self.assertEqual(check.main([]), 2)


if __name__ == "__main__":
    unittest.main()
