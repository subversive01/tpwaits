#!/usr/bin/env python3
"""The grade for blind runs of the harmless look-alike test program, on a made-up list and made-up rows.
Run: python3 -I tests/test_s_grade.py

The rows are written to be exactly right for the made-up list of tests/_look_alike.py; each test then spoils
one thing and the grade must say which. In that list, within each kind: item 0 is NtContinue with a plain
number, 1 an own function with a saved state, 2 an exported function of the program with random data,
3 private memory with zeros, 4 NtContinue with a saved state, 5 GetTickCount with a plain number.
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
from _look_alike import CAPTURE_MS, as_log, header, make_key, right_rows

sys.path.insert(0, os.path.join(ROOT, "lab"))
import s_grade as grader                                     # noqa: E402

KEY = make_key()
NAMED, STATE, NO_FILE = grader.NAMED, grader.STATE, grader.NO_FILE


def run(rows, key=KEY):
    items = {}
    for record in key:
        items.setdefault(record["kind"], []).append(record)
    return grader.grade(items, rows, CAPTURE_MS)


def spoil(row_id, change):
    rows = right_rows(KEY)
    change(next(r for r in rows if r["id"] == row_id))
    return run(rows)


def signal(row, name):
    return next(s for s in row["signals"] if s["signal"] == name)


def drop(row, name):
    row["signals"] = [s for s in row["signals"] if s["signal"] != name]


class Grade(unittest.TestCase):
    def test_rows_that_are_exactly_right_pass_every_grade(self):
        result = run(right_rows(KEY))
        self.assertEqual([result[n] for n in ("verdict", "found", "signals", "due", "names", "resume_names")], ["PASS"] * 6)
        detail = result["signal_detail"]
        self.assertEqual(detail["not_right"], {})
        self.assertEqual(detail["armed_items_checked"], sum(1 for r in KEY if r.get("state") == "armed"))
        self.assertEqual(detail["signals_the_list_calls_for"], detail["of_those_on_rows_with_nothing_wrong"])
        self.assertEqual(set(detail["signals_the_list_calls_for"]), {NAMED, STATE, NO_FILE})
        self.assertEqual(result["of_those_rows_the_signals_they_carry"], {})

    def test_a_signal_the_list_calls_for_and_the_row_lacks(self):
        result = spoil("oldwait-4", lambda row: drop(row, STATE))
        self.assertEqual((result["verdict"], result["found"], result["signals"]), ("FAIL", "PASS", "FAIL"))
        self.assertEqual(result["signal_detail"]["not_right"],
                         {"oldwait #4 (NtContinue, state)": ["argument_is_a_saved_processor_state is not shown"]})
        self.assertEqual(spoil("tptimer-0", lambda row: drop(row, NAMED))["signals"], "FAIL")
        self.assertEqual(spoil("wait-3", lambda row: drop(row, NO_FILE))["signals"], "FAIL")

    def test_a_signal_the_list_does_not_call_for(self):
        def on_a_decoy(row):                                    # tqtimer 2: random bytes the size of a saved state
            row["signals"].append({"signal": STATE, "resumes_at": "0x1", "stack": "0x2", "flags": "0x3", "resumes_in": {}})
        result = spoil("tqtimer-2", on_a_decoy)
        self.assertEqual(result["signals"], "FAIL")
        self.assertEqual(result["signal_detail"]["not_right"]["tqtimer #2 (Wdt5CallbackA, data/random)"],
                         ["argument_is_a_saved_processor_state is shown, and the list does not call for it"])
        result = spoil("wait-1", lambda row: row["signals"].append({"signal": NO_FILE}))     # an own function
        self.assertIn("function_in_no_file is shown, and the list does not call for it",
                      result["signal_detail"]["not_right"]["wait #1 (own, state)"])
        result = spoil("wait-1", lambda row: row["signals"].append({"signal": NAMED, "file": "wdt5.exe", "function": "X"}))
        self.assertEqual(result["signals"], "FAIL")

    def test_a_named_function_must_be_the_lists_and_in_its_file(self):
        result = spoil("tptimer-0", lambda row: signal(row, NAMED).update(function="NtClose"))
        self.assertIn("the named function is NtClose, the list says NtContinue",
                      result["signal_detail"]["not_right"]["tptimer #0 (NtContinue, value)"])
        result = spoil("tptimer-0", lambda row: signal(row, NAMED).update(function="ZwContinue", function_also=["NtContinue"]))
        self.assertEqual(result["signals"], "PASS")              # two names for one function: either may come first
        result = spoil("tptimer-5", lambda row: signal(row, NAMED).update(file="kernelbase.dll"))
        self.assertIn("the function's file is kernelbase.dll, the list says kernel32.dll",
                      result["signal_detail"]["not_right"]["tptimer #5 (GetTickCount, value)"])

    def test_a_known_use_is_claimed_for_ntcontinue_and_for_nothing_else(self):
        result = spoil("wait-0", lambda row: signal(row, NAMED).update(known_use=None))
        self.assertIn("a publicly described hostile use is not mentioned for NtContinue",
                      result["signal_detail"]["not_right"]["wait #0 (NtContinue, value)"])
        result = spoil("wait-5", lambda row: signal(row, NAMED).update(known_use="something"))
        self.assertIn("a publicly described hostile use is claimed for GetTickCount",
                      result["signal_detail"]["not_right"]["wait #5 (GetTickCount, value)"])
        result = spoil("wait-2", lambda row: signal(row, NAMED).update(known_use="something"))
        self.assertEqual(result["signals"], "FAIL")              # nor for the program's own exported function

    def test_a_saved_state_must_say_what_the_list_put_in_it(self):
        for field, said in (("resumes_at", "it resumes at another address than the list's"),
                            ("stack", "its stack is another address than the list's"),
                            ("flags", "its flags are not the list's")):
            result = spoil("tptimer-1", lambda row, field=field: signal(row, STATE).update({field: "0x1234"}))
            self.assertEqual(result["signal_detail"]["not_right"], {"tptimer #1 (own, state)": [said]})
        result = spoil("tptimer-1", lambda row: signal(row, STATE)["resumes_in"].update(file="\\x\\ntdll.dll"))
        self.assertIn("it resumes in ntdll.dll, the list says kernel32.dll", result["signal_detail"]["not_right"]["tptimer #1 (own, state)"])

    def test_the_name_of_the_place_it_resumes_at_is_reported_apart(self):
        result = spoil("tptimer-1", lambda row: signal(row, STATE)["resumes_in"].update(function="AnotherName"))
        self.assertEqual((result["verdict"], result["signals"], result["resume_names"]), ("PASS", "PASS", "FAIL"))
        self.assertEqual(len(result["resume_name_detail"]["not_named_as_the_list_does"]), 1)

    def test_an_item_without_its_row_fails_found_and_is_not_graded_for_signals(self):
        rows = [r for r in right_rows(KEY) if r["id"] != "wait-4"]
        result = run(rows)
        self.assertEqual((result["verdict"], result["found"], result["signals"]), ("FAIL", "FAIL", "PASS"))
        self.assertEqual(result["signal_detail"]["armed_items_without_their_one_row"], ["wait #4 (NtContinue, state)"])

    def test_an_idle_item_shown_as_armed_fails_found(self):
        idle = next(r for r in KEY if r["kind"] == "tptimer" and r["state"] == "cancelled")
        rows = right_rows([dict(idle, state="armed") if r is idle else r for r in KEY])
        self.assertEqual(run(rows)["found"], "FAIL")

    def test_a_row_about_no_item_that_carries_a_signal_is_counted_not_graded(self):
        rows = right_rows(KEY)
        extra = copy.deepcopy(next(r for r in rows if r["id"] == "tptimer-0"))
        extra["id"], extra["action"]["record"] = "windows-own", "0x77770000"
        result = run(rows + [extra])
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["of_those_rows_the_signals_they_carry"], {NAMED: 1})

    def test_what_the_run_drew_is_printed(self):
        drew = run(right_rows(KEY))["what_this_run_drew"]
        self.assertEqual(set(drew["armed_by_callback_kind"]), {"own", "own_export", "system", "private"})
        self.assertEqual(set(drew["armed_by_context_kind"]), {"value", "state", "data/random", "data/zero"})
        self.assertGreater(drew["idle"], 0)

    def test_the_script_reads_its_files_and_prints_no_address(self):
        with tempfile.TemporaryDirectory() as folder:
            truth, findings = os.path.join(folder, "serial.log"), os.path.join(folder, "findings.jsonl")
            with open(truth, "w", encoding="utf-8", newline="") as stream:
                stream.write(as_log(KEY))
            with open(findings, "w", encoding="utf-8") as stream:
                stream.write("".join(json.dumps(r) + "\n" for r in [header()] + right_rows(KEY)))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(grader.main(["--truth", truth, "--findings", findings]), 0)
            result = json.loads(out.getvalue())
            self.assertEqual((result["verdict"], result["due"]), ("PASS", "PASS"))
            self.assertIn("by the capture's own clock", result["due_times"]["rule"])
            self.assertIsNone(re.search(r"0x[0-9a-fA-F]{5,}", out.getvalue()))
            with open(findings, "w", encoding="utf-8") as stream:
                stream.write("".join(json.dumps(r) + "\n" for r in [header()] + right_rows(KEY)[1:]))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(grader.main(["--truth", truth, "--findings", findings]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(grader.main(["--truth", truth, "--findings", os.path.join(folder, "nothing")]), 2)


if __name__ == "__main__":
    unittest.main()
