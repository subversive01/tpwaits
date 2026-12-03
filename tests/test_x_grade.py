#!/usr/bin/env python3
"""The grade for blind runs of the randomised coverage test program, on a made-up list and made-up rows.
Run: python3 -I tests/test_x_grade.py

The made-up run: two waits (one armed, one disarmed), three older-call waits (armed, armed with a time-out,
fired once), three thread-pool timers (armed, armed with a wall-clock due time, disarmed late) and three
timer-queue timers (armed, deleted, and an armed one that was given the deleted one's address). The tool's
rows are written to be exactly right; each test then spoils one thing and the grade must say which.
"""
import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT

sys.path.insert(0, os.path.join(ROOT, "lab"))
import x_grade as grader                                    # noqa: E402

PID = 4242
READY = 100000                                              # the tick count when the list was written


def item(kind, index, state, address, callback, context, **more):
    record = {"kind": kind, "pid": PID, "index": index, "state": state, grader.ADDRESS[kind]: hex(address),
              "callback": hex(callback), "callback_kind": "module", "callback_name": None, "context": hex(context),
              "due_ms": grader.NO_TIMEOUT, "period_ms": 0, "window_ms": 0, "absolute": False, "set_tick_ms": 0, "fired": 0}
    record.update(more)
    return record


TRUTH = [
    {"kind": "meta", "pid": PID, "run": "X", "seed": 77, "ready_tick_ms": READY},
    item("wait", 0, "armed", 0x1000, 0xA1, 0xC1, arm_handle="0x10", callback_name="Wdt4WaitCallbackA"),
    item("wait", 1, "disarmed", 0x1400, 0xA2, 0xC2, arm_handle="0x14"),
    item("oldwait", 0, "armed", 0x2000, 0xB1, 0xD1, arm_handle="0x20", callback_name="Wdt4OlderWaitCallbackB"),
    item("oldwait", 1, "armed_timeout", 0x2400, 0xB2, 0xD2, arm_handle="0x24", due_ms=7200000, set_tick_ms=READY - 4000),
    item("oldwait", 2, "fired_once", 0x2800, 0xB3, 0xD3, arm_handle="0x28", fired=1),
    item("tptimer", 0, "armed", 0x3000, 0xE1, 0xF1, due_ms=3600000, set_tick_ms=READY - 10000, callback_name="GetTickCount",
         callback_kind="system"),
    item("tptimer", 1, "armed_set_again", 0x3400, 0xE2, 0xF2, due_ms=7200000, set_tick_ms=READY - 2000, absolute=True, window_ms=30000),
    item("tptimer", 2, "disarmed_late", 0x3800, 0xE3, 0xF3, due_ms=7200000, set_tick_ms=READY - 2000),
    item("tqtimer", 0, "armed", 0x4000, 0x91, 0x81, due_ms=3600000, set_tick_ms=READY - 6000, callback_name="Wdt4QueueTimerCallbackA"),
    item("tqtimer", 1, "deleted", 0x4400, 0x92, 0x82, due_ms=3600000, set_tick_ms=READY - 5000),
    item("tqtimer", 2, "armed_periodic", 0x4400, 0x93, 0x83, due_ms=5400000, set_tick_ms=READY - 1000),   # the freed address, again
]


def wait_row(name, record, callback, context, handle, status="armed_verified", behind=None, function=None):
    action = {"record": hex(record), "callback": hex(callback), "context": hex(context),
              "callback_region": {"kind": "file", "file": "x.exe", "offset": "0x10"}}
    if function:
        action["callback_region"]["function"] = function
    if behind:
        action["behind"] = behind
    return {"record": "finding", "id": name, "kind": "wait", "status": status, "reason": "both_sides_agree",
            "process": {"pid": PID, "name": "wdt4.exe"}, "trigger": {"handles": [hex(handle)]}, "action": action}


def timer_row(name, record, callback, context, due, behind=None, function=None):
    row = wait_row(name, record, callback, context, 0, status="armed_program_side", behind=behind, function=function)
    row.update(kind="timer", reason="timer_on_its_queue", trigger={"handles": [], "due_in_seconds": due, "window_seconds": 0})
    return row


def behind(callback, context, function=None):
    region = {"kind": "file", "file": "x.exe", "offset": "0x20"}
    if function:
        region["function"] = function
    return {"made_with": "older", "callback": hex(callback), "context": hex(context), "callback_region": region}


def right_rows():
    return [
        wait_row("w0", 0x1000, 0xA1, 0xC1, 0x10, function="Wdt4WaitCallbackA"),
        wait_row("w1", 0x1400, 0xA2, 0xC2, 0x14, status="not_armed"),
        wait_row("o0", 0x9000, 0x52C0, 0x2000, 0x20, behind=behind(0xB1, 0xD1, "Wdt4OlderWaitCallbackB")),
        wait_row("o1", 0x9400, 0x52C0, 0x2400, 0x24, behind=behind(0xB2, 0xD2)),
        wait_row("o2", 0x9800, 0x52C0, 0x2800, 0x28, status="not_armed", behind=behind(0xB3, 0xD3)),
        timer_row("t0", 0x3000, 0xE1, 0xF1, 3600 - 10 - 40, function="GetTickCount"),
        timer_row("t1", 0x3400, 0xE2, 0xF2, 7200 - 2 - 40),
        timer_row("q0", 0xA000, 0x79F0, 0x4000, 3600 - 6 - 40, behind=behind(0x91, 0x81, "Wdt4QueueTimerCallbackA")),
        timer_row("q2", 0xA400, 0x79F0, 0x4400, 5400 - 1 - 40, behind=behind(0x93, 0x83)),
        timer_row("own", 0xB000, 0x7777, 0x8888, 12),                       # a timer of Windows' own, in no list
        dict(wait_row("else", 0x1000, 0xA1, 0xC1, 0x10), process={"pid": 99, "name": "other.exe"}),
    ]


def run(rows, truth=TRUTH, capture_ms=None):
    items = {}
    for record in truth:
        items.setdefault(record["kind"], []).append(record)
    return grader.grade(items, [r for r in rows if r["process"]["pid"] == PID], capture_ms)


def spoil(name, change):
    rows = right_rows()
    change(next(r for r in rows if r["id"] == name))
    return run(rows)


class Grade(unittest.TestCase):
    def test_rows_that_are_exactly_right_pass_all_three_grades(self):
        result = run(right_rows())
        self.assertEqual((result["verdict"], result["found"], result["due"], result["names"]), ("PASS", "PASS", "PASS", "PASS"))
        counts = {kind: (v["armed_in_the_list"], v["shown_right"], v["idle_in_the_list"]) for kind, v in result["by_kind"].items()}
        self.assertEqual(counts, {"wait": (1, 1, 1), "oldwait": (2, 2, 1), "tptimer": (2, 2, 1), "tqtimer": (2, 2, 1)})
        self.assertEqual(result["due_times"]["timers_checked"], 4)
        self.assertEqual(result["function_names"]["named_callbacks_checked"], 4)
        self.assertEqual(result["timer_rows_of_the_test_program_not_in_its_list"], 1)
        self.assertEqual(result["seed"], 77)

    def test_a_missing_row_fails_found(self):
        for name, label in (("w0", "wait #0 (armed)"), ("o1", "oldwait #1 (armed_timeout)"),
                            ("t1", "tptimer #1 (armed_set_again)"), ("q2", "tqtimer #2 (armed_periodic)")):
            result = run([r for r in right_rows() if r["id"] != name])
            self.assertEqual(result["verdict"], "FAIL", name)
            kind = label.split()[0]
            self.assertEqual(result["by_kind"][kind]["not_right"], {label: "no armed row"})

    def test_a_wrong_callback_or_context_fails_found(self):
        result = spoil("t0", lambda row: row["action"].update(callback="0xbad"))
        self.assertEqual(result["by_kind"]["tptimer"]["not_right"], {"tptimer #0 (armed)": "the callback shown is not the item's own"})
        result = spoil("w0", lambda row: row["action"].update(context="0xbad"))
        self.assertEqual(result["by_kind"]["wait"]["not_right"], {"wait #0 (armed)": "the context shown is not the item's own"})
        result = spoil("q0", lambda row: row["action"]["behind"].update(callback="0xbad"))
        self.assertEqual(result["verdict"], "FAIL")
        result = spoil("o0", lambda row: row["action"]["behind"].update(context="0xbad"))
        self.assertEqual(result["verdict"], "FAIL")

    def test_an_older_call_item_with_nothing_shown_behind_the_helper_fails_found(self):
        result = spoil("o0", lambda row: row["action"].pop("behind"))
        self.assertEqual(result["by_kind"]["oldwait"]["not_right"],
                         {"oldwait #0 (armed)": "the function behind Windows' helper is not shown"})
        result = spoil("q0", lambda row: row["action"].pop("behind"))
        self.assertEqual(result["by_kind"]["tqtimer"]["shown_right"], 1)

    def test_a_wait_that_is_armed_but_not_verified_or_not_on_its_event_fails_found(self):
        result = spoil("w0", lambda row: row.update(status="armed_unverified", reason="program_record_not_read"))
        self.assertIn("not verified", result["by_kind"]["wait"]["not_right"]["wait #0 (armed)"])
        result = spoil("w0", lambda row: row["trigger"].update(handles=["0x99"]))
        self.assertEqual(result["by_kind"]["wait"]["not_right"], {"wait #0 (armed)": "the row is not armed on the item's event"})

    def test_an_idle_item_shown_as_armed_fails_found(self):
        result = spoil("w1", lambda row: row.update(status="armed_verified"))
        self.assertEqual(result["by_kind"]["wait"]["idle_shown_as_armed"], ["wait #1 (disarmed)"])
        result = spoil("o2", lambda row: row.update(status="armed_verified"))
        self.assertEqual(result["by_kind"]["oldwait"]["idle_shown_as_armed"], ["oldwait #2 (fired_once)"])
        result = run(right_rows() + [timer_row("t2", 0x3800, 0xE3, 0xF3, 7000)])
        self.assertEqual((result["verdict"], result["by_kind"]["tptimer"]["idle_shown_as_armed"]), ("FAIL", ["tptimer #2 (disarmed_late)"]))

    def test_an_idle_item_whose_address_an_armed_item_was_given_is_not_held_against_the_tool(self):
        result = run(right_rows())
        self.assertEqual(result["by_kind"]["tqtimer"]["idle_shown_as_armed"], [])        # q2 sits at the deleted one's address
        # Without the armed one in the list, the same row IS an idle item shown as armed.
        truth = [record for record in TRUTH if not (record["kind"] == "tqtimer" and record["index"] == 2)]
        self.assertEqual(run(right_rows(), truth)["by_kind"]["tqtimer"]["idle_shown_as_armed"], ["tqtimer #1 (deleted)"])

    def test_two_armed_rows_for_one_item_fail_found(self):
        result = run(right_rows() + [timer_row("t0b", 0x3000, 0xE1, 0xF1, 3500)])
        self.assertEqual(result["by_kind"]["tptimer"]["not_right"], {"tptimer #0 (armed)": "2 armed rows"})

    def test_a_due_time_that_is_off_or_not_given_fails_due_and_only_due(self):
        result = spoil("t0", lambda row: row["trigger"].update(due_in_seconds=3600 + 60))        # later than set
        self.assertEqual((result["verdict"], result["due"]), ("PASS", "FAIL"))
        self.assertIn("tptimer #0 (armed)", result["due_times"]["off"])
        result = spoil("t1", lambda row: row["trigger"].update(due_in_seconds=7200 - 2 - 1000))  # past the slack
        self.assertIn("tptimer #1 (armed_set_again), wall-clock", result["due_times"]["off"])
        result = spoil("q0", lambda row: row["trigger"].update(due_in_seconds=None))
        self.assertEqual((result["due"], result["due_times"]["not_given"]), ("FAIL", ["tqtimer #0 (armed)"]))
        result = spoil("t0", lambda row: row["trigger"].update(due_in_seconds=3600 - 10 - 899))  # inside the slack
        self.assertEqual(result["due"], "PASS")

    def test_with_the_captures_own_clock_a_due_time_must_be_right_to_five_seconds(self):
        """The made-up rows are due 40 seconds less than set: the capture was taken 40 s after the list."""
        capture = READY + 40000
        result = run(right_rows(), capture_ms=capture)
        self.assertEqual((result["due"], result["due_times"]["rule"]), ("PASS", "within 5 s, by the capture's own clock"))
        # Ten minutes off passes the loose rule and fails this one.
        ten_minutes = lambda row: row["trigger"].update(due_in_seconds=row["trigger"]["due_in_seconds"] - 600)
        rows = right_rows()
        ten_minutes(next(r for r in rows if r["id"] == "t1"))
        self.assertEqual(run(rows)["due"], "PASS")
        result = run(rows, capture_ms=capture)
        self.assertEqual(result["due"], "FAIL")
        self.assertIn("tptimer #1 (armed_set_again), wall-clock", result["due_times"]["off"])
        self.assertIn("the findings give no clock", run(right_rows())["due_times"]["rule"])

    def test_the_grade_says_what_the_run_drew_and_counts_rows_about_no_item(self):
        result = run(right_rows())
        drawn = result["what_this_run_drew"]
        self.assertEqual((drawn["armed_timers_with_a_wall_clock_due_time"], drawn["armed_timers_with_a_window"],
                          drawn["armed_with_the_windows_function"], drawn["taken_away_afterwards"],
                          drawn["timer_queue_timers_that_share_an_address"], drawn["armed_timers_that_repeat"]),
                         (1, 1, 1, 1, 1, 0))
        self.assertEqual(result["rows_of_the_test_program_about_no_item_of_its_list"], {"timer, armed_program_side": 1})
        more = right_rows() + [wait_row("windows-own", 0x7000, 0x52C0, 0x7100, 0x70)]
        result = run(more)
        self.assertEqual(result["rows_of_the_test_program_about_no_item_of_its_list"],
                         {"timer, armed_program_side": 1, "wait, armed_verified": 1})
        self.assertEqual(result["verdict"], "PASS")                                 # counted, not graded

    def test_a_function_that_is_not_named_right_fails_names_and_only_names(self):
        result = spoil("t0", lambda row: row["action"]["callback_region"].pop("function"))
        self.assertEqual((result["verdict"], result["due"], result["names"]), ("PASS", "PASS", "FAIL"))
        self.assertEqual(result["function_names"]["not_named_right"],
                         {"tptimer #0 (armed)": "expected GetTickCount, the tool names None"})
        result = spoil("o0", lambda row: row["action"]["behind"]["callback_region"].update(function="Other"))
        self.assertEqual(result["names"], "FAIL")
        result = spoil("w0", lambda row: row["action"]["callback_region"].update(function="Aaa", function_also=["Wdt4WaitCallbackA"]))
        self.assertEqual(result["names"], "PASS")                                   # a second name for the same place counts

    def test_the_script_reads_its_files_prints_no_address_and_sets_the_exit_code(self):
        with tempfile.TemporaryDirectory() as folder:
            truth, found = os.path.join(folder, "serial.log"), os.path.join(folder, "findings.jsonl")
            with open(truth, "w") as stream:
                stream.write("boot noise\n" + "".join("WDT-TRUTH %s\r\n" % json.dumps(r) for r in TRUTH) + "WDT-READY X\r\n")
            with open(found, "w") as stream:
                header = {"record": "header", "capture_clocks": {"since_start": (READY + 40000) * 10000, "wall_clock": None}}
                stream.write(json.dumps(header) + "\n" + "".join(json.dumps(r) + "\n" for r in right_rows()))
            import contextlib
            import io
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(grader.main(["--truth", truth, "--findings", found]), 0)
            self.assertEqual(json.loads(out.getvalue())["verdict"], "PASS")
            self.assertEqual(json.loads(out.getvalue())["due_times"]["rule"], "within 5 s, by the capture's own clock")
            self.assertNotIn("0x", out.getvalue())
            with open(found, "w") as stream:
                stream.write("".join(json.dumps(r) + "\n" for r in right_rows() if r["id"] != "t0"))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(grader.main(["--truth", truth, "--findings", found]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(grader.main(["--truth", os.path.join(folder, "none"), "--findings", found]), 2)


if __name__ == "__main__":
    unittest.main()
