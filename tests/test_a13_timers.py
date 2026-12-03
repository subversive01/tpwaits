#!/usr/bin/env python3
"""The lab's check of kit v6 against kit v5, on a made-up capture. Run: python3 -I tests/test_a13_timers.py

The made-up capture is the reader test's: twelve waits, and a timer queue with a root (the timer inside a
wait) and four timers below it. "What kit v5 wrote" is made from what the reader writes now by taking the new
things out again: the timer lines, the extra "behind" line and the clocks.
"""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end
import test_plugin as made                                  # noqa: E402  its made-up capture and stand-ins

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a13_timers as check                                  # noqa: E402

from tpwaits import report                                  # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402

HELPER = made.NTDLL + 0x79F0                                # a callback inside ntdll.dll: a possible helper


def new_records():
    kernel, user, proc = made.capture(timer=True)
    memory, store = made.timer_queue(kernel, user, proc)
    struct.pack_into("<Q", memory, made.TIMER_RECORDS[3] + 0x50 - made.QUEUE_MEM, HELPER)
    store()
    page = bytearray(0x400)
    struct.pack_into("<Iii", page, 0x08, 3_000_000_000 & 0xFFFFFFFF, 0, 0)
    kernel.put(0xF78000000000, page)
    return made.run_reader(kernel, user, [proc])[1]


def as_kit_v5(records):
    old = []
    for record in records:
        if record["kind"] in check.NEW_KINDS or record["kind"] == "behind":
            continue
        if record["kind"] == "meta":
            record = {key: value for key, value in record.items() if key not in ("interrupt_time", "system_time")}
            record["reader"] = "tpwaits 0.3.0"
        old.append(record)
    return with_end(old)


def findings(records):
    return report.build(Facts(records=records))["findings"]


def truth(extra=()):
    r = made.TIMER_RECORDS
    lines = [{"kind": "meta", "pid": made.PID},
             {"kind": "tptimer", "index": 0, "tp_timer": hex(r[1]), "state": "armed",
              "callback": hex(made.K32 + 0x2010), "context": hex(0xC0DE01)},
             {"kind": "tptimer", "index": 1, "tp_timer": hex(r[2]), "state": "armed_periodic",
              "callback": hex(made.K32 + 0x2020), "context": hex(0xC0DE02)},
             {"kind": "tptimer", "index": 2, "tp_timer": hex(made.QUEUE_MEM + 0x1F00), "state": "disarmed",
              "callback": hex(made.K32 + 0x2090), "context": hex(0xC0DE09)},
             {"kind": "tqtimer", "index": 0, "timer_handle": hex(made.BEHIND_RECORD), "state": "armed",
              "callback": hex(made.K32 + 0x7000), "context": hex(0x5EED)},
             {"kind": "tqtimer", "index": 1, "timer_handle": hex(made.QUEUE_MEM + 0x1E00), "state": "deleted",
              "callback": hex(made.K32 + 0x7100), "context": hex(0x5EEE)}] + list(extra)
    return "".join("WDT-TRUTH %s\n" % json.dumps(dict(line, pid=made.PID)) for line in lines) + "WDT-READY W\n"


class Check(unittest.TestCase):
    def setUp(self):
        self.new = new_records()
        self.old = as_kit_v5(self.new)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, records):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as stream:
            if isinstance(records, str):
                stream.write(records)
            else:
                stream.write("".join(json.dumps(record) + "\n" for record in records))
        return path

    def test_the_new_reader_adds_its_lines_and_changes_nothing_else(self):
        same, lines = check.same_facts(self.old, self.new)
        self.assertTrue(same, lines)
        self.assertIn("new lines by kind: timer 5, timer_heap 2, timer_not_read 0", lines)
        self.assertTrue(lines[-1].startswith("SAME"))

    def test_a_changed_line_a_missing_line_and_a_lost_behind_line_are_each_caught(self):
        changed = [dict(r, type="Mutant") if r["kind"] == "handle" and r["h"] == "0x4" else r for r in self.new]
        same, lines = check.same_facts(self.old, changed)
        self.assertFalse(same)
        self.assertIn('"handle": 1', lines[-1])
        missing = [r for r in self.new if not (r["kind"] == "handle" and r["h"] == "0x4")]
        self.assertFalse(check.same_facts(self.old, missing)[0])
        lost = self.old[:-1] + [{"kind": "behind", "pid": made.PID, "addr": "0x1f000000100", "hex": "00" * 0x60}]
        same, lines = check.same_facts(with_end(lost), self.new)
        self.assertFalse(same)
        self.assertIn("every old one is still there: False", lines[1])

    def test_the_clocks_and_the_version_in_the_first_line_may_differ_and_nothing_else_there(self):
        self.assertTrue(check.same_facts(self.old, self.new)[0])
        other = [dict(self.new[0], capture_taken="running")] + self.new[1:]
        self.assertFalse(check.same_facts(self.old, other)[0])

    def test_rows_that_are_not_timer_rows_must_say_what_they_said(self):
        old, new = findings(self.old), findings(self.new)
        same, lines = check.same_rows(old, new)
        self.assertTrue(same, lines)
        self.assertIn("of which 1 now show timers", lines[0])
        wait = next(r for r in new if r.get("record") == "finding" and r["kind"] == "wait")
        wait["status"] = "not_armed"
        same, lines = check.same_rows(old, new)
        self.assertFalse(same)
        self.assertIn("rows that differ in 'status'", lines[-1])

    def test_a_row_that_went_missing_is_caught(self):
        old, new = findings(self.old), findings(self.new)
        gone = next(r for r in new if r.get("record") == "finding" and r["kind"] == "wait")
        same, lines = check.same_rows(old, [r for r in new if r is not gone])
        self.assertFalse(same)
        self.assertIn("rows only in the old findings", lines[-1])

    def test_the_readers_walks_are_counted(self):
        lines = check.heaps_block(self.new)
        self.assertEqual(lines[0], "walks: 2, from 1 places in 1 programs | walks in which every ring closed and "
                                   "read the same backwards: 2")
        self.assertIn('whole walks by how deep they go below the root: {"2": 2}', lines)
        self.assertIn("records per whole walk: fewest 5 | middle 5 | most 5", lines)
        self.assertIn('places by how many of the two heaps were walked: {"2": 1}', lines)
        broken = [dict(r, rings_open=1) if r["kind"] == "timer_heap" and r["block"] == "0xf8" else r for r in self.new]
        lines = check.heaps_block(broken)
        self.assertIn("backwards: 1", lines[0])
        self.assertTrue(lines[1].startswith("the other walks: a ring that did not close 1 |"))

    def test_the_timers_are_counted_without_an_address(self):
        lines = check.heaps_block(self.new) + check.timers_block(findings(self.new))
        text = "\n".join(lines)
        self.assertIn("timer rows: 4 | on the read-first list: 0 | with a function shown behind Windows' helper: 1 | "
                      "timer queues with at least one row: 1", text)
        self.assertIn('by reason: {"timer_on_its_queue": 4}', text)
        self.assertIn("due, in seconds from the capture: known for 4 of 4 | soonest 200", text)
        self.assertIn("kernel32.dll at +0x7000", text)                 # the function behind the helper, by file and offset
        self.assertIn("service.exe", text)
        import re
        self.assertIsNone(re.search(r"0x[0-9a-fA-F]{8,}", text))

    def test_against_the_list_every_armed_timer_must_be_shown_right_and_no_idle_one(self):
        new = findings(self.new)
        right, lines = check.truth_block(new, self.write("serial.log", truth()))
        self.assertTrue(right, lines)
        self.assertIn("armed thread-pool timers of the list: shown 2 of 2; with the item's own callback and context: 2", lines)
        self.assertIn("idle thread-pool timers of the list shown (the aim is none): 0 of 1", lines)
        self.assertIn("armed timer-queue timers of the list: shown 1 of 1; the function behind Windows' helper is the "
                      "item's own callback and context: 1", lines)
        self.assertIn("timer rows of the test program that are not in its list (Windows' own timers): 1", lines)
        # An idle timer that is shown, a wrong callback, and a missing function behind the helper each fail it.
        shown_idle = {"kind": "tptimer", "index": 3, "tp_timer": hex(made.TIMER_RECORDS[4]), "state": "disarmed",
                      "callback": "0x1", "context": "0x2"}
        self.assertFalse(check.truth_block(new, self.write("a.log", truth([shown_idle])))[0])
        wrong = truth().replace(hex(made.K32 + 0x2010), hex(made.K32 + 0x2018))
        self.assertFalse(check.truth_block(new, self.write("b.log", wrong))[0])
        no_behind = truth().replace(hex(made.K32 + 0x7000), hex(made.K32 + 0x7008))
        self.assertFalse(check.truth_block(new, self.write("c.log", no_behind))[0])

    def test_the_whole_script_and_its_exit_codes(self):
        paths = [self.write("old-facts", self.old), self.write("new-facts", self.new),
                 self.write("old-findings", findings(self.old)), self.write("new-findings", findings(self.new))]
        names = ("--old-facts", "--new-facts", "--old-findings", "--new-findings")
        argv = [part for pair in zip(names, paths) for part in pair]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(check.main(argv + ["--truth", self.write("serial.log", truth())]), 0)
        for title in ("1. facts", "2. rows", "3. the timers", "4. against the test program's list"):
            self.assertIn(title, out.getvalue())
        changed = [dict(r, type="Mutant") if r["kind"] == "handle" and r["h"] == "0x4" else r for r in self.new]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check.main(argv[:2] + ["--new-facts", self.write("bad", changed)] + argv[4:]), 1)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check.main(argv[:6] + ["--new-findings", os.path.join(self.tmp.name, "nothing")]), 2)


if __name__ == "__main__":
    unittest.main()
