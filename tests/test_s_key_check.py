#!/usr/bin/env python3
"""The check of the signals test program's own list. Run: python3 -I tests/test_s_key_check.py

The list here is made up, in the shape specimen/wdt5.c writes: the fewest items of each kind, the first armed
with a saved state as its argument, the second armed with a block, then one that fired once (where the kind
has that), one that was taken back, and armed ones with the other kinds of callback and argument.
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
from _worlds import ROOT

sys.path.insert(0, os.path.join(ROOT, "lab"))
import s_key_check as check                                  # noqa: E402

EXE, K32, PRIVATE, BLOCKS, STACK = 0x7FF600000000, 0x7FFB00000000, 0x1A0000, 0x2000000, 0xC000F000
HOW_MANY = {"wait": 4, "oldwait": 6, "tqtimer": 6, "tptimer": 8}
IDLE = {"wait": "disarmed", "oldwait": "unregistered", "tqtimer": "deleted", "tptimer": "disarmed"}
# (callback kind, argument kind, data fill), by the item's number within its kind; number 2 fires once
# where the kind can, number 3 is taken back
PLAN = [("own", "state", None), ("private", "data", "zero"), ("own_export", "counter", None), ("own", "value", None),
        ("system", "value", None), ("own_export", "data", "random"), ("private", "state", None), ("own", "counter", None)]


def make_list():
    records = [{"kind": "meta", "pid": 77, "run": "S", "role": "parent", "seed": 99, "ready_tick_ms": 5000}]
    events, serial = [], 0
    for kind in check.KINDS:
        for index in range(HOW_MANY[kind]):
            how, what, fill = PLAN[index]
            state = "armed"
            if index == 2:
                state = "fired_once" if kind != "wait" else "armed_timeout"
            if index == 3:
                state = IDLE[kind]
            serial += 1
            item = {"kind": kind, "pid": 77, "index": index, "state": state, "group": -1,
                    "callback": hex({"own": EXE + 0x1000, "own_export": EXE + 0x2000 + 0x100 * check.KINDS.index(kind),
                                     "system": K32 + 0x3000, "private": PRIVATE}[how]),
                    "callback_kind": how, "callback_file": {"system": "kernel32.dll", "private": None}.get(how, "wdt5.exe"),
                    "callback_name": {"own_export": check.EXPORTED[kind] + "A", "system": "GetTickCount"}.get(how),
                    "context": hex({"counter": EXE + 0x9000 + 4 * serial, "value": 0x7000 + serial}.get(what, BLOCKS + 0x500 * serial)),
                    "context_kind": what, "data_fill": fill,
                    "context_flags": "0x10000f" if what == "state" else "0x0",
                    "resume": hex(EXE + 0x4000 + serial) if what == "state" else "0x0", "resume_name": None,
                    "resume_file": "wdt5.exe" if what == "state" else None,
                    "stack": hex(STACK + 8 * serial) if what == "state" else "0x0",
                    "due_ms": check.NONE, "period_ms": 0, "window_ms": 0, "absolute": False, "set_tick_ms": 0,
                    "fired": 1 if state == "fired_once" else 0, check.ADDRESS[kind]: hex(0x10000000 * (1 + check.KINDS.index(kind)) + 0x100 * index)}
            if kind in ("wait", "oldwait"):
                handle = hex(0x100 + 4 * len(events))
                events.append({"kind": "event", "pid": 77, "index": len(events), "handle": handle, "type": "Event", "name": None,
                               "dup_of": -1, "signaled": state == "fired_once"})
                item.update(event=len(events) - 1, arm_handle=handle)
            if kind in ("oldwait", "tqtimer"):
                item["flags"] = 0
            if kind == "tqtimer":
                item["queue_handle"] = "0x0"
            if kind in ("tqtimer", "tptimer") or state == "armed_timeout":
                item.update(due_ms=200 if state == "fired_once" else check.HOUR + 1000 * serial, set_tick_ms=4000 + serial)
            records.append(item)
    return records[:1] + events + records[1:]


def as_log(records, ready=True, fail=None):
    lines = ["boot noise"] + ["WDT-TRUTH " + json.dumps(record) for record in records]
    lines.append("WDT-FAIL " + fail if fail else "WDT-READY S" if ready else "")
    return "\r\n".join(lines) + "\r\n"


def find(records, kind, index):
    return next(r for r in records if r["kind"] == kind and r.get("index") == index)


class KeyCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_on(self, text):
        path = os.path.join(self.tmp.name, "serial.log")
        with open(path, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check.main([path])
        return code, json.loads(out.getvalue()), out.getvalue()

    def problems(self, records, **how):
        return self.run_on(as_log(records, **how))[1]["problems"]

    def test_a_list_that_is_as_it_should_be(self):
        code, result, text = self.run_on(as_log(make_list()))
        self.assertEqual((code, result["verdict"], result["problems"]), (0, "LIST AS IT SHOULD BE", []))
        counts = result["counts"]
        self.assertEqual(counts["items_by_kind"], HOW_MANY)
        self.assertEqual(counts["files_the_callbacks_lie_in"], ["kernel32.dll", "wdt5.exe"])
        self.assertEqual(counts["armed_saved_states_by_the_file_they_were_taken_in"], {"wdt5.exe": 5})
        self.assertEqual(counts["armed_saved_states_by_their_flags"], {"0x10000f": 5})
        self.assertEqual(set(counts["armed_by_argument_kind"]), {"counter", "data/random", "data/zero", "state", "value"})
        self.assertEqual((counts["fired_once"], counts["seed"]), (3, 99))
        self.assertIsNone(re.search(r"0x[0-9a-fA-F]{7,}", text))            # counts and names, never an address

    def test_a_list_that_is_not_whole(self):
        self.assertIn("0 WDT-READY S lines", self.problems(make_list(), ready=False))
        self.assertTrue(any("WDT-FAIL: no COM1" in p for p in self.problems(make_list(), fail="no COM1")))
        self.assertTrue(any("meta" in p for p in self.problems(make_list()[1:])))
        self.assertIn("7 items of kind tptimer, outside 8 to 16", self.problems(make_list()[:-1]))

    def test_every_run_must_have_a_saved_state_and_a_block_in_each_kind(self):
        records = make_list()
        find(records, "tqtimer", 0).update(context_kind="value", context="0x7001", context_flags="0x0", resume="0x0",
                                           stack="0x0", resume_file=None)
        self.assertIn("tqtimer: the first item is not armed with a saved state as its argument", self.problems(records))
        records = make_list()
        find(records, "wait", 1)["state"] = "disarmed"
        self.assertIn("wait: the second item is not armed with a block as its argument", self.problems(records))

    def test_what_keeps_the_program_harmless_as_far_as_a_list_shows_it(self):
        records = make_list()
        find(records, "tptimer", 0)["due_ms"] = 60000                   # armed, with a saved state, due in a minute
        self.assertIn("tptimer #0 (armed): armed, but not due in one to twelve hours", self.problems(records))
        records = make_list()
        find(records, "oldwait", 0)["fired"] = 1                        # something with a saved state fired
        self.assertIn("oldwait #0 (armed): its counter moved though it should not have fired", self.problems(records))
        records = make_list()
        next(r for r in records if r["kind"] == "event" and r["index"] == 0)["signaled"] = True
        self.assertTrue(any("its event is signaled when it should not be" in p for p in self.problems(records)))
        records = make_list()
        find(records, "tqtimer", 2).update(context_kind="value", context="0x7002")      # fired, but not with a counter
        self.assertTrue(any("said to have fired, but its counter did not move or it has none" in p for p in self.problems(records)))

    def test_fields_that_do_not_agree_are_caught(self):
        for kind, index, change, said in (
                ("wait", 0, {"resume": "0x0"}, "resume does not fit argument kind state"),
                ("wait", 0, {"resume_file": None}, "resume_file does not fit argument kind state"),
                ("wait", 1, {"data_fill": None}, "data_fill does not fit argument kind data"),
                ("tptimer", 3, {"context": "0x7ff600001234"}, "a plain number that is not below 0x10000"),
                ("tptimer", 4, {"callback_name": "NtClose"}, "the Windows function under another name"),
                ("tptimer", 4, {"callback_file": "wdt5.exe"}, "the Windows function lies in the program's own file"),
                ("tptimer", 1, {"callback_file": "x.dll"}, "callback_file does not fit callback kind private"),
                ("tptimer", 5, {"callback_name": "Other"}, "an exported function of the program with the wrong public name"),
                ("tptimer", 7, {"callback_kind": "private", "callback_file": None}, "a counter as the argument of a callback that is not the program's own"),
                ("oldwait", 5, {"resume_name": "Sleep"}, "a resume name or a group"),
                ("oldwait", 5, {"callback": 12}, "callback is not a hexadecimal string"),
                ("oldwait", 5, {"state": "armed_periodic"}, "a state this kind does not have")):
            records = make_list()
            find(records, kind, index).update(change)
            self.assertTrue(any(said in p for p in self.problems(records)), (said, self.problems(records)))
        records = make_list()
        del find(records, "wait", 2)["tp_wait"]
        self.assertIn("wait #2 (armed_timeout): fields missing: tp_wait", self.problems(records))

    def test_shared_addresses_and_blocks_are_caught(self):
        records = make_list()
        find(records, "tptimer", 4)["tp_timer"] = find(records, "tptimer", 0)["tp_timer"]
        self.assertIn("tptimer: two live items share one address", self.problems(records))
        records = make_list()
        find(records, "tptimer", 1)["context"] = find(records, "wait", 0)["context"]
        self.assertIn("two items share one block of memory as their argument", self.problems(records))

    def test_a_file_that_cannot_be_used(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check.main([os.path.join(self.tmp.name, "nothing")]), 2)
            self.assertEqual(check.main([]), 2)


if __name__ == "__main__":
    unittest.main()
