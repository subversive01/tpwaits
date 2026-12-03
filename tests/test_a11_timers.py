#!/usr/bin/env python3
"""The lab's second timer script, on a made-up dump. Run: python3 -I tests/test_a11_timers.py

The made-up memory holds four armed timers, linked to each other through different pointers of their link
blocks (no tree shape), one idle timer, and one record that carries the armed mark but is of another kind.
One pointer outside all of them points at the first timer: the root.
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a7_fields                                           # noqa: E402
import a11_timers as timers                                # noqa: E402

PID, BASE = 4321, 0x1F000000000
NTDLL = {"start": 0x7FF800000000, "end": 0x7FF8001FFFFF, "file": "\\Windows\\System32\\ntdll.dll", "private": False}
KIND, OTHER_KIND = NTDLL["start"] + 0x126210, NTDLL["start"] + 0x1261A0
RECORDS = [BASE + 0x1000 + 0x400 * i for i in range(6)]    # 0-3 armed, 4 idle, 5 the look-alike
ROOT_SLOT = BASE + 0x80
DUE = 0x1DC0FFEE0000


def dump():
    data = bytearray(0x4000)

    def put(address, value):
        struct.pack_into("<Q", data, address - BASE, value)

    for index, record in enumerate(RECORDS):
        put(record + timers.TYPE, OTHER_KIND if index == 5 else KIND)
        put(record + timers.CALLBACK, NTDLL["start"] + 0x5000 + index)
        put(record + timers.CONTEXT, 0x7000 + index)
        if index != 4:                                     # every one but the idle timer looks armed
            put(record + timers.MARK, timers.MARK_VALUE)
            put(record + 0xF8 + timers.DUE, DUE + index)
            put(record + 0x120 + timers.DUE, DUE + index)
    put(ROOT_SLOT, RECORDS[0] + 0xF8)                      # the root: the first timer's first link block
    put(RECORDS[0] + 0xF8 + 0x00, RECORDS[1] + 0xF8)       # 0 -> 1 through the first pointer
    put(RECORDS[1] + 0xF8 + 0x08, RECORDS[2] + 0xF8)       # 1 -> 2 through the second
    put(RECORDS[2] + 0x120 + 0x10, RECORDS[3] + 0x120)     # 2 -> 3 through the third, in the other block
    put(RECORDS[3] + 0x120 + 0x18, RECORDS[0] + 0x120)     # and back to the first: a ring
    return bytes(data)


class Timers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        data = dump()
        with open(os.path.join(self.tmp.name, "pid.%d.vad.0x%x-0x%x.dmp" % (PID, BASE, BASE + len(data) - 1)), "wb") as stream:
            stream.write(data)
        self.memory = a7_fields.Memory(self.tmp.name, PID)
        self.pool = {RECORDS[i]: {"index": i, "state": "armed"} for i in range(4)}
        self.pool[RECORDS[4]] = {"index": 4, "state": "disarmed"}

    def test_a_record_is_armed_looking_only_with_the_mark_and_two_equal_due_times(self):
        self.assertTrue(timers.looks_armed(self.memory, RECORDS[0]))
        self.assertFalse(timers.looks_armed(self.memory, RECORDS[4]))           # the idle one: no mark
        self.assertFalse(timers.looks_armed(self.memory, RECORDS[0] + 8))
        self.assertEqual(timers.record_of(self.memory, RECORDS[2] + 0x120), (RECORDS[2], "second"))
        self.assertIsNone(timers.record_of(self.memory, RECORDS[4] + 0xF8))

    def test_a_root_is_a_pointer_from_outside_the_timers_own_link_blocks(self):
        roots = timers.find_roots(self.memory)
        self.assertEqual(roots, {ROOT_SLOT: (RECORDS[0], "first")})

    def test_the_walk_follows_any_pointer_of_a_link_block_and_assumes_no_shape(self):
        reached = timers.walk(self.memory, timers.find_roots(self.memory))
        self.assertEqual(reached, set(RECORDS[:4]))                             # not the idle one, not the look-alike

    def test_the_scan_drops_a_record_of_another_kind_by_the_vote(self):
        found, vote = timers.scan(self.memory, [NTDLL])
        self.assertEqual(found, set(RECORDS[:4]))
        self.assertEqual(vote[KIND], 4)
        self.assertEqual(vote[OTHER_KIND], 1)

    def test_the_scan_needs_the_callback_to_lie_in_a_listed_region(self):
        found, _ = timers.scan(self.memory, [])
        self.assertEqual(found, set())

    def test_the_comparison_with_the_list_counts_armed_idle_and_others(self):
        counted = timers.against_the_list(self.memory, set(RECORDS[:4]), self.pool, {})
        self.assertEqual((counted["armed_found"], counted["armed"], counted["idle_found"], counted["others"]), (4, 4, 0, 0))
        counted = timers.against_the_list(self.memory, set(RECORDS[:6]), self.pool, {})
        self.assertEqual((counted["idle_found"], counted["others"]), (1, 1))
        self.assertIn("armed thread-pool timers of the list: 4 of 4", timers.say(counted))

    def test_a_pointer_is_described_by_what_it_leads_to(self):
        roots = timers.find_roots(self.memory)
        says = timers.leads_to(self.memory, RECORDS[1] + 0xF8, RECORDS[0], self.pool, roots)
        self.assertEqual(says, "listed timer #1 (armed), +0xf8")
        self.assertEqual(timers.leads_to(self.memory, 0, RECORDS[0], self.pool, roots), "nothing")
        self.assertEqual(timers.leads_to(self.memory, RECORDS[0] + 0x108, RECORDS[0], self.pool, roots), "this timer, +0x108")


if __name__ == "__main__":
    unittest.main()
