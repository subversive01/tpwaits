#!/usr/bin/env python3
"""The lab's "reach the timers from the kernel side" script, on a made-up dump.
Run: python3 -I tests/test_a12_timer_heap.py

The made-up heap, in both kinds of link block: the root is the timer inside a wait that has a time-out (it
carries another mark than a plain timer). Three armed timers hang below it, in one ring that starts and ends
at the root's list of children; a fourth hangs below one of those. An idle timer is linked to nothing. Two
root pointers sit just before the place the kernel's packet points at.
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
import a12_timer_heap as heap                              # noqa: E402

PID, BASE = 4321, 0x1F000000000
NTDLL = {"start": 0x7FF800000000, "end": 0x7FF8001FFFFF, "file": "\\Windows\\System32\\ntdll.dll", "private": False}
TIMER_KIND, WAIT_KIND = NTDLL["start"] + 0x126210, NTDLL["start"] + 0x1261A0
PLACE = BASE + 0x200
HEAP = {"start": BASE, "end": BASE + 0x3FFF, "file": None, "private": True}
RECORDS = [BASE + 0x1000 + 0x400 * i for i in range(6)]    # 0 the wait (root), 1-4 armed timers, 5 an idle timer
DUE = 0x1DC0FFEE0000


def dump():
    data = bytearray(0x4000)

    def put(address, value):
        struct.pack_into("<Q", data, address - BASE, value)

    def link(head, entries):
        chain = [head] + list(entries) + [head]
        for here, following in zip(chain, chain[1:]):
            put(here, following)                           # forwards
            put(following + 8, here)                       # and backwards

    for index, record in enumerate(RECORDS):
        put(record + heap.TYPE, WAIT_KIND if index == 0 else TIMER_KIND)
        put(record + heap.CONTEXT, 0x7000 + index)
        put(record + heap.MARK, (0x10101, 0x10001, 0x10001, 0x10001, 0x10001, 0)[index])
        for block in heap.BLOCKS:
            put(record + block + heap.KEY, DUE + index)
            link(record + block + heap.SIBLINGS, [])       # alone in its ring
            link(record + block + heap.CHILDREN, [])       # nothing below it
    for block, slot in ((0x120, PLACE - 0x20), (0xF8, PLACE - 0x18)):
        put(slot, RECORDS[0] + block)                      # the root pointers
        link(RECORDS[0] + block + heap.CHILDREN, [RECORDS[i] + block for i in (3, 2, 1)])
        link(RECORDS[2] + block + heap.CHILDREN, [RECORDS[4] + block])
    put(PLACE, 0x15)                                       # something small at the place itself
    return bytes(data)


class Heap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        data = dump()
        with open(os.path.join(self.tmp.name, "pid.%d.vad.0x%x-0x%x.dmp" % (PID, BASE, BASE + len(data) - 1)), "wb") as stream:
            stream.write(data)
        items = {
            "tptimer": [{"tp_timer": hex(RECORDS[i]), "index": i - 1, "state": "armed"} for i in (1, 2, 3, 4)]
                       + [{"tp_timer": hex(RECORDS[5]), "index": 4, "state": "disarmed"}],
            "wait": [{"tp_wait": hex(RECORDS[0]), "index": 0, "state": "armed_timeout", "due_ms": 43200000}],
        }
        self.look = heap.Look(a7_fields.Memory(self.tmp.name, PID), [NTDLL, HEAP], items)

    def test_a_record_is_a_thread_pool_record_when_its_kind_lies_in_ntdll(self):
        self.assertEqual(self.look.kind(RECORDS[1]), ("ntdll.dll", 0x126210))
        self.assertIsNone(self.look.kind(RECORDS[1] + 8))
        self.assertEqual(self.look.block_of(RECORDS[2] + 0x120), (RECORDS[2], "second", "its start"))
        self.assertEqual(self.look.block_of(RECORDS[2] + 0xF8 + 0x10), (RECORDS[2], "first", "its list of children"))
        self.assertIsNone(self.look.block_of(BASE + 0x300))

    def test_a_record_is_named_by_the_list(self):
        self.assertEqual(self.look.name(RECORDS[0]), ("listed wait", "the timer inside listed wait #0 (armed_timeout)"))
        self.assertEqual(self.look.name(RECORDS[2])[1], "listed timer #1 (armed)")

    def test_root_pointers_are_found_near_the_packet_place_whatever_the_root_is(self):
        roots = heap.root_pointers(self.look, [PLACE])
        self.assertEqual([(i, o, r, b) for i, o, _, r, b in roots], [(0, -0x20, RECORDS[0], 0x120), (0, -0x18, RECORDS[0], 0xF8)])

    def test_the_walk_reaches_every_linked_record_and_not_the_idle_one(self):
        found = heap.walk(self.look, RECORDS[0] + 0xF8)
        self.assertEqual({node - 0xF8 for node in found["depth"]}, set(RECORDS[:5]))
        self.assertEqual(max(found["depth"].values()), 2)
        self.assertEqual((found["rings_wrong"], found["rings_open"], found["parents"]), (0, 0, 2))
        self.assertEqual(found["order"], [4, 4])           # every parent is due no later than its child

    def test_a_ring_that_does_not_point_back_is_counted(self):
        entries, wrong, closed = heap.ring(self.look, RECORDS[0] + 0xF8 + heap.CHILDREN)
        self.assertEqual((len(entries), wrong, closed), (3, 0, True))
        self.look.memory._open.clear()
        path = self.look.memory.regions[0][2]
        with open(path, "rb") as stream:
            data = bytearray(stream.read())
        struct.pack_into("<Q", data, RECORDS[2] + 0xF8 + 8 - BASE, 0xBAD0)
        with open(path, "wb") as stream:
            stream.write(bytes(data))
        entries, wrong, closed = heap.ring(self.look, RECORDS[0] + 0xF8 + heap.CHILDREN)
        self.assertEqual((len(entries), wrong, closed), (3, 1, True))

    def test_the_comparison_with_the_list_and_with_the_scan(self):
        everything = set(RECORDS[:5])
        lines = heap.against_the_list(self.look, everything)
        self.assertIn("armed thread-pool timers of the list: 4 of 4", lines)
        self.assertIn("idle thread-pool timers of the list (the aim is none): 0 of 1", lines)
        self.assertIn("armed waits of the list that have a time-out: 1 of 1; other waits of the list reached: 0", lines)
        marked = heap.armed_marked(self.look)
        self.assertEqual(marked, set(RECORDS[1:5]))        # the scan does not see the wait: it carries another mark
        self.assertEqual(everything - marked, {RECORDS[0]})
        kinds = heap.by_kind_and_mark(self.look, everything)
        self.assertTrue(any("listed wait" in line and "0x10101" in line for line in kinds))

    def test_the_old_roots_turn_out_to_lie_inside_the_parent(self):
        marked = heap.armed_marked(self.look)
        outside = heap.outside_pointers(self.look, marked)
        # The root's lists of children point at an armed timer from outside every armed timer: two per block.
        self.assertEqual(len(outside), 4)
        hit = self.look.block_of(outside[0]) or self.look.block_of(outside[0] - 8)
        self.assertEqual((hit[0], hit[2]), (RECORDS[0], "its list of children"))

    def test_words_near_the_place_are_described_without_an_address(self):
        says = heap.describe(self.look, RECORDS[0] + 0xF8, PLACE, [PLACE], DUE)
        self.assertEqual(says, "-> the first link block (its start) of the timer inside listed wait #0 (armed_timeout)")
        self.assertEqual(heap.describe(self.look, 0x15, PLACE, [PLACE], DUE), "the constant 0x15")
        self.assertEqual(heap.describe(self.look, DUE + 5, PLACE, [PLACE], DUE), "a time within a day of the timers' due time")
        self.assertEqual(heap.describe(self.look, BASE + 0x3000, PLACE, [PLACE], DUE), "-> somewhere else in the program")
        self.assertEqual(heap.describe(self.look, PLACE + 0x10, PLACE, [PLACE], DUE), "-> this area, at +0x10")
        self.assertEqual(heap.describe(self.look, 0, PLACE, [PLACE], DUE), "nothing")


if __name__ == "__main__":
    unittest.main()
