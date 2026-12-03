#!/usr/bin/env python3
"""The lab's "follow Windows' own links to the timers" script, on made-up memory.
Run: python3 -I tests/test_a10_timer_walk.py

The made-up heap: a root pointer near the place a kernel packet points at leads to the first timer; two
more armed timers hang below it and one below one of those; one of them belongs to a timer-queue timer.
An idle timer is linked to nothing. The walk must reach every armed one and not the idle one.
"""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a10_timer_walk as walk                              # noqa: E402

BLOCK = 0xF8                                               # the first link block of a timer
PLACE = 0x1F000100000                                      # where the kernel packet points
TIMERS = [0x1F000200000 + 0x400 * i for i in range(5)]     # five timer records
QUEUE_RECORD = 0x1F000300000                               # the record of a timer-queue timer
QUEUE_CALLBACK = 0x7FF600001000


class Memory:
    """Made-up memory: 64-bit words by address."""

    def __init__(self):
        self.words = {}

    def put(self, address, value):
        self.words[address] = value

    def word(self, address):
        return self.words.get(address)

    def empty_list(self, head):
        self.put(head, head)

    def link(self, head, entries):
        """A circular list: head -> entries... -> head."""
        chain = [head] + list(entries) + [head]
        for here, following in zip(chain, chain[1:]):
            self.put(here, following)


def heap():
    memory = Memory()
    blocks = [timer + BLOCK for timer in TIMERS]
    for block in blocks:
        memory.empty_list(block)                           # its place among its siblings
        memory.empty_list(block + walk.CHILDREN)           # nothing below it yet
    memory.put(PLACE + 0x40, blocks[0])                    # the root: the first timer
    # Two timers below the first: the first timer's list of children runs through the two siblings and back.
    memory.link(blocks[0] + walk.CHILDREN, [blocks[1], blocks[2]])
    # And one below the third.
    memory.link(blocks[2] + walk.CHILDREN, [blocks[3]])
    # Timer 3 is the one Windows made for a timer-queue timer: its context is that timer's record.
    memory.put(TIMERS[3] + 0x58, QUEUE_RECORD)
    memory.put(QUEUE_RECORD + 0x20, QUEUE_CALLBACK)
    pool = {TIMERS[0]: {"state": "armed"}, TIMERS[1]: {"state": "armed"}, TIMERS[2]: {"state": "armed_periodic"},
            TIMERS[4]: {"state": "disarmed"}}
    queue = {QUEUE_RECORD: {"state": "armed", "callback": hex(QUEUE_CALLBACK)}}
    return memory, pool, queue


class TimerWalk(unittest.TestCase):
    def test_a_list_is_walked_to_its_head_and_no_further(self):
        memory = Memory()
        memory.link(0x1000, [0x2000, 0x3000])
        self.assertEqual(list(walk.walk_list(memory, 0x1000)), [0x2000, 0x3000])
        memory.empty_list(0x5000)
        self.assertEqual(list(walk.walk_list(memory, 0x5000)), [])
        self.assertEqual(list(walk.walk_list(memory, 0x9000)), [])            # memory that was not dumped

    def test_a_list_that_never_returns_to_its_head_stops(self):
        memory = Memory()
        memory.put(0x1000, 0x2000)
        memory.put(0x2000, 0x3000)
        memory.put(0x3000, 0x2000)                                           # a loop that misses the head
        walk.LIMIT, saved = 50, walk.LIMIT
        try:
            self.assertLessEqual(len(list(walk.walk_list(memory, 0x1000))), 50)
        finally:
            walk.LIMIT = saved

    def test_the_root_is_found_near_the_place_the_packet_points_at(self):
        memory, pool, _ = heap()
        roots = walk.find_roots(memory, [PLACE], pool)
        self.assertEqual(list(roots), [(PLACE, 0x40)])
        self.assertEqual(roots[(PLACE, 0x40)], (TIMERS[0] + BLOCK, BLOCK))

    def test_every_armed_timer_is_reached_and_the_idle_one_is_not(self):
        memory, pool, queue = heap()
        found = walk.summarise(memory, walk.find_roots(memory, [PLACE], pool), pool, queue)
        self.assertEqual((found["armed"], found["armed_reached"]), (3, 3))
        self.assertEqual((found["idle"], found["idle_reached"]), (1, 0))
        self.assertEqual(dict(found["states"]), {"armed": 2, "armed_periodic": 1})

    def test_the_timer_behind_a_timer_queue_timer_is_recognised_by_its_context(self):
        memory, pool, queue = heap()
        found = walk.summarise(memory, walk.find_roots(memory, [PLACE], pool), pool, queue)
        self.assertEqual((found["others"], found["unknown"]), (1, 0))
        self.assertEqual(dict(found["of_queue_timers"]), {"armed, its record holds the item's own callback": 1})
        self.assertEqual((found["queue_armed"], found["queue_armed_reached"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
