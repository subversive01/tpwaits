#!/usr/bin/env python3
"""The limits that bound a whole run, whatever the capture holds. Run: python3 -I tests/test_run_limits.py

WHAT IS TESTED
    TheHandleSlotLimit   rule A47 (design/OWN-READER.md, section 13): tpwaits/collect.py walks at most
                         HANDLE_SLOT_LIMIT handle slots in one run. Reaching it stops the handle walk, says so in
                         a "handle table not read" line for each table it leaves unread, and makes the inventory
                         incomplete. The logic is shared, so both readers are held to it: the plugin through the
                         stand-ins for Volatility, the own reader through a capture file. The limit is set low
                         here; under it nothing changes (the golden files hold that for the plugin).
    TheRegionBoundOfARun the own reader's bound on the regions of a whole run (tpwaits/own/source.py): a
                         forged capture may point every program at one very large tree. Reaching the bound is a
                         vad_error line that says so.

WHERE THE DATA COMES FROM
    Made-up machines described in tests/_machine.py. One page of handle entries is 256 slots of 16 bytes (a
    4 KB page), so a table of level 0 is exactly 256 slots: every expected count below is worked out from that.
"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "lab"))
import _machine as machine                                  # noqa: E402
import own_vs_plugin                                        # noqa: E402  the lab's comparer

from tpwaits import collect                                 # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402
from tpwaits.own import regions as own_regions              # noqa: E402
from tpwaits.own import source as own_source                # noqa: E402

SLOTS_PER_TABLE = 256                   # one page of entries: 4096 bytes / 16 bytes per entry
RUN_AT = "0000000"
KERNEL_KINDS = ("meta", "proc", "handle_error", "handle", "handle_page_unreadable", "handle_untyped", "inventory",
                "object", "packet", "packet_not_read")


def three_programs():
    """Programs 4, 8 and 12, each with a table of level 0 that holds one event at handle 4 (its own event)."""
    events = [machine.new_object(number, 18) for number in range(3)]
    programs = [machine.Program(pid, b"p%d.exe" % pid, machine.HandleTable(0, {4: (event.header, 0x1F0003)}))
                for pid, event in zip((4, 8, 12), events)]
    return machine.Machine(programs=programs, objects=events, types=machine.FULL_TYPES)


class TheHandleSlotLimit(unittest.TestCase):

    def readers(self, described, limit):
        """{reader: records} of both readers over `described`, with collect's limit set to `limit`."""
        kept, collect.HANDLE_SLOT_LIMIT = collect.HANDLE_SLOT_LIMIT, limit
        try:
            with tempfile.TemporaryDirectory() as folder:
                return {"plugin": machine.run_plugin(described), "own": machine.run_own(described, folder)}
        finally:
            collect.HANDLE_SLOT_LIMIT = kept

    def lines(self, records, kind):
        return [record for record in records if record["kind"] == kind]

    def test_reaching_the_limit_part_way_through_a_table_leaves_that_table_and_the_rest_unread(self):
        # 300 slots: program 4's table (256) is walked whole; program 8's is cut 44 slots in, so nothing of it is
        # kept; program 12's is not walked at all.
        for reader, records in self.readers(three_programs(), 300).items():
            with self.subTest(reader=reader):
                self.assertEqual([(line["pid"], line["h"]) for line in self.lines(records, "handle")], [(4, "0x4")])
                errors = self.lines(records, "handle_error")
                self.assertEqual([line["pid"] for line in errors], [8, 12])
                for line in errors:
                    self.assertEqual(line["error"], "handle table not read: " + collect.HANDLE_LIMIT_TEXT % 300)
                inventory = self.lines(records, "inventory")[0]
                self.assertEqual((inventory["tables_read"], inventory["tables_not_read"], inventory["slots"]),
                                 (1, 2, SLOTS_PER_TABLE))
                self.assertIs(inventory["complete"], False)
                # Every program still has its proc line: the limit stops the handle walk, not the list.
                self.assertEqual([line["pid"] for line in self.lines(records, "proc")], [4, 8, 12])
                Facts(records=records)

    def test_a_run_that_uses_exactly_the_limit_is_whole(self):
        # 768 slots are exactly three tables: nothing is cut and the inventory is complete (as far as the
        # handles go: the own reader has no second walk, and rule N6 sets that apart).
        for reader, records in self.readers(three_programs(), 3 * SLOTS_PER_TABLE).items():
            with self.subTest(reader=reader):
                self.assertEqual([line["pid"] for line in self.lines(records, "handle")], [4, 8, 12])
                self.assertEqual(self.lines(records, "handle_error"), [])
                inventory = self.lines(records, "inventory")[0]
                self.assertEqual((inventory["tables_read"], inventory.get("tables_not_read", 0)), (3, 0))

    def test_one_slot_fewer_leaves_the_last_table_unread(self):
        for reader, records in self.readers(three_programs(), 3 * SLOTS_PER_TABLE - 1).items():
            with self.subTest(reader=reader):
                self.assertEqual([line["pid"] for line in self.lines(records, "handle")], [4, 8])
                self.assertEqual([line["pid"] for line in self.lines(records, "handle_error")], [12])

    def test_a_table_met_once_the_limit_is_spent_is_not_walked_at_all(self):
        # Program 4's table uses the whole limit (256 slots). Program 8's table is a page of pointers that are
        # all empty: walking it would give no slot, so "cut at its first slot" could never say it was left
        # unread, and it would be counted as read. The run's limit is spent, so it is not walked and says so.
        event = machine.new_object(0, 18)
        described = machine.Machine(
            programs=[machine.Program(4, b"p4.exe", machine.HandleTable(0, {4: (event.header, 0x1F0003)})),
                      machine.Program(8, b"p8.exe", machine.HandleTable(1, {}))],
            objects=[event], types=machine.FULL_TYPES)
        for reader, records in self.readers(described, SLOTS_PER_TABLE).items():
            with self.subTest(reader=reader):
                errors = self.lines(records, "handle_error")
                self.assertEqual([line["pid"] for line in errors], [8])
                self.assertEqual(errors[0]["error"],
                                 "handle table not read: " + collect.HANDLE_LIMIT_TEXT % SLOTS_PER_TABLE)
                inventory = self.lines(records, "inventory")[0]
                self.assertEqual((inventory["tables_read"], inventory["tables_not_read"]), (1, 1))
        # The other way: with one slot to spare the empty table is walked, and read.
        for reader, records in self.readers(described, SLOTS_PER_TABLE + 1).items():
            with self.subTest(reader=reader, spare=1):
                self.assertEqual(self.lines(records, "handle_error"), [])
                self.assertEqual(self.lines(records, "inventory")[0]["tables_read"], 2)

    def test_both_readers_write_the_same_facts_under_the_limit(self):
        found = self.readers(three_programs(), 300)
        verdict, said = own_vs_plugin.compare_readers(found["plugin"], found["own"], RUN_AT, RUN_AT,
                                                      kinds=KERNEL_KINDS)
        self.assertIs(verdict, True, "\n".join(said))

    def test_the_limit_is_far_above_a_real_machine(self):
        # The lab's largest capture has 21,045 handle lines over 75 programs; a busy server a few hundred
        # thousand handles. The limit must not cut either.
        self.assertGreaterEqual(collect.HANDLE_SLOT_LIMIT, 100 * 21045)
        self.assertGreaterEqual(collect.HANDLE_SLOT_LIMIT, 10 * 300000)


def seven_each(*pids, name=None):
    """Programs `pids`, each with a region tree of its own: seven one-page regions, n * 0x10000000 for n from
    1 to 7, balanced (4 the root; 2 and 6; then 1, 3, 5, 7), so the walk lists 4, 2, 1, 3, 6, 5, 7. name: the
    file name every region has (each mapped, none private), or None for no file."""
    programs = []
    for pid in pids:
        regions = [machine.MadeRegion(n * 0x10000000, n * 0x10000000 + 0xFFF, name) for n in range(1, 8)]
        programs.append(machine.Program(pid, table=machine.HandleTable(), regions=machine.region_tree(regions)))
    return machine.Machine(programs=programs, types=machine.FULL_TYPES)


class TheRegionBoundOfARun(unittest.TestCase):
    """tpwaits/own/source.py bounds the regions of a whole run (REGIONS_PER_RUN records and
    REGION_NAME_BYTES_PER_RUN bytes of names), set low here. Own reader only: the plugin has Volatility's walk,
    which has no such bound, so the two differ past it, and only on a capture no real machine gives."""

    def own(self, described, **limits):
        kept = {name: getattr(own_source, name) for name in limits}
        try:
            for name, value in limits.items():
                setattr(own_source, name, value)
            with tempfile.TemporaryDirectory() as folder:
                return machine.run_own(described, folder)
        finally:
            for name, value in kept.items():
                setattr(own_source, name, value)

    def lines(self, records, kind, pid):
        return [record for record in records if record["kind"] == kind and record["pid"] == pid]

    def starts(self, records, pid):
        return [int(record["start"], 16) // 0x10000000 for record in self.lines(records, "vad", pid)]

    def test_reaching_the_record_limit_part_way_ends_that_walk_and_lists_no_later_program(self):
        # A limit of 10: program 4 lists its seven; program 8 has three left, lists 4, 2, 1 and then one line
        # saying the run's limit is reached; program 12 lists nothing and has that one line.
        records = self.own(seven_each(4, 8, 12), REGIONS_PER_RUN=10)
        spent = own_source.REGIONS_SPENT % 10
        self.assertEqual(self.starts(records, 4), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual(self.starts(records, 8), [4, 2, 1])
        self.assertEqual(self.starts(records, 12), [])
        for pid in (8, 12):
            self.assertEqual([line["error"] for line in self.lines(records, "vad_error", pid)], [spent], pid)
        self.assertEqual(self.lines(records, "vad_error", 4), [])

    def test_a_program_with_no_region_met_once_the_limit_is_spent_still_says_so(self):
        # Program 4 uses the whole limit of 7. Program 8 has no region at all (an empty tree): a walk of it
        # would list nothing and say nothing, and nobody could tell "none" from "not looked at".
        described = seven_each(4)
        described.programs.append(machine.Program(8, table=machine.HandleTable()))
        records = self.own(described, REGIONS_PER_RUN=7)
        self.assertEqual(self.starts(records, 4), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual([line["error"] for line in self.lines(records, "vad_error", 8)],
                         [own_source.REGIONS_SPENT % 7])
        # The other way: with one record to spare, the empty tree is walked and has nothing to say.
        records = self.own(described, REGIONS_PER_RUN=8)
        self.assertEqual(self.lines(records, "vad_error", 8), [])

    def test_a_run_that_uses_exactly_the_limit_lists_everything(self):
        records = self.own(seven_each(4, 8), REGIONS_PER_RUN=14)
        self.assertEqual([self.starts(records, pid) for pid in (4, 8)], [[4, 2, 1, 3, 6, 5, 7]] * 2)
        self.assertEqual([record for record in records if record["kind"] == "vad_error"], [])

    def test_a_walk_that_uses_exactly_what_is_left_keeps_its_line_that_the_list_is_not_whole(self):
        # A limit of 7 and a tree of seven: the walk lists all seven and stops on its own, not at the limit. The
        # kernel counts 9, so the walk adds the line that says the list is not whole: that line, not the run's
        # limit, is what this program's list ends with.
        described = seven_each(4)
        described.programs[0].region_count = 9
        records = self.own(described, REGIONS_PER_RUN=7)
        self.assertEqual(self.starts(records, 4), [4, 2, 1, 3, 6, 5, 7])
        self.assertEqual([line["error"] for line in self.lines(records, "vad_error", 4)],
                         [own_regions.NOT_WHOLE_TEXT % (9, 7)])

    def test_a_name_dropped_for_want_of_bytes_is_said_so(self):
        # Seven names of 20 bytes each ("abcdefghij" in UTF-16) a program, and 150 bytes for the run: program 4
        # gets seven (140 bytes); program 8 is refused all seven (10 bytes are left) and has one line that
        # says so; its regions are listed all the same.
        records = self.own(seven_each(4, 8, name="abcdefghij"), REGION_NAME_BYTES_PER_RUN=150)
        self.assertEqual([line["file"] for line in self.lines(records, "vad", 4)], ["abcdefghij"] * 7)
        self.assertEqual([line["file"] for line in self.lines(records, "vad", 8)], [None] * 7)
        self.assertEqual([line["error"] for line in self.lines(records, "vad_error", 8)],
                         [own_source.NAMES_SPENT % (150, 7)])
        self.assertEqual(self.lines(records, "vad_error", 4), [])

    def test_the_bounds_are_far_above_a_real_machine(self):
        # The lab's largest capture: 6,500 regions over 75 programs. One program's walk is bounded by
        # regions.NODE_LIMIT; the run's bound is above it. A real capture's names are about a megabyte.
        self.assertGreaterEqual(own_source.REGIONS_PER_RUN, 100 * 6500)
        self.assertGreaterEqual(own_source.REGIONS_PER_RUN, own_regions.NODE_LIMIT)
        self.assertGreaterEqual(own_source.REGION_NAME_BYTES_PER_RUN, 100 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
