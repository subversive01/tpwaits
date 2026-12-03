#!/usr/bin/env python3
"""The grading rules for blind runs, on made-up worlds. Run: python3 -I tests/test_score_rules.py"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, frozen, made_up

sys.path.insert(0, os.path.join(ROOT, "lab"))
import score_rules                                       # noqa: E402

from tpwaits import judge                                # noqa: E402
from tpwaits.facts import Facts                          # noqa: E402

L = LAYOUTS["lab_shape"]


def listed_block(world, packet, obj, pid):
    return {"block": made_up.short(packet + L["pkt_block"]), "wait_type": 2, "block_state": 4, "wait_key": 0,
            "queue": made_up.short(world.ports[pid]), "object": made_up.short(obj)}


class Rules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        facts, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        self.profile = frozen.calibrate(frozen.Facts(facts), frozen.load_truth(truth))

    def grade(self, world, name="w"):
        path, truth = world.write(self.tmp.name, name)
        records = judge.edges(Facts(path, allow_format_3=True), self.profile)
        return score_rules.grade(records, frozen.load_truth(truth))

    def test_a_clean_run_passes_and_agrees_with_the_frozen_scorer(self):
        for world in (made_up.world_a(L), made_up.world_b(L)):
            result = self.grade(world)
            self.assertEqual((result["verdict"], result["frozen_scorer"]["verdict"]), ("PASS", "PASS"))

    def test_a_miss_fails_exactly_as_the_frozen_scorer_says(self):
        world = made_up.world_b(L)
        world.drop_handle([obj for obj in world.walked if world.walked[obj] == "Event"][0])
        result = self.grade(world)
        self.assertEqual((result["verdict"], result["frozen_scorer"]["verdict"]), ("FAIL", "FAIL"))

    def test_rule_5_an_idle_wait_reported_unverified_fails_the_run(self):
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        event = made_up.ev(world, 100, 0)
        world.wait(100, 0, event, "armed", 0x1E000001000)
        world.wait(100, 1, event, "disarmed", 0x1E000002000)
        packet = max(world.kmem)                                    # the disarmed wait's packet, wrongly on the list
        world.wait_lists[event[0]].append(listed_block(world, packet, event[0], 100))
        result = self.grade(world)
        self.assertEqual(result["frozen_scorer"]["verdict"], "PASS")          # the frozen scorer lets it through
        self.assertTrue(result["rule5_idle_reported_unverified"])
        self.assertEqual(result["verdict"], "FAIL")

    def test_rule_6_a_wrongly_armed_row_with_no_program_record_fails_the_run(self):
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        event = made_up.ev(world, 100, 0)
        world.wait(100, 0, event, "armed", 0x1E000001000)
        world.wait(100, 1, event, "disarmed", 0x1E000002000)
        packet = max(world.kmem)
        world.wait_lists[event[0]].append(listed_block(world, packet, event[0], 100))
        struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)        # and it points at no program record
        result = self.grade(world)
        self.assertEqual(result["frozen_scorer"]["verdict"], "PASS")
        self.assertFalse(result["rule5_idle_reported_unverified"])            # nothing ties it to the key
        self.assertEqual(len(result["rule6_more_armed_rows_than_the_key_has"]), 1)
        self.assertEqual(result["verdict"], "FAIL")

    def test_rule_6_counts_a_kernel_waiter_that_has_no_packet(self):
        """Review finding M11, first case."""
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        event = made_up.ev(world, 100, 0)
        world.wait(100, 0, event, "armed", 0x1E000001000)
        world.wait_lists[event[0]].append(listed_block(world, 0xFFFFA00000F00000 - L["pkt_block"], event[0], 100))
        result = self.grade(world)
        self.assertEqual(result["frozen_scorer"]["verdict"], "PASS")
        self.assertTrue(any("no packet behind it" in line for line in result["rule6_more_armed_rows_than_the_key_has"]))
        self.assertEqual(result["verdict"], "FAIL")

    def test_rule_6_counts_a_block_listed_on_another_object_than_it_names(self):
        """Review finding M11, second case: an idle wait's packet wrongly on the key event's list, its block
        naming another object, and pointing at no program record."""
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        event, other = made_up.ev(world, 100, 0), made_up.ev(world, 100, 1)
        world.wait(100, 0, event, "armed", 0x1E000001000)
        world.wait(100, 1, other, "disarmed", 0x1E000002000)
        packet = max(world.kmem)
        world.wait_lists[event[0]].append(listed_block(world, packet, other[0], 100))
        struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
        result = self.grade(world)
        self.assertEqual(result["frozen_scorer"]["verdict"], "PASS")
        self.assertTrue(any("another object" in line for line in result["rule6_more_armed_rows_than_the_key_has"]))
        self.assertEqual(result["verdict"], "FAIL")

    def test_rule_6_ignores_objects_the_key_does_not_name(self):
        result = self.grade(made_up.world_a(L))                # it holds a runtime wait on an event outside the key
        self.assertFalse(result["rule6_more_armed_rows_than_the_key_has"])

    def test_rule_7_an_undefined_case_may_not_be_verified(self):
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        event = made_up.ev(world, 100, 0)
        world.wait(100, 0, event, "armed", 0x1E000001000)
        world.wait(100, 1, event, "armed", 0x1E000002000)
        world.truth[-1]["state"] = "armed_handle_closed"        # the key calls it undefined; the tool verified it
        result = self.grade(world)
        self.assertEqual(result["frozen_scorer"]["verdict"], "PASS")
        self.assertTrue(result["rule7_undefined_case_verified"])
        self.assertEqual(result["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main(verbosity=1)
