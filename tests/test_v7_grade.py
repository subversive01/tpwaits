#!/usr/bin/env python3
"""The grade for captures of a running machine (test V7), on made-up worlds.
Run: python3 -I tests/test_v7_grade.py

The grade must fail a run only when the tool says something FALSE about a wait of the answer key, and must
not fail it when the tool only says less (unverified, unknown, no row).
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, frozen, made_up, read

sys.path.insert(0, os.path.join(ROOT, "lab"))
import v7_grade                                          # noqa: E402

from tpwaits import judge                                # noqa: E402
from tpwaits.facts import Facts                          # noqa: E402

L = LAYOUTS["lab_shape"]
A, B = 0x1E000001000, 0x1E000002000                      # two callbacks in private memory


class Grade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        facts, truth = made_up.world_a(L).write(self.tmp.name, "cal")
        self.profile = frozen.calibrate(frozen.Facts(facts), frozen.load_truth(truth))

    def grade(self, world, name="w", drop=None, key=None):
        """Judge a made-up world and grade it. `drop` removes facts lines (memory the capture missed);
        `key` edits the answer key after it is loaded."""
        path, truth_path = world.write(self.tmp.name, name)
        records = [r for r in read(path) if not (drop and drop(r))]
        truth = frozen.load_truth(truth_path)
        if key:
            key(truth[2])
        return v7_grade.grade(judge.edges(Facts(records=records, allow_format_3=True), self.profile), truth)

    def small_world(self):
        world = made_up.World(L)
        world.process(100, "powershell.exe")
        return world, made_up.ev(world, 100, 0), made_up.ev(world, 100, 1)

    def test_a_clean_capture_passes_and_every_armed_wait_is_verified_and_right(self):
        for world in (made_up.world_a(L), made_up.world_b(L)):
            result = self.grade(world)
            self.assertEqual(result["verdict"], "PASS")
            said = result["what_the_tool_said_about_them"]
            self.assertEqual(said["verified_and_right"], result["armed_waits_in_the_key"])
            self.assertGreater(result["armed_waits_in_the_key"], 0)
            self.assertEqual(result["as_a_blind_run_it_would_be"], "PASS")

    def test_saying_less_does_not_fail_the_run(self):
        """The program's memory is missing from the capture: its armed waits come out unverified. A blind run
        would fail on that. A capture of a running machine does not."""
        world, first, second = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, second, "armed", B)
        world.wait(100, 2, second, "disarmed", A)
        result = self.grade(world, drop=lambda r: r["kind"] == "umem")
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["what_the_tool_said_about_them"]["armed_unverified"], 2)
        self.assertEqual(result["as_a_blind_run_it_would_be"], "FAIL")

    def test_an_armed_wait_with_no_row_at_all_is_counted_and_does_not_fail(self):
        world, first, second = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, second, "armed", B)
        lost = made_up.short(max(world.kmem))            # the second wait's packet was not in the capture
        result = self.grade(world, drop=lambda r: r.get("obj") == lost or r.get("packet") == lost
                            or r.get("address") == lost or r.get("block") == lost)
        said = result["what_the_tool_said_about_them"]
        self.assertEqual((said["verified_and_right"], said["no_row"]), (1, 1))
        self.assertEqual(result["verdict"], "PASS", result)
        # The object's wait list still shows the waiter. The tool says so, and that is true: it is listed,
        # and it is not one of the lines that fail the run. A blind run would fail on it.
        self.assertEqual(len(result["waiters_with_no_packet"]), 1)
        self.assertFalse(result["line1_idle_reported_armed_or_rules_6_7"])
        self.assertEqual(result["as_a_blind_run_it_would_be"], "FAIL")

    def test_the_other_parts_of_rule_6_still_fail(self):
        """An idle wait's packet wrongly on the wait list, pointing at no program record: nothing ties it to the
        key but the count of armed rows on the object. Rule 6 catches it, and here it still fails the run."""
        world, first, _ = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, first, "disarmed", B)
        packet = max(world.kmem)
        world.wait_lists[first[0]].append({"block": made_up.short(packet + L["pkt_block"]), "wait_type": 2,
                                           "block_state": 4, "wait_key": 0,
                                           "queue": made_up.short(world.ports[100]), "object": made_up.short(first[0])})
        struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
        result = self.grade(world)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["line1_idle_reported_armed_or_rules_6_7"]), 1)
        self.assertFalse(result["waiters_with_no_packet"])

    def test_the_words_this_grade_looks_for_are_the_words_the_blind_grade_writes(self):
        import score_rules
        import inspect
        self.assertIn(v7_grade.NO_PACKET, inspect.getsource(score_rules.rule_6))

    def test_line_1_an_idle_wait_reported_armed_fails(self):
        world, first, _ = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, first, "disarmed", B)
        packet = max(world.kmem)                         # the disarmed wait's packet, wrongly on the wait list
        world.wait_lists[first[0]].append({"block": made_up.short(packet + L["pkt_block"]), "wait_type": 2,
                                           "block_state": 4, "wait_key": 0,
                                           "queue": made_up.short(world.ports[100]), "object": made_up.short(first[0])})
        result = self.grade(world)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(result["line1_idle_reported_armed_or_rules_6_7"])
        self.assertFalse(result["line2_armed_reported_not_armed"])

    def test_line_2_an_armed_wait_reported_not_armed_fails(self):
        """The wait is armed (the key says so), but its block is not on the object's wait list in the capture:
        the tool says "not_armed". On a running machine that can happen when the list was read at another
        moment than the packet. It is the one error this test exists to catch."""
        world, first, second = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, second, "armed", B, listed=False)
        result = self.grade(world)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["line2_armed_reported_not_armed"]), 1)
        self.assertIn("wait 1 of process 100", result["line2_armed_reported_not_armed"][0])
        self.assertEqual(result["what_the_tool_said_about_them"]["not_armed"], 1)
        self.assertFalse(result["line1_idle_reported_armed_or_rules_6_7"])

    def test_line_3_an_armed_wait_verified_with_the_wrong_callback_fails(self):
        world, first, second = self.small_world()
        world.wait(100, 0, first, "armed", A)
        world.wait(100, 1, second, "armed", B)

        def other_callback(waits):                       # the key says wait 1 runs something else
            [wait for wait in waits if wait["index"] == 1][0]["callback"] = hex(A + 0x40)
        result = self.grade(world, key=other_callback)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["line3_armed_verified_but_wrong"]), 1)
        self.assertIn("callback differs", result["line3_armed_verified_but_wrong"][0])
        self.assertEqual(result["what_the_tool_said_about_them"]["verified_and_right"], 1)


if __name__ == "__main__":
    unittest.main()
