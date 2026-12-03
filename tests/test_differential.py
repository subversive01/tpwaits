#!/usr/bin/env python3
"""The new judge against the frozen research tool: the same edges, byte for byte, on made-up worlds.

Run: python3 -I tests/test_differential.py
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, frozen, lines, made_up, random_world, read, as_format_4, ROOT

from tpwaits import judge
from tpwaits.facts import Facts, FactsError

FROZEN = {"extractor/wdt_core.py": "9cc7163c249791d881b038b724b8704162d33c328f79fa3b86500006ee3cd73b",
          "extractor/volplugins/wdtfacts.py": "395255080a2f9e1cf181d30b82cc5a3ba8cbdb49fca5c65f752ec310ebdfb740"}


class FrozenFiles(unittest.TestCase):
    def test_the_frozen_files_are_the_frozen_files(self):
        for name, expected in FROZEN.items():
            with open(os.path.join(ROOT, name), "rb") as stream:
                self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), expected, name)


class Differential(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def profile(self, layout):
        facts, truth = made_up.world_a(layout).write(self.tmp.name, "calibration")
        profile = frozen.calibrate(frozen.Facts(facts), frozen.load_truth(truth))
        self.assertTrue(profile["complete"])
        return profile

    def both(self, world, profile, name, lose_memory=False):
        path, _ = world.write(self.tmp.name, name)
        if lose_memory:                 # one program's memory windows are not in the capture
            kept = read(path)
            first = min(r["pid"] for r in kept if r["kind"] == "umem")
            with open(path, "w") as stream:
                for record in kept:
                    if not (record["kind"] == "umem" and record["pid"] == first):
                        stream.write(json.dumps(record) + "\n")
        old = frozen.extract(frozen.Facts(path), profile)
        facts = Facts(path, allow_format_3=True)
        return old, judge.edges(facts, profile), facts

    def test_named_worlds_give_identical_edges(self):
        for label, layout in LAYOUTS.items():
            profile = self.profile(layout)
            for name, world in (("a", made_up.world_a(layout)), ("b", made_up.world_b(layout))):
                old, new, _ = self.both(world, profile, label + name)
                self.assertEqual(lines(old), lines(new), (label, name))

    def test_random_worlds_give_identical_edges(self):
        statuses = set()
        for label, layout in LAYOUTS.items():
            profile = self.profile(layout)
            for seed in range(150):
                old, new, _ = self.both(random_world(seed, layout), profile, "%s%d" % (label, seed))
                self.assertEqual(lines(old), lines(new), (label, seed))
                statuses.update(e["status"] for e in new if e["kind"] == "edge")
        self.assertEqual(statuses, {"armed_verified", "armed_unverified", "not_armed", "unknown"})

    def test_a_pass_in_the_detail_is_a_pass_in_the_judge(self):
        values = set()
        for label, layout in LAYOUTS.items():
            profile = self.profile(layout)
            for seed in range(60):
                old, new, facts = self.both(random_world(seed, layout), profile, "x%s%d" % (label, seed),
                                            lose_memory=seed % 3 == 0)
                self.assertEqual(lines(old), lines(new), (label, seed))
                for edge in new:
                    if edge["kind"] != "edge" or edge["pid"] is None:
                        continue
                    detail, _ = judge.explain(facts, profile, edge)
                    not_passed = sorted(name for name, value in detail.items() if value in ("fail", "not_read"))
                    self.assertEqual(not_passed, edge["failed"], (label, seed, edge["packet"]))
                    self.assertEqual(set(detail), set(judge.CHECKS))
                    values.update(detail.values())
        self.assertEqual(values, {"pass", "fail", "not_read", "not_applicable"})

    def test_memory_windows_that_do_not_start_on_an_8_byte_boundary_give_the_same_edges(self):
        """Review finding L1. Neither reader writes such windows, but the lookup must not depend on it."""
        layout = LAYOUTS["lab_shape"]
        profile = self.profile(layout)
        for seed in range(20):
            path, _ = random_world(seed, layout).write(self.tmp.name, "u%d" % seed)
            shifted = []
            for record in read(path):
                if record["kind"] == "umem":            # the same memory, the window cut 4 bytes later
                    record = dict(record, addr=hex(int(record["addr"], 16) + 4), hex=record["hex"][8:],
                                  holes=[[max(0, h - 4), n] for h, n in record["holes"]])
                shifted.append(record)
            with open(path, "w") as stream:
                for record in shifted:
                    stream.write(json.dumps(record) + "\n")
            old = frozen.extract(frozen.Facts(path), profile)
            self.assertEqual(lines(old), lines(judge.edges(Facts(path, allow_format_3=True), profile)), seed)

    def test_format_4_facts_give_the_same_edges(self):
        layout = LAYOUTS["lab_shape"]
        profile = self.profile(layout)
        for seed in range(40):
            path, _ = random_world(seed, layout).write(self.tmp.name, "f%d" % seed)
            old = frozen.extract(frozen.Facts(path), profile)
            new = judge.edges(Facts(records=as_format_4(read(path))), profile)
            # the regions were split into code and data, which r3's own region words do not see
            self.assertEqual(lines(old), lines(new), seed)


class Refusals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path, _ = made_up.world_a().write(self.tmp.name, "a")

    def test_format_3_needs_the_lab_switch(self):
        with self.assertRaises(FactsError):
            Facts(self.path)
        Facts(self.path, allow_format_3=True)

    def test_a_format_4_file_without_its_end_line_is_cut_short(self):
        with self.assertRaises(FactsError):
            Facts(records=as_format_4(read(self.path), drop_end=True))

    def test_damaged_and_hand_made_files_are_refused_not_crashed_on(self):
        """Review findings L2 and L3."""
        good = read(self.path)
        damaged = {
            "a line without a kind": good[:5] + [{"pid": 1}] + good[5:],
            "a number where hex text belongs": [dict(r, obj=123) if r["kind"] == "packet" else r for r in good],
            "a meta line without offsets": [{k: v for k, v in good[0].items() if k != "offsets"}] + good[1:],
            "a line that is a list": good[:3] + [[1, 2]] + good[3:],
            "a handle line with no handle number": [dict(r, h=None) if r["kind"] == "handle" else r for r in good],
        }
        for label, records in damaged.items():
            with self.assertRaises(FactsError, msg=label):
                Facts(records=records, allow_format_3=True)
        with self.assertRaises(FactsError):
            Facts(os.path.join(self.tmp.name, "no-such-file.jsonl"))

    def test_other_formats_and_missing_inventory_are_refused(self):
        records = read(self.path)
        with self.assertRaises(FactsError):
            Facts(records=[dict(records[0], format=2)] + records[1:], allow_format_3=True)
        with self.assertRaises(FactsError):
            Facts(records=[r for r in records if r["kind"] != "inventory"], allow_format_3=True)


if __name__ == "__main__":
    unittest.main(verbosity=1)
