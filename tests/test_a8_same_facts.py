#!/usr/bin/env python3
"""The lab's "same facts" check, on made-up data. Run: python3 -I tests/test_a8_same_facts.py"""
import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, as_format_4, big_world, read, with_end

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a8_same_facts                                       # noqa: E402


class SameFacts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path, _ = big_world(LAYOUTS["lab_shape"]).write(self.tmp.name, "w")
        self.old = with_end([r for r in as_format_4(read(path)) if r["kind"] != "end"])
        self.old[0]["reader"] = "tpwaits 0.2.0"
        body = [r for r in copy.deepcopy(self.old) if r["kind"] != "end"]
        body[0]["reader"] = "tpwaits 0.3.0"                 # the version differs: allowed
        at = next(i for i, r in enumerate(body) if r["kind"] == "umem") + 1
        body.insert(at, {"kind": "behind", "pid": body[at - 1]["pid"], "addr": "0x1f000000800", "hex": "00" * 8})
        self.new = with_end(body)

    def test_a_new_reader_that_only_adds_its_own_lines_is_the_same(self):
        same, out = a8_same_facts.compare(self.old, self.new)
        self.assertTrue(same, out)
        self.assertIn("of which 1 are of kind 'behind'", out[0])

    def test_any_other_line_that_differs_is_reported_by_kind(self):
        changed = copy.deepcopy(self.new)
        line = next(r for r in changed if r["kind"] == "handle")
        line["h"] = "0x7ff0"
        same, out = a8_same_facts.compare(self.old, changed)
        self.assertFalse(same)
        self.assertIn('"handle": 1', out[-1])

    def test_a_missing_or_added_line_is_reported(self):
        shorter = [r for i, r in enumerate(self.new) if not (r["kind"] == "umem" and i % 2)]
        self.assertFalse(a8_same_facts.compare(self.old, shorter)[0])
        longer = self.new[:-1] + [{"kind": "reader_note", "note": "x"}] + self.new[-1:]
        self.assertFalse(a8_same_facts.compare(self.old, longer)[0])

    def test_a_different_count_in_the_last_line_is_a_difference(self):
        changed = copy.deepcopy(self.new)
        changed[-1]["records"]["handle"] += 1
        self.assertFalse(a8_same_facts.compare(self.old, changed)[0])


if __name__ == "__main__":
    unittest.main()
