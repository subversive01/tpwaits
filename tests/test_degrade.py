#!/usr/bin/env python3
"""The degrade test: take facts away the way a poorer capture would, and check that no answer gets more certain.

A row may move only towards "unknown" or "armed_unverified". No row may become "not_armed" or "armed_verified".
A program whose rows changed, or that lost a row, may not be reported as completely read.
Run: python3 -I tests/test_degrade.py
"""
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, as_format_4, big_world, random_world, read, with_end

from tpwaits import layout as layouts, report
from tpwaits.facts import Facts, FactsError

LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
ALLOWED = {"armed_verified": {"armed_verified", "armed_unverified", "unknown"},
           "armed_unverified": {"armed_unverified", "unknown"},
           "not_armed": {"not_armed", "unknown"},
           "unknown": {"unknown"}}


def degrade(records, rng, share):
    """Lose records at random, leaving the trace the reader leaves when it cannot read something."""
    handles = [r for r in records if r["kind"] == "handle"]
    out = []
    for record in records:
        kind, roll = record["kind"], rng.random()
        if kind == "umem" and roll < share:
            out.append({"kind": "window_not_read", "pid": record["pid"], "addr": record["addr"], "why": "not in the capture"})
        elif kind == "object" and roll < share / 2:
            out.append(dict(record, wait_list=None, wait_list_error="header_unreadable"))
        elif kind == "packet" and roll < share / 2:
            owners = [{"pid": h["pid"], "h": h["h"]} for h in handles if h["obj"] == record["obj"]]
            out.append({"kind": "packet_not_read", "obj": record["obj"], "why": "not in the capture", "owners": owners})
        elif kind == "handle" and roll < share / 4:
            out.append({"kind": "handle_page_unreadable", "pid": record["pid"], "address": "0x0", "level": 0})
        else:
            out.append(record)
    return with_end(out)                    # the reader counts the lines it really wrote


def rows_of(findings):
    return {r["id"]: r for r in findings if r["record"] == "finding"}


def true_layout(L):
    """The made-up world's own layout, handed over as a lab layout: the layout decision is then not in play."""
    return {"complete": True, "name": "the made-up world's own layout",
            "packet": {"block_off": L["pkt_block"], "refs": sorted([[L["pkt_key"], L["tp_direct"]], [L["pkt_apc"], 0]]),
},
            "tp_wait": {"callback_off": L["tp_callback"], "context_off": L["tp_context"],
                        "handle_off": L["tp_handle"], "waitpkt_off": L["tp_waitpkt"]}}


class Degrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def check(self, world, seeds, tag, known=None, explicit=None):
        """Returns (rows that moved, runs in which losing facts tipped an unconfirmed layout into a confirmed one)."""
        path, _ = world.write(self.tmp.name, tag)
        whole = as_format_4(read(path))
        before = report.build(Facts(records=whole), known=known, explicit=explicit)["findings"]
        base, moved, tipped = rows_of(before), 0, 0
        for seed in seeds:
            rng = random.Random(seed)
            lost = degrade(whole, rng, rng.choice([0.05, 0.2, 0.5]))
            after = report.build(Facts(records=lost), known=known, explicit=explicit)["findings"]
            if before[0]["layout"]["evidence"] == "not_confirmed" and after[0]["layout"]["evidence"] != "not_confirmed":
                tipped += 1         # the layout decision is a count; see the note in test_the_layout_decision
                continue
            now = rows_of(after)
            for row_id, row in now.items():
                was = base.get(row_id)
                if was is None:
                    self.assertIn(row["status"], ("unknown", "armed_unverified"), (tag, seed, row_id))
                    continue
                self.assertIn(row["status"], ALLOWED[was["status"]], (tag, seed, row_id, was["status"]))
                moved += row["status"] != was["status"]
            for program in (r for r in after if r["record"] == "process"):
                prefix = "%s:" % program["pid"]
                mine_before = {i: r["status"] for i, r in base.items() if i.startswith(prefix)}
                mine_after = {i: r["status"] for i, r in now.items() if i.startswith(prefix)}
                if mine_before != mine_after:
                    self.assertFalse(program["coverage"]["complete"], (tag, seed, program["pid"]))
                    self.assertNotEqual(program["statement"], "none_found_coverage_complete", (tag, seed, program["pid"]))
        return moved, tipped

    def test_with_a_given_layout_no_row_gets_more_certain(self):
        """The strict guarantee: per row, for a given layout, on ordinary and on awkward worlds."""
        moved = 0
        for label, L in LAYOUTS.items():
            layout = true_layout(L)
            moved += self.check(big_world(L, programs=5, waits=14), range(30), "g" + label, explicit=layout)[0]
            for seed in range(25):
                count, tipped = self.check(random_world(seed, L), range(4), "r%s%d" % (label, seed), explicit=layout)
                moved += count
                self.assertEqual(tipped, 0)
        self.assertGreater(moved, 200)            # the test really did take things away

    def test_with_a_confirmed_layout_no_row_gets_more_certain(self):
        """The layout engine in play: once the capture confirmed a layout, losing facts only lowers certainty."""
        for label, L in LAYOUTS.items():
            moved, tipped = self.check(big_world(L, programs=5, waits=14), range(40), "e" + label, known=[])
            self.assertEqual(tipped, 0)
            self.assertGreater(moved, 50)
        moved, tipped = self.check(big_world(LAYOUTS["lab_shape"], programs=5, waits=14), range(40), "lab", known=LAB)
        self.assertEqual(tipped, 0)

    def test_lines_that_vanish_without_a_trace_are_refused(self):
        """Review finding L3. If lines go missing and the end line still counts them, the file is refused:
        otherwise a program whose packet handles vanished would look as if it had nothing armed."""
        path, _ = big_world(LAYOUTS["lab_shape"]).write(self.tmp.name, "gone")
        whole = as_format_4(read(path))
        cut = [r for r in whole if not (r["kind"] == "handle" and r["pid"] == 200 and r["type"] == "WaitCompletionPacket")]
        self.assertLess(len(cut), len(whole))
        with self.assertRaises(FactsError):
            Facts(records=cut)

    def test_the_layout_decision_can_be_tipped_and_the_result_shows_what_it_rests_on(self):
        """A stated limit, not a guarantee. Confirming a layout is a count over the records that could be read.
        If a capture is not confirmed because many records disagree, losing those records can tip it. So the
        result always says how many records were read, how many agreed and how many were not read."""
        tipped = 0
        for seed in range(25):
            tipped += self.check(random_world(seed, LAYOUTS["lab_shape"]), range(4), "t%d" % seed, known=LAB)[1]
        self.assertGreater(tipped, 0)             # it does happen on tiny worlds with many odd waits
        path, _ = big_world(LAYOUTS["lab_shape"]).write(self.tmp.name, "shown")
        fit = report.build(Facts(records=as_format_4(read(path))), known=LAB)["findings"][0]["layout"]["fit"]
        for key in ("armed_packets_in_ordinary_programs", "record_not_read", "records_judged", "names_both_back",
                    "points_at_no_record"):
            self.assertIn(key, fit)


if __name__ == "__main__":
    unittest.main(verbosity=1)
