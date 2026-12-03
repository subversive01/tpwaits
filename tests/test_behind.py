#!/usr/bin/env python3
"""Looking behind Windows' helper: waits made with the older call. Run: python3 -I tests/test_behind.py

What the lab found (order a7): a wait made with RegisterWaitForSingleObject is a thread-pool wait whose callback
is a helper inside ntdll.dll and whose context is a small record. That record holds the function the program
really registered, its context, and a handle to the very object the wait is armed on.

The rules these tests pin:
  - the function behind the helper is shown ONLY when that record names the wait's own target back;
  - it is never shown from memory that was not captured, and never when no known layout describes the record;
  - where the function sits in the record is labelled as assumed unless this exact build was tested in the lab;
  - none of this changes a status or the lab edges.
"""
import copy
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import CODE, HEAP, LAYOUTS, as_format_4, big_world, made_up, read, with_end

from tpwaits import judge, layout as layouts, report      # noqa: E402
from tpwaits.facts import Facts                            # noqa: E402

L = LAYOUTS["lab_shape"]
LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
SHAPE = LAB[0]["registered_wait"]                          # where the lab found the three fields
PID = 980
HELPER = made_up.K32[0] + 0x52C0                           # "Windows' helper": a function inside a file
REAL = CODE[0] + 0x7000                                    # the function really registered: in no file
REAL_CONTEXT = 0x7001
RECORD = HEAP[0] + 0x00F00000                              # the record behind the helper


def behind_line(handle, callback=REAL, context=REAL_CONTEXT, address=RECORD):
    """A facts line holding the record behind the helper, as the reader writes it."""
    body = bytearray(0x60)
    struct.pack_into("<Q", body, SHAPE["callback_off"], callback)
    struct.pack_into("<Q", body, SHAPE["context_off"], context)
    struct.pack_into("<Q", body, SHAPE["handle_off"], handle)
    return {"kind": "behind", "pid": PID, "addr": hex(address), "hex": bytes(body).hex()}


class Behind(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        world = big_world(L)
        world.process(PID, "oldcall.exe", specimen=False)
        self.event = made_up.ev(world, PID, 0, truth=False)        # (object, handle number, index)
        self.other = made_up.ev(world, PID, 1, truth=False)
        world.wait(PID, 0, self.event, "armed", HELPER, context=RECORD, truth=False)
        self.packet = max(world.kmem)
        path, _ = world.write(self.tmp.name, "w")
        self.records = [r for r in as_format_4(read(path)) if r["kind"] != "end"]

    def findings(self, extra=(), known=LAB):
        return report.build(Facts(records=with_end(self.records + list(extra))), known=known)["findings"]

    def row(self, findings):
        rows = [r for r in findings if r["record"] == "finding" and r["process"]["pid"] == PID]
        self.assertEqual(len(rows), 1, [r["id"] for r in rows])
        return rows[0]

    def test_the_function_behind_the_helper_is_shown_when_the_record_names_the_target_back(self):
        findings = self.findings([behind_line(self.event[1])])
        row = self.row(findings)
        self.assertEqual((row["status"], row["reason"]), ("armed_verified", "both_sides_agree"))
        self.assertEqual(row["action"]["callback"], hex(HELPER))               # what the wait's record says
        self.assertEqual(row["action"]["callback_region"]["kind"], "file")
        behind = row["action"]["behind"]
        self.assertEqual(behind["made_with"], "older_wait_call")
        self.assertEqual((behind["callback"], behind["context"]), (hex(REAL), hex(REAL_CONTEXT)))
        self.assertEqual(behind["callback_region"]["kind"], "private_no_file")
        self.assertIn("helper", row["sentence"])
        self.assertIn(hex(REAL), row["sentence"])
        self.assertIn("in private memory with no file behind it", row["sentence"])
        self.assertEqual(findings[0]["behind_helper"]["older_wait_call"], 1)

    def test_its_position_is_labelled_assumed_unless_this_build_was_tested_in_the_lab(self):
        row = self.row(self.findings([behind_line(self.event[1])]))
        self.assertEqual(row["action"]["behind"]["position"], "assumed_from_known_layout")
        self.assertIn("assumed from a known layout", row["sentence"])

    def test_on_a_build_the_lab_checked_the_position_is_not_called_assumed(self):
        """Both lab builds had the record checked against an answer key (order a7). A capture of exactly such
        a build, read through that build's own layout file, says "lab_tested" and adds no caveat."""
        for item in layouts.load_known():
            self.assertIn("registered_wait", item, item["file"])
            records = [dict(r) for r in self.records]
            records[0] = dict(records[0], build=dict(records[0]["build"], pdb_guid=item["identity"]["kernel"]["pdb_guid"],
                                                     pdb_age=item["identity"]["kernel"]["pdb_age"]),
                              ntdll=dict(item["identity"]["ntdll"], state="read"))
            findings = report.build(Facts(records=with_end(records + [behind_line(self.event[1])])))["findings"]
            self.assertEqual(findings[0]["layout"]["evidence"], "lab_tested", item["file"])
            row = self.row(findings)
            self.assertEqual(row["action"]["behind"]["position"], "lab_tested", item["file"])
            self.assertNotIn("assumed from a known layout", row["sentence"])

    def test_a_record_that_names_another_object_is_not_taken(self):
        """The cross-check. A handle to a different object, or a number that is no handle at all."""
        for handle in (self.other[1], 0x7FFC, 0):
            row = self.row(self.findings([behind_line(handle)]))
            self.assertNotIn("behind", row["action"], hex(handle))
            self.assertNotIn("helper", row["sentence"])

    def test_memory_that_was_not_captured_shows_nothing(self):
        findings = self.findings()
        self.assertNotIn("behind", self.row(findings)["action"])
        self.assertEqual(findings[0]["behind_helper"]["older_wait_call"], 0)

    def test_without_a_known_layout_for_the_record_nothing_is_shown(self):
        bare = copy.deepcopy(LAB)
        del bare[0]["registered_wait"]
        self.assertNotIn("behind", self.row(self.findings([behind_line(self.event[1])], known=bare))["action"])

    def test_a_function_that_is_not_a_program_address_is_not_shown(self):
        row = self.row(self.findings([behind_line(self.event[1], callback=0x1234)]))
        self.assertNotIn("behind", row["action"])

    def test_the_lab_edges_and_every_status_stay_exactly_as_they_were(self):
        plain = Facts(records=with_end(self.records))
        with_record = Facts(records=with_end(self.records + [behind_line(self.event[1])]))
        chosen_plain, _ = layouts.choose(plain, known=LAB)
        chosen_with, _ = layouts.choose(with_record, known=LAB)
        self.assertEqual(judge.edges(plain, chosen_plain), judge.edges(with_record, chosen_with))
        before = [(r["id"], r["status"], r["reason"]) for r in self.findings() if r["record"] == "finding"]
        after = [(r["id"], r["status"], r["reason"]) for r in self.findings([behind_line(self.event[1])])
                 if r["record"] == "finding"]
        self.assertEqual(before, after)

    def test_a_callback_inside_a_file_is_given_with_its_offset_in_the_file(self):
        row = self.row(self.findings())
        self.assertEqual(row["action"]["callback_region"]["offset"], "0x52c0")
        self.assertIn("at +0x52c0", row["sentence"])

    def test_the_rows_to_read_first_are_those_whose_function_lies_in_no_file(self):
        """The helper lies in a file; the function behind it does not. The row is on the list because of
        the function behind it. With the record not captured, only the helper is known, and it is not."""
        with_record = self.findings([behind_line(self.event[1])])
        self.assertIn(self.row(with_record)["id"], with_record[0]["read_first"]["rows"])
        without = self.findings()
        self.assertNotIn(self.row(without)["id"], without[0]["read_first"]["rows"])


if __name__ == "__main__":
    unittest.main()
