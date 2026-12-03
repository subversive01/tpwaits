#!/usr/bin/env python3
"""The lab's "what does Windows keep for each kind" script, on made-up memory.
Run: python3 -I tests/test_a7_fields.py

The script must name a field by what it holds (the item's own callback, a pointer into a named file, a shared
constant), must report only the fields on which every item of a state agrees, and must print no address.
"""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, ROOT, as_format_4, big_world, read, with_end

sys.path.insert(0, os.path.join(ROOT, "lab"))
import a7_fields                                          # noqa: E402

from tpwaits import report                                # noqa: E402
from tpwaits.facts import Facts                           # noqa: E402

PID = 200                                                 # a program of the made-up world
HEAP = 0x1F000000000                                      # where the made-up records of this test live
NTDLL = {"start": 0x7FF800000000, "end": 0x7FF8001FFFFF, "file": "\\Windows\\System32\\ntdll.dll", "private": False}
HELPER = NTDLL["start"] + 0x4A2B0                          # "Windows' helper function"


def record(callback, context, armed):
    """A made-up record of the older wait call: helper at +0x50, the real callback at +0x20, context at +0x28."""
    body = bytearray(a7_fields.SPAN)
    struct.pack_into("<Q", body, 0x20, callback)
    struct.pack_into("<Q", body, 0x28, context)
    struct.pack_into("<Q", body, 0x50, HELPER)
    if armed:
        struct.pack_into("<Q", body, 0x160, 0x10001)
    return bytes(body)


class Fields(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.items, memory = [], bytearray()
        for index, state in enumerate(("armed", "armed", "armed", "unregistered")):
            callback, context = 0x7FF600001000 + 0x40 * index, 0x7000 + index
            self.items.append({"kind": "oldwait", "pid": PID, "index": index, "reg_handle": hex(HEAP + len(memory)),
                               "arm_handle": hex(0x100 + 4 * index), "callback": hex(callback),
                               "callback_kind": "module", "context": hex(context), "state": state})
            memory += record(callback, context, armed=state == "armed")
        self.vads = os.path.join(self.tmp.name, "vads")
        os.makedirs(self.vads)
        with open(os.path.join(self.vads, "pid.%d.vad.0x%x-0x%x.dmp" % (PID, HEAP, HEAP + len(memory) - 1)), "wb") as stream:
            stream.write(memory)
        self.memory = a7_fields.Memory(self.vads, PID)
        self.listed = [("oldwait", a7_fields.number(item["reg_handle"])) for item in self.items]

    def test_memory_is_read_by_address_and_only_inside_a_dump(self):
        own = a7_fields.number(self.items[1]["reg_handle"])
        self.assertEqual(self.memory.word(own + 0x50), HELPER)
        self.assertIsNone(self.memory.word(HEAP - 8))
        self.assertIsNone(a7_fields.Memory(self.vads, PID + 1).word(own))      # another program's dumps are not used

    def test_fields_are_named_by_what_they_hold_and_only_where_all_items_agree(self):
        found = a7_fields.fields(self.items, "oldwait", self.memory, [NTDLL], self.listed)
        armed = found["armed"]
        self.assertEqual((armed["items"], armed["items_read"]), (3, 3))
        self.assertEqual(armed["fields"], {0x20: "the item's own callback", 0x28: "the item's own context",
                                           0x50: "code or data in ntdll.dll at +0x4a2b0", 0x160: "the constant 0x10001"})
        # The idle one has no "armed" constant: the difference between the two states is what the tool needs.
        self.assertNotIn(0x160, found["unregistered"]["fields"])
        self.assertIn(0x50, found["unregistered"]["fields"])

    def test_a_field_that_differs_between_items_is_not_reported(self):
        self.items[0]["callback"] = hex(0x7FF600009999)       # the list and the memory now disagree for one item
        found = a7_fields.fields(self.items, "oldwait", self.memory, [NTDLL], self.listed)
        self.assertNotIn(0x20, found["armed"]["fields"])

    def test_the_tools_row_is_found_by_its_context_and_its_callback_is_judged(self):
        own = a7_fields.number(self.items[0]["reg_handle"])
        row = {"record": "finding", "status": "armed_verified", "reason": "both_sides_agree",
               "process": {"pid": PID, "name": "wdt3.exe"}, "trigger": {"handles": ["0x999"]},
               "action": {"record": hex(HEAP + 0x9000), "context": hex(own), "callback": hex(HELPER),
                          "callback_region": {"kind": "file", "file": NTDLL["file"]}}}
        says = a7_fields.what_the_tool_says(self.items[0], "oldwait", [row], [NTDLL])
        self.assertEqual(len(says), 1)
        self.assertIn("its context is this item", says[0])
        self.assertIn("ntdll.dll at +0x4a2b0", says[0])
        self.assertIn("NOT the item's own callback", says[0])
        self.assertEqual(a7_fields.what_the_tool_says(self.items[1], "oldwait", [row], [NTDLL]), ["no row"])
        # From kit v5 on the tool looks behind the helper, and the script says whether it found the item's own.
        row["action"]["behind"] = {"callback": self.items[0]["callback"], "context": self.items[0]["context"]}
        self.assertIn("BEHIND THE HELPER it shows the item's own callback and context",
                      a7_fields.what_the_tool_says(self.items[0], "oldwait", [row], [NTDLL])[0])
        row["action"]["behind"]["callback"] = hex(0x7FF600009999)
        self.assertIn("NOT the item's own", a7_fields.what_the_tool_says(self.items[0], "oldwait", [row], [NTDLL])[0].split("BEHIND")[1])

    def test_the_whole_script_runs_and_prints_no_address(self):
        path, _ = big_world(LAYOUTS["lab_shape"]).write(self.tmp.name, "w")
        records = with_end(as_format_4(read(path)))
        facts_path = os.path.join(self.tmp.name, "facts.jsonl")
        with open(facts_path, "w", encoding="utf-8") as stream:
            for line in records:
                stream.write(json.dumps(line) + "\n")
        findings_path = os.path.join(self.tmp.name, "findings.jsonl")
        report.write(findings_path, report.build(Facts(records=records))["findings"])
        truth = os.path.join(self.tmp.name, "serial.log")
        with open(truth, "w", encoding="utf-8") as stream:
            stream.write('WDT-TRUTH {"kind":"meta","pid":%d,"run":"W","role":"parent"}\r\n' % PID)
            for item in self.items:
                stream.write("WDT-TRUTH " + json.dumps(item) + "\r\n")
            stream.write("WDT-READY W\r\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = a7_fields.main(["--truth", truth, "--findings", findings_path, "--facts", facts_path, "--vads", self.vads])
        printed = out.getvalue()
        self.assertEqual(code, 0, printed)
        self.assertIn("== oldwait: 4 in the list", printed)
        self.assertIn("+0x020  the item's own callback", printed)
        self.assertIn("== where the callbacks of ALL programs' verified waits lie", printed)
        for item in self.items:                                # no address from the list is printed
            self.assertNotIn(item["reg_handle"][2:], printed)
            self.assertNotIn(item["callback"][2:], printed)


if __name__ == "__main__":
    unittest.main()
