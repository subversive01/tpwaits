#!/usr/bin/env python3
"""Naming the function a callback points at. Run: python3 -I tests/test_functions.py

The reader looks each pointer up in the file's own list of exported functions and writes "export" lines.
The rules these tests pin for what the report makes of them:
  - a callback at the very start of an exported function is named, in the row and in the sentence;
  - a callback past the start of one is NOT named in the sentence (the place most likely belongs to a function
    of the file's own that has no public name); the row carries the nearest exported function before it;
  - a file whose list was not read says so; a callback outside every file has no name;
  - the header counts the rows by the function they name;
  - the function behind Windows' helper is named the same way;
  - nothing else about a row changes.
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, as_format_4, big_world, made_up, read, with_end

from tpwaits import layout as layouts, report             # noqa: E402
from tpwaits.facts import Facts                            # noqa: E402

L = LAYOUTS["lab_shape"]
LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
K32_FILE = "\\Windows\\System32\\kernel32.dll"


class Functions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path, _ = big_world(L).write(self.tmp.name, "w")
        self.records = [r for r in as_format_4(read(path)) if r["kind"] != "end"]
        plain = self.findings()
        # The verified waits whose callback lies in the made-up kernel32.dll, and where in it.
        self.in_file = [r for r in plain if r["record"] == "finding" and r["status"] == "armed_verified"
                        and r["action"]["callback_region"].get("kind") == "file"]
        self.assertGreater(len(self.in_file), 3)
        self.file = self.in_file[0]["action"]["callback_region"]["file"]
        self.base = hex(int(self.in_file[0]["action"]["callback"], 16) - int(self.in_file[0]["action"]["callback_region"]["offset"], 16))

    def findings(self, extra=()):
        return report.build(Facts(records=with_end(self.records + list(extra))), known=LAB)["findings"]

    def export(self, row, exact=(), before=None):
        return {"kind": "export", "file": self.file, "base": self.base, "rva": row["action"]["callback_region"]["offset"],
                "exact": list(exact), "before": before}

    def row(self, findings, like):
        return next(r for r in findings if r["record"] == "finding" and r["id"] == like["id"])

    def test_a_callback_at_the_start_of_an_exported_function_is_named(self):
        first = self.in_file[0]
        row = self.row(self.findings([self.export(first, ["NtContinue"])]), first)
        region = row["action"]["callback_region"]
        self.assertEqual(region["function"], "NtContinue")
        self.assertNotIn("nearest_function_before", region)
        self.assertIn("the start of its exported function NtContinue", row["sentence"])
        self.assertEqual((region["kind"], region["file"], region["offset"]),
                         ("file", first["action"]["callback_region"]["file"], first["action"]["callback_region"]["offset"]))

    def test_two_names_for_one_place_are_both_given(self):
        first = self.in_file[0]
        region = self.row(self.findings([self.export(first, ["ZwContinue", "NtContinue"])]), first)["action"]["callback_region"]
        self.assertEqual((region["function"], region["function_also"]), ("NtContinue", ["ZwContinue"]))

    def test_a_callback_past_the_start_is_not_named_in_the_sentence(self):
        first = self.in_file[0]
        row = self.row(self.findings([self.export(first, [], ["RtlSomething", "0x1c"])]), first)
        region = row["action"]["callback_region"]
        self.assertNotIn("function", region)
        self.assertEqual(region["nearest_function_before"], {"name": "RtlSomething", "offset": "0x1c"})
        self.assertNotIn("RtlSomething", row["sentence"])
        self.assertEqual(row["sentence"], first["sentence"])

    def test_without_a_line_for_it_a_row_is_what_it_was(self):
        first, second = self.in_file[0], self.in_file[1]
        found = self.findings([self.export(first, ["NtContinue"])])
        self.assertEqual(self.row(found, second), second)
        unread = {"kind": "exports_not_read", "pid": 200, "file": self.file, "base": self.base, "why": "not in the capture"}
        region = self.row(self.findings([unread]), first)["action"]["callback_region"]
        self.assertEqual(region["functions_list"], "not_read")
        self.assertNotIn("function", region)

    def test_the_row_says_why_a_place_in_a_file_has_no_name(self):
        first = self.in_file[0]
        cases = (([self.export(first)], "nothing_at_or_before"),                # the list was read; nothing starts there
                 ([{"kind": "exports_none", "file": self.file, "base": self.base}], "file_offers_none"),
                 ([{"kind": "exports_not_read", "file": self.file, "base": self.base,
                    "why": "not a program file: no program header at the start of its mapping"}], "not_a_program_file"))
        for lines, expected in cases:
            region = self.row(self.findings(lines), first)["action"]["callback_region"]
            self.assertEqual(region.get("functions_list"), expected)
            self.assertNotIn("function", region)
        self.assertNotIn("functions_list", self.row(self.findings(), first)["action"]["callback_region"])

    def test_text_from_the_capture_is_cleaned(self):
        first = self.in_file[0]
        row = self.row(self.findings([self.export(first, ['Bad"Name\x1b[31m'])]), first)
        self.assertNotIn('"', row["action"]["callback_region"]["function"])
        self.assertNotIn("\x1b", row["sentence"])

    def test_the_header_counts_rows_by_the_function_they_name(self):
        lines = [self.export(self.in_file[0], ["NtContinue"]), self.export(self.in_file[1], ["NtContinue"]),
                 self.export(self.in_file[2], ["Sleep"]), self.export(self.in_file[3], [], ["Other", "0x8"])]
        lines = list({(l["rva"]): l for l in lines}.values())               # one line per place, as the reader writes
        header = self.findings(lines)[0]["functions_named"]
        named = [l for l in lines if l["exact"]]
        rows = sum(1 for r in self.in_file if r["action"]["callback_region"]["offset"] in {l["rva"] for l in named})
        self.assertEqual(header["rows"], rows)
        self.assertEqual(sum(header["by_function"].values()), rows)
        self.assertTrue(all(key.startswith("kernel32.dll!") for key in header["by_function"]))
        self.assertEqual(self.findings()[0]["functions_named"], {"rows": 0, "by_function": {}})

    def test_nothing_else_about_any_row_changes(self):
        lines = [self.export(row, ["F%d" % i]) for i, row in enumerate(self.in_file)]
        lines = list({l["rva"]: l for l in lines}.values())
        before, after = self.findings(), self.findings(lines)
        strip = lambda found: [(r["id"], r["kind"], r["status"], r["reason"], r["checks"], r["trigger"], r["evidence"],
                                r["action"]["callback"], r["action"]["context"]) for r in found if r["record"] == "finding"]
        self.assertEqual(strip(before), strip(after))
        self.assertEqual([r for r in before if r["record"] == "process"], [r for r in after if r["record"] == "process"])


if __name__ == "__main__":
    unittest.main()
