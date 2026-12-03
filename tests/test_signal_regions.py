#!/usr/bin/env python3
"""The lab's look at the region lines behind rows with the signal function_in_no_file, on made-up data.
Run: python3 -I tests/test_signal_regions.py

THE MADE-UP CAPTURE
    The capture of tests/test_signals.py (one program, service.exe, pid 1234: twelve waits, a timer queue),
    with its region lines changed so that every kind of place is met, and two more programs of the same name
    with no rows (pid 1000 with region lines of its own, pid 2000 with none). The region lines of pid 1234, in
    the order of the facts:

        [0] kernel32.dll      0x7ff800000000-0x7ff8000fffff   private no,  code yes, file yes   (256 pages)
        [1] P                 0x7ff800002000-0x7ff800002fff   private yes, code yes, no file    (1 page, inside [0])
        [2] M                 0x7ff800007000-0x7ff800007fff   private no,  code no,  no file    (1 page, inside [0])
        [3] ntdll.dll, low    0x7ff900000000-0x7ff900000fff   private no,  code yes, file yes   (1 page)
        [4] ntdll.dll, high   0x7ff900005000-0x7ff9000fffff   private no,  code yes, file yes
        [5] the heap          0x1f000000000-0x1f0000fffff     private yes, code no,  no file    (256 pages)
        [6] a mapping         0x20000000000-0x200000fffff     private no,  code no,  no file

    So, of the rows with the signal, in the order of the findings:
        wait 1   made with the older call: its function, behind Windows' helper, is ntdll.dll + 0x2000, which no
                 line holds (the ntdll.dll lines leave 0x1000 to 0x4fff out): not_listed. Between it and the last
                 byte of [3] lie 0x1000 to 0x1fff (1 page); between it and the first byte of [4] lie 0x2001 to
                 0x4fff (0x2fff bytes: 2 whole pages).
        wait 5   its function is the heap + 0x900: private_no_file, in [5], code no.
        timer 1, timer 2, timer 4   kernel32.dll + 0x2010, 0x2020, 0x2040: the wide line [0] holds them, and the
                 narrow line [1] inside it, listed after it, is the one the tool takes: private_no_file, code yes.
        timer 3  a timer-queue timer: behind Windows' helper, kernel32.dll + 0x7000, in M [2]: mapped_no_file_name.
    Every number the tests below hold the output to is worked out by hand from this table.
"""
import ast
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end
import test_signals as made                                 # noqa: E402  the made-up capture this one starts from

sys.path.insert(0, os.path.join(ROOT, "lab"))
import signal_regions as script                             # noqa: E402

from tpwaits import note, report                            # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402

K32, NTDLL = 0x7FF800000000, 0x7FF900000000
SCRIPT = os.path.join(ROOT, "lab", "signal_regions.py")
EXAMPLE_FACTS = os.path.join(ROOT, "examples", "made-up-facts.jsonl")
EXAMPLE_FINDINGS = os.path.join(ROOT, "examples", "expected-findings.jsonl")
OLD_PYTHON = "/usr/bin/python3"


def region_lines(records, k32_line=None):
    """The made-up capture's records with the region lines of the table above. k32_line: the kernel32.dll line's
    path, where a test wants another one (it is changed on the export lines too)."""
    out = []
    for record in copy.deepcopy(records):
        if record["kind"] == "end":
            continue
        if record["kind"] == "vad" and record["start"] == hex(NTDLL):
            out.append(dict(record, end=hex(NTDLL + 0xFFF)))
            out.append(dict(record, start=hex(NTDLL + 0x5000)))
            continue
        out.append(record)
        if record["kind"] == "vad" and record["start"] == hex(K32):
            out.append(dict(record, start=hex(K32 + 0x2000), end=hex(K32 + 0x2FFF), file=None, private=True,
                            code=True))
            out.append(dict(record, start=hex(K32 + 0x7000), end=hex(K32 + 0x7FFF), file=None, private=False,
                            code=False))
        if record["kind"] == "proc":
            # Two more programs of the same name, with no rows: the one with the rows is the 2nd of 3.
            for pid in (1000, 2000):
                out.append(dict(record, pid=pid, eprocess=hex(0xD88100F00000 + pid)))
    # The region lines of pid 1000: private and marked code (16 pages), a mapping with no file name marked code
    # (2 pages), and a file.
    out += [{"kind": "vad", "pid": 1000, "start": "0x30000000000", "end": "0x3000000ffff", "file": None,
             "private": True, "code": True},
            {"kind": "vad", "pid": 1000, "start": "0x40000000000", "end": "0x40000001fff", "file": None,
             "private": False, "code": True},
            {"kind": "vad", "pid": 1000, "start": "0x7ff700000000", "end": "0x7ff7000fffff",
             "file": "\\Windows\\System32\\other.dll", "private": False, "code": True}]
    if k32_line is not None:
        for record in out:
            if record.get("file") == "\\Windows\\System32\\kernel32.dll":
                record["file"] = k32_line
    return with_end(out)


def write(folder, name, records):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("".join(json.dumps(record) + "\n" for record in records))
    return path


def judge(records):
    return report.build(Facts(records=records))["findings"]


def sha256(path):
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def run(*argv):
    """(exit code, standard output, standard error) of the script run in this process."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = script.main(list(argv))
    return code, out.getvalue(), err.getvalue()


ROW_1 = ("service.exe, the 2nd of 3 | wait, armed_verified | other signals: argument_is_a_saved_processor_state | "
         "waits on: Event | function: from behind Windows' helper (older_wait_call) | findings: not_listed | "
         "in no region line: the process has 7 region lines | below: 1 page to the nearest line | "
         "above: 2 pages to the nearest line | region list: no gap recorded")
ROW_2 = ("service.exe, the 2nd of 3 | wait, armed_verified | other signals: none | waits on: Event | "
         "function: from the record itself | findings: private_no_file | "
         "region A: 256 pages, private yes, code no, file name no, function at +0x900")


def timer_row(other, behind, kind, region):
    return ("service.exe, the 2nd of 3 | timer, armed_program_side | other signals: %s | waits on: Timer | "
            "function: %s | findings: %s | %s" % (other, behind, kind, region))


ROW_3 = timer_row("argument_is_a_saved_processor_state", "from the record itself", "private_no_file",
                  "region B: 1 page, private yes, code yes, file name no, function at +0x10")
ROW_4 = timer_row("none", "from the record itself", "private_no_file",
                  "region B: 1 page, private yes, code yes, file name no, function at +0x20")
ROW_5 = timer_row("argument_is_a_saved_processor_state", "from behind Windows' helper (timer_queue_timer)",
                  "mapped_no_file_name", "region C: 1 page, private no, code no, file name no, function at +0x0")
ROW_6 = timer_row("none", "from the record itself", "private_no_file",
                  "region B: 1 page, private yes, code yes, file name no, function at +0x40")


def by_hand(facts_path, findings_path, files=False):
    """The whole output on the made-up capture, worked out by hand."""
    return "\n".join(
        ["1. the pair",
         "   facts sha256: %s" % sha256(facts_path),
         "   findings sha256: %s" % sha256(findings_path),
         "   windows build: number 10000 | lab 99999.1.amd64fre.made_up.000000-0000",
         "   capture_taken: paused",
         "   layout evidence: confirmed_on_this_capture | callback position: assumed_from_known_layout",
         "   program lines: 3 | rows: 17 | rows that show a function: 16",
         "   rows with the signal function_in_no_file: 6 | private_no_file: 4 | mapped_no_file_name: 1 | "
         "not_listed: 1",
         "2. the rows with the signal function_in_no_file",
         "   1. " + ROW_1, "   2. " + ROW_2, "   3. " + ROW_3, "   4. " + ROW_4, "   5. " + ROW_5, "   6. " + ROW_6,
         "3. the processes with such a row",
         "   service.exe, the 2nd of 3",
         "     rows that show a function, by kind of place: file 10 | private_no_file 4 | mapped_no_file_name 1 | "
         "not_listed 1 | not_read 0",
         "     region lines: 7",
         "       private no, code no, file name no: 2",
         "       private no, code yes, file name yes: 3",
         "       private yes, code no, file name no: 1",
         "       private yes, code yes, file name no: 1",
         "     labelled regions: region A: 1 row | region B: 3 rows | region C: 1 row"]
        + (["     file names of region lines marked code: kernel32.dll, ntdll.dll"] if files else [])
        + ["4. the capture as a whole",
           "   processes with a region line that is private and marked code: 2 of 2 with region lines",
           "     those lines by size: 1 page: 1 | 16 pages: 1",
           "   processes with a region line that is not private, has no file name and is marked code: 1 of 2 with "
           "region lines",
           "     those lines by size: 2 pages: 1",
           "5. shapes",
           "   service.exe | mapped_no_file_name | 1 page | private no | code no | +0x0: 1",
           "   service.exe | not_listed | no region line: 1",
           "   service.exe | private_no_file | 1 page | private yes | code yes | +0x10: 1",
           "   service.exe | private_no_file | 1 page | private yes | code yes | +0x20: 1",
           "   service.exe | private_no_file | 1 page | private yes | code yes | +0x40: 1",
           "   service.exe | private_no_file | 256 pages | private yes | code no | +0x900: 1",
           "ROWS WITH A FUNCTION IN NO FILE: 6 | in a region marked code: 3 | in a region not marked code: 2 | "
           "in no region line: 1"]) + "\n"


class Files(unittest.TestCase):
    """The made-up capture's two files, written once."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.records = region_lines(made.RECORDS)
        cls.findings = judge(cls.records)
        cls.facts_path = write(cls.tmp.name, "facts.jsonl", cls.records)
        cls.findings_path = write(cls.tmp.name, "findings.jsonl", cls.findings)

    def refused(self, *argv):
        """Run the script, hold it to a refusal (one line, exit 2, nothing on standard output) and give its words."""
        code, out, err = run(*argv)
        self.assertEqual((code, out), (2, ""), err)
        self.assertTrue(err.startswith("refused: "), err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertNotIn("Traceback", err)
        return err


class TheMadeUpCapture(Files):
    def test_the_world_is_the_one_the_table_describes(self):
        rows = [r for r in self.findings if r["record"] == "finding" and r["signals"]
                and "function_in_no_file" in [s["signal"] for s in r["signals"]]]
        kinds = [(r["action"].get("behind") or r["action"])["callback_region"]["kind"] for r in rows]
        self.assertEqual(kinds, ["not_listed", "private_no_file", "private_no_file", "private_no_file",
                                 "mapped_no_file_name", "private_no_file"])
        self.assertEqual([p["pid"] for p in self.findings if p["record"] == "process"], [1000, 1234, 2000])

    def test_every_block_is_worked_out_by_hand(self):
        code, out, err = run(self.facts_path, self.findings_path)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, by_hand(self.facts_path, self.findings_path))

    def test_with_files_the_last_parts_of_the_file_names_of_lines_marked_code_are_added(self):
        code, out, _ = run(self.facts_path, self.findings_path, "--files")
        self.assertEqual(code, 0)
        self.assertEqual(out, by_hand(self.facts_path, self.findings_path, files=True))
        # --files may stand anywhere among the arguments.
        self.assertEqual(run("--files", self.facts_path, self.findings_path)[1], out)

    def test_the_region_is_the_one_the_tool_takes_the_narrow_line_inside_the_wide_one(self):
        facts = Facts(self.facts_path)
        lines = facts.regions[1234]
        self.assertLess(lines.index(facts.region_holding(1234, K32 + 0x2010)), 2)
        self.assertEqual(facts.region_holding(1234, K32 + 0x2010)["end"] - facts.region_holding(1234, K32 + 0x2010)
                         ["start"], 0xFFF)
        # The wide line, listed first, also holds the place; it is not the one reported.
        self.assertTrue(lines[0]["start"] <= K32 + 0x2010 <= lines[0]["end"])
        out = run(self.facts_path, self.findings_path)[1]
        self.assertIn("region B: 1 page, private yes, code yes, file name no, function at +0x10", out)
        self.assertNotIn("256 pages, private no", out)

    def test_more_rows_than_are_shown_is_said(self):
        shown = script.ROWS_SHOWN
        script.ROWS_SHOWN = 2
        try:
            out = run(self.facts_path, self.findings_path)[1]
        finally:
            script.ROWS_SHOWN = shown
        self.assertIn("   2. " + ROW_2 + "\n   and 4 more rows with the signal, not shown\n3. ", out)
        self.assertNotIn("   3. ", out)
        self.assertEqual(shown, 200)

    def test_ordinals_labels_and_sizes(self):
        self.assertEqual([script.ordinal(n) for n in (1, 2, 3, 4, 11, 12, 13, 21, 22, 23, 101, 111, 112)],
                         ["1st", "2nd", "3rd", "4th", "11th", "12th", "13th", "21st", "22nd", "23rd", "101st",
                          "111th", "112th"])
        self.assertEqual([script.label(n) for n in (0, 1, 25, 26, 27, 51, 52, 701, 702)],
                         ["A", "B", "Z", "AA", "AB", "AZ", "BA", "ZZ", "AAA"])
        self.assertEqual(script.size_words({"start": 0x10000, "end": 0x10FFF}), "1 page")
        self.assertEqual(script.size_words({"start": 0x10000, "end": 0x12FFF}), "3 pages")
        self.assertEqual(script.size_words({"start": 0x10000, "end": 0x10063}), "100 bytes, not whole pages")
        self.assertEqual(script.size_words({"start": 0x20000, "end": 0x1FFFF}), "no size (it ends before it starts)")

    def test_the_most_frequent_sizes_are_listed_and_the_rest_counted(self):
        # 13 sizes: n pages, n times (n = 1 to 13), and one line of 100 bytes. The 12 most frequent are 13 down to
        # 2 pages; the rest is 1 page (1 line) and 100 bytes (1 line).
        lines = [{"start": 0x10000, "end": 0x10000 + n * 4096 - 1} for n in range(1, 14) for _ in range(n)]
        lines.append({"start": 0x10000, "end": 0x10063})
        words = script.sizes_words(lines)
        self.assertEqual(words, " | ".join("%d pages: %d" % (n, n) for n in range(13, 1, -1))
                         + " | other sizes: 2 lines")
        self.assertEqual(script.sizes_words([]), "none")

    def test_a_region_line_with_no_code_answer_says_so_and_counts_as_not_marked_code(self):
        records = copy.deepcopy(self.records)
        next(r for r in records if r["kind"] == "vad" and r["start"] == "0x1f000000000")["code"] = None
        with tempfile.TemporaryDirectory() as folder:
            findings = judge(records)
            code, out, _ = run(write(folder, "facts.jsonl", records), write(folder, "findings.jsonl", findings))
        self.assertEqual(code, 0)
        self.assertIn("region A: 256 pages, private yes, code not given, file name no, function at +0x900", out)
        self.assertIn("       private yes, code not given, file name no: 1\n", out)
        self.assertIn("   service.exe | private_no_file | 256 pages | private yes | code not given | +0x900: 1\n",
                      out)
        self.assertTrue(out.endswith("ROWS WITH A FUNCTION IN NO FILE: 6 | in a region marked code: 3 | in a region "
                                     "not marked code: 2 | in no region line: 1\n"), out)

    def test_a_long_program_name_is_cut_where_the_script_says(self):
        long_name = "p" * 150 + ".exe"
        records = copy.deepcopy(self.records)
        for record in records:
            if record["kind"] == "proc":
                record["name"] = long_name
        with tempfile.TemporaryDirectory() as folder:
            code, out, _ = run(write(folder, "facts.jsonl", records), write(folder, "findings.jsonl", judge(records)))
        self.assertEqual(code, 0)
        self.assertIn("   1. %s...[74 more], the 2nd of 3 | wait" % ("p" * 80), out)
        self.assertNotIn("p" * 81, out)

    def test_the_lines_around_a_function_in_no_region_line(self):
        # Lines 0x1000-0x1fff and 0x9000-0x9fff; the function at 0x2fff. Below: 0x2fff - 0x2000 = 0xfff bytes
        # after the line's last byte, 0 whole pages. Above: 0x9000 - 0x2fff = 0x6001 bytes, 6 whole pages.
        lines = [{"start": 0x1000, "end": 0x1FFF}, {"start": 0x9000, "end": 0x9FFF}]

        class Stub:
            def __init__(self, regions, errors=(), gaps=()):
                self.facts = type("F", (), {"regions": regions, "region_errors": set(errors)})()
                self.gaps = list(gaps)

            def program_line(self, pid):
                return {"coverage": {"gaps": self.gaps}}

        def words(address, stub):
            row = {"status": "armed_verified", "process": {"pid": 7},
                   "action": {"callback": hex(address), "callback_region": {"kind": "not_listed"}}}
            return " | ".join(script.nowhere_words(stub, row))

        self.assertEqual(words(0x2FFF, Stub({7: lines})),
                         "in no region line: the process has 2 region lines | below: 0 pages to the nearest line | "
                         "above: 6 pages to the nearest line | region list: no gap recorded")
        self.assertEqual(words(0x0800, Stub({7: lines}, errors=[7])),
                         "in no region line: the process has 2 region lines | below: no line | "
                         "above: 0 pages to the nearest line | region list: a gap recorded")
        self.assertEqual(words(0xA000, Stub({7: lines}, gaps=[script.REGION_GAP])),
                         "in no region line: the process has 2 region lines | below: 0 pages to the nearest line | "
                         "above: no line | region list: a gap recorded")
        # The words are the ones the tool writes on a program line whose region list was cut short.
        with open(os.path.join(ROOT, "tpwaits", "report.py"), encoding="utf-8") as stream:
            self.assertIn('gaps.append("%s")' % script.REGION_GAP, stream.read())

    def test_the_kept_example(self):
        code, out, err = run(EXAMPLE_FACTS, EXAMPLE_FINDINGS)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[-1], "ROWS WITH A FUNCTION IN NO FILE: 11 | in a region marked code: 11 | "
                                               "in a region not marked code: 0 | in no region line: 0")
        self.assertIn("   rows with the signal function_in_no_file: 11 | private_no_file: 11 | "
                      "mapped_no_file_name: 0 | not_listed: 0", out)
        self.assertEqual(len(re.findall(r"(?m)^   \d+\. ", out)), 11)


class ThePairCheck(Files):
    def test_the_facts_of_another_capture_are_refused(self):
        err = self.refused(EXAMPLE_FACTS, self.findings_path)
        self.assertEqual(err, "refused: the two files are not of one capture: 16 of 16 rows that show a function "
                              "give another place in the facts; 4 of 4 program lines differ from the facts' "
                              "programs; the first line differs in the Windows build, the handle count\n")
        self.refused(self.facts_path, EXAMPLE_FINDINGS)

    def test_the_two_files_swapped_are_refused(self):
        err = self.refused(self.findings_path, self.facts_path)
        self.assertEqual(err, "refused: the two files are given in the wrong order: the first is a findings file "
                              "and the second a facts file; give the facts file first\n")
        err = self.refused(self.findings_path, self.findings_path)
        self.assertEqual(err, "refused: the first file is a findings file, not a facts file; give the facts file "
                              "first\n")

    def test_one_region_line_moved_is_refused(self):
        # M moves away: the function of timer 3 then lies in the wide kernel32.dll line, a file.
        records = copy.deepcopy(self.records)
        line = next(r for r in records if r["kind"] == "vad" and r["start"] == hex(K32 + 0x7000))
        line.update(start="0x50000000000", end="0x50000000fff")
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(write(folder, "moved.jsonl", records), self.findings_path)
        self.assertEqual(err, "refused: the two files are not of one capture: 1 of 16 rows that show a function give "
                              "another place in the facts; 0 of 3 program lines differ from the facts' programs; the "
                              "first lines agree\n")

    def test_a_file_line_moved_by_a_page_is_refused_the_kind_is_the_same_the_distance_not(self):
        # The wide kernel32.dll line starts one page later: the ten rows in it are still in a file, at another
        # distance into it.
        records = copy.deepcopy(self.records)
        line = next(r for r in records if r["kind"] == "vad" and r["start"] == hex(K32))
        line["start"] = hex(K32 + 0x1000)
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(write(folder, "shifted.jsonl", records), self.findings_path)
        self.assertIn("10 of 16 rows that show a function give another place in the facts", err)

    def test_another_build_is_refused(self):
        records = copy.deepcopy(self.records)
        records[0]["build"]["nt_build_number"] = 10001
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(write(folder, "build.jsonl", records), self.findings_path)
        self.assertIn("0 of 16 rows that show a function", err)
        self.assertTrue(err.endswith("the first line differs in the Windows build\n"), err)

    def test_each_other_part_of_the_first_line_is_held_to_the_facts(self):
        for field, value, words in (("interrupt_time", 5, "the capture's clocks"),
                                    ("system_time", 7, "the capture's clocks"),
                                    ("capture_taken", "running", "the capture_taken word")):
            records = copy.deepcopy(self.records)
            records[0][field] = value
            with tempfile.TemporaryDirectory() as folder:
                err = self.refused(write(folder, "first.jsonl", records), self.findings_path)
            self.assertTrue(err.endswith("the first line differs in %s\n" % words), err)
        records = copy.deepcopy(self.records)
        next(r for r in records if r["kind"] == "inventory")["handles"] = 1
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(write(folder, "count.jsonl", records), self.findings_path)
        self.assertTrue(err.endswith("the first line differs in the handle count\n"), err)

    def test_a_program_renamed_is_refused(self):
        records = copy.deepcopy(self.records)
        next(r for r in records if r["kind"] == "proc" and r["pid"] == 2000)["name"] = "other.exe"
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(write(folder, "renamed.jsonl", records), self.findings_path)
        self.assertIn("1 of 3 program lines differ", err)


class Refusals(Files):
    def test_files_that_cannot_be_used_are_refused_in_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            def made_file(name, text):
                path = os.path.join(folder, name)
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write(text)
                return path
            with open(self.facts_path, encoding="utf-8") as stream:
                facts_text = stream.read()
            with open(self.findings_path, encoding="utf-8") as stream:
                findings_text = stream.read()
            prose = made_file("prose.txt", "these are not facts\n")
            empty = made_file("empty.jsonl", "")
            cut = made_file("cut.jsonl", facts_text[:len(facts_text) // 2])
            no_end = made_file("no-end.jsonl", "".join(facts_text.splitlines(True)[:-1]))
            lines = findings_text.splitlines(True)
            header = json.loads(lines[0])
            header["signals"]["count"] += 1
            miscounted = made_file("miscounted.jsonl", json.dumps(header) + "\n" + "".join(lines[1:]))
            half = made_file("half.jsonl", findings_text[:len(findings_text) // 2])
            missing = os.path.join(folder, "missing.jsonl")
            binary = os.path.join(folder, "capture.raw")
            with open(binary, "wb") as stream:
                stream.write(b"PAGEDU64\0\0\0\xff" * 50)
            for facts, findings in ((prose, self.findings_path), (empty, self.findings_path),
                                    (cut, self.findings_path), (no_end, self.findings_path),
                                    (missing, self.findings_path), (binary, self.findings_path),
                                    (folder, self.findings_path),
                                    (self.facts_path, prose), (self.facts_path, empty),
                                    (self.facts_path, miscounted), (self.facts_path, half),
                                    (self.facts_path, missing), (self.facts_path, binary),
                                    (self.facts_path, self.facts_path), (self.facts_path, folder)):
                err = self.refused(facts, findings)
                self.assertNotIn(folder, err)
                self.assertNotIn(os.path.basename(facts), err.replace("facts file", ""))

    def test_a_wrong_count_of_arguments_is_refused(self):
        for argv in ((), (self.facts_path,), (self.facts_path, self.findings_path, self.findings_path),
                     (self.facts_path, self.findings_path, "--files", "--files"),
                     (self.facts_path, "--other")):
            err = self.refused(*argv)
            # One line, which ends by saying what the script is for (2026-12-02).
            self.assertEqual(err, "refused: usage: python3 -I lab/signal_regions.py FACTS FINDINGS [--files] -- for "
                                  "captures of the lab's throwaway machines only, never a real machine's\n")

    def test_a_row_with_a_function_that_is_not_hex_text_is_refused(self):
        findings = copy.deepcopy(self.findings)
        row = next(r for r in findings if r["record"] == "finding" and r["signals"])
        (row["action"].get("behind") or row["action"])["callback"] = "nowhere"
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(self.facts_path, write(folder, "f.jsonl", findings))
        self.assertEqual(err, "refused: the findings file: a row's function is not hex text\n")


class NothingLeaks(unittest.TestCase):
    """Marker words in every name a capture gives: only program names may come out, and with --files the last
    parts of file names. Terminal escapes and bidi marks never do."""

    PROGRAM = "markerprog\x1b[2J\u202eq.exe"
    FOLDER = "MarkerFolderAlpha"
    FILE = "MarkerFileBeta\x1b]0;x\x07\u2066.dll"
    OBJECT = "\\MarkerDirDelta\\MarkerObjectGamma"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        records = region_lines(made.RECORDS, k32_line="\\%s\\%s" % (cls.FOLDER, cls.FILE))
        for record in records:
            if record["kind"] == "proc":
                record["name"] = cls.PROGRAM
            if record["kind"] == "handle" and record.get("name"):
                record["name"] = cls.OBJECT
        findings = judge(records)
        cls.findings_text = json.dumps(findings)
        cls.facts_path = write(cls.tmp.name, "facts.jsonl", records)
        cls.findings_path = write(cls.tmp.name, "findings.jsonl", findings)
        cls.plain = run(cls.facts_path, cls.findings_path)
        cls.files = run(cls.facts_path, cls.findings_path, "--files")

    def test_the_markers_are_in_the_findings(self):
        for marker in ("MarkerObjectGamma", "markerprog", "MarkerFolderAlpha", "MarkerFileBeta", "Plain"):
            self.assertIn(marker, self.findings_text, marker)

    def test_only_program_names_come_out_without_files(self):
        code, out, err = self.plain
        self.assertEqual((code, err), (0, ""))
        self.assertIn("markerprog[2Jq.exe, the 2nd of 3", out)
        for marker in ("MarkerObject", "MarkerDir", "MarkerFolder", "MarkerFile", "markerfile", ".dll", "kernel32",
                       "ntdll", "Plain", "ResumeHere", "NtContinue", "MadeUp", "BaseNamedObjects", "\\"):
            self.assertNotIn(marker, out, marker)

    def test_with_files_only_the_last_parts_of_file_names_come_out_more(self):
        code, out, err = self.files
        self.assertEqual((code, err), (0, ""))
        added = [line for line in out.splitlines() if line not in self.plain[1].splitlines()]
        self.assertEqual(added, ["     file names of region lines marked code: markerfilebeta]0;x.dll, ntdll.dll"])
        for marker in ("MarkerObject", "MarkerDir", "MarkerFolder", "markerfolder", "Plain", "ResumeHere",
                       "NtContinue", "\\"):
            self.assertNotIn(marker, out, marker)

    def test_no_escape_and_no_bidi_mark_comes_out(self):
        for out in (self.plain[1], self.files[1]):
            self.assertTrue(all(char == "\n" or char.isprintable() for char in out))
            for mark in ("\x1b", "\x07", "\u202e", "\u2066"):
                self.assertNotIn(mark, out)

    def test_no_process_number_and_no_address(self):
        for out in (self.plain[1], self.files[1]):
            for pid in (1234, 1000, 2000):
                self.assertIsNone(re.search(r"(?<![0-9a-zA-Z])%d(?![0-9a-zA-Z])" % pid, out), pid)
            # The only "0x" runs are "+0x" distances, each smaller than the region it lies in (1 or 256 pages).
            for match in re.finditer(r"(.)0x([0-9a-f]+)", out):
                self.assertEqual(match.group(1), "+")
                self.assertLess(int(match.group(2), 16), 256 * 4096)
            self.assertNotIn("0x7ff", out)
            # Past the two hashes and the distances, nothing the tool takes for an address.
            rest = re.sub(r"\+0x[0-9a-f]+", "", re.sub(r"sha256: [0-9a-f]{64}", "", out))
            self.assertIsNone(note.ADDRESS.search(rest), rest)


class AsAProgram(Files):
    def program(self, python, *argv):
        done = subprocess.run([python, "-I", SCRIPT] + list(argv), capture_output=True, text=True, cwd=ROOT)
        return done.returncode, done.stdout, done.stderr

    def pythons(self):
        found = [sys.executable]
        if os.path.exists(OLD_PYTHON):
            found.append(OLD_PYTHON)
        return found

    def test_it_runs_as_a_program_on_each_python(self):
        for python in self.pythons():
            code, out, err = self.program(python, self.facts_path, self.findings_path)
            self.assertEqual((code, err), (0, ""), python)
            self.assertEqual(out, by_hand(self.facts_path, self.findings_path), python)
            code, out, err = self.program(python, EXAMPLE_FACTS, EXAMPLE_FINDINGS)
            self.assertEqual((code, err), (0, ""), python)
            self.assertEqual(out, run(EXAMPLE_FACTS, EXAMPLE_FINDINGS)[1], python)
            code, out, err = self.program(python, self.findings_path, self.facts_path)
            self.assertEqual((code, out), (2, ""), python)
            self.assertTrue(err.startswith("refused: ") and err.count("\n") == 1, err)


class MoreSuspiciousRowsThanAListMayName(unittest.TestCase):
    """2026-12-02. A pair whose findings hold more suspicious rows than an AI's list may name (note.MAX_ROWS) is
    read like any other pair: the 50-row limit belongs to the list of "tpwaits note". Before the mend the
    script refused such findings with the note's words. The pair is the golden "signals_world" facts with 50
    copies of its one program (tests/baseline_made.py): 51 programs, each with one suspicious row."""

    def test_the_pair_is_read(self):
        import baseline_made
        records = baseline_made.facts_lines("signals_world")
        baseline_made.program_copies(50)(records)
        findings = judge(records)
        self.assertEqual(findings[0]["suspicious"]["count"], 51)
        self.assertGreater(findings[0]["suspicious"]["count"], note.MAX_ROWS)
        with tempfile.TemporaryDirectory() as folder:
            facts_path = write(folder, "facts.jsonl", records)
            findings_path = write(folder, "findings.jsonl", findings)
            code, out, err = run(facts_path, findings_path)
        self.assertEqual((code, err), (0, ""))
        rows = sum(1 for record in findings if record["record"] == "finding")
        self.assertIn("   program lines: 51 | rows: %d | " % rows, out)


class TheWordsRule(Files):
    def test_every_output_and_every_text_of_the_script_gives_no_verdict(self):
        texts = [run(self.facts_path, self.findings_path, "--files")[1], run(EXAMPLE_FACTS, EXAMPLE_FINDINGS)[1],
                 run(EXAMPLE_FACTS, self.findings_path)[2], run(self.findings_path, self.facts_path)[2], run()[2]]
        with open(SCRIPT, encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        texts += [node.value for node in ast.walk(tree)
                  if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertGreater(len(texts), 50)
        for text in texts:
            self.assertIsNone(note.VERDICT_PATTERN.search(text), text[:200])
        # The words the brief names too, which the pattern does not all hold.
        for text in texts:
            self.assertIsNone(re.search(r"(?i)(?<![a-z])(clean|benign|normal|usual|expected|good|whitelist|allowlist|"
                                        r"fine|ok|approved|trusted|honest)(?![a-z])", text), text[:200])


def run_records(records, findings=None, *flags):
    """Write made-up facts (and the findings judged from them, or the findings given) and run the script."""
    records = with_end([record for record in records if record["kind"] != "end"])
    with tempfile.TemporaryDirectory() as folder:
        facts_path = write(folder, "facts.jsonl", records)
        findings_path = write(folder, "findings.jsonl", judge(records) if findings is None else findings)
        return run(facts_path, findings_path, *flags)


def vad(records, start):
    """The made-up capture's region line of pid 1234 that starts at `start`."""
    return next(r for r in records if r["kind"] == "vad" and r["pid"] == 1234 and r["start"] == hex(start))


def marked_rows(findings):
    return [r for r in findings if r["record"] == "finding" and "function_in_no_file" in [s["signal"]
                                                                                         for s in r["signals"]]]


class NoAddressThroughADistanceOrASize(Files):
    """A "+0x..." distance is shown only where it cannot come near to giving the address: the line starts at or
    above 64 KiB, and the distance is below 1 GiB and below the line's start. A line that starts below 64 KiB has
    no size shown either: its size would be its end, give or take less than 64 KiB."""

    def test_the_rule_line_by_line(self):
        words = script.distance_words
        self.assertEqual(words({"start": 0x10000, "end": 0x1FFFF}, 0x10900), "function at +0x900")
        self.assertEqual(words({"start": 0x10000, "end": 0x2FFFF}, 0x20000),
                         "function at: distance not shown (it is not less than the line's start)")
        self.assertEqual(words({"start": 0x10000, "end": 0x2FFFF}, 0x1FFFF), "function at +0xffff")
        self.assertEqual(words({"start": 0xFFFF, "end": 0x1FFFF}, 0x10000),
                         "function at: distance not shown (the line starts in the first 64 KiB)")
        self.assertEqual(words({"start": 0, "end": 0xFFF}, 0x10),
                         "function at: distance not shown (the line starts in the first 64 KiB)")
        high = 0x7F0000000000
        self.assertEqual(words({"start": high, "end": high + (1 << 31)}, high + (1 << 30)),
                         "function at: distance not shown (it is 1 GiB or more)")
        self.assertEqual(words({"start": high, "end": high + (1 << 31)}, high + (1 << 30) - 1),
                         "function at +0x3fffffff")
        self.assertEqual(script.size_words({"start": 0xFFFF, "end": 0x1FFFF}),
                         "size not shown (the line starts in the first 64 KiB)")
        self.assertEqual(script.size_words({"start": 0x10000, "end": 0x1FFFF}), "16 pages")

    def test_a_region_line_that_starts_at_zero_gives_no_address(self):
        # The heap line starts at 0: the distance would be the function's address (0x1f000000900).
        records = copy.deepcopy(self.records)
        vad(records, 0x1F000000000)["start"] = "0x0"
        code, out, err = run_records(records)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("findings: private_no_file | region A: size not shown (the line starts in the first 64 KiB), "
                      "private yes, code no, file name no, function at: distance not shown (the line starts in "
                      "the first 64 KiB)\n", out)
        self.assertIn("   service.exe | private_no_file | size not shown (the line starts in the first 64 KiB) | "
                      "private yes | code no | distance not shown (the line starts in the first 64 KiB): 1\n", out)
        self.assertNotIn("1f000000900", out)
        self.assertNotIn("0x", out.replace("+0x", ""))

    def test_a_giant_line_gives_no_address(self):
        # A giant private line over the whole lower half, listed first: the not_listed row's function
        # (ntdll.dll + 0x2000) now lies in it, and no other line.
        records = copy.deepcopy(self.records)
        at = next(i for i, r in enumerate(records) if r["kind"] == "vad")
        records.insert(at, {"kind": "vad", "pid": 1234, "start": "0x0", "end": "0x7fffffffffff", "file": None,
                            "private": True, "code": False})
        code, out, err = run_records(records)
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn("7ff900002000", out)
        self.assertNotIn("34359738368", out)          # its size in pages would be its end
        for match in re.finditer(r"\+0x([0-9a-f]+)", out):
            self.assertLess(int(match.group(1), 16), 0x1000)
        # A giant line that starts high: the distance to the function is 1 GiB or more.
        records = copy.deepcopy(self.records)
        records.insert(at, {"kind": "vad", "pid": 1234, "start": "0x7f0000000000", "end": "0x7fffffffffff",
                            "file": None, "private": True, "code": False})
        code, out, _ = run_records(records)
        self.assertEqual(code, 0)
        self.assertIn("function at: distance not shown (it is 1 GiB or more)", out)
        self.assertNotIn("f900002000", out)


GIB = 1 << 30
OVER = "over 262144 pages"      # 262144 pages of 4096 bytes are 1 GiB


class NoExactSizeOverOneGiB(Files):
    """A region line larger than 1 GiB (more than 262144 pages) never has its exact size shown: a giant line that
    reaches the top of user space would else give its start, and one that starts at 64 KiB its end. A line of at
    most 1 GiB keeps its exact size, unless it starts below 64 KiB."""

    def test_a_line_of_exactly_1_gib_has_its_size_shown_and_one_page_more_has_not(self):
        size = script.size_words
        self.assertEqual(size({"start": 0x10000, "end": 0x10000 + GIB - 1}), "262144 pages")
        self.assertEqual(size({"start": 0x10000, "end": 0x10000 + GIB + 4096 - 1}), OVER)
        # One byte more than 1 GiB: over, not "N bytes, not whole pages".
        self.assertEqual(size({"start": 0x10000, "end": 0x10000 + GIB}), OVER)
        self.assertEqual(size({"start": 0x7F0000000000, "end": 0x7FFFFFFFFFFF}), OVER)
        # One byte less than 1 GiB: not whole pages, and shown.
        self.assertEqual(size({"start": 0x10000, "end": 0x10000 + GIB - 2}), "1073741823 bytes, not whole pages")

    def test_a_line_that_starts_below_64_kib_keeps_the_rule_it_had(self):
        size = script.size_words
        low = "size not shown (the line starts in the first 64 KiB)"
        self.assertEqual(size({"start": 0xFFFF, "end": 0x1FFFF}), low)
        self.assertEqual(size({"start": 0, "end": 0x7FFFFFFFFFFF}), low)      # giant and low: the low words
        self.assertEqual(size({"start": 0xF000, "end": 0xF000 + GIB - 1}), low)

    def test_a_giant_line_that_starts_at_64_kib(self):
        # The heap line starts at 64 KiB, the lowest a line of a program can start: its exact size (520093936
        # pages) would be its end, give or take the start.
        records = copy.deepcopy(self.records)
        vad(records, 0x1F000000000)["start"] = "0x10000"
        code, out, err = run_records(records)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("findings: private_no_file | region A: %s, private yes, code no, file name no, function at: "
                      "distance not shown (it is 1 GiB or more)\n" % OVER, out)
        self.assertIn("   service.exe | private_no_file | %s | private yes | code no | distance not shown (it is 1 GiB "
                      "or more): 1\n" % OVER, out)
        self.assertNotIn("520093936", out)
        # A giant line from 64 KiB to the top of user space, listed first: 34359738352 pages would give its start
        # to anyone who takes its end as the top.
        records = copy.deepcopy(self.records)
        at = next(i for i, r in enumerate(records) if r["kind"] == "vad")
        records.insert(at, {"kind": "vad", "pid": 1234, "start": "0x10000", "end": "0x7fffffffffff", "file": None,
                            "private": True, "code": False})
        code, out, err = run_records(records)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("region A: %s, private yes, code no, file name no, function at: distance not shown (it is 1 GiB "
                      "or more)" % OVER, out)
        self.assertNotIn("34359738352", out)

    def giant_pair(self):
        """The made-up capture with two giant private lines marked code in pid 1234, of different sizes, each
        holding one row with the signal at a distance of 1 GiB or more:
            X     0x7ff880000000-0x7ff900002fff (0x80003000 bytes, 524291 pages): it now holds wait 1's function,
                  ntdll.dll + 0x2000, at +0x80002000; the ntdll.dll lines inside it are narrower and are taken
            heap  0x1efbffff000-0x1f0000fffff (0x40101000 bytes, 262401 pages), now marked code: wait 5's
                  function, heap + 0x900, lies at +0x40001900 from its new start."""
        records = copy.deepcopy(self.records)
        heap = vad(records, 0x1F000000000)
        heap.update(start="0x1efbffff000", code=True)
        records.insert(records.index(vad(records, NTDLL)),
                       {"kind": "vad", "pid": 1234, "start": "0x7ff880000000", "end": "0x7ff900002fff", "file": None,
                        "private": True, "code": True})
        return records

    def test_block_4_counts_giant_lines_of_different_sizes_under_one_entry(self):
        code, out, err = run_records(self.giant_pair())
        self.assertEqual((code, err), (0, ""))
        # Private and marked code: line [1] (1 page), X and the heap of pid 1234, and pid 1000's 16 pages.
        self.assertIn("   processes with a region line that is private and marked code: 2 of 2 with region lines\n"
                      "     those lines by size: %s: 2 | 1 page: 1 | 16 pages: 1\n" % OVER, out)
        for pages in ("524291", "262401"):
            self.assertNotIn(pages, out)
        # On a tie, whole pages by size first, then over 1 GiB, then sizes that are not whole pages, then the low.
        self.assertEqual(script.sizes_words([{"start": 0x10000, "end": 0x10063},
                                             {"start": 0x10000, "end": 0x10000 + 2 * GIB - 1},
                                             {"start": 0x10000, "end": 0x14FFF},
                                             {"start": 0x1000, "end": 0x1FFF},
                                             {"start": 0x10000, "end": 0x10FFF}]),
                         "1 page: 1 | 5 pages: 1 | %s: 1 | 100 bytes, not whole pages: 1 | size not shown (the line "
                         "starts in the first 64 KiB): 1" % OVER)
        # Giant lines of many sizes are one entry, whichever comes last.
        giants = [{"start": 0x10000, "end": 0x10000 + n * GIB + 4096 * n - 1} for n in (3, 1, 2)]
        self.assertEqual(script.sizes_words(giants + [{"start": 0x10000, "end": 0x10FFF}] * 2),
                         "%s: 3 | 1 page: 2" % OVER)
        self.assertEqual(script.sizes_words(giants[:1] + [{"start": 0x10000, "end": 0x10FFF}]),
                         "1 page: 1 | %s: 1" % OVER)
        # A giant line whose size is not whole pages is still "over 262144 pages", and sorts as one.
        self.assertEqual(script.sizes_words([{"start": 0x10000, "end": 0x10063},
                                             {"start": 0x10000, "end": 0x10000 + GIB + 4096},
                                             {"start": 0x10000, "end": 0x10000 + GIB}]),
                         "%s: 2 | 100 bytes, not whole pages: 1" % OVER)
        self.assertEqual(script.sizes_words([{"start": 0x10000, "end": 0x10063},
                                             {"start": 0x10000, "end": 0x10000 + GIB}]),
                         "%s: 1 | 100 bytes, not whole pages: 1" % OVER)

    def test_block_2_and_block_5_with_two_rows_in_giant_lines_of_different_sizes(self):
        code, out, err = run_records(self.giant_pair())
        self.assertEqual((code, err), (0, ""))
        rows = re.findall(r"(?m)^   \d+\. (.*)$", out)
        # Block 2 still tells the two lines apart by their labels.
        self.assertTrue(rows[0].endswith("| findings: private_no_file | region A: %s, private yes, code yes, file "
                                         "name no, function at: distance not shown (it is 1 GiB or more)" % OVER),
                        rows[0])
        self.assertTrue(rows[1].endswith("| findings: private_no_file | region B: %s, private yes, code yes, file "
                                         "name no, function at: distance not shown (it is 1 GiB or more)" % OVER),
                        rows[1])
        # Block 5 holds no label: the two rows now have one shape.
        self.assertIn("   service.exe | private_no_file | %s | private yes | code yes | distance not shown (it is 1 GiB "
                      "or more): 2\n" % OVER, out)
        self.assertEqual(out.count(OVER), 4)        # 2 rows, 1 in block 4, 1 shape, and nowhere else
        for pages in ("524291", "262401"):
            self.assertNotIn(pages, out)


class FindingsTheToolWouldNotWrite(Files):
    def changed(self, change):
        findings = copy.deepcopy(self.findings)
        change(findings)
        with tempfile.TemporaryDirectory() as folder:
            return self.refused(self.facts_path, write(folder, "findings.jsonl", findings))

    def test_a_row_with_no_program_number_is_refused(self):
        def drop_pid(findings):
            del marked_rows(findings)[1]["process"]["pid"]

        def no_process(findings):
            marked_rows(findings)[1]["process"] = {}
        for change in (drop_pid, no_process):
            self.assertEqual(self.changed(change), "refused: the findings file: a row has no program number\n")

    def test_a_program_line_whose_coverage_is_not_in_the_tools_shape_is_refused(self):
        # Found by changing one field of the findings at a time: the script read these and failed.
        for value, where in (("x", "coverage"), (-1, "coverage"), (True, "coverage"), (-1, "gaps"), (True, "gaps"),
                             (["ok", 3], "gaps")):
            def change(findings):
                program = next(p for p in findings if p["record"] == "process" and p["pid"] == 1234)
                if where == "coverage":
                    program["coverage"] = value
                else:
                    program["coverage"]["gaps"] = value
            self.assertEqual(self.changed(change), "refused: the findings file: a program line's coverage is not "
                                                   "an object with a list of gaps in words\n")

    def test_a_reader_refusal_shows_no_row_id_and_no_address(self):
        def last(findings):
            return [r for r in findings if r["record"] == "finding"][-1]

        def twice(findings):
            findings.append(copy.deepcopy(last(findings)))

        def two_lines(findings):
            last(findings)["sentence"] = "one\ntwo"

        def signals_as_an_object(findings):
            last(findings)["signals"] = {}
        row_id = last(self.findings)["id"]
        self.assertIn("0x", row_id)
        for change, words in ((twice, "the row id (not shown) is in the findings twice"),
                              (two_lines, "row (not shown) has no sentence, or one on more than one line"),
                              (signals_as_an_object, "row (not shown) has no signals list")):
            err = self.changed(change)
            self.assertEqual(err, "refused: the findings file: %s\n" % words)
            self.assertNotIn("0x", err)
            self.assertNotIn("1234", err)

    def test_what_a_reader_refusal_still_shows_is_what_the_notes_say(self):
        """The notes (THE FINDINGS ON THEIR OWN) say that an unknown value a reader gives in parentheses without
        quotes still shows, unless one of its words holds what the scrub puts out of sight. Pinned here so the
        notes and the code cannot part without a test failing (2026-12-02)."""
        def kind(value):
            def change(findings):
                [r for r in findings if r["record"] == "finding"][-1]["kind"] = value
            return change
        self.assertEqual(self.changed(kind("Made up kind")), "refused: the findings file: a row of the findings has "
                         "a kind this version does not know (Made up kind)\n")
        self.assertEqual(self.changed(kind("made 0x7ff800002000 up")), "refused: the findings file: a row of the "
                         "findings has a kind this version does not know (made (not shown) up)\n")

    def test_the_scrub_of_reader_words(self):
        scrub = script.scrubbed
        self.assertEqual(scrub("the row id 1234:0xd8812b000030:0xc is in the findings twice"),
                         "the row id (not shown) is in the findings twice")
        self.assertEqual(scrub("a kind this version does not know (0x7ff800002000)"),
                         "a kind this version does not know ((not shown))")
        self.assertEqual(scrub("a record of kind 'C:\\\\Users\\\\x' where"), "a record of kind (not shown) where")
        self.assertEqual(scrub("gives the key \"pid\" twice; record \"header\""),
                         "gives the key \"pid\" twice; record \"header\"")
        self.assertEqual(scrub("the key \"Pid 7\" twice"), "the key (not shown) twice")
        self.assertEqual(scrub("line 3 is not JSON"), "line 3 is not JSON")
        self.assertEqual(scrub("value deadbeef00 here"), "value (not shown) here")

    def test_a_signal_that_does_not_go_with_the_kind_of_place_is_refused(self):
        def added(findings):
            row = next(r for r in findings if r["record"] == "finding" and r["signals"]
                       and r["action"].get("callback_region", {}).get("kind") == "file"
                       and not r["action"].get("behind"))
            row["signals"].append({"signal": "function_in_no_file"})

        def removed(findings):
            row = marked_rows(findings)[0]
            self.assertGreater(len(row["signals"]), 1)    # it keeps a signal: the header's counts still agree
            row["signals"] = [s for s in row["signals"] if s["signal"] != "function_in_no_file"]
        for change in (added, removed):
            self.assertEqual(self.changed(change), "refused: the findings file: 1 of 17 rows carry the signal "
                                                   "function_in_no_file where their kind of place does not call "
                                                   "for it, or lack it where it does\n")

    def test_a_made_with_word_the_tool_does_not_know_is_refused(self):
        def odd(findings):
            next(r for r in marked_rows(findings) if r["action"].get("behind"))["action"]["behind"]["made_with"] = "x"
        self.assertTrue(self.changed(odd).startswith("refused: the findings file: "))

    def test_a_facts_file_given_as_the_findings_is_refused_in_the_scripts_own_words(self):
        err = self.refused(self.facts_path, self.facts_path)
        self.assertEqual(err, "refused: the second file is a facts file, not a findings file; give the findings "
                              "file second\n")

    def test_a_reader_refusal_is_not_prefixed_twice(self):
        with tempfile.TemporaryDirectory() as folder:
            err = self.refused(folder, self.findings_path)
            self.assertEqual(err.count("facts file"), 1, err)
            with open(os.path.join(folder, "bad.jsonl"), "wb") as stream:
                stream.write(b"\xff\xfe\n")
            err = self.refused(self.facts_path, os.path.join(folder, "bad.jsonl"))
            self.assertEqual(err, "refused: the findings file is not UTF-8 text\n")


def kept_example_by_hand():
    """The whole output on the kept example (examples/), worked out by hand from its two files. Four programs
    (service0.exe to service3.exe), 48 rows, 27 that show a function. Each program has 3 region lines, one of
    each of the three combinations below, and the 11 rows with the signal (all private_no_file, all waits,
    armed_verified, waiting on an Event, function from the record itself) lie in each program's one private line
    marked code, of 16777216 pages (64 GiB): more than 262144 pages, so its size is "over 262144 pages". Per
    program: (rows that show a function in a file, rows with the signal, their distances into the line)."""
    table = (("service0.exe", 3, ("+0x3000", "+0x4000", "+0x9000")),
             ("service1.exe", 4, ("+0x8000", "+0x5000", "+0x8000")),
             ("service2.exe", 4, ("+0x4000", "+0x1000")),
             ("service3.exe", 5, ("+0x5000", "+0x9000", "+0x4000")))
    out = ["1. the pair",
           "   facts sha256: %s" % sha256(EXAMPLE_FACTS),
           "   findings sha256: %s" % sha256(EXAMPLE_FINDINGS),
           "   windows build: number not given | lab 20348.1.amd64fre",
           "   capture_taken: paused",
           "   layout evidence: confirmed_on_this_capture | callback position: assumed_from_known_layout",
           "   program lines: 4 | rows: 48 | rows that show a function: 27",
           "   rows with the signal function_in_no_file: 11 | private_no_file: 11 | mapped_no_file_name: 0 | "
           "not_listed: 0",
           "2. the rows with the signal function_in_no_file"]
    number = 0
    for name, _, distances in table:
        for distance in distances:
            number += 1
            out.append("   %d. %s, the 1st of 1 | wait, armed_verified | other signals: none | waits on: Event | "
                       "function: from the record itself | findings: private_no_file | region A: over 262144 pages, "
                       "private yes, code yes, file name no, function at %s" % (number, name, distance))
    out.append("3. the processes with such a row")
    for name, in_files, distances in table:
        out += ["   %s, the 1st of 1" % name,
                "     rows that show a function, by kind of place: file %d | private_no_file %d | "
                "mapped_no_file_name 0 | not_listed 0 | not_read 0" % (in_files, len(distances)),
                "     region lines: 3",
                "       private no, code yes, file name yes: 1",
                "       private yes, code no, file name no: 1",
                "       private yes, code yes, file name no: 1",
                "     labelled regions: region A: %d rows" % len(distances)]
    out += ["4. the capture as a whole",
            "   processes with a region line that is private and marked code: 4 of 4 with region lines",
            "     those lines by size: over 262144 pages: 4",
            "   processes with a region line that is not private, has no file name and is marked code: 0 of 4 with "
            "region lines",
            "     those lines by size: none",
            "5. shapes"]
    for name, _, distances in table:
        for distance in sorted(set(distances)):
            out.append("   %s | private_no_file | over 262144 pages | private yes | code yes | %s: %d"
                       % (name, distance, distances.count(distance)))
    out.append("ROWS WITH A FUNCTION IN NO FILE: 11 | in a region marked code: 11 | in a region not marked code: 0 | "
               "in no region line: 0")
    return "\n".join(out) + "\n"


class MoreOfTheOutput(Files):
    def test_the_whole_output_on_the_kept_example(self):
        code, out, err = run(EXAMPLE_FACTS, EXAMPLE_FINDINGS)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, kept_example_by_hand())
        self.assertEqual(len(out.splitlines()), 66)
        self.assertNotIn("16777216", out)

    def test_the_kept_example_labels_restart_at_a_in_each_process(self):
        out = run(EXAMPLE_FACTS, EXAMPLE_FINDINGS)[1]
        rows = re.findall(r"(?m)^   \d+\. (.*)$", out)
        self.assertEqual(len(rows), 11)
        # Four programs, each with its rows in one private line marked code: each line is its process's region A.
        self.assertTrue(all("| region A: over 262144 pages, private yes, code yes, file name no, function at +0x"
                            in row for row in rows), rows)
        self.assertEqual(re.findall(r"labelled regions: (.*)", out),
                         ["region A: 3 rows", "region A: 3 rows", "region A: 2 rows", "region A: 3 rows"])

    def test_a_line_that_ends_before_it_starts(self):
        # A line in ntdll.dll's gap whose end lies below the function and its start above: it holds nothing, and
        # it is not the nearest line on either side. It is counted among the process's region lines.
        records = copy.deepcopy(self.records)
        records.insert(records.index(vad(records, NTDLL)) + 1,
                       {"kind": "vad", "pid": 1234, "start": hex(NTDLL + 0x2800), "end": hex(NTDLL + 0x1800),
                        "file": None, "private": True, "code": True})
        code, out, err = run_records(records)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("in no region line: the process has 8 region lines | below: 1 page to the nearest line | "
                      "above: 2 pages to the nearest line", out)
        self.assertIn("     region lines: 8\n", out)
        self.assertIn("       private yes, code yes, file name no: 2\n", out)

    def test_the_gaps_on_each_side_are_counted_alike(self):
        class Stub:
            facts = type("F", (), {"regions": {7: [{"start": 0x10000, "end": 0x1EFFF},
                                                   {"start": 0x21000, "end": 0x21FFF}]},
                                   "region_errors": set()})()

            def program_line(self, pid):
                return {}
        row = {"status": "armed_verified", "process": {"pid": 7},
               "action": {"callback": "0x20000", "callback_region": {"kind": "not_listed"}}}
        # 0x1f000 to 0x1ffff below and 0x20001 to 0x20fff above: 4096 and 4095 bytes.
        self.assertEqual(script.nowhere_words(Stub(), row)[1:3],
                         ["below: 1 page to the nearest line", "above: 0 pages to the nearest line"])
        row["action"]["callback"] = "0x1ffff"
        self.assertEqual(script.nowhere_words(Stub(), row)[1:3],
                         ["below: 0 pages to the nearest line", "above: 1 page to the nearest line"])
        Stub.facts.regions[7] = Stub.facts.regions[7][:1]
        self.assertEqual(script.nowhere_words(Stub(), row)[0], "in no region line: the process has 1 region line")

    def test_block_4_takes_not_private_as_false_only(self):
        records = copy.deepcopy(self.records)
        records.insert(records.index(next(r for r in records if r["kind"] == "vad" and r["pid"] == 1000)),
                       {"kind": "vad", "pid": 1000, "start": "0x50000000000", "end": "0x50000002fff", "file": None,
                        "private": None, "code": True})
        out = run_records(records)[1]
        self.assertIn("   processes with a region line that is not private, has no file name and is marked code: "
                      "1 of 2 with region lines\n     those lines by size: 2 pages: 1\n", out)

    def test_sizes_that_are_not_whole_pages_come_after_whole_pages(self):
        self.assertEqual(script.sizes_words([{"start": 0x10000, "end": 0x10063}, {"start": 0x10000, "end": 0x11FFF}]),
                         "2 pages: 1 | 100 bytes, not whole pages: 1")
        self.assertEqual(script.size_words({"start": 0x10000, "end": 0x10000}), "1 byte, not whole pages")

    def test_the_other_sizes_are_counted_in_lines(self):
        # n pages n times (n = 2 to 13), then 14 pages twice (the 13th size: it ties with 2 pages and comes after
        # it) and 1 page once: 3 lines of 2 sizes are left over.
        lines = [{"start": 0x10000, "end": 0x10000 + n * 4096 - 1} for n in range(2, 14) for _ in range(n)]
        lines += [{"start": 0x10000, "end": 0x10000 + 14 * 4096 - 1}] * 2 + [{"start": 0x10000, "end": 0x10FFF}]
        self.assertTrue(script.sizes_words(lines).endswith(" | 2 pages: 2 | other sizes: 3 lines"))

    def test_labels_are_ordered_by_length_then_letters(self):
        self.assertEqual(script.by_label({"AA": 1, "B": 2, "A": 3, "Z": 4, "AB": 5}),
                         [("A", 3), ("B", 2), ("Z", 4), ("AA", 1), ("AB", 5)])

    def test_with_files_at_most_150_names_and_the_rest_counted(self):
        records = copy.deepcopy(self.records)
        extra = [{"kind": "vad", "pid": 1234, "start": hex(0x60000000000 + n * 0x10000),
                  "end": hex(0x60000000000 + n * 0x10000 + 0xFFFF), "file": "\\Windows\\F%03d.DLL" % n,
                  "private": False, "code": True} for n in range(151)]
        extra.append({"kind": "vad", "pid": 1234, "start": "0x61000000000", "end": "0x6100000ffff",
                      "file": "/windows/system32/slashed.dll", "private": False, "code": True})
        at = records.index(vad(records, K32))
        records[at:at] = extra
        out = run_records(records, None, "--files")[1]
        line = next(x for x in out.splitlines() if x.startswith("     file names of region lines marked code: "))
        names = ["f%03d.dll" % n for n in range(151)] + ["kernel32.dll", "ntdll.dll", "slashed.dll"]
        self.assertEqual(line, "     file names of region lines marked code: %s and 4 more" % ", ".join(names[:150]))
        self.assertEqual(script.FILES_SHOWN, 150)
        self.assertEqual(script.base_name("/windows/system32/Slashed.DLL"), "slashed.dll")

    def test_a_program_with_no_name(self):
        for name in (None, ""):
            records = copy.deepcopy(self.records)
            next(r for r in records if r["kind"] == "proc" and r["pid"] == 1234)["name"] = name
            code, out, err = run_records(records)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("   1. (no name), the 1st of 1 | wait", out)
            self.assertIn("   (no name), the 1st of 1\n", out)
            self.assertIn("   (no name) | not_listed | no region line: 1\n", out)

    def test_a_bar_in_a_name_cannot_look_like_the_scripts_field_mark(self):
        records = copy.deepcopy(self.records)
        for record in records:
            if record["kind"] == "proc":
                record["name"] = "svc | private_no_file | 1 page"
        out = run_records(records)[1]
        self.assertIn("   svc ? private_no_file ? 1 page | not_listed | no region line: 1\n", out)
        self.assertEqual(script.shown_name("a|b"), "a?b")

    def test_the_type_word_and_the_build_words_go_through_the_tools_function_for_capture_text(self):
        records = copy.deepcopy(self.records)
        lab = 'lab"' + "x" * 100
        records[0]["build"]["nt_build_lab"] = lab
        findings = judge(records)
        marked_rows(findings)[1]["trigger"]["type"] = 'Ev\x1b[2J\u202eent"' + "y" * 100
        code, out, err = run_records(records, findings)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("   windows build: number 10000 | lab lab'%s...[24 more]\n" % ("x" * 76), out)
        # The type word is not a plain word: it is not shown at all (see TheTypeWord).
        self.assertIn("| waits on: (not shown) |", out)
        for mark in ("\x1b", "\u202e", '"', "y" * 10):
            self.assertNotIn(mark, out)


class TheTypeWord(Files):
    """The "waits on" word comes from the findings (trigger.type). The tool writes an object-type name there; on
    findings edited by hand it can be any text that passes the tool's function for capture text. It is shown only
    when it is a plain word: letters, digits, spaces and underscores, starting with a letter, at most 40
    characters. Anything else is "(not shown)"; no word at all is "not given"."""

    def waits_on(self, value):
        """(the "waits on" word of row 2, the whole output) with row 2's type word set to value."""
        findings = copy.deepcopy(self.findings)
        marked_rows(findings)[1]["trigger"]["type"] = value
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = run(self.facts_path, write(folder, "findings.jsonl", findings))
        self.assertEqual((code, err), (0, ""))
        return re.findall(r"(?m)^   2\. .*?\| waits on: (.*?) \| function: ", out)[0], out

    def test_an_object_type_name_is_shown(self):
        for value in ("Event", "IoCompletion", "WaitCompletionPacket", "Tp Worker_Factory 2", "x" * 40, "A"):
            self.assertEqual(self.waits_on(value)[0], value)

    def test_a_word_that_is_not_plain_is_not_shown(self):
        row_id = [r for r in self.findings if r["record"] == "finding"][0]["id"]
        self.assertIn(":", row_id)
        for value in ("0x0", row_id, "1234:wait:0x1f000080c00", "x" * 41, "A" * 41, "1Event", "_Event", " Event",
                      "Ev-ent", "Ev.ent", "Ev|ent", "Ev:ent", "\u00c9v", "Event\u00e9", "Ev\tent", "Event\n", 1234,
                      0, True, [], {}):
            shown, out = self.waits_on(value)
            self.assertEqual(shown, "(not shown)", repr(value))
            self.assertNotIn(" 0x0 ", out)
            self.assertNotIn(row_id, out)

    def test_no_word_is_not_given(self):
        for value in (None, ""):
            self.assertEqual(self.waits_on(value)[0], "not given", repr(value))
        findings = copy.deepcopy(self.findings)
        del marked_rows(findings)[1]["trigger"]["type"]
        with tempfile.TemporaryDirectory() as folder:
            out = run(self.facts_path, write(folder, "findings.jsonl", findings))[1]
        self.assertIn("   2. service.exe, the 2nd of 3 | wait, armed_verified | other signals: none | waits on: not "
                      "given |", out)

    def test_the_other_closed_list_words_from_the_findings_are_held_to_the_tools_lists(self):
        # The row's kind, status, the names of its signals and the made_with word are refused unless the tool
        # knows them (baseline.key_of); the kind of place is held to report.WHERE by this script; the first line's
        # words to report.CAPTURE_TAKEN and baseline's lists. So none of them can carry "0x0" or a row id.
        def row(findings):
            return next(r for r in marked_rows(findings) if r["action"].get("behind"))

        def kind(findings):
            row(findings)["kind"] = "0x0"

        def status(findings):
            row(findings)["status"] = "0x0"

        def signal(findings):
            row(findings)["signals"].append({"signal": "0x0"})

        def made_with(findings):
            row(findings)["action"]["behind"]["made_with"] = "0x0"

        def place(findings):
            row(findings)["action"]["behind"]["callback_region"]["kind"] = "0x0"

        def taken(findings):
            findings[0]["capture_taken"] = "0x0"

        def evidence(findings):
            findings[0]["layout"]["evidence"] = "0x0"

        def position(findings):
            findings[0]["layout"]["callback"]["position"] = "0x0"
        for change in (kind, status, signal, made_with, place, taken, evidence, position):
            findings = copy.deepcopy(self.findings)
            change(findings)
            with tempfile.TemporaryDirectory() as folder:
                err = self.refused(self.facts_path, write(folder, "findings.jsonl", findings))
            self.assertNotIn("0x0", err, change.__name__)


class NoSearchLineByLine(Files):
    """The script finds each row's region line once, and a process's lines are walked a fixed number of times
    however many rows it has: the lab's captures hold thousands of lines per program."""

    def test_the_lines_of_a_process_are_walked_a_fixed_number_of_times(self):
        class Counting(list):
            walks = 0

            def __iter__(self):
                Counting.walks += 1
                return super().__iter__()
        def walks(times):
            """The walks over pid 1234's lines in writing the output, with the rows with the signal given
            `times` times over."""
            pair = script.Pair(self.facts_path, self.findings_path)
            pair.facts.regions[1234] = Counting(pair.facts.regions[1234])
            pair.marked = pair.marked * times
            Counting.walks = 0
            script.lines(pair, files=True)
            return Counting.walks
        once = walks(1)
        self.assertEqual(walks(3), once)
        self.assertLessEqual(once, 6)


if __name__ == "__main__":
    unittest.main()
