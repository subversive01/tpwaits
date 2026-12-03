#!/usr/bin/env python3
"""Which region holds an address, as the judge asks it (tpwaits/facts.py: region_detail and code_hint).

Run: python3 -I tests/test_region_lookup.py

WHY
    On the first capture of a running machine the reader listed records that were no regions: one line of a
    program was far longer than the whole user half and held many true regions, and it was listed before
    them. The judge took the FIRST line that holds an address, so it took the giant line for the true ones
    and raised false "function in no file" signals. Now, when several lines hold an address, the answer
    comes from the narrowest (a tie goes to the one listed first). With lines that do not overlap nothing
    changes.
    And where a program's list of regions is not whole (it has a vad_error line), an address in no listed
    region is "not read", which raises no signal.

Made-up data only: the facts of tests/test_signals.py's made-up capture, with lines added or taken away, and
lists of made-up regions. Expected values are worked out by hand, or by a plain reference scan written here.
"""
import os
import random
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from _worlds import with_end                                # noqa: E402
import test_signals as made                                 # noqa: E402  the made-up capture's facts

from tpwaits import report                                  # noqa: E402
from tpwaits.facts import Facts, hx                         # noqa: E402

PID = 1234                                                  # the made-up capture's one program
HEAP = made.made.HEAP                                       # private memory: the function in no file lies here
NTDLL, K32 = made.made.NTDLL, made.made.K32
# A line like the one the reader listed on that capture: far longer than the whole user half (a made-up
# length), private, may hold code, no file, starting below every true region of the program.
GIANT = {"kind": "vad", "pid": PID, "start": hx(0x10000), "end": hx(0x10000 + 2 ** 51 - 1),
         "file": None, "private": True, "code": True}
NOT_WHOLE = "the kernel counts 9 regions for this program and the walk listed 3; the list is not whole"


def facts(first=(), drop=(), extra=()):
    """The made-up capture's facts with the vad lines `first` put before its own, its vad lines that start at
    an address in `drop` taken away, and the lines `extra` added; the end line made to count them."""
    records = [record for record in made.RECORDS
               if not (record["kind"] == "vad" and int(record["start"], 16) in drop)]
    at = next(index for index, record in enumerate(records) if record["kind"] == "vad")
    records = records[:at] + list(first) + records[at:] + list(extra)
    return with_end(records)


def findings(records):
    return report.build(Facts(records=records))["findings"]


def wait_row(rows, index):
    record = hex(made.wait_record(index))
    return next(row for row in rows if row["record"] == "finding" and row["kind"] != "timer"
                and row["action"].get("record") == record)


def signals(row):
    return [signal["signal"] for signal in row["signals"]]


class AListThatIsNotWhole(unittest.TestCase):
    """A function in no listed region of a program whose list is not whole is "not read", with no signal."""

    def test_with_the_heap_missing_and_nothing_said_the_function_is_in_no_region_and_raises_the_signal(self):
        row = wait_row(findings(facts(drop=(HEAP,))), 5)
        self.assertEqual(row["action"]["callback_region"]["kind"], "not_listed")
        self.assertIn("function_in_no_file", signals(row))

    def test_with_the_heap_missing_and_the_list_said_not_whole_it_is_not_read_and_raises_none(self):
        line = {"kind": "vad_error", "pid": PID, "error": NOT_WHOLE}
        records = facts(drop=(HEAP,), extra=(line,))
        self.assertEqual(Facts(records=records).region_detail(PID, made.NO_FILE_CODE), {"kind": "not_read"})
        row = wait_row(findings(records), 5)
        self.assertEqual(row["action"]["callback_region"]["kind"], "not_read")
        self.assertNotIn("function_in_no_file", signals(row))


class TheNarrowestLine(unittest.TestCase):

    def test_a_giant_line_listed_before_the_true_ones_no_longer_wins(self):
        plain, giant = Facts(records=facts()), Facts(records=facts(first=(GIANT,)))
        for address in (NTDLL + 0x2000, K32 + 0x1060, K32 + 0x3000, made.NO_FILE_CODE):
            with self.subTest(address=hex(address)):
                self.assertEqual(giant.region_detail(PID, address), plain.region_detail(PID, address))
                self.assertEqual(giant.code_hint(PID, address), plain.code_hint(PID, address))
        # By hand: ntdll.dll's NtContinue is at 0x2000 into its mapping.
        detail = giant.region_detail(PID, NTDLL + 0x2000)
        self.assertEqual((detail["kind"], detail["offset"], detail["function"]), ("file", "0x2000", "NtContinue"))

    def test_with_the_giant_line_the_signals_on_true_regions_are_as_before(self):
        plain, giant = findings(facts()), findings(facts(first=(GIANT,)))
        for index in (0, 1, 5, 6, 7):
            with self.subTest(wait=index):
                self.assertEqual(signals(wait_row(giant, index)), signals(wait_row(plain, index)))
        self.assertEqual(giant[0]["signals"]["by_signal"]["function_in_no_file"], 1)

    def test_an_address_only_the_giant_line_holds_is_given_by_it(self):
        # 0x30000000000 lies in no true region; the giant line holds it, so it answers.
        giant = Facts(records=facts(first=(GIANT,)))
        self.assertEqual(giant.region_detail(PID, 0x30000000000), {"kind": "private_no_file"})
        self.assertEqual(giant.code_hint(PID, 0x30000000000), "code")

    def test_a_tie_goes_to_the_line_listed_first(self):
        # Two lines of one range over ntdll.dll's, each naming another file, before the true one: same width,
        # so the first listed answers.
        start, end = hx(NTDLL), hx(NTDLL + 0xFFFFF)
        first = {"kind": "vad", "pid": PID, "start": start, "end": end, "file": "\\first.dll", "private": False,
                 "code": True}
        second = dict(first, file="\\second.dll")
        self.assertEqual(Facts(records=facts(first=(first, second))).region_detail(PID, NTDLL + 0x10)["file"],
                         "\\first.dll")
        self.assertEqual(Facts(records=facts(first=(second, first))).region_detail(PID, NTDLL + 0x10)["file"],
                         "\\second.dll")

    def test_a_line_that_ends_before_it_starts_holds_nothing(self):
        backwards = {"kind": "vad", "pid": PID, "start": hx(NTDLL + 0x10), "end": hx(NTDLL),
                     "file": "\\backwards.dll", "private": False, "code": True}
        found = Facts(records=facts(first=(backwards,)))
        self.assertEqual(found.region_detail(PID, NTDLL + 0x8)["file"], "\\Windows\\System32\\ntdll.dll")

    def test_the_lab_edge_lookup_keeps_the_first_line(self):
        # Facts.region() is the frozen research tool's view, kept as it is: the first line that holds the
        # address, the giant one here.
        self.assertEqual(Facts(records=facts(first=(GIANT,))).region(PID, NTDLL + 0x2000), {"kind": "private"})


def reference(regions, address):
    """The answer worked out the plain way: of the lines that hold the address, the narrowest; a tie to the
    first listed. None when no line holds it."""
    best = None
    for index, region in enumerate(regions):
        if region["start"] <= address <= region["end"]:
            if best is None or region["end"] - region["start"] < best[0]:
                best = (region["end"] - region["start"], index)
    return None if best is None else best[1]


def as_facts(regions):
    """The made-up capture's facts with its program's vad lines replaced by `regions`, each with a file
    named by its place in the list, so the answer tells which line gave it."""
    lines = [{"kind": "vad", "pid": PID, "start": hx(region["start"]), "end": hx(region["end"]),
              "file": "\\%d.dll" % index, "private": False, "code": True} for index, region in enumerate(regions)]
    records = [record for record in made.RECORDS if record["kind"] != "vad"]
    return Facts(records=with_end(records + lines))


class AgainstAPlainScan(unittest.TestCase):

    def check(self, regions, addresses):
        found = as_facts(regions)
        for address in addresses:
            wanted = reference(regions, address)
            detail = found.region_detail(PID, address)
            if wanted is None:
                self.assertEqual(detail["kind"], "not_listed", hex(address))
            else:
                self.assertEqual(detail["file"], "\\%d.dll" % wanted, hex(address))

    def test_lines_that_do_not_overlap_give_the_first_that_holds_the_address_as_before(self):
        generator = random.Random(31)
        for _ in range(20):
            regions, at = [], 0x10000
            for _ in range(generator.randint(1, 40)):
                at += generator.choice((0, 0x1000, 0x5000))
                length = generator.choice((0x1000, 0x3000, 0x10000))
                regions.append({"start": at, "end": at + length - 1})
                at += length
            generator.shuffle(regions)
            addresses = [generator.randint(0x8000, at + 0x2000) for _ in range(200)]
            addresses += [region[key] for region in regions for key in ("start", "end")]
            self.check(regions, addresses)

    def test_lines_that_nest_and_overlap_give_the_narrowest(self):
        generator = random.Random(47)
        for _ in range(30):
            regions = []
            for _ in range(generator.randint(1, 30)):
                start = generator.randrange(0, 0x100) * 0x1000
                regions.append({"start": start, "end": start + generator.randrange(1, 0x40) * 0x1000 - 1})
            addresses = [generator.randrange(0, 0x150000) for _ in range(300)]
            addresses += [region[key] + step for region in regions for key in ("start", "end") for step in (-1, 0, 1)]
            self.check(regions, addresses)

    def test_many_lines_and_many_lookups_stay_fast(self):
        # 20,000 lines, a giant first, and 20,000 lookups: a lookup that scanned every line would make some 400
        # million steps; the index makes some hundreds of thousands. The bound is loose, for a slow machine.
        regions = [{"start": 0, "end": 1 << 50}]
        regions += [{"start": index * 0x2000, "end": index * 0x2000 + 0xFFF} for index in range(1, 20000)]
        found = as_facts(regions)
        began = time.monotonic()
        for index in range(1, 20000):
            self.assertEqual(found.region_detail(PID, index * 0x2000 + 0x10)["file"], "\\%d.dll" % index)
        self.assertLess(time.monotonic() - began, 5.0)


if __name__ == "__main__":
    unittest.main()
