#!/usr/bin/env python3
"""The screen's header lines BEHIND THE HELPER:, TIMERS: and READ FIRST: (tpwaits/cli.py print_header).

Run: python3 -I tests/test_screen_lines.py

USING.md tells the user what each of these lines says. Each line formats numbers it takes from the findings
file's first line, so a key renamed or two numbers swapped would show only on the screen. These tests hold:
- the three lines as the command prints them for one golden facts file, word for word;
- each number in its own place, with every number different, so a swap cannot pass;
- no line at all when there is nothing to say.
Made-up data only.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from tpwaits import cli                                     # noqa: E402

# A golden facts file whose header has all three lines.
SIGNALS_WORLD = os.path.join(ROOT, "tests", "golden", "signals_world.jsonl")
BEHIND = "  BEHIND THE HELPER: "
TIMERS = "  TIMERS: "
READ_FIRST = "  READ FIRST: "


def screen_of(header):
    """The lines print_header prints for one header."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli.print_header([header])
    return out.getvalue().splitlines()


def starting(lines, start):
    return [line for line in lines if line.startswith(start)]


class TheThreeLines(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        folder = tempfile.mkdtemp()
        cls.findings_path = os.path.join(folder, "findings.jsonl")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["judge", SIGNALS_WORLD, "--summary", "--out", cls.findings_path])
        cls.code, cls.lines = code, out.getvalue().splitlines()
        with open(cls.findings_path, encoding="utf-8") as stream:
            cls.header = json.loads(stream.readline())

    def test_the_command_prints_the_three_lines_word_for_word(self):
        self.assertEqual(starting(self.lines, BEHIND), [
            "  BEHIND THE HELPER: 1 waits were made with the older call; the function the program registered "
            "is shown for each"])
        self.assertEqual(starting(self.lines, TIMERS), [
            "  TIMERS: 4 armed timers on 1 timer queues (for 1 of them, made with the older call, the function "
            "behind Windows' helper is shown); also on those queues: 0 waits that have a time-out, 1 records of "
            "another kind; 0 queues not read in full"])
        self.assertEqual(starting(self.lines, READ_FIRST), [
            "  READ FIRST: 1 armed waits (verified) and armed timers whose function lies in no file "
            "(listed first below)"])

    def test_the_numbers_come_from_the_findings_first_line(self):
        timers, behind, first = self.header["timers"], self.header["behind_helper"], self.header["read_first"]
        self.assertEqual((behind["older_wait_call"], behind["timer_queue_timer"]), (1, 1))
        self.assertEqual((timers["found"], timers["queues"], timers["timed_waits_on_the_queues"],
                          timers["of_another_kind"], timers["queues_not_read_in_full"]), (4, 1, 0, 1, 0))
        self.assertEqual(first["count"], 1)

    def test_each_number_sits_in_its_own_place(self):
        # Every number different, so that two numbers swapped, or one read from the wrong key, show.
        header = dict(self.header)
        header["behind_helper"] = {"older_wait_call": 17, "timer_queue_timer": 16}
        header["timers"] = dict(header["timers"], found=11, queues=12, timed_waits_on_the_queues=13,
                                of_another_kind=14, queues_not_read_in_full=15, places_that_are_no_queue=0)
        header["read_first"] = dict(header["read_first"], count=18, what="rows of a made-up kind")
        lines = screen_of(header)
        self.assertEqual(starting(lines, BEHIND), [
            "  BEHIND THE HELPER: 17 waits were made with the older call; the function the program registered "
            "is shown for each"])
        self.assertEqual(starting(lines, TIMERS), [
            "  TIMERS: 11 armed timers on 12 timer queues (for 16 of them, made with the older call, the function "
            "behind Windows' helper is shown); also on those queues: 13 waits that have a time-out, 14 records of "
            "another kind; 15 queues not read in full"])
        self.assertEqual(starting(lines, READ_FIRST),
                         ["  READ FIRST: 18 rows of a made-up kind (listed first below)"])

    def test_the_lines_keep_their_order(self):
        # Behind the helper, then the timers, then the rows to read first: the order USING.md describes.
        places = [index for index, line in enumerate(self.lines)
                  for start in (BEHIND, TIMERS, READ_FIRST) if line.startswith(start)]
        self.assertEqual(len(places), 3)
        self.assertEqual(places, sorted(places))

    def test_no_line_when_there_is_nothing_to_say(self):
        header = dict(self.header)
        header["behind_helper"] = {"older_wait_call": 0, "timer_queue_timer": 0}
        header["timers"] = dict(header["timers"], queues=0, places_that_are_no_queue=0)
        header["read_first"] = dict(header["read_first"], count=0)
        lines = screen_of(header)
        for start in (BEHIND, TIMERS, READ_FIRST):
            with self.subTest(line=start):
                self.assertEqual(starting(lines, start), [])
        # A header from before these keys existed prints none of them either, and does not stop.
        for key in ("behind_helper", "timers", "read_first"):
            header.pop(key, None)
        lines = screen_of(header)
        for start in (BEHIND, TIMERS, READ_FIRST):
            self.assertEqual(starting(lines, start), [])

    def test_a_place_that_is_no_queue_alone_still_prints_the_timers_line(self):
        header = dict(self.header)
        header["timers"] = dict(header["timers"], queues=0, places_that_are_no_queue=2)
        self.assertEqual(len(starting(screen_of(header), TIMERS)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
