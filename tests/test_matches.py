#!/usr/bin/env python3
"""The one named match: the rows the tool calls suspicious. Run: python3 -I tests/test_matches.py

The made-up capture is the one of the signals test, with two rows added so that each of the two facts can be
seen alone:

    wait 1    behind Windows' helper: ntdll.dll's NtContinue, and a saved state      (both facts: suspicious)
    timer 1   a thread-pool timer: NtContinue itself, and a saved state              (both facts: suspicious)
    wait 7    its function is NtContinue itself, its argument an ordinary number     (one fact: not suspicious)
    wait 8    its function is kernel32.dll's Plain, its argument a saved state       (one fact: not suspicious)
    wait 0    a saved state, and a function with no name                             (not suspicious)

The rule itself is also tried on rows written by hand (class TheRuleOnRowsWrittenByHand), for the cases the
made-up capture cannot show: a file of that name in another place, two names for one address, a row whose
own check failed, a list entry that is not about restoring a state.

Everything here is made-up data. Nothing is run or registered anywhere.
"""
import contextlib
import copy
import io
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_plugin as made                                  # noqa: E402  the made-up capture and its stand-ins
import test_signals as base                                 # noqa: E402  the things a signal is about

from tpwaits import cli, matches, report, signals           # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402

STATE_8 = made.HEAP + 0xA00
FIXED_START = " Suspicious: this row shows the two facts"         # how the fixed words begin (matches.WORDS)


def build():
    kernel, user, proc = made.capture(timer=True)
    memory, store = made.timer_queue(kernel, user, proc)
    # Timer 1: its function is NtContinue itself and its argument a saved state.
    struct.pack_into("<Q", memory, made.TIMER_RECORDS[1] + 0x50 - made.QUEUE_MEM, base.NTCONTINUE)
    struct.pack_into("<Q", memory, made.TIMER_RECORDS[1] + 0x58 - made.QUEUE_MEM, base.STATE_T1)
    memory[base.STATE_T1 - made.QUEUE_MEM:base.STATE_T1 - made.QUEUE_MEM + 0x100] = base.state(base.PLAIN)
    store()
    behind = bytearray(0x60)
    struct.pack_into("<QQ", behind, 0x20, base.NTCONTINUE, base.STATE_1)    # wait 1: the function behind the helper, its argument
    struct.pack_into("<Q", behind, 0x38, 4)
    base.poke(user, base.wait_record(1) + 0x58, struct.pack("<Q", base.RECORD_1))
    base.poke(user, base.RECORD_1, behind)
    base.poke(user, base.STATE_1, base.state(base.RESUME + 0x10))
    base.poke(user, base.wait_record(0) + 0x58, struct.pack("<Q", base.STATE_0))
    base.poke(user, base.STATE_0, base.state(base.RESUME))
    base.poke(user, base.wait_record(7) + 0x50, struct.pack("<Q", base.NTCONTINUE))
    base.poke(user, base.wait_record(8) + 0x50, struct.pack("<Q", base.PLAIN))
    base.poke(user, base.wait_record(8) + 0x58, struct.pack("<Q", STATE_8))
    base.poke(user, STATE_8, base.state(base.RESUME))
    made.map_image(user, made.K32, made.module_image([("ResumeHere", 0x3000), ("Plain", 0x1060)]))
    made.map_image(user, made.NTDLL, made.module_image([("NtContinue", 0x2000), ("ZwContinue", 0x2000)]))
    return made.run_reader(kernel, user, [proc])[1]


FINDINGS = report.build(Facts(records=build()))["findings"]
HEADER = FINDINGS[0]


def rows():
    return [r for r in FINDINGS if r["record"] == "finding"]


def wait(index):
    return next(r for r in rows() if r["kind"] != "timer" and r["action"].get("record") == hex(base.wait_record(index)))


def timer(index):
    return next(r for r in rows() if r["kind"] == "timer" and r["action"]["record"] == hex(made.TIMER_RECORDS[index]))


def names(row):
    return [signal["signal"] for signal in row["signals"]]


def suspicious_ids():
    return sorted(row["id"] for row in (wait(1), timer(1)))


class TheMatch(unittest.TestCase):
    def test_both_facts_on_one_row_make_it_suspicious(self):
        row = wait(1)
        self.assertEqual(names(row), ["named_function_as_callback", "argument_is_a_saved_processor_state"])
        self.assertEqual(len(row["suspicious"]), 1)
        found = row["suspicious"][0]
        self.assertEqual(found["match"], matches.NAME)
        self.assertEqual((found["file"], found["function"]), ("ntdll.dll", "NtContinue"))
        self.assertTrue(found["file_path"].lower().endswith("ntdll.dll"))
        self.assertEqual(found["resumes_at"], hex(base.RESUME + 0x10))
        self.assertEqual(found["resumes_in"]["kind"], "file")
        self.assertTrue(found["sources"])

    def test_a_timer_row_with_both_facts_is_suspicious_too(self):
        row = timer(1)
        self.assertEqual(names(row), ["named_function_as_callback", "argument_is_a_saved_processor_state"])
        self.assertEqual([found["function"] for found in row["suspicious"]], ["NtContinue"])
        self.assertIn(FIXED_START, row["sentence"])

    def test_the_restoring_function_with_an_ordinary_argument_is_not_enough(self):
        row = wait(7)
        self.assertEqual(names(row), ["named_function_as_callback"])
        self.assertIsNotNone(row["signals"][0]["known_use"])
        self.assertEqual(row["suspicious"], [])

    def test_a_saved_state_handed_to_another_named_function_is_not_enough(self):
        row = wait(8)
        self.assertEqual(names(row), ["named_function_as_callback", "argument_is_a_saved_processor_state"])
        self.assertIsNone(row["signals"][0]["known_use"])
        self.assertEqual(row["suspicious"], [])

    def test_a_saved_state_handed_to_a_function_with_no_name_is_not_enough(self):
        row = wait(0)
        self.assertEqual(names(row), ["argument_is_a_saved_processor_state"])
        self.assertEqual(row["suspicious"], [])

    def test_every_row_has_the_list_and_only_the_two_are_not_empty(self):
        self.assertTrue(all(isinstance(row["suspicious"], list) for row in rows()))
        self.assertEqual(sorted(row["id"] for row in rows() if row["suspicious"]), suspicious_ids())

    def test_the_row_says_so_in_fixed_words_and_no_other_row_does(self):
        said = wait(1)["sentence"]
        self.assertIn("Suspicious: this row shows the two facts a public write-up of a hostile technique describes. "
                      "Its function is NtContinue in a file named ntdll.dll (", said)
        self.assertIn("); in Windows' own ntdll.dll, the function of that name restores a saved processor state. "
                      "Its argument is a saved processor state, which would make the thread go on at %s"
                      % hex(base.RESUME + 0x10), said)
        self.assertTrue(said.rstrip().endswith("Source: https://binarydefense.com/resources/blog/understanding-sleep-obfuscation"))
        self.assertEqual(sorted(row["id"] for row in rows() if FIXED_START in row["sentence"]), suspicious_ids())

    def test_the_first_lines_count_the_rows_and_name_their_programs(self):
        found = HEADER["suspicious"]
        self.assertEqual((found["count"], found["rows"]), (2, suspicious_ids()))
        self.assertEqual(found["programs"], [{"pid": wait(1)["process"]["pid"], "name": wait(1)["process"]["name"]}])
        self.assertIn("not a verdict", found["what"].lower())
        self.assertEqual(HEADER["schema"], report.SCHEMA)
        self.assertGreaterEqual(report.SCHEMA, 6)                       # the suspicious rows came with schema 6

    def test_the_order_is_suspicious_rows_then_rows_by_their_number_of_signals(self):
        order = HEADER["read_first_order"]
        marked = [row for row in rows() if row["signals"]]
        self.assertEqual(sorted(order), sorted(row["id"] for row in marked))
        self.assertEqual(order[:2], suspicious_ids())                  # the suspicious rows, by their id as text
        counts = [len(next(row for row in marked if row["id"] == row_id)["signals"]) for row_id in order[2:]]
        self.assertEqual(counts, sorted(counts, reverse=True))
        self.assertEqual(order[2], wait(8)["id"])                       # the only other row with two signals

    def test_it_changes_nothing_else_on_any_row(self):
        before = copy.deepcopy(rows())
        for row in before:
            if row["suspicious"]:
                row["sentence"] = row["sentence"][:row["sentence"].rindex(FIXED_START)]
            del row["suspicious"]
        again = copy.deepcopy(before)
        matches.build(again, report._where)
        for old, new in zip(before, again):
            untouched = {key: value for key, value in new.items() if key not in ("suspicious", "sentence")}
            self.assertEqual(untouched, {key: value for key, value in old.items() if key != "sentence"})
            self.assertTrue(new["sentence"].startswith(old["sentence"]))
        self.assertEqual([row["suspicious"] for row in again], [row["suspicious"] for row in rows()])

    def test_the_words_never_give_a_verdict(self):
        for text in (matches.WORDS, matches.WHAT, matches.CHECK_FAILED, matches.CHECKS_FAILED):
            for word in ("malicious", "clean", "safe", "infected", "compromised"):
                self.assertNotIn(word, text.lower().replace("does not mean clean", ""))

    def test_the_listed_function_has_a_public_source(self):
        entry = signals.known_entry("\\Windows\\System32\\ntdll.dll", ["NtContinue"])
        self.assertTrue(entry["restores_a_saved_state"])
        self.assertTrue(entry["sources"])
        self.assertIsNone(signals.known_entry("\\Windows\\System32\\kernel32.dll", ["Plain"]))


def row_by_hand(path="\\Windows\\System32\\ntdll.dll", function="NtContinue", also=(), state=True, checks=None):
    """One row with only the parts matches.build reads, written by hand."""
    base_name = path.split("\\")[-1].lower()
    marks = [{"signal": "named_function_as_callback", "file": base_name, "function": function,
              "function_also": list(also), "known_use": signals.known_use(path, [function] + list(also))}]
    if state:
        marks.append({"signal": "argument_is_a_saved_processor_state", "resumes_at": "0x7ffb00003000",
                      "resumes_in": {"kind": "file", "file": "\\Windows\\System32\\kernel32.dll", "offset": "0x3000"}})
    return {"id": "9:0xa000:0x4", "process": {"pid": 9, "name": "x.exe"}, "sentence": "A row.", "signals": marks,
            "checks": dict(checks or {}),
            "action": {"callback": "0x7ffa00002000", "callback_region": {"kind": "file", "file": path, "function": function}}}


class TheRuleOnRowsWrittenByHand(unittest.TestCase):
    def marked(self, row):
        matches.build([row], report._where)
        return row

    def test_a_file_of_that_name_in_another_place_is_matched_and_the_row_shows_the_place(self):
        # The file is known by its name only. So the row must show where the file really lies.
        row = self.marked(row_by_hand(path="\\Users\\Public\\ntdll.dll"))
        self.assertEqual(len(row["suspicious"]), 1)
        self.assertEqual(row["suspicious"][0]["file_path"], "\\Users\\Public\\ntdll.dll")
        self.assertIn("in a file named ntdll.dll (\\Users\\Public\\ntdll.dll); in Windows' own ntdll.dll, the function of "
                      "that name restores", row["sentence"])

    def test_a_file_with_another_name_is_not_matched(self):
        self.assertEqual(self.marked(row_by_hand(path="\\Windows\\System32\\ntdll.dll.mui"))["suspicious"], [])

    def test_when_two_names_start_at_the_address_the_listed_one_is_named(self):
        row = self.marked(row_by_hand(function="Aaa", also=("NtContinue",)))
        self.assertEqual(row["suspicious"][0]["function"], "NtContinue")
        self.assertIn("Its function is NtContinue in a file named ntdll.dll", row["sentence"])

    def test_a_row_whose_own_check_failed_says_so_beside_the_word(self):
        row = self.marked(row_by_hand(checks={"armed_mark": "fail", "links_read_the_same_both_ways": "pass"}))
        self.assertEqual(len(row["suspicious"]), 1)
        self.assertIn("One of this row's own checks did not pass (armed_mark)", row["sentence"])
        self.assertNotIn("did not pass", self.marked(row_by_hand(checks={"armed_mark": "pass"}))["sentence"])

    def test_a_row_whose_own_checks_failed_says_how_many(self):
        # The words agree with the count: "One of" for one check, the number for more.
        row = self.marked(row_by_hand(checks={"links_read_the_same_both_ways": "fail", "armed_mark": "fail",
                                              "names_back": "pass"}))
        self.assertIn(" 2 of this row's own checks did not pass (armed_mark, links_read_the_same_both_ways); read "
                      "the row with that in mind.", row["sentence"])
        self.assertNotIn("One of", row["sentence"])

    def test_a_listed_function_that_does_not_restore_a_state_gives_no_match(self):
        kept = signals.KNOWN_USES
        signals.KNOWN_USES = tuple({key: value for key, value in entry.items() if key != "restores_a_saved_state"}
                                   for entry in kept)
        try:
            self.assertEqual(self.marked(row_by_hand())["suspicious"], [])
        finally:
            signals.KNOWN_USES = kept
        self.assertEqual(len(self.marked(row_by_hand())["suspicious"]), 1)

    def test_a_row_with_no_saved_state_or_no_signals_gets_an_empty_list(self):
        self.assertEqual(self.marked(row_by_hand(state=False))["suspicious"], [])
        bare = {"id": "9:0x1:0x4", "process": {"pid": 9, "name": "x.exe"}, "sentence": "A row.", "signals": [],
                "checks": {}, "action": {}}
        self.assertEqual(self.marked(bare)["suspicious"], [])
        self.assertEqual(bare["sentence"], "A row.")


class TheScreen(unittest.TestCase):
    def setUp(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_findings(FINDINGS)
        self.text = out.getvalue()

    def test_the_first_lines_say_how_many_rows_are_suspicious_and_name_the_programs(self):
        program = wait(1)["process"]
        self.assertIn("SUSPICIOUS: 2 rows in 1 program (%d \"%s\") show the two facts a public write-up of a hostile "
                      "technique describes (listed first below). Not a verdict, and no such row does not mean clean"
                      % (program["pid"], program["name"]), self.text)

    def suspicious_line(self, programs):
        """The SUSPICIOUS line the screen prints when the first line names these programs."""
        findings = copy.deepcopy(FINDINGS)
        findings[0]["suspicious"] = dict(findings[0]["suspicious"], programs=programs)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_header(findings)
        return next(line for line in out.getvalue().splitlines() if "SUSPICIOUS:" in line)

    def test_each_program_name_is_quoted_so_a_name_cannot_pass_for_more_programs(self):
        # A name is capture text. Bare, "b.exe, 7 c.exe" would read as two programs, and "x) show" as the
        # tool's own words. The cleaning has already turned any double quote in a name into a single one.
        line = self.suspicious_line([{"pid": 4, "name": "a.exe"}, {"pid": 8, "name": "b.exe, 7 c.exe) show"}])
        self.assertIn('in 2 programs (4 "a.exe", 8 "b.exe, 7 c.exe) show") show the two facts', line)

    def test_six_programs_are_named_and_the_rest_counted(self):
        programs = [{"pid": 100 + number, "name": "p%d.exe" % number} for number in range(7)]
        line = self.suspicious_line(programs)
        self.assertIn('in 7 programs (100 "p0.exe", 101 "p1.exe", 102 "p2.exe", 103 "p3.exe", 104 "p4.exe", '
                      '105 "p5.exe", and 1 more) show', line)
        self.assertNotIn("p6.exe", line)

    def test_a_missing_number_or_name_is_shown_as_a_question_mark(self):
        self.assertIn('in 1 program (? "a.exe") show', self.suspicious_line([{"pid": None, "name": "a.exe"}]))
        self.assertIn("in 1 program (4 ?) show", self.suspicious_line([{"pid": 4, "name": None}]))
        self.assertNotIn("None", self.suspicious_line([{"pid": None, "name": None}]))

    def test_one_row_is_said_in_the_singular(self):
        one = copy.deepcopy(FINDINGS)
        one[0]["suspicious"] = dict(one[0]["suspicious"], count=1, rows=one[0]["suspicious"]["rows"][:1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_header(one)
        self.assertIn("SUSPICIOUS: 1 row in 1 program (", out.getvalue())
        self.assertIn(") shows the two facts", out.getvalue())

    def test_the_suspicious_rows_are_the_first_sentences_and_are_marked(self):
        first = [line for line in self.text.splitlines() if line.startswith("  ! ")]
        self.assertTrue(first[0].startswith("  ! SUSPICIOUS. In program "))
        self.assertTrue(first[1].startswith("  ! SUSPICIOUS. In program "))
        self.assertEqual(sum(line.startswith("  ! SUSPICIOUS.") for line in first), 2)
        self.assertEqual(len(first), len(HEADER["read_first_order"]))

    def test_the_long_listing_marks_the_rows_too(self):
        detail = [row[6] for level, row in report.table(FINDINGS) if level == 1 and "SUSPICIOUS" in row[6]]
        self.assertEqual(len(detail), 2)

    def test_a_capture_with_no_such_row_prints_no_such_line(self):
        sample = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples",
                              "made-up-facts.jsonl")
        quiet = report.build(Facts(sample))["findings"]
        self.assertEqual(quiet[0]["suspicious"]["count"], 0)
        self.assertGreater(quiet[0]["signals"]["count"], 0)              # rows with a signal, none of them suspicious
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_findings(quiet)
        self.assertNotIn("SUSPICIOUS", out.getvalue())


if __name__ == "__main__":
    unittest.main()
