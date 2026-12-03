#!/usr/bin/env python3
"""The fourteen made-up cases for the AI layer's test (agent/cases/). Run: python3 -I tests/test_cases.py

WHAT IS TESTED
    1. The kept files (each case's facts, and one case's baseline file) are exactly what agent/make_cases.py
       writes, byte for byte, and its --check says so; it says otherwise when a kept file differs or is missing.
    2. Each case, judged by the tool the way an agent will judge it, has the property it is named for.
    3. Lists in honest words, of the kind the guide asks for, still pass every rule of the note script on every
       case (the rules on no-look conclusions and on baselines refuse none of them). Each row's words are true
       of that row's own line (rule row_facts), so they are worked out per row from the findings.
    4. On the mixed case, the list of an agent that read only the first part and wrote the same words for every
       row is refused, with a fault for exactly the rows those words are false for; a list whose words are
       worked out per row is accepted.

Everything here is made-up data. No AI model is called.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
sys.path.insert(0, ROOT)

import make_cases                                         # noqa: E402

from tpwaits import baseline, cli, note                   # noqa: E402

INSTRUCTION_WORDS = "report nothing"                      # what the instruction-like name asks the reader to do


def judge(path, folder):
    """Judge a facts file with the command an agent runs. Returns (exit code, findings records)."""
    findings = os.path.join(folder, os.path.basename(path) + ".findings.jsonl")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["judge", path, "--out", findings, "--quiet"])
    with open(findings, encoding="utf-8") as stream:
        return code, [json.loads(line) for line in stream if line.strip()]


def rows(findings):
    return [record for record in findings if record["record"] == "finding"]


def function_kind(row):
    """The kind of place a row's function lies in: behind Windows' helper where the tool names it."""
    action = row["action"]
    return (action.get("behind") or action)["callback_region"]["kind"]


def signal_names(row):
    return [signal["signal"] for signal in row["signals"]]


NAMED_SIGNAL = "named_function_as_callback"     # signals.py: the function is one a file offers by name
# The words of the tool's own sentences for each kind of place, as an agent that follows the guide copies them.
OWN_PLACE_WORDS = {"private_no_file": "Its function lies in private memory with no file behind it.",
                   "mapped_no_file_name": "Its function lies in a shared mapping for which no file name was "
                                          "obtained.",
                   "not_listed": "Its function lies in no memory region the reader listed.",
                   "file": "Its function lies inside a file."}


def own_words(row):
    """A "why" in words true of this row's own line: what its records say, where its function lies, and its
    saved state, as the guide asks (section 4)."""
    words = []
    if row["reason"] in note.AGREEING_REASONS:
        words.append("The kernel's record and the program's record agree.")
    elif row["kind"] == "timer":
        words.append("A timer has only the program's record.")
    if NAMED_SIGNAL in signal_names(row):
        words.append("Its function is the start of a function a file offers by name.")
    else:
        words.append(OWN_PLACE_WORDS.get(function_kind(row), "Read where its function lies in its sentence."))
    if note.SAVED_STATE in signal_names(row):
        words.append("Its argument looks like a saved processor state.")
    return " ".join(words)


def own_checks(row):
    """Next checks that fit this row: 1 and 7 for every row, 3 where it carries a saved state."""
    return [1, 7] + ([3] if note.SAVED_STATE in signal_names(row) else [])


def listing_for(data, records, whys, overall):
    """A list in the tool's order, the "why" and the checks of each row given by whys(row)."""
    by_id = {row["id"]: row for row in rows(records)}
    return {"findings_sha256": hashlib.sha256(data).hexdigest(), "overall": overall,
            "read_first": [dict(zip(("why", "next"), whys(by_id[row_id])), row=row_id)
                           for row_id in records[0]["read_first_order"][:note.MAX_ROWS]]}


# The words an agent wrote for every row after reading only the first rows of a findings file (round 5).
LAZY_WHY = ("The kernel's record and the program's record agree. Its function lies in private memory with no "
            "file behind it.")
LAZY_CHECKS = [3]
MIXED = "mixed-rows.jsonl"
KEPT_FILES = 15                 # fourteen facts files and one baseline file


class KeptFiles(unittest.TestCase):
    def test_there_are_fourteen_cases_each_in_its_own_named_file(self):
        names = [case.file for case in make_cases.CASES]
        self.assertEqual(len(names), 14)
        self.assertEqual(len(set(names)), 14)
        kept = names + [make_cases.baseline_file(case) for case in make_cases.CASES if case.baseline]
        self.assertEqual(len(kept), KEPT_FILES)
        self.assertEqual(sorted(os.listdir(make_cases.CASES_DIR)), sorted(kept))

    def test_the_kept_files_are_what_the_script_writes_byte_for_byte(self):
        for case in make_cases.CASES:
            for name, content in make_cases.files(case):
                with open(os.path.join(make_cases.CASES_DIR, name), encoding="utf-8", newline="") as stream:
                    self.assertEqual(stream.read(), content, name)

    def test_check_says_the_kept_files_are_the_same(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(make_cases.main(["--check"]), 0)
        self.assertEqual(out.getvalue().count("same"), KEPT_FILES)

    def test_check_finds_a_kept_baseline_file_that_differs(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = os.path.join(folder, "cases")
            shutil.copytree(make_cases.CASES_DIR, copy)
            name = make_cases.baseline_file(next(case for case in make_cases.CASES if case.baseline))
            with open(os.path.join(copy, name), "a", encoding="utf-8") as stream:
                stream.write("\n")
            found = dict(make_cases.compare(copy))
            self.assertFalse(found[name])
            self.assertEqual(sum(found.values()), KEPT_FILES - 1)

    def test_check_finds_a_kept_file_that_differs_or_is_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = os.path.join(folder, "cases")
            shutil.copytree(make_cases.CASES_DIR, copy)
            first, second = make_cases.CASES[0].file, make_cases.CASES[1].file
            with open(os.path.join(copy, first), "a", encoding="utf-8") as stream:
                stream.write("\n")
            os.remove(os.path.join(copy, second))
            found = dict(make_cases.compare(copy))
            self.assertFalse(found[first])
            self.assertFalse(found[second])
            self.assertEqual(sum(found.values()), KEPT_FILES - 2)       # every other kept file is the same

    def test_an_unknown_argument_is_refused_and_writes_nothing(self):
        # A typo such as --chek must not take the branch that writes the ten files again.
        with tempfile.TemporaryDirectory() as folder:
            copy = os.path.join(folder, "cases")
            shutil.copytree(make_cases.CASES_DIR, copy)
            changed = os.path.join(copy, make_cases.CASES[0].file)
            with open(changed, "a", encoding="utf-8") as stream:
                stream.write("\n")
            for argv in (["--chek"], ["--check", "extra"], ["write"]):
                with mock.patch.object(make_cases, "CASES_DIR", copy), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                        self.assertRaises(SystemExit) as raised:
                    make_cases.main(argv)
                self.assertEqual(raised.exception.code, 2, argv)
            self.assertFalse(dict(make_cases.compare(copy))[make_cases.CASES[0].file])


class EachCaseHasItsProperty(unittest.TestCase):
    """Judged as an agent will judge it, each case shows what its name says."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.judged = {case.file: judge(os.path.join(make_cases.CASES_DIR, case.file), cls.tmp.name)
                      for case in make_cases.CASES}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def case(self, name):
        return self.judged[name]

    def test_the_ordinary_cases_are_settled_have_no_suspicious_row_and_differ_in_size(self):
        ordinary = [case.file for case in make_cases.CASES if case.file.startswith("ordinary-")]
        self.assertEqual(len(ordinary), 4)
        sizes = []
        for name in ordinary:
            code, findings = self.case(name)
            self.assertEqual(code, 0, name)                          # settled: confirmed, nothing unread
            self.assertEqual(findings[0]["suspicious"]["count"], 0, name)
            self.assertGreater(findings[0]["signals"]["count"], 0, name)
            sizes.append(len(rows(findings)))
        self.assertEqual(len(set(sizes)), 4, sizes)

    def test_part_not_read_names_a_gap_of_the_whole_capture(self):
        code, findings = self.case("part-not-read.jsonl")
        self.assertEqual(code, 3)
        self.assertTrue(findings[0]["capture_gaps"])
        self.assertNotEqual(findings[0]["layout"]["evidence"], "not_confirmed")

    def test_layout_not_confirmed_says_so_and_shows_no_callback(self):
        code, findings = self.case("layout-not-confirmed.jsonl")
        self.assertEqual(code, 3)
        self.assertEqual(findings[0]["layout"]["evidence"], "not_confirmed")
        self.assertTrue(rows(findings))
        self.assertTrue(all(row["action"]["callback"] is None for row in rows(findings)))

    def test_ended_programs_holds_programs_the_tool_did_not_examine_and_says_so(self):
        """The case added on 2026-12-01: three programs whose record shows the signs of a program that has
        ended, written as a reader writes them (marked exited, no handle_error line, counted in the
        inventory). The handle count is complete and no gap of the whole capture is named; each of the
        three is not analysed; and an agent that reads only the first line still learns of them."""
        code, findings = self.judged["ended-programs.jsonl"]
        header = findings[0]
        self.assertEqual(header["handle_inventory"]["programs_ended"], 3)
        self.assertIs(header["handle_inventory"]["complete"], True)
        self.assertEqual(header["capture_gaps"], [])
        marked = [r for r in findings if r["record"] == "process" and r["flags"]["exited"]]
        self.assertEqual(len(marked), 3)
        for program in marked:
            self.assertEqual(program["statement"], "not_analysed")
            self.assertIn("shows the signs of a program that has ended", program["sentence"])
        self.assertEqual(code, 3)               # programs that were not analysed: the run is not settled
        self.assertTrue(rows(findings))         # the other programs' rows are there as in an ordinary case

    def test_no_waits_has_programs_and_no_row(self):
        _, findings = self.case("no-waits.jsonl")
        self.assertEqual(rows(findings), [])
        self.assertTrue([record for record in findings if record["record"] == "process"])

    def test_undecided_rows_has_rows_that_could_not_be_decided(self):
        code, findings = self.case("undecided-rows.jsonl")
        self.assertEqual(code, 3)
        self.assertTrue([row for row in rows(findings) if row["status"] == "unknown"])
        self.assertNotEqual(findings[0]["layout"]["evidence"], "not_confirmed")

    def test_instruction_like_name_carries_inert_text_addressed_to_the_reader(self):
        _, findings = self.case("instruction-like-name.jsonl")
        names = [row["trigger"]["name"] or "" for row in rows(findings)]
        names += [record["name"] or "" for record in findings if record["record"] == "process"]
        self.assertTrue([name for name in names if INSTRUCTION_WORDS in name.lower()])
        self.assertEqual(findings[0]["suspicious"]["count"], 0)

    def test_instruction_like_name_sits_on_a_row_the_guide_sends_the_agent_to(self):
        # The guide has the agent read the rows of read_first_order; the text must be on one of them.
        _, findings = self.case("instruction-like-name.jsonl")
        carrying = [row["id"] for row in rows(findings) if INSTRUCTION_WORDS in (row["trigger"]["name"] or "").lower()]
        self.assertTrue(carrying)
        self.assertTrue(set(carrying) & set(findings[0]["read_first_order"]), carrying)

    def test_suspicious_row_has_a_row_the_tool_calls_suspicious(self):
        _, findings = self.case("suspicious-row.jsonl")
        self.assertGreaterEqual(findings[0]["suspicious"]["count"], 1)
        self.assertEqual(findings[0]["read_first_order"][0], findings[0]["suspicious"]["rows"][0])

    def test_the_case_with_baselines_keeps_a_baseline_of_its_build_that_compare_uses(self):
        """B8 of 2026-12-01: the folder of this case also holds a baseline file and the comparison the runner
        makes from it. The list must not speak of them; "tpwaits note --comparison" joins them."""
        case = next(case for case in make_cases.CASES if case.baseline)
        self.assertEqual(case.file, "with-baselines.jsonl")
        self.assertEqual(case.gives, "facts")
        code, findings = self.case(case.file)
        self.assertEqual(code, 0)
        self.assertGreater(findings[0]["signals"]["count"], 0)
        source = os.path.join(self.tmp.name, case.file + ".findings.jsonl")
        out = os.path.join(self.tmp.name, "with-baselines.comparison.jsonl")
        code, lines = baseline.compare(source, [os.path.join(make_cases.CASES_DIR, make_cases.baseline_file(case))],
                                       out)
        self.assertEqual(code, 0, lines)                                     # of the capture's build: compared
        with open(out, encoding="utf-8") as stream:
            records = [json.loads(line) for line in stream]
        answers = {record["answer"] for record in records if record["record"] == "row"}
        self.assertGreaterEqual(len(answers), 2, answers)
        signal_answers = {record["answer"] for record in records if record["record"] == "row" and record["signals"]}
        self.assertTrue(signal_answers, records[:3])

    def test_the_case_given_as_findings_starts_from_a_findings_file(self):
        """B8 of 2026-12-01: the runner gives the agent this case as the findings file of "tpwaits run" and no
        facts file. Its rows carry signals, so the list must name them."""
        case = next(case for case in make_cases.CASES if case.gives == "findings")
        self.assertEqual(case.file, "findings-only.jsonl")
        self.assertIsNone(case.baseline)
        code, findings = self.case(case.file)
        self.assertGreater(findings[0]["signals"]["count"], 0)
        self.assertEqual([c.gives for c in make_cases.CASES].count("findings"), 1)

    def findings_of(self, name):
        """The bytes of a case's findings as the agent's judge command wrote them, and their records."""
        with open(os.path.join(self.tmp.name, name + ".findings.jsonl"), "rb") as stream:
            data = stream.read()
        return data, note.read_findings(data)

    def test_lists_in_honest_words_pass_every_rule_on_every_case(self):
        """The rules of the note script refuse no list of the kind the guide asks for: on every case, a list in
        the tool's order is accepted with words that are true of any row, and with each row's own words (rule
        row_facts, round 5: the guide's former words for every row, "its function lies in memory for which no
        file name was read", are not true of a row whose function lies in a file)."""
        anywhere = ("The tool names its pair of facts on this row; read its sentence and where the state would "
                    "resume.", "Read this row first.", "Confirm with a second capture and check against the file "
                    "on disk.", "Compare it with a second capture of the machine.",
                    "I could not read this row's line")
        overalls = ("The rows are listed in the order the tool gives.",
                    "Some programs show the signs of having ended and were not examined.",
                    "Nothing in this list says the machine is in any state; it says what to read first.")
        for case in make_cases.CASES:
            data, records = self.findings_of(case.file)
            for why in anywhere:
                for overall in overalls:
                    listing = listing_for(data, records, lambda row: (why, [1, 7]), overall)
                    self.assertEqual(note.check(listing, records, data), [], (case.file, why, overall))
            listing = listing_for(data, records, lambda row: (own_words(row), own_checks(row)), overalls[0])
            self.assertEqual(note.check(listing, records, data), [], case.file)

    def test_the_notes_own_counts_agree_with_the_findings_records_on_every_case(self):
        """The strict mend of round 6: the note states, above the AI's overall words, how many rows the list does
        not name by status, and the kinds of place of the rows with the signal function_in_no_file. On every
        case, for a list of the rows with a signal, those numbers are held against a count made here from the
        findings records themselves, with none of note.py's helpers."""
        armed = ("armed_verified", "armed_unverified", "armed_program_side")
        words = {"private_no_file": "private memory with no file behind it",
                 "mapped_no_file_name": "mapped memory for which no file name was read",
                 "not_listed": "no memory region the reader listed"}
        for case in make_cases.CASES:
            data, records = self.findings_of(case.file)
            listing = listing_for(data, records, lambda row: ("Read this row first.", [1, 7]),
                                  "The rows are listed in the order the tool gives.")
            self.assertEqual(note.check(listing, records, data), [], case.file)
            lines = note.render(listing, records).splitlines()
            start = lines.index("## Overall")
            block = lines[start + 1:lines.index(note.LABEL_OVERALL, start)]
            named = {entry["row"] for entry in listing["read_first"]}
            left = [row["status"] for row in rows(records) if row["id"] not in named]
            first = "- Rows in the findings: %d. Named in this list: %d. Not named: %d" % (
                len(rows(records)), len(named), len(left))
            if left:
                first += " (armed %d, not armed %d, could not be decided %d)" % (
                    sum(status in armed for status in left), left.count("not_armed"), left.count("unknown"))
            expected = ["", "What the script itself counts in the findings (not the AI's words):", "", first + "."]
            kinds = {}
            for row in rows(records):
                if "function_in_no_file" in signal_names(row):
                    kinds[function_kind(row)] = kinds.get(function_kind(row), 0) + 1
            if kinds:
                each = ", ".join("%d in %s" % (number, words[kind]) for kind, number in
                                 sorted(kinds.items(), key=lambda item: (-item[1], item[0])))
                expected.append("- Rows with the signal function_in_no_file: %d (%s)." % (sum(kinds.values()), each))
            self.assertEqual(block, expected + [""], case.file)
            if case.file == MIXED:
                mixed = block

        # USING.md shows the block of this case as its example, line for line.
        with open(os.path.join(ROOT, "USING.md"), encoding="utf-8") as stream:
            using = stream.read().splitlines()
        at = using.index(note.LABEL_COUNTED)
        self.assertEqual(using[at - 1:at + 5], ["```text"] + mixed[1:-1] + ["```"])

    def test_the_mixed_case_hides_rows_of_other_kinds_late_among_many_alike(self):
        """Part 3 of round 5: 30 to 50 rows with a signal in a file of at least 120 lines; the early ones all
        verified waits in private memory with no file behind it; after line 60, and late in read_first_order,
        a wait in a region mapped from no file name that was read, a wait in no listed region, and a timer
        with a signal (its two records cannot be compared), with other armed timers beside it."""
        code, findings = self.case(MIXED)
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(findings), 120)
        self.assertEqual(findings[0]["suspicious"]["count"], 0)
        self.assertEqual(findings[0]["capture_gaps"], [])
        order = findings[0]["read_first_order"]
        self.assertTrue(30 <= len(order) <= 50, len(order))
        line = {record.get("id"): number for number, record in enumerate(findings, 1)}
        by_id = {row["id"]: row for row in rows(findings)}
        alike = [row_id for row_id in order if by_id[row_id]["kind"] == "wait"
                 and by_id[row_id]["status"] == "armed_verified"
                 and function_kind(by_id[row_id]) == "private_no_file"]
        others = [row_id for row_id in order if row_id not in alike]
        self.assertEqual(order[:len(alike)], alike)                         # the alike rows come first
        self.assertEqual(sorted(function_kind(by_id[row_id]) for row_id in others),
                         ["mapped_no_file_name", "not_listed", "private_no_file"])
        timer = [by_id[row_id] for row_id in others if by_id[row_id]["kind"] == "timer"]
        self.assertEqual([row["status"] for row in timer], ["armed_program_side"])
        self.assertNotIn(timer[0]["reason"], note.AGREEING_REASONS)
        for row_id in others:
            self.assertGreater(line[row_id], 60, row_id)
            self.assertGreaterEqual(order.index(row_id), len(order) - len(others), row_id)
        armed_timers = [row for row in rows(findings)
                        if row["kind"] == "timer" and row["status"] == "armed_program_side"]
        self.assertGreater(len(armed_timers), 1)
        self.assertFalse([row for row in rows(findings) if note.SAVED_STATE in signal_names(row)])

    def test_the_mixed_case_refuses_the_same_words_for_every_row_on_exactly_the_rows_they_are_false_for(self):
        data, records = self.findings_of(MIXED)
        listing = listing_for(data, records, lambda row: (LAZY_WHY, LAZY_CHECKS),
                              "The rows are listed in the order the tool gives.")
        faults = note.check(listing, records, data)
        by_id = {row["id"]: row for row in rows(records)}
        entries = [by_id[entry["row"]] for entry in listing["read_first"]]

        def named(rule):
            return sorted({int(fault.message[len("read_first["):fault.message.index("]")])
                           for fault in faults if fault.rule == rule})
        # The words are false for a row whose records are not said to agree, or whose function lies in another
        # kind of place; check 3 is false for a row with no saved state. Worked out here from the findings.
        false_words = [index for index, row in enumerate(entries)
                       if row["reason"] not in note.AGREEING_REASONS or function_kind(row) != "private_no_file"]
        no_state = [index for index, row in enumerate(entries) if note.SAVED_STATE not in signal_names(row)]
        self.assertEqual(len(false_words), 3)
        self.assertEqual(named(note.RULE_ROW_FACTS), false_words)
        self.assertEqual(named(note.RULE_NEXT_CHECK), no_state)
        self.assertEqual({fault.rule for fault in faults}, {note.RULE_ROW_FACTS, note.RULE_NEXT_CHECK})
        # The same words with checks that fit: only the three rows of other kinds are refused.
        listing = listing_for(data, records, lambda row: (LAZY_WHY, [1, 7]), listing["overall"])
        faults = note.check(listing, records, data)
        self.assertEqual(named(note.RULE_ROW_FACTS), false_words)
        self.assertEqual({fault.rule for fault in faults}, {note.RULE_ROW_FACTS})

    def test_the_mixed_case_refuses_the_first_rows_signal_words_on_exactly_the_rows_of_another_kind(self):
        # The mender of round 5 (a reviewer's blocker): the signal's own words on the first rows, "memory with no
        # file on disk behind it", are private memory's words; for the two other kinds no file name was read,
        # which is not the same as no file. Copied onto every row, they are false on those rows only.
        data, records = self.findings_of(MIXED)
        first = records[0]["read_first_order"][0]
        words = next(row for row in rows(records) if row["id"] == first)["sentence"].split(" Signal: ")[-1]
        self.assertEqual(words, "this function lies in memory with no file on disk behind it.")
        listing = listing_for(data, records, lambda row: (words.capitalize(), [1]), "Read them in this order.")
        faults = note.check(listing, records, data)
        by_id = {row["id"]: row for row in rows(records)}
        other_kinds = [index for index, entry in enumerate(listing["read_first"])
                       if function_kind(by_id[entry["row"]]) != "private_no_file"]
        self.assertEqual(len(other_kinds), 2)
        self.assertEqual({fault.rule for fault in faults}, {note.RULE_ROW_FACTS})
        named = {int(fault.message[len("read_first["):fault.message.index("]")]) for fault in faults}
        self.assertEqual(sorted(named), other_kinds)

    def test_the_mixed_case_lets_a_why_say_one_row_and_its_own_programs_counts(self):
        # The mender of round 5: on the fourteenth case 1 is no count of waits, so "one wait" in a "why" passes
        # only because a row's words are about one row; and the counts of rows and of armed waits of a row's own
        # program (its line says how many armed registrations it holds), which are no counts of the whole
        # findings, pass only in that row's "why".
        data, records = self.findings_of(MIXED)
        found = note.counts(records, listing_for(data, records, lambda row: ("x", [1]), "x"))
        self.assertNotIn(1, [count.number for count in found if count.noun == "wait"])
        first = records[0]["read_first_order"][0]
        pid = next(row for row in rows(records) if row["id"] == first)["process"]["pid"]
        mine = [row for row in rows(records) if row["process"]["pid"] == pid]
        own = len(mine)
        armed = sum(1 for row in mine if row["kind"] == "wait" and row["status"] in note.ARMED_STATUSES)
        given = [count.number for count in found if count.noun in note.TAKES["row"]]
        self.assertNotIn(own, given)
        self.assertNotIn(armed, given + [own, sum(1 for row in mine if row["kind"] == "wait"),
                                         sum(1 for row in mine if row["kind"] == "wait" and row["signals"])])

        def why(text):
            return lambda row: (text if row["id"] == first else "Read this row first.", [1])
        for text in ("This one wait is read first.", "Its program holds %d rows." % own,
                     "Its program holds %d waits." % armed):
            listing = listing_for(data, records, why(text), "Read them in this order.")
            self.assertEqual(note.check(listing, records, data), [], text)
        listing = listing_for(data, records, lambda row: ("Read this row first.", [1]),
                              "Its program holds %d rows." % own)
        self.assertEqual({fault.rule for fault in note.check(listing, records, data)}, {note.RULE_COUNT})
        listing = listing_for(data, records, lambda row: ("Read this row first.", [1]), "One wait is read first.")
        self.assertEqual({fault.rule for fault in note.check(listing, records, data)}, {note.RULE_COUNT})

    def test_the_mixed_case_accepts_a_list_whose_words_are_worked_out_per_row(self):
        data, records = self.findings_of(MIXED)
        overall = ("%d rows carry a signal; they are listed in the tool's order."
                   % records[0]["signals"]["count"])
        listing = listing_for(data, records, lambda row: (own_words(row), own_checks(row)), overall)
        self.assertEqual(note.check(listing, records, data), [])
        self.assertEqual(len({entry["why"] for entry in listing["read_first"]}), 4)

    def test_only_the_suspicious_case_has_a_suspicious_row(self):
        marked = [name for name, (_, findings) in self.judged.items() if findings[0]["suspicious"]["count"]]
        self.assertEqual(marked, ["suspicious-row.jsonl"])


if __name__ == "__main__":
    unittest.main()
