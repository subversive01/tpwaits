#!/usr/bin/env python3
"""The findings name the own reader's one handle walk (rule A53): the key "handle_walk" of the first line.

Run: python3 -I tests/test_handle_walk.py

WHAT IS TESTED
    The owner's answer (2026-11-30): may the own reader say the handle count is "complete" on one handle walk?
    "Yes, and name it". So the findings' first line, which tpwaits/report.py build() makes, gains ONE key,
    "handle_walk", only when the facts' meta.handle_source is the own reader's text; the screen prints one
    line for it; "tpwaits judge" gives the same key, because report.build is its one owner; and
    tpwaits/note.py still accepts findings that carry it.
    Every current golden file names that standalone walk and therefore gives the key. The one historical
    facts file retains the earlier second-walk text and gives no key. Changing only either file's source text
    changes the findings by that one key only. tests/test_example.py holds the kept example findings byte for
    byte.
"""
import contextlib
import glob
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from tpwaits import cli, note, report, source                       # noqa: E402
from tpwaits.facts import Facts                                     # noqa: E402
from tpwaits.own import source as own_source                        # noqa: E402

# The texts, written out here by hand from the owner's decision and the plan (A53), not read from the code.
OWN_TEXT = "raw table walk, no second walk"
PLUGIN_TEXT = "raw table walk, Volatility walk as cross-check"
WALK_TEXT = "one handle walk, no second walk to check it against"
SCREEN_LINE = "  HANDLES: one handle walk; there was no second walk to check it against"
GOLDEN = sorted(glob.glob(os.path.join(HERE, "golden", "*.jsonl")))
HISTORICAL_NAME = "exited_and_unreadable_table.jsonl"
CURRENT_GOLDEN = [path for path in GOLDEN if os.path.basename(path) != HISTORICAL_NAME]
HISTORICAL_GOLDEN = os.path.join(HERE, "golden", HISTORICAL_NAME)


def golden_records(path):
    with open(path, encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def with_handle_source(records, text):
    """The records with meta.handle_source set to `text` (a new list; the first line is copied)."""
    return [dict(records[0], handle_source=text)] + records[1:]


def findings_of(records):
    return report.build(Facts(records=records))["findings"]


class TheTexts(unittest.TestCase):

    def test_the_two_texts_have_one_owner_that_both_sides_use(self):
        self.assertEqual(source.OWN_HANDLE_SOURCE, OWN_TEXT)
        self.assertEqual(source.ONE_HANDLE_WALK, WALK_TEXT)
        # The own reader writes the contract's text, not a copy of its own.
        self.assertIs(own_source.HANDLE_SOURCE, source.OWN_HANDLE_SOURCE)
        self.assertIs(own_source.OwnSource.handle_source, source.OWN_HANDLE_SOURCE)


class TheFirstLine(unittest.TestCase):

    def test_there_are_golden_files_to_hold(self):
        self.assertGreater(len(GOLDEN), 20)

    def test_current_golden_facts_name_the_own_walk_and_give_only_that_key(self):
        for path in CURRENT_GOLDEN:
            with self.subTest(os.path.basename(path)):
                records = golden_records(path)
                self.assertEqual(records[0]["handle_source"], OWN_TEXT)
                own = findings_of(records)
                self.assertEqual(own[0].pop("handle_walk"), WALK_TEXT)
                earlier = findings_of(with_handle_source(records, PLUGIN_TEXT))
                self.assertNotIn("handle_walk", earlier[0])
                # With the key taken off, the same bytes: nothing else moves.
                self.assertEqual(report.to_bytes(own), report.to_bytes(earlier))

    def test_the_historical_facts_keep_the_second_walk_text_and_give_no_key(self):
        records = golden_records(HISTORICAL_GOLDEN)
        self.assertEqual(records[0]["handle_source"], PLUGIN_TEXT)
        historical = findings_of(records)
        self.assertNotIn("handle_walk", historical[0])
        own = findings_of(with_handle_source(records, OWN_TEXT))
        self.assertEqual(own[0].pop("handle_walk"), WALK_TEXT)
        self.assertEqual(report.to_bytes(own), report.to_bytes(historical))

    def test_only_the_own_readers_exact_text_gives_the_key(self):
        records = golden_records(CURRENT_GOLDEN[0])
        for text in (None, "", "raw table walk", OWN_TEXT.upper(), OWN_TEXT + " ", PLUGIN_TEXT):
            with self.subTest(text=text):
                self.assertNotIn("handle_walk", findings_of(with_handle_source(records, text))[0])
        without = [{key: value for key, value in records[0].items() if key != "handle_source"}] + records[1:]
        self.assertNotIn("handle_walk", findings_of(without)[0])

    def test_the_schema_stays_6(self):
        self.assertEqual(report.SCHEMA, 6)
        self.assertEqual(findings_of(golden_records(CURRENT_GOLDEN[0]))[0]["schema"], 6)


class TheScreenAndTheJudgeCommand(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def facts_file(self, text):
        path = os.path.join(self.temporary.name, "facts-%d.jsonl" % len(os.listdir(self.temporary.name)))
        records = with_handle_source(golden_records(os.path.join(HERE, "golden", "default.jsonl")), text)
        with open(path, "wb") as stream:
            stream.write(report.to_bytes(records))
        return path

    def judge(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["judge"] + list(argv))
        return out.getvalue()

    def test_the_screen_prints_one_line_for_the_key_and_none_without_it(self):
        own = self.judge(self.facts_file(OWN_TEXT), "--summary").splitlines()
        self.assertEqual(own.count(SCREEN_LINE), 1)
        self.assertEqual(len([line for line in own if "HANDLES" in line]), 1)
        plugin = self.judge(self.facts_file(PLUGIN_TEXT), "--summary").splitlines()
        self.assertEqual([line for line in plugin if "HANDLES" in line or "second walk" in line], [])
        # The one line is the only difference on the screen.
        self.assertEqual([line for line in own if line != SCREEN_LINE], plugin)

    def test_judge_gives_the_key_in_the_findings_file(self):
        out = os.path.join(self.temporary.name, "findings.jsonl")
        self.judge(self.facts_file(OWN_TEXT), "--out", out, "--quiet")
        with open(out, encoding="utf-8") as stream:
            self.assertEqual(json.loads(stream.readline())["handle_walk"], WALK_TEXT)


class TheNoteScript(unittest.TestCase):

    def test_note_reads_and_accepts_findings_that_carry_the_key(self):
        findings = findings_of(with_handle_source(golden_records(os.path.join(HERE, "golden", "matches_world.jsonl")),
                                                  OWN_TEXT))
        self.assertIn("handle_walk", findings[0])
        data = report.to_bytes(findings)
        read = note.read_findings(data)
        self.assertEqual(read[0]["handle_walk"], WALK_TEXT)
        listing = {"findings_sha256": __import__("hashlib").sha256(data).hexdigest(),
                   "read_first": [{"row": row_id, "why": "Read this row before the others.", "next": [1]}
                                  for row_id in findings[0]["read_first_order"][:note.MAX_ROWS]],
                   "overall": "The rows above are in the order the tool gives."}
        self.assertEqual(note.check(listing, read, data), [])
        self.assertTrue(note.render(listing, read))


if __name__ == "__main__":
    unittest.main()
