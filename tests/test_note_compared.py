#!/usr/bin/env python3
"""Joining a comparison file to the reading note (tpwaits/note_compared.py and "tpwaits note --comparison").
Run: python3 -I tests/test_note_compared.py

WHAT IS TESTED
    1. The words for each row are the very words compare's screen prints beside it: compare is run on made-up
       findings and baselines (tests/baseline_made.py), and every READ FIRST line of its screen is held
       against what this module writes for that row.
    2. The comparison file is read strictly: one line refusals for a file made from other findings, a file
       cut short, a field too many, an answer compare cannot give, counts that disagree, and the like.
    3. The note: without a comparison it is note.render's, byte for byte; with one, note.render's text comes
       first, unchanged, and the part after it says what was compared, in the tool's own words.
    4. The command: every list refused without a comparison is refused with one, with the same lines.
    5. No word of the module gives a verdict, says "ran" or "ended", or sends anyone to the design folder.

Everything here is made-up data. No AI model is called.
"""
import ast
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import baseline_made as made                                      # noqa: E402

from tpwaits import baseline, cli, note, note_compared            # noqa: E402

ROOT = made.ROOT
EXTRA = re.compile(r"(?<![a-z])(normal|usual|expected|good|known good|whitelist|allowlist|fine|ok|approved)"
                   r"(?![a-z])", re.IGNORECASE)
RAN_OR_ENDED = re.compile(r"(?<![a-z])(ran|ended)(?![a-z])", re.IGNORECASE)
SCENES = {}
LONG_SAYS = ('Made in the lab from five captures, each a fresh boot of the same image "lab-a"; the files are kept '
             'in C:\\lab\\captures and in no other place.')


def findings_of(name):
    with open(made.FILES[name], "rb") as stream:
        data = stream.read()
    return data, note.read_findings(data)


def comparison_bytes(path):
    with open(path, "rb") as stream:
        return stream.read()


def a_list(findings_bytes, findings, why="Read this row before the others."):
    order = findings[0]["read_first_order"][:note.MAX_ROWS]
    return {"findings_sha256": hashlib.sha256(findings_bytes).hexdigest(),
            "read_first": [{"row": row_id, "why": why, "next": [1]} for row_id in order],
            "overall": "The rows are in the order the tool gives."}


def other_place_baseline(path):
    """A copy of a baseline whose places inside files are moved by one byte: the same shapes at other places,
    with every count made to agree again. What anyone can do to a baseline file."""
    records = made.read_lines(path)
    for record in records:
        if record["record"] == "key":
            for part in ("callback", "behind"):
                place = record["k"][part]
                if place and place.get("offset"):
                    place["offset"] = "0x%x" % (int(place["offset"], 16) + 1)
    keys = sorted((r for r in records if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
    return made.write_records([r for r in records if r["record"] not in ("key", "end")] + keys)


def one_key_fewer(path):
    """A baseline of one capture with one key line of a shape held twice taken out (tests/test_baseline.py does
    the same): a capture with the full count holds more rows of that shape than any baseline capture."""
    records = made.read_lines(path)
    shapes = {}
    for record in records:
        if record["record"] == "key":
            shapes.setdefault(baseline.key_text(baseline.shape_of(record["k"])), []).append(record)
    group = next(group for group in shapes.values() if len(group) >= 2)
    records.remove(group[0])
    records[0]["keys"] -= 1
    records[1]["rows"] -= group[0]["in"][0][1]
    return made.write_records(records)


def one_count_fewer(path):
    """A baseline of one capture in which a key of a row with a signal, held twice, is held once: that capture
    holds more rows like it than any baseline capture."""
    records = made.read_lines(path)
    key = next(record for record in records if record["record"] == "key" and record["k"]["signals"]
               and record["in"][0][1] >= 2)
    key["in"][0][1] -= 1
    records[1]["rows"] -= 1
    records[1]["signal_rows"] -= 1
    return made.write_records(records)


def setUpModule():
    made.start()
    # Signal rows of a program no baseline capture read: its name changed in the facts, as baseline_made does.
    made.FILES["signals_renamed"] = made.write_findings(
        "signals_renamed", made.judged("signals_world", made.rename_program("service.exe", "qzxprog.exe"))[1])
    # A row of every place a key can hold, each with a signal, so that compare's screen lists each one.
    made.FILES["every_place"] = made.write_findings_edited("signals_world", made.places_of_every_kind)
    everything = made.make(*made.SOURCES)[0]
    signals = made.make("signals_world")[0]
    default = made.make("default")[0]
    scenes = {
        "matches, all sources": ("matches_world", [everything]),
        "matches, another build": ("matches_world", [made.make("matches_build10001")[0]]),
        "matches, itself and another build": ("matches_world", [made.make("matches_world")[0],
                                                                 made.make("matches_build10001")[0]]),
        "signals, a mixed baseline": ("signals_world", [made.make("signals_other_ntdll", "behind")[0]]),
        "signals of another ntdll": ("signals_other_ntdll", [signals]),
        "signals, places moved": ("signals_world", [other_place_baseline(signals)]),
        "a program in no baseline": ("second_program", [everything]),
        "programs not examined": ("ended", [default]),
        "more than any capture held": ("other_ntdll", [one_key_fewer(default)]),
        "signal rows, more than any capture held": ("exports_second_view",
                                                    [one_count_fewer(made.make("exports_second_view")[0])]),
        "signal rows of a program in no baseline": ("signals_renamed", [signals]),
        "a name changed for showing": ("zero_width", [everything]),
        "signal rows with no key": ("hexname_signals", [everything]),
        "a program with no row": ("no_rows_plain", [everything]),
        # Two baselines of this build: each gives every row an answer, and one of them is the row's own.
        "no key, two of this build": ("hexname_signals", [everything, default]),
        "matches, two of this build": ("matches_world", [everything, default]),
        # Maker's words longer than a screen line, with marks a cleaner could change: the note prints the
        # screen's line for them, whole.
        "the maker's long words": ("matches_world", [made.make(*made.SOURCES, says=LONG_SAYS)[0]]),
        "every kind of place": ("every_place", [made.make("every_place")[0]]),
    }
    for scene, (name, baselines) in scenes.items():
        code, screen, err, records, path = made.compare(name, *baselines, top=baseline.MAX_TOP)
        assert code in (0, 3), (scene, err)
        SCENES[scene] = {"name": name, "screen": screen, "path": path, "records": records,
                         "data": comparison_bytes(path)}


def tearDownModule():
    made.stop()


def read(scene, data=None):
    one = SCENES[scene]
    findings_bytes, findings = findings_of(one["name"])
    return note_compared.read_comparison(one["data"] if data is None else data, findings, findings_bytes)


def screen_words(screen):
    """The READ FIRST lines of compare's screen, as {row id: words}."""
    found = {}
    for line in screen.splitlines():
        match = re.fullmatch(r"  (\S+)  (.+)", line)
        if match and baseline.ROW_ID.fullmatch(match.group(1)):
            found[match.group(1)] = match.group(2)
    return found


class TheWordsAreTheScreens(unittest.TestCase):
    """For every row compare's screen lists, this module writes the screen's words."""

    def test_each_row_on_the_screen_gets_the_screens_words(self):
        covered, checked = set(), 0
        for scene, one in SCENES.items():
            comparison = read(scene)
            for row_id, words in screen_words(one["screen"]).items():
                record = comparison.rows[row_id]
                self.assertEqual(note_compared.row_words(record), words, (scene, row_id))
                covered.add((record["answer"], record["shape_reason"], record["more_than_seen"],
                             len(record["by_baseline"]) > 1))
                checked += 1
        self.assertGreater(checked, 30)
        # Every answer a row with a signal can get on the screen was met, each of compare's three words for
        # a shape, a row seen more often than any baseline capture held, and an answer named by its baseline.
        answers = {answer for answer, _, _, _ in covered}
        self.assertTrue({baseline.SEEN_PLACE, baseline.SEEN_SHAPE, baseline.PROGRAM_SEEN, baseline.PROGRAM_NOT_SEEN,
                         baseline.NOT_KEYED, baseline.NOT_COMPARED} <= answers, covered)
        whys = {why for answer, why, _, _ in covered if answer == baseline.SEEN_SHAPE}
        self.assertEqual(whys, {"not_in_files", "not_compared", "other_place", "no_callback_shown"}, covered)
        self.assertIn(True, {more for _, _, more, _ in covered})
        self.assertIn((baseline.SEEN_PLACE, None, False, True), covered)

    def test_the_two_words_the_file_once_could_not_settle_are_each_the_screens(self):
        # Before round 3 the file did not say whether a row's place inside a file was compared against a
        # capture of another kernel or ntdll.dll ("not compared") or against none ("at another place").
        said = set()
        for scene in ("signals, a mixed baseline", "signals, places moved"):
            for record in read(scene).rows.values():
                for reason in ("at another place in the same file", "the place inside the file was not compared"):
                    if reason in note_compared.row_words(record):
                        said.add(reason)
        self.assertEqual(len(said), 2, said)

    def test_the_words_of_a_row_the_screen_does_not_list_are_compares_words_too(self):
        for record in read("a program in no baseline").rows.values():
            self.assertEqual(note_compared.row_words(record),
                             baseline.match_words(record["answer"], record["in"], record["of"]))


class EveryMadeUpVariant(unittest.TestCase):
    """The note's words for a row are compare's words for it, for EVERY findings file tests/baseline_made.py
    makes, against several sets of baselines, so that the two cannot drift apart again. compare works out its
    words for every row and prints those of ranks 1 to 3; both are held to the note's."""

    def compare_with_its_words(self, name, baselines):
        """Run compare. Returns (exit code, screen, path, compare's words for every row by id); the last three
        are None when compare refused the findings."""
        said, kept = [], baseline.match_words

        def keeping(*args, **kwargs):
            said.append(kept(*args, **kwargs))
            return said[-1]
        baseline.match_words = keeping
        try:
            code, screen, _, _, path = made.compare(name, *baselines, top=baseline.MAX_TOP)
        finally:
            baseline.match_words = kept
        if code not in (0, 3):
            return code, None, None, None
        # compare works out one row's words at a time, in the findings' order of rows.
        _, findings = findings_of(name)
        ids = [row["id"] for row in findings if row["record"] == "finding"]
        self.assertEqual(len(said), len(ids), name)
        return code, screen, path, dict(zip(ids, said))

    def test_every_row_of_every_variant_gets_compares_words(self):
        everything = made.make(*made.SOURCES)[0]
        sets = {"all sources": [everything],
                "signals, a mixed baseline": [made.make("signals_other_ntdll", "behind")[0]],
                "signals, places moved": [other_place_baseline(made.make("signals_world")[0])],
                "two, one of another build": [made.make("matches_build10001")[0], everything],
                # Two of this build: the row takes the answer with the larger count, and on a tie the lower
                # number (the second is the first with other maker's words, so that its file differs).
                "two of this build": [made.make("default")[0], everything],
                "two that tie": [everything, made.make(*made.SOURCES, says="The same captures again")[0]],
                "another build": [made.make("build10001")[0]]}
        refused, met, checked = set(), set(), 0
        for name in sorted(made.FILES):
            findings_bytes, findings = findings_of(name)
            rows = {row["id"]: row for row in findings if row["record"] == "finding"}
            for label, baselines in sets.items():
                code, screen, path, words = self.compare_with_its_words(name, baselines)
                if words is None:
                    refused.add(name)
                    continue
                comparison = note_compared.read_comparison(comparison_bytes(path), findings, findings_bytes)
                for row_id, record in comparison.rows.items():
                    with self.subTest(name=name, baselines=label, row=row_id):
                        self.assertEqual(note_compared.row_words(record), words[row_id])
                    met.add((record["answer"], record["shape_reason"], record["no_key_reason"],
                             len(record["by_baseline"]) > 1))
                    checked += 1
                for row_id, printed in screen_words(screen).items():
                    with self.subTest(name=name, baselines=label, row=row_id, screen=True):
                        self.assertEqual(note_compared.row_words(comparison.rows[row_id]), printed)
        # Findings that give no Windows build cannot be compared; every other variant was.
        self.assertEqual(refused, {"no_build"})
        self.assertGreater(checked, 1000)
        self.assertEqual({answer for answer, _, _, _ in met}, set(baseline.WEAKEST_FIRST))
        self.assertEqual({why for answer, why, _, _ in met if answer == baseline.SEEN_SHAPE},
                         {"not_in_files", "not_compared", "other_place", "no_callback_shown"})
        self.assertIn(baseline.ADDRESS_LIKE_TEXT, {why for answer, _, why, _ in met if answer == baseline.NOT_KEYED})
        self.assertIn(True, {named for answer, _, _, named in met if answer != baseline.NOT_COMPARED})


class Reading(unittest.TestCase):
    """The comparison file is read strictly, against the findings it must have been made from."""

    def refused(self, scene, records, end=True, contains=None):
        body = [record for record in records if record["record"] != "end"]
        data = baseline.to_bytes(baseline.with_end(body) if end else records)
        with self.assertRaises(note.InputError) as raised:
            read(scene, data)
        said = str(raised.exception)
        self.assertEqual(len(said.splitlines()), 1, said)
        if contains:
            self.assertIn(contains, said)
        return said

    def records(self, scene="matches, all sources"):
        return copy.deepcopy(SCENES[scene]["records"])

    def test_every_comparison_compare_wrote_is_read(self):
        for scene in SCENES:
            comparison = read(scene)
            self.assertEqual(comparison.sha256, hashlib.sha256(SCENES[scene]["data"]).hexdigest())

    def test_a_comparison_made_from_other_findings_is_refused(self):
        data = SCENES["matches, all sources"]["data"]
        findings_bytes, findings = findings_of("signals_world")
        with self.assertRaises(note.InputError) as raised:
            note_compared.read_comparison(data, findings, findings_bytes)
        self.assertIn("this comparison was not made from these findings", str(raised.exception))

    def test_a_file_cut_short_or_with_an_end_that_disagrees_is_refused(self):
        records = self.records()
        self.refused("matches, all sources", records[:-1], end=False, contains="no end line")
        records[1]["here"] += 0
        changed = self.records()
        changed[-1]["sha256_of_lines_before"] = "0" * 64
        self.refused("matches, all sources", changed, end=False, contains="SHA-256 does not agree")
        counted = self.records()
        counted[-1]["lines"] += 1
        self.refused("matches, all sources", counted, end=False, contains="does not count its lines")
        with self.assertRaises(note.InputError):
            read("matches, all sources", SCENES["matches, all sources"]["data"][:-1])

    def test_a_key_given_twice_or_a_line_that_is_not_json_is_refused(self):
        data = SCENES["matches, all sources"]["data"]
        first, rest = data.split(b"\n", 1)
        with self.assertRaises(note.InputError):
            read("matches, all sources", first[:-1] + b', "tool": "x"}\n' + rest)
        with self.assertRaises(note.InputError):
            read("matches, all sources", b"not json\n" + rest)

    def test_a_field_too_many_or_too_few_is_refused(self):
        for index in (0, 1, -2):
            records = self.records()
            records[index]["extra"] = 1
            self.refused("matches, all sources", records, contains="fields are not exactly")
            records = self.records()
            del records[index]["in" if index else "what"]
            self.refused("matches, all sources", records, contains="fields are not exactly")

    def test_an_answer_compare_cannot_give_is_refused(self):
        records = self.records()
        records[1]["answer"] = "seen_somewhere"
        self.refused("matches, all sources", records)
        records = self.records()
        records[1]["answer"] = baseline.NOT_EXAMINED                  # a program's answer only
        self.refused("matches, all sources", records)
        records = self.records("matches, another build")
        rows = [record for record in records if record["record"] == "row"]
        rows[0]["answer"] = rows[0]["by_baseline"]["1"]["answer"] = baseline.SEEN_PLACE
        self.refused("matches, another build", records)

    def test_what_compare_works_out_from_the_findings_must_agree_with_them(self):
        changes = {
            "signals": lambda row: row.update(signals=["function_in_no_file"] if not row["signals"] else []),
            "suspicious": lambda row: row.update(suspicious=not row["suspicious"]),
            "armed": lambda row: row.update(armed=not row["armed"]),
            "rank": lambda row: row.update(rank=6 if row["rank"] != 6 else 1),
            "folded": lambda row: row.update(folded=["user_folder"]),
        }
        for what, change in changes.items():
            records = self.records()
            change(records[1])
            self.refused("matches, all sources", records)
        # A rank changed with the first line's counts made to agree: still refused, by the rank itself.
        records = self.records()
        old = records[1]["rank"]
        new = 6 if old != 6 else 5
        records[1]["rank"] = new
        records[0]["ranks"][str(old)] -= 1
        records[0]["ranks"][str(new)] += 1
        self.refused("matches, all sources", records, contains="rank")

    def test_a_row_too_many_or_too_few_or_a_program_missing_is_refused(self):
        records = self.records()
        rows = [index for index, record in enumerate(records) if record["record"] == "row"]
        self.refused("matches, all sources", records[:rows[0]] + records[rows[0] + 1:],
                     contains="exactly one row line")
        records = self.records()
        records.insert(rows[0], dict(records[rows[0]]))
        self.refused("matches, all sources", records, contains="more lines than")      # a row line too many
        records = self.records()
        records[rows[1]] = dict(records[rows[0]])                                       # one row given twice
        self.refused("matches, all sources", records, contains="exactly one row line")
        records = self.records()
        programs = [index for index, record in enumerate(records) if record["record"] == "program"]
        self.refused("matches, all sources", records[:programs[0]] + records[programs[0] + 1:],
                     contains="exactly one program line")

    def test_counts_in_the_first_line_that_disagree_are_refused(self):
        for part, key in (("answers", baseline.SEEN_PLACE), ("ranks", "6"),
                          ("program_answers", baseline.PROGRAM_SEEN)):
            records = self.records()
            records[0][part][key] += 1
            self.refused("matches, all sources", records, contains="counts do not agree")

    def test_a_baseline_said_used_against_its_build_or_named_twice_is_refused(self):
        records = self.records("matches, another build")
        records[0]["baselines"][0]["used"] = True
        self.refused("matches, another build", records)
        records = self.records()
        records[0]["build"] += 1
        self.refused("matches, all sources", records)

    def test_an_answer_no_baseline_gave_is_refused(self):
        records = self.records()
        row = next(record for record in records if record["record"] == "row")
        row["in"] = row["of"] + 0 if row["in"] != row["of"] else 0
        if row["in"] == row["by_baseline"]["1"]["in"]:
            row["in"] = max(row["in"] - 1, 0) if row["in"] else 1
        self.refused("matches, all sources", records)

    def test_programs_not_examined_must_be_the_findings_own(self):
        records = self.records("programs not examined")
        program = next(record for record in records if record["record"] == "program"
                       and record["answer"] == baseline.NOT_EXAMINED)
        program["answer"] = baseline.PROGRAM_NOT_SEEN
        self.refused("programs not examined", records, contains="did not examine")

    def test_a_file_over_the_limit_is_refused_before_it_is_read(self):
        kept, note_compared.MAX_COMPARISON_BYTES = note_compared.MAX_COMPARISON_BYTES, 100
        try:
            with self.assertRaises(note.InputError) as raised:
                read("matches, all sources")
        finally:
            note_compared.MAX_COMPARISON_BYTES = kept
        self.assertIn("larger than 100 bytes", str(raised.exception))


class EachStrictnessCheck(unittest.TestCase):
    """One refusal per check of read_comparison, each held to its own words, so that no check can be taken out
    with another one refusing the file in its place (the reviewers of 2026-12-02 took 28 checks out and no test
    failed). Every file here is resealed: its end line is made to agree again, as anyone can do."""

    refused, records = Reading.refused, Reading.records

    def rows(self, records):
        return [record for record in records if record["record"] == "row"]

    def programs(self, records):
        return [record for record in records if record["record"] == "program"]

    def test_a_line_longer_than_the_limit_is_refused_as_such(self):
        data = SCENES["matches, all sources"]["data"]
        first, rest = data.split(b"\n", 1)
        # compare writes no line longer than a baseline's longest; the note reads none longer either.
        self.assertEqual(note_compared.MAX_LINE_BYTES, baseline.MAX_LINE_BYTES)
        long_first = first[:-1] + b" " * baseline.MAX_LINE_BYTES + b"}"             # still the same JSON
        with self.assertRaises(note.InputError) as raised:
            read("matches, all sources", long_first + b"\n" + rest)
        self.assertIn("longer than %d bytes" % baseline.MAX_LINE_BYTES, str(raised.exception))

    def test_a_file_without_its_last_line_break_is_not_whole(self):
        with self.assertRaises(note.InputError) as raised:
            read("matches, all sources", SCENES["matches, all sources"]["data"][:-1])
        self.assertIn("is not whole", str(raised.exception))

    def test_another_format_tool_or_first_line_is_refused(self):
        for field, value, words in (("format", baseline.FORMAT + 1, "this version reads format"),
                                    ("tool", "tpwaits 0.0.1", "another version of the tool"),
                                    ("what", "rows seen somewhere", "words are not the tool's own")):
            records = self.records()
            records[0][field] = value
            self.refused("matches, all sources", records, contains=words)

    def test_no_baseline_named_is_refused(self):
        records = self.records()
        records[0]["baselines"] = []
        self.refused("matches, all sources", records, contains="names no baseline")

    def test_baselines_numbered_out_of_order_are_refused(self):
        records = self.records("matches, itself and another build")
        named = records[0]["baselines"]
        named[0]["n"], named[1]["n"] = 2, 1
        self.refused("matches, itself and another build", records, contains="out of order")

    def test_a_baselines_captures_out_of_range_are_refused(self):
        records = self.records()
        records[0]["baselines"][0]["sources"] = 0
        self.refused("matches, all sources", records, contains="gives a baseline's captures out of range")
        records = self.records()
        one = records[0]["baselines"][0]
        one["same_files"] = one["sources"] + 1
        self.refused("matches, all sources", records, contains="same-files captures out of range")

    def test_a_baseline_said_used_against_its_build_is_refused_as_such(self):
        records = self.records("matches, another build")
        records[0]["baselines"][0]["used"] = True
        self.refused("matches, another build", records, contains="used where its build says otherwise")

    def test_one_baseline_named_twice_is_refused_as_such(self):
        records = self.records("matches, itself and another build")
        named = records[0]["baselines"]
        named[1]["sha256"] = named[0]["sha256"]
        self.refused("matches, itself and another build", records, contains="names one baseline twice")

    def test_offsets_a_rows_key_cannot_have_are_refused(self):
        records = self.records()
        _, findings = findings_of("matches_world")
        rows = {row["id"]: row for row in findings if row["record"] == "finding"}
        no_offset = next(record for record in self.rows(records)
                         if not baseline._has_offset(baseline.key_of(rows[record["id"]])))
        no_offset["offsets"] = "compared"
        self.refused("matches, all sources", records, contains="offsets that its key cannot have")

    def test_an_answer_to_a_row_whose_names_were_changed_is_refused(self):
        records = self.records("a name changed for showing")
        row = self.rows(records)[0]
        self.assertEqual(row["answer"], baseline.NAME_CHANGED)
        row["answer"] = row["by_baseline"]["1"]["answer"] = baseline.PROGRAM_NOT_SEEN
        self.refused("a name changed for showing", records,
                     contains="a row with no key an answer its findings do not")

    def test_a_row_with_no_key_must_get_the_answer_its_findings_give(self):
        # The findings say why a row has no key (baseline.keyed): a used baseline answers not_keyed or
        # name_changed_for_showing for it, never anything else, and a row with a key never gets either.
        records = self.records("signal rows with no key")
        row = self.rows(records)[0]
        self.assertEqual(row["answer"], baseline.NOT_KEYED)
        row["answer"] = row["by_baseline"]["1"]["answer"] = baseline.NAME_CHANGED
        row["no_key_reason"] = None
        self.refused("signal rows with no key", records, contains="a row with no key an answer its findings do not")
        records = self.records()
        row = self.rows(records)[0]
        row["answer"] = row["by_baseline"]["1"]["answer"] = baseline.NOT_KEYED
        row["in"] = row["by_baseline"]["1"]["in"] = 0
        self.refused("matches, all sources", records, contains="a row with a key an answer only a row with no key")

    def test_a_shape_reason_its_answer_key_and_offsets_do_not_allow_is_refused(self):
        met = set()
        for scene in ("signals, places moved", "signals of another ntdll", "signals, a mixed baseline",
                      "every kind of place"):
            _, findings = findings_of(SCENES[scene]["name"])
            rows = {row["id"]: row for row in findings if row["record"] == "finding"}
            records = self.records(scene)
            shaped = [record for record in self.rows(records) if record["answer"] == baseline.SEEN_SHAPE]
            for record in shaped:
                key = baseline.key_of(rows[record["id"]])
                # Only one of the four applies to a row that shows no callback, to one that shows a function in
                # no file, to one with no offset, and to one whose offsets were not compared; either of two to
                # the others.
                if key["callback"]["where"] == baseline.NO_CALLBACK and key["behind"] is None:
                    case, wrongs = "no callback shown", ("not_in_files", "other_place")
                elif not baseline._in_files(key):
                    case, wrongs = "a function in no file", ("no_callback_shown", "other_place")
                elif not baseline._has_offset(key):
                    case, wrongs = "no offset", ("not_compared", "no_callback_shown")
                elif record["offsets"] == "not_compared":
                    case, wrongs = "offsets not compared", ("other_place", "no_callback_shown")
                else:
                    case, wrongs = "offsets compared", ("not_in_files", "no_callback_shown")
                met.add(case)
                for wrong in wrongs:
                    changed = copy.deepcopy(records)
                    next(one for one in self.rows(changed) if one["id"] == record["id"])["shape_reason"] = wrong
                    self.refused(scene, changed, contains="a row a shape_reason that its answer")
            for value in ("somewhere", None, 1):
                changed = copy.deepcopy(records)
                next(one for one in self.rows(changed) if one["id"] == shaped[0]["id"])["shape_reason"] = value
                self.refused(scene, changed, contains="a row a shape_reason that its answer")
        self.assertEqual(met, {"no callback shown", "a function in no file", "offsets not compared",
                               "offsets compared"})
        records = self.records()
        row = next(one for one in self.rows(records) if one["answer"] != baseline.SEEN_SHAPE)
        row["shape_reason"] = "other_place"
        self.refused("matches, all sources", records, contains="a row a shape_reason that its answer")

    def test_maker_words_that_are_not_as_the_screen_prints_them_are_refused(self):
        for value in ('Made-up "lab" captures', "x" * (baseline.MAX_SAYS + 1), "", " lead", "two  spaces",
                      "caf\u00e9", "a\nb", None, ["x"]):
            records = self.records()
            records[0]["baselines"][0]["says_shown"] = value
            said = self.refused("matches, all sources", records, contains="maker's words that are not")
            self.assertNotIn("lab", said)
        records = self.records()
        records[0]["baselines"][0]["says_shown"] = "Words of another maker, plain and short"
        self.assertEqual(read("matches, all sources", baseline.to_bytes(baseline.with_end(records[:-1]))).header[
            "baselines"][0]["says_shown"], "Words of another maker, plain and short")

    def test_a_no_key_reason_other_than_the_findings_give_is_refused(self):
        records = self.records("signal rows with no key")
        row = self.rows(records)[0]
        self.assertEqual(row["no_key_reason"], baseline.ADDRESS_LIKE_TEXT)
        for value in (baseline.TEXT_NOT_PLAIN, None, "a reason of its own", 3):
            row["no_key_reason"] = value
            self.refused("signal rows with no key", records, contains="a row a no_key_reason its findings do not")
        records = self.records()
        self.rows(records)[0]["no_key_reason"] = baseline.ADDRESS_LIKE_TEXT
        self.refused("matches, all sources", records, contains="a row a no_key_reason its findings do not")

    def test_a_program_with_no_key_must_get_the_answer_and_reason_its_findings_give(self):
        records = self.records("a program with no row")
        program = next(one for one in self.programs(records) if one["pid"] == 2000)
        self.assertEqual((program["answer"], program["no_key_reason"]), (baseline.NOT_KEYED,
                                                                         baseline.RAW_TEXT_MISSING))
        program["no_key_reason"] = baseline.RAW_TEXT_UNREADABLE
        self.refused("a program with no row", records, contains="a program a no_key_reason its findings do not")
        program["answer"], program["no_key_reason"] = baseline.PROGRAM_NOT_SEEN, None
        self.refused("a program with no row", records, contains="a program an answer its findings do not give")
        records = self.records("a program with no row")
        program = next(one for one in self.programs(records) if one["pid"] == 1234)
        program["answer"], program["no_key_reason"], program["in"] = baseline.NOT_KEYED, baseline.RAW_TEXT_MISSING, 0
        self.refused("a program with no row", records, contains="a program an answer its findings do not give")

    def test_a_rows_counts_that_do_not_agree_are_refused(self):
        for change in (lambda row: row.update({"in": row["of"] + 1}), lambda row: row.update(here=0)):
            records = self.records()
            change(self.rows(records)[0])
            self.refused("matches, all sources", records, contains="a row counts that do not agree")

    def test_more_than_seen_against_the_counts_is_refused(self):
        records = self.records()
        row = self.rows(records)[0]
        row["more_than_seen"] = not row["more_than_seen"]
        self.refused("matches, all sources", records, contains="seen more often than a baseline held")

    def test_a_baselines_answer_its_build_does_not_allow_is_refused_as_such(self):
        records = self.records("matches, another build")
        row = self.rows(records)[0]
        row["answer"] = row["by_baseline"]["1"]["answer"] = baseline.PROGRAM_SEEN
        self.refused("matches, another build", records, contains="its build does not allow")

    def test_a_baselines_counts_out_of_range_are_refused_as_such(self):
        records = self.records()
        given = self.rows(records)[0]["by_baseline"]["1"]
        given["in"] = given["of"] + 1
        self.refused("matches, all sources", records, contains="a baseline's counts for a row out of range")

    def test_offsets_compared_in_a_baseline_that_compared_none_are_refused(self):
        records = self.records()
        self.assertIn("compared", {record["offsets"] for record in self.rows(records)})
        records[0]["baselines"][0]["same_files"] = 0
        self.refused("matches, all sources", records, contains="compared in a baseline that compared none")

    def test_a_programs_answer_the_builds_do_not_allow_is_refused(self):
        records = self.records()
        program = self.programs(records)[0]
        program["answer"] = baseline.NOT_COMPARED
        self.refused("matches, all sources", records, contains="answer that the baselines' builds do not allow")

    def test_a_programs_counts_out_of_range_are_refused(self):
        records = self.records()
        program = self.programs(records)[0]
        program["in"] = program["of"] + 1
        self.refused("matches, all sources", records, contains="a program counts out of range")

    def test_a_program_line_before_a_row_line_is_refused(self):
        records = self.records()
        at = records.index(self.programs(records)[0])
        records.insert(1, records.pop(at))
        self.refused("matches, all sources", records, contains="rows before its programs")

    def test_a_row_given_twice_in_place_of_a_program_line_is_refused_for_the_row(self):
        # Every row id is there and the file has as many lines as it should: the row given twice is found.
        records = self.records()
        records.remove(self.programs(records)[0])
        records.insert(1, dict(self.rows(records)[0]))
        self.refused("matches, all sources", records, contains="exactly one row line")

    def test_a_row_id_or_pid_of_another_type_is_one_line_not_a_traceback(self):
        # The reviewers of 2026-12-02: an id or a pid that is a list or an object could not go in a set, and
        # "tpwaits note" ended in a TypeError. Each is now refused in one line.
        for value in (["x"], {"a": 1}, 1, None):
            records = self.records()
            self.rows(records)[0]["id"] = value
            self.refused("matches, all sources", records, contains="row id that is not text")
        for value in ([1], {"a": 1}, "4", True):
            records = self.records()
            self.programs(records)[0]["pid"] = value
            self.refused("matches, all sources", records, contains="pid that is not a whole number")

    def test_a_value_of_the_file_is_never_repeated_in_a_fault_line(self):
        # A crafted file could put a long or address-shaped text on the terminal through a fault line.
        for field in ("format", "build"):
            for value in ("0x7ff6a0001000" * 50, [1], 10 ** 30):
                records = self.records()
                records[0][field] = value
                said = self.refused("matches, all sources", records)
                self.assertNotIn("0x7ff6", said)
                self.assertNotIn("[1]", said)
                self.assertLess(len(said), 200, said)

    def test_more_lines_than_these_findings_can_have_are_refused_before_any_is_parsed(self):
        # The reviewers of 2026-12-02: a large file was decoded, split and parsed in full before any cheap
        # check. The number of lines is known from the findings: one per row and per program, a first and an
        # end line. More is refused before a line is parsed.
        data = SCENES["matches, all sources"]["data"] + b'{"record": "x"}\n' * 1000
        findings_bytes, findings = findings_of("matches_world")
        parsed = []
        kept = note._parse_json
        note._parse_json = lambda text, *rest: parsed.append(text) or kept(text, *rest)
        try:
            with self.assertRaises(note.InputError) as raised:
                note_compared.read_comparison(data, findings, findings_bytes)
        finally:
            note._parse_json = kept
        self.assertIn("more lines than", str(raised.exception))
        self.assertEqual(parsed, [])

    def test_the_most_bytes_read_follows_the_findings(self):
        _, findings = findings_of("matches_world")
        lines = sum(1 for record in findings if record["record"] in ("finding", "process")) + 2
        self.assertEqual(note_compared.most_bytes(findings),
                         min(lines * note_compared.MAX_LINE_BYTES, note_compared.MAX_COMPARISON_BYTES))
        data = SCENES["matches, all sources"]["data"]
        padded = data[:-1] + b" " * (note_compared.most_bytes(findings) - len(data) + 1) + b"\n"
        with self.assertRaises(note.InputError) as raised:
            read("matches, all sources", padded)
        self.assertIn("larger than %d bytes" % note_compared.most_bytes(findings), str(raised.exception))


class ValuesOfTheirOwnType(unittest.TestCase):
    """The reviewers of round 3 (2026-12-02): in Python true equals 1 and 1.0 equals 1, so a check by equality let
    a forged true or float through. A baseline numbered true, with its answers keyed "True", ended in a
    traceback; a build of 10000.0 or a count of true was printed in the tool's own sentences."""

    refused, records, rows = Reading.refused, Reading.records, EachStrictnessCheck.rows

    def numbered(self, value):
        """The two-baseline comparison with its first baseline numbered `value`, and its rows' answers keyed so."""
        records = self.records("matches, itself and another build")
        records[0]["baselines"][0]["n"] = value
        for row in self.rows(records):
            row["by_baseline"][str(value)] = row["by_baseline"].pop("1")
        return records

    def test_a_baseline_numbered_true_or_one_point_nought_is_refused_in_one_line(self):
        for value in (True, 1.0):
            self.refused("matches, itself and another build", self.numbered(value), contains="out of order")

    def test_the_command_refuses_it_with_exit_2_and_no_traceback(self):
        path = made.out_path("numbered-true.jsonl")
        with open(path, "wb") as stream:
            stream.write(baseline.to_bytes(baseline.with_end(
                [record for record in self.numbered(True) if record["record"] != "end"])))
        command = TheCommand()
        command.setUp()
        command.scene = SCENES["matches, itself and another build"]
        code, out, err = command.run_note(command.findings, command.write_list(command.listing), "--comparison", path)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)

    def test_a_build_format_count_or_rank_that_is_true_or_a_float_is_refused(self):
        def header(field, key=None, change=float):
            def forge(records):
                if key is None:
                    records[0][field] = change(records[0][field])
                else:
                    records[0][field][key] = change(records[0][field][key])
            return forge

        def first_row(records):
            row = self.rows(records)[0]
            row["rank"] = float(row["rank"])
        forgeries = {"build": header("build"), "format": header("format", change=bool),
                     "a count of answers": header("answers", baseline.SEEN_PLACE),
                     "a count of none": header("answers", baseline.NAME_CHANGED, change=bool),
                     "a count of ranks": header("ranks", "1"),
                     "a count of programs": header("program_answers", baseline.PROGRAM_SEEN),
                     "a row's rank": first_row}
        for what, forge in forgeries.items():
            records = self.records()
            forge(records)
            with self.subTest(what):
                self.refused("matches, all sources", records)

    def test_an_end_line_whose_count_is_a_float_is_refused(self):
        records = self.records()
        records[-1]["lines"] = float(records[-1]["lines"])
        self.refused("matches, all sources", records, end=False, contains="does not count its lines")


class EachBaselinesAnswerForARow(unittest.TestCase):
    """Every baseline's answer for a row is one that the row's key allows, not only the answer the row takes.
    A mutant that dropped this check survived both reviewers of round 3."""

    refused, records, rows = Reading.refused, Reading.records, EachStrictnessCheck.rows
    SCENE, KEYED = "no key, two of this build", "matches, two of this build"

    def test_both_baselines_of_this_build_answer_every_row(self):
        for scene in (self.SCENE, self.KEYED):
            for row in self.rows(self.records(scene)):
                self.assertEqual(sorted(row["by_baseline"]), ["1", "2"])
                self.assertNotIn(baseline.NOT_COMPARED, {one["answer"] for one in row["by_baseline"].values()})

    def test_a_baseline_that_did_not_answer_a_row_with_no_key_may_not_give_it_another_answer(self):
        records = self.records(self.SCENE)
        row = next(row for row in self.rows(records) if row["answer"] == baseline.NOT_KEYED)
        other = str(3 - note_compared.answering_baseline(row["by_baseline"]))
        row["by_baseline"][other]["answer"] = baseline.NAME_CHANGED            # weaker: it does not take over
        self.assertNotEqual(str(note_compared.answering_baseline(row["by_baseline"])), other)
        self.refused(self.SCENE, records, contains="a row with no key an answer its findings do not give")

    def test_a_baseline_that_did_not_answer_a_row_with_a_key_may_not_give_it_a_no_key_answer(self):
        records = self.records(self.KEYED)
        weak = baseline.WEAKEST_FIRST.index(baseline.NOT_KEYED)
        row = next(row for row in self.rows(records) if baseline.WEAKEST_FIRST.index(row["answer"]) > weak)
        other = str(3 - note_compared.answering_baseline(row["by_baseline"]))
        row["by_baseline"][other].update(answer=baseline.NOT_KEYED, **{"in": 0})
        self.refused(self.KEYED, records, contains="a row with a key an answer only a row with no key can get")


class TheMakersWordsAreTheScreens(unittest.TestCase):
    """AB2: each baseline's maker's line in the note is the screen's line, character for character."""

    def test_every_makers_line_of_the_screen_is_in_the_note(self):
        met = []
        for scene, one in SCENES.items():
            findings_bytes, findings = findings_of(one["name"])
            part = note_compared.part(a_list(findings_bytes, findings), findings, read(scene))
            said = [line for line in one["screen"].splitlines() if line.startswith("Its maker says")]
            self.assertTrue(said, scene)
            for line in said:
                self.assertIn(line, part, scene)
                met.append(line)
        # Words longer than 80 characters, with a mark of quotation and a backslash, were met.
        self.assertTrue(any(len(line) > len(baseline.MAKER_SAYS) + 80 and "\\" in line for line in met), met)


class RowWordsForEveryShapeReason(unittest.TestCase):
    def test_a_row_seen_with_the_same_shape_and_no_offset_gets_at_another_place(self):
        # Compare says "at another place in the same file" for a row whose key has a file and no offset.
        record = {"answer": baseline.SEEN_SHAPE, "in": 1, "of": 2, "offsets": "no_offset", "here": 1, "most": 1,
                  "more_than_seen": False, "shape_reason": "other_place",
                  "by_baseline": {"1": {"answer": baseline.SEEN_SHAPE, "in": 1, "of": 2, "offsets": "no_offset"}}}
        self.assertEqual(note_compared.row_words(record),
                         baseline.match_words(baseline.SEEN_SHAPE, 1, 2, "other_place"))
        self.assertIn("at another place in the same file", note_compared.row_words(record))


class NoCallbackShown(unittest.TestCase):
    """2026-12-02 (orders a47 and a48): a row that shows no callback gets shape_reason no_callback_shown and words
    of its own; a row that shows a function in no file keeps not_in_files. A comparison file made before this
    holds not_in_files on a row that shows no callback: "tpwaits note --comparison" refuses it in one line, exit
    2, and says to make the comparison again. Nothing reads an older file as a new one."""

    NO_CALLBACK = "; this row shows no callback, so there is no place inside a file to compare"
    NOT_IN_FILES = "; not every function on this row lies in a file, so its place inside a file was not compared"
    SCENE = "every kind of place"

    def keys(self):
        _, findings = findings_of(SCENES[self.SCENE]["name"])
        return {row["id"]: baseline.key_of(row) for row in findings if row["record"] == "finding"}

    def test_the_joined_note_prints_the_words_of_each_reason(self):
        findings_bytes, findings = findings_of(SCENES[self.SCENE]["name"])
        listing = a_list(findings_bytes, findings)
        self.assertEqual(note.check(listing, findings, findings_bytes), [])
        comparison = read(self.SCENE)
        text = note_compared.render(listing, findings, comparison)
        keys, met = self.keys(), set()
        for row_id, record in comparison.rows.items():
            if record["answer"] != baseline.SEEN_SHAPE:
                continue
            self.assertIn(row_id, [one["row"] for one in listing["read_first"]])
            words = note_compared.row_words(record)
            self.assertIn(words, text)
            if keys[row_id]["callback"]["where"] == baseline.NO_CALLBACK:
                self.assertEqual(record["shape_reason"], "no_callback_shown")
                self.assertTrue(words.endswith(self.NO_CALLBACK), words)
            else:
                self.assertEqual(record["shape_reason"], "not_in_files")
                self.assertTrue(words.endswith(self.NOT_IN_FILES), words)
            met.add(record["shape_reason"])
        self.assertEqual(met, {"no_callback_shown", "not_in_files"})
        self.assertEqual(text.count(self.NO_CALLBACK), 1)
        self.assertEqual(text.count(self.NOT_IN_FILES), 3)

    def write(self, records):
        path = made.out_path("older.jsonl")
        with open(path, "wb") as stream:
            stream.write(baseline.to_bytes(baseline.with_end([one for one in records if one["record"] != "end"])))
        return path

    def run_command(self, path):
        command, name = TheCommand(), SCENES[self.SCENE]["name"]
        findings_bytes, records = findings_of(name)
        return command.run_note(made.FILES[name], command.write_list(a_list(findings_bytes, records)),
                                "--comparison", path)

    def test_an_older_file_with_not_in_files_where_no_callback_is_shown_is_refused_with_the_next_step(self):
        records, keys = copy.deepcopy(SCENES[self.SCENE]["records"]), self.keys()
        row = next(one for one in records if one["record"] == "row"
                   and keys[one["id"]]["callback"]["where"] == baseline.NO_CALLBACK)
        self.assertEqual(row["shape_reason"], "no_callback_shown")
        row["shape_reason"] = "not_in_files"                # what compare wrote before version 0.9.0
        code, out, err = self.run_command(self.write(records))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)
        self.assertIn("a row a shape_reason that its answer, key and offsets do not allow", err)
        self.assertIn("make the comparison again", err)
        # The reviewers of 2026-12-02: the line names the word the older file holds and its rows, and the
        # version before which compare wrote it. Not a date: compare still wrote it on the morning of that day.
        self.assertIn("; a comparison file made before version 0.9.0 says not_in_files on rows that show no "
                      "callback: make the comparison again from the findings with tpwaits baseline compare", err)

    def test_a_file_written_by_another_version_is_refused_with_the_next_step(self):
        # The reviewers of 2026-12-02: a comparison file that an earlier version really wrote never reaches
        # the row check above. Its first line names that version, and that refusal must say what to do too.
        records = copy.deepcopy(SCENES[self.SCENE]["records"])
        self.assertEqual(records[0]["tool"], baseline.TOOL)
        records[0]["tool"] = "tpwaits 0.0.1"
        code, out, err = self.run_command(self.write(records))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)
        self.assertIn("was written by another version of the tool; this one reads those of %s: make the comparison "
                      "again from the findings with tpwaits baseline compare" % baseline.TOOL, err)

    def test_a_file_of_another_format_is_refused_with_the_next_step(self):
        # The kit's review of 2026-12-02: a comparison file whose format number is not this copy's was refused
        # with no next step. It says the same next step as a file another version wrote.
        records = copy.deepcopy(SCENES[self.SCENE]["records"])
        records[0]["format"] = baseline.FORMAT + 1
        code, out, err = self.run_command(self.write(records))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)
        self.assertIn("is format %d; this version reads format %d: make the comparison again from the findings "
                      "with tpwaits baseline compare" % (baseline.FORMAT + 1, baseline.FORMAT), err)

    def test_no_callback_shown_on_a_row_that_shows_a_function_is_refused(self):
        records, keys = copy.deepcopy(SCENES[self.SCENE]["records"]), self.keys()
        rows = [one for one in records if one["record"] == "row" and one["shape_reason"] == "not_in_files"]
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertNotEqual(keys[row["id"]]["callback"]["where"], baseline.NO_CALLBACK)
            changed = copy.deepcopy(records)
            next(one for one in changed if one.get("id") == row["id"])["shape_reason"] = "no_callback_shown"
            code, out, err = self.run_command(self.write(changed))
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(len(err.strip().splitlines()), 1, err)
            self.assertIn("a row a shape_reason that its answer, key and offsets do not allow", err)
            self.assertNotIn("make the comparison again", err)


class ThePart(unittest.TestCase):
    """What the note says of the comparison: after everything the note holds today, in the tool's words."""

    def note_for(self, scene):
        findings_bytes, findings = findings_of(SCENES[scene]["name"])
        listing = a_list(findings_bytes, findings)
        self.assertEqual(note.check(listing, findings, findings_bytes), [])
        return listing, findings, note_compared.render(listing, findings, read(scene))

    def test_the_note_as_it_was_comes_first_unchanged(self):
        listing, findings, text = self.note_for("matches, all sources")
        before = note.render(listing, findings)
        self.assertTrue(text.startswith(before))
        self.assertTrue(text[len(before):].startswith("\n" + note_compared.HEADING + "\n"))
        self.assertEqual(text.count(note_compared.HEADING), 1)
        # The strict mend of round 6: the script's own counts stand once, under "## Overall", as in the note alone.
        counted = before[before.index(note.HEADING_OVERALL):before.index(note.LABEL_OVERALL)]
        self.assertIn(note.LABEL_COUNTED, counted)
        self.assertEqual(text.count(note.LABEL_COUNTED), 1)
        self.assertLess(text.index(counted), text.index(note_compared.HEADING))

    def test_it_names_each_baseline_and_whether_it_was_compared(self):
        _, findings, text = self.note_for("matches, itself and another build")
        header = SCENES["matches, itself and another build"]["records"][0]
        lines = text.splitlines()
        self.assertIn(note_compared.NAMED % 2, lines)
        for one in header["baselines"]:
            self.assertIn(note_compared.NAMED_BASELINE.format(n=one["n"], sha=one["sha256"], build=one["build"],
                                                              sources=baseline.counted(one["sources"], "capture")),
                          lines)
            # The maker's words are the screen's line, marked there as the maker's own and not checked.
            maker = baseline.MAKER_SAYS.format(says=one["says_shown"])
            self.assertIn(maker, lines)
            self.assertIn(maker, SCENES["matches, itself and another build"]["screen"].splitlines())
        self.assertIn(note_compared.COMPARED_BUILD.format(build=header["build"]), lines)
        self.assertIn("NOT COMPARED: the comparison file says this baseline was made from Windows build 10001, and "
                      "this capture is build %d." % header["build"], lines)
        self.assertIn(baseline.CANNOT_CHECK, lines)

    def test_not_compared_is_said_plainly_and_never_as_nothing_found(self):
        _, _, text = self.note_for("matches, another build")
        part = text[text.index(note_compared.HEADING):]
        lines = part.splitlines()
        self.assertIn(note_compared.NOTHING_COMPARED, lines)
        self.assertIn(baseline.NONE_COMPARED.format(rows=baseline.counted(17, "row")), lines)
        self.assertIn("does not mean that nothing was found", note_compared.NOTHING_COMPARED)
        for line in lines:
            if line.startswith("- `"):
                self.assertTrue(line.endswith(baseline.MATCH_WORDS[baseline.NOT_COMPARED]), line)
        self.assertNotIn(note_compared.NOTHING_COMPARED, self.note_for("matches, all sources")[2])

    def test_each_listed_row_gets_its_words_in_the_lists_order(self):
        listing, _, text = self.note_for("signals, a mixed baseline")
        comparison = read("signals, a mixed baseline")
        places = []
        for entry in listing["read_first"]:
            line = note_compared.ROW % (entry["row"], note_compared.row_words(comparison.rows[entry["row"]]))
            self.assertIn(line, text.splitlines())
            places.append(text.index(line))
        self.assertEqual(places, sorted(places))

    def test_it_says_what_a_baseline_cannot_show_and_how_many_programs_were_not_examined(self):
        _, _, text = self.note_for("programs not examined")
        lines = text.splitlines()
        for risk in baseline.RISKS:
            self.assertIn("- " + risk, lines)
        self.assertIn(baseline.SEEN_MEANS, lines)
        self.assertIn(baseline.not_examined_line(3), lines)
        self.assertIn(note_compared.ABOUT, lines)

    def test_it_says_only_what_the_script_knows_of_the_file_and_of_the_ai(self):
        # The reviewers of 2026-12-02: the part said, as a fact, that the AI did not read the comparison file
        # (the script cannot know that), and called the part the tool's own when the file it reads can be
        # rewritten and resealed by anyone. It now says what the script checks and what it cannot.
        _, _, text = self.note_for("matches, all sources")
        part = text[text.index(note_compared.HEADING):]
        self.assertNotIn("did not read", part)
        self.assertNotIn("is the tool's own", part)
        lines = part.splitlines()
        for sentence in (note_compared.ABOUT, note_compared.NOT_CHECKED, note_compared.LIST_RULE):
            self.assertIn(sentence, lines)
        self.assertIn("cannot check that this comparison file was written by tpwaits baseline compare",
                      note_compared.NOT_CHECKED)
        self.assertIn("not changed since", note_compared.NOT_CHECKED)
        self.assertIn("cannot tell whether the AI read the comparison file", note_compared.LIST_RULE)

    def test_it_never_says_that_compare_said_something(self):
        # The verifier of round 2: the script cannot know who wrote the file, so the part says what the
        # comparison FILE says, never what compare said.
        for scene in SCENES:
            findings_bytes, findings = findings_of(SCENES[scene]["name"])
            part = "\n".join(note_compared.part(a_list(findings_bytes, findings), findings, read(scene)))
            self.assertIsNone(re.search(r"compare (says|said)", part, re.IGNORECASE), scene)
            self.assertNotIn("Compared: it is", part)
        self.assertEqual(note_compared.HEADING_ROWS, "### What the comparison file says of each row the list names")
        self.assertEqual(note_compared.COMPARED_BUILD,
                         "Compared: the comparison file says it is of this capture's build, {build}.")

    def test_what_it_says_of_each_baseline_is_said_as_the_files(self):
        # The second reviewer of round 3: a baseline's hash, captures and build, and the build of one not
        # compared, are what the file gives; the script checks them against no baseline file.
        self.assertEqual(note_compared.NAMED_BASELINE, "Baseline {n}, as the comparison file gives it: SHA-256 "
                                                       "{sha}. Made from {sources} of Windows build {build}.")
        self.assertEqual(note_compared.NOT_COMPARED_BUILD,
                         "NOT COMPARED: the comparison file says this baseline was made from Windows build "
                         "{baseline}, and this capture is build {capture}.")
        self.assertIn("The answers, counts and builds in them are what the comparison file says.",
                      note_compared.ABOUT)

    def test_its_count_of_answers_is_the_screens_line(self):
        for scene, one in SCENES.items():
            findings_bytes, findings = findings_of(one["name"])
            part = note_compared.part(a_list(findings_bytes, findings), findings, read(scene))
            screen = [line for line in one["screen"].splitlines() if line.startswith("Of ")]
            self.assertEqual(len(screen), 1, scene)
            self.assertIn(screen[0], part, scene)

    def test_a_list_that_names_no_row_says_so(self):
        findings_bytes, findings = findings_of("matches_world")
        listing = a_list(findings_bytes, findings)
        # Findings with no row carrying a signal are needed for an empty list to be accepted; the made-up
        # "matches" findings have some, so render is called on the part alone.
        part = note_compared.part(dict(listing, read_first=[]), findings, read("matches, all sources"))
        self.assertIn(note_compared.NO_ROW, part)

    def test_the_part_holds_no_capture_text(self):
        _, findings, text = self.note_for("a program in no baseline")
        part = text[text.index(note_compared.HEADING):]
        names = {row["process"]["name"] for row in findings if row["record"] == "finding" and row["process"]["name"]}
        self.assertTrue(names)
        for name in names:
            self.assertNotIn(name, part)


class TheCommand(unittest.TestCase):
    def run_note(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["note", *argv])
        return code, out.getvalue(), err.getvalue()

    def write_list(self, listing):
        path = made.out_path("list.json")
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(listing, stream)
        return path

    def setUp(self):
        self.scene = SCENES["matches, all sources"]
        self.findings = made.FILES[self.scene["name"]]
        findings_bytes, self.records = findings_of(self.scene["name"])
        self.listing = a_list(findings_bytes, self.records)

    def test_an_accepted_list_with_a_comparison_prints_the_joined_note(self):
        code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison",
                                       self.scene["path"])
        self.assertEqual((code, err), (0, ""))
        findings_bytes, _ = findings_of(self.scene["name"])
        comparison = note_compared.read_comparison(self.scene["data"], self.records, findings_bytes)
        self.assertEqual(out, note_compared.render(self.listing, self.records, comparison))

    def test_without_a_comparison_the_note_is_note_renders_byte_for_byte(self):
        code, out, _ = self.run_note(self.findings, self.write_list(self.listing))
        self.assertEqual(code, 0)
        self.assertEqual(out, note.render(self.listing, self.records))

    def test_every_refused_list_is_refused_the_same_way_with_a_comparison(self):
        refused = [dict(self.listing, overall="The baseline says it is clean."),
                   dict(self.listing, read_first=self.listing["read_first"][1:]),
                   dict(self.listing, findings_sha256="0" * 64),
                   dict(self.listing, overall="Seen on every reference machine; it needs no further look.")]
        for listing in refused:
            path = self.write_list(listing)
            without = self.run_note(self.findings, path)
            joined = self.run_note(self.findings, path, "--comparison", self.scene["path"])
            self.assertEqual(without[0], 1)
            self.assertEqual(joined, without)

    def test_a_comparison_of_other_findings_exits_2_with_one_line(self):
        other = SCENES["signals of another ntdll"]["path"]
        code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison", other)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertIn("this comparison was not made from these findings", err)

    def test_a_comparison_that_cannot_be_read_exits_2(self):
        code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison",
                                       made.out_path("missing.jsonl"))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1)

    def test_out_naming_the_comparison_is_refused(self):
        code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison",
                                       self.scene["path"], "--out", self.scene["path"])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is one of the files note reads", err)
        self.assertEqual(comparison_bytes(self.scene["path"]), self.scene["data"])

    def test_out_naming_the_findings_through_a_hard_link_is_refused(self):
        link = made.out_path("link.jsonl")
        os.link(self.findings, link)
        before = comparison_bytes(self.findings)
        code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison",
                                       self.scene["path"], "--out", link)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is one of the files note reads", err)
        self.assertEqual(comparison_bytes(self.findings), before)

    def test_the_comparison_is_read_no_further_than_these_findings_allow(self):
        # One byte past the most that a comparison of these findings can be is enough to refuse it.
        most = note_compared.most_bytes(self.records)
        big = made.out_path("big.jsonl")
        with open(big, "wb") as stream:
            stream.write(b" " * (most + 1000))
        seen, kept = [], note_compared.read_comparison
        note_compared.read_comparison = lambda data, *rest: seen.append(len(data)) or kept(data, *rest)
        try:
            code, out, err = self.run_note(self.findings, self.write_list(self.listing), "--comparison", big)
        finally:
            note_compared.read_comparison = kept
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(seen, [most + 1])
        self.assertIn("larger than %d bytes" % most, err)

    def test_out_writes_the_joined_note(self):
        target = made.out_path("note.md")
        code, out, _ = self.run_note(self.findings, self.write_list(self.listing), "--comparison",
                                     self.scene["path"], "--out", target)
        self.assertEqual(code, 0)
        with open(target, encoding="utf-8") as stream:
            self.assertIn(note_compared.HEADING, stream.read())


class MoreSuspiciousRowsThanAListMayName(unittest.TestCase):
    """2026-12-02. Findings with more suspicious rows than a list may name (note.MAX_ROWS): "baseline make" and
    "compare" take them (tests/test_baseline.py), but "note", with or without --comparison, still refuses them
    in today's words, since no list could name every one. read_findings refuses them unless its caller says
    that no list is involved (for_a_list=False)."""

    @classmethod
    def setUpClass(cls):
        made.write_many_suspicious()

    def words(self, name):
        count = made.MANY_SUSPICIOUS[name][2]
        return ("the findings hold %d suspicious rows; a list can name at most 50, so no list could name them all"
                % count)

    def run_note(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["note", *argv])
        return code, out.getvalue(), err.getvalue()

    def a_list_of(self, name):
        with open(made.FILES[name], "rb") as stream:
            findings_bytes = stream.read()
        records = note.read_findings(findings_bytes, for_a_list=False)
        path = made.out_path("list.json")
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(a_list(findings_bytes, records), stream)
        return path, findings_bytes

    def test_the_reader_refuses_them_for_a_list_and_reads_them_for_no_list(self):
        for name in made.MANY_SUSPICIOUS:
            with self.subTest(name=name):
                with open(made.FILES[name], "rb") as stream:
                    data = stream.read()
                for refused in (lambda: note.read_findings(data), lambda: note.read_findings(data, for_a_list=True)):
                    with self.assertRaises(note.InputError) as caught:
                        refused()
                    self.assertEqual(str(caught.exception), self.words(name))
                records = note.read_findings(data, for_a_list=False)
                self.assertEqual(records, [json.loads(line) for line in data.splitlines()])
                # check() and render(), which are given a list, refuse them too.
                listing = a_list(data, records)
                for call in (lambda: note.check(listing, records, data), lambda: note.render(listing, records)):
                    with self.assertRaises(note.InputError) as caught:
                        call()
                    self.assertEqual(str(caught.exception), self.words(name))

    def test_note_refuses_them_with_and_without_a_comparison(self):
        for name in made.MANY_SUSPICIOUS:
            with self.subTest(name=name):
                list_path, _ = self.a_list_of(name)
                base, code, _, err = made.make(name)
                self.assertEqual(code, 0, err)
                code, _, err, _, compared = made.compare(name, base)
                self.assertEqual(code, 0, err)
                for more in ((), ("--comparison", compared)):
                    self.assertEqual(self.run_note(made.FILES[name], list_path, *more),
                                     (2, "", "refused: %s\n" % self.words(name)))


DEPTH_BOUND = 16            # note.MAX_DEPTH, as tests/test_note.py writes it out


def nested(levels, kind):
    """JSON text of `levels` lists, or objects, each one inside the one before (no spaces: a line of the
    comparison file holds at most MAX_LINE_BYTES, and 10,000 objects must fit in one)."""
    if kind == "list":
        return "[" * levels + "]" * levels
    return '{"a":' * (levels - 1) + "{}" + "}" * (levels - 1)


class NestedTooDeep(unittest.TestCase):
    """Round 4, N1: a comparison line that nests more than note.MAX_DEPTH levels is refused in one line, with
    exit 2, the same on every Python (tests/test_note.py holds the list and the findings to the same)."""

    TOO_DEEP = "refused: the comparison file's line %d is nested too deeply (more than %d levels)\n"
    setUp, run_note, write_list = TheCommand.setUp, TheCommand.run_note, TheCommand.write_list

    def comparison_holding(self, value):
        """The comparison file with one key more, `value` (JSON text), on its first row line; and that line's
        number. The row's own object is one level, so the line nests one more than `value`."""
        lines = self.scene["data"].split(b"\n")
        number = next(index for index, line in enumerate(lines, 1) if line.startswith(b"{") and
                      json.loads(line)["record"] == "row")
        lines[number - 1] = lines[number - 1][:-1] + b', "deep": ' + value.encode("utf-8") + b"}"
        return b"\n".join(lines), number

    def run_comparison(self, data):
        path = made.out_path("deep-comparison.jsonl")
        with open(path, "wb") as stream:
            stream.write(data)
        return self.run_note(self.findings, self.write_list(self.listing), "--comparison", path)

    def test_a_line_nested_to_the_bound_is_read_and_held_to_its_fields(self):
        for kind in ("list", "object"):
            # Resealed, as anyone can do: the end line is made to agree, so the row's fields are what is refused.
            records = copy.deepcopy(self.scene["records"])
            next(record for record in records if record["record"] == "row")["deep"] = json.loads(
                nested(DEPTH_BOUND - 1, kind))
            body = [record for record in records if record["record"] != "end"]
            code, out, err = self.run_comparison(baseline.to_bytes(baseline.with_end(body)))
            self.assertEqual((code, out), (2, ""), kind)
            self.assertIn("whose fields are not exactly", err)
            self.assertNotIn("nested", err)

    def test_a_line_nested_past_the_bound_is_refused_in_one_line_with_exit_2(self):
        for levels in (DEPTH_BOUND, 10000):
            for kind in ("list", "object"):
                data, number = self.comparison_holding(nested(levels, kind))
                self.assertLessEqual(max(map(len, data.split(b"\n"))), note_compared.MAX_LINE_BYTES)
                self.assertEqual(self.run_comparison(data), (2, "", self.TOO_DEEP % (number, DEPTH_BOUND)),
                                 (levels, kind))

    def test_a_deep_line_that_is_never_closed_is_refused_as_too_deep_too(self):
        lines = self.scene["data"].split(b"\n")
        for text in ("[" * 10000, '{"a":' * 10000):
            data = b"\n".join(lines[:1] + [text.encode("utf-8")] + lines[2:])            # in place of line 2
            self.assertEqual(self.run_comparison(data), (2, "", self.TOO_DEEP % (2, DEPTH_BOUND)), text[:8])

    def test_a_line_with_a_string_never_closed_is_counted_in_one_pass(self):
        # Round 4, both reviewers of N1: 17 open brackets, then a string that is never closed and holds escaped
        # quotes, as long as a line may be. The first count of the depth took about 16 s on it.
        lines = self.scene["data"].split(b"\n")
        text = "[" * 17 + '"' + '\\"' * ((note_compared.MAX_LINE_BYTES - 18) // 2)
        self.assertLessEqual(len(text), note_compared.MAX_LINE_BYTES)
        data = b"\n".join(lines[:1] + [text.encode("utf-8")] + lines[2:])                # in place of line 2
        started = time.monotonic()
        self.assertEqual(self.run_comparison(data), (2, "", self.TOO_DEEP % (2, DEPTH_BOUND)))
        self.assertLess(time.monotonic() - started, 2.0)

    def test_a_line_nested_200000_deep_is_refused_by_its_length_before_it_is_read(self):
        # Two bytes a level at the least: no line of a comparison file is that long.
        for kind in ("list", "object"):
            data, number = self.comparison_holding(nested(200000, kind))
            said = "refused: the comparison file has a line %d longer than %d bytes\n" % (
                number, note_compared.MAX_LINE_BYTES)
            self.assertEqual(self.run_comparison(data), (2, "", said), kind)


class Words(unittest.TestCase):
    """No fixed sentence of the module gives a verdict, says "ran" or "ended", or sends a user to design/."""

    def literals(self):
        with open(os.path.join(ROOT, "tpwaits", "note_compared.py"), encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        return [node for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings]

    def test_every_string_literal_passes(self):
        literals = self.literals()
        self.assertGreater(len(literals), 50)
        for node in literals:
            if node.value == "suspicious":                    # the findings' own field name, read on every row
                continue
            where = "note_compared.py line %d" % node.lineno
            self.assertIsNone(note.VERDICT_PATTERN.search(node.value), where)
            self.assertIsNone(EXTRA.search(node.value), where)
            self.assertIsNone(RAN_OR_ENDED.search(node.value), where)
            self.assertNotIn("design", node.value.lower(), where)

    def test_every_part_of_every_note_passes(self):
        for scene in SCENES:
            findings_bytes, findings = findings_of(SCENES[scene]["name"])
            listing = a_list(findings_bytes, findings)
            if note.check(listing, findings, findings_bytes):
                continue
            text = note_compared.render(listing, findings, read(scene))
            part = text[text.index(note_compared.HEADING):]
            self.assertIsNone(note.VERDICT_PATTERN.search(part), scene)
            self.assertIsNone(EXTRA.search(part), scene)

    def test_note_does_not_import_this_module(self):
        # baseline.py imports note, and this module imports baseline: note importing it would be circular.
        with open(os.path.join(ROOT, "tpwaits", "note.py"), encoding="utf-8") as stream:
            self.assertNotIn("note_compared", stream.read())


if __name__ == "__main__":
    unittest.main()
