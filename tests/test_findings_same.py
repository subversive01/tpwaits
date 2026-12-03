#!/usr/bin/env python3
"""The lab's check that the findings of one capture are the same under both readers (lab/findings_same.py).
Run: python3 -I tests/test_findings_same.py

The plugin's findings are those of tests/test_matches.py's made-up capture, as the tool writes them now. The
own reader's are made from them by hand, the way design/OWN-READER.md says the two differ: the first line
gets handle_walk with its fixed text (rule F1), and handle_inventory gets the counts of a reader with no
second walk (rule F2). Every expected count is worked out from the changes a test makes, never copied from
what the script said.
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT                                    # noqa: E402
import test_matches as made                                 # noqa: E402  its made-up capture's findings

sys.path.insert(0, os.path.join(ROOT, "lab"))
import findings_same as check                               # noqa: E402
import own_vs_plugin                                        # noqa: E402
import suspicious_check                                     # noqa: E402

SECRET = "SECRETzq"                                         # stands for memory a findings file holds
ADDRESS = "0xfffff80012345678"                              # an address no output may show
GAP = "the handle count is not complete (see handle_inventory)"
# The second walk's counts as a reader with no second walk writes them (tpwaits/handletable.py, inventory()).
ONE_WALK = {"crosscheck_agree": 0, "crosscheck_not_yielded": 0, "crosscheck_yielded_untyped": 0,
            "crosscheck_differs": 0, "crosscheck_volatility_only": 0, "crosscheck_unavailable": 1}


def pair():
    """(plugin, own): the made-up findings, and the same findings as the own reader would write them."""
    plugin = copy.deepcopy(made.FINDINGS)
    own = copy.deepcopy(made.FINDINGS)
    own[0]["handle_walk"] = "one handle walk, no second walk to check it against"
    own[0]["handle_inventory"].update(ONE_WALK)
    return plugin, own


def rows(records):
    return [r for r in records if r["record"] == "finding"]


def write(folder, name, records):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
    return path


def run_main(*argv):
    """(exit code, what was printed, what was said on the error output)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = check.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def line_starting(lines, start):
    found = [line for line in lines if line.startswith(start)]
    if len(found) != 1:
        raise AssertionError("%d lines start with %r in:\n%s" % (len(found), start, "\n".join(lines)))
    return found[0]


class TheNamedDifferences(unittest.TestCase):
    def setUp(self):
        self.plugin, self.own = pair()

    def test_the_named_differences_alone_give_same_and_each_is_counted(self):
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertTrue(same, "\n".join(lines))
        self.assertEqual(lines[0], "plugin's findings: 19 lines, 17 rows | own reader's findings: 19 lines, 17 rows")
        self.assertEqual(line_starting(lines, "rule F1:"),
                         "rule F1: handle_walk with its fixed text on the first line: plugin no, own yes; "
                         "taken off where it is")
        self.assertEqual(line_starting(lines, "rule F2:"),
                         "rule F2: the second handle walk's counts taken off handle_inventory: plugin 6, own 6")
        self.assertEqual(lines[-1], "SAME")
        # Nothing else is said when they are the same.
        self.assertEqual(len(lines), 4, lines)

    def test_the_two_texts_are_the_loaders_and_the_keys_are_rule_n6s(self):
        """One owner each: the loader holds the key and its text, own_vs_plugin the second walk's keys."""
        self.assertIs(check.load, suspicious_check.load)
        self.assertIs(check.HANDLE_WALK_KEY, suspicious_check.HANDLE_WALK_KEY)
        self.assertIs(check.HANDLE_WALK_TEXT, suspicious_check.HANDLE_WALK_TEXT)
        self.assertIs(check.CROSSCHECK_PREFIX, own_vs_plugin.CROSSCHECK_PREFIX)

    def test_without_either_rule_the_pair_is_different(self):
        plugin, own = pair()
        # The one-walk counts on both sides (the own reader's counts of a second walk must be 0, see RuleF2).
        plugin[0]["handle_inventory"] = copy.deepcopy(own[0]["handle_inventory"])
        self.assertTrue(check.compare_findings(plugin, own)[0])        # F1 alone is needed here, and set aside
        del own[0]["handle_walk"]
        self.assertFalse(check.compare_findings(plugin, own)[0])       # a fault of F1, see below
        plugin, own = pair()
        # F2 takes off any key of its form. The plugin's side may hold more than the six (collect counts an
        # entry of the second walk that could not be read under a key of its own); the own reader's may not
        # (see RuleF2).
        plugin[0]["handle_inventory"]["crosscheck_entry_unreadable"] = 2
        self.assertTrue(check.compare_findings(plugin, own)[0])
        self.assertEqual(line_starting(check.compare_findings(plugin, own)[1], "rule F2:"),
                         "rule F2: the second handle walk's counts taken off handle_inventory: plugin 7, own 6")
        own[0]["handle_inventory"]["handles"] += 1                      # a count F2 does not name
        same, lines = check.compare_findings(plugin, own)
        self.assertFalse(same)
        self.assertIn("header keys that differ: handle_inventory", lines)


class RuleF1(unittest.TestCase):
    FAULT = "rule F1: not as the readers write it: "

    def setUp(self):
        self.plugin, self.own = pair()

    def test_the_plugins_findings_with_the_key_are_a_fault(self):
        self.plugin[0]["handle_walk"] = self.own[0]["handle_walk"]
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn(self.FAULT + "the plugin's first line has handle_walk", lines)
        # Said once, as the fault: the key is taken off both first lines, so the header is not named for it.
        self.assertIn("header keys that differ: none", lines)
        self.assertEqual(lines[-1], "DIFFERENT")

    def test_the_own_readers_findings_without_the_key_are_a_fault(self):
        del self.own[0]["handle_walk"]
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertEqual(line_starting(lines, "rule F1: handle_walk"),
                         "rule F1: handle_walk with its fixed text on the first line: plugin no, own no; "
                         "taken off where it is")
        self.assertIn(self.FAULT + "the own reader's first line has no handle_walk", lines)
        self.assertEqual(lines[-1], "DIFFERENT")

    def test_both_faults_are_said(self):
        self.plugin[0]["handle_walk"] = self.own.pop(0)["handle_walk"]
        self.own.insert(0, copy.deepcopy(self.plugin[0]))
        self.own[0]["handle_inventory"].update(ONE_WALK)
        del self.own[0]["handle_walk"]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn(self.FAULT + "the plugin's first line has handle_walk", lines)
        self.assertIn(self.FAULT + "the own reader's first line has no handle_walk", lines)

    def test_another_text_is_refused_by_the_loader_in_one_line(self):
        self.own[0]["handle_walk"] = SECRET + " " + ADDRESS
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = run_main(write(folder, "plugin.jsonl", self.plugin), write(folder, "own.jsonl", self.own))
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.count("\n"), 1, err)
        self.assertIn("line 1 has a handle_walk that is not the tool's text", err)
        self.assertNotIn(SECRET, err)
        self.assertNotIn(ADDRESS[2:], err)


class RuleF2(unittest.TestCase):
    """The second walk's counts are set aside. What they change on the plugin's side (its "complete" and its
    capture_gaps) is not: it is a difference, with a line that says whether those counts explain it."""

    def setUp(self):
        self.plugin, self.own = pair()

    def explained_by_a_differing_slot(self):
        """The plugin's second walk saw a slot differ, so its count is not complete and it says so in
        capture_gaps. The own reader, with one walk, finds it complete."""
        self.plugin[0]["handle_inventory"].update(crosscheck_differs=1, complete=False)
        self.plugin[0]["capture_gaps"] = [GAP]

    def test_complete_and_the_gaps_that_differ_only_by_the_second_walk_are_explained_and_still_different(self):
        self.explained_by_a_differing_slot()
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn("rule F2 sets aside the counts only: the files still differ in "
                      "handle_inventory.complete, capture_gaps", lines)
        # In the made-up findings 15 slots agree and 1 was not yielded: one slot the stand-in walk skipped.
        self.assertIn("rule F2: the second walk's counts explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_differs, crosscheck_not_yielded", lines)
        self.assertIn("header keys that differ: capture_gaps, handle_inventory", lines)
        self.assertEqual(lines[-1], "DIFFERENT")

    def test_a_gap_among_others_is_explained_when_the_rest_are_in_the_same_order(self):
        self.explained_by_a_differing_slot()
        self.plugin[0]["capture_gaps"] = ["one", GAP, "two"]
        self.own[0]["capture_gaps"] = ["one", "two"]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_differs, crosscheck_not_yielded", lines)
        self.own[0]["capture_gaps"] = ["two", "one"]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_differs, crosscheck_not_yielded", lines)

    def test_a_complete_that_differs_with_no_second_walk_count_is_not_explained(self):
        self.plugin[0]["handle_inventory"].update(crosscheck_not_yielded=0)
        self.own[0]["handle_inventory"].update(complete=False)
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn("rule F2 sets aside the counts only: the files still differ in handle_inventory.complete", lines)
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree", lines)
        # A count of agreement cannot make the plugin's count incomplete, even where all else fits.
        self.own[0]["handle_inventory"].update(complete=True)
        self.plugin[0]["handle_inventory"].update(complete=False)
        self.plugin[0]["capture_gaps"] = [GAP]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree", lines)
        # With no count at all that is not 0, none is named.
        self.plugin[0]["handle_inventory"].update(crosscheck_agree=0)
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: none", lines)

    def test_an_own_complete_that_the_plugins_counts_without_the_second_walk_do_not_give_is_not_explained(self):
        # The plugin's counts without its second walk say complete (nothing unreadable, nothing untyped); the
        # own reader says not complete. A second walk can only take "complete" away, so it cannot explain this.
        self.own[0]["handle_inventory"].update(complete=False)
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_not_yielded", lines)
        # Nor when the plugin's own counts say not complete even without the second walk.
        self.explained_by_a_differing_slot()
        self.plugin[0]["handle_inventory"].update(untyped=1)
        self.own[0]["handle_inventory"].update(complete=True)
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_differs, crosscheck_not_yielded", lines)

    def test_gaps_that_differ_while_complete_agrees_are_not_explained(self):
        self.own[0]["capture_gaps"] = ["2 programs could not be read at all and appear nowhere below"]
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn("rule F2 sets aside the counts only: the files still differ in capture_gaps", lines)
        self.assertIn("rule F2: the second walk's counts do not explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_not_yielded", lines)

    def test_only_the_two_counts_the_tool_reads_for_complete_can_explain_it(self):
        # tpwaits/collect.py makes "complete" false from crosscheck_volatility_only and crosscheck_differs
        # alone. A slot not yielded, or yielded with no type, leaves it as it is.
        for key in ("crosscheck_not_yielded", "crosscheck_yielded_untyped"):
            self.plugin, self.own = pair()
            self.plugin[0]["handle_inventory"].update({key: 3, "complete": False})
            self.plugin[0]["capture_gaps"] = [GAP]
            lines = check.compare_findings(self.plugin, self.own)[1]
            self.assertIn("rule F2: the second walk's counts do not explain it",
                          line_starting(lines, "rule F2: the second walk"), key)
        self.plugin, self.own = pair()
        self.plugin[0]["handle_inventory"].update(crosscheck_volatility_only=1, complete=False)
        self.plugin[0]["capture_gaps"] = [GAP]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts explain it; not 0 in the plugin's file: "
                      "crosscheck_agree, crosscheck_not_yielded, crosscheck_volatility_only", lines)

    def test_the_one_entry_more_must_be_the_tools_handle_count_gap(self):
        self.explained_by_a_differing_slot()
        self.plugin[0]["capture_gaps"] = ["3 programs could not be read at all and appear nowhere below"]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it",
                      line_starting(lines, "rule F2: the second walk"))
        # The own reader's count is complete, so its file cannot hold that gap already.
        self.plugin[0]["capture_gaps"] = [GAP, GAP]
        self.own[0]["capture_gaps"] = [GAP]
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2: the second walk's counts do not explain it",
                      line_starting(lines, "rule F2: the second walk"))

    def test_it_is_explained_only_when_the_plugin_says_not_complete_and_the_own_reader_complete(self):
        self.explained_by_a_differing_slot()
        self.plugin[0]["handle_inventory"]["complete"] = True       # only the gaps differ now
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2 sets aside the counts only: the files still differ in capture_gaps", lines)
        self.assertIn("rule F2: the second walk's counts do not explain it",
                      line_starting(lines, "rule F2: the second walk"))
        self.plugin[0]["handle_inventory"]["complete"] = False
        self.own[0]["handle_inventory"]["complete"] = False         # again only the gaps differ
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rule F2 sets aside the counts only: the files still differ in capture_gaps", lines)
        self.assertIn("rule F2: the second walk's counts do not explain it",
                      line_starting(lines, "rule F2: the second walk"))

    def test_the_gap_text_is_the_tools(self):
        with open(os.path.join(ROOT, "tpwaits", "report.py"), encoding="utf-8") as stream:
            self.assertIn(json.dumps(check.HANDLE_COUNT_GAP), stream.read())
        self.assertEqual(check.HANDLE_COUNT_GAP, GAP)

    def test_an_own_reader_that_claims_a_second_walk_is_a_fault(self):
        # A reader with one walk writes 0 for every count of a second walk but crosscheck_unavailable. The
        # same counts on both sides would be set aside and say SAME; rule F2 says the fault instead.
        for key in ("crosscheck_differs", "crosscheck_agree", "crosscheck_" + SECRET):
            self.plugin, self.own = pair()
            self.plugin[0]["handle_inventory"][key] = 7
            self.own[0]["handle_inventory"][key] = 7
            same, lines = check.compare_findings(self.plugin, self.own)
            self.assertFalse(same, key)
            self.assertIn("rule F2: not as the readers write it: the own reader's handle_inventory has 1 count "
                          "of a second walk that is not 0", lines)
            self.assertEqual(lines[-1], "DIFFERENT")
            self.assertNotIn(SECRET, "\n".join(lines))
        # crosscheck_unavailable is the one count the own reader writes, and it is not a fault.
        self.plugin, self.own = pair()
        self.assertTrue(check.compare_findings(self.plugin, self.own)[0])
        self.own[0]["handle_inventory"].update(crosscheck_differs=2, crosscheck_agree="x")
        self.assertIn("rule F2: not as the readers write it: the own reader's handle_inventory has 2 counts "
                      "of a second walk that are not 0", check.compare_findings(self.plugin, self.own)[1])

    def test_an_own_reader_holds_the_second_walks_keys_as_the_reader_writes_them(self):
        # The own reader writes all six keys once it has read one handle table, and none when it read none
        # (tpwaits/handletable.py, inventory(); tpwaits/collect.py adds them table by table). A file with
        # only some of them, or none beside a table that was read, is not the reader's. Rule F2 takes the
        # keys off both sides, so without this check such a file would say SAME.
        start = "rule F2: not as the readers write it: the own reader's handle_inventory holds "
        for gone, held in ((list(ONE_WALK), 0), (["crosscheck_unavailable"], 5), (["crosscheck_differs"], 5)):
            plugin, own = pair()
            for key in gone:
                del own[0]["handle_inventory"][key]
            same, lines = check.compare_findings(plugin, own)
            self.assertFalse(same, gone)
            self.assertIn(start + "%d of the second walk's 6 keys and 0 others of that form; a reader that read a "
                          "handle table holds all of them and no other" % held, lines)
            self.assertEqual(lines[-1], "DIFFERENT")
        # A key of that form that is not the tool's is not one the reader writes, even at 0. Counted, not named.
        plugin, own = pair()
        own[0]["handle_inventory"]["crosscheck_" + SECRET] = 0
        same, lines = check.compare_findings(plugin, own)
        self.assertFalse(same)
        self.assertIn(start + "6 of the second walk's 6 keys and 1 other of that form; a reader that read a "
                      "handle table holds all of them and no other", lines)
        self.assertNotIn(SECRET, "\n".join(lines))
        # No handle table read: the reader writes none of the keys, with the count of tables at 0 or not there.
        for tables in (0, None):
            plugin, own = pair()
            for records in (plugin, own):
                inventory = records[0]["handle_inventory"]
                for key in [key for key in inventory if key.startswith("crosscheck_")]:
                    del inventory[key]
                if tables is None:
                    del inventory["tables_read"]
                else:
                    inventory["tables_read"] = tables
            same, lines = check.compare_findings(plugin, own)
            self.assertTrue(same, lines)
            # ... and there the six keys are what the reader does not write.
            own[0]["handle_inventory"].update(ONE_WALK)
            same, lines = check.compare_findings(plugin, own)
            self.assertFalse(same)
            self.assertIn(start + "6 of the second walk's 6 keys and 0 others of that form; a reader that read no "
                          "handle table holds none", lines)

    def test_a_value_written_as_another_type_is_a_difference(self):
        self.own[0]["handle_inventory"]["complete"] = 1
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn("rule F2 sets aside the counts only: the files still differ in handle_inventory.complete", lines)

    def test_a_handle_inventory_that_is_not_an_object_is_left_to_the_comparison(self):
        self.own[0]["handle_inventory"] = [SECRET]
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertEqual(line_starting(lines, "rule F2: the second"),
                         "rule F2: the second handle walk's counts taken off handle_inventory: plugin 6, own 0")
        self.assertIn("header keys that differ: handle_inventory", lines)

    def test_an_odd_key_of_the_second_walks_form_is_counted_not_named(self):
        # Only the second walk's own keys are named, however plain another key looks.
        self.plugin[0]["handle_inventory"]["crosscheck_" + SECRET] = 5
        self.plugin[0]["handle_inventory"]["crosscheck_" + ADDRESS] = 5
        self.plugin[0]["handle_inventory"]["complete"] = False
        text = "\n".join(check.compare_findings(self.plugin, self.own)[1])
        self.assertIn("not 0 in the plugin's file: crosscheck_agree, crosscheck_not_yielded, and 2 keys that are not the tool's", text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(ADDRESS[2:], text)


class WhatElseDiffers(unittest.TestCase):
    def setUp(self):
        self.plugin, self.own = pair()

    def test_the_counts_of_a_difference_by_part(self):
        own_rows = rows(self.own)
        own_rows[0]["sentence"] += "."
        own_rows[0]["status"] = "other"
        own_rows[1]["sentence"] += "."
        own_rows[2][SECRET + "_part"] = SECRET
        self.own.remove(own_rows[3])
        self.own[1]["statement"] = "other"
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertEqual(lines[-7:], [
            "header keys that differ: none",
            "program lines that differ: 1",
            "rows only in the plugin's file: 1 | only in the own reader's: 0",
            "rows that differ: 3; by field: ? 1, sentence 2, status 1",
            # Taking a row out moves every line after it, so the lines are no longer the same ones in order.
            "the same lines in the same order, by kind and id: no",
            # The program's line, every pair of rows from the first changed one on (16 pairs: the own file
            # has one row less), and the one line the plugin's file has past the end of the own reader's.
            "lines that differ at the same place: %d" % (1 + (len(own_rows) - 1) + 1),
            "DIFFERENT"])
        self.assertNotIn(SECRET, "\n".join(lines))

    def test_rows_in_another_order_are_said(self):
        place = [i for i, r in enumerate(self.own) if r["record"] == "finding"]
        self.own[place[0]], self.own[place[1]] = self.own[place[1]], self.own[place[0]]
        same, lines = check.compare_findings(self.plugin, self.own)
        self.assertFalse(same)
        self.assertIn("rows that differ: 0; by field: none", lines)
        self.assertIn("the same lines in the same order, by kind and id: no", lines)
        self.assertIn("lines that differ at the same place: 2", lines)

    def test_an_extra_program_line_is_counted(self):
        self.own.append(dict(self.own[1], pid=99))
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("program lines that differ: 1", lines)
        self.assertIn("lines that differ at the same place: 1", lines)

    def test_a_header_key_that_is_not_the_tools_is_counted_not_named(self):
        self.own[0][SECRET + ADDRESS] = 1
        self.own[0]["capture_taken"] = SECRET
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("header keys that differ: capture_taken, and 1 key that is not one of the tool's", lines)
        self.assertNotIn(SECRET, "\n".join(lines))

    def test_values_are_the_same_only_when_written_the_same(self):
        rows(self.own)[0]["process"]["pid"] = float(rows(self.own)[0]["process"]["pid"])
        lines = check.compare_findings(self.plugin, self.own)[1]
        self.assertIn("rows that differ: 1; by field: process 1", lines)


class TheScript(unittest.TestCase):
    def test_the_exit_codes(self):
        plugin, own = pair()
        other = copy.deepcopy(own)
        rows(other)[0]["sentence"] += "."
        with tempfile.TemporaryDirectory() as folder:
            first, second = write(folder, "plugin.jsonl", plugin), write(folder, "own.jsonl", own)
            third = write(folder, "other.jsonl", other)
            broken = os.path.join(folder, "broken.jsonl")
            with open(broken, "w", encoding="utf-8") as stream:
                stream.write('{"record": "process"}\n')
            code, out, _ = run_main(first, second)
            self.assertEqual(code, 0)
            self.assertEqual(out.splitlines()[-1], "SAME")
            code, out, _ = run_main(first, third)
            self.assertEqual(code, 1)
            self.assertEqual(out.splitlines()[-1], "DIFFERENT")
            for argv in ((first, broken), (broken, second), (first, os.path.join(folder, "missing.jsonl")),
                         (first, folder)):
                code, out, err = run_main(*argv)
                self.assertEqual((code, out), (2, ""), argv)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertTrue(err.startswith("could not read "), err)

    def test_a_fault_of_the_scripts_own_is_said_in_one_line_with_exit_code_2(self):
        plugin, own = pair()
        with tempfile.TemporaryDirectory() as folder:
            paths = write(folder, "plugin.jsonl", plugin), write(folder, "own.jsonl", own)
            kept = check.compare_findings

            def broken(plugin, own):
                raise KeyError(SECRET)
            check.compare_findings = broken
            try:
                code, out, err = run_main(*paths)
            finally:
                check.compare_findings = kept
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "could not check: a file is not in a shape this script foresaw\n")

    def test_the_records_given_are_not_changed(self):
        plugin, own = pair()
        before = json.dumps([plugin, own], sort_keys=True)
        check.compare_findings(plugin, own)
        self.assertEqual(json.dumps([plugin, own], sort_keys=True), before)


if __name__ == "__main__":
    unittest.main()
