#!/usr/bin/env python3
"""The lab's comparer of the two readers' facts (lab/own_vs_plugin.py). Run: python3 -I tests/test_own_vs_plugin.py

Every rule is run on hand-written pairs: a plugin file and an own-reader file that differ exactly where the
build plan says the two readers differ (design/OWN-READER.md, section 3, rules N1 and N3 to N7, and section 9,
A1 and A10). The expected counts are worked out from the hand-written lines, never by running the comparer
and copying what it said.
"""
import contextlib
import copy
import hashlib
import hmac
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end                          # noqa: E402
import test_plugin as made                                  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "lab"))
import facts_survey                                         # noqa: E402
import own_vs_plugin as check                               # noqa: E402
import same_facts                                           # noqa: E402

READER = "tpwaits 0.8.0"
PLUGIN_SOURCE = "raw table walk, Volatility walk as cross-check"
OWN_SOURCE = "raw table walk, no second walk"
NOT_FOUND = "no 64-bit program's ntdll.dll was found"
SECRET = "SECRETzq"                                         # stands for memory a facts file holds
ADDRESS = "0x7ff812345678"                                  # an address no output may show
COMMIT = "abc1234"                                          # the commit both made-up runs were made at
CROSSCHECK_KEYS = ("crosscheck_agree", "crosscheck_not_yielded", "crosscheck_yielded_untyped", "crosscheck_differs",
                   "crosscheck_volatility_only", "crosscheck_unavailable")


def meta(source, why):
    return {"kind": "meta", "format": 4, "reader": READER, "address_mask": "0xffffffffffff",
            "layer_address_mask": "0xffffffffffff", "build": {"pdb_guid": "AB", "pdb_age": 1}, "offsets": {},
            "user_window": 768, "handle_source": source, "types_known": 60, "cookie_found": True,
            "capture_taken": "paused", "interrupt_time": None, "system_time": None,
            "ntdll": {"state": "not_read", "why": why}}


def proc(pid, name="x.exe"):
    return {"kind": "proc", "pid": pid, "name": name, "eprocess": "0xd88100f00000", "wow64": False, "exited": False}


def handle(h, obj, source="raw", pid=4):
    return {"kind": "handle", "pid": pid, "h": h, "type": "Event", "obj": obj, "access": "0x1f0003", "source": source}


def untyped(volatility):
    return {"kind": "handle_untyped", "pid": 4, "h": "0x8", "low": "0x1", "header": "0xb0", "type_byte_stored": 0,
            "header_readable": True, "volatility": volatility}


def inventory(handles, crosscheck, complete):
    totals = {"kind": "inventory", "slots": 512, "in_use": 2, "free": 510, "pages_unreadable": 0, "handles": handles,
              "untyped": 1, "tables_read": 2, "tables_not_read": 1, "processes": 3, "complete": complete}
    totals.update(zip(CROSSCHECK_KEYS, crosscheck))
    return totals


def pair():
    """(plugin, own): one program with a raw handle, an untyped one that only Volatility typed, a program whose
    handle table was not read, one whose second walk failed, and an error in each kind that carries one."""
    plugin = with_end([
        meta(PLUGIN_SOURCE, "ModuleNotFoundError(\"No module named 'pefile'\")"),
        proc(4),
        untyped({"type": "Event", "obj": "0xb0"}),
        {"kind": "handle_crosscheck", "pid": 4, "h": "0x4", "check": "not_yielded", "type": "Event", "obj": "0xa0",
         "type_byte_stored": 1, "volatility": None},
        handle("0x4", "0xa0"), handle("0x8", "0xb0", source="volatility"),
        proc(8), {"kind": "handle_error", "pid": 8, "error": "handle table not read: InvalidAddressException(1)"},
        proc(12), {"kind": "crosscheck_error", "pid": 12, "error": "PagedInvalidAddressException(2)"},
        inventory(2, (0, 1, 0, 0, 0, 0), False),
        {"kind": "umem_error", "pid": 4, "error": "RuntimeError('layer')"},
        {"kind": "vad_error", "pid": 4, "error": "AttributeError('x')"}])
    own = with_end([
        meta(OWN_SOURCE, "not in the capture: _PEB.Ldr at 0x7ff600001000"),
        proc(4),
        untyped(None),
        handle("0x4", "0xa0"),
        proc(8), {"kind": "handle_error", "pid": 8, "error": "handle table not read: not in the capture: _HANDLE_TABLE.TableCode at 0x0"},
        proc(12),
        inventory(1, (0, 0, 0, 0, 0, 1), False),
        {"kind": "umem_error", "pid": 4, "error": "not in the capture: _EPROCESS.Pcb at 0xd88100f00000"},
        {"kind": "vad_error", "pid": 4, "error": "not in the capture: _MMVAD.Core at 0x1"}])
    return plugin, own


def keyed_hash(data):
    """The short hash of A10 as its definition gives it: 12 hex digits of HMAC-SHA256 under the run's key."""
    return hmac.new(facts_survey.RUN_KEY, data, hashlib.sha256).hexdigest()[:12]


def compare(plugin, own, **options):
    """check.compare_readers with both runs said to be made at COMMIT, unless a test gives the commits."""
    options.setdefault("plugin_commit", COMMIT)
    options.setdefault("own_commit", COMMIT)
    return check.compare_readers(plugin, own, **options)


def rule_line(lines, name):
    found = [line for line in lines if line.startswith("rule %s:" % name)]
    if len(found) != 1:
        raise AssertionError("%d lines for rule %s in:\n%s" % (len(found), name, "\n".join(lines)))
    return found[0]


def kind_line(lines, kind):
    found = [line for line in lines if line.startswith("kind %s:" % kind)]
    if len(found) != 1:
        raise AssertionError("%d lines for kind %s in:\n%s" % (len(found), kind, "\n".join(lines)))
    return found[0]


def changed(records, test, **fields):
    """The records with `fields` set on the first line `test` accepts."""
    records = copy.deepcopy(records)
    next(record for record in records if test(record)).update(fields)
    return records


class TheRules(unittest.TestCase):
    def setUp(self):
        self.plugin, self.own = pair()

    def test_the_named_differences_alone_give_same_and_every_rule_prints_its_count(self):
        verdict, lines = compare(self.plugin, self.own)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertEqual(lines[-1], "SAME: every other line is what the earlier reader wrote")
        self.assertEqual(rule_line(lines, "N1"), "rule N1: meta.handle_source taken off: plugin 1, own 1")
        self.assertEqual(rule_line(lines, "N3"), "rule N3: kinds handed to compare as changed: "
                                                 "handle_crosscheck, crosscheck_error; lines: plugin 2, own 0")
        self.assertEqual(rule_line(lines, "N4"), "rule N4: handle lines of source volatility removed: plugin 1, own 0; "
                                                 "end.records.handle and inventory.handles lowered by 1 and 0")
        self.assertEqual(rule_line(lines, "N5"), "rule N5: handle_untyped.volatility set to null: plugin 1, own 0")
        self.assertEqual(rule_line(lines, "N6"), "rule N6: cross-check keys taken off inventory: plugin 6, own 6; "
                                                 "complete recomputed; old values that differ: plugin 0, own 0")
        self.assertEqual(rule_line(lines, "N7"), "rule N7: error texts with their repr part replaced: plugin 4, own 4")

    def test_each_rule_is_needed_for_the_pair(self):
        for rule in check.RULES:
            verdict, lines = compare(self.plugin, self.own, off=(rule.name,))
            self.assertFalse(verdict, "with %s off:\n%s" % (rule.name, "\n".join(lines)))
            self.assertEqual(rule_line(lines, rule.name), "rule %s: off" % rule.name)

    def test_the_end_line_and_the_inventory_are_same_after_the_rules(self):
        """A1: the removed handle lines are taken off the end line's count and the inventory's on both sides."""
        lines = compare(self.plugin, self.own)[1]
        self.assertTrue(kind_line(lines, "inventory").endswith("by position SAME, as a set SAME"), lines)
        self.assertEqual(kind_line(lines, "end"), "kind end: counts that differ: none")
        # One more raw handle on the own side, counted in its end line and its inventory: a real difference.
        own = changed(self.own, lambda r: r["kind"] == "inventory", handles=2)
        own = with_end(own[:4] + [handle("0xc", "0xc0")] + own[4:])
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict)
        self.assertIn("by position DIFFERENT", kind_line(lines, "inventory"))
        self.assertEqual(kind_line(lines, "end"), "kind end: counts that differ: handle (plugin 1, own 2)")

    def test_a_volatility_handle_removed_from_a_file_with_no_inventory_line_is_refused(self):
        plugin = with_end([r for r in self.plugin if r["kind"] not in ("inventory", "end")])
        with self.assertRaises(check.Refused) as raised:
            compare(plugin, self.own)
        self.assertIn("N4", str(raised.exception))

    def test_complete_is_recomputed_without_the_cross_check_and_a_changed_value_is_counted(self):
        plugin = changed(self.plugin, lambda r: r["kind"] == "inventory", untyped=0, tables_not_read=0,
                         crosscheck_differs=1, complete=False)
        own = changed(self.own, lambda r: r["kind"] == "inventory", untyped=0, tables_not_read=0, complete=True)
        verdict, lines = compare(plugin, own)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertEqual(rule_line(lines, "N6"), "rule N6: cross-check keys taken off inventory: plugin 6, own 6; "
                                                 "complete recomputed; old values that differ: plugin 1, own 0")
        # The keys that decide "complete" without the cross-check still count.
        own = changed(own, lambda r: r["kind"] == "inventory", pages_unreadable=1, complete=False)
        self.assertFalse(compare(plugin, own)[0])

    def test_a_real_difference_outside_every_rule_is_still_different(self):
        for test, fields in ((lambda r: r["kind"] == "handle" and r["source"] == "raw", {"type": "Mutant"}),
                             (lambda r: r["kind"] == "proc", {"name": "y.exe"}),
                             (lambda r: r["kind"] == "meta", {"types_known": 61}),
                             (lambda r: r["kind"] == "handle_untyped", {"type_byte_stored": 2})):
            verdict, lines = compare(self.plugin, changed(self.own, test, **fields))
            self.assertFalse(verdict, fields)
            self.assertTrue(lines[-1].startswith("DIFFERENT"))

    def test_a_file_whose_only_handles_are_volatilitys_keeps_no_handle_count_on_its_end_line(self):
        """The reader writes no count for a kind it wrote no line of, so N4 takes the count off, not to 0."""
        plugin = [r for r in self.plugin if not (r["kind"] == "handle" and r["source"] == "raw")]
        plugin = with_end(changed(plugin, lambda r: r["kind"] == "inventory", handles=1))
        own = [r for r in self.own if r["kind"] != "handle"]
        own = with_end(changed(own, lambda r: r["kind"] == "inventory", handles=0))
        verdict, lines = compare(plugin, own)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertEqual(kind_line(lines, "end"), "kind end: counts that differ: none")

    def test_an_old_complete_written_as_1_is_counted_as_a_changed_value(self):
        plugin = changed(self.plugin, lambda r: r["kind"] == "inventory", untyped=0, tables_not_read=0, complete=1)
        own = changed(self.own, lambda r: r["kind"] == "inventory", untyped=0, tables_not_read=0, complete=True)
        verdict, lines = compare(plugin, own)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertTrue(rule_line(lines, "N6").endswith("old values that differ: plugin 1, own 0"))

    def test_the_handle_error_prefix_is_kept_so_a_changed_prefix_is_different(self):
        own = changed(self.own, lambda r: r["kind"] == "handle_error", error="handle table unreadable: x")
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict)
        self.assertIn("by position DIFFERENT", kind_line(lines, "handle_error"))
        plugin = changed(self.plugin, lambda r: r["kind"] == "handle_error",
                         error="process not read, its handles are missing: X")
        self.assertFalse(compare(plugin, self.own)[0])          # the two prefixes are not one

    def test_ntdll_why_is_rewritten_only_when_both_are_not_read_and_fixed_words_are_kept(self):
        read = {"state": "read", "base": "0x7ff900000000", "pdb_guid": "AB", "pdb_age": 1, "pdb_name": "ntdll.pdb"}
        own = changed(self.own, lambda r: r["kind"] == "meta", ntdll=read)
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict)
        self.assertEqual(rule_line(lines, "N7"), "rule N7: error texts with their repr part replaced: plugin 3, own 3")
        # "Not found" is a finding in plain words, not an error's repr: it must still match the other side.
        own = changed(self.own, lambda r: r["kind"] == "meta", ntdll={"state": "not_read", "why": NOT_FOUND})
        self.assertFalse(compare(self.plugin, own)[0])
        plugin = changed(self.plugin, lambda r: r["kind"] == "meta", ntdll={"state": "not_read", "why": NOT_FOUND})
        self.assertTrue(compare(plugin, own)[0])
        # A text with fixed words and a repr part keeps the words.
        prefix = "the debug record was not understood: "
        plugin = changed(self.plugin, lambda r: r["kind"] == "meta", ntdll={"state": "not_read", "why": prefix + "(1,)"})
        own = changed(self.own, lambda r: r["kind"] == "meta", ntdll={"state": "not_read", "why": prefix + "(2,)"})
        self.assertTrue(compare(plugin, own)[0])
        self.assertFalse(compare(plugin, self.own)[0])


class WhatTheOwnFileMustNotHold(unittest.TestCase):
    """N1 and N3 to N6 rewrite both files, so that the end line and the inventory still add up (A1). But they
    name what only the plugin writes: the same thing in the own reader's file is the own reader's fault, and
    gives DIFFERENT, with the rule's line saying how many places hold it."""

    FAULT = "DIFFERENT: the own reader's file holds what only the plugin writes, by rule: "

    def setUp(self):
        self.plugin, self.own = pair()

    def assert_fault(self, own, rule, count):
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict, "\n".join(lines))
        self.assertTrue(rule_line(lines, rule).endswith("; not allowed in the own file: %d" % count), lines)
        self.assertEqual(lines[-1], self.FAULT + "%s %d" % (rule, count))

    def test_the_pair_itself_holds_nothing_the_own_file_must_not(self):
        verdict, lines = compare(self.plugin, self.own)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertFalse([line for line in lines if "not allowed in the own file" in line])

    def test_an_own_file_without_its_handle_source_text(self):
        own = copy.deepcopy(self.own)
        del own[0]["handle_source"]
        self.assert_fault(own, "N1", 1)

    def test_an_own_file_with_a_line_of_the_second_walk(self):
        own = with_end(self.own[:-1] + [{"kind": "crosscheck_error", "pid": 12, "error": "x"},
                                        {"kind": "handle_crosscheck", "pid": 4, "h": "0x4", "check": "differs"}])
        self.assert_fault(own, "N3", 2)

    def test_an_own_file_with_a_handle_only_volatility_supplied(self):
        own = changed(self.own, lambda r: r["kind"] == "inventory", handles=2)
        own = with_end(own[:4] + [handle("0x8", "0xb0", source="volatility")] + own[4:])
        verdict, lines = compare(self.plugin, own)
        self.assertIn("plugin 1, own 1; end.records.handle and inventory.handles lowered by 1 and 1",
                      rule_line(lines, "N4"))
        self.assert_fault(own, "N4", 1)

    def test_an_own_file_with_volatilitys_reading_of_an_untyped_entry(self):
        own = changed(self.own, lambda r: r["kind"] == "handle_untyped", volatility={"type": "Mutant", "obj": "0xb0"})
        self.assert_fault(own, "N5", 1)

    def test_an_own_untyped_line_without_the_volatility_key_is_not_given_one(self):
        own = copy.deepcopy(self.own)
        del next(r for r in own if r["kind"] == "handle_untyped")["volatility"]
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict)
        self.assertIn("volatility (only in the plugin file)", kind_line(lines, "handle_untyped"))

    def test_an_own_inventory_with_a_count_from_the_second_walk(self):
        own = changed(self.own, lambda r: r["kind"] == "inventory", crosscheck_differs=5)
        self.assert_fault(own, "N6", 1)

    def test_an_own_inventory_whose_complete_disagrees_with_its_own_counts(self):
        # tables_not_read is 1 in the pair, so the own reader's rule gives false; it wrote true.
        own = changed(self.own, lambda r: r["kind"] == "inventory", complete=True)
        self.assert_fault(own, "N6", 1)

    def test_each_fault_is_named_with_the_others(self):
        own = changed(self.own, lambda r: r["kind"] == "inventory", complete=True)
        own = changed(own, lambda r: r["kind"] == "handle_untyped", volatility={"type": "Event", "obj": "0xb0"})
        verdict, lines = compare(self.plugin, own)
        self.assertFalse(verdict)
        self.assertEqual(lines[-1], self.FAULT + "N5 1, N6 1")


class JsonTypes(unittest.TestCase):
    """Python's == takes true for 1 and 1.0 for 1; JSON does not. The own reader must write the same types."""

    def test_a_value_of_another_json_type_is_different(self):
        plugin, own = pair()
        for fields in ({"wow64": 0, "exited": 0.0}, {"pid": 4.0}, {"exited": 0}):
            verdict, lines = compare(plugin, changed(own, lambda r: r["kind"] == "proc", **fields))
            self.assertFalse(verdict, fields)
            self.assertIn("by position DIFFERENT, as a set DIFFERENT; first difference: line 1 of this kind",
                          kind_line(lines, "proc"))
            self.assertEqual(lines[-1], 'DIFFERENT: lines that differ, by kind: {"proc": 1}')

    def test_the_type_of_a_differing_value_is_named(self):
        plugin, own = pair()
        line = kind_line(compare(plugin, changed(own, lambda r: r["kind"] == "proc", wow64=0))[1], "proc")
        self.assertIn("fields: wow64 (plugin false; own a number)", line)
        line = kind_line(compare(plugin, changed(own, lambda r: r["kind"] == "proc", pid=4.0))[1], "proc")
        self.assertIn("fields: pid (plugin a number; own a fractional number)", line)


class Kinds(unittest.TestCase):
    def setUp(self):
        self.plugin, self.own = pair()

    def test_kinds_sets_every_other_kind_aside_the_end_line_included(self):
        own = with_end(self.own[:-1] + [{"kind": "vad", "pid": 4, "start": "0x10000", "end": "0x10fff", "file": None,
                                         "private": True, "code": None}])
        self.assertFalse(compare(self.plugin, own)[0])
        verdict, lines = compare(self.plugin, own, kinds=("meta", "proc", "handle", "inventory"))
        self.assertTrue(verdict, "\n".join(lines))
        self.assertIn("vad", next(line for line in lines if line.startswith("set aside by --kinds:")))
        self.assertEqual(kind_line(lines, "end"), "kind end: counts that differ: none")
        changed_proc = changed(own, lambda r: r["kind"] == "proc", name="y.exe")
        self.assertFalse(compare(self.plugin, changed_proc, kinds=("meta", "proc"))[0])

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaises(check.Refused) as raised:
            compare(self.plugin, self.own, kinds=("proc", "procs"))
        self.assertIn("procs", str(raised.exception))


class Order(unittest.TestCase):
    def test_a_reordered_proc_list_is_different_by_position_and_same_as_a_set(self):
        plugin, own = pair()
        procs = [i for i, r in enumerate(own) if r["kind"] == "proc"]
        own[procs[0]], own[procs[1]] = own[procs[1]], own[procs[0]]
        verdict, lines = compare(plugin, own)
        self.assertFalse(verdict)
        line = kind_line(lines, "proc")
        self.assertIn("plugin 3, own 3, by position DIFFERENT, as a set SAME", line)
        self.assertIn("first difference: line 1 of this kind, pids 4 and 8", line)

    def test_a_missing_line_at_the_end_of_a_kind_is_placed(self):
        plugin, own = pair()
        own = with_end([r for r in own if not (r["kind"] == "proc" and r["pid"] == 12)])
        line = kind_line(compare(plugin, own)[1], "proc")
        self.assertIn("plugin 3, own 2, by position DIFFERENT, as a set DIFFERENT", line)
        self.assertIn("first difference: line 3 of this kind is only in the plugin file", line)


class MoreThanTheFirstDifference(unittest.TestCase):
    """Lab round L3 showed that one known difference can hide whether anything else in its kind differs. So a
    kind that is DIFFERENT by position also gets counts: by position (when both files hold as many lines of
    it) and as a multiset (whenever it is DIFFERENT as a set). The kind's own line is not changed: the counts
    come on lines of their own, just after it, and those do not begin with "kind ", so a reader of an earlier
    round's report finds every old line where it was."""

    def setUp(self):
        self.plugin, self.own = pair()

    def after(self, lines, kind):
        """The lines that follow the kind's own line, up to the next line that is not indented."""
        start = lines.index(kind_line(lines, kind)) + 1
        end = next((i for i in range(start, len(lines)) if not lines[i].startswith("  ")), len(lines))
        return lines[start:end]

    def test_a_kind_that_is_the_same_gets_no_count_lines(self):
        lines = compare(self.plugin, self.own)[1]
        self.assertFalse([line for line in lines if line.startswith("  kind ")], lines)

    def test_lines_that_differ_by_position_are_counted_with_each_field(self):
        own = copy.deepcopy(self.own)
        procs = [r for r in own if r["kind"] == "proc"]
        procs[0].update(name="y.exe", wow64=True)
        procs[2].update(name="z.exe")
        lines = compare(self.plugin, own)[1]
        # The kind's line is what it was, word for word, with the first difference only.
        self.assertTrue(kind_line(lines, "proc").startswith(
            "kind proc: plugin 3, own 3, by position DIFFERENT, as a set DIFFERENT; first difference: line 1 of "
            "this kind, pids 4 and 4; fields: name ("))
        self.assertEqual(self.after(lines, "proc"), [
            "  kind proc, lines that differ by position: 2; by field: name 2, wow64 1",
            "  kind proc, as a multiset, lines only in the plugin file: 2, only in the own file: 2"])

    def test_a_reordered_kind_is_counted_by_position_and_not_as_a_multiset(self):
        own = copy.deepcopy(self.own)
        procs = [i for i, r in enumerate(own) if r["kind"] == "proc"]
        own[procs[0]], own[procs[1]] = own[procs[1]], own[procs[0]]
        lines = compare(self.plugin, own)[1]
        self.assertEqual(self.after(lines, "proc"), ["  kind proc, lines that differ by position: 2; by field: pid 2"])

    def test_a_missing_line_is_counted_as_a_multiset_only(self):
        own = with_end([r for r in self.own if not (r["kind"] == "proc" and r["pid"] == 12)])
        lines = compare(self.plugin, own)[1]
        self.assertEqual(self.after(lines, "proc"),
                         ["  kind proc, as a multiset, lines only in the plugin file: 1, only in the own file: 0"])

    def test_the_multiset_counts_a_line_given_twice(self):
        # The own file holds program 4 twice and no program 12: as many lines, two of them the same.
        own = [proc(4) if r["kind"] == "proc" and r["pid"] == 12 else r for r in self.own]
        lines = compare(self.plugin, with_end(own))[1]
        self.assertEqual(self.after(lines, "proc"), [
            "  kind proc, lines that differ by position: 1; by field: pid 1",
            "  kind proc, as a multiset, lines only in the plugin file: 1, only in the own file: 1"])

    def test_a_field_counts_once_per_line_and_nested_fields_are_named_by_their_path(self):
        plugin = with_end(self.plugin[:-1] + [untyped({"type": "Event", "obj": "0xb0"})])
        own = with_end(self.own[:-1] + [dict(untyped(None), header="0xc0", low="0x2")])
        lines = compare(plugin, own, off=("N5",))[1]
        self.assertEqual(self.after(lines, "handle_untyped"), [
            "  kind handle_untyped, lines that differ by position: 2; by field: header 1, low 1, volatility 2",
            "  kind handle_untyped, as a multiset, lines only in the plugin file: 2, only in the own file: 2"])
        # Inside an object on both sides, the field is named by its path.
        plugin = changed(self.plugin, lambda r: r["kind"] == "handle_untyped", volatility={"type": "Event", "obj": "0xb0"})
        own = changed(self.own, lambda r: r["kind"] == "handle_untyped", volatility={"type": "Mutant", "obj": "0xb0"})
        lines = compare(plugin, own, off=("N5",))[1]
        self.assertEqual(self.after(lines, "handle_untyped")[0],
                         "  kind handle_untyped, lines that differ by position: 1; by field: volatility.type 1")

    def test_a_value_of_another_json_type_is_counted_as_a_difference(self):
        own = changed(self.own, lambda r: r["kind"] == "proc", wow64=0)
        lines = compare(self.plugin, own)[1]
        self.assertEqual(self.after(lines, "proc")[0], "  kind proc, lines that differ by position: 1; by field: wow64 1")

    def test_an_odd_key_is_counted_by_its_hash_and_no_value_is_printed(self):
        odd = SECRET + " " + ADDRESS
        plugin = changed(self.plugin, lambda r: r["kind"] == "proc", name=SECRET + ".exe")
        own = changed(self.own, lambda r: r["kind"] == "proc", **{odd: SECRET, "name": SECRET + ".exf"})
        lines = compare(plugin, own)[1]
        counts = self.after(lines, "proc")
        self.assertEqual(counts[0], "  kind proc, lines that differ by position: 1; by field: <key hash %s> 1, name 1"
                         % keyed_hash(odd.encode()))
        text = "\n".join(counts).lower()
        self.assertNotIn(SECRET.lower(), text)
        self.assertNotIn(ADDRESS[2:], text)

    def test_the_counts_are_found_for_the_largest_kind_of_the_lab_in_linear_time(self):
        """About 20,000 lines in the largest kind of the lab; every one differs, and one is missing."""
        size = 20000
        plugin = with_end([self.plugin[0]] + [proc(pid) for pid in range(size)])
        own = with_end([self.own[0]] + [proc(pid, name="y.exe") for pid in range(size - 1)] + [proc(size)])
        lines = compare(plugin, own, kinds=("meta", "proc"))[1]
        self.assertEqual(self.after(lines, "proc"), [
            "  kind proc, lines that differ by position: %d; by field: name %d, pid 1" % (size, size - 1),
            "  kind proc, as a multiset, lines only in the plugin file: %d, only in the own file: %d" % (size, size)])


class TextForms(unittest.TestCase):
    """A10: a text that differs is shown by its form, never its content."""

    def test_the_form_of_two_texts(self):
        self.assertEqual(check.text_difference("Event", "event"),
                         "lengths 5 and 5, first difference at character 1, case only: yes, NUL: no and no, "
                         "non-ASCII: no and no, replacement character: no and no, hashes %s and %s"
                         % (keyed_hash(b"Event"), keyed_hash(b"event")))
        self.assertTrue(check.text_difference("ab\x00", "ab\ufffd\u00e9").startswith(
            "lengths 3 and 4, first difference at character 3, case only: no, NUL: yes and no, "
            "non-ASCII: no and yes, replacement character: no and yes, hashes "))
        self.assertTrue(check.text_difference("abc", "abcd").startswith("lengths 3 and 4, first difference at character 4,"))
        # Non-ASCII is any code point past 0x7F: U+0080 and U+00E9 count, U+007F does not.
        self.assertIn("NUL: no and no, non-ASCII: no and yes,", check.text_difference("a\x7f", "a\x80"))
        self.assertIn("non-ASCII: no and yes, replacement character: no and no,", check.text_difference("e", "\u00e9"))

    def test_the_hash_is_the_surveys_keyed_hash_and_takes_a_lone_surrogate(self):
        self.assertEqual(check.short_hash("x"), keyed_hash(b"x"))
        self.assertEqual(check.short_hash("\ud800"), keyed_hash(b"\xed\xa0\x80"))

    def test_a_differing_field_is_named_with_its_form(self):
        plugin, own = pair()
        own = changed(own, lambda r: r["kind"] == "proc", name="X.exe")
        line = kind_line(compare(plugin, own)[1], "proc")
        self.assertIn("fields: name (lengths 5 and 5, first difference at character 1, case only: yes", line)

    def test_a_differing_meta_field_is_named_with_its_form(self):
        plugin, own = pair()
        own = changed(own, lambda r: r["kind"] == "meta", build={"pdb_guid": "ab", "pdb_age": 2})
        line = kind_line(compare(plugin, own)[1], "meta")
        # Two numbers that differ are known to differ; a hash would add nothing, so none is printed.
        self.assertIn("build.pdb_age (plugin a number; own a number)", line)
        self.assertIn("build.pdb_guid (lengths 2 and 2, first difference at character 1, case only: yes", line)


class SafeToSendBack(unittest.TestCase):
    def test_no_text_from_memory_and_no_address_reaches_the_output(self):
        plugin, own = pair()
        plugin = changed(plugin, lambda r: r["kind"] == "proc", name=SECRET + ".exe", eprocess=ADDRESS)
        own = changed(own, lambda r: r["kind"] == "proc", name=SECRET + ".exf", eprocess=ADDRESS + "0")
        own = changed(own, lambda r: r["kind"] == "handle", obj=ADDRESS, h=SECRET)
        own = changed(own, lambda r: r["kind"] == "handle_error", error="changed prefix " + SECRET)
        own = changed(own, lambda r: r["kind"] == "meta", reader=SECRET, ntdll={"state": SECRET, "why": SECRET})
        own = changed(own, lambda r: r["kind"] == "meta", build={"pdb_guid": "AB", "pdb_age": 1,
                                                                  SECRET + " " + ADDRESS: {SECRET + " x": 1}})
        own = with_end(own[:-1] + [{"kind": "umem", "pid": 4, "addr": ADDRESS, "hex": SECRET, "holes": []}])
        verdict, lines = compare(plugin, own)
        self.assertFalse(verdict)
        text = "\n".join(lines).lower()
        self.assertNotIn(SECRET.lower(), text)
        self.assertNotIn(ADDRESS[2:], text)


class Rules(unittest.TestCase):
    def test_the_written_rules_and_the_ones_that_wait_for_a_lab_round(self):
        self.assertEqual([rule.name for rule in check.RULES], ["N1", "N3", "N4", "N5", "N6", "N7"])
        self.assertEqual(sorted(check.WAITING, key=lambda name: int(name[1:])), ["N2", "N8", "N9", "N10"])
        plugin, own = pair()
        lines = compare(plugin, own)[1]
        self.assertTrue(rule_line(lines, "N2").startswith("rule N2: not written yet: "))

    def test_a_new_rule_is_added_to_the_list_and_takes_the_place_of_its_waiting_line(self):
        plugin, own = pair()
        own = changed(own, lambda r: r["kind"] == "proc", name="y.exe")

        def names_aside(plugin, own):
            def rewrite(records):
                out = [dict(r, name="<name>") if r["kind"] == "proc" else r for r in records]
                return out, sum(1 for r in records if r["kind"] == "proc")
            (plugin, in_plugin), (own, in_own) = rewrite(plugin), rewrite(own)
            return check.Applied(plugin, own, "proc names set aside: plugin %d, own %d" % (in_plugin, in_own))
        rules = check.RULES + [check.Rule("N8", "a made-up rule for this test", names_aside)]
        verdict, lines = compare(plugin, own, rules=rules)
        self.assertTrue(verdict, "\n".join(lines))
        self.assertEqual(rule_line(lines, "N8"), "rule N8: proc names set aside: plugin 3, own 3")
        self.assertFalse(compare(plugin, own, rules=rules, off=("N8",))[0])

    def test_a_badly_named_or_repeated_rule_is_refused(self):
        def nothing(plugin, own):
            return check.Applied(plugin, own, "nothing")
        for rules in (check.RULES + [check.Rule("N1", "again", nothing)],
                      check.RULES + [check.Rule("X1", "not a rule name", nothing)],
                      check.RULES + [check.Rule("N11", "", nothing)]):
            with self.assertRaises(check.Refused):
                compare(*pair(), rules=rules)

    def test_turning_off_a_rule_that_is_not_written_is_refused(self):
        for name in ("N2", "N99"):
            with self.assertRaises(check.Refused) as raised:
                compare(*pair(), off=(name,))
            self.assertIn(name, str(raised.exception))

    def test_compare_is_same_facts_own_function_not_a_copy(self):
        self.assertIs(check.compare, same_facts.compare)


class OnThePluginsOwnFacts(unittest.TestCase):
    def test_the_plugins_facts_against_themselves_differ_only_by_its_second_walk_and_a_change_is_caught(self):
        kernel, user, proc_ = made.capture(timer=True)
        records = made.run_reader(kernel, user, [proc_])[1]
        verdict, lines = compare(records, copy.deepcopy(records))
        # compare() finds every line the same. But the plugin's file, standing in for the own reader's, holds
        # its second walk: one handle_crosscheck line (Volatility's stand-in walk skips the event's slot), and
        # two cross-check counts that are not 0 (that slot not yielded; the other slots agree).
        self.assertFalse(verdict)
        self.assertEqual(lines[-2:], ["SAME: every other line is what the earlier reader wrote",
                                      "DIFFERENT: the own reader's file holds what only the plugin writes, by rule: "
                                      "N3 1, N6 2"])
        other = changed(records, lambda r: r["kind"] == "packet", read=0x80)
        verdict, lines = compare(records, other)
        self.assertFalse(verdict)
        self.assertIn("by position DIFFERENT", kind_line(lines, "packet"))


class Commits(unittest.TestCase):
    """A19: both runs at one commit, and both commits printed."""

    def setUp(self):
        self.plugin, self.own = pair()

    def refused(self, plugin_commit, own_commit, reason):
        with self.assertRaises(check.Refused) as raised:
            check.compare_readers(self.plugin, self.own, plugin_commit=plugin_commit, own_commit=own_commit)
        self.assertIn(reason, str(raised.exception))

    def test_both_commits_are_printed(self):
        lines = compare(self.plugin, self.own, plugin_commit="abc1234", own_commit="abc1234")[1]
        self.assertIn("commits: plugin abc1234, own abc1234: the same", lines)

    def test_a_short_commit_that_begins_the_long_one_is_the_same_commit(self):
        long = "abc1234" + "0" * 33
        lines = compare(self.plugin, self.own, plugin_commit="abc1234", own_commit=long)[1]
        self.assertIn("commits: plugin abc1234, own %s: the same" % long, lines)

    def test_two_different_commits_are_refused(self):
        self.refused("abc1234", "abc1235", "A19")
        self.refused("abc12345", "abc12346", "A19")

    def test_a_missing_commit_is_refused(self):
        for plugin_commit, own_commit in ((None, None), ("abc1234", None), (None, "abc1234")):
            self.refused(plugin_commit, own_commit, "A19 asks for both commits")

    def test_a_commit_not_in_hex_is_refused(self):
        self.refused("main", "main", "7 to 40 lower-case hex digits")
        self.refused("ABC1234", "ABC1234", "7 to 40 lower-case hex digits")


class TheScript(unittest.TestCase):
    def test_the_exit_codes(self):
        plugin, own = pair()
        commits = ["--plugin-commit", COMMIT, "--own-commit", COMMIT]
        with tempfile.TemporaryDirectory() as folder:
            def write(name, records):
                path = os.path.join(folder, name)
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
                return path
            first, second = write("plugin.jsonl", plugin), write("own.jsonl", own)
            other = write("other.jsonl", changed(own, lambda r: r["kind"] == "proc", name="y.exe"))
            broken = write("broken.jsonl", own[:-1])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main([first, second] + commits), 0)
                self.assertEqual(check.main([first, other] + commits), 1)
                self.assertEqual(check.main([first, second, "--kinds", "meta,proc"] + commits), 0)
                self.assertEqual(check.main([first, other, "--kinds", "meta,handle"] + commits), 0)
                self.assertEqual(check.main([first, second, "--rule-off", "N4"] + commits), 1)
                self.assertEqual(check.main([first, broken] + commits), 2)
                self.assertEqual(check.main([first, second, "--kinds", "procs"] + commits), 2)
                self.assertEqual(check.main([first, second, "--rule-off", "N2"] + commits), 2)
                self.assertEqual(check.main([first, second, "--plugin-commit", "abc1234", "--own-commit", "abc1235"]), 2)
            self.assertIn("refused: the own reader's file: the last line is not the end line", out.getvalue())

    def test_a_run_without_both_commits_is_refused(self):
        """A19: a comparison counts only between fresh runs at one commit, so the commits are not optional."""
        plugin, own = pair()
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, records in (("plugin.jsonl", plugin), ("own.jsonl", own)):
                paths.append(os.path.join(folder, name))
                with open(paths[-1], "w", encoding="utf-8") as stream:
                    stream.write("".join(json.dumps(r) + "\n" for r in records))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main(paths), 2)
                self.assertEqual(check.main(paths + ["--plugin-commit", COMMIT]), 2)
            self.assertEqual(out.getvalue().count("refused: A19 asks for both commits"), 2)

    def test_kinds_that_name_no_kind_are_refused(self):
        plugin, own = pair()
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, records in (("plugin.jsonl", plugin), ("own.jsonl", own)):
                paths.append(os.path.join(folder, name))
                with open(paths[-1], "w", encoding="utf-8") as stream:
                    stream.write("".join(json.dumps(r) + "\n" for r in records))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(check.main(paths + ["--kinds", ",", "--plugin-commit", COMMIT,
                                                     "--own-commit", COMMIT]), 2)
            self.assertIn("refused: --kinds names no kind", out.getvalue())

    def test_a_line_nested_too_deeply_is_refused_not_a_crash(self):
        """Python's == on a line nested this deep overflows the stack; the line is refused before that."""
        deep = 0
        for _ in range(100000):
            deep = [deep]
        plugin = with_end([dict(pair()[0][0], x=deep)])
        with self.assertRaises(check.Refused) as raised:
            compare(plugin, plugin)
        self.assertIn("the plugin's file: line 1 is nested too deeply", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
