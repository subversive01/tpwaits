#!/usr/bin/env python3
"""The lab's survey of facts files (lab/facts_survey.py). Run: python3 -I tests/test_facts_survey.py

Two sources of facts, both made up: what the plugin writes for the made-up capture of tests/test_plugin.py,
and hand-written lines of each form a question has to tell apart. Every expected answer below is worked out
from how the made-up capture is built (tests/test_plugin.py: capture, run_reader) or from the hand-written
lines, never by running the survey and copying what it said.
"""
import contextlib
import hashlib
import hmac
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import ROOT, with_end                          # noqa: E402
import test_plugin as made                                  # noqa: E402
import tpwaits                                            # noqa: E402  the tool's version, as the facts name it

sys.path.insert(0, os.path.join(ROOT, "lab"))
import facts_survey as survey                               # noqa: E402

READER = "tpwaits 0.8.0"
PLUGIN_SOURCE = "raw table walk, Volatility walk as cross-check"
# A text no answer may ever show: it stands for the memory a facts file holds.
SECRET = "SECRETzq"
# An address no answer may ever show, in the 48-bit form the facts use.
ADDRESS = "0x7ff812345678"


def meta(**fields):
    """A first line of format 4 with the fields every question reads."""
    line = {"kind": "meta", "format": 4, "reader": READER, "address_mask": "0xffffffffffff",
            "layer_address_mask": "0xffffffffffff", "build": {}, "offsets": {}, "user_window": 768,
            "handle_source": PLUGIN_SOURCE, "types_known": 60, "cookie_found": True, "capture_taken": "paused",
            "interrupt_time": None, "system_time": None,
            "ntdll": {"state": "not_read", "why": "no 64-bit program's ntdll.dll was found"}}
    line.update(fields)
    return line


def facts(*lines, **meta_fields):
    """A whole facts file: the first line, the given lines, and a correct end line."""
    return with_end([meta(**meta_fields)] + list(lines))


def proc(pid, eprocess="0xd88100f00000", exited=False):
    return {"kind": "proc", "pid": pid, "name": "x.exe", "eprocess": eprocess, "wow64": False, "exited": exited}


def handle(pid, h, kind, obj, source="raw", name=None):
    line = {"kind": "handle", "pid": pid, "h": h, "type": kind, "obj": obj, "access": "0x1f0003", "source": source}
    if name is not None:
        line["name"] = name
    return line


def vad(pid, start, end, code=None, private=False):
    return {"kind": "vad", "pid": pid, "start": start, "end": end, "file": None, "private": private, "code": code}


def answer(lines, start):
    """The one line of the survey that begins with `start`."""
    found = [line for line in lines if line.startswith(start)]
    if len(found) != 1:
        raise AssertionError("%d lines begin with %r in:\n%s" % (len(found), start, "\n".join(lines)))
    return found[0]


class OnThePluginsOwnFacts(unittest.TestCase):
    """The plugin's facts for the made-up capture: one program, pid 1234, twelve waits on one event.

    Read with the older stand-ins for Volatility (bare=True), which give no protection, no ntdll identity, no
    object name, no cookie and no symbol metadata. The answers below are worked out for exactly that capture.
    The class OnThePluginsOwnFactsWithTheFullerStandIns reads the same capture with the stand-ins every other
    test uses.
    """

    @classmethod
    def setUpClass(cls):
        # The older stand-ins find no cookie, so the capture must store the plain type numbers (cookie=None),
        # as run_reader says. With the cookie the capture stores by default, every type byte would read wrong.
        kernel, user, proc_ = made.capture(cookie=None)
        cls.lines = survey.survey(made.run_reader(kernel, user, [proc_], bare=True)[1])

    def test_the_reader_and_the_symbol_identity_that_stand_ins_do_not_give(self):
        self.assertEqual(answer(self.lines, "reader:"), "reader: tpwaits " + tpwaits.__version__)
        # The stand-in context has no symbol metadata, so build holds only the two build reads (both null).
        self.assertEqual(answer(self.lines, "build.pdb_guid:"), "build.pdb_guid: not present")
        self.assertEqual(answer(self.lines, "build.pdb_age:"), "build.pdb_age: not present")
        self.assertEqual(answer(self.lines, "build.pe_version_string:"), "build.pe_version_string: not present")
        # The stand-in Layer has no address_mask, and the plugin writes 0 then.
        self.assertEqual(answer(self.lines, "layer_address_mask:"), "layer_address_mask: 0x0")

    def test_the_offsets_are_the_stand_in_symbols_as_numbers(self):
        self.assertEqual(answer(self.lines, "offsets.kwait_block:"),
                         "offsets.kwait_block: BlockState 17, NotificationQueue 24, Object 32, WaitKey 18, "
                         "WaitListEntry 0, WaitType 16, size 48, source symbols")
        self.assertEqual(answer(self.lines, "offsets.dispatcher_header:"),
                         "offsets.dispatcher_header: SignalState 4, WaitListHead 8, size 24, source symbols")
        self.assertEqual(answer(self.lines, "offsets.object_header:"),
                         "offsets.object_header: Body 48, TypeIndex 24, size 56, source symbols")

    def test_ntdll_is_not_read_without_volatilitys_pdb_helper(self):
        self.assertEqual(answer(self.lines, "ntdll.state:"), "ntdll.state: not_read")
        self.assertEqual(answer(self.lines, "ntdll.pdb_guid:"), "ntdll.pdb_guid: not present")
        self.assertEqual(answer(self.lines, "ntdll.pdb_name:"), "ntdll.pdb_name: not present")

    def test_the_program_and_its_regions(self):
        # eprocess is 0xD88100F00000 + pid: the top 16 bits are clear.
        self.assertEqual(answer(self.lines, "eprocess on proc lines:"),
                         "eprocess on proc lines: 1 in all, 0 with the top 16 bits set, 1 with them clear, 0 in neither form")
        self.assertEqual(answer(self.lines, "proc order:"), "proc order: ascending by pid: yes, ascending by eprocess: yes")
        # Four regions, each ending at start + 0xFFFFF, listed kernel32, ntdll, heap, other: not ascending.
        self.assertEqual(answer(self.lines, "vad ends:"), "vad ends: 4 in all, 0 whose low 12 bits are not 0xfff, 0 not a hex number")
        self.assertEqual(answer(self.lines, "vad starts ascend within a program:"),
                         "vad starts ascend within a program: yes in 0 programs, no in 1, not told in 0")
        # No protection reader under the stand-ins, so every code answer is null.
        self.assertEqual(answer(self.lines, "vad code answers"),
                         "vad code answers (the facts hold no protection value): true 0, false 0, null 4")

    def test_the_handles_and_the_cross_check(self):
        # Slots 1 (event), 2 (port) and 3..14 (twelve packets); Volatility's stand-in walk skips slot 1.
        self.assertEqual(answer(self.lines, "handle lines:"), "handle lines: 14 in all, source raw 14, source volatility 0, with a name 0")
        self.assertEqual(answer(self.lines, "handle_crosscheck by check:"), "handle_crosscheck by check: not_yielded 1")
        self.assertEqual(answer(self.lines, "lines of kind:"),
                         "lines of kind: crosscheck_error 0, handle_error 0, umem_error 0, vad_error 0, reader_note 1")
        self.assertEqual(answer(self.lines, "types_known:"), "types_known: 4, cookie_found: false")
        self.assertEqual(answer(self.lines, "handles only Volatility's walk supplied:"),
                         "handles only Volatility's walk supplied: 0")
        self.assertEqual(answer(self.lines, "reached only through them:"),
                         "reached only through them: objects 0, packets 0, packets not read 0")
        self.assertEqual(answer(self.lines, "inventory.complete:"),
                         "inventory.complete: true, without the cross-check counts: true")
        self.assertEqual(answer(self.lines, "programs marked exited:"),
                         "programs marked exited: 0, with a handle_error line 0, without 0")


class OnThePluginsOwnFactsWithTheFullerStandIns(unittest.TestCase):
    """The same made-up capture, as every other test reads it: the type bytes stored with the made-up cookie,
    and the fuller stand-ins, which find that cookie, give object names and read region protections."""

    @classmethod
    def setUpClass(cls):
        kernel, user, proc_ = made.capture()
        cls.lines = survey.survey(made.run_reader(kernel, user, [proc_])[1])

    def test_the_handles_and_the_cross_check(self):
        # Slots 1 (event), 2 (port) and 3..14 (twelve packets), all found by the reader's own walk. Of their
        # types only Event and IoCompletion are worth naming to the plugin, and the stand-ins give both a
        # name (OBJECT_NAMES): two handles with a name. The first packet has a name too, but its type is not
        # one the plugin names.
        self.assertEqual(answer(self.lines, "handle lines:"), "handle lines: 14 in all, source raw 14, source volatility 0, with a name 2")
        # Volatility's stand-in walk skips slot 1, and decodes every other type with the cookie it found.
        self.assertEqual(answer(self.lines, "handle_crosscheck by check:"), "handle_crosscheck by check: not_yielded 1")
        # The protections are read, so no reader_note says they were not.
        self.assertEqual(answer(self.lines, "lines of kind:"),
                         "lines of kind: crosscheck_error 0, handle_error 0, umem_error 0, vad_error 0, reader_note 0")
        # The type map holds four types (TYPES), and the fuller stand-in finds the cookie (COOKIE).
        self.assertEqual(answer(self.lines, "types_known:"), "types_known: %d, cookie_found: true" % len(made.TYPES))
        self.assertEqual(answer(self.lines, "handles only Volatility's walk supplied:"),
                         "handles only Volatility's walk supplied: 0")
        self.assertEqual(answer(self.lines, "reached only through them:"),
                         "reached only through them: objects 0, packets 0, packets not read 0")
        self.assertEqual(answer(self.lines, "inventory.complete:"),
                         "inventory.complete: true, without the cross-check counts: true")
        self.assertEqual(answer(self.lines, "programs marked exited:"),
                         "programs marked exited: 0, with a handle_error line 0, without 0")


class Forms(unittest.TestCase):
    """Hand-written lines of each form a question has to tell apart."""

    def test_a_guid_is_told_by_its_length_case_dashes_and_braces(self):
        lines = survey.survey(facts(build={"pdb_guid": "D801A9AFC0FB7761380800F708633DEA", "pdb_age": 1,
                                           "pe_version_string": "10.0.20348.1"}))
        self.assertEqual(answer(lines, "build.pdb_guid:"),
                         "build.pdb_guid: text, length 32, hex digits only: yes, case: upper, dashes 0, braces: no")
        self.assertEqual(answer(lines, "build.pdb_age:"), "build.pdb_age: number 1")
        self.assertEqual(answer(lines, "build.pe_version_string:"),
                         "build.pe_version_string: text, length 12, hex digits only: no, case: none, dashes 0, braces: no")
        lines = survey.survey(facts(build={"pdb_guid": "{d801a9af-c0fb-7761-3808-00f708633dea}", "pdb_age": "1",
                                           "pe_version_string": None}))
        self.assertEqual(answer(lines, "build.pdb_guid:"),
                         "build.pdb_guid: text, length 38, hex digits only: no, case: lower, dashes 4, braces: yes")
        self.assertEqual(answer(lines, "build.pdb_age:"),
                         "build.pdb_age: text, length 1, hex digits only: yes, case: none, dashes 0, braces: no")
        self.assertEqual(answer(lines, "build.pe_version_string:"), "build.pe_version_string: null")

    def test_a_number_written_as_a_bool_is_not_called_a_number(self):
        lines = survey.survey(facts(build={"pdb_age": True}))
        self.assertEqual(answer(lines, "build.pdb_age:"), "build.pdb_age: true")

    def test_the_ntdll_identity_by_its_form(self):
        lines = survey.survey(facts(ntdll={"state": "read", "base": "0x7ff900000000", "pdb_age": 1,
                                           "pdb_guid": "0123456789ABCDEF0123456789ABCDEF", "pdb_name": "NTDLL.pdb"}))
        self.assertEqual(answer(lines, "ntdll.state:"), "ntdll.state: read")
        self.assertEqual(answer(lines, "ntdll.pdb_guid:"),
                         "ntdll.pdb_guid: text, length 32, hex digits only: yes, case: upper, dashes 0, braces: no")
        self.assertEqual(answer(lines, "ntdll.pdb_name:"), "ntdll.pdb_name: length 9, is ntdll.pdb ignoring case: yes")
        lines = survey.survey(facts(ntdll={"state": "read", "pdb_name": "other.pdb"}))
        self.assertEqual(answer(lines, "ntdll.pdb_name:"), "ntdll.pdb_name: length 9, is ntdll.pdb ignoring case: no")

    def test_an_unknown_ntdll_state_is_shown_by_its_form_only(self):
        lines = survey.survey(facts(ntdll={"state": SECRET}))
        self.assertTrue(answer(lines, "ntdll.state:").startswith("ntdll.state: text, length 8"))

    def test_eprocess_forms_are_counted(self):
        lines = survey.survey(facts(proc(4, "0xffffa00000100200"), proc(8, "0xa00000100200"), proc(12, "not hex"),
                                    proc(16, None), proc(20, "0x8000a00000100200")))
        self.assertEqual(answer(lines, "eprocess on proc lines:"),
                         "eprocess on proc lines: 5 in all, 1 with the top 16 bits set, 1 with them clear, 3 in neither form")

    def test_the_proc_order_by_pid_and_by_eprocess(self):
        lines = survey.survey(facts(proc(8, "0xa00000100200"), proc(4, "0xa00000100300")))
        self.assertEqual(answer(lines, "proc order:"), "proc order: ascending by pid: no, ascending by eprocess: yes")
        lines = survey.survey(facts(proc(4, "0xa00000100300"), proc(8, "0xa00000100200")))
        self.assertEqual(answer(lines, "proc order:"), "proc order: ascending by pid: yes, ascending by eprocess: no")
        lines = survey.survey(facts(proc(4, "0xa00000100300"), proc(8, None)))
        self.assertEqual(answer(lines, "proc order:"), "proc order: ascending by pid: yes, ascending by eprocess: not told")

    def test_a_start_that_is_not_a_hex_number_leaves_the_order_not_told(self):
        lines = survey.survey(facts(vad(4, "0x10000", "0x10fff"), vad(4, "0x1000O", "0x10fff"), vad(8, "0x1", None)))
        self.assertEqual(answer(lines, "vad starts ascend within a program:"),
                         "vad starts ascend within a program: yes in 1 programs, no in 0, not told in 1")
        self.assertEqual(answer(lines, "vad ends:"), "vad ends: 3 in all, 0 whose low 12 bits are not 0xfff, 1 not a hex number")

    def test_vad_ends_and_the_order_of_starts_within_each_program(self):
        lines = survey.survey(facts(vad(4, "0x10000", "0x10fff"), vad(4, "0x20000", "0x21000"),
                                    vad(8, "0x30000", "0x30fff", code=True), vad(8, "0x10000", "0x10fff", code=False)))
        self.assertEqual(answer(lines, "vad ends:"), "vad ends: 4 in all, 1 whose low 12 bits are not 0xfff, 0 not a hex number")
        self.assertEqual(answer(lines, "vad starts ascend within a program:"),
                         "vad starts ascend within a program: yes in 1 programs, no in 1, not told in 0")
        self.assertEqual(answer(lines, "vad code answers"),
                         "vad code answers (the facts hold no protection value): true 1, false 1, null 2")

    # One tree of seven regions, by the start of each (in units of 0x10000):
    #            50
    #        30      70
    #      20  40  60  80
    WALKS = {"parent then left then right": (50, 30, 20, 40, 70, 60, 80),
             "parent then right then left": (50, 70, 80, 60, 30, 40, 20),
             "level by level from the left": (50, 30, 70, 20, 40, 60, 80),
             "level by level from the right": (50, 70, 30, 80, 60, 40, 20)}

    @staticmethod
    def regions(pid, starts):
        return [vad(pid, "0x%x" % (start * 0x10000), "0x%x" % (start * 0x10000 + 0xfff)) for start in starts]

    def test_each_way_of_walking_a_tree_of_regions_is_told_from_the_others(self):
        for name, starts in self.WALKS.items():
            line = answer(survey.survey(facts(*self.regions(4, starts))), "vad order, programs it fits")
            expected = ", ".join("%s %d" % (order, order == name) for order in survey.VAD_ORDERS)
            self.assertEqual(line, "vad order, programs it fits (a program can fit several): %s | fits none 0, "
                                   "not told 0, fewer than 3 regions 0" % expected, name)

    def test_the_regions_orders_are_counted_program_by_program(self):
        lines = []
        for pid, starts in enumerate(self.WALKS.values(), 1):
            lines += self.regions(pid, starts)
        lines += self.regions(10, (20, 30, 40, 50))              # ascending: a tree that only goes right
        lines += self.regions(11, (50, 40, 30, 20))              # descending: a tree that only goes left
        lines += self.regions(12, (20, 40, 30, 50, 10))          # no walk of a search tree gives this
        lines += self.regions(13, (20, 30, 30))                  # one start twice: no search tree at all
        lines += self.regions(14, (20, 10))                      # two regions, going down: every order but ascending
        lines += [vad(15, "0x10000", "0x10fff"), vad(15, "not hex", "0x20fff"), vad(15, "0x30000", "0x30fff")]
        line = answer(survey.survey(facts(*lines)), "vad order, programs it fits")
        # An ascending list is what every walk gives for a tree that only goes right, and so for descending
        # and a tree that only goes left. The program with two regions is counted twice: in every order it
        # fits (all but ascending) and on its own, as one with fewer than 3 regions.
        self.assertEqual(line, "vad order, programs it fits (a program can fit several): ascending 1, descending 2, "
                               "parent then left then right 4, parent then right then left 4, "
                               "level by level from the left 4, level by level from the right 4 | fits none 2, "
                               "not told 1, fewer than 3 regions 1")

    def test_the_order_answers_are_what_building_the_tree_gives_for_every_short_list(self):
        # Held against another way of knowing. A list is a parent-first (or level-by-level) walk of some
        # search tree exactly when the tree built by putting the starts in one after another, in the list's
        # order, gives the list back when walked that way: a parent is always listed before its parts.
        def tree_of(starts):
            parts = {}                                              # start -> [left start, right start]
            for start in starts:
                at = starts[0]
                while start != at:
                    side = 0 if start < at else 1
                    if parts.setdefault(at, [None, None])[side] is None:
                        parts[at][side] = start
                    at = parts[at][side]
                parts.setdefault(start, [None, None])
            return parts

        def walked(parts, top, level_by_level, right_first):
            out, waiting = [], [top]
            while waiting:
                at = waiting.pop(0) if level_by_level else waiting.pop()
                out.append(at)
                both = [part for part in parts[at] if part is not None]         # left, then right
                if level_by_level:
                    waiting += reversed(both) if right_first else both
                else:
                    waiting += both if right_first else reversed(both)          # a stack: the last in goes first
            return out

        ways = {"parent then left then right": (False, False), "parent then right then left": (False, True),
                "level by level from the left": (True, False), "level by level from the right": (True, True)}
        checked = 0
        for size in range(1, 8):
            for starts in itertools.permutations(range(1, size + 1)):
                starts = list(starts)
                expected = [name for name in survey.VAD_ORDERS if name in ways
                            and walked(tree_of(starts), starts[0], *ways[name]) == starts]
                found = [name for name in survey.orders_that_fit(starts) if name in ways]
                self.assertEqual(found, expected, starts)
                checked += 1
        self.assertEqual(checked, 1 + 2 + 6 + 24 + 120 + 720 + 5040)

    def test_a_file_with_no_region_says_so_for_the_order(self):
        line = answer(survey.survey(facts(proc(4))), "vad order, programs it fits")
        self.assertTrue(line.endswith("| fits none 0, not told 0, fewer than 3 regions 0"), line)
        self.assertIn("ascending 0, descending 0", line)

    def test_the_order_of_the_made_up_captures_own_regions(self):
        # The made-up program lists its four regions as kernel32, ntdll, heap, other. By start address
        # those are the third, the fourth, the first and the second. Worked out by hand: with the third as
        # the top, "the right part first" gives third, fourth, then first with the second as its right part;
        # "level by level from the right" gives third, then fourth and first, then second. The two walks
        # that take the left part first would have to list the first or second before the fourth.
        kernel, user, program = made.capture()
        records = made.run_reader(kernel, user, [program])[1]
        starts = [int(record["start"], 16) for record in records if record["kind"] == "vad"]
        self.assertEqual([sorted(starts).index(start) + 1 for start in starts], [3, 4, 1, 2])
        self.assertEqual(answer(survey.survey(records), "vad order, programs it fits"),
                         "vad order, programs it fits (a program can fit several): ascending 0, descending 0, "
                         "parent then left then right 0, parent then right then left 1, "
                         "level by level from the left 0, level by level from the right 1 | fits none 0, "
                         "not told 0, fewer than 3 regions 0")

    def test_handles_only_volatility_supplied_and_what_is_reached_only_through_them(self):
        """A2. Event 0xa: raw and Volatility both hold it. Event 0xb and packet 0xc: Volatility only.
        Packet 0xd: Volatility only, and not read."""
        lines = survey.survey(facts(
            proc(4),
            handle(4, "0x4", "Event", "0xa"), handle(4, "0x8", "Event", "0xa", source="volatility"),
            handle(4, "0xc", "Event", "0xb", source="volatility", name="named"),
            handle(4, "0x10", "WaitCompletionPacket", "0xc", source="volatility"),
            handle(4, "0x14", "WaitCompletionPacket", "0xd", source="volatility"),
            {"kind": "inventory", "processes": 1, "complete": False, "handles": 5, "crosscheck_volatility_only": 1},
            {"kind": "object", "obj": "0xa", "type": "Event", "signal_state": 0, "wait_list": None, "wait_list_error": None},
            {"kind": "object", "obj": "0xb", "type": "Event", "signal_state": 0, "wait_list": None, "wait_list_error": None},
            {"kind": "packet", "obj": "0xc", "body": "00" * 0x80, "read": 0x80},
            {"kind": "packet_not_read", "obj": "0xd", "why": "not in the capture", "owners": [{"pid": 4, "h": "0x14"}]},
            {"kind": "handle_crosscheck", "pid": 4, "h": "0x8", "check": "volatility_only", "type": "Event", "obj": "0xa"}))
        self.assertEqual(answer(lines, "handle lines:"),
                         "handle lines: 5 in all, source raw 1, source volatility 4, with a name 1")
        self.assertEqual(answer(lines, "handles only Volatility's walk supplied:"),
                         "handles only Volatility's walk supplied: 4, by type: Event 2, WaitCompletionPacket 2")
        self.assertEqual(answer(lines, "reached only through them:"),
                         "reached only through them: objects 1 (Event 1), packets 1, packets not read 1")
        self.assertEqual(answer(lines, "handle_crosscheck by check:"), "handle_crosscheck by check: volatility_only 1")
        self.assertEqual(answer(lines, "inventory.complete:"),
                         "inventory.complete: false, without the cross-check counts: true")

    def test_an_odd_type_name_is_not_printed(self):
        lines = survey.survey(facts(handle(4, "0x4", SECRET + " <", "0xa", source="volatility")))
        self.assertIn("handles only Volatility's walk supplied: 1, by type: <odd name, hash ", "\n".join(lines))

    def test_exited_programs_with_and_without_a_handle_error_after_them(self):
        """A16."""
        lines = survey.survey(facts(
            proc(4, exited=True), {"kind": "handle_error", "pid": 4, "error": "handle table not read: x"},
            proc(8, exited=True),
            proc(12), {"kind": "handle_error", "pid": 12, "error": "handle table not read: y"},
            {"kind": "handle_error", "pid": None, "eprocess": None, "error": "process not read, its handles are missing: z"}))
        self.assertEqual(answer(lines, "programs marked exited:"),
                         "programs marked exited: 2, with a handle_error line 1, without 1")
        self.assertEqual(answer(lines, "lines of kind:"),
                         "lines of kind: crosscheck_error 0, handle_error 3, umem_error 0, vad_error 0, reader_note 0")

    def test_no_inventory_line_is_said(self):
        self.assertEqual(answer(survey.survey(facts()), "inventory.complete:"), "inventory.complete: not present")

    def test_a_source_or_check_outside_the_known_words_is_counted_as_other(self):
        lines = survey.survey(facts(
            handle(4, "0x4", "Event", "0xa"), handle(4, "0x8", "Event", "0xb", source="kernel"),
            {"kind": "handle_crosscheck", "pid": 4, "h": "0x8", "check": "elsewhere", "type": "Event", "obj": "0xb"},
            {"kind": "handle_crosscheck", "pid": 4, "h": "0x4", "check": "differs", "type": "Event", "obj": "0xa"}))
        self.assertEqual(answer(lines, "handle lines:"),
                         "handle lines: 2 in all, source raw 1, source volatility 0, other source 1, with a name 0")
        self.assertEqual(answer(lines, "handle_crosscheck by check:"), "handle_crosscheck by check: differs 1, other 1")

    def test_a_list_or_object_where_a_text_is_expected_is_counted_and_does_not_stop_the_survey(self):
        """A file of the right shape can still hold a list or an object in a field that holds a text. Such a
        value is counted as "other" or hashed as an odd name; it never stops the survey."""
        lines = survey.survey(facts(
            handle(4, "0x4", "Event", "0xa", source=["raw"]),
            handle(4, "0x8", ["Event"], "0xb", source="volatility"),
            handle(4, "0xc", "Event", "0xc", source={"a": 1}),
            {"kind": "object", "obj": "0xb", "type": {"a": 1}, "signal_state": 0, "wait_list": None,
             "wait_list_error": None},
            {"kind": "handle_crosscheck", "pid": 4, "h": "0x8", "check": {"a": 1}, "type": "Event", "obj": "0xb"},
            {"kind": "handle_crosscheck", "pid": 4, "h": "0x4", "check": ["differs"], "type": "Event", "obj": "0xa"}))
        self.assertEqual(answer(lines, "handle lines:"),
                         "handle lines: 3 in all, source raw 0, source volatility 1, other source 2, with a name 0")
        self.assertEqual(answer(lines, "handle_crosscheck by check:"), "handle_crosscheck by check: other 2")
        self.assertEqual(answer(lines, "handles only Volatility's walk supplied:"),
                         "handles only Volatility's walk supplied: 1, by type: <odd name, hash %s> 1"
                         % survey.short_hash(["Event"]))
        self.assertEqual(answer(lines, "reached only through them:"),
                         "reached only through them: objects 1 (<odd name, hash %s> 1), packets 0, packets not read 0"
                         % survey.short_hash({"a": 1}))


class SafeToSendBack(unittest.TestCase):
    """The survey's whole output goes back from the lab as text: no memory contents, no address."""

    def test_no_text_from_memory_and_no_address_reaches_the_output(self):
        lines = survey.survey(facts(
            proc(4, eprocess="0xffff" + ADDRESS[2:]),
            {"kind": "proc", "pid": 8, "name": SECRET, "eprocess": ADDRESS, "wow64": None, "exited": True},
            {"kind": "handle_error", "pid": 8, "error": "handle table not read: " + SECRET},
            handle(4, "0x4", "Event", ADDRESS, name=SECRET), handle(4, "0x8", "Event", ADDRESS, source="volatility"),
            {"kind": "object", "obj": ADDRESS, "type": "Event", "signal_state": 0, "wait_list": None, "wait_list_error": None},
            {"kind": "packet", "obj": ADDRESS, "body": SECRET, "read": 0x80},
            {"kind": "umem", "pid": 4, "addr": ADDRESS, "hex": SECRET, "holes": []},
            {"kind": "vad", "pid": 4, "start": ADDRESS, "end": ADDRESS, "file": SECRET, "private": False, "code": None},
            {"kind": "vad_error", "pid": 4, "error": SECRET},
            reader=SECRET, layer_address_mask=SECRET,
            build={"pdb_guid": SECRET, "pdb_age": SECRET, "pe_version_string": SECRET, "nt_build_lab": SECRET},
            offsets={"kwait_block": {"size": 48, "source": SECRET, SECRET: 1}},
            ntdll={"state": "read", "base": ADDRESS, "pdb_guid": SECRET, "pdb_name": SECRET, "why": SECRET}))
        text = "\n".join(lines)
        self.assertNotIn(SECRET.lower(), text.lower())
        self.assertNotIn(ADDRESS[2:], text.lower())


class ShortHash(unittest.TestCase):
    """The short hash tells two values apart within one run's output, and cannot be looked up in a table:
    it is HMAC-SHA256 under a key drawn at random for each run and never printed, cut to 12 hex digits."""

    def expected(self, data):
        return hmac.new(survey.RUN_KEY, data, hashlib.sha256).hexdigest()[:12]

    def test_the_hash_is_the_keyed_hash_of_the_text_or_of_the_values_json(self):
        self.assertEqual(survey.short_hash("Event"), self.expected(b"Event"))
        self.assertEqual(survey.short_hash("\ud800"), self.expected(b"\xed\xa0\x80"))      # a lone surrogate, kept
        self.assertEqual(survey.short_hash({"b": 1, "a": [True]}), self.expected(b'{"a": [true], "b": 1}'))
        self.assertEqual(survey.short_hash(4), self.expected(b"4"))

    def test_the_key_is_new_in_each_run_so_a_guessable_value_cannot_be_looked_up(self):
        self.assertEqual(len(survey.RUN_KEY), survey.RUN_KEY_BYTES)
        self.assertNotEqual(survey.short_hash("svchost.exe"), hashlib.sha256(b"svchost.exe").hexdigest()[:12])
        code = "import sys; sys.path.insert(0, %r); import facts_survey; print(facts_survey.short_hash('x'))" \
               % os.path.join(ROOT, "lab")
        runs = {subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True,
                               check=True).stdout for _ in range(2)}
        self.assertEqual(len(runs), 2)


class Refused(unittest.TestCase):
    """A file that is not a whole facts file of format 4 is refused with a reason a person can act on."""

    def check_refused(self, records, reason):
        with self.assertRaises(survey.FactsRefused) as raised:
            survey.check_facts(records)
        self.assertIn(reason, str(raised.exception))

    def test_a_whole_file_is_accepted(self):
        records = facts(proc(4))
        self.assertIs(survey.check_facts(records), records)

    def test_no_first_line_another_format_no_end_line_or_wrong_counts(self):
        self.check_refused([], "the file is empty")
        self.check_refused(with_end([proc(4)]), "line 1 is not the first line (kind meta)")
        self.check_refused(with_end([meta(format=3)]), "format 3, not 4")
        self.check_refused([meta(), proc(4)], "the last line is not the end line")
        self.check_refused([meta(), proc(4), {"kind": "end", "records": {"meta": 1, "proc": 2}}],
                           "the end line's counts do not agree with the lines")
        self.check_refused(with_end([meta(), meta()]), "line 2 is a second first line")
        self.check_refused([meta(), {"kind": "end", "records": {"meta": 1}}, proc(4), {"kind": "end", "records": {"meta": 1, "proc": 1}}],
                           "line 2 is an end line before the last line")

    def test_a_format_or_a_count_written_as_another_json_type_is_refused(self):
        """4.0 and true equal 4 and 1 under Python's ==, but the reader writes plain whole numbers."""
        self.check_refused(with_end([meta(format=4.0)]), "format a fractional number, not 4")
        self.check_refused(with_end([meta(format=True)]), "format true, not 4")
        for count in (True, 1.0):
            self.check_refused([meta(), proc(4), {"kind": "end", "records": {"meta": 1, "proc": count}}],
                               "the end line's counts are not whole numbers")
        self.check_refused([meta(), {"kind": "end", "records": [["meta", 1]]}], "the end line's counts are not whole numbers")

    def test_a_line_nested_deeper_than_the_facts_ever_nest_is_refused(self):
        deep = 0
        for _ in range(survey.MAX_DEPTH):
            deep = [deep]
        self.check_refused(with_end([meta(), {"kind": "proc", "pid": 4, "x": deep}]), "line 2 is nested too deeply")
        # One level less is still accepted: the line itself is one level, its list MAX_DEPTH - 1 more.
        survey.check_facts(with_end([meta(), {"kind": "proc", "pid": 4, "x": deep[0]}]))

    def test_a_line_that_is_not_a_record_or_has_an_odd_kind(self):
        self.check_refused([meta(), ["kind"], {"kind": "end", "records": {"meta": 1}}], "line 2 is not a JSON object")
        self.check_refused([meta(), {"kind": "Proc <"}, {"kind": "end", "records": {"meta": 1}}],
                           "line 2 has no kind of plain lower-case letters")
        self.check_refused([meta(), {"pid": 4}, {"kind": "end", "records": {"meta": 1}}],
                           "line 2 has no kind of plain lower-case letters")

    def write(self, folder, text, name="facts.jsonl"):
        path = os.path.join(folder, name)
        with open(path, "wb") as stream:
            stream.write(text if isinstance(text, bytes) else text.encode("utf-8"))
        return path

    def test_the_file_is_read_strictly(self):
        good = "".join(json.dumps(r) + "\n" for r in facts(proc(4)))
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(survey.load_facts(self.write(folder, good))[1]["pid"], 4)
            for text, reason in (
                    (good.replace('"pid": 4', '"pid": NaN'), "line 2 is not JSON"),
                    (good.replace('"pid": 4', '"pid": 4, "pid": 5'), "line 2 is not JSON"),
                    (good.replace("\n", "\n\n", 1), "line 2 is empty"),
                    (good.replace('"pid": 4', '"pid": 4}'), "line 2 is not JSON"),
                    (good.encode("utf-8").replace(b'"x.exe"', b'"x\xff.exe"'), "the file is not UTF-8 text")):
                with self.assertRaises(survey.FactsRefused) as raised:
                    survey.load_facts(self.write(folder, text))
                self.assertIn(reason, str(raised.exception))
            with self.assertRaises(survey.FactsRefused) as raised:
                survey.load_facts(os.path.join(folder, "missing.jsonl"))
            self.assertIn("could not be opened", str(raised.exception))

    def test_a_line_too_deep_for_the_json_decoder_is_refused_not_a_crash(self):
        good = "".join(json.dumps(r) + "\n" for r in facts(proc(4)))
        lines = good.splitlines(True)
        deep = "[" * 1000000 + "]" * 1000000 + "\n"
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(survey.FactsRefused) as raised:
                survey.load_facts(self.write(folder, lines[0] + deep + "".join(lines[1:])))
            self.assertIn("line 2 is not JSON", str(raised.exception))

    def test_a_refusal_shows_no_content_of_the_line(self):
        good = "".join(json.dumps(r) + "\n" for r in facts(proc(4)))
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(survey.FactsRefused) as raised:
                survey.load_facts(self.write(folder, good.replace('"x.exe"', '"%s' % SECRET)))
            self.assertNotIn(SECRET, str(raised.exception))


class TheScript(unittest.TestCase):
    def test_each_file_gets_a_block_and_a_refused_file_gives_exit_code_2(self):
        good = "".join(json.dumps(r) + "\n" for r in facts(proc(4)))
        with tempfile.TemporaryDirectory() as folder:
            first, second = os.path.join(folder, "a.jsonl"), os.path.join(folder, "b.jsonl")
            for path in (first, second):
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write(good)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(survey.main([first, second]), 0)
            self.assertEqual(out.getvalue().count("== facts file: "), 2)
            self.assertIn("programs marked exited: 0", out.getvalue())
            with open(second, "w", encoding="utf-8") as stream:
                stream.write(good.splitlines()[0] + "\n")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(survey.main([first, second]), 2)
            self.assertEqual(out.getvalue().count("== facts file: "), 2)
            self.assertIn("refused: the last line is not the end line", out.getvalue())


if __name__ == "__main__":
    unittest.main()
