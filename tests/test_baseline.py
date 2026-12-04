#!/usr/bin/env python3
"""Baselines (tpwaits/baseline.py). Run: python3 -I tests/test_baseline.py

WHAT IS TESTED
    S1  the key of a row and the folding of paths: what must give the same key and what must not.
    S2  make, the baseline file and its strict reader, and check: the format, every limit, the same bytes for
        the same inputs in any order, --leave-out, a mix of builds, the end line and the whole-file hash.
    S3  compare: the comparison file, the ranks, offsets compared only with sources of the same kernel and
        ntdll.dll, another build, several baselines, MORE, the screen word for word, the words of the tool,
        no capture text in the comparison file, and that findings bytes and the judge's hash do not change.
    S4  show and diff (the audit): every key of either side lands in a part of diff.
    And the rules two reviewers asked for: READ FIRST lists every row with a signal or the named match
    whatever a baseline holds; only A to Z fold; every string literal passes the words rule; the end line's
    hash; counts of one; and the smaller rules in class SmallerRules. Classes Gaps and SecondReview hold what
    the reviewers of 2026-12-01 found untested or wrong.

THE MADE-UP DATA
    tests/baseline_made.py judges the facts files under tests/golden/ with the repository's own judge into a
    temporary folder, and makes variants by editing the facts before judging. The key tests also take single
    rows of such findings and change one field in memory, as the design's judge did, to try one pair at a time.

Everything here is made-up data. No capture is read.
"""
import copy
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tpwaits import baseline, note, report               # noqa: E402
from tpwaits.facts import Facts                          # noqa: E402
import baseline_made                                     # noqa: E402  the made-up findings
from baseline_made import (                              # noqa: E402
    FILES, GOLDEN, Limits, OTHERS, SAYS, SOURCES, by_id, compare, first_row, judged, make, offset_key, out_path,
    read_lines, report_records, rows_of, run, set_text, sha_of, write_records)


def setUpModule():
    baseline_made.start()


def tearDownModule():
    baseline_made.stop()


def sha_of_file(path):
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


# ---- S1: the key ---------------------------------------------------------------------------------------------

class Key(unittest.TestCase):
    """The key of a row: the same across boots, different for each pair the design's judge tried."""

    @classmethod
    def setUpClass(cls):
        cls.plain, _ = judged("default")
        cls.behind, _ = judged("behind")
        cls.file_row = first_row(cls.plain, lambda row: row["action"].get("callback")
                                 and row["action"]["callback_region"]["kind"] == "file")
        cls.behind_row = first_row(cls.behind, lambda row: row["action"].get("behind"))

    def row(self, which=None):
        return copy.deepcopy(which or self.file_row)

    def assertSameKey(self, first, second):
        self.assertIsNotNone(baseline.key_of(first))
        self.assertEqual(baseline.key_text(baseline.key_of(first)), baseline.key_text(baseline.key_of(second)))

    def assertOtherKey(self, first, second):
        self.assertNotEqual(baseline.key_of(first), baseline.key_of(second))

    def test_key_holds_the_fields_of_the_design(self):
        key = baseline.key_of(self.row())
        self.assertEqual(sorted(key), ["behind", "callback", "kernel_program", "kind", "made_with", "object",
                                       "program", "reason", "signals", "status"])
        self.assertEqual(key["callback"]["where"], "file")
        self.assertEqual(key["callback"]["file"], "\\windows\\system32\\kernel32.dll")
        self.assertFalse(key["kernel_program"])

    def test_same_key_under_another_boot(self):
        """Every address, the process number, the row id and the object's name change: the key does not."""
        first, second = self.row(), self.row()
        second["id"] = "999:0xffff00001111:0x99"
        second["process"]["pid"] = 999
        second["trigger"]["address"] = "0xffff00001111"
        second["trigger"]["handles"] = ["0x99"]
        set_text(second, "trigger.name", "\\BaseNamedObjects\\AnotherName")
        second["action"]["callback"] = "0x7ff700001000"
        second["action"]["record"] = "0x2f000001000"
        second["action"]["context"] = "0x2f000000800"
        second["evidence"] = {key: None for key in second["evidence"]}
        self.assertSameKey(first, second)

    def test_same_key_under_another_boot_for_every_golden_row(self):
        """The same on every row of several judged facts files, with behind and timers among them."""
        for name in ("default", "behind", "timer_queue", "signals_world"):
            findings, _ = judged(name)
            for row in rows_of(findings):
                other = copy.deepcopy(row)
                other["id"] = "1:0x1:0x1"
                if other["process"]["pid"] is not None and other["process"]["pid"] != 4:
                    other["process"]["pid"] = 77
                for part in ("action", "trigger", "evidence"):
                    for field in ("address", "callback", "record", "context", "packet", "queue"):
                        if isinstance(other[part].get(field), str):
                            other[part][field] = "0x1234"
                if other["trigger"].get("name"):
                    set_text(other, "trigger.name", "other name")
                with self.subTest(name=name, row=row["id"]):
                    self.assertEqual(baseline.key_of(row), baseline.key_of(other))

    def test_key_differs_for_a_zero_width_character_in_a_name(self):
        """The shown name cleans to service.exe, but its bytes hold U+200B: no key at all."""
        first, second = self.row(), self.row()
        second["process"]["name"] = report.clean("serv\u200bice.exe")
        second["raw_text"]["process.name"] = report.raw("serv\u200bice.exe")
        self.assertEqual(second["process"]["name"], first["process"]["name"])
        self.assertIsNone(baseline.key_of(second))
        self.assertOtherKey(first, second)

    def test_key_differs_for_windows_temp_against_system32(self):
        first, second = self.row(), self.row()
        set_text(second, "action.callback_region.file", "\\Windows\\Temp\\kernel32.dll")
        self.assertOtherKey(first, second)

    def test_key_differs_for_syswow64_against_system32(self):
        first, second = self.row(), self.row()
        set_text(second, "action.callback_region.file", "\\Windows\\SysWOW64\\kernel32.dll")
        self.assertOtherKey(first, second)

    def test_key_differs_when_a_signal_is_added(self):
        first, second = self.row(), self.row()
        second["signals"] = [{"signal": "argument_is_a_saved_processor_state"}]
        self.assertOtherKey(first, second)

    def test_key_differs_for_a_program_named_system_that_is_not_program_4(self):
        first, second = self.row(), self.row()
        first["process"]["pid"] = 4
        set_text(first, "process.name", "System")
        second["process"]["pid"] = 999
        set_text(second, "process.name", "System")
        self.assertTrue(baseline.key_of(first)["kernel_program"])
        self.assertFalse(baseline.key_of(second)["kernel_program"])
        self.assertOtherKey(first, second)

    def test_key_differs_when_the_records_own_callback_is_in_private_memory(self):
        """The function behind the helper is Windows' own on both; the record's own callback is not."""
        first = self.row(self.behind_row)
        set_text(first, "action.behind.callback_region.file", "\\Windows\\System32\\kernel32.dll")
        first["action"]["behind"]["callback_region"] = dict(kind="file", offset="0x1000",
                                                             file="\\Windows\\System32\\kernel32.dll")
        second = copy.deepcopy(first)
        set_text(first, "action.callback_region.file", "\\Windows\\System32\\ntdll.dll")
        first["action"]["callback_region"] = dict(kind="file", offset="0x2000", file="\\Windows\\System32\\ntdll.dll")
        second["action"]["callback_region"] = {"kind": "private_no_file"}
        second["raw_text"].pop("action.callback_region.file", None)
        self.assertEqual(baseline.key_of(first)["behind"], baseline.key_of(second)["behind"])
        self.assertOtherKey(first, second)

    def test_key_differs_when_only_the_object_type_differs(self):
        first, second = self.row(), self.row()
        second["trigger"]["type"] = "Timer" if first["trigger"]["type"] != "Timer" else "Event"
        self.assertEqual(dict(baseline.key_of(first), object=None), dict(baseline.key_of(second), object=None))
        self.assertOtherKey(first, second)

    def test_a_row_whose_pid_is_null_keys_no_program(self):
        row = self.row()
        row["process"]["pid"] = None
        key = baseline.key_of(row)
        self.assertIsNone(key["program"])
        self.assertFalse(key["kernel_program"])
        self.assertOtherKey(self.row(), row)

    def test_only_ascii_digits_make_a_version_folder(self):
        self.assertEqual(baseline.fold_path("\\a\\\u0661\u0660.\u0662\\b.dll"),
                         ("\\a\\\u0661\u0660.\u0662\\b.dll", []))
        self.assertEqual(baseline.fold_path("\\a\\10.2\\b.dll"), ("\\a\\<version>\\b.dll", ["version_folder"]))

    def test_an_empty_program_name_keys_as_no_name_in_a_row_and_in_a_program_line(self):
        """A7. The empty name is treated as no name in both places, so that one capture cannot give its rows and
        its program line two answers that disagree."""
        row = self.row()
        set_text(row, "process.name", "")
        self.assertIsNone(baseline.key_of(row)["program"])
        self.assertIsNone(baseline.program_key("", 1234)["program"])

    def test_key_keeps_both_callback_and_behind(self):
        key = baseline.key_of(self.row(self.behind_row))
        self.assertEqual(key["callback"]["where"], "file")
        self.assertEqual(key["behind"], {"where": "private_no_file"})
        self.assertEqual(key["made_with"], "older_wait_call")

    def test_key_matches_for_path_case(self):
        first, second = self.row(), self.row()
        set_text(second, "action.callback_region.file", "\\WINDOWS\\System32\\KERNEL32.DLL")
        self.assertSameKey(first, second)

    def test_key_matches_for_two_user_folders(self):
        first, second = self.row(), self.row()
        set_text(first, "action.callback_region.file", "\\Users\\Alice\\AppData\\Local\\Tool\\helper.dll")
        set_text(second, "action.callback_region.file", "\\Users\\Bob\\AppData\\Local\\Tool\\helper.dll")
        self.assertSameKey(first, second)
        self.assertEqual(baseline.folds_of(first), ["user_folder"])

    def test_key_matches_for_two_version_folders(self):
        first, second = self.row(), self.row()
        folder = "\\ProgramData\\Microsoft\\Windows Defender\\Platform\\%s\\MpClient.dll"
        set_text(first, "action.callback_region.file", folder % "4.18.24090.11-0")
        set_text(second, "action.callback_region.file", folder % "4.18.24080.9-0")
        self.assertSameKey(first, second)
        self.assertEqual(baseline.folds_of(first), ["version_folder"])

    def test_key_matches_for_program_name_case(self):
        first, second = self.row(), self.row()
        set_text(second, "process.name", "SERVICE.EXE")
        self.assertSameKey(first, second)

    def test_only_the_letters_a_to_z_fold(self):
        fold = baseline.fold_case
        self.assertEqual(fold("ABCXYZ abcxyz 09.-_\\"), "abcxyz abcxyz 09.-_\\")
        for text in ("\u212a", "\u0130", "\u00c9", "\u0391", "\u0410", "\uff21"):
            self.assertEqual(fold("A" + text), "a" + text)

    def test_a_kelvin_sign_keeps_its_own_key(self):
        """U+212A lower-cases to "k" in Python: the key must not make tasKhost.exe of it."""
        first, second = self.row(), self.row()
        set_text(first, "process.name", "taskhost.exe")
        set_text(second, "process.name", "tas\u212ahost.exe")
        self.assertIsNotNone(baseline.key_of(second))
        self.assertOtherKey(first, second)
        first, second = self.row(), self.row()
        set_text(second, "action.callback_region.file", "\\Windows\\System32\\\u212aernel32.dll")
        self.assertIsNotNone(baseline.key_of(second))
        self.assertOtherKey(first, second)

    def test_a_dotted_capital_i_keeps_its_own_key(self):
        first, second = self.row(), self.row()
        set_text(second, "process.name", "serv\u0130ce.exe")
        self.assertOtherKey(first, second)
        first, second = self.row(), self.row()
        set_text(first, "action.callback_region.file", "\\Windows\\System32\\idle.dll")
        set_text(second, "action.callback_region.file", "\\Windows\\System32\\\u0130dle.dll")
        self.assertOtherKey(first, second)

    def test_a_capital_letter_outside_a_to_z_does_not_fold(self):
        """A limit, said on the page: Windows compares more letters than A to Z without regard to case, so such
        a pair reads as two names here, the side that says less."""
        first, second = self.row(), self.row()
        set_text(first, "process.name", "caf\u00e9.exe")
        set_text(second, "process.name", "CAF\u00c9.EXE")
        self.assertEqual(baseline.key_of(second)["program"], "caf\u00c9.exe")
        self.assertOtherKey(first, second)

    def test_no_key_when_the_shown_name_differs_from_its_raw_text(self):
        for field, original in (("process.name", 'a "quoted" name.exe'),
                                ("process.name", "x" * 260),
                                ("process.name", "esc\x1b[31m.exe"),
                                ("action.callback_region.file", "\\Windows\\System32\\kern\u200del32.dll")):
            row = self.row()
            parts = field.split(".")
            holder = row
            for part in parts[:-1]:
                holder = holder[part]
            holder[parts[-1]] = report.clean(original)
            row["raw_text"][field] = report.raw(original)
            with self.subTest(field=field, original=original[:20]):
                self.assertIsNone(baseline.key_of(row))

    def test_no_key_when_the_raw_text_of_a_shown_name_is_missing(self):
        row = self.row()
        del row["raw_text"]["process.name"]
        self.assertIsNone(baseline.key_of(row))

    def why(self, row):
        """The reason a row gets no key (None when it has one)."""
        return baseline.keyed(row)[2]

    def test_each_reason_for_no_key_is_its_own_word(self):
        """A2. name_changed_for_showing only when a shown name differs from the bytes read; every other reason
        has its own word from a closed list, and the row's key is None for each."""
        self.assertIsNone(self.why(self.row()))
        cases = []
        row = self.row()
        row["process"]["name"] = report.clean("serv\u200bice.exe")
        row["raw_text"]["process.name"] = report.raw("serv\u200bice.exe")
        cases.append(("name_changed_for_showing", row))
        row = self.row()
        set_text(row, "process.name", "7ff800003010")
        cases.append(("address_like_text", row))
        row = self.row()
        set_text(row, "action.callback_region.file", "\\Windows\\" + "x" * 300 + "\\kernel32.dll")
        cases.append(("text_too_long", row))
        row = self.row()
        set_text(row, "action.callback_region.file", "\\Windows\\<version>\\kernel32.dll")
        cases.append(("angle_bracket_in_path", row))
        row = self.row()
        row["action"]["callback_region"]["offset"] = "52c0"
        cases.append(("malformed_place", row))
        row = self.row()
        row["action"]["callback_region"]["function"] = "Export\x1bName"
        cases.append(("text_not_plain", row))
        row = self.row()
        del row["raw_text"]["process.name"]
        cases.append(("raw_text_missing", row))
        row = self.row()
        row["raw_text"]["process.name"] = "not hex"
        cases.append(("raw_text_unreadable", row))
        for reason, row in cases:
            with self.subTest(reason=reason):
                self.assertIsNone(baseline.key_of(row))
                self.assertEqual(self.why(row), reason)
        self.assertEqual(sorted(baseline.NO_KEY_REASONS), sorted(reason for reason, _ in cases[1:]))
        self.assertEqual(set(baseline.NO_KEY_WORDS), set(baseline.NO_KEY_REASONS))

    def test_a_changed_name_wins_over_a_missing_raw_text(self):
        """When one name on a row was changed for showing and another has no raw text, the row's answer says
        what the tool saw: a name was changed. The name with no raw text comes first in the row."""
        row = self.row()
        del row["raw_text"]["process.name"]
        shown = row["action"]["callback_region"]["file"]
        row["raw_text"]["action.callback_region.file"] = report.raw(shown.replace("kernel32", "kern\u200bel32"))
        self.assertEqual(self.why(row), "name_changed_for_showing")

    def test_no_key_when_behind_file_differs_from_its_raw_text(self):
        row = self.row(self.behind_row)
        row["action"]["behind"]["callback_region"] = dict(kind="file", offset="0x10", file="\\Windows\\a.dll")
        row["raw_text"]["action.behind.callback_region.file"] = report.raw("\\Windows\\a\u200b.dll")
        self.assertIsNone(baseline.key_of(row))

    def test_key_ignores_function_lists_and_the_nearest_name(self):
        first, second = self.row(), self.row()
        second["action"]["callback_region"]["functions_list"] = "nothing_at_or_before"
        second["action"]["callback_region"]["nearest_function_before"] = {"name": "Other", "offset": "0x10"}
        self.assertSameKey(first, second)

    def test_offset_is_kept_only_without_a_function_name(self):
        row = self.row()
        self.assertEqual(baseline.key_of(row)["callback"]["offset"], row["action"]["callback_region"]["offset"])
        row["action"]["callback_region"]["function"] = "SomeExport"
        key = baseline.key_of(row)
        self.assertEqual(key["callback"]["function"], "SomeExport")
        self.assertIsNone(key["callback"]["offset"])

    def test_shape_key_drops_function_and_offset(self):
        row = self.row()
        shape = baseline.shape_of(baseline.key_of(row))
        self.assertIsNone(shape["callback"]["offset"])
        self.assertIsNone(shape["callback"]["function"])
        self.assertEqual(shape["callback"]["file"], "\\windows\\system32\\kernel32.dll")

    def test_rows_with_no_callback_have_where_none(self):
        findings, _ = judged("timer_queue")
        row = first_row(findings, lambda row: row["kind"] == "timer_packet")
        key = baseline.key_of(row)
        self.assertEqual(key["callback"], {"where": "none"})
        self.assertIsNone(key["behind"])
        self.assertEqual(baseline.shape_of(key), key)

    def test_key_text_is_sorted_compact_json(self):
        key = baseline.key_of(self.row())
        text = baseline.key_text(key)
        self.assertEqual(text, json.dumps(key, sort_keys=True, separators=(",", ":")))
        self.assertNotIn(self.file_row["action"]["callback"], text)
        self.assertNotIn(self.file_row["trigger"]["address"], text)

    def test_path_folding(self):
        fold = baseline.fold_path
        # The made-up path is written in two pieces. Whole, it holds a slash, "Users", a slash and a letter,
        # which is what the check that runs before the code is sent anywhere takes for a home folder: that
        # check would stop on this file. (The paths with backslashes below do not match it.)
        self.assertEqual(fold("C:/Users" "/Bob/x.dll"), ("\\c:\\users\\<user>\\x.dll", ["user_folder"]))
        self.assertEqual(fold("\\Users\\Public\\x.dll"), ("\\users\\public\\x.dll", []))
        self.assertEqual(fold("\\Users\\Default\\x.dll"), ("\\users\\default\\x.dll", []))
        self.assertEqual(fold("kernel32.dll"), ("\\kernel32.dll", []))
        self.assertEqual(fold("\\Program Files\\{12345678-1234-1234-1234-1234567890AB}\\a.dll"),
                         ("\\program files\\<guid>\\a.dll", ["guid_folder"]))
        self.assertEqual(fold("\\x\\12345678-1234-1234-1234-1234567890ab\\a.dll"),
                         ("\\x\\<guid>\\a.dll", ["guid_folder"]))
        winsxs = "\\Windows\\WinSxS\\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.1_none\\c.dll"
        self.assertEqual(fold(winsxs), (winsxs.lower(), []))
        # The file name itself is never folded, even when it looks like a version or a user folder.
        self.assertEqual(fold("\\Users\\1.2.3"), ("\\users\\1.2.3", []))
        self.assertEqual(fold("\\a\\10.0.1\\Users\\Eve\\b.dll"),
                         ("\\a\\<version>\\users\\<user>\\b.dll", ["user_folder", "version_folder"]))



# ---- S2: make, the file, check -------------------------------------------------------------------------------

class Make(unittest.TestCase):

    def test_make_writes_the_format(self):
        path, code, out, err = make(*SOURCES)
        self.assertEqual((code, err), (0, ""))
        records = read_lines(path)
        head, end = records[0], records[-1]
        self.assertEqual(sorted(head), ["build", "format", "key_rules", "keys", "left_out", "programs", "record",
                                        "says", "sources", "tool", "what"])
        self.assertEqual((head["record"], head["format"], head["key_rules"], head["tool"]),
                         ("baseline", 1, 1, "tpwaits " + baseline.__version__))
        self.assertEqual((head["build"], head["sources"], head["says"], head["left_out"]), (10000, 5, SAYS, []))
        kinds = [record["record"] for record in records]
        self.assertEqual(kinds, ["baseline"] + ["source"] * 5 + ["program"] * head["programs"]
                         + ["key"] * head["keys"] + ["end"])
        sources = records[1:6]
        self.assertEqual([source["n"] for source in sources], [1, 2, 3, 4, 5])
        shas = [source["findings_sha256"] for source in sources]
        self.assertEqual(shas, sorted(shas))
        for source in sources:
            self.assertEqual((source["nt_build_number"], source["nt_build_lab"]),
                             (10000, "99999.1.amd64fre.made_up.000000-0000"))
            self.assertEqual(source["kernel"], {"pdb_guid": "1A2B3C4D5E6F708192A3B4C5D6E7F801", "pdb_age": 3})
        # The end line: the number of lines, and the SHA-256 of every byte before it.
        with open(path, "rb") as stream:
            data = stream.read()
        before = data[:data.rstrip(b"\n").rfind(b"\n") + 1]
        self.assertEqual(end, {"record": "end", "lines": len(records),
                               "sha256_of_lines_before": hashlib.sha256(before).hexdigest()})
        self.assertIn("SHA-256 %s." % hashlib.sha256(data).hexdigest(), out.splitlines()[-1])
        self.assertTrue(out.splitlines()[-1].startswith("Baseline written to "))

    def test_counts_per_source_agree_with_the_findings(self):
        path, code, _, _ = make("default", "behind")
        records = read_lines(path)
        for source in records[1:3]:
            name = "default" if source["findings_sha256"] == sha_of("default") else "behind"
            findings = report_records(name)
            rows = rows_of(findings)
            self.assertEqual(source["rows"], len(rows))
            self.assertEqual(source["signal_rows"], sum(1 for row in rows if row["signals"]))
            self.assertEqual(source["exit_code"], report.exit_code(findings))
            keyed = sum(count for record in records if record["record"] == "key"
                        for n, count in record["in"] if n == source["n"])
            self.assertEqual(keyed, len(rows) - source["rows_with_no_key"])

    def test_no_address_pid_or_object_name_in_the_file(self):
        path, _, _, _ = make(*SOURCES)
        with open(path, encoding="utf-8") as stream:
            text = stream.read()
        for name in SOURCES:
            for row in rows_of(report_records(name)):
                self.assertNotIn('"%s"' % row["id"], text)
                if row["trigger"].get("name"):
                    self.assertNotIn(json.dumps(row["trigger"]["name"])[1:-1], text)
                for value in (row["action"].get("callback"), row["trigger"].get("address")):
                    if value:
                        self.assertNotIn('"%s"' % value, text)

    def test_same_bytes_for_the_same_inputs_in_any_order(self):
        first, _, _, _ = make(*SOURCES)
        second, _, _, _ = make(*reversed(SOURCES))
        with open(first, "rb") as one, open(second, "rb") as two:
            self.assertEqual(one.read(), two.read())

    def test_leave_out_drops_rows_and_program_lines_by_name(self):
        path, code, out, _ = make("default", "renamed", leave_out=["TestProg.exe"])
        self.assertEqual(code, 0)
        records = read_lines(path)
        dropped = len(rows_of(report_records("renamed")))
        self.assertEqual(records[0]["left_out"], [{"name": "testprog.exe", "rows": dropped}])
        self.assertNotIn("testprog.exe", json.dumps([r for r in records if r["record"] in ("key", "program")]))
        renamed = next(r for r in records if r["record"] == "source" and r["findings_sha256"] == sha_of("renamed"))
        self.assertEqual((renamed["rows"], renamed["rows_left_out"], renamed["programs"]), (0, dropped, 0))
        self.assertIn("Left out: %d rows of programs named testprog.exe in 1 capture." % dropped, out)

    def test_leave_out_of_a_name_met_in_no_file_is_refused(self):
        path, code, out, err = make("default", leave_out=["testprgo.exe"])
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("testprgo.exe", err)
        self.assertFalse(os.path.exists(path))

    def test_a_mix_of_builds_is_refused(self):
        path, code, _, err = make("default", "build10001")
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("10000", err)
        self.assertIn("10001", err)
        self.assertFalse(os.path.exists(path))

    def test_the_build_is_the_number_else_the_leading_digits_of_the_lab_string(self):
        path, code, _, _ = make("no_number")
        records = read_lines(path)
        self.assertEqual(records[0]["build"], 99999)
        self.assertEqual((records[1]["nt_build_number"], records[1]["nt_build_lab"]),
                         (None, "99999.1.amd64fre.made_up.000000-0000"))
        _, code, _, err = make("default", "no_number")
        self.assertEqual(code, 2)
        _, code, _, err = make("no_build")
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_the_same_findings_twice_are_refused(self):
        path = out_path("b.jsonl")
        code, _, err = run("make", FILES["default"], FILES["default"], "--out", path, "--says", SAYS)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_says_is_required_printable_ascii_one_line_and_short(self):
        for says in (None, "", "two\nlines", "caf\u00e9", "x" * 601, "tab\there"):
            path = out_path("b.jsonl")
            argv = ["make", FILES["default"], "--out", path] + ([] if says is None else ["--says", says])
            code, out, err = run(*argv)
            with self.subTest(says=says if says is None else says[:10]):
                self.assertEqual(code, 2)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertFalse(os.path.exists(path))
        _, code, _, _ = make("default", says="x" * 600)
        self.assertEqual(code, 0)

    def test_an_existing_out_file_is_refused(self):
        path, _, _, _ = make("default")
        code, _, err = run("make", FILES["behind"], "--out", path, "--says", SAYS)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_file_that_is_not_findings_is_refused(self):
        path = out_path("not-findings.jsonl")
        with open(path, "w") as stream:
            stream.write('{"record": "header", "schema": 5}\n')
        code, _, err = run("make", path, "--out", out_path("b.jsonl"), "--says", SAYS)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_facts_file_is_refused_in_words_true_of_this_command(self):
        # The last mend of round 6: the note script's words for a facts file said "give note the findings file",
        # and make and compare print them too.
        path = out_path("facts.jsonl")
        with open(path, "w") as stream:
            stream.write('{"kind": "meta", "format": 4}\n')
        one = make("default")[0]
        for argv in (("make", path, "--out", out_path("b.jsonl"), "--says", SAYS),
                     ("compare", path, "--baseline", one, "--out", out_path("c.jsonl"))):
            code, _, err = run(*argv)
            self.assertEqual(code, 2, argv)
            self.assertTrue(err.endswith(": %s\n" % note.FACTS_GIVEN), err)
            self.assertNotIn("give note", err)

    def test_findings_over_the_size_limit_are_refused(self):
        with Limits(MAX_FINDINGS_BYTES=100):
            _, code, _, err = make("default")
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_make_refuses_what_check_would_refuse(self):
        with Limits(MAX_KEYS=1):
            path, code, _, err = make("default")
        self.assertEqual(code, 2)
        self.assertIn("limit", err)
        self.assertFalse(os.path.exists(path))

    def test_rows_whose_names_were_changed_are_counted_and_not_keyed(self):
        path, code, out, _ = make("zero_width")
        self.assertEqual(code, 0)
        records = read_lines(path)
        rows = len(rows_of(report_records("zero_width")))
        self.assertEqual(records[1]["rows_with_no_key"], rows)
        self.assertEqual((records[0]["keys"], records[0]["programs"], records[1]["programs"]), (0, 0, 0))

    def test_signal_rows_are_said(self):
        _, _, out, _ = make("signals_world")
        self.assertIn("Rows in these captures that carry a signal: 6. They are in the baseline like every other row. "
                      "Read them in each source's findings before you use this baseline.", out)



class Check(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.path, _, _, _ = make(*SOURCES)
        cls.records = read_lines(cls.path)
        with open(cls.path, "rb") as stream:
            cls.sha = hashlib.sha256(stream.read()).hexdigest()

    def copy(self):
        return copy.deepcopy(self.records)

    def first(self, records, kind):
        return next(record for record in records if record["record"] == kind)

    def assertWhole(self, path, *more):
        code, out, err = run("check", path, *more)
        self.assertEqual(code, 0, out + err)
        self.assertTrue(out.startswith("WHOLE: "))
        self.assertEqual(out.splitlines()[-1], baseline.CHECK_LIMIT)

    def assertNotWhole(self, path, rule):
        code, out, err = run("check", path)
        self.assertEqual(code, 2, out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 2, out)
        self.assertTrue(lines[0].startswith("NOT WHOLE: %s: line " % rule), lines[0])
        self.assertEqual(lines[1], baseline.CHECK_LIMIT)

    def test_a_made_file_is_whole(self):
        self.assertWhole(self.path)
        self.assertWhole(self.path, "--sha256", self.sha)
        self.assertWhole(write_records(self.copy()))

    def test_another_whole_file_hash_is_not_whole(self):
        code, out, _ = run("check", self.path, "--sha256", "0" * 64)
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: whole_file_sha256: "))
        self.assertEqual(out.splitlines()[-1], baseline.CHECK_LIMIT)

    def test_a_cut_file_is_not_whole(self):
        with open(self.path, "rb") as stream:
            data = stream.read()
        path = out_path("cut.jsonl")
        with open(path, "wb") as stream:
            stream.write(data[:len(data) // 2].rsplit(b"\n", 1)[0] + b"\n")
        self.assertNotWhole(path, "end")

    def test_a_stray_edit_is_not_whole(self):
        records = self.copy()
        self.first(records, "key")["in"][0][1] += 1
        self.assertNotWhole(write_records(records, end=False), "end")

    def test_every_limit_and_rule_is_refused(self):
        def edit_key(change):
            def edit(records):
                change(self.first(records, "key"))
            return edit

        def set_in(value):
            return edit_key(lambda key: key.__setitem__("in", value))

        long_name = "x" * 301
        cases = [
            ("text", lambda records: self.first(records, "program").__setitem__("program", "svc\u200bhost.exe")),
            ("text", lambda records: self.first(records, "program").__setitem__("program", long_name)),
            ("text", lambda records: self.first(records, "program").__setitem__("program", "0x7ff800001000")),
            ("says", lambda records: records[0].__setitem__("says", "caf\u00e9")),
            ("says", lambda records: records[0].__setitem__("says", "x" * 601)),
            ("count", set_in([[1, 0]])),
            ("count", set_in([[1, 10 ** 7 + 1]])),
            ("count", set_in([[1, 1.5]])),
            ("count", set_in([[1, True]])),
            ("source_number", set_in([[6, 1]])),
            ("source_number", set_in([[1, 1], [1, 1]])),
            ("source_number", set_in([[2, 1], [1, 1]])),
            ("fields", edit_key(lambda key: key.__setitem__("extra", 1))),
            ("fields", edit_key(lambda key: key.pop("in"))),
            ("fields", edit_key(lambda key: key["k"].__setitem__("pid", 4))),
            ("value", edit_key(lambda key: key["k"].__setitem__("kind", "made_up_kind"))),
            ("value", edit_key(lambda key: key["k"].__setitem__("signals", ["no_such_signal"]))),
            ("value", lambda records: records[0].__setitem__("format", 2)),
            ("value", lambda records: records[1].__setitem__("capture_taken", "later")),
            ("value", lambda records: records[1].__setitem__("nt_build_number", 10001)),
            ("order", lambda records: records.insert(1, records.pop(3))),
            ("order", lambda records: records.append(records.pop(1))),
            ("counts", lambda records: records[0].__setitem__("programs", records[0]["programs"] + 1)),
            ("counts", lambda records: records[1].__setitem__("rows", records[1]["rows"] + 1)),
        ]
        def first_key(test):
            return lambda records: next(r for r in records if r["record"] == "key" and test(r["k"]))

        named = first_key(lambda k: k["program"])
        in_file = first_key(lambda k: k["callback"].get("where") == "file")
        no_behind = first_key(lambda k: k["behind"] is None)
        keys_at = [i for i, r in enumerate(self.records) if r["record"] == "key"]
        cases += [
            ("value", lambda records: named(records)["k"].__setitem__("program", "SERVICE.EXE")),
            ("value", lambda records: in_file(records)["k"]["callback"].__setitem__(
                "file", "\\Windows\\system32\\kernel32.dll")),
            ("value", lambda records: in_file(records)["k"]["callback"].__setitem__(
                "file", "\\windows\\system32\\<x>.dll")),
            ("value", lambda records: no_behind(records)["k"].__setitem__("made_with", "older_wait_call")),
            ("value", lambda records: no_behind(records)["k"].__setitem__(
                "signals", sorted(baseline.SIGNAL_NAMES)[:2][::-1])),
            ("value", lambda records: records[1]["kernel"].__setitem__("pdb_guid",
                                                                      records[1]["kernel"]["pdb_guid"].lower())),
            ("value", lambda records: records[0].__setitem__("what", "other words")),
            ("value", lambda records: records[1].__setitem__("exit_code", 1)),
            ("order", lambda records: records.__setitem__(slice(keys_at[0], keys_at[0] + 2),
                                                          records[keys_at[0]:keys_at[0] + 2][::-1])),
            ("order", lambda records: [records[1].__setitem__("findings_sha256", records[2]["findings_sha256"]),
                                       records[2].__setitem__("findings_sha256", self.records[1]["findings_sha256"])]),
            ("order", lambda records: records[0].__setitem__("left_out", [{"name": "b.exe", "rows": 0},
                                                                          {"name": "a.exe", "rows": 0}])),
            ("order", lambda records: records[0].__setitem__("left_out", [{"name": "A.exe", "rows": 0}])),
            ("counts", lambda records: records[1].__setitem__("programs", records[1]["programs"] + 1)),
            # A program line's name holds no letter A to Z (the second review of 2026-12-01).
            ("value", lambda records: next(
                r for r in records if r["record"] == "program" and r["program"] == "service.exe").__setitem__(
                    "program", "Service.exe")),
        ]
        offset_key = next(r for r in self.records if r["record"] == "key" and r["k"]["callback"].get("offset"))
        index = self.records.index(offset_key)
        cases.append(("value", lambda records: records[index]["k"]["callback"].__setitem__("offset", "52c0")))
        cases.append(("duplicate", lambda records: records.insert(index, copy.deepcopy(records[index]))))
        for rule, change in cases:
            records = self.copy()
            change(records)
            with self.subTest(rule=rule):
                self.assertNotWhole(write_records(records), rule)

    def test_program_lines_out_of_order_are_refused(self):
        path, _, _, _ = make("default", "second_program")
        records = read_lines(path)
        at = [i for i, r in enumerate(records) if r["record"] == "program"]
        self.assertEqual(len(at), 2)
        records[at[0]], records[at[1]] = records[at[1]], records[at[0]]
        self.assertNotWhole(write_records(records), "order")

    def test_the_size_and_count_limits_are_refused(self):
        heads = self.records[0]
        for limits, rule in ((dict(MAX_FILE_BYTES=1000), "size"), (dict(MAX_LINE_BYTES=100), "line_size"),
                             (dict(MAX_SOURCES=heads["sources"] - 1), "limit"),
                             (dict(MAX_PROGRAMS=heads["programs"] - 1), "limit"),
                             (dict(MAX_KEYS=heads["keys"] - 1), "limit"),
                             (dict(MAX_IN_ENTRIES=10), "limit")):
            with self.subTest(limits=limits), Limits(**limits):
                self.assertNotWhole(self.path, rule)

    def test_a_key_given_twice_in_one_line_is_refused(self):
        with open(self.path, "rb") as stream:
            lines = stream.read().splitlines(keepends=True)
        lines[1] = lines[1].replace(b'{"', b'{"n": 1, "', 1)
        path = out_path("twice.jsonl")
        with open(path, "wb") as stream:
            stream.write(b"".join(lines))
        self.assertNotWhole(path, "json")

    def test_a_line_not_in_its_one_form_is_refused(self):
        with open(self.path, "rb") as stream:
            lines = stream.read().splitlines(keepends=True)
        lines[1] = lines[1].replace(b", ", b",  ", 1)
        body = b"".join(lines[:-1])
        end = {"record": "end", "lines": len(lines), "sha256_of_lines_before": hashlib.sha256(body).hexdigest()}
        path = out_path("form.jsonl")
        with open(path, "wb") as stream:
            stream.write(body + report.to_bytes([end]))
        self.assertNotWhole(path, "form")

    def test_text_that_is_not_utf8_is_refused(self):
        path = out_path("bytes.jsonl")
        with open(path, "wb") as stream:
            stream.write(b"\xff\xfe\n")
        self.assertNotWhole(path, "text")

    def test_an_end_line_that_lies_is_refused(self):
        """The end line is kept as written (end="original"), so each lie is what check meets."""
        for change, words in ((lambda end: end.__setitem__("lines", end["lines"] + 1), "the end line counts"),
                              (lambda end: end.__setitem__("lines", end["lines"] - 1), "the end line counts"),
                              (lambda end: end.__setitem__("sha256_of_lines_before", "0" * 64), "the SHA-256")):
            records = self.copy()
            change(records[-1])
            code, out, _ = run("check", write_records(records, end="original"))
            with self.subTest(words=words):
                self.assertEqual(code, 2)
                self.assertTrue(out.startswith("NOT WHOLE: end: line %d: %s" % (len(records), words)), out)
        self.assertNotWhole(write_records(self.copy()[:-1], end=False), "end")


# ---- S3: compare ---------------------------------------------------------------------------------------------


class Compare(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.all, _, _, _ = make(*SOURCES)
        cls.with_other_ntdll, _, _, _ = make("other_ntdll", "behind")
        cls.one, _, _, _ = make("default")

    def test_every_row_is_answered_once_and_the_file_is_whole(self):
        for name in SOURCES + OTHERS + ("temp_file", "zero_width", "renamed"):
            code, out, err, records, _ = compare(name, self.all)
            findings = report_records(name)
            with self.subTest(name=name):
                self.assertIn(code, (0, 3), err)
                rows = [record for record in records if record["record"] == "row"]
                self.assertEqual(sorted(row["id"] for row in rows), sorted(row["id"] for row in rows_of(findings)))
                self.assertEqual(len(rows), len(set(row["id"] for row in rows)))
                programs = [record for record in records if record["record"] == "program"]
                self.assertEqual([p["pid"] for p in programs],
                                 sorted(r["pid"] for r in findings if r["record"] == "process"))
                self.assertEqual(records[0]["record"], "compared")
                self.assertEqual(records[-1], baseline.with_end(records[:-1])[-1])
                self.assertEqual(sum(records[0]["answers"].values()), len(rows))
                self.assertEqual(sum(records[0]["ranks"].values()), len(rows))
                self.assertEqual(sum(records[0]["program_answers"].values()), len(programs))

    def test_rows_of_a_capture_in_the_baseline_are_seen_at_the_same_place(self):
        code, out, _, records, _ = compare("default", self.all)
        self.assertEqual(code, 0)
        rows = by_id(records)
        for row in rows_of(report_records("default")):
            key = baseline.key_of(row)
            answer = rows[row["id"]]
            if key["callback"]["where"] == "file":
                self.assertEqual(answer["answer"], "seen_same_place")
                self.assertEqual(answer["offsets"], "compared" if offset_key(key) else "no_offset")
                self.assertEqual(answer["of"], 5)
                self.assertGreaterEqual(answer["in"], 1)
            else:
                self.assertEqual(answer["answer"], "seen_same_shape")
        self.assertIn(baseline.OFFSETS_COMPARED.format(compared=5, sources="5 captures"), out.splitlines())

    def test_a_changed_ntdll_gives_same_shape_never_not_seen(self):
        code, out, _, records, _ = compare("other_ntdll", self.all)
        self.assertEqual(code, 0)
        for row in rows_of(report_records("other_ntdll")):
            answer = by_id(records)[row["id"]]
            self.assertEqual(answer["answer"], "seen_same_shape")
            if offset_key(baseline.key_of(row)):
                self.assertEqual(answer["offsets"], "not_compared")
                self.assertEqual(answer["of"], 5)
        self.assertIn(baseline.OFFSETS_NONE_SAME, out.splitlines())

    def test_offsets_are_compared_only_with_sources_that_have_this_captures_kernel_and_ntdll(self):
        code, out, _, records, _ = compare("default", self.with_other_ntdll)
        self.assertEqual(code, 0)
        self.assertIn(baseline.OFFSETS_COMPARED.format(compared=1, sources="2 captures"), out.splitlines())
        in_behind = {baseline.key_text(baseline.key_of(row)) for row in rows_of(report_records("behind"))}
        answers = set()
        for row in rows_of(report_records("default")):
            key = baseline.key_of(row)
            if not offset_key(key):
                continue
            answer = by_id(records)[row["id"]]
            expected = "seen_same_place" if baseline.key_text(key) in in_behind else "seen_same_shape"
            self.assertEqual(answer["answer"], expected, row["id"])
            self.assertEqual(answer["offsets"], "compared")
            if expected == "seen_same_place":
                self.assertEqual(answer["of"], 1)
            answers.add(expected)
        self.assertEqual(answers, {"seen_same_shape"} | (answers & {"seen_same_place"}))

    def test_another_ntdll_still_compares_a_place_at_a_function_name_and_the_risks_line_says_so(self):
        """A3. A place at an exported function's name is looked up in every capture of the build, so on a capture
        with another ntdll.dll such a row is seen at the same place; only a place with an offset falls back to its
        shape. The risks line says exactly that, and does not say "updated"."""
        named, code, _, _ = make("exports_named")
        self.assertEqual(code, 0)
        code, out, _, records, _ = compare("exports_named_other_ntdll", named)
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertIn(baseline.OFFSETS_NONE_SAME, lines)
        named_rows, offset_rows = 0, 0
        for row in rows_of(report_records("exports_named_other_ntdll")):
            key = baseline.key_of(row)
            answer = by_id(records)[row["id"]]
            if key["callback"].get("function") and key["behind"] is None:
                self.assertEqual((answer["answer"], answer["offsets"]), ("seen_same_place", "no_offset"))
                named_rows += 1
            elif offset_key(key):
                self.assertEqual((answer["answer"], answer["offsets"]), ("seen_same_shape", "not_compared"))
                offset_rows += 1
        self.assertTrue(named_rows)
        risk = ("Offsets are compared only when the kernel and ntdll.dll are the same. The findings give no version "
                "for other files, so even then an offset can match in another version of a file. Where the kernel "
                "or ntdll.dll of a capture is not that of a baseline capture, a place with an offset is compared by "
                "its shape only; a place at an exported function's name is still compared by that name, but a row "
                "that also shows a place with an offset is compared by its shape only.")
        self.assertIn(risk, lines)
        for line in lines:
            self.assertNotIn("updated", line)

    def test_a_row_with_a_function_name_and_an_offset_is_compared_by_shape_on_another_kernel(self):
        """A row that shows two places, one at an exported function's name and one at an offset, held against a
        baseline whose only capture has another kernel: the whole key holds the offset, so the row is looked up
        only in captures with this capture's kernel and ntdll.dll. There is none, so the name is not compared
        either and the row reads seen_same_shape. The risks line must say so."""
        made = judged("signals_world", baseline_made.edit_meta("build.pdb_guid", "B" * 32))[1]
        FILES["signals_other_kernel"] = baseline_made.write_findings("signals_other_kernel", made)
        path, code, _, _ = make("signals_world")
        self.assertEqual(code, 0)
        code, out, _, records, _ = compare("signals_other_kernel", path)
        self.assertEqual(code, 0)
        self.assertIn(baseline.OFFSETS_NONE_SAME, out.splitlines())
        tried = 0
        for row in rows_of(report_records("signals_other_kernel")):
            key = baseline.key_of(row)
            places = [place for place in (key["callback"], key["behind"]) if place and place.get("where") == "file"]
            if not (any(place["function"] for place in places) and any(place["offset"] for place in places)):
                continue
            answer = by_id(records)[row["id"]]
            self.assertEqual((answer["answer"], answer["offsets"]), ("seen_same_shape", "not_compared"), row["id"])
            tried += 1
        self.assertTrue(tried)
        risk = ("Offsets are compared only when the kernel and ntdll.dll are the same. The findings give no version "
                "for other files, so even then an offset can match in another version of a file. Where the kernel "
                "or ntdll.dll of a capture is not that of a baseline capture, a place with an offset is compared by "
                "its shape only; a place at an exported function's name is still compared by that name, but a row "
                "that also shows a place with an offset is compared by its shape only.")
        self.assertIn(risk, out.splitlines())

    def test_a_capture_without_an_ntdll_identity_compares_no_offset(self):
        code, out, _, records, _ = compare("a18_memory_fails_at_ntdll", self.all)
        self.assertIn(baseline.OFFSETS_NO_IDENTITY.format(what="ntdll.dll"), out.splitlines())
        for record in records:
            if record["record"] == "row":
                self.assertIn(record["offsets"], ("not_compared", "no_offset"))
                self.assertNotEqual(record["offsets"], "compared")

    def test_another_build_gives_exit_3_and_the_exact_sentence(self):
        code, out, _, records, _ = compare("build10001", self.all)
        self.assertEqual(code, 3)
        self.assertIn("Not compared: this baseline was made from Windows build 10000, and this capture is build "
                      "10001.", out.splitlines())
        self.assertIn("This capture's findings give nt_build_number 10001 and nt_build_lab "
                      "\"99999.1.amd64fre.made_up.000000-0000\".", out.splitlines())
        rows = [record for record in records if record["record"] == "row"]
        self.assertEqual({row["answer"] for row in rows}, {"not_compared"})
        for line in out.splitlines():
            if line not in baseline.RISKS:
                self.assertNotIn("not seen", line.lower())
        self.assertEqual(records[0]["baselines"][0]["used"], False)

    def test_several_baselines_are_kept_apart(self):
        code, out, _, records, _ = compare("default", self.with_other_ntdll, self.all)
        self.assertEqual(code, 0)
        strength = list(reversed(baseline.WEAKEST_FIRST))
        differ = 0
        for row in (record for record in records if record["record"] == "row"):
            self.assertEqual(sorted(row["by_baseline"]), ["1", "2"])
            best = min((one["answer"] for one in row["by_baseline"].values()), key=strength.index)
            self.assertEqual(row["answer"], best)
            if row["offsets"] != "no_offset":
                self.assertEqual(row["by_baseline"]["2"]["answer"], "seen_same_place")
                self.assertEqual(row["by_baseline"]["2"]["of"], 5)
                one = row["by_baseline"]["1"]
                self.assertEqual(one["of"], 1 if one["answer"] == "seen_same_place" else 2)
            differ += row["by_baseline"]["1"] != row["by_baseline"]["2"]
        self.assertTrue(differ)
        lines = out.splitlines()
        self.assertEqual(sum(1 for line in lines if line.startswith("Baseline ")), 2)
        self.assertEqual(sum(1 for line in lines if line == baseline.CANNOT_CHECK), 1)

    def test_ranks_1_to_3_are_exactly_the_rows_with_a_signal_or_marked_suspicious(self):
        for name in ("signals_world", "matches_world", "behind", "default"):
            for baselines in ((self.all,), (self.one,)):
                code, out, _, records, _ = compare(name, *baselines)
                findings = {row["id"]: row for row in rows_of(report_records(name))}
                rows = [record for record in records if record["record"] == "row"]
                with self.subTest(name=name, baselines=len(baselines)):
                    self.assertEqual({row["id"] for row in rows if row["rank"] <= 3},
                                     {i for i, row in findings.items() if row["signals"] or row["suspicious"]})
                    self.assertEqual({row["id"] for row in rows if row["rank"] == 1},
                                     {i for i, row in findings.items() if row["suspicious"]})
                    self.assertEqual([row["rank"] for row in rows], sorted(row["rank"] for row in rows))
                    for row in rows:
                        if row["rank"] == 2:
                            self.assertNotEqual(row["answer"], "seen_same_place")
                        if row["rank"] == 3:
                            self.assertEqual(row["answer"], "seen_same_place")
                        self.assertEqual(row["signals"], sorted(s["signal"] for s in findings[row["id"]]["signals"]))
                        self.assertEqual(row["suspicious"], bool(findings[row["id"]]["suspicious"]))

    def read_first(self, out):
        """The READ FIRST heading and the ids listed under it."""
        lines = out.splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("READ FIRST: "))
        ids = []
        for line in lines[start + 1:]:
            if not line.startswith("  ") or line.startswith("  ... and "):
                break
            ids.append(line.split()[0])
        return lines[start], ids

    def test_read_first_lists_every_signal_and_named_match_row(self):
        code, out, _, records, _ = compare("matches_world", self.one, top=2)
        rows = [record for record in records if record["record"] == "row"]
        wanted = [row for row in rows if row["rank"] <= 3]
        place = sum(1 for row in wanted if row["answer"] == "seen_same_place")
        self.assertEqual(len(wanted), 6)
        heading, ids = self.read_first(out)
        self.assertEqual(heading, "READ FIRST: 6 rows carry a signal or the findings' named match. %d of them %s "
                                  "seen at the same place in a baseline capture and %d %s not. A baseline takes no "
                                  "row off this list." % (place, "was" if place == 1 else "were", 6 - place,
                                                          "was" if 6 - place == 1 else "were"))
        self.assertEqual(ids, report_records("matches_world")[0]["read_first_order"][:2])
        lines = out.splitlines()
        self.assertEqual(lines[lines.index(heading) + 3], "  ... and 4 more; every row is in the comparison file.")

    def test_no_baseline_changes_which_rows_read_first_prints_or_their_order(self):
        """A1. With --top smaller than the number of rows with a signal, the rows printed before "... and N
        more", and their order, come from the findings' own read_first_order alone: the same with an empty
        baseline, an honest one, and one with the keys of every other signal row planted in it (each of those
        moves from rank 2 to rank 3 in the comparison file)."""
        empty, _, _, _ = make("default", leave_out=["service.exe"])
        for name in ("signals_world", "matches_world"):
            findings = report_records(name)
            order = findings[0]["read_first_order"]
            by_row = {row["id"]: row for row in rows_of(findings)}
            keys = [baseline.key_of(by_row[row_id]) for row_id in order[1::2]]
            planted = baseline_made.plant(self.one, [key for key in keys if key])
            self.assertEqual(run("check", planted)[0], 0)
            for top in (1, 2, 3, 5, len(order)):
                for which, path in (("empty", empty), ("honest", self.one), ("planted", planted)):
                    code, out, _, records, _ = compare(name, path, top=top)
                    with self.subTest(name=name, top=top, baseline=which):
                        self.assertEqual(code, 0)
                        self.assertEqual(self.read_first(out)[1], order[:top])
            # The planted keys did change the ranks in the file: the screen's order is not the file's order.
            _, _, _, records, _ = compare(name, planted)
            ranks = {row["id"]: row["rank"] for row in records if row["record"] == "row"}
            self.assertIn(3, {ranks[row_id] for row_id in order[1::2]})

    def test_no_baseline_takes_a_row_off_read_first(self):
        """An empty baseline, an honest one, one made from this very capture, and one with the key of every row
        of this capture planted in it: READ FIRST lists the same rows, in the findings' read_first_order."""
        rows = rows_of(report_records("matches_world"))
        every_key = [baseline.key_of(row) for row in rows]
        empty, code, _, _ = make("default", leave_out=["service.exe"])
        self.assertEqual(code, 0)
        itself, _, _, _ = make("matches_world")
        listed = {}
        for name, path in (("empty", empty), ("honest", self.one), ("itself", itself),
                           ("planted", baseline_made.plant(self.one, every_key))):
            code, out, _, records, _ = compare("matches_world", path, top=1000)
            self.assertEqual(code, 0)
            wanted = [row for row in records if row["record"] == "row" and row["rank"] <= 3]
            heading, ids = self.read_first(out)
            with self.subTest(baseline=name):
                self.assertEqual(ids, report_records("matches_world")[0]["read_first_order"])
                self.assertEqual(sorted(ids), sorted(r["id"] for r in rows if r["signals"] or r["suspicious"]))
                self.assertTrue(heading.startswith("READ FIRST: 6 rows carry a signal or the findings' named "
                                                   "match. "), heading)
                self.assertTrue(heading.endswith(" A baseline takes no row off this list."), heading)
            listed[name] = (len(ids), {row["answer"] for row in wanted})
        self.assertEqual({count for count, _ in listed.values()}, {6})
        self.assertEqual(listed["planted"][1], {"seen_same_place"})
        self.assertEqual(listed["itself"][1], {"seen_same_place"})

    def test_read_first_is_printed_when_no_baseline_is_of_the_build(self):
        code, out, _, records, _ = compare("matches_build10001", self.one)
        self.assertEqual(code, 3)
        heading, ids = self.read_first(out)
        self.assertEqual(heading, "READ FIRST: 6 rows carry a signal or the findings' named match. None was "
                                  "compared: no baseline named here is of this capture's build. A baseline takes no "
                                  "row off this list.")
        self.assertEqual(ids, [row["id"] for row in records if row["record"] == "row" and row["rank"] <= 3])
        lines = out.splitlines()
        for line in lines[lines.index(heading) + 1:lines.index(heading) + 7]:
            self.assertTrue(line.endswith("  not compared: no baseline named here is of this capture's build"), line)

    def test_read_first_heading_for_no_row_and_for_one_row(self):
        heading = baseline.read_first_heading
        self.assertEqual(heading(0, 0, True), "READ FIRST: no row carries a signal or the findings' named match. "
                                              "A baseline takes no row off this list.")
        self.assertEqual(heading(1, 1, True), "READ FIRST: 1 row carries a signal or the findings' named match. "
                                              "It was seen at the same place in a baseline capture. A baseline "
                                              "takes no row off this list.")
        self.assertEqual(heading(1, 0, True), "READ FIRST: 1 row carries a signal or the findings' named match. "
                                              "It was not seen at the same place in any baseline capture. A "
                                              "baseline takes no row off this list.")
        self.assertEqual(heading(1, 0, False), "READ FIRST: 1 row carries a signal or the findings' named match. "
                                               "It was not compared: no baseline named here is of this capture's "
                                               "build. A baseline takes no row off this list.")
        self.assertEqual(heading(3, 1, True), "READ FIRST: 3 rows carry a signal or the findings' named match. "
                                              "1 of them was seen at the same place in a baseline capture and 2 "
                                              "were not. A baseline takes no row off this list.")

    def test_a_file_in_windows_temp_is_not_seen_at_the_same_place(self):
        code, out, _, records, _ = compare("temp_file", self.all)
        moved = [row for row in rows_of(report_records("temp_file"))
                 if (row["action"].get("callback_region") or {}).get("file") == "\\Windows\\Temp\\kernel32.dll"]
        self.assertTrue(moved)
        for row in moved:
            self.assertEqual(by_id(records)[row["id"]]["answer"], "program_seen")

    def test_look_alike_names_are_not_seen(self):
        """A program or a file whose name differs from one in the baseline only by a character outside A to Z
        that Python would lower-case into it is not seen at the same place, and a program so named is not seen."""
        taskhost, code, _, _ = make("taskhost")
        self.assertEqual(code, 0)
        for name, path in (("kelvin", taskhost), ("dotted_i", self.one)):
            code, _, err, records, _ = compare(name, path)
            with self.subTest(name=name):
                self.assertEqual(code, 0, err)
                self.assertEqual({row["answer"] for row in records if row["record"] == "row"}, {"program_not_seen"})
                self.assertEqual({p["answer"] for p in records if p["record"] == "program"}, {"program_not_seen"})
        code, _, _, records, _ = compare("kelvin_file", self.all)
        moved = [row for row in rows_of(report_records("kelvin_file"))
                 if (row["action"].get("callback_region") or {}).get("file", "").startswith(
                     "\\Windows\\System32\\\u212a")]
        self.assertTrue(moved)
        for row in moved:
            self.assertEqual(by_id(records)[row["id"]]["answer"], "program_seen")

    def test_a_capital_letter_outside_a_to_z_reads_not_seen(self):
        cafe, _, _, _ = make("cafe")
        upper, code, _, err = make("cafe_upper")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(run("check", upper)[0], 0)
        code, _, _, records, _ = compare("cafe_upper", cafe)
        self.assertEqual({row["answer"] for row in records if row["record"] == "row"}, {"program_not_seen"})

    def test_leave_out_folds_only_a_to_z(self):
        path, code, _, err = make("taskhost", "kelvin", leave_out=["TASKHOST.EXE"])
        self.assertEqual((code, err), (0, ""))
        records = read_lines(path)
        self.assertEqual(records[0]["left_out"], [{"name": "taskhost.exe",
                                                   "rows": len(rows_of(report_records("taskhost")))}])
        self.assertIn("tas\u212ahost.exe", {r["program"] for r in records if r["record"] == "program"})

    def test_a_name_changed_for_showing_is_never_matched(self):
        code, out, _, records, _ = compare("zero_width", self.all)
        rows = [record for record in records if record["record"] == "row"]
        self.assertEqual({row["answer"] for row in rows}, {"name_changed_for_showing"})
        self.assertEqual({p["answer"] for p in records if p["record"] == "program"}, {"name_changed_for_showing"})

    def test_a_name_shown_as_read_that_reads_as_an_address_is_not_keyed_never_changed(self):
        """A2. A program name of bare hex, shown exactly as read: its rows and its program line answer
        not_keyed, with the reason word; no line on the screen says a name was changed."""
        code, out, _, records, path = compare("hexname", self.one, top=1000)
        self.assertEqual(code, 0)
        rows = [record for record in records if record["record"] == "row"]
        self.assertEqual({(row["answer"], row["no_key_reason"]) for row in rows}, {("not_keyed", "address_like_text")})
        programs = [record for record in records if record["record"] == "program"]
        self.assertEqual([(p["answer"], p["no_key_reason"]) for p in programs], [("not_keyed", "address_like_text")])
        self.assertEqual(records[0]["answers"]["not_keyed"], len(rows))
        self.assertEqual(records[0]["answers"]["name_changed_for_showing"], 0)
        self.assertEqual(records[0]["program_answers"]["not_keyed"], 1)
        self.assertEqual({row["rank"] for row in rows if row["armed"] and not row["signals"]}, {4})
        lines = out.splitlines()
        self.assertIn("Of %d rows: 0 seen at the same place, 0 seen with the same shape, 0 with a program of their "
                      "name counted in a baseline capture but no row like them, 0 with a program of their name "
                      "counted in no baseline capture, 0 not matched because a name was changed before it was "
                      "shown, %d not matched because they have no key for a reason the comparison file names."
                      % (len(rows), len(rows)), lines)
        for line in lines:
            if line.startswith("Of ") or line in baseline.RISKS:
                continue
            self.assertNotIn("changed before", line)
        self.assertEqual(baseline.match_words("not_keyed", 0, 1, "address_like_text"),
                         "not matched: it has no key, because a text on it reads as an address")
        with open(path, encoding="utf-8") as stream:
            self.assertNotIn("7ff800003010", stream.read())

    def test_rows_with_no_key_counts_both_kinds_in_make(self):
        path, code, out, _ = make("hexname", "zero_width")
        self.assertEqual(code, 0)
        sources = [r for r in read_lines(path) if r["record"] == "source"]
        self.assertEqual(sorted(source["rows_with_no_key"] for source in sources),
                         [len(rows_of(report_records("hexname")))] * 2)
        self.assertNotIn("names_changed_for_showing", sources[0])

    def test_rows_and_program_line_of_a_program_with_an_empty_name_agree(self):
        nameless, code, _, _ = make("nameless")
        self.assertEqual(code, 0)
        code, _, err, records, _ = compare("nameless_temp", nameless)
        self.assertEqual(code, 0, err)
        programs = [p for p in records if p["record"] == "program"]
        self.assertEqual([p["answer"] for p in programs], ["program_seen"])
        moved = [row for row in rows_of(report_records("nameless_temp"))
                 if (row["action"].get("callback_region") or {}).get("file") == "\\Windows\\Temp\\kernel32.dll"]
        self.assertTrue(moved)
        for row in moved:
            self.assertEqual(by_id(records)[row["id"]]["answer"], "program_seen")

    def test_a_program_in_no_baseline_capture(self):
        code, out, _, records, _ = compare("second_program", self.all)
        self.assertEqual({row["answer"] for row in records if row["record"] == "row"}, {"program_not_seen"})
        self.assertIn("PROGRAM NOT SEEN: 1 program here has a name of which no program was counted in any baseline "
                      "capture: pid 1234.", out.splitlines())

    def test_more_rows_than_any_baseline_capture_held(self):
        """A baseline whose one capture held one row fewer of a shape than this capture holds.

        The made-up captures hold no two rows with one key (each callback lies at its own offset), so the
        test takes one key line out of a baseline of "default" (and its row out of the source's count), and
        compares a capture with another ntdll.dll, which is compared by shape."""
        records = read_lines(self.one)
        shapes = {}
        for record in records:
            if record["record"] == "key":
                shapes.setdefault(baseline.key_text(baseline.shape_of(record["k"])), []).append(record)
        group = next(group for group in shapes.values() if len(group) >= 2)
        here = sum(record["in"][0][1] for record in group)
        records.remove(group[0])
        records[0]["keys"] -= 1
        records[1]["rows"] -= group[0]["in"][0][1]
        code, out, _, compared, _ = compare("other_ntdll", write_records(records))
        self.assertEqual(code, 0)
        more = [row for row in compared if row["record"] == "row" and row["more_than_seen"]]
        self.assertEqual(len(more), here)
        for row in more:
            self.assertEqual((row["answer"], row["here"], row["most"]), ("seen_same_shape", here, here - 1))
            self.assertIn(row["rank"], (1, 2, 3, 5))
        self.assertIn("MORE: service.exe: %d rows are at a place or of a shape that this capture holds more often "
                      "than any baseline capture held: 0 counted at the place level, %d at the shape level. The "
                      "comparison file gives each row's counts." % (here, here), out.splitlines())
        self.assertEqual(baseline.match_words("seen_same_place", 1, 1, None, 3, 1, True),
                         "seen at the same place in 1 of 1 baseline capture; this capture holds 3 rows like it, "
                         "and no baseline capture held more than 1")

    def test_the_match_words_word_for_word(self):
        words = baseline.match_words
        self.assertEqual(words("seen_same_place", 2, 3), "seen at the same place in 2 of 3 baseline captures")
        self.assertEqual(words("seen_same_shape", 2, 3, "other_place"),
                         "seen with the same shape in 2 of 3 baseline captures, at another place in the same file")
        self.assertEqual(words("seen_same_shape", 2, 3, "not_compared"),
                         "seen with the same shape in 2 of 3 baseline captures; the place inside the file was not "
                         "compared")
        self.assertEqual(words("seen_same_shape", 2, 3, "not_in_files"),
                         "seen with the same shape in 2 of 3 baseline captures; not every function on this row lies "
                         "in a file, so its place inside a file was not compared")
        self.assertEqual(words("seen_same_shape", 2, 3, "no_callback_shown"),
                         "seen with the same shape in 2 of 3 baseline captures; this row shows no callback, so there "
                         "is no place inside a file to compare")
        self.assertEqual(words("program_seen", 2, 3),
                         "a program of its name was counted in 2 of 3 baseline captures, with no row like this one")
        self.assertEqual(words("program_not_seen", 0, 3),
                         "no program of its name was counted in any baseline capture")
        self.assertEqual(words("name_changed_for_showing", 0, 3),
                         "not matched: a name on this row was changed before it was shown")
        self.assertEqual(words("not_compared", 0, 0),
                         "not compared: no baseline named here is of this capture's build")

    def test_a_place_held_only_by_captures_of_another_ntdll_is_never_called_another_place(self):
        """The row's very place is in the baseline, in a capture with another ntdll.dll: the words must say the
        place was not compared, not that it was at another place."""
        mixed, _, _, _ = make("signals_other_ntdll", "behind")
        code, out, _, records, _ = compare("signals_world", mixed)
        lines, tried = out.splitlines(), 0
        for row in rows_of(report_records("signals_world")):
            answer = by_id(records)[row["id"]]
            key = baseline.key_of(row)
            if not (row["signals"] and offset_key(key) and baseline._in_files(key)):
                continue
            self.assertEqual((answer["answer"], answer["offsets"]), ("seen_same_shape", "compared"))
            line = next(line for line in lines if line.startswith("  %s  " % row["id"]))
            self.assertIn("; the place inside the file was not compared", line)
            tried += 1
        self.assertTrue(tried)

    def test_the_more_line_is_printed_once_per_program(self):
        """A7. Two programs named service.exe, each with the same rows: every place is held twice here and once
        in the baseline. One MORE line says so, counted at the place level, not one line per place."""
        code, out, _, records, _ = compare("exports_second_view", self.one)
        self.assertEqual(code, 0)
        more = [row for row in records if row["record"] == "row" and row["more_than_seen"]]
        self.assertGreater(len(more), 2)
        self.assertEqual({row["answer"] for row in more}, {"seen_same_place"})
        lines = [line for line in out.splitlines() if line.startswith("MORE: ")]
        self.assertEqual(lines, ["MORE: service.exe: %d rows are at a place or of a shape that this capture holds "
                                 "more often than any baseline capture held: %d counted at the place level, 0 at the "
                                 "shape level. The comparison file gives each row's counts." % (len(more), len(more))])

    def test_more_programs_than_any_baseline_capture_ran(self):
        code, out, _, records, _ = compare("exports_second_view", self.one)
        self.assertEqual(code, 0)
        self.assertIn("PROGRAM MORE: 2 programs here are named service.exe; no baseline capture held more than 1 "
                      "program of that name that the tool counted.", out.splitlines())
        programs = [p for p in records if p["record"] == "program"]
        self.assertEqual([(p["answer"], p["more_than_seen"]) for p in programs], [("program_seen", True)] * 2)

    def test_the_screen_says_its_sentences_word_for_word(self):
        code, out, _, records, path = compare("default", self.all)
        lines = out.splitlines()
        with open(self.all, "rb") as stream:
            sha = hashlib.sha256(stream.read()).hexdigest()
        rows = len(rows_of(report_records("default")))
        answers = records[0]["answers"]
        expected = [
            "Baseline 1: %s, SHA-256 %s. Made from 5 captures of Windows build 10000." % (self.all, sha),
            'Its maker says, in words of its own that the tool has not checked: "%s"' % SAYS,
            baseline.OFFSETS_COMPARED.format(compared=5, sources="5 captures"),
            "The tool cannot check what a baseline's maker says. A baseline made from a machine that already held "
            "unwanted code shows that code as seen.",
            "Of %d rows: %d seen at the same place, %d seen with the same shape, %d with a program of their name "
            "counted in a baseline capture but no row like them, %d with a program of their name counted in no "
            "baseline capture, %d not matched because a name was changed before it was shown, %d not matched "
            "because they have no key for a reason the comparison file names."
            % (rows, answers["seen_same_place"], answers["seen_same_shape"], answers["program_seen"],
               answers["program_not_seen"], answers["name_changed_for_showing"], answers["not_keyed"]),
            "READ FIRST: no row carries a signal or the findings' named match. A baseline takes no row off this "
            "list.",
            "NOT SEEN: 0 armed rows carry no signal and their program had no row like them in any baseline capture.",
            "PROGRAM NOT SEEN: 0 programs here have a name of which no program was counted in any baseline "
            "capture.",
            "NOT EXAMINED: the tool did not examine 0 programs here; their lines in the findings say why. A "
            "baseline says nothing of them.",
            "Every row is in %s, in the order to read them. Nothing is left out." % path,
            "Seen means a row of the same shape was in a capture its maker chose. It does not say what a row will "
            "do. A row placed on purpose can call a function that is also in a baseline.",
        ] + list(baseline.RISKS)
        self.assertEqual(lines, expected)
        self.assertEqual(baseline.OFFSETS_COMPARED.format(compared=5, sources="5 captures"),
                         "Offsets were compared with 5 of its 5 captures: those whose kernel and ntdll.dll are the "
                         "ones in this capture. The findings give no version for other files, so even there an "
                         "offset can match in another version of a file.")
        self.assertEqual(baseline.OFFSETS_NONE_SAME,
                         "Offsets were not compared: none of its captures has this capture's kernel and ntdll.dll. "
                         "A row that shows an offset was compared by its shape only; on the other rows, places "
                         "inside files were compared by file and by exported function name.")

    def test_no_baseline_named_is_refused(self):
        code, out, err = run("compare", FILES["default"], "--out", out_path("c.jsonl"))
        self.assertEqual(code, 2)
        self.assertEqual(err, "Refused: name a baseline with --baseline; none is used unless you name it.\n")

    def test_more_than_eight_baselines_are_refused(self):
        """Nine different baselines, so that the refusal is the limit and not the same file named twice."""
        nine = [make("default", says="Made-up baseline number %d" % number)[0] for number in range(9)]
        self.assertEqual(len({sha_of_file(path) for path in nine}), 9)
        code, _, err, records, _ = compare("default", *nine)
        self.assertEqual(code, 2)
        self.assertEqual(err, "Refused: at most 8 baselines are compared at once (limit)\n")
        self.assertIsNone(records)
        self.assertEqual(compare("default", *nine[:8])[0], 0)

    def test_a_row_id_not_in_the_tools_shape_is_refused(self):
        """The row id rule is what keeps capture text out of the comparison file through a row id."""
        for row_id in ("taskhost.exe:0x1:0x2", "LEAK text from capture", "\u0661234:0xd8812b000030:0xc",
                       "1234:0xD8812B000030:0xc"):
            def edit(records, row_id=row_id):
                next(r for r in records if r["record"] == "finding")["id"] = row_id
            findings = baseline_made.write_findings_edited("default", edit)
            out = out_path("c.jsonl")
            code, screen, err = run("compare", findings, "--baseline", self.one, "--out", out)
            with self.subTest(row_id=row_id):
                self.assertEqual((code, screen), (2, ""))
                self.assertEqual(len(err.splitlines()), 1)
                self.assertTrue(err.startswith("Refused: ") and err.rstrip().endswith(
                    "a row id is not in the shape the tool writes"), err)
                self.assertFalse(os.path.exists(out))

    def test_a_baseline_that_is_not_whole_is_refused(self):
        records = read_lines(self.one)
        records[1]["rows"] += 1
        code, _, err, compared, _ = compare("default", write_records(records))
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("counts", err)
        self.assertIsNone(compared)

    def test_an_existing_out_file_is_refused(self):
        _, _, _, _, path = compare("default", self.one)
        code, _, err = run("compare", FILES["default"], "--baseline", self.one, "--out", path)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_the_comparison_file_holds_no_text_from_the_capture(self):
        from tpwaits import note
        for name in SOURCES + OTHERS + ("temp_file", "renamed", "zero_width"):
            code, _, _, _, path = compare(name, self.all, self.one)
            findings = report_records(name)
            with open(path, encoding="utf-8") as stream:
                text = stream.read().casefold()
            names = set(note.capture_names(findings))
            names |= {(p.get("name") or "").casefold() for p in findings if p["record"] == "process"} - {""}
            # Object types are short words ("Timer" is also a part of a timer's row id), so they are looked
            # for as whole JSON values.
            types = {row["trigger"]["type"].casefold() for row in rows_of(findings) if row["trigger"].get("type")}
            with self.subTest(name=name):
                self.assertTrue(names)
                for one in names:
                    self.assertNotIn(one, text)
                for one in types:
                    self.assertNotIn(json.dumps(one), text)
                self.assertNotIn("\\", text)

    def test_findings_bytes_are_unchanged_and_the_judges_source_is_pinned(self):
        def read(name):
            with open(FILES[name], "rb") as stream:
                return stream.read()
        before = {name: read(name) for name in SOURCES}
        for name in SOURCES:
            compare(name, self.all)
            self.assertEqual(read(name), before[name])
            self.assertEqual(read(name), judged(name)[1])
        with open(os.path.join(ROOT, "tpwaits", "judge.py"), "rb") as stream:
            self.assertEqual(hashlib.sha256(stream.read()).hexdigest(),
                             "af79e81fb60bb40dc1b369375b7d42e2d713d50e42f3c252967ada261f745833")
        # The judge's bytes in a process that never imported tpwaits.baseline, and in this one, which has run it.
        script = ("import sys; sys.path.insert(0, %r); from tpwaits import report; from tpwaits.facts import Facts; "
                  "sys.stdout.buffer.write(report.to_bytes(report.build(Facts(%r))['findings']))"
                  % (ROOT, os.path.join(GOLDEN, "signals_world.jsonl")))
        alone = subprocess.run([sys.executable, "-I", "-B", "-c", script], capture_output=True, check=True).stdout
        self.assertNotIn("tpwaits.baseline", subprocess.run(
            [sys.executable, "-I", "-B", "-c", script.split("; sys.stdout")[0] + "; print(sorted(sys.modules))"],
            capture_output=True, text=True, check=True).stdout)
        self.assertEqual(alone, judged("signals_world")[1])
        with open(os.path.join(ROOT, "examples", "expected-findings.jsonl"), "rb") as stream:
            kept = stream.read()
        facts = os.path.join(ROOT, "examples", "made-up-facts.jsonl")
        self.assertEqual(report.to_bytes(report.build(Facts(facts))["findings"]), kept)

    def test_it_runs_as_a_module(self):
        done = subprocess.run([sys.executable, "-B", "-m", "tpwaits.baseline", "check", self.one], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith("WHOLE: "))


class NotExamined(unittest.TestCase):
    """F1: a program line with the statement "not_analysed" is a program the tool did not examine (it shows the
    signs of a program that has ended, or its handle table could not be read). Such a program is never counted
    as a program name in a baseline, and compare says nothing of it but how many there are.

    The made-up findings come from the judge: tests/baseline_made.py adds programs marked exited to the golden
    "default" facts (variants "ended" and "ended_service"); the golden "exited_and_unreadable_table" facts hold
    one program marked exited and one whose handle table could not be read."""

    @classmethod
    def setUpClass(cls):
        cls.one, _, _, _ = make("default")

    def not_examined(self, name):
        return [p for p in report_records(name) if p["record"] == "process" and p["statement"] == "not_analysed"]

    def test_the_made_up_findings_hold_what_the_tests_need(self):
        self.assertEqual([(p["pid"], p["name"], p["flags"]["exited"]) for p in self.not_examined("ended")],
                         [(5000, "gone.exe", True), (5004, "gone.exe", True), (5008, "gone.exe", True)])
        self.assertEqual(len(self.not_examined("ended_service")), 40)
        both = self.not_examined("exited_and_unreadable_table")
        self.assertEqual({(p["name"], p["flags"]["exited"]) for p in both}, {("gone.exe", True), ("odd.exe", False)})

    def test_make_counts_them_apart_and_never_as_a_program_name(self):
        path, code, out, err = make("ended")
        self.assertEqual((code, err), (0, ""))
        records = read_lines(path)
        source = records[1]
        self.assertEqual((source["programs"], source["programs_not_examined"]), (1, 3))
        names = [r["program"] for r in records if r["record"] == "program"]
        self.assertEqual(names, ["service.exe"])
        self.assertIn("programs counted: 1; programs the tool did not examine: 3.", out)
        # Forty lines of the name of the one program examined: the name is held once, with a count of 1.
        path, code, _, _ = make("ended_service")
        records = read_lines(path)
        self.assertEqual((records[1]["programs"], records[1]["programs_not_examined"]), (1, 40))
        self.assertEqual([(r["program"], r["in"]) for r in records if r["record"] == "program"],
                         [("service.exe", [[1, 1]])])
        # A program whose handle table could not be read is not examined either.
        path, code, _, _ = make("exited_and_unreadable_table")
        records = read_lines(path)
        self.assertEqual((records[1]["programs"], records[1]["programs_not_examined"]), (1, 2))
        self.assertEqual([r["program"] for r in records if r["record"] == "program"], ["service.exe"])

    def test_leave_out_comes_first(self):
        path, code, _, err = make("ended", leave_out=["gone.exe"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual((read_lines(path)[1]["programs"], read_lines(path)[1]["programs_not_examined"]), (1, 0))

    def test_check_needs_the_count(self):
        path, _, _, _ = make("ended")
        records = read_lines(path)
        del records[1]["programs_not_examined"]
        code, out, _ = run("check", write_records(records))
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: fields: line 2: "), out)
        records = read_lines(path)
        records[1]["programs_not_examined"] = -1
        code, out, _ = run("check", write_records(records))
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: count: line 2: "), out)

    def test_show_says_both_counts_per_source(self):
        path, _, _, _ = make("ended", "behind")
        code, out, _ = run("show", path)
        self.assertEqual(code, 0)
        records = read_lines(path)
        for source in records[1:3]:
            line = next(line for line in out.splitlines()
                        if line.startswith("  %d  findings %s" % (source["n"], source["findings_sha256"])))
            self.assertIn("  programs %d  programs not examined %d  " % (source["programs"],
                                                                        source["programs_not_examined"]), line)
        self.assertIn(baseline.NOT_EXAMINED_RISK, out.splitlines())

    def test_compare_answers_not_examined_and_counts_them_apart(self):
        code, out, _, records, _ = compare("ended", self.one)
        self.assertEqual(code, 0)
        programs = {p["pid"]: p for p in records if p["record"] == "program"}
        for pid in (5000, 5004, 5008):
            self.assertEqual(programs[pid], {"record": "program", "pid": pid, "answer": "not_examined", "in": 0,
                                             "of": 0, "more_than_seen": False, "no_key_reason": None})
        self.assertEqual(programs[1234]["answer"], "program_seen")
        self.assertEqual(records[0]["program_answers"],
                         {"program_seen": 1, "program_not_seen": 0, "name_changed_for_showing": 0,
                          "not_keyed": 0, "not_compared": 0, "not_examined": 3})
        lines = out.splitlines()
        self.assertIn("PROGRAM NOT SEEN: 0 programs here have a name of which no program was counted in any "
                      "baseline capture.", lines)
        self.assertIn("NOT EXAMINED: the tool did not examine 3 programs here; their lines in the findings say "
                      "why. A baseline says nothing of them.", lines)
        self.assertFalse([line for line in lines if "5000" in line or "gone.exe" in line])
        self.assertIn(baseline.NOT_EXAMINED_RISK, lines)
        # The rows are compared as before.
        self.assertEqual({row["answer"] for row in records if row["record"] == "row"},
                         {row["answer"] for row in compare("default", self.one)[3] if row["record"] == "row"})

    def test_many_lines_of_one_name_give_no_program_more(self):
        code, out, _, records, _ = compare("ended_service", self.one)
        self.assertEqual(code, 0)
        self.assertFalse([line for line in out.splitlines() if line.startswith("PROGRAM MORE")], out)
        programs = [p for p in records if p["record"] == "program"]
        self.assertEqual(sum(1 for p in programs if p["answer"] == "not_examined"), 40)
        self.assertEqual([(p["pid"], p["answer"], p["more_than_seen"]) for p in programs
                          if p["answer"] != "not_examined"], [(1234, "program_seen", False)])
        self.assertIn("NOT EXAMINED: the tool did not examine 40 programs here; their lines in the findings say "
                      "why. A baseline says nothing of them.", out.splitlines())

    def test_one_program_and_another_build(self):
        other, _, _, _ = make("build10001")
        code, out, _, records, _ = compare("exited_and_unreadable_table", other)
        self.assertEqual(code, 3)
        self.assertEqual(records[0]["program_answers"]["not_examined"], 2)
        self.assertEqual(records[0]["program_answers"]["not_compared"], 1)
        self.assertIn("NOT EXAMINED: the tool did not examine 2 programs here; their lines in the findings say "
                      "why. A baseline says nothing of them.", out.splitlines())
        self.assertEqual(baseline.not_examined_line(1),
                         "NOT EXAMINED: the tool did not examine 1 program here; its line in the findings says why. "
                         "A baseline says nothing of it.")

    def test_no_word_about_programs_says_ran_or_ended(self):
        texts = [baseline.OF_ROWS, baseline.PROGRAM_NOT_SEEN_LINE, baseline.PROGRAM_MORE, baseline.CANNOT_CHECK,
                 baseline.NOT_EXAMINED_RISK, baseline.MADE_SOURCE, baseline.SHOW_SOURCE]
        texts += list(baseline.MATCH_WORDS.values()) + list(baseline.RISKS) + [baseline.not_examined_line(n)
                                                                                for n in (0, 1, 2)]
        for text in texts:
            self.assertIsNone(re.search(r"(?<![a-z])(ran|ended|clean)(?![a-z])", text, re.IGNORECASE), text)


class Words(unittest.TestCase):
    """No fixed sentence, constant or field name of baseline.py may read as a verdict."""

    EXTRA = re.compile(r"(?<![a-z])(normal|usual|expected|good|known good|whitelist|allowlist|fine|ok|approved)"
                       r"(?![a-z])", re.IGNORECASE)
    # The one field name taken from the findings: a copy of their own field, so a reader can find the row.
    # baseline.py must read that field of every finding, and it copies it into each comparison row.
    COPIED_FIELDS = ("suspicious",)

    def strings(self, value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for key, item in value.items():
                yield from self.strings(key)
                yield from self.strings(item)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                yield from self.strings(item)

    def field_names(self, value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from self.field_names(item)
        elif isinstance(value, list):
            for item in value:
                yield from self.field_names(item)

    def assertNoVerdict(self, text, where):
        from tpwaits import note
        self.assertIsNone(note.VERDICT_PATTERN.search(text), "%s: %r" % (where, text))
        self.assertIsNone(self.EXTRA.search(text), "%s: %r" % (where, text))

    def test_every_constant_passes(self):
        for name, value in vars(baseline).items():
            if name.isupper() and not hasattr(value, "pattern"):
                for text in self.strings(value):
                    if text not in self.COPIED_FIELDS:
                        self.assertNoVerdict(text, name)

    def test_every_string_literal_of_the_module_passes(self):
        """Every string literal of tpwaits/baseline.py, read with the ast module, docstrings left out: each
        sentence the module can print or write is built from these. The one literal allowed to hold a listed
        word is the findings' own field name "suspicious", which the module must read and copies into its rows."""
        import ast
        with open(os.path.join(ROOT, "tpwaits", "baseline.py"), encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                first = node.body[0] if node.body else None
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docstrings.add(id(first.value))
        literals = [node for node in ast.walk(tree) if isinstance(node, ast.Constant)
                    and isinstance(node.value, str) and id(node) not in docstrings]
        self.assertGreater(len(literals), 200)
        allowed = [node for node in literals if node.value in self.COPIED_FIELDS]
        self.assertTrue(allowed)
        for node in literals:
            if node.value not in self.COPIED_FIELDS:
                self.assertNoVerdict(node.value, "baseline.py line %d" % node.lineno)

    def test_every_help_text_passes(self):
        parser = baseline.build_parser()
        self.assertNoVerdict(parser.format_help(), "help")
        for action in parser._subparsers._group_actions:
            for name, sub in action.choices.items():
                self.assertNoVerdict(sub.format_help(), name)

    def test_every_field_name_of_every_file_passes(self):
        path, _, _, _ = make(*SOURCES)
        _, _, _, compared, _ = compare("matches_world", path)
        for record in read_lines(path) + compared:
            for name in self.field_names(record):
                if name not in self.COPIED_FIELDS:
                    self.assertNoVerdict(name, "field")
            for text in self.strings(record):
                if record["record"] in ("row", "program", "compared") and text not in self.COPIED_FIELDS:
                    self.assertNoVerdict(text, "value")

    def test_no_message_sends_a_user_to_the_design_folder(self):
        """The copy of the code made for the private repository holds no design/ folder, so nothing the module
        prints or writes may send a user there: every string literal (docstrings and comments left out) and
        every help text."""
        import ast
        with open(os.path.join(ROOT, "tpwaits", "baseline.py"), encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        texts = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                 and isinstance(node.value, str) and id(node) not in docstrings]
        parser = baseline.build_parser()
        texts.append(parser.format_help())
        for action in parser._subparsers._group_actions:
            texts += [sub.format_help() for sub in action.choices.values()]
        for text in texts:
            self.assertNotIn("design", text.lower(), text)
            self.assertNotIn("BASELINE.md", text)

    def test_the_patterns_catch_what_they_must(self):
        from tpwaits import note
        for text in ("already compromised", "a hostile row", "name_changed_by_cleaning", "known good"):
            self.assertTrue(note.VERDICT_PATTERN.search(text) or self.EXTRA.search(text), text)


# ---- S4: show and diff, the audit ----------------------------------------------------------------------------

def planted(path, key):
    """A copy of a baseline with one more key line, in source 1, and its counts made to agree again."""
    records = read_lines(path)
    records.append({"record": "key", "k": key, "in": [[1, 1]]})
    keys = sorted((r for r in records if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
    records = [r for r in records if r["record"] != "key" and r["record"] != "end"] + keys
    records[0]["keys"] += 1
    records[1]["rows"] += 1
    return write_records(records)


class Show(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.path, _, _, _ = make(*SOURCES, "renamed", leave_out=["testprog.exe"])
        cls.records = read_lines(cls.path)
        with open(cls.path, "rb") as stream:
            cls.sha = hashlib.sha256(stream.read()).hexdigest()

    def test_show_says_what_the_baseline_holds_and_what_it_came_from(self):
        code, out, err = run("show", self.path, "--sha256", self.sha)
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("WHOLE: "))
        self.assertIn(baseline.SHOW_HEAD.format(path=self.path, sha=self.sha, sources="6 captures", build=10000,
                                                tool="tpwaits " + baseline.__version__, rules=1, format=1), lines)
        self.assertIn('Its maker says, in words of its own that the tool has not checked: "%s"' % SAYS, lines)
        for source in self.records[1:7]:
            line = next(line for line in lines if line.startswith("  %d  findings %s" % (source["n"],
                                                                                          source["findings_sha256"])))
            self.assertIn("nt_build_number 10000", line)
            self.assertIn('nt_build_lab "99999.1.amd64fre.made_up.000000-0000"', line)
            self.assertIn("kernel 1A2B3C4D5E6F708192A3B4C5D6E7F801/3", line)
            self.assertIn("signal rows %d" % source["signal_rows"], line)
        self.assertIn(baseline.SHOW_LEFT_OUT.format(rows="%d rows" % self.records[0]["left_out"][0]["rows"],
                                                    name="testprog.exe"), lines)
        self.assertIn(baseline.LEAVE_OUT_LIMIT, lines)
        shapes = {baseline.key_text(baseline.shape_of(r["k"])) for r in self.records if r["record"] == "key"}
        self.assertIn(baseline.SHOW_LEVELS.format(places="%d row shapes" % self.records[0]["keys"],
                                                  shapes=len(shapes),
                                                  programs="%d program name" % self.records[0]["programs"]),
                      lines)
        self.assertEqual(lines[-len(baseline.RISKS):], list(baseline.RISKS))

    def test_show_lists_programs_paths_functions_and_rare_shapes(self):
        code, out, _ = run("show", self.path, "--programs", "--paths", "--functions", "--rare")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertIn("  program service.exe: in 5 of 6 captures", lines)
        self.assertIn("  path \\windows\\system32\\kernel32.dll: in 5 of 6 captures", lines)
        functions = {(place["function"], place["file"]) for r in self.records if r["record"] == "key"
                     for place in (r["k"]["callback"], r["k"]["behind"]) if place and place.get("function")}
        self.assertTrue(functions)
        for function, path in functions:
            self.assertTrue(any(line.startswith("  function %s in %s: in " % (function, path)) for line in lines))
        rare = [r for r in self.records if r["record"] == "key" and len(r["in"]) == 1]
        self.assertIn(baseline.SHOW_RARE.format(keys=baseline.counted(len(rare), "row shape"), were="were",
                                                sources="6 captures"), lines)
        self.assertEqual(sum(1 for line in lines if line.startswith("  in 1 of 6 captures: ")), len(rare))

    def test_show_refuses_a_file_that_is_not_whole(self):
        records = copy.deepcopy(self.records)
        records[1]["rows"] += 1
        code, out, _ = run("show", write_records(records))
        self.assertEqual(code, 2)
        self.assertEqual(out.splitlines(), [out.splitlines()[0], baseline.CHECK_LIMIT])
        self.assertTrue(out.startswith("NOT WHOLE: counts: "))
        code, out, _ = run("show", self.path, "--sha256", "1" * 64)
        self.assertEqual(code, 2)


DESIGN_PAGE = os.path.join(ROOT, "design", "BASELINE.md")


@unittest.skipUnless(os.path.exists(DESIGN_PAGE),
                     "design/BASELINE.md is not here: the copy of the code made for the private repository holds "
                     "no design/ folder, so the page is checked in the working repository only")
class DesignPage(unittest.TestCase):
    """design/BASELINE.md gives the fixed sentences word for word: a change to one must change the page too."""

    def test_the_page_holds_the_fixed_sentences(self):
        with open(DESIGN_PAGE, encoding="utf-8") as stream:
            page = stream.read()
        read_first = baseline.read_first_heading(6, 2, True).replace("6 rows", "{n} rows").replace(
            "2 of them", "{a} of them").replace("and 4 were", "and {b} were")
        fixed = (baseline.CANNOT_CHECK, baseline.SEEN_MEANS, baseline.CHECK_LIMIT, baseline.DIFF_LIMIT,
                 baseline.LEAVE_OUT_LIMIT, baseline.OFFSETS_NONE_SAME, baseline.SHOW_BUILD_NOTE,
                 baseline.CHECK_WHOLE_SHA, baseline.NOT_COMPARED_BUILD.split(" {")[0],
                 baseline.MORE_SUFFIX.split(" {")[0], baseline.READ_FIRST_NONE, baseline.READ_FIRST_KEPT,
                 baseline.READ_FIRST_ONE_SEEN, baseline.READ_FIRST_ONE_NOT_SEEN, baseline.READ_FIRST_ONE_NOT_COMPARED,
                 baseline.READ_FIRST_NOT_COMPARED, read_first, baseline.DIFF_OFFSETS_NOT_COMPARED,
                 baseline.DIFF_OFFSETS_COMPARED.split("{b} of B")[1],
                 baseline.DIFF_PLACE_NOT_COMPARED.split("{b}")[1])
        for text in fixed + baseline.RISKS + tuple(baseline.MATCH_WORDS.values()) + tuple(
                baseline.NO_KEY_WORDS.values()) + tuple(baseline.NO_KEY_REASONS) + (
                baseline.FROM_BASELINE, baseline.PART_COMPARED.split(" {unused}")[0], baseline.ONE_NOT_COMPARED,
                baseline.SOME_NOT_COMPARED, baseline.MAKER_SAYS, baseline.MORE):
            self.assertIn(text, page)
        no_key = baseline.no_key_line(2, 3, [7]).replace("2 armed rows", "{n armed rows}").replace(
            "3 programs", "{m programs}").replace(": pid 7", ": pids {up to 20}")
        self.assertIn(no_key, page)
        self.assertIn(baseline.PROGRAM_NOT_SEEN_LINE.split(" {programs}")[0], page)
        self.assertIn(baseline.PROGRAM_NOT_SEEN_LINE.split("{have} ")[1].split("{pids}")[0], page)
        self.assertIn(baseline.PROGRAM_MORE.split("{most} ")[1], page)


    def test_the_limits_table_gives_the_constants(self):
        with open(DESIGN_PAGE, encoding="utf-8") as stream:
            page = stream.read()
        mib, b = 2 ** 20, baseline

        def number(value):
            return "{:,}".format(value)
        rows = [
            "| a baseline file | %d MiB (size checked before reading, and counted while reading) |"
            % (b.MAX_FILE_BYTES // mib),
            "| one line of it | %d KiB |" % (b.MAX_LINE_BYTES // 1024),
            "| sources / program lines / key lines | %s / %s / %s |" % (number(b.MAX_SOURCES), number(b.MAX_PROGRAMS),
                                                                      number(b.MAX_KEYS)),
            "| [source, count] entries in all | %s |" % number(b.MAX_IN_ENTRIES),
            "| one count | a whole number from 1 to %s |" % number(b.MAX_COUNT),
            "| one text | %d characters," % b.MAX_TEXT,
            "| the maker's words | printable ASCII, one line, 1 to %d characters," % b.MAX_SAYS,
            "| names left out | %s |" % number(b.MAX_LEFT_OUT),
            "| a build number | 1 to %s |" % number(b.MAX_BUILD),
            "| a findings file read | %d MiB (size checked before reading, and counted while reading) |"
            % (b.MAX_FINDINGS_BYTES // mib),
            "| baselines per compare | %d |" % b.MAX_BASELINES,
            "| the bytes of all baselines in one compare | %d MiB (sizes checked before reading, and counted while "
            "reading) |" % (b.MAX_COMPARE_BYTES // mib),
            "| `--top` | 0 to %s |" % number(b.MAX_TOP),
        ]
        for row in rows:
            self.assertIn(row, page)


class Diff(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.ours, _, _, _ = make(*SOURCES)
        cls.theirs, _, _, _ = make(*reversed(SOURCES))
        cls.other_ntdll, _, _, _ = make("other_ntdll", "signals_other_ntdll")
        cls.same, _, _, _ = make("default", "signals_world")
        cls.key = baseline.key_of(first_row(report_records("default"), lambda row: row["action"].get("callback")))

    def diff(self, a, b, *more):
        path = out_path("diff.jsonl")
        code, out, err = run("diff", a, b, "--out", path, *more)
        return code, out, err, (read_lines(path) if os.path.exists(path) else None)

    def test_a_baseline_against_itself_has_nothing_only_in_either(self):
        code, out, _, records = self.diff(self.ours, self.theirs)
        self.assertEqual(code, 0)
        self.assertEqual((records[0]["only_in_a"], records[0]["only_in_b"], records[0]["counts_differ"]), (0, 0, 0))
        self.assertEqual((records[0]["place_not_compared_a"], records[0]["place_not_compared_b"]), (0, 0))
        self.assertEqual(len(records), 2)
        code, out, _, records = self.diff(self.other_ntdll, self.other_ntdll)
        self.assertEqual(code, 0)
        self.assertEqual((records[0]["only_in_a"], records[0]["only_in_b"], records[0]["counts_differ"]), (0, 0, 0))
        self.assertIn(baseline.ONLY_IN.format(side="A", keys="0 row shapes"), out.splitlines())
        self.assertIn(baseline.ONLY_IN.format(side="B", keys="0 row shapes"), out.splitlines())
        self.assertEqual(out.splitlines()[-1], baseline.DIFF_LIMIT)

    def test_a_planted_key_lands_in_only_in_ours(self):
        key = dict(self.key, program="planted.exe")
        code, out, _, records = self.diff(planted(self.ours, key), self.theirs)
        self.assertEqual(code, 0)
        self.assertEqual((records[0]["only_in_a"], records[0]["only_in_b"]), (1, 0))
        item = records[1]
        self.assertEqual((item["side"], item["level"], item["k"]), ("only_in_a", "place", key))
        self.assertEqual(item["a"], {"in": 1, "of": 5, "least": 0, "most": 1})
        self.assertEqual(item["b"], {"in": 0, "of": 5, "least": 0, "most": 0})
        lines = out.splitlines()
        self.assertLess(lines.index(baseline.ONLY_IN.format(side="A", keys="1 row shape")),
                        lines.index(baseline.ONLY_IN.format(side="B", keys="0 row shapes")))
        self.assertTrue(any("planted.exe" in line and "in 1 of 5 in A; in 0 of 5 in B" in line for line in lines))

    def test_what_ours_would_leave_unseen_lands_in_only_in_theirs(self):
        code, out, _, records = self.diff(self.same, self.ours)
        self.assertEqual(code, 0)
        self.assertEqual(records[0]["only_in_a"], 0)
        self.assertGreater(records[0]["only_in_b"], 0)

    def test_counts_outside_the_other_range(self):
        records = read_lines(self.same)
        key = next(r for r in records if r["record"] == "key")
        key["in"][0][1] += 2
        records[key["in"][0][0]]["rows"] += 2
        code, out, _, diffed = self.diff(write_records(records), self.same)
        self.assertEqual(code, 0)
        self.assertEqual(diffed[0]["counts_differ"], 1)
        self.assertEqual(diffed[1]["side"], "counts_differ")
        self.assertIn(baseline.COUNTS_DIFFER.format(keys="1 row shape", are="is"), out.splitlines())

    def test_other_kernel_or_ntdll_compares_by_shape(self):
        code, out, _, records = self.diff(self.other_ntdll, self.same)
        self.assertEqual(code, 0)
        self.assertIn(baseline.DIFF_OFFSETS_NOT_COMPARED, out.splitlines())
        self.assertEqual((records[0]["only_in_a"], records[0]["only_in_b"]), (0, 0))
        self.assertFalse(records[0]["offsets_compared"])
        # No capture is shared, so every key with an offset of either side is listed as not compared.
        for side, path in (("a", self.other_ntdll), ("b", self.same)):
            offsets = sorted(baseline.key_text(r["k"]) for r in read_lines(path) if r["record"] == "key"
                             and offset_key(r["k"]))
            listed = sorted(baseline.key_text(r["k"]) for r in records[1:-1]
                            if r["side"] == "place_not_compared_" + side)
            self.assertTrue(offsets)
            self.assertEqual(listed, offsets)
            self.assertEqual(records[0]["place_not_compared_" + side], len(offsets))

    def test_different_identities_and_different_rows_give_shape_level_items(self):
        """The shape comparison must run: with it turned off, these offset keys would land nowhere."""
        signals, _, _, _ = make("signals_other_ntdll")
        plain, _, _, _ = make("default")
        code, out, _, records = self.diff(signals, plain)
        self.assertEqual(code, 0)
        shape_items = [r for r in records[1:-1] if r["side"] == "only_in_a" and r["level"] == "shape"]
        self.assertTrue(shape_items)
        for item in shape_items:
            self.assertEqual(item["k"], baseline.shape_of(item["k"]))
            self.assertEqual((item["a"]["of"], item["b"]["in"], item["b"]["of"]), (1, 0, 1))

    def test_a_planted_offset_key_on_a_capture_the_other_side_lacks_is_listed(self):
        """A has a capture with another ntdll.dll; B has none like it. A key with an offset planted on that
        capture cannot be compared at the place level: it is listed under PLACE NOT COMPARED, and its new shape
        lands in ONLY IN A at the shape level."""
        mixed, _, _, _ = make("default", "signals_other_ntdll")
        plain, _, _, _ = make("default")
        source = next(r["n"] for r in read_lines(mixed) if r["record"] == "source"
                      and r["ntdll"]["pdb_guid"] == "A" * 32)
        key = dict(self.key, program="planted.exe")
        self.assertTrue(offset_key(key))
        code, out, _, records = self.diff(baseline_made.plant(mixed, [key], source), plain)
        self.assertEqual(code, 0)
        listed = [r for r in records[1:-1] if r["side"] == "place_not_compared_a"]
        self.assertIn(key, [r["k"] for r in listed])
        item = next(r for r in listed if r["k"] == key)
        self.assertEqual((item["level"], item["a"]["in"], item["a"]["of"], item["b"]), ("place", 1, 2, None))
        self.assertEqual(records[0]["place_not_compared_a"], len(listed))
        self.assertEqual(records[0]["place_not_compared_b"], 0)
        shape = [r for r in records[1:-1] if r["side"] == "only_in_a" and r["k"] == baseline.shape_of(key)]
        self.assertEqual([r["level"] for r in shape], ["shape"])
        self.assertEqual((shape[0]["a"]["in"], shape[0]["a"]["of"], shape[0]["b"]["in"]), (1, 2, 0))
        lines = out.splitlines()
        heading = next(line for line in lines if line.startswith("PLACE NOT COMPARED: "))
        self.assertTrue(heading.startswith("PLACE NOT COMPARED: %d row shapes of A and 0 of B" % len(listed)),
                        heading)
        self.assertTrue(any(line.startswith("  A ") and "planted.exe" in line
                            and line.endswith("  in 1 of 2 captures of A") for line in lines))
        self.assertTrue(any(line.startswith("  shape ") and "planted.exe" in line
                            for line in lines[:lines.index(heading)]))

    def test_another_build_gives_exit_3(self):
        other, _, _, _ = make("build10001")
        code, out, _, records = self.diff(self.ours, other)
        self.assertEqual(code, 3)
        self.assertIn(baseline.DIFF_OTHER_BUILD.format(a=10000, b=10001), out.splitlines())
        self.assertIsNone(records)

    def test_diff_refuses_a_file_that_is_not_whole_and_an_existing_out(self):
        records = read_lines(self.ours)
        records[1]["rows"] += 1
        code, _, err, _ = self.diff(write_records(records), self.theirs)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        path = out_path("d.jsonl")
        self.assertEqual(run("diff", self.ours, self.theirs, "--out", path)[0], 0)
        code, _, err = run("diff", self.ours, self.theirs, "--out", path)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)

    def test_diff_and_show_print_a_key_as_the_file_holds_it(self):
        """A7. A key is printed as the JSON the file holds (sorted keys, the tool's spacing, non-ASCII written as
        escapes), so a reader can find it in the file, and no control character is printed."""
        key = dict(self.key, program='quotecaf\u00e9.exe')
        mine = planted(self.ours, key)
        path = out_path("diff.jsonl")
        code, out, _ = run("diff", mine, self.theirs, "--out", path)
        self.assertEqual(code, 0)
        with open(path, encoding="utf-8") as stream:
            written = stream.read()
        shown = next(line for line in out.splitlines() if "quote" in line)
        printed = shown.split("  place ", 1)[1].split("  in 1 of 5 in A")[0]
        self.assertEqual(printed, json.dumps(key, sort_keys=True))
        self.assertIn('"k": ' + printed, written)
        self.assertTrue(printed.isascii() and printed.isprintable())
        code, out, _ = run("show", mine, "--rare")
        shown = next(line for line in out.splitlines() if "quote" in line)
        with open(mine, encoding="utf-8") as stream:
            self.assertIn('"k": ' + shown.split(": ", 1)[1], stream.read())

    def test_the_diff_file_and_screen_pass_the_words_test(self):
        code, out, _, records = self.diff(planted(self.ours, dict(self.key, program="planted.exe")), self.same)
        words = Words("test_every_constant_passes")
        for record in records:
            for name in words.field_names(record):
                words.assertNoVerdict(name, "diff field")
        for line in out.splitlines():
            if "planted.exe" not in line:
                # The screen names the two files, and their folder's name is random: not the tool's words.
                words.assertNoVerdict(baseline_made.without_paths(line), "diff screen")


# ---- smaller rules the reviewers asked for -------------------------------------------------------------------

class Parses:
    """Count the calls of baseline.parse_baseline while in this block."""

    def __enter__(self):
        self.calls, self.kept = 0, baseline.parse_baseline

        def counting(data):
            self.calls += 1
            return self.kept(data)
        baseline.parse_baseline = counting
        return self

    def __exit__(self, *_):
        baseline.parse_baseline = self.kept


# A count of one with a plural noun: "1 captures", "in 1 of 1 baseline captures", "1 armed rows", ...
ONE_WITH_A_PLURAL = re.compile(r"(?<![0-9.])1 (?:[a-z]+ ){0,2}(?:captures|rows|programs|names|shapes)\b")


class SmallerRules(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.all, _, _, _ = make(*SOURCES)
        cls.one, _, _, _ = make("default")
        cls.records = read_lines(cls.all)

    # a. the end line's SHA-256
    def test_an_edit_that_keeps_the_counts_in_step_under_the_original_end_line_is_not_whole(self):
        records = copy.deepcopy(self.records)
        key = next(record for record in records if record["record"] == "key")
        key["in"][0][1] += 1
        records[key["in"][0][0]]["rows"] += 1
        code, out, _ = run("check", write_records(records, end="original"))
        self.assertEqual(code, 2)
        self.assertEqual(out.splitlines()[0], "NOT WHOLE: end: line %d: the SHA-256 in the end line does not agree "
                                              "with the lines before it" % len(records))

    def test_an_end_line_whose_hash_is_64_zeros_is_not_whole(self):
        records = copy.deepcopy(self.records)
        records[-1]["sha256_of_lines_before"] = "0" * 64
        code, out, _ = run("check", write_records(records, end="original"))
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: end: line %d: the SHA-256 in the end line" % len(records)), out)

    # b. a program line whose name is neither null nor text
    def test_a_program_line_whose_name_is_not_text_is_refused_in_make_and_compare(self):
        def edit(records):
            next(record for record in records if record["record"] == "process")["name"] = 5
        path = baseline_made.write_findings_edited("default", edit)
        code, _, err = run("make", path, "--out", out_path("b.jsonl"), "--says", SAYS)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("a program line has a name that is not text", err)
        code, _, err = run("compare", path, "--baseline", self.one, "--out", out_path("c.jsonl"))
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("a program line has a name that is not text", err)

    # c. each baseline read once; a limit on the bytes of all baselines in one compare
    def test_show_and_diff_parse_each_file_once(self):
        with Parses() as parses:
            self.assertEqual(run("show", self.all, "--rare")[0], 0)
        self.assertEqual(parses.calls, 1)
        with Parses() as parses:
            self.assertEqual(run("diff", self.all, self.one)[0], 0)
        self.assertEqual(parses.calls, 2)
        with Parses() as parses:
            self.assertEqual(run("diff", self.all, self.all)[0], 0)
        self.assertEqual(parses.calls, 1)

    def test_the_bytes_of_all_baselines_in_one_compare_are_limited(self):
        self.assertEqual(baseline.MAX_COMPARE_BYTES, 128 * 1024 * 1024)
        size = os.path.getsize(self.all) + os.path.getsize(self.one)
        with Limits(MAX_COMPARE_BYTES=size - 1):
            code, _, err, records, _ = compare("default", self.all, self.one)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("(limit)", err)
        self.assertIsNone(records)
        with Limits(MAX_COMPARE_BYTES=size):
            self.assertEqual(compare("default", self.all, self.one)[0], 0)

    # d. two survivors of the reviewers' mutations
    def test_program_4_and_another_program_of_the_same_name_have_two_program_keys(self):
        system, other = baseline.program_key("System", 4), baseline.program_key("System", 999)
        self.assertEqual(system, {"program": "system", "kernel_program": True})
        self.assertEqual(other, {"program": "system", "kernel_program": False})

    def test_rows_of_one_rank_follow_the_findings_read_first_order(self):
        """With an empty baseline every answer is the same, so only read_first_order can order the rows; it is
        not the order of the row ids."""
        empty, _, _, _ = make("default", leave_out=["service.exe"])
        _, _, _, records, _ = compare("matches_world", empty)
        order = report_records("matches_world")[0]["read_first_order"]
        rows = [record for record in records if record["record"] == "row"]
        for rank in (1, 2):
            ids = [row["id"] for row in rows if row["rank"] == rank]
            self.assertTrue(ids)
            self.assertEqual(ids, sorted(ids, key=order.index))
        self.assertNotEqual([row["id"] for row in rows if row["rank"] == 2],
                            sorted(row["id"] for row in rows if row["rank"] == 2))

    # e. check's last sentence, the rule "read", and the build number's words
    def test_checks_last_sentence_reads_right_whole_or_not(self):
        self.assertEqual(baseline.CHECK_LIMIT, "This check can show only that a file is whole and in order. It "
                                               "cannot show that its rows were ever seen on a machine.")

    def test_a_file_that_cannot_be_read_is_reported_under_its_own_rule(self):
        code, out, _ = run("check", out_path("missing.jsonl"))
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: read: "), out)
        with Limits(MAX_FILE_BYTES=100):
            code, out, _ = run("check", self.one)
        self.assertTrue(out.startswith("NOT WHOLE: size: "), out)

    def test_the_build_number_words_read_right_when_it_is_absent(self):
        code, out, _, _, _ = compare("no_number", self.one)
        self.assertEqual(code, 3)
        self.assertIn("This capture's findings give no nt_build_number that is a whole number and nt_build_lab "
                      "\"99999.1.amd64fre.made_up.000000-0000\".", out.splitlines())
        code, out, _, _, _ = compare("build10001", self.one)
        self.assertIn("This capture's findings give nt_build_number 10001 and nt_build_lab "
                      "\"99999.1.amd64fre.made_up.000000-0000\".", out.splitlines())
        _, _, out, _ = make("no_number")
        self.assertIn("(nt_build_number none given as a whole number, nt_build_lab", out)
        self.assertNotIn("nt_build_number not given", out)

    # f. counts of one
    def test_a_count_with_its_noun(self):
        self.assertEqual(baseline.counted(0, "row"), "0 rows")
        self.assertEqual(baseline.counted(1, "row"), "1 row")
        self.assertEqual(baseline.counted(2, "row shape"), "2 row shapes")
        self.assertEqual(baseline.counted(1, "capture"), "1 capture")

    def test_no_line_says_one_with_a_plural(self):
        self.assertIsNotNone(ONE_WITH_A_PLURAL.search("in 1 of 1 baseline captures"))
        self.assertIsNotNone(ONE_WITH_A_PLURAL.search("1 program names"))
        self.assertIsNone(ONE_WITH_A_PLURAL.search("11 rows, 0.1 rows"))
        one_capture, code, made, _ = make("renamed", leave_out=["testprog.exe"])
        self.assertEqual(code, 0)
        outputs = [made, make("signals_world")[2], make("zero_width")[2]]
        signals, _, _, _ = make("signals_world")
        for argv in (("check", self.one), ("show", self.one, "--programs", "--paths", "--functions", "--rare"),
                     ("show", one_capture), ("diff", self.one, signals), ("diff", signals, self.one),
                     ("diff", baseline_made.plant(self.one, [dict(baseline.key_of(first_row(
                         report_records("default"), lambda row: row["action"].get("callback"))),
                         program="planted.exe")]), self.one, "--top", "1")):
            outputs.append(run(*argv)[1])
        for name in ("default", "matches_world", "build10001", "second_program", "exports_second_view"):
            outputs.append(compare(name, self.one, top=1)[1])
        for out in outputs:
            for line in out.splitlines():
                self.assertIsNone(ONE_WITH_A_PLURAL.search(line), line)

    # g. text that reads as an address
    def test_a_name_that_reads_as_an_address_gets_no_key(self):
        row = copy.deepcopy(first_row(report_records("default"), lambda row: row["action"].get("callback")))
        set_text(row, "process.name", "7ff800003010")
        self.assertIsNone(baseline.key_of(row))
        set_text(row, "process.name", "service.exe")
        winsxs = ("\\Windows\\WinSxS\\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.1_none_"
                  "b555e41d4684ddec\\comctl32.dll")
        set_text(row, "action.callback_region.file", winsxs)
        self.assertEqual(baseline.key_of(row)["callback"]["file"], baseline.fold_case(winsxs))
        records = copy.deepcopy(self.records)
        next(r for r in records if r["record"] == "program")["program"] = "7ff800003010"
        code, out, _ = run("check", write_records(records))
        self.assertTrue(out.startswith("NOT WHOLE: text: "), out)

    # h. the maker's words: no space at either end, no run of spaces
    def test_says_with_spaces_at_an_end_or_in_a_run_is_refused(self):
        for says in (" lead", "trail ", "two  spaces", "honest" + " " * 200 + "READ FIRST: 0 rows"):
            path = out_path("b.jsonl")
            code, _, err = run("make", FILES["default"], "--out", path, "--says", says)
            with self.subTest(says=says[:12]):
                self.assertEqual(code, 2)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertFalse(os.path.exists(path))
            records = copy.deepcopy(self.records)
            records[0]["says"] = says
            code, out, _ = run("check", write_records(records))
            with self.subTest(says=says[:12], where="check"):
                self.assertTrue(out.startswith("NOT WHOLE: says: "), out)

    def test_wherever_the_makers_words_are_printed_the_line_says_whose_they_are(self):
        """A5. The rule on spaces does not stop a forged line where a terminal wraps, so every line that prints
        the maker's words says, on that same line, that they are the maker's own and that the tool has not
        checked them."""
        says = "Probe words for the test. READ FIRST: no row carries a signal"
        path, code, _, _ = make("signals_world", says=says)
        self.assertEqual(code, 0)
        outputs = [run("show", path)[1], compare("signals_world", path)[1], compare("signals_world", path, self.one)[1],
                   run("diff", path, self.one)[1]]
        printed = 0
        for out in outputs:
            for line in out.splitlines():
                if "Probe words" in line:
                    self.assertEqual(line, 'Its maker says, in words of its own that the tool has not checked: '
                                           '"%s"' % says)
                    printed += 1
        self.assertEqual(printed, 4)

    # i. a path part that already holds "<" or ">"
    def test_a_path_that_already_holds_angle_brackets_gets_no_key(self):
        row = copy.deepcopy(first_row(report_records("default"), lambda row: row["action"].get("callback")))
        for path in ("\\ProgramData\\Vendor\\<version>\\kernel32.dll", "\\Windows\\a>b\\kernel32.dll",
                     "\\Windows\\System32\\<guid>.dll"):
            set_text(row, "action.callback_region.file", path)
            with self.subTest(path=path):
                self.assertIsNone(baseline.key_of(row))
        set_text(row, "action.callback_region.file", "\\ProgramData\\Vendor\\4.18.1-0\\kernel32.dll")
        self.assertEqual(baseline.key_of(row)["callback"]["file"], "\\programdata\\vendor\\<version>\\kernel32.dll")
        records = copy.deepcopy(self.records)
        key = next(r for r in records if r["record"] == "key" and r["k"]["callback"].get("file"))
        key["k"]["callback"]["file"] = "\\windows\\<x>\\kernel32.dll"
        records = [r for r in records if r["record"] != "key"] + sorted(
            (r for r in records if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
        code, out, _ = run("check", write_records(records))
        self.assertTrue(out.startswith("NOT WHOLE: value: "), out)

    def test_a_write_that_fails_partway_leaves_no_file(self):
        """A7. A write cut short (a full disk, say) leaves no half-written file that the next run would refuse
        as already there."""
        import builtins
        import errno

        class Half:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.stream.close()

            def write(self, data):
                self.stream.write(data[:10])
                raise OSError(errno.ENOSPC, "No space left on device")

        def failing(path, mode="r", *args, **kwargs):
            stream = builtins.open(path, mode, *args, **kwargs)
            return Half(stream) if mode == "xb" else stream
        for argv in (["make", FILES["default"], "--says", SAYS], ["compare", FILES["default"], "--baseline", self.one],
                     ["diff", self.one, self.all]):
            path = out_path("out.jsonl")
            baseline.open = failing
            try:
                code, _, err = run(*(argv + ["--out", path]))
            finally:
                del baseline.open
            with self.subTest(command=argv[0]):
                self.assertEqual(code, 2)
                self.assertIn("could not be written (No space left on device)", err)
                self.assertFalse(os.path.exists(path))

    # j. a refusal keeps the end of a long path, and compare names a baseline by its position
    def test_a_refusal_keeps_the_end_of_a_long_path(self):
        folder = out_path("x")
        deep = os.path.join(folder, *(["a-long-folder-name"] * 8))
        os.makedirs(deep)
        broken = copy.deepcopy(self.records)
        broken[1]["rows"] += 1
        long_path = os.path.join(deep, "the-broken-baseline.jsonl")
        with open(write_records(broken), "rb") as source, open(long_path, "wb") as stream:
            stream.write(source.read())
        code, _, err, _, _ = compare("default", self.one, long_path)
        self.assertEqual(code, 2)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("baseline 2", err)
        self.assertIn("the-broken-baseline.jsonl", err)
        code, _, err, _, _ = compare("default", self.one, self.all, self.one)
        self.assertIn("baseline 3", err)
        self.assertIn("baseline 1", err)
        missing = os.path.join(deep, "the-missing-findings.jsonl")
        code, _, err = run("make", missing, "--out", out_path("b.jsonl"), "--says", SAYS)
        self.assertEqual(code, 2)
        self.assertIn("the-missing-findings.jsonl", err)

    # k2. A4: with several baselines, each row line names the baseline that gave its answer
    def test_each_row_line_names_the_baseline_that_gave_its_answer_and_takes_its_offsets(self):
        """Baseline 1 holds the capture's kernel and ntdll.dll but not its signal rows; baseline 2 has another
        ntdll.dll and holds the same rows. Baseline 2 gives the stronger answer: the row line names it, and the
        row's offsets are baseline 2's (not_compared), not baseline 1's (compared)."""
        plain, _, _, _ = make("default")
        other, _, _, _ = make("signals_other_ntdll")
        code, out, _, records, _ = compare("signals_world", plain, other, top=1000)
        self.assertEqual(code, 0)
        lines = out.splitlines()
        rows = by_id(records)
        tried = 0
        for row_id in report_records("signals_world")[0]["read_first_order"]:
            row = rows[row_id]
            line = next(line for line in lines if line.startswith("  %s  " % row_id))
            self.assertEqual(row["by_baseline"]["2"]["answer"], row["answer"])
            self.assertNotEqual(row["by_baseline"]["1"]["answer"], row["answer"])
            self.assertTrue(line.endswith("; this answer is from baseline 2"), line)
            if row["offsets"] != "no_offset":
                self.assertEqual((row["by_baseline"]["1"]["offsets"], row["by_baseline"]["2"]["offsets"]),
                                 ("compared", "not_compared"))
                self.assertEqual(row["offsets"], "not_compared")
                tried += 1
        self.assertTrue(tried)
        # With one baseline named, no row line names a baseline.
        _, out, _, _, _ = compare("signals_world", other, top=1000)
        self.assertFalse([line for line in out.splitlines() if "this answer is from baseline" in line])
        self.assertEqual(baseline.match_words("seen_same_place", 1, 1, None, 3, 1, True, 2),
                         "seen at the same place in 1 of 1 baseline capture; this capture holds 3 rows like it, "
                         "and no baseline capture held more than 1; this answer is from baseline 2")

    def test_a_named_baseline_of_another_build_is_said_plainly(self):
        """Exit 0 when one baseline named is of the capture's build; the screen says which were not compared."""
        other_build, _, _, _ = make("build10001")
        code, out, _, records, _ = compare("default", self.one, other_build)
        self.assertEqual(code, 0)
        self.assertIn("Compared with 1 of the 2 baselines named. Baseline 2 was not compared: its Windows build is "
                      "not this capture's, and no answer here is from it.", out.splitlines())
        self.assertEqual([one["used"] for one in records[0]["baselines"]], [True, False])
        second_other, _, _, _ = make("build10001", says="Another made-up baseline")
        code, out, _, _, _ = compare("default", other_build, self.one, second_other)
        self.assertIn("Compared with 1 of the 3 baselines named. Baselines 1 and 3 were not compared: their Windows "
                      "builds are not this capture's, and no answer here is from them.", out.splitlines())
        code, out, _, _, _ = compare("default", self.one, self.all)
        self.assertFalse([line for line in out.splitlines() if line.startswith("Compared with ")])

    # k. the offsets field, per baseline
    def test_offsets_are_given_per_baseline_and_the_row_takes_those_of_its_answer(self):
        other, _, _, _ = make("other_ntdll")
        same_files, _, _, _ = make("second_program")
        code, _, _, records, _ = compare("default", other, same_files)
        self.assertEqual(code, 0)
        tried = 0
        for row in (record for record in records if record["record"] == "row"):
            self.assertEqual(sorted(one["offsets"] for one in row["by_baseline"].values()),
                             sorted(row["by_baseline"][n]["offsets"] for n in ("1", "2")))
            if row["by_baseline"]["1"]["offsets"] == "no_offset":
                continue
            self.assertEqual((row["by_baseline"]["1"]["offsets"], row["by_baseline"]["2"]["offsets"]),
                             ("not_compared", "compared"))
            self.assertEqual((row["answer"], row["by_baseline"]["2"]["answer"]), ("seen_same_shape",
                                                                                   "program_not_seen"))
            self.assertEqual(row["offsets"], "not_compared")
            tried += 1
        self.assertTrue(tried)


class NoOpen:
    """While in this block, baseline.py may not open the given paths: a test that a size is refused before the
    file is read."""

    def __init__(self, *paths):
        self.paths = {os.path.abspath(path) for path in paths}

    def __enter__(self):
        import builtins

        def guarded(path, *args, **kwargs):
            if os.path.abspath(path) in self.paths:
                raise AssertionError("opened %s" % path)
            return builtins.open(path, *args, **kwargs)
        baseline.open = guarded

    def __exit__(self, *_):
        del baseline.open


class StatSaysEmpty:
    """While in this block, os.stat as baseline.py sees it gives a size of 0 for every file: a test that the
    bytes read are counted too, as for a file whose size changed after it was looked at."""

    def __enter__(self):
        real = os

        class Shim:
            def __getattr__(self, name):
                return getattr(real, name)

            @staticmethod
            def stat(path):
                class Size:
                    st_size = 0
                real.stat(path)
                return Size()
        baseline.os = Shim()

    def __exit__(self, *_):
        baseline.os = os


class Gaps(unittest.TestCase):
    """Rules the two reviewers of 2026-12-01 found no test for: each test here fails under the mutation they
    named (the code was already right)."""

    @classmethod
    def setUpClass(cls):
        cls.one, _, _, _ = make("default")
        cls.all, _, _, _ = make(*SOURCES)

    def diff(self, a, b):
        path = out_path("diff.jsonl")
        code, out, err = run("diff", a, b, "--out", path)
        self.assertEqual(code, 0, err)
        return out, read_lines(path)

    # diff: the place level over the shared captures only
    def test_diff_compares_an_offset_key_held_by_a_shared_capture_over_the_shared_captures_only(self):
        """A has a shared capture (default) and one that is not shared (another ntdll.dll). Counts that differ
        only in the capture that is not shared are not compared at the place level; counts that differ in the
        shared capture are, over one capture of each side."""
        mixed, _, _, _ = make("default", "other_ntdll")
        records = read_lines(mixed)
        shared = next(r["n"] for r in records if r["record"] == "source"
                      and r["findings_sha256"] == sha_of("default"))
        key = next(r for r in records if r["record"] == "key" and offset_key(r["k"]) and len(r["in"]) == 2)
        for source, differs in ((3 - shared, False), (shared, True)):
            edited = copy.deepcopy(records)
            line = next(r for r in edited if r["record"] == "key" and r["k"] == key["k"])
            next(entry for entry in line["in"] if entry[0] == source)[1] += 2
            next(r for r in edited if r["record"] == "source" and r["n"] == source)["rows"] += 2
            _, diffed = self.diff(write_records(edited), self.one)
            items = [r for r in diffed[1:-1] if r["k"] == key["k"]]
            with self.subTest(source="shared" if differs else "not shared"):
                self.assertEqual(diffed[0]["counts_differ"], 1 if differs else 0)
                if differs:
                    self.assertEqual([(r["side"], r["level"], r["a"]["of"], r["b"]["of"]) for r in items],
                                     [("counts_differ", "place", 1, 1)])
                    self.assertEqual((items[0]["a"]["least"], items[0]["a"]["most"]), (3, 3))
                else:
                    self.assertEqual(items, [])

    # diff: least as well as most
    def test_counts_that_differ_in_least_only_are_listed(self):
        both, _, _, _ = make("default", "other_ntdll")
        records = read_lines(both)
        key = next(r for r in records if r["record"] == "key" and len(r["in"]) == 2)
        dropped = key["in"].pop()
        next(r for r in records if r["record"] == "source" and r["n"] == dropped[0])["rows"] -= dropped[1]
        _, diffed = self.diff(both, write_records(records))
        self.assertEqual(diffed[0]["counts_differ"], 1)
        item = next(r for r in diffed[1:-1] if r["side"] == "counts_differ")
        self.assertEqual((item["a"]["least"], item["a"]["most"], item["b"]["least"], item["b"]["most"]), (1, 1, 0, 1))

    # "same files" needs both identities, in compare and in diff
    def test_a_baseline_with_no_ntdll_identity_compares_no_offset_even_with_the_same_kernel(self):
        """Findings with a kernel identity and a null ntdll.dll one, made into a baseline and compared with
        themselves: the kernels agree and both ntdll.dll identities are null, yet no offset is compared."""
        a18, code, _, _ = make("a18_memory_fails_at_ntdll")
        self.assertEqual(code, 0)
        source = read_lines(a18)[1]
        self.assertIsNotNone(source["kernel"])
        self.assertIsNone(source["ntdll"])
        code, out, _, records, _ = compare("a18_memory_fails_at_ntdll", a18)
        self.assertEqual(code, 0)
        self.assertIn(baseline.OFFSETS_NO_IDENTITY.format(what="ntdll.dll"), out.splitlines())
        rows = [r for r in records if r["record"] == "row"]
        self.assertTrue([r for r in rows if r["offsets"] == "not_compared"])
        self.assertNotIn("compared", {r["offsets"] for r in rows})
        self.assertEqual(records[0]["baselines"][0]["same_files"], 0)
        self.assertNotIn("seen_same_place", {r["answer"] for r in rows if r["offsets"] == "not_compared"})
        again, _, _, _ = make("a18_memory_fails_at_ntdll", says="The same findings, made again")
        out, diffed = self.diff(a18, again)
        self.assertIn(baseline.DIFF_OFFSETS_NOT_COMPARED, out.splitlines())
        self.assertFalse(diffed[0]["offsets_compared"])

    # ranks 4 and 5, the answer order inside a rank, and the NOT SEEN count
    def test_rank_4_and_rank_5(self):
        armed = {"suspicious": [], "signals": [], "status": "armed_verified"}
        rank = baseline._rank
        self.assertEqual(rank(armed, "seen_same_place", True), 5)
        self.assertEqual(rank(armed, "seen_same_place", False), 6)
        self.assertEqual(rank(armed, "seen_same_shape", False), 5)
        for answer in ("name_changed_for_showing", "not_keyed", "not_compared", "program_seen", "program_not_seen"):
            self.assertEqual(rank(armed, answer, False), 4, answer)
        self.assertEqual(rank(dict(armed, status="not_armed"), "not_keyed", False), 6)

    def test_rows_of_one_rank_and_one_place_are_ordered_by_answer(self):
        place = baseline._row_order
        weaker = place(4, 7, "name_changed_for_showing", 5, "9:0x1:0x1")
        stronger = place(4, 7, "program_seen", 3, "1:0x1:0x1")
        self.assertLess(weaker, stronger)
        self.assertLess(place(4, 7, "program_seen", 1, "9:0x1:0x1"), place(4, 7, "program_seen", 2, "1:0x1:0x1"))
        self.assertLess(place(4, 6, "program_seen", 9, "9:0x1:0x1"), weaker)
        self.assertLess(place(3, 9, "seen_same_place", 9, "9:0x1:0x1"), weaker)

    def test_not_seen_counts_no_row_with_no_key(self):
        for name in ("zero_width", "hexname"):
            code, out, _, records, _ = compare(name, self.one)
            with self.subTest(name=name):
                self.assertGreater(records[0]["ranks"]["4"], 0)
                self.assertIn("NOT SEEN: 0 armed rows carry no signal and their program had no row like them in any "
                              "baseline capture.", out.splitlines())

    # ASCII digits only, and the PDB GUID
    def test_a_build_lab_that_starts_with_other_digits_gives_no_build(self):
        with self.assertRaises(baseline.Refused):
            baseline.build_of({"build": {"nt_build_number": None, "nt_build_lab": "\u0661\u0669041.1.amd64fre"}})
        self.assertEqual(baseline.build_of({"build": {"nt_build_number": None, "nt_build_lab": "19041.1"}}),
                         (19041, None, "19041.1"))

    def test_a_pdb_guid_is_upper_cased_and_must_be_ascii(self):
        part = baseline._identity_part
        self.assertEqual(part({"pdb_guid": "1a2b-3c", "pdb_age": 2}), {"pdb_guid": "1A2B-3C", "pdb_age": 2})
        self.assertIsNone(part({"pdb_guid": "1A2B\u00df", "pdb_age": 2}))
        self.assertIsNone(part({"pdb_guid": "1A2B\ufb00", "pdb_age": 2}))
        self.assertIsNone(part({"pdb_guid": "1A2B", "pdb_age": -1}))

    # the limits, against their numbers
    def test_the_limits_are_the_numbers_the_page_gives(self):
        self.assertEqual(
            (baseline.MAX_FILE_BYTES, baseline.MAX_LINE_BYTES, baseline.MAX_SOURCES, baseline.MAX_PROGRAMS,
             baseline.MAX_KEYS, baseline.MAX_IN_ENTRIES, baseline.MAX_COUNT, baseline.MAX_TEXT, baseline.MAX_SAYS,
             baseline.MAX_LEFT_OUT, baseline.MAX_BUILD, baseline.MAX_FINDINGS_BYTES, baseline.MAX_BASELINES,
             baseline.MAX_COMPARE_BYTES, baseline.MAX_TOP),
            (64 * 2 ** 20, 64 * 2 ** 10, 1000, 100000, 1000000, 20000000, 10000000, 300, 600, 1000, 10000000,
             512 * 2 ** 20, 8, 128 * 2 ** 20, 100000))

    # each half of each pair of size checks
    def test_a_file_too_large_is_refused_before_it_is_opened(self):
        with Limits(MAX_FILE_BYTES=100), NoOpen(self.one):
            code, out, _ = run("check", self.one)
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: size: "), out)

    def test_a_file_is_counted_while_it_is_read_too(self):
        with Limits(MAX_FILE_BYTES=100), StatSaysEmpty():
            code, out, _ = run("check", self.one)
        self.assertEqual(code, 2)
        self.assertTrue(out.startswith("NOT WHOLE: size: "), out)

    def test_a_findings_file_is_counted_while_it_is_read_too(self):
        with Limits(MAX_FINDINGS_BYTES=100), StatSaysEmpty():
            _, code, _, err = make("default")
        self.assertEqual(code, 2)
        self.assertIn("is larger than 100 bytes, the most a findings file may be (limit)", err)

    def test_the_sum_of_the_baselines_is_refused_before_any_is_opened(self):
        size = os.path.getsize(self.all) + os.path.getsize(self.one)
        with Limits(MAX_COMPARE_BYTES=size - 1), NoOpen(self.all, self.one):
            code, _, err, records, _ = compare("default", self.all, self.one)
        self.assertEqual(code, 2)
        self.assertIn("(limit)", err)
        self.assertIsNone(records)

    def test_the_sum_of_the_baselines_is_counted_while_they_are_read_too(self):
        size = os.path.getsize(self.all) + os.path.getsize(self.one)
        with Limits(MAX_COMPARE_BYTES=size - 1), StatSaysEmpty():
            code, _, err, records, _ = compare("default", self.all, self.one)
        self.assertEqual(code, 2)
        self.assertIn("(limit)", err)
        self.assertIsNone(records)


class SecondReview(unittest.TestCase):
    """What the second two reviewers of 2026-12-01 found: a row line that named a baseline no answer came from,
    rows and programs with no key missing from the screen, a program line with no row counted by a name the
    tool could not check, and rules that no test held."""

    @classmethod
    def setUpClass(cls):
        cls.one, _, _, _ = make("default")

    @staticmethod
    def no_key_answers(records, kind):
        return [(one["answer"], one["no_key_reason"]) for one in records if one["record"] == kind]

    # review A, finding 1: no row line names a baseline when no baseline was compared
    def test_no_row_line_names_a_baseline_when_none_is_of_the_build(self):
        first, _, _, _ = make("build10001")
        second, _, _, _ = make("matches_build10001")
        code, out, _, records, _ = compare("signals_world", first, second, top=1000)
        self.assertEqual(code, 3)
        lines = out.splitlines()
        row_lines = [line for line in lines if line.startswith("  1234:")]
        self.assertEqual(len(row_lines), len(report_records("signals_world")[0]["read_first_order"]))
        for line in row_lines:
            self.assertTrue(line.endswith("not compared: no baseline named here is of this capture's build"), line)
        self.assertFalse([line for line in lines if "this answer is from baseline" in line])
        # review A, finding 3: with no baseline compared, no "Compared with" line either
        self.assertFalse([line for line in lines if line.startswith("Compared with ")])
        self.assertEqual({row["answer"] for row in records if row["record"] == "row"}, {"not_compared"})

    # review A, finding 3: on a tie the lowest number answers, and the row takes that baseline's offsets
    def test_on_a_tie_the_lowest_numbered_baseline_answers_and_gives_the_offsets(self):
        same_files, _, _, _ = make("second_program")
        other_ntdll, _, _, _ = make("second_program_other_ntdll")
        for order, offsets in (((same_files, other_ntdll), "compared"), ((other_ntdll, same_files), "not_compared")):
            code, out, _, records, _ = compare("signals_world", *order, top=1000)
            self.assertEqual(code, 0)
            lines, tried = out.splitlines(), 0
            for row_id in report_records("signals_world")[0]["read_first_order"]:
                row = by_id(records)[row_id]
                self.assertEqual({one["answer"] for one in row["by_baseline"].values()}, {"program_not_seen"})
                line = next(line for line in lines if line.startswith("  %s  " % row_id))
                self.assertTrue(line.endswith("; this answer is from baseline 1"), line)
                if row["offsets"] != "no_offset":
                    self.assertEqual(row["offsets"], offsets)
                    tried += 1
            self.assertTrue(tried)

    # review A, finding 2 (a, b) and review B, finding 3: no_key_reason is null unless the answer is not_keyed
    def test_no_key_reason_is_null_unless_the_answer_is_not_keyed(self):
        code, _, _, records, _ = compare("zero_width", self.one)
        self.assertEqual(set(self.no_key_answers(records, "row")), {("name_changed_for_showing", None)})
        self.assertEqual(self.no_key_answers(records, "program"), [("name_changed_for_showing", None)])
        other_build, _, _, _ = make("build10001")
        code, _, _, records, _ = compare("hexname", other_build)
        self.assertEqual(code, 3)
        self.assertEqual(set(self.no_key_answers(records, "row")), {("not_compared", None)})
        self.assertEqual(self.no_key_answers(records, "program"), [("not_compared", None)])

    def findings_with(self, name, *changes):
        """The default findings with the raw text of process.name changed on its first rows: one change per
        row, in order; "changed" gives other bytes, "missing" deletes them. Registered under `name`."""
        def edit(records):
            for row, change in zip(rows_of(records), changes):
                if change == "changed":
                    row["raw_text"]["process.name"] = report.raw("other.exe")
                else:
                    del row["raw_text"]["process.name"]
        FILES[name] = baseline_made.write_findings_edited("default", edit)
        return name

    # review A, finding 2 (c, d): a program line says a name was changed when any row shows it so
    def test_a_program_line_says_a_changed_name_first_and_else_the_reason(self):
        for changes, answer in ((("changed", "missing"), ("name_changed_for_showing", None)),
                                (("missing", "changed"), ("name_changed_for_showing", None)),
                                (("missing",), ("not_keyed", "raw_text_missing"))):
            with self.subTest(changes=changes):
                code, _, err, records, _ = compare(self.findings_with("raw_" + "_".join(changes), *changes), self.one)
                self.assertEqual(code, 0, err)
                self.assertEqual(self.no_key_answers(records, "program"), [answer])
        # A shown name whose kept bytes are not UTF-8: the program line gives that reason.
        def unreadable(records):
            rows_of(records)[0]["raw_text"]["process.name"] = "ff"
        FILES["raw_unreadable"] = baseline_made.write_findings_edited("default", unreadable)
        code, _, err, records, _ = compare("raw_unreadable", self.one)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.no_key_answers(records, "program"), [("not_keyed", "raw_text_unreadable")])

    # review A, finding 2 (e, f): two reasons for no key that no test held
    def test_a_file_place_with_no_file_name_and_a_shown_name_that_is_not_text(self):
        row = copy.deepcopy(first_row(report_records("default"),
                                      lambda row: (row["action"].get("callback_region") or {}).get("kind") == "file"))
        self.assertIsNone(baseline.keyed(row)[2])
        for file_name in ("", None):
            changed = copy.deepcopy(row)
            changed["action"]["callback_region"]["file"] = file_name
            changed["raw_text"].pop("action.callback_region.file", None)
            with self.subTest(file_name=file_name):
                self.assertEqual(baseline.keyed(changed)[2], "malformed_place")
        changed = copy.deepcopy(row)
        changed["process"]["name"] = 12
        self.assertEqual(baseline.keyed(changed)[2], "raw_text_unreadable")

    # review A, finding 2 (g): the order of the answers is the page's
    @unittest.skipUnless(os.path.exists(DESIGN_PAGE), "design/BASELINE.md is not in this copy")
    def test_the_answers_from_least_to_most_matched_are_in_the_pages_order(self):
        with open(DESIGN_PAGE, encoding="utf-8") as stream:
            page = stream.read()
        part = page.split("**Answers**, from the least matched to the most:", 1)[1].split("With several", 1)[0]
        self.assertEqual(tuple(re.findall(r"`([a-z_]+)`", part)), baseline.WEAKEST_FIRST)

    # review A, finding 5: a key longer than the screen's limit is cut, and says how much was left out
    def test_a_long_key_is_cut_with_the_count_left_out(self):
        key = {"program": "\u00e9" * 300, "path": "\u00e9" * 300}
        text = json.dumps(key, sort_keys=True)
        self.assertGreater(len(text), baseline.MAX_KEY_SHOWN)
        shown = baseline._key_shown(key)
        self.assertEqual(shown, "%s... [%d more]" % (text[:baseline.MAX_KEY_SHOWN],
                                                    len(text) - baseline.MAX_KEY_SHOWN))
        self.assertTrue(shown.isascii())
        short = {"program": "a.exe"}
        self.assertEqual(baseline._key_shown(short), json.dumps(short, sort_keys=True))

    # review B, finding 1: rows and programs with no key have a line of their own, with pids
    def test_rows_and_programs_with_no_key_have_their_own_line(self):
        for name in ("hexname", "zero_width"):
            code, out, _, records, _ = compare(name, self.one)
            rows = sum(1 for row in records if row["record"] == "row" and row["rank"] == 4)
            self.assertGreater(rows, 1)
            with self.subTest(name=name):
                self.assertIn("NO KEY: %d armed rows carry no signal and have no key, so no baseline can match "
                              "them. 1 program here has no name that a baseline can match: pid 1234. The "
                              "comparison file gives the reason for each." % rows, out.splitlines())
        _, out, _, _, _ = compare("default", self.one)
        self.assertFalse([line for line in out.splitlines() if line.startswith("NO KEY")])
        self.assertEqual(baseline.no_key_line(1, 0, []),
                         "NO KEY: 1 armed row carries no signal and has no key, so no baseline can match it. 0 "
                         "programs here have no name that a baseline can match. The comparison file gives the "
                         "reason for each.")

    # verifier of track A: NO KEY counts only armed rows with no signal (rank 4), never a row with no key that
    # carries a signal or the findings' named match, or one that is not armed
    def test_no_key_counts_only_the_armed_rows_with_no_signal(self):
        for name in ("hexname_signals", "hexname_not_armed"):
            code, out, _, records, _ = compare(name, self.one)
            rows = [row for row in records if row["record"] == "row"]
            no_key = [row for row in rows if row["answer"] in (baseline.NAME_CHANGED, baseline.NOT_KEYED)]
            ranked_4 = [row for row in no_key if row["rank"] == 4]
            others = [row for row in no_key if row["rank"] != 4]
            with self.subTest(name=name):
                self.assertEqual(len(no_key), len(rows))                     # no row of these has a key
                self.assertTrue(ranked_4 and others)
                if name == "hexname_signals":
                    self.assertTrue(all(row["signals"] or row["suspicious"] for row in others))
                else:
                    self.assertTrue(all(not row["armed"] for row in others))
                self.assertIn(baseline.no_key_line(len(ranked_4), 1, [1234]), out.splitlines())

    # review B, finding 2: a program line with no row keeps no bytes of its name, so it is not counted by it
    def test_a_program_with_no_row_is_not_keyed_in_compare_and_not_counted_in_make(self):
        for name in ("no_rows_zero_width", "no_rows_plain"):
            code, out, _, records, _ = compare(name, self.one)
            self.assertEqual(code, 0)
            programs = {one["pid"]: (one["answer"], one["no_key_reason"]) for one in records
                        if one["record"] == "program"}
            with self.subTest(name=name):
                self.assertEqual(programs, {1234: ("program_seen", None), 2000: ("not_keyed", "raw_text_missing")})
                self.assertFalse([line for line in out.splitlines() if line.startswith("PROGRAM MORE")])
                self.assertIn("NO KEY: 0 armed rows carry no signal and have no key, so no baseline can match them. "
                              "1 program here has no name that a baseline can match: pid 2000. The comparison file "
                              "gives the reason for each.", out.splitlines())
                path, code, _, _ = make(name)
                self.assertEqual(code, 0)
                records = read_lines(path)
                self.assertEqual([one["program"] for one in records if one["record"] == "program"], ["service.exe"])
                self.assertEqual(records[1]["programs"], 1)


class WhatTheComparisonFileSays(unittest.TestCase):
    """Round 3: the comparison file says which of compare's wordings a row got, and each baseline's maker's
    words as the screen prints them, so that "tpwaits note --comparison" can print the screen's very words."""

    SHAPE_REASONS = ("no_callback_shown", "not_compared", "not_in_files", "other_place")

    @classmethod
    def setUpClass(cls):
        cls.all, _, _, _ = make(*SOURCES)
        cls.mixed, _, _, _ = make("signals_other_ntdll", "behind")
        # The same baseline with every offset moved by one byte: the same shapes at other places.
        records = read_lines(make("signals_world")[0])
        for record in records:
            for place in ((record["k"]["callback"], record["k"]["behind"]) if record["record"] == "key" else ()):
                if place and place.get("offset"):
                    place["offset"] = "0x%x" % (int(place["offset"], 16) + 1)
        keys = sorted((r for r in records if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
        cls.moved = write_records([r for r in records if r["record"] not in ("key", "end")] + keys)

    def test_a_row_line_says_which_wording_of_a_shape_applied_and_only_for_a_shape(self):
        met = set()
        for name, path in (("signals_world", self.mixed), ("signals_world", self.moved), ("default", self.all),
                           ("temp_file", self.all), ("zero_width", self.all), ("hexname_signals", self.all)):
            code, out, _, records, _ = compare(name, path, top=baseline.MAX_TOP)
            shown = {}
            for line in out.splitlines():
                parts = line.split("  ")
                if len(parts) == 3 and parts[0] == "" and baseline.ROW_ID.fullmatch(parts[1]):
                    shown[parts[1]] = parts[2]
            for row in (record for record in records if record["record"] == "row"):
                with self.subTest(name=name, row=row["id"]):
                    if row["answer"] == baseline.SEEN_SHAPE:
                        self.assertIn(row["shape_reason"], self.SHAPE_REASONS)
                        met.add(row["shape_reason"])
                    else:
                        self.assertIsNone(row["shape_reason"])
                    if row["id"] in shown:
                        why = row["shape_reason"] or row["no_key_reason"]
                        self.assertEqual(shown[row["id"]], baseline.match_words(
                            row["answer"], row["in"], row["of"], why, row["here"], row["most"],
                            row["more_than_seen"]))
        self.assertEqual(met, set(self.SHAPE_REASONS))

    def test_each_baseline_entry_holds_the_makers_words_as_the_screen_prints_them(self):
        says = 'Made-up "lab" captures, judged from the golden facts'
        path, code, _, _ = make("default", says=says)
        self.assertEqual(code, 0)
        code, out, _, records, _ = compare("default", path, self.all)
        self.assertEqual(code, 0)
        named = records[0]["baselines"]
        self.assertEqual(named[0]["says_shown"], "Made-up 'lab' captures, judged from the golden facts")
        self.assertEqual(named[0]["says_sha256"], hashlib.sha256(says.encode("ascii")).hexdigest())
        self.assertEqual(named[1]["says_shown"], SAYS)
        for one in named:
            self.assertIn(baseline.MAKER_SAYS.format(says=one["says_shown"]), out.splitlines())

    def test_the_longest_maker_words_keep_the_comparison_files_lines_within_the_limit(self):
        # The maker's words are at most MAX_SAYS characters of printable ASCII; JSON doubles a backslash.
        says = "\\" * baseline.MAX_SAYS
        paths = []
        for _ in range(baseline.MAX_BASELINES):
            path, code, _, _ = make("default", says=says)
            self.assertEqual(code, 0)
            paths.append(path)
        # Each baseline file must differ, or compare refuses it as named twice: plant one key in each.
        row = first_row(report_records("default"), lambda row: True)
        planted = [baseline_made.plant(path, [dict(baseline.key_of(row), program="p%d.exe" % number)])
                   for number, path in enumerate(paths)]
        code, _, err, records, path = compare("default", *planted)
        self.assertEqual(code, 0, err)
        with open(path, "rb") as stream:
            lines = stream.read().splitlines()
        self.assertLessEqual(max(len(line) for line in lines), baseline.MAX_LINE_BYTES)
        self.assertEqual(records[0]["baselines"][0]["says_shown"], says)


class WordsTrueForEveryKindWithNoFile(unittest.TestCase):
    """Track C2: of the three kinds of signals.NO_FILE, only private_no_file says no file is behind the memory.
    For mapped_no_file_name no file name was read, and not_listed lies in no region the reader listed. The
    fixed limit compare and show print must be true for all three."""

    def test_the_limit_says_no_more_than_that_no_file_name_was_read(self):
        from tpwaits import signals
        self.assertEqual(signals.NO_FILE, ("private_no_file", "mapped_no_file_name", "not_listed"))
        line = next(risk for risk in baseline.RISKS if risk.startswith("Where a function lies"))
        self.assertEqual(line, "Where a function lies in memory for which no file name was read, a baseline "
                               "cannot say where it lies: such a row is compared by its shape only.")
        self.assertFalse([risk for risk in baseline.RISKS if "with no file" in risk])
        # Each such row is keyed by its kind alone, so it is compared by its shape only: true of all three.
        row = first_row(report_records("signals_world"),
                        lambda row: row["action"]["callback_region"]["kind"] == "private_no_file")
        for kind in signals.NO_FILE:
            changed = copy.deepcopy(row)
            changed["action"]["callback_region"] = {"kind": kind}
            key = baseline.key_of(changed)
            self.assertEqual(key["callback"], {"where": kind})
            self.assertEqual(baseline.shape_of(key), key)


class NoCallbackShown(unittest.TestCase):
    """2026-12-02 (orders a47 and a48, lab machines only): on 24 quiet boots almost half of all rows show no
    callback at all, and each one seen with the same shape was given shape_reason not_in_files and the words
    "not every function on this row lies in a file". Such a row shows no function. It now gets the reason
    no_callback_shown and words of its own. A row that shows a function outside a file keeps not_in_files and
    its words; a row in a file keeps other_place or not_compared. The answer and its rank do not change."""

    NO_CALLBACK = "; this row shows no callback, so there is no place inside a file to compare"
    NOT_IN_FILES = "; not every function on this row lies in a file, so its place inside a file was not compared"

    @classmethod
    def setUpClass(cls):
        FILES["every_place"] = baseline_made.write_findings_edited("signals_world",
                                                                   baseline_made.places_of_every_kind)
        FILES["no_callback_behind"] = baseline_made.write_findings_edited(
            "timer_queue", baseline_made.no_callback_with_a_function_behind)
        cls.own, code, _, err = make("every_place")
        assert code == 0, err

    @classmethod
    def tearDownClass(cls):
        # Other classes loop over FILES; these two are this class's own.
        del FILES["every_place"], FILES["no_callback_behind"]

    def screen_lines(self, out):
        found = {}
        for line in out.splitlines():
            parts = line.split("  ")
            if len(parts) == 3 and parts[0] == "" and baseline.ROW_ID.fullmatch(parts[1]):
                found[parts[1]] = parts[2]
        return found

    def test_a_row_that_shows_no_callback_gets_its_own_reason_in_the_file_and_on_the_screen(self):
        code, out, err, records, _ = compare("every_place", self.own, top=baseline.MAX_TOP)
        self.assertEqual(code, 0, err)
        shown, answers = self.screen_lines(out), by_id(records)
        met = {}
        for row in rows_of(report_records("every_place")):
            key, answer = baseline.key_of(row), answers[row["id"]]
            where = key["callback"]["where"]
            with self.subTest(row=row["id"], where=where):
                if where == "file":
                    self.assertEqual(answer["answer"], "seen_same_place")
                    continue
                self.assertEqual(answer["answer"], "seen_same_shape")
                self.assertIn(row["id"], shown)            # each carries a signal, so the screen lists it
                if where == baseline.NO_CALLBACK:
                    self.assertIsNone(key["behind"])
                    self.assertEqual(answer["shape_reason"], "no_callback_shown")
                    self.assertEqual(shown[row["id"]], "seen with the same shape in 1 of 1 baseline capture"
                                     + self.NO_CALLBACK)
                else:
                    self.assertEqual(answer["shape_reason"], "not_in_files")
                    self.assertEqual(shown[row["id"]], "seen with the same shape in 1 of 1 baseline capture"
                                     + self.NOT_IN_FILES)
                self.assertEqual(answer["rank"], 2)        # a signal, not seen at the same place: as before
                met[where] = met.get(where, 0) + 1
        self.assertEqual(met, {baseline.NO_CALLBACK: 1, "private_no_file": 1, "mapped_no_file_name": 1,
                               "not_listed": 1})
        counted = {one: sum(1 for row in answers.values() if row["answer"] == one) for one in baseline.WEAKEST_FIRST}
        self.assertEqual(records[0]["answers"], counted)

    def test_a_row_in_a_file_keeps_other_place_or_not_compared(self):
        moved = read_lines(self.own)
        for record in moved:
            for place in ((record["k"]["callback"], record["k"]["behind"]) if record["record"] == "key" else ()):
                if place and place.get("offset"):
                    place["offset"] = "0x%x" % (int(place["offset"], 16) + 1)
        keys = sorted((r for r in moved if r["record"] == "key"), key=lambda r: baseline.key_text(r["k"]))
        moved = write_records([r for r in moved if r["record"] not in ("key", "end")] + keys)
        other_ntdll, _, _, _ = make("signals_other_ntdll")
        met = set()
        for against in (moved, other_ntdll):
            code, _, err, records, _ = compare("every_place", against)
            self.assertEqual(code, 0, err)
            answers = by_id(records)
            for row in rows_of(report_records("every_place")):
                key, answer = baseline.key_of(row), answers[row["id"]]
                if baseline._in_files(key) and answer["answer"] == "seen_same_shape":
                    self.assertIn(answer["shape_reason"], ("other_place", "not_compared"))
                    met.add(answer["shape_reason"])
                elif key["callback"]["where"] == baseline.NO_CALLBACK and answer["answer"] == "seen_same_shape":
                    self.assertEqual(answer["shape_reason"], "no_callback_shown")
        self.assertEqual(met, {"other_place", "not_compared"})

    def test_a_key_with_no_callback_and_a_function_behind_keeps_not_in_files(self):
        """The judge never writes such a row, but a key can hold one: it shows a function, behind the helper,
        and that function lies in no file."""
        row = first_row(report_records("no_callback_behind"), lambda row: row["action"].get("behind"))
        key = baseline.key_of(row)
        self.assertEqual((key["callback"], key["behind"]), ({"where": "none"}, {"where": "private_no_file"}))
        path, code, _, err = make("no_callback_behind")
        self.assertEqual(code, 0, err)
        code, _, err, records, _ = compare("no_callback_behind", path)
        self.assertEqual(code, 0, err)
        answer = by_id(records)[row["id"]]
        self.assertEqual((answer["answer"], answer["shape_reason"]), ("seen_same_shape", "not_in_files"))

    def test_every_golden_row_that_shows_no_callback_gets_the_new_reason_against_a_baseline_of_itself(self):
        tried = 0
        for name in SOURCES:
            path, code, _, err = make(name)
            self.assertEqual(code, 0, err)
            _, _, _, records, _ = compare(name, path)
            answers = by_id(records)
            for row in rows_of(report_records(name)):
                key = baseline.key_of(row)
                if key and key["callback"]["where"] == baseline.NO_CALLBACK:
                    with self.subTest(name=name, row=row["id"]):
                        self.assertEqual((answers[row["id"]]["answer"], answers[row["id"]]["shape_reason"]),
                                         ("seen_same_shape", "no_callback_shown"))
                    tried += 1
        self.assertGreater(tried, 2)


class MoreSuspiciousRowsThanAListMayName(unittest.TestCase):
    """2026-12-02. Findings may hold more suspicious rows than an AI's list may name (note.MAX_ROWS, 50): a large
    machine in daily use, or a lab capture with a test program. "note" refuses such findings, since no list
    could name every one; a baseline has no list, so make, check and compare take them like any other findings.
    Before the mend, make and compare refused them with the note's words (exit 2)."""

    @classmethod
    def setUpClass(cls):
        baseline_made.write_many_suspicious()
        cls.made = {}
        for name in baseline_made.MANY_SUSPICIOUS:
            cls.made[name] = make(name)

    def test_the_findings_hold_more_suspicious_rows_than_a_list_may_name(self):
        from tpwaits import note
        for name, (_, _, suspicious) in baseline_made.MANY_SUSPICIOUS.items():
            header = report_records(name)[0]
            self.assertEqual(header["suspicious"]["count"], suspicious)
            self.assertGreater(suspicious, note.MAX_ROWS)

    def test_make_and_check(self):
        for name, (path, code, out, err) in self.made.items():
            with self.subTest(name=name):
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.strip())
                self.assertEqual(run("check", path)[:3:2], (0, ""))

    def test_compare_against_a_baseline_of_the_same_findings(self):
        for name, (path, _, _, _) in self.made.items():
            with self.subTest(name=name):
                code, out, err, records, _ = compare(name, path)
                self.assertEqual((code, err), (0, ""))
                rows = by_id(records)
                findings_rows = rows_of(report_records(name))
                self.assertEqual(sorted(rows), sorted(row["id"] for row in findings_rows))
                keyed = 0
                for row in findings_rows:
                    key = baseline.key_of(row)
                    if key is None:
                        continue
                    keyed += 1
                    answer = rows[row["id"]]
                    expected = "seen_same_place" if key["callback"]["where"] == "file" else "seen_same_shape"
                    self.assertEqual(answer["answer"], expected, row["id"])
                self.assertGreater(keyed, 0)

    def test_the_screen_says_how_many_rows_to_read_first_it_did_not_print(self):
        """The screen prints --top READ FIRST rows (50 by default) and then says how many more there are; it
        never drops one without a word. Every row is in the comparison file."""
        name = "suspicious_302"
        path = self.made[name][0]
        findings_rows = rows_of(report_records(name))
        first = sum(1 for row in findings_rows if row["signals"] or row["suspicious"])
        self.assertGreater(first, baseline.TOP)
        for top in (None, 0, 7, first - 1, first, first + 5):
            with self.subTest(top=top):
                code, out, _, records, _ = compare(name, path, top=top)
                self.assertEqual(code, 0)
                shown = baseline.TOP if top is None else top
                printed = [line for line in out.splitlines()
                           if re.fullmatch(r"  \S+  .+", line) and line.split()[0] in by_id(records)]
                self.assertEqual(len(printed), min(shown, first))
                more = [line for line in out.splitlines() if line.startswith("  ... and ")]
                if shown < first:
                    self.assertEqual(more, [baseline.READ_FIRST_MORE.format(rows=first - shown)])
                else:
                    self.assertEqual(more, [])
                self.assertEqual(sum(1 for record in records if record["record"] == "row" and record["rank"] <= 3),
                                 first)


class NamesTakenFromNote(unittest.TestCase):
    """baseline.py relies on two names of note.py that begin with an underscore. A rename must fail here."""

    def test_parse_json_reads_json_and_refuses_a_key_given_twice(self):
        from tpwaits import note
        self.assertEqual(note._parse_json('{"a": 1, "b": [2]}'), {"a": 1, "b": [2]})
        with self.assertRaises(note._RepeatedKey) as caught:
            note._parse_json('{"a": 1, "a": 2}')
        self.assertEqual(caught.exception.key, "a")
        self.assertTrue(issubclass(note._RepeatedKey, ValueError))
        for text in ("not json", "[" * 100000):
            with self.assertRaises(ValueError):
                note._parse_json(text)


class TheGuidesWorkedExample(unittest.TestCase):
    """USING.md gives seven commands that try baselines on made-up data, the hash of the file the fourth one
    makes, and lines the commands print. A baseline names the version of the tool that judged its sources, so
    a raised version changes that hash and the guide would go stale without a word. This runs the guide's own
    lines as a user would, in a folder of their own, and holds what they do against what the guide says."""

    MADE = "Baseline written to mine.jsonl: 2 captures of build 10000, 1 program name, 13 row shapes. SHA-256 "
    OF = ("Of 17 rows: 8 seen at the same place, 0 seen with the same shape, 9 with a program of their name "
          "counted in a baseline capture but no row like them, ")
    READ_FIRST = ("READ FIRST: 6 rows carry a signal or the findings' named match. 0 of them were seen at the "
                  "same place in a baseline capture and 6 were not. A baseline takes no row off this list.")

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "USING.md"), encoding="utf-8") as stream:
            guide = stream.read()
        cls.guide = " ".join(guide.split())
        cls.blocks = [block for block in guide.split("```") if "baseline make a.jsonl b.jsonl" in block]
        cls.commands = [shlex.split(line) for block in cls.blocks[:1] for line in block.splitlines()
                        if line.startswith("python3 -m tpwaits ")]
        cls.scratch = tempfile.TemporaryDirectory()
        golden = os.path.join(cls.scratch.name, "tests", "golden")
        os.makedirs(golden)
        for name in ("default", "behind", "signals_world"):
            shutil.copy(os.path.join(ROOT, "tests", "golden", name + ".jsonl"), golden)
        cls.ran = [subprocess.run([sys.executable, "-B"] + words[1:], cwd=cls.scratch.name, capture_output=True,
                                  text=True, env=dict(os.environ, PYTHONPATH=ROOT)) for words in cls.commands]

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def done(self, *words):
        """The one command of the example whose words after "tpwaits" begin with these."""
        found = [done for command, done in zip(self.commands, self.ran) if tuple(command[3:3 + len(words)]) == words]
        self.assertEqual(len(found), 1, words)
        return found[0]

    def test_the_guide_holds_the_example_once_with_its_seven_commands(self):
        self.assertEqual(len(self.blocks), 1)
        self.assertEqual([command[3] for command in self.commands], ["judge"] * 3 + ["baseline"] * 4)
        self.assertEqual([command[4] for command in self.commands[3:]], ["make", "check", "show", "compare"])

    def test_each_judge_exits_3_and_every_baseline_command_exits_0(self):
        self.assertEqual([done.returncode for done in self.ran], [3, 3, 3, 0, 0, 0, 0],
                         [done.stderr for done in self.ran])

    def test_make_prints_the_line_the_guide_gives(self):
        self.assertTrue(self.done("baseline", "make").stdout.splitlines()[-1].startswith(self.MADE))
        self.assertIn(self.MADE, self.guide)

    def test_the_hash_in_the_guide_is_the_hash_of_the_file_the_example_makes(self):
        given = self.commands[4][self.commands[4].index("--sha256") + 1]
        self.assertEqual(given, sha_of_file(os.path.join(self.scratch.name, "mine.jsonl")),
                         "USING.md's worked example gives the hash of mine.jsonl; it changes with the tool's "
                         "version: put the new one into the guide")
        self.assertIn("WHOLE: its SHA-256 is the one given.", self.done("baseline", "check").stdout.splitlines())

    def test_compare_prints_the_two_lines_the_guide_quotes(self):
        screen = self.done("baseline", "compare").stdout
        for line in (self.OF, self.READ_FIRST):
            self.assertIn(line, screen)
        self.assertIn(self.OF + "...", self.guide)
        self.assertIn(self.READ_FIRST, self.guide)


if __name__ == "__main__":
    unittest.main()
