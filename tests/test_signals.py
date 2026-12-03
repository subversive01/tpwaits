#!/usr/bin/env python3
"""Signals: the facts that make a row worth reading first. Run: python3 -I tests/test_signals.py

The made-up capture is the reader test's: twelve waits whose callbacks lie in kernel32.dll, and a timer queue.
Into it go the things a signal is about:

    wait 0    its argument is a saved processor state that resumes at kernel32.dll's ResumeHere
    wait 1    made with the older call: behind Windows' helper, ntdll.dll's NtContinue and a saved state
    wait 2    its argument is a block the size of a saved state, all zeros           (no signal)
    wait 3    the same, filled with a pattern                                        (no signal)
    wait 4    a saved state that resumes in no memory the program has                (set aside)
    wait 5    its function lies in no file
    wait 6    its function is the start of kernel32.dll's Plain
    timer 1   a thread-pool timer whose argument is a saved state
    timer 3   a timer-queue timer: behind Windows' helper, a function and a saved state
"""
import contextlib
import io
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import with_end
import test_plugin as made                                  # noqa: E402  its made-up capture and stand-ins

from tpwaits import cli, collect, report, signals           # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402

RESUME, PLAIN, NTCONTINUE = made.K32 + 0x3000, made.K32 + 0x1060, made.NTDLL + 0x2000
HELPER = made.NTDLL + 0x79F0                                # Windows' helper for timer-queue timers, as in the lab's layout
STACK = made.HEAP + 0xE00
STATE_0, RECORD_1, STATE_1 = made.HEAP + 0x100, made.HEAP + 0x300, made.HEAP + 0x400
ZEROS, PATTERN, STATE_4 = made.HEAP + 0x500, made.HEAP + 0x600, made.HEAP + 0x700
NO_FILE_CODE = made.HEAP + 0x900
NOWHERE = 0x30000000000                                     # inside no region of the made-up program
STATE_T1, STATE_T3 = made.QUEUE_MEM + 0x1B00, made.QUEUE_MEM + 0x1900


def state(resume, stack=STACK, flags=0x10000F, arguments=(0x11, 0x22, 0x33, 0x44)):
    """The first 0x100 bytes of a saved processor state, as Windows' public headers lay it out."""
    body = bytearray(0x100)
    struct.pack_into("<I", body, 0x30, flags)
    struct.pack_into("<H", body, 0x38, 0x33)
    struct.pack_into("<Q", body, 0x98, stack)
    struct.pack_into("<Q", body, 0xF8, resume)
    for offset, value in zip((0x80, 0x88, 0xB8, 0xC0), arguments):
        struct.pack_into("<Q", body, offset, value)
    return bytes(body)


def poke(user, address, data):
    page = address & ~0xFFF
    blob = bytearray(user.blobs[page])
    blob[address - page:address - page + len(data)] = data
    user.blobs[page] = bytes(blob)


def wait_record(index):
    return made.HEAP + 0x1000 + 0x200 * index


def build(ntdll_path=None):
    """The made-up capture's facts. ntdll_path: another full path for the region ntdll.dll is mapped in."""
    kernel, user, proc = made.capture(timer=True)
    if ntdll_path is not None:
        region = next(vad for vad in proc.vads if vad.start == made.NTDLL)
        region.name = ntdll_path
    memory, store = made.timer_queue(kernel, user, proc)
    # The timers. Timer 3 is a timer-queue timer: its callback is Windows' helper, its context the record behind.
    struct.pack_into("<Q", memory, made.TIMER_RECORDS[3] + 0x50 - made.QUEUE_MEM, HELPER)
    struct.pack_into("<Q", memory, made.BEHIND_RECORD + 0x28 - made.QUEUE_MEM, STATE_T3)
    memory[STATE_T3 - made.QUEUE_MEM:STATE_T3 - made.QUEUE_MEM + 0x100] = state(RESUME)
    struct.pack_into("<Q", memory, made.TIMER_RECORDS[1] + 0x58 - made.QUEUE_MEM, STATE_T1)
    memory[STATE_T1 - made.QUEUE_MEM:STATE_T1 - made.QUEUE_MEM + 0x100] = state(PLAIN)
    store()
    # The waits.
    poke(user, wait_record(0) + 0x58, struct.pack("<Q", STATE_0))
    poke(user, STATE_0, state(RESUME))
    behind = bytearray(0x60)
    struct.pack_into("<QQ", behind, 0x20, NTCONTINUE, STATE_1)          # the function the program registered, its argument
    struct.pack_into("<Q", behind, 0x38, 4)                             # handle 4: the event the wait is armed on
    poke(user, wait_record(1) + 0x58, struct.pack("<Q", RECORD_1))
    poke(user, RECORD_1, behind)
    poke(user, STATE_1, state(RESUME + 0x10, arguments=(0xA, 0xB, 0xC, 0xD)))
    poke(user, wait_record(2) + 0x58, struct.pack("<Q", ZEROS))
    poke(user, wait_record(3) + 0x58, struct.pack("<Q", PATTERN))
    poke(user, PATTERN, bytes((7 * i + 3) % 251 for i in range(0x100)))
    poke(user, wait_record(4) + 0x58, struct.pack("<Q", STATE_4))
    poke(user, STATE_4, state(NOWHERE))
    poke(user, wait_record(5) + 0x50, struct.pack("<Q", NO_FILE_CODE))
    made.map_image(user, made.K32, made.module_image([("ResumeHere", 0x3000), ("Plain", 0x1060)]))
    made.map_image(user, made.NTDLL, made.module_image([("NtContinue", 0x2000), ("ZwContinue", 0x2000)]))
    return made.run_reader(kernel, user, [proc])[1]


RECORDS = build()
FINDINGS = report.build(Facts(records=RECORDS))["findings"]


def rows():
    return [r for r in FINDINGS if r["record"] == "finding"]


def wait(index):
    return next(r for r in rows() if r["kind"] != "timer" and r["action"].get("record") == hex(wait_record(index)))


def timer(index):
    return next(r for r in rows() if r["kind"] == "timer" and r["action"]["record"] == hex(made.TIMER_RECORDS[index]))


def names(row):
    return [signal["signal"] for signal in row["signals"]]


class TheReader(unittest.TestCase):
    def test_a_saved_state_is_told_from_its_own_flags_and_addresses(self):
        good = collect.saved_state(state(RESUME))
        self.assertEqual(good, {"flags": "0x10000f", "resume": hex(RESUME), "stack": hex(STACK),
                                "arguments": ["0x11", "0x22", "0x33", "0x44"], "cs": "0x33"})
        for flags in (0x100001, 0x10007F, 0x8010000F):                 # one part; every part; a flag Windows adds
            self.assertIsNotNone(collect.saved_state(state(RESUME, flags=flags)), hex(flags))
        for flags in (0x1000F, 0x100000, 0x10010F, 0x0, 0x30000F):     # 32-bit; no part; an unknown part; none; two kinds
            self.assertIsNone(collect.saved_state(state(RESUME, flags=flags)), hex(flags))
        self.assertIsNone(collect.saved_state(state(0)))                              # it resumes nowhere
        self.assertIsNone(collect.saved_state(state(RESUME, stack=0xFFFF800000001000)))    # a kernel address as its stack
        self.assertIsNone(collect.saved_state(state(RESUME)[:0xF0]))
        self.assertIsNone(collect.saved_state(None))

    def test_each_state_behind_an_argument_leaves_one_line(self):
        found = {r["addr"]: r for r in RECORDS if r["kind"] == "state"}
        self.assertEqual(sorted(found), sorted(hex(a) for a in (STATE_0, STATE_1, STATE_4, STATE_T1, STATE_T3)))
        self.assertEqual((found[hex(STATE_1)]["resume"], found[hex(STATE_1)]["pid"]), (hex(RESUME + 0x10), made.PID))
        self.assertEqual(RECORDS[-1]["records"]["state"], 5)            # counted in the end line like any kind

    def test_the_place_a_state_resumes_at_is_named_like_a_callback(self):
        named = {(r["file"].split("\\")[-1], r["rva"]): r for r in RECORDS if r["kind"] == "export"}
        self.assertEqual(named[("kernel32.dll", "0x3000")]["exact"], ["ResumeHere"])
        self.assertEqual(named[("kernel32.dll", "0x3010")]["before"], ["ResumeHere", "0x10"])

    def test_a_state_reached_from_two_records_is_written_once(self):
        kernel, user, proc = made.capture()
        for index, record in ((0, RECORD_1), (1, RECORD_1 + 0x80)):     # two records behind two waits, one state
            poke(user, wait_record(index) + 0x58, struct.pack("<Q", record))
            poke(user, record + 0x28, struct.pack("<Q", STATE_0))
        poke(user, wait_record(2) + 0x58, struct.pack("<Q", STATE_0))   # and a third wait hands it over directly
        poke(user, STATE_0, state(RESUME))
        records = made.run_reader(kernel, user, [proc])[1]
        self.assertEqual(sum(1 for r in records if r["kind"] == "behind"), 3)
        self.assertEqual(sum(1 for r in records if r["kind"] == "state"), 1)


class TheSignals(unittest.TestCase):
    def test_every_row_has_a_list_and_most_are_empty(self):
        self.assertTrue(all(isinstance(r["signals"], list) for r in rows()))
        marked = sorted(r["id"] for r in rows() if r["signals"])
        self.assertEqual(len(marked), 6)
        self.assertEqual(FINDINGS[0]["signals"]["rows"], marked)

    def test_an_argument_that_is_a_saved_state_says_where_it_would_resume(self):
        row = wait(0)
        self.assertEqual(names(row), ["argument_is_a_saved_processor_state"])
        signal = row["signals"][0]
        self.assertEqual((signal["argument"], signal["resumes_at"], signal["stack"], signal["stack_in"], signal["flags"]),
                         (hex(STATE_0), hex(RESUME), hex(STACK), "private_no_file", "0x10000f"))
        self.assertEqual((signal["resumes_in"]["kind"], signal["resumes_in"]["function"]), ("file", "ResumeHere"))
        self.assertEqual(signal["first_arguments"], ["0x11", "0x22", "0x33", "0x44"])
        self.assertIn("Signal: the argument points at a saved processor state. A function that restores it would make "
                      "the thread go on at %s, which lies inside the file" % hex(RESUME), row["sentence"])
        self.assertIn("the start of its exported function ResumeHere", row["sentence"])

    def test_behind_windows_helper_the_programs_own_function_and_argument_are_the_ones_looked_at(self):
        row = wait(1)
        self.assertEqual(row["action"]["behind"]["callback"], hex(NTCONTINUE))
        self.assertEqual(names(row), ["named_function_as_callback", "argument_is_a_saved_processor_state"])
        named, saved = row["signals"]
        self.assertEqual((named["file"], named["function"], named["function_also"]), ("ntdll.dll", "NtContinue", ["ZwContinue"]))
        self.assertIn("restores a saved processor state", named["known_use"])
        self.assertEqual((saved["argument"], saved["resumes_at"]), (hex(STATE_1), hex(RESUME + 0x10)))
        self.assertEqual(saved["resumes_in"]["nearest_function_before"], {"name": "ResumeHere", "offset": "0x10"})
        self.assertIn("Signal: this function is the very start of NtContinue, which ntdll.dll offers by name. "
                      "This function restores a saved processor state", row["sentence"])
        quick = timer(3)                                                # the timer-queue timer
        self.assertEqual(quick["action"]["behind"]["made_with"], "timer_queue_timer")
        self.assertEqual(names(quick), ["argument_is_a_saved_processor_state"])
        self.assertEqual(quick["signals"][0]["argument"], hex(STATE_T3))

    def test_a_timers_own_argument_is_looked_at_too(self):
        row = timer(1)
        self.assertEqual(names(row), ["argument_is_a_saved_processor_state"])
        self.assertEqual(row["signals"][0]["resumes_in"]["function"], "Plain")
        self.assertEqual(names(timer(2)), [])

    def test_a_block_that_only_has_the_size_of_a_state_gives_no_signal(self):
        self.assertEqual((names(wait(2)), names(wait(3))), ([], []))
        self.assertEqual(wait(2)["action"]["context"], hex(ZEROS))

    def test_a_state_that_resumes_in_no_memory_the_program_has_is_set_aside_and_counted(self):
        self.assertEqual(names(wait(4)), [])
        self.assertEqual(FINDINGS[0]["signals"]["saved_states_set_aside"], 1)
        self.assertEqual(FINDINGS[0]["signals"]["saved_states_found_by_the_reader"], 5)

    def test_a_function_in_no_file_and_a_named_function(self):
        self.assertEqual(names(wait(5)), ["function_in_no_file"])
        self.assertIn("Signal: this function lies in memory with no file on disk behind it.", wait(5)["sentence"])
        self.assertIn(wait(5)["id"], FINDINGS[0]["read_first"]["rows"])           # the older list still holds it
        plain = wait(6)["signals"]
        self.assertEqual([(s["signal"], s["file"], s["function"], s["known_use"]) for s in plain],
                         [("named_function_as_callback", "kernel32.dll", "Plain", None)])
        self.assertEqual(names(wait(7)), [])

    def test_the_header_counts_them(self):
        header = FINDINGS[0]
        self.assertEqual(header["schema"], report.SCHEMA)
        self.assertGreaterEqual(report.SCHEMA, 5)                       # the signals came with schema 5
        self.assertEqual(header["signals"]["count"], 6)
        self.assertEqual(header["signals"]["by_signal"], {"argument_is_a_saved_processor_state": 4,
                                                          "function_in_no_file": 1, "named_function_as_callback": 2})
        self.assertEqual(header["signals"]["with_a_known_use"], 1)
        self.assertIn("not verdicts", header["signals"]["what"])

    def test_signals_change_no_status_reason_or_check(self):
        def essence(findings):
            return [(r["id"], r["status"], r["reason"], r["checks"], r["action"].get("behind"))
                    for r in findings if r["record"] == "finding"]
        without = with_end([r for r in RECORDS if r["kind"] != "state"])
        plain = report.build(Facts(records=without))["findings"]
        self.assertEqual(essence(plain), essence(FINDINGS))
        self.assertEqual(plain[0]["signals"]["by_signal"], {"function_in_no_file": 1, "named_function_as_callback": 2})

    def test_only_rows_that_show_a_function_can_carry_a_signal(self):
        for row in rows():
            if row["signals"]:
                self.assertIn(row["status"], signals.ARMED)
                self.assertTrue(row["action"]["callback"])

    def test_the_known_uses_are_matched_by_file_and_name(self):
        self.assertIsNotNone(signals.known_use("\\Windows\\System32\\ntdll.dll", ["ZwContinue"]))
        self.assertIsNone(signals.known_use("\\Windows\\System32\\other.dll", ["NtContinue"]))
        self.assertIsNone(signals.known_use("\\Windows\\System32\\ntdll.dll", ["RtlAllocateHeap"]))
        for entry in signals.KNOWN_USES:
            self.assertTrue(entry["sources"])                           # nothing goes on the list without a public source

    def test_a_file_whose_path_is_past_the_length_limit_keeps_its_name(self):
        # The row shows the path cleaned and cut to report.TEXT_CAP characters, and here the cut falls before
        # the file's own name. The name is taken from the whole path, so the known use and the match stay.
        path = "\\Windows\\" + "Long" * 60 + "\\NTDLL.dll"
        self.assertGreater(len(path) - len("NTDLL.dll"), report.TEXT_CAP)
        findings = report.build(Facts(records=build(ntdll_path=path)))["findings"]
        row = next(r for r in findings if r["record"] == "finding" and r["id"] == wait(1)["id"])
        self.assertNotIn("ntdll", row["action"]["behind"]["callback_region"]["file"].lower())    # cut short
        named = row["signals"][0]
        self.assertEqual((named["signal"], named["file"], named["function"]),
                         ("named_function_as_callback", "ntdll.dll", "NtContinue"))
        self.assertIsNotNone(named["known_use"])
        self.assertIn("which ntdll.dll offers by name", row["sentence"])
        self.assertEqual([found["file"] for found in row["suspicious"]], ["ntdll.dll"])
        self.assertEqual(findings[0]["signals"]["with_a_known_use"], 1)
        self.assertIn("ntdll.dll!NtContinue", findings[0]["functions_named"]["by_function"])

    def test_a_path_at_the_limit_gives_the_rows_words_as_before(self):
        # Within the limit nothing is cut, so the name is the last part of the path the row shows.
        path = "\\Windows\\" + "a" * (report.TEXT_CAP - len("\\Windows\\\\ntdll.dll")) + "\\ntdll.dll"
        self.assertEqual(len(path), report.TEXT_CAP)
        findings = report.build(Facts(records=build(ntdll_path=path)))["findings"]
        row = next(r for r in findings if r["record"] == "finding" and r["id"] == wait(1)["id"])
        self.assertEqual(row["action"]["behind"]["callback_region"]["file"], path)
        self.assertEqual(row["signals"][0]["file"], "ntdll.dll")
        self.assertEqual(row["sentence"], wait(1)["sentence"].replace("\\Windows\\System32\\ntdll.dll", path))

    def test_a_file_name_longer_than_the_limit_is_cut_like_any_capture_text(self):
        name = "n" * (report.TEXT_CAP + 50) + ".dll"
        findings = report.build(Facts(records=build(ntdll_path="\\Windows\\" + name)))["findings"]
        row = next(r for r in findings if r["record"] == "finding" and r["id"] == wait(1)["id"])
        self.assertEqual(row["signals"][0]["file"], report.clean(name))
        self.assertTrue(row["signals"][0]["file"].endswith("...[%d more]" % (len(name) - report.TEXT_CAP)))

    def test_the_screen_shows_them_first(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_findings(FINDINGS)
        text = out.getvalue()
        self.assertIn("SIGNALS: 6 rows carry a signal (argument_is_a_saved_processor_state 4, function_in_no_file 1, "
                      "named_function_as_callback 2); 1 of them a function with a publicly described hostile use.", text)
        first = [line for line in text.splitlines() if line.startswith("  ! ")]
        self.assertEqual(len(first), 6)
        detail = [row[6] for level, row in report.table(FINDINGS) if level == 1 and "signals:" in row[6]]
        self.assertEqual(len(detail), 6)
        # Wait 1 has both facts of the one named match (tests/test_matches.py), so its line says so too.
        self.assertIn("file | signals: named_function_as_callback, argument_is_a_saved_processor_state | SUSPICIOUS", detail)


if __name__ == "__main__":
    unittest.main()
