#!/usr/bin/env python3
"""Thread-pool timers in the report. Run: python3 -I tests/test_timers.py

What the lab found (orders a7, a11 and a12): Windows keeps the timers of a queue in a heap; the queue's two
root pointers sit beside the place the kernel's packet on the queue's timer points at; the timer inside a
wait that has a time-out hangs on the same heap; and the kernel keeps no record of single timers.

The reader follows the heap and hands over each record it reached ("timer" lines) and an account of each
walk ("timer_heap" lines). The rules these tests pin for what the report makes of them:
  - a timer row says "armed, by the program's own record" and never "verified";
  - a record on the heap that is a wait's timer, or of another kind, gets no timer row, and is counted;
  - a timer reached only through a walk whose rings did not close says so;
  - the function behind the timer-queue helper is shown only where a known layout says how, and labelled;
  - a timer whose function lies in no file is on the read-first list;
  - nothing about waits changes: not a status, not a lab edge.
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import CODE, HEAP, LAYOUTS, as_format_4, big_world, made_up, read, with_end

from tpwaits import judge, layout as layouts, report      # noqa: E402
from tpwaits.facts import Facts                            # noqa: E402

L = LAYOUTS["lab_shape"]
LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
SHAPE, QUEUE = LAB[0]["tp_timer"], LAB[0]["queue_timer"]
PID = 200                                                  # an ordinary program of the made-up world
NTDLL = (0x7FF900000000, 0x7FF9001FFFFF)
KIND = NTDLL[0] + SHAPE["kind_offset"]                     # what every timer holds at +0x8
WAIT_KIND = NTDLL[0] + SHAPE["wait_kind_offset"]           # what every wait holds there
HELPER = NTDLL[0] + QUEUE["helper_offset"]                 # Windows' helper for timer-queue timers
IN_FILE = made_up.K32[0] + 0x4000                          # a callback inside a file
NO_FILE = CODE[0] + 0x9000                                 # a callback in no file
BASE = HEAP[0] + 0x00E00000
PLACE = BASE + 0x8000                                      # where the kernel's packet on the queue's timer points
QUEUE_RECORD = BASE + 0x9000
DUE = 5_000_000_000


def timer(callback, context=0x7000, kind=KIND, due=DUE, window=0, mark=None):
    body = bytearray(SHAPE["size"])
    struct.pack_into("<Q", body, SHAPE["kind_off"], kind)
    struct.pack_into("<QQ", body, SHAPE["callback_off"], callback, context)
    struct.pack_into("<Q", body, SHAPE["mark_off"], SHAPE["mark"] if mark is None else mark)
    first, second = SHAPE["blocks"]
    struct.pack_into("<Q", body, first + SHAPE["due_off"], due + window)       # the latest time it may fire
    struct.pack_into("<Q", body, second + SHAPE["due_off"], due)               # the due time
    return body


def heaps(addresses, place=PLACE, **account):
    """The reader's account of the two walks of one queue: the first record is the root, the rest hang
    one level below it."""
    members = [[hex(address), 0 if index == 0 else 1] for index, address in enumerate(addresses)]
    return [dict({"kind": "timer_heap", "pid": PID, "place": hex(place), "block": hex(block), "root": hex(addresses[0]),
                  "members": members, "rings_open": 0, "not_pointing_back": 0, "not_read": 0, "cut_short": False},
                 **account) for block in SHAPE["blocks"]]


class Timers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path, _ = big_world(L).write(self.tmp.name, "w")
        self.records = [r for r in as_format_4(read(path)) if r["kind"] != "end"]
        self.records.append({"kind": "vad", "pid": PID, "start": hex(NTDLL[0]), "end": hex(NTDLL[1]),
                             "file": "\\Windows\\System32\\ntdll.dll", "private": False, "code": True})
        # The root is the timer inside a wait that has a time-out; three timers hang below it.
        self.addresses = [BASE + 0x400 * i for i in range(4)]
        self.bodies = [timer(IN_FILE, kind=WAIT_KIND, window=10_000_000, mark=0x10101),
                       timer(IN_FILE), timer(NO_FILE, context=0x7001), timer(HELPER, context=QUEUE_RECORD)]

    def lines(self, bodies=None, addresses=None, account=None, extra=()):
        bodies, addresses = bodies or self.bodies, addresses or self.addresses
        out = [{"kind": "timer", "pid": PID, "addr": hex(a), "hex": bytes(b).hex()} for a, b in zip(addresses, bodies)]
        return out + heaps(addresses, **(account or {})) + list(extra)

    def findings(self, lines=None, known=LAB, meta=None, lab_build=False):
        records = [dict(r) for r in self.records]
        if lab_build:                                      # make the capture one of the lab's own builds
            identity = LAB[0]["identity"]
            records[0] = dict(records[0], ntdll=dict(identity["ntdll"], state="read"),
                              build=dict(records[0]["build"], pdb_guid=identity["kernel"]["pdb_guid"],
                                         pdb_age=identity["kernel"]["pdb_age"]))
        if meta:
            records[0] = dict(records[0], **meta)
        records += self.lines() if lines is None else lines
        return report.build(Facts(records=with_end(records)), known=known)["findings"]

    def rows(self, findings):
        return {r["action"]["record"]: r for r in findings if r["record"] == "finding" and r["kind"] == "timer"}

    def test_each_timer_on_the_heap_gets_a_row_that_never_says_verified(self):
        findings = self.findings()
        rows = self.rows(findings)
        self.assertEqual(set(rows), {hex(a) for a in self.addresses[1:]})
        for row in rows.values():
            self.assertEqual((row["status"], row["reason"]), ("armed_program_side", "timer_on_its_queue"))
            self.assertEqual(row["process"]["pid"], PID)
            self.assertEqual(set(row["checks"].values()), {"pass"})
            self.assertIn("The kernel keeps no record of single timers", row["sentence"])
            self.assertNotIn("verified", row["sentence"])
        first = rows[hex(self.addresses[1])]
        self.assertEqual(first["action"]["callback"], hex(IN_FILE))
        self.assertEqual(first["action"]["callback_region"]["kind"], "file")
        self.assertEqual(first["trigger"]["queue"], hex(PLACE))
        self.assertEqual((findings[0]["timers"]["found"], findings[0]["timers"]["queues"]), (3, 1))

    def test_on_a_build_the_lab_checked_the_kind_is_read_by_its_known_place(self):
        other = BASE + 0x4000
        bodies = self.bodies + [timer(IN_FILE, kind=KIND + 0x70)]
        findings = self.findings(self.lines(bodies=bodies, addresses=self.addresses + [other]), lab_build=True)
        self.assertEqual(findings[0]["layout"]["evidence"], "lab_tested")
        rows = self.rows(findings)
        self.assertEqual(set(rows), {hex(a) for a in self.addresses[1:]})          # not the wait, not the other kind
        counted = findings[0]["timers"]
        self.assertEqual((counted["found"], counted["timed_waits_on_the_queues"], counted["of_another_kind"]), (3, 1, 1))
        self.assertEqual(counted["kind"], {"file": "\\Windows\\System32\\ntdll.dll", "offset": hex(SHAPE["kind_offset"])})
        self.assertEqual(rows[hex(self.addresses[1])]["action"]["callback_position"], "lab_tested")
        self.assertNotIn("assumed", rows[hex(self.addresses[1])]["sentence"])

    def test_on_another_build_the_records_vote_and_a_waits_own_record_is_a_wait(self):
        # A wait row of this program: its record is on the heap too (a wait with a time-out).
        plain = report.build(Facts(records=with_end(self.records)), known=LAB)["findings"]
        wait = next(int(r["action"]["record"], 16) for r in plain if r["record"] == "finding"
                    and r["process"]["pid"] == PID and r["action"].get("record"))
        addresses = self.addresses + [wait]
        bodies = self.bodies + [timer(IN_FILE, kind=KIND)]                         # even with the timers' kind
        findings = self.findings(self.lines(bodies=bodies, addresses=addresses))
        self.assertNotEqual(findings[0]["layout"]["evidence"], "lab_tested")
        self.assertEqual(set(self.rows(findings)), {hex(a) for a in self.addresses[1:]})
        counted = findings[0]["timers"]
        # The root (the waits' kind, outvoted) is of another kind; the wait's own record is a wait.
        self.assertEqual((counted["found"], counted["timed_waits_on_the_queues"], counted["of_another_kind"]), (3, 1, 1))
        row = self.rows(findings)[hex(self.addresses[1])]
        self.assertEqual(row["action"]["callback_position"], "assumed_from_known_layout")
        self.assertIn("assumed from a known layout", row["sentence"])

    def test_a_record_whose_kind_lies_outside_the_library_is_never_a_timer(self):
        bodies = [bytearray(b) for b in self.bodies]
        struct.pack_into("<Q", bodies[2], SHAPE["kind_off"], HEAP[0] + 0x10)
        findings = self.findings(self.lines(bodies=bodies))
        self.assertNotIn(hex(self.addresses[2]), self.rows(findings))

    def test_a_timer_reached_only_through_a_walk_that_did_not_close_says_so(self):
        for account in ({"rings_open": 1}, {"not_pointing_back": 2}, {"not_read": 1}, {"cut_short": True}):
            findings = self.findings(self.lines(account=account))
            row = self.rows(findings)[hex(self.addresses[1])]
            self.assertEqual(row["reason"], "timer_queue_not_read_in_full", account)
            self.assertEqual(row["checks"]["links_read_the_same_both_ways"], "fail")
            self.assertIn("could not be read, or its links do not agree", row["sentence"])
            self.assertEqual(findings[0]["timers"]["queues_not_read_in_full"], 1)

    def test_a_timer_in_one_heap_only_and_one_with_another_mark_are_shown_and_say_so(self):
        lines = self.lines()
        lines = [l for l in lines if not (l["kind"] == "timer_heap" and l["block"] == hex(SHAPE["blocks"][1]))]
        row = self.rows(self.findings(lines))[hex(self.addresses[1])]
        self.assertEqual(row["checks"]["in_the_heaps_of_both_link_blocks"], "fail")
        bodies = [bytearray(b) for b in self.bodies]
        struct.pack_into("<Q", bodies[1], SHAPE["mark_off"], 0x50001)
        row = self.rows(self.findings(self.lines(bodies=bodies)))[hex(self.addresses[1])]
        self.assertEqual((row["checks"]["armed_mark"], row["action"]["mark"]), ("fail", "0x50001"))

    def test_the_mark_of_a_timer_with_a_wall_clock_due_time_is_a_known_mark(self):
        """Order a13: 172 of 2,938 real timers carry 0x30001, and every one of them holds a wall-clock due time."""
        now = 134_000_000_000_000_000
        bodies = list(self.bodies)
        bodies[1] = timer(IN_FILE, due=now + 90 * 10_000_000, mark=SHAPE["wall_clock_mark"])
        row = self.rows(self.findings(self.lines(bodies=bodies), meta={"system_time": now}))[hex(self.addresses[1])]
        self.assertEqual(row["checks"]["armed_mark"], "pass")
        self.assertEqual((row["trigger"]["due_clock"], row["trigger"]["due_in_seconds"]), ("wall_clock", 90))
        other = self.rows(self.findings())[hex(self.addresses[2])]
        self.assertEqual(other["trigger"]["due_clock"], "since_start")

    def test_a_heap_line_whose_records_were_not_handed_over_makes_no_row(self):
        lines = [l for l in self.lines() if l["kind"] == "timer_heap"]
        findings = self.findings(lines)
        self.assertEqual(self.rows(findings), {})
        counted = findings[0]["timers"]
        self.assertEqual((counted["found"], counted["queues"], counted["places_that_are_no_queue"]), (0, 0, 1))

    def test_a_place_whose_walk_reached_no_timer_and_no_timed_wait_is_not_counted_as_a_queue(self):
        elsewhere = [BASE + 0x6000, BASE + 0x6400]             # two records of no thread-pool kind, at another place
        junk = [{"kind": "timer", "pid": PID, "addr": hex(a), "hex": bytes(timer(IN_FILE, kind=HEAP[0] + 0x40)).hex()}
                for a in elsewhere] + heaps(elsewhere, place=PLACE + 0x400, rings_open=1)
        findings = self.findings(self.lines(extra=junk))
        counted = findings[0]["timers"]
        self.assertEqual((counted["found"], counted["queues"], counted["queues_not_read_in_full"]), (3, 1, 0))
        # Order a13: what is reached from a place that is no queue is not a "record of another kind" on a queue.
        self.assertEqual((counted["places_that_are_no_queue"], counted["of_another_kind"]), (1, 1))

    def test_the_function_behind_the_timer_queue_helper_is_shown_and_labelled(self):
        record = bytearray(0x60)
        struct.pack_into("<QQ", record, QUEUE["callback_off"], NO_FILE + 0x40, 0x7777)
        behind = [{"kind": "behind", "pid": PID, "addr": hex(QUEUE_RECORD), "hex": bytes(record).hex()}]
        findings = self.findings(self.lines(extra=behind))
        row = self.rows(findings)[hex(self.addresses[3])]
        self.assertEqual(row["action"]["callback"], hex(HELPER))
        behind = row["action"]["behind"]
        self.assertEqual((behind["made_with"], behind["callback"], behind["context"]),
                         ("timer_queue_timer", hex(NO_FILE + 0x40), hex(0x7777)))
        self.assertEqual(behind["position"], "assumed_from_known_layout")       # not the lab's own build
        self.assertIn("helper for timer-queue timers", row["sentence"])
        # A timer whose callback is not that helper is left alone, whatever its context points at.
        self.assertNotIn("behind", self.rows(findings)[hex(self.addresses[1])]["action"])
        self.assertEqual(findings[0]["behind_helper"]["timer_queue_timer"], 1)

    def test_without_the_record_behind_it_only_the_helper_is_shown(self):
        row = self.rows(self.findings())[hex(self.addresses[3])]
        self.assertNotIn("behind", row["action"])

    def test_a_timer_whose_function_lies_in_no_file_is_read_first(self):
        findings = self.findings()
        rows = self.rows(findings)
        listed = findings[0]["read_first"]["rows"]
        self.assertIn(rows[hex(self.addresses[2])]["id"], listed)
        self.assertNotIn(rows[hex(self.addresses[1])]["id"], listed)

    def test_the_due_time_is_given_when_the_capture_says_what_time_it_is(self):
        row = self.rows(self.findings(meta={"interrupt_time": 3_000_000_000}))[hex(self.addresses[1])]
        self.assertEqual((row["trigger"]["due_in_seconds"], row["trigger"]["window_seconds"]), (200, 0))
        self.assertIn("due in about 200 seconds", row["sentence"])
        row = self.rows(self.findings())[hex(self.addresses[1])]
        self.assertIsNone(row["trigger"]["due_in_seconds"])

    def test_the_header_carries_the_captures_own_clocks(self):
        header = self.findings(meta={"interrupt_time": 3_000_000_000, "system_time": 134_000_000_000_000_000})[0]
        self.assertEqual(header["capture_clocks"], {"since_start": 3_000_000_000, "wall_clock": 134_000_000_000_000_000})
        self.assertEqual(self.findings()[0]["capture_clocks"], {"since_start": None, "wall_clock": None})

    def test_a_wall_clock_due_time_is_measured_against_the_wall_clock(self):
        now = 134_000_000_000_000_000                       # a date in 2025, as Windows counts time
        bodies = list(self.bodies)
        bodies[1] = timer(IN_FILE, due=now + 90 * 10_000_000, window=30 * 10_000_000)
        meta = {"interrupt_time": 3_000_000_000, "system_time": now}
        row = self.rows(self.findings(self.lines(bodies=bodies), meta=meta))[hex(self.addresses[1])]
        self.assertEqual((row["trigger"]["due_in_seconds"], row["trigger"]["window_seconds"]), (90, 30))

    def test_nothing_about_waits_changes(self):
        plain, with_timers = Facts(records=with_end(self.records)), Facts(records=with_end(self.records + self.lines()))
        self.assertEqual(judge.edges(plain, layouts.choose(plain, known=LAB)[0]),
                         judge.edges(with_timers, layouts.choose(with_timers, known=LAB)[0]))
        waits = lambda found: [(r["id"], r["status"], r["reason"]) for r in found
                               if r["record"] == "finding" and r["kind"] != "timer"]
        self.assertEqual(waits(self.findings(lines=[])), waits(self.findings()))

    def test_the_program_line_counts_its_timers_apart(self):
        findings = self.findings()
        program = next(r for r in findings if r["record"] == "process" and r["pid"] == PID)
        self.assertEqual(program["counts"]["armed_program_side"], 3)
        self.assertIn("3 timers", program["sentence"])

    def test_without_a_known_layout_for_timers_no_timer_row_is_made(self):
        bare = [{key: value for key, value in LAB[0].items() if key not in ("tp_timer", "queue_timer")}]
        findings = self.findings(known=bare)
        self.assertEqual(self.rows(findings), {})
        self.assertEqual(findings[0]["timers"]["found"], 0)


if __name__ == "__main__":
    unittest.main()
