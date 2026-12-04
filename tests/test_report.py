#!/usr/bin/env python3
"""The findings writer on made-up captures: every reason code, the statements, the callback, text cleaning.

Run: python3 -I tests/test_report.py
"""
import copy
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import CODE, LAYOUTS, as_format_4, big_world, made_up, read, with_end

from tpwaits import judge, layout as layouts, report
from tpwaits.facts import Facts

L = LAYOUTS["lab_shape"]
LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
KWB = made_up.KWB
A_CALLBACK = CODE[0] + 0x5000


def last_packet(world):
    return max(world.kmem)


def findings_of(records, **options):
    return report.build(Facts(records=with_end(records)), **dict({"known": LAB}, **options))["findings"]


def rows_of(findings):
    return [r for r in findings if r["record"] == "finding"]


def programs_of(findings):
    return {r["pid"]: r for r in findings if r["record"] == "process"}


def scenario(folder):
    """One made-up capture holding a case for every reason code. Returns (records, {label: row-id prefix})."""
    # A real capture has hundreds of ordinary waits and a few odd ones. The odd cases built below must stay a
    # small share, or they would (rightly) stop the layout from being confirmed.
    world = big_world(L, programs=6, waits=14)
    cases = {}

    def add(label, pid, *args, **kwargs):
        world.wait(pid, 9000 + len(cases), *args, truth=False, **kwargs)
        cases[label] = (pid, last_packet(world))
        return cases[label][1]

    world.process(900, "target.exe", specimen=False)
    events = [made_up.ev(world, 900, i, truth=False) for i in range(9)]
    add("verified", 900, events[0], "armed", A_CALLBACK)
    add("not_on_list", 900, events[0], "armed", A_CALLBACK, listed=False)
    add("no_target", 900, None, "never_armed", A_CALLBACK)
    add("type_not_walked", 900, events[1], "armed", A_CALLBACK, target_walked=False)
    add("no_handle_record", 900, events[2], "armed", A_CALLBACK)
    add("disagrees", 900, events[3], "armed", A_CALLBACK, arm=0x9990)
    packet = add("no_record", 900, events[4], "armed", A_CALLBACK)
    struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
    packet = add("inconsistent", 900, events[4], "armed", A_CALLBACK)
    world.kmem[packet][L["pkt_block"] + KWB["WaitType"]] = 1
    packet = add("queue_unknown", 900, events[4], "armed", A_CALLBACK)
    struct.pack_into("<Q", world.kmem[packet], L["pkt_block"] + KWB["NotificationQueue"], 0xFFFFA00000EEE000)
    packet = add("queue_is_an_event", 900, events[4], "armed", A_CALLBACK)
    struct.pack_into("<Q", world.kmem[packet], L["pkt_block"] + KWB["NotificationQueue"], events[8][0])
    add("list_not_read", 900, events[5], "armed", A_CALLBACK)
    add("short_listed", 900, events[6], "armed", A_CALLBACK)
    add("lost_listed", 900, events[6], "armed", A_CALLBACK)
    add("lost_idle", 900, events[6], "disarmed", A_CALLBACK)
    packet = add("timer", 900, events[7], "armed", A_CALLBACK)
    struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
    world.walked[events[7][0]] = "IRTimer"
    # An ordinary wait whose target happens to be that timer object: its record is intact (the lab has one
    # such wait in every capture, step 12).
    add("timer_wait", 900, events[7], "armed", A_CALLBACK)

    world.process(4, "System", specimen=False)
    packet = add("kernel_owner", 4, made_up.ev(world, 4, 0, truth=False), "armed", A_CALLBACK)
    struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
    world.process(904, "nomem.exe", specimen=False)
    add("record_not_read", 904, made_up.ev(world, 904, 0, truth=False), "armed", A_CALLBACK)
    world.process(908, "old32.exe", specimen=False)
    add("32bit", 908, made_up.ev(world, 908, 0, truth=False), "armed", A_CALLBACK)

    # A program that only holds a COPY of another program's packet handle; the owner still holds its own.
    world.process(912, "copy.exe", specimen=False)
    world.handle(912, "WaitCompletionPacket", cases["verified"][1])
    cases["copied_handle"] = (912, cases["verified"][1])
    # The same, in a program whose handle table was only partly read.
    world.process(914, "copy2.exe", specimen=False)
    world.handle(914, "WaitCompletionPacket", cases["verified"][1])
    cases["copied_handle_table_unread"] = (914, cases["verified"][1])

    # A wait whose packet handle now sits ONLY in another program (review finding H3): the owner of the
    # completion port (920) has no handle to the packet any more.
    world.process(920, "owner.exe", specimen=False)
    moved = add("moved_away", 920, made_up.ev(world, 920, 0, truth=False), "armed", A_CALLBACK)
    world.records = [r for r in world.records
                     if not (r["kind"] == "handle" and r["pid"] == 920 and r["obj"] == made_up.short(moved))]
    world.process(924, "holder.exe", specimen=False)
    world.handle(924, "WaitCompletionPacket", moved)
    cases["moved_away"] = (924, moved)
    cases["moved_away_owner"] = (920, moved)

    # The same, but the packet handle sits in Windows' own kernel program and nowhere else. Seen in the lab
    # (step 12b): 54 to 86 such waits in every capture, and never one held by an ordinary program.
    world.process(950, "gui.exe", specimen=False)
    kernel_held = add("kernel_held", 950, made_up.ev(world, 950, 0, truth=False), "armed", A_CALLBACK)
    world.records = [r for r in world.records
                     if not (r["kind"] == "handle" and r["pid"] == 950 and r["obj"] == made_up.short(kernel_held))]
    world.handle(4, "WaitCompletionPacket", kernel_held)
    cases["kernel_held"] = (4, kernel_held)
    cases["kernel_held_port_holder"] = (950, kernel_held)
    # And one whose packet handle sits in the kernel program AND in an ordinary program: the ordinary one counts.
    world.process(960, "owner2.exe", specimen=False)
    shared = add("shared_with_kernel", 960, made_up.ev(world, 960, 0, truth=False), "armed", A_CALLBACK)
    world.records = [r for r in world.records
                     if not (r["kind"] == "handle" and r["pid"] == 960 and r["obj"] == made_up.short(shared))]
    world.handle(4, "WaitCompletionPacket", shared)
    world.process(964, "holder2.exe", specimen=False)
    world.handle(964, "WaitCompletionPacket", shared)
    cases["shared_with_kernel"] = (964, shared)
    cases["shared_with_kernel_port_holder"] = (960, shared)
    # The mirror case: a program keeps its own packet handle, and Windows' own kernel program ALSO holds the
    # completion port. Seen on Windows Server 2025 (order a2): 27 such waits in every capture, all of them
    # dwm.exe's. Nothing was copied anywhere, so the kernel program's row must not read like a copied handle.
    world.process(970, "dwm.exe", specimen=False)
    both = add("kernel_shares_port", 970, made_up.ev(world, 970, 0, truth=False), "armed", A_CALLBACK)
    world.handle(4, "IoCompletion", world.ports[970])
    cases["kernel_shares_port_holder"] = (4, both)

    # A kernel waiter with no packet, on a port held through TWO handles (review finding L5).
    world.process(930, "twohandles.exe", specimen=False)
    target = made_up.ev(world, 930, 0, truth=False)
    world.handle(930, "IoCompletion", world.ports[930])
    orphan = 0xFFFFA00000F00000
    world.wait_lists[target[0]].append({"block": made_up.short(orphan), "wait_type": 2, "block_state": 4, "wait_key": 0,
                                        "queue": made_up.short(world.ports[930]), "object": made_up.short(target[0])})
    cases["orphan"] = (930, orphan)

    world.process(916, "pages.exe", specimen=False)                 # nothing armed; part of its handle table unread
    world.process(918, "idle.exe", specimen=False)                  # nothing armed; one packet that was never used
    add("idle_packet", 918, None, "never_armed", A_CALLBACK)
    world.process(940, "evil\x1b[31m.exe" + "A" * 400, specimen=False)
    add("dirty_name", 940, made_up.ev(world, 940, 0, name='ev\x00il\x07 "quoted" name', truth=False), "armed", A_CALLBACK)
    world.drop_handle(events[2][0])

    path, _ = world.write(folder, "scenario")
    records, out = as_format_4(read(path), wow64={908}), []
    short = made_up.short
    lost = {short(cases["lost_listed"][1]), short(cases["lost_idle"][1])}
    for record in records:
        kind = record["kind"]
        if kind == "end":
            continue
        if kind == "umem" and record["pid"] in (904, 908):
            continue                                                # these programs' memory is not in the capture
        if kind == "handle" and record["type"] == "Event" and record["obj"] == short(events[7][0]):
            record = dict(record, type="IRTimer")
        if kind == "object" and record["obj"] == short(events[5][0]):
            record = dict(record, wait_list=None, wait_list_error="header_unreadable")
        if kind == "packet" and record["obj"] == short(cases["short_listed"][1]):
            record = dict(record, body=record["body"][:0x20 * 2])
        if kind == "packet" and record["obj"] in lost:
            owners = [{"pid": r["pid"], "h": r["h"]} for r in records if r["kind"] == "handle" and r["obj"] == record["obj"]]
            record = {"kind": "packet_not_read", "obj": record["obj"], "why": "not in the capture", "owners": owners}
        out.append(record)
    out.append({"kind": "handle_page_unreadable", "pid": 916, "address": "0x1000", "level": 0})
    out.append({"kind": "handle_page_unreadable", "pid": 914, "address": "0x2000", "level": 0})
    prefixes = {label: "%s:%s:" % (pid, hex(packet & made_up.MASK)) for label, (pid, packet) in cases.items()}
    return out, prefixes


EXPECTED = {
    "verified": ("armed_verified", "both_sides_agree", "wait"),
    "not_on_list": ("not_armed", "block_not_on_target_wait_list", "wait"),
    "no_target": ("not_armed", "packet_has_no_target", "wait"),
    "type_not_walked": ("unknown", "target_type_not_walked", "wait"),
    "no_handle_record": ("unknown", "target_has_no_handle_record", "wait"),
    "disagrees": ("armed_unverified", "program_record_disagrees", "wait"),
    "no_record": ("armed_unverified", "no_program_record", "wait"),
    "inconsistent": ("armed_unverified", "kernel_side_inconsistent", "wait"),
    "queue_unknown": ("armed_unverified", "queue_not_read", "wait"),
    "queue_is_an_event": ("armed_unverified", "queue_not_a_completion_port", "wait"),
    "list_not_read": ("unknown", "target_wait_list_not_read", "wait"),
    "short_listed": ("armed_unverified", "packet_not_read_but_listed", "wait"),
    "lost_listed": ("armed_unverified", "packet_not_read_but_listed", "wait"),
    "lost_idle": ("unknown", "packet_body_not_read", "wait"),
    "timer": ("armed_unverified", "timer_packet_program_side_not_read", "timer_packet"),
    "timer_wait": ("armed_verified", "both_sides_agree", "wait"),
    "kernel_owner": ("armed_unverified", "no_program_record_kernel_owner", "wait"),
    "record_not_read": ("armed_unverified", "program_record_not_read", "wait"),
    "32bit": ("armed_unverified", "program_32bit_not_supported", "wait"),
    "copied_handle": ("armed_unverified", "port_not_held_by_this_program", "wait"),
    "copied_handle_table_unread": ("armed_unverified", "port_holder_not_read", "wait"),
    "moved_away": ("armed_unverified", "port_not_held_by_this_program", "wait"),
    "moved_away_owner": ("armed_unverified", "packet_handle_held_by_another_program", "wait"),
    "kernel_held": ("armed_unverified", "port_not_held_kernel_owner", "wait"),
    "kernel_held_port_holder": ("armed_unverified", "packet_handle_held_by_kernel_program", "wait"),
    "shared_with_kernel": ("armed_unverified", "port_not_held_by_this_program", "wait"),
    "shared_with_kernel_port_holder": ("armed_unverified", "packet_handle_held_by_another_program", "wait"),
    "kernel_shares_port": ("armed_verified", "both_sides_agree", "wait"),
    "kernel_shares_port_holder": ("armed_unverified", "port_also_held_by_kernel_program", "wait"),
    "orphan": ("armed_unverified", "no_packet_for_this_waiter", "waiter_without_packet"),
    "idle_packet": ("not_armed", "packet_has_no_target", "wait"),
}


class Findings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.records, cls.cases = scenario(cls.tmp.name)
        cls.findings = findings_of(cls.records)
        cls.rows = rows_of(cls.findings)
        cls.programs = programs_of(cls.findings)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def row(self, label):
        found = [r for r in self.rows if r["id"].startswith(self.cases[label])]
        self.assertEqual(len(found), 1, (label, [r["id"] for r in found]))
        return found[0]

    def test_the_layout_was_confirmed_by_the_capture(self):
        self.assertEqual(self.findings[0]["layout"]["evidence"], "confirmed_on_this_capture")

    def test_every_case_gets_its_status_reason_and_kind(self):
        for label, expected in EXPECTED.items():
            row = self.row(label)
            self.assertEqual((row["status"], row["reason"], row["kind"]), expected, label)

    def test_every_reason_the_tool_can_give_is_produced_here(self):
        """Every sentence in the table belongs to a reason some case above produces, bar the three that
        need another capture (they have their own tests below)."""
        elsewhere = {"layout_not_confirmed", "callback_position_not_established", "packet_layout_not_confirmed",
                     "packet_shorter_than_layout", "waiter_tied_to_no_program"}
        self.assertEqual(set(report.SENTENCES) - {r["reason"] for r in self.rows}, elsewhere)

    def test_every_row_has_a_sentence_eight_checks_and_its_own_id(self):
        for row in self.rows:
            self.assertTrue(row["sentence"])
            self.assertEqual(set(row["checks"]), set(judge.CHECKS))
            if row["status"] == "armed_verified":
                self.assertEqual(set(row["checks"].values()), {"pass"})
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))

    def test_the_explanation_and_the_judges_failed_checks_are_one_answer(self):
        facts = Facts(records=with_end(self.records))
        layout, _ = layouts.choose(facts, known=LAB)
        values = set()
        for edge in judge.edges(facts, layout):
            if edge["kind"] != "edge" or edge["pid"] is None:
                continue
            detail, _ = judge.explain(facts, layout, edge)
            not_passed = sorted(name for name, value in detail.items() if value in ("fail", "not_read"))
            self.assertEqual(not_passed, edge["failed"], edge["packet"])
            self.assertEqual(set(detail), set(judge.CHECKS))
            values.update(detail.values())
        self.assertEqual(values, {"pass", "fail", "not_read", "not_applicable"})

    def test_not_read_is_never_shown_as_fail(self):
        row = self.row("record_not_read")
        self.assertEqual(row["checks"]["wait_names_this_packet"], "not_read")
        self.assertTrue(row["not_read"])
        self.assertEqual(self.row("disagrees")["checks"]["wait_names_this_target"], "fail")
        self.assertEqual(self.row("32bit")["checks"]["wait_names_this_packet"], "not_applicable")

    def test_an_unread_packet_that_the_kernel_lists_is_still_armed(self):
        """Review finding M10. The packet's bytes are missing, but its wait block is on a wait list."""
        for label in ("lost_listed", "short_listed"):
            self.assertEqual(self.row(label)["status"], "armed_unverified", label)
        self.assertEqual(self.row("lost_idle")["status"], "unknown")

    def test_a_callback_is_shown_only_when_the_record_names_the_packet(self):
        shown = self.row("verified")["action"]
        self.assertEqual(shown["callback"], hex(A_CALLBACK))
        self.assertEqual(shown["callback_region"]["kind"], "private_no_file")
        self.assertEqual(shown["callback_position"], "assumed_from_known_layout")
        for label in ("record_not_read", "32bit", "no_record", "timer", "kernel_owner", "copied_handle"):
            self.assertIsNone(self.row(label)["action"]["callback"], label)
        # A record that names this packet but another target is still this packet's record: its callback is
        # shown, on a row that says "not verified".
        odd = self.row("disagrees")
        self.assertEqual((odd["status"], odd["action"]["callback"]), ("armed_unverified", hex(A_CALLBACK)))

    def test_a_callback_position_that_is_only_assumed_is_said_so_in_the_sentence(self):
        """Review finding H2. "Verified" means the two records agree. It does not prove what will run."""
        sentence = self.row("verified")["sentence"]
        self.assertIn("assumed from a known layout", sentence)
        self.assertNotIn("will run", sentence)

    def test_the_program_that_holds_the_port_is_not_reported_clean(self):
        """Review finding H3."""
        owner = self.programs[920]
        self.assertEqual(owner["statement"], "armed_found")
        row = self.row("moved_away_owner")
        self.assertEqual(row["evidence"]["packet_handle_held_by"], [924])
        self.assertIn("924", row["sentence"])
        # When the kernel program alone holds the handle, the row says so: that is common on a clean machine.
        kernel = self.row("kernel_held_port_holder")
        self.assertEqual(kernel["evidence"]["packet_handle_held_by"], [4])
        self.assertIn("Windows' own kernel program", kernel["sentence"])
        self.assertNotIn("another program", kernel["sentence"])
        self.assertNotIn("copy", self.row("kernel_held")["sentence"])
        self.assertEqual(self.row("shared_with_kernel_port_holder")["evidence"]["packet_handle_held_by"], [4, 964])
        # A program that merely holds a copy does not create such a row for the real owner.
        self.assertFalse([r for r in self.rows if r["id"].startswith("900:") and r["id"].endswith(":via-port")])

    def test_the_kernel_program_sharing_a_port_is_not_worded_as_a_copied_handle(self):
        """Order a2: on Windows Server 2025 the kernel program holds the same completion port as dwm.exe for 27
        waits per capture. The program keeps its own packet handle and its own row; the kernel program's row
        says only that it shares the port."""
        shared = self.row("kernel_shares_port_holder")
        self.assertEqual(shared["process"]["pid"], 4)
        self.assertEqual(shared["evidence"]["packet_handle_held_by"], [970])
        self.assertIn("Windows' own kernel program also holds the completion port", shared["sentence"])
        self.assertIn("970", shared["sentence"])
        self.assertNotIn("another program", shared["sentence"])
        self.assertNotIn("Worth a look", shared["sentence"])
        self.assertIn("has its own row for this wait", shared["sentence"])
        # The program's own wait is judged as any other wait is.
        self.assertEqual(self.row("kernel_shares_port")["status"], "armed_verified")

    def test_a_waiter_without_a_packet_gives_one_row_per_program(self):
        """Review finding L5: the program holds its port through two handles."""
        self.assertEqual(len([r for r in self.rows if r["kind"] == "waiter_without_packet"]), 1)
        # A program holds its port, so it is that program's row, not one of the waiters with no program.
        self.assertEqual(self.findings[0]["waiters_with_no_program"]["count"], 0)

    def test_statements(self):
        self.assertEqual(self.programs[900]["statement"], "armed_found")
        self.assertFalse(self.programs[900]["coverage"]["complete"])
        self.assertEqual(self.programs[916]["statement"], "none_found_coverage_partial")
        self.assertIn("handle table", self.programs[916]["sentence"])
        self.assertIn("not established", self.programs[916]["sentence"])
        self.assertEqual(self.programs[200]["statement"], "armed_found")
        self.assertTrue(self.programs[200]["coverage"]["complete"])

    def test_a_packet_that_was_never_used_does_not_spoil_a_complete_program(self):
        """Review finding M7. An idle packet names no queue; that is a value that was read, not a gap."""
        idle = self.programs[918]
        self.assertEqual((idle["statement"], idle["coverage"]["gaps"]), ("none_found_coverage_complete", []))
        self.assertEqual(self.row("idle_packet")["not_read"], [])

    def test_a_32_bit_program_with_armed_rows_is_not_completely_read(self):
        """Review finding L7."""
        old = self.programs[908]
        self.assertFalse(old["coverage"]["complete"])
        self.assertIn("does not read", old["sentence"])

    def test_text_from_the_capture_is_cleaned_and_the_raw_bytes_kept(self):
        row = self.row("dirty_name")
        self.assertLess(len(row["process"]["name"]), 260)
        self.assertEqual(row["trigger"]["name"], "evil 'quoted' name")       # no control bytes, no double quotes
        self.assertIn("1b", row["raw_text"]["process.name"])

        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for item in value.values():
                    yield from strings(item)
            elif isinstance(value, list):
                for item in value:
                    yield from strings(item)
        for record in self.findings:
            for text in strings(record):
                self.assertFalse([c for c in text if ord(c) < 0x20 or ord(c) == 0x7F], text[:60])

    def test_the_same_facts_give_the_same_bytes(self):
        self.assertEqual(report.to_bytes(findings_of(self.records)), report.to_bytes(self.findings))

    def test_exit_code_is_3_when_anything_is_undecided(self):
        self.assertEqual(report.exit_code(self.findings), 3)


class OtherCaptures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def records(self, world, **options):
        path, _ = world.write(self.tmp.name, "w")
        return [r for r in as_format_4(read(path), **options) if r["kind"] != "end"]

    def test_a_clean_capture_is_settled_and_exits_0(self):
        world = big_world(L)
        world.process(700, "quiet.exe", specimen=False)
        findings = findings_of(self.records(world))
        self.assertEqual(programs_of(findings)[700]["statement"], "none_found_coverage_complete")
        self.assertEqual(report.exit_code(findings), 0)

    def test_the_research_format_can_never_say_complete(self):
        world = big_world(L)
        world.process(700, "quiet.exe", specimen=False)
        path, _ = world.write(self.tmp.name, "three")
        findings = report.build(Facts(path, allow_format_3=True), known=LAB)["findings"]
        for program in programs_of(findings).values():
            self.assertFalse(program["coverage"]["complete"], program["pid"])
            self.assertNotEqual(program["statement"], "none_found_coverage_complete")
        self.assertEqual(report.exit_code(findings), 3)

    def test_with_no_confirmed_layout_only_the_kernel_side_is_reported(self):
        findings = findings_of(self.records(made_up.world_b(L)))
        self.assertEqual(findings[0]["layout"]["evidence"], "not_confirmed")
        armed = [r for r in rows_of(findings) if r["status"].startswith("armed")]
        self.assertTrue(armed)
        for row in armed:
            self.assertEqual((row["status"], row["reason"]), ("armed_unverified", "layout_not_confirmed"))
            self.assertIsNone(row["action"]["callback"])
            self.assertEqual(row["checks"]["wait_names_this_packet"], "not_read")
        self.assertEqual(report.exit_code(findings), 3)

    def test_with_no_armed_packet_at_all_nothing_is_called_not_armed(self):
        world = made_up.World(L)
        world.process(300, "idle.exe", specimen=False)
        event = made_up.ev(world, 300, 0, truth=False)
        for index in range(3):
            world.wait(300, index, event, "disarmed", A_CALLBACK, truth=False)
        findings = findings_of(self.records(world))
        self.assertEqual({(r["status"], r["reason"]) for r in rows_of(findings)}, {("unknown", "packet_layout_not_confirmed")})
        self.assertEqual(programs_of(findings)[300]["statement"], "undecided_rows_present")

    def test_when_the_callback_position_is_not_established_no_callback_is_shown(self):
        """Review finding H2. The records agree, so the wait is armed; but nothing is claimed about what runs."""
        wrong = copy.deepcopy(LAB[0])
        wrong["tp_wait"].update(callback_off=L["tp_direct"], context_off=L["tp_direct"] + 8)
        findings = findings_of(self.records(big_world(L)), known=[wrong])
        self.assertEqual(findings[0]["layout"]["callback"]["position"], "not_established")
        armed = [r for r in rows_of(findings) if r["status"].startswith("armed")]
        self.assertTrue(armed)
        for row in armed:
            self.assertEqual((row["status"], row["reason"]), ("armed_unverified", "callback_position_not_established"))
            self.assertIsNone(row["action"]["callback"])
            self.assertEqual(row["checks"]["wait_names_this_packet"], "pass")     # the records do agree
            self.assertEqual(row["checks"]["callback_and_context_read"], "not_read")

    def test_a_lab_tested_callback_carries_no_assumption_caveat(self):
        layout = LAB[0]
        identity = layout["identity"]
        world = big_world(L)
        kernel = identity["kernel"]
        world.build = (kernel["pdb_guid"], kernel["pdb_age"], "20348.1.amd64fre")
        findings = report.build(
            Facts(records=with_end(self.records(world, ntdll=identity["ntdll"]))), known=[layout])["findings"]
        verified = [record for record in rows_of(findings) if record["status"] == "armed_verified"]
        self.assertTrue(verified)
        self.assertEqual(findings[0]["layout"]["evidence"], "lab_tested")
        self.assertEqual(verified[0]["action"]["callback_position"], "lab_tested")
        self.assertNotIn("assumed", verified[0]["sentence"])

    def test_a_program_that_could_not_be_read_at_all_is_said_so_and_exits_3(self):
        """Review finding M2."""
        records = self.records(big_world(L))
        clean = findings_of(records)
        self.assertEqual((clean[0]["capture_gaps"], report.exit_code(clean)), ([], 0))
        lost = records + [{"kind": "handle_error", "pid": None, "eprocess": "0x1", "error": "process not read"}]
        findings = findings_of(lost)
        self.assertIn("1 programs could not be read at all", findings[0]["capture_gaps"][0])
        self.assertEqual(report.exit_code(findings), 3)
        incomplete = [dict(r, complete=False) if r["kind"] == "inventory" else r for r in records]
        self.assertEqual(report.exit_code(findings_of(incomplete)), 3)

    def test_a_program_marked_as_ended_is_not_analysed_and_the_handle_count_stays_complete(self):
        """Rules A109, A110 and A116. The smallest made-up case: the clean capture above (exit code 0), with one
        more program whose proc line says exited and that has no handle_error line, the inventory counting it
        under programs_ended (as the shared logic writes it).

        What the owner chose is about the HANDLE COUNT: it stays complete, and the capture has no gap. The
        program's own line says what is so: it was not analysed, because there was no handle table to read.
        It does NOT get the statement that means "nothing here": the tool did not examine it (the user's
        guide's readers found that the first build gave it that statement, 2026-12-01). And a program that
        was not analysed leaves the run not settled: exit code 3, as before rule A107."""
        records = self.records(big_world(L))
        self.assertEqual(report.exit_code(findings_of(records)), 0)
        ended = [dict(r, programs_ended=1) if r["kind"] == "inventory" else r for r in records]
        ended.append({"kind": "proc", "pid": 7001, "name": "gone.exe", "eprocess": "0xd88100f07001", "wow64": False,
                      "exited": True})
        findings = findings_of(ended)
        program = programs_of(findings)[7001]
        self.assertEqual(program["statement"], "not_analysed")
        self.assertEqual(program["coverage"], {"complete": False, "gaps": [report.ENDED_GAP]})
        self.assertEqual(program["flags"], {"wow64": False, "exited": True})
        self.assertEqual(program["sentence"], "Not analysed: %s." % report.ENDED_GAP)
        self.assertEqual(findings[0]["handle_inventory"]["programs_ended"], 1)
        self.assertIs(findings[0]["handle_inventory"]["complete"], True)
        self.assertEqual(findings[0]["capture_gaps"], [])
        self.assertEqual(report.exit_code(findings), 3)
        # No program of the file gets "nothing here" for being marked: only programs that were read do.
        nothing_here = [p for p in programs_of(findings).values() if p["statement"] == "none_found_coverage_complete"]
        self.assertFalse([p for p in nothing_here if p["flags"]["exited"]])

    def test_an_old_facts_file_with_an_exited_program_is_judged_as_before(self):
        """A facts file written before rule A107: exited true WITH a handle_error line for the program. The
        program is not analysed, with the gap it had before, and the handle count is not complete."""
        records = self.records(big_world(L))
        old = [dict(r, tables_not_read=1, complete=False) if r["kind"] == "inventory" else r for r in records]
        old += [{"kind": "proc", "pid": 7001, "name": "gone.exe", "eprocess": "0xd88100f07001", "wow64": False,
                 "exited": True},
                {"kind": "handle_error", "pid": 7001,
                 "error": "handle table not read: the handle-table pointer is null"}]
        findings = findings_of(old)
        program = programs_of(findings)[7001]
        self.assertEqual(program["statement"], "not_analysed")
        self.assertEqual(program["coverage"], {"complete": False, "gaps": ["it had exited and has no handle table"]})
        self.assertEqual(program["sentence"], "Not analysed: it had exited and has no handle table.")
        self.assertEqual(report.exit_code(findings), 3)

    def test_a_file_that_marks_a_program_and_holds_no_count_is_not_believed(self):
        """A program marked exited with no handle_error line, in a file whose inventory holds NO count of such
        programs. No reader writes that: a reader before rule A107 wrote a handle_error line with every such
        mark, and a reader since writes the count. Before 2026-12-01 evening the judge gave such a program
        "nothing here" with "Everything this method looks at was read", and the run could exit 0 (the
        adversarial reviewer of rule A116 found it; it was so before rule A107 too). Now it is not analysed,
        and the capture's gaps say what does not agree."""
        records = self.records(big_world(L))
        records.append({"kind": "proc", "pid": 7001, "name": "gone.exe", "eprocess": "0xd88100f07001",
                        "wow64": False, "exited": True})
        findings = findings_of(records)
        program = programs_of(findings)[7001]
        self.assertEqual((program["statement"], program["coverage"]["gaps"]),
                         ("not_analysed", [report.ENDED_NOT_COUNTED]))
        self.assertIn(self.doubt(marked=1, counted="none"), findings[0]["capture_gaps"])
        self.assertFalse(report.ended_count_believed(findings[0]))
        self.assertEqual(report.exit_code(findings), 3)

    GONE = {"kind": "proc", "pid": 7001, "name": "gone.exe", "eprocess": "0xd88100f07001", "wow64": False,
            "exited": True}

    @staticmethod
    def doubt(marked, counted, repeated=0, with_handles=0):
        """The capture gap of a facts file whose lines about such programs do not agree with each other."""
        return report.ended_doubt_text({"marked": marked, "counted": counted, "repeated": repeated,
                                        "with_handles": with_handles})

    def with_inventory(self, records, **counts):
        return [dict(r, **counts) if r["kind"] == "inventory" else r for r in records]

    def test_the_gap_of_an_ended_program_says_what_was_seen_not_what_follows_from_it(self):
        """The tool saw three kernel fields. It did not see the program end, and it read no handle table. So the
        gap says "shows the signs of", and says there was no handle table to read; it does not say the
        program "had ended" or "holds no handles" (the review of the build, 2026-12-01)."""
        self.assertIn("shows the signs of a program that has ended", report.ENDED_GAP)
        # What was seen is a null POINTER, not the absence of a table (the adversarial reviewer of rule A116):
        # so not "no handle table" and not "there was no handle table to read".
        self.assertIn("a null handle-table pointer", report.ENDED_GAP)
        self.assertIn("the tool read no handle table of it", report.ENDED_GAP)
        for words in ("had ended", "holds no handles", "there was no handle table", "(no handle table"):
            self.assertNotIn(words, report.ENDED_GAP)

    def test_a_count_of_ended_programs_that_disagrees_with_the_lines_is_not_believed(self):
        """A file made or changed by hand: two programs marked exited with no handle_error line, and an
        inventory that counts one. The reader never writes that (rule A109: one count for each such program).
        Neither program is taken as ended: both are not analysed, and the capture's gaps say why."""
        records = self.with_inventory(self.records(big_world(L)), programs_ended=1)
        records += [self.GONE, dict(self.GONE, pid=7002, eprocess="0xd88100f07002")]
        findings = findings_of(records)
        for pid in (7001, 7002):
            program = programs_of(findings)[pid]
            self.assertEqual(program["statement"], "not_analysed")
            self.assertEqual(program["coverage"], {"complete": False, "gaps": [report.ENDED_NOT_COUNTED]})
            self.assertNotIn(report.ENDED_GAP, program["sentence"])
        self.assertIn(self.doubt(marked=2, counted=1), findings[0]["capture_gaps"])
        self.assertEqual(report.exit_code(findings), 3)

    def test_the_gap_of_a_file_that_does_not_agree_with_itself_gives_every_number_in_words(self):
        """The text itself, not what ended_doubt_text gives back: a mutation that left the count out of the
        text passed every test, because each test built its expected text with that same function."""
        records = self.with_inventory(self.records(big_world(L)), programs_ended=5)
        records += [self.GONE, dict(self.GONE, pid=7002), dict(self.GONE, pid=7003)]
        (gap,) = [g for g in findings_of(records)[0]["capture_gaps"] if g.endswith(report.ENDED_NOT_TAKEN)]
        for words in ("do not agree with each other",
                      "with no handle_error line: 3, of which 0 have handle-table lines",
                      "the file's count of such programs: 5", "that another program line has too: 0"):
            self.assertIn(words, gap)
        none = findings_of(self.records(big_world(L)) + [self.GONE])[0]["capture_gaps"]
        self.assertTrue([g for g in none if "the file's count of such programs: none" in g])
        text = findings_of(self.with_inventory(self.records(big_world(L)), programs_ended="1") + [self.GONE])
        self.assertTrue([g for g in text[0]["capture_gaps"]
                         if "the file's count of such programs: not a whole number" in g])
        # The fourth number counts every kind of line that only a walk of a handle table gives, and it is
        # counted among the program numbers of the first: the words say both (the verifier of rule A118).
        untyped = {"kind": "handle_untyped", "pid": 7002, "h": "0x4", "obj": "0xd88100f0a000"}
        records = self.with_inventory(self.records(big_world(L)), programs_ended=3)
        records += [self.GONE, dict(self.GONE, pid=7002), dict(self.GONE, pid=7003), untyped]
        (gap,) = [g for g in findings_of(records)[0]["capture_gaps"] if g.endswith(report.ENDED_NOT_TAKEN)]
        self.assertIn("with no handle_error line: 3, of which 1 have handle-table lines", gap)

    def test_a_marked_program_with_any_line_of_a_handle_table_is_not_believed(self):
        """A program marked for a null handle-table pointer of which the file also holds a line that only a
        walk of its handle table can give: a handle of no known type, a page of the table that could not be
        read, a line of the second walk. Each contradicts the mark as a handle line does."""
        for line in ({"kind": "handle_untyped", "pid": 7001, "h": "0x4", "obj": "0xd88100f0a000"},
                     {"kind": "handle_page_unreadable", "pid": 7001, "page": "0xd88100f0b000", "level": 0},
                     {"kind": "handle_crosscheck", "pid": 7001, "h": "0x4", "note": "made up"}):
            with self.subTest(kind=line["kind"]):
                records = self.with_inventory(self.records(big_world(L)), programs_ended=1) + [self.GONE, line]
                findings = findings_of(records)
                self.assertIn(self.doubt(marked=1, counted=1, with_handles=1), findings[0]["capture_gaps"])
                self.assertFalse(report.ended_count_believed(findings[0]))
                self.assertNotEqual(programs_of(findings)[7001]["statement"], "none_found_coverage_complete")

    def test_a_count_of_0_with_a_program_marked_exited_is_a_count_that_disagrees(self):
        """No reader writes a count of 0 (it writes the count only when it is not 0). A file that holds it,
        with a program marked exited, is not a file with no count: the count is there and it is wrong."""
        records = self.with_inventory(self.records(big_world(L)), programs_ended=0) + [self.GONE]
        findings = findings_of(records)
        program = programs_of(findings)[7001]
        self.assertEqual((program["statement"], program["coverage"]["gaps"]),
                         ("not_analysed", [report.ENDED_NOT_COUNTED]))
        self.assertIn(self.doubt(marked=1, counted=0), findings[0]["capture_gaps"])

    def test_a_count_that_is_not_a_whole_number_is_not_believed(self):
        """true, 1.0 and "1" are not the number 1 a reader writes. With one program marked exited, none is
        believed; the gap says the count is not a whole number (it does not make a number up), and neither
        the judge nor the screen stops on it."""
        for count in (True, 1.0, "1", [1], {"n": 1}, -1):
            with self.subTest(count=count):
                records = self.with_inventory(self.records(big_world(L)), programs_ended=count) + [self.GONE]
                findings = findings_of(records)
                program = programs_of(findings)[7001]
                self.assertEqual((program["statement"], program["coverage"]["gaps"]),
                                 ("not_analysed", [report.ENDED_NOT_COUNTED]))
                said = -1 if count == -1 and count is not True else "not a whole number"
                self.assertIn(self.doubt(marked=1, counted=said), findings[0]["capture_gaps"])
                self.assertFalse(report.ended_count_believed(findings[0]))

    def test_two_program_lines_with_one_number_are_not_taken_as_ended(self):
        """Whether Windows' list can hold two records with one program number is not known here. If a file
        holds a marked program whose number another program line has too, the lines cannot be told apart by
        number (the judge keeps programs by number), so the count is not believed: a live program must not
        take an ended one's sentence. First: a live record and an ended one, the count 1."""
        records = self.records(big_world(L))
        live = next(r for r in records if r["kind"] == "proc")
        records = self.with_inventory(records, programs_ended=1) + [dict(self.GONE, pid=live["pid"])]
        findings = findings_of(records)
        self.assertNotIn(report.ENDED_GAP, programs_of(findings)[live["pid"]]["sentence"])
        # The live program's own handle lines are counted too: the one number is marked AND has handles.
        self.assertIn(self.doubt(marked=1, counted=1, repeated=1, with_handles=1), findings[0]["capture_gaps"])
        self.assertFalse(report.ended_count_believed(findings[0]))
        # Second: two ended records with one number, the count 2 as a reader writes it.
        records = self.with_inventory(self.records(big_world(L)), programs_ended=2) + [self.GONE, dict(self.GONE)]
        findings = findings_of(records)
        self.assertEqual(programs_of(findings)[7001]["statement"], "not_analysed")
        self.assertIn(self.doubt(marked=1, counted=2, repeated=1), findings[0]["capture_gaps"])

    def test_the_order_of_two_lines_with_one_number_does_not_matter(self):
        """The marked line FIRST, then a line of a program that runs, with the same number. The judge keeps the
        later line's flags for that number, so the marked line is no longer seen among the programs; it must
        still be seen as a marked line that shares its number, and the capture's gaps must say that, not
        "0 of its programs are marked"."""
        quiet = {"kind": "proc", "pid": 7001, "name": "quiet.exe", "eprocess": "0xd88100f07777", "wow64": False,
                 "exited": False}
        records = self.with_inventory(self.records(big_world(L)), programs_ended=1) + [self.GONE, quiet]
        findings = findings_of(records)
        self.assertIn(self.doubt(marked=1, counted=1, repeated=1), findings[0]["capture_gaps"])
        program = programs_of(findings)[7001]
        self.assertNotIn(report.ENDED_GAP, program["sentence"])
        # The one line the findings keep for that number says that another line with it was marked.
        self.assertEqual((program["statement"], program["coverage"]["gaps"]),
                         ("not_analysed", [report.ENDED_NOT_COUNTED]))
        self.assertFalse(report.ended_count_believed(findings[0]))

    def test_a_number_repeated_on_programs_that_are_not_marked_leaves_the_count_believed(self):
        """Two lines with one number, neither marked exited, beside one marked program with its own number
        and a count of 1: the count is about the marked program, and it agrees."""
        records = self.records(big_world(L))
        live = next(r for r in records if r["kind"] == "proc")
        records = self.with_inventory(records, programs_ended=1) + [dict(live), self.GONE]
        findings = findings_of(records)
        self.assertTrue(report.ended_count_believed(findings[0]))
        self.assertEqual(programs_of(findings)[7001]["coverage"]["gaps"], [report.ENDED_GAP])

    def test_the_question_whether_the_count_was_believed_never_raises(self):
        for header in ({}, {"handle_inventory": None}, {"handle_inventory": [1]}, {"handle_inventory": "x"},
                       {"handle_inventory": {"programs_ended": 1}, "capture_gaps": 3},
                       {"handle_inventory": {"programs_ended": 1}, "capture_gaps": "x " + report.ENDED_NOT_TAKEN},
                       {"handle_inventory": {"programs_ended": 1}, "capture_gaps": None}):
            with self.subTest(header=header):
                self.assertFalse(report.ended_count_believed(header))
        self.assertTrue(report.ended_count_believed({"handle_inventory": {"programs_ended": 1}, "capture_gaps": []}))

    def test_a_count_that_agrees_is_believed(self):
        records = self.with_inventory(self.records(big_world(L)), programs_ended=1) + [self.GONE]
        self.assertTrue(report.ended_count_believed(findings_of(records)[0]))
        self.assertFalse(report.ended_count_believed(findings_of(self.records(big_world(L)))[0]))

    def test_a_program_marked_exited_that_also_has_a_handle_error_line_is_not_analysed(self):
        """Hand-made again: the count says one ended program, and the one program marked exited also has a
        handle_error line. It is not analysed, with the gap such a line always gave, and the count is said
        not to agree (it counts 1; no program is marked exited without such a line)."""
        records = self.with_inventory(self.records(big_world(L)), programs_ended=1, tables_not_read=1, complete=False)
        records += [self.GONE, {"kind": "handle_error", "pid": 7001, "error": "handle table not read: made up"}]
        findings = findings_of(records)
        program = programs_of(findings)[7001]
        self.assertEqual(program["statement"], "not_analysed")
        self.assertEqual(program["coverage"]["gaps"], ["it had exited and has no handle table"])
        self.assertIn(self.doubt(marked=0, counted=1), findings[0]["capture_gaps"])

    def test_a_program_marked_exited_that_has_rows_is_judged_by_its_rows(self):
        """Not written by a reader either (a program with no handle table has no handles, so no row). If a
        file holds it, the rows decide the statement and the counts. The mark still blocks "complete" (rule
        A119): here the file does not agree with itself, and the program's line says so."""
        records = self.records(big_world(L))
        findings = findings_of(records)
        pid = next(p for p, program in programs_of(findings).items() if program["statement"] == "armed_found")
        before = programs_of(findings)[pid]
        self.assertEqual(before["coverage"], {"complete": True, "gaps": []})
        marked = [dict(r, exited=True) if r["kind"] == "proc" and r["pid"] == pid else r
                  for r in self.with_inventory(records, programs_ended=1)]
        changed = findings_of(marked)
        after = programs_of(changed)[pid]
        self.assertEqual(after["statement"], "armed_found")
        self.assertEqual(after["counts"], before["counts"])
        self.assertEqual(after["coverage"], {"complete": False, "gaps": [report.ENDED_NOT_COUNTED]})
        self.assertEqual(after["sentence"], before["sentence"] + " Not read: %s." % report.ENDED_NOT_COUNTED)
        # A program marked for a null handle-table pointer that HAS handle lines: the file does not agree
        # with itself, the header says so, and no ENDED line is printed for a program whose handles were read.
        self.assertIn(self.doubt(marked=1, counted=1, with_handles=1), changed[0]["capture_gaps"])
        self.assertFalse(report.ended_count_believed(changed[0]))
        self.assertEqual(report.exit_code(changed), 3)

    def marked_with_timer_rows(self, **counts):
        """A file made by hand, as the verifier of rule A118 built it: the kept made-up capture that is settled
        (tests/golden/default.jsonl), one more program marked for the three signs, and under that program's
        number the timer lines of another kept capture (tests/golden/timer_queue.jsonl), which give it rows.
        No handle line names it, so nothing a line-by-line check looks at contradicts the mark."""
        golden = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden")
        # Its line that says kernel32.dll's list of functions was not read is taken out: with it the capture's
        # gaps count the armed rows that could not be named, and the file is no longer settled.
        base = [r for r in read(os.path.join(golden, "default.jsonl"))
                if r["kind"] not in ("end", "exports_not_read")]
        self.assertEqual(report.exit_code(findings_of(base)), 0)
        timer_lines = [dict(r, pid=7001) for r in read(os.path.join(golden, "timer_queue.jsonl"))
                       if r.get("pid") == 1234 and r["kind"] in ("timer_heap", "timer", "umem", "behind", "vad")]
        return findings_of(self.with_inventory(base, **counts) + [self.GONE] + timer_lines)

    def test_a_marked_program_with_rows_never_has_complete_coverage(self):
        """Rule A119. Before it this file was the one way left to exit code 0 beside the screen's "the run is
        not settled": the count is believed (the file agrees with itself in every way the loader checks),
        the program's rows are armed, and nothing else was unread, so its coverage was called complete
        though no handle table of it was read. No reader writes this: a marked program gets its program line
        and its regions and nothing else (tpwaits/collect.py). The rows still decide the statement; the mark
        blocks "complete", so the run is not settled."""
        findings = self.marked_with_timer_rows(programs_ended=1)
        program = programs_of(findings)[7001]
        self.assertTrue(report.ended_count_believed(findings[0]))
        self.assertEqual(findings[0]["capture_gaps"], [])
        self.assertEqual(program["statement"], "armed_found")
        self.assertGreater(program["counts"]["armed_program_side"], 0)      # timers, by the program's own record
        self.assertEqual(program["coverage"], {"complete": False, "gaps": [report.ENDED_GAP]})
        self.assertTrue(program["sentence"].endswith(" Not read: %s." % report.ENDED_GAP))
        self.assertEqual(report.exit_code(findings), 3)

    def test_a_marked_program_with_rows_in_a_file_that_does_not_agree_is_not_complete_either(self):
        """The same file with a count that does not match: the capture's gap says so, and the program's own
        line, judged by its rows, carries the gap of a mark that was not believed."""
        findings = self.marked_with_timer_rows(programs_ended=2)
        program = programs_of(findings)[7001]
        self.assertIn(self.doubt(marked=1, counted=2), findings[0]["capture_gaps"])
        self.assertEqual(program["statement"], "armed_found")
        self.assertEqual(program["coverage"], {"complete": False, "gaps": [report.ENDED_NOT_COUNTED]})

    def test_a_marked_program_whose_rows_are_not_armed_is_judged_by_them_too(self):
        """A packet that could not be read and names the marked program as an owner gives it one row that
        cannot be decided. The row decides the statement, and the mark is one more gap, the last."""
        packet = {"kind": "packet_not_read", "obj": "0xd88100f0c000", "why": "made up",
                  "owners": [{"pid": 7001, "h": "0x40"}]}
        findings = findings_of(self.with_inventory(self.records(big_world(L)), programs_ended=1) + [self.GONE, packet])
        program = programs_of(findings)[7001]
        self.assertEqual(program["statement"], "undecided_rows_present")
        self.assertEqual(program["coverage"],
                         {"complete": False, "gaps": ["1 rows that could not be decided", report.ENDED_GAP]})
        self.assertEqual(report.exit_code(findings), 3)

    def test_no_file_with_a_marked_program_is_settled(self):
        """What rule A119 is for, said as one sentence: a program line marked exited, with no handle_error
        line, keeps the run from exit code 0 whatever else the file holds. Each case here was found by a
        reviewer or a verifier of this change; the first is what a reader writes."""
        clean = self.records(big_world(L))
        armed = next(p for p, program in programs_of(findings_of(clean)).items()
                     if program["statement"] == "armed_found")
        cases = {
            "as a reader writes it": findings_of(self.with_inventory(clean, programs_ended=1) + [self.GONE]),
            "no count": findings_of(clean + [self.GONE]),
            "a count that does not match": findings_of(self.with_inventory(clean, programs_ended=4) + [self.GONE]),
            "rows through timer lines": self.marked_with_timer_rows(programs_ended=1),
            "rows through its own handle lines": findings_of(
                [dict(r, exited=True) if r["kind"] == "proc" and r["pid"] == armed else r
                 for r in self.with_inventory(clean, programs_ended=1)]),
            "a row through a packet that names it": findings_of(
                self.with_inventory(clean, programs_ended=1) + [self.GONE, {
                    "kind": "packet_not_read", "obj": "0xd88100f0c000", "why": "made up",
                    "owners": [{"pid": 7001, "h": "0x40"}]}]),
        }
        for name, findings in cases.items():
            with self.subTest(case=name):
                marked = [p for p in programs_of(findings).values() if p["flags"]["exited"]]
                self.assertEqual(len(marked), 1)
                self.assertIs(marked[0]["coverage"]["complete"], False)
                self.assertNotEqual(marked[0]["statement"], "none_found_coverage_complete")
                self.assertEqual(report.exit_code(findings), 3)

    def test_a_region_error_of_an_ended_program_is_not_a_gap_of_its_own(self):
        """The regions of a program answer one question: where does a callback lie. A program with no handle
        table has no row, so nothing asks. Its line gives ONE gap, the one that says why it was not analysed
        (as before rule A107, when such a program's line gave one gap only, that it had exited)."""
        records = self.with_inventory(self.records(big_world(L)), programs_ended=1)
        records += [self.GONE, {"kind": "vad_error", "pid": 7001, "error": "made up"}]
        program = programs_of(findings_of(records))[7001]
        self.assertEqual(program["statement"], "not_analysed")
        self.assertEqual(program["coverage"], {"complete": False, "gaps": [report.ENDED_GAP]})
        # The same error on a program that is not marked exited is a gap.
        other = self.records(big_world(L)) + [dict(self.GONE, exited=False), {"kind": "vad_error", "pid": 7001,
                                                                             "error": "made up"}]
        self.assertEqual(programs_of(findings_of(other))[7001]["statement"], "none_found_coverage_partial")

    def test_the_kept_old_facts_file_is_judged_as_before(self):
        """tests/golden/exited_and_unreadable_table.jsonl, written before rule A107: program 777 says exited,
        with a handle_error line."""
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden", "exited_and_unreadable_table.jsonl")
        programs = programs_of(report.build(Facts(path))["findings"])
        self.assertEqual((programs[777]["statement"], programs[777]["coverage"]["gaps"]),
                         ("not_analysed", ["it had exited and has no handle table"]))
        self.assertEqual((programs[778]["statement"], programs[778]["coverage"]["gaps"]),
                         ("not_analysed", ["its handle table could not be read"]))

    def test_a_waiter_tied_to_no_program_is_counted_in_the_header_and_is_not_called_unread(self):
        """Review finding M2, and the lab (step 12b): every capture has 50 to 79 kernel waiters whose queue no
        program holds, all of them waiting on completion ports. Nothing about them was "not read"."""
        world = big_world(L)
        clean = findings_of(self.records(world))
        self.assertEqual(clean[0]["waiters_with_no_program"], {"count": 0, "waiting_on": {}})
        target = made_up.ev(world, 200, 99, truth=False)
        world.wait_lists[target[0]].append({"block": made_up.short(0xFFFFA00000F00000), "wait_type": 2, "block_state": 4,
                                            "wait_key": 0, "queue": made_up.short(0xFFFFA00000EEE000),
                                            "object": made_up.short(target[0])})
        findings = findings_of(self.records(world))
        self.assertEqual(findings[0]["waiters_with_no_program"], {"count": 1, "waiting_on": {"Event": 1}})
        self.assertEqual(findings[0]["capture_gaps"], [])
        row = [r for r in rows_of(findings) if r["kind"] == "waiter_without_packet"]
        self.assertEqual(len(row), 1)
        self.assertEqual((row[0]["status"], row[0]["reason"], row[0]["process"]["pid"]),
                         ("armed_unverified", "waiter_tied_to_no_program", None))
        self.assertNotIn("None", row[0]["sentence"])
        self.assertIn("no program", row[0]["sentence"])
        self.assertEqual(report.exit_code(findings), 3)            # it is not accounted for, so: not settled

    def test_any_other_row_with_no_program_is_still_a_gap(self):
        """A packet that could not be read and that no program is known to hold."""
        records = self.records(big_world(L))
        records.append({"kind": "packet_not_read", "obj": "0xa00000f10000", "why": "not in the capture", "owners": []})
        findings = findings_of(records)
        self.assertEqual(findings[0]["capture_gaps"], ["1 rows belong to no program that was read"])
        self.assertEqual(findings[0]["waiters_with_no_program"]["count"], 0)
        self.assertEqual(report.exit_code(findings), 3)

    def test_where_a_callback_lies(self):
        """Review findings M3 and M4: the five answers, and a region list that was cut short."""
        records = self.records(big_world(L))
        records.append({"kind": "vad", "pid": 200, "start": "0x30000000000", "end": "0x300000fffff", "file": None,
                        "private": False, "code": None})
        facts = Facts(records=with_end(records))
        self.assertEqual(facts.region_detail(200, made_up.K32[0] + 8)["kind"], "file")
        self.assertEqual(facts.region_detail(200, CODE[0] + 8)["kind"], "private_no_file")
        self.assertEqual(facts.region_detail(200, 0x30000000008)["kind"], "mapped_no_file_name")
        self.assertEqual(facts.region_detail(200, 0x40000000000)["kind"], "not_listed")
        cut = Facts(records=with_end(records + [{"kind": "vad_error", "pid": 200, "error": "cut short"}]))
        self.assertEqual(cut.region_detail(200, 0x40000000000)["kind"], "not_read")
        program = programs_of(findings_of(records + [{"kind": "vad_error", "pid": 200, "error": "cut short"}]))[200]
        self.assertFalse(program["coverage"]["complete"])
        self.assertIn("memory regions", program["sentence"])


class Cleaning(unittest.TestCase):
    def test_clean(self):
        self.assertIsNone(report.clean(None))
        self.assertEqual(report.clean("a\x1b[2Jb\x00c\u202e"), "a[2Jbc")
        self.assertEqual(report.clean('say "hi"'), "say 'hi'")
        self.assertTrue(report.clean("x" * 1000).endswith("[800 more]"))
        self.assertEqual(report.raw("a\x1b"), "611b")

    def test_an_object_type_and_the_capture_note_are_cleaned_too(self):
        """Review finding L4."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path, _ = big_world(L).write(tmp.name, "w")
        records = []
        for record in as_format_4(read(path)):
            if record["kind"] == "handle" and record["type"] == "Event":
                record = dict(record, type="Ev\x1b[31ment")
            if record["kind"] == "object" and record.get("type") == "Event":
                record = dict(record, type="Ev\x1b[31ment")
            if record["kind"] == "meta":
                record = dict(record, capture_taken="paused\x1b[2J")
            records.append(record)
        findings = findings_of(records)
        self.assertEqual(findings[0]["capture_taken"], "not_known")
        self.assertFalse([r for r in rows_of(findings) if "\x1b" in (r["trigger"]["type"] or "")])


if __name__ == "__main__":
    unittest.main(verbosity=1)
