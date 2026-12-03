#!/usr/bin/env python3
"""Tests for wdt_core.py on made-up worlds. Run: python3 -I extractor/test_wdt_core.py

Two layouts are used. ASSUMED is invented, there only to prove the logic (calibrate must find the offsets
on its own; nothing in wdt_core.py knows them). OBSERVED copies the shape run A showed on Windows Server
2022 build 20348, including the two things that broke r1: pointers in memory carry sign-extension bits
while object addresses in the facts do not, and thread-pool waits sit 0x1e0 apart, closer than the window.
Neither layout is built into the tool.

r3: facts are format 3 and carry an "inventory" line from the plugin's own handle-table read. The case that
failed blind run B (an Event with no handle record, so its wait list was never walked) is a test below.
"""
import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wdt_core as core

KWB = {"size": 0x30, "source": "test", "WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11,
       "WaitKey": 0x12, "NotificationQueue": 0x18, "Object": 0x20}
HEADER = {"size": 0x18, "source": "test", "SignalState": 0x4, "WaitListHead": 0x8}
MASK = (1 << 48) - 1
ASSUMED = {"pkt_key": 0x18, "pkt_apc": 0x20, "pkt_block": 0x50, "pkt_decoy": 0x80, "pkt_size": 0x100,
           "pkt_step": 0x200, "tp_callback": 0x38, "tp_context": 0x40, "tp_handle": 0x168, "tp_waitpkt": 0x170,
           "tp_direct": 0x188, "tp_step": 0x1000}
OBSERVED = {"pkt_key": 0x30, "pkt_apc": 0x38, "pkt_block": 0x0, "pkt_decoy": 0x50, "pkt_size": 0x70,
            "pkt_step": 0xB0, "tp_callback": 0x50, "tp_context": 0x58, "tp_handle": 0x168, "tp_waitpkt": 0x170,
            "tp_direct": 0x188, "tp_step": 0x1E0}
TP_SIZE = 0x1E0
K32 = (0x7ff800000000, 0x7ff8000fffff)


def ctx(index, salt=0xA0A0A0):
    return (core.MARKER << 40) | (salt << 8) | index


def short(address):
    """A kernel address the way the plugin writes it: without the sign-extension bits."""
    return hex(address & MASK)


class World:
    def __init__(self, layout=ASSUMED, build=("guid-1", 1, "20348.1.amd64fre")):
        self.L, self.build = layout, build
        self.kernel = 0xFFFFA00000100000     # as a pointer in memory holds it
        self.records, self.truth = [], []
        self.wait_lists = {}            # event object -> [block dict]
        self.walked = {}                # object -> type, for objects whose wait list is dumped
        self.heaps = {}                 # pid -> (base, bytearray): one run of committed user memory
        self.handle_next = {}
        self.ports = {}
        self.kmem = {}                  # packet -> bytearray(pkt_size)
        self.owners = {}                # packet -> pid
        self.inventory = {"complete": True, "handles": 0, "untyped": 0, "pages_unreadable": 0}

    def kobj(self, step=0x200):
        self.kernel += step
        return self.kernel

    def handle(self, pid, kind, obj, name=None):
        value = self.handle_next[pid]
        self.handle_next[pid] += 4
        record = {"kind": "handle", "pid": pid, "h": hex(value), "type": kind, "obj": short(obj), "access": "0x1f0003"}
        if name:
            record["name"] = name
        self.records.append(record)
        if kind in ("Event", "IoCompletion"):
            self.walked[obj] = kind
            self.wait_lists.setdefault(obj, [])
        return value

    def process(self, pid, name, specimen=True):
        self.handle_next[pid] = 0x40 + (pid % 7) * 4
        self.heaps[pid] = (0x1F000000000 + pid * 0x100000, bytearray(0x1000))
        self.records.append({"kind": "proc", "pid": pid, "name": name, "eprocess": hex(self.kobj())})
        port = self.kobj()
        self.handle(pid, "IoCompletion", port)
        self.ports[pid] = port
        self.records.append({"kind": "vad", "pid": pid, "start": hex(K32[0]), "end": hex(K32[1]),
                             "file": "\\Windows\\System32\\kernel32.dll", "private": False})
        self.records.append({"kind": "vad", "pid": pid, "start": hex(0x1E000000000), "end": hex(0x1FFFFFFFFFF),
                             "file": None, "private": True})
        if specimen:
            self.truth.append({"kind": "meta", "run": "T", "role": "parent", "pid": pid})

    def event(self, pid, index, name=None, dup_of=-1, obj=None, truth=True):
        obj = obj or self.kobj()
        value = self.handle(pid, "Event", obj, name)
        if truth:
            self.truth.append({"kind": "event", "pid": pid, "index": index, "handle": hex(value), "name": name,
                               "dup_of": dup_of, "signaled": False})
        return obj, value

    def wait(self, pid, index, event, state, callback, kind="thunk", context=None, truth=True,
             arm=None, listed=True, target_walked=True):
        """event is (object, handle, truth index) or None. Returns the thread-pool wait address."""
        L = self.L
        context = ctx(index) if context is None else context
        base, heap = self.heaps[pid]
        wait = base + len(heap)
        heap.extend(bytes(L["tp_step"]))
        packet = self.kobj(L["pkt_step"])
        packet_handle = self.handle(pid, "WaitCompletionPacket", packet)
        body, tp = bytearray(L["pkt_size"]), bytearray(TP_SIZE)
        struct.pack_into("<Q", tp, L["tp_callback"], callback)
        struct.pack_into("<Q", tp, L["tp_context"], context)
        struct.pack_into("<Q", tp, L["tp_waitpkt"], packet_handle)   # made with the wait, armed or not
        struct.pack_into("<Q", tp, 0x28, wait + 0x28)                # a self-pointer, as real structures have
        struct.pack_into("<Q", tp, L["tp_direct"], K32[0] + 0x6190)  # a code pointer inside the wait
        armed = state in core.ARMED
        if event and state != "never_armed":
            obj, handle = event[0], event[1]
            struct.pack_into("<Q", body, L["pkt_key"], wait + L["tp_direct"])
            struct.pack_into("<Q", body, L["pkt_apc"], wait)
            struct.pack_into("<Q", body, L["pkt_decoy"], obj)        # a second copy of the pointer, not the block
            at = L["pkt_block"]
            body[at + KWB["WaitType"]] = core.WAIT_NOTIFICATION
            body[at + KWB["BlockState"]] = 4 if armed else 5
            struct.pack_into("<Q", body, at + KWB["NotificationQueue"], self.ports[pid])
            struct.pack_into("<Q", body, at + KWB["Object"], obj)
            if armed:
                struct.pack_into("<Q", tp, L["tp_handle"], handle if arm is None else arm)
                if listed:
                    head = obj + HEADER["WaitListHead"]
                    struct.pack_into("<QQ", body, at + KWB["WaitListEntry"], head, head)
                    self.wait_lists[obj].append({
                        "block": short(packet + at), "wait_type": core.WAIT_NOTIFICATION, "block_state": 4,
                        "wait_key": 0, "queue": short(self.ports[pid]), "object": short(obj)})
                if not target_walked:
                    self.walked.pop(obj, None)
        heap[wait - base:wait - base + TP_SIZE] = tp
        self.kmem[packet], self.owners[packet] = body, pid
        if truth:
            self.truth.append({"kind": "wait", "pid": pid, "index": index, "tp_wait": hex(wait),
                               "event": event[2] if event else -1,
                               "arm_handle": hex(event[1]) if event else "0x0", "callback": hex(callback),
                               "callback_kind": kind, "context": hex(context), "state": state, "fired": 0})
        return wait

    def _packet_read(self, packet):
        """What a 0x100-byte read at the packet gives: its body, then whatever was allocated next."""
        out = bytearray(0x100)
        for other, body in self.kmem.items():
            if packet <= other < packet + 0x100:
                if other != packet and other - packet >= 0x40:
                    out[other - packet - 0x3C:other - packet - 0x38] = b"Wait"     # the next pool header's tag
                chunk = body[:0x100 - (other - packet)]
                out[other - packet:other - packet + len(chunk)] = chunk
        return bytes(out)

    def _user_records(self, pid, pointers):
        """What the plugin captures: the memory around each user pointer seen in a packet, with holes."""
        base, heap = self.heaps[pid]
        for pointer in sorted(pointers):
            start, end = pointer - core.WINDOW, pointer + core.WINDOW
            lo, hi = max(start, base), min(end, base + len(heap))
            if lo >= hi:
                continue
            data = bytearray(end - start)
            data[lo - start:hi - start] = heap[lo - base:hi - base]
            holes = ([[0, lo - start]] if lo > start else []) + ([[hi - start, end - hi]] if hi < end else [])
            yield {"kind": "umem", "pid": pid, "addr": hex(start), "hex": bytes(data).hex(), "holes": holes}

    def drop_handle(self, obj):
        """What blind run B met: the handle list lacks this object, so its wait list is not walked either."""
        self.records = [r for r in self.records if not (r["kind"] == "handle" and r["obj"] == short(obj))]
        self.walked.pop(obj, None)

    def write(self, folder, name, serial=False, fmt=3):
        meta = {"kind": "meta", "format": fmt, "address_mask": hex(MASK), "user_window": core.WINDOW,
                "build": {"pdb_guid": self.build[0], "pdb_age": self.build[1], "nt_build_lab": self.build[2]},
                "offsets": {"kwait_block": KWB, "dispatcher_header": HEADER, "mini_packet": None}}
        objects = [{"kind": "object", "obj": short(obj), "type": kind, "signal_state": 0,
                    "wait_list": self.wait_lists[obj], "wait_list_error": None}
                   for obj, kind in self.walked.items()]
        packets, pointers = [], {}
        for packet in sorted(self.kmem):
            raw = self._packet_read(packet)
            packets.append({"kind": "packet", "obj": short(packet), "body": raw.hex()})
            for value in core.words(raw).values():
                if 0x10000 <= value <= 0x7FFFFFFEFFFF and value % 8 == 0:
                    pointers.setdefault(self.owners[packet], set()).add(value)
        user = [record for pid in sorted(pointers) for record in self._user_records(pid, pointers[pid])]
        facts, truth = os.path.join(folder, name + "-facts.jsonl"), os.path.join(folder, name + "-truth.log")
        with open(facts, "w") as stream:
            inventory = [] if self.inventory is None else [dict(self.inventory, kind="inventory")]
            for record in [meta] + self.records + inventory + objects + packets + user:
                stream.write(json.dumps(record) + "\n")
        with open(truth, "w") as stream:
            for record in self.truth:
                stream.write(("WDT-TRUTH " if serial else "") + json.dumps(record) + "\r\n")
            stream.write("WDT-READY T\r\n")
        return facts, truth


def ev(world, pid, index, **kw):
    obj, handle = world.event(pid, index, **kw)
    return (obj, handle, index)


def world_a(layout=ASSUMED):
    """The same shape as the specimen's run A: ten waits, seven of them armed."""
    w = World(layout)
    w.process(100, "powershell.exe")
    a, b, c, module = 0x1E000001000, 0x1E000002000, 0x1E000003000, K32[0] + 0x1234
    e0, e1, e2, e3 = ev(w, 100, 0), ev(w, 100, 1), ev(w, 100, 2), ev(w, 100, 3)
    e3dup = (e3[0], w.event(100, 6, dup_of=3, obj=e3[0])[1], 6)
    e4, e5, e7 = ev(w, 100, 4), ev(w, 100, 5), ev(w, 100, 7)
    w.wait(100, 0, e0, "armed", a)
    w.wait(100, 1, e0, "armed", b)
    w.wait(100, 2, e1, "armed", a)
    w.wait(100, 3, e2, "armed", module, kind="module")
    w.wait(100, 4, None, "never_armed", c)
    w.wait(100, 5, e1, "disarmed", b)
    w.wait(100, 6, e3dup, "armed", c)
    w.wait(100, 7, e4, "spent", a)
    w.wait(100, 8, e5, "armed_timeout", b)
    w.wait(100, 9, e7, "rearmed", c)
    # What the runtime itself keeps armed in the same process, and a service that is not the specimen.
    w.wait(100, 50, ev(w, 100, 50, truth=False), "armed", 0x1E000009000, context=0x1E0000ABCD0, truth=False)
    w.process(600, "svchost.exe", specimen=False)
    w.wait(600, 0, ev(w, 600, 0, truth=False), "armed", K32[0] + 0x40, context=0x1234560, truth=False)
    return w


def world_b(layout=ASSUMED):
    """Two processes sharing one named event; the layout is the same, the addresses and counts are not."""
    w = World(layout)
    w.process(212, "powershell.exe")
    w.process(340, "powershell.exe")
    a, b = 0x1E000101000, 0x1E000102000
    shared = ev(w, 212, 0, name="wdt-shared-1")
    shared_child = (shared[0], w.event(340, 0, name="wdt-shared-1", obj=shared[0])[1], 0)
    p1, p2, c1 = ev(w, 212, 1), ev(w, 212, 2), ev(w, 340, 1)
    for i in range(5):                                   # churn: made, armed, disarmed, freed slots
        w.wait(212, 60 + i, p2, "disarmed", a, context=ctx(0x3F, 0x123456), truth=False)
    w.wait(212, 0, shared, "armed", a, context=ctx(0, 0x123456))
    w.wait(212, 1, p1, "armed", b, context=ctx(1, 0x123456))
    w.wait(212, 2, p1, "spent", a, context=ctx(2, 0x123456))
    w.wait(212, 3, None, "never_armed", b, context=ctx(3, 0x123456))
    w.wait(212, 4, p2, "rearmed", K32[0] + 0x1234, kind="module", context=ctx(4, 0x123456))
    w.wait(340, 0, shared_child, "armed", a + 0x10, context=ctx(0, 0x654321))
    w.wait(340, 1, c1, "armed_timeout", b + 0x10, context=ctx(1, 0x654321))
    w.wait(340, 2, c1, "disarmed", a + 0x10, context=ctx(2, 0x654321))
    return w


def world_a_with(build):
    w = world_a()
    w.build = build
    return w


class CoreTests(unittest.TestCase):
    LAYOUT = ASSUMED

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        facts, truth = world_a(self.LAYOUT).write(self.tmp.name, "a")
        self.facts_a, self.truth_a = core.Facts(facts), core.load_truth(truth)
        self.profile = core.calibrate(self.facts_a, self.truth_a)

    def run_world(self, world, name, serial=False):
        facts, truth = world.write(self.tmp.name, name, serial=serial)
        records = core.extract(core.Facts(facts), self.profile)
        return records, core.score(records, core.load_truth(truth))

    def test_calibrate_finds_the_layout_unaided(self):
        p, L = self.profile, self.LAYOUT
        self.assertTrue(p["complete"], p)
        self.assertEqual(p["calibrated_armed_waits"], 7)
        self.assertEqual(p["packet"]["block_off"], L["pkt_block"])
        self.assertEqual(p["packet"]["object_word_candidates"], [L["pkt_block"] + KWB["Object"]])   # decoy rejected
        self.assertEqual(sorted(map(tuple, p["packet"]["refs"])),
                         sorted([(L["pkt_key"], L["tp_direct"]), (L["pkt_apc"], 0)]))
        self.assertEqual(p["tp_wait"]["callback_off"], L["tp_callback"])
        self.assertEqual(p["tp_wait"]["context_off"], L["tp_context"])
        self.assertEqual(p["tp_wait"]["handle_candidates"], [L["tp_handle"]])
        self.assertEqual(p["tp_wait"]["waitpkt_candidates"], [L["tp_waitpkt"]])
        self.assertFalse([n for n in p["notes"] if "need exactly one" in n], p["notes"])

    def test_run_a_scores_clean(self):
        records = core.extract(self.facts_a, self.profile)
        result = core.score(records, self.truth_a)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual((result["armed_waits_expected"], result["armed_waits_recovered"]), (7, 7))
        self.assertEqual(result["idle_waits_checked"], 3)
        self.assertEqual(result["callback_region_correct"], result["callback_region_checked"])
        self.assertEqual(result["other_verified_waits_in_specimen_processes"], 1)
        status = {r["tp_wait"]: r["status"] for r in records if r["kind"] == "edge"}
        self.assertEqual(sorted(set(status.values())), ["armed_verified", "not_armed"])
        self.assertEqual(result["whole_capture"]["orphan_notification_blocks"], 0)

    def test_second_world_with_a_shared_event_passes_on_the_first_profile(self):
        _, result = self.run_world(world_b(self.LAYOUT), "b", serial=True)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual((result["armed_waits_expected"], result["armed_waits_recovered"]), (5, 5))

    def test_another_build_is_refused(self):
        w = world_a(self.LAYOUT)
        w.build = ("guid-2", 1, "other")
        facts, _ = w.write(self.tmp.name, "c")
        with self.assertRaises(SystemExit):
            core.extract(core.Facts(facts), self.profile)

    def test_incomplete_profile_is_refused(self):
        broken = dict(self.profile, complete=False, missing=["x"])
        with self.assertRaises(SystemExit):
            core.extract(self.facts_a, broken)

    def test_facts_from_the_r1_plugin_are_refused(self):
        facts, _ = world_a(self.LAYOUT).write(self.tmp.name, "old", fmt=1)
        with self.assertRaises(SystemExit) as caught:
            core.Facts(facts)
        self.assertIn("format", str(caught.exception))

    def test_facts_from_the_r2_plugin_are_refused(self):
        facts, _ = world_a(self.LAYOUT).write(self.tmp.name, "r2", fmt=2)
        with self.assertRaises(SystemExit) as caught:
            core.Facts(facts)
        self.assertIn("r3 plugin", str(caught.exception))

    def test_facts_without_an_inventory_line_are_refused(self):
        w = world_a(self.LAYOUT)
        w.inventory = None
        facts, _ = w.write(self.tmp.name, "noinv")
        with self.assertRaises(SystemExit) as caught:
            core.Facts(facts)
        self.assertIn("inventory", str(caught.exception))

    def test_event_missing_from_the_handle_list_leaves_its_waits_unknown_with_the_reason(self):
        # Blind run B: one Event had no handle record, so its wait list was never walked and the two waits
        # armed on it could not be confirmed. They must come out unknown (never armed, never verified),
        # the scorer must count them missed, and the summary must say why.
        w = world_a(self.LAYOUT)
        event = ev(w, 100, 24)
        w.wait(100, 24, event, "armed_timeout", 0x1E000001000)
        w.wait(100, 25, event, "armed", 0x1E000002000)
        w.drop_handle(event[0])
        records, result = self.run_world(w, "runb")
        mine = [r for r in records if r["kind"] == "edge" and r["context"] in (hex(ctx(24)), hex(ctx(25)))]
        self.assertEqual([r["status"] for r in mine], ["unknown", "unknown"])
        self.assertEqual({r["why_unknown"] for r in mine}, {"target_has_no_handle_record"})
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["missed"]), 2)
        self.assertEqual(result["false_verified"], [])
        self.assertEqual(result["whole_capture"]["unknown_reasons"]["target_has_no_handle_record"], 2)

    def test_the_same_waits_are_verified_when_the_handle_is_listed(self):
        w = world_a(self.LAYOUT)
        event = ev(w, 100, 24)
        w.wait(100, 24, event, "armed_timeout", 0x1E000001000)
        w.wait(100, 25, event, "armed", 0x1E000002000)
        records, result = self.run_world(w, "runb-fixed")
        mine = [r for r in records if r["kind"] == "edge" and r["context"] in (hex(ctx(24)), hex(ctx(25)))]
        self.assertEqual([r["status"] for r in mine], ["armed_verified", "armed_verified"])
        self.assertEqual(result["verdict"], "PASS")

    def test_the_inventory_reaches_the_summary_and_an_incomplete_one_is_noted(self):
        w = world_a(self.LAYOUT)
        w.inventory = {"complete": False, "handles": 40, "untyped": 1, "pages_unreadable": 0}
        facts, truth = w.write(self.tmp.name, "inv")
        loaded = core.Facts(facts)
        summary = core.extract(loaded, self.profile)[-1]
        self.assertEqual(summary["handle_inventory"]["untyped"], 1)
        self.assertFalse(summary["handle_inventory"]["complete"])
        profile = core.calibrate(loaded, core.load_truth(truth))
        self.assertTrue(any("inventory is not complete" in note for note in profile["notes"]))
        self.assertTrue(profile["complete"])           # a note, not a change to what calibrate decides

    def test_block_that_claims_an_event_but_is_not_on_its_list_is_not_armed(self):
        w = world_a(self.LAYOUT)
        w.wait(100, 20, ev(w, 100, 20), "armed", 0x1E000001000, listed=False)
        _, result = self.run_world(w, "d")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["missed"]), 1)
        self.assertIn("wait 20", result["missed"][0])
        self.assertEqual(result["false_verified"], [])

    def test_target_whose_list_could_not_be_read_is_unknown_not_guessed(self):
        w = world_a(self.LAYOUT)
        w.wait(100, 21, ev(w, 100, 21), "armed", 0x1E000001000, listed=False, target_walked=False)
        records, _ = self.run_world(w, "e")
        self.assertEqual([r["status"] for r in records if r["kind"] == "edge" and r["context"] == hex(ctx(21))],
                         ["unknown"])

    def test_wait_that_names_another_target_is_unverified(self):
        w = world_a(self.LAYOUT)
        other = ev(w, 100, 23)
        w.wait(100, 22, ev(w, 100, 22), "armed", 0x1E000001000, arm=other[1])
        records, _ = self.run_world(w, "f")
        edge = [r for r in records if r["kind"] == "edge" and r["context"] == hex(ctx(22))][0]
        self.assertEqual(edge["status"], "armed_unverified")
        self.assertEqual(edge["failed"], ["wait_names_this_target"])

    def test_false_reports_are_caught_by_the_scorer(self):
        records = core.extract(self.facts_a, self.profile)
        idle = [r for r in records if r["kind"] == "edge" and r["context"] == hex(ctx(5))][0]
        idle["status"] = "armed_verified"                     # a disarmed wait claimed as armed
        result = core.score(records, self.truth_a)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(len(result["false_verified"]), 1)
        records = core.extract(self.facts_a, self.profile)
        records.insert(0, dict([r for r in records if r.get("status") == "armed_verified" and r["pid"] == 100][0],
                               tp_wait="0x1f0deadb000", context=hex(ctx(0x3F))))   # a freed churn slot
        result = core.score(records, self.truth_a)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("specimen context", result["false_verified"][0])

    def test_two_events_merged_into_one_object_is_a_grouping_error(self):
        records = core.extract(self.facts_a, self.profile)
        armed = [r for r in records if r["kind"] == "edge" and r["status"] == "armed_verified" and r["pid"] == 100]
        first = [r for r in armed if r["context"] == hex(ctx(0))][0]
        third = [r for r in armed if r["context"] == hex(ctx(2))][0]
        third["target"] = first["target"]
        result = core.score(records, self.truth_a)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(result["grouping_errors"])

    def test_notification_block_without_a_known_packet_is_listed_as_orphan(self):
        w = world_a(self.LAYOUT)
        target = next(iter(w.wait_lists))
        w.wait_lists[target].append({"block": short(0xFFFFB00000000050), "wait_type": 2, "block_state": 4,
                                     "wait_key": 0, "queue": short(w.ports[100]), "object": short(target)})
        records, result = self.run_world(w, "g")
        self.assertEqual(result["whole_capture"]["orphan_notification_blocks"], 1)
        self.assertEqual(result["verdict"], "PASS")

    def test_extract_output_hash_is_stable(self):
        one = os.path.join(self.tmp.name, "one.jsonl")
        two = os.path.join(self.tmp.name, "two.jsonl")
        first = core.write_json_lines(one, core.extract(self.facts_a, self.profile))
        second = core.write_json_lines(two, core.extract(self.facts_a, self.profile))
        self.assertEqual(first, second)


class ObservedShapeTests(CoreTests):
    """Every test above again, on the shape run A showed: the wait block at the start of the packet, packets
    0xb0 apart so a read of one runs into the next, thread-pool waits 0x1e0 apart inside one window."""
    LAYOUT = OBSERVED

    def test_the_neighbouring_wait_is_not_mistaken_for_this_one(self):
        # Waits 0 and 1 share an event and sit side by side in user memory and in the kernel pool.
        p = self.profile
        self.assertEqual(p["packet"]["span"], OBSERVED["pkt_step"])
        self.assertEqual(p["packet"]["block_off"], 0)
        self.assertEqual(sorted(map(tuple, p["packet"]["refs"])), [(0x30, 0x188), (0x38, 0)])
        self.assertEqual((p["tp_wait"]["callback_off"], p["tp_wait"]["context_off"]), (0x50, 0x58))

    def test_never_armed_wait_is_read_through_its_neighbours(self):
        # Its own packet points nowhere, yet its memory lies inside the windows captured for the waits beside it.
        self.assertFalse([n for n in self.profile["notes"] if "wait 4 " in n and "not captured" in n])

    def test_pointer_forms_are_brought_together(self):
        facts = self.facts_a
        packet = sorted(facts.packets)[0]
        self.assertLess(packet, 1 << 48)
        raw = core.words(facts.packets[packet])
        self.assertTrue(any(v >= core.KERNEL_FLOOR for v in raw.values()))            # as memory holds them
        self.assertFalse(any(v >= core.KERNEL_FLOOR for v in facts.kwords(facts.packets[packet]).values()))


if __name__ == "__main__":
    unittest.main(verbosity=1)
