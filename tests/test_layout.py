#!/usr/bin/env python3
"""The layout engine on made-up captures: the fit test, working handle positions out, and the callback.

Run: python3 -I tests/test_layout.py

"Made-up capture" means a facts file built by tests/_worlds.py. Two layouts are used: "lab_shape" copies the
shape the lab saw on Windows Server 2022, and "invented" is deliberately different, so nothing in the tool can
pass by knowing the lab's numbers.
"""
import copy
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _worlds import LAYOUTS, as_format_4, big_world, frozen, made_up, read, with_end

from tpwaits import layout as layouts
from tpwaits.facts import Facts

LAB = [item for item in layouts.load_known() if item["file"] == "server2022-20348-lab.json"]
HANDLE_NUMBERS = ("block_off", "refs", "handle_off", "waitpkt_off")     # the positions a capture can prove


def facts_of(world, folder, name="w", **options):
    path, _ = world.write(folder, name)
    return Facts(records=as_format_4(read(path), **options))


def expected(L):
    """The made-up world's own layout, as the numbers the engine reports."""
    return {"block_off": L["pkt_block"], "refs": sorted([[L["pkt_key"], L["tp_direct"]], [L["pkt_apc"], 0]]),
            "callback_off": L["tp_callback"], "context_off": L["tp_context"],
            "handle_off": L["tp_handle"], "waitpkt_off": L["tp_waitpkt"]}


def only(numbers, keys=HANDLE_NUMBERS):
    return {key: numbers[key] for key in keys}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)


class HandlePositions(Base):
    def test_they_are_worked_out_with_no_answer_key_in_both_layouts(self):
        for label, L in LAYOUTS.items():
            layout, info = layouts.choose(facts_of(big_world(L), self.tmp.name, label), known=[])
            self.assertEqual(info["evidence"], "derived_from_this_capture", (label, info["notes"]))
            self.assertEqual(only(info["numbers"]), only(expected(L)), label)
            self.assertTrue(info["fit"]["passes"])

    def test_they_equal_what_the_lab_tool_learns_with_an_answer_key(self):
        for label, L in LAYOUTS.items():
            path, truth = made_up.world_a(L).write(self.tmp.name, "cal" + label)
            profile = frozen.calibrate(frozen.Facts(path), frozen.load_truth(truth))
            _, info = layouts.choose(facts_of(big_world(L), self.tmp.name, "big" + label), known=[])
            self.assertEqual(only(info["numbers"]), only(layouts.numbers(profile)), label)

    def test_every_wrong_number_fails_the_fit_test(self):
        for label, L in LAYOUTS.items():
            facts = facts_of(big_world(L), self.tmp.name, label)
            good, _ = layouts.choose(facts, known=[])
            self.assertTrue(layouts.fit(facts, good)["passes"])
            for key in ("handle_off", "waitpkt_off"):
                bad = copy.deepcopy(good)
                bad["tp_wait"][key] += 8
                self.assertFalse(layouts.fit(facts, bad)["passes"], (label, key))
            bad = copy.deepcopy(good)
            bad["packet"]["refs"] = [[offset + 8, delta] for offset, delta in bad["packet"]["refs"]]
            self.assertFalse(layouts.fit(facts, bad)["passes"], (label, "refs"))
            bad = copy.deepcopy(good)
            bad["packet"]["block_off"] += 8
            self.assertFalse(layouts.fit(facts, bad)["passes"], (label, "block_off"))

    def test_unread_records_do_not_stop_the_positions_being_worked_out(self):
        """Review finding M9. One program's memory is missing; the other programs' records still agree."""
        world = big_world(LAYOUTS["invented"], programs=4, waits=12)
        path, _ = world.write(self.tmp.name, "m9")
        records = [r for r in as_format_4(read(path)) if not (r["kind"] == "umem" and r["pid"] == 200)]
        _, info = layouts.choose(Facts(records=with_end(records)), known=[])
        self.assertEqual(info["evidence"], "derived_from_this_capture", info["notes"])
        self.assertGreater(info["fit"]["record_not_read"], 0)

    def make_raw(self, world, share):
        """Turn a share of the armed packets into packets that use no thread-pool record: both pointer words
        now point into the program's own memory, at a place that is readable and names nothing. Returns how
        many were changed. (Windows Server 2025's dwm.exe has 36 such packets in every capture, order a2.)"""
        L, changed = world.L, 0
        armed = [packet for packet in sorted(world.kmem)
                 if struct.unpack_from("<Q", world.kmem[packet], L["pkt_apc"])[0]
                 and world.kmem[packet][L["pkt_block"] + made_up.KWB["BlockState"]] == 4]      # 4: armed
        far = [packet for packet in armed                  # its old record must lie outside the searched window
               if struct.unpack_from("<Q", world.kmem[packet], L["pkt_apc"])[0]
               - world.heaps[world.owners[packet]][0] >= 2 * layouts.WINDOW]
        for number, packet in enumerate(far):
            if number % 20 >= share * 20:                  # an even spread over the programs
                continue
            base, _ = world.heaps[world.owners[packet]]
            struct.pack_into("<Q", world.kmem[packet], L["pkt_key"], base + 0x40)
            struct.pack_into("<Q", world.kmem[packet], L["pkt_apc"], base + 0x48)
            changed += 1
        return changed, len(armed)

    def test_packets_that_use_no_thread_pool_record_do_not_stop_it(self):
        """A guard for a case seen on made-up data only: armed packets that use no thread-pool record and
        point at a program's own readable memory. They agree with no layout, so they have no say: here a
        fifth of the packets are like that, the positions are still worked out, and the fit test judges only
        real records. (On Windows Server 2025 dwm.exe has 36 packets with no record, but those do not vote
        at all; order a3 showed every wait that votes agreed.)"""
        for shape in LAYOUTS:
            world = big_world(LAYOUTS[shape], programs=6, waits=40)
            changed, armed = self.make_raw(world, 0.25)
            self.assertGreater(changed, 0.15 * armed, (changed, armed))
            _, info = layouts.choose(facts_of(world, self.tmp.name, shape), known=[])
            self.assertEqual(info["evidence"], "derived_from_this_capture", info["notes"])
            self.assertEqual(only(info["numbers"]), only(expected(LAYOUTS[shape])), shape)
            self.assertEqual(info["fit"]["points_at_no_record"], changed)
            self.assertEqual(info["fit"]["names_both_back"], info["fit"]["records_judged"])

    def test_positions_that_fewer_than_half_the_armed_waits_agree_on_are_not_taken(self):
        """The guard that stays. When most armed packets use no thread-pool record, the records that do are a
        minority, and a minority is not allowed to define the layout."""
        world = big_world(LAYOUTS["invented"], programs=6, waits=40)
        changed, armed = self.make_raw(world, 0.75)
        self.assertGreater(changed, 0.5 * armed, (changed, armed))
        self.assertGreater(armed - changed, 3 * layouts.MIN_WAITS)       # the minority is not small: dozens of records
        _, info = layouts.choose(facts_of(world, self.tmp.name), known=[])
        self.assertEqual(info["evidence"], "not_confirmed", info["numbers"])
        self.assertIn("majority", info["notes"][0])

    def test_one_stray_packet_handle_does_not_stop_it(self):
        """Review finding L9. A handle typed as a wait packet, 8 bytes from a real one."""
        world = big_world(LAYOUTS["lab_shape"])
        world.handle(200, "WaitCompletionPacket", min(world.kmem) + 8)
        _, info = layouts.choose(facts_of(world, self.tmp.name), known=[])
        self.assertEqual(info["evidence"], "derived_from_this_capture", info["notes"])


class FitTest(Base):
    def test_the_lab_layout_is_confirmed_on_a_capture_of_another_patch_level(self):
        _, info = layouts.choose(facts_of(big_world(LAYOUTS["lab_shape"]), self.tmp.name), known=LAB)
        self.assertEqual(info["evidence"], "confirmed_on_this_capture")      # the made-up build is not the lab's
        self.assertEqual(info["numbers"], expected(LAYOUTS["lab_shape"]))

    def test_a_known_layout_that_does_not_fit_is_not_used(self):
        _, info = layouts.choose(facts_of(big_world(LAYOUTS["invented"]), self.tmp.name), known=LAB)
        self.assertEqual(info["evidence"], "derived_from_this_capture")
        self.assertEqual(only(info["numbers"]), only(expected(LAYOUTS["invented"])))

    def test_packets_that_point_at_no_record_do_not_count_against_the_layout(self):
        """Review finding M6. Wait packets can be used without the thread pool; they say nothing about the layout."""
        L = LAYOUTS["lab_shape"]
        world = big_world(L)
        armed = sorted(world.kmem)
        for packet in armed[::3]:                                   # a third of all packets point nowhere
            struct.pack_into("<QQ", world.kmem[packet], L["pkt_key"], 0, 0)
        _, info = layouts.choose(facts_of(world, self.tmp.name), known=LAB)
        self.assertEqual(info["evidence"], "confirmed_on_this_capture")
        self.assertGreater(info["fit"]["points_at_no_record"], 5)

    def test_records_that_read_as_zeros_are_not_read_not_a_disagreement(self):
        """Review finding M5. A page that was not captured can come back as zeros."""
        L = LAYOUTS["lab_shape"]
        world = big_world(L, programs=4, waits=12)
        base, heap = world.heaps[200]
        heap[0x1000:] = bytes(len(heap) - 0x1000)                   # every record of one program reads as zeros
        _, info = layouts.choose(facts_of(world, self.tmp.name), known=LAB)
        self.assertEqual(info["evidence"], "confirmed_on_this_capture")
        self.assertGreater(info["fit"]["record_not_read"], 3)
        self.assertEqual(info["fit"]["names_both_back"], info["fit"]["records_judged"])

    def test_too_few_waits_confirm_nothing_and_the_kernel_side_is_still_read(self):
        layout, info = layouts.choose(facts_of(made_up.world_b(LAYOUTS["lab_shape"]), self.tmp.name), known=LAB)
        self.assertEqual(info["evidence"], "not_confirmed")
        self.assertTrue(info["too_few_waits"])
        self.assertIsNone(layout["tp_wait"])
        self.assertEqual(layout["packet"]["block_off"], 0)

    def test_the_kernel_program_and_32_bit_programs_do_not_vote(self):
        world = big_world(LAYOUTS["lab_shape"], programs=3)
        world.process(4, "System", specimen=False)
        world.wait(4, 9000, made_up.ev(world, 4, 0, truth=False), "armed", 0x1E000001000, truth=False)
        facts = facts_of(world, self.tmp.name, wow64={200})
        voters = {pid for _, pid, _, _ in layouts.armed_population(facts, 0)}
        self.assertTrue(voters)
        self.assertFalse(voters & {4, 200})

    def test_a_block_is_never_credited_to_the_neighbouring_packet(self):
        """The reader reads a little past the end of each packet. When a packet's own bytes are lost, its wait
        block still lies inside the previous packet's bytes. It must not be counted for that one."""
        world = big_world(LAYOUTS["lab_shape"], programs=1, waits=12)
        path, _ = world.write(self.tmp.name, "n")
        records = as_format_4(read(path))
        armed = sorted(p for p, _, _, _ in layouts.armed_population(Facts(records=records), 0))
        lost = set(armed[:-3])                                       # all but three armed packets are lost
        handles = [r for r in records if r["kind"] == "handle"]
        cut = []
        for record in records:
            if record["kind"] == "packet" and int(record["obj"], 16) in lost:
                owners = [{"pid": h["pid"], "h": h["h"]} for h in handles if h["obj"] == record["obj"]]
                record = {"kind": "packet_not_read", "obj": record["obj"], "why": "not in the capture", "owners": owners}
            cut.append(record)
        facts = Facts(records=with_end(cut))
        self.assertEqual(layouts.block_position(facts), 0)           # not the distance to the next packet
        self.assertEqual({p for p, _, _, _ in layouts.armed_population(facts, 0)}, set(armed[-3:]))


class Callback(Base):
    """The callback's position cannot be proven from a capture. It is taken from a known layout while the
    capture does not contradict it, and otherwise not shown. It is never guessed."""

    def test_a_known_position_that_the_capture_does_not_contradict_is_assumed_and_labelled(self):
        _, info = layouts.choose(facts_of(big_world(LAYOUTS["lab_shape"]), self.tmp.name), known=LAB)
        self.assertEqual(info["callback"]["position"], "assumed_from_known_layout")
        self.assertEqual(info["numbers"]["callback_off"], LAYOUTS["lab_shape"]["tp_callback"])

    def test_callbacks_in_memory_not_flagged_as_code_do_not_lose_the_layout(self):
        """Review finding H1. Windows shows the protection memory was first reserved with; thunks made
        executable later still look like plain data."""
        facts = facts_of(big_world(LAYOUTS["lab_shape"]), self.tmp.name, code_flags=False)
        _, info = layouts.choose(facts, known=LAB)
        self.assertEqual(info["evidence"], "confirmed_on_this_capture")
        self.assertEqual(info["callback"]["position"], "assumed_from_known_layout")

    def test_a_position_that_holds_one_constant_pointer_is_not_a_callback(self):
        """Review finding H2. The made-up record holds the same code pointer at +0x188 in every wait."""
        L = LAYOUTS["lab_shape"]
        wrong = copy.deepcopy(LAB[0])
        wrong["tp_wait"].update(callback_off=L["tp_direct"], context_off=L["tp_direct"] + 8)
        layout, info = layouts.choose(facts_of(big_world(L), self.tmp.name), known=[wrong])
        self.assertEqual(info["evidence"], "confirmed_on_this_capture")          # the handle positions still fit
        self.assertEqual(info["callback"]["position"], "not_established")
        self.assertEqual(info["callback"]["check"]["distinct_values"], 1)
        self.assertIsNone(info["numbers"]["callback_off"])
        self.assertEqual(layout["tp_wait"]["callback_off"], layouts.UNREADABLE)

    def test_with_no_known_layout_no_callback_is_ever_guessed(self):
        """Review finding H2. An earlier version searched for "a varying pointer to code" and picked wrong fields."""
        for label, L in LAYOUTS.items():
            _, info = layouts.choose(facts_of(big_world(L), self.tmp.name, label), known=[])
            self.assertEqual(info["callback"]["position"], "not_established", label)
            self.assertIsNone(info["numbers"]["callback_off"])

    def test_a_known_position_that_does_not_hold_on_another_layout_is_dropped(self):
        _, info = layouts.choose(facts_of(big_world(LAYOUTS["invented"]), self.tmp.name), known=LAB)
        self.assertEqual(info["callback"]["position"], "not_established")        # +0x50 holds nothing there


class Identity(Base):
    KERNEL = {"pdb_guid": "D801A9AFC0FB7761380800F708633DEA", "pdb_age": 1}
    NTDLL = {"pdb_guid": "AAAA", "pdb_age": 2}

    def lab_capture(self, layout_name="lab_shape"):
        world = big_world(LAYOUTS[layout_name])
        world.build = (self.KERNEL["pdb_guid"], 1, "20348.1.amd64fre")
        return facts_of(world, self.tmp.name, ntdll=self.NTDLL)

    LAB_NTDLL = {"pdb_guid": "A2F0E94C44979616AA63B8D27E4E0545", "pdb_age": 1}     # read in the lab, step 12

    def test_a_missing_part_never_matches(self):
        lab = dict(LAB[0], identity={"kernel": self.KERNEL, "ntdll": None})
        self.assertEqual(layouts.identity_match(lab, {"kernel": self.KERNEL, "ntdll": self.NTDLL}), "kernel")
        self.assertEqual(layouts.identity_match(LAB[0], {"kernel": self.KERNEL, "ntdll": None}), "kernel")
        self.assertEqual(layouts.identity_match(lab, {"kernel": None, "ntdll": None}), "none")
        both_missing = dict(lab, identity={"kernel": None, "ntdll": None})
        self.assertEqual(layouts.identity_match(both_missing, {"kernel": None, "ntdll": None}), "none")

    def test_both_parts_equal_is_exact_and_case_does_not_matter(self):
        full = dict(LAB[0], identity={"kernel": self.KERNEL, "ntdll": self.NTDLL})
        seen = {"kernel": dict(self.KERNEL, pdb_guid=self.KERNEL["pdb_guid"].lower()), "ntdll": self.NTDLL}
        self.assertEqual(layouts.identity_match(full, seen), "exact")
        self.assertEqual(layouts.identity_match(full, {"kernel": self.KERNEL, "ntdll": dict(self.NTDLL, pdb_age=3)}), "kernel")

    def test_lab_tested_needs_the_exact_identity(self):
        full = dict(LAB[0], identity={"kernel": self.KERNEL, "ntdll": self.NTDLL})
        info = layouts.choose(self.lab_capture(), known=[full])[1]
        self.assertEqual((info["evidence"], info["callback"]["position"]), ("lab_tested", "lab_tested"))
        # The shipped layout names the lab image's own ntdll.dll. The same kernel with another ntdll.dll is
        # not the build the lab tested: the layout may still fit, but it is not "lab_tested".
        self.assertEqual(layouts.choose(self.lab_capture(), known=LAB)[1]["evidence"], "confirmed_on_this_capture")

    def test_the_shipped_layout_is_lab_tested_on_the_lab_image_only(self):
        self.assertEqual(LAB[0]["identity"]["ntdll"], self.LAB_NTDLL)
        world = big_world(LAYOUTS["lab_shape"])
        world.build = (self.KERNEL["pdb_guid"], 1, "20348.1.amd64fre")
        info = layouts.choose(facts_of(world, self.tmp.name, ntdll=self.LAB_NTDLL), known=LAB)[1]
        self.assertEqual((info["evidence"], info["callback"]["position"]), ("lab_tested", "lab_tested"))

    def test_each_shipped_layout_is_lab_tested_on_its_own_image_only(self):
        """Two builds have passed blind runs in the lab: Windows Server 2022 build 20348 (test V0) and Windows
        Server 2025 build 26100 (test V1). Each has its own file. A capture of one is "lab_tested" through its
        own file, never through the other's, although the two files hold the same numbers."""
        shipped = {item["file"]: item for item in layouts.load_known()}
        self.assertEqual(sorted(shipped), ["server2022-20348-lab.json", "server2025-26100-lab.json"])
        old, new = shipped["server2022-20348-lab.json"], shipped["server2025-26100-lab.json"]
        self.assertTrue(new["lab_tested"])
        self.assertEqual(layouts.numbers(new), layouts.numbers(old))      # what order a1 found: it did not move
        self.assertNotEqual(new["identity"], old["identity"])
        world = big_world(LAYOUTS["lab_shape"])
        world.build = (new["identity"]["kernel"]["pdb_guid"], new["identity"]["kernel"]["pdb_age"], "26100.1.amd64fre")
        seen = facts_of(world, self.tmp.name, ntdll=new["identity"]["ntdll"])
        info = layouts.choose(seen)[1]                                    # every shipped layout, as a user runs it
        self.assertEqual((info["evidence"], info["callback"]["position"]), ("lab_tested", "lab_tested"))
        self.assertEqual(info["source"], new["name"])
        # With only the other build's file, the same capture is confirmed, not lab-tested.
        self.assertEqual(layouts.choose(seen, known=[old])[1]["evidence"], "confirmed_on_this_capture")

    def test_lab_tested_also_needs_the_fit(self):
        """The identity matches, but the capture's records do not: the layout is not used at all."""
        full = dict(LAB[0], identity={"kernel": self.KERNEL, "ntdll": self.NTDLL})
        info = layouts.choose(self.lab_capture("invented"), known=[full])[1]
        self.assertNotEqual(info["evidence"], "lab_tested")
        self.assertEqual(only(info["numbers"]), only(expected(LAYOUTS["invented"])))

    def test_a_layout_without_the_target_position_is_not_usable(self):
        broken = copy.deepcopy(LAB[0])
        broken["tp_wait"]["handle_off"] = None
        self.assertFalse(layouts.usable(broken))
        self.assertTrue(layouts.usable(LAB[0]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
