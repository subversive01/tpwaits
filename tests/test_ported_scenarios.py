#!/usr/bin/env python3
"""Standalone-reader scenarios retained from the original two-reader acceptance suite.

Run: python3 -I tests/test_ported_scenarios.py

The timer-queue, export-table, malformed-memory, boundary, and saved-state scenarios below all run through
the shipped reader: a synthetic capture file with real page tables, kernel discovery, and OwnSource. Their
expected values are unchanged; only the removed external-reader duplicate has been dropped.
"""
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _machine as machine                                  # noqa: E402
import _made_capture as made                               # noqa: E402  shared synthetic helpers

from tpwaits import collect, report                         # noqa: E402
from tpwaits.facts import Facts                             # noqa: E402

PID = machine.WAITS_PID
HEAP, K32, QUEUE_MEM, PLACE = machine.HEAP, machine.K32, machine.QUEUE_MEM, machine.PLACE
TIMER_RECORDS, BEHIND_RECORD = machine.TIMER_RECORDS, machine.BEHIND_RECORD
rows_of = made.rows_of


def standalone_runs(described):
    """{"standalone": records} for one synthetic machine description."""
    with tempfile.TemporaryDirectory() as folder:
        return {"standalone": machine.run_own(described, folder)}


class StandaloneReader(unittest.TestCase):

    def each(self, described):
        """Yield the standalone reader's records inside a named subtest."""
        for reader, records in standalone_runs(described).items():
            with self.subTest(reader=reader):
                yield reader, records


class ReaderBridge(unittest.TestCase):
    """The direct collector fixture and the shipped raw/ELF reader describe the same synthetic machine."""

    CASES = ({}, {"timer": True}, {"spare": "mid_page"}, {"spare": "page_end"}, {"zero_packet": 3},
             {"cookie": None}, {"waits": 2, "timer": True, "spare": "page_start"}, {"zero_record": 2})

    @staticmethod
    def without(record, *names):
        return {key: value for key, value in record.items() if key not in names}

    def test_direct_facts_match_the_shipped_reader_for_raw_and_elf_captures(self):
        """Only fixture-construction details differ: symbol-file metadata, record address and VAD order."""
        for options in self.CASES:
            kernel, user, process = made.capture(**options)
            direct = made.run_reader(kernel, user, [process])[1]
            described = machine.waits_scene(**options)
            for form in ("raw", "elf"):
                with self.subTest(options=options, form=form), tempfile.TemporaryDirectory() as folder:
                    shipped = machine.run_own(described, folder, form=form)
                    kinds = {record["kind"] for record in direct + shipped}
                    for kind in sorted(kinds - {"meta", "proc", "vad"}):
                        self.assertEqual([record for record in direct if record["kind"] == kind],
                                         [record for record in shipped if record["kind"] == kind], kind)

                    direct_processes = [self.without(record, "eprocess") for record in direct
                                        if record["kind"] == "proc"]
                    shipped_processes = [self.without(record, "eprocess") for record in shipped
                                         if record["kind"] == "proc"]
                    self.assertEqual(direct_processes, shipped_processes)

                    def regions(records):
                        return sorted((record for record in records if record["kind"] == "vad"),
                                      key=lambda record: int(record["start"], 0))
                    self.assertEqual(regions(direct), regions(shipped))

                    def comparable_meta(record):
                        kept = self.without(record, "layer_address_mask", "types_known")
                        kept["build"] = self.without(kept["build"], "pdb_age", "pe_version_string")
                        return kept
                    self.assertEqual(comparable_meta(direct[0]), comparable_meta(shipped[0]))
                    self.assertEqual((direct[0]["layer_address_mask"], shipped[0]["layer_address_mask"]),
                                     ("0x0", "0xffffffffffff"))
                    self.assertEqual((direct[0]["types_known"], shipped[0]["types_known"]), (4, 46))
                    self.assertEqual((direct[0]["build"]["pdb_age"], shipped[0]["build"]["pdb_age"]), (3, 1))
                    self.assertEqual((direct[0]["build"]["pe_version_string"],
                                      shipped[0]["build"]["pe_version_string"]), ("10.0.99999.1", None))


def twin_of(program, pid, **changes):
    """A second program with the same handles, memory, files and regions as `program` (regions anew: a tree's
    nodes belong to one program), changed as given."""
    options = dict(table=machine.HandleTable(0, dict(program.table.entries), leaf_at=machine.TABLE),
                   memory=dict(program.memory), files=dict(program.files), regions=machine.waits_regions())
    options.update(changes)
    return machine.Program(pid, program.name, **options)


class CollectorBoundaries(unittest.TestCase):
    def test_only_zeros_on_a_page_with_a_nonzero_header_are_shown_as_read(self):
        layer, body = made.Layer(), 0xD8812C000430
        memory = made._Memory(layer, "synthetic")
        layer.put(body - 0x30, bytes([0] * 0x18 + [38] + [0] * 0x17) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0x100)
        self.assertEqual(collect.zeros_shown_read(memory, body, 0xC00, 0x30), 0xBD0)  # only to the page's end
        self.assertEqual(collect.zeros_shown_read(made._Memory(made.Layer(), "empty"), body, 0x100, 0x30), 0)

        layer.put(body - 0x30, bytes(0x130))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0)

        # Only the part of the header on the body's own page counts. Here that part is the last 0x10 bytes.
        body = 0xD8812C003010
        layer.put(body - 0x30, bytes([0] * 0x18 + [38] + [0] * 0x17) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0)       # type byte a page back
        layer.put(body - 0x30, bytes([0] * 0x28 + [7] + [0] * 0x7) + bytes(0x100))
        self.assertEqual(collect.zeros_shown_read(memory, body, 0x100, 0x30), 0x100)
        self.assertEqual(collect.zeros_shown_read(memory, 0xD8812C004000, 0x100, 0x30), 0)

    def test_a_wait_list_longer_than_the_limit_stops_at_the_limit(self):
        """The limit is 4096 wait blocks. A list of 4097 distinct blocks is cut there, and says so."""
        kernel, user, proc = made.capture()
        made.add_object(kernel, made.LONG_EVENT_SLOT, made.LONG_EVENT, 18)
        blocks = [made.LONG_BLOCKS + 0x30 * index for index in range(4097)]
        head = made.LONG_EVENT + 0x30 + 0x8
        body = bytearray(kernel.blobs[made.LONG_EVENT])
        struct.pack_into("<QQ", body, 0x30 + 0x8, blocks[0] | made.HIGH, blocks[-1] | made.HIGH)
        kernel.put(made.LONG_EVENT, body)
        chain = bytearray(0x30 * len(blocks))
        for index, block in enumerate(blocks):
            following = blocks[index + 1] if index + 1 < len(blocks) else head
            struct.pack_into("<Q", chain, block - made.LONG_BLOCKS, following | made.HIGH)
        kernel.put(made.LONG_BLOCKS, chain)

        records = made.run_reader(kernel, user, [proc])[1]
        walked = next(record for record in records
                      if record["kind"] == "object" and record["obj"] == hex(made.LONG_EVENT + 0x30))
        self.assertEqual((len(walked["wait_list"]), walked["wait_list_error"]), (4096, "loop_or_limit"))


# ---- timer queues -------------------------------------------------------------------------------------------

class TimerQueues(StandaloneReader):

    def scene(self, damage=None, **options):
        """capture(timer=True) with timer_queue(**options); damage(memory) may change the queue's memory first."""
        memory = machine.timer_queue_memory(**options)
        if damage is not None:
            damage(memory)
        return machine.waits_scene(queue=memory)

    def heaps(self, records):
        return {r["block"]: r for r in records if r["kind"] == "timer_heap"}

    def test_the_reader_follows_both_heaps_from_the_roots_beside_the_packets_place(self):
        for _, records in self.each(self.scene()):
            heaps = self.heaps(records)
            self.assertEqual(set(heaps), {"0xf8", "0x120"})
            for heap in heaps.values():
                self.assertEqual((heap["place"], heap["root"]), (hex(PLACE), hex(TIMER_RECORDS[0])))
                self.assertEqual({(m[0], m[1]) for m in heap["members"]},
                                 {(hex(TIMER_RECORDS[0]), 0), (hex(TIMER_RECORDS[1]), 1), (hex(TIMER_RECORDS[2]), 1),
                                  (hex(TIMER_RECORDS[3]), 1), (hex(TIMER_RECORDS[4]), 2)})
                self.assertEqual((heap["rings_open"], heap["not_pointing_back"], heap["not_read"], heap["cut_short"]),
                                 (0, 0, 0, False))
            timers = [r for r in records if r["kind"] == "timer"]
            self.assertEqual(sorted(r["addr"] for r in timers), sorted(hex(a) for a in TIMER_RECORDS))   # each once
            self.assertEqual(len(bytes.fromhex(timers[0]["hex"])), 0x170)
            Facts(records=records)

    def test_what_a_timers_context_points_at_is_kept_too(self):
        for _, records in self.each(self.scene()):
            behind = {r["addr"]: bytes.fromhex(r["hex"]) for r in records if r["kind"] == "behind"}
            self.assertEqual(struct.unpack_from("<QQ", behind[hex(BEHIND_RECORD)], 0x20), (K32 + 0x7000, 0x5EED))

    def test_the_timers_get_rows_and_the_waits_keep_theirs(self):
        plain = standalone_runs(machine.waits_scene(timer=True))
        for reader, records in self.each(self.scene()):
            rows = rows_of(records)
            timers = {r["action"]["record"]: r for r in rows if r["kind"] == "timer"}
            # Not a build the lab checked: the four records of the timers' kind outvote the root (a wait's timer).
            self.assertEqual(set(timers), {hex(a) for a in TIMER_RECORDS[1:]})
            self.assertEqual({r["reason"] for r in timers.values()}, {"timer_on_its_queue"})
            self.assertEqual(timers[hex(TIMER_RECORDS[2])]["action"]["callback"], hex(K32 + 0x2020))
            waits = [r for r in rows if r["kind"] == "wait"]
            self.assertEqual((len(waits), {r["status"] for r in waits}), (12, {"armed_verified"}))

            def same(found):
                return sorted((r["id"], r["status"], r["reason"]) for r in found if r["kind"] == "wait")
            self.assertEqual(same(rows_of(plain[reader])), same(rows))

    def test_a_place_without_both_roots_is_no_queue(self):
        for at, value in ((PLACE - 0x20, 0), (PLACE - 0x18, 0x15)):
            def damage(memory, at=at, value=value):
                struct.pack_into("<Q", memory, at - QUEUE_MEM, value)
            for _, records in self.each(self.scene(damage)):
                self.assertEqual([r for r in records if r["kind"] in ("timer_heap", "timer")], [], hex(at))

    def test_only_a_packet_on_a_timer_object_gives_a_place_to_look_at(self):
        """A wait's packet points into the program too. Even with two pointers beside that place that look
        like a queue's roots, the reader does not take it for a timer queue."""
        described = machine.waits_scene()
        program = described.programs[0]
        first_wait = HEAP + 0x1000                             # the first wait's record: a place its packet points at
        looks_like_a_ring = HEAP + 0x800
        machine.poke(program, looks_like_a_ring + 0x10, struct.pack("<QQ", looks_like_a_ring + 0x10,
                                                                    looks_like_a_ring + 0x10))
        machine.poke(program, first_wait - 0x20, struct.pack("<QQ", looks_like_a_ring, looks_like_a_ring))
        for _, records in self.each(described):
            self.assertEqual([r for r in records if r["kind"].startswith("timer")], [])

    def test_a_ring_that_does_not_read_the_same_backwards_is_counted(self):
        def damage(memory):
            struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 + 8 - QUEUE_MEM, 0xBAD0)
        for _, records in self.each(self.scene(damage)):
            heaps = self.heaps(records)
            self.assertEqual((heaps["0xf8"]["not_pointing_back"], heaps["0x120"]["not_pointing_back"]), (1, 0))
            rows = {r["action"]["record"]: r for r in rows_of(records) if r["kind"] == "timer"}
            self.assertEqual(rows[hex(TIMER_RECORDS[1])]["reason"], "timer_on_its_queue")     # the other heap is whole
            self.assertEqual(rows[hex(TIMER_RECORDS[1])]["checks"]["in_the_heaps_of_both_link_blocks"], "pass")

    def test_a_ring_that_leads_nowhere_or_into_memory_not_captured_is_counted(self):
        for value, key in ((0, "rings_open"), (HEAP + 0x700000, "not_read")):
            def damage(memory, value=value):
                struct.pack_into("<Q", memory, TIMER_RECORDS[1] + 0xF8 - QUEUE_MEM, value)     # the first child's "next"
            for _, records in self.each(self.scene(damage)):
                heap = self.heaps(records)["0xf8"]
                self.assertEqual(heap[key], 1, key)
                self.assertIn([hex(TIMER_RECORDS[1]), 1], heap["members"])                   # what was reached is kept

    def test_a_record_whose_memory_is_not_in_the_capture_leaves_a_line(self):
        far = HEAP + 0x900000                                  # a child that lies in memory the capture lacks

        def damage(memory):
            for link in (0xF8, 0x120):
                struct.pack_into("<Q", memory, TIMER_RECORDS[3] + link - QUEUE_MEM, far + link)   # 3's "next" is the far one
        for _, records in self.each(self.scene(damage)):
            self.assertEqual([r for r in records if r["kind"] == "timer_not_read"], [])       # it was never reached:
            self.assertEqual(self.heaps(records)["0xf8"]["not_read"], 1)                      # the ring broke before it

    def test_of_a_walk_whose_rings_do_not_agree_only_the_first_few_records_are_kept(self):
        def damage(memory):
            struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 + 8 - QUEUE_MEM, 0xBAD0)      # one bad back pointer
            struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0x120 + 8 - QUEUE_MEM, 0xBAD0)     # in both heaps
        keep, collect.DOUBTFUL_KEEP = collect.DOUBTFUL_KEEP, 2
        try:
            found = standalone_runs(self.scene(damage))
        finally:
            collect.DOUBTFUL_KEEP = keep
        for reader, records in found.items():
            with self.subTest(reader=reader):
                self.assertEqual(len([r for r in records if r["kind"] == "timer"]), 2)      # the limit of 2 is in effect: 5 else
                self.assertEqual({len(h["members"]) for h in self.heaps(records).values()}, {5})     # the account is whole
                Facts(records=records)

    def test_a_ring_that_never_comes_home_is_walked_only_as_far_as_the_limit(self):
        """The second child's "next" leads back to the first child, so the ring goes 1, 2, 1, 2, ... The walk
        takes 4096 steps (the limit), then counts the ring as open. Worked out by hand: step k (from 0) is on
        child 1 when k is even, and from step 2 on child 1's back pointer (the head) is not the entry before
        it (child 2). That is steps 2, 4, ..., 4094: 2047 times."""
        def damage(memory):
            struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0xF8 - QUEUE_MEM, TIMER_RECORDS[1] + 0xF8)
        for _, records in self.each(self.scene(damage)):
            heap = self.heaps(records)["0xf8"]
            self.assertEqual((heap["rings_open"], heap["not_pointing_back"], heap["not_read"], heap["cut_short"]),
                             (1, 2047, 0, False))
            self.assertEqual(sorted(record for record, _ in heap["members"]),
                             sorted(hex(TIMER_RECORDS[i]) for i in (0, 1, 2, 4)))

    def test_a_root_that_is_aligned_to_4_but_not_to_8_is_no_root(self):
        def damage(memory):
            struct.pack_into("<Q", memory, PLACE - 0x18 - QUEUE_MEM, TIMER_RECORDS[0] + 0xF8 + 4)
        for _, records in self.each(self.scene(damage)):
            self.assertEqual([r for r in records if r["kind"] in ("timer_heap", "timer")], [])

    def test_a_place_two_timers_point_at_is_kept_once(self):
        def damage(memory):
            struct.pack_into("<Q", memory, TIMER_RECORDS[2] + 0x58 - QUEUE_MEM, BEHIND_RECORD)     # as timer 3's does
        for _, records in self.each(self.scene(damage)):
            self.assertEqual(len([r for r in records if r["kind"] == "behind" and r["addr"] == hex(BEHIND_RECORD)]), 1)


# ---- exported functions --------------------------------------------------------------------------------------

class Exports(StandaloneReader):
    """The callbacks of the made-up capture lie in kernel32.dll at +0x1000, +0x1010, ... one per wait."""

    def scene(self, exports=(("FirstFunction", 0x1000), ("SecondFunction", 0x1010), ("Later", 0x1200)),
              forwarders=("Forwarded",), damage=None, bits=64):
        """capture() with kernel32.dll mapped as module_image(exports, forwarders, bits), damaged by `damage`."""
        described = machine.waits_scene()
        described.programs[0].files[K32] = machine.ProgramFile(tuple(exports), tuple(forwarders), bits=bits,
                                                               damage=damage)
        return described

    def named(self, records):
        return {(r["file"].split("\\")[-1], r["rva"]): r for r in records if r["kind"] == "export"}

    def test_a_pointer_at_the_start_of_an_exported_function_is_named(self):
        for _, records in self.each(self.scene()):
            named = self.named(records)
            first = named[("kernel32.dll", "0x1000")]
            self.assertEqual((first["exact"], first["before"], first["base"]), (["FirstFunction"], None, hex(K32)))
            self.assertEqual(named[("kernel32.dll", "0x1010")]["exact"], ["SecondFunction"])

    def test_a_pointer_past_the_start_names_the_nearest_function_before_it_and_how_far(self):
        for _, records in self.each(self.scene()):
            named = self.named(records)
            third = named[("kernel32.dll", "0x1020")]
            self.assertEqual((third["exact"], third["before"]), ([], ["SecondFunction", "0x10"]))
            self.assertEqual(named[("kernel32.dll", "0x10b0")]["before"], ["SecondFunction", "0xa0"])

    def test_two_names_for_one_function_are_both_given_and_a_forwarder_is_no_function(self):
        described = self.scene(exports=(("FirstFunction", 0x1000), ("AlsoFirst", 0x1000), ("SecondFunction", 0x1010)))
        for _, records in self.each(described):
            named = self.named(records)
            self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["AlsoFirst", "FirstFunction"])
            self.assertNotIn("Forwarded", json.dumps([r for r in records if r["kind"] == "export"]))

    def test_each_pointer_is_named_once_and_only_pointers_into_files(self):
        for _, records in self.each(self.scene()):
            lines = [r for r in records if r["kind"] == "export"]
            self.assertEqual(len(lines), len({(r["file"], r["base"], r["rva"]) for r in lines}))
            self.assertEqual({r["file"].split("\\")[-1] for r in lines}, {"kernel32.dll"})    # nothing points into ntdll here
            Facts(records=records)

    def test_a_file_shared_by_two_programs_is_read_once_and_each_place_named_once(self):
        described = machine.waits_scene()
        described.programs.append(twin_of(described.programs[0], PID + 4))     # a second program, the same memory
        for _, records in self.each(described):
            self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)     # not once per program
        for program in described.programs:
            program.files[K32] = machine.ProgramFile((("FirstFunction", 0x1000),))
        for _, records in self.each(described):
            lines = [r for r in records if r["kind"] == "export"]
            self.assertEqual(len(lines), len({(r["file"], r["base"], r["rva"]) for r in lines}))
            self.assertGreater(len(lines), 0)

    def test_a_pointer_just_past_the_end_of_a_file_is_not_named(self):
        described = self.scene(exports=(("FirstFunction", 0x1000),), forwarders=())
        machine.poke(described.programs[0], HEAP + 0x1000 + 0x60, struct.pack("<Q", K32 + 0x100000 + 0x1000))
        for _, records in self.each(described):
            lines = [r for r in records if r["kind"] == "export"]
            self.assertTrue(all(int(r["rva"], 16) <= 0xFFFFF for r in lines))

    def test_one_programs_view_does_not_decide_for_the_whole_machine(self):
        """Order a14: on three real captures the first program that pointed into ntdll.dll saw its list of
        functions one page short, and the whole machine lost every name in that file. The list was whole as
        seen from forty other programs."""
        described = machine.waits_scene()                      # this program's view: the file's pages are missing
        first = described.programs[0]
        described.programs.append(twin_of(first, PID + 4, files={         # the same handles, a whole view
            **first.files, K32: machine.ProgramFile((("FirstFunction", 0x1000),))}))
        for _, records in self.each(described):
            self.assertEqual(self.named(records)[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])
            self.assertEqual([r for r in records if r["kind"] == "exports_not_read"], [])

    def test_no_more_programs_are_tried_than_the_limit(self):
        described = machine.waits_scene()
        first = described.programs[0]
        described.programs.append(twin_of(first, PID + 4, files={
            **first.files, K32: machine.ProgramFile((("FirstFunction", 0x1000),))}))
        limit, collect.EXPORT_TRIES = collect.EXPORT_TRIES, 1
        try:
            found = standalone_runs(described)
        finally:
            collect.EXPORT_TRIES = limit
        for reader, records in found.items():
            with self.subTest(reader=reader):
                missing = [r for r in records if r["kind"] == "exports_not_read"]
                # The limit of 1 is in effect: under the usual limit the second, whole view is read.
                self.assertEqual((len(missing), missing[0]["tried"]), (1, 1))

    def test_a_program_that_only_maps_the_file_is_tried_too(self):
        described = machine.waits_scene()
        described.programs.append(machine.Program(
            PID + 8, table=machine.HandleTable(),                # a program with no handles at all, so no pointers
            files={K32: machine.ProgramFile((("FirstFunction", 0x1000),))},
            regions=machine.region_tree([machine.MadeRegion(K32, K32 + 0xFFFFF, machine.KERNEL32_FILE)])))
        for _, records in self.each(described):
            self.assertEqual(self.named(records)[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])

    def test_when_no_program_can_read_it_the_line_says_how_many_were_tried(self):
        described = machine.waits_scene()
        described.programs.append(twin_of(described.programs[0], PID + 4))
        for _, records in self.each(described):
            missing = [r for r in records if r["kind"] == "exports_not_read"]
            self.assertEqual((len(missing), missing[0]["tried"]), (1, 2))
            self.assertIn("not in the capture", missing[0]["why"])

    def test_a_file_that_is_no_program_file_is_not_tried_again(self):
        described = machine.waits_scene()
        data_file = bytearray(0x9000)
        data_file[0:8] = b"NLS data"                           # its first page is in the capture and is no program's
        machine.poke(described.programs[0], K32, data_file)
        described.programs.append(twin_of(described.programs[0], PID + 4))
        for _, records in self.each(described):
            missing = [r for r in records if r["kind"] == "exports_not_read"]
            self.assertEqual((len(missing), missing[0]["tried"]), (1, 1))
            self.assertTrue(missing[0]["why"].startswith("not a program file"))

    def test_a_program_file_that_offers_no_function_by_name_says_so(self):
        for _, records in self.each(self.scene(exports=(), forwarders=())):
            self.assertEqual([r for r in records if r["kind"] in ("export", "exports_not_read")], [])
            none = [r for r in records if r["kind"] == "exports_none"]
            self.assertEqual([(r["file"].split("\\")[-1], r["base"]) for r in none], [("kernel32.dll", hex(K32))])
            row = next(r for r in rows_of(records) if r["kind"] == "wait")
            self.assertEqual(row["action"]["callback_region"]["functions_list"], "file_offers_none")

    def test_a_file_whose_list_cannot_be_read_leaves_one_line_saying_why(self):
        def no_header(image):
            image[0:2] = b"\0\0"
        for _, records in self.each(self.scene(damage=no_header)):
            self.assertEqual([r for r in records if r["kind"] == "export"], [])
            missing = [r for r in records if r["kind"] == "exports_not_read"]
            self.assertEqual(len(missing), 1)
            self.assertEqual((missing[0]["file"].split("\\")[-1], missing[0]["base"]), ("kernel32.dll", hex(K32)))
            self.assertIn("header", missing[0]["why"])
        for _, records in self.each(machine.waits_scene()):    # the file's pages are not in the capture at all
            self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)

    def test_a_list_with_absurd_counts_or_names_is_not_believed(self):
        def absurd(image):
            struct.pack_into("<II", image, 0x5000 + 20, 0x7FFFFFFF, 0x7FFFFFFF)
        for _, records in self.each(self.scene(damage=absurd)):
            self.assertEqual([r for r in records if r["kind"] == "export"], [])
            self.assertEqual(len([r for r in records if r["kind"] == "exports_not_read"]), 1)

        def odd_name(image):
            at = image.index(b"FirstFunction")
            image[at:at + 5] = b"\x01\x02\x03\x04\x05"
        for _, records in self.each(self.scene(damage=odd_name)):
            self.assertEqual(self.named(records)[("kernel32.dll", "0x1000")]["exact"], [])      # a name that is no name is dropped

    def test_a_name_is_read_up_to_128_bytes_and_one_longer_is_dropped(self):
        """A name of 127 letters ends inside the 128 bytes read, so it is kept. One of 128 letters does not end
        there, so it is no name; the place it names gets the nearest kept name before it."""
        for _, records in self.each(self.scene(exports=made.LONG_NAME_EXPORTS, forwarders=())):
            named = self.named(records)
            self.assertEqual(named[("kernel32.dll", "0x1000")]["exact"], ["L" * 127])
            self.assertEqual((named[("kernel32.dll", "0x1010")]["exact"], named[("kernel32.dll", "0x1010")]["before"]),
                             ([], ["L" * 127, "0x10"]))

    def test_a_list_of_65536_functions_is_believed_and_one_more_is_not(self):
        """The limit is 65536. At the limit the list is believed, and its 65536 places are then looked for
        (and are not in the capture). One more is an absurd count."""
        for count, why in ((65536, "part of its list of exported functions is not in the capture"),
                           (65537, "its list of exported functions claims an absurd number of functions")):
            for _, records in self.each(self.scene(damage=made.export_count(count))):
                self.assertEqual([r["why"] for r in records if r["kind"] == "exports_not_read"], [why], count)

    def test_a_32_bit_file_is_read_too(self):
        for _, records in self.each(self.scene(bits=32)):
            self.assertEqual(self.named(records)[("kernel32.dll", "0x1000")]["exact"], ["FirstFunction"])

    def test_the_rows_then_name_the_function(self):
        for _, records in self.each(self.scene()):
            rows = [r for r in rows_of(records) if r["kind"] == "wait"]
            by_callback = {r["action"]["callback"]: r for r in rows}
            first, third = by_callback[hex(K32 + 0x1000)], by_callback[hex(K32 + 0x1020)]
            self.assertEqual(first["action"]["callback_region"]["function"], "FirstFunction")
            self.assertIn("the start of its exported function FirstFunction", first["sentence"])
            self.assertEqual(third["action"]["callback_region"]["nearest_function_before"],
                             {"name": "SecondFunction", "offset": "0x10"})
            self.assertNotIn("SecondFunction", third["sentence"])
            header = report.build(Facts(records=records))["findings"][0]
            self.assertEqual(header["functions_named"], {"rows": 2, "by_function": {"kernel32.dll!FirstFunction": 1,
                                                                                     "kernel32.dll!SecondFunction": 1}})


# ---- saved-state signals --------------------------------------------------------------------------------------

class TheReader(StandaloneReader):

    def test_each_state_behind_an_argument_leaves_one_line(self):
        for _, records in self.each(machine.signals_scene()):
            found = {r["addr"]: r for r in records if r["kind"] == "state"}
            self.assertEqual(sorted(found), sorted(hex(a) for a in (machine.STATE_0, machine.STATE_1, machine.STATE_4,
                                                                    machine.STATE_T1, machine.STATE_T3)))
            self.assertEqual((found[hex(machine.STATE_1)]["resume"], found[hex(machine.STATE_1)]["pid"]),
                             (hex(machine.RESUME + 0x10), PID))
            self.assertEqual(records[-1]["records"]["state"], 5)            # counted in the end line like any kind

    def test_the_place_a_state_resumes_at_is_named_like_a_callback(self):
        for _, records in self.each(machine.signals_scene()):
            named = {(r["file"].split("\\")[-1], r["rva"]): r for r in records if r["kind"] == "export"}
            self.assertEqual(named[("kernel32.dll", "0x3000")]["exact"], ["ResumeHere"])
            self.assertEqual(named[("kernel32.dll", "0x3010")]["before"], ["ResumeHere", "0x10"])

    def test_a_state_reached_from_two_records_is_written_once(self):
        described = machine.waits_scene()
        program = described.programs[0]
        for index, record in ((0, machine.RECORD_1), (1, machine.RECORD_1 + 0x80)):   # two records behind two waits, one state
            machine.poke(program, machine.wait_record(index) + 0x58, struct.pack("<Q", record))
            machine.poke(program, record + 0x28, struct.pack("<Q", machine.STATE_0))
        machine.poke(program, machine.wait_record(2) + 0x58, struct.pack("<Q", machine.STATE_0))   # and a third hands it over
        machine.poke(program, machine.STATE_0, machine.saved_state_bytes(machine.RESUME))
        for _, records in self.each(described):
            self.assertEqual(sum(1 for r in records if r["kind"] == "behind"), 3)
            self.assertEqual(sum(1 for r in records if r["kind"] == "state"), 1)


if __name__ == "__main__":
    unittest.main()
