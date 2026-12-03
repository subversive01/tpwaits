#!/usr/bin/env python3
"""The plugin and the own reader, fed one made-up machine, write the same facts: every kind of line.

Run: python3 -I tests/test_readers_agree.py

WHAT IS TESTED
    TheMachine     tests/_machine.py itself: its stand-in rendering gives the plugin what tests/test_plugin.py's
                   capture() gives it, its constants are capture()'s and timer_queue()'s, and its image
                   rendering is a capture in which find_kernel finds the kernel, raw and ELF, and each program's
                   pages are where the description puts them; the made-up symbol file says what the dict-backed
                   symbols say.
    TheReaders     for each description, the plugin's facts (through the stand-ins) and the own reader's
                   (through find_kernel and OwnSource) are compared with the lab's own comparer
                   (lab/own_vs_plugin.py: its rules N1 to N7, then same_facts.compare) over EVERY kind, the
                   program side included, and must be SAME. The descriptions together write every kind of line
                   format 4 has but the two that only one reader writes by design: handle_crosscheck and
                   crosscheck_error (only the plugin's second walk; rule N3). reader_note is among them: one
                   description is read with no region protections by both, each for its own cause (the plugin
                   with no protection helper, the own reader with a symbol file whose protection field it
                   cannot use), and collect writes the one same line for both.
    ThePagePolicy  a page of a file shared by two programs, valid in one and behind a prototype entry in the
                   other, and a page in transition: under each of the three page policies, the own reader and a
                   stand-in that holds the pages that policy reads write the same facts.

WHAT IT DOES NOT SHOW
    Both renderings and the own reader are written by the same author. SAME here shows that the two readers
    agree on that author's model of Windows. On real captures, lab rounds L2 and L3 (orders a27 and a28)
    showed them agree on the lab's 29 captures of two Windows Server builds, but for a file name of length 0
    (fixed since, not yet run in the lab); no raw capture, desktop Windows or running machine was read.
"""
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "lab"))
import _machine as machine                                  # noqa: E402
import own_vs_plugin                                        # noqa: E402  the lab's comparer, imported, not copied
import test_plugin                                          # noqa: E402

from tpwaits.own import capture, kernel, needs, paging, pdb  # noqa: E402

# The kinds only one reader writes, by design (see the module comment).
SECOND_WALK_KINDS = ("handle_crosscheck", "crosscheck_error")
# Every kind the descriptions below must make both readers write.
EVERY_KIND = tuple(kind for kind in own_vs_plugin.FORMAT_KINDS if kind not in SECOND_WALK_KINDS)
RUN_AT = "0000000"                      # both readers run here, from one working tree (A19)
WOW64_NTDLL = 0x77000000                # where a 32-bit program maps its own, 32-bit ntdll.dll
WOW64_IDENTITY = ((0x00112233, 0x4455, 0x6677, bytes.fromhex("8899AABBCCDDEEFF")), 1, "wntdll.pdb")


class TheMachine(unittest.TestCase):
    """tests/_machine.py renders one description the way each reader needs it."""

    def test_the_constants_are_those_of_test_plugin(self):
        # The scenarios ported from tests/test_plugin.py and tests/test_signals.py keep their expected values
        # only while the description uses the same places.
        for name in ("EVENT", "PORT", "TIMER", "PACKETS", "TABLE", "HEAP", "K32", "NTDLL", "QUEUE_MEM", "PLACE",
                     "TIMER_RECORDS", "TIMER_KIND", "WAIT_KIND", "BEHIND_RECORD", "SPARE", "SPARE_SLOT"):
            self.assertEqual(getattr(machine, name), getattr(test_plugin, name), name)
        self.assertEqual(machine.guid_text(machine.NTDLL_IDENTITY[0]).lower(), test_plugin.NTDLL_GUID)
        self.assertEqual(machine.NTDLL_IDENTITY[1:], (test_plugin.NTDLL_AGE, "ntdll.pdb"))
        self.assertEqual((machine.NOACCESS, machine.EXECUTE, machine.EXECUTE_WRITECOPY),
                         (test_plugin.NOACCESS, test_plugin.EXECUTE, test_plugin.EXECUTE_WRITECOPY))

    def test_the_stand_ins_give_what_capture_gives(self):
        # waits_scene() describes test_plugin.capture(), with capture()'s type table and its program's record
        # where capture()'s stand-in puts it (0xD88100F00000 + pid). Run through the same stand-ins (the name
        # mark left on, as capture() runs), every line must be the same, with two named differences: the
        # regions, which the description keeps as a tree in address order (capture() lists them in an order of
        # its own), are compared as a set; and the first line, where capture()'s stand-ins answer with values
        # of their own and the description gives what the lab found (A30, A31).
        cases = ({}, {"timer": True}, {"spare": "mid_page"}, {"spare": "page_end"}, {"zero_packet": 3},
                 {"cookie": None}, {"waits": 2, "timer": True, "spare": "page_start"}, {"zero_record": 2})
        for options in cases:
            with self.subTest(**options):
                described = machine.waits_scene(types=test_plugin.TYPES, eprocess=0xD88100F00000 + machine.WAITS_PID,
                                                **options)
                mine = test_plugin.run_reader(**machine.to_standins(described))[1]
                kernel_layer, user, proc = test_plugin.capture(**options)
                theirs = test_plugin.run_reader(kernel_layer, user, [proc])[1]
                for kind in sorted({record["kind"] for record in mine + theirs} - {"meta", "vad", "end"}):
                    self.assertEqual([r for r in mine if r["kind"] == kind], [r for r in theirs if r["kind"] == kind],
                                     kind)

                def regions(records):
                    return sorted((r["start"], r["end"], r["file"], r["private"], r["code"]) for r in records
                                  if r["kind"] == "vad")
                self.assertEqual(regions(mine), regions(theirs))
                named = {"layer_address_mask", "build"}
                self.assertEqual({k: v for k, v in mine[0].items() if k not in named},
                                 {k: v for k, v in theirs[0].items() if k not in named})
                self.assertEqual(mine[0]["layer_address_mask"], "0xffffffffffff")
                self.assertEqual(mine[0]["build"], {"pdb_guid": machine.GUID_TEXT, "pdb_age": machine.AGE,
                                                    "pe_version_string": None, "nt_build_lab": theirs[0]["build"]["nt_build_lab"],
                                                    "nt_build_number": theirs[0]["build"]["nt_build_number"]})

    def test_the_stand_in_answers_for_a_debug_record_only_when_the_image_holds_it(self):
        # One description, rendered two ways, must hold the same bytes: a file whose header page or debug
        # record's page the capture lacks, or whose bytes are damaged, has no debug record the stand-in may
        # hand back. Both readers then say ntdll.dll was not read; a whole file is read by both.
        cases = {"whole": (machine.ProgramFile(identity=machine.NTDLL_IDENTITY), "read"),
                 "no header page": (machine.ProgramFile(identity=machine.NTDLL_IDENTITY, missing=frozenset({0})),
                                    "not_read"),
                 "no debug record page": (machine.ProgramFile(identity=machine.NTDLL_IDENTITY,
                                                              missing=frozenset({machine.DEBUG_DIRECTORY_AT})),
                                          "not_read"),
                 "a damaged header": (machine.ProgramFile(identity=machine.NTDLL_IDENTITY,
                                                          damage=lambda image: image.__setitem__(slice(0, 2), b"\0\0")),
                                      "not_read")}
        for what, (described_file, state) in cases.items():
            with self.subTest(what):
                described = machine.waits_scene()
                described.programs[0].files[machine.NTDLL] = described_file
                plugin, own = readers(described, "raw")
                self.assertEqual((plugin[0]["ntdll"]["state"], own[0]["ntdll"]["state"]), (state, state))

    def test_find_kernel_finds_the_kernel_in_the_image_raw_and_elf(self):
        described = machine.waits_scene()
        for form in ("raw", "elf"):
            with self.subTest(form=form), tempfile.TemporaryDirectory() as folder:
                made = machine.to_image(described, os.path.join(folder, "capture"), form)
                with capture.open_capture(made.path) as physical:
                    self.assertEqual(physical.format, form)
                    found = kernel.find_kernel(physical, "symbols", paging.VALID_ONLY,
                                               open_symbols=lambda *asked: made.symbols)
                    # The kernel's base in the full form: 0xF80000000000 with bits 48-63 set.
                    self.assertEqual(found.base, 0xFFFFF80000000000)
                    self.assertEqual(found.dtb, made.dtb)
                    self.assertIs(found.symbols, made.symbols)
                    how = "\n".join(found.how)
                    self.assertIn("QEMU" if form == "elf" else "start block", how)

    def test_every_page_described_is_in_the_image_and_nothing_else(self):
        described = machine.waits_scene()
        with tempfile.TemporaryDirectory() as folder:
            made = machine.to_image(described, os.path.join(folder, "capture"))
            with capture.open_capture(made.path) as physical:
                space = paging.AddressSpace(physical, made.dtb, paging.VALID_ONLY)
                for page, data in made.rendered.pages.items():
                    self.assertEqual(space.read(page, machine.PAGE), data)
                # The timer object's page: next to the port's, and not in this scene (it has no timer).
                self.assertIsNone(space.translate(machine.TIMER))
                # The program's own space: its pages, the kernel's half, and nothing in between.
                program = paging.AddressSpace(physical, made.tops[0], paging.VALID_ONLY)
                for page, data in machine.program_pages(described.programs[0]).items():
                    self.assertEqual(program.read(page, machine.PAGE), data)
                self.assertEqual(program.read(machine.KERNEL_BASE, 2), b"MZ")
                self.assertIsNone(program.translate(machine.HEAP + 0x500000))
                # The record holds the program's page-table base (Pcb.DirectoryTableBase).
                where = made.rendered.eprocess[0] + machine.offset("_EPROCESS", "Pcb.DirectoryTableBase")
                self.assertEqual(struct.unpack("<Q", space.read(where, 8))[0], made.tops[0])

    def test_the_made_up_symbol_file_says_what_the_dict_backed_symbols_say(self):
        with tempfile.TemporaryDirectory() as folder:
            written = pdb.read_pdb(machine.write_symbol_folder(folder))
        given = machine.DictSymbols()
        self.assertEqual((written.guid, written.age), (machine.GUID_TEXT, machine.AGE))
        self.assertEqual(needs.check(written), [])
        self.assertEqual(needs.check(given), [])
        # The optional names too: the machine holds every one, so the check they serve runs in the tests.
        for record, paths in list(needs.NEEDS.items()) + list(needs.OPTIONAL.items()):
            self.assertEqual(written.structure(record)[0], given.structure(record)[0], record)
            for path in paths:
                self.assertEqual(written.structure(record)[1](path), given.structure(record)[1](path), path)
        for record, paths in needs.BITFIELDS.items():
            for path in paths:
                self.assertEqual(written.bitfield(record, path), given.bitfield(record, path), path)
        for name in needs.SYMBOLS:
            self.assertEqual(written.rva(name), given.rva(name), name)

    def test_a_description_that_cannot_be_laid_out_is_refused(self):
        whole_first = machine.Machine(programs=[machine.Program(4, unreadable="whole"), machine.Program(8)])
        not_a_page = machine.Machine(programs=[machine.Program(4, regions=machine.MadeRegion(0x10000, 0x10FFE))])
        damaged_parent = machine.Machine(programs=[machine.Program(4, regions=machine.MadeRegion(
            0x20000, 0x20FFF, damaged=True, left=machine.MadeRegion(0x10000, 0x10FFF)))])
        private_file = machine.Machine(programs=[machine.Program(4, regions=machine.MadeRegion(
            0x10000, 0x10FFF, "\\x.dll", private=True))])
        for described in (whole_first, not_a_page, damaged_parent, private_file):
            with self.assertRaises(ValueError):
                machine.kernel_pages(described)


# ---- the descriptions ---------------------------------------------------------------------------------------

def wide_machine():
    """Several programs, each with a shape of its own; every kernel-side kind of line is written for it.

    8   first in the list: a level-1 table, with one page of entries not in the capture; a 32-bit program
    4   a level-0 table: an event with a name behind the creator and quota headers, a port, a semaphore whose
        name is not in the capture, a handle whose type number is not in the type table, and a handle whose
        header is not in the capture
    12  a level-2 table, and a packet whose body is not in the capture
    16  a program whose handle-table pointer is null, with no exit time: not shown to have ended (rule A107)
    20  a program whose record cannot be read (its number lies on a page the capture lacks)
    24  a program whose 32-bit flag cannot be read (nor its region tree's root, which lies after it)
    28  a program whose handle-table record cannot be read
    32  a program that has ended: a null pointer, an exit time and no threads left (rule A107)"""
    event = machine.new_object(0, 18, name="\\BaseNamedObjects\\Wide",
                               optional=machine.CREATOR_INFO | machine.QUOTA_INFO)
    port = machine.new_object(1, 20, name="\\WidePort")
    hidden = machine.new_object(2, 46, name="\\Hidden", name_in_capture=False)
    odd_type = machine.new_object(3, 200)
    mutant = machine.new_object(4, 47, name="\\WideMutant")
    gone = machine.new_object(8, 18)                         # on a page of its own, left out below
    packet_page = machine.OBJECT_AREA + 0x10000
    lost_packet = machine.KernelObject(packet_page - 0x30, 38)           # its body starts the page left out
    level0 = machine.HandleTable(0, {4: (event.header, 0x1F0003), 8: (port.header, 0x1F0003),
                                     0xC: (hidden.header, 0x1F0001), 0x10: (odd_type.header, 0x20019),
                                     0x14: (gone.header, 0x1F0003)})
    level1 = machine.HandleTable(1, {4: (event.header, 0x100000), 0x404: (mutant.header, 0x1F0001)},
                                 missing=frozenset({2}))
    level2 = machine.HandleTable(2, {0x8: (lost_packet.header, 0x1F0003), 0x100004: (port.header, 0x1F0003)})
    programs = [machine.Program(8, b"wow.exe", level1, wow64=True),
                machine.Program(4, b"System", level0),
                machine.Program(12, b"svchost.exe", level2),
                machine.Program(16, b"gone.exe", None),
                machine.Program(20, b"unread.exe", machine.HandleTable(), unreadable="record"),
                machine.Program(24, b"half.exe", machine.HandleTable(0, {4: (event.header, 1)}), unreadable="wow64"),
                machine.Program(28, b"notable.exe", machine.HandleTable(record_in_capture=False)),
                machine.ended(32)]
    return machine.Machine(programs=programs, objects=[event, port, hidden, odd_type, mutant, gone, lost_packet],
                           types=machine.FULL_TYPES, clocks=(0x649534E000, 0x01DC0FFE11112222),
                           holes={gone.header & ~(machine.PAGE - 1), packet_page})


NAMELESS, HIDDEN_NAME, DAMAGED_AT, ONE_DLL = 0x30000000, 0x7FF500000000, 0x7FF600000000, 0x7FF700000000
EMPTY_NAME = 0x10000000


def odd_programs():
    """Programs whose program side gives less than usual. Every expected count is worked out from this text.

    4   regions of each shape, as a tree in address order: a file (one.dll, execute and read), a mapped region
        with no file (read only), one whose file name lies on a page the capture lacks, a private region
        (read and write), a damaged one (its record is not in the capture: one vad_error line), and a file
        whose name has length 0 (an empty name names no file: both readers write null for it)
    8   memory that cannot be opened (its page-table base is 0); a packet points into it (one umem_error line,
        one window_not_read line), and its ntdll.dll is met first, so the machine's ntdll is not read from it
    12  a 32-bit program: its own 32-bit ntdll.dll (SysWOW64) comes first in its tree and is not the machine's;
        System32's is read for meta.ntdll. A packet points at memory it does not have (not in the capture) and
        at a page of zeros (all zeros)"""
    one = machine.MadeRegion(ONE_DLL, ONE_DLL + 0xFFFF, "\\Windows\\System32\\one.dll", protection=machine.EXECUTE_READ)
    tree = machine.region_tree([
        machine.MadeRegion(NAMELESS, NAMELESS + 0xFFFF, protection=machine.READONLY),
        machine.MadeRegion(machine.HEAP, machine.HEAP + 0xFFFF, private=True),
        machine.MadeRegion(DAMAGED_AT, DAMAGED_AT + 0xFFF, damaged=True),
        machine.MadeRegion(HIDDEN_NAME, HIDDEN_NAME + 0xFFFF, "\\Windows\\System32\\hidden.dll", name_in_capture=False),
        machine.MadeRegion(EMPTY_NAME, EMPTY_NAME + 0xFFFF, ""),
        one])
    shapes = machine.Program(4, b"shapes.exe", machine.HandleTable(), regions=tree)
    closed_packet = machine.packet_object(0, [machine.HEAP + 0x1000])
    closed = machine.Program(8, b"closed.exe", machine.HandleTable(0, {4: (closed_packet.header, 0x1F0003)}),
                             memory_opens=False, regions=machine.region_tree([
                                 machine.MadeRegion(machine.NTDLL, machine.NTDLL + 0xFFFFF, machine.NTDLL_FILE)]))
    wow_packet = machine.packet_object(1, [machine.HEAP + 0x400000, machine.HEAP + 0x2000])
    wow = machine.Program(12, b"wow.exe", machine.HandleTable(0, {4: (wow_packet.header, 0x1F0003)}), wow64=True,
                          memory={machine.HEAP + 0x1000: bytes(0x2000)},
                          files={WOW64_NTDLL: machine.ProgramFile(identity=WOW64_IDENTITY),
                                 machine.NTDLL: machine.ProgramFile(identity=machine.NTDLL_IDENTITY)},
                          regions=machine.region_tree([
                              machine.MadeRegion(machine.HEAP, machine.HEAP + 0xFFFFF, private=True),
                              machine.MadeRegion(WOW64_NTDLL, WOW64_NTDLL + 0xFFFFF, "\\Windows\\SysWOW64\\ntdll.dll",
                                                 protection=machine.EXECUTE_WRITECOPY),
                              machine.MadeRegion(machine.NTDLL, machine.NTDLL + 0xFFFFF, machine.NTDLL_FILE,
                                                 protection=machine.EXECUTE_WRITECOPY)]))
    return machine.Machine(programs=[shapes, closed, wow], objects=[closed_packet, wow_packet],
                           types=machine.FULL_TYPES)


def unread_timer_root():
    """capture()'s timer queue, with both root pointers beside PLACE leading to a record in memory the
    capture lacks: one timer_heap line per root, whose walk reached the record and could not read its ring,
    and one timer_not_read line for the record (both roots name the same one)."""
    queue = machine.timer_queue_memory()
    far = machine.HEAP + 0x700000
    struct.pack_into("<QQ", queue, machine.PLACE - 0x20 - machine.QUEUE_MEM, far + 0x120, far + 0xF8)
    return machine.waits_scene(queue=queue)


def no_function_by_name():
    """capture() with kernel32.dll mapped, offering no function by name: one exports_none line."""
    described = machine.waits_scene()
    described.programs[0].files[machine.K32] = machine.ProgramFile()
    return described


def lists_that_end_early():
    """{what: (machine, capture form)}: descriptions whose list of programs ends early. On these the own reader
    writes one line more than the stand-in plugin: the "process not read" line that says the list ended early
    (tpwaits/own/source.py, ListEndsEarly), with the inventory's count of programs not read one higher and
    the inventory not complete. How Volatility ends such a list is not known here (the stand-in gives the
    programs and stops), so this is the one difference the two readers are expected to show, and only on a
    damaged list."""
    looped = machine.Machine(programs=[machine.Program(pid, table=machine.HandleTable()) for pid in (4, 8, 12)],
                             types=machine.FULL_TYPES, loop_to=1)
    broken = machine.Machine(programs=[machine.Program(4, table=machine.HandleTable()),
                                       machine.Program(8, table=machine.HandleTable()),
                                       machine.Program(12, unreadable="whole")], types=machine.FULL_TYPES)
    return {"a list that loops": (looped, "raw"), "a list with a broken link": (broken, "raw")}


class ProtectionPastTheEnd(machine.DictSymbols):
    """The made-up symbols, but for the protection's bit field, which they put past the end of the short region
    record (its 0x40 bytes): the own reader cannot use that layout, so it gives no region a code answer."""

    def bitfield(self, record, path):
        if (record, path) == ("_MMVAD_SHORT", "u.VadFlags.Protection"):
            return (0x40, 0, 5)
        return super().bitfield(record, path)


def descriptions():
    """{what: (machine, capture form, protections)}: every description on which both readers must write the
    same. protections False: both read it with no region protections (see readers())."""
    cases = {"the waits of test_plugin.capture()": (machine.waits_scene(), "raw"),
            "the same, in an ELF core file": (machine.waits_scene(), "elf"),
            "a timer, a spare packet and a packet of zeros": (machine.waits_scene(timer=True, spare="mid_page",
                                                                                   zero_packet=3), "raw"),
            "a spare packet at a page's start": (machine.waits_scene(spare="page_start"), "raw"),
            "a spare packet ending a page": (machine.waits_scene(spare="page_end"), "elf"),
            "a spare packet with its last bytes on the next page": (machine.waits_scene(spare="page_last_bytes"),
                                                                    "raw"),
            "no cookie": (machine.waits_scene(cookie=None), "raw"),
            "a record of zeros": (machine.waits_scene(zero_record=4), "raw"),
            "the timer queue": (machine.waits_scene(queue=machine.timer_queue_memory()), "raw"),
            "a timer queue whose root is not in the capture": (unread_timer_root(), "elf"),
            "the signals scene": (machine.signals_scene(), "raw"),
            "kernel32.dll offering no function by name": (no_function_by_name(), "raw"),
            "programs whose program side gives less": (odd_programs(), "raw"),
            "the same, in an ELF core file, odd": (odd_programs(), "elf"),
            "every shape at once": (wide_machine(), "raw"),
            "every shape at once, in an ELF core file": (wide_machine(), "elf")}
    found = {what: (described, form, True) for what, (described, form) in cases.items()}
    found["the waits, with no region protections read"] = (machine.waits_scene(), "raw", False)
    return found


def readers(described, form, policy=paging.PROGRAM_POLICY, protections=True):
    """(the plugin's records, the own reader's records) for one description, both under `policy`.

    The default is the own reader's, paging.PROGRAM_POLICY: WITH_TRANSITION since lab round L3 (rule A74),
    VALID_ONLY before. No description read under the default has a page in transition or behind a prototype
    entry (only shared_page_machine has, and ThePagePolicy names each policy), so the move read no other page
    in them: each one's facts were checked to be the same under both policies when the default moved.

    protections False: neither reader can read region protections. The plugin runs with no protection helper;
    the own reader with ProtectionPastTheEnd as its symbol file. Each then has no code reader, and collect
    writes its one reader_note line and no code answer."""
    symbols = None if protections else ProtectionPastTheEnd()
    with tempfile.TemporaryDirectory() as folder:
        own = machine.run_own(described, folder, form, policy, symbols)
    return machine.run_plugin(described, policy, protections), own


def kinds_of(records):
    return {record["kind"] for record in records}


def program_numbers_in(value):
    """Every program number a facts line names: the value of a "pid" key, at any depth (a line's own, and
    those of the owners a packet line lists)."""
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "pid":
                yield inner
            else:
                yield from program_numbers_in(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from program_numbers_in(inner)


class TheReaders(unittest.TestCase):
    """For each description: SAME on every kind, by the lab's comparer."""

    def test_every_kind_is_the_same(self):
        for what, (described, form, protections) in descriptions().items():
            with self.subTest(what):
                plugin, own = readers(described, form, protections=protections)
                verdict, said = own_vs_plugin.compare_readers(plugin, own, RUN_AT, RUN_AT)
                self.assertIs(verdict, True, "\n".join(said))
                # Nothing is set aside but what only the plugin's second walk writes (rule N3).
                aside = [line for line in said if "set aside" in line or "not compared" in line]
                self.assertTrue(all(any(kind in line for kind in SECOND_WALK_KINDS) for line in aside), aside)

    def test_a_list_that_ends_early_differs_only_by_the_line_that_says_so(self):
        # Every other kind is SAME. The handle_error lines are the plugin's, in its order, and then the one line
        # that says the list ended early; the inventory counts that line as a program not read, and so is not
        # complete.
        others = tuple(kind for kind in own_vs_plugin.FORMAT_KINDS if kind not in ("handle_error", "inventory"))
        for what, (described, form) in lists_that_end_early().items():
            with self.subTest(what):
                plugin, own = readers(described, form)
                verdict, said = own_vs_plugin.compare_readers(plugin, own, RUN_AT, RUN_AT, kinds=others)
                self.assertIs(verdict, True, "\n".join(said))

                def lines(records, kind):
                    return [record for record in records if record["kind"] == kind]
                ends = {"kind": "handle_error", "pid": None, "eprocess": None,
                        "error": "process not read, its handles are missing: the list of programs ends early, so "
                                 "programs after this point are not read: "}
                *same, last = lines(own, "handle_error")
                # The texts of the lines before it differ as rule N7 allows (the stand-in's error is a repr), so
                # they are held by the program and record each names.
                self.assertEqual([(line["pid"], line.get("eprocess")) for line in same],
                                 [(line["pid"], line.get("eprocess")) for line in lines(plugin, "handle_error")])
                self.assertTrue(last["error"].startswith(ends["error"]), last)
                self.assertEqual(dict(last, error=ends["error"]), ends)
                (theirs,), (mine,) = lines(plugin, "inventory"), lines(own, "inventory")
                self.assertEqual(mine["processes_unreadable"], theirs.get("processes_unreadable", 0) + 1)
                self.assertEqual((mine["processes"], mine["handles"]), (theirs["processes"], theirs["handles"]))
                self.assertIs(mine["complete"], False)

    def test_every_kind_is_written_and_compared(self):
        # So that SAME above is not SAME over nothing: the descriptions together make both readers write every
        # kind format 4 has but the two only the plugin's second walk writes, and meta.ntdll both read (from a
        # program's memory) and not read (no program maps it).
        written, ntdll = set(), set()
        for what, (described, form, protections) in descriptions().items():
            plugin, own = readers(described, form, protections=protections)
            written |= kinds_of(own) & kinds_of(plugin)
            ntdll.add((own[0]["ntdll"]["state"], plugin[0]["ntdll"]["state"]))
        self.assertEqual(set(EVERY_KIND) - written, set())
        self.assertEqual(ntdll, {("read", "read"), ("not_read", "not_read")})
        self.assertEqual(len(EVERY_KIND), 25)
        self.assertIn("reader_note", EVERY_KIND)

    def test_with_no_region_protections_both_write_one_note_and_no_code_answer(self):
        # Worked out from collect's step 4: with no code reader, one reader_note line, and every region's code
        # answer null. The waits scene has regions, so the check is not over nothing.
        described, form, protections = descriptions()["the waits, with no region protections read"]
        plugin, own = readers(described, form, protections=protections)
        for reader, records in (("plugin", plugin), ("own", own)):
            with self.subTest(reader=reader):
                notes = [r for r in records if r["kind"] == "reader_note"]
                self.assertEqual(notes, [{"kind": "reader_note", "note": "region protections were not read: no "
                                                                          "hint about which memory may hold code"}])
                answers = [r["code"] for r in records if r["kind"] == "vad"]
                self.assertTrue(answers)
                self.assertEqual(set(answers), {None})
        # The other way: read with protections, neither writes the note.
        plugin, own = readers(described, form)
        self.assertEqual([r for r in plugin + own if r["kind"] == "reader_note"], [])

    def test_the_wide_machine_gives_each_kernel_side_shape(self):
        with tempfile.TemporaryDirectory() as folder:
            wide = machine.run_own(wide_machine(), folder)
        errors = [record for record in wide if record["kind"] == "handle_error"]
        self.assertEqual([(record["pid"], record["error"].split(":")[0]) for record in errors],
                         [(16, "handle table not read"), (None, "process not read, its handles are missing"),
                          (28, "handle table not read")])
        untyped = [record for record in wide if record["kind"] == "handle_untyped"]
        self.assertEqual(sorted(record["header_readable"] for record in untyped), [False, True])
        self.assertEqual([record["why"] for record in wide if record["kind"] == "packet_not_read"],
                         ["not in the capture"])
        self.assertEqual([(record["h"], record.get("name")) for record in wide
                          if record["kind"] == "handle" and record["pid"] == 4],
                         [("0x4", "\\BaseNamedObjects\\Wide"), ("0x8", "\\WidePort"), ("0xc", None)])
        self.assertEqual([(record["pid"], record["wow64"]) for record in wide if record["kind"] == "proc"],
                         [(8, True), (4, False), (12, False), (16, False), (24, None), (28, False), (32, False)])
        # Rule A107: only 32 shows all three signs of a program that has ended; 16 has a null pointer alone.
        self.assertEqual([record["pid"] for record in wide if record["kind"] == "proc" and record["exited"]], [32])
        inventory = [record for record in wide if record["kind"] == "inventory"][0]
        self.assertEqual((inventory["programs_ended"], inventory["tables_not_read"]), (1, 2))
        self.assertEqual(len([record for record in wide if record["kind"] == "handle_page_unreadable"]), 1)
        # The 32-bit flag's page holds the region tree's root too: that program's regions are one vad_error.
        self.assertEqual([record["pid"] for record in wide if record["kind"] == "vad_error"], [24])

    def test_a_program_set_aside_is_named_by_its_program_line_and_its_region_lines_only(self):
        """Rule A119 rests on this. A reader walks no handle table of a program it marks as ended, so that
        program owns no packet, and only a packet's owners get memory windows, timer queues and saved states.
        What is left is its program line and its region lines. With no other line the judge can build no row
        for it, so its line in the findings is "not analysed" and nothing else. Looked for in every line of
        every description, under both readers, and in two scenes more, made for this test."""
        def beside_a_timer_queue(first):
            """The timer-queue scene and one marked program with regions, a mapped ntdll.dll and memory of its
            own, first or last on the kernel's list (the QA reviewer of rule A119 built it: no description
            had a marked program with regions, or one beside packets that were read)."""
            described = machine.waits_scene(queue=machine.timer_queue_memory())
            gone = machine.ended(5000, regions=machine.waits_regions(),
                                 files={machine.NTDLL: machine.ProgramFile(identity=machine.NTDLL_IDENTITY)},
                                 memory={machine.HEAP: bytes(0x2000)})
            described.programs.insert(0 if first else len(described.programs), gone)
            return described
        scenes = dict(descriptions())
        scenes["a marked program with regions, first, beside a timer queue"] = (beside_a_timer_queue(True), "raw", True)
        scenes["a marked program with regions, last, beside a timer queue"] = (beside_a_timer_queue(False), "raw", True)
        marked_programs, kinds_seen = 0, set()
        for what, (described, form, protections) in scenes.items():
            plugin, own = readers(described, form, protections=protections)
            for reader, records in (("plugin", plugin), ("own", own)):
                marked = {record["pid"] for record in records if record["kind"] == "proc" and record["exited"]}
                marked_programs += len(marked)
                kinds = {record["kind"] for record in records if marked & set(program_numbers_in(record))}
                kinds_seen |= kinds
                with self.subTest(what=what, reader=reader):
                    self.assertLessEqual(kinds, {"proc", "vad", "vad_error"})
                    if "beside a timer queue" in what:
                        # Beside it, the running program has the lines a marked program must not get.
                        self.assertLessEqual({"handle", "packet", "umem", "behind", "timer_heap", "timer"},
                                             kinds_of(records))
        # Not a check over nothing. The wide machine marks one program, which has no regions, beside
        # programs whose handle tables are read and programs whose record or table is not in the capture;
        # it has no timer queue and its one packet is not read. It is read four times (two forms of
        # capture, two readers). Each of the two scenes above marks one program with regions, beside a
        # program whose packets and timer queue are read, and is read by both readers. (Tried in a scratch
        # copy: a reader that gives a program with no packet the addresses of the others writes memory
        # lines for the marked program in these two scenes, and none in the wide machine.)
        self.assertEqual(marked_programs, 8)
        self.assertEqual(kinds_seen, {"proc", "vad"})

    def test_the_odd_programs_give_the_lines_worked_out_from_their_description(self):
        plugin, own = readers(odd_programs(), "raw")
        for reader, records in (("plugin", plugin), ("own", own)):
            with self.subTest(reader=reader):
                def lines(kind, pid=None):
                    return [r for r in records if r["kind"] == kind and (pid is None or r["pid"] == pid)]
                # Program 4: the tree in address order is the empty name (0x10000000), nameless (0x30000000),
                # the heap, hidden.dll, the damaged one, one.dll. Balanced: hidden.dll is the root, nameless its
                # left child (with the empty name on its left and the heap on its right), one.dll its right
                # child (with the damaged one below it, a leaf). Parent, left side, right side: hidden.dll,
                # nameless, the empty name, heap, one.dll, damaged. The damaged one gives the one vad_error
                # line, the others a vad line each; the empty name is null, as no name is; only one.dll may
                # hold code (execute and read).
                self.assertEqual([(r["start"], r["file"], r["private"], r["code"]) for r in lines("vad", 4)],
                                 [(hex(HIDDEN_NAME), None, False, False), (hex(NAMELESS), None, False, False),
                                  (hex(EMPTY_NAME), None, False, False), (hex(machine.HEAP), None, True, False),
                                  (hex(ONE_DLL), "\\Windows\\System32\\one.dll", False, True)])
                self.assertEqual(len(lines("vad_error", 4)), 1)
                # Program 8: its memory is not opened for the window, nor for ntdll.dll.
                self.assertEqual(len(lines("umem_error", 8)), 1)
                self.assertEqual([r["why"] for r in lines("window_not_read", 8)],
                                 ["the program's memory could not be opened"])
                # Program 12: the machine's ntdll.dll is System32's, read from the 32-bit program's memory.
                self.assertEqual((records[0]["ntdll"]["base"], records[0]["ntdll"]["pdb_name"]),
                                 (hex(machine.NTDLL), "ntdll.pdb"))
                self.assertEqual(sorted(r["why"] for r in lines("window_not_read", 12)),
                                 ["all zeros", "not in the capture"])
                self.assertEqual([r["wow64"] for r in lines("proc", 12)], [True])

    def test_a_difference_is_seen(self):
        # The other way: a fault in what the own reader writes is DIFFERENT. A region's file name is changed in
        # the own records, as a reader that decoded names otherwise would write it; and, apart, one program's
        # memory window.
        described, form, _ = descriptions()["the waits of test_plugin.capture()"]
        plugin, own = readers(described, form)
        changes = {"vad": lambda r: dict(r, file="other.dll") if r["file"] else r,
                   "umem": lambda r: dict(r, hex="ff" * (len(r["hex"]) // 2))}
        for kind, change in changes.items():
            with self.subTest(kind):
                changed = [change(record) if record["kind"] == kind else record for record in own]
                verdict, _ = own_vs_plugin.compare_readers(plugin, changed, RUN_AT, RUN_AT)
                self.assertIs(verdict, False)


# ---- the page policies --------------------------------------------------------------------------------------

SHARED_PAGE_AT = 0x7FF400000000         # where both programs map the shared page of one.dll
TRANSITION_AT = machine.HEAP + 0x3000   # a page of program 8's heap that is in transition
POINTED_AT = 0x200                      # where in each of those pages the packets point
# The window around a pointer starts collect.USER_WINDOW (0x300) before it and ends as far after it: here it
# starts 0x100 bytes before the page (on a page no program has: a hole) and ends 0x500 bytes into it.
BEFORE, INTO = 0x300 - POINTED_AT, POINTED_AT + 0x300


def shared_page_machine():
    """Two programs that map one page of a file, each with a packet pointing into it: program 4 maps it
    straight (valid), program 8 through a prototype entry. Program 8 also has a page in transition, and its
    packet points into that page too. Each page holds a byte pattern of its own, so a window read from it
    shows which page it was. Returns (the machine, the shared page's bytes, the transition page's bytes)."""
    shared = bytes((5 * i + 1) % 251 for i in range(machine.PAGE))
    moving = bytes((3 * i + 7) % 241 for i in range(machine.PAGE))
    first = machine.packet_object(0, [SHARED_PAGE_AT + POINTED_AT])
    second = machine.packet_object(1, [SHARED_PAGE_AT + POINTED_AT, TRANSITION_AT + POINTED_AT])

    def one_dll():
        return machine.region_tree([machine.MadeRegion(SHARED_PAGE_AT, SHARED_PAGE_AT + machine.PAGE - 1,
                                                       "\\Windows\\System32\\one.dll",
                                                       protection=machine.EXECUTE_READ)])
    valid = machine.Program(4, b"valid.exe", machine.HandleTable(0, {4: (first.header, 0x1F0003)}),
                            shared={SHARED_PAGE_AT: ("one.dll", "valid")}, regions=one_dll())
    behind = machine.Program(8, b"behind.exe", machine.HandleTable(0, {4: (second.header, 0x1F0003)}),
                             memory={TRANSITION_AT: moving}, transition=frozenset({TRANSITION_AT}),
                             shared={SHARED_PAGE_AT: ("one.dll", "prototype")}, regions=one_dll())
    return machine.Machine(programs=[valid, behind], objects=[first, second], types=machine.FULL_TYPES,
                           shared={"one.dll": shared}), shared, moving


class ThePagePolicy(unittest.TestCase):

    def windows(self, records):
        """{(pid, the page the window points into): (bytes read, holes)}; a window not read gives None."""
        found = {}
        for record in records:
            if record["kind"] in ("umem", "window_not_read"):
                key = (record["pid"], int(record["addr"], 16) + BEFORE)
                found[key] = (bytes.fromhex(record["hex"]), record["holes"]) if record["kind"] == "umem" else None
        return found

    def test_a_shared_page_and_a_page_in_transition_under_each_policy(self):
        # Program 4 reads the shared page under every policy; program 8 reads it only under the policy that
        # follows prototype entries, and its page in transition only under a policy that reads such pages.
        described, shared, moving = shared_page_machine()
        expected = {paging.VALID_ONLY: (False, False), paging.WITH_TRANSITION: (False, True),
                    paging.WITH_TRANSITION_AND_PROTOTYPE: (True, True)}
        # A window read: the 0x100 bytes before the page are a hole, then come the page's first 0x500 bytes.
        read = {"shared": (shared[:INTO], [[0, BEFORE]]), "moving": (moving[:INTO], [[0, BEFORE]])}
        for policy, (prototype_read, transition_read) in expected.items():
            with self.subTest(policy=policy):
                plugin, own = readers(described, "raw", policy)
                verdict, said = own_vs_plugin.compare_readers(plugin, own, RUN_AT, RUN_AT)
                self.assertIs(verdict, True, "\n".join(said))
                found = self.windows(own)

                def seen(key):
                    window = found[key]
                    return None if window is None else (window[0][BEFORE:], window[1])
                self.assertEqual(seen((4, SHARED_PAGE_AT)), read["shared"])
                self.assertEqual(seen((8, SHARED_PAGE_AT)), read["shared"] if prototype_read else None)
                self.assertEqual(seen((8, TRANSITION_AT)), read["moving"] if transition_read else None)


if __name__ == "__main__":
    unittest.main()
