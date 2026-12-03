#!/usr/bin/env python3
"""The kernel side of the own reader's source (tpwaits/own/source.py: OwnSource and OwnProcess).

Run: python3 -I tests/test_own_source.py

WHERE THE DATA COMES FROM
    Each case describes a made-up machine (tests/_machine.py), writes it as a capture file with real page
    tables, finds its kernel with find_kernel, and reads it through OwnSource, alone or under the shared
    collection logic (tpwaits/collect.py). The expected values are worked out from the description: the
    programs in the order the description lists them, the handle values and object headers it gives, the
    TableCode it lays out. Nothing is copied from the code's output.
    The two real kernel symbol files, when they are here (TPWAITS_TEST_SYMBOLS, else <repo>/symbols), are
    asked for every name OwnSource asked a made-up file for; the test is SKIPPED with the reason when they are
    not here. Nothing from them is printed.
"""
import dataclasses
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

from tpwaits import collect                                 # noqa: E402
from tpwaits.collect import ReaderStop                      # noqa: E402
from tpwaits.own import capture, kernel, paging, pdb        # noqa: E402
from tpwaits.own import needs as own_needs                  # noqa: E402
from tpwaits.own import regions as own_regions              # noqa: E402
from tpwaits.own.source import OwnProcess, OwnSource        # noqa: E402
from tpwaits.own import source as own_source                # noqa: E402
from tpwaits.source import NotInCapture                     # noqa: E402

HIGH = machine.HIGH
MASK48 = machine.MASK48
REAL = {"Server 2022": "D801A9AFC0FB7761380800F708633DEA1", "Server 2025": "953A8DE880B0818C32DA2DEC1D79C2D91"}


def program(pid, name=b"service.exe", **options):
    options.setdefault("table", machine.HandleTable())
    return machine.Program(pid, name, **options)


class OnAMachine(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def kernel(self, described, symbols=None, form="raw"):
        path = os.path.join(self.temporary.name, "capture%d" % len(os.listdir(self.temporary.name)))
        self.made = machine.to_image(described, path, form, symbols=symbols)
        self.physical = capture.open_capture(path)
        self.addCleanup(self.physical.close)
        return kernel.find_kernel(self.physical, "symbols", paging.VALID_ONLY,
                                  open_symbols=lambda *asked: self.made.symbols)

    def source(self, described, **options):
        policy = options.pop("policy", paging.PROGRAM_POLICY)
        return OwnSource(self.kernel(described, **options), self.physical, policy)

    def records(self, described, **options):
        return collect.collect(self.source(described, **options), "paused")


class TheStart(OnAMachine):
    """OwnSource(kernel) checks the symbol file for every name the own reader reads, and stops at once when
    one is missing, keeping the plugin's fixed beginning (A26)."""

    def test_a_symbol_file_that_lacks_names_stops_the_reader_naming_them(self):
        lacking = machine.DictSymbols(missing={"_HANDLE_TABLE", "_EPROCESS.WoW64Process", "_OBJECT_HEADER_NAME_INFO"})
        found = self.kernel(machine.Machine(programs=[program(4)]))
        with self.assertRaises(ReaderStop) as caught:
            OwnSource(dataclasses.replace(found, symbols=lacking), self.physical)
        message = str(caught.exception)
        self.assertTrue(message.startswith("the kernel symbols for this capture do not describe "), message)
        for name in ("_HANDLE_TABLE", "_EPROCESS.WoW64Process", "_OBJECT_HEADER_NAME_INFO"):
            self.assertIn(name, message)
        self.assertIn(lacking.path, message)

    def test_a_symbol_file_that_holds_every_name_does_not_stop_it(self):
        self.assertIsInstance(self.source(machine.Machine(programs=[program(4)])), OwnSource)

    def test_the_two_plain_values(self):
        made = self.source(machine.Machine(programs=[program(4)]))
        self.assertEqual(made.handle_source, "raw table walk, no second walk")
        self.assertEqual(made.layer_address_mask, 0xFFFFFFFFFFFF)          # A30: 48-bit addresses


class TheKernelFacts(OnAMachine):

    def test_the_symbol_identity_in_the_form_the_lab_found(self):
        made = self.source(machine.Machine(programs=[program(4)]))
        identity = made.symbol_identity()
        self.assertEqual(identity, {"pdb_guid": "1A2B3C4D5E6F708192A3B4C5D6E7F801", "pdb_age": 1,
                                    "pe_version_string": None})
        identity["pdb_age"] = 99
        self.assertEqual(made.symbol_identity()["pdb_age"], 1, "a new dict each time")

    def test_a_symbol_address_is_the_load_base_plus_its_rva(self):
        made = self.source(machine.Machine(programs=[program(4)]))
        self.assertEqual(made.symbol_address("NtBuildLab"), 0xFFFFF80000C00000)
        self.assertEqual(made.symbol_address("NtBuildNumber"), 0xFFFFF80000C00100)
        with self.assertRaises(KeyError):
            made.symbol_address("NoSuchVariable")

    def test_a_structure_is_the_symbol_files(self):
        size, offset_of = self.source(machine.Machine(programs=[program(4)])).structure("_KWAIT_BLOCK")
        self.assertEqual((size, offset_of("Object"), offset_of("WaitKey")), (0x30, 0x20, 0x12))

    def test_kernel_memory_reads_the_kernel(self):
        made = self.source(machine.Machine(programs=[program(4)]))
        self.assertEqual(made.kernel_memory().read(0xFFFFF80000000000, 2), b"MZ")

    def test_the_type_table_and_the_cookie(self):
        made = self.source(machine.Machine(programs=[program(4)], types=machine.FULL_TYPES, cookie=0x5A))
        self.assertEqual(made.type_map(), machine.FULL_TYPES)
        self.assertEqual(made.cookie(), 0x5A)
        self.assertEqual(len(made.notes), 1)                 # how the type table ended, for the reader's text
        self.assertIn("46 types", made.notes[0])

    def test_the_code_reader_answers_from_each_regions_protection(self):
        # Rule A13's table (tpwaits/own/regions.py, CODE_BY_PROTECTION), from Microsoft's "Memory Protection
        # Constants" as public write-ups number them: execute (2), execute and read (3), execute, read and write
        # (6) and execute and write-copy (7) may hold code; none (0), read (1), read and write (4) and
        # write-copy (5) may not.
        expected = [False, False, True, True, False, False, True, True]
        regions = [machine.MadeRegion(0x10000000 * (index + 1), 0x10000000 * (index + 1) + 0xFFF, protection=index)
                   for index in range(8)]
        made = self.source(machine.Machine(programs=[program(4, regions=machine.region_tree(regions))]))
        code = made.code_reader()
        (found,) = list(made.processes())
        answers = {region.start(): code(region) for region in found.regions()}
        self.assertEqual([answers[0x10000000 * (index + 1)] for index in range(8)], expected)
        self.assertFalse([note for note in made.notes if "region protections" in note])

    def test_a_protection_layout_the_reader_cannot_use_gives_no_code_reader_and_says_why(self):
        # The symbols put the protection's bits past the end of the short region record: every region would
        # fail, so no region gets an answer, collect writes its one reader_note line, and the notes say why.
        class PastTheEnd(machine.DictSymbols):
            def bitfield(self, record, path):
                if path == "u.VadFlags.Protection":
                    return (0x40, 0, 5)
                return super().bitfield(record, path)
        found = self.kernel(machine.Machine(programs=[program(4)]))
        made = OwnSource(dataclasses.replace(found, symbols=PastTheEnd()), self.physical)
        self.assertIsNone(made.code_reader())
        self.assertIn("region protections: not read", made.notes[-1])
        self.assertIn("past the record's", made.notes[-1])

    def test_an_object_name(self):
        item = machine.new_object(0, 18, name="\\BaseNamedObjects\\Named", optional=machine.CREATOR_INFO)
        made = self.source(machine.Machine(programs=[program(4)], objects=[item]))
        self.assertEqual(made.object_name(item.header, None), "\\BaseNamedObjects\\Named")
        self.assertIsNone(made.object_name(item.header + 0x400, None))


class TheListOfPrograms(OnAMachine):
    """processes(): the kernel's list from PsActiveProcessHead, in its own order (A33), bounded."""

    def walk(self, described):
        made = self.source(described)
        return made, list(made.processes())

    def test_programs_come_in_the_lists_own_order(self):
        # Neither by number nor by address: the records lie in falling address order, the numbers are mixed.
        pids = [300, 4, 88, 12]
        places = [machine.PROGRAM_AREA + (10 - number) * machine.PROGRAM_SPAN + 0x100 for number in range(4)]
        made, found = self.walk(machine.Machine(programs=[program(pid, eprocess=place)
                                                          for pid, place in zip(pids, places)]))
        self.assertEqual([process.basics()[0] for process in found], pids)
        self.assertEqual([process.address() for process in found], places)
        self.assertIn("4 entries", made.notes[-1])
        self.assertIn("back at its head", made.notes[-1])

    def test_each_address_has_its_top_16_bits_clear(self):
        made, found = self.walk(machine.Machine(programs=[program(4), program(8)]))
        # The records lie in PROGRAM_AREA, PROGRAM_SPAN apart, 0x100 into their second page (tests/_machine.py).
        expected = [machine.PROGRAM_AREA + number * machine.PROGRAM_SPAN + machine.PAGE + 0x100 for number in (0, 1)]
        self.assertEqual([process.address() for process in found], expected)
        self.assertTrue(all(address <= MASK48 for address in expected))

    def assertEndsEarly(self, process, *words):
        """`process` is the last thing the walk gave for a list that ended early: no program, but the fact that
        programs after it are not read. Its basics() raise NotInCapture with that text, and it has no address."""
        with self.assertRaises(NotInCapture) as caught:
            process.basics()
        self.assertTrue(caught.exception.text.startswith("the list of programs ends early"), caught.exception.text)
        for word in words:
            self.assertIn(word, caught.exception.text)
        with self.assertRaises(NotInCapture):
            process.address()

    def test_a_list_that_loops_stops_and_keeps_what_it_read(self):
        # The third program's link leads back to the second, not to the head.
        made, found = self.walk(machine.Machine(programs=[program(4), program(8), program(12)], loop_to=1))
        self.assertEqual([process.basics()[0] for process in found[:-1]], [4, 8, 12])
        self.assertEndsEarly(found[-1], "loops")
        self.assertIn("loops", made.notes[-1])
        self.assertIn("after 3 entries", made.notes[-1])

    def test_a_broken_link_gives_the_program_it_leads_to_and_stops(self):
        # The second program's record is not in the capture at all: the first program's link leads there, so
        # the list holds a program the reader cannot read, and its own link cannot be followed.
        made, found = self.walk(machine.Machine(programs=[program(4), program(8, unreadable="whole")]))
        self.assertEqual(len(found), 3)
        self.assertEqual(found[0].basics()[0], 4)
        with self.assertRaises(NotInCapture) as caught:
            found[1].basics()
        self.assertIn("_EPROCESS.UniqueProcessId", caught.exception.text)
        self.assertEndsEarly(found[2], "not in the capture")
        self.assertIn("breaks after 2 entries", made.notes[-1])

    def test_a_link_that_is_not_a_kernel_address_ends_the_list_early(self):
        # The first program's forward link is overwritten with a user-half address: programs 8 and 12 are
        # still in memory, but the list no longer leads to them.
        first = machine.PROGRAM_AREA + machine.PAGE + 0x100            # where tests/_machine.py puts program 0
        link = first + machine.offset("_EPROCESS", "ActiveProcessLinks") + machine.offset("_LIST_ENTRY", "Flink")
        made, found = self.walk(machine.Machine(programs=[program(4), program(8), program(12)],
                                                extra={link: struct.pack("<Q", 0x00007FF700001000)}))
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0].basics()[0], 4)
        self.assertEndsEarly(found[1], "not a kernel address")
        self.assertIn("not a kernel address", made.notes[-1])

    def test_a_whole_list_does_not_end_early(self):
        # The other way: a list that comes back to its head gives its programs and nothing more.
        made, found = self.walk(machine.Machine(programs=[program(4), program(8), program(12)]))
        self.assertEqual([process.basics()[0] for process in found], [4, 8, 12])

    def test_the_walk_stops_at_its_limit(self):
        original = own_source.MAX_PROGRAMS
        own_source.MAX_PROGRAMS = 2
        try:
            made, found = self.walk(machine.Machine(programs=[program(4), program(8), program(12)]))
        finally:
            own_source.MAX_PROGRAMS = original
        self.assertEqual([process.basics()[0] for process in found[:-1]], [4, 8])
        self.assertEndsEarly(found[-1], "limit of 2 entries")
        self.assertIn("limit of 2 entries", made.notes[-1])

    def test_a_list_that_ends_early_makes_the_inventory_incomplete(self):
        # Under the collection logic, each early end leaves one "process not read" line with no program
        # number, and the inventory then says the handles are not complete: the programs after the end are
        # missing. The whole list, the other way, leaves none and is complete.
        first = machine.PROGRAM_AREA + machine.PAGE + 0x100
        link = first + machine.offset("_EPROCESS", "ActiveProcessLinks") + machine.offset("_LIST_ENTRY", "Flink")
        three = [program(4), program(8), program(12)]
        cases = {"a loop": (machine.Machine(programs=three, loop_to=1), 3, "loops"),
                 "a user-half link": (machine.Machine(programs=three, extra={link: struct.pack("<Q", 0x7FF700001000)}),
                                      1, "not a kernel address"),
                 "the limit": (machine.Machine(programs=three), 2, "limit of 2 entries"),
                 "the whole list": (machine.Machine(programs=three), 3, None)}
        for case, (described, programs, why) in cases.items():
            with self.subTest(case):
                original = own_source.MAX_PROGRAMS
                own_source.MAX_PROGRAMS = 2 if case == "the limit" else original
                try:
                    records = self.records(described)
                finally:
                    own_source.MAX_PROGRAMS = original
                errors = [record for record in records if record["kind"] == "handle_error"]
                (inventory,) = [record for record in records if record["kind"] == "inventory"]
                self.assertEqual(len([record for record in records if record["kind"] == "proc"]), programs)
                if why is None:
                    self.assertEqual((errors, inventory["complete"]), ([], True))
                    continue
                (error,) = errors
                self.assertEqual((error["pid"], error["eprocess"]), (None, None))
                self.assertTrue(error["error"].startswith("process not read, its handles are missing: the list of "
                                                          "programs ends early"), error["error"])
                self.assertIn(why, error["error"])
                self.assertEqual((inventory["processes_unreadable"], inventory["complete"]), (1, False))

    def test_a_list_head_that_cannot_be_read_stops_the_reader(self):
        class Moved(machine.DictSymbols):
            def rva(self, name):
                # Where nothing is mapped, inside the image.
                return 0x00800000 if name == "PsActiveProcessHead" else super().rva(name)
        found = self.kernel(machine.Machine(programs=[program(4)]))
        made = OwnSource(dataclasses.replace(found, symbols=Moved()), self.physical)
        with self.assertRaises(ReaderStop) as caught:
            list(made.processes())
        self.assertIn("PsActiveProcessHead", str(caught.exception))


class OneProgram(OnAMachine):
    """OwnProcess: what one program gives."""

    def one(self, *programs):
        made = self.source(machine.Machine(programs=list(programs)))
        return list(made.processes())

    def test_the_number_and_the_name(self):
        cases = {b"service.exe": "service.exe", b"fifteen_bytes.x": "fifteen_bytes.x",
                 b"caf\xe9.exe": "caf\ufffd.exe", b"a\0b": "a"}
        for stored, text in cases.items():
            with self.subTest(stored=stored):
                (found,) = self.one(program(7, stored))
                self.assertEqual(found.basics(), (7, text))

    def test_a_program_whose_record_cannot_be_read(self):
        (_, found, _) = self.one(program(4), program(8, unreadable="record"), program(12))
        with self.assertRaises(NotInCapture) as caught:
            found.basics()
        place = (found.address() + machine.offset("_EPROCESS", "UniqueProcessId")) & MASK48
        self.assertEqual(caught.exception.text, "not in the capture: _EPROCESS.UniqueProcessId at 0x%x" % place)
        self.assertFalse(found.exited(), "a value not read is no proof of exit")

    def test_a_program_that_has_ended(self):
        # Rule A107: a null handle-table pointer, an exit time that is set, and no threads left.
        (found,) = self.one(machine.ended(4))
        found.basics()
        self.assertTrue(found.exited())
        with self.assertRaises(NotInCapture) as caught:
            found.table_code()
        self.assertEqual(caught.exception.text, own_source.ENDED_NO_TABLE)

    def test_each_of_the_three_not_so_is_not_ended(self):
        cases = {"a handle table": program(4, exit_time=machine.EXIT_TIME, threads=0),
                 "no exit time": machine.ended(4, exit_time=0),
                 "threads left": machine.ended(4, threads=3)}
        for case, described in cases.items():
            with self.subTest(case):
                (found,) = self.one(described)
                found.basics()
                self.assertFalse(found.exited())

    def test_exited_before_the_record_is_read_is_false(self):
        (found,) = self.one(machine.ended(4))
        self.assertFalse(found.exited(), "a value not read is no proof of exit")

    def holed(self, described, field):
        """The one program of `described`, read through kernel memory that lacks the bytes of its record's
        `field` (None: lacks nothing); and the list of every (address, length) read through that memory."""
        made = self.source(described)
        space, reads = made.kernel_memory(), []
        (found,) = list(made.processes())
        lacking = None if field is None else found._eprocess + machine.offset("_EPROCESS", field)

        class Holed:
            def read(self, address, length):
                reads.append((address, length))
                if lacking is not None and address <= lacking < address + length:
                    raise NotInCapture()
                return space.read(address, length)
        made.kernel_memory = Holed
        return found, reads

    def test_a_field_not_in_the_capture_is_no_proof(self):
        for field in ("ExitTime", "ActiveThreads"):
            with self.subTest(field):
                found, _ = self.holed(machine.Machine(programs=[machine.ended(4)]), field)
                found.basics()
                self.assertFalse(found.exited())

    def test_symbols_without_the_names_are_no_proof(self):
        for name in ("_EPROCESS.ExitTime", "_EPROCESS.ActiveThreads"):
            with self.subTest(name):
                made = self.source(machine.Machine(programs=[machine.ended(4)]),
                                   symbols=machine.DictSymbols(missing=[name]))
                (found,) = list(made.processes())
                found.basics()
                self.assertFalse(found.exited())

    def test_symbols_that_cannot_give_a_name_are_no_proof_and_do_not_stop_the_run(self):
        # A symbol file can refuse a name in other ways than "not there": a damaged file (PdbError), a member
        # it cannot place (ValueError). Each is the same answer as a name that is missing: no proof.
        for error in (pdb.PdbError("made up: the type stream is damaged"), ValueError("made up")):
            for name in ("ExitTime", "ActiveThreads"):
                with self.subTest(error=type(error).__name__, name=name):
                    class Refusing(machine.DictSymbols):
                        def structure(self, record):
                            size, offset_of = super().structure(record)

                            def refusing(path):
                                if record == "_EPROCESS" and path == name:
                                    raise error
                                return offset_of(path)
                            return size, refusing
                    made = self.source(machine.Machine(programs=[machine.ended(4)]), symbols=Refusing())
                    (found,) = list(made.processes())
                    found.basics()
                    self.assertFalse(found.exited())

    def test_a_program_with_a_handle_table_costs_no_read_of_the_two_fields(self):
        # Rule A108. The control: the same count of reads shows both fields read for a null pointer.
        def places(found):
            return {found._eprocess + machine.offset("_EPROCESS", name) for name in ("ExitTime", "ActiveThreads")}
        found, reads = self.holed(machine.Machine(programs=[program(4)]), None)
        found.basics()
        before = len(reads)
        self.assertFalse(found.exited())
        self.assertEqual(len(reads), before)                      # exited() read nothing
        found.table_code()
        self.assertEqual(len(reads), before + 1)                  # the TableCode, and nothing else
        self.assertFalse(places(found) & {address for address, _ in reads})
        found, reads = self.holed(machine.Machine(programs=[machine.ended(4)]), None)
        found.basics()
        before = len(reads)
        self.assertTrue(found.exited())
        threads_at = found._eprocess + machine.offset("_EPROCESS", "ActiveThreads")
        exit_at = found._eprocess + machine.offset("_EPROCESS", "ExitTime")
        self.assertEqual(sorted(reads[before:]), sorted([(exit_at, 8), (threads_at, 4)]))
        found.exited()
        self.assertEqual(len(reads), before + 2)                  # read once, not again

    def test_the_text_of_a_null_pointer_without_the_proof(self):
        # It says the pointer is null and what was and was not shown, and holds no address.
        cases = {"no exit time": (machine.ended(4, exit_time=0), None, "not set", "0"),
                 "threads left": (machine.ended(4, threads=3), None, "set", "3"),
                 "nothing more": (program(4, table=None), None, "not set", "1"),
                 "exit time not in the capture": (machine.ended(4), "ExitTime", "not read", "0"),
                 "threads not in the capture": (machine.ended(4), "ActiveThreads", "set", "not read")}
        for case, (described, field, exit_time, threads) in cases.items():
            with self.subTest(case):
                found, _ = self.holed(machine.Machine(programs=[described]), field)
                found.basics()
                self.assertFalse(found.exited())
                with self.assertRaises(NotInCapture) as caught:
                    found.table_code()
                self.assertEqual(caught.exception.text, own_source.NULL_TABLE % (exit_time, threads))
                self.assertNotIn("0x", caught.exception.text)
                self.assertNotIn("has exited", caught.exception.text)

    def test_the_text_when_the_symbols_do_not_name_a_field(self):
        made = self.source(machine.Machine(programs=[machine.ended(4)]),
                           symbols=machine.DictSymbols(missing=["_EPROCESS.ExitTime"]))
        (found,) = list(made.processes())
        found.basics()
        with self.assertRaises(NotInCapture) as caught:
            found.table_code()
        self.assertEqual(caught.exception.text, own_source.NULL_TABLE % ("not read", "0"))

    def test_the_32_bit_flag(self):
        found = self.one(program(4, wow64=True), program(8), program(12, unreadable="wow64"))
        for process in found:
            process.basics()
        self.assertEqual([found[0].is_wow64(), found[1].is_wow64()], [True, False])
        with self.assertRaises(NotInCapture):
            found[2].is_wow64()

    def test_the_table_code_at_each_level(self):
        for levels in (0, 1, 2):
            with self.subTest(levels=levels):
                described = machine.Machine(programs=[program(4, table=machine.HandleTable(levels))])
                made = self.source(described)
                (found,) = list(made.processes())
                found.basics()
                (_, code), = self.made.rendered.tables
                self.assertEqual(found.table_code(), code | HIGH)
                self.assertEqual(found.table_code() & 3, levels)

    def test_a_handle_table_record_that_cannot_be_read(self):
        (found,) = self.one(program(4, table=machine.HandleTable(record_in_capture=False)))
        found.basics()
        with self.assertRaises(NotInCapture) as caught:
            found.table_code()
        self.assertIn("_HANDLE_TABLE.TableCode", caught.exception.text)

    def test_a_handle_table_pointer_is_followed_only_into_the_kernel_half(self):
        # The program's ObjectTable is overwritten to lead to a record that holds a TableCode, laid out at two
        # places: in the user half (mapped, so a read there would work) and in the kernel half. Only the
        # kernel-half one is followed. The pointer is also stored once in the 48-bit form, without the top
        # bits a kernel pointer carries in memory (x64 canonical form): no real kernel stores one, so it is no
        # kernel address either.
        first = machine.PROGRAM_AREA + machine.PAGE + 0x100            # where tests/_machine.py puts program 0
        field = first + machine.offset("_EPROCESS", "ObjectTable")
        code_at = machine.offset("_HANDLE_TABLE", "TableCode")
        user, kernel_record = 0x7FF700001000, 0xD88600001000
        record = struct.pack("<Q", 0) * (code_at // 8) + struct.pack("<Q", 0xFFFFD88700000001)
        cases = {"the user half": (user, None), "the kernel half": (kernel_record | HIGH, 0xFFFFD88700000001),
                 "the 48-bit form": (kernel_record, None)}
        for case, (stored, expected) in cases.items():
            with self.subTest(case):
                described = machine.Machine(programs=[program(4)], extra={
                    user: record, kernel_record: record, field: struct.pack("<Q", stored)})
                (found,) = list(self.source(described).processes())
                found.basics()
                if expected is None:
                    with self.assertRaises(NotInCapture) as caught:
                        found.table_code()
                    self.assertIn("not a kernel address", caught.exception.text)
                else:
                    self.assertEqual(found.table_code(), expected)

    def test_no_second_walk(self):
        (found,) = self.one(program(4))
        found.basics()
        self.assertIsNone(found.second_handle_walk({}, None))


class UnderTheCollectionLogic(OnAMachine):
    """The facts collect() writes over OwnSource, for the shapes slice S6 lists."""

    def lines(self, records, kind):
        return [record for record in records if record["kind"] == kind]

    def test_handle_tables_at_levels_0_1_and_2(self):
        # One event at handle 0x10, and for levels 1 and 2 one at 0x1404 (in the sixth page of entries:
        # 0x1404 // 0x400 = 5), so that a directory with more than one page is walked.
        first, second = machine.new_object(0, 18), machine.new_object(1, 18)
        for levels in (0, 1, 2):
            with self.subTest(levels=levels):
                entries = {0x10: (first.header, 0x1F0003)}
                if levels:
                    entries[0x1404] = (second.header, 0x00100002)
                described = machine.Machine(programs=[program(4, table=machine.HandleTable(levels, entries))],
                                            objects=[first, second], types=machine.FULL_TYPES)
                handles = self.lines(self.records(described), "handle")
                expected = [{"kind": "handle", "pid": 4, "h": "0x10", "type": "Event",
                             "obj": "0x%x" % (first.header + 0x30), "access": "0x1f0003", "source": "raw"}]
                if levels:
                    expected.append({"kind": "handle", "pid": 4, "h": "0x1404", "type": "Event",
                                     "obj": "0x%x" % (second.header + 0x30), "access": "0x100002", "source": "raw"})
                self.assertEqual(handles, expected)

    def test_a_page_of_entries_not_in_the_capture(self):
        item = machine.new_object(0, 18)
        table = machine.HandleTable(1, {0x10: (item.header, 0x1F0003)}, missing=frozenset({1}))
        records = self.records(machine.Machine(programs=[program(4, table=table)], objects=[item],
                                               types=machine.FULL_TYPES))
        (note,) = self.lines(records, "handle_page_unreadable")
        self.assertEqual(note["level"], 0)
        self.assertEqual(len(self.lines(records, "handle")), 1)
        self.assertEqual(self.lines(records, "inventory")[0]["pages_unreadable"], 1)

    def test_the_type_byte_with_a_cookie(self):
        # The header stores index ^ cookie ^ bits 8-15 of its address. Read with the cookie, the type is right;
        # the same machine with no cookie stores, and reads, the plain index.
        item = machine.new_object(3, 20)
        for cookie in (0xA7, 0x01, None):
            with self.subTest(cookie=cookie):
                described = machine.Machine(programs=[program(4, table=machine.HandleTable(0, {8: (item.header, 1)}))],
                                            objects=[item], types=machine.FULL_TYPES, cookie=cookie)
                records = self.records(described)
                self.assertEqual([line["type"] for line in self.lines(records, "handle")], ["IoCompletion"])
                self.assertEqual(records[0]["cookie_found"], cookie is not None)
                self.assertEqual(records[0]["types_known"], 46)

    def test_an_ended_program_a_null_pointer_alone_and_a_record_that_cannot_be_read(self):
        described = machine.Machine(programs=[program(4), program(8, table=None), program(12, unreadable="record"),
                                              machine.ended(16)], types=machine.FULL_TYPES)
        records = self.records(described)
        made = machine.kernel_pages(described)
        errors = self.lines(records, "handle_error")
        self.assertEqual(errors[0], {"kind": "handle_error", "pid": 8, "error": "handle table not read: "
                                     + own_source.NULL_TABLE % ("not set", "1")})
        place = made.eprocess[2]
        self.assertEqual(errors[1], {"kind": "handle_error", "pid": None, "eprocess": "0x%x" % place,
                                     "error": "process not read, its handles are missing: not in the capture: "
                                              "_EPROCESS.UniqueProcessId at 0x%x"
                                              % (place + machine.offset("_EPROCESS", "UniqueProcessId"))})
        self.assertEqual(len(errors), 2)                            # none for the program that has ended
        self.assertEqual([(line["pid"], line["exited"]) for line in self.lines(records, "proc")],
                         [(4, False), (8, False), (16, True)])
        inventory = self.lines(records, "inventory")[0]
        self.assertEqual((inventory["tables_not_read"], inventory["processes_unreadable"],
                          inventory["programs_ended"], inventory["complete"]), (1, 1, 1, False))

    def test_an_ended_program_alone_leaves_the_count_complete(self):
        records = self.records(machine.Machine(programs=[program(4), machine.ended(8)], types=machine.FULL_TYPES))
        self.assertEqual(self.lines(records, "handle_error"), [])
        inventory = self.lines(records, "inventory")[0]
        self.assertEqual((inventory["programs_ended"], inventory.get("tables_not_read"), inventory["complete"]),
                         (1, None, True))

    def test_the_program_side_is_read(self):
        # capture()'s scene: twelve waits, each packet carrying two pointers into the heap (24 windows), four
        # regions, ntdll.dll's identity, and no line saying the program side was not read.
        records = self.records(machine.waits_scene())
        for kind in ("reader_note", "vad_error", "umem_error", "window_not_read"):
            self.assertEqual(self.lines(records, kind), [], kind)
        self.assertEqual(len(self.lines(records, "umem")), 24)
        self.assertEqual(len(self.lines(records, "vad")), 4)
        self.assertEqual(records[0]["ntdll"]["state"], "read")
        self.assertEqual(records[0]["handle_source"], "raw table walk, no second walk")
        self.assertEqual(self.lines(records, "inventory")[0]["crosscheck_unavailable"], 1)


class TheProgramSide(OnAMachine):
    """OwnProcess's program side: the program's own memory, its regions and the identity of a program file
    mapped in it; with the cases slice S7 lists (design/OWN-READER.md, section 4). Expected values are worked
    out from each description."""

    def lines(self, records, kind, pid=None):
        return [r for r in records if r["kind"] == kind and (pid is None or r["pid"] == pid)]

    def only(self, described, **options):
        """The one program of a description, as OwnSource gives it, its basics read."""
        (found,) = [item for item in self.source(described, **options).processes()]
        found.basics()
        return found

    # ---- memory --------------------------------------------------------------------------------------------

    def test_the_programs_memory_is_read_through_its_own_page_tables(self):
        found = self.only(machine.waits_scene())
        memory = found.memory()
        # The first wait's record names kernel32.dll + 0x1000 at +0x50, and its argument 0xC0FFEE00.
        self.assertEqual(struct.unpack("<QQ", memory.read(machine.wait_record(0) + 0x50, 16)),
                         (machine.K32 + 0x1000, 0xC0FFEE00))
        # ntdll.dll's header is there too, and the kernel half is the kernel's.
        self.assertEqual(memory.read(machine.NTDLL, 2), b"MZ")
        self.assertEqual(memory.read(0xFFFFF80000000000, 2), b"MZ")
        with self.assertRaises(NotInCapture):
            memory.read(machine.HEAP + 0x500000, 8)                    # a page no one has

    def test_each_call_opens_the_memory_anew(self):
        found = self.only(machine.waits_scene())
        self.assertIsNot(found.memory(), found.memory())

    def test_a_page_table_base_with_flag_bits_reads_the_same(self):
        # The low 12 bits of a page-table base are not address bits: they are cleared.
        described = machine.waits_scene()
        made = machine.kernel_pages(described)
        where = made.eprocess[0] + machine.offset("_EPROCESS", "Pcb.DirectoryTableBase")
        described.extra[where] = struct.pack("<Q", machine.program_top(0) | 0x2)
        found = self.only(described)
        self.assertEqual(found.memory().read(machine.NTDLL, 2), b"MZ")

    def test_a_page_table_base_of_0_is_not_opened(self):
        described = machine.waits_scene()
        described.programs[0].memory_opens = False
        found = self.only(described)
        with self.assertRaises(NotInCapture) as caught:
            found.memory()
        self.assertIn("page-table base", caught.exception.text)
        self.assertIn("is 0", caught.exception.text)

    def test_a_page_table_base_with_no_address_bits_set_is_not_opened(self):
        # Only bits 12 to 51 of a page-table base are address bits (Intel SDM Vol. 3A, 4.5, CR3). A base whose
        # only set bits lie outside them names physical page 0, the same as a base of 0, and is refused the same.
        made = machine.kernel_pages(machine.waits_scene())
        where = made.eprocess[0] + machine.offset("_EPROCESS", "Pcb.DirectoryTableBase")
        for value in (0x8000000000000000, 0xFFF0000000000FFF, 0x0010000000000000):
            with self.subTest(base=hex(value)):
                described = machine.waits_scene()
                described.extra[where] = struct.pack("<Q", value)
                found = self.only(described)
                with self.assertRaises(NotInCapture) as caught:
                    found.memory()
                self.assertIn("is 0", caught.exception.text)

    def test_a_page_table_base_with_bits_above_the_address_reads_the_same(self):
        # The other way: bits above bit 51 are not address bits, so a real table with them set reads as before.
        described = machine.waits_scene()
        made = machine.kernel_pages(described)
        where = made.eprocess[0] + machine.offset("_EPROCESS", "Pcb.DirectoryTableBase")
        described.extra[where] = struct.pack("<Q", machine.program_top(0) | 0x8000000000000000)
        self.assertEqual(self.only(described).memory().read(machine.NTDLL, 2), b"MZ")

    def test_a_page_table_base_not_in_the_capture_is_not_opened(self):
        # A program whose record's number lies on a page the capture lacks: its page-table base lies there too.
        (found,) = list(self.source(machine.Machine(programs=[program(4, unreadable="record")])).processes())
        with self.assertRaises(NotInCapture) as caught:
            found.memory()
        self.assertTrue(caught.exception.text.startswith("not in the capture: _EPROCESS.Pcb.DirectoryTableBase at "),
                        caught.exception.text)

    def test_the_policy_must_be_a_page_policy(self):
        found = self.kernel(machine.Machine(programs=[program(4)]))
        with self.assertRaises(TypeError):
            OwnSource(found, self.physical, "VALID_ONLY")

    def test_a_shared_page_under_each_policy(self):
        # One page of a file, mapped straight in program 4 and through a prototype entry in program 8, and a
        # page of program 8 in transition. VALID_ONLY reads neither of program 8's; WITH_TRANSITION reads the
        # page in transition; WITH_TRANSITION_AND_PROTOTYPE reads both. Program 4 reads its page under each.
        shared, moving = bytes(range(256)) * 16, bytes(255 - i % 256 for i in range(machine.PAGE))
        at, later = 0x7FF400000000, machine.HEAP + 0x3000
        described = machine.Machine(programs=[
            program(4, shared={at: ("file", "valid")}),
            program(8, shared={at: ("file", "prototype")}, memory={later: moving}, transition=frozenset({later}))],
            shared={"file": shared})
        expected = {paging.VALID_ONLY: (False, False), paging.WITH_TRANSITION: (False, True),
                    paging.WITH_TRANSITION_AND_PROTOTYPE: (True, True)}
        for policy, (through_prototype, in_transition) in expected.items():
            with self.subTest(policy=policy):
                first, second = list(self.source(described, policy=policy).processes())
                self.assertEqual(first.memory().read(at, machine.PAGE), shared)
                for address, data, readable in ((at, shared, through_prototype), (later, moving, in_transition)):
                    if readable:
                        self.assertEqual(second.memory().read(address, machine.PAGE), data)
                    else:
                        with self.assertRaises(NotInCapture):
                            second.memory().read(address, machine.PAGE)

    # ---- regions ---------------------------------------------------------------------------------------------

    def seven(self):
        """Seven regions in address order, 1 to 7, each a page at n * 0x10000000: balanced, 4 is the root, 2
        and 6 below it, then 1, 3, 5 and 7 (tests/test_own_regions.py's tree, through the whole machine)."""
        regions = [machine.MadeRegion(n * 0x10000000, n * 0x10000000 + 0xFFF) for n in range(1, 8)]
        return machine.Machine(programs=[program(4, regions=machine.region_tree(regions))])

    def test_the_default_order_of_the_walk_is_parent_then_left_then_right_and_still_expected(self):
        found = self.only(self.seven())
        self.assertEqual([region.start() // 0x10000000 for region in found.regions()], [4, 2, 1, 3, 6, 5, 7])
        # The order is one named constant, marked EXPECTED (A34): lab round L3 held it on its 29 captures only.
        self.assertEqual(own_regions.WALK_ORDER, own_regions.PARENT_LEFT_RIGHT)
        with open(own_regions.__file__, encoding="utf-8") as stream:
            text = stream.read()
        self.assertIn("# EXPECTED, NOT KNOWN.", text[:text.index("\nWALK_ORDER = ")])

    def test_each_named_order_of_the_walk(self):
        # Worked out by hand on the tree of seven (see seven()).
        expected = {own_regions.PARENT_LEFT_RIGHT: [4, 2, 1, 3, 6, 5, 7],
                    own_regions.PARENT_RIGHT_LEFT: [4, 6, 7, 5, 2, 3, 1],
                    own_regions.LEVEL_FROM_LEFT: [4, 2, 6, 1, 3, 5, 7],
                    own_regions.LEVEL_FROM_RIGHT: [4, 6, 2, 7, 5, 3, 1]}
        described = self.seven()
        found = self.kernel(described)
        eprocess = machine.kernel_pages(described).eprocess[0]
        for order, starts in expected.items():
            with self.subTest(order=order):
                self.assertEqual([region.start() // 0x10000000
                                  for region in own_regions.regions(found, eprocess, order=order)], starts)

    def test_a_region_with_a_file_one_without_and_one_whose_name_cannot_be_read(self):
        regions = [machine.MadeRegion(0x10000000, 0x1000FFFF, "\\Windows\\System32\\made.dll"),
                   machine.MadeRegion(0x20000000, 0x2000FFFF),
                   machine.MadeRegion(0x30000000, 0x3000FFFF, "\\Windows\\System32\\lost.dll", name_in_capture=False)]
        found = self.only(machine.Machine(programs=[program(4, regions=machine.region_tree(regions))]))
        names = {region.start(): region.file_name() for region in found.regions()}
        self.assertEqual(names, {0x10000000: "\\Windows\\System32\\made.dll", 0x20000000: None, 0x30000000: None})

    def test_a_damaged_node_gives_one_vad_error_and_the_walk_goes_on(self):
        # Three regions: the middle one by address is the root; the damaged one is its left child (a leaf),
        # the right child is read after it.
        regions = [machine.MadeRegion(0x10000000, 0x10000FFF, damaged=True), machine.MadeRegion(0x20000000, 0x20000FFF),
                   machine.MadeRegion(0x30000000, 0x30000FFF)]
        records = self.records(machine.Machine(programs=[program(4, regions=machine.region_tree(regions))]))
        self.assertEqual([r["start"] for r in self.lines(records, "vad")], ["0x20000000", "0x30000000"])
        (error,) = self.lines(records, "vad_error")
        self.assertIn("is not in the capture; the regions below it are not listed", error["error"])

    def test_every_program_record_holds_the_kernels_true_count_of_its_regions(self):
        # The machine writes _EPROCESS.VadCount: 7 for the tree of seven, 0 for a program with no tree.
        described = self.seven()
        described.programs.append(program(8))
        made = self.source(described)
        layout_at = machine.offset("_EPROCESS", "VadCount")
        for eprocess, wanted in zip(machine.kernel_pages(described).eprocess, (7, 0)):
            self.assertEqual(struct.unpack("<Q", made.kernel_memory().read((eprocess | HIGH) + layout_at, 8))[0],
                             wanted)
        records = self.records(described)
        self.assertEqual(len(self.lines(records, "vad")), 7)
        self.assertEqual(self.lines(records, "vad_error"), [])

    def test_a_list_shorter_than_the_kernels_count_is_one_vad_error_that_says_so(self):
        described = self.seven()
        described.programs[0].region_count = 9
        records = self.records(described)
        self.assertEqual(len(self.lines(records, "vad")), 7)
        self.assertEqual([line["error"] for line in self.lines(records, "vad_error")],
                         ["the kernel counts 9 regions for this program and the walk listed 7; the list is not "
                          "whole"])

    def test_a_symbol_file_without_the_count_does_not_stop_the_run(self):
        described = self.seven()
        described.programs[0].region_count = 9
        records = self.records(described, symbols=machine.DictSymbols(missing=["_EPROCESS.VadCount"]))
        self.assertEqual(len(self.lines(records, "vad")), 7)
        self.assertEqual(self.lines(records, "vad_error"), [])

    def test_a_region_ends_on_the_last_byte_of_its_page(self):
        found = self.only(self.seven())
        self.assertEqual([region.end() % machine.PAGE for region in found.regions()], [machine.PAGE - 1] * 7)

    # ---- the identity of a program file -------------------------------------------------------------------

    def identity(self, described_file):
        described = machine.waits_scene()
        described.programs[0].files[machine.NTDLL] = described_file
        found = self.only(described)
        return found.module_identity(found.memory(), machine.NTDLL)

    def test_ntdlls_identity_from_its_mapped_image_upper_case_with_no_dashes(self):
        # NTDLL_IDENTITY's GUID fields: Data1 0x0F1E2D3C, Data2 0x4B5A, Data3 0x6978, then Data4's bytes.
        self.assertEqual(self.identity(machine.ProgramFile(identity=machine.NTDLL_IDENTITY)),
                         {"state": "read", "base": "0x7ff900000000", "pdb_guid": "0F1E2D3C4B5A69788796A5B4C3D2E1F0",
                          "pdb_age": 2, "pdb_name": "ntdll.pdb"})

    def test_a_32_bit_file_and_a_name_with_a_folder(self):
        guid = (0xA1B2C3D4, 0xE5F6, 0x0718, bytes.fromhex("293A4B5C6D7E8F90"))
        found = self.identity(machine.ProgramFile(identity=(guid, 7, "d:\\made\\wntdll.pdb"), bits=32))
        self.assertEqual((found["pdb_guid"], found["pdb_age"], found["pdb_name"]),
                         ("A1B2C3D4E5F60718293A4B5C6D7E8F90", 7, "d:\\made\\wntdll.pdb"))

    def test_an_identity_that_cannot_be_read_says_why_in_plain_words(self):
        # A file whose first page is missing; one with no debug directory (the header module_image writes
        # gives its optional header no size at all); one whose debug directory's page (0x6000, which holds its
        # CodeView record too) is missing.
        cases = {"its MS-DOS header is not in the capture": machine.ProgramFile(identity=machine.NTDLL_IDENTITY,
                                                                                 missing=frozenset({0})),
                 "it has no debug directory (its optional header is 0 bytes)": machine.ProgramFile(),
                 "its debug directory is not in the capture": machine.ProgramFile(identity=machine.NTDLL_IDENTITY,
                                                                                   missing=frozenset({0x6000}))}
        for why, described_file in cases.items():
            with self.subTest(why):
                found = self.identity(described_file)
                self.assertEqual(found["state"], "not_read")
                self.assertEqual(found["why"], "the program file at 0x7ff900000000: " + why)
                self.assertNotIn("pefile", found["why"])

    def test_a_file_said_to_lie_outside_the_program_half_is_not_read(self):
        # A region record gives the base. Program memory holds the kernel half too, so a forged record could
        # name the kernel's own image (at KERNEL_BASE, which holds a header and a debug record) as ntdll.dll:
        # its identity would then be the kernel's, given as ntdll's. A program file of the program lies in
        # the program half (addresses below 2**47), so a base outside it is refused before anything is read.
        found = self.only(machine.waits_scene())
        memory = found.memory()
        self.assertEqual(memory.read(machine.KERNEL_BASE, 2), b"MZ")            # the header is there to read
        for base in (machine.KERNEL_BASE, machine.KERNEL_BASE | HIGH, 1 << 47, 1 << 64):
            with self.subTest(base=hex(base)):
                self.assertEqual(found.module_identity(memory, base),
                                 {"state": "not_read", "why": "the program file at 0x%x: it is not in the program "
                                                              "half of memory" % base})
        # The other way: the last page of the program half is not refused for where it is (it holds nothing).
        last = (1 << 47) - machine.PAGE
        self.assertNotIn("program half", found.module_identity(memory, last)["why"])

    # ---- a 32-bit program -------------------------------------------------------------------------------------

    def test_a_32_bit_program_is_read_like_any_other_and_its_own_ntdll_is_not_the_machines(self):
        # Its regions: its 32-bit ntdll.dll (SysWOW64) first by address, then System32's.
        wow = (0x00112233, 0x4455, 0x6677, bytes.fromhex("8899AABBCCDDEEFF"))
        described = machine.waits_scene()
        described.programs[0].wow64 = True
        described.programs[0].files[0x77000000] = machine.ProgramFile(identity=(wow, 1, "wntdll.pdb"))
        described.programs[0].regions = machine.waits_regions([machine.MadeRegion(
            0x77000000, 0x770FFFFF, "\\Windows\\SysWOW64\\ntdll.dll", protection=machine.EXECUTE_WRITECOPY)])
        records = self.records(described)
        self.assertEqual([r["wow64"] for r in self.lines(records, "proc")], [True])
        self.assertEqual((records[0]["ntdll"]["base"], records[0]["ntdll"]["pdb_name"]), ("0x7ff900000000", "ntdll.pdb"))
        self.assertEqual(len(self.lines(records, "umem")), 24)
        self.assertEqual(len(self.lines(records, "vad")), 5)


class Asking(machine.DictSymbols):
    """The made-up symbols, keeping a list of every name asked for."""

    def __init__(self):
        super().__init__()
        self.asked = set()

    def structure(self, name):
        size, offset_of = super().structure(name)

        def asked_for(path):
            self.asked.add(("member", name, path))
            return offset_of(path)
        self.asked.add(("record", name, None))
        return size, asked_for

    def bitfield(self, record, member):
        self.asked.add(("bitfield", record, member))
        return super().bitfield(record, member)

    def rva(self, name):
        self.asked.add(("symbol", name, None))
        return super().rva(name)


class TheNamesAskedFor(OnAMachine):
    """Every name the own reader asks the symbols for in a whole run, with a program that has ended among the
    programs, is in the needs table (tpwaits/own/needs.py); a name read only when the symbols hold it is in its
    OPTIONAL part, which the check at the start never asks."""

    def test_every_name_asked_for_is_in_the_needs_table(self):
        asking = Asking()
        described = machine.waits_scene(timer=True)
        described.programs.append(machine.ended(machine.WAITS_PID + 400))
        records = collect.collect(self.source(described, symbols=asking), "paused")
        self.assertEqual([line["pid"] for line in records if line["kind"] == "proc" and line["exited"]],
                         [machine.WAITS_PID + 400])
        self.assertIn(("member", "_EPROCESS", "ExitTime"), asking.asked)
        self.assertIn(("member", "_EPROCESS", "ActiveThreads"), asking.asked)
        for kind, record, path in sorted(asking.asked, key=str):
            with self.subTest(kind=kind, record=record, path=path):
                if kind == "symbol":
                    self.assertIn(record, own_needs.SYMBOLS)
                elif kind == "record":
                    self.assertTrue(record in own_needs.NEEDS or record in own_needs.BITFIELDS)
                elif kind == "member":
                    # The made-up symbols look a bit field up through structure() (machine.DictSymbols.bitfield),
                    # so Asking also lists each bit field as a member.
                    self.assertIn(path, own_needs.NEEDS.get(record, []) + own_needs.OPTIONAL.get(record, [])
                                  + own_needs.BITFIELDS.get(record, []))
                else:
                    self.assertIn(path, own_needs.BITFIELDS.get(record, []))

    def test_the_two_names_are_optional_and_not_checked(self):
        for name in ("ExitTime", "ActiveThreads"):
            self.assertIn(name, own_needs.OPTIONAL["_EPROCESS"])
            self.assertNotIn(name, own_needs.NEEDS["_EPROCESS"])


class TheRealSymbolFiles(OnAMachine):
    """Everything OwnSource and objects.py asked a made-up symbol file for, in a whole run, is in both of
    Microsoft's kernel symbol files. Numbers are compared with nothing and nothing is printed."""

    def real(self, name):
        for base in (os.environ.get("TPWAITS_TEST_SYMBOLS"), os.path.join(ROOT, "symbols")):
            if base and os.path.isfile(os.path.join(base, "ntkrnlmp.pdb", name, "ntkrnlmp.pdb")):
                return pdb.read_pdb(os.path.join(base, "ntkrnlmp.pdb", name, "ntkrnlmp.pdb"))
        self.skipTest("the real symbol file %s is not here (set TPWAITS_TEST_SYMBOLS to the folder that holds "
                      "ntkrnlmp.pdb/)" % name)

    def test_every_name_asked_for_is_in_both_real_files(self):
        asking = Asking()
        described = machine.waits_scene(timer=True)
        described.objects.append(machine.new_object(0, 18, name="\\X", optional=machine.CREATOR_INFO))
        # A program that has ended, so that the two optional names it is read by are asked for too (A107).
        described.programs.append(machine.ended(machine.WAITS_PID + 400))
        collect.collect(self.source(described, symbols=asking), "paused")
        self.assertIn(("member", "_EPROCESS", "ActiveProcessLinks"), asking.asked)
        self.assertIn(("member", "_EPROCESS", "ExitTime"), asking.asked)
        for build, name in REAL.items():
            symbols = self.real(name)
            for kind, record, path in sorted(asking.asked, key=str):
                with self.subTest(build=build, kind=kind, record=record, path=path):
                    if kind == "symbol":
                        symbols.rva(record)
                    elif kind == "record":
                        symbols.structure(record)
                    elif kind == "member":
                        symbols.structure(record)[1](path)
                    else:
                        symbols.bitfield(record, path)


if __name__ == "__main__":
    unittest.main()
