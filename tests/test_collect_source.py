#!/usr/bin/env python3
"""The collection logic (tpwaits/collect.py) over a tiny hand-made source. Run: python3 -I tests/test_collect_source.py

WHY THIS EXISTS
    tpwaits/collect.py talks only to the contract of tpwaits/source.py. These tests show that the contract is
    enough on its own: the source below is written here from the contract's own words, shares nothing with the
    stand-ins for Volatility in tests/test_plugin.py, and imports nothing from Volatility. For each guarded
    group of the contract (design/OWN-READER.md, section 3 and A18) a failure gives exactly the facts the plan
    says. Every expected value is worked out by hand from the made-up machine below, never copied from a run.

    The last tests check that collect.py and source.py import no Volatility module, in a fresh Python process
    in which no Volatility module can be imported at all.
"""
import os
import struct
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tpwaits import __version__, collect, source          # noqa: E402
from tpwaits.facts import FactsError                       # noqa: E402

# ---- the made-up machine ---------------------------------------------------------------------------------
# One program, number 4, named made.exe. Its handle table is one page of 256 slots (a table of level 0). By
# default every slot is free; a test can put one wait packet in slot 1. The kernel's symbols give the three
# records collect() asks for; their numbers are made up for this file.

LAYOUTS = {"_KWAIT_BLOCK": (0x30, {"WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11, "WaitKey": 0x12,
                                   "NotificationQueue": 0x18, "Object": 0x20}),
           "_DISPATCHER_HEADER": (0x18, {"SignalState": 0x4, "WaitListHead": 0x8}),
           "_OBJECT_HEADER": (0x38, {"TypeIndex": 0x18, "Body": 0x30})}
PACKET_TYPE_INDEX = 38
TYPE_MAP = {PACKET_TYPE_INDEX: "WaitCompletionPacket", 18: "Event"}
PID, NAME, EPROCESS = 4, "made.exe", 0xD88100F00004
TABLE = 0xD88100001000                      # the handle table's one page (TableCode: level 0, so no low bits)
PACKET_HEADER = 0xD8812B000000              # the wait packet's object header, when a test puts one in slot 1
PACKET_BODY = PACKET_HEADER + 0x30          # its body: the header's "Body" offset further on
USER_POINTER = 0x10000000                   # the program address the packet carries, at body + 0x40
ACCESS = 0x1F0003                           # the access a handle grants, as its entry's second word holds it
NTDLL, HEAP = 0x7FF900000000, 0x1F000000000
NTDLL_FILE = "\\Windows\\System32\\ntdll.dll"
BUILD_LAB, BUILD_NUMBER = 0xFFFFF80000C00000, 0xFFFFF80000C00100
HANDLE_SOURCE = "a hand-made source for tests"
LAYER_MASK = 0xFFFFFFFFFFFF
NTDLL_IDENTITY = {"state": "read", "base": hex(NTDLL), "pdb_guid": "AB" * 16, "pdb_age": 1, "pdb_name": "ntdll.pdb"}


class Fault(Exception):
    """A failure of the made-up reader that is not "not in the capture"."""


class Pages(source.Memory):
    """Memory held as pieces by address. Whole or nothing, as the contract says."""

    def __init__(self, pieces=None):
        self.pieces = dict(pieces or {})

    def read(self, address, length):
        for start, data in self.pieces.items():
            if start <= address and address + length <= start + len(data):
                return data[address - start:address - start + length]
        raise source.NotInCapture()


class Area(source.Region):
    """One made-up region. code is what the made-up code_reader answers for it."""

    def __init__(self, start, end, name, private, code=False, fails=None):
        """fails: an exception that start() raises."""
        self._start, self._end, self._name, self._private, self.code, self._fails = start, end, name, private, code, fails

    def start(self):
        if self._fails is not None:
            raise self._fails
        return self._start

    def end(self):
        return self._end

    def file_name(self):
        return self._name

    def private(self):
        return self._private


def default_regions():
    """The program maps ntdll.dll (code) and has one private heap (no code)."""
    return [Area(NTDLL, NTDLL + 0xFFFFF, NTDLL_FILE, False, code=True), Area(HEAP, HEAP + 0xFFFFF, None, True)]


class Program(source.Process):
    """The one program. fails: {method name: the exception it raises}. walk: what second_handle_walk gives."""

    def __init__(self, fails=None, exited=False, regions=None, walk=None):
        self.fails, self._exited, self.walk = dict(fails or {}), exited, walk
        self._regions = default_regions() if regions is None else regions
        self.memory_given, self.memory_asked, self.identity_asked = Pages(), 0, []

    def _maybe_fail(self, name):
        if name in self.fails:
            raise self.fails[name]

    def basics(self):
        self._maybe_fail("basics")
        return PID, NAME

    def address(self):
        self._maybe_fail("address")
        return EPROCESS

    def exited(self):
        return self._exited

    def is_wow64(self):
        self._maybe_fail("is_wow64")
        return False

    def table_code(self):
        self._maybe_fail("table_code")
        return TABLE | 0xFFFF000000000000          # in memory a kernel pointer carries its top bits

    def second_handle_walk(self, type_map, cookie):
        return self.walk() if self.walk is not None else None

    def memory(self):
        self.memory_asked += 1
        self._maybe_fail("memory")
        return self.memory_given

    def regions(self):
        self._maybe_fail("regions")
        return self._regions

    def module_identity(self, memory, base):
        self.identity_asked.append((memory, base))
        self._maybe_fail("module_identity")
        return dict(NTDLL_IDENTITY)


class Machine(source.Source):
    """The made-up machine. packet: put the wait packet in slot 1. symbols_fail: the record whose layout
    cannot be read. code: False for a source that cannot tell which regions hold code."""

    handle_source = HANDLE_SOURCE
    layer_address_mask = LAYER_MASK

    def __init__(self, program=None, packet=False, symbols_fail=None, variables=True, code=True, cookie=None):
        self.program = program or Program()
        self.symbols_fail, self.variables, self.code, self._cookie = symbols_fail, variables, code, cookie
        table = bytearray(0x1000)
        pieces = {}
        if packet:
            # One handle-table entry: the header address, moved up 16 bits as Windows keeps it (the decode
            # takes bits 20 and up back down to bit 4), and the "in use" bit. Then the granted access.
            struct.pack_into("<QQ", table, 1 * 16, (PACKET_HEADER << 16) | 1, ACCESS)
            header = bytearray(0x30 + 0x100)
            header[0x18] = PACKET_TYPE_INDEX               # no cookie: the stored type byte is the index
            struct.pack_into("<Q", header, 0x30 + 0x40, USER_POINTER)
            pieces[PACKET_HEADER] = bytes(header)
        pieces[TABLE] = bytes(table)
        build = bytearray(0x200)
        build[:16] = b"99999.1.made\0up\0"
        struct.pack_into("<I", build, BUILD_NUMBER - BUILD_LAB, 0x0001_2710)     # flags above the low 16 bits
        pieces[BUILD_LAB] = bytes(build)
        self.memory = Pages(pieces)

    def kernel_memory(self):
        return self.memory

    def structure(self, name):
        if name == self.symbols_fail:
            raise KeyError(name)
        size, members = LAYOUTS[name]
        return size, members.__getitem__

    def symbol_identity(self):
        return {"pdb_guid": "CD" * 16, "pdb_age": 1, "pe_version_string": None}

    def symbol_address(self, name):
        if not self.variables:
            raise Fault("no kernel variables")
        return {"NtBuildLab": BUILD_LAB, "NtBuildNumber": BUILD_NUMBER}[name]

    def type_map(self):
        return dict(TYPE_MAP)

    def cookie(self):
        return self._cookie

    def processes(self):
        return iter([self.program])

    def object_name(self, header, token):
        return None

    def code_reader(self):
        return (lambda region: region.code) if self.code else None


def run(machine=None):
    """The facts collect() gives for `machine` (by default the plain made-up machine), taken while paused."""
    return collect.collect(machine or Machine(), "paused")


def of_kind(records, kind):
    """Every line of one kind, in order."""
    return [record for record in records if record["kind"] == kind]


def one(records, kind):
    """The one line of a kind; fails the test when there is not exactly one."""
    found = of_kind(records, kind)
    if len(found) != 1:
        raise AssertionError("%d lines of kind %s" % (len(found), kind))
    return found[0]


# ---- what a whole program gives -----------------------------------------------------------------------------

# The inventory of one empty table of one page, read by the reader's own walk, with no second walk: 256 slots,
# all free, nothing typed or untyped, the cross-check counted as unavailable. Nothing makes it incomplete.
EMPTY_TABLE_INVENTORY = {"kind": "inventory", "tables_read": 1, "slots": 256, "in_use": 0, "free": 256,
                         "pages_unreadable": 0, "handles": 0, "untyped": 0, "crosscheck_agree": 0,
                         "crosscheck_not_yielded": 0, "crosscheck_yielded_untyped": 0, "crosscheck_differs": 0,
                         "crosscheck_volatility_only": 0, "crosscheck_unavailable": 1, "processes": 1,
                         "complete": True}


class AWholeProgram(unittest.TestCase):
    def test_every_line_is_the_one_worked_out_by_hand(self):
        records = run()
        meta = {"kind": "meta", "format": 4, "reader": "tpwaits " + __version__, "address_mask": "0xffffffffffff",
                "layer_address_mask": "0xffffffffffff",
                # The build text ends at its first NUL. The number is the low 16 bits of 0x00012710: 10000.
                "build": {"pdb_guid": "CD" * 16, "pdb_age": 1, "pe_version_string": None,
                          "nt_build_lab": "99999.1.made", "nt_build_number": 10000},
                "offsets": {"kwait_block": {"size": 0x30, "source": "symbols", "WaitListEntry": 0x0, "WaitType": 0x10,
                                            "BlockState": 0x11, "WaitKey": 0x12, "NotificationQueue": 0x18,
                                            "Object": 0x20},
                            "dispatcher_header": {"size": 0x18, "source": "symbols", "SignalState": 0x4,
                                                  "WaitListHead": 0x8},
                            "object_header": {"size": 0x38, "source": "symbols", "TypeIndex": 0x18, "Body": 0x30}},
                "user_window": 0x300, "handle_source": HANDLE_SOURCE, "types_known": 2, "cookie_found": False,
                "capture_taken": "paused",
                "interrupt_time": None, "system_time": None,            # the shared page is not in this memory
                "ntdll": NTDLL_IDENTITY}
        expected = [meta,
                    {"kind": "proc", "pid": PID, "name": NAME, "eprocess": hex(EPROCESS), "wow64": False,
                     "exited": False},
                    EMPTY_TABLE_INVENTORY,
                    {"kind": "vad", "pid": PID, "start": hex(NTDLL), "end": hex(NTDLL + 0xFFFFF), "file": NTDLL_FILE,
                     "private": False, "code": True},
                    {"kind": "vad", "pid": PID, "start": hex(HEAP), "end": hex(HEAP + 0xFFFFF), "file": None,
                     "private": True, "code": False},
                    {"kind": "end", "records": {"meta": 1, "proc": 1, "inventory": 1, "vad": 2}}]
        self.assertEqual(records, expected)

    def test_ntdlls_identity_is_read_through_the_memory_collect_opened(self):
        """Plan A18: memory() is asked once, and module_identity is handed that same Memory and ntdll's base."""
        machine = Machine()
        run(machine)
        program = machine.program
        self.assertEqual(program.memory_asked, 1)
        self.assertEqual(len(program.identity_asked), 1)
        self.assertIs(program.identity_asked[0][0], program.memory_given)
        self.assertEqual(program.identity_asked[0][1], NTDLL)

    def test_a_packet_gives_its_handle_its_bytes_and_the_window_around_its_pointer(self):
        machine = Machine(packet=True)
        window = bytearray(0x600)
        window[0x300:0x308] = b"made up!"
        machine.program.memory_given.pieces[USER_POINTER - 0x300] = bytes(window)
        records = run(machine)
        self.assertEqual(one(records, "handle"), {"kind": "handle", "pid": PID, "h": "0x4",
                                                  "type": "WaitCompletionPacket", "obj": hex(PACKET_BODY),
                                                  "access": hex(ACCESS), "source": "raw"})
        packet = one(records, "packet")
        self.assertEqual((packet["obj"], packet["read"]), (hex(PACKET_BODY), 0x100))
        umem = one(records, "umem")
        self.assertEqual((umem["addr"], umem["holes"], bytes.fromhex(umem["hex"])), (hex(USER_POINTER - 0x300), [],
                                                                                    bytes(window)))


# ---- each guarded group, failing ------------------------------------------------------------------------

class TheFirstRead(unittest.TestCase):
    """Number, name and handle-table pointer: one guarded group (plan A18)."""

    def test_not_in_the_capture_gives_the_process_not_read_line_with_the_readers_own_text(self):
        program = Program(fails={"basics": source.NotInCapture(text="not in the capture: _EPROCESS.ObjectTable")})
        records = run(Machine(program))
        self.assertEqual(of_kind(records, "proc"), [])
        self.assertEqual(one(records, "handle_error"), {
            "kind": "handle_error", "pid": None, "eprocess": hex(EPROCESS),
            "error": "process not read, its handles are missing: not in the capture: _EPROCESS.ObjectTable"})
        inventory = one(records, "inventory")
        self.assertEqual((inventory["processes"], inventory["processes_unreadable"], inventory["complete"]),
                         (0, 1, False))
        self.assertEqual((of_kind(records, "vad"), program.memory_asked), ([], 0))    # nothing more is read

    def test_without_a_text_the_error_is_written_as_its_repr(self):
        program = Program(fails={"basics": source.NotInCapture()})
        error = one(run(Machine(program)), "handle_error")["error"]
        self.assertEqual(error, "process not read, its handles are missing: NotInCapture('not in the capture')")

    def test_an_address_that_cannot_be_read_on_that_path_is_null(self):
        program = Program(fails={"basics": source.NotInCapture(text="lost"), "address": Fault("no address")})
        self.assertIsNone(one(run(Machine(program)), "handle_error")["eprocess"])

    def test_any_other_failure_is_raised_and_not_hidden(self):
        program = Program(fails={"basics": Fault("a fault in the reader")})
        with self.assertRaises(Fault):
            run(Machine(program))


class TheOtherProgramReads(unittest.TestCase):
    def test_a_handle_table_not_read_gives_its_line_with_the_errors_text(self):
        for failure, text in ((Fault("odd"), "Fault('odd')"),
                              (source.NotInCapture(text="not in the capture: _HANDLE_TABLE.TableCode at 0x10"),
                               "not in the capture: _HANDLE_TABLE.TableCode at 0x10")):
            records = run(Machine(Program(fails={"table_code": failure})))
            self.assertEqual(one(records, "proc")["pid"], PID)
            self.assertEqual(one(records, "handle_error"),
                             {"kind": "handle_error", "pid": PID, "error": "handle table not read: " + text})
            inventory = one(records, "inventory")
            self.assertEqual((inventory["tables_not_read"], inventory["complete"]), (1, False))
            self.assertNotIn("slots", inventory)                     # the table was not walked

    def test_a_32_bit_flag_that_cannot_be_read_is_null_and_an_exited_program_says_so(self):
        records = run(Machine(Program(fails={"is_wow64": Fault("flag")}, exited=True)))
        line = one(records, "proc")
        self.assertEqual((line["wow64"], line["exited"]), (None, True))

    def test_a_second_walk_that_fails_part_way_leaves_its_error_and_no_cross_check(self):
        def walk():
            yield None
            raise source.NotInCapture(text="not in the capture: a page of the table")
        records = run(Machine(Program(walk=walk)))
        self.assertEqual(one(records, "crosscheck_error"),
                         {"kind": "crosscheck_error", "pid": PID, "error": "not in the capture: a page of the table"})
        self.assertEqual(one(records, "inventory")["crosscheck_unavailable"], 1)

    def test_a_second_walk_with_one_unreadable_entry_counts_it_and_checks_the_rest(self):
        records = run(Machine(Program(walk=lambda: iter([None]))))
        inventory = one(records, "inventory")
        self.assertEqual((inventory["crosscheck_entry_unreadable"], inventory["crosscheck_unavailable"]), (1, 0))
        self.assertEqual(of_kind(records, "crosscheck_error"), [])


class AProgramThatHasEnded(unittest.TestCase):
    """Rule A109: a program whose record shows it has ended (Process.exited() True) has its proc line, no
    handle_error line, and is counted under programs_ended, not under tables_not_read."""

    def test_an_ended_program_is_counted_apart_and_the_count_stays_complete(self):
        # Its table_code() would fail: an ended program has no handle table, and it must not be asked.
        program = Program(exited=True, fails={"table_code": Fault("an ended program's table was asked for")})
        records = run(Machine(program))
        self.assertEqual(one(records, "proc"), {"kind": "proc", "pid": PID, "name": NAME, "eprocess": hex(EPROCESS),
                                                "wow64": False, "exited": True})
        self.assertEqual(of_kind(records, "handle_error"), [])
        # Worked out by hand: no table was read, so the inventory holds only the count of ended programs, the
        # count of programs, and "complete", which nothing makes false.
        self.assertEqual(one(records, "inventory"), {"kind": "inventory", "programs_ended": 1, "processes": 1,
                                                     "complete": True})
        # Its regions are still listed, as for any program read (nothing about them changed).
        self.assertEqual(len(of_kind(records, "vad")), 2)
        self.assertEqual(records[-1]["records"], {"meta": 1, "proc": 1, "inventory": 1, "vad": 2})

    def test_a_null_pointer_without_the_proof_is_a_table_not_read(self):
        text = "the handle-table pointer is null, and nothing more was read"
        program = Program(exited=False, fails={"table_code": source.NotInCapture(text=text)})
        records = run(Machine(program))
        self.assertFalse(one(records, "proc")["exited"])
        self.assertEqual(one(records, "handle_error"),
                         {"kind": "handle_error", "pid": PID, "error": "handle table not read: " + text})
        inventory = one(records, "inventory")
        self.assertEqual((inventory["tables_not_read"], inventory["complete"]), (1, False))
        self.assertNotIn("programs_ended", inventory)

    def test_with_no_ended_program_the_inventory_has_no_such_key(self):
        self.assertNotIn("programs_ended", one(run(), "inventory"))


class TheProgramsMemory(unittest.TestCase):
    def test_memory_that_cannot_be_opened_for_a_window_gives_its_error_and_a_line_per_window(self):
        """Opened first for the window, then again for ntdll.dll: both fail, and each says so."""
        program = Program(fails={"memory": Fault("no memory")})
        records = run(Machine(program, packet=True))
        self.assertEqual(one(records, "umem_error"), {"kind": "umem_error", "pid": PID, "error": "Fault('no memory')"})
        self.assertEqual(one(records, "window_not_read"),
                         {"kind": "window_not_read", "pid": PID, "addr": hex(USER_POINTER - 0x300),
                          "why": "the program's memory could not be opened"})
        self.assertEqual(records[0]["ntdll"], {"state": "not_read", "why": "Fault('no memory')"})
        self.assertEqual((program.memory_asked, program.identity_asked), (2, []))

    def test_memory_first_opened_for_ntdll_that_fails_leaves_ntdll_not_read_with_the_text(self):
        program = Program(fails={"memory": source.NotInCapture(text="not in the capture: _KPROCESS.DirectoryTableBase")})
        records = run(Machine(program))
        self.assertEqual(records[0]["ntdll"],
                         {"state": "not_read", "why": "not in the capture: _KPROCESS.DirectoryTableBase"})
        self.assertEqual(of_kind(records, "umem_error"), [])               # no window was wanted
        self.assertEqual(program.identity_asked, [])

    def test_an_identity_read_that_fails_leaves_ntdll_not_read_with_the_text_and_the_regions_written(self):
        """The contract (Process.module_identity) says a failure there gives "not_read" with the error's text,
        as a failure to open the memory does: both sit in the same guarded group."""
        program = Program(fails={"module_identity": Fault("x")})
        records = run(Machine(program))
        self.assertEqual(records[0]["ntdll"], {"state": "not_read", "why": "Fault('x')"})
        self.assertEqual([line["start"] for line in of_kind(records, "vad")], [hex(NTDLL), hex(HEAP)])
        self.assertEqual(len(program.identity_asked), 1)

    def test_a_memory_that_counts_as_false_is_still_used_to_name_functions(self):
        """The contract asks nothing of a Memory's truth value. One that says it is empty (len 0) is still
        open: step 5 reads ntdll.dll's export list through it. That list is not in this memory, so the line
        says so, and that one view was tried. Read as "not opened", the line would say no program could be
        opened, with 0 tried."""
        class EmptyLooking(Pages):
            def __len__(self):
                return 0
        machine = Machine(packet=True)
        program = machine.program
        program.memory_given = EmptyLooking()
        self.assertFalse(program.memory_given)
        window = bytearray(0x600)
        struct.pack_into("<Q", window, 0x300, NTDLL + 0x1000)       # a pointer into ntdll.dll, at the packet's pointer
        program.memory_given.pieces[USER_POINTER - 0x300] = bytes(window)
        records = run(machine)
        self.assertEqual(one(records, "exports_not_read"),
                         {"kind": "exports_not_read", "pid": PID, "file": NTDLL_FILE, "base": hex(NTDLL),
                          "why": "the start of its mapping is not in the capture", "tried": 1})
        self.assertEqual(program.memory_asked, 1)                    # opened once, in step 4, and kept


class OnlyNotInCaptureMeansNotInTheCapture(unittest.TestCase):
    """The small readers turn NotInCapture, and nothing else, into "not read". Any other failure is a fault in
    the reader and goes through as it is, so it is never written down as memory missing from the capture."""

    class Broken(source.Memory):
        """A Memory whose every read fails with a fault that is not "not in the capture"."""

        def read(self, address, length):
            raise Fault("a fault in the reader")

    def test_read_or_none_gives_none_only_for_not_in_the_capture(self):
        self.assertIsNone(collect.read_or_none(Pages(), 0, 8))
        with self.assertRaises(Fault):
            collect.read_or_none(self.Broken(), 0, 8)

    def test_read_window_makes_a_hole_only_for_not_in_the_capture(self):
        self.assertEqual(collect.read_window(Pages(), 0x1000, 0x1010), (bytes(0x10), [[0, 0x10]]))
        with self.assertRaises(Fault):
            collect.read_window(self.Broken(), 0x1000, 0x1010)

    def test_a_list_of_regions_that_cannot_be_read_gives_one_line(self):
        records = run(Machine(Program(fails={"regions": Fault("no tree")})))
        self.assertEqual(one(records, "vad_error"), {"kind": "vad_error", "pid": PID, "error": "Fault('no tree')"})
        self.assertEqual(of_kind(records, "vad"), [])

    def test_one_region_that_cannot_be_read_does_not_lose_the_next(self):
        regions = [Area(0x30000000000, 0x300000FFFFF, None, False, fails=source.NotInCapture(text="lost region")),
                   Area(HEAP, HEAP + 0xFFFFF, None, True)]
        records = run(Machine(Program(regions=regions)))
        self.assertEqual(one(records, "vad_error"), {"kind": "vad_error", "pid": PID, "error": "lost region"})
        self.assertEqual([line["start"] for line in of_kind(records, "vad")], [hex(HEAP)])

    def test_a_source_that_cannot_tell_code_leaves_one_note_and_no_answers(self):
        records = run(Machine(code=False))
        self.assertEqual([line["note"] for line in of_kind(records, "reader_note")],
                         ["region protections were not read: no hint about which memory may hold code"])
        self.assertEqual({line["code"] for line in of_kind(records, "vad")}, {None})

    def test_a_code_answer_that_fails_for_one_region_is_null_for_that_region(self):
        class Odd(Area):
            @property
            def code(self):
                raise Fault("no protection")

            @code.setter
            def code(self, value):
                pass
        regions = [Odd(HEAP, HEAP + 0xFFFFF, None, True), Area(NTDLL, NTDLL + 0xFFFFF, NTDLL_FILE, False, code=True)]
        records = run(Machine(Program(regions=regions)))
        self.assertEqual([line["code"] for line in of_kind(records, "vad")], [None, True])


class TheKernel(unittest.TestCase):
    def test_a_record_the_symbols_do_not_describe_stops_the_reader_with_the_fixed_beginning(self):
        """Plan A26: the beginning is today's; the part in brackets is the reader's own."""
        with self.assertRaises(collect.ReaderStop) as stop:
            run(Machine(symbols_fail="_DISPATCHER_HEADER"))
        self.assertEqual(str(stop.exception),
                         "the kernel symbols for this capture do not describe _DISPATCHER_HEADER (KeyError('_DISPATCHER_HEADER'))")

    def test_kernel_variables_that_cannot_be_found_give_null_build_values(self):
        build = run(Machine(variables=False))[0]["build"]
        self.assertEqual(build, {"pdb_guid": "CD" * 16, "pdb_age": 1, "pe_version_string": None,
                                 "nt_build_lab": None, "nt_build_number": None})

    def test_a_cookie_is_found_only_when_it_is_a_number(self):
        class NoNumber:
            def __int__(self):
                raise Fault("not a number")
        self.assertTrue(run(Machine(cookie=0xA7))[0]["cookie_found"])
        self.assertFalse(run(Machine(cookie=NoNumber()))[0]["cookie_found"])


class ErrorText(unittest.TestCase):
    def test_the_readers_own_text_is_used_when_it_is_set(self):
        self.assertEqual(collect.error_text(source.NotInCapture(text="not in the capture: x")), "not in the capture: x")

    def test_otherwise_the_errors_repr(self):
        self.assertEqual(collect.error_text(source.NotInCapture()), "NotInCapture('not in the capture')")
        self.assertEqual(collect.error_text(KeyError("k")), "KeyError('k')")

    def test_a_text_on_any_other_kind_of_error_is_not_taken(self):
        """SyntaxError has a .text of its own. Only NotInCapture's text is a facts text."""
        error = SyntaxError("bad", ("file", 1, 1, "the line"))
        self.assertEqual(error.text, "the line")
        self.assertEqual(collect.error_text(error), repr(error))


class JudgeAndSave(unittest.TestCase):
    """Plan A24: one function judges the facts and writes both files, for every way in."""

    def saved(self, records, keep_facts):
        written = []
        save_facts = (lambda lines: written.append(("facts", list(lines)))) if keep_facts else None
        findings = collect.judge_and_save(records, lambda lines: written.append(("findings", list(lines))),
                                          save_facts)
        return findings, written

    def test_the_facts_are_kept_only_when_asked_and_before_the_findings(self):
        records = run()
        findings, written = self.saved(records, keep_facts=True)
        self.assertEqual([name for name, _ in written], ["facts", "findings"])
        self.assertEqual(written[0][1], records)
        self.assertEqual(written[1][1], findings)
        self.assertEqual(findings[0]["record"], "header")
        _, written = self.saved(records, keep_facts=False)
        self.assertEqual([name for name, _ in written], ["findings"])

    def test_facts_the_judge_refuses_write_no_findings(self):
        records = run()[:-1]                         # the end line is missing: the judge refuses the file
        written = []
        with self.assertRaises(FactsError):
            collect.judge_and_save(records, lambda lines: written.append("findings"),
                                   lambda lines: written.append("facts"))
        self.assertEqual(written, ["facts"])


# ---- no Volatility --------------------------------------------------------------------------------------

# Run in a fresh Python: make every Volatility module impossible to import, import the two modules, and say
# which Volatility modules got loaded (none may).
NO_VOLATILITY = """
import sys
sys.path.insert(0, %r)

class NoVolatility:
    def find_spec(self, name, path=None, target=None):
        if name == "volatility3" or name.startswith("volatility3."):
            raise ImportError("volatility3 is not on this path")
        return None

sys.meta_path.insert(0, NoVolatility())
import tpwaits.collect, tpwaits.source
print(sorted(name for name in sys.modules if name.split(".")[0] == "volatility3"))
"""


class NoVolatilityModule(unittest.TestCase):
    def test_collect_and_source_import_with_no_volatility_on_the_path(self):
        done = subprocess.run([sys.executable, "-I", "-B", "-c", NO_VOLATILITY % ROOT], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "[]")

    def test_the_check_itself_would_see_a_volatility_import(self):
        """The same fresh Python, asked to import a Volatility module, fails: so the check above can fail."""
        script = NO_VOLATILITY % ROOT + "import volatility3\n"
        done = subprocess.run([sys.executable, "-I", "-B", "-c", script], capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("volatility3 is not on this path", done.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
