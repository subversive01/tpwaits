#!/usr/bin/env python3
"""The own reader finds the running kernel: its program-file header, its symbol file, and the kernel itself.

Run: python3 -I tests/test_own_kernel.py

WHAT IS TESTED
    tpwaits/own/pe.py         the program-file header in memory and the CodeView ("RSDS") record
    tpwaits/own/symstore.py   the symbol file for a kernel identity, in the folder the user gives
    tpwaits/own/kernel.py     the page-table base, the load base and the matching symbol file

WHERE THE DATA COMES FROM
    made-up images   tests/_made_image.py builds physical memory with real x64 page tables, a kernel image
                     with its headers and debug record, a self-referencing top entry and a processor start
                     block, from the public definitions; it shares no code with the reader. Each kernel case
                     runs over a raw image and over a QEMU ELF core file.
    made-up symbols  a dict-backed stand-in for Symbols where no real symbol file is needed, and small symbol
                     files written by tests/_made_pdb.py where the store must open one.
    real files       Microsoft's two kernel symbol files, found through TPWAITS_TEST_SYMBOLS, else in
                     <repo>/symbols; the tests on them check only symstore.find and the identity, and are
                     SKIPPED with the reason when the files are not there. Nothing from them is printed.
The expected values are worked out here from what each test put in memory, not by running the code.
"""
import os
import random
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _made_image as made                                  # noqa: E402
import _made_pdb                                            # noqa: E402
import test_plugin                                          # noqa: E402  its module_image()

from tpwaits.own import capture, kernel, paging, pe, symstore   # noqa: E402
from tpwaits.own.pdb import PdbError, read_pdb              # noqa: E402

# The identity the made-up kernel carries. GUID_TEXT is GUID_FIELDS written out by hand: Data1, Data2 and
# Data3 as numbers, then Data4's bytes in order.
GUID_FIELDS = (0x1A2B3C4D, 0x5E6F, 0x7081, bytes.fromhex("92A3B4C5D6E7F801"))
GUID_TEXT = "1A2B3C4D5E6F708192A3B4C5D6E7F801"
GUID = made.guid_bytes(*GUID_FIELDS)
AGE = 1


def reader_over(data, base):
    """A read(address, length) -> bytes or None over `data` placed at `base`; None for any byte outside."""
    def read(address, length):
        if address < base or address + length > base + len(data):
            return None
        return bytes(data[address - base:address - base + length])
    return read


# ---- tpwaits/own/pe.py ------------------------------------------------------------------------------------

class TheCodeViewRecord(unittest.TestCase):
    """pe.codeview(read, base): the GUID, the age and the file name of a program file's debug record."""

    BASE = 0xFFFFF80612400000

    # SizeOfOptionalHeader: the PE signature at 0x100, then 16 bytes into the 20-byte file header. The debug
    # data directory of a PE32+ header: the optional header at 0x118, its directories at +112, entry 6 of 8
    # bytes each, so 0x118 + 112 + 48 = 0x1B8, and a header must be 112 + 56 = 168 bytes to hold all of it.
    SIZE_OF_OPTIONAL_HEADER_AT = 0x100 + 4 + 16
    DEBUG_DATA_DIRECTORY_AT = 0x118 + 112 + 6 * 8
    HOLDS_THE_DEBUG_ENTRY = 112 + 7 * 8

    def codeview(self, page):
        return pe.codeview(reader_over(page, self.BASE), self.BASE)

    def assertRefused(self, page, words):
        with self.assertRaises(ValueError) as caught:
            self.codeview(page)
        self.assertIn(words, str(caught.exception))

    def test_a_kernel_header_gives_its_identity(self):
        found = self.codeview(made.kernel_header(GUID, AGE))
        self.assertEqual(found, (GUID_TEXT, AGE, "ntkrnlmp.pdb"))
        self.assertEqual((found.guid, found.age, found.pdb_name), (GUID_TEXT, AGE, "ntkrnlmp.pdb"))

    def test_the_guid_keeps_windows_mixed_byte_order(self):
        # Data1, Data2 and Data3 are little-endian numbers; Data4 is eight bytes as they are.
        guid = bytes(range(0x10, 0x20))
        found = self.codeview(made.kernel_header(guid, 7))
        self.assertEqual(found.guid, "131211101514171618191A1B1C1D1E1F")
        self.assertEqual(found.age, 7)

    def test_a_full_path_is_given_as_written(self):
        name = b"d:\\made\\up\\path\\ntkrnlmp.pdb"
        self.assertEqual(self.codeview(made.kernel_header(GUID, AGE, file_name=name)).pdb_name, name.decode())

    def test_the_program_file_test_plugin_builds_gives_its_identity(self):
        # tests/test_plugin.py's module_image (used for export names), with a debug directory added after
        # its export table: the 64-bit and the 32-bit form. module_image leaves SizeOfOptionalHeader and
        # NumberOfRvaAndSizes at 0, because the export reader does not look at them; this reader does, so
        # they are set to what a linker writes (0xF0 or 0xE0 bytes, 16 directories).
        for bits in (64, 32):
            with self.subTest(bits=bits):
                image = test_plugin.module_image([("Function", 0x1000)], bits=bits)
                record = made.codeview_record(GUID, 3, b"ntdll.pdb")
                directories = 0x80 + 0x18 + (0x70 if bits == 64 else 0x60)
                struct.pack_into("<H", image, 0x80 + 4 + 16, 0xF0 if bits == 64 else 0xE0)
                struct.pack_into("<I", image, directories - 4, 16)
                struct.pack_into("<II", image, directories + 6 * 8, 0x6000, made.DEBUG_ENTRY_SIZE)
                image[0x6000:0x6000 + made.DEBUG_ENTRY_SIZE] = made.debug_entry(made.DEBUG_TYPE_CODEVIEW,
                                                                                len(record), 0x6100)
                image[0x6100:0x6100 + len(record)] = record
                found = pe.codeview(reader_over(image, 0x7FF900000000), 0x7FF900000000)
                self.assertEqual(found, (GUID_TEXT, 3, "ntdll.pdb"))

    def test_a_record_in_another_page_is_read_there(self):
        page = made.kernel_header(GUID, AGE, codeview_at=0x400)
        image = bytearray(page) + bytearray(made.PAGE)
        record = made.codeview_record(GUID, 9, b"ntkrnlmp.pdb")
        entries = made.debug_entry(made.DEBUG_TYPE_CODEVIEW, len(record), 0x1800)
        image[0:made.PAGE] = made.program_header(0x2000, entries)
        image[0x1800:0x1800 + len(record)] = record
        self.assertEqual(pe.codeview(reader_over(image, self.BASE), self.BASE).age, 9)

    # ---- what is refused: each is a ValueError with a reason ------------------------------------------

    def test_no_mz_is_refused(self):
        page = made.kernel_header(GUID, AGE)
        page[0:2] = b"ZM"
        self.assertRefused(page, "MZ")

    def test_no_pe_signature_is_refused(self):
        self.assertRefused(made.program_header(0x1000, b"", signature=b"PX\0\0"), "PE")

    def test_an_unknown_optional_header_is_refused(self):
        page = made.kernel_header(GUID, AGE)
        struct.pack_into("<H", page, 0x100 + 24, 0x107)
        self.assertRefused(page, "0x107")

    def test_no_debug_directory_is_refused(self):
        self.assertRefused(made.program_header(0x1000, b""), "no debug directory")

    def test_too_few_data_directories_is_refused(self):
        entries = made.debug_entry(made.DEBUG_TYPE_CODEVIEW, 30, 0x400)
        self.assertRefused(made.program_header(0x1000, entries, directory_count=6), "no debug directory")

    def test_a_debug_directory_of_a_size_that_is_not_whole_entries_is_refused(self):
        entries = made.debug_entry(made.DEBUG_TYPE_CODEVIEW, 30, 0x400)
        self.assertRefused(made.program_header(0x1000, entries, debug_size=30), "28")

    def test_a_debug_directory_of_too_many_entries_is_refused(self):
        entries = made.debug_entry(made.DEBUG_TYPE_POGO, 4, 0x600) * (pe.MAX_DEBUG_ENTRIES + 1)
        self.assertRefused(made.program_header(0x1000, entries, debug_at=0x200), "entries")

    def test_no_codeview_entry_is_refused(self):
        entries = made.debug_entry(made.DEBUG_TYPE_POGO, 4, 0x600)
        self.assertRefused(made.program_header(0x1000, entries), "no CodeView")

    def test_two_codeview_entries_are_refused(self):
        record = made.codeview_record(GUID, AGE, b"ntkrnlmp.pdb")
        entries = made.debug_entry(made.DEBUG_TYPE_CODEVIEW, len(record), 0x400) * 2
        page = made.program_header(0x1000, entries)
        page[0x400:0x400 + len(record)] = record
        self.assertRefused(page, "2 CodeView")

    def test_a_record_of_another_form_is_refused(self):
        self.assertRefused(made.kernel_header(GUID, AGE, signature=b"NB10"), "RSDS")

    def test_a_name_with_no_end_is_refused(self):
        self.assertRefused(made.kernel_header(GUID, AGE, terminated=False), "no end")

    def test_an_empty_name_is_refused(self):
        self.assertRefused(made.kernel_header(GUID, AGE, file_name=b""), "empty")

    def test_a_name_that_is_not_utf8_is_refused(self):
        self.assertRefused(made.kernel_header(GUID, AGE, file_name=b"nt\xffkrnl.pdb"), "UTF-8")

    def test_a_record_too_short_or_too_long_is_refused(self):
        for size in (pe.CODEVIEW_HEAD.size, pe.MAX_CODEVIEW_SIZE + 1):
            with self.subTest(size=size):
                page = made.kernel_header(GUID, AGE)
                struct.pack_into("<I", page, 0x200 + made.DEBUG_ENTRY_SIZE + 16, size)     # SizeOfData
                self.assertRefused(page, "bytes")

    def test_a_record_kept_only_in_the_file_is_refused(self):
        page = made.kernel_header(GUID, AGE)
        struct.pack_into("<I", page, 0x200 + made.DEBUG_ENTRY_SIZE + 20, 0)              # AddressOfRawData
        self.assertRefused(page, "not mapped")

    def test_a_record_not_in_the_capture_is_refused(self):
        page = made.kernel_header(GUID, AGE)
        struct.pack_into("<I", page, 0x200 + made.DEBUG_ENTRY_SIZE + 20, 0x5000)
        self.assertRefused(page, "not in the capture")

    def test_a_header_not_in_the_capture_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            pe.codeview(lambda address, length: None, self.BASE)
        self.assertIn("not in the capture", str(caught.exception))

    def test_a_debug_directory_not_in_the_capture_is_refused(self):
        # The header is in the one page given; the data directory now points two pages on.
        page = made.kernel_header(GUID, AGE)
        struct.pack_into("<I", page, self.DEBUG_DATA_DIRECTORY_AT, 0x2000)
        self.assertRefused(page, "its debug directory is not in the capture")

    def test_an_optional_header_too_short_to_hold_the_debug_entry_is_refused(self):
        enough = self.HOLDS_THE_DEBUG_ENTRY
        for size, holds in ((0x60, False), (enough - 1, False), (enough, True)):
            with self.subTest(size=size):
                page = made.kernel_header(GUID, AGE)
                struct.pack_into("<H", page, self.SIZE_OF_OPTIONAL_HEADER_AT, size)
                if holds:
                    self.assertEqual(self.codeview(page).guid, GUID_TEXT)
                else:
                    self.assertRefused(page, "its optional header is %d bytes" % size)


class TheImageSize(unittest.TestCase):
    """pe.image_size(read, base): SizeOfImage from the optional header, or None."""

    def test_the_size_is_read_from_either_form(self):
        for magic in (made.PE32_PLUS_MAGIC, made.PE32_MAGIC):
            with self.subTest(magic=magic):
                page = made.program_header(0x00A1B000, b"", magic=magic)
                self.assertEqual(pe.image_size(reader_over(page, 0x10000), 0x10000), 0x00A1B000)

    def test_none_when_it_is_not_a_program_file_or_not_in_the_capture(self):
        page = made.program_header(0x1000, b"")
        page[0:2] = b"\0\0"
        self.assertIsNone(pe.image_size(reader_over(page, 0x10000), 0x10000))
        self.assertIsNone(pe.image_size(lambda address, length: None, 0x10000))

    def test_none_for_a_size_of_zero(self):
        page = made.program_header(0, b"")
        self.assertIsNone(pe.image_size(reader_over(page, 0x10000), 0x10000))


# ---- tpwaits/own/symstore.py -------------------------------------------------------------------------------

def write_symbol_file(path, guid=GUID, dbi_age=AGE, info_age=5):
    """A small made-up symbol file at path (its folders made), with the identity given."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    _made_pdb.write_pdb(path, types=_made_pdb.Types(), guid=guid, dbi_age=dbi_age, info_age=info_age)
    return path


class TheSymbolStore(unittest.TestCase):
    """symstore.find(folder, name, guid, age): <folder>/<name>/<GUID><AGE in hex>/<name>, opened and checked."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = self.temporary.name

    def place(self, folder_name, **identity):
        return write_symbol_file(os.path.join(self.folder, "ntkrnlmp.pdb", folder_name, "ntkrnlmp.pdb"),
                                 **identity)

    def test_the_folder_name_is_the_guid_then_the_age_in_hex(self):
        self.assertEqual(symstore.folder_name(GUID_TEXT, 1), GUID_TEXT + "1")
        self.assertEqual(symstore.folder_name(GUID_TEXT, 26), GUID_TEXT + "1A")

    def test_the_file_in_the_right_folder_is_found(self):
        path = self.place(GUID_TEXT + "1")
        self.assertEqual(symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1), path)
        symbols = symstore.open_matching(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        self.assertEqual((symbols.path, symbols.guid, symbols.age), (path, GUID_TEXT, 1))

    def test_a_guid_in_lower_case_is_taken_as_the_same_guid(self):
        path = self.place(GUID_TEXT + "1")
        self.assertEqual(symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT.lower(), 1), path)

    def test_no_file_there_gives_none(self):
        self.place("0" * 32 + "1")
        self.assertIsNone(symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1))
        self.assertIsNone(symstore.find(os.path.join(self.folder, "no such folder"), "ntkrnlmp.pdb", GUID_TEXT, 1))

    def test_the_folders_held_for_a_name_are_listed(self):
        self.place("0" * 32 + "1")
        self.place(GUID_TEXT + "2", dbi_age=2)
        self.assertEqual(symstore.folders_held(self.folder, "ntkrnlmp.pdb"), ["0" * 32 + "1", GUID_TEXT + "2"])
        self.assertEqual(symstore.folders_held(self.folder, "other.pdb"), [])

    def test_a_file_of_another_guid_in_the_right_folder_is_refused(self):
        self.place(GUID_TEXT + "1", guid=bytes(16))
        with self.assertRaises(symstore.WrongSymbolFile) as caught:
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        self.assertIn(GUID_TEXT, str(caught.exception))
        self.assertIn("0" * 32, str(caught.exception))

    def test_the_dbi_age_is_the_one_matched_and_both_ages_are_given(self):
        # The record's age is 1. A file whose info-stream age is 1 but whose DBI age is 4 is not the file.
        self.place(GUID_TEXT + "1", dbi_age=4, info_age=1)
        with self.assertRaises(symstore.WrongSymbolFile) as caught:
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        message = str(caught.exception)
        self.assertIn("age 1", message)
        self.assertIn("age 4", message)

    def test_an_info_stream_age_that_differs_does_not_matter(self):
        path = self.place(GUID_TEXT + "1", dbi_age=1, info_age=6)
        self.assertEqual(symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1), path)

    def test_a_file_that_is_not_a_symbol_file_raises_pdb_error(self):
        path = os.path.join(self.folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as stream:
            stream.write(b"not a symbol file" * 10)
        with self.assertRaises(PdbError):
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)

    def test_a_name_that_is_not_a_plain_file_name_is_refused(self):
        for name in ("", ".", "..", "../ntkrnlmp.pdb", "a/ntkrnlmp.pdb", "a\\ntkrnlmp.pdb", "nt\0krnl.pdb", 7):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    symstore.find(self.folder, name, GUID_TEXT, 1)

    def test_an_identity_not_in_its_form_is_refused(self):
        for guid, age in ((GUID_TEXT[:-1], 1), (GUID_TEXT + "0", 1), ("G" * 32, 1), (None, 1), (GUID_TEXT, -1),
                          (GUID_TEXT, "1"), (GUID_TEXT, True)):
            with self.subTest(guid=guid, age=age):
                with self.assertRaises(ValueError):
                    symstore.find(self.folder, "ntkrnlmp.pdb", guid, age)

    def test_something_that_is_not_a_regular_file_where_the_file_should_be_is_refused(self):
        # A folder, and a named pipe (which would hang a reader that opened it), each where the file belongs.
        path = os.path.join(self.folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb")
        os.makedirs(path)
        with self.assertRaises(symstore.UnusableSymbolFile) as caught:
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        self.assertIn("not a regular file", str(caught.exception))
        self.assertIn(path, str(caught.exception))
        os.rmdir(path)
        os.mkfifo(path)
        with self.assertRaises(symstore.UnusableSymbolFile):
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)

    def test_a_file_larger_than_the_limit_is_refused_before_it_is_read(self):
        # A sparse file one byte over the limit: refused by its size, so its bytes are never read.
        path = os.path.join(self.folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as stream:
            stream.truncate(symstore.MAX_SYMBOL_FILE_SIZE + 1)
        with self.assertRaises(symstore.UnusableSymbolFile) as caught:
            symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        self.assertIn("larger than", str(caught.exception))

    def test_a_file_of_exactly_the_limit_is_read(self):
        path = self.place(GUID_TEXT + "1")
        size = os.path.getsize(path)
        original = symstore.MAX_SYMBOL_FILE_SIZE
        try:
            symstore.MAX_SYMBOL_FILE_SIZE = size
            self.assertEqual(symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1), path)
            symstore.MAX_SYMBOL_FILE_SIZE = size - 1
            with self.assertRaises(symstore.UnusableSymbolFile):
                symstore.find(self.folder, "ntkrnlmp.pdb", GUID_TEXT, 1)
        finally:
            symstore.MAX_SYMBOL_FILE_SIZE = original

    def test_the_guid_text_is_the_form_the_symbol_reader_gives(self):
        # One GUID, written into a made-up symbol file and read back, and turned into text by pe.py.
        path = write_symbol_file(os.path.join(self.folder, "x.pdb"), guid=GUID)
        self.assertEqual(read_pdb(path).guid, pe.guid_text(GUID))
        self.assertEqual(pe.guid_text(GUID), GUID_TEXT)


# Microsoft's two kernel symbol files, by the folder names a symbol server gives them.
REAL = {"Server 2022": "D801A9AFC0FB7761380800F708633DEA1", "Server 2025": "953A8DE880B0818C32DA2DEC1D79C2D91"}


def real_folder():
    """The folder that holds ntkrnlmp.pdb/<GUID><AGE>/ntkrnlmp.pdb for the real files, or None.
    TPWAITS_TEST_SYMBOLS first, then <repo>/symbols."""
    for base in (os.environ.get("TPWAITS_TEST_SYMBOLS"), os.path.join(ROOT, "symbols")):
        if base and os.path.isdir(os.path.join(base, "ntkrnlmp.pdb")):
            return base
    return None


class TheRealSymbolFiles(unittest.TestCase):
    """Microsoft's two kernel symbol files: symstore.find and the identity only. Nothing is printed."""

    def folder(self, name):
        found = real_folder()
        if found is None or not os.path.isfile(os.path.join(found, "ntkrnlmp.pdb", name, "ntkrnlmp.pdb")):
            self.skipTest("the real symbol file %s is not here (set TPWAITS_TEST_SYMBOLS to the folder that "
                          "holds ntkrnlmp.pdb/)" % name)
        return found

    def test_each_is_found_by_its_folder_name_and_has_that_identity(self):
        for build, name in REAL.items():
            with self.subTest(build=build):
                folder = self.folder(name)
                guid, age = name[:32], int(name[32:], 16)
                self.assertEqual(symstore.find(folder, "ntkrnlmp.pdb", guid, age),
                                 os.path.join(folder, "ntkrnlmp.pdb", name, "ntkrnlmp.pdb"))
                symbols = symstore.open_matching(folder, "ntkrnlmp.pdb", guid, age)
                self.assertEqual((symbols.guid, symbols.age), (guid, age))

    def test_an_identity_with_another_age_is_not_found(self):
        name = REAL["Server 2022"]
        folder = self.folder(name)
        # The same GUID with age 2 names a folder that is not there: nothing is found and nothing is opened.
        self.assertIsNone(symstore.find(folder, "ntkrnlmp.pdb", name[:32], 2))


# ---- tpwaits/own/kernel.py ---------------------------------------------------------------------------------

# Where the made-up kernel's pieces lie. The kernel's range is 0xFFFFF800'00000000 to 0xFFFFF808'00000000 in
# 2 MB steps; KERNEL_BASE is one of those steps. All three addresses lie under different top-table entries
# (0x1F0, 0x140 and 0x1A0), and a self-referencing entry is never put at one of those.
RANGE_START, RANGE_END = 0xFFFFF80000000000, 0xFFFFF80800000000
KERNEL_BASE = 0xFFFFF80612400000
LINKS_PAGE = 0xFFFFA00011112000        # the page that holds the one made-up process's list entry
ODD_BASE = 0xFFFFD00012345000          # outside the kernel's range, and not on a 2 MB step
USED_TOP_ENTRIES = {0x1F0, 0x140, 0x1A0}
HEAD_RVA = 0x3000                      # PsActiveProcessHead, relative to the kernel's base
LINKS_AT = 0x448                       # the list entry inside its page
LIST_ENTRY = {"Flink": 0, "Blink": 8}
STEP = 0x200000


class StandInSymbols:
    """A dict-backed stand-in for tpwaits/own/pdb.Symbols: what find_kernel reads from a symbol file."""

    def __init__(self, guid=GUID_TEXT, age=AGE, rvas=None, records=None, bits=None):
        self.path, self.guid, self.age, self.info_age = "made-up.pdb", guid, age, 5
        self._rvas = {"PsActiveProcessHead": HEAD_RVA} if rvas is None else rvas
        self._records = {"_LIST_ENTRY": (16, LIST_ENTRY)} if records is None else records
        self._bits = bits or {}

    def structure(self, name):
        size, members = self._records[name]
        return size, lambda member: members[member]

    def bitfield(self, record, member):
        return self._bits[(record, member)]

    def rva(self, name):
        return self._rvas[name]


class ReadLog:
    """Physical memory that keeps a list of every read made through it, so a test can say what was never read
    in full (for one, that the self-reference scan never ran: it reads every page of the capture whole, and a
    walk reads each table it follows whole). The search for a start block reads only 8 bytes at the head of
    each page of the first megabyte, where the made-up tables also lie, so a partial read does not count."""

    def __init__(self, physical):
        self._physical = physical
        self.reads = []

    def read(self, address, length):
        self.reads.append((address, length))
        return self._physical.read(address, length)

    def __getattr__(self, name):
        return getattr(self._physical, name)

    def touched(self, page):
        """True when some read covered the whole 4 KB page at `page`."""
        return any(address <= page and address + length >= page + made.PAGE for address, length in self.reads)


class KernelCases:
    """The kernel-finding cases, run over both file forms. A subclass sets FORM to "raw" or "elf"."""

    FORM = None

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.image = made.Image()
        self.dtb = self.image.new_space()
        self.symbols = StandInSymbols()
        self.asked = []

    # ---- building the made-up capture ---------------------------------------------------------------

    def put_kernel(self, base=KERNEL_BASE, header=None, large=True, links=True, first_page_in_transition=False):
        """A kernel image at `base`: its header page, and the process list head at HEAD_RVA. large maps the
        image's first 2 MB as one large page; otherwise its first four 4 KB pages are mapped one by one."""
        header = made.kernel_header(GUID, AGE) if header is None else header
        if large:
            pa = self.image.alloc(made.LARGE_2MB, align=made.LARGE_2MB)
            self.image.map(self.dtb, base, pa, made.LARGE_2MB, large=made.LARGE_2MB)
        else:
            pa = self.image.alloc(4 * made.PAGE)
            self.image.map(self.dtb, base, pa, made.PAGE, transition=first_page_in_transition)
            self.image.map(self.dtb, base + made.PAGE, pa + made.PAGE, 3 * made.PAGE)
        self.image.poke(pa, header)
        if links:
            self.put_process_list(base + HEAD_RVA, pa + HEAD_RVA)
        return pa

    def put_process_list(self, head_va, head_pa, blink=None):
        """A list of one process: the head and the process's entry point at each other."""
        page = self.image.alloc()
        self.image.map(self.dtb, LINKS_PAGE, page, made.PAGE)
        entry_va = LINKS_PAGE + LINKS_AT
        self.image.poke(head_pa, struct.pack("<QQ", entry_va, entry_va))
        self.image.poke(page + LINKS_AT, struct.pack("<QQ", head_va, head_va if blink is None else blink))

    def put_decoy(self, base, header):
        """A program file that is not the kernel: one 4 KB page holding `header`."""
        pa = self.image.alloc()
        self.image.poke(pa, header)
        self.image.map(self.dtb, base, pa, made.PAGE)

    def self_reference(self, index=0x1ED, dtb=None, **options):
        made.self_reference(self.image, self.dtb if dtb is None else dtb, index, **options)

    def copy_top_table(self, index=0x1ED):
        """A second top table holding the same entries as self.dtb's, with its own self-reference at `index`.
        Real programs' top tables are expected to differ in their kernel halves too (see many_top_tables);
        a plain copy is the simplest shape that maps the same kernel. Returns its physical address (above
        self.dtb's). self.dtb's own self-reference is at 0x1ED, the default of self_reference(); the copy
        does not keep it."""
        copy = self.image.alloc()
        self.image.poke(copy, self.image.peek(self.dtb, made.PAGE))
        self.image.poke(copy + 0x1ED * 8, bytes(8))
        self.self_reference(index, dtb=copy)
        return copy

    def another_space_with_a_kernel(self, base=KERNEL_BASE, guid=GUID, links=True, large=True, referenced=True):
        """A second address space with its own kernel image at `base` (see put_kernel for links and large),
        and its own self-reference when `referenced`. Returns its page-table base (above self.dtb's);
        self.dtb is left as it was."""
        first, self.dtb = self.dtb, self.image.new_space()
        try:
            self.put_kernel(base, header=made.kernel_header(guid, AGE), links=links, large=large)
            if referenced:
                self.self_reference()
            return self.dtb
        finally:
            self.dtb = first

    def stale_space_then_the_live_one(self, base=KERNEL_BASE - 3 * STEP, guid=GUID):
        """A stale address space first, then the live one in self.dtb, both with a self-reference. The stale
        one holds a kernel image at `base` but no process list: the head's 16 bytes are zeros, so its first
        entry would be at address 0, which nothing maps. Its top table lies below the live one's, so the
        scan, which goes up in physical address, comes to it first. Returns the stale page-table base."""
        stale = self.dtb
        self.put_kernel(base, header=made.kernel_header(guid, AGE), links=False)
        self.self_reference()
        self.dtb = self.image.new_space()
        self.put_kernel()
        self.self_reference()
        return stale

    def many_top_tables(self, count):
        """`count` more top tables, each a copy of self.dtb's with its own self-reference and one more
        kernel-half entry of its own (entry 0x150, to a fresh page): as each program's top table is
        expected to differ from the next in its kernel half. Returns them, in rising physical address."""
        copies = []
        for _ in range(count):
            copy = self.copy_top_table()
            self.image.poke(copy + 0x150 * 8, struct.pack("<Q", self.image.alloc() | made.PRESENT | made.WRITABLE))
            copies.append(copy)
        return copies

    def physical(self, cr3s=()):
        # A new file each time: a test may open a second capture while the first is still mapped.
        path = os.path.join(self.temporary.name, "capture%d" % len(os.listdir(self.temporary.name)))
        if self.FORM == "raw":
            made.write_raw(path, self.image)
        else:
            made.write_elf(path, self.image, cr3s=cr3s)
        opened = capture.open_capture(path)
        self.addCleanup(opened.close)
        return opened

    def open_symbols(self, folder, name, guid, age):
        self.asked.append((folder, name, guid, age))
        return self.symbols

    def find(self, cr3s=(), folder="symbols here", policy=paging.VALID_ONLY, open_symbols=None):
        self.log = ReadLog(self.physical(cr3s))
        return kernel.find_kernel(self.log, folder, policy, open_symbols=open_symbols or self.open_symbols)

    def assertStops(self, *words, **options):
        with self.assertRaises(kernel.KernelNotFound) as caught:
            self.find(**options)
        for word in words:
            self.assertIn(word, str(caught.exception))
        return str(caught.exception)

    def assertFound(self, found, base=KERNEL_BASE, dtb=None):
        self.assertEqual(found.base, base)
        self.assertEqual(found.dtb, self.dtb if dtb is None else dtb)
        self.assertIs(found.symbols, self.symbols)
        self.assertEqual(found.space.read(base, 2), b"MZ")
        self.assertEqual(self.asked, [("symbols here", "ntkrnlmp.pdb", GUID_TEXT, AGE)])

    # ---- what Kernel.how says of the debug record (rule A50) ---------------------------------------------

    def test_the_debug_record_line_names_the_file_only_not_the_folder_text_the_capture_holds(self):
        # The record names its symbol file with a folder in front; the folder is the capture's own text, which
        # Kernel.how never holds. The line gives the file's name (its last path part), the GUID and the age.
        self.put_kernel(header=made.kernel_header(GUID, AGE, file_name=b"d:\\ZQXMARK made\\up\\ntkrnlmp.pdb"))
        self.self_reference()
        how = "\n".join(self.find().how)
        self.assertNotIn("ZQXMARK", how)
        self.assertIn("kernel image: its debug record names ntkrnlmp.pdb, GUID %s age %d" % (GUID_TEXT, AGE), how)

    def test_a_debug_record_with_no_folder_is_named_as_it_is(self):
        self.put_kernel()
        self.self_reference()
        self.assertIn("kernel image: its debug record names ntkrnlmp.pdb, GUID %s age %d" % (GUID_TEXT, AGE),
                      "\n".join(self.find().how))

    # ---- the ways to the page-table base ------------------------------------------------------------

    def test_under_a_policy_that_follows_prototype_entries_the_steps_are_kept_per_whole_top_table(self):
        # Rule A45 (the last reviewer's image). Two start blocks name top tables A and B, which share the
        # tables under top entry 0x1F0 (the kernel's range) and 0x140 (the process list). The kernel's header
        # page is a prototype entry naming a shared entry at SHARED, under top entry 0x1B0, which A and B map
        # differently: through A it is an entry for an empty page, through B an entry for the header. Under
        # WITH_TRANSITION_AND_PROTOTYPE the steps through B must be run on their own, and find the kernel; if
        # their result were kept per entry 0x1F0 alone, A's (no kernel) would be taken for B too, and the walk
        # through B passes the steps' addresses by, so the kernel would not be found. Under VALID_ONLY the
        # header page is never read, and no kernel is found.
        shared = 0xFFFFD80000000010
        a, b = self.dtb, self.image.new_space()
        header, empty = self.image.alloc(), self.image.alloc()
        self.image.poke(header, made.kernel_header(GUID, AGE))
        self.image.map(a, KERNEL_BASE, None, made.PAGE, prototype=shared)
        rest = self.image.alloc(3 * made.PAGE)
        self.image.map(a, KERNEL_BASE + made.PAGE, rest, 3 * made.PAGE)
        self.put_process_list(KERNEL_BASE + HEAD_RVA, rest + HEAD_RVA - made.PAGE)
        for index in (0x1F0, 0x140):
            self.image.poke(b + index * 8, self.image.peek(a + index * 8, 8))
        for top, target in ((a, empty), (b, header)):
            page = self.image.alloc()
            self.image.poke(page + (shared & 0xFFF), self.image.prototype_entry(target))
            self.image.map(top, shared & ~0xFFF, page, made.PAGE)
        self.assertEqual({(KERNEL_BASE >> 39) & 0x1FF, (LINKS_PAGE >> 39) & 0x1FF, (shared >> 39) & 0x1FF},
                         {0x1F0, 0x140, 0x1B0})
        made.start_block(self.image, 0x3000, a)
        made.start_block(self.image, 0x4000, b)
        found = self.find(policy=paging.WITH_TRANSITION_AND_PROTOTYPE)
        self.assertEqual((found.base, found.dtb), (KERNEL_BASE, b))
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x: taken, from the processor start block at physical 0x4000" % b, how)
        self.assertIn("found by the 2 MB steps", how)
        self.assertIn("page-table base 0x%x from the processor start block at physical 0x3000: set aside" % a, how)
        self.assertStops("no kernel image", policy=paging.VALID_ONLY)

    def test_the_self_reference_scan_finds_the_page_table_base_at_a_random_index(self):
        rng = random.Random(5)
        for _ in range(4):
            index = rng.choice([i for i in range(256, 512) if i not in USED_TOP_ENTRIES])
            base = RANGE_START + rng.randrange((RANGE_END - RANGE_START) // STEP) * STEP
            with self.subTest(index=hex(index), base=hex(base)):
                self.setUp()
                self.put_kernel(base)
                self.self_reference(index)
                found = self.find()
                self.assertFound(found, base)
                how = "\n".join(found.how)
                self.assertIn("self-reference", how)
                self.assertIn("entry %d" % index, how)
                self.assertIn("2 MB steps", how)

    def test_a_self_reference_open_to_user_mode_is_not_taken(self):
        self.put_kernel()
        self.self_reference(flags=made.PRESENT | made.WRITABLE | made.USER)
        self.assertStops("no page-table base")

    def test_a_self_reference_that_is_not_present_or_not_writable_is_not_taken(self):
        for flags in (made.WRITABLE, made.PRESENT):
            with self.subTest(flags=flags):
                self.setUp()
                self.put_kernel()
                self.self_reference(flags=flags)
                self.assertStops("no page-table base")

    def test_a_self_reference_in_the_user_half_is_not_taken(self):
        self.put_kernel()
        self.self_reference(index=0x0FF)
        self.assertStops("no page-table base")

    def test_a_page_that_points_only_at_itself_is_not_taken(self):
        lone = self.image.alloc()
        self.self_reference(index=0x1ED, dtb=lone)
        self.assertStops("no page-table base")

    def test_the_processor_start_block_gives_the_page_table_base(self):
        self.put_kernel()
        made.start_block(self.image, 0x3000, self.dtb | 0x2)          # low bits of CR3 are flags
        found = self.find()
        self.assertFound(found)
        self.assertIn("start block at physical 0x3000", "\n".join(found.how))

    def test_a_wrong_start_block_hint_is_set_aside_and_the_scan_is_used(self):
        self.put_kernel()
        self.self_reference()
        made.start_block(self.image, 0x3000, self.image.new_space())
        found = self.find()
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("start block", how)
        self.assertIn("set aside", how)
        self.assertIn("self-reference", how)

    def test_a_start_block_that_does_not_match_its_signature_gives_no_hint(self):
        self.put_kernel()
        made.start_block(self.image, 0x3000, self.dtb)
        self.image.poke(0x3000, b"\xEA")                               # the first byte is no longer the jump
        self.assertStops("no page-table base")

    def test_a_self_reference_with_the_large_page_bit_is_not_taken(self):
        self.put_kernel()
        self.self_reference(flags=made.PRESENT | made.WRITABLE | made.LARGE)
        self.assertStops("no page-table base")

    def test_a_table_whose_other_kernel_half_entry_leads_outside_the_capture_is_not_taken(self):
        # A lone page with a self-reference and one more present kernel-half entry. It passes for a top
        # table only when that entry leads to a page the capture holds.
        for outside in (True, False):
            with self.subTest(outside=outside):
                self.setUp()
                target = 0x7FFF0000000 if outside else self.dtb            # self.dtb: an empty page it holds
                lone = self.image.alloc()
                self.self_reference(index=0x1ED, dtb=lone)
                self.image.poke(lone + 0x150 * 8, struct.pack("<Q", target | made.PRESENT | made.WRITABLE))
                if not outside:
                    self.assertStops("no kernel image", hex(lone))
                else:
                    self.assertStops("no page-table base")

    def test_a_start_block_is_looked_for_in_the_first_megabyte_only(self):
        self.put_kernel()
        for at, found in ((0x100000, False), (0xFF000, True)):
            with self.subTest(at=hex(at)):
                self.asked.clear()
                made.start_block(self.image, at, self.dtb)
                if found:
                    self.assertFound(self.find())
                else:
                    self.assertStops("no page-table base")

    def test_no_page_table_base_at_all(self):
        self.put_kernel()
        message = self.assertStops("no page-table base")
        self.assertIn("QEMU", message)
        self.assertIn("start block", message)
        self.assertIn("self-reference", message)

    # ---- the ways to the kernel's base ----------------------------------------------------------------

    def test_decoy_program_files_are_set_aside(self):
        record = made.codeview_record(GUID, AGE, b"ntkrnlmp.pdb")
        not_mapped = made.program_header(0x1000, made.debug_entry(made.DEBUG_TYPE_CODEVIEW, len(record), 0x5000))
        decoys = [made.kernel_header(GUID, AGE, file_name=b"hal.pdb"),
                  made.kernel_header(GUID, AGE, signature=b"NB10"),
                  not_mapped]
        for number, header in enumerate(decoys):
            self.put_decoy(KERNEL_BASE - (number + 1) * STEP, header)
        self.put_kernel()
        self.self_reference()
        found = self.find()
        self.assertFound(found)
        self.assertIn("3 other program files were seen through page-table base 0x%x" % self.dtb, "\n".join(found.how))

    def test_only_decoys_stop_the_reader(self):
        self.put_decoy(KERNEL_BASE, made.kernel_header(GUID, AGE, file_name=b"hal.pdb"))
        self.self_reference()
        self.assertStops("no kernel image", "ntkrnlmp.pdb", "1 page-table base")

    def test_the_walk_finds_a_kernel_off_the_2_mb_steps(self):
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        found = self.find()
        self.assertFound(found, ODD_BASE)
        how = "\n".join(found.how)
        self.assertIn("walk of the kernel half", how)
        self.assertIn("the 2 MB steps found none", how)

    def test_the_walk_finds_a_kernel_in_a_large_page_outside_the_range(self):
        base = 0xFFFFD00000000000 + 7 * STEP
        self.put_kernel(base)
        self.self_reference()
        self.assertFound(self.find(), base)

    def test_the_walk_stops_at_its_page_limit_and_says_so(self):
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        # The walk goes in address order: the process's page (top entry 0x140) comes before the kernel
        # (0x1A0), so a limit of one page stops it before the kernel; a limit of two reaches the kernel's base.
        for limit, found in ((1, False), (2, True)):
            with self.subTest(limit=limit):
                self.asked.clear()
                original = kernel.MAX_WALK_PAGES
                kernel.MAX_WALK_PAGES = limit
                try:
                    if found:
                        self.assertFound(self.find(), ODD_BASE)
                    else:
                        self.assertStops("no kernel image", "stopped after 1 pages")
                finally:
                    kernel.MAX_WALK_PAGES = original

    def test_the_walk_takes_the_kernels_own_range_first(self):
        # What the lab saw on its first capture of Windows Server 2019 (order a33, 2026-12-01): no kernel
        # found; a walk stopped at its limit of 4,194,304 pages. That line does not say where the kernel lay.
        # With this order, and nothing else changed, a kernel image was found in the same capture through
        # the emulator's note (kit v19, the same day); its symbol file was fetched after that, and it held up.
        # The lab's captures so far and public write-ups put the kernel in KERNEL_RANGE, under one entry of
        # the top table (not a documented promise), so the walk takes that entry first and the rest in
        # address order after it.
        # Here the process list's page (top entry 0x140) lies below the kernel (top entry 0x1F0, off the
        # steps). With a limit of ONE page a walk in plain address order stops before the kernel.
        base = KERNEL_BASE + 0x345000
        self.assertEqual((base >> 39) & 0x1FF, kernel.STEPS_TOP_ENTRY)
        self.assertNotEqual(base % STEP, 0)
        self.put_kernel(base, large=False)
        self.self_reference()
        original = kernel.MAX_WALK_PAGES
        kernel.MAX_WALK_PAGES = 1
        try:
            found = self.find()
        finally:
            kernel.MAX_WALK_PAGES = original
        self.assertFound(found, base)
        how = "\n".join(found.how)
        self.assertIn("walk of the kernel half", how)
        self.assertIn("the 2 MB steps found none", how)
        # The walk was cut short after it met this kernel. That is said where a person reads how the kernel
        # was found: a second kernel image past the cut would not have been seen.
        self.assertIn("a walk stopped after 1 pages, its limit", how)
        self.assertIn("a kernel image the walk had not yet come to would not have been seen", how)
        # Not "past that point": the walk takes the kernel's entry first, so what it had not come to here is
        # the process list's page under 0x140, a LOWER address.
        self.assertNotIn("past that point", how)

    def test_a_walk_that_ran_to_its_end_says_nothing_of_a_cut(self):
        self.put_kernel(KERNEL_BASE + 0x345000, large=False)
        self.self_reference()
        how = "\n".join(self.find().how)
        self.assertIn("walk of the kernel half", how)
        self.assertNotIn("would not have been seen", how)
        self.assertNotIn("its limit", how)

    def test_the_walk_still_comes_to_a_kernel_outside_its_own_range(self):
        # The kernel's own range first is an order, not a filter: a kernel image under another top entry is
        # still found, after it. One page is proposed before it here (none under 0x1F0; the process's page
        # under 0x140 comes first in address order). This test also passes with a walk in plain address
        # order: what it guards against is a walk that looks under 0x1F0 only.
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        self.assertFound(self.find(), ODD_BASE)

    def test_the_count_of_unreadable_program_files_says_what_it_counts(self):
        # One program file whose debug record cannot be read, met by the walk through two top tables, is
        # counted twice: the count is of sightings, and the line says so (the lab's "48 program files" on
        # Server 2019 may have been a few files met through each of eight tables). The line says no more
        # than that: it does not say "once for each page-table base" (the 2 MB steps count once for bases
        # with the same entry over the kernel's range, and one page mapped at two addresses counts twice
        # through one base), and it does not put the repeats down to the walk alone (the steps repeat too).
        # The three cases after this one show each of these.
        self.put_decoy(KERNEL_BASE + 0x345000, b"MZ" + bytes(0x200))
        self.self_reference()
        self.copy_top_table()
        try:
            self.find()
            self.fail("a kernel was found where there is none")
        except kernel.KernelNotFound as stop:
            line = str(stop)
        self.assertIn("program files whose debug record could not be read as an RSDS record were seen 2 time(s)",
                      line)
        self.assertIn("this is a count of sightings, not of files: one file can be counted many times", line)
        self.assertNotIn("once for each page-table base", line)
        self.assertNotIn("the walk met it at", line)

    def the_count_of_unreadable_files(self):
        """The stop line of a search over a made-up capture that holds no kernel."""
        try:
            self.find()
        except kernel.KernelNotFound as stop:
            return str(stop)
        self.fail("a kernel was found where there is none")

    def test_a_file_on_a_step_seen_through_two_bases_with_their_own_entries_is_counted_twice(self):
        # The steps repeat too: ONE page on a 2 MB step, mapped through two top tables whose entries over the
        # kernel's range differ, is counted twice, and the walk never met it (the walk passes the steps'
        # addresses by when the steps ran).
        page = self.image.alloc()
        self.image.poke(page, b"MZ" + bytes(0x200))
        self.image.map(self.dtb, KERNEL_BASE, page, made.PAGE)
        self.self_reference()
        second = self.image.new_space()
        self.image.map(second, KERNEL_BASE, page, made.PAGE)
        self.self_reference(dtb=second)
        line = self.the_count_of_unreadable_files()
        self.assertIn("2 page-table base(s) were tried", line)
        self.assertIn("were seen 2 time(s)", line)

    def test_a_file_mapped_at_two_addresses_is_counted_twice_through_one_base(self):
        # ONE page off the steps, mapped at two addresses in one address space: the walk meets it twice.
        page = self.image.alloc()
        self.image.poke(page, b"MZ" + bytes(0x200))
        self.image.map(self.dtb, KERNEL_BASE + 0x345000, page, made.PAGE)
        self.image.map(self.dtb, KERNEL_BASE + 0x456000, page, made.PAGE)
        self.self_reference()
        line = self.the_count_of_unreadable_files()
        self.assertIn("1 page-table base(s) were tried", line)
        self.assertIn("were seen 2 time(s)", line)

    def test_a_walk_cut_short_through_one_base_is_not_said_of_a_kernel_found_through_another(self):
        # A wrong hint first: its top table maps two plain pages in the kernel half and no kernel, so with a
        # limit of ONE page its walk is cut short. The live table (the second hint) has the kernel on a 2 MB
        # step, found by the steps with no walk. "Would not have been seen" is about the walk that found the
        # kernel taken; a walk cut short through another base says nothing about this one.
        self.put_kernel()
        wrong = self.image.new_space()
        self.image.map(wrong, ODD_BASE, self.image.alloc(2 * made.PAGE), 2 * made.PAGE)
        made.start_block(self.image, 0x3000, wrong)
        made.start_block(self.image, 0x4000, self.dtb)
        original = kernel.MAX_WALK_PAGES
        kernel.MAX_WALK_PAGES = 1
        try:
            found = self.find()
        finally:
            kernel.MAX_WALK_PAGES = original
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x from the processor start block" % wrong, how)
        self.assertIn("found by the 2 MB steps", how)
        self.assertNotIn("would not have been seen", how)

    def test_a_file_on_a_step_seen_through_two_bases_is_counted_once(self):
        # The 2 MB steps are run once for bases that share the kernel's top-table entry (STEPS_TOP_ENTRY), so
        # a file ON a step is counted once however many such bases there are.
        self.put_decoy(KERNEL_BASE, b"MZ" + bytes(0x200))
        self.self_reference()
        self.copy_top_table()
        line = self.the_count_of_unreadable_files()
        self.assertIn("2 page-table base(s) were tried", line)
        self.assertIn("were seen 1 time(s)", line)

    def test_the_walk_runs_through_a_limited_number_of_page_table_bases_and_says_so(self):
        # Two candidates: a wrong start-block hint first, then the self-reference. The kernel is off the
        # 2 MB steps, so only the walk finds it, and only through the second candidate. The wrong hint's
        # top table leads to one empty table, so a walk through it counts towards the limit.
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        wrong = self.image.new_space()
        self.image.poke(wrong + 0x150 * 8, struct.pack("<Q", self.image.alloc() | made.PRESENT | made.WRITABLE))
        made.start_block(self.image, 0x3000, wrong)
        for limit, found in ((1, False), (2, True)):
            with self.subTest(limit=limit):
                self.asked.clear()
                original = kernel.MAX_BASES_WALKED
                kernel.MAX_BASES_WALKED = limit
                try:
                    if found:
                        self.assertFound(self.find(), ODD_BASE)
                    else:
                        self.assertStops("2 page-table base", "the walk was made through 1 of them only, its limit")
                finally:
                    kernel.MAX_BASES_WALKED = original

    def test_the_walk_counts_the_page_tables_it_reads_and_stops_at_its_limit(self):
        # Four kernel-half entries (0x100 to 0x103, before the process at 0x140 and the kernel at 0x1A0) lead
        # to tables that map nothing: page A holds four entries to page B, B holds four entries to page C,
        # and C is empty. Nothing is proposed there, so only a limit on the tables read can stop the walk.
        # Tables read before the process's: the top table, then for each of the four entries A once and,
        # four times over, B once and C four times: 1 + 4 * (1 + 4 * (1 + 4)) = 85. The process and the
        # kernel take three more each, so 91 tables in all.
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        a, b, c = self.image.alloc(), self.image.alloc(), self.image.alloc()
        for table, index, to in ([(self.dtb, 0x100 + i, a) for i in range(4)] + [(a, i, b) for i in range(4)]
                                 + [(b, i, c) for i in range(4)]):
            self.image.poke(table + index * 8, struct.pack("<Q", to | made.PRESENT | made.WRITABLE))
        for limit, found in ((50, False), (85, False), (91, True)):
            with self.subTest(limit=limit):
                self.asked.clear()
                original = kernel.MAX_WALK_TABLES
                kernel.MAX_WALK_TABLES = limit
                try:
                    if found:
                        self.assertFound(self.find(), ODD_BASE)
                    else:
                        self.assertStops("no kernel image", "after reading %d page tables" % limit)
                finally:
                    kernel.MAX_WALK_TABLES = original

    def test_a_kernel_whose_debug_record_cannot_be_read_is_named_in_the_stop(self):
        # The header is there, but the record it points at lies past the one page mapped.
        record = made.codeview_record(GUID, AGE, b"ntkrnlmp.pdb")
        self.put_decoy(KERNEL_BASE,
                       made.program_header(0x1000, made.debug_entry(made.DEBUG_TYPE_CODEVIEW, len(record), 0x5000)))
        self.self_reference()
        self.assertStops("no kernel image", "were seen 1 time(s)", "could not be read",
                         "its CodeView record is not in the capture")

    # ---- more than one page-table base: hints first, each to the end; the scan only when no hint gives one ----

    def test_a_hinted_base_whose_kernel_only_the_walk_finds_is_taken_and_the_scan_never_runs(self):
        # The start block names self.dtb, whose kernel is off the 2 MB steps. A second, self-referencing
        # table (above it) holds a kernel of another identity on a step, where the steps would find it.
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        other = self.another_space_with_a_kernel(KERNEL_BASE, guid=bytes(16))
        made.start_block(self.image, 0x3000, self.dtb)
        found = self.find()
        self.assertFound(found, ODD_BASE)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x: taken, from the processor start block at physical 0x3000"
                      % self.dtb, how)
        self.assertIn("found by the walk of the kernel half of the page tables (the 2 MB steps found none)", how)
        self.assertNotIn("self-reference", how)
        self.assertFalse(self.log.touched(other), "the scan ran: the other table was read")

    def test_many_top_tables_with_kernel_halves_of_their_own_give_the_kernel_by_the_scan(self):
        # 71 top tables, each kernel half different, all mapping one kernel: the lowest is taken, and only it
        # is tried. Once with the kernel on a 2 MB step, once off the steps (found by the walk).
        for base, large, way in ((KERNEL_BASE, True, "2 MB steps"), (ODD_BASE, False, "walk of the kernel half")):
            with self.subTest(base=hex(base)):
                self.setUp()
                self.put_kernel(base, large=large)
                self.self_reference()
                copies = self.many_top_tables(70)
                found = self.find()
                self.assertFound(found, base)
                how = "\n".join(found.how)
                self.assertIn("page-table base 0x%x: taken, from the self-reference scan" % self.dtb, how)
                self.assertIn(way, how)
                self.assertEqual(how.count(": taken, from"), 1)
                self.assertNotIn("set aside", how)
                self.assertFalse(any(hex(copy) in how for copy in copies))

    def test_many_top_tables_with_kernel_halves_of_their_own_give_the_kernel_by_a_hint(self):
        # The same, with the start block naming the 41st copy; the kernel is off the steps, so the walk
        # through that copy finds it, and the lowest table (where the scan would start) is never read.
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        copies = self.many_top_tables(70)
        made.start_block(self.image, 0x3000, copies[40])
        found = self.find()
        self.assertFound(found, ODD_BASE, dtb=copies[40])
        self.assertIn("page-table base 0x%x: taken, from the processor start block" % copies[40],
                      "\n".join(found.how))
        self.assertFalse(self.log.touched(self.dtb), "the scan ran: the lowest top table was read")

    def test_a_scanned_table_whose_process_list_does_not_hold_up_is_set_aside_and_the_next_is_taken(self):
        # A stale table below the live one, its kernel at another base: the scan comes to it first.
        stale = self.stale_space_then_the_live_one()
        found = self.find()
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x from the self-reference scan" % stale, how)
        self.assertIn("set aside: the steps found a kernel image at 0x%x through it, but the first entry (0x0) "
                      "of the process list at PsActiveProcessHead is not in the capture"
                      % (KERNEL_BASE - 3 * STEP), how)
        self.assertIn("page-table base 0x%x: taken, from the self-reference scan" % self.dtb, how)
        self.assertIn("a different kernel: at 0x%x, GUID %s age %d" % (KERNEL_BASE - 3 * STEP, GUID_TEXT, AGE), how)

    def test_a_stale_table_that_shows_the_same_kernel_is_set_aside_without_the_line_on_a_different_kernel(self):
        stale = self.stale_space_then_the_live_one(base=KERNEL_BASE)
        found = self.find()
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x from the self-reference scan" % stale, how)
        self.assertIn("set aside", how)
        self.assertNotIn("different kernel", how)

    def test_a_hinted_base_whose_process_list_does_not_hold_up_is_set_aside_and_the_scan_gives_the_kernel(self):
        stale = self.stale_space_then_the_live_one()
        made.start_block(self.image, 0x3000, stale)
        found = self.find()
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x from the processor start block at physical 0x3000: set aside" % stale,
                      how)
        self.assertIn("page-table base 0x%x: taken, from the self-reference scan" % self.dtb, how)
        # The scan meets the stale table again; it was tried already, and is not tried twice.
        self.assertNotIn("page-table base 0x%x from the self-reference scan" % stale, how)

    def test_a_kernel_whose_symbol_file_is_missing_or_of_another_identity_is_set_aside(self):
        # The lower table shows a kernel of another identity; its symbol file is not in the folder, or the
        # file there is of another identity. It is set aside, and the live kernel above it is taken.
        def missing(folder, name, guid, age):
            return None

        def of_another_identity(folder, name, guid, age):
            raise symstore.WrongSymbolFile("made-up: the file there has GUID %s" % ("F" * 32))

        for refusal, words in ((missing, "no symbol file for this kernel (GUID %s age 1)" % ("0" * 32)),
                               (of_another_identity, "made-up: the file there has GUID " + "F" * 32)):
            with self.subTest(refusal=refusal.__name__):
                self.setUp()
                # The forged table, below the live one, holds a live process list too: the symbol file alone
                # sets it aside.
                forged = self.dtb
                self.put_kernel(header=made.kernel_header(bytes(16), AGE))
                self.self_reference()
                self.dtb = self.image.new_space()
                self.put_kernel()
                self.self_reference()

                def open_symbols(folder, name, guid, age, refusal=refusal):
                    self.asked.append((folder, name, guid, age))
                    return self.symbols if guid == GUID_TEXT else refusal(folder, name, guid, age)
                found = self.find(open_symbols=open_symbols)
                self.assertEqual((found.base, found.dtb), (KERNEL_BASE, self.dtb))
                how = "\n".join(found.how)
                self.assertIn("page-table base 0x%x from the self-reference scan (entry 493 (0x1ed) of the table "
                              "points back at it): set aside" % forged, how)
                self.assertIn(words, how)
                self.assertIn("a different kernel: at 0x%x, GUID %s age 1" % (KERNEL_BASE, "0" * 32), how)
                self.assertEqual([guid for _, _, guid, _ in self.asked], ["0" * 32, GUID_TEXT])

    # ---- a hinted kernel with no symbol file stops the search at once (rule A60) ----------------------------

    def no_scan(self):
        """Make the self-reference scan fail the test if it is ever started."""
        def scanned(physical):
            raise AssertionError("the self-reference scan was run")
        original = kernel._scanned
        kernel._scanned = scanned
        self.addCleanup(setattr, kernel, "_scanned", original)

    def test_a_hinted_kernel_whose_symbol_file_is_missing_stops_at_once_without_the_scan(self):
        # The lab measured 161 seconds before this stop when the search went on through the scan (A60). The
        # kernel the processor ran on is the one wanted: its file missing is said at once, in one short line
        # that names the file wanted and the folder. What --fetch-symbols would do is the command's to say
        # (tpwaits/own/main.py), which alone knows whether the flag was given and a fetch already made.
        self.put_kernel()
        self.self_reference()
        made.start_block(self.image, 0x3000, self.dtb)
        self.no_scan()

        def missing(folder, name, guid, age):
            self.asked.append((folder, name, guid, age))
            return None
        with self.assertRaises(kernel.SymbolFileMissing) as caught:
            self.find(open_symbols=missing)
        stop = caught.exception
        self.assertIsInstance(stop, kernel.KernelNotFound)
        line = str(stop)
        self.assertNotIn("\n", line)
        wanted = "ntkrnlmp.pdb/%s%X/ntkrnlmp.pdb" % (GUID_TEXT, AGE)
        for words in (wanted, "the folder symbols here", "start block"):
            self.assertIn(words, line)
        self.assertNotIn("were tried", line)
        self.assertNotIn("--fetch-symbols", line)
        self.assertLess(len(line), 300, line)
        # What the command needs to fetch it.
        self.assertEqual((stop.folder, stop.pdb_name, stop.guid, stop.age),
                         ("symbols here", "ntkrnlmp.pdb", GUID_TEXT, AGE))
        self.assertEqual(self.asked, [("symbols here", "ntkrnlmp.pdb", GUID_TEXT, AGE)])

    def test_a_hinted_kernel_with_no_symbol_folder_given_stops_at_once_too(self):
        self.put_kernel()
        made.start_block(self.image, 0x3000, self.dtb)
        self.no_scan()
        with self.assertRaises(kernel.SymbolFileMissing) as caught:
            self.find(folder=None)
        self.assertIn("no symbol folder was given", str(caught.exception))
        self.assertIn("ntkrnlmp.pdb/%s%X/ntkrnlmp.pdb" % (GUID_TEXT, AGE), str(caught.exception))

    def test_a_hinted_kernel_whose_symbol_file_is_of_another_identity_is_still_set_aside(self):
        # Only a missing file stops at once: a file that is there but wrong is set aside, as before, and the
        # scan goes on (here it finds nothing better, so the stop is the search's long one).
        self.put_kernel()
        self.self_reference()
        made.start_block(self.image, 0x3000, self.dtb)

        def wrong(folder, name, guid, age):
            raise symstore.WrongSymbolFile("made-up: the file there has another GUID")
        message = self.assertStops("made-up: the file there has another GUID", "were tried", open_symbols=wrong)
        self.assertNotIn("--fetch-symbols", message)

    def test_a_symbol_file_is_asked_for_once_per_identity(self):
        # Two forged tables show the same kernel of another identity, whose symbol file is not there; the
        # live table above them shows the real one. The missing file is asked for once, not once per table.
        forged = [self.dtb]
        self.put_kernel(header=made.kernel_header(bytes(16), AGE))
        self.self_reference()
        forged.append(self.another_space_with_a_kernel(guid=bytes(16)))
        self.dtb = self.image.new_space()
        self.put_kernel()
        self.self_reference()

        def open_symbols(folder, name, guid, age):
            self.asked.append((folder, name, guid, age))
            return self.symbols if guid == GUID_TEXT else None
        found = self.find(open_symbols=open_symbols)
        self.assertEqual(found.dtb, self.dtb)
        self.assertEqual([guid for _, _, guid, _ in self.asked], ["0" * 32, GUID_TEXT])
        how = "\n".join(found.how)
        for table in forged:
            self.assertIn("page-table base 0x%x from the self-reference scan" % table, how)
        self.assertEqual(how.count("no symbol file for this kernel"), 2)

    def test_the_stop_carries_each_identity_set_aside_only_for_a_missing_symbol_file(self):
        # Rule A78: the command fetches for a kernel the scan found only when exactly one identity lacks its
        # file, so the stop must carry those identities, each once. Four tables, no hint: two show one kernel
        # whose file is missing, one shows a kernel whose file is there but wrong, one shows a third kernel
        # whose file is missing. The wrong file is not "missing": a file that is there is never fetched over.
        zeros, wrong, nines = bytes(16), GUID, bytes([0x99] * 16)
        self.put_kernel(header=made.kernel_header(zeros, AGE))
        self.self_reference()
        self.another_space_with_a_kernel(guid=zeros)
        self.another_space_with_a_kernel(guid=wrong)
        self.another_space_with_a_kernel(guid=nines)

        def open_symbols(folder, name, guid, age):
            self.asked.append(guid)
            if guid == GUID_TEXT:
                raise symstore.WrongSymbolFile("made-up: the file there has another GUID")
            return None
        with self.assertRaises(kernel.KernelNotFound) as caught:
            self.find(open_symbols=open_symbols)
        stop = caught.exception
        self.assertNotIsInstance(stop, kernel.SymbolFileMissing)
        self.assertEqual([(each.folder, each.pdb_name, each.guid, each.age) for each in stop.missing],
                         [("symbols here", "ntkrnlmp.pdb", "0" * 32, AGE),
                          ("symbols here", "ntkrnlmp.pdb", "9" * 32, AGE)])
        self.assertTrue(stop.images_found)
        self.assertEqual(self.asked, ["0" * 32, GUID_TEXT, "9" * 32])
        line = str(stop)
        # "Nothing past that was checked": the line does not promise that a kernel would hold up with its file.
        self.assertIn("2 kernel images of different identity were set aside because their symbol file is not in "
                      "the folder symbols here, and nothing past that was checked: GUID %s age 1, GUID %s age 1"
                      % ("0" * 32, "9" * 32), line)
        self.assertNotIn("only because", line)

    def test_one_identity_missing_is_named_with_the_file_wanted_and_the_folder(self):
        self.put_kernel()
        self.self_reference()

        def missing(folder, name, guid, age):
            return None
        with self.assertRaises(kernel.KernelNotFound) as caught:
            self.find(open_symbols=missing)
        stop = caught.exception
        self.assertNotIsInstance(stop, kernel.SymbolFileMissing)
        self.assertEqual([(each.pdb_name, each.guid, each.age) for each in stop.missing],
                         [("ntkrnlmp.pdb", GUID_TEXT, AGE)])
        self.assertIn("a kernel image (GUID %s age 1) was set aside because its symbol file is not in the "
                      "folder symbols here, and nothing past that was checked (wanted ntkrnlmp.pdb/%s%X/ntkrnlmp.pdb; "
                      % (GUID_TEXT, GUID_TEXT, AGE), str(stop))
        # One pair of brackets after the other reads badly: where it was found follows after a comma.
        self.assertNotIn(") (the first found through", str(stop))
        self.assertIn("), the first found through page-table base", str(stop))
        # Nothing about the command's flag: that is the command's to say (tpwaits/own/main.py).
        self.assertNotIn("--fetch-symbols", str(stop))

    def test_a_stop_with_no_kernel_image_says_so_and_carries_nothing_to_fetch(self):
        self.put_decoy(KERNEL_BASE, made.kernel_header(GUID, AGE, file_name=b"other.pdb"))
        self.self_reference()
        with self.assertRaises(kernel.KernelNotFound) as caught:
            self.find()
        self.assertEqual(caught.exception.missing, ())
        self.assertFalse(caught.exception.images_found)

    def test_kernels_through_two_tables_give_the_first_that_holds_up(self):
        # Two live tables, kernels at different bases: the lower is taken, the scan stops there, and the
        # other is never tried.
        self.put_kernel()
        self.self_reference()
        other = self.another_space_with_a_kernel(KERNEL_BASE - 3 * STEP)
        found = self.find()
        self.assertFound(found)
        self.assertNotIn(hex(other), "\n".join(found.how))

    def test_a_hint_that_finds_the_kernel_is_taken_without_the_scan(self):
        # The start block names the page tables the processor ran on; a self-referencing table elsewhere
        # that shows another kernel is not looked at.
        self.put_kernel()
        other = self.another_space_with_a_kernel(KERNEL_BASE - 3 * STEP)
        made.start_block(self.image, 0x3000, self.dtb)
        found = self.find()
        self.assertFound(found)
        self.assertNotIn("self-reference", "\n".join(found.how))
        self.assertFalse(self.log.touched(other))

    def test_of_two_start_blocks_the_first_that_holds_up_is_taken(self):
        self.put_kernel()
        other = self.another_space_with_a_kernel(KERNEL_BASE - 3 * STEP)
        made.start_block(self.image, 0x3000, self.dtb)
        made.start_block(self.image, 0x4000, other)
        found = self.find()
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("start block at physical 0x3000", how)
        self.assertNotIn("start block at physical 0x4000", how)

    def test_when_no_base_gives_a_kernel_the_stop_names_what_was_tried(self):
        # One hint and two tables the scan takes, none with a kernel: the hint's top table holds only an
        # entry to an empty page, self.dtb holds its self-reference and the same, and a lone table the same.
        # Each walk reads a table below the top one, so each counts; the walk may go through two bases only.
        hint = self.image.new_space()
        self.image.poke(hint + 0x150 * 8, struct.pack("<Q", self.image.alloc() | made.PRESENT | made.WRITABLE))
        made.start_block(self.image, 0x3000, hint)
        for table in (self.dtb, self.image.alloc()):
            self.self_reference(dtb=table)
            self.image.poke(table + 0x150 * 8, struct.pack("<Q", self.image.alloc() | made.PRESENT | made.WRITABLE))
        original = kernel.MAX_BASES_WALKED
        kernel.MAX_BASES_WALKED = 2
        try:
            message = self.assertStops("no kernel image was found", "3 page-table base(s) were tried (1 from hints, "
                                       "2 from the self-reference scan", "the walk was made through 2 of them only")
        finally:
            kernel.MAX_BASES_WALKED = original
        self.assertNotIn("\n", message)

    def test_when_the_only_kernel_found_does_not_hold_up_the_stop_gives_its_reason_and_what_was_tried(self):
        # A wrong hint (an empty top table), then one scanned table whose kernel has no process list.
        self.put_kernel(links=False)
        self.self_reference()
        made.start_block(self.image, 0x3000, self.image.new_space())
        self.assertStops("the first entry (0x0) of the process list at PsActiveProcessHead is not in the capture",
                         "through page-table base 0x%x" % self.dtb, "2 page-table base(s) were tried (1 from "
                         "hints, 1 from the self-reference scan)")

    def test_two_kernel_images_stop_the_reader(self):
        self.put_kernel()
        self.put_decoy(KERNEL_BASE + 5 * STEP, made.kernel_header(GUID, 2))
        self.self_reference()
        message = self.assertStops("2 kernel images", hex(KERNEL_BASE), hex(KERNEL_BASE + 5 * STEP),
                                   "(found through page-table base 0x%x" % self.dtb)
        # Two images, so no one image to speak of in the singular.
        self.assertNotIn("the kernel image found through", message)

    # ---- the work across many bases is bounded --------------------------------------------------------

    def test_the_kernel_range_lies_under_one_top_table_entry(self):
        # Worked out from the range: 0xFFFFF800'00000000 >> 39 = 0x1FFFFF0, whose low 9 bits are 0x1F0; the
        # last address, 0xFFFFF807'FFFFFFFF, is 0x7'FFFFFFFF past it, less than one entry's 2**39 bytes.
        self.assertEqual(kernel.STEPS_TOP_ENTRY, 0x1F0)
        self.assertEqual((RANGE_END - 1) >> 39 & 0x1FF, 0x1F0)

    def put_forged_copies(self, count):
        """`count` copies of self.dtb's top table without the entry (0x140) to the process's page, so each
        shows the kernel through the same entry 0x1F0 but its process list does not hold up."""
        copies = []
        for _ in range(count):
            copy = self.copy_top_table()
            self.image.poke(copy + 0x140 * 8, bytes(8))
            copies.append(copy)
        return copies

    def test_bases_with_the_same_kernel_range_entry_run_the_steps_once(self):
        # Three forged copies named by start blocks come before the live table (a fourth start block). All
        # four have the same entry 0x1F0, so the 2 MB steps give the same result through each: they run once.
        # A decoy program file on one step shows it: only the steps read its first two bytes.
        self.put_kernel()
        decoy = self.image.next_free
        self.put_decoy(KERNEL_BASE - STEP, made.kernel_header(GUID, AGE, file_name=b"hal.pdb"))
        forged = self.put_forged_copies(3)
        for number, table in enumerate(forged + [self.dtb]):
            made.start_block(self.image, 0x3000 + number * made.PAGE, table)
        found = self.find()
        self.assertFound(found)
        self.assertEqual([read for read in self.log.reads if read == (decoy, 2)], [(decoy, 2)])
        how = "\n".join(found.how)
        for table in forged:
            self.assertIn("page-table base 0x%x from the processor start block" % table, how)
        self.assertEqual(how.count("1 other program file was seen through"), 4)

    def test_the_steps_run_for_a_limited_number_of_kernel_range_entries_and_say_so(self):
        # A stale hint with an entry 0x1F0 of its own comes first; the live table (second hint) has another.
        # With the walk not allowed, the steps must run twice to find the kernel.
        self.put_kernel()
        stale = self.another_space_with_a_kernel(KERNEL_BASE - 3 * STEP, links=False, referenced=False)
        made.start_block(self.image, 0x3000, stale)
        made.start_block(self.image, 0x4000, self.dtb)
        originals = kernel.MAX_STEP_RUNS, kernel.MAX_BASES_WALKED
        kernel.MAX_BASES_WALKED = 0
        try:
            for limit, found in ((1, False), (2, True)):
                with self.subTest(limit=limit):
                    self.asked.clear()
                    kernel.MAX_STEP_RUNS = limit
                    if found:
                        self.assertFound(self.find())
                    else:
                        self.assertStops("the 2 MB steps were run for 1 different", "their limit",
                                         "(found through page-table base 0x%x" % stale)
        finally:
            kernel.MAX_STEP_RUNS, kernel.MAX_BASES_WALKED = originals

    def test_the_search_keeps_a_count_of_unreadable_program_files_not_one_entry_each(self):
        # A search can meet millions of them (MAX_WALK_PAGES through each base walked); it keeps the count
        # and the first reason, so its memory does not grow with them.
        seen = kernel._Seen()
        for number in range(1000):
            seen.unreadable_file("reason %d" % number)
        self.assertEqual((seen.unreadable, seen.first_unreadable), (1000, "reason 0"))
        self.assertFalse([value for value in vars(seen).values() if isinstance(value, (dict, set))])

    def test_a_hint_whose_top_table_maps_nothing_below_it_does_not_use_up_the_walk(self):
        # Two start blocks name empty top tables; the third names the live one, whose kernel only the walk
        # finds. The walk may go through one base only: the empty tables do not count towards it.
        self.put_kernel(ODD_BASE, large=False)
        made.start_block(self.image, 0x3000, self.image.new_space())
        made.start_block(self.image, 0x4000, self.image.new_space())
        made.start_block(self.image, 0x5000, self.dtb)
        original = kernel.MAX_BASES_WALKED
        kernel.MAX_BASES_WALKED = 1
        try:
            self.assertFound(self.find(), ODD_BASE)
        finally:
            kernel.MAX_BASES_WALKED = original

    def test_bases_set_aside_past_a_number_are_counted_in_one_line(self):
        # Four wrong hints (empty top tables), then the live table by the scan. Kernel.how names the first
        # SET_ASIDE_LINES bases set aside (2 here), and counts the rest in one line.
        self.put_kernel()
        self.self_reference()
        wrong = [self.image.new_space() for _ in range(4)]
        for number, table in enumerate(wrong):
            made.start_block(self.image, 0x3000 + number * made.PAGE, table)
        original = kernel.SET_ASIDE_LINES
        kernel.SET_ASIDE_LINES = 2
        try:
            found = self.find()
        finally:
            kernel.SET_ASIDE_LINES = original
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertEqual(how.count(": set aside:"), 2)
        self.assertIn("0x%x" % wrong[1], how)
        self.assertNotIn("0x%x" % wrong[2], how)
        self.assertIn("2 more page-table base(s) were set aside", how)

    def test_when_the_scan_gives_the_kernel_how_says_no_hint_gave_one(self):
        for hinted in (False, True):
            with self.subTest(hinted=hinted):
                self.setUp()
                self.put_kernel()
                self.self_reference()
                if hinted:
                    made.start_block(self.image, 0x3000, self.dtb)
                how = "\n".join(self.find().how)
                line = ("no hint gave a confirmed kernel (0 hint(s) tried); the scan took the first table, in "
                        "rising physical address, whose kernel held up, and looked at no table above it")
                if hinted:
                    self.assertNotIn("no hint gave", how)
                else:
                    self.assertIn(line, how)

    def test_a_record_naming_the_kernel_in_any_case_or_path_is_the_kernel(self):
        self.put_kernel(header=made.kernel_header(GUID, AGE, file_name=b"d:\\build\\NTKRNLMP.PDB"))
        self.self_reference()
        self.assertFound(self.find())

    # ---- the page policy for kernel memory (rule A5) --------------------------------------------------

    def test_the_kernel_page_policy_is_the_one_given(self):
        self.put_kernel(large=False, first_page_in_transition=True)
        self.self_reference()
        self.assertStops("no kernel image", policy=paging.VALID_ONLY)
        self.asked.clear()
        found = self.find(policy=paging.WITH_TRANSITION)
        self.assertFound(found)
        self.assertIn("page policy", "\n".join(found.how))

    def test_the_default_policy_is_the_kernel_policy(self):
        self.put_kernel()
        self.self_reference()
        found = kernel.find_kernel(self.physical(), "symbols here", open_symbols=self.open_symbols)
        self.assertIn(repr(paging.KERNEL_POLICY), "\n".join(found.how))

    # ---- the symbol file ----------------------------------------------------------------------------

    def test_no_symbol_folder_given(self):
        self.put_kernel()
        self.self_reference()
        self.assertStops("no symbol folder", GUID_TEXT + "1", folder=None)

    def test_no_symbol_file_names_the_folder_it_wants(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        os.makedirs(folder)
        message = self.assertStops(os.path.join("ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb"),
                                   folder=folder, open_symbols=symstore.open_matching)
        self.assertIn("holds none", message)

    def test_a_symbol_folder_that_is_not_there_is_named_so(self):
        self.put_kernel()
        self.self_reference()
        missing = os.path.join(self.temporary.name, "no such folder")
        a_file = os.path.join(self.temporary.name, "a file")
        with open(a_file, "wb"):
            pass
        for folder in (missing, a_file):
            with self.subTest(folder=folder):
                self.assertStops("the symbol folder %s does not exist or is not a folder" % folder,
                                 folder=folder, open_symbols=symstore.open_matching)

    def test_the_wanted_folder_with_no_file_in_it_is_named_so(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        os.makedirs(os.path.join(folder, "ntkrnlmp.pdb", GUID_TEXT + "1"))
        message = self.assertStops("the folder %s is there but holds no file ntkrnlmp.pdb" % (GUID_TEXT + "1"),
                                   folder=folder, open_symbols=symstore.open_matching)
        self.assertNotIn("holds only these", message)

    def test_something_that_is_not_a_regular_file_where_the_file_should_be_stops_the_reader(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        os.makedirs(os.path.join(folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb"))
        self.assertStops("not a regular file", folder=folder, open_symbols=symstore.open_matching)

    def test_a_symbol_file_that_cannot_be_opened_stops_the_reader(self):
        def cannot_open(folder, name, guid, age):
            raise PermissionError(13, "Permission denied", os.path.join(folder, name))
        self.put_kernel()
        self.self_reference()
        self.assertStops("cannot be read", "Permission denied", open_symbols=cannot_open)

    def test_a_folder_of_another_guid_names_the_folder_it_wants_and_the_one_it_holds(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        write_symbol_file(os.path.join(folder, "ntkrnlmp.pdb", "0" * 32 + "1", "ntkrnlmp.pdb"), guid=bytes(16))
        message = self.assertStops(GUID_TEXT + "1", "0" * 32 + "1", folder=folder,
                                   open_symbols=symstore.open_matching)
        self.assertIn("wanted", message)

    def test_a_file_of_another_dbi_age_in_the_right_folder_gives_both_ages(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        write_symbol_file(os.path.join(folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb"), dbi_age=3)
        self.assertStops("age 1", "age 3", folder=folder, open_symbols=symstore.open_matching)

    def test_a_file_that_cannot_be_read_stops_the_reader(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        path = os.path.join(folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as stream:
            stream.write(b"not a symbol file" * 10)
        self.assertStops(path, folder=folder, open_symbols=symstore.open_matching)

    def test_the_right_file_in_the_folder_is_used(self):
        self.put_kernel()
        self.self_reference()
        folder = os.path.join(self.temporary.name, "symbols")
        path = write_symbol_file(os.path.join(folder, "ntkrnlmp.pdb", GUID_TEXT + "1", "ntkrnlmp.pdb"))
        # The made-up file holds no PsActiveProcessHead, so the reader stops after opening it, at the check.
        self.assertStops("PsActiveProcessHead", path, folder=folder, open_symbols=symstore.open_matching)

    # ---- the check through the process list -------------------------------------------------------

    def test_a_symbol_file_that_lacks_what_the_check_reads_stops_the_reader(self):
        self.put_kernel()
        self.self_reference()
        for symbols, missing in ((StandInSymbols(rvas={}), "PsActiveProcessHead"),
                                 (StandInSymbols(records={}), "_LIST_ENTRY"),
                                 (StandInSymbols(records={"_LIST_ENTRY": (16, {"Flink": 0})}), "Blink")):
            with self.subTest(missing=missing):
                self.symbols = symbols
                self.assertStops(missing)

    def test_a_list_that_does_not_link_back_stops_the_reader(self):
        pa = self.put_kernel(links=False)
        self.put_process_list(KERNEL_BASE + HEAD_RVA, pa + HEAD_RVA, blink=KERNEL_BASE + HEAD_RVA + 0x10)
        self.self_reference()
        self.assertStops("does not point back")

    def test_an_empty_list_stops_the_reader(self):
        pa = self.put_kernel(links=False)
        head = KERNEL_BASE + HEAD_RVA
        self.image.poke(pa + HEAD_RVA, struct.pack("<QQ", head, head))
        self.self_reference()
        self.assertStops("empty")

    def test_a_list_head_not_in_the_capture_stops_the_reader(self):
        self.put_kernel()
        self.self_reference()
        self.symbols = StandInSymbols(rvas={"PsActiveProcessHead": 0x300000})      # past the mapped 2 MB
        self.assertStops("not in the capture")

    def test_a_first_entry_not_in_the_capture_stops_the_reader(self):
        pa = self.put_kernel(links=False)
        missing = 0xFFFFA00099990000                                                # mapped nowhere
        self.image.poke(pa + HEAD_RVA, struct.pack("<QQ", missing, missing))
        self.self_reference()
        self.assertStops("first entry", "not in the capture")

    def test_the_head_must_read_as_two_pointers(self):
        # put_kernel(large=False) maps the image's first 0x4000 bytes only. A head at 0x3FF0 has both its
        # links (Flink at +0, Blink at +8) in the last mapped page; a head at 0x3FF8 has its back link at
        # 0x4000, past what is mapped, even though its forward link and the first entry hold up.
        for rva, found in ((0x3FF0, True), (0x3FF8, False)):
            with self.subTest(rva=hex(rva)):
                self.setUp()
                pa = self.put_kernel(large=False, links=False)
                self.put_process_list(KERNEL_BASE + rva, pa + rva)
                self.self_reference()
                self.symbols = StandInSymbols(rvas={"PsActiveProcessHead": rva})
                if found:
                    self.assertFound(self.find())
                else:
                    self.assertStops("the process list head PsActiveProcessHead (0x%x) (its back link) is not in "
                                     "the capture" % (KERNEL_BASE + rva))

    def test_a_list_head_outside_the_image_stops_the_reader(self):
        self.put_kernel()
        self.self_reference()
        self.symbols = StandInSymbols(rvas={"PsActiveProcessHead": 0x00A00000})    # the image's size
        self.assertStops("outside")

    def test_a_kernel_whose_image_size_cannot_be_read_stops_the_reader(self):
        self.put_kernel(header=made.kernel_header(GUID, AGE, size_of_image=0))
        self.self_reference()
        self.assertStops("outside the kernel image", "not readable")

    def test_page_table_bits_the_symbol_file_gives_wrongly_stop_the_reader(self):
        self.put_kernel()
        self.self_reference()
        self.symbols = StandInSymbols(bits={("_MMPTE_HARDWARE", "Valid"): (0, 0, 2)})
        self.assertStops("Valid")

    def test_what_was_found_is_recorded(self):
        self.put_kernel()
        self.self_reference()
        how = "\n".join(self.find().how)
        for words in (hex(self.dtb), hex(KERNEL_BASE), GUID_TEXT, "made-up.pdb", "PsActiveProcessHead"):
            self.assertIn(words, how)


class KernelInARawImage(KernelCases, unittest.TestCase):
    FORM = "raw"


class KernelInAnElfCore(KernelCases, unittest.TestCase):
    FORM = "elf"

    def test_the_qemu_note_gives_the_page_table_base(self):
        self.put_kernel()
        found = self.find(cr3s=[self.dtb])
        self.assertFound(found)
        self.assertIn("QEMU", "\n".join(found.how))

    def test_a_wrong_qemu_hint_is_set_aside_and_the_scan_is_used(self):
        self.put_kernel()
        self.self_reference()
        wrong = self.image.new_space()
        found = self.find(cr3s=[wrong])
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("QEMU", how)
        self.assertIn("set aside", how)
        self.assertIn("self-reference", how)

    def test_a_qemu_hint_whose_kernel_only_the_walk_finds_is_taken_and_the_scan_never_runs(self):
        self.put_kernel(ODD_BASE, large=False)
        self.self_reference()
        other = self.another_space_with_a_kernel(KERNEL_BASE, guid=bytes(16))
        found = self.find(cr3s=[self.dtb])
        self.assertFound(found, ODD_BASE)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x: taken, from the QEMU note of the capture" % self.dtb, how)
        self.assertIn("(the 2 MB steps found none)", how)
        self.assertNotIn("self-reference", how)
        self.assertFalse(self.log.touched(other), "the scan ran: the other table was read")

    def test_the_qemu_note_is_tried_before_the_start_block(self):
        # Both name live tables with kernels at different bases: the QEMU note's is taken, and the start
        # block's is never looked at.
        self.put_kernel()
        other = self.another_space_with_a_kernel(KERNEL_BASE - 3 * STEP, referenced=False)
        made.start_block(self.image, 0x3000, other)
        found = self.find(cr3s=[self.dtb])
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("QEMU", how)
        self.assertNotIn("start block", how)

    def test_a_qemu_hint_whose_process_list_does_not_hold_up_is_set_aside_and_the_start_block_is_taken(self):
        stale = self.stale_space_then_the_live_one()
        made.start_block(self.image, 0x3000, self.dtb)
        found = self.find(cr3s=[stale])
        self.assertFound(found)
        how = "\n".join(found.how)
        self.assertIn("page-table base 0x%x from the QEMU note of the capture: set aside" % stale, how)
        self.assertIn("page-table base 0x%x: taken, from the processor start block" % self.dtb, how)
        self.assertNotIn("self-reference scan", how)

    def test_hints_not_in_the_capture_do_not_use_up_the_walk(self):
        # Two QEMU notes name top tables outside the capture; the third names the live one, whose kernel
        # only the walk finds. The walk may go through one base only, and the absent tables do not count.
        self.put_kernel(ODD_BASE, large=False)
        original = kernel.MAX_BASES_WALKED
        kernel.MAX_BASES_WALKED = 1
        try:
            self.assertFound(self.find(cr3s=[0x7FFF0000000, 0x7FFF0001000, self.dtb]), ODD_BASE)
        finally:
            kernel.MAX_BASES_WALKED = original

    def test_a_hint_that_is_not_in_the_capture_is_set_aside(self):
        self.put_kernel()
        self.self_reference()
        self.assertFound(self.find(cr3s=[0x7FFF0000000]))


if __name__ == "__main__":
    unittest.main()
