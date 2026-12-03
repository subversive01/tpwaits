#!/usr/bin/env python3
"""The own reader's address spaces: x64 four-level paging over a capture file.

Run: python3 -I tests/test_own_paging.py

Every case runs twice, over a raw image and over an ELF core file written by tests/_made_image.py, which builds
real page tables from Intel's and Windows' public definitions and shares no code with tpwaits/own/paging.py.
The expected bytes are the bytes the test put in physical memory; the expected translations are worked out
here from the address the test mapped. The one rule above all: a read is whole or it fails with NotInCapture,
and memory that is not in the capture is never returned as zeros.
"""
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import _made_image as made                                  # noqa: E402

from tpwaits.own import capture, paging                     # noqa: E402
from tpwaits.own.paging import (AddressSpace, PagePolicy, PteBits, VALID_ONLY, WITH_TRANSITION,   # noqa: E402
                                WITH_TRANSITION_AND_PROTOTYPE)
from tpwaits.source import Memory, NotInCapture             # noqa: E402

MARK = b"made-up bytes, here on purpose"
OTHER = b"other made-up bytes"
USER = 0x00007FF612340000
KERNEL = 0xFFFFF8061A200000          # a kernel address, 2 MB aligned
KERNEL_1GB = 0xFFFFF80640000000      # a kernel address, 1 GB aligned
PROTOS = 0xFFFFA00012345000          # where the made-up prototype entries live (kernel memory)
ALL_POLICIES = (VALID_ONLY, WITH_TRANSITION, WITH_TRANSITION_AND_PROTOTYPE)
HIGH_ENTRY_BITS = 0xFFF0000000000000  # bits 52-63: NX (63) and the bits left to software (52-62)


class Base:
    """The cases shared by both file forms. A subclass sets FORM to "raw" or "elf"."""

    FORM = None

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.image = made.Image()
        self.dtb = self.image.new_space()

    def space(self, policy=VALID_ONLY, ranges=None, **options):
        """Write the image in this class's form, open it, and give an address space over it."""
        path = os.path.join(self.folder.name, "capture")
        if self.FORM == "raw":
            made.write_raw(path, self.image)
        else:
            made.write_elf(path, self.image, ranges=ranges)
        physical = capture.open_capture(path)
        self.addCleanup(physical.close)
        return AddressSpace(physical, self.dtb, policy, **options)

    def page_with(self, data, at=0x123):
        """A fresh physical page holding `data` at offset `at`; its address."""
        pa = self.image.alloc()
        self.image.poke(pa + at, data)
        return pa

    def assertMissing(self, space, va, length=len(MARK)):
        with self.assertRaises(NotInCapture):
            space.read(va, length)
        self.assertIsNone(space.translate(va))

    # ---- the three page sizes ---------------------------------------------------------------------------

    def test_a_4_kb_page_is_read_and_translated(self):
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        space = self.space()
        self.assertIsInstance(space, Memory)
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(USER + 0x123), (pa + 0x123, 0x1000))

    def test_a_2_mb_page_is_read_and_translated(self):
        pa = self.image.alloc(made.LARGE_2MB, align=made.LARGE_2MB)
        self.image.poke(pa + 0x12345, MARK)
        self.image.map(self.dtb, KERNEL, pa, made.LARGE_2MB, large=made.LARGE_2MB)
        space = self.space()
        self.assertEqual(space.read(KERNEL + 0x12345, len(MARK)), MARK)
        self.assertEqual(space.translate(KERNEL + 0x12345), (pa + 0x12345, 0x200000))

    def test_a_1_gb_page_is_read_and_translated(self):
        pa = 0x40000000
        self.image.poke(pa + 0x1234567, MARK)
        self.image.map(self.dtb, KERNEL_1GB, pa, made.LARGE_1GB, large=made.LARGE_1GB)
        space = self.space()
        self.assertEqual(space.read(KERNEL_1GB + 0x1234567, len(MARK)), MARK)
        self.assertEqual(space.translate(KERNEL_1GB + 0x1234567), (pa + 0x1234567, 0x40000000))

    def test_the_pat_bit_of_a_large_page_is_not_part_of_its_address(self):
        # Bit 12 of a 2 MB entry selects a memory type (PAT), not an address bit (Intel SDM 3A, 4.5).
        pa = self.image.alloc(made.LARGE_2MB, align=made.LARGE_2MB)
        self.image.poke(pa + 0x40, MARK)
        self.image.map(self.dtb, KERNEL, pa, made.LARGE_2MB, large=made.LARGE_2MB)
        at = self.image.entry_address(self.dtb, KERNEL, "pd")
        entry = struct.unpack("<Q", self.image.peek(at, 8))[0]
        self.image.poke(at, struct.pack("<Q", entry | 1 << 12))
        self.assertEqual(self.space().read(KERNEL + 0x40, len(MARK)), MARK)

    def test_the_flag_bits_of_the_page_table_base_are_ignored(self):
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        self.dtb |= 0x5                     # low bits of CR3 are flags or the PCID, not part of the address
        self.assertEqual(self.space().read(USER + 0x123, len(MARK)), MARK)

    def test_bits_52_to_63_of_the_page_table_base_are_not_part_of_its_address(self):
        # CR3 holds the address in bits 12-51 (Intel SDM 3A, 4.5); bit 63 is a flag when PCID is on.
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        self.dtb |= HIGH_ENTRY_BITS
        space = self.space()
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(USER + 0x123), (pa + 0x123, 0x1000))

    def set_entry_bits(self, va, level, bits):
        """Set `bits` in the entry for `va` at `level`, keeping every bit it has."""
        at = self.image.entry_address(self.dtb, va, level)
        entry = struct.unpack("<Q", self.image.peek(at, 8))[0]
        self.image.poke(at, struct.pack("<Q", entry | bits))

    def test_nx_and_windows_software_bits_at_every_level_are_not_part_of_the_frame(self):
        # Windows entries nearly always carry NX (bit 63) and use bits 52-62 for its own purposes; the frame
        # is bits 12-51 only (Intel SDM 3A, 4.5).
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        for level in ("pml4", "pdpt", "pd", "pt"):
            self.set_entry_bits(USER, level, HIGH_ENTRY_BITS)
        space = self.space()
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(USER + 0x123), (pa + 0x123, 0x1000))

    def test_nx_and_software_bits_on_large_pages_are_not_part_of_the_frame(self):
        pa = self.image.alloc(made.LARGE_2MB, align=made.LARGE_2MB)
        self.image.poke(pa + 0x12345, MARK)
        self.image.map(self.dtb, KERNEL, pa, made.LARGE_2MB, large=made.LARGE_2MB)
        for level in ("pml4", "pdpt", "pd"):
            self.set_entry_bits(KERNEL, level, HIGH_ENTRY_BITS)
        self.assertEqual(self.space().translate(KERNEL + 0x12345), (pa + 0x12345, 0x200000))

    def test_bit_7_of_a_top_level_entry_does_not_make_a_large_page(self):
        # PS is reserved in a PML4 entry (Intel SDM 3A, 4.5): the entry still points at a PDPT.
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        self.set_entry_bits(USER, "pml4", made.LARGE)
        space = self.space()
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(USER + 0x123), (pa + 0x123, 0x1000))

    def test_bit_7_of_a_last_level_entry_is_pat_and_maps_a_4_kb_page(self):
        # In a 4 KB entry, bit 7 is PAT, not PS (Intel SDM 3A, 4.5).
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        self.set_entry_bits(USER, "pt", made.LARGE)
        self.assertEqual(self.space().translate(USER + 0x123), (pa + 0x123, 0x1000))

    # ---- what is not present is not read ----------------------------------------------------------------

    def test_an_entry_that_is_not_present_at_any_level_is_not_in_the_capture(self):
        for level in ("pml4", "pdpt", "pd", "pt"):
            with self.subTest(level=level):
                self.setUp()
                pa = self.page_with(MARK)
                self.image.map(self.dtb, USER, pa, made.PAGE)
                self.image.clear_present(self.dtb, USER, level)     # the frame stays: real bytes lie behind it
                self.assertMissing(self.space(), USER + 0x123)

    def test_a_not_present_large_page_is_not_in_the_capture(self):
        pa = self.image.alloc(made.LARGE_2MB, align=made.LARGE_2MB)
        self.image.poke(pa + 0x40, MARK)
        self.image.map(self.dtb, KERNEL, pa, made.LARGE_2MB, large=made.LARGE_2MB, present=False)
        self.assertMissing(self.space(), KERNEL + 0x40)

    def test_a_page_that_was_never_mapped_is_not_in_the_capture(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        self.assertMissing(self.space(), USER + made.PAGE)

    def test_a_present_page_whose_bytes_are_not_in_the_file_is_not_in_the_capture(self):
        self.image.map(self.dtb, USER, 0x7000000, made.PAGE)     # nothing was ever written there
        self.assertMissing(self.space(), USER)

    def test_demand_zero_and_paged_out_entries_are_never_read_as_zeros(self):
        demand_zero = 4 << 5                    # a protection value only: Windows' "zero page on first touch"
        paged_out = (0x1234 << 32) | (4 << 5)   # PageFileHigh set: the page is in the paging file
        for entry in (demand_zero, paged_out):
            with self.subTest(entry=hex(entry)):
                self.setUp()
                self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
                self.image.poke(self.image.entry_address(self.dtb, USER, "pt"), struct.pack("<Q", entry))
                for policy in ALL_POLICIES:
                    self.assertMissing(self.space(policy), USER + 0x123)

    # ---- whole or nothing ----------------------------------------------------------------------------------

    def test_a_read_across_two_present_pages_is_whole(self):
        first, second = self.page_with(b"A" * 8, at=0xFF8), self.page_with(b"B" * 8, at=0)
        self.image.alloc()                                       # the two frames do not touch
        self.image.map(self.dtb, USER, first, made.PAGE)
        self.image.map(self.dtb, USER + made.PAGE, second, made.PAGE)
        self.assertEqual(self.space().read(USER + 0xFF8, 16), b"A" * 8 + b"B" * 8)

    def test_a_read_across_a_present_and_a_missing_page_fails_as_a_whole(self):
        self.image.map(self.dtb, USER, self.page_with(b"A" * 8, at=0xFF8), made.PAGE)
        space = self.space()
        self.assertEqual(space.read(USER + 0xFF8, 8), b"A" * 8)
        with self.assertRaises(NotInCapture):
            space.read(USER + 0xFF8, 16)

    def test_a_read_of_no_bytes_is_empty_and_a_negative_length_is_a_mistake(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        space = self.space()
        self.assertEqual(space.read(USER, 0), b"")
        with self.assertRaises(ValueError):
            space.read(USER, -1)

    # ---- the forms of an address ----------------------------------------------------------------------------

    def test_the_48_bit_and_the_full_form_of_a_kernel_address_read_the_same(self):
        pa = self.page_with(MARK)
        self.image.map(self.dtb, KERNEL, pa, made.PAGE)
        space = self.space()
        short = (KERNEL + 0x123) & made.MASK48
        self.assertEqual(space.read(short, len(MARK)), MARK)
        self.assertEqual(space.read(KERNEL + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(short), (pa + 0x123, 0x1000))
        self.assertEqual(paging.full_form(short), KERNEL + 0x123)

    def test_a_user_address_stays_a_user_address(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        self.image.map(self.dtb, USER | 0xFFFF800000000000, self.page_with(OTHER), made.PAGE)
        self.assertEqual(self.space().read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(paging.full_form(USER), USER)

    def test_an_address_that_is_neither_form_is_not_in_the_capture(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        space = self.space()
        for address in (0x0001000000000000 | USER, 1 << 64, -1):
            with self.subTest(address=hex(address)):
                self.assertIsNone(paging.full_form(address))
                self.assertMissing(space, address)

    def test_a_read_never_runs_from_the_top_of_user_memory_into_kernel_memory(self):
        top_user, bottom_kernel = 0x00007FFFFFFFF000, 0xFFFF800000000000
        self.image.map(self.dtb, top_user, self.page_with(b"U" * 8, at=0xFF8), made.PAGE)
        self.image.map(self.dtb, bottom_kernel, self.page_with(b"K" * 8, at=0), made.PAGE)
        space = self.space()
        self.assertEqual(space.read(bottom_kernel & made.MASK48, 8), b"K" * 8)
        with self.assertRaises(NotInCapture):
            space.read(top_user + 0xFF8, 16)

    def test_a_read_never_runs_past_the_end_of_the_address_space(self):
        last = 0xFFFFFFFFFFFFF000
        self.image.map(self.dtb, last, self.page_with(b"E" * 8, at=0xFF8), made.PAGE)
        space = self.space()
        self.assertEqual(space.read(last + 0xFF8, 8), b"E" * 8)
        with self.assertRaises(NotInCapture):
            space.read(last + 0xFF8, 16)

    # ---- Windows' entries that are not valid, under each policy ------------------------------------------

    def test_a_transition_page_is_read_only_under_a_policy_that_allows_it(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE, transition=True)
        self.assertMissing(self.space(VALID_ONLY), USER + 0x123)
        self.assertEqual(self.space(WITH_TRANSITION).read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(self.space(WITH_TRANSITION_AND_PROTOTYPE).read(USER + 0x123, len(MARK)), MARK)

    def shared_page(self, prototype_transition=False):
        """A user page whose entry is a prototype entry; the prototype entry, in kernel memory, holds the
        page that has MARK in it. Returns the physical address of the page."""
        pa = self.page_with(MARK)
        table = self.image.alloc()
        self.image.poke(table + 0x18, self.image.prototype_entry(pa, transition=prototype_transition))
        self.image.map(self.dtb, PROTOS, table, made.PAGE)
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=PROTOS + 0x18)
        return pa

    def test_a_prototype_page_is_read_only_under_a_policy_that_allows_it(self):
        pa = self.shared_page()
        self.assertMissing(self.space(VALID_ONLY), USER + 0x123)
        self.assertMissing(self.space(WITH_TRANSITION), USER + 0x123)
        space = self.space(WITH_TRANSITION_AND_PROTOTYPE)
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)
        self.assertEqual(space.translate(USER + 0x123), (pa + 0x123, 0x1000))

    def test_a_prototype_entry_in_transition_is_read_only_when_transition_is_allowed(self):
        self.shared_page(prototype_transition=True)
        self.assertMissing(self.space(PagePolicy(transition=False, prototype=True)), USER + 0x123)
        self.assertEqual(self.space(WITH_TRANSITION_AND_PROTOTYPE).read(USER + 0x123, len(MARK)), MARK)

    def test_a_prototype_entry_that_is_itself_not_present_is_not_in_the_capture(self):
        table = self.image.alloc()
        self.image.poke(table + 0x18, struct.pack("<Q", 4 << 5))     # demand zero, not a page
        self.image.map(self.dtb, PROTOS, table, made.PAGE)
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=PROTOS + 0x18)
        self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_a_prototype_entry_whose_own_page_is_not_mapped_is_not_in_the_capture(self):
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=PROTOS + 0x18)
        self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_an_upper_level_entry_in_transition_is_not_followed(self):
        # Windows' not-valid states are read at the last level only: a page directory entry with the
        # Transition bit and a real table behind it still ends the walk.
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        at = self.image.entry_address(self.dtb, USER, "pd")
        entry = struct.unpack("<Q", self.image.peek(at, 8))[0]
        self.image.poke(at, struct.pack("<Q", (entry & ~made.PRESENT) | made.TRANSITION))
        self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_a_prototype_is_followed_one_step_only(self):
        # The page that holds the shared entry is itself mapped by a prototype entry: a chain, not followed.
        pa = self.page_with(MARK)
        table = self.image.alloc()
        self.image.poke(table + 0x18, self.image.prototype_entry(pa))
        second = self.image.alloc()
        self.image.poke(second + 0x20, self.image.prototype_entry(table))
        self.image.map(self.dtb, PROTOS + made.PAGE, second, made.PAGE)
        self.image.map(self.dtb, PROTOS, None, made.PAGE, prototype=PROTOS + made.PAGE + 0x20)
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=PROTOS + 0x18)
        self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_a_shared_entry_that_is_itself_a_prototype_is_not_read(self):
        # Prototype and Transition both set, with a frame: not a page in memory, whatever the other bits say.
        pa = self.page_with(MARK)
        table = self.image.alloc()
        self.image.poke(table + 0x18, struct.pack("<Q", pa | made.PROTOTYPE | made.TRANSITION))
        self.image.map(self.dtb, PROTOS, table, made.PAGE)
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=PROTOS + 0x18)
        self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_a_prototype_address_that_is_not_an_aligned_kernel_address_is_not_followed(self):
        pa = self.page_with(MARK)
        table = self.image.alloc()
        self.image.poke(table + 0x1C, self.image.prototype_entry(pa))          # misaligned, in kernel memory
        self.image.map(self.dtb, PROTOS, table, made.PAGE)
        user_table = self.image.alloc()
        self.image.poke(user_table + 0x18, self.image.prototype_entry(pa))     # aligned, in user memory
        self.image.map(self.dtb, USER + 0x10000, user_table, made.PAGE)
        for where in (PROTOS + 0x1C, USER + 0x10000 + 0x18):
            with self.subTest(where=hex(where)):
                self.image.map(self.dtb, USER, None, made.PAGE, prototype=where)
                self.assertMissing(self.space(WITH_TRANSITION_AND_PROTOTYPE), USER + 0x123)

    def test_a_prototype_entry_that_says_look_at_the_region_record_is_never_read(self):
        # Make the trap real: the address that value would give if taken as an address holds a valid entry.
        table = self.image.alloc()
        self.image.poke(table, self.image.prototype_entry(self.page_with(MARK)))
        self.image.map(self.dtb, 0xFFFFFFFFFFFF0000, table, made.PAGE)
        self.image.map(self.dtb, USER, None, made.PAGE, prototype=made.LOOK_AT_REGION)
        for policy in ALL_POLICIES:
            self.assertMissing(self.space(policy), USER + 0x123)

    # ---- the named policies, and the bits of an entry -----------------------------------------------------

    def test_kernel_and_program_memory_each_have_a_named_policy(self):
        # Kernel memory: lab round L2 picked WITH_TRANSITION (order a27, 2026-11-30). Program memory: lab
        # round L3 picked the same (order a28, 2026-11-30; rule A74).
        self.assertEqual(paging.KERNEL_POLICY, WITH_TRANSITION)
        self.assertEqual(paging.PROGRAM_POLICY, WITH_TRANSITION)
        self.assertEqual(VALID_ONLY, PagePolicy(transition=False, prototype=False))
        self.assertEqual(WITH_TRANSITION, PagePolicy(transition=True, prototype=False))
        self.assertEqual(WITH_TRANSITION_AND_PROTOTYPE, PagePolicy(transition=True, prototype=True))
        with self.assertRaises(AttributeError):
            VALID_ONLY.transition = True

    def test_a_policy_that_is_not_a_page_policy_is_refused(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        for wrong in (None, "VALID_ONLY", (False, False)):
            with self.subTest(policy=wrong):
                with self.assertRaises(TypeError):
                    self.space(wrong)

    def test_bits_taken_from_the_symbols_decide_how_an_entry_is_read(self):
        # A made-up symbol file that puts Transition at bit 52: an entry with only bit 52 (and a frame) is in
        # transition under those bits, and is not under the default bits.
        moved = FakeSymbols({("_MMPTE_TRANSITION", "Transition"): (0, 52, 1)})
        pa = self.page_with(MARK)
        self.image.map(self.dtb, USER, pa, made.PAGE)
        self.image.poke(self.image.entry_address(self.dtb, USER, "pt"), struct.pack("<Q", pa | 1 << 52))
        self.assertMissing(self.space(WITH_TRANSITION), USER + 0x123)
        bits = PteBits.from_symbols(moved)
        self.assertEqual(bits.transition, 52)
        self.assertEqual(self.space(WITH_TRANSITION, bits=bits).read(USER + 0x123, len(MARK)), MARK)

    def test_the_cache_of_table_pages_keeps_to_its_limit(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        self.image.map(self.dtb, KERNEL, self.page_with(OTHER), made.PAGE)
        space = self.space()
        space.TABLE_CACHE_PAGES = 2
        space.read(USER + 0x123, len(MARK))
        space.read(KERNEL + 0x123, len(OTHER))
        # The cache is private on purpose: no caller needs its size, so the test looks inside.
        self.assertEqual(len(space._tables), 2)
        self.assertEqual(space.read(USER + 0x123, len(MARK)), MARK)


class OverARawImage(Base, unittest.TestCase):
    FORM = "raw"


class OverAnElfCore(Base, unittest.TestCase):
    FORM = "elf"

    def test_a_page_table_that_is_not_in_the_file_is_not_in_the_capture(self):
        self.image.map(self.dtb, USER, self.page_with(MARK), made.PAGE)
        table = self.image.entry_address(self.dtb, USER, "pt") & ~0xFFF
        ranges = []
        for start, end in made.runs(self.image):            # every written page but the page table itself
            for piece in ((start, min(end, table)), (max(start, table + made.PAGE), end)):
                if piece[0] < piece[1]:
                    ranges.append(piece)
        self.assertMissing(self.space(ranges=ranges), USER + 0x123)


class FakeSymbols:
    """Stands in for a symbol file: bitfield(record, member) -> (byte offset, bit position, bit length), and
    KeyError for anything it does not hold, as tpwaits/own/pdb.py's Symbols will."""

    def __init__(self, fields):
        self.fields = fields

    def bitfield(self, record, member):
        return self.fields[(record, member)]


# Windows' bit positions as both lab kernels' public symbol files give them (_MMPTE_HARDWARE, _MMPTE_TRANSITION,
# _MMPTE_PROTOTYPE; checked by hand on 2026-11-30, numbers only).
LAB_KERNEL_FIELDS = {
    ("_MMPTE_HARDWARE", "Valid"): (0, 0, 1),
    ("_MMPTE_HARDWARE", "LargePage"): (0, 7, 1),
    ("_MMPTE_HARDWARE", "PageFrameNumber"): (0, 12, 40),
    ("_MMPTE_TRANSITION", "Transition"): (0, 11, 1),
    ("_MMPTE_TRANSITION", "PageFrameNumber"): (0, 12, 40),
    ("_MMPTE_PROTOTYPE", "Prototype"): (0, 10, 1),
    ("_MMPTE_PROTOTYPE", "ProtoAddress"): (0, 16, 48),
}


class EntryBits(unittest.TestCase):

    def test_the_default_bits_are_those_the_lab_kernels_symbol_files_give(self):
        self.assertEqual(PteBits.from_symbols(FakeSymbols(LAB_KERNEL_FIELDS)), paging.DEFAULT_BITS)

    def test_a_field_the_symbols_do_not_hold_keeps_its_default(self):
        self.assertEqual(PteBits.from_symbols(FakeSymbols({})), paging.DEFAULT_BITS)

    def test_a_field_whose_byte_offset_is_not_0_counts_from_that_byte(self):
        bits = PteBits.from_symbols(FakeSymbols({("_MMPTE_PROTOTYPE", "Prototype"): (1, 2, 1)}))
        self.assertEqual(bits.prototype, 10)

    def test_a_flag_that_is_not_one_bit_is_refused(self):
        with self.assertRaises(ValueError):
            PteBits.from_symbols(FakeSymbols({("_MMPTE_HARDWARE", "Valid"): (0, 0, 2)}))

    def test_a_field_that_does_not_fit_in_the_entry_is_refused(self):
        with self.assertRaises(ValueError):
            PteBits.from_symbols(FakeSymbols({("_MMPTE_PROTOTYPE", "ProtoAddress"): (0, 20, 48)}))

    def test_a_field_given_in_another_shape_is_refused(self):
        with self.assertRaises(ValueError):
            PteBits.from_symbols(FakeSymbols({("_MMPTE_HARDWARE", "Valid"): (0, 0)}))


class Contract(unittest.TestCase):

    def test_not_in_capture_carries_its_facts_text_or_none(self):
        self.assertIsNone(NotInCapture().text)
        self.assertEqual(str(NotInCapture()), "not in the capture")
        self.assertEqual(NotInCapture(text="not in the capture: X.Y at 0x10").text, "not in the capture: X.Y at 0x10")

    def test_the_memory_contract_has_no_reader_of_its_own(self):
        with self.assertRaises(NotImplementedError):
            Memory().read(0, 1)


if __name__ == "__main__":
    unittest.main()
