#!/usr/bin/env python3
"""The own reader's capture files: physical memory from a raw image or a QEMU ELF core file.

Run: python3 -I tests/test_own_capture.py

The files are made up by tests/_made_image.py, which is written from the format definitions and shares no
code with tpwaits/own/capture.py. Expected bytes are the bytes the test itself put at an address. The one
rule above all: memory that is not in the file is never returned, not even as zeros.
"""
import errno
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import _made_image as made                                  # noqa: E402

from tpwaits.own import capture                             # noqa: E402
from tpwaits.own.capture import CaptureError                # noqa: E402

MARK = b"made-up bytes, here on purpose"

# Byte offsets of the fields a test changes, from the System V gABI's Elf64_Ehdr, Elf64_Phdr and Elf64_Shdr.
EI_DATA = 5
E_SHOFF_AT = 40
E_PHENTSIZE_AT = 54
E_SHENTSIZE_AT = 58
P_TYPE_AT = 0
P_FILESZ_AT = 32
P_MEMSZ_AT = 40
SH_INFO_AT = 44
PT_PHDR = 6                       # a program header type that is neither PT_LOAD nor PT_NOTE


def program_header_at(index):
    """The file offset of program header `index` as write_elf lays them out (right after the ELF header)."""
    return made.ELF_HEADER.size + index * made.PROGRAM_HEADER.size


class Files(unittest.TestCase):
    """A temporary folder for each test, and a way to open what is written there."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def path(self, name="capture"):
        return os.path.join(self.folder.name, name)

    def opened(self, path):
        physical = capture.open_capture(path)
        self.addCleanup(physical.close)
        return physical

    def refused(self, path):
        with self.assertRaises(CaptureError) as caught:
            capture.open_capture(path)
        return str(caught.exception)


class RawImages(Files):

    def raw(self, **options):
        image = made.Image()
        image.poke(0x5123, MARK)
        image.poke(0x1FFF0, b"z" * 16)              # the last bytes of the file
        made.write_raw(self.path(), image, **options)
        return self.opened(self.path())

    def test_a_raw_image_is_read_at_the_physical_address_that_is_its_file_offset(self):
        physical = self.raw()
        self.assertEqual(physical.format, "raw")
        self.assertEqual(physical.read(0x5123, len(MARK)), MARK)
        self.assertEqual(physical.ranges(), [(0, 0x20000)])

    def test_a_read_that_runs_past_the_end_of_a_raw_image_gives_none_not_zeros(self):
        physical = self.raw()
        self.assertEqual(physical.read(0x1FFF0, 16), b"z" * 16)
        self.assertIsNone(physical.read(0x1FFF8, 16))
        self.assertIsNone(physical.read(0x20000, 1))

    def test_a_zero_pad_in_a_raw_image_reads_as_the_zeros_the_file_holds(self):
        # A raw file holds every address up to its end; a pad cannot be told from zero memory.
        physical = self.raw(zero=[(0x5000, 0x6000)])
        self.assertEqual(physical.read(0x5123, len(MARK)), bytes(len(MARK)))

    def test_a_raw_image_gives_no_cpu_hints(self):
        self.assertEqual(self.raw().cpu_hints(), [])

    def test_a_read_of_no_bytes_is_empty_and_a_negative_length_is_a_mistake(self):
        physical = self.raw()
        self.assertEqual(physical.read(0x5123, 0), b"")
        with self.assertRaises(ValueError):
            physical.read(0x5123, -1)

    def test_a_negative_address_is_not_in_the_file(self):
        self.assertIsNone(self.raw().read(-1, 2))

    def test_an_empty_file_is_refused(self):
        open(self.path(), "wb").close()
        self.assertIn("empty", self.refused(self.path()))

    def test_a_missing_file_is_refused_with_its_name(self):
        self.assertIn("nothing-here", self.refused(self.path("nothing-here")))


class ElfCores(Files):

    def image(self):
        image = made.Image()
        image.alloc(0x3000)                          # 0x10000 .. 0x13000
        image.poke(0x10FF0, b"a" * 0x10 + b"b" * 0x10)
        image.poke(0x20010, MARK)
        return image

    def elf(self, image=None, **options):
        made.write_elf(self.path(), image or self.image(), **options)
        return self.opened(self.path())

    def test_an_elf_core_is_read_by_the_physical_address_of_each_segment(self):
        physical = self.elf(ranges=[(0x10000, 0x12000), (0x20000, 0x21000)])
        self.assertEqual(physical.format, "elf")
        self.assertEqual(physical.read(0x20010, len(MARK)), MARK)
        self.assertEqual(physical.read(0x10FF0, 0x20), b"a" * 0x10 + b"b" * 0x10)
        self.assertEqual(physical.ranges(), [(0x10000, 0x12000), (0x20000, 0x21000)])

    def test_memory_between_segments_is_not_in_the_file(self):
        physical = self.elf(ranges=[(0x10000, 0x12000), (0x20000, 0x21000)])
        self.assertIsNone(physical.read(0x12000, 8))
        self.assertIsNone(physical.read(0x11FF8, 0x10))          # starts in a segment, ends in the gap
        self.assertIsNone(physical.read(0x0, 8))

    def test_a_read_across_two_adjacent_segments_is_whole(self):
        physical = self.elf(ranges=[(0x10000, 0x11000), (0x11000, 0x12000)])
        self.assertEqual(physical.read(0x10FF0, 0x20), b"a" * 0x10 + b"b" * 0x10)

    def test_a_tail_described_but_not_in_the_file_is_missing(self):
        physical = self.elf(ranges=[(0x10000, 0x12000), (0x20000, 0x21000)], memsz_extra=0x1000)
        self.assertIsNone(physical.read(0x21000, 1))
        self.assertIsNone(physical.read(0x20FF8, 0x10))
        self.assertEqual(physical.ranges(), [(0x10000, 0x12000), (0x20000, 0x21000)])

    def test_the_count_of_segments_is_found_in_section_header_0_under_pn_xnum(self):
        physical = self.elf(ranges=[(0x10000, 0x12000), (0x20000, 0x21000)], pn_xnum=True)
        self.assertEqual(physical.read(0x20010, len(MARK)), MARK)
        self.assertEqual(physical.ranges(), [(0x10000, 0x12000), (0x20000, 0x21000)])

    def test_the_qemu_notes_give_each_page_table_base_once_in_order(self):
        physical = self.elf(cr3s=(0x1AB000, 0x1AB000, 0x2CD000))
        self.assertEqual(physical.cpu_hints(), [0x1AB000, 0x2CD000])

    def test_a_core_with_no_qemu_note_gives_no_hints(self):
        self.assertEqual(self.elf().cpu_hints(), [])

    def test_a_qemu_note_of_another_version_is_no_hint(self):
        made.write_elf(self.path(), self.image(), cr3s=(0x1AB000,))
        with open(self.path(), "r+b") as stream:
            data = stream.read()
            at = data.index(b"QEMU\0") + 8                  # the name is padded to 8 bytes; the state follows
            stream.seek(at)
            stream.write(struct.pack("<I", 2))
        self.assertEqual(self.opened(self.path()).cpu_hints(), [])

    def test_a_file_cut_inside_the_memory_is_refused(self):
        made.write_elf(self.path(), self.image(), ranges=[(0x10000, 0x12000)])
        size = os.path.getsize(self.path())
        made.write_elf(self.path(), self.image(), ranges=[(0x10000, 0x12000)], cut_at=size - 1)
        self.assertIn("cut short", self.refused(self.path()))

    def test_a_file_cut_inside_its_headers_is_refused(self):
        for cut in (40, made.ELF_HEADER.size + 10):
            made.write_elf(self.path(), self.image(), cut_at=cut)
            self.assertIn("cut short", self.refused(self.path()))

    def test_a_file_cut_before_section_header_0_under_pn_xnum_is_refused(self):
        # Three program headers (the note and two runs of pages), then section header 0: cut 8 bytes into it.
        section_at = made.ELF_HEADER.size + 3 * made.PROGRAM_HEADER.size
        made.write_elf(self.path(), self.image(), pn_xnum=True, cut_at=section_at + 8)
        self.assertIn("cut short", self.refused(self.path()))

    def test_a_note_that_runs_past_its_segment_is_refused(self):
        made.write_elf(self.path(), self.image(), cr3s=(0x1AB000,))
        with open(self.path(), "r+b") as stream:
            data = stream.read()
            at = data.index(b"QEMU\0") - made.NOTE_HEADER.size
            stream.seek(at + 4)
            stream.write(struct.pack("<I", 0x100000))       # descsz far past the note segment
        self.assertIn("note", self.refused(self.path()))

    def test_segments_that_overlap_are_refused(self):
        made.write_elf(self.path(), self.image(), ranges=[(0x10000, 0x12000), (0x11000, 0x13000)])
        self.assertIn("overlap", self.refused(self.path()))

    def test_a_core_that_holds_no_memory_is_refused(self):
        made.write_elf(self.path(), self.image(), ranges=[])
        self.assertIn("no memory", self.refused(self.path()))

    def test_an_elf_file_that_is_not_a_64_bit_x86_core_is_refused_in_plain_words(self):
        for options, words in (({"elf_class": 1}, "it is 32-bit"),
                               ({"elf_type": 2}, "it is not a core file (type 2)"),
                               ({"machine": 183}, "it is not for x86-64 (machine 183)")):
            made.write_elf(self.path(), self.image(), **options)
            reason = self.refused(self.path())
            self.assertIn("not a 64-bit x86 core file", reason, options)
            self.assertIn(words, reason, options)

    def test_a_big_endian_elf_core_is_refused_not_read_as_raw(self):
        made.write_elf(self.path(), self.image())
        self.patch("B", EI_DATA, 2)                          # ELFDATA2MSB
        self.assertIn("it is big-endian", self.refused(self.path()))

    # ---- the rules of the headers, each checked both ways ------------------------------------------------

    def patch(self, layout, at, value):
        """Write one value into the file just written, at a byte offset, in the struct layout given."""
        with open(self.path(), "r+b") as stream:
            stream.seek(at)
            stream.write(struct.pack("<" + layout, value))

    def test_program_headers_of_another_size_are_refused(self):
        made.write_elf(self.path(), self.image())
        self.patch("H", E_PHENTSIZE_AT, 32)
        self.assertIn("program headers of 32 bytes", self.refused(self.path()))

    def test_pn_xnum_with_no_usable_section_header_0_is_refused(self):
        for field, value in ((E_SHOFF_AT, ("Q", 0)), (E_SHENTSIZE_AT, ("H", 32))):
            with self.subTest(field=field):
                made.write_elf(self.path(), self.image(), pn_xnum=True)
                self.patch(value[0], field, value[1])
                self.assertIn("section header 0", self.refused(self.path()))

    def test_a_huge_segment_count_under_pn_xnum_is_refused_before_any_header_is_read(self):
        ranges = [(0x10000, 0x12000), (0x20000, 0x21000)]
        made.write_elf(self.path(), self.image(), ranges=ranges, pn_xnum=True)
        section_at = made.ELF_HEADER.size + 3 * made.PROGRAM_HEADER.size
        self.patch("I", section_at + SH_INFO_AT, 0xFFFFFFFF)
        reason = self.refused(self.path())
        self.assertIn("the program-header table (4294967295 headers)", reason)

    def test_a_load_with_more_bytes_in_the_file_than_in_memory_is_refused(self):
        made.write_elf(self.path(), self.image(), ranges=[(0x10000, 0x12000), (0x20000, 0x21000)])
        self.patch("Q", program_header_at(1) + P_MEMSZ_AT, 0x1000)       # its p_filesz is 0x2000
        self.assertIn("program header 1 holds more bytes in the file than in memory", self.refused(self.path()))

    def test_a_load_with_no_bytes_and_a_header_of_another_type_are_skipped(self):
        for field, layout, value in ((P_FILESZ_AT, "Q", 0), (P_TYPE_AT, "I", PT_PHDR)):
            with self.subTest(field=field):
                made.write_elf(self.path(), self.image(), ranges=[(0x10000, 0x12000), (0x20000, 0x21000)])
                self.patch(layout, program_header_at(2) + field, value)
                physical = self.opened(self.path())
                self.assertEqual(physical.ranges(), [(0x10000, 0x12000)])
                self.assertIsNone(physical.read(0x20010, len(MARK)))

    def test_segments_written_out_of_order_are_read_in_order(self):
        physical = self.elf(ranges=[(0x20000, 0x21000), (0x10000, 0x12000)])
        self.assertEqual(physical.ranges(), [(0x10000, 0x12000), (0x20000, 0x21000)])
        self.assertEqual(physical.read(0x20010, len(MARK)), MARK)
        self.assertEqual(physical.read(0x10FF0, 0x20), b"a" * 0x10 + b"b" * 0x10)

    def test_a_note_header_cut_by_the_end_of_its_segment_is_refused(self):
        made.write_elf(self.path(), self.image(), cr3s=(0x1AB000,))
        self.patch("Q", program_header_at(0) + P_FILESZ_AT, made.NOTE_HEADER.size - 4)
        self.assertIn("a note header runs past", self.refused(self.path()))

    def test_a_qemu_note_too_short_to_hold_cr3_gives_no_hint(self):
        # cr[3] is the 8 bytes at 416, so 424 bytes is the least that holds it.
        for desc_size, hints in ((400, []), (424, [0x1AB000])):
            with self.subTest(desc_size=desc_size):
                made.write_elf(self.path(), self.image(), cr3s=(0x1AB000,), qemu_desc_size=desc_size)
                self.assertEqual(self.opened(self.path()).cpu_hints(), hints)

    def test_a_qemu_state_whose_own_size_is_too_small_for_cr3_gives_no_hint(self):
        for state_size, hints in ((400, []), (424, [0x1AB000])):
            with self.subTest(state_size=state_size):
                made.write_elf(self.path(), self.image(), cr3s=(0x1AB000,), qemu_state_size=state_size)
                self.assertEqual(self.opened(self.path()).cpu_hints(), hints)


class OpeningAndClosing(Files):

    def test_a_path_that_is_not_a_regular_file_is_refused_without_waiting(self):
        paths = [os.devnull]
        if hasattr(os, "mkfifo"):                    # a named pipe would block a plain open() for ever
            os.mkfifo(self.path("pipe"))
            paths.append(self.path("pipe"))
        for path in paths:
            with self.subTest(path=path):
                self.assertIn("not a regular file", self.refused(path))

    def test_a_file_that_cannot_be_mapped_is_refused_with_one_line(self):
        image = made.Image()
        image.poke(0x5123, MARK)
        made.write_raw(self.path(), image)
        failure = OSError(errno.ENODEV, "Operation not supported by device")
        with mock.patch.object(capture.mmap, "mmap", side_effect=failure):
            reason = self.refused(self.path())
        self.assertIn("cannot be mapped", reason)
        self.assertNotIn("\n", reason)

    def test_a_read_after_close_is_a_plain_mistake(self):
        image = made.Image()
        image.poke(0x5123, MARK)
        made.write_raw(self.path(), image)
        physical = capture.open_capture(self.path())
        physical.close()
        with self.assertRaises(ValueError) as caught:
            physical.read(0x5123, 4)
        self.assertIn("the capture is closed", str(caught.exception))


class KindsOutOfScope(Files):
    """A17: a file of a known kind the reader does not take is refused with one line naming the kind. Raw is
    assumed only when no known header is found."""

    KINDS = (
        (b"PAGEDU64", "Windows crash dump"),
        (b"PAGEDUMP", "Windows crash dump"),
        (b"MDMP\x93\xa7", "Windows minidump"),
        (b"PK\x03\x04", "zip container"),
        (b"hibr", "hibernation file"), (b"HIBR", "hibernation file"), (b"wake", "hibernation file"),
        (b"WAKE", "hibernation file"), (b"rstr", "hibernation file"), (b"RSTR", "hibernation file"),
        (b"\x1f\x8b\x08", "compressed file (gzip)"),
        (b"\xfd7zXZ\x00", "compressed file (xz)"),
        (b"BZh9", "compressed file (bzip2)"),
        (b"\x28\xb5\x2f\xfd", "compressed file (zstd)"),
        (b"7z\xbc\xaf\x27\x1c", "compressed file (7-Zip)"),
        (b"MSCF\x00\x00\x00\x00", "compressed file (cabinet)"),
        (b"BZh1", "compressed file (bzip2)"),
        (b"EVF\x09\x0d\x0a\xff\x00", "EWF (E01) evidence file"),
        (b"EMiL\x01\x00\x00\x00", "LiME memory file"),
    )

    def test_each_known_kind_is_refused_with_one_line_that_names_it(self):
        for head, kind in self.KINDS:
            with open(self.path(), "wb") as stream:
                stream.write(head + bytes(0x2000 - len(head)))
            reason = self.refused(self.path())
            self.assertIn(kind, reason, head)
            self.assertNotIn("\n", reason)

    def test_a_file_that_only_begins_like_a_known_kind_is_raw(self):
        # gzip needs its method byte 8 (RFC 1952); bzip2 needs a block-size digit 1 to 9 after "BZh".
        for head in (b"PAGE\x00\x00\x00\x00", b"PK\x00\x00", b"MD", b"\x7fEL", b"\x1f\x8b\x00\xf0",
                     b"BZh\x00", b"BZh0", b"EVF\x09\x00", b"EMi"):
            with open(self.path(), "wb") as stream:
                stream.write(head + bytes(0x2000 - len(head)))
            physical = capture.open_capture(self.path())
            self.assertEqual(physical.format, "raw", head)
            physical.close()


if __name__ == "__main__":
    unittest.main()
