#!/usr/bin/env python3
"""The tool's own symbol reader (tpwaits/own/pdb.py) and the table of what it must find (tpwaits/own/needs.py).

Run: python3 -I tests/test_own_pdb.py

Two kinds of file are read:

    made-up files   written by tests/_made_pdb.py, which shares no code with the reader. Each expected number
                    below is worked out by hand from the format, in the comment beside it, not by running the
                    reader.
    the real files  Microsoft's two kernel symbol files of the lab builds (Windows Server 2022 and 2025). They
                    are found through the environment variable TPWAITS_TEST_SYMBOLS, else in <repo>/symbols.
                    When they are not there, those tests are SKIPPED with the reason. They are read only;
                    the tests assert numbers and names and print nothing from them.
"""
import ast
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import _made_pdb as made                                    # noqa: E402

from tpwaits import collect                                 # noqa: E402  the shared logic: how meta.offsets is built
from tpwaits.own import needs                               # noqa: E402
from tpwaits.own.pdb import PdbError, read_pdb              # noqa: E402

# The made-up file's identity. Text form: Data1, Data2, Data3 as numbers, then Data4 byte by byte.
GUID = made.guid_bytes(0x12345678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8])
GUID_TEXT = "12345678" "9ABC" "DEF0" "0102030405060708"

# The made-up image's sections: (name, virtual address, virtual size). Segment numbers count from 1.
SECTIONS = [(".text", 0x1000, 0x5000), ("PAGEDATA", 0x20000, 0x1000)]


def made_types():
    """The made-up type stream. Each case the reader must handle is one small record."""
    t = made.Types()
    add = t.add

    # _LIST_ENTRY: two pointers. Flink at 0, Blink at 8, size 16.
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("Flink", made.T_64PVOID, 0),
                                                    made.member("Blink", made.T_64PVOID, 8)))
    list_entry = add(made.LF_STRUCTURE, made.structure("_LIST_ENTRY", fields, 16))

    # _KPROCESS: a forward reference first (as compilers write it), the definition later. Both carry the same
    # unique name, so the forward reference resolves by unique name.
    kprocess_forward = add(made.LF_STRUCTURE, made.structure("_KPROCESS", 0, 0, forward=True,
                                                             unique=".?AU_KPROCESS@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("Header", made.T_UQUAD, 0),
                                                    made.member("DirectoryTableBase", made.T_UQUAD, 0x28)))
    add(made.LF_STRUCTURE, made.structure("_KPROCESS", fields, 0x40, unique=".?AU_KPROCESS@@"))

    # _EPROCESS: its field list is cut in two and joined with LF_INDEX; offsets and size past 0x7FFF need a
    # numeric leaf.
    second = add(made.LF_FIELDLIST, made.field_list(
        made.member("ImageFileName", made.T_UCHAR, 0x8000, made.LF_USHORT),
        made.member("ObjectTable", made.T_64PVOID, 0x8010, made.LF_ULONG)))
    first = add(made.LF_FIELDLIST, made.field_list(made.member("Pcb", kprocess_forward, 0),
                                                   made.member("ActiveProcessLinks", list_entry, 0x58),
                                                   made.index_continuation(second)))
    add(made.LF_STRUCTURE, made.structure("_EPROCESS", first, 0x9000, size_form=made.LF_USHORT))

    # _DISPATCHER_HEADER, the first shape the real files use: the members of an unnamed union written flat in
    # the record's own list, with offsets that overlap (Lock and Type both at 0).
    fields = add(made.LF_FIELDLIST, made.field_list(
        made.member("Lock", made.T_ULONG, 0), made.member("Type", made.T_UCHAR, 0),
        made.member("Signalling", made.T_UCHAR, 1), made.member("SignalState", made.T_ULONG, 4),
        made.member("WaitListHead", list_entry, 8)))
    add(made.LF_STRUCTURE, made.structure("_DISPATCHER_HEADER", fields, 0x18))

    # _MMVAD_SHORT, the second shape: a named member "u" whose type is an unnamed union. The union is called
    # "<unnamed-tag>" like hundreds of others, so only its unique name tells it apart. Inside it, VadFlags is
    # a record of bit fields: Protection is 5 bits from bit 7 of the ULONG at the union's start.
    fields = add(made.LF_FIELDLIST, made.field_list(
        made.member("Lock", add(made.LF_BITFIELD, made.bitfield(made.T_ULONG, 1, 0)), 0),
        made.member("Protection", add(made.LF_BITFIELD, made.bitfield(made.T_ULONG, 5, 7)), 0)))
    vad_flags = add(made.LF_STRUCTURE, made.structure("_MMVAD_FLAGS", fields, 4))
    union_forward = add(made.LF_UNION, made.union("<unnamed-tag>", 0, 0, forward=True,
                                                  unique=".?AT<unnamed-type-u>@_MMVAD_SHORT@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("LongFlags", made.T_ULONG, 0),
                                                    made.member("VadFlags", vad_flags, 0)))
    add(made.LF_UNION, made.union("<unnamed-tag>", fields, 4, unique=".?AT<unnamed-type-u>@_MMVAD_SHORT@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("Other", made.T_ULONG, 0)))
    other_unnamed = add(made.LF_UNION, made.union("<unnamed-tag>", fields, 4,
                                                  unique=".?AT<unnamed-type-u1>@_MMVAD@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("VadNode", made.T_UQUAD, 0),
                                                    made.member("u", union_forward, 0x30),
                                                    made.member("u1", other_unnamed, 0x34)))
    add(made.LF_STRUCTURE, made.structure("_MMVAD_SHORT", fields, 0x40))

    # A forward reference with no unique name is resolved by its plain name.
    plain_forward = add(made.LF_STRUCTURE, made.structure("_PLAIN", 0, 0, forward=True))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("Deep", made.T_ULONG, 0xC)))
    add(made.LF_STRUCTURE, made.structure("_PLAIN", fields, 0x10))
    # ... and a forward reference to "<unnamed-tag>" with no unique name cannot be resolved at all.
    nameless_forward = add(made.LF_UNION, made.union("<unnamed-tag>", 0, 0, forward=True))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("p", plain_forward, 0x100),
                                                    made.member("n", nameless_forward, 0x200),
                                                    made.member("v", add(made.LF_MODIFIER,
                                                                         made.modifier(list_entry)), 0x20),
                                                    made.member("bad", 0x7FFF, 0x300)))
    add(made.LF_STRUCTURE, made.structure("_HOLDER", fields, 0x400))

    # Every integer form of a numeric leaf, once each (the value worked out is beside each).
    fields = add(made.LF_FIELDLIST, made.field_list(
        made.member("direct", made.T_ULONG, 0x10),                                     # 0x10
        made.member("char", made.T_ULONG, 5, made.LF_CHAR),                            # 5
        made.member("short", made.T_ULONG, 0x1234, made.LF_SHORT),                     # 0x1234
        made.member("ushort", made.T_ULONG, 0x9000, made.LF_USHORT),                   # 0x9000
        made.member("long", made.T_ULONG, 0x12345, made.LF_LONG),                      # 0x12345
        made.member("ulong", made.T_ULONG, 0x80000000, made.LF_ULONG),                 # 0x80000000
        made.member("quad", made.T_ULONG, 0x100000000, made.LF_QUADWORD),              # 0x100000000
        made.member("uquad", made.T_ULONG, 0x8000000000000000, made.LF_UQUADWORD)))    # 0x8000000000000000
    add(made.LF_STRUCTURE, made.structure("_NUMBERS", fields, 0x10))
    # A negative offset is not an offset.
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, -4, made.LF_SHORT)))
    add(made.LF_STRUCTURE, made.structure("_NEGATIVE", fields, 8))
    # The four real-number forms are not whole numbers: an offset given in one is refused.
    for form in (made.LF_REAL32, made.LF_REAL64, made.LF_REAL80, made.LF_REAL128):
        fields = add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, 0, form)))
        add(made.LF_STRUCTURE, made.structure("_REAL_%X" % form, fields, 8))

    # Two whole records of one name: neither may be found by that name.
    for size in (8, 16):
        fields = add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, 0)))
        add(made.LF_STRUCTURE, made.structure("_TWICE", fields, size))
    # One name twice in one list.
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, 0),
                                                    made.member("x", made.T_ULONG, 4),
                                                    made.member("y", made.T_ULONG, 8)))
    add(made.LF_STRUCTURE, made.structure("_SAME_MEMBER", fields, 0x10))
    # A kind of sub-record the reader does not read.
    fields = add(made.LF_FIELDLIST, made.field_list(made.nested_type("Inner", list_entry),
                                                    made.member("x", made.T_ULONG, 0)))
    add(made.LF_STRUCTURE, made.structure("_ODD", fields, 8))
    # A field list whose continuation points back at itself.
    loop = made.FIRST_TYPE_INDEX + len(t.records)
    add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, 0), made.index_continuation(loop)))
    add(made.LF_STRUCTURE, made.structure("_LOOP", loop, 8))
    # A field list that is no field list: the record's list index names a bit field record.
    add(made.LF_STRUCTURE, made.structure("_NOT_A_LIST", add(made.LF_BITFIELD, made.bitfield(made.T_ULONG, 1, 0)), 8))
    # A pad byte 0xF0 says "skip no bytes", which would never move on.
    add(made.LF_STRUCTURE, made.structure("_BAD_PAD", t.add_raw(made.Types.encode(
        made.LF_FIELDLIST, made.member("x", made.T_ULONG, 0) + b"\xf0\x00\x00\x00")), 8))
    # Two modifiers that point at each other.
    first_modifier = made.FIRST_TYPE_INDEX + len(t.records)
    add(made.LF_MODIFIER, made.modifier(first_modifier + 1))
    add(made.LF_MODIFIER, made.modifier(first_modifier))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("m", first_modifier, 0)))
    add(made.LF_STRUCTURE, made.structure("_MODIFIER_LOOP", fields, 8))
    # A class record (LF_CLASS) is read as a structure is.
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("x", made.T_ULONG, 0x18)))
    add(made.LF_CLASS, made.structure("_A_CLASS", fields, 0x20))

    # A numeric leaf 0x8010 is no form cvinfo.h defines for a whole number.
    add(made.LF_STRUCTURE, made.structure("_ODD_NUMBER", add(made.LF_FIELDLIST, struct.pack(
        "<HHI", made.LF_MEMBER, 3, made.T_ULONG) + struct.pack("<HI", 0x8010, 0) + made.name("x")), 8))
    # A last pad byte 0xF3 says "skip three bytes", but the list ends after it.
    pad_past = made.member("x", made.T_ULONG, 0) + b"\xf3"
    add(made.LF_STRUCTURE, made.structure("_PAD_PAST", t.add_raw(
        struct.pack("<HH", 2 + len(pad_past), made.LF_FIELDLIST) + pad_past), 8))

    # A field list goes on in at most one other list, named by its last sub-record.
    list_one = add(made.LF_FIELDLIST, made.field_list(made.member("one", made.T_ULONG, 4)))
    list_two = add(made.LF_FIELDLIST, made.field_list(made.member("two", made.T_ULONG, 8)))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("zero", made.T_ULONG, 0),
                                                    made.index_continuation(list_one),
                                                    made.index_continuation(list_two)))
    add(made.LF_STRUCTURE, made.structure("_TWO_INDEX", fields, 0x10))
    fields = add(made.LF_FIELDLIST, made.field_list(made.index_continuation(list_one),
                                                    made.member("late", made.T_ULONG, 0)))
    add(made.LF_STRUCTURE, made.structure("_AFTER_INDEX", fields, 0x10))

    # Bit fields: the highest bit of a 64-bit value is fine; no bits, or bits past bit 63, are not.
    fields = add(made.LF_FIELDLIST, made.field_list(
        made.member("top", add(made.LF_BITFIELD, made.bitfield(made.T_UQUAD, 1, 63)), 0),
        made.member("none", add(made.LF_BITFIELD, made.bitfield(made.T_ULONG, 0, 3)), 0),
        made.member("past", add(made.LF_BITFIELD, made.bitfield(made.T_UQUAD, 5, 60)), 0)))
    add(made.LF_STRUCTURE, made.structure("_BITS", fields, 8))

    # Forward references by unique name. ".?AU_DUP@@" is carried by two definitions: never used.
    # ".?AU_X@ns1@@" is carried by no definition, and the one definition called _X carries another unique name,
    # so it is another type. ".?AU_Y@ns1@@" is carried by none either, and the one _Y carries no unique name.
    dup_forward = add(made.LF_STRUCTURE, made.structure("_DUP", 0, 0, forward=True, unique=".?AU_DUP@@"))
    for size in (8, 16):
        fields = add(made.LF_FIELDLIST, made.field_list(made.member("q", made.T_ULONG, 4)))
        add(made.LF_STRUCTURE, made.structure("_DUP", fields, size, unique=".?AU_DUP@@"))
    x_forward = add(made.LF_STRUCTURE, made.structure("_X", 0, 0, forward=True, unique=".?AU_X@ns1@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("q", made.T_ULONG, 4)))
    add(made.LF_STRUCTURE, made.structure("_X", fields, 8, unique=".?AU_X@ns2@@"))
    y_forward = add(made.LF_STRUCTURE, made.structure("_Y", 0, 0, forward=True, unique=".?AU_Y@ns1@@"))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("q", made.T_ULONG, 4)))
    add(made.LF_STRUCTURE, made.structure("_Y", fields, 8))
    fields = add(made.LF_FIELDLIST, made.field_list(made.member("dup", dup_forward, 0),
                                                    made.member("x", x_forward, 0x10),
                                                    made.member("y", y_forward, 0x20)))
    add(made.LF_STRUCTURE, made.structure("_FORWARDS", fields, 0x30))
    return t


def made_publics():
    """The made-up public symbols. RVA = the section's virtual address + the offset."""
    return [
        made.public("PsActiveProcessHead", 2, 0x3A0),      # section 2 starts at 0x20000: RVA 0x203A0
        made.public("NtBuildNumber", 1, 0x10),             # section 1 starts at 0x1000: RVA 0x1010
        made.public("NotAPublic", 1, 0x20, kind=made.S_PROCREF),   # another kind of record: not a public
        made.public("Twice", 1, 0x30), made.public("Twice", 1, 0x40),
        made.public("SameTwice", 1, 0x50), made.public("SameTwice", 1, 0x50),
        made.public("NoSuchSection", 3, 0x60),
    ]


class Folder(unittest.TestCase):
    """A fresh folder per test, removed afterwards."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def path(self, name="made.pdb"):
        return os.path.join(self.folder.name, name)

    def write(self, **options):
        options.setdefault("types", made_types())
        options.setdefault("guid", GUID)
        options.setdefault("sections", SECTIONS)
        options.setdefault("publics", made_publics())
        made.write_pdb(self.path(), **options)
        return read_pdb(self.path())

    def write_bytes(self, data):
        with open(self.path(), "wb") as stream:
            stream.write(data)
        return self.path()

    def refused(self, data, words):
        """The reader refuses these bytes with PdbError, and the message holds these words."""
        with self.assertRaises(PdbError) as caught:
            read_pdb(self.write_bytes(data))
        self.assertIn(words, str(caught.exception))


class TheIdentity(Folder):

    def test_the_guid_is_32_upper_case_hex_digits_in_windows_order(self):
        self.assertEqual(self.write().guid, GUID_TEXT)

    def test_the_age_is_the_dbi_age_and_the_info_age_is_kept_apart(self):
        symbols = self.write(info_age=5, dbi_age=1)
        self.assertEqual((symbols.age, symbols.info_age), (1, 5))
        symbols = self.write(info_age=2, dbi_age=7)
        self.assertEqual((symbols.age, symbols.info_age), (7, 2))


class TheContainer(Folder):

    def test_a_directory_longer_than_one_block_is_read(self):
        # 512-byte blocks and 200 more streams: the directory holds 4 + 4 * 207 bytes at least, two blocks.
        symbols = self.write(block_size=512, extra_streams=200)
        self.assertEqual(symbols.guid, GUID_TEXT)
        self.assertEqual(symbols.structure("_LIST_ENTRY")[0], 16)

    def test_an_absent_stream_that_is_not_needed_is_no_error(self):
        # Every made-up file has stream 4 absent (size 0xFFFFFFFF); reading it whole proves that is fine.
        self.assertEqual(self.write().structure("_EPROCESS")[0], 0x9000)

    def test_an_absent_stream_that_is_needed_is_refused_by_name(self):
        streams = [b"", made.info_stream(GUID, 1), None, made.dbi_stream(1, 6, 5), None, b"", b""]
        self.refused(made.msf(streams), "type stream")

    def test_a_file_that_is_not_a_symbol_file_is_refused(self):
        self.refused(b"MZ" + bytes(4094), "not a Microsoft symbol file")

    def test_a_block_size_the_format_does_not_allow_is_refused(self):
        data = bytearray(made.write_pdb(self.path(), types=made_types(), guid=GUID))
        struct.pack_into("<I", data, 32, 1000)
        self.refused(bytes(data), "block size")

    def test_a_file_cut_short_is_refused(self):
        data = made.write_pdb(self.path(), types=made_types(), guid=GUID)
        self.refused(data[:-4096], "cut short")

    def test_a_block_number_past_the_end_is_refused(self):
        data = bytearray(made.write_pdb(self.path(), types=made_types(), guid=GUID))
        block_size, _, _, _, _, block_map = struct.unpack_from("<6I", data, 32)
        struct.pack_into("<I", data, block_map * block_size, 0xFFFF)     # the first directory block
        self.refused(bytes(data), "past the end")

    def test_a_stream_larger_than_the_file_is_refused_before_it_is_joined(self):
        # Six 512-byte blocks, 3072 bytes: 0 header, 1 and 2 free maps, 3 data, 4 directory, 5 block map.
        # Stream 1 says 100 blocks' worth (51200 bytes), all of them block 3: one block listed 100 times.
        data = made.msf_with_directory([0, 100 * 512], [[], [3] * 100], {3: made.info_stream(GUID, 5)})
        self.refused(data, "stream 1 says 51200 bytes, the file holds only 3072")

    def test_a_stream_as_large_as_the_file_is_read(self):
        # The same file with stream 1 at 3072 bytes, six blocks: no larger than the file, so it is not
        # refused for its size; the reader goes on to the next fault, the missing DBI stream.
        data = made.msf_with_directory([0, 6 * 512], [[], [3] * 6], {3: made.info_stream(GUID, 5)})
        self.refused(data, "DBI stream (stream 3) is not in the file")

    def test_a_directory_that_ends_inside_a_block_list_is_refused(self):
        # One fewer byte of directory than the last stream's list needs: the last block number is cut. The
        # last stream, 6, holds the publics, so its list is the last in the directory.
        data = bytearray(made.write_pdb(self.path(), types=made_types(), guid=GUID, sections=SECTIONS,
                                        publics=made_publics()))
        (directory_bytes,) = struct.unpack_from("<I", data, 44)
        struct.pack_into("<I", data, 44, directory_bytes - 1)
        self.refused(bytes(data), "the stream directory ends inside the block list of stream 6")

    def test_every_refusal_names_the_file(self):
        path = self.write_bytes(b"MZ" + bytes(4094))
        with self.assertRaises(PdbError) as caught:
            read_pdb(path)
        self.assertTrue(str(caught.exception).startswith(path + ": "), str(caught.exception))


class TheOtherStreams(Folder):
    """The info, DBI, section header and symbol record streams, each refused when it is not in shape."""

    def streams(self, **replace):
        """The streams of a good file, with some replaced: info, dbi, sections, publics."""
        parts = {"info": made.info_stream(GUID, 5), "dbi": made.dbi_stream(1, 6, 5),
                 "sections": made.section_headers(SECTIONS), "publics": b"".join(made_publics())}
        parts.update(replace)
        return made.msf([b"", parts["info"], made_types().stream(), parts["dbi"], None, parts["sections"],
                         parts["publics"]])

    def test_the_good_streams_are_read(self):
        self.assertEqual(read_pdb(self.write_bytes(self.streams())).rva("NtBuildNumber"), 0x1010)

    def test_an_info_stream_shorter_than_its_header_is_refused(self):
        self.refused(self.streams(info=bytes(20)), "info stream")

    def test_a_dbi_stream_of_an_older_format_is_refused(self):
        dbi = bytearray(made.dbi_stream(1, 6, 5))
        struct.pack_into("<i", dbi, 0, 0)
        self.refused(self.streams(dbi=bytes(dbi)), "not in the current format")

    def test_a_dbi_stream_shorter_than_its_header_is_refused(self):
        self.refused(self.streams(dbi=made.dbi_stream(1, 6, 5)[:40]), "DBI stream")

    def test_a_negative_substream_size_is_refused(self):
        self.refused(self.streams(dbi=made.dbi_stream(1, 6, 5, substream_filler=(8, -4, 4, 4, 0, 4))),
                     "negative")

    def test_a_file_with_no_section_headers_is_refused(self):
        self.refused(self.streams(dbi=made.dbi_stream(1, 6, None)), "no copy of the image's section headers")

    def test_an_optional_debug_header_too_short_for_slot_5_is_refused(self):
        # Five slots are 0 to 4; slot 5 needs six.
        self.refused(self.streams(dbi=made.dbi_stream(1, 6, 5, debug_slots=5)),
                     "no slot for the section headers")

    def test_an_optional_debug_header_of_six_slots_is_read(self):
        symbols = read_pdb(self.write_bytes(self.streams(dbi=made.dbi_stream(1, 6, 5, debug_slots=6))))
        self.assertEqual(symbols.rva("NtBuildNumber"), 0x1010)

    def test_a_file_whose_image_was_reordered_after_linking_is_refused(self):
        # Slots 3 and 4 (OmapToSrc, OmapFromSrc) name the address maps of a reordered image; slot 10
        # (SectionHdrOrig) the section headers from before. Public offsets would be in the old layout.
        for slot in (3, 4, 10):
            with self.subTest(slot=slot):
                self.refused(self.streams(dbi=made.dbi_stream(1, 6, 5, other_slots={slot: 4})),
                             "reordered after linking (OMAP)")

    def test_other_debug_header_slots_in_use_are_no_error(self):
        # Slot 0 (FPO data) and slot 9 (new FPO data) say nothing about addresses.
        symbols = read_pdb(self.write_bytes(self.streams(dbi=made.dbi_stream(1, 6, 5, other_slots={0: 4, 9: 4}))))
        self.assertEqual(symbols.rva("NtBuildNumber"), 0x1010)

    def test_a_symbol_record_too_short_to_hold_its_kind_is_refused(self):
        # A length of 0: the record would end before its u16 kind.
        self.refused(self.streams(publics=struct.pack("<HH", 0, made.S_PUB32) + b"".join(made_publics())),
                     "symbol record at byte 0 of the symbol record stream is too short to hold its kind")

    def test_a_file_with_no_symbol_record_stream_is_refused(self):
        self.refused(self.streams(dbi=made.dbi_stream(1, made.NO_STREAM16, 5)), "symbol record stream")

    def test_a_section_header_stream_of_part_headers_is_refused(self):
        self.refused(self.streams(sections=made.section_headers(SECTIONS) + bytes(8)), "section header")

    def test_a_symbol_record_past_the_end_of_its_stream_is_refused(self):
        self.refused(self.streams(publics=b"".join(made_publics()) + struct.pack("<HH", 0x40, made.S_PUB32)),
                     "of the symbol record stream runs past the end")

    def test_a_public_name_that_is_not_utf8_is_refused(self):
        record = struct.pack("<HIIH", made.S_PUB32, 0, 0x10, 1) + b"\xff\xfe\x00\x00"
        self.refused(self.streams(publics=struct.pack("<H", len(record)) + record), "UTF-8")

    def test_a_directory_too_long_for_one_block_map_is_refused(self):
        data = bytearray(self.streams())
        struct.pack_into("<I", data, 44, 4096 * 4096)          # NumDirectoryBytes: 4096 blocks' worth
        self.refused(bytes(data), "block map")


class TheTypeStream(Folder):

    def stream_with(self, *changes):
        """The made-up file with its type stream header changed: (byte offset in the header, u32 value)."""
        stream = bytearray(made_types().stream())
        for at, value in changes:
            struct.pack_into("<I", stream, at, value)
        return made.msf([b"", made.info_stream(GUID, 1), bytes(stream), made.dbi_stream(1, 6, 5), None,
                         made.section_headers(SECTIONS), b"".join(made_publics())])

    def test_a_first_type_index_below_0x1000_is_refused(self):
        # Indices below 0x1000 are the built-in types (T_ULONG is 0x22): no record may take one. TypeIndexBegin
        # is at byte 8 of the header, TypeIndexEnd at 12; both move down together so the count still matches.
        count = len(made_types().records)
        self.refused(self.stream_with((8, 0x20), (12, 0x20 + count)),
                     "the type stream's first record index is 0x20; the format starts at 0x1000")

    def test_a_header_smaller_than_the_format_says_is_refused(self):
        # HeaderSize is at byte 4; the format's header is 56 bytes.
        self.refused(self.stream_with((4, 40)), "the type stream's header says it is 40 bytes; the format's is 56")

    def test_records_that_run_past_the_type_stream_are_refused(self):
        # TypeRecordBytes, at byte 16, made 4 bytes longer than the records written.
        stream = made_types().stream()
        (record_bytes,) = struct.unpack_from("<I", stream, 16)
        self.refused(self.stream_with((16, record_bytes + 4)), "the type stream is cut short")

    def test_a_type_record_too_short_to_hold_its_kind_is_refused(self):
        types = made_types()
        short = types.add_raw(struct.pack("<H", 0))             # a length of 0: no room for its u16 kind
        types.add(made.LF_STRUCTURE, made.structure("_AFTER", 0, 8))
        made.write_pdb(self.path(), types=types, guid=GUID)
        with self.assertRaises(PdbError) as caught:
            read_pdb(self.path())
        self.assertIn("the type record 0x%x is too short to hold its kind" % short, str(caught.exception))

    def test_a_record_longer_than_the_stream_is_refused(self):
        types = made_types()
        types.add_raw(struct.pack("<HH", 0x100, made.LF_STRUCTURE) + bytes(4))
        made.write_pdb(self.path(), types=types, guid=GUID)
        with self.assertRaises(PdbError) as caught:
            read_pdb(self.path())
        self.assertIn("runs past the end", str(caught.exception))

    def test_a_record_count_that_does_not_match_the_header_is_refused(self):
        types = made_types()
        stream = bytearray(types.stream())
        struct.pack_into("<I", stream, 12, made.FIRST_TYPE_INDEX + len(types.records) + 1)   # TypeIndexEnd
        streams = [b"", made.info_stream(GUID, 1), bytes(stream), made.dbi_stream(1, 6, 5), None, b"", b""]
        self.refused(made.msf(streams), "records")

    def test_a_record_name_without_its_end_is_refused(self):
        types = made_types()
        body = made.structure("_CUT", 0, 8)[:-1]                     # the name's zero byte taken off
        types.add_raw(struct.pack("<HH", 2 + len(body), made.LF_STRUCTURE) + body)
        made.write_pdb(self.path(), types=types, guid=GUID)
        with self.assertRaises(PdbError) as caught:
            read_pdb(self.path())
        self.assertIn("runs past the end of its record", str(caught.exception))


class TheRecords(Folder):

    def setUp(self):
        super().setUp()
        self.symbols = self.write()

    def offset(self, record, path):
        return self.symbols.structure(record)[1](path)

    def test_a_record_gives_its_size_and_its_members_offsets(self):
        size, offset_of = self.symbols.structure("_LIST_ENTRY")
        self.assertEqual((size, offset_of("Flink"), offset_of("Blink")), (16, 0, 8))

    def test_a_missing_record_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.symbols.structure("_NO_SUCH_RECORD")

    def test_a_missing_member_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.offset("_LIST_ENTRY", "NoSuchMember")

    def test_a_record_known_only_by_a_forward_reference_is_a_key_error(self):
        made_only_forward = made.Types()
        made_only_forward.add(made.LF_STRUCTURE, made.structure("_ONLY_FORWARD", 0, 0, forward=True))
        symbols = self.write(types=made_only_forward)
        with self.assertRaises(KeyError):
            symbols.structure("_ONLY_FORWARD")

    def test_a_dotted_path_adds_the_offsets_and_resolves_a_forward_reference_by_unique_name(self):
        # Pcb is at 0 and is a forward reference to _KPROCESS; DirectoryTableBase is at 0x28 in _KPROCESS.
        self.assertEqual(self.offset("_EPROCESS", "Pcb.DirectoryTableBase"), 0x28)
        # ActiveProcessLinks at 0x58, Blink at 8 inside it.
        self.assertEqual(self.offset("_EPROCESS", "ActiveProcessLinks.Blink"), 0x60)

    def test_a_forward_reference_with_no_unique_name_resolves_by_its_plain_name(self):
        self.assertEqual(self.offset("_HOLDER", "p.Deep"), 0x100 + 0xC)

    def test_a_dotted_path_goes_through_a_volatile_modifier(self):
        self.assertEqual(self.offset("_HOLDER", "v.Blink"), 0x20 + 8)

    def test_a_field_list_continued_with_lf_index_is_read_whole(self):
        self.assertEqual(self.offset("_EPROCESS", "ImageFileName"), 0x8000)
        self.assertEqual(self.offset("_EPROCESS", "ObjectTable"), 0x8010)

    def test_a_size_past_0x7fff_in_a_numeric_leaf(self):
        self.assertEqual(self.symbols.structure("_EPROCESS")[0], 0x9000)

    def test_every_integer_numeric_form_gives_its_value(self):
        expected = {"direct": 0x10, "char": 5, "short": 0x1234, "ushort": 0x9000, "long": 0x12345,
                    "ulong": 0x80000000, "quad": 0x100000000, "uquad": 0x8000000000000000}
        self.assertEqual({name: self.offset("_NUMBERS", name) for name in expected}, expected)

    def test_a_negative_offset_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_NEGATIVE", "x")
        self.assertIn("a negative size or offset (-4)", str(caught.exception))

    def test_a_real_number_where_an_offset_belongs_is_refused_in_all_four_forms(self):
        for form in (made.LF_REAL32, made.LF_REAL64, made.LF_REAL80, made.LF_REAL128):
            with self.subTest(form=hex(form)), self.assertRaises(PdbError) as caught:
                self.offset("_REAL_%X" % form, "x")
            self.assertIn("a real number (leaf 0x%04x)" % form, str(caught.exception))

    def test_a_numeric_form_the_reader_does_not_know_is_refused_by_its_number(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_ODD_NUMBER")
        self.assertIn("a numeric form this reader does not read (leaf 0x8010)", str(caught.exception))

    def test_members_of_an_unnamed_union_written_flat_are_found_by_their_own_name(self):
        size, offset_of = self.symbols.structure("_DISPATCHER_HEADER")
        self.assertEqual((offset_of("Lock"), offset_of("Type"), offset_of("Signalling")), (0, 0, 1))
        self.assertEqual((offset_of("SignalState"), offset_of("WaitListHead")), (4, 8))

    def test_a_named_member_of_an_unnamed_record_type_is_reached_through_its_unique_name(self):
        # u at 0x30; VadFlags at 0 in the union.
        self.assertEqual(self.offset("_MMVAD_SHORT", "u.VadFlags"), 0x30)
        self.assertEqual(self.offset("_MMVAD_SHORT", "u1.Other"), 0x34)

    def test_a_name_that_is_not_unique_is_never_used_to_find_a_record(self):
        for name in ("<unnamed-tag>", "_TWICE"):
            with self.subTest(name=name), self.assertRaises(PdbError) as caught:
                self.symbols.structure(name)
            self.assertIn("not unique", str(caught.exception))

    def test_a_forward_reference_to_an_unnamed_record_with_no_unique_name_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_HOLDER", "n.Anything")
        self.assertIn("'<unnamed-tag>' is not unique", str(caught.exception))

    def test_a_forward_reference_by_a_unique_name_two_definitions_carry_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_FORWARDS", "dup.q")
        self.assertIn("the unique name '.?AU_DUP@@' is not unique", str(caught.exception))

    def test_a_forward_reference_is_not_resolved_to_a_definition_with_another_unique_name(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_FORWARDS", "x.q")
        self.assertIn("'.?AU_X@ns1@@'", str(caught.exception))
        self.assertIn("'.?AU_X@ns2@@'", str(caught.exception))

    def test_a_forward_reference_with_a_unique_name_resolves_to_the_one_plain_definition_with_none(self):
        # y at 0x20; q at 4 in _Y, whose definition carries no unique name to disagree with.
        self.assertEqual(self.offset("_FORWARDS", "y.q"), 0x24)

    def test_a_member_name_held_twice_in_one_record_is_refused_and_the_others_still_read(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_SAME_MEMBER", "x")
        self.assertIn("_SAME_MEMBER holds the member name x 2 times", str(caught.exception))
        self.assertEqual(self.offset("_SAME_MEMBER", "y"), 8)

    def test_a_path_through_a_member_that_is_not_a_record_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.offset("_LIST_ENTRY", "Flink.Anything")

    def test_a_type_index_past_the_stream_is_refused(self):
        self.assertEqual(self.offset("_HOLDER", "bad"), 0x300)
        with self.assertRaises(PdbError) as caught:
            self.offset("_HOLDER", "bad.Anything")
        self.assertIn("the type index 0x7fff is not in the type stream", str(caught.exception))

    def test_a_refusal_after_the_file_is_read_names_the_file(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_HOLDER", "bad.Anything")
        self.assertTrue(str(caught.exception).startswith(self.path() + ": "), str(caught.exception))

    def test_a_sub_record_kind_the_reader_does_not_read_is_refused_by_its_number(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_ODD")
        self.assertIn("0x1510", str(caught.exception))

    def test_a_field_list_that_continues_into_itself_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_LOOP")
        self.assertIn("the field list of _LOOP continues into itself", str(caught.exception))

    def test_a_field_list_that_continues_twice_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_TWO_INDEX")
        self.assertIn("the field list of _TWO_INDEX goes on after its continuation", str(caught.exception))

    def test_a_field_list_with_members_after_its_continuation_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_AFTER_INDEX")
        self.assertIn("the field list of _AFTER_INDEX goes on after its continuation", str(caught.exception))

    def test_a_field_list_index_that_names_another_kind_of_record_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_NOT_A_LIST")
        self.assertIn("is a record of kind 0x%04x" % made.LF_BITFIELD, str(caught.exception))

    def test_a_pad_byte_that_skips_nothing_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_BAD_PAD")
        self.assertIn("the field list of _BAD_PAD holds a pad byte that does not fit", str(caught.exception))

    def test_a_pad_byte_that_skips_past_the_end_of_the_list_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.structure("_PAD_PAST")
        self.assertIn("the field list of _PAD_PAST holds a pad byte that does not fit", str(caught.exception))

    def test_modifiers_that_lead_back_to_themselves_are_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.offset("_MODIFIER_LOOP", "m.Anything")
        self.assertIn("lead back to themselves", str(caught.exception))

    def test_a_class_record_is_read_as_a_structure_is(self):
        size, offset_of = self.symbols.structure("_A_CLASS")
        self.assertEqual((size, offset_of("x")), (0x20, 0x18))


class TheBitFields(Folder):

    def setUp(self):
        super().setUp()
        self.symbols = self.write()

    def test_a_bit_field_gives_its_byte_offset_bit_position_and_length(self):
        # u at 0x30, VadFlags at 0 in u, Protection: 5 bits from bit 7.
        self.assertEqual(self.symbols.bitfield("_MMVAD_SHORT", "u.VadFlags.Protection"), (0x30, 7, 5))
        self.assertEqual(self.symbols.bitfield("_MMVAD_FLAGS", "Lock"), (0, 0, 1))

    def test_a_member_that_is_not_a_bit_field_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.symbols.bitfield("_MMVAD_SHORT", "u.LongFlags")

    def test_a_bit_field_in_the_highest_bit_of_64_is_read(self):
        self.assertEqual(self.symbols.bitfield("_BITS", "top"), (0, 63, 1))

    def test_a_bit_field_of_no_bits_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.bitfield("_BITS", "none")
        self.assertIn("the bit field _BITS.none is 0 bits from bit 3", str(caught.exception))

    def test_a_bit_field_past_bit_63_is_refused(self):
        # 5 bits from bit 60 would reach bit 64.
        with self.assertRaises(PdbError) as caught:
            self.symbols.bitfield("_BITS", "past")
        self.assertIn("the bit field _BITS.past is 5 bits from bit 60", str(caught.exception))

    def test_a_missing_bit_field_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.symbols.bitfield("_MMVAD_FLAGS", "NoSuchBits")


class ThePublicSymbols(Folder):

    def setUp(self):
        super().setUp()
        self.symbols = self.write()

    def test_a_public_symbol_gives_its_section_address_plus_its_offset(self):
        self.assertEqual(self.symbols.rva("PsActiveProcessHead"), 0x20000 + 0x3A0)
        self.assertEqual(self.symbols.rva("NtBuildNumber"), 0x1000 + 0x10)

    def test_another_kind_of_symbol_record_is_not_a_public(self):
        with self.assertRaises(KeyError):
            self.symbols.rva("NotAPublic")

    def test_a_missing_public_is_a_key_error(self):
        with self.assertRaises(KeyError):
            self.symbols.rva("NoSuchSymbol")

    def test_a_public_name_with_two_addresses_is_refused_and_one_written_twice_is_not(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.rva("Twice")
        self.assertIn("the public symbol Twice has 2 different addresses", str(caught.exception))
        self.assertEqual(self.symbols.rva("SameTwice"), 0x1000 + 0x50)

    def test_a_public_in_a_section_the_image_does_not_have_is_refused(self):
        with self.assertRaises(PdbError) as caught:
            self.symbols.rva("NoSuchSection")
        self.assertIn("the public symbol NoSuchSection lies in section 3, the image has 2 sections",
                      str(caught.exception))

    def test_a_public_in_section_0_is_refused(self):
        # Sections count from 1: section 0 is none of them.
        symbols = self.write(publics=[made.public("InSectionZero", 0, 0x10)])
        with self.assertRaises(PdbError) as caught:
            symbols.rva("InSectionZero")
        self.assertIn("the public symbol InSectionZero lies in section 0", str(caught.exception))


# ---- the NEEDS table -------------------------------------------------------------------------------------------

class Listed:
    """Symbols that know exactly the names given: {record: {member path: offset}}, {record: {member: bits}},
    {public: rva}. Stands in for a symbol file, so check() can be tried on any gap."""

    def __init__(self, records, bits, publics):
        self.records, self.bits, self.publics = records, bits, publics

    def structure(self, name):
        members = self.records[name]
        return 0x100, lambda path: members[path]

    def bitfield(self, record, member):
        return self.bits[record][member]

    def rva(self, name):
        return self.publics[name]


def everything():
    """A Listed that holds every name the table asks for."""
    records = {record: {} for record in needs.BITFIELDS}
    records.update({record: {path: 0 for path in paths} for record, paths in needs.NEEDS.items()})
    bits = {record: {path: (0, 0, 1) for path in paths} for record, paths in needs.BITFIELDS.items()}
    return Listed(records, bits, {name: 0x1000 for name in needs.SYMBOLS})


class TheNeedsTable(unittest.TestCase):

    def test_nothing_is_missing_when_every_name_is_there(self):
        self.assertEqual(needs.check(everything()), [])

    def test_a_missing_record_member_bit_field_and_symbol_are_each_named(self):
        symbols = everything()
        del symbols.records["_HANDLE_TABLE"]
        del symbols.records["_EPROCESS"]["ObjectTable"]
        del symbols.bits["_MMVAD_SHORT"]["u.VadFlags.Protection"]
        del symbols.publics["ObHeaderCookie"]
        self.assertEqual(needs.check(symbols), ["_EPROCESS.ObjectTable", "_HANDLE_TABLE",
                                                "_MMVAD_SHORT.u.VadFlags.Protection", "ObHeaderCookie"])

    def test_a_missing_record_of_bit_fields_is_named_once(self):
        symbols = everything()
        del symbols.records["_EX_FAST_REF"]
        del symbols.bits["_EX_FAST_REF"]
        self.assertEqual(needs.check(symbols), ["_EX_FAST_REF"])

    def test_a_missing_record_in_both_tables_is_named_once(self):
        # _MMVAD_SHORT is listed for its members and for its bit fields.
        symbols = everything()
        del symbols.records["_MMVAD_SHORT"]
        del symbols.bits["_MMVAD_SHORT"]
        self.assertEqual(needs.check(symbols), ["_MMVAD_SHORT"])

    def test_the_table_holds_every_kernel_structure_the_plugin_reads(self):
        # The plugin's table lives in tpwaits/collect.py since the move (plan S1). It is read from that file's
        # text, as it was read from the plugin's, so this test imports no reader.
        with open(os.path.join(ROOT, "tpwaits", "collect.py"), encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        plugin = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                      and any(getattr(target, "id", None) == "KERNEL_STRUCTURES" for target in node.targets))
        for record, members in plugin.items():
            for name in members:
                self.assertIn(name, needs.NEEDS.get(record, []), "%s.%s" % (record, name))

    def test_the_table_holds_the_five_symbols_the_plan_names(self):
        for name in ("PsActiveProcessHead", "ObTypeIndexTable", "ObHeaderCookie", "NtBuildLab", "NtBuildNumber"):
            self.assertIn(name, needs.SYMBOLS)

    def test_check_finds_every_name_in_a_made_up_file_that_holds_them_and_names_what_one_lacks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "made.pdb")
            made.write_pdb(path, types=made_types(), guid=GUID, sections=SECTIONS, publics=made_publics())
            missing = needs.check(read_pdb(path))
        # The made-up _EPROCESS has ObjectTable but not UniqueProcessId. The made-up publics hold
        # PsActiveProcessHead but not ObHeaderCookie.
        self.assertIn("_EPROCESS.UniqueProcessId", missing)
        self.assertNotIn("_EPROCESS.ObjectTable", missing)
        self.assertNotIn("PsActiveProcessHead", missing)
        self.assertIn("ObHeaderCookie", missing)


# ---- the two real files ----------------------------------------------------------------------------------------

# The two lab kernels: the folder name of each is its GUID and its age (in hex), as a symbol server lays it out.
REAL = {"server2022": "D801A9AFC0FB7761380800F708633DEA1", "server2025": "953A8DE880B0818C32DA2DEC1D79C2D91"}
LAYOUTS = {"server2022": "server2022-20348-lab.json", "server2025": "server2025-26100-lab.json"}


def real_path(folder_name):
    """The real file of this folder name, or None. TPWAITS_TEST_SYMBOLS first, then <repo>/symbols."""
    for base in (os.environ.get("TPWAITS_TEST_SYMBOLS"), os.path.join(ROOT, "symbols")):
        if base:
            path = os.path.join(base, "ntkrnlmp.pdb", folder_name, "ntkrnlmp.pdb")
            if os.path.isfile(path):
                return path
    return None


# What the plugin wrote as meta.offsets in the lab, on every one of 29 captures of these two builds (16 of
# Server 2022, 13 of Server 2025; order a25, lab/facts_survey.py, 2026-11-30). The numbers came back from the
# lab as text; nothing here was worked out by the tool's own reader. The two builds share one layout.
LAB_OFFSETS = {
    "_KWAIT_BLOCK": {"BlockState": 17, "NotificationQueue": 24, "Object": 32, "WaitKey": 18, "WaitListEntry": 0,
                     "WaitType": 16, "size": 48, "source": "symbols"},
    "_DISPATCHER_HEADER": {"SignalState": 4, "WaitListHead": 8, "size": 24, "source": "symbols"},
    "_OBJECT_HEADER": {"Body": 48, "TypeIndex": 24, "size": 56, "source": "symbols"},
}


class TheRealFiles(unittest.TestCase):
    """Microsoft's two kernel symbol files. Numbers and names are asserted; nothing from them is printed."""

    read = {}

    def real(self, build):
        path = real_path(REAL[build])
        if path is None:
            self.skipTest("the real symbol file %s is not here (set TPWAITS_TEST_SYMBOLS to the folder that "
                          "holds ntkrnlmp.pdb/)" % REAL[build])
        if build not in self.read:
            self.read[build] = read_pdb(path)
        return self.read[build]

    def test_the_guid_and_the_dbi_age_give_the_folder_name(self):
        for build, folder in REAL.items():
            with self.subTest(build=build):
                symbols = self.real(build)
                self.assertEqual(symbols.guid + "%X" % symbols.age, folder)

    def test_the_info_age_does_not_give_the_folder_name(self):
        for build, folder in REAL.items():
            with self.subTest(build=build):
                symbols = self.real(build)
                self.assertNotEqual(symbols.guid + "%X" % symbols.info_age, folder)

    def test_the_identity_equals_the_lab_layout_of_that_build(self):
        for build, layout in LAYOUTS.items():
            with self.subTest(build=build):
                symbols = self.real(build)
                with open(os.path.join(ROOT, "tpwaits", "layouts", layout), encoding="utf-8") as stream:
                    kernel = json.load(stream)["identity"]["kernel"]
                self.assertEqual((symbols.guid, symbols.age), (kernel["pdb_guid"], kernel["pdb_age"]))

    def test_the_offsets_are_the_ones_the_plugin_wrote_in_the_lab(self):
        # Plan A20: the own reader's meta.offsets must equal the plugin's. The record is built the way the
        # shared logic builds it (collect.structure_offsets), from the tool's own symbol reader instead of
        # Volatility's, and held against the lab's numbers.
        self.assertEqual(set(LAB_OFFSETS), set(collect.KERNEL_STRUCTURES))
        for build in REAL:
            symbols = self.real(build)
            for record, expected in LAB_OFFSETS.items():
                with self.subTest(build=build, record=record):
                    self.assertEqual(collect.structure_offsets(symbols, record), expected)

    def test_nothing_the_table_needs_is_missing(self):
        for build in REAL:
            with self.subTest(build=build):
                self.assertEqual(needs.check(self.real(build)), [])

    def test_list_entry_and_unicode_string_have_their_public_layouts(self):
        # LIST_ENTRY is two pointers; UNICODE_STRING is USHORT Length, USHORT MaximumLength, then a pointer
        # aligned to 8 (Microsoft's public headers).
        for build in REAL:
            with self.subTest(build=build):
                symbols = self.real(build)
                size, offset_of = symbols.structure("_LIST_ENTRY")
                self.assertEqual((size, offset_of("Flink"), offset_of("Blink")), (16, 0, 8))
                size, offset_of = symbols.structure("_UNICODE_STRING")
                self.assertEqual((size, offset_of("Length"), offset_of("MaximumLength"), offset_of("Buffer")),
                                 (16, 0, 2, 8))

    def test_every_member_the_table_needs_lies_inside_its_record(self):
        for build in REAL:
            symbols = self.real(build)
            for record, paths in needs.NEEDS.items():
                size, offset_of = symbols.structure(record)
                for path in paths:
                    with self.subTest(build=build, member="%s.%s" % (record, path)):
                        self.assertLess(offset_of(path), size)

    def test_the_process_record_starts_with_its_kernel_part_and_its_name_fits(self):
        # Pcb, the kernel's part of a process, is the first member; ImageFileName is 15 bytes.
        for build in REAL:
            with self.subTest(build=build):
                size, offset_of = self.real(build).structure("_EPROCESS")
                self.assertEqual(offset_of("Pcb"), 0)
                self.assertLessEqual(offset_of("ImageFileName") + 15, size)
                self.assertLess(offset_of("UniqueProcessId"), offset_of("ActiveProcessLinks"))

    def test_the_wait_block_members_are_distinct_and_inside_the_record(self):
        for build in REAL:
            with self.subTest(build=build):
                size, offset_of = self.real(build).structure("_KWAIT_BLOCK")
                offsets = [offset_of(name) for name in needs.NEEDS["_KWAIT_BLOCK"]]
                self.assertEqual(len(set(offsets)), len(offsets))
                self.assertTrue(all(0 <= offset < size for offset in offsets))

    def test_the_five_symbols_give_distinct_addresses(self):
        for build in REAL:
            with self.subTest(build=build):
                symbols = self.real(build)
                addresses = [symbols.rva(name) for name in needs.SYMBOLS]
                self.assertEqual(len(set(addresses)), len(addresses))
                self.assertTrue(all(address > 0 for address in addresses))


if __name__ == "__main__":
    unittest.main()
