#!/usr/bin/env python3
"""The own reader's kernel objects (tpwaits/own/objects.py): the type table, the cookie, object names, texts.

Run: python3 -I tests/test_own_objects.py

WHERE THE DATA COMES FROM
    Each case describes a made-up machine (tests/_machine.py), writes it as a raw capture with real page
    tables, finds its kernel with find_kernel, and reads it. The expected values are worked out from the
    description: the made-up type table, the bytes of a text as UTF-16, the place of a name header in front
    of an object header (design/OWN-READER-MAPS.md, item D8). Nothing is copied from the code's output.
"""
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import _machine as machine                                  # noqa: E402

from tpwaits.own import capture, kernel, objects, paging   # noqa: E402

HIGH = machine.HIGH
TEXTS = 0xD88500000000                  # where these tests put records and texts of their own (48-bit form)
TYPE_TABLE = machine.KERNEL_BASE + machine.RVA["ObTypeIndexTable"]
LENGTH_AT = machine.offset("_UNICODE_STRING", "Length")
BUFFER_AT = machine.offset("_UNICODE_STRING", "Buffer")


def one_program():
    return [machine.Program(4, b"System", machine.HandleTable())]


def unicode_string(length, buffer):
    """The 16 bytes of a _UNICODE_STRING: Length (u16), MaximumLength (u16), a pad, Buffer (a pointer)."""
    record = bytearray(16)
    struct.pack_into("<HH", record, LENGTH_AT, length, length)
    struct.pack_into("<Q", record, BUFFER_AT, buffer)
    return bytes(record)


class OnAMachine(unittest.TestCase):
    """Builds the kernel of a described machine."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def kernel(self, described, symbols=None):
        path = os.path.join(self.temporary.name, "capture%d" % len(os.listdir(self.temporary.name)))
        made = machine.to_image(described, path, symbols=symbols)
        physical = capture.open_capture(path)
        self.addCleanup(physical.close)
        return kernel.find_kernel(physical, "symbols", paging.VALID_ONLY, open_symbols=lambda *asked: made.symbols)


class TheTextDecoder(OnAMachine):
    """objects.decode_unicode_string(kernel, address): a _UNICODE_STRING read as text, or None."""

    def decode(self, length, buffer, data=b"", record_in_capture=True):
        extra = {TEXTS: unicode_string(length, buffer)}
        if data:
            extra[TEXTS + 0x1000] = data
        holes = set() if record_in_capture else {TEXTS}
        found = self.kernel(machine.Machine(programs=one_program(), extra=extra, holes=holes))
        return objects.decode_unicode_string(found, TEXTS)

    def test_a_text_is_read_by_its_length_in_bytes(self):
        data = "Event and more".encode("utf-16-le")
        self.assertEqual(self.decode(10, (TEXTS + 0x1000) | HIGH, data), "Event")

    def test_a_length_of_zero_is_the_empty_text_whatever_the_buffer(self):
        self.assertEqual(self.decode(0, 0), "")

    def test_an_odd_length_loses_its_last_byte(self):
        # 11 bytes: five whole UTF-16 units and half of a sixth, which is dropped.
        self.assertEqual(self.decode(11, (TEXTS + 0x1000) | HIGH, "EventX".encode("utf-16-le")), "Event")

    def test_bad_utf16_gives_the_replacement_character(self):
        # A high surrogate (0xD800) with no low one after it, then "A".
        self.assertEqual(self.decode(4, (TEXTS + 0x1000) | HIGH, b"\x00\xd8A\x00"), "\ufffdA")

    def test_a_nul_inside_the_length_is_kept(self):
        self.assertEqual(self.decode(6, (TEXTS + 0x1000) | HIGH, "A\0B".encode("utf-16-le")), "A\0B")

    def test_the_whole_length_a_record_can_give_is_read(self):
        # Length is a u16: 0xFFFF bytes at most, 32767 whole units.
        data = "a".encode("utf-16-le") * 0x8000
        self.assertEqual(self.decode(0xFFFF, (TEXTS + 0x1000) | HIGH, data), "a" * 0x7FFF)

    def test_no_text_when_it_cannot_be_read(self):
        cases = {"a null buffer with a length": (4, 0, b""),
                 "a buffer not in the capture": (4, (TEXTS + 0x5000) | HIGH, b""),
                 "a buffer cut short by a missing page": (8, (TEXTS + 0x1FFC) | HIGH, b"\0" * 0x1000)}
        for case, (length, buffer, data) in cases.items():
            with self.subTest(case):
                self.assertIsNone(self.decode(length, buffer, data))

    def test_no_text_when_the_record_is_not_in_the_capture(self):
        self.assertIsNone(self.decode(4, (TEXTS + 0x1000) | HIGH, "AB".encode("utf-16-le"), record_in_capture=False))

    def test_a_buffer_in_the_user_half_is_not_followed(self):
        # The page is mapped and holds the text; it is in the user half, so it is not read.
        user = 0x7FF000000000
        found = self.kernel(machine.Machine(programs=one_program(),
                                            extra={TEXTS: unicode_string(4, user), user: "AB".encode("utf-16-le")}))
        self.assertEqual(found.space.read(user, 4), "AB".encode("utf-16-le"))
        self.assertIsNone(objects.decode_unicode_string(found, TEXTS))

    def test_a_buffer_stored_without_its_top_bits_is_not_followed(self):
        # A kernel pointer is stored in memory in its full (canonical) form, bits 48-63 copies of bit 47; the
        # processor cannot follow any other. The same buffer in the 48-bit form is no pointer the kernel could
        # have written, so it is not followed. (With the top bits, test_a_text_is_read_by_its_length_in_bytes.)
        self.assertIsNone(self.decode(4, TEXTS + 0x1000, "AB".encode("utf-16-le")))


class TheTypeTable(OnAMachine):
    """objects.type_map(kernel): rule A4. Slots from 2 to the first empty one, at most TYPE_SLOTS, and a slot
    only when its record's own Index is the slot's number."""

    def types(self, notes=None, **options):
        options.setdefault("programs", one_program())
        return objects.type_map(self.kernel(machine.Machine(**options)), notes)

    def test_every_slot_from_2_is_read_with_its_name(self):
        notes = []
        self.assertEqual(self.types(notes, types=machine.FULL_TYPES), machine.FULL_TYPES)
        # Slots 2 to 47 hold types; slot 48 is the first empty one.
        self.assertEqual(len(notes), 1)
        self.assertIn("46 types", notes[0])
        self.assertIn("slot 48", notes[0])

    def test_a_slot_whose_own_index_differs_is_left_out_and_the_slots_after_it_are_read(self):
        notes = []
        found = self.types(notes, types=machine.FULL_TYPES, own_index={5: 6})
        self.assertNotIn(5, found)
        self.assertIn("left out: 5 (its own index is 6)", notes[0])
        self.assertEqual(found, {slot: name for slot, name in machine.FULL_TYPES.items() if slot != 5})
        # The other way: with its own index the slot's number, it is kept.
        self.assertIn(5, self.types(types=machine.FULL_TYPES, own_index={5: 5}))

    def test_the_first_empty_slot_ends_the_table(self):
        gap = {slot: name for slot, name in machine.FULL_TYPES.items() if slot != 10}
        notes = []
        self.assertEqual(self.types(notes, types=gap), {slot: machine.FULL_TYPES[slot] for slot in range(2, 10)})
        self.assertIn("slot 10", notes[0])
        # The other way: with slot 10 filled, the table goes on to slot 47.
        self.assertEqual(max(self.types(types=machine.FULL_TYPES)), 47)

    def test_slots_0_and_1_are_never_types(self):
        # Slot 1 holds a marker (0xBAD0B0B0), slot 0 nothing; a type put in slot 1 is not read either, and
        # slot 2, empty, ends the table.
        self.assertEqual(min(self.types(types=machine.FULL_TYPES)), 2)
        self.assertEqual(self.types(types={1: "NotAType"}), {})

    def test_the_table_is_read_to_its_limit_and_no_further(self):
        notes = []
        full = {slot: "T%d" % slot for slot in range(2, machine.TYPE_SLOTS)}
        self.assertEqual(self.types(notes, types=full), full)
        self.assertIn("limit", notes[0])
        original = objects.TYPE_SLOTS
        objects.TYPE_SLOTS = 10
        try:
            self.assertEqual(self.types(types=full), {slot: "T%d" % slot for slot in range(2, 10)})
        finally:
            objects.TYPE_SLOTS = original

    def test_a_slot_whose_record_or_name_cannot_be_read_is_left_out(self):
        record = TEXTS + 0x2000
        type_record = bytearray(machine.size("_OBJECT_TYPE"))
        name_at = machine.offset("_OBJECT_TYPE", "Name")
        type_record[name_at:name_at + 16] = unicode_string(8, (TEXTS + 0x9000) | HIGH)
        type_record[machine.offset("_OBJECT_TYPE", "Index")] = 7
        cases = {"the record is not in the capture": {TYPE_TABLE + 8 * 6: struct.pack("<Q", (TEXTS + 0x8000) | HIGH)},
                 "the record is in the user half": {TYPE_TABLE + 8 * 6: struct.pack("<Q", 0x7FF000000000)},
                 "its name is not in the capture": {record: bytes(type_record),
                                                    TYPE_TABLE + 8 * 7: struct.pack("<Q", record | HIGH)}}
        for case, extra in cases.items():
            with self.subTest(case):
                notes = []
                found = self.types(notes, types=machine.FULL_TYPES, extra=extra)
                left_out = 7 if "name" in case else 6
                self.assertEqual(found, {slot: name for slot, name in machine.FULL_TYPES.items() if slot != left_out})
                # The note says WHY, slot by slot: the lab's first run on real captures left types out, and
                # the one lumped reason it printed could not tell an unreadable page from a wrong index.
                why = {"the record is not in the capture": "its record could not be read",
                       "the record is in the user half": "its record could not be read",
                       "its name is not in the capture": "its name could not be read"}[case]
                self.assertIn("left out: %d (%s)" % (left_out, why), notes[0])

    def test_a_slot_whose_own_index_differs_is_said_to_be_that_even_when_its_name_cannot_be_read(self):
        # The index is the rule's own test, and it is read first: a slot it leaves out is left out for that
        # reason, and its name is not read at all. (Before the review of commit 85e789d the name was read first,
        # and such a slot was said to have an unreadable name: a wrong rule shown as an unreadable page.)
        record = TEXTS + 0x2000
        type_record = bytearray(machine.size("_OBJECT_TYPE"))
        name_at = machine.offset("_OBJECT_TYPE", "Name")
        type_record[name_at:name_at + 16] = unicode_string(8, (TEXTS + 0x9000) | HIGH)
        type_record[machine.offset("_OBJECT_TYPE", "Index")] = 9
        notes = []
        found = self.types(notes, types=machine.FULL_TYPES, extra={record: bytes(type_record),
                                                                   TYPE_TABLE + 8 * 7: struct.pack("<Q", record | HIGH)})
        self.assertNotIn(7, found)
        self.assertIn("left out: 7 (its own index is 9)", notes[0])

    def test_a_slot_that_cannot_be_read_ends_the_table(self):
        # The symbols place the table 16 bytes before the end of the cookie's page: slots 0 and 1 lie on that
        # page, slot 2 on the next, which the capture does not hold. What lies past a slot that cannot be read
        # cannot be told from the end of the table, so the reading stops there.
        class Moved(machine.DictSymbols):
            def rva(self, name):
                return 0xC02000 - 16 if name == "ObTypeIndexTable" else super().rva(name)
        notes = []
        found = objects.type_map(self.kernel(machine.Machine(programs=one_program(), types=machine.FULL_TYPES),
                                             Moved()), notes)
        self.assertEqual(found, {})
        self.assertIn("slot 2 could not be read", notes[0])


class TheCookie(OnAMachine):
    """objects.cookie(kernel): the one byte at ObHeaderCookie, or None."""

    def test_the_cookie_is_read(self):
        self.assertEqual(objects.cookie(self.kernel(machine.Machine(programs=one_program(), cookie=0xA7))), 0xA7)
        self.assertEqual(objects.cookie(self.kernel(machine.Machine(programs=one_program(), cookie=0x3C))), 0x3C)

    def test_no_cookie_when_its_page_is_not_in_the_capture(self):
        self.assertIsNone(objects.cookie(self.kernel(machine.Machine(programs=one_program(), cookie=None))))


class TheObjectName(OnAMachine):
    """objects.object_name(kernel, header): the name in the optional name header in front of the object's
    header, found by InfoMask bit 0x02; or None. It never raises."""

    def names(self, *objects_described, holes=()):
        found = self.kernel(machine.Machine(programs=one_program(), objects=list(objects_described), holes=set(holes)))
        return [objects.object_name(found, item.header) for item in objects_described]

    def test_a_name_behind_infomask_0x02_alone(self):
        event = machine.new_object(0, 18, name="\\BaseNamedObjects\\One")
        self.assertEqual(self.names(event), ["\\BaseNamedObjects\\One"])

    def test_a_name_with_other_optional_headers_present(self):
        # The creator header (0x01) lies between the name header and the object header, so the name header is
        # 0x20 + 0x20 bytes in front of it. The handle (0x04) and quota (0x08) headers lie in front of the name
        # header and do not move it. A reader that left the creator header out would read the creator header's
        # filler (0xCC bytes) as the name's record.
        cases = {"creator": machine.CREATOR_INFO, "handle and quota": machine.HANDLE_INFO | machine.QUOTA_INFO,
                 "all three": machine.CREATOR_INFO | machine.HANDLE_INFO | machine.QUOTA_INFO}
        for number, (case, optional) in enumerate(cases.items()):
            with self.subTest(case):
                item = machine.new_object(number, 18, name="\\Named%d" % number, optional=optional)
                self.assertEqual(self.names(item), ["\\Named%d" % number])

    def test_no_name_without_the_name_bit(self):
        item = machine.new_object(0, 18, optional=machine.CREATOR_INFO | machine.HANDLE_INFO)
        self.assertEqual(self.names(item), [None])

    def test_no_name_when_it_cannot_be_read(self):
        text_gone = machine.new_object(0, 18, name="\\Gone", name_in_capture=False)
        header_gone = machine.new_object(8, 18, name="\\HeaderGone")      # on a page of its own
        self.assertEqual(self.names(text_gone, header_gone, holes={header_gone.header & ~(machine.PAGE - 1)}),
                         [None, None])

    def test_a_name_header_in_front_of_the_kernel_half_is_not_read(self):
        # An object header at the very start of the kernel half (0x800000000000, 48-bit form) with InfoMask
        # 0x02: its name header would lie 0x20 bytes in front of it, in the user half. That page is mapped
        # here and holds a good name record, so a read there would give a name; it is not read.
        header = 0x800000000000
        head = bytearray(machine.size("_OBJECT_HEADER"))
        head[machine.offset("_OBJECT_HEADER", "InfoMask")] = machine.NAME_INFO
        name_record = header - machine.size("_OBJECT_HEADER_NAME_INFO") + machine.offset("_OBJECT_HEADER_NAME_INFO",
                                                                                          "Name")
        page = name_record & ~(machine.PAGE - 1)
        user_page = bytearray(machine.PAGE)
        user_page[name_record - page:name_record - page + 16] = unicode_string(4, (TEXTS + 0x1000) | HIGH)
        found = self.kernel(machine.Machine(programs=one_program(), extra={
            header: bytes(head), page: bytes(user_page), TEXTS + 0x1000: "AB".encode("utf-16-le")}))
        self.assertEqual(objects.decode_unicode_string(found, name_record), "AB")    # the bytes are there
        self.assertIsNone(objects.object_name(found, header))
        self.assertIsNone(objects.object_name(found, header | HIGH))

    def test_it_never_raises_on_an_address_that_is_no_address(self):
        found = self.kernel(machine.Machine(programs=one_program()))
        for header in (0, 0x10, 1 << 60, -8):
            with self.subTest(header=header):
                self.assertIsNone(objects.object_name(found, header))


if __name__ == "__main__":
    unittest.main()
