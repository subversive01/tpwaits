#!/usr/bin/env python3
"""tests/golden/make_golden.py -- write, or check, the plugin's facts on every made-up scenario. Made-up data only.

WHY THIS EXISTS
    The own reader's next slice (design/OWN-READER.md, S1) moves the plugin's collection logic into another
    module. The files this script writes are the proof that the move changed not one byte of the facts: they
    hold what the plugin writes today, over the stand-ins for Volatility in tests/test_plugin.py, for every
    scenario the tests build, and tests/test_reader_golden.py holds each run against them.

WHAT A GOLDEN FILE HOLDS
    The facts of one scenario, as the plugin writes them (tpwaits/report.py to_bytes: one JSON object a line,
    keys sorted), with ONE field taken out: the reader's version text, meta.reader (plan A21). So a new version
    number does not force new files. Nothing else is taken out or changed.

WHAT EACH FILE MUST CARRY
    A value, not a null, on the paths where the plugin falls back when Volatility gives nothing: a region's
    "code" answer, ntdll.dll's identity, object names, the kernel's build values and the cookie the object
    types are stored with. A scenario that exists for exactly one such fallback names it in ALLOWED_EMPTY, with
    the reason; any other empty fallback stops the writing of every file. Kinds no file holds are named in
    KINDS_NOT_MADE, and the plugin's limits no file pins in LIMITS_HELD_ELSEWHERE, each with the test that
    holds it instead.

WHEN TO MAKE THE FILES AGAIN
    Only when the facts are meant to change, and never in a commit that also changes tpwaits/collect.py or the
    plugin (plan A21): the files must come from code that is already committed, so the commit that changes the
    code is tested against files it did not write. Then paste the hash lines it prints into
    tests/test_reader_golden.py.

USAGE
    python3 -I tests/golden/make_golden.py            write every file, and print its SHA-256
    python3 -I tests/golden/make_golden.py --check    compare today's facts with the files; write nothing
    Prints scenario names, hashes and line numbers only. Exit code 0: written, or every file the same.
    1: a file differs, is missing or cannot be read, or no scenario makes it. 2: a scenario lacks a value it must carry
    (nothing is written).
"""
import argparse
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
sys.path.insert(0, TESTS)

import test_plugin as made                                  # noqa: E402  the made-up capture and the stand-ins

from tpwaits import report                                  # noqa: E402

SUFFIX = ".jsonl"
READER_FIELD = "reader"                                     # meta's version text, left out of every file (A21)
READER_PREFIX = "tpwaits "                                  # how that text starts (the plugin writes "tpwaits " + version)
BUILD_VALUES = ("pdb_guid", "nt_build_lab", "nt_build_number")      # the build values a file must carry

# Scenarios made for exactly one empty fallback: {scenario: {what is empty: why}}.
ALLOWED_EMPTY = {
    "a18_memory_fails_at_ntdll": {
        "ntdll": "plan A18: the one program that maps ntdll.dll has memory that cannot be opened, so its "
                 "identity is not read; the file pins that reason text"},
}
# Kinds of format 4 that no golden file holds, and why.
KINDS_NOT_MADE = {
    # Written only when Volatility offers no region protections. Then every region's "code" is null, which no
    # golden file may have. tests/test_plugin.py holds this line (PinnedValues, the bare variant).
    "reader_note",
}
# The plugin's limits that no golden file pins, and the test that holds each instead: {constant: where}.
# Two more rules are held outside the files. An error other than "address not in the capture" at a program's
# first read stops the reader, so it leaves no facts to keep (tests/test_plugin.py OddPrograms
# test_an_error_that_is_not_a_missing_address_stops_the_reader). And the programs that point into a file are
# listed in program-number order as they are met, so no scenario can show whether they are sorted again.
LIMITS_HELD_ELSEWHERE = {
    # A golden file with a wait list of 4096 blocks would add about half a megabyte.
    "LIST_LIMIT": "tests/test_plugin.py OddPrograms test_a_wait_list_longer_than_the_limit_stops_at_the_limit",
    # Held with a smaller value; a golden file would have to change the plugin's constant to show it.
    "DOUBTFUL_KEEP": "tests/test_plugin.py TimerQueues test_of_a_walk_whose_rings_do_not_agree_only_the_first_few_"
                     "records_are_kept",
    "EXPORT_TRIES": "tests/test_plugin.py Exports test_no_more_programs_are_tried_than_the_limit",
    "STATE_OTHER_FLAGS": "tests/test_signals.py TheReader test_a_saved_state_is_told_from_its_own_flags_and_addresses",
    # One limit across a whole run (four million handle-table entries): no made-up capture comes near it.
    "HANDLE_SLOT_LIMIT": "tests/test_run_limits.py TheHandleSlotLimit (the limit set low, under both readers)",
}


# ---- the file rules ---------------------------------------------------------------------------------------

def path_of(name, folder=HERE):
    """Where the golden file of a scenario lives."""
    return os.path.join(folder, name + SUFFIX)


def pinned_bytes(records):
    """The bytes a golden file holds for these records: the plugin's own form, without meta.reader.

    records: the plugin's records, the meta line first. They are not changed. Raises ValueError when the
    first record is not the meta line, or when that line has no reader's version text (text that starts with
    READER_PREFIX): only the text's value is left out, so a lost or broken field still shows.
    """
    if not records or records[0].get("kind") != "meta":
        raise ValueError("the first record is not the meta line")
    reader = records[0].get(READER_FIELD)
    if not isinstance(reader, str) or not reader.startswith(READER_PREFIX):
        raise ValueError("the meta line has no reader's version text (%s)" % type(reader).__name__)
    meta = dict(records[0])                     # a copy: only a top-level key is taken out
    del meta[READER_FIELD]
    return report.to_bytes([meta] + list(records[1:]))


def records_from_bytes(data):
    """The records of a golden file. Raises ValueError, naming the line, for a line that is not one JSON
    object, for an empty line, or for a file that does not end its last line."""
    if data and not data.endswith(b"\n"):
        raise ValueError("the last line does not end")
    records = []
    for number, line in enumerate(data.split(b"\n")[:-1], 1):
        try:
            record = json.loads(line)
        except ValueError:
            raise ValueError("line %d is not JSON" % number) from None
        if not isinstance(record, dict):
            raise ValueError("line %d is not a JSON object" % number)
        records.append(record)
    return records


def first_difference(kept, made_now):
    """Where two files' bytes first differ, in words: by line number and the kind of the kept line. None when
    they are the same. Says nothing of the lines' contents, which are pieces of the made-up capture."""
    if kept == made_now:
        return None
    old, new = kept.splitlines(), made_now.splitlines()
    for index, (left, right) in enumerate(zip(old, new)):
        if left != right:
            try:
                kind = json.loads(left).get("kind", "?")
            except (ValueError, AttributeError):
                kind = "?"
            return "line %d (kind %s) differs" % (index + 1, kind)
    if len(new) > len(old):
        return "line %d is only in the new facts" % (len(old) + 1)
    if len(old) > len(new):
        return "line %d is only in the golden file" % (len(new) + 1)
    return "the lines are the same; the line ends differ"


def what_is_missing(records):
    """The fallbacks these records carry no value for, in a fixed order: "code" (no region has a code
    answer, or there is no region), "ntdll" (its identity was not read), "names" (no handle has a name),
    "build" (a build value in BUILD_VALUES is null or missing), "cookie" (no cookie was found).

    Raises ValueError when the first record is not the meta line or a record has no kind.
    """
    if not records or records[0].get("kind") != "meta":
        raise ValueError("no meta line: the first record is not the meta line")
    if any("kind" not in record for record in records):
        raise ValueError("a record has no kind")
    meta = records[0]
    missing = []
    if not any(record.get("code") is not None for record in records if record["kind"] == "vad"):
        missing.append("code")
    if (meta.get("ntdll") or {}).get("state") != "read":
        missing.append("ntdll")
    if not any("name" in record for record in records if record["kind"] == "handle"):
        missing.append("names")
    if any((meta.get("build") or {}).get(key) is None for key in BUILD_VALUES):
        missing.append("build")
    if meta.get("cookie_found") is not True:
        missing.append("cookie")
    return missing


# ---- the scenarios ----------------------------------------------------------------------------------------
# One function per scenario; each returns the plugin's records. Most rebuild a test of tests/test_plugin.py
# (named in the docstring) with the same values, so a golden file holds what that test looks at, and more.

def _run(kernel, user, procs, **options):
    """Run the plugin over a made-up capture (options as tests/test_plugin.py run_reader takes them). Returns
    its records only."""
    return made.run_reader(kernel, user, procs, **options)[1]


def _default(**options):
    kernel, user, proc = made.capture(**options)
    return _run(kernel, user, [proc])


def _poke(layer, address, data):
    """Change bytes inside one stored page of a made-up Layer."""
    page = address & ~0xFFF
    blob = bytearray(layer.blobs[page])
    blob[address - page:address - page + len(data)] = data
    layer.blobs[page] = bytes(blob)


def default():
    """Reader.test_the_facts_are_format_4_and_the_end_line_counts_every_line: one program, twelve waits."""
    return _default()


def clocks():
    """Reader.test_the_captures_own_clocks_are_written_down_when_they_can_be_read."""
    kernel, user, proc = made.capture()
    page = bytearray(0x400)
    struct.pack_into("<IiI", page, 0x08, 0x9534E000, 0x64, 0x64)
    struct.pack_into("<IiI", page, 0x14, 0x11112222, 0x01DC0FFE, 0x01DC0FFD)
    kernel.put(0xF78000000000, page)
    return _run(kernel, user, [proc])


def behind():
    """Reader.test_the_memory_behind_a_records_context_is_read_one_step_further."""
    kernel, user, proc = made.capture()
    record, real = made.HEAP + 0x800, made.HEAP + 0x40
    _poke(user, made.HEAP + 0x1000 + 0x58, struct.pack("<Q", record))
    body = bytearray(0x60)
    struct.pack_into("<QQ", body, 0x20, real, 0x7001)
    struct.pack_into("<Q", body, 0x38, 4)
    _poke(user, record, body)
    return _run(kernel, user, [proc])


def timer():
    """Reader.test_the_kernel_timer_objects_are_walked."""
    return _default(timer=True)


def spare_mid_page():
    """Reader.test_a_packet_that_was_never_armed_is_read_as_zeros_and_judged_not_armed."""
    return _default(spare="mid_page")


def spare_page_start():
    """Reader.test_a_packet_of_zeros_whose_page_cannot_be_shown_to_be_read_is_not_read (its body starts a page)."""
    return _default(spare="page_start")


def spare_page_end():
    """Reader.test_a_packet_of_zeros_that_ends_a_page_is_kept_only_as_far_as_that_page."""
    return _default(spare="page_end")


def spare_page_last_bytes():
    """Reader.test_a_packet_of_zeros_whose_page_cannot_be_shown_to_be_read_is_not_read (too little on the page)."""
    return _default(spare="page_last_bytes")


def zero_packet():
    """Reader.test_zeros_where_the_kernel_lists_a_waiter_are_reported_as_a_disagreement."""
    return _default(waits=24, zero_packet=20)


def zero_record():
    """Reader.test_a_program_record_that_reads_as_zeros_is_not_read."""
    return _default(zero_record=3)


def vads_one_broken():
    """Reader.test_one_unreadable_region_does_not_lose_the_regions_after_it."""
    vads = [made.Vad(made.K32, made.K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False),
            made.Vad(0x30000000000, 0x300000FFFFF, made.NotApplicableValue(), False, broken=True),
            made.Vad(made.HEAP, made.HEAP + 0xFFFFF, made.NotApplicableValue(), True)]
    kernel, user, proc = made.capture(vads=vads)
    # This test's regions name no ntdll.dll; a bystander maps it, so the file carries its identity too.
    bystander = made.Proc(made.PID + 4, made.empty_table(kernel), [
        made.Vad(made.NTDLL, made.NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False,
                 protection=made.EXECUTE_WRITECOPY)], "proc_layer", name="other.exe")
    return _run(kernel, user, [proc, bystander])


def protection_not_in_table():
    """PinnedValues.test_a_region_whose_protection_cannot_be_read_has_no_code_answer, with ntdll.dll and every
    other protection the made-up table gives an execute answer for (plain PAGE_EXECUTE among them)."""
    vads = [made.Vad(made.K32, made.K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False,
                     protection=made.EXECUTE_WRITECOPY),
            made.Vad(made.NTDLL, made.NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False,
                     protection=made.EXECUTE_READ),
            made.Vad(made.HEAP, made.HEAP + 0xFFFFF, made.NotApplicableValue(), True,
                     protection=made.PROTECTION_NOT_IN_TABLE),
            made.Vad(0x20000000000, 0x200000FFFFF, made.NotApplicableValue(), False, protection=made.EXECUTE_READWRITE),
            made.Vad(0x22000000000, 0x220000FFFFF, made.NotApplicableValue(), True, protection=made.EXECUTE),
            made.Vad(0x21000000000, 0x210000FFFFF, made.NotApplicableValue(), True, protection=made.NOACCESS)]
    return _default(vads=vads)


def exited_and_unreadable_table():
    """Reader.test_an_exited_program_and_an_unreadable_handle_table_are_told_apart."""
    kernel, user, proc = made.capture()
    exited = made.Proc(777, None, [], None, name="gone.exe", table_pointer=0)
    unreadable = made.Proc(778, None, [], None, name="odd.exe", table_pointer=1)
    return _run(kernel, user, [proc, exited, unreadable])


def a18_table_pointer_unreadable():
    """Plan A18: only the handle-table pointer of a program cannot be read
    (PinnedValues.test_a_program_whose_handle_table_pointer_cannot_be_read_is_not_read_at_all)."""
    kernel, user, proc = made.capture()
    lost = made.Proc(made.PID + 4, made.TABLE | made.HIGH, [], "proc_layer", name="lost.exe",
                     table_pointer=made.UNREADABLE)
    return _run(kernel, user, [proc, lost])


def a18_memory_fails_at_ntdll():
    """Plan A18: the program's memory cannot be opened before ntdll.dll is looked at
    (PinnedValues.test_a_program_whose_memory_cannot_be_opened_leaves_ntdll_not_read_with_the_reason)."""
    kernel, user, proc = made.capture(vads=[made.Vad(made.K32, made.K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll",
                                                     False, protection=made.EXECUTE_WRITECOPY)])
    closed = made.Proc(made.PID + 4, made.empty_table(kernel), [
        made.Vad(made.NTDLL, made.NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False),
        made.Vad(made.K32, made.K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False)], None, name="closed.exe")
    return _run(kernel, user, [proc, closed])


def ntdll_after_a_failed_open():
    """PinnedValues.test_a_later_programs_ntdll_replaces_one_that_could_not_be_read."""
    kernel, user, proc = made.capture()
    closed = made.Proc(made.PID - 4, made.empty_table(kernel), [
        made.Vad(made.NTDLL, made.NTDLL + 0xFFFFF, "\\Windows\\System32\\ntdll.dll", False)], None, name="closed.exe")
    return _run(kernel, user, [closed, proc])


def memory_fails_with_packets():
    """A second program with the same handles whose memory cannot be opened: its error line, then one
    window_not_read line for each address its packets carry."""
    kernel, user, proc = made.capture()
    shut = made.Proc(made.PID + 4, made.TABLE | made.HIGH, proc.vads, None, name="shut.exe", wow64=True)
    return _run(kernel, user, [proc, shut])


def crosscheck_disagrees():
    """VolatilitysOwnWalk.test_an_entry_only_it_yields_or_one_it_reads_otherwise_is_written_and_counted."""
    kernel, user, proc = made.capture()
    return _run(kernel, user, [proc], volatility_extra={made.TABLE: [(0x1F0, made.EVENT), (0xC, made.EVENT)]})


def build_odd_values():
    """PinnedValues: a metadata value that is no number and no text, a missing age, a byte that is not ASCII."""
    class Version:
        def __str__(self):
            return "10.0.99999.1 as an object"
    kernel, user, proc = made.capture()
    blob = bytearray(kernel.blobs[made.KERNEL_BASE + made.NT_BUILD_LAB_RVA])
    blob[5] = 0xE9
    kernel.put(made.KERNEL_BASE + made.NT_BUILD_LAB_RVA, blob)
    metadata = type("Metadata", (), {"pdb_guid": made.KERNEL_GUID, "pe_version_string": Version()})()
    return _run(kernel, user, [proc], metadata=metadata)


def handle_tables_damaged():
    """Handle tables the made-up capture does not otherwise hold: an entry of a type the type map does not
    know; a table whose page is missing; tables of two and three levels, each with one pointer to a missing
    page; and a table with an unknown number of levels. The stand-in for Volatility's walk reads only tables
    of one level and fails on a missing page, so for all but the first program the file holds a
    crosscheck_error and no cross-check line: what the stand-in gives, not a claim about Volatility."""
    kernel, user, proc = made.capture()
    odd_header = made.TABLE + 0x20000                       # an object whose type byte names no known type
    kernel.put(odd_header, made.header_blob(kernel, odd_header, 99))
    page = bytearray(kernel.blobs[made.TABLE])
    struct.pack_into("<QQ", page, 90 * 16, *made.entry(odd_header))
    kernel.put(made.TABLE, page)
    missing = made.TABLE + 0x700000                         # a page the capture does not hold
    one_level = made.TABLE + 0x30000                        # a directory: the leaf, then a missing leaf
    kernel.put(one_level, struct.pack("<QQ", made.TABLE | made.HIGH, missing | made.HIGH) + bytes(0x1000 - 16))
    two_levels = made.TABLE + 0x40000                       # the directory above it, then a missing directory
    kernel.put(two_levels, struct.pack("<QQ", one_level | made.HIGH, missing | made.HIGH) + bytes(0x1000 - 16))
    procs = [proc,
             made.Proc(made.PID + 4, missing | made.HIGH, [], None, name="torn.exe"),
             made.Proc(made.PID + 8, one_level | made.HIGH | 1, [], None, name="level1.exe"),
             made.Proc(made.PID + 12, two_levels | made.HIGH | 2, [], None, name="level2.exe"),
             made.Proc(made.PID + 16, made.TABLE | made.HIGH | 3, [], None, name="level3.exe")]
    return _run(kernel, user, procs)


def crosscheck_named_and_untyped():
    """VolatilitysOwnWalk: Volatility's entry for handle 0x8 is the event, where the table holds the port, so
    the port's name is read by its header; and its entry for a packet gives no type (yielded_untyped)."""
    kernel, user, proc = made.capture()
    return _run(kernel, user, [proc], volatility_extra={made.TABLE: [(0x8, made.EVENT),
                                                                     (0x10, made.PACKETS + 0x200, None)]})


def named_types():
    """PinnedValues.test_only_the_types_worth_naming_are_given_a_name and test_a_section_is_named: a named
    section, and a named packet and timer object, which get no name."""
    kernel, user, proc = made.capture(timer=True)
    made.add_object(kernel, made.SECTION_SLOT, made.SECTION, made.SECTION_TYPE)
    return _run(kernel, user, [proc], type_names={**made.TYPES, made.SECTION_TYPE: "Section"})


def build_long_text():
    """PinnedValues.test_a_build_text_with_no_end_is_cut_at_96_bytes."""
    kernel, user, proc = made.capture()
    made.put_build_lab(kernel, made.LONG_BUILD_LAB_TEXT)
    return _run(kernel, user, [proc])


def odd_programs():
    """OddPrograms: a 32-bit program's own ntdll.dll mapped before the 64-bit one, and a program whose
    32-bit flag, handle-table number and region file name cannot be read, with a name that is not ASCII."""
    kernel, user, proc = made.capture(vads=made.wow64_vads())
    odd = made.Proc(made.PID + 4, made.empty_table(kernel),
                    [made.Vad(made.K32, made.K32 + 0xFFFFF, made.NAME_FAILS, False)], "proc_layer",
                    name=b"caf\xe9.exe", fails=("wow64", "table_number"))
    return _run(kernel, user, [proc, odd], ntdll_answers=made.WOW64_NTDLL_ANSWERS)


def packets_read_short():
    """OddPrograms.test_a_packet_is_read_at_the_longest_length_that_is_in_the_capture."""
    kernel, user, proc = made.capture()
    made.shorten_packets(kernel)
    return _run(kernel, user, [proc])


def windows_not_read():
    """OddPrograms.test_windows_not_captured_or_all_zeros_are_not_read_and_an_unaligned_value_is_no_pointer."""
    kernel, user, proc = made.capture()
    made.odd_packet_pointers(kernel, user)
    return _run(kernel, user, [proc])


def wait_lists_odd():
    """OddPrograms.test_wait_lists_that_cannot_be_walked_say_why."""
    kernel, user, proc = made.capture()
    made.odd_wait_lists(kernel)
    return _run(kernel, user, [proc])


# The timer queue world (TimerQueues).

def _queue(**options):
    kernel, user, proc = made.capture(timer=True)
    memory, store = made.timer_queue(kernel, user, proc, **options)
    return kernel, user, proc, memory, store


def _queue_damaged(*changes):
    """The timer queue world with 8-byte values changed: changes are (address, value)."""
    kernel, user, proc, memory, store = _queue()
    for address, value in changes:
        struct.pack_into("<Q", memory, address - made.QUEUE_MEM, value)
    store()
    return _run(kernel, user, [proc])


def timer_queue():
    """TimerQueues.test_the_reader_follows_both_heaps_from_the_roots_beside_the_packets_place."""
    kernel, user, proc, _, _ = _queue()
    return _run(kernel, user, [proc])


def timer_queue_not_pointing_back():
    """TimerQueues.test_a_ring_that_does_not_read_the_same_backwards_is_counted."""
    return _queue_damaged((made.TIMER_RECORDS[2] + 0xF8 + 8, 0xBAD0))


def timer_queue_ring_open():
    """TimerQueues.test_a_ring_that_leads_nowhere_or_into_memory_not_captured_is_counted (nowhere)."""
    return _queue_damaged((made.TIMER_RECORDS[1] + 0xF8, 0))


def timer_queue_ring_not_read():
    """TimerQueues.test_a_ring_that_leads_nowhere_or_into_memory_not_captured_is_counted (not captured)."""
    return _queue_damaged((made.TIMER_RECORDS[1] + 0xF8, made.HEAP + 0x700000))


def timer_queue_far_record():
    """TimerQueues.test_a_record_whose_memory_is_not_in_the_capture_leaves_a_line."""
    far = made.HEAP + 0x900000
    return _queue_damaged(*[(made.TIMER_RECORDS[3] + link, far + link) for link in (0xF8, 0x120)])


def timer_queue_record_not_in_capture():
    """A record whose links are in the capture but whose own pages are not (only its two link blocks are
    stored, as small pieces), so it is reached and then written as timer_not_read."""
    kernel, user, proc, memory, store = _queue()
    far = made.HEAP + 0x900000
    for link in (0xF8, 0x120):
        head = made.TIMER_RECORDS[0] + link + 0x10          # the root's ring of children: 1, 2, 3, then far
        struct.pack_into("<Q", memory, made.TIMER_RECORDS[3] + link - made.QUEUE_MEM, far + link)
        struct.pack_into("<Q", memory, head + 8 - made.QUEUE_MEM, far + link)
        user.put(far + link, struct.pack("<QQQQ", head, made.TIMER_RECORDS[3] + link,
                                         far + link + 0x10, far + link + 0x10))      # no children of its own
    store()
    return _run(kernel, user, [proc])


def timer_queue_no_first_root():
    """TimerQueues.test_a_place_without_both_roots_is_no_queue (the first root is zero)."""
    return _queue_damaged((made.PLACE - 0x20, 0))


def timer_queue_odd_second_root():
    """TimerQueues.test_a_place_without_both_roots_is_no_queue (the second root is no aligned address)."""
    return _queue_damaged((made.PLACE - 0x18, 0x15))


def timer_queue_doubtful():
    """TimerQueues.test_of_a_walk_whose_rings_do_not_agree_only_the_first_few_records_are_kept (with today's
    limit, not the test's smaller one)."""
    return _queue_damaged((made.TIMER_RECORDS[2] + 0xF8 + 8, 0xBAD0), (made.TIMER_RECORDS[2] + 0x120 + 8, 0xBAD0))


def timer_queue_ring_loops():
    """TimerQueues.test_a_ring_that_never_comes_home_is_walked_only_as_far_as_the_limit."""
    return _queue_damaged((made.TIMER_RECORDS[2] + 0xF8, made.TIMER_RECORDS[1] + 0xF8))


def timer_queue_root_aligned_to_4():
    """TimerQueues.test_a_root_that_is_aligned_to_4_but_not_to_8_is_no_root."""
    return _queue_damaged((made.PLACE - 0x18, made.TIMER_RECORDS[0] + 0xF8 + 4))


def timer_queue_shared_behind():
    """TimerQueues.test_a_place_two_timers_point_at_is_kept_once."""
    return _queue_damaged((made.TIMER_RECORDS[2] + 0x58, made.BEHIND_RECORD))


def wait_place_looks_like_a_queue():
    """TimerQueues.test_only_a_packet_on_a_timer_object_gives_a_place_to_look_at."""
    kernel, user, proc = made.capture()
    page = bytearray(user.blobs[made.HEAP])
    first_wait, looks_like_a_ring = made.HEAP + 0x1000, made.HEAP + 0x800
    struct.pack_into("<QQ", page, 0x800 + 0x10, looks_like_a_ring + 0x10, looks_like_a_ring + 0x10)
    struct.pack_into("<QQ", page, first_wait - 0x20 - made.HEAP, looks_like_a_ring, looks_like_a_ring)
    user.put(made.HEAP, page)
    return _run(kernel, user, [proc])


# The export names world (Exports).

def _exports(exports=(("FirstFunction", 0x1000), ("SecondFunction", 0x1010), ("Later", 0x1200)),
             forwarders=("Forwarded",), damage=None, bits=64):
    """Exports.records: kernel32.dll's list of functions mapped into the one program."""
    kernel, user, proc = made.capture()
    image = made.module_image(exports, forwarders, bits=bits)
    if damage:
        damage(image)
    made.map_image(user, made.K32, image)
    return _run(kernel, user, [proc])


def _whole_view(user):
    """A second view of the program's memory in which kernel32.dll's list of functions is whole."""
    whole = made.Layer()
    for address, blob in user.blobs.items():
        whole.put(address, blob)
    made.map_image(whole, made.K32, made.module_image((("FirstFunction", 0x1000),)))
    return whole


def exports_named():
    """Exports.test_a_pointer_at_the_start_of_an_exported_function_is_named, and the nearest one before."""
    return _exports()


def exports_two_names():
    """Exports.test_two_names_for_one_function_are_both_given_and_a_forwarder_is_no_function."""
    return _exports(exports=(("FirstFunction", 0x1000), ("AlsoFirst", 0x1000), ("SecondFunction", 0x1010)))


def exports_twins_not_read():
    """Exports.test_a_file_shared_by_two_programs_is_read_once_and_each_place_named_once (not in the capture)."""
    kernel, user, proc = made.capture()
    twin = made.Proc(made.PID + 4, made.TABLE | made.HIGH, proc.vads, "proc_layer")
    return _run(kernel, user, [proc, twin])


def exports_twins_read():
    """Exports.test_a_file_shared_by_two_programs_is_read_once_and_each_place_named_once (read)."""
    kernel, user, proc = made.capture()
    made.map_image(user, made.K32, made.module_image((("FirstFunction", 0x1000),)))
    twin = made.Proc(made.PID + 4, made.TABLE | made.HIGH, proc.vads, "proc_layer")
    return _run(kernel, user, [proc, twin])


def exports_past_end():
    """Exports.test_a_pointer_just_past_the_end_of_a_file_is_not_named."""
    kernel, user, proc = made.capture()
    made.map_image(user, made.K32, made.module_image((("FirstFunction", 0x1000),)))
    page = bytearray(user.blobs[made.HEAP + 0x1000])
    struct.pack_into("<Q", page, 0x60, made.K32 + 0x100000 + 0x1000)
    user.put(made.HEAP + 0x1000, page)
    return _run(kernel, user, [proc])


def exports_second_view():
    """Exports.test_one_programs_view_does_not_decide_for_the_whole_machine."""
    kernel, user, proc = made.capture()
    twin = made.Proc(made.PID + 4, made.TABLE | made.HIGH, proc.vads, "second_view")
    return _run(kernel, user, [proc, twin], layers={"second_view": _whole_view(user)})


def exports_bystander():
    """Exports.test_a_program_that_only_maps_the_file_is_tried_too."""
    kernel, user, proc = made.capture()
    whole = made.Layer()
    made.map_image(whole, made.K32, made.module_image((("FirstFunction", 0x1000),)))
    bystander = made.Proc(made.PID + 8, made.empty_table(kernel), [
        made.Vad(made.K32, made.K32 + 0xFFFFF, "\\Windows\\System32\\kernel32.dll", False)], "bystander")
    return _run(kernel, user, [proc, bystander], layers={"bystander": whole})


def exports_data_file():
    """Exports.test_a_file_that_is_no_program_file_is_not_tried_again."""
    kernel, user, proc = made.capture()
    data_file = bytearray(0x9000)
    data_file[0:8] = b"NLS data"
    made.map_image(user, made.K32, data_file)
    twin = made.Proc(made.PID + 4, made.TABLE | made.HIGH, proc.vads, "proc_layer")
    return _run(kernel, user, [proc, twin])


def exports_none():
    """Exports.test_a_program_file_that_offers_no_function_by_name_says_so."""
    return _exports(exports=(), forwarders=())


def exports_no_header():
    """Exports.test_a_file_whose_list_cannot_be_read_leaves_one_line_saying_why."""
    def no_header(image):
        image[0:2] = b"\0\0"
    return _exports(damage=no_header)


def exports_absurd_counts():
    """Exports.test_a_list_with_absurd_counts_or_names_is_not_believed (counts)."""
    def absurd(image):
        struct.pack_into("<II", image, 0x5000 + 20, 0x7FFFFFFF, 0x7FFFFFFF)
    return _exports(damage=absurd)


def exports_odd_name():
    """Exports.test_a_list_with_absurd_counts_or_names_is_not_believed (a name that is no name)."""
    def odd_name(image):
        at = image.index(b"FirstFunction")
        image[at:at + 5] = b"\x01\x02\x03\x04\x05"
    return _exports(damage=odd_name)


def exports_32_bit():
    """Exports.test_a_32_bit_file_is_read_too."""
    return _exports(bits=32)


def exports_long_names():
    """Exports.test_a_name_is_read_up_to_128_bytes_and_one_longer_is_dropped."""
    return _exports(exports=made.LONG_NAME_EXPORTS, forwarders=())


def exports_count_at_limit():
    """Exports.test_a_list_of_65536_functions_is_believed_and_one_more_is_not (65536)."""
    return _exports(damage=made.export_count(65536))


def exports_count_past_limit():
    """Exports.test_a_list_of_65536_functions_is_believed_and_one_more_is_not (65537)."""
    return _exports(damage=made.export_count(65537))


# The worlds of the other test files that run the reader.

def signals_world():
    """tests/test_signals.py: saved processor states behind waits and timers."""
    import test_signals
    return test_signals.build()


def matches_world():
    """tests/test_matches.py: a timer whose function restores a saved state."""
    import test_matches
    return test_matches.build()


def a13_world():
    """tests/test_a13_timers.py: a timer whose callback is Windows' helper, and the capture's clock."""
    import test_a13_timers
    return test_a13_timers.new_records()


def a14_world():
    """tests/test_a14_names.py (and tests/test_same_facts.py): the timer queue world with kernel32.dll mapped,
    so the callbacks of waits and timers are named through its exports."""
    import test_a14_names
    return test_a14_names.readings()[2]


def signals_shared_state():
    """tests/test_signals.py test_a_state_reached_from_two_records_is_written_once: one saved state reached
    behind two records and handed over directly by a third wait."""
    import test_signals as world
    kernel, user, proc = made.capture()
    for index, record in ((0, world.RECORD_1), (1, world.RECORD_1 + 0x80)):
        world.poke(user, world.wait_record(index) + 0x58, struct.pack("<Q", record))
        world.poke(user, record + 0x28, struct.pack("<Q", world.STATE_0))
    world.poke(user, world.wait_record(2) + 0x58, struct.pack("<Q", world.STATE_0))
    world.poke(user, world.STATE_0, world.state(world.RESUME))
    return _run(kernel, user, [proc])


SCENARIOS = {function.__name__: function for function in (
    default, clocks, behind, timer, spare_mid_page, spare_page_start, spare_page_end, spare_page_last_bytes,
    zero_packet, zero_record, vads_one_broken, protection_not_in_table, exited_and_unreadable_table,
    a18_table_pointer_unreadable, a18_memory_fails_at_ntdll, ntdll_after_a_failed_open, memory_fails_with_packets,
    crosscheck_disagrees, build_odd_values, handle_tables_damaged,
    crosscheck_named_and_untyped, named_types, build_long_text, odd_programs, packets_read_short,
    windows_not_read, wait_lists_odd,
    timer_queue, timer_queue_not_pointing_back, timer_queue_ring_open, timer_queue_ring_not_read,
    timer_queue_far_record, timer_queue_record_not_in_capture, timer_queue_no_first_root,
    timer_queue_odd_second_root, timer_queue_doubtful, timer_queue_ring_loops, timer_queue_root_aligned_to_4,
    timer_queue_shared_behind, wait_place_looks_like_a_queue,
    exports_named, exports_two_names, exports_twins_not_read, exports_twins_read, exports_past_end,
    exports_second_view, exports_bystander, exports_data_file, exports_none, exports_no_header,
    exports_absurd_counts, exports_odd_name, exports_32_bit, exports_long_names, exports_count_at_limit,
    exports_count_past_limit,
    signals_world, matches_world, a13_world, a14_world, signals_shared_state)}


# ---- the command ------------------------------------------------------------------------------------------

def _strays(folder, scenarios):
    """Golden files in the folder that no scenario makes."""
    return sorted(name[:-len(SUFFIX)] for name in os.listdir(folder)
                  if name.endswith(SUFFIX) and name[:-len(SUFFIX)] not in scenarios)


def write(folder, scenarios):
    """Write every scenario's file and print its hash line. Returns the exit code."""
    made_now, refused = {}, []
    for name, scenario in scenarios.items():
        records = scenario()
        empty = [part for part in what_is_missing(records) if part not in ALLOWED_EMPTY.get(name, {})]
        if empty:
            refused.append("%s: not written, it has no value for: %s" % (name, ", ".join(empty)))
        made_now[name] = pinned_bytes(records)
    if refused:
        print("\n".join(refused))
        return 2
    for name, data in made_now.items():
        with open(path_of(name, folder), "wb") as stream:
            stream.write(data)
        print('    "%s": "%s",' % (name, hashlib.sha256(data).hexdigest()))
    return _report_strays(folder, scenarios)


def check(folder, scenarios):
    """Compare each scenario's facts with its file and print one line for each. Returns the exit code."""
    different = False
    for name, scenario in scenarios.items():
        made_now = pinned_bytes(scenario())
        try:
            with open(path_of(name, folder), "rb") as stream:
                kept = stream.read()
        except FileNotFoundError:
            print("%s: DIFFERENT, no golden file" % name)
            different = True
            continue
        except OSError as error:
            print("%s: DIFFERENT, golden file not readable (%s)" % (name, type(error).__name__))
            different = True
            continue
        where = first_difference(kept, made_now)
        print("%s: %s" % (name, "SAME" if where is None else "DIFFERENT, " + where))
        different = different or where is not None
    return 1 if _report_strays(folder, scenarios) or different else 0


def _report_strays(folder, scenarios):
    """Print one line for each golden file in the folder that no scenario makes. Returns the exit code: 1 if
    there is one, else 0."""
    strays = _strays(folder, scenarios)
    for name in strays:
        print("%s: a golden file that no scenario makes" % name)
    return 1 if strays else 0


def main(argv=None, scenarios=None):
    """argv: the command line without the program name. scenarios: {name: function}; SCENARIOS by default."""
    parser = argparse.ArgumentParser(description="Write or check the plugin's golden facts files.")
    parser.add_argument("--check", action="store_true", help="compare with the files; write nothing")
    parser.add_argument("--folder", default=HERE, help="where the golden files are (default: this folder)")
    args = parser.parse_args(argv)
    scenarios = SCENARIOS if scenarios is None else scenarios
    return (check if args.check else write)(args.folder, scenarios)


if __name__ == "__main__":
    sys.exit(main())
