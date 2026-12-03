#!/usr/bin/env python3
"""The start of every stop line of "tpwaits run" says what was in fact found (round 4, items R1 and R2).

Run: python3 -I tests/test_stop_starts.py

WHAT IS TESTED
    tpwaits run on made-up files (tests/_machine.py, tests/_made_image.py), one for each kind of stop the
    search for the kernel can end in (tpwaits/own/kernel.py, KernelNotFound.kind):
    - nothing of a kernel, no page-table base at all (random bytes, zeros, a text file, the example facts
      file): the line says the file does not look like a raw memory image or a QEMU core file, and names no
      symbol file;
    - a page-table base but no kernel image: the line says the kernel was not found in this file, and does not
      say the file is not a capture. When the file is a raw image and reads of the search lay past its end, the
      line counts them and says the file MAY be cut short if it is a capture, never as a fact;
    - a kernel image, and no usable symbol file for it: the line says a kernel image was found;
    - a kernel image set aside for another reason (its list of programs, or several images): the line says a
      kernel image was found and not used.
    Each is one line on standard error, exit code 2, and no output folder is made. The kind is told apart by an
    attribute of the stop, never by the words of its reason: a test gives a reason whose words belong to
    another kind.

NO NETWORK
    No test passes --fetch-symbols with a file to fetch: every --fetch-symbols run here ends with nothing
    wanted, and symstore.get_from_microsoft is replaced by one that fails the test if it is called.
"""
import contextlib
import io
import os
import random
import re
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import _machine as machine                                  # noqa: E402

from tpwaits import cli                                     # noqa: E402
from tpwaits.own import kernel, symstore                    # noqa: E402
from tpwaits.own import main as own_main                    # noqa: E402

made = machine.made
# Written out by hand, so that a change of the words in the code fails here.
NOT_A_CAPTURE = "this file does not look like a raw memory image or a QEMU core file of 64-bit Windows: "
NO_KERNEL_IN_FILE = "could not find the Windows kernel in this file: "
NO_SYMBOL_FILE = "a kernel image was found, but no usable symbol file for it: "
NOT_USED = "a kernel image was found, but it was not used: "
OLD_START = "could not find the kernel and its symbol file: "
# The count of reads past the end, and the hedge: "may be", and only "if it is a capture".
PAST_THE_END = re.compile(r"; (\d+) reads? of the search lay past the end of the file: if it is a capture, it may "
                          r"be cut short, but a read through a page-table base that is not the kernel's lands "
                          r"past the end too(;|$)")
KERNEL_START = 0xFFFFF80000000000           # the first address the 2 MB steps look at
LOW_MEGABYTE = 1 << 20                      # where the search looks for a processor start block


def never_called(where):
    raise AssertionError("get was called for %s" % where)


class Starts(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = self.temporary.name
        home = os.path.join(self.folder, "home")
        os.makedirs(home)
        environment = mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home})
        environment.start()
        self.addCleanup(environment.stop)
        server = mock.patch.object(symstore, "get_from_microsoft", never_called)
        server.start()
        self.addCleanup(server.stop)
        self.symbols = os.path.join(self.folder, "symbols")
        machine.write_symbol_folder(self.symbols)
        self.empty = os.path.join(self.folder, "empty")
        os.makedirs(self.empty)
        self.out = os.path.join(self.folder, "out")

    # ---- helpers ---------------------------------------------------------------------------------------------

    def path(self, name):
        return os.path.join(self.folder, name)

    def stop_line(self, capture, symbols=None, *flags):
        """Run tpwaits run on `capture`; check exit code 2, one line on standard error, nothing on standard
        output, and no output folder; return the line."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["run", capture, "--symbols", symbols or self.symbols, "--out-dir", self.out]
                            + list(flags))
        line = err.getvalue()
        self.assertEqual(code, 2, line)
        self.assertEqual(len(line.splitlines()), 1, line)
        self.assertTrue(line.endswith("\n"), line)
        self.assertNotIn("Traceback", line)
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(os.path.exists(self.out))
        return line.rstrip("\n")

    def write(self, name, data):
        path = self.path(name)
        with open(path, "wb") as stream:
            stream.write(data)
        return path

    def no_image(self, name="no-image.raw", hinted=False):
        """A whole raw image with one top table that maps one empty page where the kernel would be. It is 1 MB
        long: the search looks for a processor start block in every page of the first megabyte, so a shorter
        file is read past its end (and a capture of 64-bit Windows that short is cut short)."""
        image = made.Image()
        dtb = image.new_space()
        image.map(dtb, KERNEL_START, image.alloc(), made.PAGE)
        made.self_reference(image, dtb, 0x1ED)
        if hinted:
            made.start_block(image, 0x1000, dtb)
        path = self.path(name)
        made.write_raw(path, image, length=LOW_MEGABYTE)
        return path

    def cut_before_the_kernel(self):
        """A raw image cut short before its kernel: the start block names a top table that is in the file, but
        the kernel's page and the tables below the top one lie past the cut."""
        image = made.Image()
        dtb = image.new_space()
        made.self_reference(image, dtb, 0x1ED)
        made.start_block(image, 0x1000, dtb)
        page = image.alloc()
        image.poke(page, made.kernel_header(made.guid_bytes(*machine.GUID_FIELDS), machine.AGE))
        image.map(dtb, KERNEL_START, page, made.PAGE)
        path = self.path("cut.raw")
        made.write_raw(path, image, length=page)
        return path

    def assertNoPastTheEnd(self, line):
        self.assertNotIn("past the end", line)
        self.assertNotIn("cut short", line)

    # ---- (a) nothing of a kernel: no page-table base ---------------------------------------------------------

    def test_a_file_with_no_page_table_base_is_said_not_to_look_like_a_capture(self):
        with open(os.path.join(ROOT, "examples", "made-up-facts.jsonl"), "rb") as stream:
            facts = stream.read()
        files = {"random bytes": random.Random(4).getrandbits(8 * 200 * 1024).to_bytes(200 * 1024, "little"),
                 "zeros": bytes(1 << 20),
                 "a text file": b"hello\n" * 1000,
                 "the example facts file": facts}
        for what, data in files.items():
            for flags in ((), ("--fetch-symbols",)):
                with self.subTest(what, flags=flags):
                    line = self.stop_line(self.write("file.bin", data), None, *flags)
                    self.assertTrue(line.startswith(NOT_A_CAPTURE + "no page-table base was found: the file has "
                                                                    "no QEMU note"), line)
                    self.assertNotIn("symbol file:", line)
                    self.assertNotIn("its symbol file", line)
                    self.assertNotIn("the capture", line)
                    self.assertNoPastTheEnd(line)

    # ---- (b) a page-table base, no kernel image --------------------------------------------------------------

    def test_a_base_with_no_kernel_image_is_said_to_hold_no_kernel_found_not_to_be_no_capture(self):
        for hinted in (False, True):
            for flags in ((), ("--fetch-symbols",)):
                with self.subTest(hinted=hinted, flags=flags):
                    line = self.stop_line(self.no_image(hinted=hinted), self.empty, *flags)
                    self.assertTrue(line.startswith(NO_KERNEL_IN_FILE + "no kernel image was found: 1 page-table "
                                                                        "base(s) were tried"), line)
                    self.assertNotIn("does not look like", line)
                    self.assertNotIn(OLD_START, line)
                    # A whole image: no read of the search lay past its end.
                    self.assertNoPastTheEnd(line)

    def test_the_probes_for_a_start_block_past_the_end_of_a_short_file_are_not_counted(self):
        # The same image, written only to its last page: the search for a start block reads every page of the
        # first megabyte, so it reads past the end of this file. Those reads go through no page-table base,
        # and the hedge explains reads through a base: they are not counted. Every read through the one base
        # lies in the file, so the line says nothing of reads past the end (round 4 review).
        image = made.Image()
        dtb = image.new_space()
        image.map(dtb, KERNEL_START, image.alloc(), made.PAGE)
        made.self_reference(image, dtb, 0x1ED)
        path = self.path("short.raw")
        made.write_raw(path, image)
        self.assertLess(image.top(), LOW_MEGABYTE)
        line = self.stop_line(path, self.empty)
        self.assertTrue(line.startswith(NO_KERNEL_IN_FILE), line)
        self.assertNoPastTheEnd(line)

    def test_a_raw_image_cut_before_its_kernel_counts_the_reads_past_the_end_and_hedges(self):
        for flags in ((), ("--fetch-symbols",)):
            with self.subTest(flags=flags):
                line = self.stop_line(self.cut_before_the_kernel(), self.empty, *flags)
                self.assertTrue(line.startswith(NO_KERNEL_IN_FILE + "no kernel image was found"), line)
                said = PAST_THE_END.findall(line)
                self.assertEqual(len(said), 1, line)
                self.assertGreater(int(said[0][0]), 0)
                self.assertNotIn("the file is cut short", line)
                if flags:
                    self.assertTrue(line.endswith("--fetch-symbols fetched nothing: no kernel image was found, so "
                                                  "no symbol file was wanted"), line)

    def test_the_count_is_the_reads_past_the_end_through_the_bases_tried(self):
        # The number in the line is the capture's own counter of reads past the end, counted while the bases
        # were tried. It leaves out the probes for a start block (one read for each page of the first megabyte
        # past the end of the file), and the scan's look at a page's entries before it is tried as a base.
        path = self.cut_before_the_kernel()
        from tpwaits.own import capture
        with capture.open_capture(path) as physical:
            with self.assertRaises(kernel.KernelNotFound) as stop:
                kernel.find_kernel(physical, self.empty)
            counted = physical.reads_past_the_end
        size = os.path.getsize(path)
        probes = (LOW_MEGABYTE - -(-size // made.PAGE) * made.PAGE) // made.PAGE
        through_bases = stop.exception.reads_past_the_end
        self.assertGreater(through_bases, 1)
        self.assertLessEqual(through_bases, counted - probes)
        line = self.stop_line(path, self.empty)
        self.assertEqual(int(PAST_THE_END.findall(line)[0][0]), through_bases)
        self.assertIn("; %d reads of the search lay past the end of the file" % through_bases, line)

    def test_one_read_past_the_end_is_said_as_one(self):
        class Raw:
            format = "raw"
        for count, words in ((1, "; 1 read of the search lay"), (2, "; 2 reads of the search lay")):
            with self.subTest(count=count):
                stop = kernel.KernelNotFound("no kernel image was found", kind=kernel.NO_IMAGE,
                                             reads_past_the_end=count)
                self.assertTrue(("; " + own_main._past_the_end(stop, Raw())).startswith(words))
        stop = kernel.KernelNotFound("no kernel image was found", kind=kernel.NO_IMAGE, reads_past_the_end=0)
        self.assertEqual(own_main._past_the_end(stop, Raw()), "")

    def test_an_elf_file_says_nothing_of_reads_past_the_end(self):
        # A QEMU core file is not a raw image: the capture layer counts no read past its end.
        image = made.Image()
        dtb = image.new_space()
        made.self_reference(image, dtb, 0x1ED)
        page = image.alloc()
        image.map(dtb, KERNEL_START, page, made.PAGE)
        path = self.path("no-image.elf")
        made.write_elf(path, image, ranges=[(0, page)], cr3s=[dtb])
        line = self.stop_line(path, self.empty)
        self.assertTrue(line.startswith(NO_KERNEL_IN_FILE), line)
        self.assertNoPastTheEnd(line)

    # ---- (c) a kernel image, no usable symbol file -----------------------------------------------------------

    def test_a_kernel_image_whose_symbol_file_is_missing_or_unusable_is_said_to_be_found(self):
        capture = self.path("capture.raw")
        machine.to_image(machine.waits_scene(), capture, "raw")
        unusable = os.path.join(self.folder, "unusable")
        wanted = os.path.join(unusable, "ntkrnlmp.pdb", "%s%X" % (machine.GUID_TEXT, machine.AGE), "ntkrnlmp.pdb")
        os.makedirs(os.path.dirname(wanted))
        with open(wanted, "wb") as stream:
            stream.write(b"not a symbol file" * 100)
        lacking = os.path.join(self.folder, "lacking")
        machine.write_symbol_folder(lacking, missing=("_LIST_ENTRY",))
        cases = {"missing, through the hint": (capture, self.empty, "needs the symbol file"),
                 "missing, with no hint": (self.no_hint_capture(), self.empty, "set aside because its symbol file"),
                 "not a symbol file": (capture, unusable, ""),
                 "lacks a record the check reads": (capture, lacking, "_LIST_ENTRY")}
        for case, (path, folder, words) in cases.items():
            with self.subTest(case):
                line = self.stop_line(path, folder)
                self.assertTrue(line.startswith(NO_SYMBOL_FILE), line)
                self.assertIn(words, line)
                self.assertNotIn("could not find", line)
                self.assertNoPastTheEnd(line)

    def no_hint_capture(self):
        """The made-up machine as a raw file with no start block: the scan alone finds the kernel then."""
        path = self.path("no-hint.raw")
        if not os.path.exists(path):
            with mock.patch.object(made, "start_block", lambda *args: None):
                machine.to_image(machine.waits_scene(), path, "raw")
        return path

    # ---- (d) a kernel image set aside for another reason -----------------------------------------------------

    def test_a_kernel_image_whose_list_of_programs_does_not_hold_up_is_said_to_be_found_and_not_used(self):
        # The kernel image and its symbol file are of the same identity, but nothing lies at the head of the
        # list of programs.
        image = made.Image()
        dtb = image.new_space()
        made.self_reference(image, dtb, 0x1ED)
        made.start_block(image, 0x1000, dtb)
        page = image.alloc()
        image.poke(page, made.kernel_header(made.guid_bytes(*machine.GUID_FIELDS), machine.AGE,
                                            size_of_image=machine.IMAGE_SIZE))
        image.map(dtb, KERNEL_START, page, made.PAGE)
        path = self.path("no-list.raw")
        made.write_raw(path, image)
        line = self.stop_line(path)
        self.assertTrue(line.startswith(NOT_USED + "the process list head PsActiveProcessHead"), line)
        self.assertIn("is not in the capture", line)

    def kernel_with_list(self, name, size_of_image=machine.IMAGE_SIZE, first=None, back_of_first=0,
                         head_cut=False):
        """A raw image of a kernel image whose symbol file is in self.symbols, with the head of its list of
        programs at the place the symbol file gives. `first` is the head's forward link (None: the head itself,
        an empty list); the first entry lies in the head's page, 0x100 on, and its back link is
        `back_of_first`. head_cut=True cuts the file before the head's page, so that its reads lie past the
        end of the file."""
        image = made.Image()
        dtb = image.new_space()
        made.self_reference(image, dtb, 0x1ED)
        made.start_block(image, 0x1000, dtb)
        page = image.alloc()
        image.poke(page, made.kernel_header(made.guid_bytes(*machine.GUID_FIELDS), machine.AGE,
                                            size_of_image=size_of_image))
        image.map(dtb, KERNEL_START, page, made.PAGE)
        head = KERNEL_START + machine.RVA["PsActiveProcessHead"]
        head_page = image.alloc()
        image.map(dtb, head & ~0xFFF, head_page, made.PAGE)
        data = bytearray(made.PAGE)
        forward = head if first is None else first
        struct.pack_into("<QQ", data, head & 0xFFF, forward, head)
        if first is not None:
            struct.pack_into("<QQ", data, first & 0xFFF, 0, back_of_first)
        image.poke(head_page, bytes(data))
        path = self.path(name)
        made.write_raw(path, image, length=head_page if head_cut else None)
        return path

    def test_each_reason_the_list_of_programs_does_not_hold_up_is_said_to_be_found_and_not_used(self):
        # The symbol file is usable in every case: the line must not speak of a symbol file not usable.
        head = KERNEL_START + machine.RVA["PsActiveProcessHead"]
        cases = {"an empty list": (self.kernel_with_list("empty.raw"), "the process list at PsActiveProcessHead "
                                   "(0x%x) is empty" % head),
                 "a first entry that does not point back": (
                     self.kernel_with_list("back.raw", first=head + 0x100, back_of_first=0x1234),
                     "the first entry of the process list at PsActiveProcessHead (0x%x) does not point back at "
                     "it" % head),
                 "a head outside the kernel image": (
                     self.kernel_with_list("small.raw", size_of_image=0x1000),
                     "places PsActiveProcessHead at 0x%x, outside the kernel image" % machine.RVA[
                         "PsActiveProcessHead"])}
        for case, (path, words) in cases.items():
            with self.subTest(case):
                line = self.stop_line(path)
                self.assertTrue(line.startswith(NOT_USED), line)
                self.assertIn(words, line)
                self.assertNotIn("no usable symbol file", line)

    def symbols_failing(self, where, error):
        """find_kernel with a symbol file whose `where` ("open", "structure" or "bits") raises `error`."""
        real_find, real_open = kernel.find_kernel, symstore.open_matching

        def opened(folder, name, guid, age):
            if where == "open":
                raise error
            symbols = real_open(folder, name, guid, age)
            if where == "structure":
                symbols.structure = mock.Mock(side_effect=error)
            return symbols

        def find(physical, folder, policy=kernel.KERNEL_POLICY):
            return real_find(physical, folder, policy, open_symbols=opened)
        patches = [mock.patch.object(kernel, "find_kernel", find)]
        if where == "bits":
            patches.append(mock.patch.object(kernel.PteBits, "from_symbols", mock.Mock(side_effect=error)))
        return patches

    def test_a_symbol_file_that_cannot_be_read_or_used_is_said_to_be_no_usable_symbol_file(self):
        capture = self.path("capture.raw")
        machine.to_image(machine.waits_scene(), capture, "raw")
        cases = {"open raises OSError": ("open", OSError(13, "Permission denied"),
                                         "the symbol file for this kernel cannot be read"),
                 "its page-table entry bits cannot be used": ("bits", ValueError("a flag of 2 bits"),
                                                              "gives page-table entry bits this reader cannot use"),
                 "a record the check reads is damaged": ("structure", kernel.PdbError("the record is damaged"),
                                                         "the record is damaged")}
        for case, (where, error, words) in cases.items():
            with self.subTest(case):
                with contextlib.ExitStack() as stack:
                    for patch in self.symbols_failing(where, error):
                        stack.enter_context(patch)
                    line = self.stop_line(capture)
                self.assertTrue(line.startswith(NO_SYMBOL_FILE), line)
                self.assertIn(words, line)

    def test_a_kernel_image_set_aside_on_a_cut_raw_image_gets_no_count_of_reads_past_the_end(self):
        # The count and the hedge belong to a search that found no kernel image (rule R2): a kernel image whose
        # list head lies past the end of a cut file is said to be not used, with no count.
        line = self.stop_line(self.kernel_with_list("cut-head.raw", head_cut=True))
        self.assertTrue(line.startswith(NOT_USED), line)
        self.assertIn("is not in the capture", line)
        self.assertNoPastTheEnd(line)

    def test_several_kernel_images_through_one_hint_are_said_to_be_found_and_not_used(self):
        image = made.Image()
        hinted = image.new_space()
        for number in (1, 2):
            page = image.alloc()
            image.poke(page, made.kernel_header(made.guid_bytes(number, 0, 0, bytes(8)), 1))
            image.map(hinted, KERNEL_START + 0x200000 * (number - 1), page, made.PAGE)
        made.self_reference(image, hinted, 0x1ED)
        made.start_block(image, 0x1000, hinted)
        path = self.path("two.raw")
        made.write_raw(path, image)
        line = self.stop_line(path, self.empty)
        self.assertTrue(line.startswith(NOT_USED + "2 kernel images were found through it"), line)

    # ---- the kind is an attribute, not a search of the words -------------------------------------------------

    def test_the_start_follows_the_kind_and_not_the_words_of_the_reason(self):
        capture = self.no_image()
        starts = {kernel.NO_BASE: NOT_A_CAPTURE, kernel.NO_IMAGE: NO_KERNEL_IN_FILE,
                  kernel.NO_SYMBOL_FILE: NO_SYMBOL_FILE, kernel.SET_ASIDE: NOT_USED}
        # Each reason is worded as the reason of another kind would be.
        reasons = {kernel.NO_BASE: "a kernel image (GUID X age 1) was set aside", kernel.NO_IMAGE: "no page-table "
                   "base was found", kernel.NO_SYMBOL_FILE: "no kernel image was found",
                   kernel.SET_ASIDE: "no page-table base was found"}
        for kind, start in starts.items():
            with self.subTest(kind):
                stop = kernel.KernelNotFound(reasons[kind], kind=kind)
                with mock.patch.object(kernel, "find_kernel", side_effect=stop):
                    line = self.stop_line(capture, self.empty)
                self.assertEqual(line, start + reasons[kind])

    def test_a_stop_of_no_kind_gets_words_that_claim_nothing_found(self):
        with mock.patch.object(kernel, "find_kernel", side_effect=kernel.KernelNotFound("a reason")):
            line = self.stop_line(self.no_image(), self.empty)
        self.assertEqual(line, "the search for the kernel stopped: a reason")


if __name__ == "__main__":
    unittest.main()
