#!/usr/bin/env python3
"""Where the tool could not check something, the result says so; a sentence claims no more than was read.

Run: python3 -I tests/test_not_checked.py

THE FOUR RULES
    1. The signal for a function in no file is worded by what the reader saw. Private memory: "no file on disk
       behind it", as before. A mapping whose file name was not read: the tool cannot tell whether a file is
       behind it. An address in no listed region: just that. The signal's name stays function_in_no_file.
    2. A function in a file whose list of exported functions was not in the capture cannot be named, so it can
       carry neither the named-function signal nor the tool's one named match. Its row says so, and when one
       armed row is of that kind the capture's gaps say how many (so the screen's NOT READ, the exit code 3 and
       the note pick it up). No row of that kind: no line, no changed sentence.
    3. A raw image that is cut short: the capture layer counts the reads it refuses, and of those the reads past
       the end of a raw image. The reader file gives both counts, once for the search for the kernel and once
       for the reads after it (a raw file says nothing of the end of a raw image an ELF file does not have).
       The screen says so in one line only when reads AFTER the kernel was found lay past the end: the search
       probes page tables, and on a whole image those may point at device memory past the end of RAM. The
       findings do not change for this.
    4. The screen gives the capture's own Windows build, as the findings header holds it.

Made-up data only: the facts of tests/test_signals.py's made-up capture, with lines changed, and the made-up
captures of tests/_machine.py, cut short where a test says so.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from _worlds import with_end                                # noqa: E402
import _machine as machine                                  # noqa: E402
import _made_image as made_image                            # noqa: E402
import test_signals as made                                 # noqa: E402  the made-up capture's facts

from tpwaits import cli, note, report, signals             # noqa: E402
from tpwaits.facts import Facts, hx                         # noqa: E402
from tpwaits.own import capture                             # noqa: E402
from tpwaits.own import main as own_main                    # noqa: E402

PID = 1234
HEAP = made.made.HEAP                                       # private memory: wait 5's function lies here
NTDLL = made.made.NTDLL
OLD_NO_FILE = " Signal: this function lies in memory with no file on disk behind it."
OLD_READ_FIRST = "armed waits (verified) and armed timers whose function lies in no file"
CUT_AT = 300000                                             # the checker's cut of the made-up signals capture
FINDINGS, READER = "tpwaits-findings.jsonl", "tpwaits-reader.txt"
SOUGHT = "capture file reads while the kernel was sought: "
AFTER = "capture file reads after the kernel was found: "
DEVICE_MEMORY = 0x40_0000_0000                              # 256 GB: far past the end of every made-up image


def facts(change=lambda record: record, drop=lambda record: False, extra=()):
    """The made-up capture's facts, each line passed through `change`, the lines `drop` says taken away, the
    lines `extra` added, and the end line made to count them."""
    records = [change(dict(record)) for record in made.RECORDS if not drop(record)]
    return with_end(records + list(extra))


def findings(records):
    return report.build(Facts(records=records))["findings"]


def wait_row(rows, index):
    record = hex(made.wait_record(index))
    return next(row for row in rows if row["record"] == "finding" and row["kind"] != "timer"
                and row["action"].get("record") == record)


def is_heap_region(record):
    return record["kind"] == "vad" and int(record["start"], 16) == HEAP


def heap_mapped(record):
    """The heap's region line, made a shared mapping whose file name was not read."""
    if is_heap_region(record):
        record["private"] = False
    return record


def ntdll_exports_not_read(why="the start of its mapping is not in the capture"):
    """The facts with ntdll.dll's list of functions not read, as the reader writes it when the start of the
    file's mapping is not in the capture (or, given `why`, for another of the reader's reasons)."""
    def is_ntdll_export(record):
        return record["kind"] == "export" and int(record["base"], 16) == NTDLL
    path = next(record["file"] for record in made.RECORDS if is_ntdll_export(record))
    line = {"kind": "exports_not_read", "pid": PID, "file": path, "base": hx(NTDLL), "tried": 1,
            "why": why}
    return facts(drop=is_ntdll_export, extra=(line,))


def screen(rows):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli.print_findings(rows)
    return out.getvalue()


# ---- rule 1 ----------------------------------------------------------------------------------------------

class TheNoFileSignalSaysWhatWasRead(unittest.TestCase):

    def test_private_memory_keeps_its_sentence_byte_for_byte(self):
        row = wait_row(findings(facts()), 5)
        self.assertEqual(row["action"]["callback_region"]["kind"], "private_no_file")
        self.assertTrue(row["sentence"].endswith(OLD_NO_FILE), row["sentence"])
        self.assertEqual(row["signals"], [{"signal": "function_in_no_file"}])

    def test_a_mapping_with_no_file_name_read_does_not_claim_there_is_no_file(self):
        row = wait_row(findings(facts(change=heap_mapped)), 5)
        self.assertEqual(row["action"]["callback_region"]["kind"], "mapped_no_file_name")
        self.assertNotIn("no file on disk", row["sentence"])
        self.assertTrue(row["sentence"].endswith(
            " Signal: this function lies in mapped memory for which no file name was read; the tool cannot tell "
            "whether a file is behind it."), row["sentence"])
        self.assertEqual(row["signals"], [{"signal": "function_in_no_file"}])        # the name stays

    def test_an_address_in_no_listed_region_says_only_that(self):
        row = wait_row(findings(facts(drop=is_heap_region)), 5)
        self.assertEqual(row["action"]["callback_region"]["kind"], "not_listed")
        self.assertNotIn("no file on disk", row["sentence"])
        self.assertTrue(row["sentence"].endswith(
            " Signal: this function lies in no memory region the reader listed for this program."), row["sentence"])
        self.assertEqual(row["signals"], [{"signal": "function_in_no_file"}])

    def test_the_list_to_read_first_keeps_its_words_when_every_row_is_in_private_memory(self):
        header = findings(facts())[0]
        self.assertEqual(header["read_first"]["what"], OLD_READ_FIRST)
        self.assertEqual(header["read_first"]["count"], 1)

    def test_the_list_to_read_first_says_what_was_read_for_a_mapping_and_for_no_region(self):
        for change, drop, words in (
                (heap_mapped, lambda record: False, "whose function lies in mapped memory for which no file name "
                                                    "was read"),
                (lambda record: record, is_heap_region, "whose function lies in no memory region the reader "
                                                        "listed")):
            with self.subTest(words=words):
                rows = findings(facts(change=change, drop=drop))
                what = rows[0]["read_first"]["what"]
                self.assertEqual(what, "armed waits (verified) and armed timers " + words)
                self.assertEqual(rows[0]["read_first"]["count"], 1)
                self.assertIn("  READ FIRST: 1 " + what + " (listed first below)", screen(rows))


    def test_the_list_to_read_first_names_every_kind_its_rows_lie_in(self):
        start = "armed waits (verified) and armed timers whose function lies "
        self.assertEqual(report._read_first_what({"private_no_file", "not_listed"}),
                         start + "in no file, or in no memory region the reader listed")
        self.assertEqual(report._read_first_what({"private_no_file", "mapped_no_file_name", "not_listed"}),
                         start + "in no file, or in mapped memory for which no file name was read, or in no memory "
                                 "region the reader listed")
        self.assertEqual(report._read_first_what(set()), OLD_READ_FIRST)


# ---- rule 2 ----------------------------------------------------------------------------------------------

# "Not read", not "not in the capture": the reader also refuses lists that were in the capture (an absurd count,
# an absurd size, a header of a kind it does not know), so the row says only that the list was not read.
NOT_NAMED = (" The list of functions of the file this function lies in was not read, so the function could not "
             "be named.")


class AFunctionThatCouldNotBeNamed(unittest.TestCase):

    def setUp(self):
        self.rows = findings(ntdll_exports_not_read())
        self.header = self.rows[0]

    def test_the_row_says_its_function_could_not_be_named(self):
        row = wait_row(self.rows, 1)                       # behind Windows' helper: ntdll.dll's NtContinue
        behind = row["action"]["behind"]["callback_region"]
        self.assertEqual((behind["kind"], behind["functions_list"]), ("file", "not_read"))
        self.assertIn(NOT_NAMED, row["sentence"])
        self.assertEqual(row["suspicious"], [])
        self.assertNotIn("named_function_as_callback", [signal["signal"] for signal in row["signals"]])

    def test_the_capture_gaps_gain_one_line_that_counts_the_armed_rows(self):
        gaps = [gap for gap in self.header["capture_gaps"] if "list of functions" in gap]
        self.assertEqual(gaps, ["1 armed row has its function in a file whose list of functions was not read; it "
                                "could not be named, so it could carry neither the named-function signal nor the "
                                "tool's one named match"])

    def test_the_screen_the_exit_code_and_the_note_pick_it_up(self):
        gap = next(gap for gap in self.header["capture_gaps"] if "list of functions" in gap)
        self.assertIn("  NOT READ: " + gap + "\n", screen(self.rows))
        self.assertEqual(report.exit_code(self.rows), 3)
        lines = note._header_lines(self.header, "0" * 64)
        self.assertIn(gap, next(line for line in lines if line.startswith("Not read: ")))

    def test_a_list_that_was_in_the_capture_but_refused_is_not_said_to_be_missing_from_it(self):
        # The reader's reasons for "not read" (tpwaits/collect.py, read_exports) include lists it refused.
        for why in ("its list of exported functions claims an absurd number of functions",
                    "its list of exported functions claims an absurd size",
                    "its header is of a kind this reader does not know",
                    "no program that maps it could be opened"):
            with self.subTest(why=why):
                rows = findings(ntdll_exports_not_read(why))
                row = wait_row(rows, 1)
                self.assertIn(NOT_NAMED, row["sentence"])
                self.assertNotIn("in the capture", row["sentence"])
                self.assertEqual(len([gap for gap in rows[0]["capture_gaps"] if "list of functions" in gap]), 1)

    def test_a_file_that_is_not_a_program_file_is_not_counted(self):
        # Its list was looked for and there is none to read: nothing was missed, so no line and no sentence.
        rows = findings(ntdll_exports_not_read("not a program file: no header of a program file at its start"))
        self.assertEqual(wait_row(rows, 1)["action"]["behind"]["callback_region"]["functions_list"],
                         "not_a_program_file")
        self.assertFalse(any("list of functions" in gap for gap in rows[0]["capture_gaps"]))
        self.assertFalse(any(NOT_NAMED in row.get("sentence", "") for row in rows))

    def test_with_the_list_read_there_is_no_line_and_no_changed_sentence(self):
        rows = findings(facts())
        self.assertFalse(any("list of functions" in gap for gap in rows[0]["capture_gaps"]))
        self.assertFalse(any(NOT_NAMED in row.get("sentence", "") for row in rows))

    def test_several_rows_are_counted_in_one_line(self):
        def kernel32_too(record):
            return record["kind"] == "export"              # every list of functions not read
        lines = [{"kind": "exports_not_read", "pid": PID, "file": record["file"], "base": record["base"], "tried": 1,
                  "why": "the start of its mapping is not in the capture"}
                 for record in {(r["file"], r["base"]): r for r in made.RECORDS if r["kind"] == "export"}.values()]
        rows = findings(facts(drop=kernel32_too, extra=lines))
        gaps = [gap for gap in rows[0]["capture_gaps"] if "list of functions" in gap]
        counted = sum(1 for row in rows if row["record"] == "finding" and NOT_NAMED in row["sentence"])
        self.assertGreater(counted, 1)
        self.assertEqual(gaps, ["%d armed rows have their function in a file whose list of functions was not read; "
                                "none of them could be named, so none could carry the named-function signal or the "
                                "tool's one named match" % counted])

    def test_a_row_that_is_not_armed_is_not_counted(self):
        self.assertTrue(signals.function_not_named(wait_row(self.rows, 1)))
        unarmed = dict(wait_row(self.rows, 1), status="not_armed")
        self.assertFalse(signals.function_not_named(unarmed))


# ---- the made-up capture, whole and cut short --------------------------------------------------------------

class TheCaptureCutShort(unittest.TestCase):
    """The checker's case: the made-up signals capture cut at 300000 bytes, run as a user runs it."""

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        folder = cls.temporary.name
        cls.symbols = os.path.join(folder, "symbols")
        machine.write_symbol_folder(cls.symbols)
        cls.whole = os.path.join(folder, "whole.raw")
        machine.to_image(machine.signals_scene(), cls.whole, "raw")
        cls.cut = os.path.join(folder, "cut.raw")
        with open(cls.whole, "rb") as source, open(cls.cut, "wb") as target:
            target.write(source.read(CUT_AT))
        cls.runs = {name: cls.run_tool(path, os.path.join(folder, name + "-out"))
                    for name, path in (("whole", cls.whole), ("cut", cls.cut))}

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @classmethod
    def run_tool(cls, path, out_dir):
        return run_tool(path, out_dir, cls.symbols)

    def test_the_cut_capture_no_longer_loses_the_suspicious_row_without_a_word(self):
        cut, whole = self.runs["cut"], self.runs["whole"]
        self.assertEqual(whole["rows"][0]["suspicious"]["count"], 1)
        self.assertEqual(cut["rows"][0]["suspicious"]["count"], 0)                  # as the checker saw it
        gaps = [gap for gap in cut["rows"][0]["capture_gaps"] if "list of functions" in gap]
        self.assertEqual(len(gaps), 1)
        self.assertIn("  NOT READ: " + gaps[0], cut["screen"])
        self.assertEqual(cut["code"], 3)
        row = wait_row(cut["rows"], 1)
        self.assertIn(NOT_NAMED, row["sentence"])

    def test_the_whole_capture_has_no_such_line(self):
        whole = self.runs["whole"]
        self.assertFalse(any("list of functions" in gap for gap in whole["rows"][0]["capture_gaps"]))

    def test_the_reader_file_counts_the_refused_reads_and_those_past_the_end(self):
        self.assertEqual(reads_lines(self.runs["whole"]),
                         [SOUGHT + "0 refused, of them past the end of the raw image: 0",
                          AFTER + "0 refused, of them past the end of the raw image: 0"])
        self.assertEqual(reads_lines(self.runs["cut"]),
                         [SOUGHT + "0 refused, of them past the end of the raw image: 0",
                          AFTER + "3 refused, of them past the end of the raw image: 3"])

    def test_the_screen_says_the_raw_image_may_be_cut_short_before_it_names_the_files(self):
        lines = self.runs["cut"]["screen"].splitlines()
        said = [line for line in lines if "may be cut short" in line]
        self.assertEqual(said, ["  CAPTURE FILE: 3 reads asked for memory past the end of this raw image, so the "
                                "file may be cut short"])
        self.assertNotRegex(said[0], r"0x[0-9a-fA-F]")
        where = lines.index(said[0])
        self.assertEqual(lines[where - 1], "")                                       # a blank line before it
        self.assertLess(where, lines.index("findings file: " + os.path.join(self.runs["cut"]["out_dir"], FINDINGS)))
        self.assertGreater(where, max(index for index, line in enumerate(lines)
                                      if line.startswith("    ")))                    # after the findings screen
        self.assertNotIn("may be cut short", self.runs["whole"]["screen"])

    def test_the_findings_say_nothing_of_the_reads(self):
        with open(os.path.join(self.runs["cut"]["out_dir"], FINDINGS), encoding="utf-8") as stream:
            text = stream.read()
        self.assertNotIn("cut short", text)
        self.assertNotIn("past the end", text)


def run_tool(path, out_dir, symbols):
    """Run the tool on a made-up capture as a user runs it: the exit code, the screen, the findings and the
    reader file's lines."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["run", path, "--out-dir", out_dir, "--symbols", symbols, "--taken", "paused"])
    with open(os.path.join(out_dir, FINDINGS), encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    with open(os.path.join(out_dir, READER), encoding="utf-8") as stream:
        reader = stream.read().splitlines()
    return {"code": code, "screen": out.getvalue(), "err": err.getvalue(), "rows": rows, "reader": reader,
            "out_dir": out_dir}


def reads_lines(run):
    return [line for line in run["reader"] if line.startswith("capture file reads")]


class WhatTheReadsSayOnOtherCaptures(unittest.TestCase):
    """The count on the screen is of reads after the kernel was found; an ELF file says nothing of a raw image."""

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.folder = cls.temporary.name
        cls.symbols = os.path.join(cls.folder, "symbols")
        machine.write_symbol_folder(cls.symbols)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_on(self, name, scene, form, cut_at=None, past_the_end=()):
        """Write the scene as a capture (cut at `cut_at` bytes, with the kernel's pages at `past_the_end` mapped
        to device memory past the end of the file) and run the tool on it."""
        path = os.path.join(self.folder, name + "." + form)
        write_raw = made_image.write_raw

        def with_device_memory(target, image, **options):
            for index, virtual in enumerate(past_the_end):
                image.map(machine.FIRST_PHYSICAL, virtual, DEVICE_MEMORY + index * 0x1000, 0x1000)
            return write_raw(target, image, **options)
        made_image.write_raw = with_device_memory
        try:
            machine.to_image(scene, path, form)
        finally:
            made_image.write_raw = write_raw
        if cut_at is not None:
            with open(path, "rb") as stream:
                data = stream.read(cut_at)
            with open(path, "wb") as stream:
                stream.write(data)
        return run_tool(path, os.path.join(self.folder, name + "-out"), self.symbols)

    def test_device_memory_past_the_end_of_a_whole_image_seen_by_the_kernel_search_is_not_on_the_screen(self):
        # The reviewer's case: kernel pages just past the kernel's image, mapped to device memory far past the
        # end of the file. The search for the kernel probes them; nothing after it reads them.
        after_image = machine.KERNEL_BASE + machine.IMAGE_SIZE + 0x200000
        run = self.run_on("device", machine.signals_scene(), "raw",
                          past_the_end=[after_image + index * 0x1000 for index in range(16)])
        sought, after = reads_lines(run)
        self.assertRegex(sought, "^" + SOUGHT + r"[1-9]\d* refused, of them past the end of the raw image: [1-9]")
        self.assertEqual(after, AFTER + "0 refused, of them past the end of the raw image: 0")
        self.assertNotIn("CAPTURE FILE", run["screen"])

    def test_one_read_past_the_end_is_said_in_the_singular(self):
        run = self.run_on("one", machine.waits_scene(), "raw", cut_at=CUT_AT)
        self.assertEqual(reads_lines(run)[1], AFTER + "1 refused, of them past the end of the raw image: 1")
        self.assertIn("\n\n  CAPTURE FILE: 1 read asked for memory past the end of this raw image, so the file may "
                      "be cut short\n\nfindings file: ", run["screen"])

    def test_an_elf_file_says_nothing_of_the_end_of_a_raw_image(self):
        run = self.run_on("elf", machine.waits_scene(), "elf")
        self.assertEqual(reads_lines(run), [SOUGHT + "0 refused", AFTER + "0 refused"])
        self.assertNotIn("CAPTURE FILE", run["screen"])

    def test_the_two_counts_of_each_line_are_not_swapped(self):
        # On a raw image every refused read lies past its end, so the runs above cannot tell the two counts
        # apart; this one can. Searching: 5 refused, 1 past the end. In all: 12 refused, 4 past the end.
        class Counted:
            format, refused_reads, reads_past_the_end = "raw", 12, 4
        self.assertEqual(own_main._reads_lines(Counted, (5, 1)),
                         [SOUGHT + "5 refused, of them past the end of the raw image: 1",
                          AFTER + "7 refused, of them past the end of the raw image: 3"])


class TheCaptureLayerCountsRefusedReads(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def raw(self, size):
        path = os.path.join(self.temporary.name, "image.raw")
        with open(path, "wb") as stream:
            stream.write(bytes(range(256)) * (size // 256))
        return capture.open_capture(path)

    def test_a_raw_image_counts_reads_past_its_end_apart(self):
        with self.raw(0x2000) as physical:
            self.assertEqual((physical.refused_reads, physical.reads_past_the_end), (0, 0))
            self.assertIsNotNone(physical.read(0x1000, 0x1000))                     # the last page: held
            self.assertIsNone(physical.read(0x2000, 8))                             # past the end
            self.assertIsNone(physical.read(0x1FFC, 8))                             # runs past the end
            self.assertIsNone(physical.read(-8, 8))                                 # refused, not past the end
            self.assertEqual(physical.read(0x3000, 0), b"")                         # nothing asked: not refused
            self.assertEqual((physical.refused_reads, physical.reads_past_the_end), (3, 2))

    def test_an_elf_file_counts_refused_reads_but_none_past_the_end_of_a_raw_image(self):
        path = os.path.join(self.temporary.name, "capture.elf")
        machine.to_image(machine.waits_scene(), path, "elf")
        with capture.open_capture(path) as physical:
            last = physical.ranges()[-1][1]
            self.assertIsNone(physical.read(last, 8))
            self.assertEqual((physical.refused_reads, physical.reads_past_the_end), (1, 0))


# ---- rule 4 ----------------------------------------------------------------------------------------------

class TheScreenGivesTheBuild(unittest.TestCase):

    def header_lines(self, build):
        rows = findings(facts())
        rows[0] = dict(rows[0], build=build)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_header(rows)
        return out.getvalue().splitlines()

    def test_the_build_comes_second_and_the_known_layout_line_is_as_it_was(self):
        rows = findings(facts())
        build = rows[0]["build"]
        lines = self.header_lines(build)
        self.assertEqual(lines[1], '  WINDOWS BUILD: "%s", build number %d (as the capture gives them)'
                         % (build["nt_build_lab"], build["nt_build_number"]))
        self.assertRegex(lines[0], r"^tpwaits \S+ \| capture taken: ")

    def test_a_build_number_not_given_and_a_build_not_read(self):
        self.assertEqual(self.header_lines({"nt_build_lab": "1.2"})[1],
                         '  WINDOWS BUILD: "1.2" (as the capture gives it)')
        self.assertEqual(self.header_lines({"nt_build_lab": None, "nt_build_number": 7})[1],
                         "  WINDOWS BUILD: not read; build number 7 (as the capture gives it)")
        self.assertEqual(self.header_lines(None)[1], "  WINDOWS BUILD: not read")

    def test_an_empty_build_lab_and_a_build_number_of_0_are_given_as_the_capture_gives_them(self):
        self.assertEqual(self.header_lines({"nt_build_lab": "", "nt_build_number": 0})[1],
                         '  WINDOWS BUILD: "", build number 0 (as the capture gives them)')

    def test_a_build_number_with_no_build_lab_is_cleaned_too(self):
        line = self.header_lines({"nt_build_lab": None, "nt_build_number": "\x1b[2J7\n8"})[1]
        self.assertTrue(line.startswith("  WINDOWS BUILD: not read; build number "), line)
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\n", line)

    def test_text_from_the_capture_is_cleaned(self):
        line = self.header_lines({"nt_build_lab": '\x1b[31m9"9\u202e\nX' + "A" * 300, "nt_build_number": "\x1b[2J"})[1]
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\u202e", line)
        self.assertNotIn("\n", line)
        self.assertIn("9'9", line)
        self.assertIn("...[", line)                                                  # cut to the length limit


if __name__ == "__main__":
    unittest.main()
