#!/usr/bin/env python3
"""judge on a damaged facts file or layout file: the small leftovers of the review of track C1 (round 4, R3).

Run: python3 -I tests/test_judge_leftovers.py

WHAT IS TESTED
    (a) A first line that is plainly a facts line, saved with a byte that is not UTF-8, is told it is not UTF-8
        text, not that it holds binary data as a capture does. A first line that is not a facts line at all
        still gets the capture words.
    (b) A one-line text file with no line end ("hello") is told it is not a facts file, in the words every
        other first line that is not JSON gets; a facts file cut inside its first line is still told it looks
        cut short.
    (c) A first line longer than the 64 KB judge reads of it at a time is read whole: from a file, and
        through a pipe (as standard input is), on every Python.
    (d) --out that is a symbolic link, when the write fails part way: nothing is removed through the link,
        and the line says the part written is left there and is not whole.
    (e) judge --layout refuses, in one line, a position past MAX_LAYOUT_POSITION in every part it checks.
Made-up data only.
"""
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from tpwaits import cli, facts                              # noqa: E402
from test_judge_refusals import (EXAMPLE_FACTS, LAB_LAYOUT, Folder, read_records, replaced,  # noqa: E402
                                 run)

CAPTURE_WORDS = "to read a capture use run"
WHAT_JUDGE_TAKES = "judge takes the facts file that run --dump-facts writes"
NOT_UTF8 = "line %d holds bytes that are not UTF-8 text; a facts file is UTF-8 text, as run --dump-facts writes it"
UTF16 = ("line %d looks like UTF-16 text (a zero byte beside each letter); a facts file is UTF-8 text, as run "
         "--dump-facts writes it")
BYTE_ORDER_MARK = ("line %d begins with a byte-order mark (the bytes EF BB BF); a facts file is UTF-8 text with no "
                   "such mark, as run --dump-facts writes it")


def example_bytes():
    with open(EXAMPLE_FACTS, "rb") as stream:
        return stream.read()


# ---- (a) a facts line with a byte that is not UTF-8 --------------------------------------------------------

class FirstLineNotUtf8(Folder):

    def judged(self, data):
        with open(self.path("facts.jsonl"), "wb") as stream:
            stream.write(data)
        return run("judge", self.path("facts.jsonl"))

    def test_a_facts_line_saved_with_a_latin_1_byte_is_told_it_is_not_utf8(self):
        whole = example_bytes()
        first, rest = whole.split(b"\n", 1)
        # A hand-edited meta line saved as Latin-1: an e with an accent in the build's lab text.
        edited = first.replace(b'"nt_build_lab": "', b'"nt_build_lab": "\xe9', 1)
        self.assertNotEqual(edited, first)
        for data, number in ((edited + b"\n" + rest, 1), (b"\n\n" + edited + b"\n" + rest, 3),
                             (edited, 1)):
            with self.subTest(number=number, line_end=data.endswith(b"\n") or b"\n" in data.strip(b"\n")):
                line = self.assertRefused(self.judged(data), NOT_UTF8 % number)
                self.assertNotIn("capture", line)
                self.assertNotIn("binary", line)

    def test_a_non_utf8_byte_past_the_first_64_kb_of_a_long_facts_line_is_told_the_same(self):
        whole = example_bytes()
        first, rest = whole.split(b"\n", 1)
        long_first = b"{" + b" " * 70000 + first[1:].replace(b'"nt_build_lab": "', b'"nt_build_lab": "\xe9', 1)
        self.assertRefused(self.judged(long_first + b"\n" + rest), NOT_UTF8 % 1)

    def judged_both_ways(self, data):
        """The refusal of `data` by file and through a pipe (as standard input is): the same line both ways."""
        by_file = self.judged(data)
        reader, writer = os.pipe()

        def feed():
            try:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(data)
            except OSError:
                pass            # judge stopped reading (a refusal): the reader end is closed below
        feeder = threading.Thread(target=feed)
        feeder.start()
        try:
            piped = run("judge", "/dev/fd/%d" % reader)
        finally:
            os.close(reader)
            feeder.join()
        self.assertEqual(piped, by_file)
        return by_file

    def test_a_facts_file_saved_as_utf16_is_told_it_looks_like_utf16(self):
        # Windows PowerShell 5.1 writes UTF-16 with ">" and Out-File; Notepad calls it "Unicode".
        text = example_bytes().decode("utf-8")
        # "utf-16" writes its own byte-order mark (FF FE on this machine); the others, a mark only when given.
        cases = (("utf-16", ""), ("utf-16-le", ""), ("utf-16-le", "\ufeff"), ("utf-16-be", ""),
                 ("utf-16-be", "\ufeff"))
        for encoding, mark in cases:
            data = (mark + text).encode(encoding)
            with self.subTest(encoding=encoding, mark=bool(mark)):
                line = self.assertRefused(self.judged_both_ways(data), UTF16 % 1)
                self.assertNotIn("capture", line)
                self.assertNotIn("binary", line)

    def test_a_long_number_beside_a_non_utf8_byte_is_judged_at_once_and_the_same_on_every_python(self):
        # The look at whether line 1 is a facts line reads no number as a number: Python 3.9 turns a long digit
        # string into a number in time that grows with its square, and Python 3.14 refuses one past 4300 digits.
        first, rest = example_bytes().split(b"\n", 1)
        line = first[:-1] + b', "n": ' + b"1" * 2000000 + b', "x": "\xe9"}'
        started = time.monotonic()
        self.assertRefused(self.judged(line + b"\n" + rest), NOT_UTF8 % 1)
        self.assertLess(time.monotonic() - started, 10)

    def test_a_first_piece_of_64_kb_that_begins_a_json_object_and_is_not_utf8_is_told_so(self):
        # The byte early in the line (inside the first 64 KB judge reads of it, in the build's lab text), or
        # last (in a long string value, past the first 64 KB but for the shortest line).
        first, rest = example_bytes().split(b"\n", 1)
        early = first.replace(b'"nt_build_lab": "', b'"nt_build_lab": "\xe9', 1)
        self.assertNotEqual(early, first)
        cases = [(size, where) for size in (1 << 16, (1 << 16) + 1, 1 << 20) for where in ("early", "last")]
        for size, where in cases:
            start = early[:-1] if where == "early" else first[:-1]
            end = b'"}' if where == "early" else b'\xe9"}'
            padded = start + b', "pad": "' + b" " * (size - len(start) - len(end) - 10) + end
            self.assertEqual(len(padded), size)
            with self.subTest(size=size, where=where):
                line = self.assertRefused(self.judged_both_ways(padded + b"\n" + rest), NOT_UTF8 % 1)
                self.assertNotIn("capture", line)

    def test_a_first_piece_of_64_kb_that_does_not_begin_a_json_object_keeps_the_capture_words(self):
        for data in (b"\xe9" + b"x" * (1 << 17), b"[" + b" " * (1 << 16) + b'"\xe9"]\n'):
            with self.subTest(data=data[:4]):
                self.assertRefused(self.judged_both_ways(data), CAPTURE_WORDS)

    def test_a_first_piece_of_64_kb_that_is_not_utf8_is_refused_without_reading_on(self):
        # A capture may hold no line end for gigabytes: once its first piece holds a byte that is not UTF-8,
        # nothing more of the line is read, whatever the piece begins with.
        class OnePiece(io.StringIO):
            def readline(self, size=-1):
                if size == -1:
                    raise AssertionError("the rest of the first line was read")
                return super().readline(size)
        piece = facts.SNIFF_CHARS
        for start, words in (("{", NOT_UTF8 % 1), ("x", CAPTURE_WORDS)):
            with self.subTest(start=start):
                stream = OnePiece(start + "\udce9" * piece + "}\n")
                with self.assertRaises(facts.FactsError) as refused:
                    list(facts._records(stream))
                self.assertIn(words, str(refused.exception))

    def test_a_deeply_nested_first_line_with_a_non_utf8_byte_is_refused_in_one_line(self):
        self.assertRefused(self.judged(b"[" * 200000 + b"\xe9\n"), CAPTURE_WORDS)

    def test_a_facts_file_that_begins_with_a_utf8_byte_order_mark_is_told_so(self):
        # Notepad and Windows PowerShell 5.1 (-Encoding utf8) put the bytes EF BB BF before the text.
        for data in (b"\xef\xbb\xbf" + example_bytes(), b"\n\xef\xbb\xbf" + example_bytes()):
            with self.subTest(blank_first=data.startswith(b"\n")):
                line = self.assertRefused(self.judged(data), BYTE_ORDER_MARK % (data.count(b"\n", 0, 1) + 1))
                self.assertNotIn("cut short", line)

    def test_a_first_line_that_is_not_a_facts_line_keeps_the_capture_words(self):
        for data in (b"\xe9\xff\xfe" * 1000, b"\xe9 not json\n", b'{"record": "\xe9"}\n', b'["\xe9"]\n',
                     b'{"kind": "meta"' + b"\0" + b"}\n"):
            with self.subTest(data=data[:20]):
                self.assertRefused(self.judged(data), CAPTURE_WORDS)


# ---- (b) a one-line text file with no line end --------------------------------------------------------------

class OneLineWithNoLineEnd(Folder):

    def test_hello_is_not_a_facts_file(self):
        for text in (b"hello", b"hello world, no line end", b"   \n\nhello", b"[hello", b"[1, 2"):
            with open(self.path("hello.txt"), "wb") as stream:
                stream.write(text)
            with self.subTest(text=text):
                number = text.count(b"\n") + 1
                line = self.assertRefused(run("judge", self.path("hello.txt")),
                                          "line %d is not JSON text; %s" % (number, WHAT_JUDGE_TAKES))
                self.assertNotIn("cut short", line)
                self.assertNotIn("not whole", line)

    def test_a_facts_file_cut_inside_its_first_line_still_looks_cut_short(self):
        whole = example_bytes()
        # A lead of JSON white space before the object, as JSON allows it, changes nothing.
        cases = [(lead, cut) for cut in (1, 200, whole.index(b"\n") - 1) for lead in (b"", b" ", b"\t ")]
        for lead, cut in cases:
            with open(self.path("cut.jsonl"), "wb") as stream:
                stream.write(lead + whole[:cut])
            with self.subTest(cut=cut, lead=lead):
                self.assertRefused(run("judge", self.path("cut.jsonl")),
                                   "the last line is not whole: the file looks cut short")


# ---- (c) a first line longer than 64 KB -------------------------------------------------------------------

class LongFirstLine(Folder):
    """The meta line padded with JSON white space past 64 KB is the same meta line: judged the same."""

    def padded(self):
        whole = example_bytes()
        return b"{" + b" " * 70000 + whole[1:]

    def outcome(self, source):
        out = self.path("findings-%d.jsonl" % len(os.listdir(self.tmp.name)))
        code, screen, err = run("judge", source, "--out", out)
        with open(out, "rb") as stream:
            return code, screen.replace(out, "OUT"), err, stream.read()

    def test_from_a_file(self):
        with open(self.path("padded.jsonl"), "wb") as stream:
            stream.write(self.padded())
        self.assertGreater(len(self.padded().split(b"\n", 1)[0]), 1 << 16)
        self.assertEqual(self.outcome(self.path("padded.jsonl")), self.outcome(EXAMPLE_FACTS))

    def test_through_a_pipe_as_standard_input_is(self):
        reader, writer = os.pipe()
        data = self.padded()

        def feed():
            try:
                with os.fdopen(writer, "wb") as stream:
                    stream.write(data)
            except OSError:
                pass            # judge stopped reading (a refusal): the reader end is closed below
        feeder = threading.Thread(target=feed)
        feeder.start()
        try:
            piped = self.outcome("/dev/fd/%d" % reader)
        finally:
            # Closed before the join, so that a writer left waiting on a full pipe stops (the test then
            # fails on the outcome, and does not hang).
            os.close(reader)
            feeder.join()
        self.assertEqual(piped, self.outcome(EXAMPLE_FACTS))

    def test_through_standard_input_of_a_child(self):
        child = ("import sys; sys.path.insert(0, %r); from tpwaits import cli; "
                 "sys.exit(cli.main(['judge', '/dev/stdin', '--quiet']))" % ROOT)
        padded = subprocess.run([sys.executable, "-I", "-B", "-c", child], input=self.padded(),
                                capture_output=True)
        plain = subprocess.run([sys.executable, "-I", "-B", "-c", child], input=example_bytes(),
                               capture_output=True)
        self.assertEqual(padded.stderr, b"")
        self.assertEqual((padded.returncode, padded.stdout), (plain.returncode, plain.stdout))


# ---- (d) --out through a symbolic link, when the write fails part way --------------------------------------

class WriteThroughALink(Folder):

    def judged_to(self, out):
        """judge --out `out` in a child whose files may not grow past 4000 bytes: the write fails part way."""
        child = ("import resource, signal, sys; sys.path.insert(0, %r); "
                 "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
                 "resource.setrlimit(resource.RLIMIT_FSIZE, (4000, 4000)); "
                 "from tpwaits import cli; sys.exit(cli.main(['judge', %r, '--quiet', '--out', %r]))"
                 % (ROOT, EXAMPLE_FACTS, out))
        return subprocess.run([sys.executable, "-I", "-B", "-c", child], capture_output=True, text=True)

    def test_nothing_is_removed_under_a_name_that_has_another_name_too(self):
        # A hard link: removing this name would leave the part written under the other name, looking whole.
        kept = self.path("kept.jsonl")
        with open(kept, "w") as stream:
            stream.write("kept\n")
        other = self.path("other-name.jsonl")
        os.link(kept, other)
        done = self.judged_to(other)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(len(done.stderr.splitlines()), 1, done.stderr)
        self.assertIn("the part written is left there and is not whole (the file has another name too)",
                      done.stderr)
        self.assertNotIn("removed", done.stderr)
        self.assertTrue(os.path.isfile(other))
        self.assertEqual(os.path.getsize(kept), 4000)

    def test_a_part_written_file_of_one_name_is_still_removed(self):
        out = self.path("findings.jsonl")
        done = self.judged_to(out)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("the part written was removed", done.stderr)
        self.assertFalse(os.path.exists(out))

    def test_nothing_is_removed_through_a_link(self):
        target = self.path("real-findings.jsonl")
        with open(target, "w") as stream:
            stream.write("kept\n")
        link = self.path("link.jsonl")
        os.symlink(target, link)
        done = self.judged_to(link)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(len(done.stderr.splitlines()), 1, done.stderr)
        self.assertIn("could not be written to %s" % link, done.stderr)
        self.assertIn("the part written is left there and is not whole", done.stderr)
        self.assertNotIn("removed", done.stderr)
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.path.isfile(target))
        self.assertEqual(os.path.getsize(target), 4000)


# ---- (e) positions no structure of the kind can have --------------------------------------------------------

class LayoutPositionBound(Folder):

    def layout(self):
        with open(LAB_LAYOUT, encoding="utf-8") as stream:
            layout = json.load(stream)
        layout["kwait_block"] = read_records(EXAMPLE_FACTS)[0]["offsets"]["kwait_block"]
        return layout

    def judged(self, layout):
        with open(self.path("layout.json"), "w", encoding="utf-8") as stream:
            json.dump(layout, stream)
        return run("judge", EXAMPLE_FACTS, "--layout", self.path("layout.json"), "--quiet")

    def places(self):
        """(part, path inside the layout) of every position check_layout_positions reads."""
        layout = self.layout()
        places = [("packet", ("packet", "block_off"))]
        for index in range(len(layout["packet"]["refs"])):
            places += [("packet", ("packet", "refs", index, 0)), ("packet", ("packet", "refs", index, 1))]
        places += [("tp_wait", ("tp_wait", field)) for field in ("callback_off", "context_off", "handle_off",
                                                                  "waitpkt_off")]
        # Of the wait block, the size and the fields the judge reads there (wait_block_fits): no other key.
        places += [("kwait_block", ("kwait_block", field))
                   for field in ("size",) + facts.WAIT_BLOCK_WORDS + facts.WAIT_BLOCK_BYTES]
        return places

    def test_a_large_negative_position_gets_the_words_of_a_negative_one(self):
        # Only a pointer word's distance into the record (the second of a "refs" pair) may be negative. Any
        # other position below 0 is refused as not 0 or more (or, in the wait block, not inside it): never as
        # past the bound, which would be untrue of it.
        for part, path in self.places():
            if path[1] == "refs" and path[-1] == 1:
                continue
            for value in (-cli.MAX_LAYOUT_POSITION - 1, -10 ** 30):
                with self.subTest(path=path, value=value):
                    line = self.assertRefused(self.judged(replaced(self.layout(), path, value)),
                                              "is not a usable layout file", '"%s"' % part)
                    self.assertNotIn("that big", line)
                    # The refusal each negative value got before the bound (the first of a "refs" pair is a
                    # position: its words are those of the pairs).
                    words = ("of 0 or more", "inside the block", "[position, whole number] pairs")
                    self.assertTrue(any(word in line for word in words), line)

    def test_a_key_of_the_wait_block_the_judge_does_not_read_is_not_bounded(self):
        # A layout file may carry a key the judge never reads as a position (a note, a field of no use here):
        # it was judged before the bound, and still is.
        for value in (cli.MAX_LAYOUT_POSITION + 1, 10 ** 30):
            with self.subTest(value=value):
                layout = self.layout()
                layout["kwait_block"]["note_number"] = value
                code, _, err = self.judged(layout)
                self.assertIn(code, (0, 3), err)

    def test_the_bound_is_what_the_code_says(self):
        self.assertEqual(cli.MAX_LAYOUT_POSITION, 1 << 16)

    def test_a_position_past_the_bound_is_refused_in_one_line(self):
        for part, path in self.places():
            for value in (cli.MAX_LAYOUT_POSITION + 1, 10 ** 30, 2 ** 64):
                values = (value, -value) if path[-1] == 1 and path[1] == "refs" else (value,)
                for given in values:
                    with self.subTest(path=path, value=given):
                        line = self.assertRefused(self.judged(replaced(self.layout(), path, given)),
                                                  "is not a usable layout file", '"%s"' % part,
                                                  "no structure of this kind is that big")
                        self.assertNotIn(str(value), line)

    def test_a_position_at_the_bound_is_not_refused_for_its_size(self):
        # A whole block of the largest size allowed, and a field at the last word of it, are judged.
        layout = self.layout()
        layout["kwait_block"]["size"] = cli.MAX_LAYOUT_POSITION
        layout["kwait_block"]["Object"] = cli.MAX_LAYOUT_POSITION - 8
        layout["tp_wait"]["callback_off"] = cli.MAX_LAYOUT_POSITION
        layout["packet"]["refs"][0][1] = -cli.MAX_LAYOUT_POSITION
        self.assertIn(self.judged(layout)[0], (0, 3))


if __name__ == "__main__":
    unittest.main(verbosity=1)
